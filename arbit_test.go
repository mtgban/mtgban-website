package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"log"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
)

// TestCustomBuylistEntries pins what the custom buylist pays on arbit: the
// reference's best price of each grade at the rate, NM first, gated on the
// best price.
func TestCustomBuylistEntries(t *testing.T) {
	rule := customBuylistRule{rate: 0.5, minPrice: 5}
	inv := func(grade mtgban.Condition, price float64) mtgban.InventoryEntry {
		return mtgban.InventoryEntry{Conditions: grade, Price: price}
	}
	bl := func(grade mtgban.Condition, price float64) mtgban.BuylistEntry {
		return mtgban.BuylistEntry{Conditions: grade, BuyPrice: price}
	}

	tests := []struct {
		name      string
		inventory []mtgban.InventoryEntry
		isIndex   bool
		want      []mtgban.BuylistEntry
	}{
		{
			name:      "best of each grade at the rate",
			inventory: []mtgban.InventoryEntry{inv("NM", 10), inv("NM", 12), inv("SP", 8), inv("MP", 6)},
			want:      []mtgban.BuylistEntry{bl("NM", 5), bl("SP", 4), bl("MP", 3)},
		},
		{
			name:      "unpriced listings are skipped",
			inventory: []mtgban.InventoryEntry{inv("NM", 0), inv("NM", math.NaN()), inv("NM", 10)},
			want:      []mtgban.BuylistEntry{bl("NM", 5)},
		},
		{
			name:      "below the minimum price",
			inventory: []mtgban.InventoryEntry{inv("NM", 4.99), inv("SP", 4)},
		},
		{
			name:      "no NM copy listed",
			inventory: []mtgban.InventoryEntry{inv("SP", 10)},
		},
		{
			name:      "an index buys at NM only, whatever grade it files under",
			inventory: []mtgban.InventoryEntry{inv("INDEX", 10), inv("SP", 8)},
			isIndex:   true,
			want:      []mtgban.BuylistEntry{bl("NM", 5)},
		},
		{
			name: "nothing listed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := customBuylistEntries(tt.inventory, rule, tt.isIndex)
			same := func(a, b mtgban.BuylistEntry) bool {
				return a.Conditions == b.Conditions && a.BuyPrice == b.BuyPrice
			}
			if !slices.EqualFunc(got, tt.want, same) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// TestNewCustomBuylistVendor pins what the vendor is priced off: the sealed
// reference for a sealed source, the skipped sets for singles only, the index
// rule for an index reference, and no vendor without a rule of the source's
// kind whose reference is loaded.
func TestNewCustomBuylistVendor(t *testing.T) {
	cardID := firstPlainCard(t)
	var skippedID, sealedID string
	for _, id := range backend().GetUUIDs() {
		co, err := backend().GetUUID(id)
		if err == nil && !co.Sealed && slices.Contains(customBuylistSkipSets, co.SetCode) {
			skippedID = id
			break
		}
	}
	for _, id := range backend().GetSealedUUIDs() {
		co, err := backend().GetUUID(id)
		if err == nil && slices.Contains(customBuylistSkipSets, co.SetCode) {
			sealedID = id
			break
		}
	}
	if skippedID == "" || sealedID == "" {
		t.Fatal("no card or sealed product of a skipped set in the datastore")
	}

	graded := func(ids ...string) mtgban.InventoryRecord {
		inv := mtgban.InventoryRecord{}
		for _, id := range ids {
			inv.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 10, Quantity: 1})
			inv.Add(id, &mtgban.InventoryEntry{Conditions: "SP", Price: 8, Quantity: 1})
		}
		return inv
	}
	singles := mtgban.NewSellerFromInventory(graded(cardID, skippedID), mtgban.ScraperInfo{Shorthand: "SRC"})
	sealed := mtgban.NewSellerFromInventory(graded(sealedID), mtgban.ScraperInfo{Shorthand: "SRCSealed", SealedMode: true})
	withPrices(t, []mtgban.Seller{
		singles, sealed,
		mtgban.NewSellerFromInventory(graded(cardID, skippedID), mtgban.ScraperInfo{Shorthand: "REF"}),
		mtgban.NewSellerFromInventory(graded(cardID, skippedID), mtgban.ScraperInfo{Shorthand: "TCGLow", MetadataOnly: true}),
		mtgban.NewSellerFromInventory(graded(sealedID), mtgban.ScraperInfo{Shorthand: "REFSealed", SealedMode: true}),
	}, []mtgban.Vendor{})

	tests := []struct {
		name      string
		rule      customBuylistRule
		source    mtgban.Seller
		shorthand string
		want      map[string]int // grades bought per id
	}{
		{
			name:      "singles off the retail reference, skipped sets dropped",
			rule:      customBuylistRule{rate: 0.5, seller: "REF"},
			source:    singles,
			shorthand: customStore,
			want:      map[string]int{cardID: 2},
		},
		{
			name:      "an index reference buys at NM only",
			rule:      customBuylistRule{rate: 0.5, seller: "TCGLow"},
			source:    singles,
			shorthand: customStore,
			want:      map[string]int{cardID: 1},
		},
		{
			name:      "sealed off the sealed reference, skipped sets kept",
			rule:      customBuylistRule{rate: 0.5, seller: "REFSealed", sealed: true},
			source:    sealed,
			shorthand: customSealedStore,
			want:      map[string]int{sealedID: 2},
		},
		{
			name:   "no reference loaded",
			rule:   customBuylistRule{rate: 0.5, seller: "GONE", sealed: true},
			source: sealed,
		},
		{
			name:   "a singles rule for a sealed source",
			rule:   customBuylistRule{rate: 0.5, seller: "REFSealed"},
			source: sealed,
		},
		{
			name:   "a sealed rule for a singles source",
			rule:   customBuylistRule{rate: 0.5, seller: "REF", sealed: true},
			source: singles,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vendor := newCustomBuylistVendor(backend(), currentPrices(), []customBuylistRule{tt.rule}, tt.source)
			if tt.want == nil {
				if vendor != nil {
					t.Fatalf("got a vendor without a reference: %v", vendor.Info())
				}
				return
			}
			if vendor == nil {
				t.Fatal("got no vendor")
			}
			info := vendor.Info()
			if info.Shorthand != tt.shorthand || info.SealedMode != tt.source.Info().SealedMode {
				t.Errorf("got %s sealed=%v, want %s sealed=%v", info.Shorthand, info.SealedMode, tt.shorthand, tt.source.Info().SealedMode)
			}
			got := map[string]int{}
			for id, entries := range vendor.Buylist() {
				got[id] = len(entries)
			}
			if !maps.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// The custom buylist's section on Arbit says its rule, and no other's does.
func TestArbitSpellsTheCustomBuylistRule(t *testing.T) {
	cards := closeVendors(t)
	if LogPages["Arbitrage"] == nil {
		LogPages["Arbitrage"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Arbitrage") })
	}
	stock := mtgban.InventoryRecord{}
	ref := mtgban.InventoryRecord{}
	for _, card := range cards {
		stock[card] = []mtgban.InventoryEntry{{Conditions: "NM", Price: 1, Quantity: 2, URL: "u"}}
		ref[card] = []mtgban.InventoryEntry{{Conditions: "NM", Price: 100}}
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(stock, sessionInfo("ZZS")),
		mtgban.NewSellerFromInventory(ref, sessionInfo("ZZA")),
	}, currentPrices().vendors)

	req := httptest.NewRequest(http.MethodGet, "/arbit?source=ZZS", nil)
	for name, value := range map[string]string{
		"UploadCustomOpts": "enabled", "UploadCustomRate": "0.5",
		"UploadCustomBuyer": "ZZA", "UploadCustomMinPrice": "2",
	} {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	rec := httptest.NewRecorder()
	testSite.Arbit(rec, req)
	page := rec.Body.String()

	const want = `<a class="arb-section-name" href="#top" title="50% of ZZA if ≥ $2.00" data-track="ui.arbit.row" data-track-value="section_nav">Custom Buylist</a>`
	if !strings.Contains(page, want) {
		t.Errorf("no rule on the custom buylist's section in the %d byte page", len(page))
	}
	if !strings.Contains(page, `<a class="arb-section-name" href="#top" data-track="ui.arbit.row" data-track-value="section_nav">Session ZZV</a>`) {
		t.Error("another store's section has lost its plain name")
	}
	// The browser takes #top to the head of the page only while no element
	// goes by that name.
	if strings.Contains(page, `name="top"`) || strings.Contains(page, `id="top"`) {
		t.Error("an element named top catches the back to top links")
	}
}

// The arbitrage pages list sellers of slabs in a section of their own, after
// the sealed one, and their tables after the raw stores' tables, whatever
// the raw stores are called.
func TestArbitListsGradedStoresApart(t *testing.T) {
	withSigMode(t, true, false)
	store := func(name, shorthand string, price float64, info mtgban.ScraperInfo) mtgban.Seller {
		inv := mtgban.InventoryRecord{}
		if price > 0 {
			inv["FIXTUREA-1"] = []mtgban.InventoryEntry{{Conditions: "NM", Price: price, Quantity: 1}}
		}
		info.Name, info.Shorthand = name, shorthand
		return mtgban.NewSellerFromInventory(inv, info)
	}
	// The slab seller loads first, so only the page puts it last
	s := fixtureSite(t, fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}}), []mtgban.Seller{
		store("Slab Shop", "ZZSLAB", 900, mtgban.ScraperInfo{GradedMode: true}),
		store("Raw Shop", "ZZRAW", 100, mtgban.ScraperInfo{}),
		store("Other Raw", "ZZOTHER", 300, mtgban.ScraperInfo{}),
		store("Graded Goods", "ZZGOODS", 0, mtgban.ScraperInfo{}),
		store("Box Shop", "ZZBOX", 0, mtgban.ScraperInfo{SealedMode: true}),
	}, nil)
	allow := []string{"ZZSLAB", "ZZRAW", "ZZOTHER", "ZZGOODS", "ZZBOX"}
	render := func(path string, pageVars PageVars) string {
		rec := httptest.NewRecorder()
		pageVars.UserNav = &NavElem{Short: "beta"}
		s.scraperCompare(rec, httptest.NewRequest(http.MethodGet, path, nil), s.prices(), pageVars, allow, nil, scraperCompareOpts{AllResults: true, AnySpread: true})
		return rec.Body.String()
	}
	inOrder := func(page, where string, parts ...string) {
		t.Helper()
		at := 0
		for _, part := range parts {
			i := strings.Index(page[at:], part)
			if i < 0 {
				t.Errorf("%s: no %s after %s", where, part, page[:at][max(0, at-40):])
				return
			}
			at += i + len(part)
		}
	}
	sep := "<option disabled>──────────</option>"

	landing := render("/arbit", PageVars{})
	inOrder(landing, "landing", "Select Store", "Graded Goods", "Other Raw", "Raw Shop", "Sealed Products", "Box Shop Sealed", "Graded Cards", "Slab Shop (Graded)")
	if strings.Count(landing, "Slab Shop (Graded)") != 1 {
		t.Error("landing: the slab seller is listed with the raw stores too")
	}

	page := render("/global?source=ZZRAW&legit=0", PageVars{ArbitVars: ArbitVars{GlobalMode: true}})
	inOrder(page, "store picker", `data-pick="store"`, ">Graded Goods</option>", ">Other Raw</option>", ">Raw Shop</option>", sep, ">Box Shop Sealed</option>", sep, ">Slab Shop (Graded)</option>", "</select>")
	inOrder(page, "jump menu", ">Compared with</span>", `data-pick="jump"`, ">Other Raw (1)</option>", sep, ">Slab Shop (Graded) (1)</option>", "</select>")
	inOrder(page, "tables", `id="Other Raw"`, `id="Slab Shop (Graded)"`)

	// With no raw table before them, the slab tables need no separator
	page = render("/global?source=ZZOTHER&legit=0", PageVars{ArbitVars: ArbitVars{GlobalMode: true}})
	jump, _, _ := strings.Cut(page[strings.Index(page, `data-pick="jump"`):], "</select>")
	if !strings.Contains(jump, ">Slab Shop (Graded) (1)</option>") || strings.Contains(jump, ">Raw Shop") || strings.Contains(jump, sep) {
		t.Errorf("jump menu of slab tables alone: %s", jump)
	}
}

// Global names a store beside each of its two prices, so each price is the
// link to buy there, and its Qty is the source's stock over the reference's;
// Arbitrage keeps its Buy and Sell buttons.
func TestGlobalPricesAreTheBuyLinks(t *testing.T) {
	row := mtgban.ArbitEntry{
		CardID:         "card-a",
		Quantity:       10,
		InventoryEntry: mtgban.InventoryEntry{Price: 54.99, URL: "https://store.example/a", Quantity: 10},
		ReferenceEntry: mtgban.InventoryEntry{Price: 320.10, URL: "https://index.example/a", Quantity: 2},
	}
	global := renderArbit(t, PageVars{
		ScraperShort: "CK",
		StoreNames:   map[string]string{"CK": "Card Kingdom"},
		ArbitVars:    ArbitVars{GlobalMode: true},
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "MKM Trend", Key: "MKMTrend", Arbit: []mtgban.ArbitEntry{row}}},
	})
	for _, want := range []string{
		`<a class="arb-price-link buy" href="https://store.example/a" data-price="5499" target="_blank" rel="nofollow" title="Buy at Card Kingdom">$ 54.99</a>`,
		`<a class="arb-price-link buy ref" href="https://index.example/a" data-price="32010" target="_blank" rel="nofollow" title="Buy at MKM Trend">`,
	} {
		if !strings.Contains(global, want) {
			t.Errorf("global: no %s", want)
		}
	}
	if strings.Contains(global, `class="arb-qlink`) || strings.Contains(global, ">Links</th>") {
		t.Error("global: the Buy buttons and their column are still there")
	}
	_, qty, _ := strings.Cut(global, `data-label="Qty">`)
	qty, _, _ = strings.Cut(qty, "</td>")
	if got := strings.Join(strings.Fields(qty), " "); got != "10 / 2" {
		t.Errorf("global: Qty %q, want the source's 10 over the reference's 2", got)
	}

	// A sealed source is bought at as a singles one is, and a sealed
	// product's reference price stays unlinked.
	sealed := renderArbit(t, PageVars{
		ScraperShort: "CKSealed",
		StoreNames:   map[string]string{"CKSealed": "Card Kingdom"},
		Metadata:     cardMetadata{"card-a": {UUID: "card-a", Sealed: true}},
		ArbitVars:    ArbitVars{GlobalMode: true, SealedSource: true},
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "ABU Games", Key: "ABUSealed", Arbit: []mtgban.ArbitEntry{row}}},
	})
	if want := `<a class="arb-price-link buy" href="https://store.example/a" data-price="5499" target="_blank" rel="nofollow" title="Buy at Card Kingdom">$ 54.99</a>`; !strings.Contains(sealed, want) {
		t.Errorf("global sealed: no %s", want)
	}
	if strings.Contains(sealed, "arb-price-link buy ref") {
		t.Error("global sealed: the reference price became a link")
	}

	row.BuylistEntry = mtgban.BuylistEntry{BuyPrice: 60, URL: "https://buylist.example/a"}
	row.ReferenceEntry = mtgban.InventoryEntry{}
	arbit := renderArbit(t, PageVars{
		ScraperShort: "CK",
		StoreNames:   map[string]string{"CK": "Card Kingdom"},
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "SCG", Arbit: []mtgban.ArbitEntry{row}}},
	})
	for _, want := range []string{`class="arb-qlink buy" href="https://store.example/a"`, `class="arb-qlink sell" href="https://buylist.example/a"`, ">Links</th>"} {
		if !strings.Contains(arbit, want) {
			t.Errorf("arbitrage: no %s", want)
		}
	}
	if strings.Contains(arbit, "arb-price-link") {
		t.Error("arbitrage: a price became a link")
	}
}

// Running Low lists the NM copies a store sells under the market price of the
// cards running low, without promo packs, prereleases, oversized cards, 30th
// Anniversary Edition, World Championship Decks and recent cards, for a reader
// with SearchSales on Arbitrage alone.
func TestArbitRunningLow(t *testing.T) {
	skipWithoutDatastore(t)
	readyToRender(t)
	signingEnabled(t, true)
	if LogPages["Arbitrage"] == nil {
		LogPages["Arbitrage"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Arbitrage") })
	}

	b := backend()
	bolt := magic.CurrentID(b, "78380203-7623-50bc-ab48-577cd655ee9a")
	excluded := map[string]string{}
	for _, id := range b.GetUUIDs() {
		co, err := b.GetUUID(id)
		if err != nil {
			continue
		}
		released, err := b.CardReleaseDate(id)
		switch {
		case co.HasPromoType(magic.PromoTypePromoPack):
			excluded["promo pack"] = id
		case co.HasPromoType(magic.PromoTypePrerelease):
			excluded["prerelease"] = id
		case co.IsOversized:
			excluded["oversized"] = id
		case co.SetCode == "30A":
			excluded["30th Anniversary"] = id
		case co.SetCode == "T30A":
			excluded["30th Anniversary token"] = id
		case co.SetCode == "WC97":
			excluded["World Championship"] = id
		case err == nil && released.After(time.Now()):
			excluded["unreleased"] = id
		}
	}
	for _, kind := range []string{"promo pack", "prerelease", "oversized", "30th Anniversary", "30th Anniversary token", "World Championship"} {
		if excluded[kind] == "" {
			t.Fatalf("no %s card in the datastore", kind)
		}
	}

	stock, market := mtgban.InventoryRecord{}, mtgban.InventoryRecord{}
	supply := map[string]salesvelocity.Supply{}
	sales := map[string]*salesvelocity.Sales{}
	add := func(id string) {
		stock[id] = []mtgban.InventoryEntry{
			{Conditions: "NM", Price: 10, Quantity: 2, URL: "u"},
			{Conditions: "SP", Price: 5, Quantity: 2, URL: "u"},
		}
		market[id] = []mtgban.InventoryEntry{{Conditions: "NM", Price: 15}}
		supply[id] = salesvelocity.Supply{Copies: 20, CopiesThen: 50}
		sales[id] = &salesvelocity.Sales{Copies: salesvelocity.Window, Orders: 20}
	}
	add(bolt)
	for _, id := range excluded {
		add(id)
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(stock, mtgban.ScraperInfo{Name: "Low Shop", Shorthand: "LOWSHOP"}),
		mtgban.NewSellerFromInventory(stock, mtgban.ScraperInfo{Name: "Slab Shop", Shorthand: "SLABSHOP", GradedMode: true}),
		mtgban.NewSellerFromInventory(market, mtgban.ScraperInfo{Name: "TCG Market", Shorthand: "TCGMarket", MetadataOnly: true}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{bolt: {{Conditions: "NM", BuyPrice: 20}}}, mtgban.ScraperInfo{Name: "Low Buyer", Shorthand: "LOWBUY"}),
	})
	prev := runningLowSupply
	t.Cleanup(func() { runningLowSupply = prev })
	runningLowSupply = &salesvelocity.SupplyStore{}
	runningLowSupply.Publish(&salesvelocity.SupplySnapshot{Day: time.Now(), Cards: supply})
	velocity := &salesvelocity.Store{}
	velocity.Publish(&salesvelocity.Snapshot{Day: time.Now(), Cards: sales, Window: salesvelocity.Window})
	setSalesVelocityStore(t, velocity)

	render := func(path, canSales string, handler http.HandlerFunc) string {
		fields := url.Values{
			"UserEmail": {"reader@example.com"}, "UserTier": {"Test"},
			"ArbitEnabled": {"ALL"}, "SearchSales": {canSales},
		}
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: signedAs(t, fields, time.Now().Add(time.Hour))})
		rec := httptest.NewRecorder()
		handler(rec, r)
		return rec.Body.String()
	}
	const section = `data-store="RunningLow"`

	page := render("/arbit?source=LOWSHOP", "true", testSite.Arbit)
	_, low, found := strings.Cut(page, section)
	if !found {
		t.Fatalf("no running low section in the %d byte page", len(page))
	}
	for _, want := range []string{">Running Low</a>", "$ 15.00", "50.00 %", "20 days left", "-60%", `data-label="Market"`} {
		if !strings.Contains(low, want) {
			t.Errorf("the section lacks %q", want)
		}
	}
	if strings.Contains(low, "Ratio") {
		t.Error("the section has a buylist's ratio")
	}
	rows := strings.Count(low, `data-arb-id="`+bolt+`"`)
	if rows != 1 {
		t.Errorf("%d rows of the bolt, want the NM copy's alone", rows)
	}
	for kind, id := range excluded {
		if strings.Contains(low, `data-arb-id="`+id+`"`) {
			t.Errorf("a row of the %s card", kind)
		}
	}

	for _, tt := range []struct {
		desc, path, canSales string
		handler              http.HandlerFunc
	}{
		{"no sales grant", "/arbit?source=LOWSHOP", "false", testSite.Arbit},
		{"slabs", "/arbit?source=SLABSHOP", "true", testSite.Arbit},
		{"reverse", "/reverse?source=LOWBUY", "true", testSite.Reverse},
	} {
		page := render(tt.path, tt.canSales, tt.handler)
		if !strings.Contains(page, `data-arb-id="`+bolt+`"`) {
			t.Errorf("%s: the page shows no trade", tt.desc)
		}
		if strings.Contains(page, section) {
			t.Errorf("%s: the page has the section", tt.desc)
		}
	}
}

// The median sale is a section of Arbit's and of Global's for a reader with
// SearchSales. On Global singles it has floors of its own, below the page's,
// on Global sealed a 25% default, and its name, tip and header never
// name where the sales are from.
func TestArbitMedianSales(t *testing.T) {
	skipWithoutDatastore(t)
	readyToRender(t)
	signingEnabled(t, true)
	for _, page := range []string{"Arbitrage", "Global"} {
		if LogPages[page] == nil {
			LogPages[page] = log.New(io.Discard, "", 0)
			t.Cleanup(func() { delete(LogPages, page) })
		}
	}
	stores := &Config().Stores
	allow, probe := stores.GlobalAllowList, stores.GlobalProbeList
	t.Cleanup(func() { stores.GlobalAllowList, stores.GlobalProbeList = allow, probe })
	stores.GlobalAllowList, stores.GlobalProbeList = []string{"MEDSHOP", "BOXSHOP", "CHEAPBOX"}, []string{"DEARSHOP", "CHEAPBOX", "BOXSHOP"}

	boxes := backend().GetSealedUUIDsInSet("MH2")
	if len(boxes) < 2 {
		t.Fatal("no sealed products to list")
	}
	box, bundle := boxes[0], boxes[1]
	bolt := magic.CurrentID(backend(), "78380203-7623-50bc-ab48-577cd655ee9a")
	memory := magic.CurrentID(backend(), "091c88e3-0ea6-5d37-b3f7-7fa01e86da5d") // Selective Memory, Worldwake
	kiora := magic.CurrentID(backend(), "0b922fe8-0130-5a97-bea1-141f9e6705f4")  // Kiora Bests the Sea God, Theros Beyond Death
	at := uint32(time.Now().Add(-time.Hour).Unix())
	sold := func(grade int, cents uint32) *salesvelocity.Recent {
		r := &salesvelocity.Recent{}
		r.Grades[grade] = slices.Repeat([]salesvelocity.Order{{At: at, Cents: cents, Qty: 1}}, 5)
		return r
	}
	// Kiora sells on Mana Pool alone
	withRecentSales(t, &salesvelocity.RecentSnapshot{Cards: map[string]*salesvelocity.Recent{
		bolt: sold(1, 4000), box: sold(5, 20000), memory: sold(0, 1600), bundle: sold(5, 12000),
	}}, &salesvelocity.RecentSnapshot{Cards: map[string]*salesvelocity.Recent{kiora: sold(0, 2700)}})

	// Nothing sold NM, so only the SP copy has a median sale to compare with.
	// Selective Memory sells 60% under its median and Kiora 35%, both under
	// Global's 200%. The buylist and the other sellers give every page a
	// section to draw.
	stock := mtgban.InventoryRecord{
		bolt: {
			{Conditions: "NM", Price: 10, Quantity: 2, URL: "u"},
			{Conditions: "SP", Price: 10, Quantity: 2, URL: "u"},
		},
		memory: {{Conditions: "NM", Price: 10, Quantity: 2, URL: "u"}},
		kiora:  {{Conditions: "NM", Price: 20, Quantity: 2, URL: "u"}},
	}
	// The box sells half its median, the bundle 20% under it
	sealed := mtgban.InventoryRecord{
		box:    {{Conditions: "NM", Price: 100, Quantity: 2, URL: "u"}},
		bundle: {{Conditions: "NM", Price: 100, Quantity: 2, URL: "u"}},
	}
	cheapBox := mtgban.InventoryRecord{box: {{Conditions: "NM", Price: 50, Quantity: 2, URL: "u"}}}
	// A product whose contents simulate unevenly, bought by one sealed store
	sim := mtgban.InventoryRecord{box: {{Conditions: "NM", Price: 1, ExtraValues: map[string]float64{"iqr": IQRThreshold + 1}}}}
	sealedBuylist := mtgban.BuylistRecord{box: {{Conditions: "NM", BuyPrice: 90}}}
	dear := mtgban.InventoryRecord{
		bolt:   {{Conditions: "NM", Price: 100, Quantity: 2, URL: "u"}},
		memory: {{Conditions: "NM", Price: 16, Quantity: 2, URL: "u"}},
	}
	buylist := mtgban.BuylistRecord{bolt: {{Conditions: "NM", BuyPrice: 60}}}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(stock, mtgban.ScraperInfo{Name: "Median Shop", Shorthand: "MEDSHOP"}),
		mtgban.NewSellerFromInventory(stock, mtgban.ScraperInfo{Name: "Market Trend", Shorthand: "MKMTrend"}),
		mtgban.NewSellerFromInventory(dear, mtgban.ScraperInfo{Name: "Dear Shop", Shorthand: "DEARSHOP"}),
		mtgban.NewSellerFromInventory(sealed, mtgban.ScraperInfo{Name: "Box Shop", Shorthand: "BOXSHOP", SealedMode: true}),
		mtgban.NewSellerFromInventory(cheapBox, mtgban.ScraperInfo{Name: "Cheap Box", Shorthand: "CHEAPBOX", SealedMode: true}),
		mtgban.NewSellerFromInventory(sim, mtgban.ScraperInfo{Name: "TCG Low Sim", Shorthand: "TCGLowSim", SealedMode: true, MetadataOnly: true}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(buylist, mtgban.ScraperInfo{Name: "Median Buyer", Shorthand: "MEDBUY"}),
		mtgban.NewVendorFromBuylist(sealedBuylist, mtgban.ScraperInfo{Name: "Box Buyer", Shorthand: "BOXBUY", SealedMode: true}),
	})

	// render signs a reader with sales and every store, with grants changed
	// by name and value
	render := func(path string, handler http.HandlerFunc, grants ...string) string {
		fields := url.Values{
			"UserEmail": {"reader@example.com"}, "UserTier": {"Test"},
			"ArbitEnabled": {"ALL"}, "AnyEnabled": {"true"}, "SearchSales": {"true"},
		}
		for i := 0; i+1 < len(grants); i += 2 {
			fields.Set(grants[i], grants[i+1])
		}
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: signedAs(t, fields, time.Now().Add(time.Hour))})
		rec := httptest.NewRecorder()
		handler(rec, r)
		return rec.Body.String()
	}
	const section = `data-store="MedianSales"`

	page := render("/arbit?source=MEDSHOP", testSite.Arbit)
	_, median, found := strings.Cut(page, section)
	if !found {
		t.Fatalf("no median sale section in the %d byte page", len(page))
	}
	for _, want := range []string{">Median Sales</a>", "~$ 40.00", "Approximate, within 5%", "300.00 %", "tcgplayer.com/product/", "Condition=Lightly"} {
		if !strings.Contains(median, want) {
			t.Errorf("the section lacks %q", want)
		}
	}
	if strings.Count(median, `data-arb-id="`+bolt+`"`) != 1 {
		t.Errorf("%d rows of the bolt, want the SP copy's alone", strings.Count(median, `data-arb-id="`+bolt+`"`))
	}
	if strings.Contains(median, "Ratio") {
		t.Error("the section has a buylist's ratio")
	}

	page = render("/arbit?source=BOXSHOP", testSite.Arbit)
	buylists, median, _ := strings.Cut(page, section)
	const warning = "arb-price-warn"
	if !strings.Contains(buylists, warning) {
		t.Error("the sealed buylist lost its simulation warning")
	}
	if strings.Contains(median, warning) {
		t.Error("the median sale has the simulation warning")
	}
	for _, want := range []string{"$ 200.00", "tcgplayer.com/product/"} {
		if !strings.Contains(median, want) {
			t.Errorf("the sealed section lacks %q", want)
		}
	}
	if strings.Contains(median, "Condition=") {
		t.Error("a sealed product's Sell link asks for a condition")
	}

	row := func(id string) string { return `data-arb-id="` + id + `"` }
	for _, tt := range []struct {
		desc, path string
		grants     []string
		floor      string
		shown      []string
		hidden     []string
	}{
		{"at 200%", "/global?source=MEDSHOP&legit=0", nil, "50", []string{bolt, memory}, []string{kiora}},
		{"at 50%", "/global?source=MEDSHOP&legit=0", []string{"AnySpread", "true"}, "25", []string{bolt, memory, kiora}, nil},
		{"a spread the reader set", "/global?source=MEDSHOP&legit=0&minspread=100", []string{"AnySpread", "true"}, "25", []string{bolt}, []string{memory, kiora}},
		{"a preview", "/global?source=MKMTrend&legit=0", []string{"AnyEnabled", "false"}, "50", []string{bolt, memory}, []string{kiora}},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			page := render(tt.path, testSite.Global, tt.grants...)
			others, median, found := strings.Cut(page, section)
			if !found {
				t.Fatalf("no median sale section in the %d byte page", len(page))
			}
			head, _, _ := strings.Cut(median, "<tbody>")
			for _, want := range []string{">Median Sales</a>", "Median of recent sales in the condition", "Spread from " + tt.floor + "%", `data-label="Median Sales"`} {
				if !strings.Contains(median, want) {
					t.Errorf("the section lacks %q", want)
				}
			}
			if strings.Contains(head, "TCG") {
				t.Errorf("the section's name, tip or header names TCG: %s", head)
			}
			for _, id := range tt.shown {
				if !strings.Contains(median, row(id)) {
					t.Errorf("no row of %s", id)
				}
			}
			for _, id := range tt.hidden {
				if strings.Contains(median, row(id)) {
					t.Errorf("a row of %s", id)
				}
			}
			// The same 60% from a store is held to the page's floor
			if !slices.Contains(tt.grants, "AnySpread") && strings.Contains(others, row(memory)) {
				t.Error("the store's section dropped its floor")
			}
		})
	}

	// On Global sealed it starts from 25%, a default the reader lowers, and
	// "only Stable" leaves it alone: a sale owes nothing to a simulation
	median = arbitSection(render("/global?source=BOXSHOP", testSite.Global), "MedianSales")
	for _, want := range []string{row(box), "~$ 200.00", "Spread from 25% by default", `data-label="Median Sales"`} {
		if !strings.Contains(median, want) {
			t.Errorf("Global sealed's section lacks %q", want)
		}
	}
	head, _, _ := strings.Cut(median, "<tbody>")
	if strings.Contains(head, "TCG") {
		t.Errorf("Global sealed's section names TCG: %s", head)
	}
	if strings.Contains(median, row(bundle)) || strings.Contains(median, warning) {
		t.Error("Global sealed's section lists a row under 25% or warns of the simulation")
	}
	if !strings.Contains(arbitSection(render("/global?source=BOXSHOP&minspread=10", testSite.Global), "MedianSales"), row(bundle)) {
		t.Error("a spread the reader set under the default hid the bundle")
	}

	none := map[string]string{
		"without SearchSales":        render("/arbit?source=MEDSHOP", testSite.Arbit, "SearchSales", "false"),
		"reverse":                    render("/reverse?source=MEDBUY", testSite.Reverse),
		"global without SearchSales": render("/global?source=MEDSHOP&legit=0", testSite.Global, "SearchSales", "false"),
	}
	for name, page := range none {
		if !strings.Contains(page, `class="arb-section"`) {
			t.Errorf("%s: no section at all in the %d byte page", name, len(page))
		}
		if strings.Contains(page, section) {
			t.Errorf("%s: the median sale shows", name)
		}
	}
}

// Arbitrage reads its grant only off a signature this host wrote: the ACL can
// open the page to everyone, and then nothing checks the cookie before it.
func TestArbitReadsGrantsOnlyOffAVerifiedSignature(t *testing.T) {
	// DevMode so render reads templates from disk; SigCheck so a grant counts
	// only when it verifies.
	signingEnabled(t, true)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Arbitrage"] == nil {
		LogPages["Arbitrage"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Arbitrage") })
	}
	seedReverseScrapers(t, "card-a")

	fields := url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}, "ArbitEnabled": {"ALL"}}
	signed := signedAs(t, fields, time.Now().Add(time.Hour))
	fields.Set("Signature", "forged")
	forged := base64.StdEncoding.EncodeToString([]byte(fields.Encode()))

	page := func(sig string) string {
		req := httptest.NewRequest(http.MethodGet, "/arbit", nil)
		req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
		rec := httptest.NewRecorder()
		testSite.Arbit(rec, req)
		return rec.Body.String()
	}
	const seller = `<span class="store-name">Reverse Shop</span>`
	if !strings.Contains(page(signed), seller) {
		t.Fatal("a signed ArbitEnabled=ALL does not list the seller")
	}
	if strings.Contains(page(forged), seller) {
		t.Error("a forged ArbitEnabled=ALL listed the seller")
	}
	// The page alone grants no sources: those come from ArbitEnabled only.
	pageOnly := signedAs(t, url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}, "Arbit": {"true"}}, time.Now().Add(time.Hour))
	if strings.Contains(page(pageOnly), seller) {
		t.Error("a signature with no ArbitEnabled listed the seller")
	}
}

// renderArbit runs the arbit page the way the server does, so a test
// exercises the real template rather than a parsed-but-unrendered one.
func renderArbit(t *testing.T, pageVars PageVars) string {
	// The cart buttons scraperCompare hands the page
	for i := range pageVars.Arb {
		pageVars.Arb[i].fillCarts(currentPrices(), &pageVars)
	}
	t.Helper()
	baseName, files := renderTemplateFiles("arbit.html", false)
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatalf("parsing arbit.html: %v", err)
	}
	var b bytes.Buffer
	if err := tmpl.ExecuteTemplate(&b, baseName, pageVars); err != nil {
		t.Fatalf("rendering arbit.html: %v", err)
	}
	return b.String()
}

// reversePageVars is one reverse-mode table whose second entry the page has
// been told not to trust, so the badge has one row to land on and one to
// leave alone.
func reversePageVars() PageVars {
	entry := func(id string, sell, buy float64) mtgban.ArbitEntry {
		return mtgban.ArbitEntry{
			CardID:         id,
			InventoryEntry: mtgban.InventoryEntry{Price: sell, Conditions: "NM", Quantity: 1},
			BuylistEntry:   mtgban.BuylistEntry{BuyPrice: buy},
			Difference:     buy - sell,
			Spread:         100 * (buy - sell) / sell,
		}
	}
	return PageVars{
		ScraperShort: "TCGDirectNet",
		ReverseMode:  true,
		UserNav:      &NavElem{Short: "beta"},
		Arb: []Arbitrage{
			{Name: "Store One", Key: "ONE", Arbit: []mtgban.ArbitEntry{
				entry("card-a", 10, 14),
				entry("card-b", 20, 23934.02),
			}, SussyList: map[string]float64{"card-b": 483.56}},
		},
		Metadata: map[string]GenericCard{
			"card-a": {Name: "Card A", Edition: "Edition A", SetCode: "AAA"},
			"card-b": {Name: "Card B", Edition: "Edition B", SetCode: "BBB"},
		},
	}
}

// TestReverseSussyBadge pins the warning to the column reverse actually shows.
// The buy price is the one TCG Direct (net) derives from a Direct listing, and
// it is the only price on a reverse row that a bad listing can inflate, so
// the badge sits beside it, not beside the reference price, which no reverse
// page fills in.
func TestReverseSussyBadge(t *testing.T) {
	page := renderArbit(t, reversePageVars())

	row := page[strings.Index(page, `data-arb-id="card-b"`):]
	row = row[:strings.Index(row, "</tr>")]
	if !strings.Contains(row, "$ 23934.02") {
		t.Fatal("the buy price is missing from the row")
	}
	if !strings.Contains(row, "This price: $ 23934.02\nTCG Market: $ 483.56") {
		t.Error("the suspect buy price carries no warning")
	}

	clean := page[strings.Index(page, `data-arb-id="card-a"`):]
	clean = clean[:strings.Index(clean, "</tr>")]
	if strings.Contains(clean, "Price looks off") {
		t.Error("a price the market backs up was flagged anyway")
	}
}

// seedReverseScrapers publishes one real seller, one index seller and one
// vendor, all holding the same card, so a reverse comparison has both kinds
// of buy side to choose between.
func seedReverseScrapers(t *testing.T, cardID string) {
	t.Helper()

	shopInv := mtgban.InventoryRecord{}
	shopInv.Add(cardID, &mtgban.InventoryEntry{Conditions: "NM", Price: 10, Quantity: 2, URL: "u"})

	// What an index reports for a card its market has no supply to average
	idxInv := mtgban.InventoryRecord{}
	idxInv.Add(cardID, &mtgban.InventoryEntry{Conditions: "NM", Price: 0.02, URL: "u"})

	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(shopInv, mtgban.ScraperInfo{
			Name: "Reverse Shop", Shorthand: "REVSHOP",
		}),
		mtgban.NewSellerFromInventory(idxInv, mtgban.ScraperInfo{
			Name: "Reverse Index", Shorthand: "REVIDX", MetadataOnly: true,
		}),
	}

	bl := mtgban.BuylistRecord{}
	bl.Add(cardID, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 40, Quantity: 2, URL: "u"})

	vendors := []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{
			Name: "Reverse Buyer", Shorthand: "REVBUY",
		}),
	}
	withPrices(t, sellers, vendors)
}

// renderReverse runs one reverse comparison the way the handler does.
func renderReverse(t *testing.T, query string) string {
	t.Helper()

	oldDev := DevMode
	DevMode = true
	t.Cleanup(func() { DevMode = oldDev })

	r := httptest.NewRequest("GET", "/reverse?"+query, nil)
	w := httptest.NewRecorder()
	pageVars := PageVars{ReverseMode: true, UserNav: &NavElem{Short: "beta"}}
	testSite.scraperCompare(w, r, currentPrices(), pageVars, nil, nil, scraperCompareOpts{AllResults: true})
	return w.Body.String()
}

// TestReverseDropsIndexSellers pins the buy side of a reverse row to something
// that can actually be bought. An index reports a fraction of a cent where its
// market has no supply, and dividing a real buy price by that put every such
// row above every real listing on the page.
func TestReverseDropsIndexSellers(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()
	seedReverseScrapers(t, uuids[0])

	page := renderReverse(t, "source=REVBUY")
	if !strings.Contains(page, "Reverse Shop") {
		t.Fatal("the real seller is missing from the default page")
	}
	if strings.Contains(page, "Reverse Index") {
		t.Error("an index price is still one side of a trade by default")
	}

	page = renderReverse(t, "source=REVBUY&tradable=0")
	if !strings.Contains(page, "Reverse Index") {
		t.Error("turning the option off does not bring the index back")
	}
}

// TestSuspectPriceFor pins which side of a row carries the price a bad TCG
// Direct listing inflates. The derived buy price is the same price on every
// page, so the side it arrives on names it: reverse reads it off the source,
// arbit off the vendor whose table it is. Reading only the source left every
// arbit page unwarned.
func TestSuspectPriceFor(t *testing.T) {
	res := mtgban.ArbitEntry{
		ReferenceEntry: mtgban.InventoryEntry{Price: 11},
		BuylistEntry:   mtgban.BuylistEntry{BuyPrice: 22},
	}
	for _, tt := range []struct {
		desc                    string
		global, reverse         bool
		sourceShort, scraperSho string
		want                    float64
	}{
		{"global reads the reference listing off the probe", true, false, "CK", "TCGDirect", 11},
		{"reverse reads the derived buy price off the source", false, true, "TCGDirectNet", "CK", 22},
		{"arbit reads it off the vendor whose table it is", false, false, "CK", "TCGDirectNet", 22},
		{"a seller of that name in arbit is not the vendor", false, false, "TCGDirectNet", "CK", 0},
		{"an ordinary pairing carries no suspect price", false, false, "CK", "SCG", 0},
		{"and neither does one in reverse", false, true, "CK", "SCG", 0},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			fn := suspectPriceFor(tt.global, tt.reverse, tt.sourceShort, tt.scraperSho)
			if tt.want == 0 {
				if fn != nil {
					t.Errorf("suspectPriceFor(%v, %v, %q, %q) = a price, want none",
						tt.global, tt.reverse, tt.sourceShort, tt.scraperSho)
				}
				return
			}
			if fn == nil {
				t.Fatalf("suspectPriceFor(%v, %v, %q, %q) = none, want %.0f",
					tt.global, tt.reverse, tt.sourceShort, tt.scraperSho, tt.want)
			}
			if got := fn(res); got != tt.want {
				t.Errorf("suspect price = %.0f, want %.0f", got, tt.want)
			}
		})
	}
}

// seedArbitScraper publishes one seller under the given shorthand, so a
// filter-option test can render the page as either a sealed or a singles
// source without depending on real scraper data being loaded.
func seedArbitScraper(t *testing.T, shorthand string, sealed bool) {
	t.Helper()

	inv := mtgban.InventoryRecord{}
	inv.Add("card-a", &mtgban.InventoryEntry{Conditions: "NM", Price: 10, Quantity: 1, URL: "u"})

	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
			Name: "Filter Test", Shorthand: shorthand, SealedMode: sealed,
		}),
	}
	withPrices(t, sellers, currentPrices().vendors)
}

// TestArbitFilterOptionsRouteBySealedMode pins which of legit/stable a
// global page offers: on a sealed source Stable, with Legit greyed in place
// so the bar keeps its shape; on a singles source Legit, and no Stable,
// which is sealed's alone.
func TestArbitFilterOptionsRouteBySealedMode(t *testing.T) {
	for _, tt := range []struct {
		sealed           bool
		offers, withhold string
	}{
		{true, "stable", "legit"},
	} {
		seedArbitScraper(t, "CHIPSRC", tt.sealed)
		mode := arbitMode{Global: true, Sealed: tt.sealed}
		page := renderArbit(t, PageVars{
			ScraperShort: "CHIPSRC",
			ArbitVars: ArbitVars{
				GlobalMode: true,
				ArbitBar:   newArbitBar(parseArbitState(nil, arbitOffer{}), mode, arbitOffer{}, backend(), currentPrices(), "CHIPSRC"),
			},
			UserNav: &NavElem{Short: "beta"},
		})
		box := func(key string) string {
			m := regexp.MustCompile(`<input type="checkbox" name="` + key + `"[^>]*>`).FindString(page)
			if m == "" {
				t.Fatalf("sealed=%v: a global page has no %s box", tt.sealed, key)
			}
			return m
		}
		if strings.Contains(box(tt.offers), "disabled") {
			t.Errorf("sealed=%v: %s is greyed where it applies", tt.sealed, tt.offers)
		}
		if !strings.Contains(box(tt.withhold), "disabled") {
			t.Errorf("sealed=%v: %s can be ticked where it does not apply", tt.sealed, tt.withhold)
		}
	}

	seedArbitScraper(t, "CHIPSRC", false)
	page := renderArbit(t, PageVars{
		ScraperShort: "CHIPSRC",
		ArbitVars: ArbitVars{
			GlobalMode: true,
			ArbitBar:   newArbitBar(parseArbitState(nil, arbitOffer{}), arbitMode{Global: true}, arbitOffer{}, backend(), currentPrices(), "CHIPSRC"),
		},
		UserNav: &NavElem{Short: "beta"},
	})
	if regexp.MustCompile(`<input type="checkbox" name="legit"[^>]*disabled`).MatchString(page) {
		t.Error("a singles global page greys Legit")
	}
	if strings.Contains(page, `name="stable"`) {
		t.Error("a singles global page shows Stable, which is sealed's alone")
	}
}

// TestArbitAppliesOnlyShownFilters pins a filter to the pages that show its
// chip. Typed into an arbit url, global's "only SYP" cut the page to the SYP
// list, and emptied it where no SYP buylist loads, and "only Legit" hid the
// TCG Direct warnings, with no chip there to turn either off.
func TestArbitAppliesOnlyShownFilters(t *testing.T) {
	skipWithoutDatastore(t)
	m10 := backend().GetUUIDsInSet("M10")
	if len(m10) == 0 {
		t.Skip("M10 not present in this datastore")
	}
	cardID := m10[0]
	withSigMode(t, true, false)
	shelf := func(price float64) mtgban.InventoryRecord {
		inv := mtgban.InventoryRecord{}
		inv.Add(cardID, &mtgban.InventoryEntry{Conditions: "NM", Price: price, Quantity: 1, URL: "u"})
		return inv
	}
	// The market backs the source's price, so "only Legit", which global
	// turns on by default, keeps the row
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(shelf(10), mtgban.ScraperInfo{Name: "Filter Shop", Shorthand: "FILTSHOP"}),
		mtgban.NewSellerFromInventory(shelf(40), mtgban.ScraperInfo{Name: "Filter Market", Shorthand: "TCGMarket"}),
	}
	// TCG Direct (net) pays over twice the market, which arbit warns about
	bl := mtgban.BuylistRecord{}
	bl.Add(cardID, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 100, URL: "u"})
	vendors := []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{Name: "Filter Buyer", Shorthand: "TCGDirectNet"}),
	}
	withPrices(t, sellers, vendors)

	// No SYP buylist is loaded, so wherever "only SYP" applies it drops the row
	row := `data-arb-id="` + cardID + `"`
	for _, tt := range []struct {
		global     bool
		query      string
		want, warn bool
	}{
		{false, "", true, true},
		{false, "&syp=1", true, true},
		{false, "&legit=1", true, true},
		{true, "", true, false},
		{true, "&syp=1", false, false},
	} {
		r := httptest.NewRequest("GET", "/?source=FILTSHOP"+tt.query, nil)
		w := httptest.NewRecorder()
		pageVars := PageVars{ArbitVars: ArbitVars{GlobalMode: tt.global}, UserNav: &NavElem{Short: "beta"}}
		testSite.scraperCompare(w, r, currentPrices(), pageVars, []string{"FILTSHOP"}, nil, scraperCompareOpts{AllResults: true})
		got := strings.Contains(w.Body.String(), row)
		if got != tt.want {
			t.Errorf("global=%v source=FILTSHOP%s lists the row: %v, want %v", tt.global, tt.query, got, tt.want)
		}
		warned := strings.Contains(w.Body.String(), "Price looks off")
		if warned != tt.warn {
			t.Errorf("global=%v source=FILTSHOP%s warns: %v, want %v", tt.global, tt.query, warned, tt.warn)
		}
	}
}

// seedVolatileSealed publishes a sealed store selling productID for less
// than an EV index and another store price it, the product's contents
// simulating unevenly.
func seedVolatileSealed(t *testing.T, productID string) {
	t.Helper()

	src := mtgban.InventoryRecord{}
	src.Add(productID, &mtgban.InventoryEntry{Conditions: "NM", Price: 50, Quantity: 1, URL: "u"})
	dear := mtgban.InventoryRecord{}
	dear.Add(productID, &mtgban.InventoryEntry{Conditions: "NM", Price: 100, Quantity: 1, URL: "u"})
	sim := mtgban.InventoryRecord{}
	sim.Add(productID, &mtgban.InventoryEntry{Conditions: "NM", Price: 1, URL: "u",
		ExtraValues: map[string]float64{"iqr": IQRThreshold + 1}})

	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(src, mtgban.ScraperInfo{Name: "Sealed Source", Shorthand: "SEALSRC", SealedMode: true}),
		mtgban.NewSellerFromInventory(dear, mtgban.ScraperInfo{Name: "Sealed Store", Shorthand: "SEALPRB", SealedMode: true}),
		mtgban.NewSellerFromInventory(dear, mtgban.ScraperInfo{Name: "Sealed EV", Shorthand: "SEALEV", SealedMode: true, MetadataOnly: true}),
		mtgban.NewSellerFromInventory(sim, mtgban.ScraperInfo{Name: "TCG Low Sim", Shorthand: "TCGLowSim", SealedMode: true, MetadataOnly: true}),
	}
	withPrices(t, sellers, currentPrices().vendors)
}

// renderGlobal runs one global comparison from the given source the way the
// handler does.
func renderGlobal(t *testing.T, source, query string) string {
	t.Helper()

	oldDev := DevMode
	DevMode = true
	t.Cleanup(func() { DevMode = oldDev })

	r := httptest.NewRequest("GET", "/global?source="+source+query, nil)
	w := httptest.NewRecorder()
	pageVars := PageVars{ArbitVars: ArbitVars{GlobalMode: true}, UserNav: &NavElem{Short: "beta"}}
	testSite.scraperCompare(w, r, currentPrices(), pageVars, []string{source}, nil, scraperCompareOpts{AllResults: true})
	return w.Body.String()
}

// arbitSection is the part of an arbitrage page from store's section to the
// next one.
func arbitSection(page, store string) string {
	_, section, _ := strings.Cut(page, `data-store="`+store+`"`)
	section, _, _ = strings.Cut(section, `class="arb-section"`)
	return section
}

// TestGlobalSealedDropsVolatile pins "only Stable" as on by default on a
// sealed EV section, turning it off as what brings the product back,
// flagged, and a store's section as listing it either way, unflagged.
func TestGlobalSealedDropsVolatile(t *testing.T) {
	sealed := backend().GetSealedUUIDs()
	if len(sealed) == 0 {
		t.Skip("matcher data not loaded")
	}
	seedVolatileSealed(t, sealed[0])
	row := `data-arb-id="` + sealed[0] + `"`

	for _, query := range []string{"", "&stable=0"} {
		store := arbitSection(renderGlobal(t, "SEALSRC", query), "SEALPRB")
		if !strings.Contains(store, row) {
			t.Errorf("%q: the store's section drops the product", query)
		}
		if strings.Contains(store, "IQR:") {
			t.Errorf("%q: the store's section flags the product", query)
		}
	}

	if strings.Contains(arbitSection(renderGlobal(t, "SEALSRC", ""), "SEALEV"), row) {
		t.Error("a volatile product is listed by default")
	}
	index := arbitSection(renderGlobal(t, "SEALSRC", "&stable=0"), "SEALEV")
	if !strings.Contains(index, row) {
		t.Fatal("turning the option off does not bring the product back")
	}
	if !strings.Contains(index, "IQR:") {
		t.Error("the volatile product carries no warning")
	}
}

// An EV index named as Global's source, by an old link, lands on the store
// picker, not an error, with a note only where the picker offers a sealed
// store: a preview reader is offered none, and keeps the tier message.
func TestGlobalIndexLinkLandsOnThePicker(t *testing.T) {
	sealed := backend().GetSealedUUIDs()
	if len(sealed) == 0 {
		t.Skip("matcher data not loaded")
	}
	seedVolatileSealed(t, sealed[0])
	withConfigCopy(t)
	Config().Stores.GlobalAllowList = []string{"SEALSRC", "SEALEV"}
	Config().Stores.GlobalProbeList = []string{"SEALPRB", "SEALEV"}
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Global"] == nil {
		LogPages["Global"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Global") })
	}

	const note = "Sealed EV is a section of the sealed stores&#39; pages"
	for _, tt := range []struct {
		name     string
		sigCheck bool
		want     []string
		lacks    []string
	}{
		// Dev without signature checks: a reader Global is open to in full
		{"full", false, []string{note, "source=SEALSRC"}, nil},
		// No signature: the preview, offered TCGMarket and MKMTrend alone
		{"preview", true, []string{"Increase your tier"}, []string{note, "source=SEALSRC"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			withSigMode(t, true, tt.sigCheck)
			rec := httptest.NewRecorder()
			testSite.Global(rec, httptest.NewRequest(http.MethodGet, "/global?source=SEALEV", nil))
			page := rec.Body.String()
			for _, want := range tt.want {
				if !strings.Contains(page, want) {
					t.Errorf("the landing lacks %q", want)
				}
			}
			for _, lack := range tt.lacks {
				if strings.Contains(page, lack) {
					t.Errorf("the landing shows %q", lack)
				}
			}
			if strings.Contains(page, "Errors have been made") || strings.Contains(page, "source=SEALEV") {
				t.Error("the EV index is refused or offered as a source")
			}
		})
	}
}

// The section carries its store for the row links, and the send buttons name theirs.
func TestArbitSectionsNameTheirStore(t *testing.T) {
	page := renderArbit(t, PageVars{
		ScraperShort: "TCGLow",
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CK", Arbit: []mtgban.ArbitEntry{{CardID: "card-a", Quantity: 1}}}},
	})
	for _, want := range []string{
		`class="arb-section" data-fold data-store="CK"`,
		`data-track="ui.arbit.send" data-track-value="sellcart" data-track-scope="CK"`,
		`data-track="ui.arbit.send" data-track-value="csv" data-track-scope="CK"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("no %s", want)
		}
	}
}

// Arbit: the comparison pool, the source menu, the landing and the pages.
func TestAuctionSellerLeftOutOfArbit(t *testing.T) {
	withSigMode(t, true, false)
	now := time.Now()
	store := func(name, shorthand string, price float64, info mtgban.ScraperInfo) mtgban.Seller {
		info.Name, info.Shorthand, info.InventoryTimestamp = name, shorthand, &now
		return mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			"FIXTUREA-1": {{Conditions: "NM", Price: price, Quantity: 1}},
		}, info)
	}
	s := fixtureSite(t, fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}}), []mtgban.Seller{
		store("Raw Shop", "ZZRAW", 500, mtgban.ScraperInfo{}),
		store("Other Raw", "ZZOTHER", 600, mtgban.ScraperInfo{}),
		// Only an auction, not GradedMode, so no rule for slabs can leave it out
		store(auctionName, auctionShorthand, 5, mtgban.ScraperInfo{AuctionMode: true}),
	}, nil)
	allow := []string{"ZZRAW", "ZZOTHER", auctionShorthand}
	render := func(path string, pageVars PageVars) string {
		rec := httptest.NewRecorder()
		pageVars.UserNav = &NavElem{Short: "beta"}
		s.scraperCompare(rec, httptest.NewRequest(http.MethodGet, path, nil), s.prices(), pageVars, allow, nil, scraperCompareOpts{AllResults: true, AnySpread: true})
		return rec.Body.String()
	}
	landing := render("/arbit", PageVars{})
	if !strings.Contains(landing, "Raw Shop") {
		t.Fatalf("the landing lists no store: %.300s", landing)
	}
	notAuction(t, "the arbit landing", landing)
	for _, source := range []string{"ZZRAW", auctionShorthand} {
		page := render("/global?source="+source+"&legit=0", PageVars{ArbitVars: ArbitVars{GlobalMode: true}})
		if source == "ZZRAW" {
			if !strings.Contains(page, "Other Raw") {
				t.Errorf("global from %s lists no comparison: %.300s", source, page)
			}
			notAuction(t, "global from "+source, page)
		} else if !strings.Contains(page, "Unknown "+auctionShorthand+" source") {
			t.Errorf("global from the auction house does not refuse it as a source: %.300s", page)
		}
	}
}
