package main

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/apisig"
	"github.com/mtgban/mtgban-website/banprice"
	"github.com/mtgban/mtgban-website/ratelimit"
	"github.com/mtgban/mtgban-website/timeseries"
)

// v2Backend holds one Cardmarket product sold in two finishes, with two
// uuids of its nonfoil, and a sealed product.
func v2Backend() *matcher.Backend {
	card := func(uuid, finish string) *matcher.CardObject {
		co := &matcher.CardObject{Card: matcher.Card{UUID: uuid, Identifiers: map[string]string{"mcmId": "600001"}}}
		co.Finish = finish
		return co
	}
	box := &matcher.CardObject{Card: matcher.Card{UUID: "box", Identifiers: map[string]string{"mcmId": "700"}}, Sealed: true}
	return &matcher.Backend{
		AllUUIDs:       []string{"lor-1", "lor-2", "lor-3"},
		AllSealedUUIDs: []string{"box"},
		UUIDs: map[string]*matcher.CardObject{
			"lor-1": card("lor-1", "nonfoil"),
			"lor-2": card("lor-2", "coldfoil"),
			"lor-3": card("lor-3", "nonfoil"),
			"box":   box,
		},
	}
}

// seedV2Scrapers publishes a store pricing by condition, an index, TCGplayer and its Direct
// (two Direct listings in one condition, its stock covering both), a store that
// counts its copies but keeps no quantities, a sealed store, a buyer by condition,
// a want-count index buyer and an index buyer. The listings scrape was capped
// on the coldfoil.
func seedV2Scrapers(t *testing.T, s *site) {
	t.Helper()
	setTestTCGDirect(t, map[string]*tcgListings{
		"lor-1": {Direct: [5]int32{7}, Copies: [5]int32{20, 5}},
		"lor-2": {Copies: [5]int32{3}, Capped: true},
	})

	ct := mtgban.InventoryRecord{}
	ct.Add("lor-1", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1, Quantity: 3, Available: 10, SellerName: "a"})
	ct.Add("lor-1", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1.5, Quantity: 2, SellerName: "b"})
	ct.Add("lor-1", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 0.8, Quantity: 1})
	ct.Add("lor-3", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 0.9, Quantity: 1})
	ct.Add("lor-3", &mtgban.InventoryEntry{Conditions: mtgban.MP, Price: 0.5, Quantity: 4})
	ct.Add("lor-2", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 38, Quantity: 1})

	trend := mtgban.InventoryRecord{}
	trend.Add("lor-1", &mtgban.InventoryEntry{Price: 1.1})
	trend.Add("lor-2", &mtgban.InventoryEntry{Price: 35})

	direct := mtgban.InventoryRecord{}
	direct.Add("lor-1", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 2})
	direct.Add("lor-1", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 2.5, SellerName: "other"})

	tcg := mtgban.InventoryRecord{}
	tcg.Add("lor-1", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1.3})
	tcg.Add("lor-1", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 1})
	tcg.Add("lor-2", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 40})

	mp := mtgban.InventoryRecord{}
	mp.Add("lor-1", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1.05, Available: 8})
	mp.Add("lor-3", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 0.95, Available: 4})
	mp.Add("lor-3", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 0.7})

	sealed := mtgban.InventoryRecord{}
	sealed.Add("box", &mtgban.InventoryEntry{Price: 99, Quantity: 5})

	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(ct, mtgban.ScraperInfo{Name: "Card Trader", Shorthand: "CT"}),
		mtgban.NewSellerFromInventory(trend, mtgban.ScraperInfo{Name: "Cardmarket Trend", Shorthand: "MKMTrend", MetadataOnly: true}),
		mtgban.NewSellerFromInventory(direct, mtgban.ScraperInfo{Name: "TCGplayer Direct", Shorthand: tcgDirectStore, NoQuantityInventory: true}),
		mtgban.NewSellerFromInventory(tcg, mtgban.ScraperInfo{Name: "TCGplayer", Shorthand: tcgListingsStore, NoQuantityInventory: true}),
		mtgban.NewSellerFromInventory(mp, mtgban.ScraperInfo{Name: "Mana Pool", Shorthand: "MP", NoQuantityInventory: true}),
		mtgban.NewSellerFromInventory(sealed, mtgban.ScraperInfo{Name: "Card Trader Sealed", Shorthand: "CTSealed", SealedMode: true}),
	}
	sitePrices(t, s, sellers, s.prices().vendors)

	ck := mtgban.BuylistRecord{}
	ck.Add("lor-1", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 0.5, Quantity: 4})
	ck.Add("lor-3", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 0.6, Quantity: 1})
	ck.Add("lor-1", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 0.4, Quantity: 2})

	syp := mtgban.BuylistRecord{}
	syp.Add("lor-1", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 0.7, Quantity: 12})

	idx := mtgban.BuylistRecord{}
	idx.Add("lor-1", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 0.3, Quantity: 2})

	vendors := []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(ck, mtgban.ScraperInfo{Name: "Card Kingdom", Shorthand: "CK", CreditMultiplier: 1.3}),
		mtgban.NewVendorFromBuylist(syp, mtgban.ScraperInfo{Name: "TCG SYP", Shorthand: "SYP", MetadataOnly: true, QuantityPriority: true}),
		mtgban.NewVendorFromBuylist(idx, mtgban.ScraperInfo{Name: "Index Buyer", Shorthand: "IDXV", MetadataOnly: true}),
	}
	sitePrices(t, s, s.prices().sellers, vendors)
}

func wireOf(t *testing.T, v any) string {
	t.Helper()
	wire, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(wire)
}

// TestPriceAPIv2Prices files every condition a store prices under the product's
// finish, merging the two nonfoil uuids condition by condition, and gives the same
// answer from a full dump and from a request for the cards.
func TestPriceAPIv2Prices(t *testing.T) {
	seedV2Scrapers(t, testSite)
	b := v2Backend()
	cards := []string{"lor-1", "lor-2", "lor-3"}
	stores := []string{"CT", "MKMTrend", "MP", tcgDirectStore, tcgListingsStore, "CTSealed", "CK", "SYP", "IDXV"}

	wantRetail := `{"600001":{` +
		`"coldfoil":{"CT":[{"condition":"SP","price":38,"qty":1}],"MKMTrend":[{"price":35}],"TCGPlayer":[{"condition":"NM","price":40}]},` +
		`"nonfoil":{` +
		`"CT":[{"condition":"NM","price":0.9,"qty":6,"available":10},{"condition":"SP","price":0.8,"qty":1},{"condition":"MP","price":0.5,"qty":4}],` +
		`"MKMTrend":[{"price":1.1}],` +
		`"MP":[{"condition":"NM","price":0.95,"available":12},{"condition":"SP","price":0.7}],` +
		`"TCGDirect":[{"condition":"NM","price":2,"available":7}],` +
		`"TCGPlayer":[{"condition":"NM","price":1.3,"available":20},{"condition":"SP","price":1,"available":5}]}}}`
	wantBuylist := `{"600001":{"nonfoil":{` +
		`"CK":[{"condition":"NM","price":0.6,"qty":5},{"condition":"SP","price":0.4,"qty":2}],` +
		`"IDXV":[{"price":0.3}],` +
		`"SYP":[{"price":0.7,"qty":12}]}}}`

	for _, tc := range []struct {
		name  string
		cards []string
	}{
		{"full dump", nil},
		{"filtered", cards},
	} {
		retail := sellerPricesV2(t, b, "mkm", stores, "", tc.cards, "", false)
		if got := wireOf(t, retail); got != wantRetail {
			t.Errorf("%s retail =\n%s\nwant\n%s", tc.name, got, wantRetail)
		}
		buylist := vendorPricesV2(t, b, "mkm", stores, "", tc.cards, "", false)
		if got := wireOf(t, buylist); got != wantBuylist {
			t.Errorf("%s buylist =\n%s\nwant\n%s", tc.name, got, wantBuylist)
		}
	}

	sealed := sellerPricesV2(t, b, "mkm", stores, "", nil, "", true)
	want := `{"700":{"sealed":{"CTSealed":[{"price":99,"qty":5}]}}}`
	if got := wireOf(t, sealed); got != want {
		t.Errorf("sealed =\n%s\nwant\n%s", got, want)
	}
}

// TestPriceAPIv2Route serves v2 at /api/v2/, with the version in the meta,
// and leaves v1 as it was.
func TestPriceAPIv2Route(t *testing.T) {
	withSigMode(t, true, false)
	prevOverrides := Config().ScraperConfig.NameOverride
	t.Cleanup(func() { Config().ScraperConfig.NameOverride = prevOverrides })
	Config().ScraperConfig.NameOverride = map[string]string{"Card Trader": "CardTrader"}

	s := newSite()
	s.ds.Store(&datastore{backend: v2Backend()})
	seedV2Scrapers(t, s)

	get := func(handler http.HandlerFunc, url string, into any) {
		t.Helper()
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodGet, url, nil))
		err := json.Unmarshal(rec.Body.Bytes(), into)
		if err != nil {
			t.Fatalf("%s: %v\n%s", url, err, rec.Body.String())
		}
	}

	var v2 PriceAPIOutputV2
	get(s.PriceAPIv2, "/api/v2/retail.json?id=mkm&vendor=CT", &v2)
	if v2.Meta.Version != APIVersionV2 || v2.Error != "" {
		t.Errorf("v2 meta %+v, error %q", v2.Meta, v2.Error)
	}
	entries := v2.Retail["600001"]["nonfoil"]["CT"]
	if len(entries) != 3 || entries[0] != (banprice.Entry{Condition: "NM", Price: 0.9, Qty: 6, Available: 10}) {
		t.Errorf("v2 CT nonfoil = %+v", entries)
	}

	var v1 PriceAPIOutput
	get(s.PriceAPI, "/api/mtgban/retail.json?id=mkm&vendor=CT", &v1)
	if v1.Meta.Version != APIVersion || v1.Retail["600001"]["CT"] == nil {
		t.Errorf("v1 = %+v", v1)
	}

	var stores banprice.Stores
	get(s.PriceAPIv2, "/api/v2/stores.json", &stores)
	sellers := map[string]banprice.Store{}
	for _, store := range stores.Sellers {
		sellers[store.Shorthand] = store
	}
	vendors := map[string]banprice.Store{}
	for _, store := range stores.Vendors {
		vendors[store.Shorthand] = store
	}
	for _, tc := range []struct {
		name string
		got  banprice.Store
		want banprice.Store
	}{
		{"CT", sellers["CT"], banprice.Store{Shorthand: "CT", Name: "CardTrader", Quantities: true}},
		{"MKMTrend", sellers["MKMTrend"], banprice.Store{Shorthand: "MKMTrend", Name: "Cardmarket Trend", Index: true}},
		{"TCGDirect", sellers[tcgDirectStore], banprice.Store{Shorthand: tcgDirectStore, Name: "TCGplayer Direct"}},
		{"CTSealed", sellers["CTSealed"], banprice.Store{Shorthand: "CTSealed", Name: "Card Trader Sealed", Sealed: true, Quantities: true}},
		{"CK", vendors["CK"], banprice.Store{Shorthand: "CK", Name: "Card Kingdom", Quantities: true, CreditMultiplier: 1.3}},
		{"SYP", vendors["SYP"], banprice.Store{Shorthand: "SYP", Name: "TCG SYP", Index: true, Quantities: true}},
		{"IDXV", vendors["IDXV"], banprice.Store{Shorthand: "IDXV", Name: "Index Buyer", Index: true}},
	} {
		if tc.got != tc.want {
			t.Errorf("v2 stores.json %s = %+v, want %+v", tc.name, tc.got, tc.want)
		}
	}

	// An id system v2 does not know is refused, v1's spelling of MTGBAN ids
	// included, where v1 falls back to MTGBAN ids
	for _, id := range []string{"tcgplayer", "mtgban"} {
		var unknown PriceAPIOutputV2
		get(s.PriceAPIv2, "/api/v2/retail.json?id="+id, &unknown)
		if !strings.Contains(unknown.Error, `unknown id "`+id+`"`) || unknown.Retail != nil {
			t.Errorf("v2 id=%s: error %q, %d cards", id, unknown.Error, len(unknown.Retail))
		}
	}
	var ban, unset PriceAPIOutputV2
	get(s.PriceAPIv2, "/api/v2/retail.json?id=ban", &ban)
	get(s.PriceAPIv2, "/api/v2/retail.json", &unset)
	if ban.Error != "" || ban.Retail["lor-1"] == nil || wireOf(t, ban.Retail) != wireOf(t, unset.Retail) {
		t.Errorf("v2 id=ban: error %q, keys %v", ban.Error, slices.Collect(maps.Keys(ban.Retail)))
	}
	var fallback PriceAPIOutput
	get(s.PriceAPI, "/api/mtgban/retail.json?id=tcgplayer", &fallback)
	if fallback.Error != "" || len(fallback.Retail) == 0 {
		t.Errorf("v1 id=tcgplayer: error %q, %d cards", fallback.Error, len(fallback.Retail))
	}

	// v2 keys prices by shorthand whatever tag asks for
	var named PriceAPIOutputV2
	get(s.PriceAPIv2, "/api/v2/retail.json?id=mkm&tag=names", &named)
	if named.Retail["600001"]["nonfoil"]["CT"] == nil {
		t.Errorf("tag=names keys %v, want CT among them", named.Retail["600001"]["nonfoil"])
	}

	stores = banprice.Stores{}
	get(s.PriceAPIv2, "/api/v2/stores.json?filter=sealed", &stores)
	if len(stores.Sellers) != 1 || stores.Sellers[0].Shorthand != "CTSealed" || len(stores.Vendors) != 0 {
		t.Errorf("v2 stores.json?filter=sealed = %+v", stores)
	}
}

// TestPriceAPIv2Finishes lists the finishes v2 keys the game's prices by,
// commonest first, as JSON and CSV.
func TestPriceAPIv2Finishes(t *testing.T) {
	withSigMode(t, true, false)
	s := newSite()
	s.ds.Store(s.newDatastore(v2Backend(), time.Now()))

	get := func(url string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		s.PriceAPIv2(rec, httptest.NewRequest(http.MethodGet, url, nil))
		return rec.Body.String()
	}
	for _, tc := range []struct{ url, want string }{
		{"/api/v2/finishes.json", `[{"value":"nonfoil","label":"Non-foil","count":2},{"value":"coldfoil","label":"Cold Foil","count":1},{"value":"sealed","label":"Sealed","count":1}]` + "\n"},
		{"/api/v2/finishes.json?filter=singles", `[{"value":"nonfoil","label":"Non-foil","count":2},{"value":"coldfoil","label":"Cold Foil","count":1}]` + "\n"},
		{"/api/v2/finishes.json?filter=sealed", `[{"value":"sealed","label":"Sealed","count":1}]` + "\n"},
		{"/api/v2/finishes.csv", "Value,Label,Count\nnonfoil,Non-foil,2\ncoldfoil,Cold Foil,1\nsealed,Sealed,1\n"},
	} {
		got := get(tc.url)
		if got != tc.want {
			t.Errorf("%s =\n%s\nwant\n%s", tc.url, got, tc.want)
		}
	}

	// Before the first load there are no finishes, still an array
	empty := newSite()
	rec := httptest.NewRecorder()
	empty.PriceAPIv2(rec, httptest.NewRequest(http.MethodGet, "/api/v2/finishes.json", nil))
	if rec.Body.String() != "[]\n" {
		t.Errorf("finishes.json before a load = %q, want []", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	s.PriceAPI(rec, httptest.NewRequest(http.MethodGet, "/api/mtgban/finishes.json", nil))
	if strings.HasPrefix(rec.Body.String(), "[") {
		t.Errorf("v1 serves finishes.json: %s", rec.Body.String())
	}
}

// TestPriceAPIv2EveryEndpoint calls every v2 endpoint against the datastore:
// each answers as version 2, the prices ones with the seeded stores' prices.
func TestPriceAPIv2EveryEndpoint(t *testing.T) {
	regular, foil, sealed := parityCards(t)
	seedParityScrapers(t, regular, foil)
	withSigMode(t, true, false)

	co, err := backend().GetUUID(regular)
	if err != nil {
		t.Fatal(err)
	}
	sealedCo, err := backend().GetUUID(sealed)
	if err != nil {
		t.Fatal(err)
	}

	call := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		testSite.PriceAPIv2(rec, httptest.NewRequest(http.MethodGet, "/api/v2/"+path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d", path, rec.Code)
		}
		return rec
	}

	for _, tc := range []struct {
		path    string
		retail  bool
		buylist bool
	}{
		{"retail.json", true, false},
		{"buylist.json", false, true},
		{"all.json", true, true},
		{"retail/" + co.SetCode + ".json", true, false},
		{"buylist/" + co.SetCode + ".json", false, true},
		{"all/" + co.SetCode + ".json", true, true},
		{"singles/" + co.SetCode + ".json", true, true},
		{"retail/" + regular + ".json", true, false},
		{"buylist/" + regular + ".json", false, true},
		{"sealed/" + sealedCo.SetCode + ".json", false, false},
	} {
		var out PriceAPIOutputV2
		rec := call(tc.path)
		err := json.Unmarshal(rec.Body.Bytes(), &out)
		if err != nil || out.Error != "" || out.Meta.Version != APIVersionV2 {
			t.Errorf("%s: version %q error %q (%v)", tc.path, out.Meta.Version, out.Error, err)
			continue
		}
		if tc.retail && out.Retail[regular]["nonfoil"]["PARITYA"] == nil {
			t.Errorf("%s: no retail price for the seeded card", tc.path)
		}
		if tc.buylist && out.Buylist[regular]["nonfoil"]["PARITYV"] == nil {
			t.Errorf("%s: no buylist price for the seeded card", tc.path)
		}
	}

	csvBody := call("retail/" + co.SetCode + ".csv").Body.String()
	if strings.HasPrefix(csvBody, "{") || !strings.Contains(csvBody, ",") {
		t.Errorf("retail csv: %.200s", csvBody)
	}

	var sets []string
	err = json.Unmarshal(call("sets.json").Body.Bytes(), &sets)
	if err != nil || !slices.Contains(sets, co.SetCode) {
		t.Errorf("sets.json: %v, %d sets", err, len(sets))
	}
	var stores banprice.Stores
	err = json.Unmarshal(call("stores.json").Body.Bytes(), &stores)
	if err != nil || len(stores.Sellers) == 0 || len(stores.Vendors) == 0 {
		t.Errorf("stores.json: %v, %+v", err, stores)
	}
	var finishes []banprice.Finish
	err = json.Unmarshal(call("finishes.json").Body.Bytes(), &finishes)
	if err != nil || !slices.ContainsFunc(finishes, func(f banprice.Finish) bool { return f.Value == co.Finish }) {
		t.Errorf("finishes.json: %v, %+v", err, finishes)
	}
	for _, path := range []string{"sets.csv", "stores.csv", "finishes.csv"} {
		body := call(path).Body.String()
		if strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
			t.Errorf("%s is not CSV: %.200s", path, body)
		}
	}
}

// TestPriceAPIv2CardmarketIDs keys v2's id=mkm on the product the Cardmarket
// shelves price a card under, over the datastore's id, which answers only
// for a card the shelves do not price: Low first, then Trend, for singles,
// and Sealed for sealed product, on retail and buylist alike. v1 keeps the
// datastore's.
func TestPriceAPIv2CardmarketIDs(t *testing.T) {
	card := func(uuid, mcmID string, sealed bool) *matcher.CardObject {
		co := &matcher.CardObject{Card: matcher.Card{UUID: uuid, Identifiers: map[string]string{}}, Sealed: sealed}
		if mcmID != "" {
			co.Identifiers["mcmId"] = mcmID
		}
		co.Finish = "nonfoil"
		return co
	}
	b := &matcher.Backend{
		AllUUIDs: []string{"unlisted", "moved", "unpriced", "trend-only", "box"},
		UUIDs: map[string]*matcher.CardObject{
			"unlisted":   card("unlisted", "", false),
			"moved":      card("moved", "600001", false),
			"unpriced":   card("unpriced", "620000", false),
			"trend-only": card("trend-only", "", false),
			"box":        card("box", "", true),
		},
	}

	singles := []string{"unlisted", "moved", "unpriced", "trend-only"}

	low := mtgban.InventoryRecord{}
	low.Add("unlisted", &mtgban.InventoryEntry{Price: 1, OriginalID: "700001"})
	low.Add("moved", &mtgban.InventoryEntry{Price: 2, OriginalID: "610000"})
	trend := mtgban.InventoryRecord{}
	trend.Add("unlisted", &mtgban.InventoryEntry{Price: 1, OriginalID: "700001"})
	trend.Add("trend-only", &mtgban.InventoryEntry{Price: 3, OriginalID: "710000"})
	// A single the sealed shelf names is not keyed from it.
	sealedShelf := mtgban.InventoryRecord{}
	sealedShelf.Add("box", &mtgban.InventoryEntry{Price: 90, OriginalID: "500001"})
	sealedShelf.Add("unpriced", &mtgban.InventoryEntry{Price: 9, OriginalID: "999999"})
	ct, cts := mtgban.InventoryRecord{}, mtgban.InventoryRecord{}
	for _, uuid := range b.AllUUIDs {
		record := ct
		if b.UUIDs[uuid].Sealed {
			record = cts
		}
		record.Add(uuid, &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 5})
	}
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(trend, mtgban.ScraperInfo{Name: "Cardmarket Trend", Shorthand: "MKMTrend", MetadataOnly: true}),
		mtgban.NewSellerFromInventory(low, mtgban.ScraperInfo{Name: "Cardmarket Low", Shorthand: "MKMLow", MetadataOnly: true}),
		mtgban.NewSellerFromInventory(sealedShelf, mtgban.ScraperInfo{Name: "Cardmarket Sealed", Shorthand: "MKMSealed", SealedMode: true}),
		mtgban.NewSellerFromInventory(ct, mtgban.ScraperInfo{Name: "Card Trader", Shorthand: "CT"}),
		mtgban.NewSellerFromInventory(cts, mtgban.ScraperInfo{Name: "Card Trader Sealed", Shorthand: "CTSealed", SealedMode: true}),
	}
	withPrices(t, sellers, currentPrices().vendors)
	ck := mtgban.BuylistRecord{}
	for _, uuid := range singles {
		ck.Add(uuid, &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1})
	}
	vendors := []mtgban.Vendor{mtgban.NewVendorFromBuylist(ck, mtgban.ScraperInfo{Name: "Card Kingdom", Shorthand: "CK"})}
	withPrices(t, currentPrices().sellers, vendors)

	ids := func(prices map[string]map[string]map[string][]banprice.Entry) []string {
		var out []string
		for id := range prices {
			out = append(out, id)
		}
		slices.Sort(out)
		return out
	}
	want := []string{"610000", "620000", "700001", "710000"}
	for _, cards := range [][]string{nil, singles} {
		got := ids(sellerPricesV2(t, b, "mkm", []string{"CT"}, "", cards, "", false))
		if !slices.Equal(got, want) {
			t.Errorf("v2 ids for %v = %v, want %v", cards, got, want)
		}
		got = ids(vendorPricesV2(t, b, "mkm", []string{"CK"}, "", cards, "", false))
		if !slices.Equal(got, want) {
			t.Errorf("v2 buylist ids for %v = %v, want %v", cards, got, want)
		}
	}
	got := ids(sellerPricesV2(t, b, "mkm", []string{"CTSealed"}, "", nil, "", true))
	if !slices.Equal(got, []string{"500001"}) {
		t.Errorf("v2 sealed ids = %v, want the sealed shelf's", got)
	}

	var v1 []string
	for id := range getSellerPrices(b, currentPrices(), "mkm", "", []string{"CT"}, "", nil, "", false, false, false, "") {
		v1 = append(v1, id)
	}
	slices.Sort(v1)
	if !slices.Equal(v1, []string{"600001", "620000"}) {
		t.Errorf("v1 ids = %v, want the datastore's", v1)
	}
}

// PriceAPIOutputV2 is a v2 response as a client decodes it.
type PriceAPIOutputV2 struct {
	Error   string       `json:"error,omitempty"`
	Meta    PriceAPIMeta `json:"meta"`
	Retail  banprice.V2  `json:"retail,omitempty"`
	Buylist banprice.V2  `json:"buylist,omitempty"`
}

// collectV2 gathers a section's walk into one map.
func collectV2(t testing.TB, b *matcher.Backend, section *v2Section) banprice.V2 {
	t.Helper()
	out := banprice.V2{}
	err := section.walk(b, currentPrices(), func(id string, finishes map[string]map[string][]banprice.Entry) error {
		out[id] = map[string]map[string][]banprice.Entry{}
		for finish, stores := range finishes {
			out[id][finish] = maps.Clone(stores)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sellerPricesV2(t testing.TB, b *matcher.Backend, mode string, enabledStores []string, filterByEdition string, filterByHash []string, filterByFinish string, sealed bool) banprice.V2 {
	return collectV2(t, b, sellerSectionV2(b, currentPrices(), mode, "", enabledStores, filterByEdition, filterByHash, filterByFinish, sealed))
}

func vendorPricesV2(t testing.TB, b *matcher.Backend, mode string, enabledStores []string, filterByEdition string, filterByHash []string, filterByFinish string, sealed bool) banprice.V2 {
	return collectV2(t, b, vendorSectionV2(b, currentPrices(), mode, "", enabledStores, filterByEdition, filterByHash, filterByFinish, sealed))
}

// TestWriteV2Response pins the streamed response to the bytes json.Encoder
// writes for the same prices, a section with no card left out included.
func TestWriteV2Response(t *testing.T) {
	card := func(uuid string) *matcher.CardObject {
		co := &matcher.CardObject{Card: matcher.Card{UUID: uuid}}
		co.Finish = "nonfoil"
		return co
	}
	b := &matcher.Backend{
		AllUUIDs: []string{"a&b", "c"},
		UUIDs:    map[string]*matcher.CardObject{"a&b": card("a&b"), "c": card("c")},
	}
	ck := mtgban.InventoryRecord{}
	ck.Add("a&b", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1.5, Quantity: 2})
	ck.Add("c", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 26.572020469894643, Quantity: 1})
	trend := mtgban.InventoryRecord{}
	trend.Add("c", &mtgban.InventoryEntry{Price: 1e-7})
	section := func(records ...mtgban.InventoryRecord) *v2Section {
		s := &v2Section{keyOf: func(co *matcher.CardObject) string { return co.UUID }}
		for i, record := range records {
			s.stores = append(s.stores, newV2Store([]string{"CK", "MKMTrend"}[i], record, true, i == 0, false, nil))
		}
		return s
	}
	meta := PriceAPIMeta{
		Date:    time.Date(2026, 10, 6, 13, 16, 3, 607275860, time.FixedZone("", -4*3600)),
		Version: APIVersionV2,
		BaseURL: "https://mtgban.com/go/?a=1&b=<2>",
	}
	for i, sections := range [][2]*v2Section{
		{nil, nil},
		{section(ck, trend), nil},
		{section(), section(ck)},
		{section(ck, trend), section(ck)},
	} {
		want := PriceAPIOutputV2{Meta: meta}
		if sections[0] != nil {
			want.Retail = collectV2(t, b, sections[0])
		}
		if sections[1] != nil {
			want.Buylist = collectV2(t, b, sections[1])
		}
		var wantJSON, got bytes.Buffer
		err := json.NewEncoder(&wantJSON).Encode(&want)
		if err != nil {
			t.Fatal(err)
		}
		err = writeV2Response(&got, b, currentPrices(), meta, sections[0], sections[1])
		if err != nil {
			t.Fatal(err)
		}
		if got.String() != wantJSON.String() {
			t.Errorf("case %d:\n got %s\nwant %s", i, got.String(), wantJSON.String())
		}
	}
}

// TestPriceAPIDemoRefusesFullDumps pins that a request with no signature
// gets no full dump, whatever the path adds to the endpoint's name, and
// still gets the sealed dump and a single card.
func TestPriceAPIDemoRefusesFullDumps(t *testing.T) {
	withSigMode(t, false, true)
	prevDemo := Config().Stores.APIDemoStores
	t.Cleanup(func() { Config().Stores.APIDemoStores = prevDemo })
	Config().Stores.APIDemoStores = []string{"CT", "CK", "CTSealed"}

	s := newSite()
	s.ds.Store(&datastore{backend: v2Backend()})
	seedV2Scrapers(t, s)

	for path, served := range map[string]bool{
		"all": false, "retail": false, "buylist": false,
		"allx": false, "retailz": false, "buylist_": false,
		"sealed": true, "retail/lor-1": true,
	} {
		for _, tc := range []struct {
			url     string
			handler http.HandlerFunc
		}{
			{"/api/mtgban/" + path + ".json", s.PriceAPI},
			{"/api/v2/" + path + ".json", s.PriceAPIv2},
		} {
			rec := httptest.NewRecorder()
			tc.handler(rec, httptest.NewRequest(http.MethodGet, tc.url, nil))
			// v1 and v2 shape their prices differently: read only what is there
			var out struct {
				Error   string          `json:"error"`
				Retail  json.RawMessage `json:"retail"`
				Buylist json.RawMessage `json:"buylist"`
			}
			err := json.Unmarshal(rec.Body.Bytes(), &out)
			if err != nil {
				t.Fatalf("%s: %v\n%s", tc.url, err, rec.Body.String())
			}
			if served && (out.Error != "" || len(out.Retail) == 0) {
				t.Errorf("%s with no signature: error %q, no retail", tc.url, out.Error)
			}
			if !served && (out.Error == "" || len(out.Retail) > 0 || len(out.Buylist) > 0) {
				t.Errorf("%s with no signature: error %q, %d retail, %d buylist", tc.url, out.Error, len(out.Retail), len(out.Buylist))
			}
		}
	}
}

// finish= is a single's finish: a sealed request, v1 or v2, ignores it and
// lists every product, and a singles one asked for sealed finds none.
func TestPriceAPISealedIgnoresFinish(t *testing.T) {
	withSigMode(t, true, false)
	s := newSite()
	s.ds.Store(&datastore{backend: v2Backend()})
	seedV2Scrapers(t, s)

	retail := func(handler http.HandlerFunc, url string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodGet, url, nil))
		var out struct {
			Retail json.RawMessage `json:"retail"`
		}
		err := json.Unmarshal(rec.Body.Bytes(), &out)
		if err != nil {
			t.Fatalf("%s: %v\n%s", url, err, rec.Body.String())
		}
		return string(out.Retail)
	}
	for _, finish := range []string{"", "sealed", "foil", "nonfoil", "etched,coldfoil"} {
		if got := retail(s.PriceAPIv2, "/api/v2/sealed.json?vendor=CTSealed&finish="+finish); !strings.Contains(got, "CTSealed") {
			t.Errorf("v2 sealed, finish=%q: retail %s, want the box", finish, got)
		}
		if got := retail(s.PriceAPI, "/api/mtgban/sealed.json?vendor=CTSealed&finish="+finish); !strings.Contains(got, "CTSealed") {
			t.Errorf("v1 sealed, finish=%q: retail %s, want the box", finish, got)
		}
	}
	if got := retail(s.PriceAPIv2, "/api/v2/retail.json?vendor=CT&finish=sealed"); got != "" && got != "null" && got != "{}" {
		t.Errorf("v2 singles, finish=sealed: retail %s, want nothing", got)
	}
}

// vendor= matches a store's tag in any case, and answers under the store's
// own tag, on v1 and v2 alike. A tag named twice is still one store, so v1
// keeps the conditions it exports for a single store.
func TestPriceAPIVendorFilterIgnoresCase(t *testing.T) {
	withSigMode(t, true, false)
	s := newSite()
	s.ds.Store(&datastore{backend: v2Backend()})
	seedV2Scrapers(t, s)

	for _, tc := range []struct {
		url     string
		handler http.HandlerFunc
	}{
		{"/api/mtgban/retail.json?vendor=ct", s.PriceAPI},
		{"/api/v2/retail.json?vendor=ct", s.PriceAPIv2},
	} {
		rec := httptest.NewRecorder()
		tc.handler(rec, httptest.NewRequest(http.MethodGet, tc.url, nil))
		if !strings.Contains(rec.Body.String(), `"CT":`) {
			t.Errorf("%s = %s, want CT's prices under its own tag", tc.url, rec.Body.String())
		}
	}

	rec := httptest.NewRecorder()
	s.PriceAPI(rec, httptest.NewRequest(http.MethodGet, "/api/mtgban/retail.json?vendor=ct,CT", nil))
	if !strings.Contains(rec.Body.String(), `"conditions":`) {
		t.Errorf("vendor=ct,CT = %s, want the conditions a single store gets", rec.Body.String())
	}
}

// Printings that share an id, here one Cardmarket id, keep the best of their
// prices in v1 (the lowest offer, the highest buy) and that price's grade, on
// both paths and whatever order the records are read in.
func TestV1SharedIDKeepsTheBestPrice(t *testing.T) {
	withSigMode(t, true, false)
	seedV2Scrapers(t, testSite)
	b := v2Backend()

	for _, tc := range []struct {
		name string
		hash []string
	}{{"funnel path", []string{"lor-3", "lor-1", "lor-2"}}, {"full dump path", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			sell := getSellerPrices(b, currentPrices(), "mkm", "", []string{"CT"}, "", tc.hash, "", false, false, false, "")["600001"]["CT"]
			buy := getVendorPrices(b, currentPrices(), "mkm", "", []string{"CK"}, "", tc.hash, "", false, false, false, "")["600001"]["CK"]
			if sell == nil || buy == nil {
				t.Fatalf("store missing: retail %v, buylist %v", sell, buy)
			}
			if sell.Regular != 0.9 || sell.Cond != "NM" {
				t.Errorf("retail = %v %s, want lor-3's NM 0.9 over lor-1's 1 and lor-2's 38", sell.Regular, sell.Cond)
			}
			if buy.Regular != 0.6 || buy.Cond != "NM" {
				t.Errorf("buylist = %v %s, want lor-3's NM 0.6 over lor-1's 0.5", buy.Regular, buy.Cond)
			}
		})
	}
}

// A NaN or infinite price is no price: v1 and v2 leave it out rather than
// fail to encode the response around it.
func TestPriceAPISkipsNonFinitePrices(t *testing.T) {
	co := &matcher.CardObject{Card: matcher.Card{UUID: "lor-1", Identifiers: map[string]string{"mcmId": "600001"}}}
	co.Finish = "nonfoil"
	record := map[string][]mtgban.InventoryEntry{"lor-1": {
		{Conditions: "NM", Price: math.NaN(), Quantity: 1},
		{Conditions: "SP", Price: math.Inf(1), Quantity: 1},
		{Conditions: "MP", Price: 0.5, Quantity: 2},
	}}

	v2 := newV2Store("CT", record, true, true, false, nil).file(nil, "lor-1", co)
	if len(v2) != 1 || v2[0].Condition != "MP" {
		t.Errorf("v2 entries %+v, want MP's alone", v2)
	}

	b := &matcher.Backend{AllUUIDs: []string{"lor-1"}, UUIDs: map[string]*matcher.CardObject{"lor-1": co}}
	out := map[string]map[string]*BanPrice{}
	processEntry(b, currentPrices(), out, record["lor-1"], "mtgban", "", "lor-1", "CT", true, true, true)
	wire, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("v1 does not encode: %v", err)
	}
	if !strings.Contains(string(wire), `"regular":0.5`) {
		t.Errorf("v1 = %s, want MP's 0.5 as the price", wire)
	}
}

// TestPriceAPIIndexByCondition files an index's prices by condition on v1's
// both paths, and gives the base condition and v2's conditions to one only
// the API serves, on either side and under a foil's suffix.
func TestPriceAPIIndexByCondition(t *testing.T) {
	seedV2Scrapers(t, testSite)
	b := v2Backend()
	foil := &matcher.CardObject{Card: matcher.Card{UUID: "lor-4", Identifiers: map[string]string{"mcmId": "600004"}}, Foil: true}
	foil.Finish = "foil"
	b.AllUUIDs = append(slices.Clip(b.AllUUIDs), "lor-4")
	b.UUIDs["lor-4"] = foil

	trends := mtgban.InventoryRecord{}
	for _, cond := range []mtgban.Condition{mtgban.NM, mtgban.SP, mtgban.MP, mtgban.HP, mtgban.PO} {
		trends.Add("lor-1", &mtgban.InventoryEntry{Conditions: cond, Price: float64(10 - 2*slices.Index(mtgban.FullGradeTags, cond))})
	}
	trends.Add("lor-4", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 30})
	trends.Add("lor-4", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 25})
	buys := mtgban.BuylistRecord{}
	buys.Add("lor-1", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 5})
	buys.Add("lor-1", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 4})
	sellers := append(slices.Clip(testSite.prices().sellers), mtgban.NewSellerFromInventory(trends, mtgban.ScraperInfo{Name: "TCGplayer Trends", Shorthand: "TCGTrends", MetadataOnly: true}))
	vendors := append(slices.Clip(testSite.prices().vendors), mtgban.NewVendorFromBuylist(buys, mtgban.ScraperInfo{Name: "Condition Buyer", Shorthand: "BYCONDV", MetadataOnly: true}))
	sitePrices(t, testSite, sellers, vendors)
	withConfigCopy(t)

	stores := []string{"TCGTrends", "BYCONDV"}
	retailConds := `"conditions":{"NM":10,"SP":8,"MP":6,"HP":4,"PO":2}`
	foilConds := `"conditions":{"NM_foil":30,"SP_foil":25}`
	buylistConds := `"conditions":{"NM":5,"SP":4}`
	for _, tc := range []struct {
		apiOnly                          []string
		retail, buylist, v2Retail, v2Buy string
	}{
		{
			nil,
			`{"600001":{"TCGTrends":{"regular":10,` + retailConds + `}},"600004":{"TCGTrends":{"foil":30,` + foilConds + `}}}`,
			`{"600001":{"BYCONDV":{"regular":5,` + buylistConds + `}}}`,
			"", "",
		},
		{
			stores,
			`{"600001":{"TCGTrends":{"regular":10,"cond":"NM",` + retailConds + `}},"600004":{"TCGTrends":{"foil":30,"cond":"NM",` + foilConds + `}}}`,
			`{"600001":{"BYCONDV":{"regular":5,"cond":"NM",` + buylistConds + `}}}`,
			`{"600001":{"nonfoil":{"TCGTrends":[{"condition":"NM","price":10},{"condition":"SP","price":8},{"condition":"MP","price":6},{"condition":"HP","price":4},{"condition":"PO","price":2}]}},` +
				`"600004":{"foil":{"TCGTrends":[{"condition":"NM","price":30},{"condition":"SP","price":25}]}}}`,
			`{"600001":{"nonfoil":{"BYCONDV":[{"condition":"NM","price":5},{"condition":"SP","price":4}]}}}`,
		},
	} {
		Config().Stores.APIOnlyStores = tc.apiOnly
		for _, cards := range [][]string{nil, {"lor-1", "lor-4"}} {
			check := func(side, got, want string) {
				t.Helper()
				if got != want {
					t.Errorf("api only %v, cards %v: %s =\n%s\nwant\n%s", tc.apiOnly, cards, side, got, want)
				}
			}
			check("v1 retail", wireOf(t, getSellerPrices(b, currentPrices(), "mkm", "", stores, "", cards, "", false, true, false, "")), tc.retail)
			check("v1 buylist", wireOf(t, getVendorPrices(b, currentPrices(), "mkm", "", stores, "", cards, "", false, true, false, "")), tc.buylist)
			if tc.v2Retail == "" {
				continue
			}
			check("v2 retail", wireOf(t, sellerPricesV2(t, b, "mkm", stores, "", cards, "", false)), tc.v2Retail)
			check("v2 buylist", wireOf(t, vendorPricesV2(t, b, "mkm", stores, "", cards, "", false)), tc.v2Buy)
		}
	}
}

// all is an alias of singles, which v1 does not have, and both refuse a full
// dump without a signature.
func TestPriceAPIv2AllIsSingles(t *testing.T) {
	cardID := gradedAPIStores(t)
	withSigMode(t, true, false)
	mux := gradedAPIMux()
	prices := func(target string) string {
		body := getBody(mux, 1, target)
		_, after, found := strings.Cut(body, `"retail":`)
		if !found {
			t.Fatalf("%s answers no retail: %s", target, body)
		}
		return after
	}
	for _, under := range []string{".json", "/" + cardID + ".json"} {
		got, want := prices("/api/v2/singles"+under), prices("/api/v2/all"+under)
		if got != want || !strings.Contains(got, `"buylist":`) {
			t.Errorf("singles%s:\n got %s\nwant %s", under, got, want)
		}
	}

	for _, under := range []string{".json", "/" + cardID + ".json"} {
		body := getBody(mux, 1, "/api/mtgban/singles"+under)
		if !strings.Contains(body, "Not found") {
			t.Errorf("v1 answers singles%s: %s", under, body)
		}
	}

	signingEnabled(t, true)
	for _, name := range []string{"singles", "all"} {
		body := getBody(mux, 2, "/api/v2/"+name+".json")
		if !strings.Contains(body, "missing signature") {
			t.Errorf("%s: a full dump without a signature answers %s", name, body)
		}
	}
}

// languageCopyOf returns a nonfoil printing of set carrying an identifier
// that names a card of another set in space, and that card.
func languageCopyOf(t *testing.T, set, identifier string, space matcher.IDSpace) (*matcher.CardObject, *matcher.CardObject) {
	t.Helper()
	b := backend()
	for _, uuid := range b.GetUUIDsInSet(set) {
		co, err := b.GetUUID(uuid)
		if err != nil || co.Foil {
			continue
		}
		original := originalOf(b, space, co.Identifiers[identifier], co)
		if original != nil {
			return co, original
		}
	}
	t.Fatalf("no card of %s carries the %s of another set's card", set, identifier)
	return nil, nil
}

// TestAPIKeepsLanguageCopiesOffTheirOriginalsIDs checks that a price of a
// language copy answers under the id of the card it is a copy of only for a
// request in its language, which the original's price gives way to.
func TestAPIKeepsLanguageCopiesOffTheirOriginalsIDs(t *testing.T) {
	skipWithoutDatastore(t)
	for _, tc := range []struct {
		set, mode, identifier string
		space                 matcher.IDSpace
		lang                  string
	}{
		{"FWB", "mtgjson", "mtgjsonId", matcher.IDSpaceMTGJSON, ""},
		{"LEGITA", "mtgjson", "mtgjsonId", matcher.IDSpaceMTGJSON, ""},
		{"FBBFR", "scryfall", "scryfallId", matcher.IDSpaceScryfall, ""},
		{"4BBES", "scryfall", "scryfallId", matcher.IDSpaceScryfall, ""},
		{"4BBPT", "mtgjson", "mtgjsonId", matcher.IDSpaceMTGJSON, "Portuguese"},
		{"4BBPT", "mtgjson", "mtgjsonId", matcher.IDSpaceMTGJSON, ""},
	} {
		t.Run(tc.set+" "+tc.mode, func(t *testing.T) {
			co, original := languageCopyOf(t, tc.set, tc.identifier, tc.space)
			id := original.Identifiers[tc.identifier]

			inv := mtgban.InventoryRecord{}
			inv.Add(original.UUID, &mtgban.InventoryEntry{Conditions: "NM", Price: 700, Quantity: 1, URL: "u"})
			inv.Add(co.UUID, &mtgban.InventoryEntry{Conditions: "NM", Price: 300, Quantity: 1, URL: "u"})
			bl := mtgban.BuylistRecord{}
			bl.Add(original.UUID, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 200, Quantity: 1, URL: "u"})
			bl.Add(co.UUID, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 250, Quantity: 1, URL: "u"})
			withPrices(t, []mtgban.Seller{
				mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Name: "Copies", Shorthand: "COPIES"}),
			}, []mtgban.Vendor{
				mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{Name: "Copies", Shorthand: "COPIES"}),
			})
			b, p, stores := backend(), currentPrices(), []string{"COPIES"}

			if co.Language == "" {
				t.Fatalf("%s names no language", co)
			}
			// The original's prices, then the copy's for a request in its language
			for _, want := range []struct {
				lang           string
				retail, bought float64
			}{{"", 700, 200}, {"Ancient Greek", 700, 200}, {cmp.Or(tc.lang, co.Language), 300, 250}} {
				for _, hashes := range [][]string{nil, {original.UUID, co.UUID}} {
					retail := getSellerPrices(b, p, tc.mode, want.lang, stores, "", hashes, "", true, true, false, "")
					if len(retail) != 1 || retail[id]["COPIES"] == nil || retail[id]["COPIES"].Regular != want.retail {
						t.Errorf("%q: retail of %v = %v, want %s alone at %v", want.lang, hashes, retail, id, want.retail)
					}
					buylist := getVendorPrices(b, p, tc.mode, want.lang, stores, "", hashes, "", true, true, false, "")
					if len(buylist) != 1 || buylist[id]["COPIES"] == nil || buylist[id]["COPIES"].Regular != want.bought {
						t.Errorf("%q: buylist of %v = %v, want %s alone at %v", want.lang, hashes, buylist, id, want.bought)
					}
				}
				v2 := collectV2(t, b, sellerSectionV2(b, p, tc.mode, want.lang, stores, "", nil, "", false))
				entries := v2[id][v2Finish(co)]["COPIES"]
				if len(v2) != 1 || len(entries) != 1 || entries[0].Price != want.retail {
					t.Errorf("%q: v2 retail = %v, want %s alone at %v", want.lang, v2, id, want.retail)
				}
				// History keys its series by the same rule
				answers := original
				if want.retail == 300 {
					answers = co
				}
				for _, card := range []*matcher.CardObject{original, co} {
					got := getIDFromMode(b, p, tc.mode, want.lang, card)
					if (card == answers) != (got == id) || (card != answers && got != "") {
						t.Errorf("%q: %s answers %q", want.lang, card, got)
					}
				}
			}
			if got := getIDFromMode(b, p, "ban", "", co); got != co.UUID {
				t.Errorf("the copy's own id = %q, want %q", got, co.UUID)
			}
		})
	}
}

// TestAPIKeepsIDsSharedInOneSet checks that a finish filed as a card of its
// own answers the id it shares with a card of its set.
func TestAPIKeepsIDsSharedInOneSet(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()
	for _, uuid := range b.GetUUIDsInSet("SLD") {
		co, err := b.GetUUID(uuid)
		if err != nil || co.Foil || co.Etched {
			continue
		}
		id := co.Identifiers["mtgjsonId"]
		shared := b.ConvertID(matcher.IDSpaceMTGJSON, id)
		other, err := b.GetUUID(shared)
		if err != nil || shared == co.UUID || other.Number == co.Number {
			continue
		}
		if got := getIDFromMode(b, currentPrices(), "mtgjson", "", co); got != id {
			t.Errorf("%s answers %q, want the %q it shares with %s", co, got, id, other)
		}
		return
	}
	t.Skip("no card of SLD shares its id with another of the set")
}

// TestAPILanguage checks a request's language, named by code or by name.
func TestAPILanguage(t *testing.T) {
	for in, want := range map[string]string{"": "", "en": "", "English": "", "de": "German", "german": "German", "PT": "Portuguese", "Chinese Simplified": "Chinese Simplified"} {
		got, err := apiLanguage(in)
		if err != nil || got != want {
			t.Errorf("%q = %q, %v, want %q", in, got, err, want)
		}
	}
	if _, err := apiLanguage("Klingon"); err == nil {
		t.Error("Klingon was taken as a language")
	}
}

// TestLanguageCopySetsListEveryCopy checks that languageCopySet names every
// set holding a copy of another set's card, and the sets of those cards.
func TestLanguageCopySetsListEveryCopy(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()
	missing := map[string]bool{}
	for _, uuid := range b.GetUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil {
			continue
		}
		for space, field := range map[matcher.IDSpace]string{matcher.IDSpaceMTGJSON: "mtgjsonId", matcher.IDSpaceScryfall: "scryfallId"} {
			original := originalOf(b, space, co.Identifiers[field], co)
			if original == nil {
				continue
			}
			for _, set := range []string{co.SetCode, original.SetCode} {
				if !languageCopySet(set) {
					missing[set] = true
				}
			}
		}
	}
	if len(missing) > 0 {
		t.Errorf("languageCopySet lacks %v", slices.Sorted(maps.Keys(missing)))
	}
}

// TestSharedLanguage checks the language a request naming none reads its
// cards in: theirs when they share one other than English.
func TestSharedLanguage(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()
	both := slices.Concat(b.GetUUIDsInSet("FBB"), b.GetUUIDsInSet("FBBFR"))
	for _, tc := range []struct {
		name  string
		uuids []string
		want  string
	}{
		{"FBBFR", b.GetUUIDsInSet("FBBFR"), "French"},
		{"4BBPT", b.GetUUIDsInSet("4BBPT"), "Portuguese (Brazil)"},
		{"FBB", b.GetUUIDsInSet("FBB"), ""},
		{"FBB and FBBFR", both, ""},
		{"FBBFR and 4BBES", slices.Concat(b.GetUUIDsInSet("FBBFR"), b.GetUUIDsInSet("4BBES")), ""},
		{"none", nil, ""},
	} {
		if got := sharedLanguage(b, tc.uuids); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestAPIReadsALanguageCopySetInItsLanguage checks that a request naming no
// language finds a copy under the id it shares with its original where it
// asks for that copy's set alone, on search, the price API and history,
// and finds the original where it asks for both.
func TestAPIReadsALanguageCopySetInItsLanguage(t *testing.T) {
	skipWithoutDatastore(t)
	co, original := languageCopyOf(t, "FBBFR", "scryfallId", matcher.IDSpaceScryfall)
	id := original.Identifiers["scryfallId"]
	inv := mtgban.InventoryRecord{}
	inv.Add(original.UUID, &mtgban.InventoryEntry{Conditions: "NM", Price: 700, Quantity: 1, URL: "u"})
	inv.Add(co.UUID, &mtgban.InventoryEntry{Conditions: "NM", Price: 300, Quantity: 1, URL: "u"})
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Name: "Copies", Shorthand: "COPIES"}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "Copies", Shorthand: "COPIES"}),
	})
	signingEnabled(t, false)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")
	key := apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
		API:     "ALL_ACCESS",
		Fields:  url.Values{"APImode": {"all"}, "UserEmail": {"plan@example.com"}},
		Expires: time.Now().Add(time.Hour).Unix(),
	})
	requests := 0
	retail := func(handler http.HandlerFunc, target string) float64 {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, target+"&sig="+url.QueryEscape(key), nil)
		// The API limiter is shared and keyed on the address.
		requests++
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", 120+requests)
		rec := httptest.NewRecorder()
		enforceAPISigning(handler).ServeHTTP(rec, req)
		var out PriceAPIOutputV2
		err := json.Unmarshal(rec.Body.Bytes(), &out)
		if err != nil {
			t.Fatalf("%s: %v\n%s", target, err, rec.Body.String())
		}
		entries := out.Retail[id][v2Finish(co)]["COPIES"]
		if len(out.Retail) != 1 || len(entries) != 1 {
			t.Errorf("%s: %v, want %s alone", target, out.Retail, id)
			return 0
		}
		return entries[0].Price
	}
	for _, tc := range []struct {
		handler http.HandlerFunc
		target  string
		want    float64
	}{
		{testSite.SearchAPI, "/api/v2/search/retail/" + url.PathEscape(co.Name+" s:FBBFR") + ".json?id=scryfall", 300},
		{testSite.SearchAPI, "/api/v2/search/retail/" + url.PathEscape(co.Name) + ".json?id=scryfall", 700},
		{testSite.PriceAPIv2, "/api/v2/retail/FBBFR.json?id=scryfall", 300},
		{testSite.PriceAPIv2, "/api/v2/retail/" + co.UUID + ".json?id=scryfall", 300},
		{testSite.PriceAPIv2, "/api/v2/retail/" + original.UUID + ".json?id=scryfall", 700},
	} {
		if got := retail(tc.handler, tc.target); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.target, got, tc.want)
		}
	}

	historyFixture(t, map[int64]map[string]timeseries.ProviderPrices{
		1: {"2026-10-06": {1: 7}},
		2: {"2026-10-06": {1: 3}},
	}, nil)
	historyBanID = func(card *matcher.CardObject) int64 {
		return map[string]int64{original.UUID: 1, co.UUID: 2}[card.UUID]
	}
	days := 365
	page := slices.Index(backend().GetUUIDsInSet("FBBFR"), co.UUID)/historyCardsAllowed(days) + 1
	for _, target := range []string{
		"/api/v2/history/" + co.UUID + ".json",
		fmt.Sprintf("/api/v2/history/FBBFR.json?page=%d", page),
	} {
		_, out := historyGet(t, testSite, target, "history", strconv.Itoa(days), nil)
		ck := out.Retail[id][v2Finish(co)]["CK"]
		if out.Error != "" || ck == nil || !slices.Equal(ck.Prices, []float64{3}) {
			t.Errorf("%s: %q %v, want %s at 3", target, out.Error, out.Retail, id)
		}
	}
}

// TestSimplePrice2CSVTCGSKU checks that an upload export carries the SKU of
// the condition each row was loaded with, and that the price API export (no
// upload data, so no condition either) keeps its original columns.
func TestSimplePrice2CSVTCGSKU(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()

	var id string
	for _, u := range uuids {
		if co, err := backend().GetUUID(u); err == nil && !co.Sealed {
			id = u
			break
		}
	}
	if id == "" {
		t.Skip("could not find a suitable card")
	}

	// One SKU per condition, so a wrong condition would pick the wrong one
	inventory := mtgban.InventoryRecord{}
	for cond, sku := range map[mtgban.Condition]string{mtgban.NM: "111", mtgban.SP: "222"} {
		inventory.Add(id, &mtgban.InventoryEntry{Conditions: cond, InstanceID: sku})
	}
	sellers := []mtgban.Seller{mtgban.NewSellerFromInventory(
		inventory, mtgban.ScraperInfo{Shorthand: "TCGPlayer"})}
	withPrices(t, sellers, currentPrices().vendors)

	pm := map[string]map[string]*BanPrice{
		id: {"TCGPlayer": &BanPrice{Regular: 1.0}},
	}

	header, row := runPrice2CSV(t, pm, []UploadEntry{
		{CardID: id, OriginalCondition: "SP"},
	})
	if header[0] != "UUID" || header[1] != "TCGplayer SKU" {
		t.Fatalf("SKU column is not next to the uuid: %v", header)
	}
	if row[1] != "222" {
		t.Errorf("got SKU %q for a SP row, want 222 (row %v)", row[1], row)
	}

	header, _ = runPrice2CSV(t, pm, nil)
	if slices.Contains(header, "TCGplayer SKU") {
		t.Errorf("price API export grew a SKU column: %v", header)
	}
}

// runPrice2CSV renders one export and returns its header and first data row.
func runPrice2CSV(t *testing.T, pm map[string]map[string]*BanPrice, uploaded []UploadEntry) (header, row []string) {
	t.Helper()

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := SimplePrice2CSV(backend(), currentPrices(), w, pm, uploaded, nil, false); err != nil {
		t.Fatalf("SimplePrice2CSV: %v", err)
	}
	w.Flush()

	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("got %d records (incl header), want 2: %v", len(records), records)
	}
	return records[0], records[1]
}

// Until the stores load a price request, and the stores list with it,
// answers 503 with a JSON error, so a client retries rather than caching a
// blank answer; the middleware itself lets the request through, so
// /api/load/ and the sets and finishes lists work before the first load.
func TestPriceAPIsRefuseUntilStoresLoad(t *testing.T) {
	prevLimiter := APIRateLimiter
	t.Cleanup(func() {
		APIRateLimiter = prevLimiter
	})
	APIRateLimiter = ratelimit.NewLimiter(1000, 1000)
	withSigMode(t, false, false)
	var noSellers []mtgban.Seller
	withPrices(t, noSellers, currentPrices().vendors)

	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		target  string
	}{
		{"v1 prices", testSite.PriceAPI, "/api/mtgban/retail/4ED.json"},
		{"v2 prices", testSite.PriceAPIv2, "/api/v2/retail/4ED.json"},
		{"v1 stores", testSite.PriceAPI, "/api/mtgban/stores.json"},
		{"v2 stores", testSite.PriceAPIv2, "/api/v2/stores.json"},
		{"search", testSite.SearchAPI, "/api/v2/search/retail/card.json"},
	} {
		req := httptest.NewRequest("GET", tc.target, nil)
		req.RemoteAddr = "192.0.2.92:1234"
		rec := httptest.NewRecorder()
		enforceAPISigning(tc.handler).ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"error":`) {
			t.Errorf("%s: %d %q, want 503 and a JSON error", tc.name, rec.Code, rec.Body.String())
		}
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/mtgban/sets.json", nil)
	req.RemoteAddr = "192.0.2.92:1234"
	enforceAPISigning(http.HandlerFunc(testSite.PriceAPI)).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("sets.json before the first load: %d %q, want 200", rec.Code, rec.Body.String())
	}
}
