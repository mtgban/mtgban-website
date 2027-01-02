package main

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/apisig"
	"github.com/mtgban/mtgban-website/banprice"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/dailycap"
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

	// An on/off option that reads as neither is refused on v1, and v2's JSON,
	// which carries quantities and conditions always, reads neither option
	for _, q := range []string{"qty=maybe", "conds=2"} {
		var v1 PriceAPIOutput
		var v2 PriceAPIOutputV2
		get(s.PriceAPI, "/api/mtgban/retail.json?"+q, &v1)
		get(s.PriceAPIv2, "/api/v2/retail.json?"+q, &v2)
		if !strings.Contains(v1.Error, "must be true or false") || v1.Retail != nil ||
			v2.Error != "" || len(v2.Retail) == 0 {
			t.Errorf("%s: v1 %q with %d cards, v2 %q with %d", q, v1.Error, len(v1.Retail), v2.Error, len(v2.Retail))
		}
	}
	var flagged PriceAPIOutput
	get(s.PriceAPI, "/api/mtgban/retail.json?qty=on&conds=yes", &flagged)
	if flagged.Error != "" || len(flagged.Retail) == 0 {
		t.Errorf("qty=on&conds=yes: error %q, %d cards", flagged.Error, len(flagged.Retail))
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

// TestPriceAPIv2IDSystemPaths names a card's id system in the path: the id is
// looked up in that system alone, so a number TCGplayer and Cardmarket give
// to two cards answers with the one asked for. v1 reads only the last element.
func TestPriceAPIv2IDSystemPaths(t *testing.T) {
	withSigMode(t, true, false)
	card := func(uuid string) *matcher.CardObject {
		co := &matcher.CardObject{Card: matcher.Card{UUID: uuid, SetCode: "SYS", Identifiers: map[string]string{}}}
		co.Finish = "nonfoil"
		return co
	}
	sealed := func(uuid, tcgID string) *matcher.CardObject {
		co := card(uuid)
		co.Sealed = true
		co.Identifiers["tcgplayerProductId"] = tcgID
		return co
	}
	// Cards in two finishes: one product for both, a product each, and one
	// whose foil no shelf prices
	finishes := map[string]*matcher.CardObject{}
	for _, uuid := range []string{"both", "each", "part"} {
		plain, foil := card(uuid), card(uuid+"_foil")
		foil.Finish = "foil"
		plain.FoilUUIDs = map[string]string{"nonfoil": plain.UUID, "foil": foil.UUID}
		foil.FoilUUIDs = plain.FoilUUIDs
		finishes[plain.UUID], finishes[foil.UUID] = plain, foil
	}
	finishes["both"].Identifiers["tcgplayerProductId"] = "490"
	finishes["both_foil"].Identifiers["tcgplayerProductId"] = "490"
	finishes["both"].Identifiers["mtgjsonId"] = "both"
	finishes["both_foil"].Identifiers["mtgjsonId"] = "both"
	finishes["both"].Identifiers["scryfallId"] = "scry-both"
	finishes["both_foil"].Identifiers["scryfallId"] = "scry-both"
	finishes["each"].Identifiers["scryfallId"] = "scry-each"
	finishes["each_foil"].Identifiers["scryfallId"] = "scry-star"
	finishes["each"].Identifiers["tcgplayerProductId"] = "500"
	finishes["each_foil"].Identifiers["tcgplayerProductId"] = "501"
	b := &matcher.Backend{
		AllUUIDs:       []string{"card-a", "card-b", "card-c", "both", "both_foil", "each", "each_foil", "part", "part_foil", "other", "short_n"},
		AllSealedUUIDs: []string{"box", "pack-a", "pack-b"},
		UUIDs: map[string]*matcher.CardObject{
			"card-a": card("card-a"), "card-b": card("card-b"), "card-c": card("card-c"), "short_n": card("short_n"),
			"box": sealed("box", "300"), "pack-a": sealed("pack-a", "400"), "pack-b": sealed("pack-b", "400"),
		},
		ExternalIdentifiers: map[matcher.IDSpace]map[string]string{
			matcher.IDSpaceTCGplayer:  {"100": "card-a", "200": "card-b", "490": "both", "500": "each", "501": "each_foil", "502": "each"},
			matcher.IDSpaceMTGJSON:    {"json-a": "card-a", "both": "both"},
			matcher.IDSpaceScryfall:   {"scry-a": "card-a", "scry-both": "both", "scry-each": "each", "scry-star": "each_foil"},
			matcher.IDSpaceCardmarket: {"900": "card-c"},
		},
	}
	maps.Copy(b.UUIDs, finishes)
	b.UUIDs["other"] = card("other")
	b.UUIDs["other"].SetCode = "OTH"
	s := newSite()
	s.ds.Store(&datastore{backend: b})

	low, sealedShelf := mtgban.InventoryRecord{}, mtgban.InventoryRecord{}
	low.Add("card-a", &mtgban.InventoryEntry{Price: 1, OriginalID: "200"})
	low.Add("card-b", &mtgban.InventoryEntry{Price: 1, OriginalID: "100"})
	low.Add("card-b", &mtgban.InventoryEntry{Price: 2, OriginalID: "777"})
	low.Add("part", &mtgban.InventoryEntry{Price: 2, OriginalID: "777"})
	for uuid, product := range map[string]string{
		"both": "600", "both_foil": "600", "each": "610", "each_foil": "611", "part": "620",
	} {
		low.Add(uuid, &mtgban.InventoryEntry{Price: 1, OriginalID: product})
	}
	sealedShelf.Add("box", &mtgban.InventoryEntry{Price: 90, OriginalID: "301"})
	ct, cts := mtgban.InventoryRecord{}, mtgban.InventoryRecord{}
	for _, uuid := range b.AllUUIDs {
		ct.Add(uuid, &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 5})
	}
	cts.Add("box", &mtgban.InventoryEntry{Price: 95})
	ck := mtgban.BuylistRecord{}
	ck.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 2})
	sitePrices(t, s, []mtgban.Seller{
		mtgban.NewSellerFromInventory(low, mtgban.ScraperInfo{Name: "Cardmarket Low", Shorthand: "MKMLow", MetadataOnly: true}),
		mtgban.NewSellerFromInventory(sealedShelf, mtgban.ScraperInfo{Name: "Cardmarket Sealed", Shorthand: "MKMSealed", SealedMode: true}),
		mtgban.NewSellerFromInventory(ct, mtgban.ScraperInfo{Name: "Card Trader", Shorthand: "CT"}),
		mtgban.NewSellerFromInventory(cts, mtgban.ScraperInfo{Name: "Card Trader Sealed", Shorthand: "CTSealed", SealedMode: true}),
	}, []mtgban.Vendor{mtgban.NewVendorFromBuylist(ck, mtgban.ScraperInfo{Name: "Card Kingdom", Shorthand: "CK"})})

	for _, tc := range []struct {
		path string
		want string // the uuids answered, "" for none
		err  string
	}{
		{"retail/200", "card-b", ""},
		{"retail/tcgp/200", "card-b", ""},
		{"retail/cm/200", "card-a", ""},
		{"retail/tcgp/100", "card-a", ""},
		{"retail/cm/100", "card-b", ""},
		{"buylist/cm/200", "card-a", ""},
		{"singles/cm/200", "card-a", ""},
		{"retail/ban/card-a", "card-a", ""},
		{"retail/mtgjson/json-a", "card-a", ""},
		{"retail/scryfall/scry-a", "card-a", ""},
		{"sealed/ban/box", "box", ""},
		{"sealed/mtgjson/box", "box", ""},
		{"sealed/tcgp/300", "box", ""},
		{"sealed/cm/301", "box", ""},
		// A product names the finishes it sells, and one with no product known
		{"retail/cm/600", "both,both_foil", ""},
		{"retail/cm/610", "each", ""},
		{"retail/cm/611", "each_foil", ""},
		{"retail/cm/620", "part,part_foil", ""},
		{"retail/tcgp/490", "both,both_foil", ""},
		{"retail/tcgp/500", "each", ""},
		{"retail/tcgp/501", "each_foil", ""},
		// An id the card no longer goes by
		{"retail/tcgp/502", "each,each_foil", ""},
		// A BAN id names its own finish
		{"retail/ban/each", "each", ""},
		{"retail/ban/each_foil", "each_foil", ""},
		// in any spelling of it
		{"retail/ban/short", "short_n", ""},
		{"retail/short", "short_n", ""},
		{"retail/ban/each_n", "each", ""},
		{"retail/each_n", "each", ""},
		// MTGJSON and Scryfall name every finish that carries their id
		{"retail/mtgjson/both", "both,both_foil", ""},
		{"retail/scryfall/scry-both", "both,both_foil", ""},
		{"retail/scryfall/scry-each", "each", ""},
		{"retail/scryfall/scry-star", "each_foil", ""},
		// With no system named, each id is read as its own system's, and one
		// that is also a BAN id as the other system's
		{"retail/490", "both,both_foil", ""},
		{"retail/501", "each_foil", ""},
		{"retail/502", "each,each_foil", ""},
		{"retail/scry-star", "each_foil", ""},
		{"retail/both", "both,both_foil", ""},
		{"retail/both_foil", "both_foil", ""},
		{"retail/each_foil", "each_foil", ""},
		// A list answers each of its ids once, and leaves out an unknown one
		{"retail/200,501", "card-b,each_foil", ""},
		{"retail/both_foil,each_foil,both_foil", "both_foil,each_foil", ""},
		{"retail/both,both_foil", "both,both_foil", ""},
		{"retail/cm/200,611,nope", "card-a,each_foil", ""},
		{"retail/card-a,other", "card-a,other", ""},
		{"retail/SYS,card-a", "card-a", ""},
		{"retail/nope,", "", "Not found"},
		// Priced on no shelf, the datastore's id answers
		{"retail/cm/900", "card-c", ""},
		// Two cards share the product
		{"retail/cm/777", "", "Not found"},
		{"sealed/tcgp/400", "", "Not found"},
		{"sealed/tcgp/", "", "Not found"},
		// An id of another system, and a set code, name no card
		{"retail/ban/200", "", "Not found"},
		{"retail/scryfall/json-a", "", "Not found"},
		{"retail/tcgp/SYS", "", "Not found"},
		{"retail/cm/", "", "Not found"},
		{"retail/mkm/200", "", `unknown id system "mkm", use one of ban, mtgjson, scryfall, tcgp, cm`},
	} {
		rec := httptest.NewRecorder()
		s.PriceAPIv2(rec, httptest.NewRequest(http.MethodGet, "/api/v2/"+tc.path+".json", nil))
		var out PriceAPIOutputV2
		err := json.Unmarshal(rec.Body.Bytes(), &out)
		if err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		cards := slices.Collect(maps.Keys(out.Retail))
		if strings.HasPrefix(tc.path, "buylist") {
			cards = slices.Collect(maps.Keys(out.Buylist))
		}
		slices.Sort(cards)
		if out.Error != tc.err || strings.Join(cards, ",") != tc.want {
			t.Errorf("%s: cards %v, error %q, want %q and %q", tc.path, cards, out.Error, tc.want, tc.err)
		}
	}

	rec := httptest.NewRecorder()
	s.PriceAPIv2(rec, httptest.NewRequest(http.MethodGet, "/api/v2/retail/cm/200.csv", nil))
	if !strings.Contains(rec.Body.String(), "card-a") || strings.Contains(rec.Body.String(), "card-b") {
		t.Errorf("retail/cm/200.csv: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.PriceAPI(rec, httptest.NewRequest(http.MethodGet, "/api/mtgban/retail/cm/200.json", nil))
	if !strings.Contains(rec.Body.String(), "card-b") {
		t.Errorf("v1 retail/cm/200.json: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.PriceAPI(rec, httptest.NewRequest(http.MethodGet, "/api/mtgban/retail/501.json?id=ban", nil))
	if !strings.Contains(rec.Body.String(), `"each"`) || !strings.Contains(rec.Body.String(), `"each_foil"`) {
		t.Errorf("v1 retail/501.json: %s", rec.Body.String())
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
			s.stores = append(s.stores, newV2Store(mtgban.ScraperInfo{Shorthand: []string{"CK", "MKMTrend"}[i]}, record, true, i == 0, false, nil))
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

// keylessSite is a site of one set, LOR, whose stores a request with no
// signature reads, with nothing counted against any address.
func keylessSite(t *testing.T) *site {
	t.Helper()
	withSigMode(t, false, true)
	withConfigCopy(t)
	Config().Stores.APIDemoStores = []string{"CT", "CK", "CTSealed"}
	prevCards, prevSets := keylessCards, keylessSets
	t.Cleanup(func() { keylessCards, keylessSets = prevCards, prevSets })
	keylessCards = dailycap.New(keylessCardsPerDay, 0)
	keylessSets = dailycap.New(keylessSetsPerDay, 0)

	b := v2Backend()
	b.Sets = map[string]*matcher.Set{"LOR": {Code: "LOR"}}
	for _, co := range b.UUIDs {
		co.SetCode = "LOR"
	}
	b.IndexSetUUIDs()
	b.SetSealedUUIDs = map[string][]string{"LOR": {"box"}}
	s := newSite()
	s.ds.Store(&datastore{backend: b})
	seedV2Scrapers(t, s)
	return s
}

// TestPriceAPIDemoRefusesFullDumps pins that a request with no signature
// gets no full dump, whatever the path adds to the endpoint's name, and
// nothing from all and singles, and still gets a set and a single card.
func TestPriceAPIDemoRefusesFullDumps(t *testing.T) {
	s := keylessSite(t)

	requests := 0
	for path, served := range map[string]bool{
		"all": false, "retail": false, "buylist": false,
		"allx": false, "retailz": false, "buylist_": false,
		"sealed": false, "singles": false, "graded": false,
		"all/LOR": false, "all/lor-1": false, "singles/LOR": false, "singles/lor-1": false,
		"retail/lor-1": true, "retail/LOR": true, "sealed/LOR": true,
	} {
		for _, tc := range []struct {
			url     string
			handler http.HandlerFunc
		}{
			{"/api/mtgban/" + path + ".json", s.PriceAPI},
			{"/api/v2/" + path + ".json", s.PriceAPIv2},
		} {
			requests++
			req := httptest.NewRequest(http.MethodGet, tc.url, nil)
			// The daily limit is per address
			req.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", requests)
			rec := httptest.NewRecorder()
			tc.handler(rec, req)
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

// With no signature an address gets its cards and its sets of the day,
// counted apart, over both versions and formats together. A request that is
// not priced costs none, and neither do another address's.
func TestPriceAPIKeylessDailyLimit(t *testing.T) {
	s := keylessSite(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/mtgban/", s.PriceAPI)
	mux.HandleFunc("/api/v2/", s.PriceAPIv2)
	get := func(address, path string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = address
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	const first, second = "198.51.100.1:1", "198.51.100.2:1"
	cards := []string{"/api/v2/retail/lor-1.json", "/api/mtgban/buylist/lor-1.json", "/api/v2/retail/lor-3.csv"}
	sets := []string{"/api/v2/retail/LOR.json", "/api/mtgban/buylist/lor.csv", "/api/v2/sealed/LOR.json"}

	for _, path := range []string{"/api/v2/retail/none.json", "/api/v2/retail.json", "/api/v2/stores.json", "/api/v2/sets.json"} {
		for range keylessCardsPerDay + 1 {
			code := get(first, path)
			if code == http.StatusTooManyRequests {
				t.Fatalf("%s ran into the daily limit", path)
			}
		}
	}
	for _, tc := range []struct {
		paths []string
		limit int
	}{{cards, keylessCardsPerDay}, {sets, keylessSetsPerDay}} {
		for i := range tc.limit {
			path := tc.paths[i%len(tc.paths)]
			code := get(first, path)
			if code != http.StatusOK {
				t.Fatalf("request %d of %d, %s: status %d, want 200", i+1, tc.limit, path, code)
			}
		}
		for _, path := range tc.paths {
			code := get(first, path)
			if code != http.StatusTooManyRequests {
				t.Errorf("%s past the limit: status %d, want 429", path, code)
			}
			code = get(second, path)
			if code != http.StatusOK {
				t.Errorf("%s from another address: status %d, want 200", path, code)
			}
		}
	}
	// A list spends one card for each of its ids, and none when refused
	const third = "198.51.100.3:1"
	for i, tc := range []struct {
		ids  string
		want int
	}{
		{"lor-1,lor-2,lor-3", http.StatusOK},
		{"lor-1,lor-2,lor-3", http.StatusTooManyRequests},
		{"lor-1,lor-2", http.StatusOK},
		{"lor-1", http.StatusTooManyRequests},
	} {
		code := get(third, "/api/v2/retail/"+tc.ids+".json")
		if code != tc.want {
			t.Errorf("request %d, %s: status %d, want %d", i+1, tc.ids, code, tc.want)
		}
	}
	code := get(first, "/api/v2/stores.json")
	if code != http.StatusOK {
		t.Errorf("the stores list past the limit: status %d, want 200", code)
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
	}{{"filtered path", []string{"lor-3", "lor-1", "lor-2"}}, {"full dump path", nil}} {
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

	v2 := newV2Store(mtgban.ScraperInfo{Shorthand: "CT"}, record, true, true, false, nil).file(nil, "lor-1", co, currency.Display{})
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
		if !strings.Contains(body, "an API key is required") {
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

// TestAPIFlag reads an on/off option: none is off, on/off, yes/no and
// ParseBool's spellings are read, and anything else is refused.
func TestAPIFlag(t *testing.T) {
	for _, tc := range []struct {
		query string
		on    bool
		err   bool
	}{
		{"", false, false},
		{"qty=", false, false},
		{"qty=true", true, false},
		{"qty=1", true, false},
		{"qty=T", true, false},
		{"qty=false", false, false},
		{"qty=0", false, false},
		{"qty=yes", true, false},
		{"qty=on", true, false},
		{"qty=YES", true, false},
		{"qty=no", false, false},
		{"qty=Off", false, false},
		{"qty=maybe", false, true},
	} {
		on, err := apiFlag(httptest.NewRequest(http.MethodGet, "/api/mtgban/retail.json?"+tc.query, nil), "qty")
		if on != tc.on || (err != nil) != tc.err {
			t.Errorf("%q = %v, %v; want %v, error %v", tc.query, on, err, tc.on, tc.err)
		}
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
// the condition each row was priced at and the condition it was loaded with,
// and that the price API export (no upload data, so no condition either)
// keeps its original columns.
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

	// A grade the settings ignore prices the row as NM and is still exported
	header, row = runPrice2CSV(t, pm, []UploadEntry{
		{CardID: id, IgnoredCondition: "SP"},
	})
	cond := row[slices.Index(header, "Loaded Condition")]
	if row[1] != "111" || cond != "SP" {
		t.Errorf("got SKU %q and condition %q for an ignored SP row, want 111 and SP (row %v)", row[1], cond, row)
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

// Characterization suite for the search vs price-API unification (see
// docs/price-pipelines.md). Both pipelines walk the same seller/vendor
// records; these tests seed identical synthetic data into both and assert
// where they must agree — and pin, explicitly, where they diverge today so
// the unification work has to flip those pins on purpose.

// parityCards returns a regular (nonfoil) single, a foil single, and a sealed
// product from the datastore, skipping when unavailable.
func parityCards(t *testing.T) (regular, foil, sealed string) {
	t.Helper()
	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()
	for _, u := range uuids {
		co, err := backend().GetUUID(u)
		if err != nil || co.Sealed || co.Etched {
			continue
		}
		if co.Foil && foil == "" {
			foil = u
		} else if !co.Foil && regular == "" {
			regular = u
		}
		if regular != "" && foil != "" {
			break
		}
	}
	sealedIDs := backend().GetSealedUUIDs()
	if len(sealedIDs) > 0 {
		sealed = sealedIDs[0]
	}
	if regular == "" || foil == "" || sealed == "" {
		t.Skip("could not find suitable printings")
	}
	return regular, foil, sealed
}

// seedParityScrapers publishes synthetic sellers and vendors covering the
// interesting store shapes: a plain retailer with several conditions, an
// index (MetadataOnly) source, and a vendor with a credit multiplier.
func seedParityScrapers(t *testing.T, regular, foil string) {
	t.Helper()

	inv := mtgban.InventoryRecord{}
	inv.Add(regular, &mtgban.InventoryEntry{Conditions: "NM", Price: 10, Quantity: 2, URL: "u"})
	inv.Add(regular, &mtgban.InventoryEntry{Conditions: "SP", Price: 8, Quantity: 1, URL: "u"})
	inv.Add(regular, &mtgban.InventoryEntry{Conditions: "PO", Price: 2, Quantity: 5, URL: "u"})
	inv.Add(foil, &mtgban.InventoryEntry{Conditions: "NM", Price: 30, Quantity: 1, URL: "u"})

	idxInv := mtgban.InventoryRecord{}
	idxInv.Add(regular, &mtgban.InventoryEntry{Conditions: "NM", Price: 11, URL: "u"})

	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
			Name: "Parity Store", Shorthand: "PARITYA",
		}),
		mtgban.NewSellerFromInventory(idxInv, mtgban.ScraperInfo{
			Name: "Parity Index", Shorthand: "PARITYIDX", MetadataOnly: true,
		}),
	}

	bl := mtgban.BuylistRecord{}
	bl.Add(regular, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 5, Quantity: 4, URL: "u"})
	bl.Add(regular, &mtgban.BuylistEntry{Conditions: "SP", BuyPrice: 4, Quantity: 2, URL: "u"})

	vendors := []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{
			Name: "Parity Buyer", Shorthand: "PARITYV", CreditMultiplier: 1.3,
		}),
	}
	withPrices(t, sellers, vendors)
}

// searchPrice returns the price of the first row for the given store and
// condition bucket, or -1 when the bucket has no row for it.
func searchPrice(found map[string]map[mtgban.Condition][]SearchEntry, cardID string, cond mtgban.Condition, shorthand string) float64 {
	for _, res := range found[cardID][cond] {
		if res.Shorthand == shorthand {
			return res.Price
		}
	}
	return -1
}

func TestPriceParityRetail(t *testing.T) {
	regular, foil, _ := parityCards(t)
	seedParityScrapers(t, regular, foil)

	cardIDs := []string{regular, foil}
	config := parseSearchOptionsNG(backend(), currentPrices(), regular, nil, nil, nil)
	found := searchSellers(currentPrices(), cardIDs, config)

	api := getSellerPrices(backend(), currentPrices(), "", "", []string{"PARITYA", "PARITYIDX"}, "", cardIDs, "", true, true, false, "")

	// Parity: the search row per condition and the API conditions map must
	// carry the same numbers.
	for _, tc := range []struct {
		cond mtgban.Condition
		want float64
	}{
		{mtgban.NM, 10}, {mtgban.SP, 8},
	} {
		if got := searchPrice(found, regular, tc.cond, "PARITYA"); got != tc.want {
			t.Errorf("search %s = %v, want %v", tc.cond, got, tc.want)
		}
		if got := api[regular]["PARITYA"].Conditions.Get(string(tc.cond)); got != tc.want {
			t.Errorf("api conditions[%s] = %v, want %v", tc.cond, got, tc.want)
		}
	}

	// Parity: base price is the best (first) entry on both sides.
	if got := api[regular]["PARITYA"].Regular; got != 10 {
		t.Errorf("api regular = %v, want 10", got)
	}
	if got := api[foil]["PARITYA"].Foil; got != 30 {
		t.Errorf("api foil = %v, want 30", got)
	}
	if got := searchPrice(found, foil, "NM", "PARITYA"); got != 30 {
		t.Errorf("search foil NM = %v, want 30", got)
	}

	// Parity: index sellers are reported by both (search reroutes the rows
	// into the INDEX bucket, the API drops the base condition tag).
	if got := searchPrice(found, regular, "INDEX", "PARITYIDX"); got != 11 {
		t.Errorf("search INDEX = %v, want 11", got)
	}
	if got := api[regular]["PARITYIDX"].Regular; got != 11 {
		t.Errorf("api index regular = %v, want 11", got)
	}
	if got := api[regular]["PARITYIDX"].Cond; got != "" {
		t.Errorf("api index cond = %q, want empty", got)
	}

	// Parity: the walk exports every condition on both sides; hiding PO rows
	// when NM and SP exist is a website display policy applied in CSS
	// (search.css .cond-PO rule).
	if got := searchPrice(found, regular, "PO", "PARITYA"); got != 2 {
		t.Errorf("search PO = %v, want 2", got)
	}
	if got := api[regular]["PARITYA"].Conditions.Get("PO"); got != 2 {
		t.Errorf("api conditions[PO] = %v, want 2", got)
	}

	// Pin: the API sums quantities across every condition, PO included.
	if got := api[regular]["PARITYA"].Qty; got != 8 {
		t.Errorf("api qty = %v, want 8", got)
	}
}

// Decklist/hashing searches repeat a uuid once per copy; the walks must
// still produce one row per store entry, not one per copy: the ids are
// deduped up front.
func TestWalkRepeatedIds(t *testing.T) {
	regular, foil, _ := parityCards(t)
	seedParityScrapers(t, regular, foil)

	cardIDs := []string{regular, regular, regular, regular}
	config := parseSearchOptionsNG(backend(), currentPrices(), regular, nil, nil, nil)

	found := searchSellers(currentPrices(), cardIDs, config)
	for _, cond := range []mtgban.Condition{mtgban.NM, mtgban.SP, mtgban.PO} {
		if got := len(found[regular][cond]); got != 1 {
			t.Errorf("sellers %s rows = %d, want 1", cond, got)
		}
	}

	foundBl := searchVendors(currentPrices(), cardIDs, config)
	for _, cond := range []mtgban.Condition{mtgban.NM, mtgban.SP} {
		if got := len(foundBl[regular][cond]); got != 1 {
			t.Errorf("vendors %s rows = %d, want 1", cond, got)
		}
	}
}

func TestPriceParityBuylist(t *testing.T) {
	regular, foil, _ := parityCards(t)
	seedParityScrapers(t, regular, foil)

	cardIDs := []string{regular}
	config := parseSearchOptionsNG(backend(), currentPrices(), regular, nil, nil, nil)
	found := searchVendors(currentPrices(), cardIDs, config)

	api := getVendorPrices(backend(), currentPrices(), "", "", []string{"PARITYV"}, "", cardIDs, "", true, true, false, "")

	// Parity: raw buylist prices must match; the credit multiplier is a
	// search-side display value layered on the same base number.
	if got := searchPrice(found, regular, "NM", "PARITYV"); got != 5 {
		t.Errorf("search NM = %v, want 5", got)
	}
	if got := api[regular]["PARITYV"].Conditions.Get("NM"); got != 5 {
		t.Errorf("api conditions[NM] = %v, want 5", got)
	}
	if got := api[regular]["PARITYV"].Regular; got != 5 {
		t.Errorf("api regular = %v, want 5", got)
	}

	for _, res := range found[regular]["NM"] {
		if res.Shorthand == "PARITYV" && res.Credit != 5*1.3 {
			t.Errorf("search credit = %v, want %v", res.Credit, 5*1.3)
		}
	}
}

// A vendor like SYP flags QuantityPriority because its rows are a count of
// copies wanted, not an offer; quantityUnit reads that flag into the
// PriceUnit the template keys its display off. searchSellers already
// copied the flag from Info() - searchVendors silently didn't, so every
// buylist result read as a price no matter what the vendor declared.
func TestSearchVendorsCarriesQuantityPriority(t *testing.T) {
	regular, _, _ := parityCards(t)

	bl := mtgban.BuylistRecord{}
	bl.Add(regular, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 5, Quantity: 12, URL: "u"})
	vendors := []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{
			Name: "Parity SYP", Shorthand: "PARITYSYP",
			MetadataOnly: true, QuantityPriority: true,
		}),
	}
	withPrices(t, currentPrices().sellers, vendors)

	config := parseSearchOptionsNG(backend(), currentPrices(), regular, nil, nil, nil)
	found := searchVendors(currentPrices(), []string{regular}, config)

	var got bool
	for _, res := range found[regular]["INDEX"] {
		if res.Shorthand == "PARITYSYP" {
			got = res.PriceUnit == PriceUnitCount
		}
	}
	if !got {
		t.Error("QuantityPriority did not carry through searchVendors as PriceUnitCount")
	}
}

// A metadata-only vendor's row is read as a want-count only when its own
// unit says so - PriceUnitCount - not whenever it merely isn't a dollar
// offer. A synthetic row like an average count of copies is a non-offer
// too, and carries no want at all to sum; banPricesFromRows must tell the
// two apart rather than treat every non-offer alike.
func TestBanPricesSumsQuantityByPriceUnitCountOnly(t *testing.T) {
	regular, foil, _ := parityCards(t)

	vendors := []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{
			Name: "Fake Index Vendor", Shorthand: "FAKEIDX", MetadataOnly: true,
		}),
	}
	withPrices(t, currentPrices().sellers, vendors)

	found := map[string]map[mtgban.Condition][]SearchEntry{
		regular: {"INDEX": {{Shorthand: "FAKEIDX", Price: 5, Quantity: 12, PriceUnit: PriceUnitCount}}},
		foil:    {"INDEX": {{Shorthand: "FAKEIDX", Price: 5, Quantity: 12, PriceUnit: PriceUnitExpectedCount}}},
	}
	out := banPricesFromRows(backend(), currentPrices(), []string{regular, foil}, found, "name", "", "shorthands", true, false, true)

	coRegular, err := backend().GetUUID(regular)
	if err != nil {
		t.Fatal(err)
	}
	idRegular := getIDFromMode(backend(), currentPrices(), "name", "", coRegular)
	if got := out[idRegular]["FAKEIDX"].Qty; got != 12 {
		t.Errorf("a want-count row summed to %v, want 12", got)
	}

	coFoil, err := backend().GetUUID(foil)
	if err != nil {
		t.Fatal(err)
	}
	idFoil := getIDFromMode(backend(), currentPrices(), "name", "", coFoil)
	if got := out[idFoil]["FAKEIDX"].QtyFoil; got != 0 {
		t.Errorf("an average-count row summed to %v, want 0 - it is not a want", got)
	}
}

// TestFinishPredicateParity checks that one finish predicate (the search's
// cardFilterFinish) applies everywhere: filtered API requests inherit it
// through filterUUIDs, full dumps through EntryRule.Finish. Sealed products
// count as nonfoil (kept by finish=nonfoil, dropped by foil/etched), and an
// unknown finish value drops everything.
func TestFinishPredicateParity(t *testing.T) {
	regular, foil, sealed := parityCards(t)
	seedParityScrapers(t, regular, foil)

	cardIDs := []string{regular, foil}
	stores := []string{"PARITYA", "PARITYIDX"}

	// Filtered path (hash filter): finish=foil keeps only the foil printing
	api := getSellerPrices(backend(), currentPrices(), "", "", stores, "", cardIDs, "foil", false, false, false, "")
	if _, found := api[regular]; found {
		t.Error("regular printing should be dropped by finish=foil")
	}
	if got := api[foil]["PARITYA"].Foil; got != 30 {
		t.Errorf("foil = %v, want 30", got)
	}

	// Full dump path: the same predicate through EntryRule.Finish
	api = getSellerPrices(backend(), currentPrices(), "", "", stores, "", nil, "foil", false, false, false, "")
	if _, found := api[regular]; found {
		t.Error("regular printing should be dropped by finish=foil in a full dump")
	}
	if got := api[foil]["PARITYA"].Foil; got != 30 {
		t.Errorf("full dump foil = %v, want 30", got)
	}

	// Sealed products count as nonfoil under the shared predicate (neither
	// Foil nor Etched is set) and are dropped by foil/etched filters - the
	// old checkFinish kept them under every finish value
	coSealed, err := backend().GetUUID(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if applyCardFilter(backend(), currentPrices(), "finish", []string{"nonfoil"}, coSealed) {
		t.Error("finish(sealed, nonfoil) drops; want kept")
	}
	for _, finish := range []string{"foil", "etched"} {
		if !applyCardFilter(backend(), currentPrices(), "finish", []string{finish}, coSealed) {
			t.Errorf("finish(sealed, %s) keeps; want dropped", finish)
		}
	}
}

// TestSearchDownloadFilters pins the search download path (SearchExport): it
// hands the fully parsed config to the walks and converts the rows, so
// query-level store and entry filters shape the output. The old path
// re-derived a store list from blocklists alone and silently dropped every
// non-card filter the query carried.
func TestSearchDownloadFilters(t *testing.T) {
	regular, foil, _ := parityCards(t)
	seedParityScrapers(t, regular, foil)

	cardIDs := []string{regular}

	// A positive seller filter (query "seller:paritya") excludes the index
	// seller from the download
	config := SearchConfig{StoreFilters: []FilterStoreElem{{
		Name: "seller", Values: []string{"paritya"}, OnlyForSeller: true,
	}}}
	api := banPricesFromRows(backend(), currentPrices(), cardIDs, searchSellers(currentPrices(), cardIDs, config), "", "", "", true, true, false)
	if _, found := api[regular]["PARITYIDX"]; found {
		t.Error("seller filter should exclude PARITYIDX from the output")
	}
	if got := api[regular]["PARITYA"].Regular; got != 10 {
		t.Errorf("regular = %v, want 10", got)
	}

	// A hideBLconds-style entry filter keeps only NM buylist rows, prices
	// and quantities alike
	config = SearchConfig{EntryFilters: []FilterEntryElem{{
		Name: "condition", Values: []string{"NM"}, OnlyForVendor: true,
	}}}
	bl := banPricesFromRows(backend(), currentPrices(), cardIDs, searchVendors(currentPrices(), cardIDs, config), "", "", "", true, true, true)
	if got := bl[regular]["PARITYV"].Conditions.Get("NM"); got != 5 {
		t.Errorf("conditions[NM] = %v, want 5", got)
	}
	if got := bl[regular]["PARITYV"].Conditions.Get("SP"); got != 0 {
		t.Errorf("conditions[SP] = %v, want dropped by the entry filter", got)
	}
	if got := bl[regular]["PARITYV"].Qty; got != 4 {
		t.Errorf("qty = %v, want 4 (SP copies filtered out)", got)
	}
}

// TestZeroPricedListings pins how both API paths treat zero-priced listings:
// they are ignored entirely. The base price is the first nonzero entry, and
// zero entries contribute neither conditions nor quantities. This is the
// search walk's semantic (shouldSkipPrice drops them), adopted by
// processEntry too - the old behavior dropped the whole store when a zero
// listing sorted first, while still counting its quantity when it didn't.
func TestZeroPricedListings(t *testing.T) {
	regular, _, _ := parityCards(t)

	inv := mtgban.InventoryRecord{}
	inv.Add(regular, &mtgban.InventoryEntry{Conditions: "NM", Price: 0, Quantity: 1, URL: "u1"})
	inv.Add(regular, &mtgban.InventoryEntry{Conditions: "NM", Price: 5, Quantity: 2, URL: "u2"})
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Name: "Zero Store", Shorthand: "ZEROA"}),
	}
	withPrices(t, sellers, currentPrices().vendors)

	check := func(t *testing.T, api map[string]map[string]*BanPrice) {
		t.Helper()
		price, found := api[regular]["ZEROA"]
		if !found {
			t.Fatal("store with a zero-priced best listing should not be dropped")
		}
		if price.Regular != 5 {
			t.Errorf("regular = %v, want 5 (first nonzero listing)", price.Regular)
		}
		if price.Qty != 2 {
			t.Errorf("qty = %v, want 2 (zero listing contributes none)", price.Qty)
		}
		if price.Cond != "NM" {
			t.Errorf("cond = %q, want NM", price.Cond)
		}
	}

	t.Run("filtered path", func(t *testing.T) {
		check(t, getSellerPrices(backend(), currentPrices(), "", "", []string{"ZEROA"}, "", []string{regular}, "", true, true, false, ""))
	})
	t.Run("full dump path", func(t *testing.T) {
		check(t, getSellerPrices(backend(), currentPrices(), "", "", []string{"ZEROA"}, "", nil, "", true, true, false, ""))
	})
}

// A grade with several listings keeps its best price (the lowest offer, the
// highest buy) and the sum of its copies, on both API paths and under every
// finish, as v2 does.
func TestGradesKeepTheBestPriceAndTheTotal(t *testing.T) {
	regular, foil, _ := parityCards(t)
	var etched string
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err == nil && co.Etched {
			etched = uuid
			break
		}
	}
	if etched == "" {
		t.Skip("no etched printing in this datastore")
	}
	cards := []struct{ id, suffix string }{{regular, ""}, {foil, "_foil"}, {etched, "_etched"}}

	inv := mtgban.InventoryRecord{}
	bl := mtgban.BuylistRecord{}
	var ids []string
	for _, card := range cards {
		ids = append(ids, card.id)
		inv.Add(card.id, &mtgban.InventoryEntry{Conditions: "NM", Price: 1, Quantity: 3, SellerName: "a"})
		inv.Add(card.id, &mtgban.InventoryEntry{Conditions: "NM", Price: 1.5, Quantity: 2, SellerName: "b"})
		inv.Add(card.id, &mtgban.InventoryEntry{Conditions: "SP", Price: 0.8, Quantity: 1, SellerName: "c"})
		bl.Add(card.id, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 0.5, Quantity: 4, VendorName: "a"})
		bl.Add(card.id, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 0.6, Quantity: 1, VendorName: "b"})
	}
	sellers := []mtgban.Seller{mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Name: "Grade Store", Shorthand: "GRADEA"})}
	vendors := []mtgban.Vendor{mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{Name: "Grade Buyer", Shorthand: "GRADEV"})}
	withPrices(t, sellers, vendors)

	for _, tc := range []struct {
		name string
		hash []string
	}{{"filtered path", ids}, {"full dump path", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			retail := getSellerPrices(backend(), currentPrices(), "", "", []string{"GRADEA"}, "", tc.hash, "", true, true, false, "")
			buylist := getVendorPrices(backend(), currentPrices(), "", "", []string{"GRADEV"}, "", tc.hash, "", true, true, false, "")
			for _, card := range cards {
				sell, buy := retail[card.id]["GRADEA"], buylist[card.id]["GRADEV"]
				if sell == nil || buy == nil {
					t.Fatalf("%s: store missing: retail %v, buylist %v", card.id, sell, buy)
				}
				nm, sp := "NM"+card.suffix, "SP"+card.suffix
				if got := sell.Conditions.Get(nm); got != 1 {
					t.Errorf("retail conditions[%s] = %v, want 1, the cheaper NM listing", nm, got)
				}
				if got := sell.Quantities.Get(nm); got != 5 {
					t.Errorf("retail quantities[%s] = %v, want 5, both NM listings", nm, got)
				}
				if got := sell.Conditions.Get(sp); got != 0.8 {
					t.Errorf("retail conditions[%s] = %v, want 0.8", sp, got)
				}
				if got := buy.Conditions.Get(nm); got != 0.6 {
					t.Errorf("buylist conditions[%s] = %v, want 0.6, the higher NM offer", nm, got)
				}
				if got := buy.Quantities.Get(nm); got != 5 {
					t.Errorf("buylist quantities[%s] = %v, want 5, both NM offers", nm, got)
				}
			}
		})
	}
}

// TestStoreEligible pins the precedence rule: an explicit allowlist is the
// entire store policy and bypasses blocklists; without one, blocklists
// exclude.
func TestStoreEligible(t *testing.T) {
	blocklist := []string{"BLOCKED"}

	if !storeEligible("STORE", nil, blocklist) {
		t.Error("unblocked store should be eligible")
	}
	if storeEligible("BLOCKED", nil, blocklist) {
		t.Error("blocklisted store should not be eligible")
	}
	if !storeEligible("BLOCKED", []string{"BLOCKED"}, blocklist) {
		t.Error("allowlist should override the blocklist")
	}
	if storeEligible("STORE", []string{"OTHER"}, nil) {
		t.Error("with an allowlist, membership is the whole policy")
	}
	if !storeEligible("ANY", nil, nil) {
		t.Error("no policy means everything is eligible")
	}
}

// TestApiEnabledStores pins how the API turns the sig store option into the
// store lists: ALL_ACCESS applies each side's search blocklist at runtime but
// keeps the API-only stores, DEV_ACCESS applies nothing, an explicit list
// bypasses them entirely, and BASE_ACCESS additionally drops sealed and
// non-main-region stores, except for metadata-only indexes.
func TestApiEnabledStores(t *testing.T) {
	regular, foil, _ := parityCards(t)
	seedParityScrapers(t, regular, foil)

	prevRetail := Config().Stores.SearchRetailBlockList
	prevBuylist := Config().Stores.SearchBuylistBlockList
	prevAPIOnly := Config().Stores.APIOnlyStores
	Config().Stores.SearchRetailBlockList = []string{"PARITYIDX"}
	Config().Stores.SearchBuylistBlockList = []string{"PARITYV"}
	Config().Stores.APIOnlyStores = []string{"PARITYA"}
	t.Cleanup(func() {
		Config().Stores.SearchRetailBlockList = prevRetail
		Config().Stores.SearchBuylistBlockList = prevBuylist
		Config().Stores.APIOnlyStores = prevAPIOnly
	})

	// Both sides at once; TestSearchAPIKeyScopeMeetsBlockListsAsPrices
	// pins which side serves a store.
	enabled := func(opt string) []string {
		sellers, vendors := apiEnabledStores(currentPrices(), opt)
		return apiStoreUnion(sellers, vendors)
	}

	got := enabled("ALL_ACCESS")
	if !slices.Contains(got, "PARITYA") {
		t.Errorf("ALL_ACCESS should keep the API-only PARITYA, got %v", got)
	}
	if slices.Contains(got, "PARITYIDX") || slices.Contains(got, "PARITYV") {
		t.Errorf("ALL_ACCESS should apply both blocklists, got %v", got)
	}

	got = enabled("DEV_ACCESS")
	for _, store := range []string{"PARITYA", "PARITYIDX", "PARITYV"} {
		if !slices.Contains(got, store) {
			t.Errorf("DEV_ACCESS should keep %s, got %v", store, got)
		}
	}

	explicitSellers, explicitVendors := apiEnabledStores(currentPrices(), "PARITYIDX,PARITYV")
	for _, got := range [][]string{explicitSellers, explicitVendors} {
		if !slices.Equal(got, []string{"PARITYIDX", "PARITYV"}) {
			t.Errorf("explicit list should bypass blocklists on both sides, got %v", got)
		}
	}

	// BASE_ACCESS starts from the same blocklisted set as ALL_ACCESS, then
	// additionally drops sealed and non-main-region stores.
	sealedSeller := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{
		Name: "Parity Sealed", Shorthand: "PARITYSEALED", SealedMode: true,
	})
	sellers := append(currentPrices().sellers, sealedSeller)
	withPrices(t, sellers, currentPrices().vendors)

	euVendor := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{
		Name: "Parity EU", Shorthand: "PARITYEU", CountryFlag: "EU",
	})
	vendors := append(currentPrices().vendors, euVendor)
	withPrices(t, currentPrices().sellers, vendors)

	euIndexSeller := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{
		Name: "Parity EU Index", Shorthand: "PARITYEUIDX", CountryFlag: "EU", MetadataOnly: true,
	})
	withIndexSeller := append(slices.Clone(currentPrices().sellers), euIndexSeller)
	withPrices(t, withIndexSeller, currentPrices().vendors)

	euIndexVendor := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{
		Name: "Parity EU Vendor Index", Shorthand: "PARITYEUVIDX", CountryFlag: "EU", MetadataOnly: true,
	})
	withIndexVendor := append(slices.Clone(currentPrices().vendors), euIndexVendor)
	withPrices(t, currentPrices().sellers, withIndexVendor)

	got = enabled("BASE_ACCESS")
	if !slices.Contains(got, "PARITYA") {
		t.Errorf("BASE_ACCESS should keep PARITYA, got %v", got)
	}
	if slices.Contains(got, "PARITYIDX") || slices.Contains(got, "PARITYV") {
		t.Errorf("BASE_ACCESS should apply both blocklists, got %v", got)
	}
	if slices.Contains(got, "PARITYSEALED") {
		t.Errorf("BASE_ACCESS should drop sealed sellers, got %v", got)
	}
	if slices.Contains(got, "PARITYEU") {
		t.Errorf("BASE_ACCESS should drop non-main-region vendors, got %v", got)
	}
	for _, store := range []string{"PARITYEUIDX", "PARITYEUVIDX"} {
		if !slices.Contains(got, store) {
			t.Errorf("BASE_ACCESS should keep metadata-only store %s, got %v", store, got)
		}
	}
	for _, opt := range []string{"ALL_ACCESS", "DEV_ACCESS"} {
		got = enabled(opt)
		if !slices.Contains(got, "PARITYSEALED") || !slices.Contains(got, "PARITYEU") {
			t.Errorf("%s should keep sealed and non-main-region stores, got %v", opt, got)
		}
	}
}

// stores.json narrows to the singles or the sealed stores the way sets.json
// narrows its sets, as the guide documents.
func TestStoresFilterNarrowsBothWays(t *testing.T) {
	withSigMode(t, true, false)
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Singles", Shorthand: "SINGLES1"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Sealed", Shorthand: "SEALED1", SealedMode: true}),
	}
	// A vendor too, or the handler answers 503 as not loaded; the list
	// names each shorthand once, so the singles store's buylist adds none
	vendors := []mtgban.Vendor{mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "Singles", Shorthand: "SINGLES1"})}
	withPrices(t, sellers, vendors)

	for filter, want := range map[string]string{"sealed": `["SEALED1"]`, "singles": `["SINGLES1"]`} {
		rec := httptest.NewRecorder()
		testSite.PriceAPI(rec, httptest.NewRequest(http.MethodGet, "/api/mtgban/stores.json?filter="+filter, nil))
		got := strings.TrimSpace(rec.Body.String())
		if got != want {
			t.Errorf("stores.json?filter=%s = %s, want %s", filter, got, want)
		}
	}

	// A key whose scope holds no sealed store gets an empty list, not null.
	singles := sellers[:1]
	withPrices(t, singles, vendors)
	rec := httptest.NewRecorder()
	testSite.PriceAPI(rec, httptest.NewRequest(http.MethodGet, "/api/mtgban/stores.json?filter=sealed", nil))
	got := strings.TrimSpace(rec.Body.String())
	if got != "[]" {
		t.Errorf("stores.json?filter=sealed with no sealed store = %s, want []", got)
	}
}

func TestBaseAccessStoreEligible(t *testing.T) {
	for _, tt := range []struct {
		name string
		info mtgban.ScraperInfo
		want bool
	}{
		{name: "main-region singles", info: mtgban.ScraperInfo{}, want: true},
		{name: "foreign singles", info: mtgban.ScraperInfo{CountryFlag: "EU"}, want: false},
		{name: "foreign metadata-only index", info: mtgban.ScraperInfo{CountryFlag: "EU", MetadataOnly: true}, want: true},
		{name: "sealed metadata-only index", info: mtgban.ScraperInfo{MetadataOnly: true, SealedMode: true}, want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := baseAccessStoreEligible(tt.info); got != tt.want {
				t.Errorf("baseAccessStoreEligible(%+v) = %v, want %v", tt.info, got, tt.want)
			}
		})
	}
}

// TestGetDefaultBlocklists pins the search-side counterpart: with no sig the
// config blocklists apply, a sig can replace them with its own list, and
// NONE disables them. The API-only stores stay blocked in every case.
func TestGetDefaultBlocklists(t *testing.T) {
	prevRetail := Config().Stores.SearchRetailBlockList
	prevBuylist := Config().Stores.SearchBuylistBlockList
	prevAPIOnly := Config().Stores.APIOnlyStores
	Config().Stores.SearchRetailBlockList = []string{"RBLOCK"}
	Config().Stores.SearchBuylistBlockList = []string{"BBLOCK"}
	Config().Stores.APIOnlyStores = []string{"APIONLY"}
	t.Cleanup(func() {
		Config().Stores.SearchRetailBlockList = prevRetail
		Config().Stores.SearchBuylistBlockList = prevBuylist
		Config().Stores.APIOnlyStores = prevAPIOnly
	})

	retail, buylist := getDefaultBlocklists("")
	if !slices.Equal(retail, []string{"RBLOCK", "APIONLY"}) || !slices.Equal(buylist, []string{"BBLOCK", "APIONLY"}) {
		t.Errorf("no sig should fall back to config: %v / %v", retail, buylist)
	}

	sig := base64.StdEncoding.EncodeToString([]byte("SearchDisabled=NONE&SearchBuylistDisabled=STOREX,STOREY"))
	retail, buylist = getDefaultBlocklists(sig)
	if !slices.Equal(retail, []string{"APIONLY"}) {
		t.Errorf("NONE should leave only the API-only stores, got %v", retail)
	}
	if !slices.Equal(buylist, []string{"STOREX", "STOREY", "APIONLY"}) {
		t.Errorf("sig list should replace the buylist blocklist, got %v", buylist)
	}
}

// TestBanPriceWireFormat guards the JSON shape of the conditions/quantities
// structs: identical keys to the former maps, zeros omitted, and an unset
// group omitted entirely.
func TestBanPriceWireFormat(t *testing.T) {
	price := &BanPrice{Regular: 10}
	price.Conditions = &BanConditions{}
	price.Conditions.Set("NM", 10)
	price.Conditions.Set("SP_foil", 7.5)
	price.Quantities = &BanQuantities{}
	price.Quantities.Set("NM", 3)

	out, err := json.Marshal(price)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"regular":10,"conditions":{"NM":10,"SP_foil":7.5},"quantities":{"NM":3}}`
	if string(out) != want {
		t.Errorf("wire format changed:\n got %s\nwant %s", out, want)
	}

	// No conditions written at all: the field disappears, like an empty map.
	bare, err := json.Marshal(&BanPrice{Foil: 2})
	if err != nil {
		t.Fatal(err)
	}
	if string(bare) != `{"foil":2}` {
		t.Errorf("bare wire format changed: %s", bare)
	}
}

// Benchmarks comparing the two price pipelines on the same logical query:
// "every card of one set" (see docs/price-pipelines.md). The search
// pipeline resolves the set to uuids first and then does map lookups per
// store; the API scans every store's whole inventory and filters by edition
// per entry. The ByHash variant runs the API walk with pre-resolved uuids —
// what the API could do after unification.
//
// Run with:
//
//	go test -run xxx -bench BenchmarkSetPrices -benchmem .

var (
	benchSeedOnce  sync.Once
	benchSetCode   string
	benchSetUUIDs  []string
	benchPoolUUIDs []string
	benchSellers   []mtgban.Seller
	benchVendors   []mtgban.Vendor
)

// buildBenchData picks a mid-sized real set and builds synthetic records at a
// realistic scale: every card of the chosen set plus a sample of the wider
// pool, so the edition filter has plenty of non-matching entries to reject.
func buildBenchData() {
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		if len(set.Cards) >= 200 && len(set.Cards) <= 400 {
			benchSetCode = code
			break
		}
	}
	if benchSetCode == "" {
		return
	}

	uuids := backend().GetUUIDs()
	// Sample the pool down to ~50k cards per store.
	step := len(uuids) / 50000
	if step < 1 {
		step = 1
	}

	var pool []string
	for i := 0; i < len(uuids); i += step {
		pool = append(pool, uuids[i])
	}
	benchPoolUUIDs = pool
	for _, u := range uuids {
		co, err := backend().GetUUID(u)
		if err == nil && co.SetCode == benchSetCode && !co.Sealed {
			benchSetUUIDs = append(benchSetUUIDs, u)
		}
	}

	for n := 0; n < 3; n++ {
		inv := mtgban.InventoryRecord{}
		for i, u := range pool {
			inv.Add(u, &mtgban.InventoryEntry{
				Conditions: "NM", Price: float64(1 + (i+n)%40), Quantity: 1 + i%4, URL: "u",
			})
		}
		for i, u := range benchSetUUIDs {
			inv.Add(u, &mtgban.InventoryEntry{
				Conditions: "SP", Price: float64(1 + (i+n)%30), Quantity: 1, URL: "u",
			})
		}
		benchSellers = append(benchSellers, mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
			Name: fmt.Sprintf("Bench Seller %d", n), Shorthand: fmt.Sprintf("BENCHS%d", n),
		}))
	}
	for n := 0; n < 2; n++ {
		bl := mtgban.BuylistRecord{}
		for i, u := range pool {
			bl.Add(u, &mtgban.BuylistEntry{
				Conditions: "NM", BuyPrice: float64(1 + (i+n)%25), Quantity: 1, URL: "u",
			})
		}
		benchVendors = append(benchVendors, mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{
			Name: fmt.Sprintf("Bench Vendor %d", n), Shorthand: fmt.Sprintf("BENCHV%d", n),
		}))
	}
}

func seedBenchScrapers(b *testing.B) (stores []string) {
	b.Helper()
	skipWithoutDatastore(b)
	benchSeedOnce.Do(buildBenchData)
	if benchSetCode == "" || len(benchSetUUIDs) == 0 {
		b.Skip("no suitable set found for benchmarking")
	}
	sellers := benchSellers
	vendors := benchVendors
	withPrices(b, sellers, vendors)

	for _, seller := range sellers {
		stores = append(stores, seller.Info().Shorthand)
	}
	for _, vendor := range vendors {
		stores = append(stores, vendor.Info().Shorthand)
	}
	return stores
}

// The full website path: query parsing, set resolution (a scan of the whole
// uuid pool), then per-uuid map lookups across the stores.
func BenchmarkSetPricesSearchQuery(b *testing.B) {
	seedBenchScrapers(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		config := parseSearchOptionsNG(backend(), currentPrices(), "s:"+benchSetCode, nil, nil, nil)
		uuids, err := searchAndFilter(currentDatastore(), currentPrices(), config)
		if err != nil {
			b.Fatal(err)
		}
		foundSellers := searchSellers(currentPrices(), uuids, config)
		foundVendors := searchVendors(currentPrices(), uuids, config)
		if len(foundSellers) == 0 || len(foundVendors) == 0 {
			b.Fatal("no results")
		}
	}
}

// The API path for an edition dump: scan every inventory entry of every
// store and filter by set code per card.
func BenchmarkSetPricesAPIEdition(b *testing.B) {
	stores := seedBenchScrapers(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		retail := getSellerPrices(backend(), currentPrices(), "", "", stores, benchSetCode, nil, "", true, true, false, "")
		buylist := getVendorPrices(backend(), currentPrices(), "", "", stores, benchSetCode, nil, "", true, true, false, "")
		if len(retail) == 0 || len(buylist) == 0 {
			b.Fatal("no results")
		}
	}
}

// The API walk driven by pre-resolved uuids — the shape the API could take
// after unification (resolve the edition once, then do map lookups).
func BenchmarkSetPricesAPIByHash(b *testing.B) {
	stores := seedBenchScrapers(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		retail := getSellerPrices(backend(), currentPrices(), "", "", stores, "", benchSetUUIDs, "", true, true, false, "")
		buylist := getVendorPrices(backend(), currentPrices(), "", "", stores, "", benchSetUUIDs, "", true, true, false, "")
		if len(retail) == 0 || len(buylist) == 0 {
			b.Fatal("no results")
		}
	}
}

// The search walk alone, driven by pre-resolved uuids — the fair counterpart
// of the API ByHash variant (no text->uuid resolution included).
func BenchmarkSetPricesSearchByHash(b *testing.B) {
	seedBenchScrapers(b)
	config := parseSearchOptionsNG(backend(), currentPrices(), benchSetUUIDs[0], nil, nil, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		foundSellers := searchSellers(currentPrices(), benchSetUUIDs, config)
		foundVendors := searchVendors(currentPrices(), benchSetUUIDs, config)
		if len(foundSellers) == 0 || len(foundVendors) == 0 {
			b.Fatal("no results")
		}
	}
}

// The search walk touching every inventory entry of every store — the fair
// counterpart of the API edition dump's full scan. Note it does not narrow
// to one set (the search pipeline has no in-walk card filter); it measures
// what the search machinery costs when nothing is pre-filtered.
func BenchmarkSetPricesSearchScan(b *testing.B) {
	seedBenchScrapers(b)
	config := parseSearchOptionsNG(backend(), currentPrices(), benchSetUUIDs[0], nil, nil, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		foundSellers := searchSellers(currentPrices(), benchPoolUUIDs, config)
		foundVendors := searchVendors(currentPrices(), benchPoolUUIDs, config)
		if len(foundSellers) == 0 || len(foundVendors) == 0 {
			b.Fatal("no results")
		}
	}
}

// The OpenAPI documents list the id systems the price API accepts, so a
// client generated from them can ask for every one.
func TestOpenAPIListsEveryIDMode(t *testing.T) {
	enum := regexp.MustCompile(`(?s)description: Id system for card keys\s+schema: \{ type: string, enum: \[([^\]]*)\]`)
	for _, path := range []string{"openapi/v1.yaml", "openapi/v2.yaml"} {
		doc, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		m := enum.FindSubmatch(doc)
		if m == nil {
			t.Fatalf("%s: no id enum", path)
		}
		listed := strings.Split(strings.ReplaceAll(string(m[1]), " ", ""), ",")
		slices.Sort(listed)
		want := slices.Clone(v2IDModes)
		if path == "openapi/v1.yaml" {
			// v1 spells MTGBAN ids mtgban
			i := slices.Index(want, "ban")
			if i < 0 {
				t.Fatalf("v2IDModes has no ban: %v", v2IDModes)
			}
			want[i] = "mtgban"
		}
		slices.Sort(want)
		if !slices.Equal(listed, want) {
			t.Errorf("%s lists %v, the API takes %v", path, listed, want)
		}
	}
}

// The OpenAPI document lists the id systems a path can name a card by.
func TestOpenAPIListsEveryIDSystem(t *testing.T) {
	doc, err := os.ReadFile("openapi/v2.yaml")
	if err != nil {
		t.Fatal(err)
	}
	enum := regexp.MustCompile(`(?s)name: system\s.*?enum: \[([^\]]*)\]`)
	m := enum.FindSubmatch(doc)
	if m == nil {
		t.Fatal("openapi/v2.yaml: no id system enum")
	}
	listed := strings.Split(strings.ReplaceAll(string(m[1]), " ", ""), ",")
	if !slices.Equal(listed, v2IDSystems) {
		t.Errorf("openapi/v2.yaml lists %v, the API takes %v", listed, v2IDSystems)
	}
}

// The OpenAPI document lists every report the newspaper declares, in its
// order, so a client generated from it can ask for each.
func TestOpenAPINamesEveryNewspaperReport(t *testing.T) {
	doc, err := os.ReadFile("openapi/v2.yaml")
	if err != nil {
		t.Fatal(err)
	}
	enum := regexp.MustCompile(`description: A newspaper report key[^\n]*\s+schema: \{ type: string, enum: \[([^\]]*)\]`)
	m := enum.FindSubmatch(doc)
	if m == nil {
		t.Fatal("openapi/v2.yaml: no newspaper report enum")
	}
	listed := strings.Split(strings.ReplaceAll(string(m[1]), " ", ""), ",")
	var want []string
	for _, page := range newspaperPagesInitial {
		if page.Query != "" {
			want = append(want, page.Option)
		}
	}
	if !slices.Equal(listed, want) {
		t.Errorf("openapi/v2.yaml lists %v, the newspaper declares %v", listed, want)
	}
}

// The price layer itself, which the uploads and the price API share: an
// auction house named among the enabled stores brings back no key and no bid,
// for a card asked for or the whole dump, by shorthand or by name.
func TestAuctionSellerLeftOutOfSellerPrices(t *testing.T) {
	cardID := auctionStores(t)
	p := currentPrices()
	stores := []string{rawShorthand, slabShorthand, auctionShorthand}
	for _, hashes := range [][]string{{cardID}, nil} {
		for _, conds := range []bool{false, true} {
			for _, tag := range []string{"", "names"} {
				got := getSellerPrices(backend(), p, "", "", stores, "", hashes, "", false, conds, false, tag)
				where := fmt.Sprintf("hashes %v, conds %v, tag %q", hashes, conds, tag)
				if got[cardID] == nil {
					t.Fatalf("%s: no prices for the card: %v", where, got)
				}
				data, err := json.Marshal(got)
				if err != nil {
					t.Fatal(err)
				}
				body := string(data)
				notAuction(t, where, body)
				if !strings.Contains(body, ":500") {
					t.Errorf("%s: no store's 500 in %.300s", where, body)
				}
				if strings.Contains(body, ":5,") || strings.Contains(body, ":5}") {
					t.Errorf("%s: carries the $5 bid: %.300s", where, body)
				}
			}
		}
	}
}

func TestAuctionSellerLeftOutOfAPIStoreLists(t *testing.T) {
	auctionStores(t)
	p := currentPrices()
	for _, preset := range []string{"ALL_ACCESS", "DEV_ACCESS", "BASE_ACCESS"} {
		sellers, _ := apiEnabledStores(p, preset)
		for _, shorthand := range sellers {
			if shorthand == auctionShorthand {
				t.Errorf("%s serves the auction house", preset)
			}
		}
		if preset != "BASE_ACCESS" && !slices.Contains(sellers, rawShorthand) {
			t.Errorf("%s = %v, lacks the raw store", preset, sellers)
		}
	}
	if got := gradedStores(p); !slices.Equal(got, []string{slabShorthand}) {
		t.Errorf("graded stores = %v, want %s alone", got, slabShorthand)
	}
}

// Every endpoint of both API versions, graded and not, with the house named
// as a store and not.
func TestAuctionSellerLeftOutOfTheAPI(t *testing.T) {
	cardID := auctionStores(t)
	withSigMode(t, true, false)
	co, err := backend().GetUUID(cardID)
	if err != nil {
		t.Fatal(err)
	}
	mux := gradedAPIMux()
	for _, tc := range []struct {
		target string
		want   string
	}{
		{"/api/mtgban/stores.json", rawShorthand},
		{"/api/mtgban/stores.json?filter=singles", rawShorthand},
		{"/api/mtgban/retail.json", rawShorthand},
		{"/api/mtgban/retail/" + co.SetCode + ".json", rawShorthand},
		{"/api/mtgban/retail/" + cardID + ".json", rawShorthand},
		{"/api/mtgban/all/" + cardID + ".json", rawShorthand},
		{"/api/mtgban/retail/" + cardID + ".csv", rawShorthand},
		{"/api/mtgban/search/retail/" + cardID + ".json", rawShorthand},
		{"/api/mtgban/graded/" + cardID + ".json", ""},
		{"/api/v2/stores.json", rawShorthand},
		{"/api/v2/stores.json?filter=singles", rawShorthand},
		{"/api/v2/stores.json?filter=graded", slabShorthand},
		{"/api/v2/retail.json", rawShorthand},
		{"/api/v2/singles.json", rawShorthand},
		{"/api/v2/retail/" + cardID + ".json", rawShorthand},
		{"/api/v2/retail/" + cardID + ".json?vendor=" + auctionShorthand, ""},
		{"/api/v2/search/retail/" + cardID + ".json", rawShorthand},
		{"/api/v2/graded.json", slabShorthand},
		{"/api/v2/graded/" + co.SetCode + ".json", slabShorthand},
		{"/api/v2/graded/" + cardID + ".json", slabShorthand},
		{"/api/v2/graded/" + cardID + ".json?vendor=" + auctionShorthand, ""},
		{"/api/v2/graded/" + cardID + ".csv", ""},
		{"/api/v2/search/retail/graded/" + cardID + ".json", slabShorthand},
		{"/api/v2/search/retail/graded/" + cardID + ".csv", ""},
	} {
		body := getBody(mux, 1, tc.target)
		notAuction(t, tc.target, body)
		if tc.want != "" && !strings.Contains(body, tc.want) {
			t.Errorf("%s: no %s in %.200s", tc.target, tc.want, body)
		}
		if strings.Contains(body, `"price":5,`) || strings.Contains(body, `"price":5}`) {
			t.Errorf("%s: carries the $5 bid: %.300s", tc.target, body)
		}
	}
}

// A key's own store list bypasses the blocklists, but not for a bid: neither
// the auction house's name nor its prices come back for a key that names it.
func TestAuctionSellerNamedInAKeysStoreListIsLeftOut(t *testing.T) {
	cardID := auctionStores(t)
	p := currentPrices()
	list := strings.Join([]string{rawShorthand, auctionShorthand, slabShorthand}, ",")
	sellers, vendors := apiEnabledStores(p, list)
	for _, got := range [][]string{sellers, vendors} {
		if slices.Contains(got, auctionShorthand) || !slices.Contains(got, rawShorthand) {
			t.Errorf("custom store list = %v, want the stores less the auction house", got)
		}
	}
	for _, graded := range []bool{false, true} {
		got := onlyGraded(p, []string{rawShorthand, slabShorthand, auctionShorthand}, graded)
		if slices.Contains(got, auctionShorthand) {
			t.Errorf("onlyGraded(%v) = %v keeps the auction house", graded, got)
		}
	}

	signingEnabled(t, false)
	sig := signedAs(t, url.Values{"API": {list}, "APImode": {"all"}}, time.Now().Add(time.Hour))
	mux := gradedAPIMux()
	for _, target := range []string{
		"/api/mtgban/stores.json",
		"/api/mtgban/stores.json?tag=names",
		"/api/mtgban/retail/" + cardID + ".json",
		"/api/mtgban/retail/" + cardID + ".json?tag=names",
		"/api/mtgban/all/" + cardID + ".json",
		"/api/mtgban/search/retail/" + cardID + ".json",
		"/api/v2/stores.json",
		"/api/v2/retail/" + cardID + ".json",
		"/api/v2/graded/" + cardID + ".json",
	} {
		body := getBody(mux, 2, target+map[bool]string{true: "&", false: "?"}[strings.Contains(target, "?")]+"sig="+url.QueryEscape(sig))
		notAuction(t, target, body)
		if !strings.Contains(body, rawShorthand) && !strings.Contains(body, slabShorthand) {
			t.Errorf("%s: the key's other stores are missing, the signature was not read: %.200s", target, body)
		}
	}
}
