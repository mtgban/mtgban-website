package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
)

func TestParseStoreFactors(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want map[string]storeFactor
	}{
		{"empty", "", nil},
		{"discount only", "CK:10:", map[string]storeFactor{"CK": {Discount: 10}}},
		{"credit only", "CK::85", map[string]storeFactor{"CK": {Credit: 85}}},
		{"both", "CK:10:85", map[string]storeFactor{"CK": {Discount: 10, Credit: 85}}},
		{"two stores and a trailing comma", "CK:10:85,TCG::80,", map[string]storeFactor{"CK": {Discount: 10, Credit: 85}, "TCG": {Credit: 80}}},
		{"face credit is unset", "CK:10:100", map[string]storeFactor{"CK": {Discount: 10}}},
		{"both unset drops the item", "CK::", nil},
		{"discount out of range", "CK:91:", nil},
		{"zero discount", "CK:0:", nil},
		{"credit out of range", "CK::301", nil},
		{"credit under range", "CK::9", nil},
		{"not a number", "CK:ten:", nil},
		{"a float", "CK:12.5:", nil},
		{"two fields", "CK:10", nil},
		{"four fields", "CK:10:85:1", nil},
		{"bad shorthand", "C K:10:", nil},
		{"a bad item leaves the next alone", "CK:91:,TCG:5:", map[string]storeFactor{"TCG": {Discount: 5}}},
	} {
		got := parseStoreFactors(tc.raw)
		if len(got) != len(tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
			continue
		}
		for k, w := range tc.want {
			if got[k] != w {
				t.Errorf("%s: %s got %+v, want %+v", tc.name, k, got[k], w)
			}
		}
	}
}

func TestParseStoreFactorsCapsItems(t *testing.T) {
	items := make([]string, 300)
	for i := range items {
		items[i] = fmt.Sprintf("S%d:10:", i)
	}
	if got := parseStoreFactors(strings.Join(items, ",")); len(got) > 256 {
		t.Errorf("got %d entries, want at most 256", len(got))
	}
}

func TestReadStoreFactorsFromCookie(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/search?q=x", nil)
	r.AddCookie(&http.Cookie{Name: "SearchStoreFactors", Value: "CK:10:85"})
	got := readStoreFactors(r)
	if got["CK"] != (storeFactor{Discount: 10, Credit: 85}) {
		t.Errorf("got %+v", got)
	}
	if readStoreFactors(httptest.NewRequest(http.MethodGet, "/search", nil)) != nil {
		t.Error("no cookie gave factors")
	}
}

func factorResult() searchResults {
	return searchResults{
		keys: []string{"card"},
		sellers: map[string]map[mtgban.Condition][]SearchEntry{"card": {"NM": {
			{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 10, Credit: 8},
			{ScraperName: "TCGplayer", Shorthand: "TCG", Price: 9},
			{ScraperName: "Custom", Shorthand: "CUSTOM", Price: 10},
			{ScraperName: "Locked", Shorthand: "LOCK", Price: 10, Locked: true},
			{ScraperName: "Wanted", Shorthand: "WANT", Price: 3, PriceUnit: PriceUnitCount},
			{ScraperName: "Empty", Shorthand: "NONE", Price: 0},
		}}},
		vendors: map[string]map[mtgban.Condition][]SearchEntry{"card": {"NM": {
			{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 5, Credit: 6.5, MarketCredit: 5.2},
			{ScraperName: "Star City Games", Shorthand: "SCG", Price: 5.5, Credit: 6},
			{ScraperName: "Cash Only", Shorthand: "CASH", Price: 6},
		}}},
	}
}

func TestApplyStoreFactorsSellers(t *testing.T) {
	result := factorResult()
	applyStoreFactors(result, map[string]storeFactor{
		"CK": {Discount: 20, Credit: 50}, "CUSTOM": {Discount: 50}, "LOCK": {Discount: 50},
		"WANT": {Discount: 50}, "NONE": {Discount: 50}, "GONE": {Discount: 50},
	})
	rows := result.sellers["card"]["NM"]
	ck := rows[0]
	if ck.Price != 8 || ck.OrigPrice != 10 || ck.Credit != 6.4 {
		t.Errorf("CK got price %v (orig %v) credit %v, want 8 (10) 6.4", ck.Price, ck.OrigPrice, ck.Credit)
	}
	if ck.DiscountPct != 20 {
		t.Errorf("CK DiscountPct %d, want 20", ck.DiscountPct)
	}
	if !ck.Adjusted() || ck.AdjustTip(currency.Display{}) != "Store price $ 10.00, your 20% discount applied" {
		t.Errorf("CK tip %q", ck.AdjustTip(currency.Display{}))
	}
	if ck.RetailTip(currency.Display{}) != "Equivalent price if paid with credit: $ 6.40\nStore price $ 10.00, your 20% discount applied" {
		t.Errorf("CK retail tip %q", ck.RetailTip(currency.Display{}))
	}
	if rows[1].Price != 9 || rows[1].Adjusted() || rows[1].RetailTip(currency.Display{}) != "" {
		t.Errorf("TCG, not in the map, changed: %+v", rows[1])
	}
	for _, i := range []int{2, 3, 4, 5} {
		if rows[i].Adjusted() {
			t.Errorf("%s was adjusted", rows[i].ScraperName)
		}
	}
	if rows[2].Price != 10 || rows[3].Price != 10 || rows[4].Price != 3 || rows[5].Price != 0 {
		t.Errorf("a skipped row's price moved: %+v", rows[2:])
	}
}

func TestApplyStoreFactorsSkipsIndex(t *testing.T) {
	result := searchResults{
		keys: []string{"card"},
		sellers: map[string]map[mtgban.Condition][]SearchEntry{"card": {
			"INDEX": {{ScraperName: "TCG Low", Shorthand: "TCGLow", Price: 10}},
			"NM":    {{ScraperName: "TCG Low", Shorthand: "TCGLow", Price: 10}},
		}},
		vendors: map[string]map[mtgban.Condition][]SearchEntry{"card": {
			"INDEX": {{ScraperName: "TCG Low", Shorthand: "TCGLow", Price: 5, Credit: 6}},
		}},
	}
	applyStoreFactors(result, map[string]storeFactor{"TCGLow": {Discount: 10, Credit: 50}})
	if idx := result.sellers["card"]["INDEX"][0]; idx.Adjusted() || idx.Price != 10 {
		t.Errorf("INDEX seller row was adjusted: %+v", idx)
	}
	if idx := result.vendors["card"]["INDEX"][0]; idx.Adjusted() || idx.Credit != 6 {
		t.Errorf("INDEX vendor row was adjusted: %+v", idx)
	}
	if nm := result.sellers["card"]["NM"][0]; nm.Price != 9 || nm.OrigPrice != 10 {
		t.Errorf("NM row got %+v, want 9 from 10", nm)
	}
}

func TestDiscountWithoutCredit(t *testing.T) {
	result := factorResult()
	applyStoreFactors(result, map[string]storeFactor{"TCG": {Discount: 10}})
	tcg := result.sellers["card"]["NM"][1]
	if tcg.Price != 8.1 || tcg.OrigPrice != 9 || tcg.Credit != 0 {
		t.Errorf("TCG got price %v (orig %v) credit %v, want 8.10 (9) 0", tcg.Price, tcg.OrigPrice, tcg.Credit)
	}
}

// TestDiscountScalesTheItemPrice keeps a TCGplayer row's item price under
// the same discount as its delivered price.
func TestDiscountScalesTheItemPrice(t *testing.T) {
	e := SearchEntry{Shorthand: "TCGPlayer", Price: 10, Secondary: 8.5, PriceTip: "Price with Shipping", SecondaryTip: "Price without Shipping"}
	e.discount(10)
	if e.Price != 9 || e.Secondary != 7.65 {
		t.Errorf("got price %v, item price %v; want 9, 7.65", e.Price, e.Secondary)
	}
	if tip := e.RetailTip(currency.Display{}); !strings.HasPrefix(tip, "Price with Shipping\n") {
		t.Errorf("retail tip %q", tip)
	}
}

func TestScaleCreditFloor(t *testing.T) {
	for _, tc := range []struct {
		credit, market         float64
		wantCredit, wantMarket float64
	}{
		{0.04, 0.03, 0.01, 0.01},
		{0.04, 0, 0.01, 0},
	} {
		e := SearchEntry{Shorthand: "CK", Price: 0.03, Credit: tc.credit, MarketCredit: tc.market}
		e.scaleCredit(10)
		if e.Credit != tc.wantCredit || e.MarketCredit != tc.wantMarket {
			t.Errorf("%v/%v at 10%%: got %v/%v, want %v/%v", tc.credit, tc.market, e.Credit, e.MarketCredit, tc.wantCredit, tc.wantMarket)
		}
	}
}

func TestDiscountOnCheapCards(t *testing.T) {
	for _, tc := range []struct {
		price float64
		pct   int
		want  float64
		tip   string
	}{
		{0.10, 15, 0.09, "Store price $ 0.10, your 15% discount applied"},
		{0.01, 90, 0.01, "Store price $ 0.01, your 90% discount applied"},
		{0.05, 10, 0.05, "Store price $ 0.05, your 10% discount applied"},
	} {
		e := SearchEntry{Shorthand: "CK", Price: tc.price}
		e.discount(tc.pct)
		if e.Price != tc.want || !e.Adjusted() || e.AdjustTip(currency.Display{}) != tc.tip {
			t.Errorf("%v at %d%%: got %v, tip %q", tc.price, tc.pct, e.Price, e.AdjustTip(currency.Display{}))
		}
	}
}

func TestApplyStoreFactorsVendors(t *testing.T) {
	result := factorResult()
	applyStoreFactors(result, map[string]storeFactor{"CK": {Discount: 20, Credit: 50}, "CASH": {Credit: 50}})
	rows := result.vendors["card"]["NM"]
	ck := rows[0]
	if ck.Price != 5 || ck.Credit != 3.25 || ck.MarketCredit != 2.6 || ck.OrigCredit != 6.5 {
		t.Errorf("CK got %+v", ck)
	}
	if ck.AdjustTip(currency.Display{}) != "Credit at face $ 6.50" {
		t.Errorf("CK tip %q", ck.AdjustTip(currency.Display{}))
	}
	if rows[1].Adjusted() || rows[1].Credit != 6 {
		t.Errorf("SCG, not in the map, changed: %+v", rows[1])
	}
	if rows[2].Adjusted() || rows[2].Price != 6 {
		t.Errorf("a vendor with no credit was adjusted: %+v", rows[2])
	}
}

func TestApplyStoreFactorsNothing(t *testing.T) {
	result := factorResult()
	applyStoreFactors(result, nil)
	if result.sellers["card"]["NM"][0].Adjusted() || result.vendors["card"]["NM"][0].Adjusted() {
		t.Error("no factors adjusted a row")
	}
}

// The offer ordering ranks what the user pays and gets, so a discount
// moves a seller up and a credit value moves a vendor under the credit
// priority.
func TestStoreFactorsRankOffers(t *testing.T) {
	result := factorResult()
	applyStoreFactors(result, map[string]storeFactor{"CK": {Discount: 20}, "SCG": {Credit: 150}})

	r := httptest.NewRequest(http.MethodGet, "/search?q=x", nil)
	sortOfferRows(r, result.keys, result)
	pos := map[string]int{}
	for i, e := range result.sellers["card"]["NM"] {
		pos[e.Shorthand] = i
	}
	if pos["CK"] > pos["TCG"] {
		t.Errorf("CK at 8.00 ranks after TCG at 9.00: %v", pos)
	}
	if got := result.vendors["card"]["NM"][0].Shorthand; got != "CASH" {
		t.Errorf("default buylist order is by cash, got %s first, want CASH", got)
	}

	r.AddCookie(&http.Cookie{Name: "SearchListingPriority", Value: "credit"})
	sortOfferRows(r, result.keys, result)
	if got := result.vendors["card"]["NM"][0].Shorthand; got != "SCG" {
		t.Errorf("credit order after scaling has %s first, want SCG (9.00 credit)", got)
	}
}

// registerFactorStore files a throwaway seller and vendor under shorthand,
// both quoting the same card, with a credit multiplier so the vendor's row
// carries a credit the factor can scale. Restored once the test ends.
func registerFactorStore(t *testing.T, s *site, shorthand, uuid string, retail, buy float64) {
	t.Helper()
	keepSitePrices(t, s)

	now := time.Now()
	inv := mtgban.InventoryRecord{uuid: {{Price: retail, Conditions: "NM"}}}
	seller := mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, InventoryTimestamp: &now,
	})
	if err := s.updateSellers(seller); err != nil {
		t.Fatalf("registering seller %s: %v", shorthand, err)
	}
	bl := mtgban.BuylistRecord{uuid: {{BuyPrice: buy, Conditions: "NM"}}}
	vendor := mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, BuylistTimestamp: &now, CreditMultiplier: 1.3,
	})
	if err := s.updateVendors(vendor); err != nil {
		t.Fatalf("registering vendor %s: %v", shorthand, err)
	}
}

// The price filters judge the price a store quotes, as the guide says: the
// factors are applied after runSearch, to the rows the filters kept. A
// discount can show a row below a price< threshold that hid a cheaper quote,
// and buy_price reads the cash offer, which the credit factor never moves.
func TestStoreFactorsLeavePriceFiltersOnTheQuotedPrice(t *testing.T) {
	s := fixtureSite(t, fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}}), nil, nil)
	uuid := "FIXTUREA-1"
	registerFactorStore(t, s, "TESTFACT", uuid, 5.5, 5)

	ds := s.datastore()
	search := func(query, cookie string) searchResults {
		r := httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(query), nil)
		r.AddCookie(&http.Cookie{Name: storeFactorsCookie, Value: cookie})
		config := parseSearchOptionsNG(ds.backend, s.prices(), query, nil, nil, nil)
		result := runSearch(r, ds, s.prices(), config)
		result.sellers, result.vendors = collectOffers(ds.backend, s.prices(), r, config, result.keys)
		applyStoreFactors(result, readStoreFactors(r))
		return result
	}
	rowOf := func(rows map[string]map[mtgban.Condition][]SearchEntry) *SearchEntry {
		for _, e := range rows[uuid]["NM"] {
			if e.Shorthand == "TESTFACT" {
				return &e
			}
		}
		return nil
	}

	// 5.50 quoted, 4.40 shown: price<5 still judges the quote.
	if result := search("seller:TESTFACT price<5", "TESTFACT:20:"); rowOf(result.sellers) != nil {
		t.Errorf("price<5 kept the 5.50 quote under a 20%% discount: %+v", *rowOf(result.sellers))
	}
	result := search("seller:TESTFACT price>5", "TESTFACT:20:")
	row := rowOf(result.sellers)
	if row == nil {
		t.Fatalf("price>5 dropped the 5.50 quote under a 20%% discount: %v", result.message)
	}
	if row.Price != 4.4 || row.OrigPrice != 5.5 {
		t.Errorf("the kept row shows %v (quoted %v), want 4.40 (5.50)", row.Price, row.OrigPrice)
	}

	// buy_price reads the cash offer, which a credit value leaves alone.
	result = search("vendor:TESTFACT buy_price>4", "TESTFACT::50")
	row = rowOf(result.vendors)
	if row == nil {
		t.Fatalf("buy_price>4 dropped the 5.00 cash offer under a credit value: %v", result.message)
	}
	if row.Price != 5 || row.Credit != 3.25 || row.OrigCredit != 6.5 {
		t.Errorf("the kept row shows cash %v credit %v (face %v), want 5 3.25 (6.50)", row.Price, row.Credit, row.OrigCredit)
	}
	if result = search("vendor:TESTFACT buy_price>6", "TESTFACT::150"); rowOf(result.vendors) != nil {
		t.Errorf("buy_price>6 kept the 5.00 cash offer under a 150%% credit value (9.75 credit): %+v", *rowOf(result.vendors))
	}
}
