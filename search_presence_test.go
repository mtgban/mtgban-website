package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
)

// offersPass reports whether a card's built offers on one side pass filter:
// empty wants one under a condition other than INDEX, any wants one of the
// named stores under a known condition.
func offersPass(offers map[mtgban.Condition][]SearchEntry, filter FilterPostElem) bool {
	for cond, entries := range offers {
		for _, entry := range entries {
			switch filter.Name {
			case "empty":
				if offersUnder(cond) {
					return true
				}
			case "any":
				if listsUnder(cond) && slices.Contains(filter.Values, strings.ToLower(entry.Shorthand)) {
					return true
				}
			}
		}
	}
	return false
}

// keptByOffers is what PostSearchFilter keeps of keys, judged on the offers
// collectOffers builds.
func keptByOffers(sellers, vendors map[string]map[mtgban.Condition][]SearchEntry, keys []string, filters []FilterPostElem) []string {
	var kept []string
	for _, cardID := range keys {
		skip := false
		for _, filter := range filters {
			seller := offersPass(sellers[cardID], filter)
			vendor := offersPass(vendors[cardID], filter)
			switch {
			case filter.OnlyForSeller:
				skip = !seller
			case filter.OnlyForVendor:
				skip = !vendor
			default:
				skip = !seller && !vendor
			}
			if skip {
				break
			}
		}
		if !skip {
			kept = append(kept, cardID)
		}
	}
	return kept
}

// withPostStores serves sellers and vendors and reads them as the post
// filters ask them.
func withPostStores(t *testing.T, sellers []mtgban.Seller, vendors []mtgban.Vendor, filters []FilterPostElem) *postStores {
	t.Helper()
	withPrices(t, sellers, vendors)
	req := httptest.NewRequest(http.MethodGet, "/search", nil)
	return newPostStores(nil, currentPrices(), req, SearchConfig{PostFilters: filters})
}

// The empty filter counts an INDEX quote as no offer: a card with nothing,
// or an index price alone, is dropped, and one offer under any other
// condition keeps it, an index price beside it or not.
func TestPostFilterEmptyAsksStores(t *testing.T) {
	cards := []string{"missing", "index-only", "nm-only", "both", "odd"}
	index := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"index-only": {{Price: 1, Conditions: "NM"}},
		"both":       {{Price: 1, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Shorthand: "TCGLow", MetadataOnly: true})
	retail := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"nm-only": {{Price: 1, Conditions: "NM", Quantity: 1}},
		"both":    {{Price: 1, Conditions: "NM", Quantity: 1}},
		"odd":     {{Price: 1, Conditions: "Sealed", Quantity: 1}},
	}, mtgban.ScraperInfo{Shorthand: "CK"})
	stores := withPostStores(t, []mtgban.Seller{index, retail}, nil, []FilterPostElem{{Name: "empty"}})

	got := postFilterEmpty(nil, slices.Clone(cards), stores, true)
	want := []string{"missing", "index-only"}
	if !slices.Equal(got, want) {
		t.Errorf("empty skips %v, want %v", got, want)
	}
}

// The any filter counts a store under any of the page's conditions, INDEX
// included, by the lower-case shorthand the filter arrives as; a condition
// the page does not list is not read.
func TestPostFilterAnyAsksStores(t *testing.T) {
	index := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"a": {{Price: 1, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Shorthand: "TCGLow", MetadataOnly: true})
	retail := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"a": {{Price: 1, Conditions: "SP", Quantity: 1}},
		"b": {{Price: 1, Conditions: "Sealed", Quantity: 1}},
	}, mtgban.ScraperInfo{Shorthand: "CK"})
	stores := withPostStores(t, []mtgban.Seller{index, retail}, nil, nil)

	cards := []string{"a", "b", "missing"}
	for _, tc := range []struct {
		stores []string
		skips  []string
	}{
		{[]string{"tcglow"}, []string{"b", "missing"}},
		{[]string{"ck"}, []string{"b", "missing"}},
		{[]string{"scg", "ck"}, []string{"b", "missing"}},
		{[]string{"scg"}, cards},
		{[]string{"TCGLow"}, cards},
	} {
		got := postFilterAny(tc.stores, slices.Clone(cards), stores, true)
		if !slices.Equal(got, tc.skips) {
			t.Errorf("any %v skips %v, want %v", tc.stores, got, tc.skips)
		}
	}
}

// A filter bound to one side reads that side; one bound to neither drops a
// card only when both sides agree.
func TestPostSearchFilterSides(t *testing.T) {
	keys := []string{"retail-only", "buylist-only", "both", "neither"}
	seller := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"retail-only": {{Price: 1, Conditions: "NM", Quantity: 1}},
		"both":        {{Price: 1, Conditions: "NM", Quantity: 1}},
	}, mtgban.ScraperInfo{Shorthand: "CK"})
	ck := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
		"buylist-only": {{BuyPrice: 1, Conditions: "NM", Quantity: 1}},
	}, mtgban.ScraperInfo{Shorthand: "CK"})
	scg := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
		"both": {{BuyPrice: 1, Conditions: "NM", Quantity: 1}},
	}, mtgban.ScraperInfo{Shorthand: "SCG"})

	for _, tc := range []struct {
		name    string
		filters []FilterPostElem
		want    []string
	}{
		{"none", nil, keys},
		{"empty", []FilterPostElem{{Name: "empty"}}, []string{"retail-only", "buylist-only", "both"}},
		{"empty vendors", []FilterPostElem{{Name: "empty", OnlyForVendor: true}}, []string{"buylist-only", "both"}},
		{"empty sellers", []FilterPostElem{{Name: "empty", OnlyForSeller: true}}, []string{"retail-only", "both"}},
		{"any ck sellers", []FilterPostElem{{Name: "any", Values: []string{"ck"}, OnlyForSeller: true}}, []string{"retail-only", "both"}},
		{"any scg", []FilterPostElem{{Name: "any", Values: []string{"scg"}}}, []string{"both"}},
	} {
		stores := withPostStores(t, []mtgban.Seller{seller}, []mtgban.Vendor{ck, scg}, tc.filters)
		got := PostSearchFilter(SearchConfig{PostFilters: tc.filters}, keys, stores)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s kept %v, want %v", tc.name, got, tc.want)
		}
	}
}

// What the stores answer about each card is what the built offers show,
// with the store, condition and price filters and the custom buylist applied
// alike, so a search keeps the same cards whether or not it builds them.
func TestPostStoresMatchCollectedOffers(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()
	ds := currentDatastore()

	// Six cards: one at two retail stores and the index, one at the index
	// and a vendor, one at retail and a vendor index, one at a vendor alone,
	// one at the index and a sealed vendor index, and one nobody offers.
	uuids := somePlainCardUUIDs(t, 6)
	if len(uuids) < 6 {
		t.Skip("datastore holds too few plain cards for this test")
	}
	now := time.Now()
	index := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		uuids[0]: {{Price: 3, Conditions: "NM"}},
		uuids[1]: {{Price: 2, Conditions: "NM"}},
		uuids[4]: {{Price: 1, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Name: "Presence Index", Shorthand: "PRESIDX", MetadataOnly: true, InventoryTimestamp: &now})
	retail := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		uuids[0]: {{Price: 5, Conditions: "NM", Quantity: 1}, {Price: 4, Conditions: "SP", Quantity: 2}},
		uuids[2]: {{Price: 0.5, Conditions: "MP", Quantity: 1}},
	}, mtgban.ScraperInfo{Name: "Presence Retail", Shorthand: "PRESNM", InventoryTimestamp: &now})
	vendor := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
		uuids[1]: {{BuyPrice: 2, Conditions: "NM", Quantity: 1}},
		uuids[3]: {{BuyPrice: 1, Conditions: "NM", Quantity: 1}},
	}, mtgban.ScraperInfo{Name: "Presence Vendor", Shorthand: "PRESVEND", BuylistTimestamp: &now})
	vindex := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
		uuids[2]: {{BuyPrice: 1, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Name: "Presence Vendor Index", Shorthand: "PRESVIDX", MetadataOnly: true, BuylistTimestamp: &now})
	// A second retail store with the first's card, so the question stops at
	// the first of two stores offering it
	retail2 := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		uuids[0]: {{Price: 6, Conditions: "NM", Quantity: 1}},
	}, mtgban.ScraperInfo{Name: "Presence Retail Two", Shorthand: "PRESNM2", InventoryTimestamp: &now})
	// A sealed index keeps its conditions, so it counts as an offer
	sindex := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
		uuids[4]: {{BuyPrice: 1, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Name: "Presence Sealed Index", Shorthand: "PRESSIDX", MetadataOnly: true, SealedMode: true, BuylistTimestamp: &now})
	withPrices(t, []mtgban.Seller{index, retail, retail2}, []mtgban.Vendor{vendor, vindex, sindex})

	plain := httptest.NewRequest(http.MethodGet, "/search", nil)
	custom := httptest.NewRequest(http.MethodGet, "/search", nil)
	for name, value := range map[string]string{
		"UploadCustomOpts": "enabled", "UploadCustomRate": "0.5", "UploadCustomBuyer": "PRESNM",
	} {
		custom.AddCookie(&http.Cookie{Name: name, Value: value})
	}

	query := strings.Join(uuids, ",")
	// A decklist repeats a card once per copy, and each copy is judged; the
	// custom buylist prices the card once for both
	keys := append(slices.Clone(uuids), uuids[2])
	for _, tc := range []struct {
		name   string
		opts   string
		misc   searchMiscOpts
		req    *http.Request
		custom bool
	}{
		{name: "plain", req: plain},
		{name: "skip empty", misc: searchMiscOpts{"skipEmpty"}, req: plain},
		{name: "a store", opts: "store:presnm", req: plain},
		{name: "not a store", opts: "-store:presnm", req: plain},
		{name: "a vendor", opts: "vendor:presvend", req: plain},
		{name: "an index seller", opts: "seller:presidx", req: plain},
		{name: "no index", opts: "skip:index", misc: searchMiscOpts{"skipEmpty"}, req: plain},
		{name: "a condition", opts: "cond:NM", misc: searchMiscOpts{"skipEmpty"}, req: plain},
		{name: "a price", opts: "price>4", misc: searchMiscOpts{"skipEmpty"}, req: plain},
		{name: "a buy price", opts: "buy_price>1.5", misc: searchMiscOpts{"skipEmpty"}, req: plain},
		{name: "a price below", opts: "price<1", req: plain},
		{name: "not a price", opts: "-price>4", req: plain},
		{name: "a price between", opts: "price>=4 price<5", req: plain},
		{name: "an exact price", opts: "price=4", req: plain},
		{name: "not an exact price", opts: "-price=0.5", req: plain},
		{name: "a store's price", opts: "price>presidx", req: plain},
		{name: "a price below a multiple", opts: "price<presidx*1.5", req: plain},
		{name: "a price above a multiple", opts: "price>presidx*2", req: plain},
		{name: "not a price above a multiple", opts: "-price>presidx*1.5", req: plain},
		{name: "a price under either store's", opts: "price<presidx,presnm2*0.8", req: plain},
		{name: "a buy price under retail", opts: "rev_price<presidx", req: plain},
		{name: "a price over a buy price", opts: "arb_price>presvend", req: plain},
		{name: "a price at one store", opts: "price>4 store:presnm2", req: plain},
		{name: "custom buylist", misc: searchMiscOpts{"skipEmpty"}, req: custom, custom: true},
		{name: "custom buylist alone", opts: "skip:emptybuylist", req: custom, custom: true},
		{name: "custom buylist vendors", opts: "vendor:custom", req: custom, custom: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := parseSearchOptionsNG(b, currentPrices(), query, nil, nil, nil)
			opts := parseSearchOptionsNG(b, currentPrices(), NameToBeFound+" "+tc.opts, nil, nil, tc.misc)
			config.StoreFilters = opts.StoreFilters
			config.EntryFilters = opts.EntryFilters
			config.PriceFilters = opts.PriceFilters
			config.PostFilters = opts.PostFilters
			config.CustomBuylist = tc.custom

			// With the ranges a search past the cap rules cards out by
			stores := newPostStores(b, currentPrices(), tc.req, config)
			stores.ranges = buildOfferRanges(currentPrices().storeSellers(), currentPrices().vendors)
			foundSellers, foundVendors := collectOffers(b, currentPrices(), tc.req, config, keys)
			got := PostSearchFilter(config, keys, stores)
			want := keptByOffers(foundSellers, foundVendors, keys, config.PostFilters)
			if !slices.Equal(got, want) {
				t.Errorf("the stores keep %v, the offers keep %v", got, want)
			}

			result := runSearch(tc.req, ds, currentPrices(), config)
			if result.message != "" && len(result.keys) == 0 && len(config.PostFilters) == 0 {
				t.Fatalf("the search found nothing: %s", result.message)
			}
			got = slices.Sorted(slices.Values(result.keys))
			want = slices.Sorted(slices.Values(keptByOffers(foundSellers, foundVendors, uuids, config.PostFilters)))
			if !slices.Equal(got, want) {
				t.Errorf("search kept %v, the offers keep %v", got, want)
			}
			if len(config.PostFilters) > 0 && len(want) == len(uuids) {
				t.Errorf("%s dropped nothing; the fixture does not exercise it", tc.name)
			}
		})
	}
}

// A card is ruled out with no store asked when the side lists it at no
// price, or at none that passes a comparison with a value or a store's price;
// an equality, a filter of some stores and the other side's are left to the
// stores.
func TestRuledOut(t *testing.T) {
	index := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"index-only": {{Price: 9, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Shorthand: "TCGLow", MetadataOnly: true})
	retail := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"cheap":    {{Price: 1, Conditions: "NM"}, {Price: 0, Conditions: "SP"}},
		"wide":     {{Price: 2, Conditions: "NM"}},
		"unpriced": {{Conditions: "NM"}},
	}, mtgban.ScraperInfo{Shorthand: "CK"})
	retail2 := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"wide": {{Price: 8, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Shorthand: "SCG"})
	vendor := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
		"cheap": {{BuyPrice: 6, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Shorthand: "CK"})
	// A vendor index offers nothing, a sealed one does
	vindex := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
		"wide": {{BuyPrice: 3, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Shorthand: "TCGLow", MetadataOnly: true})
	sindex := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
		"index-only": {{BuyPrice: 2, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Shorthand: "SS", MetadataOnly: true, SealedMode: true})
	withPrices(t, []mtgban.Seller{index, retail, retail2}, []mtgban.Vendor{vendor, vindex, sindex})

	cards := []string{"wide", "missing", "cheap", "index-only", "unpriced"}
	unlisted := []string{"missing", "index-only", "unpriced"}
	for _, tc := range []struct {
		name   string
		filter FilterPriceElem
		buyers bool
		want   []string
	}{
		{name: "no filter", want: unlisted},
		{name: "above both ends", filter: FilterPriceElem{Name: "price_greater_than", Value: 8}, want: cards},
		{name: "above one end", filter: FilterPriceElem{Name: "price_greater_than", Value: 5}, want: []string{"missing", "cheap", "index-only", "unpriced"}},
		{name: "below one end", filter: FilterPriceElem{Name: "price_at_most", Value: 2}, want: unlisted},
		{name: "not above", filter: FilterPriceElem{Name: "price_greater_than", Value: 1.5, Negate: true}, want: []string{"wide", "missing", "index-only", "unpriced"}},
		{name: "not below", filter: FilterPriceElem{Name: "price_less_than", Value: 5, Negate: true}, want: []string{"missing", "cheap", "index-only", "unpriced"}},
		{name: "equal", filter: FilterPriceElem{Name: "price_equal", Value: 5}, want: unlisted},
		{name: "some stores", filter: FilterPriceElem{Name: "price_greater_than", Value: 8, ApplyTo: []string{"CK"}}, want: unlisted},
		{name: "the other side", filter: FilterPriceElem{Name: "buy_price_greater_than", Value: 8, OnlyForVendor: true}, want: unlisted},
		{name: "above a store's price", filter: FilterPriceElem{Name: "price_greater_than", Stores: []string{"CK"}, Price4Store: price4seller}, want: []string{"missing", "cheap", "index-only", "unpriced"}},
		{name: "above any store's price", filter: FilterPriceElem{Name: "price_greater_than", Stores: []string{"SCG", "CK"}, Price4Store: price4seller}, want: []string{"missing", "cheap", "index-only", "unpriced"}},
		{name: "not above a store's price", filter: FilterPriceElem{Name: "price_greater_than", Stores: []string{"CK"}, Price4Store: price4seller, Negate: true}, want: unlisted},
		{name: "above a multiple", filter: FilterPriceElem{Name: "price_greater_than", Stores: []string{"CK"}, Multiplier: 4, Price4Store: price4seller}, want: cards},
		{name: "below a multiple", filter: FilterPriceElem{Name: "price_less_than", Stores: []string{"CK"}, Multiplier: 1.5, Price4Store: price4seller}, want: unlisted},
		{name: "equal to a multiple", filter: FilterPriceElem{Name: "price_equal", Stores: []string{"CK"}, Multiplier: 3, Price4Store: price4seller}, want: unlisted},
		{name: "a store without a price", filter: FilterPriceElem{Name: "price_less_than", Stores: []string{"TCGLow"}, Price4Store: price4seller}, want: cards},
		{name: "not below a store without a price", filter: FilterPriceElem{Name: "price_less_than", Stores: []string{"TCGLow"}, Price4Store: price4seller, Negate: true}, want: unlisted},
		{name: "buyers", buyers: true, want: []string{"wide", "missing", "unpriced"}},
		{name: "buyers below", filter: FilterPriceElem{Name: "buy_price_less_than", Value: 6, OnlyForVendor: true}, buyers: true, want: []string{"wide", "missing", "cheap", "unpriced"}},
	} {
		config := SearchConfig{}
		if tc.filter.Name != "" {
			config.PriceFilters = []*FilterPriceElem{&tc.filter}
		}
		stores := newPostStores(nil, currentPrices(), httptest.NewRequest(http.MethodGet, "/search", nil), config)
		stores.ranges = buildOfferRanges(currentPrices().storeSellers(), currentPrices().vendors)
		got := slices.Clone(cards)
		got = got[:stores.ruledOut(got, !tc.buyers)]
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s rules out %v, want %v", tc.name, got, tc.want)
		}
	}
}
