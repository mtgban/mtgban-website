package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
	"github.com/mtgban/mtgban-website/internal/suggest"
)

var NameToBeFound string
var EditionToBeFound string
var NumberToBeFound string

// testSite is the *site every test in this package shares unless it builds
// its own.
var testSite *site

func TestMain(m *testing.M) {
	LogDir = "logs"
	Config().DatastorePath = "allprintings5.json"
	Config().Game = DefaultGame
	testSite = newSite()
	Sessions = sessionstore.New(sessionHooks(testSite))
	// Built from the real nav before any test swaps it for its own.
	pageLabelSet()
	routeLabelSet()

	// Tests written against fixtures build their own site, so this lets them
	// run - under -race included - without the real datastore load; the
	// tests that need it skip.
	if os.Getenv("MTGBAN_TEST_DATASTORE") == "off" {
		log.Println("MTGBAN_TEST_DATASTORE=off: not loading the real datastore")
		os.Exit(m.Run())
	}

	// Best-effort datastore load: tests that need real card data skip when
	// it isn't loaded, most through skipWithoutDatastore, so a missing local
	// datastore file shouldn't take down the whole package's test run.
	err := testSite.loadDatastore(Config().DatastorePath)
	if err != nil {
		log.Println("loadDatastore skipped:", err)
		os.Exit(m.Run())
	}

	// A dev convenience: a B2 key pair in the environment loads every dump
	// of Config.Game. CI sets none and loads nothing.
	keyID, appKey := os.Getenv("B2_KEY_ID"), os.Getenv("B2_APP_KEY")
	if keyID != "" && appKey != "" {
		Config().BucketKeys = map[string]infrastructure.BucketKey{dumpsBucket: {AccessKey: keyID, AccessSecret: appKey}}
		bucket, err := openDumpsBucket(context.Background())
		if err == nil {
			err = testSite.loadScrapersNG(bucket, nil)
		}
		if err != nil {
			log.Println("loadScrapersNG skipped:", err)
			os.Exit(m.Run())
		}
	}

	uuid := randomUUID(backend(), false)
	co, err := backend().GetUUID(uuid)
	if err != nil {
		log.Fatalln(err)
	}

	NameToBeFound = co.Name
	EditionToBeFound = co.Edition
	NumberToBeFound = co.Number
	log.Println("Looking up", NameToBeFound, "from", co.SetCode, NumberToBeFound)

	os.Exit(m.Run())
}

func parseSearchOptionsWrapper(input string) SearchConfig {
	return parseSearchOptionsNG(backend(), currentPrices(), input, nil, nil, nil)
}

// skipWithoutDatastore skips a test or benchmark that needs real card data
// when TestMain has loaded none: MTGBAN_TEST_DATASTORE=off, or no datastore
// file. The empty backend served then matches no Forest.
func skipWithoutDatastore(tb testing.TB) {
	tb.Helper()
	_, err := backend().Match(&matcher.InputCard{Name: "Forest"})
	var alias *matcher.AliasingError
	if err != nil && !errors.As(err, &alias) {
		tb.Skip("no datastore loaded")
	}
}

// withSigMode runs one test under the given auth flags, restoring them after.
func withSigMode(t *testing.T, devMode, sigCheck bool) {
	t.Helper()
	savedDev, savedSig := DevMode, SigCheck
	t.Cleanup(func() { DevMode, SigCheck = savedDev, savedSig })
	DevMode, SigCheck = devMode, sigCheck
}

// A variant-qualified name (e.g. "(Borderless)") skips the plain-name search
// index and falls back to attemptMatch, which must still surface every finish
// of the matched printing, foil included, though the variant in the name
// sits where the "Foil" match hint would.
func TestAttemptMatchVariantIncludesFoil(t *testing.T) {
	skipWithoutDatastore(t)

	const query = "Meren of Clan Nel Toth (Borderless)"
	uuids, err := attemptMatch(backend(), query)
	if err != nil {
		t.Fatalf("attemptMatch(%q): %v", query, err)
	}

	var haveNonfoil, haveFoil bool
	for _, id := range uuids {
		co, err := backend().GetUUID(id)
		if err != nil || co.Etched {
			continue
		}
		if co.Foil {
			haveFoil = true
		} else {
			haveNonfoil = true
		}
	}
	if !haveNonfoil {
		t.Errorf("attemptMatch(%q) = %v: missing the nonfoil printing", query, uuids)
	}
	if !haveFoil {
		t.Errorf("attemptMatch(%q) = %v: missing the foil printing", query, uuids)
	}
}

func BenchmarkRegexp(b *testing.B) {
	input := fmt.Sprintf("%s sm:prefix cn:%s f:foil vendor:CK date>%s", NameToBeFound, NumberToBeFound, EditionToBeFound)

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		parseSearchOptionsWrapper(input)
	}
}

func BenchmarkSearchExact(b *testing.B) {
	config := SearchConfig{
		CleanQuery: NameToBeFound,
	}

	for n := 0; n < b.N; n++ {
		allKeys, _ := searchAndFilter(currentDatastore(), currentPrices(), config)
		searchParallel(currentPrices(), allKeys, config)
	}
}

func BenchmarkSearchPrefix(b *testing.B) {
	config := parseSearchOptionsWrapper(fmt.Sprintf("%s sm:prefix", NameToBeFound))
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		allKeys, _ := searchAndFilter(currentDatastore(), currentPrices(), config)
		searchParallel(currentPrices(), allKeys, config)
	}
}

func BenchmarkSearchAllFromEdition(b *testing.B) {
	config := parseSearchOptionsWrapper(fmt.Sprintf("s:%s", EditionToBeFound))

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		allKeys, _ := searchAndFilter(currentDatastore(), currentPrices(), config)
		searchParallel(currentPrices(), allKeys, config)
	}
}

func BenchmarkSearchWithEdition(b *testing.B) {
	config := parseSearchOptionsWrapper(fmt.Sprintf("%s s:%s", NameToBeFound, EditionToBeFound))

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		allKeys, _ := searchAndFilter(currentDatastore(), currentPrices(), config)
		searchParallel(currentPrices(), allKeys, config)
	}
}

func BenchmarkSearchWithNumber(b *testing.B) {
	config := parseSearchOptionsWrapper(fmt.Sprintf("%s cn:%s", NameToBeFound, NumberToBeFound))

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		allKeys, _ := searchAndFilter(currentDatastore(), currentPrices(), config)
		searchParallel(currentPrices(), allKeys, config)
	}
}

func BenchmarkSearchWithEditionPrefix(b *testing.B) {
	config := parseSearchOptionsWrapper(fmt.Sprintf("%s s:%s sm:prefix", NameToBeFound, EditionToBeFound))

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		allKeys, _ := searchAndFilter(currentDatastore(), currentPrices(), config)
		searchParallel(currentPrices(), allKeys, config)
	}
}

func BenchmarkSearchOnlyRetail(b *testing.B) {
	config := SearchConfig{
		CleanQuery:  NameToBeFound,
		SkipBuylist: true,
	}

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		allKeys, _ := searchAndFilter(currentDatastore(), currentPrices(), config)
		searchParallel(currentPrices(), allKeys, config)
	}
}

func BenchmarkSearchOnlyBuylist(b *testing.B) {
	config := SearchConfig{
		CleanQuery: NameToBeFound,
		SkipRetail: true,
	}

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		allKeys, _ := searchAndFilter(currentDatastore(), currentPrices(), config)
		searchParallel(currentPrices(), allKeys, config)
	}
}

// When filters reject every exact match the search widens to the prefix
// pool: "Serra" is an exact (Vanguard) name, and "s:leb serra" still finds
// LEB's Serra cards. A bare exact query keeps its exact-match priority.
func TestSearchExactNameWidensWhenFiltered(t *testing.T) {
	if _, err := backend().GetSet("LEB"); err != nil {
		t.Skip("datastore not loaded")
	}
	if uuids, err := backend().SearchEquals("serra"); err != nil || len(uuids) == 0 {
		t.Skip("no exact card named Serra in this datastore")
	}

	config := parseSearchOptionsNG(backend(), currentPrices(), "s:leb serra", nil, nil, nil)
	results, err := searchAndFilter(currentDatastore(), currentPrices(), config)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) == 0 {
		t.Fatal("s:leb serra should widen to the prefix pool")
	}
	for _, uuid := range results {
		co, err := backend().GetUUID(uuid)
		if err != nil {
			t.Fatal(err)
		}
		if co.SetCode != "LEB" || !strings.HasPrefix(co.Name, "Serra") {
			t.Errorf("unexpected result %s (%s)", co.Name, co.SetCode)
		}
	}

	// Bare exact query: only the exact matches, no widening
	config = parseSearchOptionsNG(backend(), currentPrices(), "serra", nil, nil, nil)
	results, err = searchAndFilter(currentDatastore(), currentPrices(), config)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) == 0 {
		t.Fatal("bare serra should find the exact card")
	}
	for _, uuid := range results {
		co, _ := backend().GetUUID(uuid)
		if co.Name != "Serra" {
			t.Errorf("bare exact query widened unexpectedly to %s", co.Name)
		}
	}
}

// brokenStore is a seller whose inventory panics when read, as a scan would
// on a bug in a store's data. Its Info still answers, so only a scan panics.
type brokenStore struct{ mtgban.Seller }

func (brokenStore) Inventory() mtgban.InventoryRecord {
	panic("the inventory broke")
}

// brokenBuylist is brokenStore for a vendor.
type brokenBuylist struct{ mtgban.Vendor }

func (brokenBuylist) Buylist() mtgban.BuylistRecord {
	panic("the buylist broke")
}

// A store scan that panics is reported and costs only its side of the
// search: the page still renders, with the other side's price.
func TestSearchSurvivesAPanickingScan(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}

	uuid := backend().GetUUIDs()[0]
	inventory := mtgban.InventoryRecord{}
	err := inventory.Add(uuid, &mtgban.InventoryEntry{Conditions: "NM", Price: 12.34, Quantity: 1, URL: "https://example.test"})
	if err != nil {
		t.Fatal(err)
	}
	buylist := mtgban.BuylistRecord{}
	err = buylist.Add(uuid, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 12.34, Quantity: 1, URL: "https://example.test"})
	if err != nil {
		t.Fatal(err)
	}
	seller := mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Name: "Seller", Shorthand: "SLR"})
	vendor := mtgban.NewVendorFromBuylist(buylist, mtgban.ScraperInfo{Name: "Vendor", Shorthand: "VND"})
	for _, probe := range []struct {
		job     string
		value   string
		sellers []mtgban.Seller
		vendors []mtgban.Vendor
	}{
		{"search sellers scan", "the inventory broke", []mtgban.Seller{brokenStore{seller}}, []mtgban.Vendor{vendor}},
		{"search vendors scan", "the buylist broke", []mtgban.Seller{seller}, []mtgban.Vendor{brokenBuylist{vendor}}},
	} {
		t.Run(probe.job, func(t *testing.T) {
			posts := serverWebhook(t)
			withPrices(t, probe.sellers, probe.vendors)

			rec := httptest.NewRecorder()
			testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(uuid), nil))
			if rec.Code != http.StatusOK {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			if !strings.Contains(rec.Body.String(), "12.34") {
				t.Error("the other side's price is missing from the page")
			}

			message, _, source := panicReport(t, posts)
			if message != probe.value {
				t.Errorf("message = %q, want the scan's panic", message)
			}
			if source != "source job: "+probe.job {
				t.Errorf("source = %q, want the scan", source)
			}
		})
	}
}

// A search from one of the site's own pages is logged by its path alone, on
// either apex: the shared favorites page's query is the list's share id.
func TestRefererSourceKeepsTheSiteQueryOut(t *testing.T) {
	for _, tc := range []struct{ referer, want string }{
		{"https://mtgban.com/search/shared?id=abc", "/search/shared"},
		{"https://mtg.ban.cards/search/shared?id=abc", "/search/shared"},
		{"https://example.com/deck?id=abc", "<https://example.com/deck?id=abc>"},
		{"https://mtgban.com.example.com/x?id=abc", "<https://mtgban.com.example.com/x?id=abc>"},
		{"https://mtgban.com,evil.example/x?id=abc", "<https://mtgban.com,evil.example/x?id=abc>"},
	} {
		if got := refererSource(tc.referer); got != tc.want {
			t.Errorf("refererSource(%q) = %q, want %q", tc.referer, got, tc.want)
		}
	}
}

// TestSearchSellersCarryTCGItemLow pairs each TCGplayer row with the item
// price of the same sku, and puts it on no other store's row.
func TestSearchSellersCarryTCGItemLow(t *testing.T) {
	now := time.Now()
	listing := mtgban.InventoryRecord{"card": {
		{Conditions: "NM", Price: 7.5, Quantity: 1, InstanceID: "100"},
		{Conditions: "SP", Price: 6.5, Quantity: 1, InstanceID: "101"},
	}}
	itemLow := mtgban.InventoryRecord{"card": {
		{Conditions: "NM", Price: 6, Quantity: 1, InstanceID: "100"},
		{Conditions: "SP", Price: 5, Quantity: 1, InstanceID: "999"},
	}}
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(listing, mtgban.ScraperInfo{Name: "TCGplayer", Shorthand: tcgListingsStore, NoQuantityInventory: true, InventoryTimestamp: &now}),
		mtgban.NewSellerFromInventory(itemLow, mtgban.ScraperInfo{Name: "TCGplayer Item Low", Shorthand: tcgItemLowStore, NoQuantityInventory: true, InventoryTimestamp: &now}),
		mtgban.NewSellerFromInventory(listing, mtgban.ScraperInfo{Name: "Other Store", Shorthand: "OS", InventoryTimestamp: &now}),
	}
	withPrices(t, sellers, currentPrices().vendors)

	config := SearchConfig{StoreFilters: []FilterStoreElem{{Name: "seller", Values: fixupStoreCodeNG(currentPrices(), tcgItemLowStore), Negate: true, OnlyForSeller: true}}}
	found := searchSellers(currentPrices(), []string{"card"}, config)
	for grade, want := range map[mtgban.Condition]float64{"NM": 6, "SP": 0} {
		entries := found["card"][grade]
		if len(entries) != 2 {
			t.Fatalf("%s: got %d entries, want 2: %+v", grade, len(entries), entries)
		}
		for _, entry := range entries {
			got := entry.Secondary
			if entry.Shorthand == tcgListingsStore && got != want {
				t.Errorf("%s: TCGplayer item price %v, want %v", grade, got, want)
			}
			// Two prices on the row get a label each; one alone gets none.
			wantPrice, wantSecondary := "", ""
			if want > 0 {
				wantPrice, wantSecondary = "Price with Shipping", "Price without Shipping"
			}
			if entry.Shorthand == tcgListingsStore && (entry.PriceTip != wantPrice || entry.SecondaryTip != wantSecondary) {
				t.Errorf("%s: TCGplayer tips %q / %q", grade, entry.PriceTip, entry.SecondaryTip)
			}
			if entry.Shorthand != tcgListingsStore && got != 0 {
				t.Errorf("%s: %s carries item price %v", grade, entry.Shorthand, got)
			}
		}
	}
}

// TestSearchSellersCarrySlab keeps a graded entry's slab on its row, as the
// text beside the store's name, and leaves a raw row without one.
func TestSearchSellersCarrySlab(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		slab *mtgban.Slab
		want string
	}{
		{nil, ""},
		{&mtgban.Slab{}, "Graded"},
		{&mtgban.Slab{Grader: "PSA", Score: 10}, "PSA 10"},
		{&mtgban.Slab{Grader: "BGS", Score: 9.5}, "BGS 9.5"},
		{&mtgban.Slab{Grader: "CGC", Score: 10, Label: "Pristine"}, "CGC 10 Pristine"},
		{&mtgban.Slab{Grader: "CGC", Label: "Less than 8"}, "CGC Less than 8"},
		{&mtgban.Slab{Grader: "PSA", Label: "PSA Authentic"}, "PSA Authentic"},
		{&mtgban.Slab{Grader: "CGC", Label: "cgc 8 signed"}, "cgc 8 signed"},
		{&mtgban.Slab{Grader: "PSA", Label: "Graded by PSA, small dent"}, "Graded by PSA, small dent"},
		{&mtgban.Slab{Label: "SGC 9"}, "SGC 9"},
	} {
		inv := mtgban.InventoryRecord{"card": {{Conditions: "NM", Price: 5, Slab: tc.slab}}}
		withPrices(t, []mtgban.Seller{mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Name: "Shop", Shorthand: "SHOP", InventoryTimestamp: &now})}, nil)
		rows := searchSellers(currentPrices(), []string{"card"}, SearchConfig{})["card"]["NM"]
		if len(rows) != 1 {
			t.Fatalf("%+v: got %d rows, want 1", tc.slab, len(rows))
		}
		if got := rows[0].SlabName(); got != tc.want {
			t.Errorf("%+v: got %q, want %q", tc.slab, got, tc.want)
		}
	}
}

// The seller rows name a graded copy's slab, and a raw or locked one shows
// none.
func TestSlabRendersBesideTheStore(t *testing.T) {
	const id = "card"
	slab := &mtgban.Slab{Grader: "CGC", Score: 8.5}
	for _, mobile := range []bool{false, true} {
		out := renderPage(t, "search.html", mobile, PageVars{
			UserNav:  &NavElem{Short: "b"},
			IsMobile: mobile,
			SearchVars: SearchVars{
				SearchRan: true,
				AllKeys:   []string{id},
				CondKeys:  []mtgban.Condition{"INDEX", "NM"},
				FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{id: {"NM": {
					{ScraperName: "Graded", Shorthand: "GRD", Price: 5, URL: "https://example.com/g", Slab: slab},
					{ScraperName: "Raw", Shorthand: "RAW", Price: 4, URL: "https://example.com/r"},
					{ScraperName: "Locked", Shorthand: "LCK", Price: 3, Slab: slab, Locked: true},
				}}},
				SearchQuery: "a card",
			},
			Metadata: map[string]GenericCard{id: {Name: "A Card", SetCode: "TST"}},
		})
		want := `<span class="slab-name" title="CGC 8.5">CGC 8.5</span>`
		if n := strings.Count(out, want); n != 1 || strings.Count(out, "slab-name") != 1 {
			t.Errorf("mobile=%v: the rows carry %d slabs, want the graded one's alone", mobile, n)
		}
	}
}

// The arbitrage pages name a graded copy's slab, under its condition for the
// copy sold and under its price for the one compared with.
func TestArbitNamesTheSlab(t *testing.T) {
	skipWithoutDatastore(t)
	cardID := somePlainCardUUIDs(t, 1)[0]
	// DevMode so render reads templates from disk, and opens every source
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	for _, name := range []string{"Arbitrage", "Global"} {
		if LogPages[name] == nil {
			LogPages[name] = log.New(io.Discard, "", 0)
			t.Cleanup(func() { delete(LogPages, name) })
		}
	}
	stock := func(shorthand string, price float64, slab *mtgban.Slab) mtgban.Seller {
		return mtgban.NewSellerFromInventory(mtgban.InventoryRecord{cardID: {{Conditions: "NM", Price: price, Quantity: 2, URL: "u", Slab: slab}}},
			mtgban.ScraperInfo{Name: shorthand, Shorthand: shorthand, GradedMode: slab != nil})
	}
	withPrices(t, []mtgban.Seller{
		stock("RAW", 10, nil),
		stock("SLAB", 40, &mtgban.Slab{Grader: "PSA", Score: 9}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{cardID: {{Conditions: "NM", BuyPrice: 100, Quantity: 2, URL: "u"}}},
			mtgban.ScraperInfo{Name: "BUY", Shorthand: "BUY"}),
	})
	withConfigCopy(t)
	Config().Stores.GlobalAllowList = []string{"RAW"}
	Config().Stores.GlobalProbeList = []string{"SLAB"}

	const slab = `<span class="arb-slab" title="PSA 9">PSA 9</span>`
	for _, page := range []struct {
		target string
		serve  func(http.ResponseWriter, *http.Request)
		want   int
	}{
		{"/arbit?source=RAW", testSite.Arbit, 0},
		{"/arbit?source=SLAB", testSite.Arbit, 1},
		{"/reverse?source=BUY", testSite.Reverse, 1},
		{"/global?source=RAW&legit=0", testSite.Global, 1},
	} {
		rec := httptest.NewRecorder()
		page.serve(rec, httptest.NewRequest(http.MethodGet, page.target, nil))
		body := rec.Body.String()
		if !strings.Contains(body, `data-arb-id="`+cardID+`"`) {
			t.Errorf("%s: the card is not listed", page.target)
		}
		if n := strings.Count(body, slab); n != page.want {
			t.Errorf("%s: %d rows name the slab, want %d", page.target, n, page.want)
		}
	}
}

func TestCollapseIndex(t *testing.T) {
	tests := []struct {
		name                        string
		entries                     []SearchEntry
		lowShort, marketShort       string
		lowSolo, marketSolo, merged string
		wantOK                      bool
		wantName, wantURL           string
		wantPrice, wantSecondary    float64
	}{
		{
			name:          "both present, low before market",
			entries:       []SearchEntry{{Shorthand: "TCGLow", Price: 1, URL: "tcg-low"}, {Shorthand: "TCGMarket", Price: 2, URL: "tcg-market"}},
			lowShort:      "TCGLow",
			marketShort:   "TCGMarket",
			merged:        "TCG (Low / Market)",
			wantOK:        true,
			wantName:      "TCG (Low / Market)",
			wantURL:       "tcg-low",
			wantPrice:     1,
			wantSecondary: 2,
		},
		{
			name:          "both present, market before low (order independent)",
			entries:       []SearchEntry{{Shorthand: "TCGMarket", Price: 2, URL: "tcg-market"}, {Shorthand: "TCGLow", Price: 1, URL: "tcg-low"}},
			lowShort:      "TCGLow",
			marketShort:   "TCGMarket",
			merged:        "TCG (Low / Market)",
			wantOK:        true,
			wantName:      "TCG (Low / Market)",
			wantURL:       "tcg-low",
			wantPrice:     1,
			wantSecondary: 2,
		},
		{
			name:        "low only keeps its scraper name (empty solo)",
			entries:     []SearchEntry{{Shorthand: "TCGLow", Price: 1, URL: "tcg-low", ScraperName: "TCG Low"}},
			lowShort:    "TCGLow",
			marketShort: "TCGMarket",
			merged:      "TCG (Low / Market)",
			wantOK:      true,
			wantName:    "TCG Low",
			wantURL:     "tcg-low",
			wantPrice:   1,
		},
		{
			name:        "MKM low only renamed to solo label",
			entries:     []SearchEntry{{Shorthand: "MKMLow", Price: 1, URL: "cm-low", ScraperName: "raw"}},
			lowShort:    "MKMLow",
			marketShort: "MKMTrend",
			lowSolo:     "Cardmarket Low",
			marketSolo:  "Cardmarket Trend",
			merged:      "CM (Low / Trend)",
			wantOK:      true,
			wantName:    "Cardmarket Low",
			wantURL:     "cm-low",
			wantPrice:   1,
		},
		{
			name:        "MKM trend only renamed to solo label",
			entries:     []SearchEntry{{Shorthand: "MKMTrend", Price: 2, URL: "cm-trend", ScraperName: "raw"}},
			lowShort:    "MKMLow",
			marketShort: "MKMTrend",
			lowSolo:     "Cardmarket Low",
			marketSolo:  "Cardmarket Trend",
			merged:      "CM (Low / Trend)",
			wantOK:      true,
			wantName:    "Cardmarket Trend",
			wantURL:     "cm-trend",
			wantPrice:   2,
		},
		{
			name:        "duplicate market, no low: first wins and the rest dedupe",
			entries:     []SearchEntry{{Shorthand: "TCGMarket", Price: 2, URL: "m1", ScraperName: "TCG Market"}, {Shorthand: "TCGMarket", Price: 3, URL: "m2", ScraperName: "TCG Market"}},
			lowShort:    "TCGLow",
			marketShort: "TCGMarket",
			merged:      "TCG (Low / Market)",
			wantOK:      true,
			wantName:    "TCG Market",
			wantURL:     "m1",
			wantPrice:   2,
		},
		{
			// The exact shape that caused the cardmarket mislabel: a cardmarket
			// row plus two TCGMarket entries and no TCGLow. Collapsing the TCG
			// pair must yield the tcgplayer row, never the cardmarket one.
			name:        "regression: TCG pair never adopts the cardmarket row",
			entries:     []SearchEntry{{Shorthand: "MKMLow", Price: 328, URL: "cardmarket"}, {Shorthand: "TCGMarket", Price: 866, URL: "tcgplayer", ScraperName: "TCG Market"}, {Shorthand: "TCGMarket", Price: 866, URL: "tcgplayer"}},
			lowShort:    "TCGLow",
			marketShort: "TCGMarket",
			merged:      "TCG (Low / Market)",
			wantOK:      true,
			wantName:    "TCG Market",
			wantURL:     "tcgplayer",
			wantPrice:   866,
		},
		{
			// Same data, collapsing the MKM pair: the cardmarket row keeps its
			// own URL and label.
			name:        "regression: cardmarket row stays cardmarket",
			entries:     []SearchEntry{{Shorthand: "MKMLow", Price: 328, URL: "cardmarket"}, {Shorthand: "TCGMarket", Price: 866, URL: "tcgplayer", ScraperName: "TCG Market"}, {Shorthand: "TCGMarket", Price: 866, URL: "tcgplayer"}},
			lowShort:    "MKMLow",
			marketShort: "MKMTrend",
			lowSolo:     "Cardmarket Low",
			marketSolo:  "Cardmarket Trend",
			merged:      "CM (Low / Trend)",
			wantOK:      true,
			wantName:    "Cardmarket Low",
			wantURL:     "cardmarket",
			wantPrice:   328,
		},
		{
			name:        "neither present",
			entries:     []SearchEntry{{Shorthand: "CK", Price: 5}},
			lowShort:    "TCGLow",
			marketShort: "TCGMarket",
			merged:      "TCG (Low / Market)",
			wantOK:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := collapseIndex(tt.entries, tt.lowShort, tt.marketShort, tt.lowSolo, tt.marketSolo, tt.merged)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if got.ScraperName != tt.wantName {
				t.Errorf("ScraperName = %q, want %q", got.ScraperName, tt.wantName)
			}
			if got.URL != tt.wantURL {
				t.Errorf("URL = %q, want %q", got.URL, tt.wantURL)
			}
			if got.Price != tt.wantPrice {
				t.Errorf("Price = %v, want %v", got.Price, tt.wantPrice)
			}
			if got.Secondary != tt.wantSecondary {
				t.Errorf("Secondary = %v, want %v", got.Secondary, tt.wantSecondary)
			}
		})
	}
}

func TestCollapseSealedEV(t *testing.T) {
	evShorts := []string{"TCGLowEV", "TCGLowSim", "TCGDirectNetEV", "TCGDirectNetSim", "TCGDirectSYPNetEV", "MKMEV", "MKMSim"}

	tests := []struct {
		name     string
		entries  []SearchEntry
		wantLen  int
		wantSeen bool
		check    func(t *testing.T, rows []SearchEntry)
	}{
		{
			name: "EV then sim folds into one row",
			entries: []SearchEntry{
				{Shorthand: "TCGLowEV", ScraperName: "TCG Low EV", Price: 10},
				{Shorthand: "TCGLowSim", ScraperName: "TCG Low Sim", Price: 11, ExtraValues: map[string]float64{"iqr": 1.5}},
			},
			wantLen:  1,
			wantSeen: true,
			check: func(t *testing.T, rows []SearchEntry) {
				if rows[0].Price != 10 || rows[0].Secondary != 11 {
					t.Errorf("Price/Secondary = %v/%v, want 10/11", rows[0].Price, rows[0].Secondary)
				}
				if rows[0].ExtraValues["iqr"] != 1.5 {
					t.Errorf("ExtraValues[iqr] = %v, want 1.5", rows[0].ExtraValues["iqr"])
				}
			},
		},
		{
			name: "sim then EV (order independent within a source)",
			entries: []SearchEntry{
				{Shorthand: "TCGLowSim", ScraperName: "TCG Low Sim", Price: 11},
				{Shorthand: "TCGLowEV", ScraperName: "TCG Low EV", Price: 10},
			},
			wantLen:  1,
			wantSeen: true,
			check: func(t *testing.T, rows []SearchEntry) {
				if rows[0].Price != 10 || rows[0].Secondary != 11 {
					t.Errorf("Price/Secondary = %v/%v, want 10/11", rows[0].Price, rows[0].Secondary)
				}
			},
		},
		{
			name: "Cardmarket EV and Sim fold into one row",
			entries: []SearchEntry{
				{Shorthand: "MKMEV", ScraperName: "Cardmarket EV", Price: 30},
				{Shorthand: "MKMSim", ScraperName: "Cardmarket Sim", Price: 28},
			},
			wantLen:  1,
			wantSeen: true,
			check: func(t *testing.T, rows []SearchEntry) {
				if rows[0].ScraperName != "Cardmarket EV" || rows[0].Price != 30 || rows[0].Secondary != 28 {
					t.Errorf("row = %q %v/%v, want \"Cardmarket EV\" 30/28", rows[0].ScraperName, rows[0].Price, rows[0].Secondary)
				}
			},
		},
		{
			name: "distinct sources stay separate",
			entries: []SearchEntry{
				{Shorthand: "TCGDirectNetEV", ScraperName: "TCG Direct (net) EV", Price: 10},
				{Shorthand: "TCGDirectNetSim", ScraperName: "TCG Direct (net) Sim", Price: 11},
				{Shorthand: "TCGDirectSYPNetEV", ScraperName: "TCG Direct SYP (net) EV", Price: 20},
			},
			wantLen:  2,
			wantSeen: true,
			check: func(t *testing.T, rows []SearchEntry) {
				if rows[0].Price != 10 || rows[0].Secondary != 11 {
					t.Errorf("TCG Direct (net) Price/Secondary = %v/%v, want 10/11", rows[0].Price, rows[0].Secondary)
				}
				if rows[1].Price != 20 || rows[1].Secondary != 0 {
					t.Errorf("TCG Direct SYP (net) Price/Secondary = %v/%v, want 20/0", rows[1].Price, rows[1].Secondary)
				}
			},
		},
		{
			name:     "non-EV shorthands are ignored",
			entries:  []SearchEntry{{Shorthand: "TCGLow", ScraperName: "TCG Low", Price: 5}},
			wantLen:  0,
			wantSeen: false,
			check:    func(t *testing.T, rows []SearchEntry) {},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rows, seen := collapseSealedEV(tt.entries, evShorts)
			if seen != tt.wantSeen {
				t.Errorf("seen = %v, want %v", seen, tt.wantSeen)
			}
			if len(rows) != tt.wantLen {
				t.Fatalf("rows = %d, want %d", len(rows), tt.wantLen)
			}
			tt.check(t, rows)
		})
	}
}

func TestPassthroughIndex(t *testing.T) {
	entries := []SearchEntry{
		{Shorthand: "TCGLow"},
		{Shorthand: "TCGMarket"},
		{Shorthand: "MKMLow"},
		{Shorthand: "MKMTrend"},
		{Shorthand: "EV", ScraperName: "EV alpha"},
		{Shorthand: "CK"},
		{Shorthand: "CT0"},
	}

	consumed := []string{"TCGLow", "TCGMarket", "MKMLow", "MKMTrend", "EV"}
	got := passthroughIndex(entries, consumed)

	want := []string{"CK", "CT0"}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Shorthand != want[i] {
			t.Errorf("entry %d = %q, want %q", i, got[i].Shorthand, want[i])
		}
	}
}

// Each entry and price filter kind, judged against a seller's entry and a
// vendor's: the side-only filters pass the other side's entries untouched,
// and a ratio filter not marked for vendors turns away a seller's entry.
func TestEntryFoundBySide(t *testing.T) {
	seller := mtgban.InventoryEntry{Price: 5, Conditions: "SP", Quantity: 3}
	vendor := mtgban.BuylistEntry{BuyPrice: 2, Conditions: "SP", Quantity: 3, PriceRatio: 40}
	info := mtgban.ScraperInfo{Shorthand: "TST"}

	for _, tc := range []struct {
		name       string
		entries    []FilterEntryElem
		prices     []*FilterPriceElem
		metadata   bool
		unpriced   bool
		wantSeller bool
		wantVendor bool
	}{
		{name: "no filters", wantSeller: true, wantVendor: true},
		{name: "cond:NM", entries: []FilterEntryElem{{Name: "condition", Values: []string{"NM"}}}},
		{name: "-cond:NM", entries: []FilterEntryElem{{Name: "condition", Values: []string{"NM"}, Negate: true}}, wantSeller: true, wantVendor: true},
		{name: "condr:NM", entries: []FilterEntryElem{{Name: "condition", Values: []string{"NM"}, OnlyForSeller: true}}, wantVendor: true},
		{name: "condb:NM", entries: []FilterEntryElem{{Name: "condition", Values: []string{"NM"}, OnlyForVendor: true}}, wantSeller: true},
		{name: "cond<MP", entries: []FilterEntryElem{{Name: "condition_less_than", Values: []string{"MP"}}}},
		{name: "cond>MP", entries: []FilterEntryElem{{Name: "condition_greater_than", Values: []string{"MP"}}}, wantSeller: true, wantVendor: true},
		{name: "qty>5", entries: []FilterEntryElem{{Name: "qty_greater_than", Values: []string{"5"}}}},
		{name: "qty<5", entries: []FilterEntryElem{{Name: "qty_less_than", Values: []string{"5"}}}, wantSeller: true, wantVendor: true},
		{name: "ratio>50", entries: []FilterEntryElem{{Name: "ratio_greater_than", Values: []string{"50"}, OnlyForVendor: true}}, wantSeller: true},
		{name: "ratio>30 on both sides", entries: []FilterEntryElem{{Name: "ratio_greater_than", Values: []string{"30"}}}, wantVendor: true},
		{name: "an index seller's entry", entries: []FilterEntryElem{{Name: "condition", Values: []string{"NM"}}}, metadata: true, wantSeller: true},
		{name: "price>6", prices: []*FilterPriceElem{{Name: "price_greater_than", Value: 6, OnlyForSeller: true}}, wantVendor: true},
		{name: "buy_price>3", prices: []*FilterPriceElem{{Name: "buy_price_greater_than", Value: 3, OnlyForVendor: true}}, wantSeller: true},
		{name: "price<6 elsewhere", prices: []*FilterPriceElem{{Name: "price_less_than", Value: 6, ApplyTo: []string{"OTHER"}}}, wantSeller: true, wantVendor: true},
		{name: "no price", unpriced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := SearchConfig{EntryFilters: tc.entries, PriceFilters: tc.prices}
			s, v := seller, vendor
			if tc.unpriced {
				s.Price, v.BuyPrice = math.NaN(), math.Inf(1)
			}
			sinfo := info
			sinfo.MetadataOnly = tc.metadata

			got := sellerEntryFound(currentPrices(), sinfo, "card", s, &config)
			if got != tc.wantSeller {
				t.Errorf("seller entry found %v, want %v", got, tc.wantSeller)
			}
			got = vendorEntryFound(currentPrices(), info, "card", v, &config)
			if got != tc.wantVendor {
				t.Errorf("vendor entry found %v, want %v", got, tc.wantVendor)
			}
		})
	}
}

// Judging an entry allocates nothing, filters and all: the presence pass
// judges every entry of every card a search finds.
func TestEntryFoundAllocatesNothing(t *testing.T) {
	seller := mtgban.InventoryEntry{Price: 5, Conditions: "SP", Quantity: 3}
	vendor := mtgban.BuylistEntry{BuyPrice: 2, Conditions: "SP", Quantity: 3, PriceRatio: 40}
	info := mtgban.ScraperInfo{Shorthand: "TST"}
	config := SearchConfig{
		EntryFilters: []FilterEntryElem{
			{Name: "condition", Values: []string{"NM", "SP"}},
			{Name: "ratio_greater_than", Values: []string{"50"}, OnlyForVendor: true},
		},
		PriceFilters: []*FilterPriceElem{
			{Name: "price_greater_than", Value: 1, OnlyForSeller: true},
			{Name: "buy_price_greater_than", Value: 1, OnlyForVendor: true},
		},
	}

	allocs := testing.AllocsPerRun(100, func() {
		sellerEntryFound(currentPrices(), info, "card", seller, &config)
		vendorEntryFound(currentPrices(), info, "card", vendor, &config)
	})
	if allocs != 0 {
		t.Errorf("judging a seller's and a vendor's entry allocates %v times", allocs)
	}
}

func TestPromoTypeMatches(t *testing.T) {
	if len(backend().AllPromoTypes) == 0 {
		t.Skip("no datastore")
	}

	// An exact token answers alone: asking for "metal" is not asking for
	// every type with "metal" inside it.
	if got := promoTypeMatches(backend(), "metal"); !slices.Equal(got, []string{"metal"}) {
		t.Errorf("promoTypeMatches(metal) = %v, want just [metal]", got)
	}

	// A promo type is a token that gave up its spaces so it could be typed
	// into a search; the query gives up the same ones on the way in.
	if got := promoTypeMatches(backend(), "cosmic foil"); !slices.Equal(got, []string{"cosmicfoil"}) {
		t.Errorf("promoTypeMatches(cosmic foil) = %v, want [cosmicfoil]", got)
	}

	// Failing an exact token, everything carrying the query comes back.
	got := promoTypeMatches(backend(), "confetti")
	if !slices.Contains(got, "confettifoil") {
		t.Errorf("promoTypeMatches(confetti) = %v, want it to reach confettifoil", got)
	}

	// Two characters sit inside most of the list, so they only match exactly.
	if got := promoTypeMatches(backend(), "fo"); len(got) != 0 {
		t.Errorf("promoTypeMatches(fo) = %v, want nothing for a query that short", got)
	}
	if got := promoTypeMatches(backend(), ""); len(got) != 0 {
		t.Errorf("promoTypeMatches(empty) = %v, want nothing", got)
	}
}

func TestSetCodeMatches(t *testing.T) {
	if len(backend().GetAllSets()) == 0 {
		t.Skip("no datastore")
	}

	if got := setCodeMatches(backend(), "LEA"); !slices.Equal(got, []string{"LEA"}) {
		t.Errorf("setCodeMatches(LEA) = %v, want just [LEA]", got)
	}

	// A word from a set's name reaches every set carrying it.
	got := setCodeMatches(backend(), "kamigawa")
	if len(got) < 2 || !slices.Contains(got, "CHK") || !slices.Contains(got, "NEO") {
		t.Errorf("setCodeMatches(kamigawa) = %v, want it to reach at least CHK and NEO", got)
	}

	if got := setCodeMatches(backend(), "xy"); len(got) != 0 {
		t.Errorf("setCodeMatches(xy) = %v, want nothing for a query that short", got)
	}
	if got := setCodeMatches(backend(), "notathing"); len(got) != 0 {
		t.Errorf("setCodeMatches(notathing) = %v, want nothing", got)
	}
}

// The fallback answers a name that matched nothing, in the order a searcher is
// likely to have meant it, and declines the cases where the query already said
// what it wanted.
func TestSearchFallback(t *testing.T) {
	skipWithoutDatastore(t)

	t.Run("a treatment", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "confetti", nil, nil, nil)
		if _, err := searchAndFilter(currentDatastore(), currentPrices(), config); err == nil {
			t.Skip("a card is named confetti here; the fallback would not run")
		}
		keys := searchFallback(currentDatastore(), currentPrices(), config)
		if len(keys) == 0 {
			t.Fatal("want the cards printed as confettifoil")
		}
		for _, key := range keys {
			co, err := backend().GetUUID(key)
			if err != nil {
				continue
			}
			if !co.HasPromoType("confettifoil") {
				t.Fatalf("%s (%s) carries %v, not the treatment searched for", co.Name, co.SetCode, co.PromoTypes)
			}
		}
	})

	t.Run("a set", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "kamigawa", nil, nil, nil)
		if _, err := searchAndFilter(currentDatastore(), currentPrices(), config); err == nil {
			t.Skip("a card is named kamigawa here; the fallback would not run")
		}
		keys := searchFallback(currentDatastore(), currentPrices(), config)
		if len(keys) == 0 {
			t.Fatal("want the cards in the Kamigawa sets")
		}
		wanted := setCodeMatches(backend(), "kamigawa")
		for _, key := range keys {
			co, err := backend().GetUUID(key)
			if err != nil {
				continue
			}
			if !slices.Contains(wanted, co.SetCode) {
				t.Fatalf("%s came from %s, which is not one of %v", co.Name, co.SetCode, wanted)
			}
		}
	})

	t.Run("a name that means nothing", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "notathing", nil, nil, nil)
		if keys := searchFallback(currentDatastore(), currentPrices(), config); len(keys) != 0 {
			t.Errorf("got %d results, want the search to give up", len(keys))
		}
	})

	t.Run("a query that already named a set", func(t *testing.T) {
		// "s:LEA kamigawa" asked about LEA. Answering with every Kamigawa set
		// would throw away the part the searcher did say.
		config := parseSearchOptionsNG(backend(), currentPrices(), "s:LEA kamigawa", nil, nil, nil)
		if keys := searchFallback(currentDatastore(), currentPrices(), config); len(keys) != 0 {
			t.Errorf("got %d results, want the named set to stand", len(keys))
		}
	})

	t.Run("a hashing search names its own cards", func(t *testing.T) {
		config := SearchConfig{SearchMode: "hashing", CleanQuery: "kamigawa"}
		if keys := searchFallback(currentDatastore(), currentPrices(), config); len(keys) != 0 {
			t.Errorf("got %d results, want the fallback to stand aside", len(keys))
		}
	})
}

// storeNameCell reads the store named on each price row, locked or not.
var storeNameCell = regexp.MustCompile(`class="store-name[^"]*"[^>]*>([^<]+)<`)

// Only a signed-in user may reorder each card's stores or use the stores that
// are not affiliates: logged out, the stores are listed by name whatever the
// listing priority cookie asks for, the other stores locked or, under
// search_hide_non_affiliates, left out. The server-side modal data (the settings body's own render pins the
// markup in TestSettingsBodyDrawsListingLocked) marks the pills locked rather
// than bound to that cookie.
func TestListingPriorityNeedsASignature(t *testing.T) {
	signingEnabled(t, true)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}

	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}})
	uuid := "FIXTUREA-1"

	// Name order and price order disagree on both sides.
	var sellers []mtgban.Seller
	var vendors []mtgban.Vendor
	for _, store := range []struct {
		name       string
		retail     float64
		buy        float64
		shorthands [2]string
	}{
		{"Alpha", 20, 10, [2]string{"ZZA", "ZZC"}},
		{"Beta", 10, 20, [2]string{"ZZB", "ZZD"}},
		{"Gamma", 15, 15, [2]string{"ZZE", "ZZF"}},
	} {
		inventory := mtgban.InventoryRecord{}
		err := inventory.Add(uuid, &mtgban.InventoryEntry{Conditions: "NM", Price: store.retail, Quantity: 1, URL: "https://example.test"})
		if err != nil {
			t.Fatal(err)
		}
		buylist := mtgban.BuylistRecord{}
		err = buylist.Add(uuid, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: store.buy, Quantity: 1, URL: "https://example.test"})
		if err != nil {
			t.Fatal(err)
		}
		sellers = append(sellers, mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Name: store.name + " Seller", Shorthand: store.shorthands[0]}))
		vendors = append(vendors, mtgban.NewVendorFromBuylist(buylist, mtgban.ScraperInfo{Name: store.name + " Vendor", Shorthand: store.shorthands[1]}))
	}
	s := fixtureSite(t, b, sellers, vendors)

	prevAffiliates := affiliatesPtr.Load()
	t.Cleanup(func() { affiliatesPtr.Store(prevAffiliates) })
	affiliatesPtr.Store(&AffiliatesConfig{List: []string{"ZZA", "ZZB"}, BuylistList: []string{"ZZC", "ZZD"}})

	for _, tc := range []struct {
		name       string
		sig        string
		hide       bool
		sellers    []string
		vendors    []string
		lockedRows int
		locked     bool
	}{
		{"logged out", "", false, []string{"Alpha Seller", "Beta Seller", "Gamma Seller"}, []string{"Alpha Vendor", "Beta Vendor", "Gamma Vendor"}, 2, true},
		{"logged out, hiding", "", true, []string{"Alpha Seller", "Beta Seller"}, []string{"Alpha Vendor", "Beta Vendor"}, 0, true},
		{"signed in, hiding", grantSig(t), true, []string{"Beta Seller", "Gamma Seller", "Alpha Seller"}, []string{"Beta Vendor", "Gamma Vendor", "Alpha Vendor"}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withConfigCopy(t)
			Config().SearchHideNonAffiliates = tc.hide
			req := httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(uuid), nil)
			req.AddCookie(&http.Cookie{Name: "SearchListingPriority", Value: "prices"})
			if tc.sig != "" {
				req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: tc.sig})
			}
			rec := httptest.NewRecorder()
			s.Search(rec, req)
			page := rec.Body.String()

			var gotSellers, gotVendors []string
			for _, match := range storeNameCell.FindAllStringSubmatch(page, -1) {
				name := strings.TrimSpace(match[1])
				switch {
				case strings.HasSuffix(name, " Seller"):
					gotSellers = append(gotSellers, name)
				case strings.HasSuffix(name, " Vendor"):
					gotVendors = append(gotVendors, name)
				}
			}
			if !slices.Equal(gotSellers, tc.sellers) {
				t.Errorf("retail rows %q, want %q (%d bytes)", gotSellers, tc.sellers, len(page))
			}
			if !slices.Equal(gotVendors, tc.vendors) {
				t.Errorf("buylist rows %q, want %q", gotVendors, tc.vendors)
			}
			if n := strings.Count(page, "price-row-locked"); n != tc.lockedRows {
				t.Errorf("%d locked rows, want %d", n, tc.lockedRows)
			}

			if v := settingsModalData(s, req); v.ListingLocked != tc.locked {
				t.Errorf("ListingLocked = %v, want %v", v.ListingLocked, tc.locked)
			}
		})
	}
}

// A logged-out reader gets the stores that are not affiliates locked or,
// with hide, removed, along with a condition only they price: a side left
// with nothing must be empty for the page to say there are no offers.
func TestGateNonAffiliates(t *testing.T) {
	offers := func() map[mtgban.Condition][]SearchEntry {
		return map[mtgban.Condition][]SearchEntry{
			"INDEX": {{Shorthand: "TCGLow"}},
			"NM":    {{Shorthand: "AFF"}, {Shorthand: "OTHER"}},
			"SP":    {{Shorthand: "OTHER"}},
		}
	}

	locked := offers()
	gateNonAffiliates(locked, []string{"AFF"}, false)
	for cond, want := range map[mtgban.Condition][]bool{"INDEX": {false}, "NM": {false, true}, "SP": {true}} {
		var got []bool
		for _, entry := range locked[cond] {
			got = append(got, entry.Locked)
		}
		if !slices.Equal(got, want) {
			t.Errorf("locking: %s rows locked %v, want %v", cond, got, want)
		}
	}

	hidden := offers()
	gateNonAffiliates(hidden, []string{"AFF"}, true)
	got := map[mtgban.Condition][]string{}
	for cond, entries := range hidden {
		for _, entry := range entries {
			got[cond] = append(got[cond], entry.Shorthand)
		}
	}
	want := map[mtgban.Condition][]string{"INDEX": {"TCGLow"}, "NM": {"AFF"}}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("hiding: offers %v, want %v", got, want)
	}

	none := map[mtgban.Condition][]SearchEntry{"NM": {{Shorthand: "OTHER"}}}
	gateNonAffiliates(none, []string{"AFF"}, true)
	if len(none) != 0 {
		t.Errorf("hiding every store left %v, want no conditions", none)
	}
}

// The credit market sort ranks a store with no credit, or no market rate
// for its credit, by its cash offer rather than sinking it to the bottom.
func TestBuylistMarketSortFallsBackToCash(t *testing.T) {
	entries := []SearchEntry{
		{ScraperName: "Cool Stuff Inc", Price: 14, Credit: 17.50, MarketCredit: 15.40},
		{ScraperName: "Card Kingdom", Price: 14, Credit: 18.20, MarketCredit: 14.92},
		{ScraperName: "ABU Games (credit)", Price: 24, Credit: 24, MarketCredit: 14.88},
		{ScraperName: "Star City Games", Price: 12, Credit: 15.60, MarketCredit: 13.26},
		{ScraperName: "ABU Games", Price: 12.40},
		{ScraperName: "Game Nerdz", Price: 20.81, Credit: 26.01},
		{ScraperName: "Hareruya", Price: 9.51},
		{ScraperName: "Strike Zone", Price: 15},
		{ScraperName: "TCG Direct (net)", Price: 30.94},
		{ScraperName: "Vegas Singles", Price: 22.06},
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].marketValue() > entries[j].marketValue()
	})

	var got []string
	for _, entry := range entries {
		got = append(got, entry.ScraperName)
	}
	want := []string{
		"TCG Direct (net)", "Vegas Singles", "Game Nerdz", "Cool Stuff Inc",
		"Strike Zone", "Card Kingdom", "ABU Games (credit)", "Star City Games",
		"ABU Games", "Hareruya",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The index section links a marketplace it has no price from, which is worth
// offering only where the site carries that marketplace at all.
func TestSearchLinksOnlyTheMarketplacesItCarries(t *testing.T) {
	skipWithoutDatastore(t)
	uuid := backend().GetUUIDs()[0]

	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}

	stock := mtgban.InventoryRecord{}
	stock.Add(uuid, &mtgban.InventoryEntry{Conditions: "NM", Price: 1.5, Quantity: 1, URL: "https://example.test"})

	search := func(t *testing.T, families ...string) string {
		t.Helper()

		// One stocked seller so the search has a result to render, plus a
		// reference seller per marketplace under test.
		sellers := []mtgban.Seller{mtgban.NewSellerFromInventory(stock,
			mtgban.ScraperInfo{Name: "CK", Shorthand: "CK"})}
		for _, family := range families {
			sellers = append(sellers, mtgban.NewSellerFromInventory(mtgban.InventoryRecord{},
				mtgban.ScraperInfo{Name: family, Shorthand: family, Family: family, MetadataOnly: true}))
		}
		withPrices(t, sellers, currentPrices().vendors)

		rec := httptest.NewRecorder()
		testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(uuid), nil))
		return rec.Body.String()
	}

	out := search(t)
	if strings.Contains(out, ">TCGplayer<") || strings.Contains(out, ">CardMarket<") {
		t.Error("a site carrying neither marketplace linked one anyway")
	}

	out = search(t, "TCG")
	if !strings.Contains(out, ">TCGplayer<") {
		t.Error("a site carrying TCGplayer did not link it")
	}
	if strings.Contains(out, ">CardMarket<") {
		t.Error("a site carrying no Cardmarket linked it anyway")
	}
}

// A request can raise more than one notice: a chart roster cut to the cap,
// then a search that finds nothing or too much, with the transfer it cuts,
// then a chart with no data.
// The page shows every one, in the order raised, each on its own line.
func TestSearchPageShowsEveryNotice(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}

	set, err := backend().GetSet("M10")
	if err != nil {
		t.Skip("no M10")
	}
	var ids []string
	for _, card := range set.Cards {
		ids = append(ids, card.UUID)
		if len(ids) == 11 {
			break
		}
	}
	if len(ids) < 11 {
		t.Skip("M10 has too few cards")
	}
	eleven := strings.Join(ids, ",")
	unmatched := "00000000-0000-0000-0000-000000000000"

	capped := "Charts show up to 10 cards; the extras were left off."
	dropped := "One of the charted cards could not be matched to a printing and was left out."
	for _, probe := range []struct {
		name   string
		page   string
		mobile bool
		want   []string
	}{
		{"a capped roster and a search that finds nothing", "/search?q=zzzqx&chart=" + eleven, false, []string{capped, NoCardsMessage}},
		{"a capped roster and a search that finds too much", "/search?q=" + url.QueryEscape("t:creature") + "&chart=" + eleven, false, []string{capped, TooManyMessage, TransferCutMessage}},
		{"on a phone, a capped roster and a search that finds too much", "/search?q=" + url.QueryEscape("t:creature") + "&chart=" + eleven, true, []string{capped, TooManyMessage, TransferCutMessage}},
		{"a capped roster, an unmatched card and no chart data", "/search?chart=" + strings.Join(ids[:9], ",") + "," + unmatched + "," + strings.Join(ids[9:], ","), false, []string{capped, dropped, "No chart data available"}},
		{"a capped roster in the chart picker with a pinned bar that finds nothing", "/search?modal=1&scope=" + url.QueryEscape("s:LEA cn:99999") + "&chart=" + eleven, true, []string{capped, NoResultsMessage}},
	} {
		req := httptest.NewRequest(http.MethodGet, probe.page, nil)
		if probe.mobile {
			req.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
		}
		w := httptest.NewRecorder()
		testSite.Search(w, req)

		want := strings.Join(probe.want, "<br>")
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: the page does not show %q", probe.name, want)
		}
	}
}

// A sealed page can list several products whose simulated values spread
// too widely. It cautions once, after what the request raised before it.
func TestSealedCautionShowsOnce(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	keepScrapers(t)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}

	set, err := backend().GetSet("M10")
	if err != nil || len(set.SealedProduct) < 2 || len(set.Cards) < 11 {
		t.Skip("M10 lacks the products or cards this needs")
	}
	var cards []string
	for _, card := range set.Cards[:11] {
		cards = append(cards, card.UUID)
	}
	products := []string{set.SealedProduct[0].UUID, set.SealedProduct[1].UUID}

	// Both products carry a sealed EV row, and the simulation behind it
	// spreads past IQRThreshold.
	now := time.Now()
	priced := func(price, iqr float64) mtgban.InventoryRecord {
		inventory := mtgban.InventoryRecord{}
		for _, id := range products {
			entry := &mtgban.InventoryEntry{Conditions: "NM", Price: price, Quantity: 1}
			if iqr > 0 {
				entry.ExtraValues = map[string]float64{"iqr": iqr}
			}
			inventory.Add(id, entry)
		}
		return inventory
	}
	info := func(shorthand, name string) mtgban.ScraperInfo {
		return mtgban.ScraperInfo{Shorthand: shorthand, Name: name, SealedMode: true, MetadataOnly: true, InventoryTimestamp: &now}
	}
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(priced(60, 0), info("TCGLowEV", "TCG Low EV")),
		mtgban.NewSellerFromInventory(priced(58, IQRThreshold+50), info("TCGLowSim", "TCG Low Sim")),
	}
	withPrices(t, sellers, currentPrices().vendors)
	withScraperIndex(t, buildScraperIndex(map[string]map[string][]string{"sealed_ev": {"retail": {"TCGLowEV", "TCGLowSim"}}}))

	page := "/sealed?q=" + url.QueryEscape("s:M10") + "&chart=" + strings.Join(cards, ",")
	w := httptest.NewRecorder()
	testSite.Search(w, httptest.NewRequest(http.MethodGet, page, nil))
	body := w.Body.String()

	capped := "Charts show up to 10 cards; the extras were left off."
	caution := "CAUTION - This search includes products with a high IQR, please check the FAQs to understand how it may impact the computed values"
	shown := strings.Count(body, caution)
	if shown != 1 {
		t.Errorf("the caution shows %d times, want once", shown)
	}
	if !strings.Contains(body, capped+"<br>"+caution) {
		t.Error("the caution does not follow the cap note")
	}
}

// A roster's dropped cards are counted in the notice, or named as one.
func TestChartIDsDroppedNotice(t *testing.T) {
	for _, c := range []struct {
		dropped, total int
		why, want      string
	}{
		{1, 3, "failed to load", "One of the charted cards failed to load and was left out."},
		{2, 3, "failed to load", "2 of the 3 charted cards failed to load and were left out."},
		{1, 2, "could not be matched to a printing", "One of the charted cards could not be matched to a printing and was left out."},
		{10, 10, "could not be matched to a printing", "10 of the 10 charted cards could not be matched to a printing and were left out."},
	} {
		got := chartIDsDroppedNotice(c.dropped, c.total, c.why)
		if got != c.want {
			t.Errorf("%d of %d %s: %q, want %q", c.dropped, c.total, c.why, got, c.want)
		}
	}
}

// A phone pages search results at 25: the 100-result page was 2.6 MB of
// HTML with 3,871 vendor rows, and the phone profile spent two seconds
// laying it out.
func TestSearchPageSizeFollowsTheLayout(t *testing.T) {
	desktop := httptest.NewRequest(http.MethodGet, "/search?q=s:LEB", nil)
	if got := searchPageSize(desktop); got != MaxSearchResults {
		t.Errorf("desktop page size %d, want %d", got, MaxSearchResults)
	}
	phone := httptest.NewRequest(http.MethodGet, "/search?q=s:LEB", nil)
	phone.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
	if got := searchPageSize(phone); got != MaxSearchResultsMobile {
		t.Errorf("phone page size %d, want %d", got, MaxSearchResultsMobile)
	}
}

// One link shows one slice of the results on a phone, on a desktop and in
// its unfurl: a page index reads at the size the link names, and at 100
// when it names none, as every link without one was written.
func TestOrderSearchKeysPagesOneSliceEverywhere(t *testing.T) {
	ds := &datastore{backend: &matcher.Backend{}}
	for _, tc := range []struct {
		query      string
		start, end int
		pageSize   int
	}{
		{"", 0, 25, 25},
		{"?p=3&ps=25", 50, 75, 25},
		{"?p=3", 200, 300, 0},
		{"?p=3&ps=100", 200, 300, 0},
		{"?p=3&ps=7", 200, 300, 0},
	} {
		for _, mobile := range []bool{true, false} {
			if tc.query == "" && !mobile {
				continue
			}
			r := httptest.NewRequest(http.MethodGet, "/search"+tc.query, nil)
			if mobile {
				r.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
			}
			var result searchResults
			for i := range 400 {
				result.keys = append(result.keys, fmt.Sprintf("k%03d", i))
			}
			shown := orderSearchKeys(r, ds, currentPrices(), result, nil, "chrono", false)
			if !slices.Equal(shown.keys, result.keys[tc.start:tc.end]) {
				t.Errorf("%q mobile=%v: shows %d cards, want %d-%d", tc.query, mobile, len(shown.keys), tc.start+1, tc.end)
			}
			if shown.pagination.PageSize != tc.pageSize {
				t.Errorf("%q mobile=%v: links name size %d, want %d", tc.query, mobile, shown.pagination.PageSize, tc.pageSize)
			}
		}
	}

	// The links carry the size the page was cut at, on either layout
	for _, mobile := range []bool{false, true} {
		pv := PageVars{
			UserNav:    &NavElem{Short: "b"},
			Pagination: Pagination{TotalIndex: 16, CurrentIndex: 3, PrevIndex: 2, NextIndex: 4, PageSize: 25},
			SearchVars: SearchVars{AllKeys: []string{"a"}, SearchRan: true, SearchQuery: "x", SearchSort: "chrono", TotalUnique: 400},
		}
		if !strings.Contains(renderPage(t, "search.html", mobile, pv), "&p=4&ps=25&") {
			t.Errorf("mobile=%v: the next page link does not name its size", mobile)
		}
	}
}

// poolSearch runs a query as the search page does, with the given pinned
// bar and tab, and returns its keys sorted, or the error.
func poolSearch(t *testing.T, query, scope string, sealed bool) ([]string, error) {
	t.Helper()
	ds := currentDatastore()
	config := parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil)
	applySearchScope(&config, scopeConfig(ds, currentPrices(), scope, false, false))
	if sealed {
		config.SearchMode = "sealed"
	}
	keys, err := searchAndFilter(ds, currentPrices(), config)
	if err != nil {
		return nil, err
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

func mustPoolSearch(t *testing.T, query string) []string {
	t.Helper()
	keys, err := poolSearch(t, query, "", false)
	if err != nil {
		t.Fatalf("%q: %v", query, err)
	}
	if len(keys) == 0 {
		t.Fatalf("%q: no keys", query)
	}
	return keys
}

// aProductWithBothParts finds a sealed product that has guaranteed cards
// and a random part, so all three contents readings mean something.
func aProductWithBothParts(t *testing.T) string {
	t.Helper()
	b := backend()
	for _, uuid := range b.GetSealedUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil {
			continue
		}
		if sealed.HasDecklist(b, co.SetCode, co.UUID) && sealed.IsRandom(b, co.SetCode, co.UUID) {
			return co.Name
		}
	}
	t.Skip("no product with both a fixed and a random part")
	return ""
}

// A set pool is the set filter; a product pool is the contents filter; a
// subquery pool is the subquery's own filters. Same keys either way.
func TestPoolEqualsFilters(t *testing.T) {
	skipWithoutDatastore(t)
	product := aProductWithBothParts(t)

	tests := []struct{ pooled, plain string }{
		{"r:mythic in:CMR", "r:mythic s:CMR"},
		{"r:mythic in:(s:CMR)", "r:mythic s:CMR"},
		// A negated rarity keeps most of a product, whatever it holds.
		{`in:"` + product + `"`, `contents:"` + product + `"`},
		{`-r:mythic in:"` + product + `"`, `-r:mythic contents:"` + product + `"`},
		{"s:CMR in:(sm:any dragon)", "sm:any dragon s:CMR"},
		{"in:(s:CMR) in:(r:rare)", "s:CMR r:rare"},
		{"sm:any dragon in:CMR", "sm:any dragon s:CMR"},
		// What a product can hold minus what it always holds is variable:.
		{`contents:"` + product + `" -in:(decklist:"` + product + `")`, `variable:"` + product + `"`},
		// Store and price terms in a subquery do not shape membership.
		{"r:mythic in:(s:CMR store:CK price>1000)", "r:mythic in:(s:CMR)"},
		// A negated empty pool excludes nothing.
		{"r:mythic s:CMR -in:(s:CMR cn:99999)", "r:mythic s:CMR"},
	}
	for _, tt := range tests {
		pooled := mustPoolSearch(t, tt.pooled)
		plain := mustPoolSearch(t, tt.plain)
		if !slices.Equal(pooled, plain) {
			t.Errorf("%q gave %d keys, %q gave %d", tt.pooled, len(pooled), tt.plain, len(plain))
		}
	}
}

// The pinned bar carries a pool like any filter, and a pool alone seeds.
func TestPoolPinned(t *testing.T) {
	skipWithoutDatastore(t)

	pinned, err := poolSearch(t, "r:mythic", "in:(s:CMR)", false)
	if err != nil {
		t.Fatal(err)
	}
	plain := mustPoolSearch(t, "r:mythic s:CMR")
	if !slices.Equal(pinned, plain) {
		t.Errorf("pinned pool gave %d keys, plain %d", len(pinned), len(plain))
	}

	alone, err := poolSearch(t, "", "in:(s:CMR)", false)
	if err != nil {
		t.Fatal(err)
	}
	set := mustPoolSearch(t, "s:CMR")
	if !slices.Equal(alone, set) {
		t.Errorf("pool alone gave %d keys, the set %d", len(alone), len(set))
	}
}

// On the sealed tab a pool with no mode of its own names products.
func TestPoolSealedInherits(t *testing.T) {
	skipWithoutDatastore(t)

	pooled, err := poolSearch(t, "in:CMR", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(pooled) == 0 || containsSingles(backend(), pooled) {
		t.Fatalf("sealed pool gave %d keys with a single among them", len(pooled))
	}
	plain, err := poolSearch(t, "s:CMR", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pooled, plain) {
		t.Errorf("sealed pool gave %d keys, s:CMR on the sealed tab %d", len(pooled), len(plain))
	}
}

// On the sealed tab a product pool names the products inside it, never its cards.
func TestPoolSealedProduct(t *testing.T) {
	skipWithoutDatastore(t)
	product := aProductWithBothParts(t)

	pooled, err := poolSearch(t, "in:\""+product+"\"", "", true)
	plain, perr := poolSearch(t, "contents:\""+product+"\"", "", true)
	if perr == nil && len(plain) > 0 {
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(pooled, plain) {
			t.Errorf("sealed product pool gave %d keys, contents: %d", len(pooled), len(plain))
		}
		if containsSingles(backend(), pooled) {
			t.Error("sealed product pool holds a single")
		}
	} else if !errors.Is(err, errEmptyPool) {
		t.Errorf("sealed product pool with no products: %v, want errEmptyPool", err)
	}
}

// A game whose default mode is any still inherits the sealed tab.
func TestPoolDefaultModeInherits(t *testing.T) {
	skipWithoutDatastore(t)

	sub := parseSearchOptionsNG(backend(), currentPrices(), "s:CMR", nil, nil, nil)
	sub.SearchMode = "any"
	sub.DefaultMode = true
	config := SearchConfig{SearchMode: "sealed", CardFilters: []FilterElem{{Name: "pool", Pool: &sub}}}
	keys, err := searchAndFilter(currentDatastore(), currentPrices(), config)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) == 0 || containsSingles(backend(), keys) {
		t.Fatalf("default-mode pool gave %d keys with a single among them", len(keys))
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	want := slices.Clone(backend().GetSealedUUIDsInSet("CMR"))
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		t.Errorf("default-mode pool gave %d keys, CMR's sealed products %d", len(keys), len(want))
	}
}

// A contents: search is mixed, and a pool under it keeps nested products.
func TestPoolInheritsMixed(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()

	// A CMR product whose contents hold a CMR product, so mixed shows.
	for _, uuid := range b.GetSealedUUIDsInSet("CMR") {
		co, err := b.GetUUID(uuid)
		if err != nil {
			continue
		}
		plain, err := poolSearch(t, "contents:\""+co.Name+"\" s:CMR", "", false)
		if err != nil || !slices.ContainsFunc(plain, func(id string) bool {
			c, err := b.GetUUID(id)
			return err == nil && c.Sealed
		}) {
			continue
		}
		pooled, err := poolSearch(t, "contents:\""+co.Name+"\" in:CMR", "", false)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(pooled, plain) {
			t.Errorf("%s: in:CMR gave %d keys, s:CMR %d", co.Name, len(pooled), len(plain))
		}
		return
	}
	t.Skip("no CMR product holds another CMR product")
}

// A positive pool holding nothing answers nothing, as a name no card
// carries does.
func TestPoolEmpty(t *testing.T) {
	skipWithoutDatastore(t)

	_, err := poolSearch(t, "r:mythic in:(s:CMR cn:99999)", "", false)
	if !errors.Is(err, errEmptyPool) {
		t.Errorf("empty pool: %v, want errEmptyPool", err)
	}
}

// A decklist search names its own uuids and copies; a pool filters them
// and never replaces them as the seed.
func TestPoolKeepsDecklistCopies(t *testing.T) {
	skipWithoutDatastore(t)
	product := aProductWithBothParts(t)
	ds := currentDatastore()

	config := parseSearchOptionsNG(ds.backend, currentPrices(), `decklist:"`+product+`"`, nil, nil, nil)
	deck, err := searchAndFilter(ds, currentPrices(), config)
	if err != nil || len(deck) == 0 {
		t.Fatalf("decklist: %d keys, %v", len(deck), err)
	}
	co, err := ds.backend.GetUUID(deck[0])
	if err != nil {
		t.Fatal(err)
	}

	config = parseSearchOptionsNG(ds.backend, currentPrices(), `decklist:"`+product+`" in:`+co.SetCode, nil, nil, nil)
	pooled, err := searchAndFilter(ds, currentPrices(), config)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, uuid := range deck {
		if c, err := ds.backend.GetUUID(uuid); err == nil && c.SetCode == co.SetCode {
			want = append(want, uuid)
		}
	}
	if !slices.Equal(pooled, want) {
		t.Errorf("pooled decklist %d keys, want %d with repeats kept", len(pooled), len(want))
	}
}

// The seed only spares the walk over every uuid: the contents filter still
// decides, so a seeded contents: search answers exactly what the full walk
// did, for every product that has a decklist. A product that differs is a
// data quirk to report, not a reason to loosen this.
func TestContentsSeedMatchesFullWalk(t *testing.T) {
	t.Parallel()
	skipWithoutDatastore(t)
	b := backend()

	all := append(slices.Clone(b.GetUUIDs()), b.GetSealedUUIDs()...)
	checked := 0
	// A stride spreads them across the sets rather than the first few. Only
	// some products qualify, so it takes more steps than there are checks.
	products := b.GetSealedUUIDs()
	stride := max(1, len(products)/90)
	for i := 0; i < len(products); i += stride {
		co, err := b.GetUUID(products[i])
		if err != nil || !sealed.HasDecklist(b, co.SetCode, co.UUID) {
			continue
		}
		config := parseSearchOptionsNG(b, currentPrices(), `contents:"`+co.Name+`"`, nil, nil, nil)
		if len(config.CardFilters) != 1 || config.CardFilters[0].Name != "contents" {
			continue // the name resolved to several products or none
		}
		seed, ok := contentsSeedUUIDs(currentDatastore().sources, config.SearchMode, config.CardFilters)
		if !ok {
			t.Errorf("%s: no seed", co.Name)
			continue
		}
		got := filterUUIDs(b, currentPrices(), seed, config.CardFilters)
		want := filterUUIDs(b, currentPrices(), all, config.CardFilters)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(slices.Compact(got), slices.Compact(want)) {
			t.Errorf("%s: seeded %d keys, full walk %d", co.Name, len(got), len(want))
		}
		checked++
		if checked == 50 {
			break
		}
	}
	if checked == 0 {
		t.Skip("no product with a decklist")
	}
}

// contents: alone, with no name, goes through the seed.
func TestContentsSeedUsed(t *testing.T) {
	skipWithoutDatastore(t)
	product := aProductWithBothParts(t)

	config := parseSearchOptionsNG(backend(), currentPrices(), `contents:"`+product+`"`, nil, nil, nil)
	seed, ok := contentsSeedUUIDs(currentDatastore().sources, config.SearchMode, config.CardFilters)
	if !ok || len(seed) == 0 {
		t.Fatalf("seed: ok=%v len=%d", ok, len(seed))
	}
	if len(seed) >= len(backend().GetUUIDs()) {
		t.Errorf("seed is %d uuids, no smaller than the datastore", len(seed))
	}
	// A negated contents filter bounds nothing.
	config = parseSearchOptionsNG(backend(), currentPrices(), `-contents:"`+product+`"`, nil, nil, nil)
	if _, ok := contentsSeedUUIDs(currentDatastore().sources, config.SearchMode, config.CardFilters); ok {
		t.Error("a negated contents filter seeded")
	}
}

// The three-way contents switch swaps the mode word outside any pool, so
// a contents: inside a pool is left alone.
func TestContentsViewsSkipPools(t *testing.T) {
	skipWithoutDatastore(t)
	product := aProductWithBothParts(t)
	b := backend()

	query := `in:(contents:"` + product + `") variable:"` + product + `"`
	config := parseSearchOptionsNG(b, currentPrices(), query, nil, nil, nil)
	views := contentsViews(b, query, config)
	if views == nil {
		t.Fatal("no views for a product with both parts")
	}
	want := `in:(contents:"` + product + `") decklist:"` + product + `"`
	if views.Fixed != want {
		t.Errorf("Fixed = %q, want %q", views.Fixed, want)
	}
}

// genQuery quotes the name only when the regexp would eat part of it.
func TestGenQueryQuotesFilterLikeNames(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()
	uuid := b.GetUUIDs()[0]
	co, err := b.GetUUID(uuid)
	if err != nil {
		t.Fatal(err)
	}
	if co.Sealed {
		t.Skip("first uuid is a product")
	}
	got := genQuery(co)
	if !strings.HasPrefix(got, quoteIfFilter(co.Name)+" s:"+co.SetCode) {
		t.Errorf("genQuery = %q", got)
	}
	// Round trip: a query built from a card finds that card's name.
	config := parseSearchOptionsNG(b, currentPrices(), got, nil, nil, nil)
	if config.CleanQuery != co.Name {
		t.Errorf("round trip clean query %q, want %q", config.CleanQuery, co.Name)
	}
}

// The show-all link and the bare-name suggestion keep the quotes a
// filter-looking name needs.
func TestShowAllAndSuggestionsQuoteFilterLikeName(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()

	query := `"S:P Little Knight" s:LEA`
	config := parseSearchOptionsNG(b, currentPrices(), query, nil, nil, nil)
	if got := quoteIfFilter(config.CleanQuery); got != `"S:P Little Knight"` {
		t.Errorf("show-all query = %q", got)
	}
	didYouMean, alts := searchSuggestions(testSite.datastore(), testSite.prices(), query, config, nil, nil, false)
	if !slices.ContainsFunc(alts, func(alt suggest.AltSearch) bool {
		return alt.Query == `"S:P Little Knight"`
	}) {
		t.Errorf("no quoted bare-name suggestion in %+v", alts)
	}
	if strings.Contains(strings.Join(didYouMean, " "), `"`) {
		t.Errorf("did-you-mean read the quotes: %q", didYouMean)
	}
}

// In a regexp a quote is a character of the pattern: the same cards as the
// pattern spelling the quote as \x22, which no quote rule can touch.
func TestPoolRegexpKeepsQuotes(t *testing.T) {
	skipWithoutDatastore(t)

	tests := []struct{ quoted, escaped string }{
		{`sm:regexp ^"Ach`, `sm:regexp ^\x22Ach`},
		{`sm:regexp ^(.*) "Toolbox"`, `sm:regexp ^(.*) \x22Toolbox\x22`},
	}
	for _, tt := range tests {
		quoted := mustPoolSearch(t, tt.quoted)
		escaped := mustPoolSearch(t, tt.escaped)
		if !slices.Equal(quoted, escaped) {
			t.Errorf("%q gave %d keys, %q gave %d", tt.quoted, len(quoted), tt.escaped, len(escaped))
		}
	}
}

// A quote with no partner leaves the filters after it in force: the same
// cards as the name quoted whole.
func TestLoneQuoteKeepsFilters(t *testing.T) {
	skipWithoutDatastore(t)

	lone := mustPoolSearch(t, `"Lightning Bolt s:LEA`)
	quoted := mustPoolSearch(t, `"Lightning Bolt" s:LEA`)
	if !slices.Equal(lone, quoted) {
		t.Errorf("the lone quote gave %v, the quoted name %v", lone, quoted)
	}
}

// A dropped in: term never leaves the query with no constraint: one given
// nothing vanishes, and alone it is a pool holding nothing; a pool nested
// past maxPoolDepth leaves the pool around it searching the term as a name.
func TestPoolDroppedTerms(t *testing.T) {
	skipWithoutDatastore(t)

	plain := mustPoolSearch(t, "Dark Ritual")
	for _, query := range []string{"in: Dark Ritual", "in:() Dark Ritual", "Dark Ritual in:"} {
		if keys := mustPoolSearch(t, query); !slices.Equal(keys, plain) {
			t.Errorf("%q gave %d keys, Dark Ritual %d", query, len(keys), len(plain))
		}
	}
	for _, query := range []string{"in:", "in:()"} {
		if _, err := poolSearch(t, query, "", false); !errors.Is(err, errEmptyPool) {
			t.Errorf("%q: %v, want errEmptyPool", query, err)
		}
	}

	nest := mustPoolSearch(t, "in:(in:(in:(in:(s:LEA))))")
	name := mustPoolSearch(t, `"in:(s:LEA)"`)
	if !slices.Equal(nest, name) {
		t.Errorf("the nest gave %d keys, the name %d", len(nest), len(name))
	}
	if all := len(backend().GetUUIDs()); len(nest) >= all {
		t.Errorf("the nest answered %d of %d uuids", len(nest), all)
	}
}

// countingSeller counts how often its inventory is read, which a pool
// naming it as a store does once per resolution.
type countingSeller struct {
	mtgban.Seller
	reads *atomic.Int32
}

func (s countingSeller) Inventory() mtgban.InventoryRecord {
	s.reads.Add(1)
	return s.Seller.Inventory()
}

// registerCountingSeller files a seller holding uuids under shorthand and
// returns the count of its inventory reads.
func registerCountingSeller(t *testing.T, shorthand string, uuids []string) *atomic.Int32 {
	t.Helper()

	now := time.Now()
	inv := mtgban.InventoryRecord{}
	for _, uuid := range uuids {
		inv[uuid] = []mtgban.InventoryEntry{{Price: 5, Conditions: "NM"}}
	}
	reads := new(atomic.Int32)
	seller := countingSeller{
		Seller: mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
			Name: shorthand, Shorthand: shorthand, InventoryTimestamp: &now,
		}),
		reads: reads,
	}
	next := append(slices.Clone(currentPrices().sellers), seller)
	withPrices(t, next, currentPrices().vendors)
	return reads
}

// A search resolves its pools once, however many ways the fallback reads
// the name, and an empty pool sends it to no fallback at all.
func TestPoolResolvedOncePerSearch(t *testing.T) {
	skipWithoutDatastore(t)
	ds := currentDatastore()
	if _, err := searchAndFilter(ds, currentPrices(), parseSearchOptionsNG(ds.backend, currentPrices(), "confetti", nil, nil, nil)); err == nil {
		t.Skip("a card is named confetti here; the fallback would not run")
	}
	if len(promoTypeMatches(ds.backend, "confetti")) == 0 {
		t.Skip("no treatment for the fallback to read confetti as")
	}
	lea := ds.backend.GetUUIDsInSet("LEA")
	if len(lea) == 0 {
		t.Skip("no LEA cards")
	}

	for _, tc := range []struct {
		name  string
		uuids []string
	}{
		{"a pool the fallback cannot answer from", lea[:1]},
		{"an empty pool", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := registerCountingSeller(t, "POOLCOUNT", tc.uuids)
			config := parseSearchOptionsNG(ds.backend, currentPrices(), "confetti in:(store:POOLCOUNT)", nil, nil, nil)
			result := runSearch(httptest.NewRequest("GET", "/search", nil), ds, currentPrices(), config)
			if len(result.keys) != 0 || result.message != NoCardsMessage {
				t.Fatalf("got %d keys, message %q; want no cards", len(result.keys), result.message)
			}
			if reads.Load() != 1 {
				t.Errorf("pool resolved %d times, want 1", reads.Load())
			}
		})
	}
}

// A store the default blocklist hides renders its name in italics on both
// pages, on seller and buyer rows alike, and an open store does not.
func TestRestrictedStoreRendersItalic(t *testing.T) {
	const id = "card"
	rows := func() []SearchEntry {
		return []SearchEntry{
			{ScraperName: "Hidden", Shorthand: "HID", Price: 5, URL: "https://example.com/h", Restricted: true},
			{ScraperName: "Open", Shorthand: "OPN", Price: 4, URL: "https://example.com/o"},
		}
	}
	for _, mobile := range []bool{false, true} {
		v := PageVars{
			UserNav:  &NavElem{Short: "b"},
			IsMobile: mobile,
			SearchVars: SearchVars{
				SearchRan:    true,
				AllKeys:      []string{id},
				CondKeys:     []mtgban.Condition{"INDEX", "NM"},
				FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{id: {"NM": rows()}},
				FoundVendors: map[string]map[mtgban.Condition][]SearchEntry{id: {"NM": rows()}},
				SearchQuery:  "a card",
			},
			Metadata: map[string]GenericCard{id: {Name: "A Card", SetCode: "TST"}},
		}
		out := renderPage(t, "search.html", mobile, v)

		class := `class="store-name store-restricted"`
		if n := strings.Count(out, class); n != 2 {
			t.Errorf("mobile=%v: %d names carry %s, want 2 (seller and buyer)", mobile, n, class)
		}
	}
}

// Sellers read the retail blocklist and vendors the buylist one, each
// marking only the stores on its own list.
func TestSearchMarksRestrictedStores(t *testing.T) {
	withConfigCopy(t)
	Config().Stores.SearchRetailBlockList = []string{"RHID"}
	Config().Stores.SearchBuylistBlockList = []string{"BHID"}
	now := time.Now()
	inv := mtgban.InventoryRecord{"card": {{Conditions: "NM", Price: 5}}}
	bl := mtgban.BuylistRecord{"card": {{Conditions: "NM", BuyPrice: 3}}}
	var sellers []mtgban.Seller
	var vendors []mtgban.Vendor
	for _, short := range []string{"RHID", "BHID", "OPN"} {
		info := mtgban.ScraperInfo{Name: short, Shorthand: short, InventoryTimestamp: &now, BuylistTimestamp: &now}
		sellers = append(sellers, mtgban.NewSellerFromInventory(inv, info))
		vendors = append(vendors, mtgban.NewVendorFromBuylist(bl, info))
	}
	withPrices(t, sellers, vendors)

	for _, tc := range []struct {
		kind string
		rows []SearchEntry
		want string
	}{
		{"seller", searchSellers(currentPrices(), []string{"card"}, SearchConfig{})["card"]["NM"], "RHID"},
		{"vendor", searchVendors(currentPrices(), []string{"card"}, SearchConfig{})["card"]["NM"], "BHID"},
	} {
		if len(tc.rows) != 3 {
			t.Fatalf("%s: got %d rows, want 3", tc.kind, len(tc.rows))
		}
		for _, row := range tc.rows {
			if row.Restricted != (row.Shorthand == tc.want) {
				t.Errorf("%s %s: Restricted = %v", tc.kind, row.Shorthand, row.Restricted)
			}
		}
	}
}

// TestReverseSortKeepsNonfoilFirst is the is:promopack case from the site:
// reversing a sort reverses the editions and numbers, but each printing
// still lists its nonfoil before its foil, in every sort that reads both
// finishes alike. A price sort parts them by price.
func TestReverseSortKeepsNonfoilFirst(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()

	var keys []string
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || !slices.Contains(co.PromoTypes, "promopack") {
			continue
		}
		keys = append(keys, uuid)
	}
	if len(keys) < 2 {
		t.Skip("no promo pack printings in the datastore")
	}

	// A printing's finishes share one expected count, so the odds sort
	// orders the printings and leaves its finishes to the tie-break
	odds := map[string]float64{}
	printings := map[string]float64{}
	for _, uuid := range keys {
		co, _ := backend().GetUUID(uuid)
		printing := co.Edition + "|" + co.Card.Number
		value, found := printings[printing]
		if !found {
			value = float64(len(printings))
			printings[printing] = value
		}
		odds[uuid] = value
	}

	for _, sortMode := range []string{"chrono", "alpha", "hybrid", "number", "odds"} {
		t.Run(sortMode, func(t *testing.T) {
			forward := slices.Clone(keys)
			sortSearchKeys(httptest.NewRequest("GET", "/search", nil), ds, currentPrices(), forward, odds, nil, sortMode, false)
			reversed := slices.Clone(keys)
			sortSearchKeys(httptest.NewRequest("GET", "/search", nil), ds, currentPrices(), reversed, odds, nil, sortMode, true)

			if forward[0] == reversed[0] {
				t.Errorf("%s leads both directions: the list was not reversed", forward[0])
			}
			if sortMode == "odds" {
				for i := 1; i < len(keys); i++ {
					if odds[forward[i-1]] > odds[forward[i]] {
						t.Fatalf("forward: odds %v sorts ahead of %v", odds[forward[i-1]], odds[forward[i]])
					}
					if odds[reversed[i-1]] < odds[reversed[i]] {
						t.Fatalf("reversed: odds %v sorts ahead of %v", odds[reversed[i-1]], odds[reversed[i]])
					}
				}
			}

			sortData := resolveSortingData(backend(), reversed)
			seen := map[string]bool{}
			var foils int
			for _, uuid := range reversed {
				co := sortData[uuid].co
				printing := co.Card.Number
				if sortMode != "number" {
					printing = co.Edition + "|" + printing
				}
				if !co.Foil && !co.Etched {
					seen[printing] = true
					continue
				}
				foils++
				nonfoil := co.UUID[:len(co.UUID)-2]
				_, hasNonfoil := sortData[nonfoil]
				if hasNonfoil && !seen[printing] {
					t.Errorf("%s %s #%s: the foil sorts ahead of the nonfoil", co.Name, co.Edition, co.Card.Number)
				}
			}
			if foils == 0 {
				t.Error("no foil promo pack printings, so this set no longer covers the case")
			}
		})
	}
}

// TestReverseOddsSortKeepsUncoveredLast: reversing the drop-rate sort turns
// the known rates around, and the cards no rate covers stay at the end.
func TestReverseOddsSortKeepsUncoveredLast(t *testing.T) {
	ds := &datastore{backend: &matcher.Backend{}}
	odds := map[string]float64{"low": 0.5, "zero": 0, "high": 2}

	for reversed, want := range map[bool][]string{
		false: {"zero", "low", "high"},
		true:  {"high", "low", "zero"},
	} {
		keys := []string{"none", "high", "missing", "zero", "low"}
		sortSearchKeys(httptest.NewRequest("GET", "/search", nil), ds, currentPrices(), keys, odds, nil, "odds", reversed)
		if !slices.Equal(keys[:3], want) {
			t.Errorf("reversed %v: covered cards sorted %v, want %v", reversed, keys[:3], want)
		}
		if !slices.Contains(keys[3:], "none") || !slices.Contains(keys[3:], "missing") {
			t.Errorf("reversed %v: uncovered cards are not last: %v", reversed, keys)
		}
	}
}

// TestReverseSortKeepsEveryGamesFinishOrder: the finishes the flags read
// alike, Pokemon's holofoils, Yu-Gi-Oh's runs and Flesh and Blood's foils,
// keep their order within a card when the sort is reversed, as the
// nonfoil and foil of a Magic card do.
func TestReverseSortKeepsEveryGamesFinishOrder(t *testing.T) {
	b := &matcher.Backend{Sets: map[string]*matcher.Set{}, UUIDs: map[string]*matcher.CardObject{}}
	var keys []string
	for setCode, finishes := range map[string][]string{
		"PKM": {"nonfoil", "holofoil", "reverseholofoil"},
		"YGO": {"1stedition", "unlimited", "1steditionholofoil"},
		"FAB": {"nonfoil", "foil", "rainbowfoil", "coldfoil"},
	} {
		b.Sets[setCode] = &matcher.Set{Code: setCode, Name: setCode + " Set"}
		for _, number := range []string{"001", "002"} {
			card := &matcher.Card{Name: setCode + number, Number: number, SetCode: setCode}
			for _, finish := range finishes {
				uuid := setCode + number + "_" + finish
				b.AddPrinting(card, uuid, finish)
				keys = append(keys, uuid)
			}
		}
	}
	b.IndexSets()
	ds := testSite.newDatastore(b, time.Now())

	for _, sortMode := range []string{"chrono", "alpha", "hybrid", "number"} {
		t.Run(sortMode, func(t *testing.T) {
			forward := slices.Clone(keys)
			sortSearchKeys(httptest.NewRequest("GET", "/search", nil), ds, currentPrices(), forward, nil, nil, sortMode, false)
			reversed := slices.Clone(keys)
			sortSearchKeys(httptest.NewRequest("GET", "/search", nil), ds, currentPrices(), reversed, nil, nil, sortMode, true)

			// Each card's finishes in the order shown, and the cards in theirs
			finishesOf := func(sorted []string) (map[string][]string, []string) {
				finishes := map[string][]string{}
				var cards []string
				for _, uuid := range sorted {
					co := b.UUIDs[uuid]
					if len(finishes[co.Name]) == 0 {
						cards = append(cards, co.Name)
					}
					finishes[co.Name] = append(finishes[co.Name], co.Finish)
				}
				return finishes, cards
			}
			forwardFinishes, forwardCards := finishesOf(forward)
			reversedFinishes, reversedCards := finishesOf(reversed)

			for card, want := range forwardFinishes {
				if !slices.Equal(reversedFinishes[card], want) {
					t.Errorf("%s: reversed lists %v, forward %v", card, reversedFinishes[card], want)
				}
			}
			if sortMode != "number" {
				slices.Reverse(forwardCards)
				if !slices.Equal(reversedCards, forwardCards) {
					t.Errorf("the cards are not reversed: %v", reversedCards)
				}
			}
		})
	}
}

// TestReverseSortFromSyntax: -sort: takes the same orders as sort: and runs
// them backwards, while the order it names is the one used.
func TestReverseSortFromSyntax(t *testing.T) {
	b := &matcher.Backend{}
	for _, c := range []struct {
		query, target string
		sort          string
		reversed      bool
	}{
		{"sort:retail", "/search", "retail", false},
		{"-sort:retail", "/search", "retail", true},
		{"-sort:Retail", "/search", "retail", true},
		{"sort:retail", "/search?reverse=true", "retail", true},
		{"-sort:retail", "/search?reverse=false", "retail", true},
		{"-sort:nope", "/search", "", false},
		// Velocity unlocked by no handler leaves the parameter's order, forwards
		{"-sort:velocity", "/search?sort=alpha", "alpha", false},
	} {
		config := parseSearchOptionsNG(b, currentPrices(), c.query, nil, nil, nil)
		r := httptest.NewRequest("GET", c.target, nil)
		if got := readSearchSort(r, config); got != c.sort {
			t.Errorf("%s at %s: sort %q, want %q", c.query, c.target, got, c.sort)
		}
		if got := readSearchReverse(r, config); got != c.reversed {
			t.Errorf("%s at %s: reversed %v, want %v", c.query, c.target, got, c.reversed)
		}
	}
}

func filterNames(filters []FilterElem) []string {
	var names []string
	for _, filter := range filters {
		names = append(names, filter.Name)
	}
	return names
}

func parseForTest(t *testing.T, query string) SearchConfig {
	t.Helper()
	return parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil)
}

// The pinned bar's filters join what the main bar typed, both applying,
// even where they answer nothing together (two editions). A name in the
// pinned bar is not a filter, and a query that names its own cards or that
// another syntax reads whole is left alone.
func TestSearchScopeAddsItsFilters(t *testing.T) {
	skipWithoutDatastore(t)

	tests := []struct {
		typed  string
		mode   string
		pinned string
		adds   bool
	}{
		{"is:foil", "", "s:sos", true},
		{"is:nonfoil", "", "s:sos", true},
		{"s:mh3", "", "s:sos", true},
		{"is:promo", "", "is:foil", true},
		{"s:sos", "", "r:mythic", true},
		{"is:foil", "", "abrade", false},
		{"is:foil", "hashing", "s:sos", false},
		{"is:foil", "scryfall", "s:sos", false},
	}
	for _, tt := range tests {
		t.Run(tt.typed+" "+tt.mode+" + "+tt.pinned, func(t *testing.T) {
			config := parseForTest(t, tt.typed)
			if tt.mode != "" {
				config.SearchMode = tt.mode
			}
			before, query := len(config.CardFilters), config.CleanQuery
			pinned := scopeConfig(currentDatastore(), currentPrices(), tt.pinned, false, false)
			overridden := applySearchScope(&config, pinned)

			want := before
			if tt.adds {
				want += len(pinned.CardFilters)
			}
			if len(overridden) != 0 || len(config.CardFilters) != want {
				t.Errorf("filters %v, overridden %v; want %d filters", filterNames(config.CardFilters), filterNames(overridden), want)
			}
			if config.CleanQuery != query {
				t.Errorf("the pinned bar changed the query to %q", config.CleanQuery)
			}
		})
	}
}

// TestSearchScopeTypedFinishWins: a finish typed in the main bar replaces
// a pinned one, and only a finish asked for on both sides counts.
func TestSearchScopeTypedFinishWins(t *testing.T) {
	skipWithoutDatastore(t)

	tests := []struct {
		typed      string
		pinned     string
		overridden int
		finishes   []string
	}{
		{"sliver overlord*", "&", 1, []string{"finish:foil"}},
		{"sliver overlord&", "f:foil", 1, []string{"finish:nonfoil"}},
		{"f:etched", "r:mythic &", 1, []string{"finish:etched"}},
		{"sliver overlord is:foil", "&", 1, []string{"is:foil"}},
		{"sliver overlord*", "is:nonfoil", 1, []string{"finish:foil"}},
		{"sliver overlord&", "is:foil r:mythic", 1, []string{"finish:nonfoil"}},
		{"sliver overlord", "&", 0, []string{"finish:nonfoil"}},
		{"sliver overlord*", "is:altfoil", 0, []string{"finish:foil"}},
		{"-f:foil", "&", 0, []string{"-finish:foil", "finish:nonfoil"}},
		{"not:foil", "&", 0, []string{"-is:foil", "finish:nonfoil"}},
		{"is:foil,promo", "&", 0, []string{"is:foil", "finish:nonfoil"}},
		{"is:promo", "is:nonfoil", 0, []string{"is:nonfoil"}},
	}

	for _, tt := range tests {
		t.Run(tt.typed+" + "+tt.pinned, func(t *testing.T) {
			config := parseForTest(t, tt.typed)
			pinned := scopeFilters(currentDatastore(), currentPrices(), tt.pinned, false, false)
			overridden := applySearchScope(&config, SearchConfig{CardFilters: pinned})

			if len(overridden) != tt.overridden {
				t.Errorf("overrode %d pinned filters, want %d", len(overridden), tt.overridden)
			}
			if len(config.CardFilters)+len(overridden) != len(parseForTest(t, tt.typed).CardFilters)+len(pinned) {
				t.Errorf("a pinned filter went missing: merged %v", filterNames(config.CardFilters))
			}
			if got := finishFilters(config.CardFilters); !slices.Equal(got, tt.finishes) {
				t.Errorf("finishes %v, want %v", got, tt.finishes)
			}
		})
	}
}

// finishFilters writes each finish a search filters on as name:value,
// "-" first where it is left out; is: only where the value is a finish.
func finishFilters(filters []FilterElem) []string {
	var out []string
	for _, filter := range filters {
		for _, value := range filter.Values {
			if filter.Name != "finish" && (filter.Name != "is" || (value != "foil" && value != "nonfoil")) {
				continue
			}
			prefix := ""
			if filter.Negate {
				prefix = "-"
			}
			out = append(out, prefix+filter.Name+":"+value)
		}
	}
	return out
}

// TestSearchScopeRendersInSuggestions renders the page that sits at the far
// end of a pinned filter: nothing found, the bar still narrowing, and the
// "without s:xxx" suggestions listed under it.
//
// Nothing already here could see this. The parse tests read the templates
// without running them, and a field looked up on the wrong dot - .SearchScope
// inside {{range .AltSearches}}, where the dot is the suggestion and not the
// page - is legal to parse and fails on execution, halfway through the
// attribute it was writing. The page comes back truncated mid-href, which
// reads as a styling problem rather than a 500.
func TestSearchScopeRendersInSuggestions(t *testing.T) {
	saved := DevMode
	DevMode = false
	defer func() { DevMode = saved }()

	cache, err := buildTemplateCache()
	if err != nil {
		t.Fatalf("templates failed to parse: %v", err)
	}

	pageVars := PageVars{
		Title: "BAN Search",
		SearchVars: SearchVars{
			Notices:    []string{NoCardsMessage},
			SearchRan:  true,
			DidYouMean: []string{"Fountain of Renewal", "Fountain of Youth"},
			AltSearches: []suggest.AltSearch{
				{Query: "Fountain sdfsdfsdf Renewal", Label: "without s:M19"},
				{Query: "s:M19 Fountain sdfsdfsdf Renewal", Label: "without cns:235"},
			},
			SearchQuery: "s:M19 cns:235 Fountain sdfsdfsdf Renewal",
			SearchScope: "f:foil",
			CanScope:    true,
		},
		Metadata: map[string]GenericCard{},
		// The navbar names the reader; a zero PageVars would fault on it
		// long before reaching the suggestions this is about.
		UserNav: &NavElem{Short: "TEST"},
	}

	// The claim the page makes about the bar has to match what the bar is
	// doing: a bar the search ignores did not empty the page, and offering
	// to undo it sends the reader after the one thing that is blameless.
	for _, key := range []string{"search.html", "mobile/search.html", "search.html overridden", "mobile/search.html overridden"} {
		t.Run(key+" ignored", func(t *testing.T) {
			name, overridden := strings.CutSuffix(key, " overridden")
			tmpl, found := cache[name]
			if !found {
				t.Fatalf("%s is not in the template cache", name)
			}

			vars := pageVars
			vars.IsMobile = strings.HasPrefix(name, "mobile/")
			vars.ScopeIgnored = !overridden
			vars.ScopeOverridden, vars.ScopeAllOverridden = overridden, overridden

			var buf bytes.Buffer
			if err := tmpl.ExecuteTemplate(&buf, tmpl.Name(), vars); err != nil {
				t.Fatalf("rendering failed: %v", err)
			}
			if strings.Contains(buf.String(), "narrowing this search") {
				t.Error("the page says the bar is narrowing a search it is being left out of")
			}
		})
	}

	for _, key := range []string{"search.html", "mobile/search.html"} {
		t.Run(key, func(t *testing.T) {
			tmpl, found := cache[key]
			if !found {
				t.Fatalf("%s is not in the template cache", key)
			}

			var buf bytes.Buffer
			pageVars.IsMobile = strings.HasPrefix(key, "mobile/")
			if err := tmpl.ExecuteTemplate(&buf, tmpl.Name(), pageVars); err != nil {
				t.Fatalf("rendering failed: %v", err)
			}

			page := buf.String()
			// A halted execution leaves the page short and the document
			// unclosed, which is the shape the truncation took.
			if !strings.Contains(page, "</html>") {
				t.Errorf("the page stops early, so execution halted partway: %d bytes ending %q",
					len(page), page[max(0, len(page)-60):])
			}
			if !strings.Contains(page, "narrowing this search") {
				t.Error("a bar that is narrowing the search went unmentioned on the page it emptied")
			}
			if !strings.Contains(page, "scope-clear") || !strings.Contains(page, "CLEAR") {
				t.Error("the pinned bar has no explicit clear button")
			}
			// The suggestions have to carry the pinned bar forward, or
			// following one silently drops it.
			for _, alt := range pageVars.AltSearches {
				if !strings.Contains(page, alt.Label) {
					t.Errorf("the %q suggestion never rendered", alt.Label)
				}
			}
			if strings.Count(page, "scope=f%3afoil")+strings.Count(page, "scope=f%3Afoil") < len(pageVars.AltSearches) {
				t.Error("the suggestions dropped the pinned bar from their links")
			}
		})
	}
}

// TestSearchScopeSurvivesReaderOptions: hidePromos and hidePrelPack add is:
// filters of their own to the main query, which are not something the
// reader typed, so a pinned finish stays beside them.
func TestSearchScopeSurvivesReaderOptions(t *testing.T) {
	skipWithoutDatastore(t)

	for _, opts := range [][]string{nil, {"hidePromos"}, {"hidePrelPack"}} {
		config := parseSearchOptionsNG(backend(), currentPrices(), "s:soa", nil, nil, opts)
		applySearchScope(&config, scopeConfig(currentDatastore(), currentPrices(), "is:foil", false, false))

		var applied bool
		for _, filter := range config.CardFilters {
			if filter.Name != "is" || filter.Negate {
				continue
			}
			applied = applied || slices.Contains(filter.Values, "foil")
		}
		if !applied {
			t.Errorf("opts %v: the pinned is:foil never reached the search: %v",
				opts, filterNames(config.CardFilters))
		}
	}
}

// TestScopeIgnoredIsWhatTheBarSays keeps the red state honest: it means
// the search passes over the bar whole, not merely that the bar is odd.
func TestScopeIgnoredIsWhatTheBarSays(t *testing.T) {
	skipWithoutDatastore(t)

	tests := []struct {
		scope   string
		ignored bool
	}{
		{"", false},
		{"f:foil", false},
		{"s:soa r:mythic", false},
		{"seller:HA", false},
		{"cond:NM", false},
		{"price>5", false},
		{"skip:retail", false},
		{"abrade", true},
		{"sdfsdfsdf", true},
	}

	for _, tt := range tests {
		t.Run(tt.scope, func(t *testing.T) {
			got := tt.scope != "" && !scopeApplies(scopeConfig(currentDatastore(), currentPrices(), tt.scope, false, false))
			if got != tt.ignored {
				t.Errorf("%q: ignored=%v, want %v", tt.scope, got, tt.ignored)
			}
		})
	}
}

// TestSearchScopeOfferFilters: a pinned store, condition or price filter
// reaches the search beside the card filters, and a typed finish leaves it be.
func TestSearchScopeOfferFilters(t *testing.T) {
	skipWithoutDatastore(t)

	config := parseForTest(t, "sliver overlord*")
	pinned := scopeConfig(currentDatastore(), currentPrices(), "& seller:HA cond:NM price>5 skip:buylist", false, false)
	overridden := applySearchScope(&config, pinned)

	if len(overridden) != len(pinned.CardFilters) || !scopeNarrowsOffers(pinned) {
		t.Errorf("overrode %d of %d card filters, offers narrowed %v", len(overridden), len(pinned.CardFilters), scopeNarrowsOffers(pinned))
	}
	if !slices.ContainsFunc(config.PostFilters, func(f FilterPostElem) bool {
		return f.Name == "any" && f.OnlyForSeller && slices.Equal(f.Values, []string{"ha"})
	}) {
		t.Errorf("pinned seller:HA missing from %+v", config.PostFilters)
	}
	if !slices.ContainsFunc(config.EntryFilters, func(f FilterEntryElem) bool {
		return f.Name == "condition" && slices.Equal(f.Values, []string{"NM"})
	}) {
		t.Errorf("pinned cond:NM missing from %+v", config.EntryFilters)
	}
	if len(config.PriceFilters) != len(pinned.PriceFilters) || len(pinned.PriceFilters) == 0 {
		t.Errorf("pinned price>5: %d price filters, want %d", len(config.PriceFilters), len(pinned.PriceFilters))
	}
	if !config.SkipBuylist {
		t.Error("pinned skip:buylist did not skip the buylist")
	}
}

// TestSearchScopePinnedStoreSeeds: a store pinned under an empty main bar
// searches that store's cards, as the same filter typed does.
func TestSearchScopePinnedStoreSeeds(t *testing.T) {
	s, uuids := fixtureStoreSite(t)
	registerTestSeller(t, s, "TESTSELL", uuids[:3])
	ds := s.datastore()

	config := parseSearchOptionsNG(ds.backend, s.prices(), "", nil, nil, nil)
	applySearchScope(&config, scopeConfig(ds, s.prices(), "seller:TESTSELL", false, false))
	results, err := searchAndFilter(ds, s.prices(), config)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(results)
	if !slices.Equal(results, uuids[:3]) {
		t.Errorf("pinned seller:TESTSELL found %v, want %v", results, uuids[:3])
	}
}

// The markup each of the answers is recognised by: the landing panes, the
// results (found or empty-handed), the editions tree /sets draws instead of
// either, and the product browser that is /sealed's landing.
const (
	landingMarker = `class="search-landing"`
	setsMarker    = `class="page-standard sets-page"`
	sealedMarker  = `class="sealed-layout"`
)

// searchWithStock runs the search page over a request, with one card stocked
// so a search that reaches the stores has something to show - without a
// seller every result is filtered away for carrying no listing, and a page
// that found cards reads exactly like one that found none.
func searchWithStock(t *testing.T, stocked string, target string, cookies ...*http.Cookie) string {
	t.Helper()

	// render() only reparses templates from disk while DevMode is set, which
	// is the only template cache a test binary has; SigCheck off keeps every
	// page open to an unsigned request.
	withSigMode(t, true, false)

	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}

	stock := mtgban.InventoryRecord{}
	stock.Add(stocked, &mtgban.InventoryEntry{Conditions: "NM", Price: 1.5, Quantity: 1})
	sellers := []mtgban.Seller{mtgban.NewSellerFromInventory(stock,
		mtgban.ScraperInfo{Name: "CK", Shorthand: "CK"})}
	withPrices(t, sellers, currentPrices().vendors)

	req := httptest.NewRequest(http.MethodGet, target, nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	testSite.Search(rec, req)
	return rec.Body.String()
}

// scopedCard picks a card and the set filter that names it, which is the
// pinned bar this all turns on.
func scopedCard(t *testing.T) (uuid, name, scope string) {
	t.Helper()

	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()
	for _, id := range uuids {
		co, err := backend().GetUUID(id)
		if err != nil || co.Sealed {
			continue
		}
		return id, co.Name, "s:" + co.SetCode
	}
	t.Skip("no single card to scope by")
	return "", "", ""
}

// The pinned bar searches on its own with the main box empty, on /search
// and /sealed alike, and a search that finds nothing says so rather than
// showing the landing page. A bar that filters nothing keeps the landing,
// /sets keeps its editions tree, and the SearchScope cookies older builds
// wrote pin nothing.
func TestScopeAloneRunsTheSearch(t *testing.T) {
	uuid, name, scope := scopedCard(t)
	sealed, sealedName, sealedScope := "", "", ""
	if ids := backend().GetSealedUUIDs(); len(ids) > 0 {
		co, err := backend().GetUUID(ids[0])
		if err == nil {
			sealed, sealedName, sealedScope = ids[0], co.Name, "s:"+co.SetCode
		}
	}
	leftovers := []*http.Cookie{
		{Name: "SearchScope", Value: scope},
		{Name: "SearchScopeOpen", Value: "1"},
	}
	emptyBar := `name="scope" value=""`

	tests := []struct {
		target  string
		stocked string
		cookies []*http.Cookie
		want    []string
		not     []string
	}{
		{"/search?q=&scope=" + url.QueryEscape(scope), uuid, nil, []string{name}, []string{landingMarker}},
		{"/sealed?scope=" + url.QueryEscape(sealedScope), sealed, nil, []string{sealedName}, []string{sealedMarker}},
		// Stocked with a card the scope does not name, so every result goes.
		{"/search?q=&scope=" + url.QueryEscape(scope+" is:etched cn:99999"), uuid, nil, []string{NoResultsMessage}, []string{landingMarker}},
		{"/search?q=&scope=" + url.QueryEscape("just some words"), uuid, nil, []string{landingMarker}, nil},
		{"/search?q=&scope=", uuid, nil, []string{landingMarker}, nil},
		{"/sets?scope=" + url.QueryEscape(scope), uuid, nil, []string{setsMarker}, nil},
		{"/search", uuid, leftovers, []string{emptyBar}, []string{" has-scope"}},
		{"/sealed", uuid, leftovers, []string{emptyBar}, []string{" has-scope"}},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			if tt.stocked == "" {
				t.Skip("this datastore carries no sealed product")
			}
			out := searchWithStock(t, tt.stocked, tt.target, tt.cookies...)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("the page lacks %q", want)
				}
			}
			for _, not := range tt.not {
				if strings.Contains(out, not) {
					t.Errorf("the page shows %q", not)
				}
			}
		})
	}
}

// The parser is handed an empty query by the search page when the pinned bar
// searches alone, and by the export links, which carry the query in the path
// and so name /search/export/retail/.csv when there is none.
func TestParseEmptyQueryIsNotACrash(t *testing.T) {
	for _, tc := range []struct {
		name       string
		query      string
		blocklists bool
	}{
		{"nothing at all", "", false},
		{"nothing, with blocklists to carry", "", true},
		{"a trailing special the cleaner trims", "&", false},
		{"one that trims away to nothing", "&*~`", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var retail, buylist []string
			if tc.blocklists {
				retail, buylist = []string{"CK"}, []string{"CK"}
			}

			config := parseSearchOptionsNG(backend(), currentPrices(), tc.query, retail, buylist, nil)

			// The blocklists are the one thing an empty query still carries:
			// they are what keeps a search off the stores a reader blocked.
			if tc.blocklists && len(config.StoreFilters) == 0 {
				t.Error("the blocklists did not survive an empty query")
			}
		})
	}
}

// The page that says nothing was found has a query to quote on one route and
// not on the other, and quoting the one it does not have reads as a bug.
func TestEmptyHandedScopeSearchQuotesNoQuery(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		out := renderPage(t, "search.html", mobile, PageVars{
			UserNav: &NavElem{Short: "b"},
			SearchVars: SearchVars{
				Notices:     []string{NoResultsMessage},
				SearchRan:   true,
				SearchScope: "s:LEA",
			},
		})

		// The empty query, quoted: "No results for &ldquo;&rdquo;." Matching
		// the quotes themselves rather than a bare pair of "" characters,
		// which every empty html attribute on the page also carries.
		if strings.Contains(out, "&ldquo;&rdquo;") || strings.Contains(out, "\u201c\u201d") {
			t.Errorf("mobile=%v: the page quotes the query it does not have", mobile)
		}
		if !strings.Contains(out, NoResultsMessage) {
			t.Errorf("mobile=%v: the page does not say what happened", mobile)
		}
		if !strings.Contains(out, "s:LEA") {
			t.Errorf("mobile=%v: the page does not name the bar it searched on", mobile)
		}
	}
}

// sealedSearch runs a query the way the sealed tab does, fallback and all.
func sealedSearch(t *testing.T, query string) []string {
	t.Helper()
	config := parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil)
	config.SearchMode = "sealed"

	keys, err := searchAndFilter(currentDatastore(), currentPrices(), config)
	if err != nil {
		keys = searchFallback(currentDatastore(), currentPrices(), config)
	}
	return keys
}

// The sealed tab answers with products or with nothing. A card matched by name
// is no answer to "which product is this", so /sealed?q=the+last+ronin finds
// no product rather than the Magic card called The Last Ronin.
func TestSealedTabNeverAnswersWithACard(t *testing.T) {
	skipWithoutDatastore(t)

	// A card whose name no product carries, so the search has to fall back.
	var orphan string
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed {
			continue
		}
		if _, err := backend().SearchSealedContains(co.Name); err == nil {
			continue
		}
		orphan = co.Name
		break
	}
	if orphan == "" {
		t.Skip("every card name is carried by some product here")
	}

	for _, key := range sealedSearch(t, orphan) {
		co, err := backend().GetUUID(key)
		if err != nil {
			t.Fatal(err)
		}
		if !co.Sealed {
			t.Errorf("the sealed tab answered %q with the card %q", orphan, co.Name)
		}
	}
}

// Search is open to everyone, so a store the tiers hide stays hidden from a
// cookie that only claims a grant lifting the block.
func TestSearchKeepsBlockedStoresFromAForgedGrant(t *testing.T) {
	name := searchStores(t)
	signingEnabled(t, true)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	prev := Config().Stores.SearchRetailBlockList
	t.Cleanup(func() { Config().Stores.SearchRetailBlockList = prev })
	Config().Stores.SearchRetailBlockList = []string{"SCG"}

	fields := url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}, "SearchDisabled": {"NONE"}}
	signed := signedAs(t, fields, time.Now().Add(time.Hour))
	fields.Set("Signature", "forged")
	forged := base64.StdEncoding.EncodeToString([]byte(fields.Encode()))

	search := func(sig string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(name), nil)
		req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
		rec := httptest.NewRecorder()
		testSite.Search(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Card Kingdom") {
			t.Fatalf("no results page: status %d", rec.Code)
		}
		return rec.Body.String()
	}
	if !strings.Contains(search(signed), "Star City Games") {
		t.Fatal("a signed SearchDisabled=NONE does not show the blocked store")
	}
	if strings.Contains(search(forged), "Star City Games") {
		t.Error("a forged SearchDisabled=NONE showed the blocked store")
	}
}

// registerTestVendor and registerTestSeller file a throwaway scraper under
// the given shorthand, carrying real card uuids drawn from the loaded
// datastore (fake ones would just fail the backend's GetUUID and be silently
// dropped by storeSeedUUIDs, defeating the point of the test). Restores
// whatever was registered before once the test ends, via keepPrices: these
// publish the same process-wide snapshot every real scraper load does.
func registerTestVendor(t *testing.T, s *site, shorthand string, uuids []string) {
	t.Helper()
	keepSitePrices(t, s)

	now := time.Now()
	bl := mtgban.BuylistRecord{}
	for _, uuid := range uuids {
		bl[uuid] = []mtgban.BuylistEntry{{BuyPrice: 5, Conditions: "NM"}}
	}
	vendor := mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, BuylistTimestamp: &now,
	})
	if err := s.updateVendors(vendor); err != nil {
		t.Fatalf("registering vendor %s: %v", shorthand, err)
	}
}

func registerTestSeller(t *testing.T, s *site, shorthand string, uuids []string) {
	t.Helper()
	keepSitePrices(t, s)

	now := time.Now()
	inv := mtgban.InventoryRecord{}
	for _, uuid := range uuids {
		inv[uuid] = []mtgban.InventoryEntry{{Price: 5, Conditions: "NM"}}
	}
	seller := mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, InventoryTimestamp: &now,
	})
	if err := s.updateSellers(seller); err != nil {
		t.Fatalf("registering seller %s: %v", shorthand, err)
	}
}

// somePlainCardUUIDs returns n real, non-sealed card uuids from the loaded
// datastore, for building a throwaway scraper's inventory/buylist.
func somePlainCardUUIDs(t *testing.T, n int) []string {
	t.Helper()
	var uuids []string
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed {
			continue
		}
		uuids = append(uuids, uuid)
		if len(uuids) == n {
			break
		}
	}
	return uuids
}

// fixtureStoreSite is a site over six fixture cards, returned with their
// uuids, for the store a test registers to carry.
func fixtureStoreSite(t *testing.T) (*site, []string) {
	t.Helper()
	var cards [][2]string
	var uuids []string
	for i, name := range []string{"One", "Two", "Three", "Four", "Five", "Six"} {
		number := strconv.Itoa(i + 1)
		cards = append(cards, [2]string{"Fixture " + name, number})
		uuids = append(uuids, "FIXTUREA-"+number)
	}
	return fixtureSite(t, fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", cards), nil, nil), uuids
}

// A query naming a store and no card seeds its pool from that store's own
// keys (storeSeedUUIDs): the count is what the store carries, whatever other
// filter rides along, unless an edition seed or search text bounds the pool
// first. A negated store names no set and does not seed.
func TestStoreQuerySeeds(t *testing.T) {
	s, uuids := fixtureStoreSite(t)
	// The stores carry four of the edition's six cards, so a pool that
	// fell back to every card would count six.
	stocked := uuids[:4]
	registerTestVendor(t, s, "TEST", stocked)
	registerTestSeller(t, s, "TESTSELL", stocked)
	registerTestSeller(t, s, "OTHER", stocked)
	registerTestVendor(t, s, "STOREA", stocked[:2])
	registerTestVendor(t, s, "STOREB", stocked[2:])
	ds := s.datastore()
	p := s.prices()
	count := func(t *testing.T, query string) int {
		t.Helper()
		results, err := searchAndFilter(ds, p, parseSearchOptionsNG(ds.backend, p, query, nil, nil, nil))
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return len(results)
	}

	for _, tc := range []struct {
		query string
		want  int
		// posts, where set, is how many PostFilters the query parses to:
		// a companion filter riding beside the store one.
		posts int
	}{
		{`vendor:TEST`, len(stocked), 0},
		{`store:TEST`, len(stocked), 0},
		{`seller:TESTSELL`, len(stocked), 0},
		{`store:TESTSELL`, len(stocked), 0},
		{`vendor:NoSuchStoreExists`, 0, 0},
		{`vendor:TEST qty>5`, len(stocked), 2},
		{`vendor:TEST skip:empty`, len(stocked), 2},
		{`vendor:TEST seller:OTHER`, len(stocked), 2},
		{`vendor:STOREA,STOREB`, len(stocked), 0},
		{`s:FIXTUREA vendor:STOREA`, len(uuids), 0},
		{`"Fixture One" vendor:STOREB`, count(t, `"Fixture One"`), 0},
	} {
		if tc.posts != 0 {
			if n := len(parseSearchOptionsNG(ds.backend, p, tc.query, nil, nil, nil).PostFilters); n != tc.posts {
				t.Fatalf("%s parses to %d PostFilters, want %d", tc.query, n, tc.posts)
			}
		}
		if got := count(t, tc.query); got != tc.want {
			t.Errorf("%s found %d cards, want %d", tc.query, got, tc.want)
		}
	}

	seeded, ok := storeSeedUUIDs(ds.backend, p, parseSearchOptionsNG(ds.backend, p, `-vendor:TEST`, nil, nil, nil))
	if ok || seeded != nil {
		t.Errorf("storeSeedUUIDs(-vendor:TEST) = (%v, %v), want (nil, false)", seeded, ok)
	}
	if got := count(t, `-vendor:TEST`); got != len(uuids) {
		t.Errorf("-vendor:TEST found %d cards on the unseeded path, want all %d", got, len(uuids))
	}
}

// The search page names itself for what it shows. Where two names apply the
// order decides: a chart of sealed products is a chart, the chart picker is
// the page it opens on, and a page that stops at the length check or loses
// its roster to a locked reader keeps its plain name.
func TestSearchPageTitles(t *testing.T) {
	skipWithoutDatastore(t)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}

	uuids, err := backend().SearchEquals("Counterspell")
	if err != nil || len(uuids) == 0 {
		t.Skip("no Counterspell")
	}
	chart := "chart=" + uuids[0]
	long := "q=" + strings.Repeat("x", MaxSearchQueryLen+1)

	for _, c := range []struct {
		page   string
		locked bool
		want   string
	}{
		{"/search", false, "BAN Search"},
		{"/search?q=Counterspell", false, "BAN Search"},
		{"/sealed", false, "BAN Sealed Search"},
		{"/sealed?q=Counterspell", false, "BAN Sealed Search"},
		{"/sets", false, "BAN Editions"},
		{"/sets?sort=name", false, "BAN Editions"},
		{"/sets?q=Counterspell", false, "BAN Search"},
		{"/search?" + chart, false, "BAN Chart"},
		{"/sealed?" + chart, false, "BAN Chart"},
		{"/sets?" + chart, false, "BAN Chart"},
		{"/search?" + chart + "&q=Counterspell", false, "BAN Search"},
		{"/sealed?" + chart + "&q=Counterspell", false, "BAN Sealed Search"},
		{"/search?" + chart + "&modal=1", false, "BAN Search"},
		{"/sealed?" + chart + "&modal=1", false, "BAN Sealed Search"},
		{"/sets?" + chart + "&modal=1", false, "BAN Editions"},
		{"/sets?chart=zzz", false, "BAN Search"},
		{"/search?" + chart, true, "BAN Search"},
		{"/sealed?" + chart, true, "BAN Sealed Search"},
		{"/sets?" + chart, true, "BAN Search"},
		{"/search?" + long, false, "BAN Search"},
		{"/sealed?" + long, false, "BAN Search"},
		{"/sets?" + long, false, "BAN Search"},
	} {
		withSigMode(t, true, c.locked)
		w := httptest.NewRecorder()
		testSite.Search(w, httptest.NewRequest(http.MethodGet, c.page, nil))

		_, title, _ := strings.Cut(w.Body.String(), "<title>")
		title, _, _ = strings.Cut(title, "</title>")
		title, _, _ = strings.Cut(title, ": ")
		if title != c.want {
			t.Errorf("%.60s (locked %v): title %q, want %q", c.page, c.locked, title, c.want)
		}
	}
}

// The Uploader transfer of a search that fills the result cap reaches the
// Uploader: past 10,000 values Go's form parser hands back an empty form, and
// the signing middleware, parsing first, drops the error.
func TestSearchUploadTransferReachesUploader(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	for _, page := range []string{"Search", "Upload"} {
		if LogPages[page] == nil {
			LogPages[page] = log.New(io.Discard, "", 0)
			defer delete(LogPages, page)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape("t:creature"), nil)
	w := httptest.NewRecorder()
	testSite.Search(w, req)
	if !strings.Contains(w.Body.String(), TooManyMessage) {
		t.Skip("t:creature does not fill the result cap in this datastore")
	}

	// Post what the browser would: every hidden input of the sidebar form, to its action.
	sidebar := regexp.MustCompile(`(?s)<form action="([^"]*)" method="post" style="display:contents">(.*?)</form>`).FindStringSubmatch(w.Body.String())
	if sidebar == nil {
		t.Fatal("the page has no sidebar Upload form")
	}
	action := html.UnescapeString(sidebar[1])
	if action != "/upload?from=search_sidebar" {
		t.Errorf("the sidebar form posts to %q", action)
	}
	form := url.Values{}
	inputs := regexp.MustCompile(`<input[^>]*type="hidden"[^>]*>`).FindAllString(sidebar[2], -1)
	attr := regexp.MustCompile(`\s(name|value)="([^"]*)"`)
	for _, in := range inputs {
		kv := map[string]string{}
		for _, m := range attr.FindAllStringSubmatch(in, -1) {
			kv[m[1]] = html.UnescapeString(m[2])
		}
		form.Add(kv["name"], kv["value"])
	}
	if len(form["hashes"]) != MaxUploadTransfer {
		t.Fatalf("the transfer carries %d results, want %d", len(form["hashes"]), MaxUploadTransfer)
	}
	if len(inputs) != MaxUploadTransfer+1 || len(form["mode"]) != 1 {
		t.Fatalf("the form posts %d values, want the %d results and the mode", len(inputs), MaxUploadTransfer)
	}
	if !strings.Contains(w.Body.String(), TransferCutMessage) {
		t.Errorf("the page does not say the transfer stops at %d results", MaxUploadTransfer)
	}

	post := httptest.NewRequest(http.MethodPost, action, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	enforceSigning(testSite, http.HandlerFunc(testSite.Upload)).ServeHTTP(w, post)
	if strings.Contains(w.Body.String(), "No card list arrived") {
		t.Fatal("the Uploader received no list")
	}
	if !strings.Contains(w.Body.String(), form["hashes"][0]) {
		t.Errorf("the Uploader does not list %s, the first result", form["hashes"][0])
	}
}

// The notice that the transfer and the export stop short names the number
// they stop at.
func TestTransferCutMessageNamesTheCap(t *testing.T) {
	n := fmt.Sprintf("%d,%03d", MaxUploadTransfer/1000, MaxUploadTransfer%1000)
	if !strings.Contains(TransferCutMessage, " "+n+" ") {
		t.Errorf("%q does not name %s", TransferCutMessage, n)
	}
	if MaxAPISearchResults != MaxUploadTransfer {
		t.Errorf("the export stops at %d, the transfer at %d", MaxAPISearchResults, MaxUploadTransfer)
	}
}

// A search below the transfer's cap raises no notice about it.
func TestSearchUnderTheTransferCapSaysNothing(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}

	req := httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape("s:M10"), nil)
	w := httptest.NewRecorder()
	testSite.Search(w, req)
	if !strings.Contains(w.Body.String(), `name="hashes"`) {
		t.Skip("s:M10 finds nothing in this datastore")
	}
	if strings.Contains(w.Body.String(), TransferCutMessage) {
		t.Error("a search of one set says its transfer is cut")
	}
}

// probeHash is the asset cache-buster, the git commit, which differs between
// two builds of the same page.
var probeHash = regexp.MustCompile(`hash=[0-9a-f]+`)

// TestSearchRenderProbe digests the search page for a corpus of requests
// into the file SEARCH_PROBE_OUT names, so two builds of the handler can be
// compared byte for byte; without the variable it does nothing. Stores have
// to be loaded for the digests to say anything about offers.
func TestSearchRenderProbe(t *testing.T) {
	out := os.Getenv("SEARCH_PROBE_OUT")
	if out == "" {
		t.Skip("SEARCH_PROBE_OUT unset")
	}
	skipWithoutDatastore(t)
	readyToRender(t)

	// A query, then any further parameters after an ampersand.
	queries := []string{
		"r:mythic", "r:mythic&sort=retail", "r:mythic&p=3", "r:mythic&sort=buylist&p=2",
		"s:MH2", "s:MH2&sort=retail", "s:MH2&sort=buylist", "s:MH2&p=2", "s:MH2&sort=alpha&p=2",
		"t:creature s:NEO", "cn>300 s:MH2", "s:MH2 price>5", "s:MH2 buy_price>2",
		"s:MH2 store:ck", "s:MH2 -store:ck", "s:MH2 vendor:ck", "s:MH2 seller:tcglow", "s:MH2 skip:index",
		"s:MH2 cond:NM", "Lightning Bolt", "Lightning Bolt&sort=retail", "Counterspell s:7ED",
		"Collector Booster Box s:MH2", "s:MH2&ps=25&p=2",
	}
	cookies := map[string]string{
		"": "", "skipEmpty": "SearchMiscOpts=skipEmpty", "stores": "SearchListingPriority=stores",
		"factors": "SearchStoreFactors=CK:10:20",
	}

	digests := map[string]string{}
	for _, path := range []string{"/search", "/sealed"} {
		for _, q := range queries {
			query, params, _ := strings.Cut(q, "&")
			target := path + "?q=" + url.QueryEscape(query)
			if params != "" {
				target += "&" + params
			}
			for name, cookie := range cookies {
				// Twice, so a page the same build renders two ways is
				// told apart from one the builds render differently.
				var bodies [2][]byte
				for i := range bodies {
					req := httptest.NewRequest(http.MethodGet, target, nil)
					if cookie != "" {
						req.Header.Set("Cookie", cookie)
					}
					rec := httptest.NewRecorder()
					testSite.Search(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("%s answered %d", target, rec.Code)
					}
					bodies[i] = probeHash.ReplaceAll(rec.Body.Bytes(), nil)
				}
				key := target + " " + name
				sum := sha256.Sum256(bodies[0])
				digests[key] = hex.EncodeToString(sum[:])
				if string(bodies[0]) != string(bodies[1]) {
					digests[key] = "unstable"
					if dir := os.Getenv("SEARCH_PROBE_BODIES"); dir != "" {
						stem := filepath.Join(dir, url.PathEscape(key))
						for i, side := range []string{".a.html", ".b.html"} {
							if err := os.WriteFile(stem+side, bodies[i], 0o644); err != nil {
								t.Fatal(err)
							}
						}
					}
				}
			}
		}
	}

	data, err := json.MarshalIndent(digests, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// readyToRender gives a test what main() gives the server before it renders
// a search: the parsed template cache and the page's log.
func readyToRender(tb testing.TB) {
	tb.Helper()
	if TemplateCache == nil {
		cache, err := buildTemplateCache()
		if err != nil {
			tb.Fatal(err)
		}
		TemplateCache = cache
		tb.Cleanup(func() { TemplateCache = nil })
	}
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	saved := LogPages["Search"]
	tb.Cleanup(func() { LogPages["Search"] = saved })
	LogPages["Search"] = log.New(io.Discard, "", 0)
}

// BenchmarkSearchPage is the search handler end to end, render included,
// for a query that fills the result cap, one that fills a page and one that
// finds a few printings. It needs stores loaded, which TestMain does from a
// B2 key pair in the environment.
func BenchmarkSearchPage(b *testing.B) {
	if len(currentPrices().sellers) == 0 {
		b.Skip("no stores loaded; B2_KEY_ID and B2_APP_KEY load them")
	}
	readyToRender(b)

	for _, q := range []string{"r:mythic", "s:MH2", "Lightning Bolt"} {
		b.Run(q, func(b *testing.B) {
			req := httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(q), nil)
			b.ReportAllocs()
			for range b.N {
				rec := httptest.NewRecorder()
				testSite.Search(rec, req)
				if rec.Code != http.StatusOK {
					b.Fatalf("%s answered %d", q, rec.Code)
				}
			}
		})
	}
}

// BenchmarkSearchSuggestions is the did-you-mean of a misspelled name
// beside filters that keep none of its runner-up names, one of which names
// nothing and so walks the datastore; and of a set or an is: naming
// nothing, which searches once for the printings a rewrite picks from, the
// bare is: over every card.
func BenchmarkSearchSuggestions(b *testing.B) {
	skipWithoutDatastore(b)
	ds := testSite.datastore()
	p := currentPrices()
	for _, q := range []string{"swapm is:plst", "akroma is:ons t:creature", "urza's mine s:atw", "is:riple"} {
		config := parseSearchPage(ds, p, q, false, false, nil, nil, nil)
		b.Run(q, func(b *testing.B) {
			for b.Loop() {
				searchSuggestions(ds, p, q, config, nil, nil, false)
			}
		})
	}
}

// A condition filter narrows an index the API files by condition, as it does a store;
// any other index carries no condition to filter.
func TestConditionFilterNarrowsAnIndexByCondition(t *testing.T) {
	withConfigCopy(t)
	Config().Stores.APIOnlyStores = []string{"BYCOND"}
	config := parseSearchOptionsWrapper("Forest cond:SP")
	if len(config.EntryFilters) == 0 {
		t.Fatal("cond:SP parsed to no entry filter")
	}
	entry := mtgban.InventoryEntry{Conditions: "NM", Price: 1}
	for shorthand, want := range map[string]bool{"BYCOND": false, "PLAIN": true} {
		info := mtgban.ScraperInfo{Shorthand: shorthand, MetadataOnly: true}
		if got := sellerEntryFound(currentPrices(), info, "id", entry, &config); got != want {
			t.Errorf("an NM entry of index %s under cond:SP: found = %v, want %v", shorthand, got, want)
		}
	}
}

// The row under a chart and the chart itself have to mean the same printing,
// which is why the id comes off the resolved target rather than from a second
// resolution of its own.
func TestChartSearchID(t *testing.T) {
	t.Run("the target names the row", func(t *testing.T) {
		target := &chartTarget{BanID: 13456, SearchID: "abcd_f"}
		got, ok := chartSearchID(backend(), "ban:13456", target)
		if !ok || got != "abcd_f" {
			t.Errorf("chartSearchID = %q/%v, want abcd_f/true", got, ok)
		}
	})

	// No archive to resolve against - a deployment without one, or an id that
	// resolved to nothing - still maps a plain matcher id.
	t.Run("a matcher id resolves without a target", func(t *testing.T) {
		skipWithoutDatastore(t)
		uuids := backend().GetUUIDs()
		got, ok := chartSearchID(backend(), uuids[0], nil)
		if !ok || got != uuids[0] {
			t.Errorf("chartSearchID = %q/%v, want %q/true", got, ok, uuids[0])
		}
	})

	// An id nothing can place comes back as it went in, and says so: the caller
	// counts it toward the "left out of the chart" notice rather than dropping
	// it silently.
	t.Run("an unplaceable id says so", func(t *testing.T) {
		got, ok := chartSearchID(backend(), "ban:999999999", nil)
		if ok || got != "ban:999999999" {
			t.Errorf("chartSearchID = %q/%v, want the id back with ok=false", got, ok)
		}
	})
}

// A ban_id and a TCGplayer product id can be the same number - the overlap
// resolveChartTarget's precedence exists to navigate - so neither the target's
// verdict nor the ban: marker may be second-guessed by asking the matcher's
// external map about the raw digits.
func TestChartSearchIDDoesNotGuessBanIDs(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()

	// A product id the matcher really does resolve, so the test turns on the
	// guard rather than on the number failing to match anything.
	var tcgID, card string
	for _, u := range uuids {
		co, err := backend().GetUUID(u)
		if err != nil {
			continue
		}
		id := co.Identifiers["tcgplayerProductId"]
		if id == "" {
			continue
		}
		if _, merr := backend().MatchID(id); merr == nil {
			tcgID, card = id, co.Name
			break
		}
	}
	if tcgID == "" {
		t.Skip("no resolvable tcgplayer product id in the datastore")
	}

	t.Run("a ban: id is never read as a product id", func(t *testing.T) {
		got, ok := chartSearchID(backend(), "ban:"+tcgID, nil)
		if ok {
			t.Errorf("chartSearchID(ban:%s) = %q/true, want it refused: "+
				"that number is our ban_id here, not %s", tcgID, got, card)
		}
	})

	// A target that resolved but could not name a row has already looked
	// everywhere; the raw string is the one thing that must not be retried.
	t.Run("a resolved target that names no row is final", func(t *testing.T) {
		target := &chartTarget{BanID: 42}
		got, ok := chartSearchID(backend(), tcgID, target)
		if ok || got != tcgID {
			t.Errorf("chartSearchID = %q/%v, want the id back with ok=false", got, ok)
		}
	})

	// Without a target there is no archive to have spoken, so a bare product
	// id still resolves the way a chartless deployment needs it to.
	t.Run("a bare product id still resolves with no target", func(t *testing.T) {
		got, ok := chartSearchID(backend(), tcgID, nil)
		if !ok || got == tcgID {
			t.Errorf("chartSearchID(%s) = %q/%v, want the matched card", tcgID, got, ok)
		}
	})
}

// parseChartIDs reads a comma list of ids: blanks and whitespace dropped,
// a repeat kept at its first place, an id the datastore does not know
// skipped. Past the roster's cap the first maxCards are kept and the drop
// flagged; a repeat past the cap is skipped before the cap check, so it
// drops no renderable card. Nothing valid is nil.
func TestParseChartIDs(t *testing.T) {
	type parseCase struct {
		in        string
		want      []string
		truncated bool
	}
	check := func(tc parseCase) {
		t.Helper()
		got, truncated := parseChartIDs(backend(), tc.in)
		if !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) || truncated != tc.truncated {
			t.Errorf("parseChartIDs(%q) = (%v, %v), want (%v, %v)", tc.in, got, truncated, tc.want, tc.truncated)
		}
	}
	// These need no card data, so they run without the datastore too.
	for _, tc := range []parseCase{
		{"", nil, false},
		{",,", nil, false},
		{"not-a-real-uuid,nope", nil, false},
	} {
		check(tc)
	}

	maxCards := len(multiCardPalette)
	ids := nRealUUIDs(t, maxCards+2)
	a, b := ids[0], ids[1]
	for _, tc := range []parseCase{
		{a, []string{a}, false},
		{"  " + a + " , ," + b + "  ", []string{a, b}, false},
		{a + "," + b + "," + a, []string{a, b}, false},
		{"not-a-real-uuid," + a + ",also-bogus", []string{a}, false},
		{strings.Join(ids, ","), ids[:maxCards], true},
		{strings.Join(ids[:maxCards], ","), ids[:maxCards], false},
		{strings.Join(ids[:maxCards], ",") + "," + a, ids[:maxCards], false},
	} {
		check(tc)
	}
}
