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
	"math/rand/v2"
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
	"github.com/mtgban/mtgban-website/apisig"
	"github.com/mtgban/mtgban-website/internal/access"
	"github.com/mtgban/mtgban-website/internal/auctionlots"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/embed"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/mtgban-website/internal/natcmp"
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

// Every printing of a card shares its printings row, which searchMetadata
// keeps once; another card gets a row of its own.
func TestSearchMetadataSharesPrintingRows(t *testing.T) {
	skipWithoutDatastore(t)

	bolts, err := attemptMatch(backend(), "Lightning Bolt")
	if err != nil || len(bolts) < 2 {
		t.Fatalf("attemptMatch(Lightning Bolt) = %v, %v: want two printings or more", bolts, err)
	}
	counterspells, err := attemptMatch(backend(), "Counterspell")
	if err != nil || len(counterspells) == 0 {
		t.Fatalf("attemptMatch(Counterspell) = %v, %v", counterspells, err)
	}
	keys := []string{bolts[0], bolts[1], counterspells[0]}

	_, printings := searchMetadata(currentDatastore(), currentPrices(), nil, nil, currency.Display{}, keys, false)
	if len(printings.Rows) != 2 {
		t.Fatalf("%d rows for two cards, want 2", len(printings.Rows))
	}
	if printings.Of[keys[0]] != printings.Of[keys[1]] {
		t.Errorf("two Lightning Bolt printings name rows %d and %d, want one", printings.Of[keys[0]], printings.Of[keys[1]])
	}
	if printings.Of[keys[0]] == printings.Of[keys[2]] {
		t.Errorf("Lightning Bolt and Counterspell share row %d", printings.Of[keys[0]])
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

	// The two prices of a merged row are one store's only at one rate
	euros := storeCurrency{"EUR", 1.05}
	for market, want := range map[storeCurrency]storeCurrency{euros: euros, {"EUR", 1.06}: {}, {}: {}} {
		row, _ := collapseIndex([]SearchEntry{{Shorthand: "MKMLow", Price: 1, Quoted: euros}, {Shorthand: "MKMTrend", Price: 2, Quoted: market}}, "MKMLow", "MKMTrend", "", "", "CM")
		if row.Quoted != want {
			t.Errorf("low in %v with trend in %v: row in %v, want %v", euros, market, row.Quoted, want)
		}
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
		{name: "qty>5", entries: []FilterEntryElem{{Name: "qty_greater_than", ValuesInt: []int{5}}}},
		{name: "qty<5", entries: []FilterEntryElem{{Name: "qty_less_than", ValuesInt: []int{5}}}, wantSeller: true, wantVendor: true},
		{name: "ratio>50", entries: []FilterEntryElem{{Name: "ratio_greater_than", ValuesFloat64: []float64{50}, OnlyForVendor: true}}, wantSeller: true},
		{name: "ratio>30 on both sides", entries: []FilterEntryElem{{Name: "ratio_greater_than", ValuesFloat64: []float64{30}}}, wantVendor: true},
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
			{Name: "ratio_greater_than", ValuesFloat64: []float64{50}, OnlyForVendor: true},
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

// A store hidden from the reader answers no search, whichever filter, pool or
// sort names it, while one the reader hid is still compared against. An API
// key reads the stores outside its scope no more than that.
func TestRefusedStoresAnswerNoSearch(t *testing.T) {
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{
		{"Fixture Card Alpha", "1"}, {"Fixture Card Beta", "2"},
	})
	b.Hashes = map[string][]string{
		matcher.Normalize("Fixture Card Alpha"): {"FIXTUREA-1"},
		matcher.Normalize("Fixture Card Beta"):  {"FIXTUREA-2"},
	}
	b.Sets["FIXTUREA"].ReleaseDateTime = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	seller := func(shorthand string, listed map[string]float64) mtgban.Seller {
		inventory := mtgban.InventoryRecord{}
		for id, price := range listed {
			inventory.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: price, Quantity: 1})
		}
		return mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: shorthand, Name: shorthand})
	}
	buylist := mtgban.BuylistRecord{}
	buylist.Add("FIXTUREA-2", &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 40, Quantity: 1})
	s := fixtureSite(t, b, []mtgban.Seller{
		seller("VIS", map[string]float64{"FIXTUREA-1": 10, "FIXTUREA-2": 10}),
		seller("REF", map[string]float64{"FIXTUREA-2": 40}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(buylist, mtgban.ScraperInfo{Shorthand: "REFBL", Name: "REFBL"}),
	})
	signingEnabled(t, true)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")
	withConfigCopy(t)
	savedLogs := LogPages
	t.Cleanup(func() { LogPages = savedLogs })
	LogPages = map[string]*log.Logger{"Search": log.New(io.Discard, "", 0)}

	// found is the cards a page or an API answer holds, in its order.
	cardID := regexp.MustCompile(`FIXTUREA-\d`)
	found := func(handler http.HandlerFunc, target string, cookies map[string]string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for name, value := range cookies {
			req.AddCookie(&http.Cookie{Name: name, Value: value})
		}
		req.RemoteAddr = "192.0.2.91:1234"
		rec := httptest.NewRecorder()
		handler(rec, req)
		return strings.Join(dedupeKeys(cardID.FindAllString(rec.Body.String(), -1)), " ")
	}
	key := func(scope string) string {
		return "&sig=" + url.QueryEscape(apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
			API:     scope,
			Fields:  url.Values{"APImode": {"all"}, "UserEmail": {"plan@example.com"}},
			Expires: time.Now().Add(time.Hour).Unix(),
		}))
	}
	const both = "FIXTUREA-1 FIXTUREA-2"

	for _, tt := range []struct {
		query, cookie string
		// What a reader the store is shown to finds, and one it is not
		shown, refused string
	}{
		{"s:FIXTUREA price<REF*0.26", "", "FIXTUREA-2", ""},
		{"s:FIXTUREA price<REF*0.24", "", "", ""},
		{"s:FIXTUREA -price<REF*0.26 -store:REF", "", "FIXTUREA-1", both},
		{"s:FIXTUREA price<VIS,REF", "", "FIXTUREA-2", ""},
		{"s:FIXTUREA arb_price<REFBL*0.26", "", "FIXTUREA-2", ""},
		{"in:(store:REF)", "", "FIXTUREA-2", ""},
		{"s:FIXTUREA -in:(store:REF)", "", "FIXTUREA-1", both},
		{"in:(in:(store:REF))", "", "FIXTUREA-2", ""},
		{"in:(vendor:REFBL)", "", "FIXTUREA-2", ""},
		{"in:(s:FIXTUREA store:REF)", "", "FIXTUREA-2", ""},
		{"in:(s:FIXTUREA price>20)", "", "FIXTUREA-2", ""},
		{"in:(s:FIXTUREA price<REF*0.26)", "", "FIXTUREA-2", ""},
		{"s:FIXTUREA sort:retail", "SearchSellersPriority", "FIXTUREA-2 FIXTUREA-1", both},
		{"s:FIXTUREA sort:buylist", "SearchVendorsPriority", "FIXTUREA-2 FIXTUREA-1", both},
	} {
		cookies := map[string]string{}
		switch tt.cookie {
		case "SearchSellersPriority":
			cookies[tt.cookie] = "REF"
		case "SearchVendorsPriority":
			cookies[tt.cookie] = "REFBL"
		}
		targets := []string{"/search?q=" + url.QueryEscape(tt.query)}
		// A pinned bar's sort is not read
		if tt.cookie == "" {
			targets = append(targets, "/search?scope="+url.QueryEscape(tt.query))
		}

		Config().Stores = StoresConfig{}
		cookies["SearchSellersList"], cookies["SearchVendorsList"] = "REF", "REFBL"
		for _, target := range targets {
			got := found(s.Search, target, cookies)
			if got != tt.shown {
				t.Errorf("%s: a reader who hid the store finds %q, want %q", target, got, tt.shown)
			}
		}
		delete(cookies, "SearchSellersList")
		delete(cookies, "SearchVendorsList")

		for name, stores := range map[string]StoresConfig{
			"on the block lists": {SearchRetailBlockList: []string{"REF"}, SearchBuylistBlockList: []string{"REFBL"}},
			"API only":           {APIOnlyStores: []string{"REF", "REFBL"}},
		} {
			Config().Stores = stores
			for _, target := range targets {
				got := found(s.Search, target, cookies)
				if got != tt.refused {
					t.Errorf("%s: a store %s finds %q, want %q", target, name, got, tt.refused)
				}
			}
		}

		// JSON keys its cards in their own order, so a sort does not show
		if tt.cookie != "" {
			continue
		}
		Config().Stores = StoresConfig{}
		api := "/api/v2/search/retail/" + url.PathEscape(tt.query) + ".json?id=ban"
		got := found(s.SearchAPI, api+key("VIS,REF,REFBL"), nil)
		if got != tt.shown {
			t.Errorf("%s: a key sold the store finds %q, want %q", tt.query, got, tt.shown)
		}
		got = found(s.SearchAPI, api+key("VIS"), nil)
		if got != tt.refused {
			t.Errorf("%s: a key not sold the store finds %q, want %q", tt.query, got, tt.refused)
		}
	}

	// The bot, a link's preview, a custom buylist and the did-you-mean keep to
	// the same stores.
	openSearch(t)
	const pooled = "fixture in:(store:REF)"
	customRules := func() []customBuylistRule {
		return []customBuylistRule{{rate: 0.5, seller: "ref"}, {rate: 0.5, seller: "VIS"}, {rate: 0.5, seller: "REF", sealed: true, fallback: "VIS"}, {rate: 0.5, seller: "VIS", sealed: true, fallback: "REF"}}
	}
	for _, tt := range []struct {
		name    string
		stores  StoresConfig
		card    string
		price   float64
		sellers []string
	}{
		{"shown", StoresConfig{}, "FIXTUREA-2", 20, []string{"ref", "VIS", "REF/VIS", "VIS/REF"}},
		{"refused", StoresConfig{APIOnlyStores: []string{"REF", "REFBL"}}, "", 5, []string{"", "VIS", "", "VIS"}},
		// Settings still offers sealed rules a store only search hides
		{"hidden from search", StoresConfig{SearchRetailBlockList: []string{"REF"}}, "", 5, []string{"", "VIS", "REF/VIS", "VIS/REF"}},
	} {
		Config().Stores = tt.stores
		bot, _ := parseMessage(s.datastore(), s.prices(), pooled, false)
		var card string
		if bot != nil {
			card = bot.CardID
		}
		if card != tt.card {
			t.Errorf("%s: the bot finds %q, want %q", tt.name, card, tt.card)
		}

		wantCode := http.StatusOK
		if tt.card == "" {
			wantCode = http.StatusNotFound
		}
		rec := httptest.NewRecorder()
		s.SearchOEmbed(rec, httptest.NewRequest(http.MethodGet, "/search/oembed?url="+url.QueryEscape("https://mtgban.com/search?q="+url.QueryEscape(pooled)), nil))
		if rec.Code != wantCode {
			t.Errorf("%s: the preview answers %d, want %d", tt.name, rec.Code, wantCode)
		}

		rules := withCustomEditions(httptest.NewRequest(http.MethodGet, "/search", nil), customRules())
		var sellers []string
		for _, rule := range rules {
			sellers = append(sellers, strings.TrimSuffix(rule.seller+"/"+rule.fallback, "/"))
		}
		if !slices.Equal(sellers, tt.sellers) {
			t.Errorf("%s: the rules price off %q, want %q", tt.name, sellers, tt.sellers)
		}
		offers := customBuylistOffers(b, s.prices(), rules, []string{"FIXTUREA-2"})
		if len(offers) != 1 || offers[0].price != tt.price {
			t.Errorf("%s: the custom buylist offers %+v, want one at %v", tt.name, offers, tt.price)
		}
	}
	for query, want := range map[string]string{
		"beta sm:any r:fixturea in:(s:FIXTUREA)":            "rekeyed",
		"beta sm:any r:fixturea in:(store:REF)":             "as typed",
		"beta sm:any r:fixturea in:(in:(store:REF) r:rare)": "as typed",
		"beta sm:any r:fixturea in:(s:FIXTUREA price>20)":   "as typed",
	} {
		got, _ := searchSuggestions(s.datastore(), s.prices(), query, parseSearchOptionsNG(b, s.prices(), query, nil, nil, nil), nil, nil, false)
		if (len(got) > 0) != (want == "rekeyed") {
			t.Errorf("%q: did-you-mean %q, want the filters %s", query, got, want)
		}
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

	search := func(t *testing.T, configured bool, families ...string) string {
		t.Helper()

		// One stocked seller so the search has a result to render, plus a
		// reference seller per marketplace under test, listed in the dumps
		// bucket when configured.
		sellers := []mtgban.Seller{mtgban.NewSellerFromInventory(stock,
			mtgban.ScraperInfo{Name: "CK", Shorthand: "CK"})}
		idx := newScraperIndex()
		for _, family := range families {
			sellers = append(sellers, mtgban.NewSellerFromInventory(mtgban.InventoryRecord{},
				mtgban.ScraperInfo{Name: family, Shorthand: family, Family: family, MetadataOnly: true}))
			if configured {
				idx.add(strings.ToLower(family), "retail", family)
			}
		}
		withPrices(t, sellers, currentPrices().vendors)
		withScraperIndex(t, idx)

		rec := httptest.NewRecorder()
		testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(uuid), nil))
		return rec.Body.String()
	}

	out := search(t, true)
	if strings.Contains(out, ">TCGplayer<") || strings.Contains(out, ">CardMarket<") {
		t.Error("a site carrying neither marketplace linked one anyway")
	}

	out = search(t, true, "TCG")
	if !strings.Contains(out, ">TCGplayer<") {
		t.Error("a site carrying TCGplayer did not link it")
	}
	if strings.Contains(out, ">CardMarket<") {
		t.Error("a site carrying no Cardmarket linked it anyway")
	}

	// An uploaded store whose free-text family reads TCG is not TCGplayer.
	out = search(t, false, "TCG")
	if strings.Contains(out, ">TCGplayer<") {
		t.Error("a seller the dumps bucket does not list counted as TCGplayer")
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
		{"operators no key takes", "/search?q=" + url.QueryEscape("Lightning Bolt price:10 s=NEO s=NEO in:(qty:4) cn>=1"), false, []string{"Unsupported operator: price:10, s=NEO</i>"}},
		{"on a phone, an operator its key does not take", "/search?q=" + url.QueryEscape("Lightning Bolt -qty=4"), true, []string{"Unsupported operator: -qty=4</p>"}},
		{"an unsupported operator and a search that finds nothing", "/search?q=zzzqx+price:10", false, []string{"Unsupported operator: price:10", NoCardsMessage}},
		{"on a phone, an unsupported operator and a search that finds nothing", "/search?q=zzzqx+price:10", true, []string{"Unsupported operator: price:10</p>"}},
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

// A pool holds the cards its subquery finds searched on its own, the store,
// price and quantity terms in it included.
func TestPoolJudgesOffers(t *testing.T) {
	b := fixtureBackend("FIX", "Fixture Edition", "2020-01-01", [][2]string{{"Card One", "1"}, {"Card Two", "2"}, {"Card Three", "3"}})
	seller := func(shorthand string, graded bool, inventory mtgban.InventoryRecord) mtgban.Seller {
		return mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Name: shorthand, Shorthand: shorthand, GradedMode: graded})
	}
	s := fixtureSite(t, b, []mtgban.Seller{
		seller("SHOP", false, mtgban.InventoryRecord{
			"FIX-1": {{Conditions: "NM", Price: 5, Quantity: 4}},
			"FIX-2": {{Conditions: "NM", Price: 90, Quantity: 1}},
		}),
		seller("OTHER", false, mtgban.InventoryRecord{"FIX-3": {{Conditions: "NM", Price: 60, Quantity: 1}}}),
		seller("SLABS", true, mtgban.InventoryRecord{"FIX-1": {{Conditions: "NM", Price: 40, Quantity: 1}}}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{"FIX-1": {{Conditions: "NM", BuyPrice: 3, Quantity: 1}}}, mtgban.ScraperInfo{Name: "BUYS", Shorthand: "BUYS"}),
	})
	for query, want := range map[string]string{
		"in:(store:SHOP)":                      "FIX-1 FIX-2",
		"in:(s:FIX store:SHOP)":                "FIX-1 FIX-2",
		"in:(s:FIX seller:OTHER)":              "FIX-3",
		"in:(s:FIX vendor:BUYS)":               "FIX-1",
		"in:(s:FIX price>50)":                  "FIX-2 FIX-3",
		"in:(price>50)":                        "FIX-2 FIX-3",
		"in:(s:FIX store:SHOP price>50)":       "FIX-2",
		"in:(s:FIX buy_price>2)":               "FIX-1",
		"in:(s:FIX qty>=4)":                    "FIX-1",
		"in:(s:FIX is:graded)":                 "FIX-1",
		"in:(in:(s:FIX price>50) store:OTHER)": "FIX-3",
		"in:(s:FIX store:SHOP) in:(price>50)":  "FIX-2",
		"s:FIX -in:(s:FIX store:SHOP)":         "FIX-3",
		"s:FIX -in:(s:FIX price>50)":           "FIX-1",
		"s:FIX -in:(s:FIX price>1000)":         "FIX-1 FIX-2 FIX-3",
		"in:(s:FIX price>1000)":                "",
		"in:(s:FIX cond:HP)":                   "FIX-1 FIX-2 FIX-3",
	} {
		keys, err := searchAndFilter(s.datastore(), s.prices(), parseSearchOptionsNG(b, s.prices(), query, nil, nil, nil))
		if err != nil && !errors.Is(err, errEmptyPool) {
			t.Errorf("%q: %v", query, err)
		}
		slices.Sort(keys)
		got := strings.Join(keys, " ")
		if got != want {
			t.Errorf("%q holds %q, want %q", query, got, want)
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
		// The store is read to seed the pool, and to judge what it holds
		reads int32
	}{
		{"a pool the fallback cannot answer from", lea[:1], 2},
		{"an empty pool", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := registerCountingSeller(t, "POOLCOUNT", tc.uuids)
			config := parseSearchOptionsNG(ds.backend, currentPrices(), "confetti in:(store:POOLCOUNT)", nil, nil, nil)
			result := runSearch(httptest.NewRequest("GET", "/search", nil), ds, currentPrices(), config)
			if len(result.keys) != 0 || result.message != NoCardsMessage {
				t.Fatalf("got %d keys, message %q; want no cards", len(result.keys), result.message)
			}
			if reads.Load() != tc.reads {
				t.Errorf("the store was read %d times, want %d", reads.Load(), tc.reads)
			}
		})
	}
}

// The result cap counts the cards the price filters keep, not the ones they
// were asked about: a few priced cards among more than the cap all come back.
func TestSearchCapCountsFilteredCards(t *testing.T) {
	skipWithoutDatastore(t)
	ds := currentDatastore()
	creatures, err := searchAndFilter(ds, currentPrices(), parseSearchOptionsNG(ds.backend, currentPrices(), "t:creature", nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(creatures) <= MaxSearchTotalResults {
		t.Skip("t:creature does not fill the result cap in this datastore")
	}

	inventory := mtgban.InventoryRecord{}
	var pricey []string
	for i, id := range creatures {
		price := 1.0
		if i%500 == 0 {
			price = 60
			pricey = append(pricey, id)
		}
		inventory[id] = []mtgban.InventoryEntry{{Conditions: "NM", Price: price, Quantity: 1}}
	}
	slices.Sort(pricey)
	now := time.Now()
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "CAPTEST", Name: "Cap Test", InventoryTimestamp: &now}),
	}, nil)

	search := func(query string) searchResults {
		config := parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil)
		return runSearch(httptest.NewRequest(http.MethodGet, "/search", nil), ds, currentPrices(), config)
	}

	result := search("t:creature price>50")
	if !slices.Equal(slices.Sorted(slices.Values(result.keys)), pricey) {
		t.Errorf("price>50 found %d cards, want the %d priced over it", len(result.keys), len(pricey))
	}
	if result.message != "" || result.total != 0 {
		t.Errorf("price>50 says %q of %d, want no notice", result.message, result.total)
	}

	result = search("t:creature price<50")
	if len(result.keys) != MaxSearchTotalResults || result.message != TooManyMessage {
		t.Errorf("price<50 found %d cards and says %q, want the cap and its notice", len(result.keys), result.message)
	}
	if result.total != len(creatures)-len(pricey) {
		t.Errorf("price<50 counts %d cards, want %d", result.total, len(creatures)-len(pricey))
	}
}

// A store the default blocklist hides renders its name in italics on both
// pages, on seller and buyer rows alike, its flag in a span that stays
// upright, and an open store does not.
func TestRestrictedStoreRendersItalic(t *testing.T) {
	const id = "card"
	rows := func() []SearchEntry {
		return []SearchEntry{
			{ScraperName: "Hidden", Shorthand: "HID", Country: "🇨🇦", Price: 5, URL: "https://example.com/h", Restricted: true},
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
		flag := `Hidden <span class="store-flag">🇨🇦</span></a>`
		if n := strings.Count(out, flag); n != 2 {
			t.Errorf("mobile=%v: %d names end in %s, want 2 (seller and buyer)", mobile, n, flag)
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

	// In the datastore's order, whichever store names the card first
	seeded, ok := storeSeedUUIDs(ds.backend, p, parseSearchOptionsNG(ds.backend, p, `vendor:STOREB,STOREA`, nil, nil, nil))
	if !ok || !slices.Equal(seeded, stocked) {
		t.Errorf("storeSeedUUIDs(vendor:STOREB,STOREA) = (%v, %v), want %v", seeded, ok, stocked)
	}

	seeded, ok = storeSeedUUIDs(ds.backend, p, parseSearchOptionsNG(ds.backend, p, `-vendor:TEST`, nil, nil, nil))
	if ok || seeded != nil {
		t.Errorf("storeSeedUUIDs(-vendor:TEST) = (%v, %v), want (nil, false)", seeded, ok)
	}
	if got := count(t, `-vendor:TEST`); got != len(uuids) {
		t.Errorf("-vendor:TEST found %d cards on the unseeded path, want all %d", got, len(uuids))
	}
}

// The search page names itself for what it shows, after the card it was asked
// for, in both the desktop and the phone template. Where two names apply the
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
		{"/search?q=Counterspell", false, "Counterspell - BAN Search"},
		{"/sealed", false, "BAN Sealed Search"},
		{"/sealed?q=Counterspell", false, "Counterspell - BAN Sealed Search"},
		{"/sets", false, "BAN Editions"},
		{"/sets?sort=name", false, "BAN Editions"},
		{"/sets?q=Counterspell", false, "Counterspell - BAN Search"},
		{"/search?" + chart, false, "Counterspell - BAN Chart"},
		{"/sealed?" + chart, false, "Counterspell - BAN Chart"},
		{"/sets?" + chart, false, "Counterspell - BAN Chart"},
		{"/search?" + chart + "&q=Counterspell", false, "Counterspell - BAN Search"},
		{"/sealed?" + chart + "&q=Counterspell", false, "Counterspell - BAN Sealed Search"},
		{"/search?" + chart + "&modal=1", false, "BAN Search"},
		{"/sealed?" + chart + "&modal=1", false, "BAN Sealed Search"},
		{"/sets?" + chart + "&modal=1", false, "BAN Editions"},
		{"/sets?chart=zzz", false, "zzz - BAN Search"},
		{"/search?" + chart, true, "Counterspell - BAN Search"},
		{"/sealed?" + chart, true, "Counterspell - BAN Sealed Search"},
		{"/sets?" + chart, true, "Counterspell - BAN Search"},
		{"/search?" + long, false, "BAN Search"},
		{"/sealed?" + long, false, "BAN Search"},
		{"/sets?" + long, false, "BAN Search"},
	} {
		withSigMode(t, true, c.locked)
		for _, mobile := range []string{"false", "true"} {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, c.page, nil)
			r.AddCookie(&http.Cookie{Name: "MobileView", Value: mobile})
			testSite.Search(w, r)

			_, title, _ := strings.Cut(w.Body.String(), "<title>")
			title, _, _ = strings.Cut(title, "</title>")
			if title != c.want {
				t.Errorf("%.60s (locked %v, mobile %s): title %q, want %q", c.page, c.locked, mobile, title, c.want)
			}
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

// TestAlphabeticalSortUsesEnglishNames is the SOA case from the site: a
// search for the Japanese Mystical Archive scrolls sorted alphabetically
// has to read A-to-Z off the English names, not off whatever order the
// kanji of the printed names happen to fall in.
func TestAlphabeticalSortUsesEnglishNames(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()

	var keys []string
	for _, uuid := range uuids {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.SetCode != "SOA" || co.Language != "Japanese" {
			continue
		}
		keys = append(keys, uuid)
	}
	if len(keys) == 0 {
		t.Skip("no Japanese SOA printings in the datastore")
	}

	sortData := resolveSortingData(backend(), keys)
	sort.Slice(keys, func(i, j int) bool {
		return cmpSetsAlphabetical(sortData[keys[i]], sortData[keys[j]])
	})

	prev := ""
	for _, uuid := range keys {
		co := sortData[uuid].co
		if co.FlavorName == "" {
			t.Errorf("%s has no localized name, so this set no longer covers the case", co.Name)
		}
		if prev != "" && sortData[uuid].nameLower < prev {
			t.Errorf("%q sorts after %q: the order is not following the English names", co.Name, prev)
		}
		prev = sortData[uuid].nameLower
	}
}

// TestAlphabeticalSortGroupsLocalizedReprints checks the other half of
// keying on the English name: a localized printing lands next to the
// English one it reprints, instead of filing itself under its own name.
func TestAlphabeticalSortGroupsLocalizedReprints(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()

	var keys []string
	for _, uuid := range uuids {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Name != "Akroma's Will" {
			continue
		}
		keys = append(keys, uuid)
	}
	if len(keys) < 2 {
		t.Skip("not enough printings of the test card")
	}

	sortData := resolveSortingData(backend(), keys)
	sort.Slice(keys, func(i, j int) bool {
		return cmpSetsAlphabetical(sortData[keys[i]], sortData[keys[j]])
	})

	var localized int
	for _, uuid := range keys {
		co := sortData[uuid].co
		if co.Name != "Akroma's Will" {
			t.Fatalf("unrelated card %q in the group", co.Name)
		}
		if allLanguageFlags[co.Language] != "" {
			localized++
		}
	}
	if localized == 0 {
		t.Skip("no foreign printing of the test card to group")
	}
}

func wrathOfGodKeys(t *testing.T) []string {
	t.Helper()
	skipWithoutDatastore(t)
	var keys []string
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Name != "Wrath of God" || co.Sealed {
			continue
		}
		keys = append(keys, uuid)
	}
	if len(keys) < 2 {
		t.Skip("not enough printings of the test card")
	}
	return keys
}

// TestAlphabeticalSortReadsOneNameInTwoSpellings is Pokemon's Ho-Oh, also
// spelled Ho-oh: the two spellings sort as one name, by number, each card
// with its nonfoil first, either way round, instead of tying and scattering
// both cards' finishes.
func TestAlphabeticalSortReadsOneNameInTwoSpellings(t *testing.T) {
	b := &matcher.Backend{Sets: map[string]*matcher.Set{"S": {Code: "S", Name: "Set"}}, UUIDs: map[string]*matcher.CardObject{}}
	var keys []string
	for _, printing := range [][3]string{
		{"Ho-Oh", "1", "holofoil"},
		{"Ho-oh", "2", "nonfoil"},
		{"Ho-Oh", "1", "nonfoil"},
		{"Ho-oh", "2", "holofoil"},
	} {
		name, number, finish := printing[0], printing[1], printing[2]
		uuid := number + "_" + finish
		b.AddPrinting(&matcher.Card{Name: name, Number: number, SetCode: "S"}, uuid, finish)
		keys = append(keys, uuid)
	}
	b.IndexSets()
	ds := testSite.newDatastore(b, time.Now())

	for _, sortMode := range []string{"alpha", "hybrid"} {
		for reversed, want := range map[bool][]string{
			false: {"1_nonfoil", "1_holofoil", "2_nonfoil", "2_holofoil"},
			true:  {"2_nonfoil", "2_holofoil", "1_nonfoil", "1_holofoil"},
		} {
			sorted := slices.Clone(keys)
			sortSearchKeys(httptest.NewRequest(http.MethodGet, "/search", nil), ds, currentPrices(), sorted, nil, nil, sortMode, reversed)
			if !slices.Equal(sorted, want) {
				t.Errorf("%s reversed %v: sorted %v, want %v", sortMode, reversed, sorted, want)
			}
		}
	}
}

// TestHybridSortFilesReprintsUnderParent checks that Alternate Fourth
// Edition and Foreign Black Border sort right after the set they reprint,
// not under A and F.
func TestHybridSortFilesReprintsUnderParent(t *testing.T) {
	keys := wrathOfGodKeys(t)
	sortData := resolveSortingData(backend(), keys)
	fileReprintsUnderParent(sortData, getReprintParents(backend()))
	sort.Slice(keys, func(i, j int) bool {
		return cmpSetsAlphabeticalSet(sortData[keys[i]], sortData[keys[j]])
	})

	var sets []string
	for _, uuid := range keys {
		code := sortData[uuid].co.SetCode
		if len(sets) == 0 || sets[len(sets)-1] != code {
			sets = append(sets, code)
		}
	}
	for want, after := range map[string]string{"4EDALT": "4ED", "4BB": "4EDALT", "FBB": "3ED"} {
		i := slices.Index(sets, want)
		if i < 1 || sets[i-1] != after {
			t.Errorf("%s does not follow %s: %v", want, after, sets)
		}
	}
}

// TestAlphabeticalSortBreaksSameDateTies checks that printings sharing a
// name, date and number (4ED, 4EDALT, 4BB) sort the same way every time.
func TestAlphabeticalSortBreaksSameDateTies(t *testing.T) {
	keys := wrathOfGodKeys(t)
	sortData := resolveSortingData(backend(), keys)
	less := func(k []string) func(i, j int) bool {
		return func(i, j int) bool {
			return cmpSetsAlphabetical(sortData[k[i]], sortData[k[j]])
		}
	}
	sort.Slice(keys, less(keys))
	rng := rand.New(rand.NewPCG(1, 2))
	for range 20 {
		shuffled := slices.Clone(keys)
		rng.Shuffle(len(shuffled), func(i, j int) {
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
		})
		sort.Slice(shuffled, less(shuffled))
		if !slices.Equal(keys, shuffled) {
			t.Fatal("order depends on the input order")
		}
	}
}

// TestNumberOrderIsOneOrder sorts Secret Lair's printings, whose numbers mix
// plain digits with marked ones (1553, 1553★, 800), into one order whatever
// order they arrive in, stripped or not: a comparison that reads some
// numbers by value and others as strings loops, and the sort then depends
// on its input.
func TestNumberOrderIsOneOrder(t *testing.T) {
	skipWithoutDatastore(t)
	set, err := backend().GetSet("SLD")
	if err != nil {
		t.Skip("no Secret Lair in this datastore")
	}
	var keys []string
	for _, card := range set.Cards {
		keys = append(keys, card.UUID)
	}
	sortData := resolveSortingData(backend(), keys)

	rng := rand.New(rand.NewPCG(3, 4))
	for _, strip := range []bool{false, true} {
		var first []string
		for range 10 {
			rng.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
			sorted := slices.Clone(keys)
			sort.SliceStable(sorted, func(i, j int) bool {
				return cmpNumberAndFinish(sortData[sorted[i]], sortData[sorted[j]], strip)
			})
			if first == nil {
				first = sorted
				continue
			}
			if !slices.Equal(first, sorted) {
				t.Fatalf("strip %v: the order depends on the input", strip)
			}
		}
	}

	for _, tc := range []struct{ a, b string }{
		{"800", "1553"}, {"1553", "1553★"}, {"800", "1553★"}, {"12", "A-5"}, {"9", "12a"},
	} {
		if natcmp.Compare(tc.a, tc.b) >= 0 || natcmp.Compare(tc.b, tc.a) <= 0 {
			t.Errorf("%s should come before %s", tc.a, tc.b)
		}
	}
}

// TestCmpNumberAndFinishReadsEachShape pins both readings on the shapes a set
// may or may not hold: stripped, the digits' value first, a number without
// digits last and an equal value read on as written; unstripped, the number
// as a reader goes through it.
func TestCmpNumberAndFinishReadsEachShape(t *testing.T) {
	numbered := func(number string) *SortingData {
		return &SortingData{co: &matcher.CardObject{Card: matcher.Card{Number: number}}}
	}
	for _, tc := range []struct {
		first, second string
		strip         bool
	}{
		{"800", "1553", true},
		{"1553", "1553★", true},
		{"12a", "12b", true},
		{"A-5", "12", true},
		{"999", "S", true},
		{"800", "1553", false},
		{"1553", "1553★", false},
		{"12", "A-5", false},
		{"9", "12a", false},
	} {
		a, b := numbered(tc.first), numbered(tc.second)
		if !cmpNumberAndFinish(a, b, tc.strip) || cmpNumberAndFinish(b, a, tc.strip) {
			t.Errorf("strip %v: %s should come before %s", tc.strip, tc.first, tc.second)
		}
	}
}

// TestSetCodePrefix reads a set code before the last dash only with a
// letter in it and a digit after it.
func TestSetCodePrefix(t *testing.T) {
	for number, want := range map[string]string{
		"OP01-016": "OP01", "10E-105": "10E", "LOB-EN001": "LOB", "T-001": "T", "IFIYW-1": "IFIYW",
		"MP25-EN001": "MP25", "2024-10": "", "2J-b": "", "LGS360-FUN001": "", "1553★": "", "DON": "", "12a": "",
	} {
		if got := setCodePrefix(number); got != want {
			t.Errorf("setCodePrefix(%q) = %q, want %q", number, got, want)
		}
	}
}

// TestPrefixedNumbersSortByPrefixFirst orders numbers with a set code
// prefix by prefix within each release date, after the plain numbers.
func TestPrefixedNumbersSortByPrefixFirst(t *testing.T) {
	skipWithoutDatastore(t)
	for _, code := range []string{"SLD", "PLST"} {
		var keys []string
		seen := map[string]bool{}
		for _, card := range backend().Sets[code].Cards {
			if !seen[card.Number] {
				seen[card.Number] = true
				keys = append(keys, card.UUID)
			}
		}
		sortData := resolveSortingData(backend(), keys)
		sort.Slice(keys, func(i, j int) bool { return cmpSets(sortData[keys[i]], sortData[keys[j]]) })
		for i := 1; i < len(keys); i++ {
			previous, current := sortData[keys[i-1]], sortData[keys[i]]
			if !previous.releaseDate.Equal(current.releaseDate) {
				continue
			}
			if natcmp.Compare(previous.numberPrefix, current.numberPrefix) > 0 {
				t.Errorf("%s: %s sorts before %s on one date", code, previous.co.Number, current.co.Number)
			}
		}
	}
}

// Printings sharing a number order one way whatever their promo types:
// three that differ in promos and finish, and two that differ only in a
// finish the flags read alike, form a strict order, never a loop or a tie.
func TestNumberOrderIsTotalWithinANumber(t *testing.T) {
	printing := func(uuid, finish string, foil, etched bool, promos ...string) *SortingData {
		co := &matcher.CardObject{Card: matcher.Card{UUID: uuid, Number: "1", PromoTypes: promos}, Foil: foil, Etched: etched}
		co.Finish = finish
		return &SortingData{co: co, finish: finishOrder(co), finishName: finish}
	}
	all := []*SortingData{
		printing("x", "foil", true, false),
		printing("y", "etched", false, true, "a"),
		printing("z", "nonfoil", false, false, "b"),
		printing("h", "holofoil", true, false, "a"),
		printing("r", "reverseHolofoil", true, false, "a"),
	}
	for _, strip := range []bool{false, true} {
		less := func(a, b *SortingData) bool { return cmpNumberAndFinish(a, b, strip) }
		for _, a := range all {
			for _, b := range all {
				if a != b && less(a, b) == less(b, a) {
					t.Errorf("strip %v: %s and %s tie or loop", strip, a.co.UUID, b.co.UUID)
				}
				for _, c := range all {
					if less(a, b) && less(b, c) && !less(a, c) {
						t.Errorf("strip %v: %s < %s < %s but not %s < %s", strip, a.co.UUID, b.co.UUID, c.co.UUID, a.co.UUID, c.co.UUID)
					}
				}
			}
		}
	}
}

// A saved default grouped by set is what the Alphabetical button asks for, and
// the page sorts as the URL says: sort=alpha is plain alpha whatever is saved.
func TestAlphabeticalButtonAsksForTheGroupedDefault(t *testing.T) {
	request := func(saved string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/search?q=x&sort=alpha", nil)
		if saved != "" {
			r.AddCookie(&http.Cookie{Name: "SearchDefaultSort", Value: saved})
		}
		return r
	}

	if got := readSearchSort(request("hybrid"), SearchConfig{}); got != "alpha" {
		t.Errorf("sort=alpha with a grouped default sorted %q, want alpha", got)
	}

	for saved, want := range map[string]string{"": "alpha", "hybrid": "hybrid", "retail": "alpha"} {
		var vars SearchVars
		fillSearchPrefs(&vars, request(saved))
		if vars.AlphaSort != want {
			t.Errorf("default %q: the button asks for %q, want %q", saved, vars.AlphaSort, want)
		}
	}

	for _, mobile := range []bool{false, true} {
		pv := PageVars{
			UserNav: &NavElem{Short: "b"},
			SearchVars: SearchVars{
				AllKeys:     []string{"a"},
				SearchRan:   true,
				SearchQuery: "x",
				SearchSort:  "chrono",
				AlphaSort:   "hybrid",
				TotalUnique: 1,
			},
		}
		if !strings.Contains(renderPage(t, "search.html", mobile, pv), "sort=hybrid") {
			t.Errorf("mobile=%v: the Alphabetical button does not link to its AlphaSort", mobile)
		}

		// Plain alpha on screen, as a shared link opens it, only reverses
		pv.SearchSort = "alpha"
		out := renderPage(t, "search.html", mobile, pv)
		if strings.Contains(out, "sort=hybrid") || !strings.Contains(out, "sort=alpha&reverse=true") {
			t.Errorf("mobile=%v: the Alphabetical button on plain alpha does not just reverse it", mobile)
		}

		// A grouped sort on screen, with no grouped default saved, reverses
		// grouped
		pv.SearchSort, pv.AlphaSort = "hybrid", "alpha"
		if !strings.Contains(renderPage(t, "search.html", mobile, pv), "sort=hybrid&reverse=true") {
			t.Errorf("mobile=%v: the Alphabetical button on hybrid does not just reverse it", mobile)
		}
	}
}

// benchSortUUIDs picks n uuids spread across the datastore pool,
// deterministically so every run sorts the same input.
func benchSortUUIDs(b *testing.B, n int) []string {
	skipWithoutDatastore(b)
	all := backend().GetUUIDs()
	if len(all) < n {
		n = len(all)
	}
	uuids := make([]string, n)
	step := len(all) / n
	for i := range n {
		uuids[i] = all[i*step]
	}
	return uuids
}

func BenchmarkSortSets(b *testing.B) {
	uuids := benchSortUUIDs(b, 5000)
	b.ReportAllocs()
	for b.Loop() {
		keys := slices.Clone(uuids)
		sortData := resolveSortingData(backend(), keys)
		sort.Slice(keys, func(i, j int) bool {
			return cmpSets(sortData[keys[i]], sortData[keys[j]])
		})
	}
}

func BenchmarkSortSetsAlphabetical(b *testing.B) {
	uuids := benchSortUUIDs(b, 5000)
	b.ReportAllocs()
	for b.Loop() {
		keys := slices.Clone(uuids)
		sortData := resolveSortingData(backend(), keys)
		sort.Slice(keys, func(i, j int) bool {
			return cmpSetsAlphabetical(sortData[keys[i]], sortData[keys[j]])
		})
	}
}

func BenchmarkSortSetsAlphabeticalSet(b *testing.B) {
	uuids := benchSortUUIDs(b, 5000)
	b.ReportAllocs()
	for b.Loop() {
		keys := slices.Clone(uuids)
		sortData := resolveSortingData(backend(), keys)
		sort.Slice(keys, func(i, j int) bool {
			return cmpSetsAlphabeticalSet(sortData[keys[i]], sortData[keys[j]])
		})
	}
}

func BenchmarkSortByNumberAndFinish(b *testing.B) {
	uuids := benchSortUUIDs(b, 5000)
	b.ReportAllocs()
	for b.Loop() {
		keys := slices.Clone(uuids)
		sortData := resolveSortingData(backend(), keys)
		sort.Slice(keys, func(i, j int) bool {
			return cmpNumberAndFinish(sortData[keys[i]], sortData[keys[j]], false)
		})
	}
}

// The retail sort consults seller prices per comparison, so give the priority
// sellers a price for every benched uuid.
func BenchmarkSortSetsByRetail(b *testing.B) {
	uuids := benchSortUUIDs(b, 5000)

	var sellers []mtgban.Seller
	for _, shorthand := range defaultSellerPriorityOpt {
		inv := mtgban.InventoryRecord{}
		for i, uuid := range uuids {
			inv.Add(uuid, &mtgban.InventoryEntry{
				Conditions: "NM", Price: float64(i%500) + 0.5, URL: "u",
			})
		}
		sellers = append(sellers, mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
			Name: "Bench " + shorthand, Shorthand: shorthand,
		}))
	}
	withPrices(b, sellers, currentPrices().vendors)

	b.ReportAllocs()
	for b.Loop() {
		keys := slices.Clone(uuids)
		sortData := resolveSortingData(backend(), keys)
		prices := resolveBestPrices(currentPrices(), keys, defaultSellerPriorityOpt, price4seller)
		sort.Slice(keys, func(i, j int) bool {
			priceI, priceJ := prices[keys[i]], prices[keys[j]]
			if priceI == priceJ {
				return cmpSets(sortData[keys[i]], sortData[keys[j]])
			}
			return priceI > priceJ
		})
	}
}

// The buylist sort consults vendor prices and breaks ties through the whole
// retail chain, so give the priority vendors and sellers a price for every
// benched uuid; the repeating prices force the tie-breaks to run.
func BenchmarkSortSetsByBuylist(b *testing.B) {
	uuids := benchSortUUIDs(b, 5000)
	var sellers []mtgban.Seller
	for _, shorthand := range defaultSellerPriorityOpt {
		inv := mtgban.InventoryRecord{}
		for i, uuid := range uuids {
			inv.Add(uuid, &mtgban.InventoryEntry{
				Conditions: "NM", Price: float64(i%500) + 0.5, URL: "u",
			})
		}
		sellers = append(sellers, mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
			Name: "Bench " + shorthand, Shorthand: shorthand,
		}))
	}
	withPrices(b, sellers, currentPrices().vendors)
	var vendors []mtgban.Vendor
	for _, shorthand := range defaultVendorPriorityOpt {
		bl := mtgban.BuylistRecord{}
		for i, uuid := range uuids {
			bl.Add(uuid, &mtgban.BuylistEntry{
				Conditions: "NM", BuyPrice: float64(i%500) + 0.5, URL: "u",
			})
		}
		vendors = append(vendors, mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{
			Name: "Bench " + shorthand, Shorthand: shorthand,
		}))
	}
	withPrices(b, currentPrices().sellers, vendors)

	b.ReportAllocs()
	for b.Loop() {
		keys := slices.Clone(uuids)
		sortData := resolveSortingData(backend(), keys)
		buyPrices := resolveBestPrices(currentPrices(), keys, defaultVendorPriorityOpt, price4vendor)
		retPrices := resolveBestPrices(currentPrices(), keys, defaultSellerPriorityOpt, price4seller)
		sort.Slice(keys, func(i, j int) bool {
			priceI, priceJ := buyPrices[keys[i]], buyPrices[keys[j]]
			if priceI != priceJ {
				return priceI > priceJ
			}
			priceI, priceJ = retPrices[keys[i]], retPrices[keys[j]]
			if priceI != priceJ {
				return priceI > priceJ
			}
			return cmpSets(sortData[keys[i]], sortData[keys[j]])
		})
	}
}

// Sorting must be deterministic: the same input in any starting order lands in
// one order. Also serves as a fixture to eyeball order stability across
// implementations of the comparators.
func TestSortSetsDeterministic(t *testing.T) {
	skipWithoutDatastore(t)
	all := backend().GetUUIDs()
	uuids := make([]string, 0, 500)
	step := max(len(all)/500, 1)
	for i := 0; i < len(all) && len(uuids) < 500; i += step {
		uuids = append(uuids, all[i])
	}

	a := slices.Clone(uuids)
	sort.SliceStable(a, func(i, j int) bool { return sortSets(backend(), a[i], a[j]) })

	b := slices.Clone(uuids)
	slices.Reverse(b)
	sort.SliceStable(b, func(i, j int) bool { return sortSets(backend(), b[i], b[j]) })

	// Compare as sets of positions: equal elements may tie, so require the
	// comparator to consider adjacent out-of-order pairs equal rather than
	// demanding identical slices.
	for i := range a {
		if a[i] == b[i] {
			continue
		}
		if sortSets(backend(), a[i], b[i]) || sortSets(backend(), b[i], a[i]) {
			t.Fatalf("order diverges at %d: %s vs %s", i, a[i], b[i])
		}
	}
}

// TestChronoSortIsOneOrderInEverySet sorts every set of every game's
// datastore, both ways round, and checks each pair of the result in turn: a
// comparison that loops on any three printings leaves some pair inverted.
// Magic runs whenever the suite loads it; the other games when the
// variable naming their datastore is set.
func TestChronoSortIsOneOrderInEverySet(t *testing.T) {
	t.Parallel()
	t.Run("magic", func(t *testing.T) {
		t.Parallel()
		skipWithoutDatastore(t)
		checkSetOrders(t, backend())
	})
	for game := range gameDatastores {
		t.Run(string(game), func(t *testing.T) {
			t.Parallel()
			checkSetOrders(t, gameDatastore(t, game).backend)
		})
	}
}

// Three printings shaped like the ones of Pokemon's MCAP that looped: 1
// and 001 in English, the latter with a promo type, and 001 in Japanese,
// each pair ordered by a different field. And One Piece numbers read after
// their set code, so OP01-005 precedes OP01-021 whatever their languages.
func TestChronoSortReadsEqualValuesOneWay(t *testing.T) {
	printing := func(uuid, number, language string, promos ...string) *SortingData {
		co := &matcher.CardObject{Card: matcher.Card{UUID: uuid, Number: number, Language: language, PromoTypes: promos}}
		return &SortingData{co: co, numberPrefix: setCodePrefix(number)}
	}
	for _, want := range [][]*SortingData{
		{printing("c", "001", "Japanese"), printing("a", "001", "English", "promo"), printing("b", "1", "English")},
		{printing("d", "OP01-005", "Japanese"), printing("e", "OP01-021", "English")},
	} {
		for i, a := range want {
			for _, b := range want[i+1:] {
				if !cmpNumberAndFinish(a, b, true) || cmpNumberAndFinish(b, a, true) {
					t.Errorf("%s %s should come before %s %s", a.co.Number, a.co.Language, b.co.Number, b.co.Language)
				}
			}
		}
	}
}

// Printings that share a number go by finish before language: every
// nonfoil, then every foil, each in language order.
func TestNumberSortPutsFinishBeforeLanguage(t *testing.T) {
	printing := func(uuid, language string, finish int) *SortingData {
		co := &matcher.CardObject{Card: matcher.Card{UUID: uuid, Number: "12", Language: language}}
		return &SortingData{co: co, finish: finish}
	}
	want := []*SortingData{printing("a", "English", 0), printing("b", "Japanese", 0), printing("c", "English", 1), printing("d", "Japanese", 1)}
	for _, strip := range []bool{false, true} {
		for i, a := range want {
			for _, b := range want[i+1:] {
				if !cmpNumberAndFinish(a, b, strip) || cmpNumberAndFinish(b, a, strip) {
					t.Errorf("strip=%v: %s finish %d should come before %s finish %d", strip, a.co.Language, a.finish, b.co.Language, b.finish)
				}
			}
		}
	}
}

// Numbers that only share a digit value, like WAR's 1 and 1★ or UST's 3a
// and 3b, each keep their finishes together.
func TestNumberSortKeepsEachNumbersFinishesTogether(t *testing.T) {
	printing := func(number string, finish int) *SortingData {
		co := &matcher.CardObject{Card: matcher.Card{UUID: number + strconv.Itoa(finish), Number: number, Language: "English"}}
		return &SortingData{co: co, finish: finish, numberPrefix: setCodePrefix(number)}
	}
	for _, want := range [][]*SortingData{
		{printing("1", 0), printing("1", 1), printing("1★", 0), printing("1★", 1)},
		{printing("3a", 0), printing("3a", 1), printing("3b", 0), printing("3b", 1)},
	} {
		for _, strip := range []bool{false, true} {
			for i, a := range want {
				for _, b := range want[i+1:] {
					if !cmpNumberAndFinish(a, b, strip) || cmpNumberAndFinish(b, a, strip) {
						t.Errorf("strip=%v: %s finish %d should come before %s finish %d", strip, a.co.Number, a.finish, b.co.Number, b.finish)
					}
				}
			}
		}
	}
}

func checkSetOrders(t *testing.T, b *matcher.Backend) {
	t.Helper()
	chrono := cmpSets
	number := func(a, b *SortingData) bool { return cmpNumberAndFinish(a, b, false) }
	ds := &datastore{backend: b}
	for _, code := range b.GetAllSets() {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			keys := b.GetUUIDsInSet(code)
			for _, reversed := range []bool{false, true} {
				sortData := resolveSortingData(b, keys)
				if reversed {
					negateFinishes(sortData)
				}
				r := httptest.NewRequest("GET", "/search", nil)
				for mode, less := range map[string]func(a, b *SortingData) bool{"chrono": chrono, "number": number} {
					sorted := slices.Clone(keys)
					sortSearchKeys(r, ds, currentPrices(), sorted, nil, nil, mode, reversed)
					// Every pair is compared, so read each printing's data once
					data := make([]*SortingData, len(sorted))
					for i, key := range sorted {
						data[i] = sortData[key]
					}
					var inverted int
					var first [2]*SortingData
					for i, a := range data {
						for _, b := range data[i+1:] {
							// A reversed sort puts b first wherever less does
							x, y := a, b
							if reversed {
								x, y = b, a
							}
							if less(x, y) && !less(y, x) {
								continue
							}
							if inverted == 0 {
								first = [2]*SortingData{a, b}
							}
							inverted++
						}
					}
					if inverted > 0 {
						t.Errorf("%s %s reversed=%v: %d pairs out of order, first %s %s (%s) before %s %s (%s)",
							code, mode, reversed, inverted,
							first[0].co.Number, first[0].co.Language, first[0].co.Finish,
							first[1].co.Number, first[1].co.Language, first[1].co.Finish)
					}
				}
			}
		})
	}
}

// productWithBothKinds finds a product that holds a fixed list and cards it
// might come with, which is the only shape any of this is for. Chosen by
// scanning rather than pinned, so the test fails for being wrong instead of
// for a product having been reprinted.
func productWithBothKinds(t *testing.T) *matcher.CardObject {
	t.Helper()
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			if !sealed.HasDecklist(backend(), code, product.UUID) ||
				!sealed.IsRandom(backend(), code, product.UUID) {
				continue
			}
			co, err := backend().GetUUID(product.UUID)
			if err == nil {
				return co
			}
		}
	}
	return nil
}

// What the reading is for: such a product lists a great deal more than it
// always holds, so what it might hold is worth asking for on its own.
func TestAProductHoldsMoreThanItGuarantees(t *testing.T) {
	skipWithoutDatastore(t)
	co := productWithBothKinds(t)
	if co == nil {
		t.Skip("this datastore has no product with both a fixed and a variable part")
	}

	deck, err := sealed.ProductDecklist(backend(), co.SetCode, co.UUID)
	if err != nil {
		t.Fatalf("%s has no fixed list after all: %v", co.Name, err)
	}
	picks, err := sealed.ProductPicks(backend(), co.SetCode, co.UUID)
	if err != nil {
		t.Fatalf("%s opens into nothing: %v", co.Name, err)
	}
	if len(picks) <= len(deck) {
		t.Errorf("%s picks %d cards from a guaranteed %d, so there is nothing to separate",
			co.Name, len(picks), len(deck))
	}
}

// The variable reading is the contents with the fixed list taken back out, so
// it is two filters composed rather than a list built.
func TestVariableIsTheContentsWithoutTheFixedList(t *testing.T) {
	skipWithoutDatastore(t)
	co := productWithBothKinds(t)
	if co == nil {
		t.Skip("this datastore has no product with both a fixed and a variable part")
	}
	deck, err := sealed.ProductDecklist(backend(), co.SetCode, co.UUID)
	if err != nil {
		t.Fatal(err)
	}

	config := parseSearchOptionsNG(backend(), currentPrices(), `variable:"`+co.Name+`"`, nil, nil, nil)

	var holdsContents, dropsTheDeck bool
	for _, filter := range config.CardFilters {
		if filter.Name == "contents" && !filter.Negate &&
			len(filter.Values) == 1 && filter.Values[0] == co.UUID {
			holdsContents = true
		}
		if filter.Name == "idlookup" && filter.Negate && len(filter.Values) == len(deck) {
			dropsTheDeck = true
		}
	}
	if !holdsContents {
		t.Error("the variable reading does not start from the product's contents")
	}
	if !dropsTheDeck {
		t.Error("the variable reading does not take the fixed list back out")
	}

	// And the cards it keeps are the ones the product does not guarantee.
	for _, uuid := range deck {
		if !shouldSkipCardNG(backend(), currentPrices(), uuid, config.CardFilters) {
			card, _ := backend().GetUUID(uuid)
			t.Errorf("%s is guaranteed but survives the variable reading", card)
			break
		}
	}
}

// Each of the three queries says which product it asked about and which
// reading it wanted, so the page can offer the other two.
func TestEachReadingNamesItselfAndItsProduct(t *testing.T) {
	skipWithoutDatastore(t)
	co := productWithBothKinds(t)
	if co == nil {
		t.Skip("this datastore has no product with both a fixed and a variable part")
	}

	for _, want := range []string{ContentsAll, ContentsFixed, ContentsVariable} {
		config := parseSearchOptionsNG(backend(), currentPrices(), want+`:"`+co.Name+`"`, nil, nil, nil)
		if config.ContentsProduct != co.UUID {
			t.Errorf("%s: names %q, want %q", want, config.ContentsProduct, co.UUID)
		}
		if config.ContentsMode != want {
			t.Errorf("%s: reads as %q", want, config.ContentsMode)
		}
	}

	// Asking for what is not in a product is asking for none of the three.
	negated := parseSearchOptionsNG(backend(), currentPrices(), `-contents:"`+co.Name+`"`, nil, nil, nil)
	if negated.ContentsProduct != "" {
		t.Errorf("a negated query offers a switch over %q", negated.ContentsProduct)
	}
}

// A product that holds nothing but other products answers a contents search
// with those products. They are rows on the page, so the search is not empty,
// but there is no card in it to read another way.
func TestAWrapperAnswersWithProductsNotCards(t *testing.T) {
	skipWithoutDatastore(t)

	var wrapper string
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			if len(product.Contents) != 1 || len(product.Contents["sealed"]) == 0 {
				continue
			}
			if !sealed.HasDecklist(backend(), code, product.UUID) ||
				!sealed.IsRandom(backend(), code, product.UUID) {
				continue
			}
			wrapper = product.Name
			break
		}
		if wrapper != "" {
			break
		}
	}
	if wrapper == "" {
		t.Skip("this datastore has no product that only wraps another")
	}

	config := parseSearchOptionsNG(backend(), currentPrices(), `contents:"`+wrapper+`"`, nil, nil, nil)
	found, err := searchAndFilter(currentDatastore(), currentPrices(), config)
	if err != nil || len(found) == 0 {
		t.Skipf("%s finds nothing at all: %v", wrapper, err)
	}

	// The rows are products, so the page has something to show and does not
	// exit early - but it holds no card to read another way.
	if containsSingles(backend(), found) {
		t.Errorf("%s answered with cards, so the switch would be offered", wrapper)
	}
}

// Only a card counts as something to read another way.
func TestContainsSingles(t *testing.T) {
	skipWithoutDatastore(t)
	co := productWithBothKinds(t)
	if co == nil {
		t.Skip("this datastore has no product with both a fixed and a variable part")
	}
	deck, err := sealed.ProductDecklist(backend(), co.SetCode, co.UUID)
	if err != nil || len(deck) == 0 {
		t.Skip("the product opens into nothing")
	}

	if containsSingles(backend(), []string{co.UUID}) {
		t.Error("a sealed product counts as a card")
	}
	if !containsSingles(backend(), []string{deck[0]}) {
		t.Error("a card does not count as a card")
	}
	if !containsSingles(backend(), []string{co.UUID, deck[0]}) {
		t.Error("a card beside a product does not count")
	}
	if containsSingles(backend(), nil) {
		t.Error("nothing at all counts as a card")
	}
}

// The switch is offered only where all three readings mean something.
func TestContentsSwitchOnlyWhereAllThreeMeanSomething(t *testing.T) {
	skipWithoutDatastore(t)
	co := productWithBothKinds(t)
	if co == nil {
		t.Skip("this datastore has no product with both a fixed and a variable part")
	}

	query := `contents:"` + co.Name + `" f:foil`
	views := contentsViews(backend(), query, SearchConfig{ContentsProduct: co.UUID, ContentsMode: ContentsAll})
	if views == nil {
		t.Fatal("a product with both parts offers no switch")
	}
	if views.Product != co.Name || views.Mode != ContentsAll {
		t.Errorf("the switch reads %q / %q", views.Product, views.Mode)
	}
	// Swapping the filter carries the rest of the query with it.
	if !strings.HasPrefix(views.Fixed, `decklist:"`) || !strings.HasSuffix(views.Fixed, ` f:foil`) {
		t.Errorf("the fixed reading is %q", views.Fixed)
	}
	if !strings.HasPrefix(views.Variable, `variable:"`) {
		t.Errorf("the variable reading is %q", views.Variable)
	}

	// A search that named no product is not one of the three.
	if contentsViews(backend(), "lightning bolt", SearchConfig{}) != nil {
		t.Error("an ordinary search offers the switch")
	}
}

// The switch renders as three pills under the sort row, the current one lit.
func TestContentsSwitchRendersAsPills(t *testing.T) {
	views := &ContentsViews{
		Product:  "Secret Lair Drop Special Guest Junji Ito English",
		Mode:     ContentsFixed,
		All:      `contents:"Secret Lair Drop Special Guest Junji Ito English"`,
		Fixed:    `decklist:"Secret Lair Drop Special Guest Junji Ito English"`,
		Variable: `variable:"Secret Lair Drop Special Guest Junji Ito English"`,
	}
	for _, mobile := range []bool{false, true} {
		out := renderPage(t, "search.html", mobile, PageVars{
			UserNav:  &NavElem{},
			IsMobile: mobile,
			SearchVars: SearchVars{
				SearchRan:   true,
				AllKeys:     []string{"a"},
				SearchQuery: views.Fixed,
				TotalUnique: 4,
				Contents:    views,
			},
		})
		if !strings.Contains(out, ">Contents<") {
			t.Errorf("mobile=%v: the switch is not labelled", mobile)
		}
		for _, want := range []string{"q=contents%3a", "q=decklist%3a", "q=variable%3a"} {
			if !strings.Contains(strings.ToLower(out), want) {
				t.Errorf("mobile=%v: no link for %s", mobile, want)
			}
		}
		if !strings.Contains(out, `data-lucide="dices"`) {
			t.Errorf("mobile=%v: the variable reading has no button", mobile)
		}
	}

	// Every other search is unchanged.
	out := renderPage(t, "search.html", false, PageVars{
		UserNav: &NavElem{},
		SearchVars: SearchVars{
			SearchRan:   true,
			AllKeys:     []string{"a"},
			SearchQuery: "lightning bolt",
			TotalUnique: 3,
		},
	})
	if strings.Contains(out, ">Contents<") {
		t.Error("an ordinary search offers the switch")
	}
}

// The setting decides which reading a product's link opens, and only for a
// product that has all three.
func TestTheSettingPicksWhatALinkOpens(t *testing.T) {
	for _, tt := range []struct {
		name            string
		random, hasDeck bool
		pref, want      string
	}{
		{"both, unset", true, true, "", ContentsAll},
		{"both, everything", true, true, ContentsAll, ContentsAll},
		{"both, only fixed", true, true, ContentsFixed, ContentsFixed},
		{"both, only variable", true, true, ContentsVariable, ContentsVariable},
		{"both, nonsense", true, true, "sideways", ContentsAll},
		// A booster box has no fixed list to open, and a plain precon has no
		// variable one: neither has a choice to make.
		{"booster box", true, false, ContentsFixed, ContentsAll},
		{"plain precon", false, true, ContentsVariable, ContentsFixed},
	} {
		got := sealedContentsFilter(tt.random, tt.hasDeck, tt.pref)
		if got != tt.want {
			t.Errorf("%s: link opens %q, want %q", tt.name, got, tt.want)
		}
	}
}

// twoProductsWithBothKinds finds two distinct products that each hold a
// fixed list and cards they might come with, so a query naming both has two
// guaranteed lists to take back out rather than one.
func twoProductsWithBothKinds(t *testing.T) (a, b *matcher.CardObject) {
	t.Helper()
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			if !sealed.HasDecklist(backend(), code, product.UUID) ||
				!sealed.IsRandom(backend(), code, product.UUID) {
				continue
			}
			co, err := backend().GetUUID(product.UUID)
			if err != nil {
				continue
			}
			if a == nil {
				a = co
			} else if co.UUID != a.UUID {
				b = co
				return
			}
		}
	}
	return
}

// Naming several products in one variable: query takes each one's own
// guaranteed cards back out, not only the first's - a second product named
// alongside the first still means what it does not guarantee, not
// everything it holds. And with more than one product named, no single
// switch between readings applies, so neither is offered.
func TestVariableNamesSeveralProductsExcludesEachOnesGuaranteedCards(t *testing.T) {
	skipWithoutDatastore(t)
	a, b := twoProductsWithBothKinds(t)
	if a == nil || b == nil {
		t.Skip("this datastore has fewer than two products with both a fixed and a variable part")
	}

	query := `variable:"` + a.Name + `","` + b.Name + `"`
	config := parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil)
	if config.ContentsProduct != "" || config.ContentsMode != "" {
		t.Errorf("naming two products still offers a switch over %q", config.ContentsProduct)
	}

	found, err := searchAndFilter(currentDatastore(), currentPrices(), config)
	if err != nil {
		t.Fatal(err)
	}
	foundSet := map[string]bool{}
	for _, id := range found {
		foundSet[id] = true
	}

	for _, co := range []*matcher.CardObject{a, b} {
		deck, err := sealed.ProductDecklist(backend(), co.SetCode, co.UUID)
		if err != nil {
			t.Fatal(err)
		}
		for _, uuid := range deck {
			if foundSet[uuid] {
				card, _ := backend().GetUUID(uuid)
				t.Errorf("%s is guaranteed by %s but survives the variable reading of both", card, co.Name)
			}
		}
	}
}

// sealedPage is one sealed product carrying the given INDEX rows.
func sealedPage(entries []SearchEntry) PageVars {
	const id = "prod"
	return PageVars{
		UserNav: &NavElem{Short: "b"},
		SearchVars: SearchVars{
			SearchRan:    true,
			AllKeys:      []string{id},
			CondKeys:     []mtgban.Condition{"INDEX"},
			FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{id: {"INDEX": entries}},
			FoundVendors: map[string]map[mtgban.Condition][]SearchEntry{},
			// Non-empty, or the page renders its landing instead of results.
			SearchQuery: "a sealed thing",
		},
		Metadata: map[string]GenericCard{id: {Name: "A Sealed Thing", Sealed: true, SetCode: "TST"}},
	}
}

// The EV/Median/StdDev columns are filled by the expected-value rows alone, so
// a product with index rows but no EV - most of Yu-Gi-Oh's sealed - gets no EV
// header over three columns of "n/a".
func TestSealedEVHeaderFollowsItsRows(t *testing.T) {
	const header = "price-index-header"

	withEV := renderPage(t, "search.html", false, sealedPage([]SearchEntry{
		{ScraperName: "EV 12345", Shorthand: "TCGLowEV", Price: 4.20, IsEV: true},
	}))
	if !strings.Contains(withEV, header) {
		t.Error("a product with EV rows lost its header")
	}

	withoutEV := renderPage(t, "search.html", false, sealedPage([]SearchEntry{
		{ScraperName: "TCGplayer", Shorthand: "TCGSealed", Price: 9.99},
	}))
	if strings.Contains(withoutEV, header) {
		t.Error("a product with no EV rows still names the EV columns")
	}
	// Only the header goes; the row it does have is still priced.
	if !strings.Contains(withoutEV, "TCGplayer") {
		t.Error("hiding the header also hid the prices")
	}

	if none := renderPage(t, "search.html", false, sealedPage(nil)); strings.Contains(none, header) {
		t.Error("a product with no index rows at all names the EV columns")
	}
}

// The flag the header follows is set by the collapse, not by the caller.
func TestCollapseSealedEVMarksItsRows(t *testing.T) {
	rows, seen := collapseSealedEV([]SearchEntry{
		// An EV entry and its Sim sibling, paired on the shorthand they
		// share but for the suffix.
		{ScraperName: "TCG Low EV", Shorthand: "TCGLowEV", Price: 4.20},
		{ScraperName: "TCG Low Sim", Shorthand: "TCGLowSim", Price: 4.00},
		{ScraperName: "TCGplayer", Shorthand: "TCGSealed", Price: 9.99},
	}, []string{"TCGLowEV", "TCGLowSim"})

	if !seen || len(rows) != 1 {
		t.Fatalf("collapsed to %d rows (seen=%v), want 1", len(rows), seen)
	}
	if !rows[0].IsEV {
		t.Error("the collapsed row is not marked as expected-value")
	}
	if rows[0].Price != 4.20 || rows[0].Secondary != 4.00 {
		t.Errorf("collapsed row = %v/%v, want the EV price and the sim median", rows[0].Price, rows[0].Secondary)
	}
}

// The custom buylist rule prices no card from the Collectors' Editions, 30A or
// the World Championship Decks, on upload or on search, and still prices
// everything else, those sets' sealed products included.
func TestCustomBuylistSkipsSets(t *testing.T) {
	cardID := firstPlainCard(t)
	skipped := map[string]string{}
	for _, id := range backend().GetUUIDs() {
		co, err := backend().GetUUID(id)
		if err == nil && slices.Contains(customBuylistSkipSets, co.SetCode) && skipped[co.SetCode] == "" {
			skipped[co.SetCode] = id
		}
	}
	for _, code := range customBuylistSkipSets {
		if skipped[code] == "" {
			t.Errorf("no %s card in the datastore", code)
		}
	}
	var sealedID string
	for _, id := range backend().GetSealedUUIDs() {
		co, err := backend().GetUUID(id)
		if err == nil && slices.Contains(customBuylistSkipSets, co.SetCode) {
			sealedID = id
			break
		}
	}
	if sealedID == "" {
		t.Fatal("no sealed product of a skipped set in the datastore")
	}

	rule := EntryRule{SkipSets: customBuylistSkipSets, Rate: 0.5}
	priced := func(id string) bool {
		out := map[string]map[string]*BanPrice{}
		processEntry(backend(), currentPrices(), out, []mtgban.InventoryEntry{{Conditions: "NM", Price: 10}}, "", "", id, "CUSTOM", false, false, false, rule)
		return out[id]["CUSTOM"] != nil
	}
	for code, id := range skipped {
		if priced(id) {
			t.Errorf("%s card %s priced by the custom buylist", code, id)
		}
	}
	if !priced(cardID) {
		t.Errorf("plain card %s not priced by the custom buylist", cardID)
	}
	if !priced(sealedID) {
		t.Errorf("sealed product %s not priced by the custom buylist", sealedID)
	}

	// Search prices the rule off the reference sellers the cookies name.
	singles, sealed := mtgban.InventoryRecord{}, mtgban.InventoryRecord{}
	ids := []string{cardID, sealedID}
	for _, id := range skipped {
		ids = append(ids, id)
		singles.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 10, Quantity: 1})
	}
	singles.Add(cardID, &mtgban.InventoryEntry{Conditions: "NM", Price: 10, Quantity: 1})
	sealed.Add(sealedID, &mtgban.InventoryEntry{Price: 10, Quantity: 1})
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(singles, mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom"}),
		mtgban.NewSellerFromInventory(sealed, mtgban.ScraperInfo{Shorthand: "CKSealed", Name: "Card Kingdom Sealed", SealedMode: true}),
	}, []mtgban.Vendor{})
	r := httptest.NewRequest(http.MethodGet, "/search", nil)
	for name, value := range map[string]string{
		"UploadCustomOpts": "enabled", "UploadCustomRate": "0.5",
		"UploadCustomBuyer": "CK", "UploadCustomSealedBuyer": "CKSealed",
	} {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	found := map[string]map[mtgban.Condition][]SearchEntry{}
	searchCustomBuylist(backend(), currentPrices(), r, ids, found)
	for code, id := range skipped {
		if found[id] != nil {
			t.Errorf("search priced %s card %s off the custom buylist", code, id)
		}
	}
	if found[cardID] == nil || found[sealedID] == nil {
		t.Errorf("search priced %v, want the plain card %s and the sealed product %s", found, cardID, sealedID)
	}
	if tip := found[cardID]["NM"][0].RuleTip; tip != "50% of CK" {
		t.Errorf("the card's tip is %q", tip)
	}
	for _, entries := range found[sealedID] {
		if tip := entries[0].RuleTip; tip != "50% of CKSealed" {
			t.Errorf("the sealed product's tip is %q", tip)
		}
	}
}

// A rate cookie that is not a positive finite number turns the custom
// buylist off, for search and arbit alike, rather than pricing at it; such
// a minimum price is no minimum.
func TestCustomBuylistRefusesABadRate(t *testing.T) {
	for _, tt := range []struct {
		value string
		want  float64
	}{
		{"0.5", 0.5},
		{"NaN", 0},
		{"Inf", 0},
		{"+Inf", 0},
		{"-Inf", 0},
		{"0", 0},
		{"-0.5", 0},
		{"half", 0},
	} {
		read := func(rate, minPrice string) customBuylistRule {
			r := httptest.NewRequest(http.MethodGet, "/search", nil)
			r.AddCookie(&http.Cookie{Name: "UploadCustomOpts", Value: "enabled"})
			r.AddCookie(&http.Cookie{Name: "UploadCustomRate", Value: rate})
			r.AddCookie(&http.Cookie{Name: "UploadCustomMinPrice", Value: minPrice})
			rules := readCustomBuylistRules(r)
			if len(rules) == 0 {
				return customBuylistRule{}
			}
			return rules[0]
		}
		rate := read(tt.value, "").rate
		if rate != tt.want {
			t.Errorf("rate cookie %q reads as %v, want %v", tt.value, rate, tt.want)
		}
		minPrice := read("0.5", tt.value).minPrice
		if minPrice != tt.want {
			t.Errorf("minimum price cookie %q reads as %v, want %v", tt.value, minPrice, tt.want)
		}
	}
}

// The custom buylist prices a card or sealed product only once it has been
// out by the rule's date, on upload and on search and arbit alike.
func TestCustomBuylistSkipsUnreleased(t *testing.T) {
	ids := []string{firstPlainCard(t), backend().GetSealedUUIDs()[0]}
	for _, id := range ids {
		co, err := backend().GetUUID(id)
		if err != nil {
			t.Fatal(err)
		}
		released, err := backend().CardReleaseDate(id)
		if err != nil {
			t.Fatal(err)
		}
		before := released.Add(-24 * time.Hour)

		if customBuylistSkips(backend(), co, released) {
			t.Errorf("%s skipped on its release date %s", id, released.Format(time.DateOnly))
		}
		if !customBuylistSkips(backend(), co, before) {
			t.Errorf("%s priced before its release date %s", id, released.Format(time.DateOnly))
		}

		priced := func(releasedBy time.Time) bool {
			out := map[string]map[string]*BanPrice{}
			rule := EntryRule{ReleasedBy: releasedBy, Rate: 0.5}
			processEntry(backend(), currentPrices(), out, []mtgban.InventoryEntry{{Conditions: "NM", Price: 10}}, "", "", id, "CUSTOM", false, false, false, rule)
			return out[id]["CUSTOM"] != nil
		}
		if !priced(released) || priced(before) {
			t.Errorf("%s priced %v on its release date and %v the day before, want true and false", id, priced(released), priced(before))
		}
	}
}

// A card whose set lists no release date counts as not out yet, whatever
// the rule's date.
func TestCustomBuylistSkipsUndated(t *testing.T) {
	co := &matcher.CardObject{}
	co.UUID, co.SetCode = "promo", "UND"
	b := &matcher.Backend{
		UUIDs: map[string]*matcher.CardObject{co.UUID: co},
		Sets:  map[string]*matcher.Set{"UND": {}},
	}
	releasedBy := time.Now()
	if !customBuylistSkips(b, co, releasedBy) {
		t.Error("undated card priced by the custom buylist")
	}
	out := map[string]map[string]*BanPrice{}
	processEntry(b, currentPrices(), out, []mtgban.InventoryEntry{{Conditions: "NM", Price: 10}}, "", "", co.UUID, "CUSTOM", false, false, false, EntryRule{ReleasedBy: releasedBy})
	if out[co.UUID]["CUSTOM"] != nil {
		t.Error("undated card priced on upload by the custom buylist")
	}
}

// The fallback fills the grades the reference does not price, best grade
// first, never above a better grade's price, and an index reference, which
// has one price, only when it has none.
func TestCustomBuylistReference(t *testing.T) {
	inv := func(grade mtgban.Condition, price float64) mtgban.InventoryEntry {
		return mtgban.InventoryEntry{Conditions: grade, Price: price}
	}
	index := []mtgban.InventoryEntry{inv("INDEX", 0), inv("INDEX", 5)}

	for _, tt := range []struct {
		name      string
		entries   []mtgban.InventoryEntry
		fallback  []mtgban.InventoryEntry
		isIndex   bool
		wantEntry []mtgban.InventoryEntry
	}{
		{
			name:      "no fallback leaves the listings alone",
			entries:   []mtgban.InventoryEntry{inv("SP", 8)},
			wantEntry: []mtgban.InventoryEntry{inv("SP", 8)},
		},
		{
			name:      "an unpriced fallback leaves the listings alone",
			entries:   []mtgban.InventoryEntry{inv("SP", 8)},
			fallback:  []mtgban.InventoryEntry{inv("INDEX", 0)},
			wantEntry: []mtgban.InventoryEntry{inv("SP", 8)},
		},
		{
			name:      "missing grades take the fallback, in grade order",
			entries:   []mtgban.InventoryEntry{inv("NM", 10), inv("NM", 12), inv("MP", 6)},
			fallback:  index,
			wantEntry: []mtgban.InventoryEntry{inv("NM", 10), inv("NM", 12), inv("SP", 5), inv("MP", 6), inv("HP", 5), inv("PO", 5)},
		},
		{
			name:      "a better grade under the fallback sets the price",
			entries:   []mtgban.InventoryEntry{inv("NM", 20), inv("NM", 22), inv("SP", 15)},
			fallback:  []mtgban.InventoryEntry{inv("INDEX", 18)},
			wantEntry: []mtgban.InventoryEntry{inv("NM", 20), inv("NM", 22), inv("SP", 15), inv("MP", 15), inv("HP", 15), inv("PO", 15)},
		},
		{
			name:      "a worse listed grade does not lower a better one",
			entries:   []mtgban.InventoryEntry{inv("MP", 6)},
			fallback:  []mtgban.InventoryEntry{inv("INDEX", 18)},
			wantEntry: []mtgban.InventoryEntry{inv("NM", 18), inv("SP", 18), inv("MP", 6), inv("HP", 6), inv("PO", 6)},
		},
		{
			name:      "an unpriced grade is a missing one",
			entries:   []mtgban.InventoryEntry{inv("NM", 0), inv("SP", 8), inv("MP", 6), inv("HP", 4), inv("PO", 2)},
			fallback:  index,
			wantEntry: []mtgban.InventoryEntry{inv("NM", 0), inv("NM", 5), inv("SP", 8), inv("MP", 6), inv("HP", 4), inv("PO", 2)},
		},
		{
			name:      "a card the reference lacks",
			fallback:  index,
			wantEntry: []mtgban.InventoryEntry{inv("NM", 5), inv("SP", 5), inv("MP", 5), inv("HP", 5), inv("PO", 5)},
		},
		{
			name:      "a listing outside the grades stays, behind them",
			entries:   []mtgban.InventoryEntry{inv("INDEX", 9)},
			fallback:  []mtgban.InventoryEntry{inv("NM", 5)},
			wantEntry: []mtgban.InventoryEntry{inv("NM", 5), inv("SP", 5), inv("MP", 5), inv("HP", 5), inv("PO", 5), inv("INDEX", 9)},
		},
		{
			name:      "a priced index reference keeps its price",
			entries:   []mtgban.InventoryEntry{inv("INDEX", 9)},
			fallback:  index,
			isIndex:   true,
			wantEntry: []mtgban.InventoryEntry{inv("INDEX", 9)},
		},
		{
			name:      "an index reference without a price takes the fallback's",
			fallback:  index,
			isIndex:   true,
			wantEntry: []mtgban.InventoryEntry{inv("INDEX", 5)},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := customBuylistReference(tt.entries, tt.fallback, tt.isIndex)
			same := func(a, b mtgban.InventoryEntry) bool {
				return a.Conditions == b.Conditions && a.Price == b.Price
			}
			if !slices.EqualFunc(got, tt.wantEntry, same) {
				t.Errorf("got %v, want %v", got, tt.wantEntry)
			}
		})
	}
}

// Naming a fallback turns it on for search and arbit, and a fallback that is
// no price index, a store the reader may not see among them, prices nothing.
func TestCustomBuylistFallbackFollowsTheSetting(t *testing.T) {
	cardID := firstPlainCard(t)
	sealedID := backend().GetSealedUUIDs()[0]
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cardID:   {{Conditions: "NM", Price: 10, Quantity: 1}},
			sealedID: {{Conditions: "NM", Price: 10, Quantity: 1}},
		}, mtgban.ScraperInfo{Shorthand: "REF"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cardID:   {{Conditions: "NM", Price: 4, Quantity: 1}},
			sealedID: {{Conditions: "NM", Price: 4, Quantity: 1}},
		}, mtgban.ScraperInfo{Shorthand: "TCGLow", MetadataOnly: true}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cardID: {{Conditions: "NM", Price: 3, Quantity: 1}},
		}, mtgban.ScraperInfo{Shorthand: "HIDDENSTORE"}),
	}, []mtgban.Vendor{})

	for _, tt := range []struct {
		name, fallback string
		wantSP         float64
	}{
		{"none", "", 0},
		{"an index", "TCGLow", 2},
		{"not an index", "HIDDENSTORE", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/search", nil)
			for name, value := range map[string]string{
				"UploadCustomOpts": "enabled", "UploadCustomRate": "0.5", "UploadCustomBuyer": "REF",
				"UploadCustomSealedBuyer": "REF", "UploadCustomSinglesFallback": tt.fallback,
				// What the old toggle's select saved, on or off, is not read
				"UploadCustomFallback": "TCGLow",
			} {
				r.AddCookie(&http.Cookie{Name: name, Value: value})
			}

			found := map[string]map[mtgban.Condition][]SearchEntry{}
			searchCustomBuylist(backend(), currentPrices(), r, []string{cardID, sealedID}, found)
			var got float64
			if entries := found[cardID]["SP"]; len(entries) > 0 {
				got = entries[0].Price
			}
			if got != tt.wantSP {
				t.Errorf("search pays %v at SP, want %v", got, tt.wantSP)
			}
			if entries := found[cardID]["NM"]; len(entries) != 1 || entries[0].Price != 5 {
				t.Errorf("search pays %v at NM, want the reference's 5", entries)
			}
			// Sealed products have no grades to fall back for
			if len(found[sealedID]) != 1 {
				t.Errorf("search pays %v on the sealed product, want its one price", found[sealedID])
			}

			source := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
				cardID: {{Conditions: "NM", Price: 10, Quantity: 1}},
			}, mtgban.ScraperInfo{Shorthand: "SRC"})
			vendor := newCustomBuylistVendor(backend(), currentPrices(), readCustomBuylistRules(r), source)
			got = 0
			for _, entry := range vendor.Buylist()[cardID] {
				if entry.Conditions == "SP" {
					got = entry.BuyPrice
				}
			}
			if got != tt.wantSP {
				t.Errorf("arbit pays %v at SP, want %v", got, tt.wantSP)
			}
		})
	}
}

// A product the sealed reference does not price takes the sealed fallback's
// price on search and arbit, and one it does price keeps it. A fallback that
// sells no sealed prices nothing. Search files each under its listing's
// condition, the singles rule's price index aside.
func TestCustomBuylistSealedFallback(t *testing.T) {
	sealedIDs := backend().GetSealedUUIDs()
	if len(sealedIDs) < 2 {
		t.Skip("needs two sealed products")
	}
	listed, missing := sealedIDs[0], sealedIDs[1]
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			listed: {{Conditions: "NM", Price: 10, Quantity: 1}},
		}, mtgban.ScraperInfo{Shorthand: "REFSealed", SealedMode: true}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			listed:  {{Conditions: "NM", Price: 4, Quantity: 1}},
			missing: {{Conditions: "NM", Price: 6, Quantity: 1}},
		}, mtgban.ScraperInfo{Shorthand: "ALTSealed", SealedMode: true}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			missing: {{Conditions: "NM", Price: 8, Quantity: 1}},
		}, mtgban.ScraperInfo{Shorthand: "SINGLES"}),
	}, []mtgban.Vendor{})

	for _, tt := range []struct {
		name, fallback string
		wantMissing    float64
	}{
		{"none", "", 0},
		{"a sealed seller", "ALTSealed", 3},
		{"not a sealed seller", "SINGLES", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/search", nil)
			for name, value := range map[string]string{
				"UploadCustomOpts": "enabled", "UploadCustomRate": "0.5",
				"UploadCustomBuyer": "TCGLow", "UploadCustomSealedBuyer": "REFSealed", "UploadCustomSealedFallback": tt.fallback,
			} {
				r.AddCookie(&http.Cookie{Name: name, Value: value})
			}

			prices := map[string]float64{}
			for _, offer := range customBuylistOffers(backend(), currentPrices(), readCustomBuylistRules(r), []string{listed, missing}) {
				prices[offer.cardID] = offer.price
				if offer.condition != mtgban.NM {
					t.Errorf("search files %s under %s, want its listing's NM", offer.cardID, offer.condition)
				}
			}
			if prices[listed] != 5 || prices[missing] != tt.wantMissing {
				t.Errorf("search pays %v and %v, want 5 and %v", prices[listed], prices[missing], tt.wantMissing)
			}

			source := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
				listed:  {{Conditions: "NM", Price: 10, Quantity: 1}},
				missing: {{Conditions: "NM", Price: 10, Quantity: 1}},
			}, mtgban.ScraperInfo{Shorthand: "SRC", SealedMode: true})
			buylist := newCustomBuylistVendor(backend(), currentPrices(), readCustomBuylistRules(r), source).Buylist()
			var got float64
			if len(buylist[missing]) > 0 {
				got = buylist[missing][0].BuyPrice
			}
			if len(buylist[listed]) != 1 || buylist[listed][0].BuyPrice != 5 || got != tt.wantMissing {
				t.Errorf("arbit pays %v and %v, want 5 and %v", buylist[listed], got, tt.wantMissing)
			}
		})
	}
}

// The tooltip spells the rule the offers were priced by, on one line, with
// only what the rule actually applies.
func TestCustomBuylistRuleTip(t *testing.T) {
	inv := mtgban.InventoryRecord{}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "REF", Name: "Ref Store"}),
		mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "REFSealed", Name: "Ref Sealed", SealedMode: true}),
		mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "ALTSealed", Name: "Alt Sealed", SealedMode: true}),
		mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "TCGLow", Name: "TCG Low", MetadataOnly: true}),
		mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "TCGMarket", Name: "TCG Market", MetadataOnly: true}),
	}, []mtgban.Vendor{})

	for _, tt := range []struct {
		name string
		rule customBuylistRule
		want string
	}{
		{
			name: "the rate alone",
			rule: customBuylistRule{rate: 0.8, seller: "REF"},
			want: "80% of REF",
		},
		{
			name: "a fractional rate, and a minimum",
			rule: customBuylistRule{rate: 0.07, minPrice: 7, seller: "REF"},
			want: "7% of REF if ≥ $7.00",
		},
		{
			name: "every setting",
			rule: customBuylistRule{rate: 0.825, minPrice: 7, seller: "REF", fallback: "TCGLow"},
			want: "82.5% of REF (or TCG Low) if ≥ $7.00",
		},
		{
			name: "an index reference with another index behind it",
			rule: customBuylistRule{rate: 0.5, seller: "TCGLow", fallback: "TCGMarket"},
			want: "50% of TCG Low (or TCG Market)",
		},
		{
			name: "an index is no fallback for itself",
			rule: customBuylistRule{rate: 0.5, seller: "TCGLow", fallback: "TCGLow"},
			want: "50% of TCG Low",
		},
		{
			name: "a fallback that is no index is not applied",
			rule: customBuylistRule{rate: 0.5, seller: "TCGLow", fallback: "REF"},
			want: "50% of TCG Low",
		},
		{
			name: "a sealed rule, with another sealed seller behind it",
			rule: customBuylistRule{rate: 0.5, minPrice: 20, seller: "REFSealed", fallback: "ALTSealed", sealed: true},
			want: "50% of REFSealed (or ALTSealed) if ≥ $20.00",
		},
		{
			name: "a sealed rule for one kind of one product",
			rule: customBuylistRule{rate: 0.8, minPrice: 40, seller: "REFSealed", product: "booster_box", kind: "collector", sealed: true},
			want: "80% of REFSealed on booster box, collector if ≥ $40.00",
		},
		{
			name: "a sealed rule for a kind of any product",
			rule: customBuylistRule{rate: 0.8, seller: "REFSealed", kind: "prerelease_kit", sealed: true},
			want: "80% of REFSealed on prerelease kit",
		},
		{
			name: "a sealed fallback that sells no sealed is not applied",
			rule: customBuylistRule{rate: 0.5, seller: "REFSealed", fallback: "REF", sealed: true},
			want: "50% of REFSealed",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.rule.tip(currentPrices()); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// Search shows the rule on the custom buylist's row, in its tooltip on
// desktop and in the row's details on the phone.
func TestSearchSpellsTheCustomBuylistRule(t *testing.T) {
	cards := closeVendors(t)
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	co, err := backend().GetUUID(cards[0])
	if err != nil {
		t.Fatal(err)
	}
	ref := mtgban.InventoryRecord{}
	ref.Add(co.UUID, &mtgban.InventoryEntry{Conditions: "NM", Price: 10, Quantity: 1})
	withPrices(t, []mtgban.Seller{mtgban.NewSellerFromInventory(ref, sessionInfo("ZZA"))}, currentPrices().vendors)

	const rule = "50% of ZZA if ≥ $2.00"
	for _, tt := range []struct {
		name, mobile, want string
	}{
		{"desktop", "", `title="` + rule + `">Custom Buylist`},
		{"phone", "true", `title="` + rule + `">Custom Buylist`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(co.Name), nil)
			for name, value := range map[string]string{
				"UploadCustomOpts": "enabled", "UploadCustomRate": "0.5",
				"UploadCustomBuyer": "ZZA", "UploadCustomMinPrice": "2",
				"MobileView": tt.mobile,
			} {
				req.AddCookie(&http.Cookie{Name: name, Value: value})
			}
			rec := httptest.NewRecorder()
			testSite.Search(rec, req)
			if page := rec.Body.String(); !strings.Contains(page, tt.want) {
				t.Errorf("no %q on the %d byte page", tt.want, len(page))
			}
		})
	}
}

// The rules after the first come from one cookie for singles and one for
// sealed, rate:min:seller:fallback items joined by commas, a sealed one's
// product and kind after: an item short of four fields or with no valid rate
// is dropped alone, fields past the chain's are ignored, and the chain stops
// at the tier's limit.
func TestParseCustomBuylistRules(t *testing.T) {
	first := [6]string{"0.8", "7", "CK", "TCGLow"}
	one := customBuylistRule{rate: 0.8, minPrice: 7, seller: "CK", fallback: "TCGLow"}
	two := customBuylistRule{rate: 0.6, minPrice: 2, seller: "TCGLow"}
	for _, tt := range []struct {
		name  string
		first [6]string
		extra string
		limit int
		want  []customBuylistRule
	}{
		{"the first rule alone", first, "", 5, []customBuylistRule{one}},
		{"a second rule", first, "0.6:2:TCGLow:", 5, []customBuylistRule{one, two}},
		{"a bad first rate keeps the rest", [6]string{"NaN"}, "0.6:2:TCGLow:", 5, []customBuylistRule{two}},
		{"a bad rate drops its item", first, "half:2:TCGLow:,0.6:2:TCGLow:", 5, []customBuylistRule{one, two}},
		{"a short item is dropped", first, "0.6:2:TCGLow,0.6:2:TCGLow:", 5, []customBuylistRule{one, two}},
		{"a long item drops what is past its fields", first, "0.6:2:TCGLow::::x", 5, []customBuylistRule{one, two}},
		{"as many as the limit", first, strings.Repeat("0.6:2:TCGLow:,", 6), 5, []customBuylistRule{one, two, two, two, two}},
		{"a limit of one keeps the first", first, "0.6:2:TCGLow:", 1, []customBuylistRule{one}},
		{"a limit of one takes an extra for a bad first", [6]string{"NaN"}, "0.6:2:TCGLow:,0.6:2:TCGLow:", 1, []customBuylistRule{two}},
		{"ten at most", first, strings.Repeat("0.6:2:TCGLow:,", 12), maxCustomBuylistRules, append([]customBuylistRule{one}, slices.Repeat([]customBuylistRule{two}, 9)...)},
		{"none", [6]string{}, "", 5, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := parseCustomBuylistRules(tt.first, tt.extra, tt.limit, false)
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
			for i := range got {
				got[i].sealed = true
			}
			sealed := parseCustomBuylistRules(tt.first, tt.extra, tt.limit, true)
			if !slices.Equal(sealed, got) {
				t.Errorf("got sealed %+v, want %+v", sealed, got)
			}
		})
	}
}

// Singles and sealed have chains of their own on search, upload and arbit,
// each up to the tier's limit, and the first sealed rule takes the singles
// rate and minimum only where it has no rate of its own.
func TestCustomBuylistReadsSinglesAndSealedApart(t *testing.T) {
	sealedRules := func(rules ...customBuylistRule) []customBuylistRule {
		for i := range rules {
			rules[i].sealed = true
		}
		return rules
	}
	one := customBuylistRule{rate: 0.8, minPrice: 7, seller: "CK"}
	for _, tt := range []struct {
		name  string
		limit string
		set   map[string]string
		want  []customBuylistRule
	}{
		{
			name:  "one of each at a limit of one",
			limit: "1",
			set: map[string]string{
				"UploadCustomRules":      "0.6:2:TCGLow:",
				"UploadCustomSealedRate": "0.5", "UploadCustomSealedMinPrice": "40", "UploadCustomSealedRules": "0.4:20:SS:",
			},
			want: append([]customBuylistRule{one}, sealedRules(customBuylistRule{rate: 0.5, minPrice: 40, seller: "SS"})...),
		},
		{
			name:  "two of each at a limit of two",
			limit: "2",
			set: map[string]string{
				"UploadCustomRules":      "0.6:2:TCGLow:,0.5:1:TCGLow:",
				"UploadCustomSealedRate": "0.5", "UploadCustomSealedRules": "0.4:20:SS:,0.3:10:SS:",
			},
			want: append([]customBuylistRule{one, {rate: 0.6, minPrice: 2, seller: "TCGLow"}},
				sealedRules(customBuylistRule{rate: 0.5, seller: "SS"}, customBuylistRule{rate: 0.4, minPrice: 20, seller: "SS"})...),
		},
		{
			name: "no sealed rate takes the singles rate and minimum",
			want: append([]customBuylistRule{one}, sealedRules(customBuylistRule{rate: 0.8, minPrice: 7, seller: "SS"})...),
		},
		{
			name:  "a sealed rule has a product and kind, a singles one ignores the same fields",
			limit: "2",
			set: map[string]string{
				"UploadCustomRules":         "0.6:2:TCGLow::booster_box:collector",
				"UploadCustomSealedProduct": "booster_box", "UploadCustomSealedKind": "collector",
				"UploadCustomSealedRules": "0.4:20:SS::deck:",
			},
			want: append([]customBuylistRule{one, {rate: 0.6, minPrice: 2, seller: "TCGLow"}}, sealedRules(
				customBuylistRule{rate: 0.8, minPrice: 7, seller: "SS", product: "booster_box", kind: "collector"},
				customBuylistRule{rate: 0.4, minPrice: 20, seller: "SS", product: "deck"})...),
		},
		{
			name: "a bad sealed rate drops the sealed rule alone",
			set:  map[string]string{"UploadCustomSealedRate": "0"},
			want: []customBuylistRule{one},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			set := map[string]string{
				"UploadCustomRate": "0.8", "UploadCustomMinPrice": "7",
				"UploadCustomBuyer": "CK", "UploadCustomSealedBuyer": "SS",
			}
			maps.Copy(set, tt.set)

			r := httptest.NewRequest(http.MethodGet, "/search", nil)
			form := url.Values{"custombuylist": {"true"}}
			post := httptest.NewRequest(http.MethodPost, "/upload", nil)
			sig := &http.Cookie{Name: signatureCookie, Value: testSig(map[string]string{"UploadCustomMax": tt.limit})}
			r.AddCookie(sig)
			r.AddCookie(&http.Cookie{Name: "UploadCustomOpts", Value: "enabled"})
			post.AddCookie(sig)
			fields := map[string]string{
				"UploadCustomRate": "customrate", "UploadCustomMinPrice": "customminprice", "UploadCustomBuyer": "customseller",
				"UploadCustomRules": "customrules", "UploadCustomSealedRate": "customsealedrate",
				"UploadCustomSealedMinPrice": "customsealedminprice", "UploadCustomSealedBuyer": "customsealedseller",
				"UploadCustomSealedRules": "customsealedrules", "UploadCustomSealedProduct": "customsealedproduct",
				"UploadCustomSealedKind": "customsealedkind",
			}
			for cookie, field := range fields {
				if set[cookie] != "" {
					r.AddCookie(&http.Cookie{Name: cookie, Value: set[cookie]})
				}
				form.Set(field, set[cookie])
			}
			post.Form = form

			got := readCustomBuylistRules(r)
			if !slices.Equal(got, tt.want) {
				t.Errorf("the cookies read %+v, want %+v", got, tt.want)
			}
			got = uploadCustomBuylistRules(post)
			if !slices.Equal(got, tt.want) {
				t.Errorf("the form reads %+v, want %+v", got, tt.want)
			}
			got = uploadCustomBuylistRules(r)
			if !slices.Equal(got, tt.want) {
				t.Errorf("upload reads %+v off the cookies, want %+v", got, tt.want)
			}
		})
	}
}

// A sealed rule prices only the products it names, on search, upload and
// arbit alike, the rest going on to the next rule.
func TestCustomBuylistCoversProductAndKind(t *testing.T) {
	ids := map[[2]string]string{}
	for _, id := range backend().GetSealedUUIDs() {
		co, err := backend().GetUUID(id)
		if err == nil && !customBuylistSkips(backend(), co, time.Now().Add(-customBuylistMinAge)) {
			ids[[2]string{co.Layout, co.Side}] = id
		}
	}
	box, pack, draft := ids[[2]string{"booster_box", "collector"}], ids[[2]string{"booster_pack", "collector"}], ids[[2]string{"booster_box", "draft"}]
	if box == "" || pack == "" || draft == "" {
		t.Skip("no datastore")
	}
	inv := mtgban.InventoryRecord{}
	for _, id := range []string{box, pack, draft} {
		inv[id] = []mtgban.InventoryEntry{{Conditions: "NM", Price: 10, Quantity: 1}}
	}
	ref := mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "REFSealed", SealedMode: true})
	withPrices(t, []mtgban.Seller{ref}, []mtgban.Vendor{})

	for _, tt := range []struct {
		name, product, kind string
		want                map[string]float64
	}{
		{"any", "", "", map[string]float64{box: 8, pack: 8, draft: 8}},
		{"a product", "booster_box", "", map[string]float64{box: 8, pack: 7, draft: 8}},
		{"a kind", "", "collector", map[string]float64{box: 8, pack: 8, draft: 7}},
		{"a kind of a product", "booster_box", "collector", map[string]float64{box: 8, pack: 7, draft: 7}},
		{"a label the datastore lacks", "booster_crate", "", map[string]float64{box: 7, pack: 7, draft: 7}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rules := []customBuylistRule{
				{rate: 0.8, seller: "REFSealed", product: tt.product, kind: tt.kind, sealed: true},
				{rate: 0.7, seller: "REFSealed", sealed: true},
			}
			search, upload, arbit := map[string]float64{}, map[string]float64{}, map[string]float64{}
			for _, offer := range customBuylistOffers(backend(), currentPrices(), rules, []string{box, pack, draft}) {
				search[offer.cardID] = offer.price
			}
			refs := customBuylistRefs(currentPrices(), rules)
			for id := range tt.want {
				entries, rule := uploadCustomBuylistEntries(backend(), refs, id)
				if len(entries) == 1 {
					upload[id] = entries[0].Price * rule.Rate
				}
			}
			for id, entries := range newCustomBuylistVendor(backend(), currentPrices(), rules, ref).Buylist() {
				arbit[id] = entries[0].BuyPrice
			}
			if !maps.Equal(search, tt.want) || !maps.Equal(upload, tt.want) || !maps.Equal(arbit, tt.want) {
				t.Errorf("search pays %v, upload %v and arbit %v, want %v", search, upload, arbit, tt.want)
			}
		})
	}
}

// The preference's items at no valid rate or naming no edition are dropped
// alone, 0 is a rate, and an edition named twice keeps its first.
func TestParseCustomEditionRates(t *testing.T) {
	for _, tt := range []struct {
		raw  string
		want map[string]float64
		tip  string
	}{
		{"", nil, ""},
		{"0:", nil, ""},
		{"0:LEA|LEB", map[string]float64{"LEA": 0, "LEB": 0}, "Skips 2 editions"},
		{"0.4:LEA,0:LEB|LEA", map[string]float64{"LEA": 0.4, "LEB": 0}, "40% instead on 1 edition\nSkips 1 edition"},
		{":LEA,-1:LEA,NaN:LEA,Inf:LEA,half:LEA,LEA,0.5:LEB", map[string]float64{"LEB": 0.5}, "50% instead on 1 edition"},
	} {
		got := parseCustomEditionRates(tt.raw)
		if tt.want == nil {
			if got != nil {
				t.Errorf("%q reads %+v, want none", tt.raw, got)
			}
			continue
		}
		if got == nil || !maps.Equal(got.rates, tt.want) || got.tip != tt.tip {
			t.Errorf("%q reads %+v, want %v spelled %q", tt.raw, got, tt.want, tt.tip)
		}
	}
}

// An edition's rate replaces that of the rule that prices the card, on
// search, upload and arbit alike, the rule's minimum still applying; at 0 no
// rule prices the card, the later ones included.
func TestCustomBuylistEditionRates(t *testing.T) {
	bySet := map[string]string{}
	var ids, codes []string
	for _, id := range backend().GetUUIDs() {
		co, err := backend().GetUUID(id)
		if err != nil || co.Sealed || bySet[co.SetCode] != "" || customBuylistSkips(backend(), co, time.Now().Add(-customBuylistMinAge)) {
			continue
		}
		bySet[co.SetCode] = id
		ids, codes = append(ids, id), append(codes, co.SetCode)
		if len(ids) == 4 {
			break
		}
	}
	if len(ids) < 4 {
		t.Skip("no datastore")
	}
	plain, lower, cheap, skipped := ids[0], ids[1], ids[2], ids[3]
	inv := mtgban.InventoryRecord{}
	for id, price := range map[string]float64{plain: 100, lower: 100, cheap: 10, skipped: 100} {
		inv[id] = []mtgban.InventoryEntry{{Conditions: "NM", Price: price, Quantity: 1}}
	}
	ref := mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "REF"})
	withPrices(t, []mtgban.Seller{ref}, []mtgban.Vendor{})

	editions := parseCustomEditionRates("0.25:" + codes[1] + "|" + codes[2] + ",0:" + codes[3])
	rules := []customBuylistRule{
		{rate: 0.5, minPrice: 50, seller: "REF", editions: editions},
		{rate: 0.75, minPrice: 20, seller: "REF", editions: editions},
	}
	want := map[string]float64{plain: 50, lower: 25}

	search, upload, arbit := map[string]float64{}, map[string]float64{}, map[string]float64{}
	for _, offer := range customBuylistOffers(backend(), currentPrices(), rules, ids) {
		search[offer.cardID] = offer.price
		if offer.price != inv[offer.cardID][0].Price*offer.rate {
			t.Errorf("an offer of %v says it is at %v", offer.price, offer.rate)
		}
	}
	refs := customBuylistRefs(currentPrices(), rules)
	for _, id := range ids {
		entries, rule := uploadCustomBuylistEntries(backend(), refs, id)
		if len(entries) == 1 {
			upload[id] = entries[0].Price * rule.Rate
		}
	}
	for id, entries := range newCustomBuylistVendor(backend(), currentPrices(), rules, ref).Buylist() {
		arbit[id] = entries[0].BuyPrice
	}
	if !maps.Equal(search, want) || !maps.Equal(upload, want) || !maps.Equal(arbit, want) {
		t.Errorf("search pays %v, upload %v and arbit %v, want %v", search, upload, arbit, want)
	}

	tip := customBuylistTips(currentPrices(), rules, false)
	if tip != "50% of REF if ≥ $50.00\n75% of REF if ≥ $20.00\n25% instead on 2 editions\nSkips 1 edition" {
		t.Errorf("the chain's tip is %q", tip)
	}

	// The sealed rules spell their own editions, not the singles'
	rules = append(rules, customBuylistRule{rate: 0.6, minPrice: 5, seller: "REF", sealed: true})
	if tip := customBuylistTips(currentPrices(), rules, true); tip != "60% of REF if ≥ $5.00" {
		t.Errorf("the sealed tip with no sealed editions is %q", tip)
	}
	rules[2].editions = parseCustomEditionRates("0:LEA")
	if tip := customBuylistTips(currentPrices(), rules, true); tip != "60% of REF if ≥ $5.00\nSkips 1 edition" {
		t.Errorf("the sealed tip is %q", tip)
	}
}

// The dropdowns list what the datastore labels: Magic's products by category
// and kind, with nothing for a game that labels none.
func TestNewSealedKinds(t *testing.T) {
	kinds := newSealedKinds(backend())
	if len(kinds) == 0 {
		t.Skip("no datastore")
	}
	if !slices.Contains(kinds["booster_box"], "collector") || !slices.IsSorted(kinds["booster_box"]) {
		t.Errorf("booster boxes come as %v", kinds["booster_box"])
	}
	for product, names := range kinds {
		for _, name := range append([]string{product}, names...) {
			if name == "" || strings.ContainsAny(name, ":,;") {
				t.Errorf("%q of %q does not fit a rule's field", name, product)
			}
		}
	}
	if got := sealedKindsJSON(nil); got != "" {
		t.Errorf("no kinds render as %q", got)
	}
	if got := sealedKindsJSON(map[string][]string{"deck": {"intro"}}); got != `{"deck":["intro"]}` {
		t.Errorf("kinds render as %s", got)
	}
}

// plainCards returns n nonfoil singles the custom buylist prices.
func plainCards(t *testing.T, n int) []string {
	t.Helper()
	var ids []string
	for _, id := range backend().GetUUIDs() {
		co, err := backend().GetUUID(id)
		if err == nil && !co.Sealed && !co.Foil && !co.Etched && !customBuylistSkips(backend(), co, time.Now().Add(-customBuylistMinAge)) {
			ids = append(ids, id)
			if len(ids) == n {
				return ids
			}
		}
	}
	t.Skip("no datastore")
	return nil
}

// Each card is priced by the first rule that applies to it, by each page's
// own reading of applies: a card a rule leaves unpriced, or prices under its
// minimum, falls through to the next rule. Arbit, which buys from NM only,
// falls through on a reference with no NM copy where search takes it.
func TestCustomBuylistChain(t *testing.T) {
	ids := plainCards(t, 4)
	high, low, cheap, spOnly := ids[0], ids[1], ids[2], ids[3]
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			high:   {{Conditions: "NM", Price: 30, Quantity: 1}},
			low:    {{Conditions: "NM", Price: 10, Quantity: 1}},
			spOnly: {{Conditions: "SP", Price: 60, Quantity: 1}},
		}, mtgban.ScraperInfo{Shorthand: "REF"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			high:   {{Conditions: "NM", Price: 25, Quantity: 1}},
			low:    {{Conditions: "NM", Price: 8, Quantity: 1}},
			cheap:  {{Conditions: "NM", Price: 3, Quantity: 1}},
			spOnly: {{Conditions: "NM", Price: 40, Quantity: 1}},
		}, mtgban.ScraperInfo{Shorthand: "TCGLow", Name: "TCG Low", MetadataOnly: true}),
	}, []mtgban.Vendor{})

	r := httptest.NewRequest(http.MethodGet, "/search", nil)
	for name, value := range map[string]string{
		"UploadCustomOpts": "enabled", "UploadCustomRate": "0.8", "UploadCustomMinPrice": "20",
		"UploadCustomBuyer": "REF", "UploadCustomRules": "0.5:5:TCGLow:",
		signatureCookie: testSig(map[string]string{"UploadCustomMax": "5"}),
	} {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}

	found := map[string]map[mtgban.Condition][]SearchEntry{}
	searchCustomBuylist(backend(), currentPrices(), r, ids, found)
	for _, tt := range []struct {
		id        string
		condition mtgban.Condition
		price     float64
		tip       string
	}{
		{high, "NM", 24, "80% of REF if ≥ $20.00"},
		{low, "INDEX", 4, "50% of TCG Low if ≥ $5.00"},
		{spOnly, "SP", 48, "80% of REF if ≥ $20.00"},
	} {
		entries := found[tt.id][tt.condition]
		if len(found[tt.id]) != 1 || len(entries) != 1 || entries[0].Price != tt.price || entries[0].RuleTip != tt.tip {
			t.Errorf("search pays %+v on %s, want %v at %s by %q", found[tt.id], tt.id, tt.price, tt.condition, tt.tip)
		}
	}
	if found[cheap] != nil {
		t.Errorf("search pays %+v on %s, under every rule's minimum", found[cheap], cheap)
	}

	source := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		high: {{Conditions: "NM", Price: 1, Quantity: 1}}, low: {{Conditions: "NM", Price: 1, Quantity: 1}},
		cheap: {{Conditions: "NM", Price: 1, Quantity: 1}}, spOnly: {{Conditions: "NM", Price: 1, Quantity: 1}},
	}, mtgban.ScraperInfo{Shorthand: "SRC"})
	buylist := newCustomBuylistVendor(backend(), currentPrices(), readCustomBuylistRules(r), source).Buylist()
	got := map[string]float64{}
	for id, entries := range buylist {
		if len(entries) != 1 || entries[0].Conditions != "NM" {
			t.Errorf("arbit pays %+v on %s, want one NM price", entries, id)
		}
		got[id] = entries[0].BuyPrice
	}
	want := map[string]float64{high: 24, low: 4, spOnly: 20}
	if !maps.Equal(got, want) {
		t.Errorf("arbit pays %v, want %v", got, want)
	}

	tip := customBuylistTips(currentPrices(), readCustomBuylistRules(r), false)
	if tip != "80% of REF if ≥ $20.00\n50% of TCG Low if ≥ $5.00" {
		t.Errorf("the chain's tip is %q", tip)
	}
}

// A tier gets as many rules of each kind as its UploadCustomMax, one where it
// sets none, and never more than maxCustomBuylistRules; dev without signing
// gets them all.
func TestCustomBuylistRulesMax(t *testing.T) {
	for _, tt := range []struct {
		value string
		want  int
	}{
		{"", 1},
		{"1", 1},
		{"5", 5},
		{"10", 10},
		{"50", maxCustomBuylistRules},
		{"0", 1},
		{"-3", 1},
		{"many", 1},
	} {
		sig := testSig(map[string]string{"UploadCustomMax": tt.value})
		got := customBuylistRulesMax(sig)
		if got != tt.want {
			t.Errorf("UploadCustomMax %q allows %d rules, want %d", tt.value, got, tt.want)
		}
	}

	r := httptest.NewRequest(http.MethodGet, "/search", nil)
	for name, value := range map[string]string{
		"UploadCustomOpts": "enabled", "UploadCustomRate": "0.8", "UploadCustomBuyer": "REF",
		"UploadCustomRules": "0.6:2:REF:,0.5:1:REF:",
		signatureCookie:     testSig(map[string]string{"UploadCustomMax": "2"}),
	} {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	isSealed := func(rule customBuylistRule) bool { return rule.sealed }
	got := len(slices.DeleteFunc(readCustomBuylistRules(r), isSealed))
	if got != 2 {
		t.Errorf("a tier of two reads %d rules", got)
	}
	withSigMode(t, true, false)
	got = len(slices.DeleteFunc(readCustomBuylistRules(r), isSealed))
	if got != 3 {
		t.Errorf("dev without signing reads %d rules, want every one", got)
	}
}

// The custom buylist prices no oversized card, on upload or on search, and
// still prices a plain card off the same reference.
func TestCustomBuylistSkipsOversized(t *testing.T) {
	cards := closeVendors(t)
	releasedBy := time.Now().Add(-customBuylistMinAge)
	var oversized string
	for _, id := range backend().GetUUIDs() {
		co, err := backend().GetUUID(id)
		if err == nil && co.IsOversized && !(EntryRule{ReleasedBy: releasedBy}).skips(backend(), co) {
			oversized = id
			break
		}
	}
	if oversized == "" {
		t.Fatal("no oversized card in the datastore")
	}
	var plain string
	for _, id := range cards {
		co, err := backend().GetUUID(id)
		if err == nil && !customBuylistSkips(backend(), co, releasedBy) {
			plain = id
			break
		}
	}
	if plain == "" {
		t.Fatalf("every one of %v is skipped by the custom buylist", cards)
	}

	ref := mtgban.InventoryRecord{}
	for _, id := range []string{oversized, plain} {
		ref[id] = []mtgban.InventoryEntry{{Conditions: "NM", Price: 10}}
	}
	withPrices(t, []mtgban.Seller{mtgban.NewSellerFromInventory(ref, sessionInfo("ZZA"))}, currentPrices().vendors)

	form := url.Values{
		"mode":          {"true"},
		"stores":        {"ZZV"},
		"rows":          {oversized + "\t1\t\t0\t\n" + plain + "\t1\t\t0\t\n"},
		"custombuylist": {"true"},
		"customseller":  {"ZZA"},
		"customrate":    {"0.5"},
	}
	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)
	page := rec.Body.String()
	if strings.Contains(page, "/go/b/CUSTOM/"+oversized+`"`) {
		t.Errorf("upload priced the oversized card %s off the custom buylist", oversized)
	}
	if !strings.Contains(page, "/go/b/CUSTOM/"+plain+`"`) {
		t.Errorf("upload did not price the plain card %s off the custom buylist", plain)
	}

	r := httptest.NewRequest(http.MethodGet, "/search", nil)
	for name, value := range map[string]string{
		"UploadCustomOpts": "enabled", "UploadCustomRate": "0.5", "UploadCustomBuyer": "ZZA",
	} {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	found := map[string]map[mtgban.Condition][]SearchEntry{}
	searchCustomBuylist(backend(), currentPrices(), r, []string{oversized, plain}, found)
	if found[oversized] != nil {
		t.Errorf("search priced the oversized card %s off the custom buylist", oversized)
	}
	if found[plain] == nil {
		t.Errorf("search did not price the plain card %s off the custom buylist", plain)
	}
}

// withACL runs one test against the given access table, restoring the
// deployment's own after.
func withACL(t *testing.T, acl string) {
	t.Helper()
	savedAccess := Access
	t.Cleanup(func() { Access = savedAccess })
	files := map[string]string{"acl": acl, "grants": `[]`}
	Access = access.New(access.Hooks{
		Open: func(_ context.Context, path string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(files[path])), nil
		},
	})
	err := Access.Load(context.Background(), access.Sources{TablePath: "acl", GrantsPath: "grants"})
	if err != nil {
		t.Fatal(err)
	}
}

// openSearch opens the Search pages to every reader, as the live table does.
func openSearch(t *testing.T) {
	t.Helper()
	withACL(t, `{"Any": {"Search": {}}}`)
}

// A preview lists several printings, each under its own heading. Handing them
// all one price list quotes the first card's numbers under every other card's
// name - a Tempest common priced as a 30th Anniversary one.
func TestPreviewQuotesEachCardWithItsOwnPrices(t *testing.T) {
	ids, _ := backend().SearchEquals("Counterspell")
	if len(ids) < 2 {
		t.Skip("no datastore loaded")
	}

	prices := map[string]float64{ids[0]: 1.11, ids[1]: 22.22}
	out := embed.Generate(backend(), externalURL(nil), ids[:2], func(cardID string) string {
		return editionTitle(backend(), cardID)
	}, func(cardID string) []embed.Entry {
		return []embed.Entry{{ScraperName: "TCG Low", Shorthand: "TCGLow", Price: prices[cardID]}}
	})

	for _, want := range []string{"$1.11", "$22.22"} {
		if !strings.Contains(out.HTML, want) {
			t.Errorf("preview never quoted %s:\n%s", want, out.HTML)
		}
	}
}

// These tests rely on the datastore loaded in TestMain, which is why they
// live here rather than in internal/suggest.

func TestClosestCardName(t *testing.T) {
	skipWithoutDatastore(t)
	got := suggest.Closest(backend(), "lightnig bolt", false)
	if len(got) == 0 || got[0] != "Lightning Bolt" {
		t.Errorf("typo: Closest = %q, want Lightning Bolt first", got)
	}
	got = suggest.Closest(backend(), "swapm", false)
	if len(got) < 2 || got[0] != "Swamp" || !slices.Contains(got, "Snap") {
		t.Errorf("swapped letters: Closest = %q, want Swamp first and Snap among the rest", got)
	}
	got = suggest.Closest(backend(), "Lightning Bolt", false)
	if got != nil {
		t.Errorf("valid name should not suggest, got %q", got)
	}
	got = suggest.Closest(backend(), "zzqwxvkjmpft", false)
	if got != nil {
		t.Errorf("gibberish should not suggest, got %q", got)
	}
	got = suggest.Closest(backend(), "ab", false)
	if got != nil {
		t.Errorf("short query should not suggest, got %q", got)
	}
}

// nearest is the first did-you-mean, the one built on the nearest name,
// or "" where there is none; the tables below check the filters it keeps.
func nearest(queries []string) string {
	if len(queries) == 0 {
		return ""
	}
	return queries[0]
}

// A did-you-mean per close name, nearest first, each keeping the filters
// typed; a filter rekeys against its own name, and the name it rekeyed
// for leads (Krosa is in ONS, Karma is not).
func TestDidYouMeanRunnersUp(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()

	query := "swapm is:wcd"
	config := parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil)
	got, _ := searchSuggestions(ds, currentPrices(), query, config, nil, nil, false)
	if len(got) < 2 || got[0] != "Swamp is:wcd" || !slices.Contains(got, "Snap is:wcd") {
		t.Errorf("%q: did-you-mean %q, want Swamp is:wcd first and Snap is:wcd among the rest", query, got)
	}
	for _, q := range got {
		if !strings.HasSuffix(q, " is:wcd") {
			t.Errorf("%q: did-you-mean %q dropped the filter", query, q)
		}
	}

	query = "akroma is:ons t:creature"
	config = parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil)
	got, _ = searchSuggestions(ds, currentPrices(), query, config, nil, nil, false)
	if !slices.Equal(got, []string{"Krosa s:ons t:creature", "Karma is:ons t:creature"}) {
		t.Errorf("%q: did-you-mean %q, want Krosa rekeyed then Karma as typed", query, got)
	}
}

func TestAppliedFiltersCapture(t *testing.T) {
	config := parseSearchOptionsWrapper("lightning bolt s:lea f:foil")
	if config.CleanQuery != "lightning bolt" {
		t.Errorf("CleanQuery = %q, want 'lightning bolt'", config.CleanQuery)
	}
	for _, want := range []string{"s:lea", "f:foil"} {
		if !slices.Contains(config.AppliedFilters, want) {
			t.Errorf("AppliedFilters %v missing %q", config.AppliedFilters, want)
		}
	}
}

// The did-you-mean keeps the filters typed, and reads one whose key does
// not take its value under the key that does.
func TestDidYouMeanKeepsFilters(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()

	tests := []struct{ query, want string }{
		{"control mage s:4ed", "Control Magic s:4ed"},
		{"mountain is:plst", "mountain s:plst"},
		{"mountian -is:plst f:foil", "Mountain -s:plst f:foil"},
		{"mountain not:plst", "mountain -s:plst"},
		{"mountain -not:plst", "mountain s:plst"},
		{"mountain is:plst,lea", "mountain s:plst,lea"},
		{"mountain is:plst,foil", ""},
		{"is:plst", "s:plst"},
		{"sol ring store:plst", "sol ring s:plst"},
		{"lightning bolt f:mythic", "lightning bolt r:mythic"},
		{"lightning bolt r:foil", "lightning bolt f:foil"},
		{"lightning bolt is:modern", "lightning bolt legal:modern"},
		{"lightning bolt c:instant", "lightning bolt t:instant"},
		{"goblin guide is:red", "goblin guide c:red"},
		{"lightning bolt s:lea", ""},
		{"lightning bolt s:lea f:foil", ""},
		{"lightning bolt is:xyz", ""},
		{"counterspell c:r", ""},
		{"goblin guide c:u", ""},
		{"llanowar elves -c:g", ""},
		{"lightning bolt year>2030", ""},
		{"lightning bolt price>200", ""},
		{"black lotus store:ck", ""},
		{"lightning bolt region:jp", ""},
		{"lightnin bolt region:jp", "Lightning Bolt region:jp"},
		{"lightning bolt is:m10 f:foil", "lightning bolt s:m10 f:foil"},
		{"goblin guide is:zen t:creature", "goblin guide s:zen t:creature"},
		{"serra is:lea t:creature", "serra s:lea t:creature"},
		{"serra is:leb r:uncommon", "serra s:leb r:uncommon"},
		{"serra r:uncommon is:leb", "serra r:uncommon s:leb"},
	}
	for _, tt := range tests {
		config := parseSearchOptionsNG(ds.backend, currentPrices(), tt.query, nil, nil, nil)
		got, _ := searchSuggestions(ds, currentPrices(), tt.query, config, nil, nil, false)
		if nearest(got) != tt.want {
			t.Errorf("%q: did-you-mean %q, want %q", tt.query, got, tt.want)
		}
	}
}

// The did-you-mean keeps a collector number the parser read off the
// words, after a name, alone or after a set code.
func TestDidYouMeanKeepsANumber(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()

	tests := []struct{ query, want string }{
		{"lightning bolt 146 is:m10", "lightning bolt cn:146 s:m10"},
		{"lightning bolt 141 is:m10", ""},
		{"146 is:m10", "cn:146 s:m10"},
		{"m10 146 r:foil", "s:M10 cn:146 f:foil"},
	}
	for _, tt := range tests {
		config := parseSearchPage(ds, currentPrices(), tt.query, false, false, nil, nil, nil)
		got, _ := searchSuggestions(ds, currentPrices(), tt.query, config, nil, nil, false)
		if nearest(got) != tt.want {
			t.Errorf("%q: did-you-mean %q, want %q", tt.query, got, tt.want)
		}
	}
}

// The rekey keeps to the pinned bar, and leaves a query of more filters,
// or a filter of more values, than it walks alone.
func TestDidYouMeanRekeyBounds(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()

	query := "mountain is:plst"
	config := parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil)
	pinned := parseSearchOptionsNG(ds.backend, currentPrices(), "s:lea", nil, nil, nil).CardFilters
	if got, _ := searchSuggestions(ds, currentPrices(), query, config, pinned, nil, false); len(got) != 0 {
		t.Errorf("%q pinned to s:lea: did-you-mean %q, want none", query, got)
	}

	query = "mountain is:plst t:land t:basic t:mountain"
	config = parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil)
	if got, _ := searchSuggestions(ds, currentPrices(), query, config, nil, nil, false); len(got) != 0 {
		t.Errorf("%q: did-you-mean %q, want none past %d filters", query, got, maxRekeyFilters)
	}

	query = "mountain is:plst,lea,leb,2ed"
	config = parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil)
	if got, _ := searchSuggestions(ds, currentPrices(), query, config, nil, nil, false); len(got) != 0 {
		t.Errorf("%q: did-you-mean %q, want none past %d values", query, got, maxRekeyValues)
	}
}

// A pinned filter is rekeyed for the query typed beside it, and the rest of
// the bar stays as it was; one that finds cards, or that no key would make
// find any, is left alone.
func TestDidYouMeanRekeysTheScope(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()
	p := currentPrices()

	tests := []struct{ query, scope, want string }{
		{"Abu Ja'far", "is:arn", "s:arn"},
		{"", "is:arn", "s:arn"},
		{"Abu Ja'far r:u", "is:arn t:human", "s:arn t:human"},
		{"Abu Ja'far f:nonfoil", "f:foil is:arn", "f:foil s:arn"},
		{"Abu Ja'far", "f:foil is:arn", ""},
		{"Abu Ja'far", "is:lea", ""},
		{"Abu Ja'far", "s:lea", ""},
		{"Abu Ja'far r:m", "is:arn", ""},
		{"Abu Ja'far", "", ""},
		{"Lightning Bolt", "s:borderless", "is:borderless"},
		{"Lightning Bolt f:nonfoil", "r:u s:modern", "r:u legal:modern"},
		{"Lightning Bolt", "s:zzq", ""},
	}
	for _, tt := range tests {
		config := parseSearchPage(ds, p, tt.query, false, false, nil, nil, nil)
		pinned := scopeConfig(ds, p, tt.scope, false, false)
		tokens := pinned.AppliedFilters
		if len(applySearchScope(&config, pinned)) > 0 {
			tokens = appliedPinnedTokens(ds, p, tokens, false)
		}
		got := rekeyText(ds, p, tt.scope, append(tokens, unknownSets(ds.backend, tt.scope)...), config, nil, nil, false)
		if got != tt.want {
			t.Errorf("%q pinned to %q: rekeyed to %q, want %q", tt.query, tt.scope, got, tt.want)
		}
	}
}

// A store filter naming a store stays one, though a set shares its code.
func TestDidYouMeanKeepsAStore(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()

	query := "murder store:mkm"
	config := parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil)
	if got, _ := searchSuggestions(ds, currentPrices(), query, config, nil, nil, false); nearest(got) != "murder s:mkm" {
		t.Fatalf("%q with no such store: did-you-mean %q, want murder s:mkm", query, got)
	}
	registerTestSeller(t, testSite, "MKM", somePlainCardUUIDs(t, 1))
	for _, query := range []string{query, "murder store:empty:mkm"} {
		config := parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil)
		if got, _ := searchSuggestions(ds, currentPrices(), query, config, nil, nil, false); len(got) != 0 {
			t.Errorf("%q with an MKM store: did-you-mean %q, want none", query, got)
		}
	}
}

// A set filter naming no set is read under the key that takes its value,
// or as the nearest set the query's name is printed in, by code or by name.
func TestDidYouMeanNearestSet(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()

	tests := []struct{ query, want string }{
		{"urza's mine s:atw", "urza's mine s:atq"},
		{"urza's mine e:atw f:nonfoil", "urza's mine e:atq f:nonfoil"},
		{`urza's mine s:"antiquites"`, "urza's mine s:atq"},
		{"urza's mine s:atw,5ef", "urza's mine s:atq,5ed"},
		{"urza's mine s:atw,zzq", ""},
		{"urza's mine s:zzq", ""},
		{"urza's mine s:m10", ""},
		{"lightning bolt s:atw", "lightning bolt s:ath"},
		{"black lotus s:atw", ""},
		{`s:"Warhammer 40,000 Comander"`, "s:40k"},
		{"urza's mine s:atw&", "urza's mine s:atq&"},
		{`"urza's mine s:atw"`, ""},
		{"lightning bolt s:borderless", "lightning bolt is:borderless"},
		{"lightning bolt e:foil r:u", "lightning bolt f:foil r:u"},
		{"lightning bolt s:modern&", "lightning bolt legal:modern&"},
		{"lightning bolt s:red", "lightning bolt c:red"},
		{"lightning bolt s:common,atw", ""},
		{"abu ja'far s:borderless", ""},
	}
	for _, tt := range tests {
		config := parseSearchPage(ds, currentPrices(), tt.query, false, false, nil, nil, nil)
		got, _ := searchSuggestions(ds, currentPrices(), tt.query, config, nil, nil, false)
		if nearest(got) != tt.want {
			t.Errorf("%q: did-you-mean %q, want %q", tt.query, got, tt.want)
		}
	}

	query := "s:atw"
	config := parseSearchPage(ds, currentPrices(), query, false, false, nil, nil, nil)
	got, _ := searchSuggestions(ds, currentPrices(), query, config, nil, nil, false)
	if !slices.Contains(got, "s:atq") || !slices.Contains(got, "s:ath") {
		t.Errorf("%q: did-you-mean %q, want s:atq and s:ath among them", query, got)
	}
}

// A rewritten set or is: value is offered only where it finds cards: no
// Urza's Mine or Lightning Bolt in the nearest set is mythic, and no
// rippled Battlefield Forge is etched, in Alpha or on the reserved list.
func TestDidYouMeanRewritesFindCards(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()

	tests := []struct{ query, empty string }{
		{"urza's mine s:atw r:mythic", "urza's mine s:atq r:mythic"},
		{"lightning bolt s:atw r:mythic", "lightning bolt s:ath r:mythic"},
		{"Battlefield Forge is:riple s:lea", "Battlefield Forge is:ripple s:lea"},
		{"Battlefield Forge is:riple f:etched", "Battlefield Forge is:ripple f:etched"},
		{"Battlefield Forge is:reserved is:riple", "Battlefield Forge is:reserved is:ripple"},
	}
	for _, tt := range tests {
		config := parseSearchPage(ds, currentPrices(), tt.query, false, false, nil, nil, nil)
		got, _ := searchSuggestions(ds, currentPrices(), tt.query, config, nil, nil, false)
		if slices.Contains(got, tt.empty) {
			t.Errorf("%q: did-you-mean %q offers %q, which finds nothing", tt.query, got, tt.empty)
		}
	}
}

// A sealed search offers only sets with sealed product: OTJ has some, OTP
// none, and both sit one edit from the typo.
func TestDidYouMeanNearestSetSealed(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()

	query := "s:otx"
	config := parseSearchPage(ds, currentPrices(), query, true, false, nil, nil, nil)
	config.SearchMode = "sealed" // as the handler sets it
	got, _ := searchSuggestions(ds, currentPrices(), query, config, nil, nil, true)
	if !slices.Contains(got, "s:otj") || slices.Contains(got, "s:otp") {
		t.Errorf("sealed %q: did-you-mean %q, want s:otj and no s:otp", query, got)
	}
	config = parseSearchPage(ds, currentPrices(), query, false, false, nil, nil, nil)
	got, _ = searchSuggestions(ds, currentPrices(), query, config, nil, nil, false)
	if !slices.Contains(got, "s:otp") {
		t.Errorf("%q: did-you-mean %q, want s:otp among them", query, got)
	}
}

// An is: naming no promo type is read as the nearest one, or its short
// form, among those the printings of the query's name carry.
func TestDidYouMeanNearestPromoType(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()

	tests := []struct{ query, want string }{
		{"Battlefield Forge is:riple", "Battlefield Forge is:ripple"},
		{"Battlefield Forge is:riplefoil", "Battlefield Forge is:ripplefoil"},
		{"Battlefield Forge is:riple,zzqx", "Battlefield Forge is:ripple,zzqx"},
		{"Battlefield Forge is:painland is:riple", "Battlefield Forge is:painland is:ripple"},
		{"Battlefield Forge s:atw is:riple", ""},
		{"black lotus is:riple", ""},
		{"black lotus is:surge", ""},
		{"Battlefield Forge is:riple f:foil", "Battlefield Forge is:ripple f:foil"},
		{"Battlefield Forge is:riple,surge", "Battlefield Forge is:ripple,surge"},
		{"is:riple", "is:ripple"},
		{"lightning bolt is:xyz", ""},
	}
	for _, tt := range tests {
		config := parseSearchPage(ds, currentPrices(), tt.query, false, false, nil, nil, nil)
		got, _ := searchSuggestions(ds, currentPrices(), tt.query, config, nil, nil, false)
		if nearest(got) != tt.want {
			t.Errorf("%q: did-you-mean %q, want %q", tt.query, got, tt.want)
		}
	}
}

func TestAuctionLive(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		endsAt time.Time
		want   bool
	}{
		"ends in an hour":        {now.Add(time.Hour), true},
		"ends a second from now": {now.Add(time.Second), true},
		"ends exactly now":       {now, false},
		"ended a second ago":     {now.Add(-time.Second), false},
		"ended yesterday":        {now.Add(-24 * time.Hour), false},
		// A seller flagged auction loaded from a bucket dump may carry no end
		"no end in the dump": {time.Time{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := auctionLive(SearchEntry{EndsAt: tc.endsAt}, now); got != tc.want {
				t.Errorf("auctionLive = %v, want %v", got, tc.want)
			}
		})
	}
}

// auctionInfo is an auction house's seller info.
func auctionInfo() mtgban.ScraperInfo {
	return mtgban.ScraperInfo{Name: auctionName, Shorthand: auctionShorthand, GradedMode: true, AuctionMode: true}
}

func TestSellerSearchEntryReadsALotFromExtraValues(t *testing.T) {
	ends := time.Now().Add(3 * time.Hour).Truncate(time.Second)
	entry := mtgban.InventoryEntry{
		Conditions: "NM", Price: 5, Quantity: 1, URL: "https://auction.example/lot/9",
		Slab: &mtgban.Slab{Grader: "PSA", Score: 10},
		ExtraValues: map[string]float64{
			auctionlots.ExtraBids: 7, auctionlots.ExtraEndsAt: float64(ends.Unix()), auctionlots.ExtraPremiumPct: 20,
		},
	}
	got := sellerSearchEntry(auctionInfo(), auctionName, false, entry)
	if got.Bids != 7 || !got.EndsAt.Equal(ends) || got.PremiumPct != 20 {
		t.Errorf("bids %d, ends %v, premium %v; want 7, %v, 20", got.Bids, got.EndsAt, got.PremiumPct, ends)
	}
	if got.Price != 5 || got.URL != entry.URL || got.Shorthand != auctionShorthand || got.ScraperName != auctionName ||
		got.Slab == nil || got.Slab.Grader != "PSA" || got.Grade != "NM" || got.Quantity != 1 {
		t.Errorf("the ordinary fields were not filled: %+v", got)
	}
	if !auctionLive(got, ends.Add(-time.Minute)) || auctionLive(got, ends.Add(time.Minute)) {
		t.Error("auctionLive does not follow the entry's end time")
	}
}

func TestSellerSearchEntryWithNoPremium(t *testing.T) {
	noPremium := sellerSearchEntry(auctionInfo(), auctionName, false, mtgban.InventoryEntry{
		Price: 5, ExtraValues: map[string]float64{auctionlots.ExtraBids: 0, auctionlots.ExtraEndsAt: float64(time.Now().Add(time.Hour).Unix())},
	})
	if noPremium.PremiumPct != 0 || noPremium.Bids != 0 {
		t.Errorf("no premium stated read as %v with %d bids, want 0 and 0", noPremium.PremiumPct, noPremium.Bids)
	}
}

// An auction seller's entry with no end, as a dump loaded from a bucket may
// carry, reads without a panic and is never live.
func TestSellerSearchEntryWithNoEndIsNotLive(t *testing.T) {
	for name, extra := range map[string]map[string]float64{
		"nil ExtraValues": nil,
		"no endsAt key":   {auctionlots.ExtraBids: 3},
	} {
		got := sellerSearchEntry(auctionInfo(), auctionName, false, mtgban.InventoryEntry{Price: 5, ExtraValues: extra})
		if auctionLive(got, time.Now()) {
			t.Errorf("%s: an entry with no end is live, ends %v", name, got.EndsAt)
		}
	}
}

// A store's row never carries the auction fields, whatever its ExtraValues hold.
func TestStoreSearchEntryLeavesTheAuctionFieldsAlone(t *testing.T) {
	extra := map[string]float64{auctionlots.ExtraBids: 7, auctionlots.ExtraEndsAt: 1e9, auctionlots.ExtraPremiumPct: 20}
	got := sellerSearchEntry(mtgban.ScraperInfo{Name: "Shop", Shorthand: "ZZSHOP"}, "Shop", false, mtgban.InventoryEntry{Price: 5, ExtraValues: extra})
	if got.Bids != 0 || !got.EndsAt.IsZero() || got.PremiumPct != 0 {
		t.Errorf("a store's row has bids %d, ends %v, premium %v", got.Bids, got.EndsAt, got.PremiumPct)
	}
	if got.ExtraValues[auctionlots.ExtraBids] != 7 {
		t.Error("a store's ExtraValues were not carried across")
	}
}

// An end time in the local zone would read the same instant but format and
// compare differently from the rest of the site, which is UTC.
func TestSellerSearchEntryEndsAtIsUTC(t *testing.T) {
	ends := time.Now().Add(time.Hour).Truncate(time.Second)
	got := sellerSearchEntry(auctionInfo(), "Auction", false, mtgban.InventoryEntry{
		Price: 5, ExtraValues: map[string]float64{auctionlots.ExtraEndsAt: float64(ends.Unix())},
	})
	if got.EndsAt.Location() != time.UTC || !got.EndsAt.Equal(ends) {
		t.Errorf("EndsAt %v in %v, want %v in UTC", got.EndsAt, got.EndsAt.Location(), ends)
	}
}

// A store's entry carries every field of the store's own: the name, price,
// quantity, link, flags, credit, grade and slab.
func TestSellerSearchEntryKeepsAStoresFields(t *testing.T) {
	withConfigCopy(t)
	Config().ScraperConfig.Icons = map[string]string{"ZZSHOP": "zzshop.png", "ZZWANT": "zzwant.png"}

	for name, tc := range map[string]struct {
		info       mtgban.ScraperInfo
		restricted bool
		want       SearchEntry
	}{
		"a retail store with a credit rate": {
			info:       mtgban.ScraperInfo{Name: "Shop", Shorthand: "ZZSHOP", CreditMultiplier: 0.8, CountryFlag: "EU", DomesticOnly: true},
			restricted: true,
			want: SearchEntry{
				ScraperName: "Shop Name", Shorthand: "ZZSHOP", Price: 12.5, Credit: 12.5 / 0.8, Quantity: 3, URL: "https://shop.example/x",
				Country: Country2flag["EU"], BundleIcon: "zzshop.png", PriceUnit: PriceUnitDollar, Restricted: true, DomesticOnly: true,
			},
		},
		"a store with no stock count that counts copies": {
			info: mtgban.ScraperInfo{Name: "Want", Shorthand: "ZZWANT", NoQuantityInventory: true, QuantityPriority: true, CountryFlag: "JP"},
			want: SearchEntry{
				ScraperName: "Shop Name", Shorthand: "ZZWANT", Price: 12.5, Quantity: 3, URL: "https://shop.example/x",
				Country: Country2flag["JP"], BundleIcon: "zzwant.png", PriceUnit: PriceUnitCount, NoQuantity: true,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := sellerSearchEntry(tc.info, "Shop Name", tc.restricted, mtgban.InventoryEntry{Price: 12.5, Quantity: 3, URL: "https://shop.example/x"})
			w := tc.want
			for field, ok := range map[string]bool{
				"ScraperName": got.ScraperName == w.ScraperName, "Shorthand": got.Shorthand == w.Shorthand,
				"Price": got.Price == w.Price, "Credit": got.Credit == w.Credit, "Quantity": got.Quantity == w.Quantity,
				"URL": got.URL == w.URL, "Country": got.Country == w.Country, "BundleIcon": got.BundleIcon == w.BundleIcon,
				"PriceUnit": got.PriceUnit == w.PriceUnit, "NoQuantity": got.NoQuantity == w.NoQuantity,
				"Restricted": got.Restricted == w.Restricted, "DomesticOnly": got.DomesticOnly == w.DomesticOnly,
			} {
				if !ok {
					t.Errorf("%s differs: got %+v, want %+v", field, got, w)
				}
			}
		})
	}
}

// Main search: sellers, the GradedOnly and SkipGraded modes, the store:
// filter, the post filters, the embed and the store-name lookup.
func TestAuctionSellerLeftOutOfSearch(t *testing.T) {
	cardID := auctionStores(t)
	p := currentPrices()

	configs := map[string]SearchConfig{
		"default":    {},
		"graded":     {GradedOnly: true},
		"not graded": {SkipGraded: true},
	}
	for name, config := range configs {
		found := searchSellers(p, []string{cardID}, config)
		for cond, entries := range found[cardID] {
			for _, entry := range entries {
				if entry.Shorthand == auctionShorthand || entry.Price == 5 {
					t.Errorf("%s search: %s offers %s at %v", name, cond, entry.Shorthand, entry.Price)
				}
			}
		}
		if len(found[cardID]) == 0 {
			t.Errorf("%s search found nothing: the fixture is vacuous", name)
		}
		for _, entry := range EmbedSellerEntries(p, found, cardID, true) {
			notAuction(t, name+" embed", entry.ScraperName)
		}
	}

	// Naming the house as a store finds nothing of its own
	if got := fixupStoreCodeNG(p, strings.ToLower(auctionShorthand)); len(got) != 1 || got[0] != strings.ToLower(auctionShorthand) {
		t.Errorf("store code %q resolves to %v, want it left as typed", auctionShorthand, got)
	}
	if got := fixupStoreCodeNG(p, auctionName); got[0] == auctionShorthand || got[0] == strings.ToLower(auctionShorthand) {
		t.Errorf("the house's name resolves to its shorthand %v", got)
	}
	post := newPostStores(backend(), p, httptest.NewRequest(http.MethodGet, "/search", nil), SearchConfig{})
	if _, found := post.sellers[strings.ToLower(auctionShorthand)]; found {
		t.Error("the post filters read the auction house")
	}
	post = newPostStores(backend(), p, httptest.NewRequest(http.MethodGet, "/search", nil), SearchConfig{GradedOnly: true})
	if _, found := post.sellers[strings.ToLower(auctionShorthand)]; found {
		t.Error("the graded post filters read the auction house")
	}
	if inv, err := p.sellerInventory(auctionShorthand); err == nil || inv != nil {
		t.Error("a lookup by shorthand returns the auction house's inventory")
	}
	if got := price4seller(p, cardID, auctionShorthand); got != 0 {
		t.Errorf("price4seller = %v for the auction house", got)
	}
	if name, price := sellerReference(p, cardID, auctionShorthand); name != "" || price != 0 {
		t.Errorf("sellerReference = %q %v for the auction house", name, price)
	}
	if marketplaceLoaded(p, "ZZFAMILY") {
		t.Error("a family nothing sells is loaded")
	}
}

// With the auction seller loaded, searches over store prices answer what they
// do without it.
func TestAuctionSellerChangesNoSearchResult(t *testing.T) {
	cardID := auctionStores(t)
	with := currentPrices()
	var without []mtgban.Seller
	for _, seller := range with.sellers {
		if !auctionSeller(seller.Info()) {
			without = append(without, seller)
		}
	}
	if len(without) == len(with.sellers) {
		t.Fatal("no auction seller to leave out")
	}
	bare := newPrices(nil, without, with.vendors, with.scrapers)
	for name, config := range map[string]SearchConfig{
		"default": {}, "graded": {GradedOnly: true}, "not:graded": {SkipGraded: true}, "no buylist": {SkipBuylist: true},
	} {
		got := searchSellers(with, []string{cardID}, config)
		want := searchSellers(bare, []string{cardID}, config)
		// The same offers, down to the slab each points at
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: with the auction house %v, without %v", name, got, want)
		}
	}
}

// Poor offers keep the stores' order with the ones the store filter names
// first, so the hidden rest trail the rows shown and the stripes hold.
func TestSortOfferRowsPutsTheNamedStoresPoorOffersFirst(t *testing.T) {
	result := searchResults{
		keys: []string{"card"},
		sellers: map[string]map[mtgban.Condition][]SearchEntry{"card": {mtgban.PO: {
			{Shorthand: "C", Price: 1}, {Shorthand: "D", Price: 9, Selected: true}, {Shorthand: "E", Price: 2},
		}}},
	}
	sortOfferRows(httptest.NewRequest(http.MethodGet, "/search?q=x", nil), result.keys, result)
	var got []string
	for _, e := range result.sellers["card"][mtgban.PO] {
		got = append(got, e.Shorthand)
	}
	if !slices.Equal(got, []string{"D", "C", "E"}) {
		t.Errorf("Poor offers in order %v, want the named D first, then C and E as they came", got)
	}
}

// Each search page lists the stores it shows offers of: singles with slabs on
// Search and Sets, sealed on Sealed, slabs alone on Graded. A store shows
// where one of the sides it trades on does.
func TestPageStores(t *testing.T) {
	withConfigCopy(t)
	info := func(name string, sealed, graded, index bool) mtgban.ScraperInfo {
		return mtgban.ScraperInfo{Name: name, Shorthand: name, SealedMode: sealed, GradedMode: graded, MetadataOnly: index}
	}
	shop, crates, slabs, index := info("SHOP", false, false, false), info("CRATES", true, false, false), info("SLABS", false, true, false), info("INDEX", false, false, true)
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(nil, shop),
		mtgban.NewSellerFromInventory(nil, crates),
		mtgban.NewSellerFromInventory(nil, slabs),
		mtgban.NewSellerFromInventory(nil, index),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(nil, shop),
		mtgban.NewVendorFromBuylist(nil, info("BUYER", false, false, false)),
		mtgban.NewVendorFromBuylist(nil, mtgban.ScraperInfo{Name: "CRATES", Shorthand: "CRATESBUY", SealedMode: true}),
	})
	p := testSite.prices()

	Config().SearchHideNonAffiliates = true
	for _, tt := range []struct {
		name, path      string
		retail, buylist []string
		locked          bool
		want            []string
	}{
		{"search", "/search", nil, nil, false, []string{"BUYER", "INDEX", "SHOP", "SLABS"}},
		{"sets", "/sets", nil, nil, false, []string{"BUYER", "INDEX", "SHOP", "SLABS"}},
		{"one name under two shorthands", "/sealed", nil, nil, false, []string{"CRATES,CRATESBUY"}},
		{"its other side blocked", "/sealed", []string{"CRATES"}, nil, false, []string{"CRATESBUY"}},
		{"graded", "/graded", nil, nil, false, []string{"SLABS"}},
		{"blocked on one side", "/search", []string{"SHOP"}, nil, false, []string{"BUYER", "INDEX", "SHOP", "SLABS"}},
		{"blocked on both", "/search", []string{"SHOP"}, []string{"SHOP"}, false, []string{"BUYER", "INDEX", "SLABS"}},
		{"locked listings", "/search", nil, nil, true, []string{"BUYER", "INDEX", "SHOP"}},
	} {
		var got []string
		for _, store := range pageStores(p, tt.path, tt.retail, tt.buylist, tt.locked) {
			got = append(got, store.Shorthand)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}

	sealed := pageStores(p, "/sealed", nil, nil, false)
	for pick, want := range map[string]string{
		"CRATES,CRATESBUY": "CRATES,CRATESBUY",
		"CRATESBUY":        "CRATES,CRATESBUY",
		"SHOP":             "",
		"":                 "",
	} {
		if got := pickedStore(sealed, pick).Shorthand; got != want {
			t.Errorf("store=%s picks %q, want %q", pick, got, want)
		}
	}
}

// TestWholeNameSearch pins a query that is a card's whole name to the cards
// carrying it as words of their own, and any other to every name holding it.
func TestWholeNameSearch(t *testing.T) {
	t.Parallel()
	ds := gameDatastore(t, "pokemon")
	for _, tt := range []struct {
		query     string
		want, not []string
	}{
		{"Mew", []string{"Mew", "Mew ex", "Mew VMAX", "Mewtwo & Mew GX"}, []string{"Mewtwo", "Mewtwo ex"}},
		{"Pikachu", []string{"Pikachu", "Ditto"}, nil},
		{"Mewt", []string{"Mewtwo", "Mewtwo ex"}, nil},
		{"Mew sm:any", []string{"Mew", "Mewtwo"}, nil},
		// No Mew prints 157/128, so the filter widens the search.
		{"Mew s:30C cn:157/128", []string{"Mewtwo ex"}, []string{"Mew"}},
	} {
		t.Run(tt.query, func(t *testing.T) {
			config := parseSearchQuery(ds, currentPrices(), tt.query, nil, nil, nil)
			uuids, err := searchAndFilter(ds, currentPrices(), config)
			if err != nil {
				t.Fatal(err)
			}
			names := map[string]bool{}
			for _, uuid := range uuids {
				co, err := ds.backend.GetUUID(uuid)
				if err != nil {
					t.Fatal(err)
				}
				names[co.Name] = true
			}
			for _, name := range tt.want {
				if !names[name] {
					t.Errorf("%q does not find %q", tt.query, name)
				}
			}
			for _, name := range tt.not {
				if names[name] {
					t.Errorf("%q finds %q", tt.query, name)
				}
			}
		})
	}
}

// TestWholeNameSearchAllocs pins a search for a short name to the work of
// the cards it finds, not of every name holding its letters.
func TestWholeNameSearchAllocs(t *testing.T) {
	ds := gameDatastore(t, "pokemon")
	names := len(ds.backend.Names(matcher.NameFormNormalized, false))
	allocs := testing.AllocsPerRun(5, func() {
		wholeWordMatches(ds, "N")
	})
	if allocs >= float64(names) {
		t.Errorf("a search for N allocates %.0f times over %d names", allocs, names)
	}
}

func TestWordRuns(t *testing.T) {
	for _, tt := range []struct {
		name, query string
		want        bool
	}{
		{"Mew ex", "Mew", true},
		{"Mewtwo", "Mew", false},
		{"Rocket's Mewtwo ex", "Mewtwo", true},
		{"Galarian Mr. Mime", "Mr. Mime", true},
		{"Hit and Run (Red)", "Hit and Run", true},
		{"Gyarados ☆ (Delta Species)", "Gyarados ☆", true},
		{"Kadabra", "Abra", false},
	} {
		got := slices.Contains(wordRuns(tt.name), matcher.Normalize(tt.query))
		if got != tt.want {
			t.Errorf("wordRuns(%q) holds %q = %v, want %v", tt.name, tt.query, got, tt.want)
		}
	}
}
