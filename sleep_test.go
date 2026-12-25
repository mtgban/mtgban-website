package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
)

func TestSleepersLayoutSkipsPlaytest(t *testing.T) {
	skipWithoutDatastore(t)
	playtest := backend().GetUUIDsInSet("CMB1")[0]
	plain := somePlainCardUUIDs(t, 2)
	registerTestSeller(t, testSite, "TCGLow", append(plain, playtest))

	sleepers, err := sleepersLayout(backend(), currentPrices(), map[string]int{playtest: 100, plain[0]: 50, plain[1]: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, cardIDs := range sleepers {
		if slices.Contains(cardIDs, playtest) {
			t.Errorf("playtest card %s listed among the sleepers", playtest)
		}
	}
}

// TestSleeperTiersFollowPublishes counts a vendor buying above a seller's
// price, then publishes around it: a pair whose stores stay published keeps
// its hits, one whose vendor is replaced is gone from the new snapshot and
// counted again from the new value, and a new backend starts over.
func TestSleeperTiersFollowPublishes(t *testing.T) {
	b := fixtureBackend("FIXS", "Fixture Sleepers", "2024-01-01", [][2]string{
		{"Fixture Sleeper", "1"},
		{"Fixture Sleeper Two", "2"},
	})
	for _, co := range b.UUIDs {
		co.Language = "English"
	}
	seller := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"FIXS-1": {{Conditions: "NM", Price: 5, Quantity: 1}},
		"FIXS-2": {{Conditions: "NM", Price: 5, Quantity: 1}},
	}, mtgban.ScraperInfo{Shorthand: "SEL"})
	buys := func(shorthand string, prices map[string]float64) mtgban.Vendor {
		buylist := mtgban.BuylistRecord{}
		for cardID, price := range prices {
			buylist[cardID] = []mtgban.BuylistEntry{{Conditions: "NM", BuyPrice: price}}
		}
		return mtgban.NewVendorFromBuylist(buylist, mtgban.ScraperInfo{Shorthand: shorthand})
	}
	vendor := buys("VEN", map[string]float64{"FIXS-1": 8})

	withPrices(t, []mtgban.Seller{seller}, []mtgban.Vendor{vendor})
	tiers := getTiers(b, currentPrices(), nil, nil, nil)
	if !maps.Equal(tiers, map[string]int{"FIXS-1": 1}) {
		t.Fatalf("tiers = %v, want FIXS-1 counted once", tiers)
	}
	held := currentPrices().sleepers.pairs[sleeperPair{seller: seller, vendor: vendor}]

	// The reader's filters pick from the same hits.
	if tiers := getTiers(b, currentPrices(), nil, []string{"VEN"}, nil); len(tiers) != 0 {
		t.Errorf("VEN blocked, yet tiers = %v", tiers)
	}
	if tiers := getTiers(b, currentPrices(), nil, nil, []string{"FIXS"}); len(tiers) != 0 {
		t.Errorf("FIXS skipped, yet tiers = %v", tiers)
	}

	other := buys("OTH", map[string]float64{"FIXS-2": 9})
	withPrices(t, []mtgban.Seller{seller}, []mtgban.Vendor{vendor, other})
	tiers = getTiers(b, currentPrices(), nil, nil, nil)
	if !maps.Equal(tiers, map[string]int{"FIXS-1": 1, "FIXS-2": 1}) {
		t.Errorf("after OTH joined, tiers = %v", tiers)
	}
	if currentPrices().sleepers.pairs[sleeperPair{seller: seller, vendor: vendor}] != held {
		t.Error("SEL/VEN was computed again though neither store changed")
	}

	cheaper := buys("VEN", map[string]float64{"FIXS-1": 4})
	withPrices(t, []mtgban.Seller{seller}, []mtgban.Vendor{cheaper, other})
	tiers = getTiers(b, currentPrices(), nil, nil, nil)
	if !maps.Equal(tiers, map[string]int{"FIXS-2": 1}) {
		t.Errorf("after VEN dropped its price, tiers = %v", tiers)
	}
	_, found := currentPrices().sleepers.pairs[sleeperPair{seller: seller, vendor: vendor}]
	if found {
		t.Error("the replaced VEN's pair is still held")
	}

	held = currentPrices().sleepers.pairs[sleeperPair{seller: seller, vendor: other}]
	reloaded := fixtureBackend("FIXS", "Fixture Sleepers", "2024-01-01", [][2]string{
		{"Fixture Sleeper", "1"},
		{"Fixture Sleeper Two", "2"},
	})
	for _, co := range reloaded.UUIDs {
		co.Language = "English"
	}
	getTiers(reloaded, currentPrices(), nil, nil, nil)
	if currentPrices().sleepers.pairs[sleeperPair{seller: seller, vendor: other}] == held {
		t.Error("SEL/OTH kept across a new backend")
	}
}

// BenchmarkSleepersMismatch is the mismatch page end to end, after one view
// has filled whatever it keeps. It needs stores loaded, which TestMain does
// from a B2 key pair in the environment.
func BenchmarkSleepersMismatch(b *testing.B) {
	if len(currentPrices().sellers) == 0 {
		b.Skip("no stores loaded; B2_KEY_ID and B2_APP_KEY load them")
	}
	readyToRender(b)
	saved := LogPages["Sleepers"]
	b.Cleanup(func() { LogPages["Sleepers"] = saved })
	LogPages["Sleepers"] = log.New(io.Discard, "", 0)

	req := httptest.NewRequest(http.MethodGet, "/sleepers?page=mismatch", nil)
	testSite.Sleepers(httptest.NewRecorder(), req)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		rec := httptest.NewRecorder()
		testSite.Sleepers(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("answered %d", rec.Code)
		}
	}
}

// TestSleeperCacheAsksAgainAfterAPanic does not hold a pair that panicked
// as one with no hits: the next request asks again.
func TestSleeperCacheAsksAgainAfterAPanic(t *testing.T) {
	b := fixtureBackend("FIXA", "Fixture Arbit", "2024-01-01", [][2]string{{"Fixture Arbit", "1"}})
	seller := &panickySeller{Seller: mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"FIXA-1": {{Conditions: "NM", Price: 5, Quantity: 1}},
	}, mtgban.ScraperInfo{Shorthand: "SEL"}), panics: true}
	vendor := fixtureBuys("VEN", map[string]float64{"FIXA-1": 8})
	c := &sleeperCache{pairs: map[sleeperPair]*sleeperHits{}}
	pairs := []sleeperPair{{seller: seller, vendor: vendor}}

	func() {
		defer func() { _ = recover() }()
		c.hits(b, pairs)
		t.Fatal("the pair did not panic")
	}()
	if len(c.pairs) != 0 {
		t.Fatalf("%d pairs held after a panic, want none", len(c.pairs))
	}
	seller.panics = false
	c.hits(b, pairs)
	entry, found := c.pairs[pairs[0]]
	if !found || entry.cardIDs == nil {
		t.Errorf("the pair was not computed again after a panic: held %v", found)
	}
}

// TestVelocityTiers puts the fastest sellers in S on the scale the doc gives,
// with a card far ahead of the rest not emptying S, and leaves out one copy and
// a skipped edition.
func TestVelocityTiers(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()
	cards := somePlainCardUUIDs(t, 9)
	registerTestSeller(t, testSite, "TCGLow", cards)
	rates := []struct {
		copies int32
		want   string
	}{
		{4000, "S"},
		{900, "S"},
		{450, "A"},
		{200, "B"},
		{90, "C"},
		{40, "D"},
		{5, "E"},
		{2, "F"},
		{1, ""},
	}
	sales := map[string]*salesvelocity.Sales{}
	for i, rate := range rates {
		sales[cards[i]] = &salesvelocity.Sales{Copies: rate.copies}
	}
	setTestSalesVelocity(t, sales)

	got, err := sleepersLayout(b, currentPrices(), getVelocity(b, salesVelocityStore.Snapshot(), nil))
	if err != nil {
		t.Fatal(err)
	}
	for i, rate := range rates {
		letter := ""
		for candidate, ids := range got {
			if slices.Contains(ids, cards[i]) {
				letter = candidate
			}
		}
		if letter != rate.want {
			t.Errorf("%d copies: tier %q, want %q", rate.copies, letter, rate.want)
		}
	}

	// Mana Pool sells slower: 5.5 copies a day reach S there, and C on the default
	pool := &salesvelocity.Snapshot{Market: salesvelocity.ManaPool, Window: salesvelocity.Window, Cards: map[string]*salesvelocity.Sales{
		cards[0]: {Copies: 900}, cards[1]: {Copies: 165}, cards[2]: {Copies: 2},
	}}
	got, err = sleepersLayout(b, currentPrices(), getVelocity(b, pool, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got["S"], cards[1]) {
		t.Errorf("Mana Pool, 165 copies: got %v, want the S tier", got)
	}

	co, err := b.GetUUID(cards[0])
	if err != nil {
		t.Fatal(err)
	}
	_, ranked := getVelocity(b, salesVelocityStore.Snapshot(), []string{co.SetCode})[cards[0]]
	if ranked {
		t.Errorf("%s: a skipped edition was ranked", co.SetCode)
	}
}

// TestRisingSleepers tiers a card on its own jump whatever else is listed, one
// card being enough, and leaves out a skipped edition.
func TestRisingSleepers(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()
	cards := somePlainCardUUIDs(t, 2)
	registerTestSeller(t, testSite, "TCGLow", cards)
	fast := &salesvelocity.Sales{Copies: 600, Orders: 580, RecentOrders: 350, UsualOrders: 300}
	steady := &salesvelocity.Sales{Copies: 300, Orders: 300, RecentOrders: 70, UsualOrders: 600}
	setTestSalesVelocity(t, map[string]*salesvelocity.Sales{cards[0]: fast, cards[1]: steady})
	snap := salesVelocityStore.Snapshot()

	got, err := risingSleepers(b, currentPrices(), snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !slices.Equal(got["S"], cards[:1]) {
		t.Errorf("got %v, want only %s in S", got, cards[0])
	}

	co, err := b.GetUUID(cards[0])
	if err != nil {
		t.Fatal(err)
	}
	_, err = risingSleepers(b, currentPrices(), snap, []string{co.SetCode})
	if !errors.Is(err, errNoSleeperResults) {
		t.Errorf("with %s skipped: got %v, want errNoSleeperResults", co.SetCode, err)
	}
}

// TestSleepersVelocityNeedsSales links the two sales pages from the index once
// sales are loaded, and not before, when the pages themselves serve the index.
// Sales with nothing rising say so rather than failing.
func TestSleepersVelocityNeedsSales(t *testing.T) {
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Sleepers"] == nil {
		LogPages["Sleepers"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Sleepers") })
	}
	withSigMode(t, true, false)
	get := func(target string) string {
		rec := httptest.NewRecorder()
		testSite.Sleepers(rec, httptest.NewRequest(http.MethodGet, target, nil))
		return rec.Body.String()
	}
	links := []string{`href="?page=velocity"`, `href="?page=rising"`}

	setTestSalesVelocity(t, map[string]*salesvelocity.Sales{"a-card": {Copies: 3}})
	for _, link := range links {
		if !strings.Contains(get("/sleepers"), link) {
			t.Errorf("no %s on the index with sales loaded", link)
		}
	}
	quiet := get("/sleepers?page=rising")
	if strings.Contains(quiet, "Errors have been made") || !strings.Contains(quiet, ErrNoRising) {
		t.Error("the rising page with nothing rising does not say so")
	}
	setSalesVelocityStore(t, &salesvelocity.Store{})
	for _, link := range links {
		if strings.Contains(get("/sleepers"), link) {
			t.Errorf("%s shows with no sales loaded", link)
		}
	}
	for _, name := range []string{"velocity", "rising"} {
		page := get("/sleepers?page=" + name)
		if strings.Contains(page, "Errors have been made") || !strings.Contains(page, "Sleepers - Index</title>") {
			t.Errorf("the %s page with no sales loaded does not serve the index", name)
		}
	}
}

// A tier over MaxSleepers keeps its first ones and says how many it found, in
// both views; one that fits says nothing.
func TestSleepersSayWhatATierLeavesOut(t *testing.T) {
	ids := make([]string, 1200)
	for i := range ids {
		ids[i] = strconv.Itoa(i)
	}
	sleepers := map[string][]string{"S": slices.Clone(ids[:MaxSleepers]), "F": slices.Clone(ids)}
	found := cutSleepers(sleepers)
	if !maps.Equal(found, map[string]int{"F": 1200}) {
		t.Errorf("found %v, want F's 1200 alone", found)
	}
	if !slices.Equal(sleepers["F"], ids[:MaxSleepers]) || len(sleepers["S"]) != MaxSleepers {
		t.Errorf("kept %d in F and %d in S, want the first %d of each", len(sleepers["F"]), len(sleepers["S"]), MaxSleepers)
	}

	for _, mobile := range []bool{false, true} {
		pv := PageVars{Subtitle: "Sales Velocity", UserNav: &NavElem{}}
		pv.Sleepers, pv.SleepersFound = sleepers, found
		pv.SleepersKeys, pv.SleepersColors = SleeperLetters, SleeperColors
		page := strings.ToLower(renderPage(t, "sleep.html", mobile, pv))
		want := fmt.Sprintf("the %d priciest of 1,200 cards", MaxSleepers)
		if strings.Count(page, want) != 1 || strings.Count(page, "priciest of") != 1 {
			t.Errorf("mobile %v: want %q once, on the F tier alone", mobile, want)
		}
	}
}

// TestSleeperTiersCarryFinishedPairs carries a pair that finished into the
// next snapshot's cache, and not one still being computed.
func TestSleeperTiersCarryFinishedPairs(t *testing.T) {
	seller := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "SEL"})
	finished := fixtureBuys("FIN", nil)
	running := fixtureBuys("RUN", nil)
	withPrices(t, []mtgban.Seller{seller}, []mtgban.Vendor{finished, running})
	prev := currentPrices()
	finishedPair := sleeperPair{seller: seller, vendor: finished}
	runningPair := sleeperPair{seller: seller, vendor: running}
	held := &sleeperHits{cardIDs: []string{}, done: true}
	prev.sleepers.pairs = map[sleeperPair]*sleeperHits{finishedPair: held, runningPair: {}}

	c := sleeperTiersFor(prev, prev)
	if c.pairs[finishedPair] != held {
		t.Error("the finished pair was not carried")
	}
	_, carried := c.pairs[runningPair]
	if carried {
		t.Error("the pair still being computed was carried")
	}
}

// TestSleeperCacheWaiterAsksAfterAPanic gives a request that waited on a
// pair that panicked under another the pair's hits, not none.
func TestSleeperCacheWaiterAsksAfterAPanic(t *testing.T) {
	b := fixtureBackend("FIXA", "Fixture Arbit", "2024-01-01", [][2]string{{"Fixture Arbit", "1"}})
	for _, co := range b.UUIDs {
		co.Language = "English"
	}
	seller := newStallingSeller(mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"FIXA-1": {{Conditions: "NM", Price: 5, Quantity: 1}},
	}, mtgban.ScraperInfo{Shorthand: "SEL"}))
	vendor := fixtureBuys("VEN", map[string]float64{"FIXA-1": 8})
	c := &sleeperCache{pairs: map[sleeperPair]*sleeperHits{}}
	pairs := []sleeperPair{{seller: seller, vendor: vendor}}

	go func() {
		defer func() { _ = recover() }()
		c.hits(b, pairs)
	}()
	<-seller.entered
	waiter := make(chan [][]string, 1)
	go func() { waiter <- c.hits(b, pairs) }()
	waitForStack(t, "sleeperCache).hits", "Once).doSlow", "lockSlow")
	close(seller.release)

	select {
	case hits := <-waiter:
		if !slices.Equal(hits[0], []string{"FIXA-1"}) {
			t.Errorf("the waiter's hits = %v, want FIXA-1", hits[0])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiter never answered")
	}
}

// The Ocean Gap presets name their stores as the store data does, in both
// views, and by shorthand when a store isn't loaded.
func TestSleepGapPresetsUseStoreNames(t *testing.T) {
	names := map[string]string{
		"TCGLow": "TCG Low", "MKMLow": "MKM Low", "MKMTrend": "MKM Trend",
		"CK": "Card Kingdom", "SCG": "Star City Games", "MP": "Mana Pool",
	}
	presets := [][2]string{{"TCGLow", "MKMLow"}, {"TCGLow", "MKMTrend"}, {"MKMTrend", "CK"}, {"MKMTrend", "SCG"}, {"MKMTrend", "MP"}}
	views := map[bool]struct{ block, pair string }{
		false: {"sleep-index", `<span class="ref-name">%s</span> <span class="vs">vs</span> <span class="target-name">%s</span>`},
		true:  {"m-sleep-index", `<span>%s</span><span class="m-sleep-vs">vs</span><span>%s</span>`},
	}
	for mobile, view := range views {
		baseName, files := renderTemplateFiles("sleep.html", mobile)
		tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
		if err != nil {
			t.Fatalf("mobile %v: %v", mobile, err)
		}
		for _, storeNames := range []map[string]string{names, nil} {
			var b bytes.Buffer
			if err := tmpl.ExecuteTemplate(&b, view.block, PageVars{StoreNames: storeNames}); err != nil {
				t.Fatalf("mobile %v: %v", mobile, err)
			}
			out := strings.Join(strings.Fields(b.String()), " ")
			for _, preset := range presets {
				ref, target := preset[0], preset[1]
				if storeNames != nil {
					ref, target = names[ref], names[target]
				}
				if want := fmt.Sprintf(view.pair, ref, target); !strings.Contains(out, want) {
					t.Errorf("mobile %v, names %v: no preset %q vs %q", mobile, storeNames != nil, ref, target)
				}
			}
		}
	}
}

// A seller of slabs is in none of Sleepers: not its pairs, its gap, its
// pickers nor its settings grid.
func TestSleepersLeaveGradedSellersOut(t *testing.T) {
	skipWithoutDatastore(t)
	// DevMode so render reads templates from disk, and opens the gap pickers
	withSigMode(t, true, false)
	cardID := somePlainCardUUIDs(t, 1)[0]
	seller := func(name, shorthand string, graded bool) mtgban.Seller {
		return mtgban.NewSellerFromInventory(mtgban.InventoryRecord{cardID: {{Conditions: "NM", Price: 5, Quantity: 1}}},
			mtgban.ScraperInfo{Name: name, Shorthand: shorthand, GradedMode: graded})
	}
	withPrices(t, []mtgban.Seller{
		seller("Raw Shop", "RAW", false),
		seller("Slab Shop", "SLAB", true),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{cardID: {{Conditions: "NM", BuyPrice: 100}}},
			mtgban.ScraperInfo{Name: "Raw Buyer", Shorthand: "BUY"}),
	})
	p := currentPrices()

	pairs := sleeperPairs(p, nil, nil)
	if len(pairs) != 1 || pairs[0].seller.Info().Shorthand != "RAW" {
		t.Errorf("got %d pairs, want the raw seller's alone", len(pairs))
	}
	if got := getGap(backend(), p, nil, "RAW", "SLAB", nil); got != nil {
		t.Errorf("the gap against the slab seller = %v, want none", got)
	}
	keys, _ := sleepModalKeys(p, nil, nil)
	if len(keys) != 1 || keys[0] != "RAW" {
		t.Errorf("settings grid = %v, want RAW alone", keys)
	}

	rec := httptest.NewRecorder()
	testSite.Sleepers(rec, httptest.NewRequest(http.MethodGet, "/sleepers", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "Raw Shop") || strings.Contains(body, "Slab Shop") {
		t.Error("the pickers do not list the raw seller alone")
	}
}

// TestSleepersLanguagesAreEnglishMarket checks the list says what it means:
// English itself, and nothing that carries a flag elsewhere on the site.
func TestSleepersLanguagesAreEnglishMarket(t *testing.T) {
	if !slices.Contains(sleepersLanguages, "English") {
		t.Error("English is not on the list, so the tiers would come back empty")
	}
	for _, lang := range sleepersLanguages {
		if allLanguageFlags[lang] != "" {
			t.Errorf("%s carries a flag, so it is a foreign printing", lang)
		}
	}
}

// TestSleepersLanguagesFollowDatastore is the cost of listing languages by
// hand: it logs a language the datastore has that the list lacks, which the
// tiers leave out, and one the list names that no printing has. Neither
// fails: both follow the data, and a language can be listed before the
// datastore names it.
func TestSleepersLanguagesFollowDatastore(t *testing.T) {
	t.Parallel()
	skipWithoutDatastore(t)
	b := backend()

	seen := map[string]int{}
	for _, uuid := range b.GetUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil || co.Sealed || co.Language == "" || slices.Contains(playtestEditions, co.SetCode) {
			continue
		}
		seen[co.Language]++
	}
	for lang, printings := range seen {
		// A flagged language is meant to be dropped, not listed
		if allLanguageFlags[lang] == "" && !slices.Contains(sleepersLanguages, lang) {
			t.Logf("%s (%d printings) is left out of the tiers: list it in sleepersLanguages or leave it out", lang, printings)
		}
	}
	for _, lang := range sleepersLanguages {
		if seen[lang] == 0 {
			t.Logf("sleepersLanguages lists %s, which no printing has", lang)
		}
	}
}

// TestSleepersDropForeignPrintings checks that the two modes that go through
// ArbitOpts both leave foreign printings out.
func TestSleepersDropForeignPrintings(t *testing.T) {
	skipWithoutDatastore(t)
	// Without scrapers there is nothing to compare and both come back empty,
	// which is not the same as passing.
	results := map[string]map[string]int{
		"mismatch": getTiers(backend(), currentPrices(), nil, nil, nil),
		"gap":      getGap(backend(), currentPrices(), nil, "TCGLow", "CK", nil),
	}
	if len(results["mismatch"]) == 0 && len(results["gap"]) == 0 {
		t.Skip("no scrapers loaded, nothing to filter")
	}
	for name, tiers := range results {
		for cardID := range tiers {
			co, err := backend().GetUUID(cardID)
			if err != nil {
				continue
			}
			if !slices.Contains(sleepersLanguages, co.Language) {
				t.Errorf("%s returned %s in %s", name, co.Name, co.Language)
			}
		}
	}
}

// The hotlist ranks the cards CK buys for more than the hotlist's older price,
// by gain over price and log of the spread; a card with no older price, one
// in an edition left out (by the caller or by default), and an id the
// datastore does not know have no tier.
func TestGetHotlist(t *testing.T) {
	prev := infosPtr.Load()
	t.Cleanup(func() { infosPtr.Store(prev) })
	b := sealedBackend(map[string]string{"HOTA": "expansion", "SKIP": "expansion", "30A": "expansion"}, []sealedCard{
		{set: "HOTA", number: "1", name: "Tripled"},
		{set: "HOTA", number: "2", name: "Up A Fifth"},
		{set: "HOTA", number: "3", name: "No Older Price"},
		{set: "SKIP", number: "1", name: "Skipped By The Caller"},
		{set: "30A", number: "1", name: "Skipped By Default"},
	})
	infos := map[string]mtgban.InventoryRecord{"hotlist": {
		"HOTA-1": {{Price: 2}}, "HOTA-2": {{Price: 10}}, "HOTA-3": {{Price: 0}},
		"SKIP-1": {{Price: 2}}, "30A-1": {{Price: 2}}, "UNKNOWN-1": {{Price: 2}},
	}}
	infosPtr.Store(&infos)
	ck := mtgban.NewVendorFromBuylist(buylistAt(map[string]float64{
		"HOTA-1": 5, "HOTA-2": 12, "HOTA-3": 9, "SKIP-1": 5, "30A-1": 5, "UNKNOWN-1": 5,
	}), mtgban.ScraperInfo{Shorthand: "CK"})
	p := newPrices(nil, nil, []mtgban.Vendor{ck}, scraperIndex{})

	// 100 * gain / (price + 10) * ln(1 + spread%): 100*3/15*ln(151), 100*2/22*ln(21)
	want := map[string]int{"HOTA-1": 100, "HOTA-2": 27}
	if got := getHotlist(b, p, []string{"SKIP"}); !maps.Equal(got, want) {
		t.Errorf("hotlist tiers %v, want %v", got, want)
	}
}

// A reprint is ranked at its cheapest printing outside the editions left
// out, by the log of the time since the latest printing times that price
// squared; a card whose printings are all left out, or priced at nothing,
// or missing from the map, has no tier.
func TestGetReprints(t *testing.T) {
	prev := reprintsPtr.Load()
	t.Cleanup(func() { reprintsPtr.Store(prev) })
	twoYears := time.Now().Add(-2 * 365 * 24 * time.Hour)
	reprintsPtr.Store(&reprintsSnapshot{
		Keys: []string{"Reprinted", "Only Skipped", "Unpriced", "Not In The Map"},
		Map: map[string][]ReprintEntry{
			"Reprinted":    {{UUID: "NEW-1", SetCode: "NEW", Date: twoYears, Price: 12}, {UUID: "OLD-1", SetCode: "OLD", Price: 3}},
			"Only Skipped": {{UUID: "SKIP-1", SetCode: "SKIP", Date: twoYears, Price: 5}},
			"Unpriced":     {{UUID: "FREE-1", SetCode: "FREE", Date: twoYears}},
		},
	})
	for _, tc := range []struct {
		skip []string
		want map[string]int
	}{
		// ln(63,072,000 s * 3²) and ln(63,072,000 s * 12²)
		{[]string{"SKIP"}, map[string]int{"OLD-1": 20}},
		{[]string{"SKIP", "OLD"}, map[string]int{"NEW-1": 22}},
	} {
		if got := getReprints(tc.skip); !maps.Equal(got, tc.want) {
			t.Errorf("skipping %v: tiers %v, want %v", tc.skip, got, tc.want)
		}
	}
}

// The gap compares two raw single sellers: a card priced lower at the target
// than at the reference ranks by the spread. With TCGLow as the reference, a
// card whose TCGLow tops its TCG Market price, or that has no market price,
// is left out, as is a serialized card and one under the minimum price. A
// store missing, blocked or not a raw single seller leaves nothing to
// compare.
func TestGetGap(t *testing.T) {
	b := sealedBackend(map[string]string{"GAPA": "expansion"}, []sealedCard{
		{set: "GAPA", number: "1", name: "Half Price", rarity: "rare"},
		{set: "GAPA", number: "2", name: "A Third", rarity: "rare"},
		{set: "GAPA", number: "3", name: "Above Market", rarity: "rare"},
		{set: "GAPA", number: "4", name: "No Market", rarity: "rare"},
		{set: "GAPA", number: "5", name: "Serialized", rarity: "rare", promoTypes: []string{"serialized"}},
		{set: "GAPA", number: "6", name: "Too Cheap", rarity: "rare"},
	})
	for _, co := range b.UUIDs {
		co.Language = "English"
	}
	low := mtgban.NewSellerFromInventory(inventoryAt(map[string]float64{
		"GAPA-1": 20, "GAPA-2": 30, "GAPA-3": 20, "GAPA-4": 20, "GAPA-5": 20, "GAPA-6": 4,
	}), mtgban.ScraperInfo{Shorthand: "TCGLow"})
	ck := mtgban.NewSellerFromInventory(inventoryAt(map[string]float64{
		"GAPA-1": 10, "GAPA-2": 10, "GAPA-3": 10, "GAPA-4": 10, "GAPA-5": 10, "GAPA-6": 1,
	}), mtgban.ScraperInfo{Shorthand: "CK"})
	market := mtgban.NewSellerFromInventory(inventoryAt(map[string]float64{
		"GAPA-1": 25, "GAPA-2": 40, "GAPA-3": 15, "GAPA-5": 25, "GAPA-6": 5,
	}), mtgban.ScraperInfo{Shorthand: "TCGMarket"})
	sealed := mtgban.NewSellerFromInventory(inventoryAt(map[string]float64{"GAPA-1": 1}), mtgban.ScraperInfo{Shorthand: "CKSealed", SealedMode: true})
	p := newPrices(nil, []mtgban.Seller{low, ck, market, sealed}, nil, scraperIndex{})

	// The spread in percent, times 100: 100*(20-10)/10 and 100*(30-10)/10
	tiers := getGap(b, p, nil, "TCGLow", "CK", nil)
	if want := map[string]int{"GAPA-1": 10000, "GAPA-2": 20000}; !maps.Equal(tiers, want) {
		t.Errorf("ranked %v, want the two cards under market, %v", tiers, want)
	}
	for _, tc := range []struct {
		name, target string
		blocked      []string
	}{
		{"a missing target", "NOPE", nil},
		{"a blocked target", "CK", []string{"CK"}},
		{"a sealed target", "CKSealed", nil},
	} {
		if got := getGap(b, p, tc.blocked, "TCGLow", tc.target, nil); got != nil {
			t.Errorf("%s: %v, want nothing", tc.name, got)
		}
	}
}

// An empty page is the reader's doing only where a choice of theirs reaches
// it: a gap pair, the edition list anywhere, the store lists on Market
// Mismatch alone, so a saved store list mutes no other page's alert.
func TestSleepersShaped(t *testing.T) {
	for _, tc := range []struct {
		page, sellers, vendors, editions string
		want                             bool
	}{
		{page: "gap", want: true},
		{page: "mismatch", sellers: "CK", want: true},
		{page: "mismatch", vendors: "CK", want: true},
		{page: "mismatch"},
		{page: "hotlist", editions: "LEA", want: true},
		{page: "hotlist", sellers: "CK", vendors: "CK"},
		{page: "reprint", sellers: "CK"},
		{page: "velocity", vendors: "CK"},
		{page: "velocity"},
		{page: "rising", want: true},
	} {
		got := sleepersShaped(tc.page, tc.sellers, tc.vendors, tc.editions)
		if got != tc.want {
			t.Errorf("%s with sellers %q, vendors %q, editions %q: %v, want %v", tc.page, tc.sellers, tc.vendors, tc.editions, got, tc.want)
		}
	}
}

// The rising page names a ban under the card it hit, in both views, and none
// from before the days its sales cover.
func TestRisingNamesCardEvents(t *testing.T) {
	skipWithoutDatastore(t)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Sleepers"] == nil {
		LogPages["Sleepers"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Sleepers") })
	}
	withSigMode(t, true, false)
	cards := somePlainCardUUIDs(t, 2)
	registerTestSeller(t, testSite, "TCGLow", cards)
	fast := &salesvelocity.Sales{Copies: 600, Orders: 580, RecentOrders: 350, UsualOrders: 300}
	setTestSalesVelocity(t, map[string]*salesvelocity.Sales{cards[0]: fast, cards[1]: fast})

	co, err := backend().GetUUID(cards[0])
	if err != nil {
		t.Fatal(err)
	}
	banned := time.Now().AddDate(0, 0, -5)
	index := map[string][]ChartCheckpoint{matcher.Normalize(co.Name): {
		{Type: "ban", Date: banned.Format(time.DateOnly), Detail: "Banned in Fixture"},
		{Type: "ban", Date: banned.AddDate(0, 0, -60).Format(time.DateOnly), Detail: "Banned long ago"},
	}}
	saved := banlistIndex.Load()
	banlistIndex.Store(&index)
	t.Cleanup(func() { banlistIndex.Store(saved) })

	for class, mobile := range map[string]string{"sleep-card-event": "false", "m-sleep-card-event": "true"} {
		r := httptest.NewRequest(http.MethodGet, "/sleepers?page=rising", nil)
		r.AddCookie(&http.Cookie{Name: "MobileView", Value: mobile})
		w := httptest.NewRecorder()
		testSite.Sleepers(w, r)
		page := w.Body.String()
		want := class + `">Banned in Fixture, ` + banned.Format("Jan 2") + "<"
		if strings.Count(page, want) != 1 {
			t.Errorf("mobile %s: %d of %q, want 1", mobile, strings.Count(page, want), want)
		}
		if strings.Contains(page, "Banned long ago") {
			t.Errorf("mobile %s: names a ban from before the window", mobile)
		}
	}
}

// Rising Sales says "this week" of the days its trend is read from, in both
// views.
func TestRisingSubtitleNamesTheWeek(t *testing.T) {
	if salesvelocity.TrendDays != 7 {
		t.Errorf("the trend is of %d days, which the subtitle calls a week", salesvelocity.TrendDays)
	}
	want := "sold this week than usual, compared with the rest of the market"
	for _, mobile := range []bool{false, true} {
		pv := PageVars{Subtitle: "Rising Sales", UserNav: &NavElem{}}
		pv.SleepersNotes = map[string]string{"card": "2x"}
		if !strings.Contains(renderPage(t, "sleep.html", mobile, pv), want) {
			t.Errorf("mobile %v: the subtitle does not say %q", mobile, want)
		}
	}
}
