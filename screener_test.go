package main

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/timeseries"
)

func sampleMovers() []screenerRow {
	return []screenerRow{
		{MoverRow: timeseries.MoverRow{MtgjsonUUID: "a", Current: 100, Prior: 50}}, // +100%
		{MoverRow: timeseries.MoverRow{MtgjsonUUID: "b", Current: 60, Prior: 50}},  // +20%
		{MoverRow: timeseries.MoverRow{MtgjsonUUID: "c", Current: 40, Prior: 80}},  // -50%
		{MoverRow: timeseries.MoverRow{MtgjsonUUID: "d", Current: 3, Prior: 1}},    // +200% but below $5 floor
	}
}

func uuidSet(rows []ScreenerResult) map[string]bool {
	m := map[string]bool{}
	for _, r := range rows {
		m[r.UUID] = true
	}
	return m
}

func TestFilterScreenerRowsUp(t *testing.T) {
	got := filterScreenerRows(sampleMovers(), screenerFilter{Move: "up", MinPrice: 5, MinPct: 20})
	set := uuidSet(got)
	if !set["a"] || !set["b"] {
		t.Errorf("expected a and b, got %v", set)
	}
	if set["c"] {
		t.Error("c is a drop, should be excluded for up")
	}
	if set["d"] {
		t.Error("d is below the $5 floor, should be excluded")
	}
}

func TestFilterScreenerRowsDown(t *testing.T) {
	got := filterScreenerRows(sampleMovers(), screenerFilter{Move: "down", MinPrice: 5, MinPct: 20})
	set := uuidSet(got)
	if !set["c"] {
		t.Errorf("expected c (a -50%% drop), got %v", set)
	}
	if set["a"] || set["b"] {
		t.Errorf("gainers should be excluded for down, got %v", set)
	}
}

func TestFilterScreenerRowsEitherAndMaxPct(t *testing.T) {
	got := filterScreenerRows(sampleMovers(), screenerFilter{Move: "either", MinPrice: 5, MinPct: 20, MaxPct: 80})
	set := uuidSet(got)
	// a is +100% which exceeds the 80%% sanity cap.
	if set["a"] {
		t.Errorf("a (+100%%) should be capped out by MaxPct=80, got %v", set)
	}
	if !set["b"] || !set["c"] {
		t.Errorf("expected b (+20%%) and c (-50%%), got %v", set)
	}
}

func TestFilterScreenerRowsComputesChange(t *testing.T) {
	got := filterScreenerRows([]screenerRow{{MoverRow: timeseries.MoverRow{MtgjsonUUID: "a", Current: 60, Prior: 50}}}, screenerFilter{Move: "up", MinPct: 0})
	if len(got) != 1 {
		t.Fatalf("expected 1 row, got %d", len(got))
	}
	if got[0].AbsChange != 10 {
		t.Errorf("AbsChange = %v, want 10", got[0].AbsChange)
	}
	if got[0].PctChange < 0.1999 || got[0].PctChange > 0.2001 {
		t.Errorf("PctChange = %v, want ~0.20", got[0].PctChange)
	}
}

func TestFilterScreenerRowsDedup(t *testing.T) {
	// Same (uuid, foil, etched) twice, which the movers scope never returns: keep one.
	rows := []screenerRow{
		{MoverRow: timeseries.MoverRow{MtgjsonUUID: "a", Current: 100, Prior: 50}},
		{MoverRow: timeseries.MoverRow{MtgjsonUUID: "a", Current: 100, Prior: 50}},
	}
	got := filterScreenerRows(rows, screenerFilter{Move: "up", MinPct: 0})
	if len(got) != 1 {
		t.Errorf("expected dedup to 1 row, got %d", len(got))
	}
}

func TestFilterScreenerRowsKind(t *testing.T) {
	rows := []screenerRow{
		{MoverRow: timeseries.MoverRow{MtgjsonUUID: "single", Current: 100, Prior: 50}, Sealed: false},
		{MoverRow: timeseries.MoverRow{MtgjsonUUID: "box", Current: 100, Prior: 50}, Sealed: true},
	}
	singles := uuidSet(filterScreenerRows(rows, screenerFilter{Kind: "singles", Move: "up", MinPct: 0}))
	if !singles["single"] || singles["box"] {
		t.Errorf("singles should keep only the single, got %v", singles)
	}
	sealed := uuidSet(filterScreenerRows(rows, screenerFilter{Kind: "sealed", Move: "up", MinPct: 0}))
	if !sealed["box"] || sealed["single"] {
		t.Errorf("sealed should keep only the box, got %v", sealed)
	}
	both := uuidSet(filterScreenerRows(rows, screenerFilter{Kind: "both", Move: "up", MinPct: 0}))
	if !both["single"] || !both["box"] {
		t.Errorf("both should keep all, got %v", both)
	}
}

func TestScreenerEditionsAndFilter(t *testing.T) {
	results := []ScreenerResult{
		{UUID: "a", SetCode: "STX", Edition: "Strixhaven"},
		{UUID: "b", SetCode: "STX", Edition: "Strixhaven"},
		{UUID: "c", SetCode: "NEO", Edition: "Kamigawa"},
		{UUID: "d", SetCode: "", Edition: ""},
	}
	facets := screenerEditions(results)
	if len(facets) != 2 {
		t.Fatalf("expected 2 editions (blank skipped), got %d", len(facets))
	}
	if facets[0].Code != "STX" || facets[0].Count != 2 {
		t.Errorf("expected STX count 2 first, got %+v", facets[0])
	}
	if facets[1].Code != "NEO" || facets[1].Count != 1 {
		t.Errorf("expected NEO count 1 second, got %+v", facets[1])
	}

	if got := filterByEditions(results, nil); len(got) != 4 {
		t.Errorf("nil selection should keep all, got %d", len(got))
	}
	got := filterByEditions(results, map[string]bool{"NEO": true})
	if len(got) != 1 || got[0].SetCode != "NEO" {
		t.Errorf("expected only NEO row, got %v", got)
	}
}

func TestFilterScreenerRowsPriorFloor(t *testing.T) {
	// sampleMovers priors: a=50, b=50, c=80, d=1.
	got := uuidSet(filterScreenerRows(sampleMovers(), screenerFilter{Move: "either", MinPct: 0, MinPriorPrice: 70}))
	if !got["c"] {
		t.Errorf("c (was 80) should pass a was>=70 floor, got %v", got)
	}
	if got["a"] || got["b"] || got["d"] {
		t.Errorf("only c was >= 70, got %v", got)
	}

	// Floors combine with AND: no row has both now>=50 and was>=70.
	both := uuidSet(filterScreenerRows(sampleMovers(), screenerFilter{Move: "either", MinPct: 0, MinPrice: 50, MinPriorPrice: 70}))
	if len(both) != 0 {
		// a,b have prior 50 (<70); c has current 40 (<50). No row satisfies both.
		t.Errorf("no row satisfies now>=50 AND was>=70, got %v", both)
	}
}

func TestValidPageSize(t *testing.T) {
	for _, n := range []int{25, 50, 100} {
		if validPageSize(n) != n {
			t.Errorf("validPageSize(%d) should be %d", n, n)
		}
	}
	if validPageSize(0) != 25 || validPageSize(37) != 25 || validPageSize(1000) != 25 {
		t.Error("invalid sizes should fall back to 25")
	}
}

func TestSortScreenerRows(t *testing.T) {
	rows := []ScreenerResult{
		{UUID: "a", PctChange: 1.0},
		{UUID: "b", PctChange: 0.2},
		{UUID: "c", PctChange: 0.5},
	}
	sortScreenerRows(rows, "pct", "desc")
	if rows[0].UUID != "a" || rows[2].UUID != "b" {
		t.Errorf("desc sort wrong: %v %v %v", rows[0].UUID, rows[1].UUID, rows[2].UUID)
	}
	sortScreenerRows(rows, "pct", "asc")
	if rows[0].UUID != "b" || rows[2].UUID != "a" {
		t.Errorf("asc sort wrong: %v %v %v", rows[0].UUID, rows[1].UUID, rows[2].UUID)
	}
}

// By velocity, rows with no rate stay last in either direction.
func TestSortScreenerRowsByVelocity(t *testing.T) {
	for dir, want := range map[string][]string{"desc": {"fast", "slow", "none"}, "asc": {"slow", "fast", "none"}} {
		rows := []ScreenerResult{{UUID: "none"}, {UUID: "slow", PerDay: 0.2, Sold: true}, {UUID: "fast", PerDay: 9, Sold: true}}
		sortScreenerRows(rows, "velocity", dir)
		got := []string{rows[0].UUID, rows[1].UUID, rows[2].UUID}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", dir, got, want)
		}
	}
}

func TestScreenerResultFieldValue(t *testing.T) {
	r := ScreenerResult{Current: 12.5, Prior: 10, PctChange: 0.25, AbsChange: 2.5}
	if r.FieldValue("current") != "12.5" {
		t.Errorf("current = %q", r.FieldValue("current"))
	}
	if r.FieldValue("pct") != "0.25" {
		t.Errorf("pct = %q", r.FieldValue("pct"))
	}
	if r.FieldValue("bogus") != "" {
		t.Errorf("unknown field should be empty, got %q", r.FieldValue("bogus"))
	}
}

func TestValidMetricAndWindow(t *testing.T) {
	withDatasets(t, []DatasetConfig{
		{Provider: timeseries.ProviderTCGLow, PublicName: "TCGplayer Low"},
		{Provider: timeseries.ProviderTCGMarket, PublicName: "TCGplayer Market"},
	})

	if !validMetric(3) {
		t.Error("metric 3 (TCG Low) should be valid")
	}
	if validMetric(2) {
		t.Error("metric 2 (the old index value) should be invalid")
	}
	if validMetric(99) {
		t.Error("metric 99 should be invalid")
	}
	if !validWindow(30) {
		t.Error("window 30 should be valid")
	}
	if !validWindow(60) {
		t.Error("window 60 should be valid")
	}
	if validWindow(31) {
		t.Error("window 31 is not a preset, should be invalid")
	}
}

func TestScreenerProviderIgnoresTheOldMetricParameter(t *testing.T) {
	withDatasets(t, []DatasetConfig{
		{Provider: timeseries.ProviderCKBuylist, PublicName: "Card Kingdom Buylist"},
		{Provider: timeseries.ProviderTCGLow, PublicName: "TCGplayer Low"},
		{Provider: timeseries.ProviderTCGMarket, PublicName: "TCGplayer Market"},
	})

	for _, tc := range []struct {
		query string
		want  int
	}{
		{"metric=2", int(timeseries.ProviderTCGLow)},
		{"metric=4", int(timeseries.ProviderTCGLow)},
		{"provider=4", 4},
		{"provider=99", int(timeseries.ProviderTCGLow)},
		{"", int(timeseries.ProviderTCGLow)},
	} {
		r := httptest.NewRequest("GET", "/screener?"+tc.query, nil)
		if got := screenerProvider(r); got != tc.want {
			t.Errorf("%q: provider = %d, want %d", tc.query, got, tc.want)
		}
	}
}

func TestScreenerMetricListCarriesProviders(t *testing.T) {
	withDatasets(t, []DatasetConfig{
		{Provider: timeseries.ProviderTCGLow, PublicName: "TCGplayer Low"},
		{PublicName: "No provider"},
		{Provider: timeseries.ProviderTCGMarket, PublicName: "TCGplayer Market"},
	})

	var got []int16
	for _, m := range screenerMetricList() {
		got = append(got, m.Provider)
	}
	if !slices.Equal(got, []int16{3, 4}) {
		t.Errorf("providers = %v, want [3 4]", got)
	}
}

func TestScreenerMetricListKeepsTheFirstOfASharedProvider(t *testing.T) {
	withDatasets(t, []DatasetConfig{
		{Provider: timeseries.ProviderTCGLow, PublicName: "First"},
		{Provider: timeseries.ProviderTCGLow, PublicName: "Second"},
		{Provider: timeseries.ProviderTCGMarket, PublicName: "Other"},
	})
	got := screenerMetricList()
	if len(got) != 2 || got[0].Name != "First" || got[1].Name != "Other" {
		t.Errorf("metrics = %+v, want First then Other", got)
	}
}

// TestScreenerSelectMarksTheChosenProvider renders the page's own metric
// select and expects exactly one selected option, the chosen provider's.
func TestScreenerSelectMarksTheChosenProvider(t *testing.T) {
	withDatasets(t, []DatasetConfig{
		{Provider: timeseries.ProviderTCGLow, PublicName: "TCGplayer Low"},
		{Provider: timeseries.ProviderTCGMarket, PublicName: "TCGplayer Market"},
		{Provider: timeseries.ProviderTCGMid, PublicName: "TCGplayer Mid"},
	})

	page, err := os.ReadFile("templates/screener.html")
	if err != nil {
		t.Fatal(err)
	}
	src := string(page)
	start := strings.Index(src, `<select name="provider"`)
	if start < 0 {
		t.Fatal(`templates/screener.html has no <select name="provider">`)
	}
	end := strings.Index(src[start:], "</select>")
	if end < 0 {
		t.Fatal("the provider select is not closed")
	}
	snippet := "{{with .Screener}}" + src[start:start+end+len("</select>")] + "{{end}}"
	tmpl, err := template.New("select").Funcs(funcMap).Parse(snippet)
	if err != nil {
		t.Fatal(err)
	}

	chosen := int(timeseries.ProviderTCGMarket)
	var b strings.Builder
	vars := PageVars{Screener: &ScreenerVars{Metrics: screenerMetricList(), SelMetric: chosen}}
	if err := tmpl.Execute(&b, vars); err != nil {
		t.Fatal(err)
	}

	var options, selected []string
	for _, opt := range strings.Split(b.String(), "<option")[1:] {
		opt = opt[:strings.Index(opt, ">")]
		options = append(options, opt)
		if strings.Contains(opt, "selected") {
			selected = append(selected, opt)
		}
	}
	if len(options) != 3 {
		t.Fatalf("rendered %d options, want 3:\n%s", len(options), b.String())
	}
	if len(selected) != 1 || !strings.Contains(selected[0], fmt.Sprintf(`value="%d"`, chosen)) {
		t.Errorf("selected options = %q, want only value=%q", selected, fmt.Sprint(chosen))
	}
}

func TestCachedMoversFiltersUnresolvable(t *testing.T) {
	prevFetch := screenerFetch
	prevClassify := screenerClassify
	t.Cleanup(func() {
		screenerFetch = prevFetch
		screenerClassify = prevClassify
		screenerCacheMu.Lock()
		screenerCache = map[string]screenerCacheEntry{}
		screenerCacheMu.Unlock()
	})
	screenerCacheMu.Lock()
	screenerCache = map[string]screenerCacheEntry{}
	screenerCacheMu.Unlock()

	screenerFetch = func(ctx context.Context, metric, window int, minPrice, minPriorPrice float64) ([]timeseries.MoverRow, error) {
		return []timeseries.MoverRow{
			{MtgjsonUUID: "good1"}, {MtgjsonUUID: "bad"}, {MtgjsonUUID: "box"},
		}, nil
	}
	screenerClassify = func(b *matcher.Backend, uuid string) (screenerMeta, bool) {
		switch uuid {
		case "bad":
			return screenerMeta{}, false
		case "box":
			return screenerMeta{Sealed: true, SetCode: "BOX", Edition: "Box Set"}, true
		default:
			return screenerMeta{SetCode: "STX", Edition: "Strixhaven"}, true
		}
	}

	rows, err := cachedMovers(context.Background(), backend(), 2, 30, 5, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 resolvable rows, got %d", len(rows))
	}
	for _, r := range rows {
		if r.MtgjsonUUID == "bad" {
			t.Errorf("unresolvable UUID not filtered: %s", r.MtgjsonUUID)
		}
		if r.MtgjsonUUID == "box" && !r.Sealed {
			t.Error("box should be flagged sealed")
		}
	}
}

func TestCachedMoversCachesAndEvicts(t *testing.T) {
	calls := map[string]int{}
	prevFetch := screenerFetch
	prevClassify := screenerClassify
	t.Cleanup(func() {
		screenerFetch = prevFetch
		screenerClassify = prevClassify
		screenerCacheMu.Lock()
		screenerCache = map[string]screenerCacheEntry{}
		screenerCacheMu.Unlock()
	})
	screenerCacheMu.Lock()
	screenerCache = map[string]screenerCacheEntry{}
	screenerCacheMu.Unlock()

	screenerClassify = func(b *matcher.Backend, uuid string) (screenerMeta, bool) { return screenerMeta{}, true }
	screenerFetch = func(ctx context.Context, metric, window int, minPrice, minPriorPrice float64) ([]timeseries.MoverRow, error) {
		calls[screenerCacheKey(metric, window, minPrice, minPriorPrice)]++
		return []timeseries.MoverRow{{MtgjsonUUID: "x"}}, nil
	}

	// First call fetches, second is served from cache.
	if _, err := cachedMovers(context.Background(), backend(), 2, 30, 5, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := cachedMovers(context.Background(), backend(), 2, 30, 5, 0); err != nil {
		t.Fatal(err)
	}
	if calls[screenerCacheKey(2, 30, 5, 0)] != 1 {
		t.Errorf("expected 1 fetch for (2,30,5,0), got %d", calls[screenerCacheKey(2, 30, 5, 0)])
	}

	// A different current floor is a distinct cache key.
	if _, err := cachedMovers(context.Background(), backend(), 2, 30, 10, 0); err != nil {
		t.Fatal(err)
	}
	if calls[screenerCacheKey(2, 30, 10, 0)] != 1 {
		t.Errorf("expected 1 fetch for (2,30,10,0), got %d", calls[screenerCacheKey(2, 30, 10, 0)])
	}

	// A different prior floor is also a distinct cache key.
	if _, err := cachedMovers(context.Background(), backend(), 2, 30, 5, 100); err != nil {
		t.Fatal(err)
	}
	if calls[screenerCacheKey(2, 30, 5, 100)] != 1 {
		t.Errorf("expected 1 fetch for (2,30,5,100), got %d", calls[screenerCacheKey(2, 30, 5, 100)])
	}

	// Fill past the cap with distinct keys; the map must stay bounded.
	for w := 0; w < screenerCacheMax+5; w++ {
		if _, err := cachedMovers(context.Background(), backend(), 99, w, 5, 0); err != nil {
			t.Fatal(err)
		}
	}
	screenerCacheMu.Lock()
	n := len(screenerCache)
	screenerCacheMu.Unlock()
	if n > screenerCacheMax {
		t.Errorf("cache size %d exceeds cap %d", n, screenerCacheMax)
	}
}

// Non-Magic mover rows arrive keyed by TCGplayer product; they resolve to the
// serving game's uuid, with the sub-type naming which finish of that card the
// row is about.
func TestMoverCardIdResolvesTCGRows(t *testing.T) {
	// Magic rows pass through untouched
	uuid, isFoil, ok := moverCardID(backend(), timeseries.MoverRow{MtgjsonUUID: "abc", IsFoil: true})
	if !ok || uuid != "abc" || !isFoil {
		t.Errorf("magic row = %q/%v/%v, want abc/true/true", uuid, isFoil, ok)
	}

	// An id the matcher no longer knows falls back to the row's uuid
	uuid, _, ok = moverCardID(backend(), timeseries.MoverRow{MtgjsonUUID: "abc", BanUUID: "abc_respelled"})
	if !ok || uuid != "abc" {
		t.Errorf("respelled row = %q/%v, want abc/true", uuid, ok)
	}

	// A row with no identity at all resolves to nothing
	if _, _, ok := moverCardID(backend(), timeseries.MoverRow{}); ok {
		t.Error("identity-less row should not resolve")
	}

	// TCG-keyed rows resolve through the id map (needs the datastore)
	skipWithoutDatastore(t)

	// A token sheet's row still filed under the id the matcher gave it
	// before resolves by its alias uuid, which is the sheet's id now
	sheet := magic.CurrentID(backend(), "7ed91f61-e5a7-54fb-8b3f-d3fc604a2fc4")
	stored := "915356b7-202a-5619-b003-e613d245d5bb_tp_a1b995bd-aec0-5b7f-8db9-65b77d465558"
	uuid, isFoil, ok = moverCardID(backend(), timeseries.MoverRow{MtgjsonUUID: timeseries.NormalizeUUID(sheet), BanUUID: stored, IsFoil: true})
	if !ok || uuid != sheet || !isFoil {
		t.Errorf("sheet row = %q/%v/%v, want %s/true/true", uuid, isFoil, ok, sheet)
	}
	_, err := backend().GetUUID(sheet)
	if err != nil {
		t.Errorf("the datastore does not hold the sheet %s: %v", sheet, err)
	}

	pid, want, wantFoil := productInBothFinishes(t)

	uuid, isFoil, ok = moverCardID(backend(), timeseries.MoverRow{TCGProductID: pid, TCGSubType: "Normal"})
	if !ok || isFoil {
		t.Fatalf("tcg row did not resolve: %q/%v/%v", uuid, isFoil, ok)
	}
	if uuid != want {
		t.Errorf("resolved %q, want %q", uuid, want)
	}

	// A foil sub-type reaches a foil printing, and the finish comes from the
	// printing that was resolved rather than from the sub-type's name.
	foilUUID, isFoil, ok := moverCardID(backend(), timeseries.MoverRow{TCGProductID: pid, TCGSubType: "Foil"})
	if !ok {
		t.Fatal("foil sub-type did not resolve")
	}
	if !isFoil {
		t.Errorf("foil sub-type resolved %q as unfoiled", foilUUID)
	}
	if foilUUID != wantFoil {
		t.Errorf("foil sub-type resolved %q, want the foil printing %q", foilUUID, wantFoil)
	}
}

// The archive is scoped per game via TCGplayer category, read from the
// catalog dump the game loads at startup. Only the default game may fall back
// to a category without one; every other game refuses to guess.
func TestGameTCGCategory(t *testing.T) {
	prevGame := Config().Game
	prevCatalog := tcgCatalogPtr.Load()
	t.Cleanup(func() {
		Config().Game = prevGame
		tcgCatalogPtr.Store(prevCatalog)
	})

	// A loaded catalog names the category, whatever the game is called.
	tcgCatalogPtr.Store(&tcgCatalogSnapshot{CategoryID: 71, CategoryName: "Lorcana TCG"})
	Config().Game = "lorcana"
	if got := gameTCGCategory(); got != 71 {
		t.Errorf("lorcana category = %d, want 71 (from the catalog)", got)
	}

	// Without one, only the default game has an answer.
	tcgCatalogPtr.Store(nil)
	Config().Game = DefaultGame
	if got := gameTCGCategory(); got != timeseries.CategoryMagic {
		t.Errorf("default game category = %d, want %d", got, timeseries.CategoryMagic)
	}

	Config().Game = "unknowngame"
	if got := gameTCGCategory(); got != -1 {
		t.Errorf("catalog-less non-default game = %d, want -1", got)
	}
}

// A cache miss costs an archive read plus a resolve pass over every row it
// returns, and the entry only lands at the end of it. Every request that
// arrives in that window used to start its own copy of the same work.
func TestCachedMoversCollapsesConcurrentBuilds(t *testing.T) {
	prevFetch, prevClassify := screenerFetch, screenerClassify
	t.Cleanup(func() {
		screenerFetch, screenerClassify = prevFetch, prevClassify
		screenerCacheMu.Lock()
		screenerCache = map[string]screenerCacheEntry{}
		screenerCacheMu.Unlock()
	})
	screenerCacheMu.Lock()
	screenerCache = map[string]screenerCacheEntry{}
	screenerCacheMu.Unlock()

	var calls atomic.Int32
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	screenerFetch = func(ctx context.Context, metric, window int, minPrice, minPriorPrice float64) ([]timeseries.MoverRow, error) {
		calls.Add(1)
		select {
		case arrived <- struct{}{}:
		default:
		}
		// Hold the build open so the other callers are all asking at once,
		// which is the state this collapses.
		<-release
		return []timeseries.MoverRow{{MtgjsonUUID: "good", Current: 100, Prior: 50}}, nil
	}
	screenerClassify = func(b *matcher.Backend, uuid string) (screenerMeta, bool) {
		return screenerMeta{SetCode: "STX", Edition: "Strixhaven"}, true
	}

	const callers = 8
	var wg sync.WaitGroup
	rows := make([][]screenerRow, callers)
	errs := make([]error, callers)
	for i := range callers {
		wg.Go(func() {
			rows[i], errs[i] = cachedMovers(context.Background(), backend(), 2, 30, 5, 0)
		})
	}

	<-arrived
	// The first caller is inside the read; the rest queue up behind it
	waitForGoroutines(t, callers-1, "singleflight.(*Group).Do", "(*WaitGroup).Wait", "cachedMovers")
	close(release)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Errorf("the archive was read %d times for one key, want 1", got)
	}
	for i := range callers {
		if errs[i] != nil {
			t.Errorf("caller %d: %v", i, errs[i])
			continue
		}
		if len(rows[i]) != 1 || rows[i][0].MtgjsonUUID != "good" {
			t.Errorf("caller %d got %+v, want the one built row", i, rows[i])
		}
	}
}

// A comma is a decimal point before one or two digits and a thousands
// separator before three; anything else is left to fail as a number.
func TestFormDecimal(t *testing.T) {
	for in, want := range map[string]string{
		"":           "",
		"25":         "25",
		"2.5":        "2.5",
		"2,5":        "2.5",
		" 2,50 ":     "2.50",
		"-2,5":       "-2.5",
		"1,000":      "1000",
		"1,000.50":   "1000.50",
		"12,345,678": "12345678",
		"1,2,3":      "1,2,3",
		"1.000,50":   "1.000.50",
		"1,0000":     "1,0000",
		"1.234,567":  "1.234,567",
		"1.5,000":    "1.5,000",
	} {
		got := formDecimal(in)
		if got != want {
			t.Errorf("formDecimal(%q) = %q, want %q", in, got, want)
		}
	}
}

// The screener's rows are an archive read plus a resolve pass over tens of
// thousands of them. A cold page paints without them and asks for them
// itself; a warm one answers in one go.
func TestScreenerDefersTheColdBuild(t *testing.T) {
	skipWithoutDatastore(t)
	uuid := backend().GetUUIDs()[0]

	prevFetch := screenerFetch
	prevClassify := screenerClassify
	prevDB := PricesArchiveDB
	t.Cleanup(func() {
		screenerFetch = prevFetch
		screenerClassify = prevClassify
		PricesArchiveDB = prevDB
		screenerCacheMu.Lock()
		screenerCache = map[string]screenerCacheEntry{}
		screenerCacheMu.Unlock()
	})

	withSigMode(t, true, false)
	PricesArchiveDB = &timeseries.Client{}
	screenerCacheMu.Lock()
	screenerCache = map[string]screenerCacheEntry{}
	screenerCacheMu.Unlock()

	var fetches int
	screenerFetch = func(ctx context.Context, metric, window int, minPrice, minPriorPrice float64) ([]timeseries.MoverRow, error) {
		fetches++
		return []timeseries.MoverRow{{MtgjsonUUID: uuid, Current: 10, Prior: 5}}, nil
	}
	screenerClassify = func(*matcher.Backend, string) (screenerMeta, bool) {
		return screenerMeta{SetCode: "STX", Edition: "Strixhaven"}, true
	}

	get := func(t *testing.T, url string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		testSite.Screener(rec, httptest.NewRequest(http.MethodGet, url, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s answered %d", url, rec.Code)
		}
		return rec.Body.String()
	}

	// Cold: the shell, with an in-flow spinner and nothing built.
	shell := get(t, "/screener")
	if fetches != 0 {
		t.Errorf("the cold page built %d times before painting", fetches)
	}
	if strings.Contains(shell, "screener-loading-overlay active") {
		t.Error("the cold page blocks the in-flow loading message with the overlay")
	}
	if !strings.Contains(shell, "screener-loading-state") || !strings.Contains(shell, "Loading results, please wait") {
		t.Error("the cold page paints without saying it is still working")
	}
	if strings.Contains(shell, `id="screenerTable"`) {
		t.Error("the cold page carries a table it has no rows for")
	}
	if !strings.Contains(shell, "'rows', '1'") {
		t.Error("the cold page never asks for its rows")
	}

	// What the page asks for next: the same request, answered in full.
	rows := get(t, "/screener?rows=1")
	if fetches != 1 {
		t.Errorf("the row request built %d times, want 1", fetches)
	}
	if !strings.Contains(rows, `id="screenerPage"`) {
		t.Fatal("the reply carries no region for the page to swap in")
	}
	if !strings.Contains(rows, `id="screenerTable"`) {
		t.Error("the row request came back without a table")
	}
	if strings.Contains(rows, "screener-loading-overlay active") {
		t.Error("the reply still says it is working")
	}
	if strings.Contains(rows, "screener-loading-state") || strings.Contains(rows, "Loading results, please wait") {
		t.Error("the row response still carries the deferred loading cue")
	}

	// Warm: answered in one go, with no second round trip to wait for.
	warm := get(t, "/screener")
	if fetches != 1 {
		t.Errorf("a warm page rebuilt the rows (%d fetches)", fetches)
	}
	if !strings.Contains(warm, `id="screenerTable"`) {
		t.Error("a warm page defers rows it already holds")
	}
	if strings.Contains(warm, "'rows', '1'") {
		t.Error("a warm page asks for rows it already has")
	}
}

// The screener shows and sorts by what each card sells, however slow, and has
// no such column, and sorts by change, with no sales loaded.
func TestScreenerSalesVelocity(t *testing.T) {
	skipWithoutDatastore(t)
	cards := somePlainCardUUIDs(t, 3)

	prevFetch, prevClassify, prevDB := screenerFetch, screenerClassify, PricesArchiveDB
	reset := func() {
		screenerCacheMu.Lock()
		screenerCache = map[string]screenerCacheEntry{}
		screenerCacheMu.Unlock()
	}
	t.Cleanup(func() {
		screenerFetch, screenerClassify, PricesArchiveDB = prevFetch, prevClassify, prevDB
		reset()
	})
	reset()
	withSigMode(t, true, false)
	PricesArchiveDB = &timeseries.Client{}
	screenerFetch = func(context.Context, int, int, float64, float64) ([]timeseries.MoverRow, error) {
		return []timeseries.MoverRow{
			{MtgjsonUUID: cards[0], Current: 40, Prior: 10},
			{MtgjsonUUID: cards[1], Current: 30, Prior: 10},
			{MtgjsonUUID: cards[2], Current: 20, Prior: 10},
		}, nil
	}
	screenerClassify = func(*matcher.Backend, string) (screenerMeta, bool) { return screenerMeta{}, true }

	var ids []string
	for _, card := range cards {
		id, err := backend().MatchID(card, false, false)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	order := func(page string) []string {
		var got []string
		for _, m := range regexp.MustCompile(`name="hashes" value="([^"]+)"`).FindAllStringSubmatch(page, -1) {
			got = append(got, m[1])
		}
		return got
	}
	get := func() string {
		rec := httptest.NewRecorder()
		testSite.Screener(rec, httptest.NewRequest(http.MethodGet, "/screener?rows=1&sort=velocity&dir=desc", nil))
		return rec.Body.String()
	}

	// The second sells 3 copies in the window, the third 300, the first is unknown
	setTestSalesVelocity(t, map[string]*salesvelocity.Sales{ids[1]: {Copies: 3, Orders: 3}, ids[2]: {Copies: 300, Orders: 300}})
	page := get()
	want := []string{ids[2], ids[1], ids[0]}
	if !slices.Equal(order(page), want) {
		t.Errorf("by velocity: %v, want %v", order(page), want)
	}
	if strings.Count(page, `class="bl-velocity`) != 2 || !strings.Contains(page, "Sold per day") {
		t.Errorf("%d rates shown, want the 2 there is data for", strings.Count(page, `class="bl-velocity`))
	}

	setSalesVelocityStore(t, &salesvelocity.Store{})
	page = get()
	if !slices.Equal(order(page), ids) || strings.Contains(page, "Sold per day") {
		t.Errorf("with no sales: %v, want %v by change and no column", order(page), ids)
	}
}

// The screener's navbar marks the screener as the page open, not Home: the
// page names itself as its registry entry is named.
func TestScreenerMarksItsOwnTab(t *testing.T) {
	withSigMode(t, true, false)
	rec := httptest.NewRecorder()
	testSite.Screener(rec, httptest.NewRequest(http.MethodGet, "/screener", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `class="active" href="/screener"`) {
		t.Error("the screener's navbar does not mark the screener")
	}
	if strings.Contains(body, `class="active" href="/"`) {
		t.Error("the screener's navbar marks Home")
	}
}
