package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/docparse"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
	"github.com/mtgban/mtgban-website/timeseries"
)

// nRealUUIDs returns n distinct UUIDs from the loaded matcher pool, or skips
// the test when fewer are available. parseChartIDs is the only branch that
// requires real UUIDs to exercise the validation path; everything else in this
// file is data-independent.
func nRealUUIDs(t *testing.T, n int) []string {
	t.Helper()
	uuids := backend().GetUUIDs()
	if len(uuids) < n {
		t.Skipf("matcher data not loaded (need %d UUIDs); skipping", n)
	}
	return uuids[:n]
}

// twoRealUUIDs is the common two-card case of nRealUUIDs.
func twoRealUUIDs(t *testing.T) (string, string) {
	t.Helper()
	ids := nRealUUIDs(t, 2)
	return ids[0], ids[1]
}

func TestParseChartIDsEmpty(t *testing.T) {
	if got, truncated := parseChartIDs(backend(), ""); got != nil || truncated {
		t.Fatalf("expected (nil, false) for empty input, got (%v, %v)", got, truncated)
	}
	if got, truncated := parseChartIDs(backend(), ",,"); got != nil || truncated {
		t.Fatalf("expected (nil, false) for all-empty parts, got (%v, %v)", got, truncated)
	}
}

func TestParseChartIDsSingle(t *testing.T) {
	a, _ := twoRealUUIDs(t)
	got, _ := parseChartIDs(backend(), a)
	if !slices.Equal(got, []string{a}) {
		t.Fatalf("expected [%s], got %v", a, got)
	}
}

func TestParseChartIDsTrimsWhitespaceAndSkipsEmpty(t *testing.T) {
	a, b := twoRealUUIDs(t)
	got, _ := parseChartIDs(backend(), "  "+a+" , ,"+b+"  ")
	want := []string{a, b}
	if !slices.Equal(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
}

func TestParseChartIDsDedupesPreservingOrder(t *testing.T) {
	a, b := twoRealUUIDs(t)
	got, _ := parseChartIDs(backend(), a+","+b+","+a)
	want := []string{a, b}
	if !slices.Equal(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
}

func TestParseChartIDsDropsInvalid(t *testing.T) {
	a, _ := twoRealUUIDs(t)
	got, _ := parseChartIDs(backend(), "not-a-real-uuid,"+a+",also-bogus")
	if !slices.Equal(got, []string{a}) {
		t.Fatalf("expected only [%s], got %v", a, got)
	}
}

func TestParseChartIDsAllInvalid(t *testing.T) {
	if got, truncated := parseChartIDs(backend(), "not-a-real-uuid,nope"); got != nil || truncated {
		t.Fatalf("expected (nil, false) when nothing validates, got (%v, %v)", got, truncated)
	}
}

func TestParseChartIDsCapsRoster(t *testing.T) {
	maxCards := len(multiCardPalette)
	ids := nRealUUIDs(t, maxCards+2)

	// More distinct valid ids than the chart can render: keep the first
	// maxCards in order and flag the drop.
	got, truncated := parseChartIDs(backend(), strings.Join(ids, ","))
	if !slices.Equal(got, ids[:maxCards]) {
		t.Fatalf("expected first %d ids in order, got %v", maxCards, got)
	}
	if !truncated {
		t.Fatal("expected truncated=true when more than the cap resolve")
	}

	// Exactly the cap: full roster, nothing dropped.
	if got, truncated := parseChartIDs(backend(), strings.Join(ids[:maxCards], ",")); len(got) != maxCards || truncated {
		t.Fatalf("expected (%d ids, false) at the cap, got (%d ids, %v)", maxCards, len(got), truncated)
	}

	// A duplicate past the cap is skipped before the cap check, so it doesn't
	// count as dropping a renderable card.
	if got, truncated := parseChartIDs(backend(), strings.Join(ids[:maxCards], ",")+","+ids[0]); len(got) != maxCards || truncated {
		t.Fatalf("expected a trailing duplicate not to flag truncation, got (%d ids, %v)", len(got), truncated)
	}
}

func TestMultiCardPaletteUniqueAndNonEmpty(t *testing.T) {
	if len(multiCardPalette) == 0 {
		t.Fatal("multiCardPalette is empty")
	}
	seen := map[string]bool{}
	for _, c := range multiCardPalette {
		if c == "" {
			t.Fatal("multiCardPalette contains empty entry")
		}
		if seen[c] {
			t.Fatalf("multiCardPalette has duplicate color %q", c)
		}
		seen[c] = true
	}
}

// dummyData returns a non-empty slice so a Dataset is considered to have data
// by mergeMultiCardDatasets. The actual values don't matter — the merge logic
// only checks len(ds.Data).
func dummyData() []ChartPoint { return []ChartPoint{{Price: 1, Known: true}} }

func TestMergeMultiCardDatasetsEmpty(t *testing.T) {
	datasets, refs := mergeMultiCardDatasets(nil)
	if datasets != nil {
		t.Errorf("expected nil datasets, got %v", datasets)
	}
	if refs != nil {
		t.Errorf("expected nil refs, got %v", refs)
	}
}

func TestMergeMultiCardDatasetsOverridesNameAndColor(t *testing.T) {
	cards := []multiCardInput{
		{
			Name: "Black Lotus (LEA)",
			Datasets: []Dataset{
				{Name: "ignored", Color: "ignored", Reference: "TCG Low", Data: dummyData()},
			},
		},
	}
	out, refs := mergeMultiCardDatasets(cards)
	if len(out) != 1 {
		t.Fatalf("expected 1 dataset, got %d", len(out))
	}
	if out[0].Name != "Black Lotus (LEA)" {
		t.Errorf("Name not overridden: got %q", out[0].Name)
	}
	if out[0].Color != multiCardPalette[0] {
		t.Errorf("Color = %q, want palette[0] = %q", out[0].Color, multiCardPalette[0])
	}
	if out[0].Reference != "TCG Low" {
		t.Errorf("Reference should be preserved, got %q", out[0].Reference)
	}
	if !slices.Equal(refs, []string{"TCG Low"}) {
		t.Errorf("refs = %v, want [TCG Low]", refs)
	}
}

// A card's label names its lines, so two printings of one card read apart;
// a card with no label falls back to its name.
func TestMergeMultiCardDatasetsPrefersLabel(t *testing.T) {
	cards := []multiCardInput{
		{Name: "Overgrown Farmland", Label: "Overgrown Farmland|FRA|185|nonfoil",
			Datasets: []Dataset{{Reference: "TCG Low", Data: dummyData()}}},
		{Name: "Overgrown Farmland",
			Datasets: []Dataset{{Reference: "TCG Low", Data: dummyData()}}},
	}
	out, _ := mergeMultiCardDatasets(cards)
	got := []string{out[0].Name, out[1].Name}
	want := []string{"Overgrown Farmland|FRA|185|nonfoil", "Overgrown Farmland"}
	if !slices.Equal(got, want) {
		t.Errorf("names = %q, want %q", got, want)
	}
}

func TestMergeMultiCardDatasetsFiltersEmptyData(t *testing.T) {
	cards := []multiCardInput{
		{
			Name: "Card A",
			Datasets: []Dataset{
				{Reference: "TCG Low", Data: dummyData()},
				{Reference: "CK Buy", Data: nil},
				{Reference: "TCG Market", Data: []ChartPoint{}},
			},
		},
	}
	out, refs := mergeMultiCardDatasets(cards)
	if len(out) != 1 {
		t.Fatalf("expected 1 non-empty dataset, got %d (%+v)", len(out), out)
	}
	if out[0].Reference != "TCG Low" {
		t.Errorf("kept the wrong dataset: %+v", out[0])
	}
	if !slices.Equal(refs, []string{"TCG Low"}) {
		t.Errorf("empty datasets should not contribute to refs; got %v", refs)
	}
}

// A roster that resolved only one card is still drawn as a roster: its lines
// keep the card's id and their reference, which the page's legend keys on.
func TestPlotSeriesDrawsALoneRosterCardAsARoster(t *testing.T) {
	withDatasets(t, []DatasetConfig{
		{PublicName: "TCG Low", Provider: timeseries.ProviderTCGLow, Color: "red"},
	})
	buildProviderRegistry()

	day := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	series := []chartSeries{{
		CardID: "ban:1",
		Name:   "Card A",
		Prices: map[string]timeseries.ProviderPrices{day: {timeseries.ProviderTCGLow: 1}},
	}}
	plot := plotSeries(testSite.datastore(), series, timeseries.Lookback(30), true)
	if len(plot.datasets) != 1 {
		t.Fatalf("got %d datasets, want 1", len(plot.datasets))
	}
	got := plot.datasets[0]
	if got.CardID != "ban:1" || got.Reference != "TCG Low" || got.Name != "Card A" {
		t.Errorf("dataset = %q / %q / %q, want ban:1 / TCG Low / Card A", got.CardID, got.Reference, got.Name)
	}
	if !slices.Equal(plot.references, []string{"TCG Low"}) {
		t.Errorf("references = %v, want [TCG Low]", plot.references)
	}
}

// A roster of one card's printings reads apart in the datasets the page and
// the API draw: each line is labelled by its printing, whether it was named
// by uuid or by TCGplayer id, while the checkpoints still match the name.
func TestRosterDatasetsLabelEachPrinting(t *testing.T) {
	skipWithoutDatastore(t)
	withDatasets(t, []DatasetConfig{
		{PublicName: "TCG Low", Provider: timeseries.ProviderTCGLow, Color: "red"},
	})
	buildProviderRegistry()
	// Without an archive a Magic printing resolves from the matcher alone.
	prev := PricesArchiveDB
	t.Cleanup(func() { PricesArchiveDB = prev })
	PricesArchiveDB = nil

	b := backend()
	uuid, tcgID, other := twoPrintingsOfOneCard(t)
	ids := []string{uuid, "tcg:" + strconv.Itoa(tcgID)}
	byUUID, err := matcherTarget(context.Background(), b, uuid)
	if err != nil {
		t.Fatal(err)
	}
	byTCGID, err := targetFromTCGID(context.Background(), b, tcgID)
	if err != nil {
		t.Fatal(err)
	}
	series := chartTargetCache{ids[0]: byUUID, ids[1]: byTCGID}.series(context.Background(), b, ids)

	// The prices fetchRosterPrices would have read.
	day := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	for i := range series {
		series[i].Prices = map[string]timeseries.ProviderPrices{day: {timeseries.ProviderTCGLow: 1}}
	}
	plot := plotSeries(testSite.datastore(), series, timeseries.Lookback(30), true)

	var want []string
	for _, id := range []string{uuid, other} {
		co, err := b.GetUUID(id)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, co.String())
	}
	var got []string
	for _, ds := range chartAPIDatasets(plot.datasets) {
		got = append(got, ds.Name)
	}
	if !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
	if series[0].Name != series[1].Name {
		t.Errorf("names = %q / %q, want the card's name on both", series[0].Name, series[1].Name)
	}
}

// twoPrintingsOfOneCard finds a card printed plain in two sets, the second
// sold under a TCGplayer id the matcher resolves to it: the first printing's
// uuid, the second's TCGplayer id and its uuid.
func twoPrintingsOfOneCard(t *testing.T) (string, int, string) {
	t.Helper()
	b := backend()
	first := map[string]*matcher.CardObject{}
	for _, uuid := range slices.Sorted(slices.Values(b.GetUUIDs())) {
		co, err := b.GetUUID(uuid)
		if err != nil || co.Sealed || co.Foil || co.Etched {
			continue
		}
		seen, ok := first[co.Name]
		if !ok {
			first[co.Name] = co
			continue
		}
		if seen.SetCode == co.SetCode {
			continue
		}
		tcgID, err := strconv.Atoi(co.Identifiers["tcgplayerProductId"])
		if err != nil {
			continue
		}
		matched, err := b.MatchID(strconv.Itoa(tcgID))
		if err != nil || matched != uuid {
			continue
		}
		return seen.UUID, tcgID, uuid
	}
	t.Skip("no card printed plain in two sets")
	return "", 0, ""
}

func TestMergeMultiCardDatasetsPaletteRoundRobin(t *testing.T) {
	// One card per palette slot + two extras to force the wrap.
	n := len(multiCardPalette) + 2
	cards := make([]multiCardInput, n)
	for i := 0; i < n; i++ {
		cards[i] = multiCardInput{
			Name:     fmt.Sprintf("Card %d", i),
			Datasets: []Dataset{{Reference: "TCG Low", Data: dummyData()}},
		}
	}
	out, _ := mergeMultiCardDatasets(cards)
	if len(out) != n {
		t.Fatalf("expected %d datasets, got %d", n, len(out))
	}
	for i := 0; i < n; i++ {
		want := multiCardPalette[i%len(multiCardPalette)]
		if out[i].Color != want {
			t.Errorf("card %d: color = %q, want %q (wrap at index %d)", i, out[i].Color, want, len(multiCardPalette))
		}
	}
}

func TestMergeMultiCardDatasetsReferenceOrderFirstSeen(t *testing.T) {
	cards := []multiCardInput{
		{
			Name: "Card A",
			Datasets: []Dataset{
				{Reference: "TCG Low", Data: dummyData()},
				{Reference: "CK Buy", Data: dummyData()},
			},
		},
		{
			Name: "Card B",
			Datasets: []Dataset{
				// CK Buy is a repeat; TCG Market is new and should append.
				{Reference: "CK Buy", Data: dummyData()},
				{Reference: "TCG Market", Data: dummyData()},
				{Reference: "TCG Low", Data: dummyData()},
			},
		},
		{
			Name: "Card C",
			// Empty Data should NOT register a new reference.
			Datasets: []Dataset{
				{Reference: "SCG Buy", Data: nil},
			},
		},
	}
	_, refs := mergeMultiCardDatasets(cards)
	want := []string{"TCG Low", "CK Buy", "TCG Market"}
	if !slices.Equal(refs, want) {
		t.Errorf("refs = %v, want %v", refs, want)
	}
}

func TestMergeMultiCardDatasetsCardWithNoDatasetsSkipsPaletteSlot(t *testing.T) {
	// A card whose Datasets slice is entirely empty still consumes a palette
	// index: a card's color is its place in the roster.
	cards := []multiCardInput{
		{Name: "Card A", Datasets: nil},
		{Name: "Card B", Datasets: []Dataset{{Reference: "TCG Low", Data: dummyData()}}},
	}
	out, _ := mergeMultiCardDatasets(cards)
	if len(out) != 1 {
		t.Fatalf("expected 1 dataset, got %d", len(out))
	}
	if out[0].Color != multiCardPalette[1] {
		t.Errorf("second card should use palette[1] (%q), got %q",
			multiCardPalette[1], out[0].Color)
	}
}

// withDatasets publishes datasets as if read from a datasets file for the
// duration of a test, restoring the config, the published datasets and the
// derived provider registry afterwards.
func withDatasets(t *testing.T, datasets []DatasetConfig) {
	t.Helper()
	withConfigCopy(t)
	prevDatasets := datasetsPtr.Load()
	prevRegistry := chartProviders()
	t.Cleanup(func() {
		datasetsPtr.Store(prevDatasets)
		providerRegistry.Store(&prevRegistry)
	})
	Config().DatasetsPath = "datasets.json"
	datasetsPtr.Store(&datasets)
}

// The config owns the whole display: which providers chart, under what name and
// color, in what order.
func TestBuildProviderRegistryMirrorsConfig(t *testing.T) {
	withDatasets(t, []DatasetConfig{
		{PublicName: "Custom Market Name", Provider: timeseries.ProviderTCGMarket, Color: "pink"},
		{PublicName: "Card Kingdom Buylist", Provider: timeseries.ProviderCKBuylist, Color: "blue"},
		{PublicName: "Cardmarket Trend", Provider: timeseries.ProviderMKMTrend, Color: "grey"},
	})
	buildProviderRegistry()

	want := []providerDisplay{
		{timeseries.ProviderTCGMarket, "Custom Market Name", "pink"},
		{timeseries.ProviderCKBuylist, "Card Kingdom Buylist", "blue"},
		{timeseries.ProviderMKMTrend, "Cardmarket Trend", "grey"},
	}
	if !slices.Equal(chartProviders(), want) {
		t.Errorf("registry = %+v, want %+v", chartProviders(), want)
	}
}

// Nothing is substituted for a dataset missing its provider id: the chart drops
// it, which is how a config mistake becomes visible instead of silent.
func TestBuildProviderRegistrySkipsDatasetsWithoutProvider(t *testing.T) {
	withDatasets(t, []DatasetConfig{
		{PublicName: "TCGplayer Low", Provider: timeseries.ProviderTCGLow, Color: "red"},
		{PublicName: "No provider id", Color: "black"},
	})
	buildProviderRegistry()

	want := []providerDisplay{{timeseries.ProviderTCGLow, "TCGplayer Low", "red"}}
	if !slices.Equal(chartProviders(), want) {
		t.Errorf("registry = %+v, want %+v", chartProviders(), want)
	}
}

func TestBuildProviderRegistryEmptyConfig(t *testing.T) {
	withDatasets(t, nil)
	buildProviderRegistry()

	if len(chartProviders()) != 0 {
		t.Errorf("a config with no datasets should register no providers: %+v", chartProviders())
	}
}

// Two datasets can share a provider (the same column charted under two names);
// the first one wins so the legend has no duplicate series.
func TestBuildProviderRegistryDeduplicates(t *testing.T) {
	withDatasets(t, []DatasetConfig{
		{PublicName: "TCGplayer Low", Provider: timeseries.ProviderTCGLow, Color: "red"},
		{PublicName: "TCGplayer Low (sealed)", Provider: timeseries.ProviderTCGLow, Color: "green"},
	})
	buildProviderRegistry()

	want := []providerDisplay{{timeseries.ProviderTCGLow, "TCGplayer Low", "red"}}
	if !slices.Equal(chartProviders(), want) {
		t.Errorf("registry = %+v, want %+v", chartProviders(), want)
	}
}

// Charts read the registry while a config reload or an admin save rebuilds
// it, so the rebuild must not race them. Run with -race.
func TestProviderRegistryRebuildDoesNotRaceCharts(t *testing.T) {
	withDatasets(t, []DatasetConfig{
		{PublicName: "TCGplayer Low", Provider: timeseries.ProviderTCGLow, Color: "red"},
	})
	buildProviderRegistry()
	results := syntheticSeries(30, []int16{timeseries.ProviderTCGLow}, 1)
	labels := getDateAxisValues(earliestChartedDate(results, timeseries.Lookback(30)))

	stop := make(chan struct{})
	var readers, started sync.WaitGroup
	defer readers.Wait()
	defer close(stop)
	for range 4 {
		started.Add(1)
		readers.Go(func() {
			chartDatasetsFrom(results, labels)
			started.Done()
			for {
				select {
				case <-stop:
					return
				default:
					chartDatasetsFrom(results, labels)
				}
			}
		})
	}
	// Rebuilt only once every reader is charting, or 20 fast rebuilds can
	// finish before any reader runs.
	started.Wait()
	for range 200 {
		buildProviderRegistry()
	}
}

// A roster read that panics is reported and costs only its card, which
// counts as a failed read, while the rest of the roster keeps its answers.
// A card more than may be read at once panics, so the roster only finishes
// if a read that panics gives its slot back.
func TestFetchRosterPricesSurvivesAPanickingRead(t *testing.T) {
	posts := serverWebhook(t)
	prev := PricesArchiveDB
	t.Cleanup(func() { PricesArchiveDB = prev })
	// A client with no pool behind it panics on its first query.
	PricesArchiveDB = &timeseries.Client{}

	panicking := chartRosterConcurrency + 1
	roster := make([]chartSeries, panicking, panicking+1)
	for i := range roster {
		banID := int64(i + 1)
		roster[i] = chartSeries{CardID: fmt.Sprintf("ban:%d", banID), target: &chartTarget{BanID: banID}}
	}
	// No identity to read by, so it answers without asking the archive.
	roster = append(roster, chartSeries{CardID: "none", target: &chartTarget{Name: "none"}})

	done := make(chan []chartSeries, 1)
	go func() { done <- fetchRosterPrices(context.Background(), roster, timeseries.Lookback(30)) }()
	var series []chartSeries
	select {
	case series = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the roster still reads after 10s: a read that panicked kept its slot")
	}

	for _, cs := range series[:panicking] {
		if !errors.Is(cs.Err, errRosterReadPanicked) {
			t.Errorf("%s: err = %v, want it counted as a failed read", cs.CardID, cs.Err)
		}
	}
	if series[panicking].Err != nil {
		t.Errorf("%s: err = %v, want its answer kept", series[panicking].CardID, series[panicking].Err)
	}

	message, _, source := panicReport(t, posts)
	if message != "runtime error: invalid memory address or nil pointer dereference" {
		t.Errorf("message = %q, want the read's panic", message)
	}
	if !strings.HasPrefix(source, "source job: chart roster read ban:") {
		t.Errorf("source = %q, want the read", source)
	}
}

// A variant the database fails to file is its own count, not the catalog gap
// NoVariant reports, and the price it carried is dropped.
func TestCollectMagicSnapshotCountsResolveErrors(t *testing.T) {
	ids := nRealUUIDs(t, 2)
	filed, failing := ids[0], ids[1]

	keepScrapers(t)
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZMKM"}, PublicName: "Cardmarket Trend", Provider: timeseries.ProviderMKMTrend},
	})
	now := time.Now()
	withPrices(t, []mtgban.Seller{serveSellerN("ZZMKM", map[string]float64{filed: 1, failing: 2}, now)}, nil)

	snapshot := collectMagicSnapshot(backend(), currentPrices(), now, func(id string, _ timeseries.MagicVariant) (int64, error) {
		if id == failing {
			return 0, errors.New("connection reset")
		}
		return 7, nil
	})
	want := []timeseries.LongPrice{{BanID: 7, Date: now.Format("2006-01-02"), Provider: timeseries.ProviderMKMTrend, Price: 1}}
	if !slices.Equal(snapshot.Rows, want) {
		t.Errorf("rows = %+v, want %+v", snapshot.Rows, want)
	}
	if snapshot.ResolveErrors != 1 || snapshot.NoVariant != 0 {
		t.Errorf("ResolveErrors = %d, NoVariant = %d, want 1 and 0", snapshot.ResolveErrors, snapshot.NoVariant)
	}
}

// A respelled variant is counted once and named, and its price dropped; the
// notice names the count even when it is zero.
func TestCollectMagicSnapshotCountsRespellings(t *testing.T) {
	ids := nRealUUIDs(t, 2)
	filed, respelled := ids[0], ids[1]

	keepScrapers(t)
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZMKM"}, PublicName: "Cardmarket Trend", Provider: timeseries.ProviderMKMTrend},
		{Retail: []string{"ZZMKM"}, PublicName: "Cardmarket Low", Provider: timeseries.ProviderMKMLow},
	})
	now := time.Now()
	withPrices(t, []mtgban.Seller{serveSellerN("ZZMKM", map[string]float64{filed: 1, respelled: 2}, now)}, nil)

	snapshot := collectMagicSnapshot(backend(), currentPrices(), now, func(id string, alias timeseries.MagicVariant) (int64, error) {
		if id == respelled {
			return 0, &timeseries.ErrVariantRespelled{BanUUID: id, Stored: "old-id", Alias: alias}
		}
		return 7, nil
	})
	if snapshot.Respelled != 1 || snapshot.ResolveErrors != 0 {
		t.Errorf("Respelled = %d, ResolveErrors = %d, want 1 and 0", snapshot.Respelled, snapshot.ResolveErrors)
	}
	if want := []string{"old-id -> " + respelled}; !slices.Equal(snapshot.RespelledPairs, want) {
		t.Errorf("pairs = %q, want %q", snapshot.RespelledPairs, want)
	}
	for _, row := range snapshot.Rows {
		if row.BanID != 7 {
			t.Errorf("row %+v kept for the respelled variant", row)
		}
	}
	if len(snapshot.Rows) != 2 {
		t.Errorf("rows = %+v, want the filed card's two", snapshot.Rows)
	}
	if got := (&longSnapshot{magic: true}).skipped(); got != ", 0 respelled" {
		t.Errorf("clean Magic skipped() = %q, want the zero named", got)
	}
}

// The walk never reaches a non-uuid id on a Magic datastore, so the guard is
// driven through the visitor directly.
func TestCollectMagicSnapshotSkipsANonMagicID(t *testing.T) {
	var s longSnapshot
	visit := s.magicVisitor(func(id string, _ timeseries.MagicVariant) (int64, error) {
		t.Errorf("resolver called for %q", id)
		return 7, nil
	})
	visit(&matcher.CardObject{Card: matcher.Card{UUID: "492703"}},
		DatasetConfig{PublicName: "Cardmarket Trend", Provider: timeseries.ProviderMKMTrend}, "2026-10-30", 1)
	if s.NoVariant != 1 || len(s.Rows) != 0 {
		t.Errorf("NoVariant = %d, rows = %+v; want 1 and none", s.NoVariant, s.Rows)
	}
}

// TestMagicIDAltCopy pins that the Alternate Fourth Edition copy and the
// printing it copies file under two variants, and that mtgjson's own
// isAlternative flag, which every flagged card's uuid already carries, does not.
func TestMagicIDAltCopy(t *testing.T) {
	original, err := backend().GetUUID("1b3a28ad-41ca-587a-9feb-5f40154976da")
	if err != nil {
		t.Skip("matcher data not loaded; skipping")
	}
	copied, err := backend().GetUUID(original.UUID + "_alt")
	if err != nil {
		t.Fatal(err)
	}

	keepScrapers(t)
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZMKM"}, PublicName: "Cardmarket Trend", Provider: timeseries.ProviderMKMTrend},
	})
	now := time.Now()
	withPrices(t, []mtgban.Seller{serveSellerN("ZZMKM", map[string]float64{original.UUID: 4.34, copied.UUID: 285.01}, now)}, nil)

	snapshot := collectMagicSnapshot(backend(), currentPrices(), now, func(id string, alias timeseries.MagicVariant) (int64, error) {
		switch id {
		case original.UUID:
			if alias.IsAlt {
				t.Errorf("alias of %s is alt", id)
			}
			return 1, nil
		case original.UUID + "_alt":
			if !alias.IsAlt {
				t.Errorf("alias of %s is not alt", id)
			}
			return 2, nil
		}
		t.Errorf("unexpected id %s", id)
		return 0, errors.New("unexpected id")
	})
	slices.SortFunc(snapshot.Rows, func(a, b timeseries.LongPrice) int { return int(a.BanID - b.BanID) })
	date := now.Format("2006-01-02")
	want := []timeseries.LongPrice{
		{BanID: 1, Date: date, Provider: timeseries.ProviderMKMTrend, Price: 4.34},
		{BanID: 2, Date: date, Provider: timeseries.ProviderMKMTrend, Price: 285.01},
	}
	if !slices.Equal(snapshot.Rows, want) {
		t.Errorf("rows = %+v, want %+v", snapshot.Rows, want)
	}

	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || !co.IsAlternative || strings.Contains(uuid, "_alt") {
			continue
		}
		if magicAlias(co).IsAlt {
			t.Errorf("%s is filed as an _alt copy for mtgjson's isAlternative", uuid)
		}
		return
	}
	t.Error("no card carries mtgjson's isAlternative")
}

// TestMagicAliasesAreUnique pins that no two printings share an alias, which
// variants_mtg_uk holds unique: the second one to be priced would be refused
// as respelled on every snapshot. A two-sided token sheet has a uuid the
// matcher derives from its faces, so it is the case to watch.
func TestMagicAliasesAreUnique(t *testing.T) {
	skipWithoutDatastore(t)
	t.Parallel()
	b := backend()
	seen := map[timeseries.MagicVariant]string{}
	pairs := 0
	for id, co := range b.UUIDs {
		if magicID(co) == "" {
			continue
		}
		if co.Identifiers["derivedTokenPair"] == "true" {
			pairs++
		}
		alias := magicAlias(co)
		alias.Language = *timeseries.NormalizeLanguage(&alias.Language)
		if other, found := seen[alias]; found {
			t.Errorf("%s and %s share the alias %+v", other, id, alias)
			continue
		}
		seen[alias] = id
	}
	if pairs == 0 {
		t.Error("no two-sided token sheet in the datastore")
	}
}

func TestMagicIDOnlyForMagicShapedIDs(t *testing.T) {
	if got := magicID(&matcher.CardObject{Card: matcher.Card{UUID: "492703"}}); got != "" {
		t.Errorf("magicID(non-Magic) = %q", got)
	}
	co, err := backend().GetUUID("1b3a28ad-41ca-587a-9feb-5f40154976da")
	if err != nil {
		t.Skip("matcher data not loaded")
	}
	if got := magicID(co); got != co.UUID {
		t.Errorf("magicID = %q, want %q", got, co.UUID)
	}
}

// The axis used to come from a query of its own, asking the archive for a
// card's oldest date. The rows already say it, so it is read off them - and
// what it answers has to match what that query answered, boundary included.
func TestEarliestChartedDate(t *testing.T) {
	const lb = timeseries.Lookback(365)

	t.Run("oldest date in the series", func(t *testing.T) {
		results := map[string]timeseries.ProviderPrices{
			"2026-03-04": {1: 2.50},
			"2025-11-30": {1: 2.00},
			"2026-01-01": {1: 2.25},
		}
		got := earliestChartedDate(results, lb)
		if want := "2025-11-30"; got.Format("2006-01-02") != want {
			t.Errorf("earliest = %s, want %s", got.Format("2006-01-02"), want)
		}
	})

	// An empty series is what a card with no history in the window returns, and
	// the archive answered the boundary for it rather than the zero time.
	t.Run("empty falls back to the boundary", func(t *testing.T) {
		got := earliestChartedDate(nil, lb)
		if delta := got.Sub(lb.Since()); delta > time.Second || delta < -time.Second {
			t.Errorf("earliest = %v, want the lookback boundary %v", got, lb.Since())
		}
	})

	t.Run("a key that is not a date falls back too", func(t *testing.T) {
		got := earliestChartedDate(map[string]timeseries.ProviderPrices{"nonsense": {1: 1}}, lb)
		if delta := got.Sub(lb.Since()); delta > time.Second || delta < -time.Second {
			t.Errorf("earliest = %v, want the lookback boundary %v", got, lb.Since())
		}
	})
}

// A dataset with a provider id and a card with a variant produce one row per
// visit, carrying the config's provider rather than its legacy column index.
func TestNonMagicSnapshotAddStoresOneRowPerProvider(t *testing.T) {
	var s longSnapshot
	mkm := DatasetConfig{PublicName: "Cardmarket Low", Provider: timeseries.ProviderMKMLow}
	csi := DatasetConfig{PublicName: "Cool Stuff Inc Buylist", Provider: timeseries.ProviderCSIBuylist}

	s.add(4242, mkm, "2026-09-24", 1.5)
	s.add(4242, csi, "2026-09-24", 0.75)

	want := []timeseries.LongPrice{
		{BanID: 4242, Date: "2026-09-24", Provider: timeseries.ProviderMKMLow, Price: 1.5},
		{BanID: 4242, Date: "2026-09-24", Provider: timeseries.ProviderCSIBuylist, Price: 0.75},
	}
	if !slices.Equal(s.Rows, want) {
		t.Errorf("rows = %+v, want %+v", s.Rows, want)
	}
	if s.NoProvider != 0 || s.NoVariant != 0 {
		t.Errorf("nothing should have been skipped: %+v", s)
	}
}

// A dataset the config never gave a provider id cannot be stored, and neither
// can a card whose product the tcgcsv ingest has not minted a variant for. The
// two are counted apart because they need different fixes.
func TestNonMagicSnapshotAddCountsSkipsSeparately(t *testing.T) {
	var s longSnapshot
	noProvider := DatasetConfig{PublicName: "Star City Games Buylist"}
	scg := DatasetConfig{PublicName: "Star City Games Buylist", Provider: timeseries.ProviderSCGBuylist}

	s.add(4242, noProvider, "2026-09-24", 3)
	s.add(0, scg, "2026-09-24", 3)
	s.add(4242, scg, "2026-09-24", 3)

	if len(s.Rows) != 1 {
		t.Errorf("only the fully-resolved price should store: %+v", s.Rows)
	}
	if s.NoProvider != 1 {
		t.Errorf("NoProvider = %d, want 1", s.NoProvider)
	}
	if s.NoVariant != 1 {
		t.Errorf("NoVariant = %d, want 1", s.NoVariant)
	}

	report := s.skipped()
	if !strings.Contains(report, "1 skipped with no variant") ||
		!strings.Contains(report, "1 skipped with no provider id") {
		t.Errorf("skipped() = %q, want both counts named", report)
	}
}

// A clean snapshot says nothing about skips, so the completion notice reads as
// one sentence rather than trailing empty clauses.
func TestNonMagicSnapshotSkippedSilentWhenClean(t *testing.T) {
	var s longSnapshot
	s.add(1, DatasetConfig{Provider: timeseries.ProviderTCGLow}, "2026-09-24", 1)
	if got := s.skipped(); got != "" {
		t.Errorf("skipped() = %q, want empty", got)
	}
}

// Two scrapers can feed one dataset. The wide path resolved that by overwriting
// a column on the accumulated row; here both rows are emitted and the upsert's
// dedupe keeps the last, so the last writer has to be last in the slice.
func TestNonMagicSnapshotKeepsLastWriteLast(t *testing.T) {
	var s longSnapshot
	low := DatasetConfig{PublicName: "TCGplayer Low", Provider: timeseries.ProviderTCGLow}
	s.add(7, low, "2026-09-24", 1)
	s.add(7, low, "2026-09-24", 2)

	if len(s.Rows) != 2 || s.Rows[len(s.Rows)-1].Price != 2 {
		t.Errorf("rows = %+v, want the later price last", s.Rows)
	}
}

// withTCGCatalog loads a catalog naming ownCategory, 0 for none yet, and
// swaps latestIngestDay to answer an hour ago for the categories in ingested.
func withTCGCatalog(t *testing.T, ownCategory int, ingested []int) {
	t.Helper()
	prevCatalog, prevDay := tcgCatalogPtr.Load(), latestIngestDay
	t.Cleanup(func() {
		tcgCatalogPtr.Store(prevCatalog)
		latestIngestDay = prevDay
	})

	latestIngestDay = func(categoryID int) (time.Time, bool) {
		if !slices.Contains(ingested, categoryID) {
			return time.Time{}, false
		}
		return time.Now().Add(-time.Hour), true
	}
	if ownCategory == 0 {
		tcgCatalogPtr.Store(nil)
	} else {
		tcgCatalogPtr.Store(&tcgCatalogSnapshot{CategoryID: ownCategory})
	}
}

// The ingest runs outside the site, so only the archive's ingest days say it
// owns the TCGplayer series. With no catalog yet the
// snapshot defers rather than overwrite a whole-category pass.
func TestTCGCSVOwnsTCGSeries(t *testing.T) {
	for _, tc := range []struct {
		name        string
		ownCategory int   // 0: no catalog loaded yet
		ingested    []int // categories the archive saw lately
		want        bool
	}{
		{"ingested lately", 71, []int{71}, true},
		{"not ingested lately", 71, []int{3}, false},
		{"no catalog yet", 0, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTCGCatalog(t, tc.ownCategory, tc.ingested)
			if got := tcgcsvOwnsTCGSeries(); got != tc.want {
				t.Errorf("tcgcsvOwnsTCGSeries() = %v, want %v", got, tc.want)
			}
		})
	}
}

// An ingest day ingestQuietAfter old or older is an outage worth a post; a game
// the archive has never seen, or no catalog yet, is not.
func TestIngestQuiet(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		category int
		age      time.Duration
		stored   bool
		want     bool
	}{
		{"71 hours old", 71, 71 * time.Hour, true, false},
		{"exactly 72 hours old", 71, 72 * time.Hour, true, true},
		{"five days old", 71, 5 * 24 * time.Hour, true, true},
		{"no ingest day", 71, 0, false, false},
		{"no catalog yet", 0, 5 * 24 * time.Hour, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := latestIngestDay
			t.Cleanup(func() { latestIngestDay = prev })
			latestIngestDay = func(int) (time.Time, bool) {
				if !tc.stored {
					return time.Time{}, false
				}
				return now.Add(-tc.age), true
			}
			day, quiet := ingestQuiet(tc.category, now)
			if quiet != tc.want {
				t.Errorf("ingestQuiet = %v (day %s), want %v", quiet, day, tc.want)
			}
		})
	}
}

// Both writers key on (ban_id, date, provider) against a DO UPDATE upsert, so
// before this the TCGplayer series a chart drew was whichever job ran second.
// The ingest covers the whole category, so it keeps them and the snapshot counts
// what it handed over rather than reporting it as a fault.
func TestNonMagicSnapshotLeavesTCGSeriesToTheIngest(t *testing.T) {
	s := longSnapshot{tcgcsvOwns: tcgcsvOwnedProviders}
	low := DatasetConfig{PublicName: "TCGplayer Low", Provider: timeseries.ProviderTCGLow}
	mid := DatasetConfig{PublicName: "TCGplayer Mid", Provider: timeseries.ProviderTCGMid}
	mkm := DatasetConfig{PublicName: "Cardmarket Low", Provider: timeseries.ProviderMKMLow}

	s.add(4242, low, "2026-09-26", 10)
	s.add(4242, mid, "2026-09-26", 11)
	s.add(4242, mkm, "2026-09-26", 9)

	want := []timeseries.LongPrice{
		{BanID: 4242, Date: "2026-09-26", Provider: timeseries.ProviderMKMLow, Price: 9},
	}
	if !slices.Equal(s.Rows, want) {
		t.Errorf("rows = %+v, want only the Cardmarket price %+v", s.Rows, want)
	}
	if s.TCGCSVOwned != 2 {
		t.Errorf("TCGCSVOwned = %d, want 2", s.TCGCSVOwned)
	}
	if s.NoVariant != 0 || s.NoProvider != 0 {
		t.Errorf("a declined provider is not a fault: %+v", s)
	}
	if got := s.skipped(); !strings.Contains(got, "2 left to the tcgcsv ingest") {
		t.Errorf("skipped() = %q, want the handover named", got)
	}
}

// A card with no variant row is a missing variant even on a provider the ingest
// owns, and counting it as one would send an operator after a catalog gap for a
// series the snapshot was never going to write. The ownership check comes first.
func TestNonMagicSnapshotDeclinesBeforeResolvingAVariant(t *testing.T) {
	s := longSnapshot{tcgcsvOwns: tcgcsvOwnedProviders}
	s.add(0, DatasetConfig{PublicName: "TCGplayer Low", Provider: timeseries.ProviderTCGLow}, "2026-09-26", 10)

	if s.NoVariant != 0 {
		t.Errorf("NoVariant = %d, want 0: the price was declined, not unresolvable", s.NoVariant)
	}
	if s.TCGCSVOwned != 1 {
		t.Errorf("TCGCSVOwned = %d, want 1", s.TCGCSVOwned)
	}
}

// serveSellerN publishes one seller holding several cards, each at one NM price.
func serveSellerN(shorthand string, prices map[string]float64, ts time.Time) mtgban.Seller {
	inv := mtgban.InventoryRecord{}
	for cardID, price := range prices {
		inv[cardID] = []mtgban.InventoryEntry{{Price: price, Conditions: "NM"}}
	}
	return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, InventoryTimestamp: &ts,
	})
}

// The whole snapshot short of the upsert: served scrapers in, long price rows
// out. The ban_id resolver stands in for the warmed variant cache, which is the
// one piece that needs a database, so the accumulator's three outcomes are
// exercised against a real walk rather than against hand-built calls.
func TestCollectNonMagicSnapshotFromServedScrapers(t *testing.T) {
	ids := nRealUUIDs(t, 2)
	known, unknown := ids[0], ids[1]

	keepScrapers(t)
	withTCGCatalog(t, 71, []int{71})
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZMKM"}, PublicName: "Cardmarket Low", Provider: timeseries.ProviderMKMLow},
		{Buylist: []string{"ZZSCG"}, PublicName: "Star City Games Buylist", Provider: timeseries.ProviderSCGBuylist},
		{Retail: []string{"ZZTCG"}, PublicName: "TCGplayer Low", Provider: timeseries.ProviderTCGLow},
		{Retail: []string{"ZZCK"}, PublicName: "Card Kingdom Retail"},
	})

	now := time.Now()
	withPrices(t,
		[]mtgban.Seller{
			serveSellerN("ZZMKM", map[string]float64{known: 2, unknown: 5}, now),
			serveSellerN("ZZTCG", map[string]float64{known: 9}, now),
			serveSellerN("ZZCK", map[string]float64{known: 7}, now),
		},
		[]mtgban.Vendor{serveVendor("ZZSCG", known, mtgban.BuylistEntry{BuyPrice: 1, Conditions: "NM"}, now)},
	)

	// The cache holds a variant for one of the two cards, as it does for a
	// product the tcgcsv catalog has reached and not for one it has not.
	var resolved int
	snapshot := collectNonMagicSnapshot(backend(), currentPrices(), now, func(card *matcher.CardObject) int64 {
		resolved++
		if card.UUID == known {
			return 555
		}
		return 0
	})

	date := now.Format("2006-01-02")
	want := []timeseries.LongPrice{
		{BanID: 555, Date: date, Provider: timeseries.ProviderMKMLow, Price: 2},
		{BanID: 555, Date: date, Provider: timeseries.ProviderSCGBuylist, Price: 1},
	}
	// Retail is walked before buylist, so the two rows land in this order.
	if !slices.Equal(snapshot.Rows, want) {
		t.Errorf("rows = %+v, want %+v", snapshot.Rows, want)
	}
	if snapshot.NoVariant != 1 {
		t.Errorf("NoVariant = %d, want 1 for the Cardmarket price on the unminted card", snapshot.NoVariant)
	}
	if snapshot.TCGCSVOwned != 1 {
		t.Errorf("TCGCSVOwned = %d, want 1 for the TCGplayer price the ingest writes", snapshot.TCGCSVOwned)
	}
	// The resolver files a variant on a miss, so it must not run for the
	// TCGplayer and no-provider prices: only the two Cardmarket and the one
	// SCG price are resolved.
	if resolved != 3 {
		t.Errorf("resolver ran %d times, want 3: a declined price was resolved", resolved)
	}
	if snapshot.NoProvider != 1 {
		t.Errorf("NoProvider = %d, want 1 for the dataset with no provider id", snapshot.NoProvider)
	}
}

// Every finish matcher can hand the snapshot has a sub-type code, or that
// finish's printings would fall back to the identity sequence.
func TestEveryFinishHasADerivedBanID(t *testing.T) {
	for _, finish := range matcher.Finishes {
		if _, ok := timeseries.TCGBanID(timeseries.TCGVariant{CategoryID: 71, ProductID: 1, SubType: finish.TCGplayer}); !ok {
			t.Errorf("finish %q (%q) has no sub-type code", finish.Slug, finish.TCGplayer)
		}
	}
}

// A card is filed under the TCGplayer name of its own finish, in this game's
// category, and not at all when one of the three is unknown.
func TestTCGVariantForCard(t *testing.T) {
	card := func(pid, finish string) *matcher.CardObject {
		co := &matcher.CardObject{}
		co.Finish = finish
		co.Identifiers = map[string]string{}
		if pid != "" {
			co.Identifiers["tcgplayerProductId"] = pid
		}
		return co
	}
	for _, tc := range []struct {
		name     string
		co       *matcher.CardObject
		category int
		want     timeseries.TCGVariant
		ok       bool
	}{
		{"nonfoil", card("492703", "nonfoil"), 71, timeseries.TCGVariant{CategoryID: 71, ProductID: 492703, SubType: "Normal"}, true},
		{"cold foil", card("492703", "coldfoil"), 71, timeseries.TCGVariant{CategoryID: 71, ProductID: 492703, SubType: "Cold Foil"}, true},
		{"no product", card("", "nonfoil"), 71, timeseries.TCGVariant{}, false},
		{"no category yet", card("492703", "nonfoil"), 0, timeseries.TCGVariant{}, false},
		{"unknown finish", card("492703", "galaxyfoil"), 71, timeseries.TCGVariant{}, false},
	} {
		got, ok := tcgVariantForCard(tc.co, tc.category)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: tcgVariantForCard = %+v, %v; want %+v, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// Rows keyed on a new variant's derived id follow the id the table filed it
// under, and drop when it filed none; rows on cached ids are left alone.
func TestNonMagicSnapshotRefile(t *testing.T) {
	fresh := timeseries.TCGVariant{CategoryID: 71, ProductID: 1, SubType: "Normal"}
	stale := timeseries.TCGVariant{CategoryID: 71, ProductID: 2, SubType: "Normal"}
	refused := timeseries.TCGVariant{CategoryID: 71, ProductID: 3, SubType: "Normal"}
	derived := map[timeseries.TCGVariant]int64{}
	for _, v := range []timeseries.TCGVariant{fresh, stale, refused} {
		derived[v], _ = timeseries.TCGBanID(v)
	}
	filed := map[timeseries.TCGVariant]int64{
		fresh: derived[fresh],
		stale: 1234, // filed under the sequence before ids were derived
	}

	low := DatasetConfig{Provider: timeseries.ProviderMKMLow}
	var s longSnapshot
	s.add(77, low, "2026-10-01", 1)
	s.add(derived[fresh], low, "2026-10-01", 2)
	s.add(derived[stale], low, "2026-10-01", 3)
	s.add(derived[refused], low, "2026-10-01", 4)
	s.refile(derived, filed)

	want := []timeseries.LongPrice{
		{BanID: 77, Date: "2026-10-01", Provider: timeseries.ProviderMKMLow, Price: 1},
		{BanID: derived[fresh], Date: "2026-10-01", Provider: timeseries.ProviderMKMLow, Price: 2},
		{BanID: 1234, Date: "2026-10-01", Provider: timeseries.ProviderMKMLow, Price: 3},
	}
	if !slices.Equal(s.Rows, want) {
		t.Errorf("rows = %+v, want %+v", s.Rows, want)
	}
	if s.NewVariants != 1 || s.NoVariant != 1 {
		t.Errorf("NewVariants = %d, NoVariant = %d; want 1 and 1", s.NewVariants, s.NoVariant)
	}
	if got := s.skipped(); !strings.Contains(got, "1 new variants") {
		t.Errorf("skipped() = %q, want it to report the new variant", got)
	}
}

// TestChartPageCostLive measures what one chart page costs the server, end to
// end and against real data: the archive read, the projection onto the date
// axis, and the bytes the template then writes into the HTML. Read-only, so it
// is safe to point at production.
//
//	CHARTLIVE_CONFIG=config_mtgban_production.json CHARTLIVE_BAN_ID=790 \
//	go test -run TestChartPageCostLive -v
func TestChartPageCostLive(t *testing.T) {
	banID, _ := strconv.ParseInt(os.Getenv("CHARTLIVE_BAN_ID"), 10, 64)
	path := os.Getenv("CHARTLIVE_CONFIG")
	if banID == 0 || path == "" {
		t.Skip("CHARTLIVE_CONFIG / CHARTLIVE_BAN_ID not set; skipping live chart page cost")
	}

	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	// The fixture carries the datasets inline, under timeseries_config.
	var cfg struct {
		SQLConfig        *timeseries.SQLConfig `json:"sql_config"`
		TimeseriesConfig struct {
			Datasets []DatasetConfig `json:"datasets"`
		} `json:"timeseries_config"`
	}
	if err := json.Unmarshal(blob, &cfg); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	// Chart the providers the deployment charts, in its own order.
	withDatasets(t, cfg.TimeseriesConfig.Datasets)
	buildProviderRegistry()

	client, err := timeseries.NewClient(*cfg.SQLConfig)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()
	if _, err := client.HGetAllByBanID(ctx, banID, timeseries.Lookback(30)); err != nil {
		t.Fatalf("warm read: %v", err)
	}

	t.Logf("ban_id %d, %d providers configured", banID, len(chartProviders()))
	t.Log("lookback   read     project   labels  series  gaps    inline-HTML")
	for _, days := range []int{30, 90, 180, 365, 730, 1825, 3650} {
		lb := timeseries.Lookback(days)

		start := time.Now()
		results, err := client.HGetAllByBanID(ctx, banID, lb)
		if err != nil {
			t.Fatalf("HGetAllByBanID(%d): %v", days, err)
		}
		read := time.Since(start)

		start = time.Now()
		earliest := earliestChartedDate(results, lb)
		labels := getDateAxisValues(earliest)
		datasets := chartDatasetsFrom(results, labels)
		payload := chartPayloadBytes(labels, datasets)
		project := time.Since(start)

		slots := len(datasets) * len(labels)
		var series int
		for _, pp := range results {
			series += len(pp)
		}
		t.Logf("%8dd  %-8s %-9s %6d  %6d  %6d  %s",
			days, read.Round(time.Millisecond), project.Round(time.Millisecond),
			len(labels), series, slots-series, humanBytes(payload))
	}

	// A roster chart reads one card at a time (search.go's chartIDs loop), so
	// its latency is the round trips added up. Time that against the same reads
	// issued together, which is what the pool is sized for.
	t.Run("roster", func(t *testing.T) {
		ids := make([]int64, 0, 10)
		for i := range int64(10) {
			ids = append(ids, banID+i)
		}
		lb := timeseries.Lookback(3650)

		start := time.Now()
		for _, id := range ids {
			if _, err := client.HGetAllByBanID(ctx, id, lb); err != nil {
				t.Fatalf("serial read %d: %v", id, err)
			}
		}
		serial := time.Since(start)

		// Open the pool's connections before timing anything concurrent. A burst
		// against a pool holding one connection pays TCP + TLS + SCRAM for each
		// of the rest, which is round trips, not query time - and it would show
		// up here as concurrency not helping.
		warm := make(chan error, len(ids))
		for _, id := range ids {
			go func() {
				_, err := client.HGetAllByBanID(ctx, id, timeseries.Lookback(1))
				warm <- err
			}()
		}
		for range ids {
			if err := <-warm; err != nil {
				t.Fatalf("pool warm: %v", err)
			}
		}

		start = time.Now()
		errs := make(chan error, len(ids))
		for _, id := range ids {
			go func() {
				_, err := client.HGetAllByBanID(ctx, id, lb)
				errs <- err
			}()
		}
		for range ids {
			if err := <-errs; err != nil {
				t.Fatalf("concurrent read: %v", err)
			}
		}
		concurrent := time.Since(start)

		t.Logf("%d cards: serial %s, concurrent %s (%.1fx)",
			len(ids), serial.Round(time.Millisecond), concurrent.Round(time.Millisecond),
			float64(serial)/float64(concurrent))
	})
}

// A chart renders its series inline in the HTML: one label per calendar day
// from the oldest charted date to today, and one value per label per provider,
// whether or not that provider quoted that day.
//
// These are not assertions, they are measurements: run with -v to print the
// table that sizes the payload against what the chart actually shows on load
// (the dateRange select defaults to 180 days for a single-card chart). The page
// now renders only that window and fetches wider ones through /data/chart, so
// the rows past 180 days are what a widened chart costs, not what every chart
// page costs.

// syntheticSeries builds a card's history: days of dates ending today, with
// every provider quoted on each day it has data. density is the fraction of
// days a provider is quoted on, spread evenly.
func syntheticSeries(days int, providers []int16, density float64) map[string]timeseries.ProviderPrices {
	out := make(map[string]timeseries.ProviderPrices, days)
	today := time.Now()
	step := 1
	if density > 0 && density < 1 {
		step = int(1 / density)
	}
	for i := range days {
		if i%step != 0 {
			continue
		}
		day := today.AddDate(0, 0, -i).Format("2006-01-02")
		pp := timeseries.ProviderPrices{}
		for _, p := range providers {
			pp[p] = 12.34
		}
		out[day] = pp
	}
	return out
}

// chartPayloadBytes is what the template writes for one card's chart: the
// label array plus each dataset's data array, marshalled the way html/template
// marshals a []string in a JS context.
func chartPayloadBytes(labels []string, datasets []Dataset) int {
	b, _ := json.Marshal(labels)
	total := len(b)
	for _, ds := range datasets {
		d, _ := json.Marshal(ds.Data)
		total += len(d)
	}
	return total
}

func TestChartPayloadSize(t *testing.T) {
	// The ten providers the Magic deployment charts, per its dataset config.
	providers := []int16{1, 2, 3, 4, 8, 9, 10, 11, 12, 13}
	buildProviderRegistryForTest(t, providers)

	// Every lookback the date-range select offers, against a card whose
	// history reaches back at least that far.
	lookbacks := []int{30, 90, 180, 365, 730, 1825, 3650}

	t.Log("days  providers  labels   payload     shown-at-180d  wasted")
	for _, days := range lookbacks {
		results := syntheticSeries(days, providers, 1)
		earliest := earliestChartedDate(results, timeseries.Lookback(days))
		labels := getDateAxisValues(earliest)
		datasets := chartDatasetsFrom(results, labels)
		total := chartPayloadBytes(labels, datasets)

		shown := 180
		if shown > len(labels) {
			shown = len(labels)
		}
		wasted := 100 * (1 - float64(shown)/float64(len(labels)))
		t.Logf("%4d  %9d  %6d  %8s  %13d  %5.1f%%",
			days, len(datasets), len(labels), humanBytes(total), shown, wasted)
	}
}

// TestChartPayloadDensity checks that sparse history costs less than dense
// history, which is only true since a gap became `null`. A provider quoted one
// day in ten still gets a full-length array, but its nine gaps are now four
// bytes each rather than the thirteen "Number.NaN" cost, so the sparser card -
// which is most of them, on a long window - is the cheaper one. It used to be
// the more expensive one.
func TestChartPayloadDensity(t *testing.T) {
	providers := []int16{1, 2, 3, 4, 8, 9, 10, 11, 12, 13}
	buildProviderRegistryForTest(t, providers)

	const days = 3650
	t.Log("density  payload")
	for _, density := range []float64{1, 0.5, 0.2, 0.1} {
		results := syntheticSeries(days, providers, density)
		earliest := earliestChartedDate(results, timeseries.Lookback(days))
		labels := getDateAxisValues(earliest)
		datasets := chartDatasetsFrom(results, labels)
		t.Logf("%6.0f%%  %8s", density*100, humanBytes(chartPayloadBytes(labels, datasets)))
	}
}

// TestChartPayloadMultiCard sizes a roster chart. Every card contributes one
// full-length array per provider it has data for, and the roster's default
// range is "All", so nothing here is trimmed on the client either.
func TestChartPayloadMultiCard(t *testing.T) {
	providers := []int16{1, 2, 3, 4, 8, 9, 10, 11, 12, 13}
	buildProviderRegistryForTest(t, providers)

	const days = 3650
	results := syntheticSeries(days, providers, 1)
	earliest := earliestChartedDate(results, timeseries.Lookback(days))
	labels := getDateAxisValues(earliest)

	t.Log("cards  datasets  payload")
	for _, n := range []int{1, 2, 5, 10} {
		cards := make([]multiCardInput, n)
		for i := range cards {
			cards[i] = multiCardInput{
				CardID:   fmt.Sprintf("card-%d", i),
				Name:     fmt.Sprintf("Card %d", i),
				Datasets: chartDatasetsFrom(results, labels),
			}
		}
		datasets, _ := mergeMultiCardDatasets(cards)
		t.Logf("%5d  %8d  %8s", n, len(datasets), humanBytes(chartPayloadBytes(labels, datasets)))
	}
}

// BenchmarkChartDatasets is the server-side cost of projecting a fetched
// series onto the axis - the work between the archive answering and the
// template running.
func BenchmarkChartDatasets(b *testing.B) {
	providers := []int16{1, 2, 3, 4, 8, 9, 10, 11, 12, 13}
	storeProviders(providers)
	for _, days := range []int{180, 730, 3650} {
		results := syntheticSeries(days, providers, 1)
		earliest := earliestChartedDate(results, timeseries.Lookback(days))
		labels := getDateAxisValues(earliest)
		b.Run(fmt.Sprintf("%dd", days), func(b *testing.B) {
			for b.Loop() {
				datasets := chartDatasetsFrom(results, labels)
				chartPayloadBytes(labels, datasets)
			}
		})
	}
}

// buildProviderRegistryForTest points the package registry at a fixed provider
// list, so the measurement does not depend on a loaded config.
func buildProviderRegistryForTest(t *testing.T, providers []int16) {
	t.Helper()
	saved := chartProviders()
	t.Cleanup(func() { providerRegistry.Store(&saved) })
	storeProviders(providers)
}

// storeProviders publishes a registry of the given providers.
func storeProviders(providers []int16) {
	var registry []providerDisplay
	for _, p := range providers {
		registry = append(registry, providerDisplay{
			Provider: p, Name: fmt.Sprintf("provider %d", p), Color: "rgb(0,0,0)",
		})
	}
	providerRegistry.Store(&registry)
}

func humanBytes(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// walkSnapshotPrices is the half of a snapshot both games share: which scrapers
// count, how a condition scales a price, which date a scrape lands on. It reads
// the served snapshots and the session registry, so every test here starts from
// keepScrapers, which empties both and puts them back afterwards.

// snapshotVisit is one call walkSnapshotPrices made, flattened for comparison.
type snapshotVisit struct {
	CardID   string
	Dataset  string
	Provider int16
	Date     string
	Price    float64
}

// collectSnapshotVisits runs the walk over the served snapshots and returns
// what it visited, keyed for assertions rather than in visit order.
func collectSnapshotVisits(start time.Time) map[string]snapshotVisit {
	got := map[string]snapshotVisit{}
	walkSnapshotPrices(backend(), currentPrices(), start, func(card *matcher.CardObject, config DatasetConfig, date string, price float64) {
		got[config.PublicName] = snapshotVisit{
			CardID: card.UUID, Dataset: config.PublicName,
			Provider: config.Provider, Date: date, Price: price,
		}
	})
	return got
}

// serveSeller publishes one seller holding a single card at one price.
func serveSeller(shorthand, cardID string, entry mtgban.InventoryEntry, ts time.Time) mtgban.Seller {
	inv := mtgban.InventoryRecord{cardID: []mtgban.InventoryEntry{entry}}
	return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, InventoryTimestamp: &ts,
	})
}

// serveVendor is serveSeller for the buylist side.
func serveVendor(shorthand, cardID string, entry mtgban.BuylistEntry, ts time.Time) mtgban.Vendor {
	bl := mtgban.BuylistRecord{cardID: []mtgban.BuylistEntry{entry}}
	return mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, BuylistTimestamp: &ts,
	})
}

// A dataset claims a scraper by shorthand, on whichever side it named it. The
// same shorthand can be a seller and a vendor at once (CSI and SCG are both),
// and the retail and buylist lists decide which price each dataset gets.
func TestWalkSnapshotPricesMatchesEachSideByShorthand(t *testing.T) {
	ids := nRealUUIDs(t, 1)
	keepScrapers(t)
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZCSI"}, PublicName: "Retail side", Provider: timeseries.ProviderTCGLow},
		{Buylist: []string{"ZZCSI"}, PublicName: "Buylist side", Provider: timeseries.ProviderCSIBuylist},
	})

	now := time.Now()
	withPrices(t,
		[]mtgban.Seller{serveSeller("ZZCSI", ids[0], mtgban.InventoryEntry{Price: 10, Conditions: "NM"}, now)},
		[]mtgban.Vendor{serveVendor("ZZCSI", ids[0], mtgban.BuylistEntry{BuyPrice: 4, Conditions: "NM"}, now)},
	)

	got := collectSnapshotVisits(now)
	if len(got) != 2 {
		t.Fatalf("expected both sides visited, got %+v", got)
	}
	if v := got["Retail side"]; v.Price != 10 || v.Provider != timeseries.ProviderTCGLow {
		t.Errorf("retail visit = %+v, want price 10 on the TCG Low provider", v)
	}
	if v := got["Buylist side"]; v.Price != 4 || v.Provider != timeseries.ProviderCSIBuylist {
		t.Errorf("buylist visit = %+v, want price 4 on the CSI provider", v)
	}
}

// A scraper no dataset names contributes nothing, which is what keeps an
// unconfigured store out of the archive.
func TestWalkSnapshotPricesIgnoresUnclaimedScrapers(t *testing.T) {
	ids := nRealUUIDs(t, 1)
	keepScrapers(t)
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZWANTED"}, PublicName: "Wanted", Provider: timeseries.ProviderTCGLow},
	})

	now := time.Now()
	withPrices(t, []mtgban.Seller{
		serveSeller("ZZWANTED", ids[0], mtgban.InventoryEntry{Price: 3, Conditions: "NM"}, now),
		serveSeller("ZZOTHER", ids[0], mtgban.InventoryEntry{Price: 99, Conditions: "NM"}, now),
	}, nil)

	got := collectSnapshotVisits(now)
	if len(got) != 1 {
		t.Fatalf("only the claimed scraper should be visited, got %+v", got)
	}
	if got["Wanted"].Price != 3 {
		t.Errorf("visited price = %v, want 3 from ZZWANTED", got["Wanted"].Price)
	}
}

// A non-NM price is scaled to its NM equivalent by defaultGradeMap, so a
// played copy doesn't record the card as cheaper than it is.
func TestWalkSnapshotPricesScalesByCondition(t *testing.T) {
	ids := nRealUUIDs(t, 1)
	for _, tc := range []struct {
		conditions mtgban.Condition
		price      float64
		want       float64
	}{
		{"NM", 10, 10},
		{"SP", 10, 12.5},
		{"MP", 10, 16.7},
		{"HP", 10, 25},
		{"PO", 10, 40},
	} {
		t.Run(string(tc.conditions), func(t *testing.T) {
			keepScrapers(t)
			withDatasets(t, []DatasetConfig{
				{Retail: []string{"ZZG"}, PublicName: "Graded", Provider: timeseries.ProviderTCGLow},
			})
			now := time.Now()
			withPrices(t, []mtgban.Seller{serveSeller("ZZG", ids[0],
				mtgban.InventoryEntry{Price: tc.price, Conditions: tc.conditions}, now)}, nil)

			got := collectSnapshotVisits(now)["Graded"]
			// The map's factors are exact decimals but the product is binary
			// floating point, so compare with a tolerance rather than ==.
			if diff := got.Price - tc.want; diff > 0.0001 || diff < -0.0001 {
				t.Errorf("%s price = %v, want %v", tc.conditions, got.Price, tc.want)
			}
		})
	}
}

// A scraper that knows the real NM price of a played copy puts it in
// CustomFields, and that wins over scaling the played price up by a guess.
func TestWalkSnapshotPricesPrefersTheScrapersOwnRetailPrice(t *testing.T) {
	ids := nRealUUIDs(t, 1)
	keepScrapers(t)
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZR"}, PublicName: "Retail", Provider: timeseries.ProviderTCGLow},
	})

	now := time.Now()
	withPrices(t, []mtgban.Seller{serveSeller("ZZR", ids[0], mtgban.InventoryEntry{
		Price:        10, // would scale to 12.50 as SP
		Conditions:   "SP",
		CustomFields: map[string]string{"RetailPrice": "11.25"},
	}, now)}, nil)

	if got := collectSnapshotVisits(now)["Retail"].Price; got != 11.25 {
		t.Errorf("price = %v, want the scraper's own 11.25 rather than the scaled 12.50", got)
	}
}

// The override is for a played copy. An NM entry is already the NM price, so
// the field is ignored rather than allowed to contradict it.
func TestWalkSnapshotPricesKeepsAnNMPriceOverTheOverride(t *testing.T) {
	ids := nRealUUIDs(t, 1)
	keepScrapers(t)
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZR"}, PublicName: "Retail", Provider: timeseries.ProviderTCGLow},
	})

	now := time.Now()
	withPrices(t, []mtgban.Seller{serveSeller("ZZR", ids[0], mtgban.InventoryEntry{
		Price:        10,
		Conditions:   "NM",
		CustomFields: map[string]string{"RetailPrice": "99"},
	}, now)}, nil)

	if got := collectSnapshotVisits(now)["Retail"].Price; got != 10 {
		t.Errorf("price = %v, want 10: the override is for played copies", got)
	}
}

// A zero price is absence, not a free card, so it never reaches the archive.
func TestWalkSnapshotPricesSkipsZeroPrices(t *testing.T) {
	ids := nRealUUIDs(t, 1)
	keepScrapers(t)
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZS"}, PublicName: "Seller", Provider: timeseries.ProviderTCGLow},
		{Buylist: []string{"ZZV"}, PublicName: "Vendor", Provider: timeseries.ProviderCSIBuylist},
	})

	now := time.Now()
	withPrices(t,
		[]mtgban.Seller{serveSeller("ZZS", ids[0], mtgban.InventoryEntry{Price: 0, Conditions: "NM"}, now)},
		[]mtgban.Vendor{serveVendor("ZZV", ids[0], mtgban.BuylistEntry{BuyPrice: 0, Conditions: "NM"}, now)},
	)

	if got := collectSnapshotVisits(now); len(got) != 0 {
		t.Errorf("a zero price should not be visited, got %+v", got)
	}
}

// A store an admin published from an upload lives in memory only. It can carry
// the shorthand of a dataset's real scraper, so the snapshot has to skip it or
// one upload would be written to the archive as that store's price history.
func TestWalkSnapshotPricesSkipsSessionStores(t *testing.T) {
	ids := nRealUUIDs(t, 1)
	keepScrapers(t)
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZSESS"}, PublicName: "Session", Provider: timeseries.ProviderTCGLow},
		{Retail: []string{"ZZREAL"}, PublicName: "Control", Provider: timeseries.ProviderTCGMarket},
	})

	now := time.Now()
	// A normally-served seller on a second dataset is the control: it proves
	// the walk ran and found what it should, so an empty session result is the
	// skip working rather than the setup failing.
	withPrices(t, []mtgban.Seller{serveSeller("ZZREAL", ids[0],
		mtgban.InventoryEntry{Price: 7, Conditions: "NM"}, now)}, nil)

	// Publishing goes through the real hooks, so the session store joins the
	// served sellers exactly as an admin's upload would.
	if _, err := Sessions.Publish(backend(), sessionstore.Retail, sessionInfo("ZZSESS"),
		[]docparse.Entry{{CardID: ids[0], OriginalPrice: 99}}); err != nil {
		t.Fatalf("publishing the session store: %s", err)
	}

	got := collectSnapshotVisits(now)
	if _, stashed := got["Session"]; stashed {
		t.Errorf("a session store was stashed: %+v", got["Session"])
	}
	if got["Control"].Price != 7 {
		t.Errorf("control = %+v, want the served seller's 7: the walk has to have run", got["Control"])
	}
}

// The date is the scrape's, not the run's: a dump that predates today keeps its
// own observation date instead of being recorded as today's price.
func TestWalkSnapshotPricesTakesTheDateFromTheScrape(t *testing.T) {
	ids := nRealUUIDs(t, 1)
	keepScrapers(t)
	withDatasets(t, []DatasetConfig{
		{Retail: []string{"ZZOLD"}, PublicName: "Stale", Provider: timeseries.ProviderTCGLow},
	})

	now := time.Now()
	stale := now.AddDate(0, 0, -3)
	withPrices(t, []mtgban.Seller{serveSeller("ZZOLD", ids[0],
		mtgban.InventoryEntry{Price: 5, Conditions: "NM"}, stale)}, nil)

	want := stale.Format("2006-01-02")
	if got := collectSnapshotVisits(now)["Stale"].Date; got != want {
		t.Errorf("date = %q, want the scrape's own %q", got, want)
	}
}

// A chart request reads the window it is going to draw, so the range asked for
// has to reach the query - but it is a public parameter, and the tier's
// ceiling is what decides how far back anyone may look.
func TestChartWindowClampsToTheTier(t *testing.T) {
	// DevMode without signature checking hands every request the maximum, which
	// would make every case below the same case.
	withSigMode(t, false, true)

	// No signature, so the lookback falls back to its 30-day default.
	for _, tc := range []struct {
		name     string
		want     int
		wantDays int
	}{
		{"a range inside the ceiling is honoured", 7, 7},
		{"a range at the ceiling is honoured", 30, 30},
		{"a wider range is cut to the ceiling", 3650, 30},
		{"no range asks for the ceiling", 0, 30},
		{"and so does a negative one", -1, 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			window, maxDays := chartWindow("", tc.want)
			if window.Days() != tc.wantDays {
				t.Errorf("window = %d days, want %d", window.Days(), tc.wantDays)
			}
			if maxDays != 30 {
				t.Errorf("maxDays = %d, want 30", maxDays)
			}
		})
	}
}

// The chart handler reads the lookback out of the signature itself. How far
// back a chart may reach is a paid grant, so an unsigned one buys nothing: the
// handler has to end up on the 30-day fallback rather than on the ten years the
// caller wrote for itself.
func TestChartLookbackIgnoresAnUnsignedGrant(t *testing.T) {
	withSigMode(t, false, true)

	// Complete enough to get past every check but the HMAC: unexpired, and
	// carrying a Signature field. Without those it would be turned away for
	// being malformed and the test would pass without proving anything.
	forged := base64.StdEncoding.EncodeToString([]byte(url.Values{
		"SearchChartLoopback": {"3650"},
		"UserTier":            {"Legacy"},
		"Expires":             {strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)},
		"Signature":           {"not-a-real-hmac"},
	}.Encode()))

	// The premise: this forgery does buy ten years if it is read unverified,
	// which is what both the query form and the cookie form used to do.
	if _, maxDays := chartWindow(unverifiedSignature(httptest.NewRequest(
		"GET", "/data/chart/ban:1?sig="+url.QueryEscape(forged), nil)), 0); maxDays != 3650 {
		t.Fatalf("the forged signature is not actually a forgery worth testing: it bought %d days unverified", maxDays)
	}

	// Named in the query, the way a link would carry it.
	r := httptest.NewRequest("GET", "/data/chart/ban:1?sig="+url.QueryEscape(forged), nil)
	if sig := verifiedRequestSignature(r); sig != "" {
		t.Errorf("a forged query signature was accepted: %q", sig)
	}
	if _, maxDays := chartWindow(verifiedRequestSignature(r), 0); maxDays != 30 {
		t.Errorf("a forged query signature bought %d days, want the 30-day fallback", maxDays)
	}

	// And in the cookie, the way the page's own fetch would carry it.
	r = httptest.NewRequest("GET", "/data/chart/ban:1", nil)
	r.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: forged})
	if _, maxDays := chartWindow(verifiedRequestSignature(r), 0); maxDays != 30 {
		t.Errorf("a forged cookie signature bought %d days, want the 30-day fallback", maxDays)
	}
}

// The page renders the window the date-range select starts on, so what it
// renders and what the control says have to agree.
func TestDefaultChartRangeMatchesTheSelect(t *testing.T) {
	if defaultChartRange != 180 {
		t.Errorf("defaultChartRange = %d; the dateRange select in search.html starts on 180", defaultChartRange)
	}
}

// The page renders the range the viewer last chose, not the one the select
// happens to start on. Getting this wrong is not a correctness bug, it is a
// chart that draws twice on every load for anyone who ever widened one.
func TestChartInitialRangeFollowsTheViewersChoice(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cookie string
		value  string
		multi  bool
		want   int
	}{
		{"no cookie starts a single chart where its select does", "", "", false, defaultChartRange},
		{"no cookie starts a roster on All", "", "", true, 0},
		{"a saved range is what gets rendered", "SearchChartRange", "1825", false, 1825},
		{"a roster keeps its own saved range", "SearchChartMultiRange", "365", true, 365},
		{"All saved on a roster stays All", "SearchChartMultiRange", "0", true, 0},
		{"the single-card cookie does not steer a roster", "SearchChartRange", "30", true, 0},
		{"nonsense falls back", "SearchChartRange", "twelve", false, defaultChartRange},
		{"and so does a negative", "SearchChartRange", "-5", false, defaultChartRange},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/search?chart=ban:1", nil)
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: tc.cookie, Value: tc.value})
			}
			if got := chartInitialRange(r, tc.multi); got != tc.want {
				t.Errorf("chartInitialRange = %d, want %d", got, tc.want)
			}
		})
	}
}

// Whatever the cookie says, it is still only a request: the tier decides.
func TestChartInitialRangeIsStillClampedToTheTier(t *testing.T) {
	withSigMode(t, false, true)

	r := httptest.NewRequest("GET", "/search?chart=ban:1", nil)
	r.AddCookie(&http.Cookie{Name: "SearchChartRange", Value: "3650"})

	window, maxDays := chartWindow("", chartInitialRange(r, false))
	if window.Days() != 30 || maxDays != 30 {
		t.Errorf("window=%d maxDays=%d, want both cut to the 30-day ceiling", window.Days(), maxDays)
	}
}

func TestChartRangeParam(t *testing.T) {
	for _, tc := range []struct {
		query string
		want  int
	}{
		{"", 0},
		{"?range=90", 90},
		{"?range=0", 0},
		{"?range=-5", 0},
		{"?range=notanumber", 0},
	} {
		r := httptest.NewRequest("GET", "/data/chart/x"+tc.query, nil)
		if got := chartRangeParam(r); got != tc.want {
			t.Errorf("chartRangeParam(%q) = %d, want %d", tc.query, got, tc.want)
		}
	}
}

// A day a provider did not quote has to reach the front-end as a hole in the
// line. It is also most of a long chart, so how it is spelled is most of the
// payload: `null` is what Chart.js reads as a gap, and is four bytes where the
// sentinel string this used to emit was thirteen.
func TestChartPointMarshalsGapsAsNull(t *testing.T) {
	data := []ChartPoint{
		{Price: 12.34, Known: true},
		{},
		{Price: 0, Known: true},
		{Price: 1234.5, Known: true},
	}
	got, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	const want = `[12.34,null,0,1234.5]`
	if string(got) != want {
		t.Errorf("Marshal = %s, want %s", got, want)
	}
}

// The API is a typed response, so what it writes it has to be able to read.
// The quoted form is accepted too: responses carry an hour of cache, so one
// sent before gaps became null can still be read back during a deploy.
func TestChartPointRoundTrips(t *testing.T) {
	want := []ChartPoint{{Price: 12.34, Known: true}, {}, {Price: 0, Known: true}}
	blob, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var got []ChartPoint
	if err := json.Unmarshal(blob, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("round trip gave %+v, want %+v", got, want)
	}

	var legacy []ChartPoint
	if err := json.Unmarshal([]byte(`["12.34","Number.NaN"]`), &legacy); err != nil {
		t.Fatalf("Unmarshal of the quoted form: %v", err)
	}
	if !slices.Equal(legacy, []ChartPoint{{Price: 12.34, Known: true}, {}}) {
		t.Errorf("the quoted form read back as %+v", legacy)
	}
}

// A price of zero is a price, not a gap: a buylist that stops paying for a card
// is a real observation, and drawing it as a hole would hide it.
func TestChartPointKeepsAZeroPrice(t *testing.T) {
	results := map[string]timeseries.ProviderPrices{
		"2026-09-24": {3: 0},
	}
	if got := priceAt(results, "2026-09-24", 3); !got.Known || got.Price != 0 {
		t.Errorf("priceAt = %+v, want a known 0", got)
	}
	if got := priceAt(results, "2026-09-24", 4); got.Known {
		t.Errorf("priceAt for an unquoted provider = %+v, want a gap", got)
	}
	if got := priceAt(results, "2026-09-23", 3); got.Known {
		t.Errorf("priceAt for an unquoted day = %+v, want a gap", got)
	}
}
