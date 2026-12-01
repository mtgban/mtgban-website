package main

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/timeseries"
)

func almostEqual(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestAllEditionsByCategoryCoversAllEditions(t *testing.T) {
	editions := currentDatastore().editions
	if len(editions.AllEditionsKeys) == 0 {
		t.Skip("matcher data not loaded; skipping")
	}
	categorized := 0
	for _, entries := range editions.AllEditionsByCategory {
		categorized += len(entries)
	}
	if categorized != len(editions.AllEditionsKeys) {
		t.Fatalf("AllEditionsByCategory covers %d sets but AllEditionsKeys has %d",
			categorized, len(editions.AllEditionsKeys))
	}
}

func TestAllEditionsByCategoryHasKnownCategories(t *testing.T) {
	editions := currentDatastore().editions
	if len(editions.AllEditionsByCategory) == 0 {
		t.Skip("matcher data not loaded; skipping")
	}
	wanted := []string{"Expansions", "Commander Decks", "Core Sets"}
	for _, w := range wanted {
		if _, ok := editions.AllEditionsByCategory[w]; !ok {
			t.Errorf("expected category %q in AllEditionsByCategory", w)
		}
	}
}

// TestEditionCategoriesTiedOnDateSortByName gives three categories the same
// newest release date and an older one a name that sorts first. Both category
// lists must rank by date, then by name, and do so on every build: the tied
// ones used to come out in map order.
func TestEditionCategoriesTiedOnDateSortByName(t *testing.T) {
	b := &matcher.Backend{Sets: map[string]*matcher.Set{}}
	for _, set := range []*matcher.Set{
		{Code: "EXP", Type: "expansion", ReleaseDate: "2026-11-13"},
		{Code: "CMD", Type: "commander", ReleaseDate: "2026-11-13"},
		{Code: "FUN", Type: "funny", ReleaseDate: "2026-11-13"},
		{Code: "BOX", Type: "box", ReleaseDate: "2017-11-24"},
	} {
		set.Name = set.Code
		set.SealedProduct = []matcher.SealedProduct{{UUID: set.Code + "-box"}}
		b.Sets[set.Code] = set
		b.AllSets = append(b.AllSets, set.Code)
	}

	want := []string{"Commander Decks", "Expansions", "Funny Sets", "Boxed Sets"}
	for range 20 {
		sealed, _ := getSealedEditions(b)
		all, _ := getAllEditionsByCategory(b)
		if !slices.Equal(sealed, want) || !slices.Equal(all, want) {
			t.Fatalf("sealed categories %v, all categories %v, want %v", sealed, all, want)
		}
	}
}

// TestHotlistReducer covers the hotlist rule: keep cards whose current buylist
// price ties or beats every price stored in the window, and report the lowest
// price seen so the UI can show how far it has climbed.
func TestHotlistReducer(t *testing.T) {
	stats := timeseries.AggregatePriceStats{Max: 5, Min: 2, Count: 10}

	cases := []struct {
		name    string
		stats   timeseries.AggregatePriceStats
		current float64
		want    float64
		ok      bool
	}{
		{"current below window max", stats, 4, 0, false},
		{"current matches window max", stats, 5, 2, true},
		{"current beats window max", stats, 6, 2, true},
		{"current zero (not buying)", stats, 0, 0, false},
		{"no data (count zero)", timeseries.AggregatePriceStats{}, 5, 0, false},
		{"flat window", timeseries.AggregatePriceStats{Max: 4, Min: 4, Count: 4}, 4, 4, true},
	}
	for _, tc := range cases {
		got, ok := hotlistReducer(tc.stats, tc.current)
		if ok != tc.ok || !almostEqual(got, tc.want) {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestNewHighReducer covers the new-high rule: keep cards CK pays $3 or more
// for whose current buylist price beats every price before today, and report
// that high.
func TestNewHighReducer(t *testing.T) {
	stats := timeseries.AggregatePriceStats{Max: 6, Min: 2, Count: 30, PriorMax: 5}

	cases := []struct {
		name    string
		stats   timeseries.AggregatePriceStats
		current float64
		want    float64
		ok      bool
	}{
		{"below the prior high", stats, 4, 0, false},
		{"ties the prior high", stats, 5, 0, false},
		{"beats the prior high", stats, 6, 5, true},
		{"not buying", stats, 0, 0, false},
		{"only today's row", timeseries.AggregatePriceStats{Max: 6, Min: 6, Count: 1}, 6, 0, false},
		{"flat window", timeseries.AggregatePriceStats{Max: 4, Min: 4, Count: 30, PriorMax: 4}, 4, 0, false},
		{"under $3", timeseries.AggregatePriceStats{Max: 2.9, Min: 2, Count: 30, PriorMax: 2.5}, 2.9, 0, false},
		{"at $3", timeseries.AggregatePriceStats{Max: 3, Min: 2, Count: 30, PriorMax: 2.5}, 3, 2.5, true},
		{"a few buying days", timeseries.AggregatePriceStats{Max: 6, Min: 2, Count: 5, PriorMax: 5}, 6, 5, true},
	}
	for _, tc := range cases {
		got, ok := newHighReducer(tc.stats, tc.current)
		if ok != tc.ok || !almostEqual(got, tc.want) {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestHighestBuylistPrice covers the absolute-peak metric: it reports stats.Max
// whenever the card has any buying days in the window.
func TestHighestBuylistPrice(t *testing.T) {
	cases := []struct {
		name  string
		stats timeseries.AggregatePriceStats
		want  float64
		ok    bool
	}{
		{"no data", timeseries.AggregatePriceStats{}, 0, false},
		{"single buying day", timeseries.AggregatePriceStats{Max: 7, Min: 7, Count: 1}, 7, true},
		{"flat window", timeseries.AggregatePriceStats{Max: 5, Min: 5, Count: 30}, 5, true},
		{"includes a spike", timeseries.AggregatePriceStats{Max: 100, Min: 2, Count: 31}, 100, true},
	}
	for _, tc := range cases {
		got, ok := highestBuylistPrice(tc.stats, 0)
		if ok != tc.ok || !almostEqual(got, tc.want) {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestGoodBuylistPrice covers the P90 metric. The actual percentile math runs
// in Postgres; this reducer is just a field selector with a sample-count gate,
// so the cases pin the gate boundaries and the field selection.
func TestGoodBuylistPrice(t *testing.T) {
	minSamples := int64(minNumberDays)

	cases := []struct {
		name  string
		stats timeseries.AggregatePriceStats
		want  float64
		ok    bool
	}{
		{"no data", timeseries.AggregatePriceStats{}, 0, false},
		{"one below the minimum", timeseries.AggregatePriceStats{P90: 5, Count: minSamples - 1}, 0, false},
		{"exactly the minimum", timeseries.AggregatePriceStats{P90: 5, Count: minSamples}, 5, true},
		{"well above the minimum", timeseries.AggregatePriceStats{P90: 12, Count: 90}, 12, true},
		// The selector reports P90, not Max — the metric IS the percentile.
		{"reports P90, ignores Max", timeseries.AggregatePriceStats{Max: 100, P90: 5, Count: 30}, 5, true},
	}
	for _, tc := range cases {
		got, ok := goodBuylistPrice(tc.stats, 0)
		if ok != tc.ok || !almostEqual(got, tc.want) {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestCardFilterOnHotlist checks on:hotlist keeps both pills' cards and
// on:newhigh only the new highs.
func TestCardFilterOnHotlist(t *testing.T) {
	prev := infosPtr.Load()
	t.Cleanup(func() { infosPtr.Store(prev) })
	infos := map[string]mtgban.InventoryRecord{
		"hotlist": {"tie": {{Price: 2}}},
		"newhigh": {"new": {{Price: 3}}},
	}
	infosPtr.Store(&infos)

	for _, tc := range []struct {
		card             string
		hotlist, newhigh bool
	}{
		{"tie", true, false},
		{"new", true, true},
		{"none", false, false},
	} {
		co := &matcher.CardObject{Card: matcher.Card{UUID: tc.card}}
		// cardFilterOn reports whether to skip the card.
		if cardFilterOn(currentPrices(), []string{"hotlist"}, co) == tc.hotlist {
			t.Errorf("on:hotlist %s: kept %v, want %v", tc.card, !tc.hotlist, tc.hotlist)
		}
		if cardFilterOn(currentPrices(), []string{"newhigh"}, co) == tc.newhigh {
			t.Errorf("on:newhigh %s: kept %v, want %v", tc.card, !tc.newhigh, tc.newhigh)
		}
	}
}

// sealedCard is one printing in sealedBackend.
type sealedCard struct {
	set, number, name, rarity, released, scryfall string
	foil, reserved, promo                         bool
	border                                        string
	finishes, promoTypes                          []string
}

// sealedBackend is a backend over the sets and printings given: each set's
// type keyed by its code, each printing's release date its own.
func sealedBackend(setTypes map[string]string, cards []sealedCard) *matcher.Backend {
	b := &matcher.Backend{Game: DefaultGame, Sets: map[string]*matcher.Set{}, UUIDs: map[string]*matcher.CardObject{}}
	for code, kind := range setTypes {
		b.Sets[code] = &matcher.Set{Code: code, Name: "Set " + code, Type: kind, ReleaseDate: "2015-01-01"}
		b.AllSets = append(b.AllSets, code)
	}
	for _, c := range cards {
		uuid := c.set + "-" + c.number
		card := matcher.Card{
			UUID: uuid, Name: c.name, Number: c.number, SetCode: c.set, Rarity: c.rarity,
			OriginalReleaseDate: c.released, BorderColor: c.border, Finishes: c.finishes,
			IsReserved: c.reserved, IsPromo: c.promo, PromoTypes: c.promoTypes,
			Identifiers: map[string]string{"scryfallId": c.scryfall},
		}
		b.Sets[c.set].Cards = append(b.Sets[c.set].Cards, card)
		b.UUIDs[uuid] = &matcher.CardObject{Card: card, Foil: c.foil}
		b.AllUUIDs = append(b.AllUUIDs, uuid)
		b.AddName(c.name)
	}
	b.IndexSets()
	b.IndexSetUUIDs()
	return b
}

// inventoryAt lists one entry at each price, keyed by uuid.
func inventoryAt(prices map[string]float64) mtgban.InventoryRecord {
	out := mtgban.InventoryRecord{}
	for id, price := range prices {
		out[id] = []mtgban.InventoryEntry{{Price: price, Conditions: "NM"}}
	}
	return out
}

// buylistAt lists one offer at each price, keyed by uuid.
func buylistAt(prices map[string]float64) mtgban.BuylistRecord {
	out := mtgban.BuylistRecord{}
	for id, price := range prices {
		out[id] = []mtgban.BuylistEntry{{BuyPrice: price, Conditions: "NM"}}
	}
	return out
}

// bulkBuylist is what a card CK does not list is worth to a bulk buyer:
// by rarity and finish, then a promo or a basic land; anything else nothing.
func TestBulkBuylist(t *testing.T) {
	for _, tc := range []struct {
		rarity, name string
		foil, promo  bool
		want         float64
	}{
		{"mythic", "A", false, false, 0.30},
		{"mythic", "A", true, false, 0.25},
		{"rare", "A", false, false, 0.08},
		{"rare", "A", true, false, 0.15},
		{"uncommon", "A", false, false, 0.005},
		{"common", "A", true, false, 0.02},
		{"special", "A", false, true, 0.05},
		{"", "Forest", false, false, 0.01},
		{"", "Forest", true, false, 0.10},
		{"", "A", false, false, 0},
	} {
		co := &matcher.CardObject{Card: matcher.Card{Name: tc.name, Rarity: tc.rarity, IsPromo: tc.promo}, Foil: tc.foil}
		if got := bulkBuylist(co); got != tc.want {
			t.Errorf("%s %s (foil %v, promo %v) = %v, want %v", tc.rarity, tc.name, tc.foil, tc.promo, got, tc.want)
		}
	}
}

// A product of a boxed kind sums its foils with the rest; an expansion keeps
// them apart; categoryOverrides wins over the set's own type; an unknown set
// keeps them apart.
func TestCombineFinish(t *testing.T) {
	b := sealedBackend(map[string]string{
		"CMDA": "commander", "BOXA": "box", "EXPA": "expansion", "PTG": "expansion", "CMB1": "box",
	}, nil)
	for code, want := range map[string]bool{"CMDA": true, "BOXA": true, "EXPA": false, "PTG": true, "CMB1": false, "NOPE": false} {
		if got := combineFinish(b, code); got != want {
			t.Errorf("combineFinish(%s) = %v, want %v", code, got, want)
		}
	}
}

// runRawSetValue sums each set's printings by every source, foils apart in an
// expansion and with the rest in a boxed product. A card CK does not buy
// counts at its bulk price; TCGLow without bulk leaves out a card at the bulk
// price ($2.99) or under. PMEI and gold-bordered cards are not counted.
func TestRunRawSetValue(t *testing.T) {
	b := sealedBackend(map[string]string{"EXPA": "expansion", "BOXA": "box", "PMEI": "promo"}, []sealedCard{
		{set: "EXPA", number: "1", name: "Rare One", rarity: "rare"},
		{set: "EXPA", number: "1f", name: "Rare One", rarity: "rare", foil: true},
		{set: "EXPA", number: "2", name: "Mythic Two", rarity: "mythic"},
		{set: "EXPA", number: "3", name: "Gold Three", rarity: "rare", border: "gold"},
		{set: "EXPA", number: "4", name: "At Bulk Four"},
		{set: "EXPA", number: "5", name: "Over Bulk Five"},
		{set: "BOXA", number: "1f", name: "Box Foil", rarity: "rare", foil: true},
		{set: "PMEI", number: "1", name: "Media Promo", rarity: "rare"},
	})
	tcgLow := inventoryAt(map[string]float64{"EXPA-1": 5, "EXPA-1f": 8, "EXPA-2": 1, "EXPA-3": 100, "EXPA-4": 2.99, "EXPA-5": 3, "BOXA-1f": 4, "PMEI-1": 100})
	tcgDirect := inventoryAt(map[string]float64{"EXPA-1": 4.5, "BOXA-1f": 3.5})
	ck := buylistAt(map[string]float64{"EXPA-1": 2, "EXPA-1f": 3, "EXPA-3": 50, "PMEI-1": 50})
	directNet := buylistAt(map[string]float64{"EXPA-1": 3, "BOXA-1f": 2})

	infos := map[string]mtgban.InventoryRecord{}
	runRawSetValue(b, infos, tcgLow, tcgDirect, ck, directNet)

	want := map[string]map[string]float64{
		"TotalValueByTcgLow":              {"EXPA": 11.99, "BOXA": 4},
		"TotalValueByTcgDirect":           {"EXPA": 4.5, "BOXA": 3.5},
		"TotalValueByTcgLowMinusBulk":     {"EXPA": 8, "BOXA": 4},
		"TotalValueBuylist":               {"EXPA": 2.30, "BOXA": 0.15},
		"TotalValueDirectNet":             {"EXPA": 3, "BOXA": 2},
		"TotalFoilValueByTcgLow":          {"EXPA": 8},
		"TotalFoilValueByTcgDirect":       {},
		"TotalFoilValueByTcgLowMinusBulk": {"EXPA": 8},
		"TotalFoilValueBuylist":           {"EXPA": 3},
		"TotalFoilValueDirectNet":         {},
	}
	if len(infos) != len(want) {
		t.Errorf("infos holds %d keys, want %d", len(infos), len(want))
	}
	for key, sets := range want {
		got := map[string]float64{}
		for code, entries := range infos[key] {
			got[code] = math.Round(entries[0].Price*100) / 100
		}
		if !maps.Equal(got, sets) {
			t.Errorf("%s = %v, want %v", key, got, sets)
		}
	}
}

// A card is listed for a reprint when every printing of it is over two
// years old and priced at $3 or more, at TCGLow or else TCG Market, its
// printings newest first. A printing's foil copy, a second uuid of one
// scryfall printing, reserved cards, promo packs and the oldest sets are
// left out.
func TestGetReprintsGlobal(t *testing.T) {
	recent := time.Now().AddDate(-1, 0, 0).Format("2006-01-02")
	both := []string{"nonfoil", "foil"}
	b := sealedBackend(map[string]string{"OLDA": "expansion", "OLDB": "expansion", "NEWA": "expansion", "LEG": "expansion"}, []sealedCard{
		{set: "OLDA", number: "1", name: "Kept Card", released: "2015-01-01", scryfall: "kept-a", finishes: both},
		{set: "OLDA", number: "1f", name: "Kept Card", released: "2015-01-01", scryfall: "kept-a-foil", finishes: both, foil: true},
		{set: "OLDA", number: "1e", name: "Kept Card", released: "2015-01-01", scryfall: "kept-a"},
		{set: "OLDB", number: "1", name: "Kept Card", released: "2018-01-01", scryfall: "kept-b"},
		{set: "OLDA", number: "2", name: "Cheap Card", released: "2015-01-01", scryfall: "cheap-a"},
		{set: "OLDB", number: "2", name: "Cheap Card", released: "2018-01-01", scryfall: "cheap-b"},
		{set: "OLDA", number: "3", name: "Recent Card", released: "2015-01-01", scryfall: "recent-a"},
		{set: "NEWA", number: "3", name: "Recent Card", released: recent, scryfall: "recent-b"},
		{set: "OLDA", number: "4", name: "Reserved Card", released: "2015-01-01", scryfall: "reserved", reserved: true},
		{set: "OLDA", number: "5", name: "Pack Card", released: "2015-01-01", scryfall: "pack", promoTypes: []string{"promopack"}},
		{set: "LEG", number: "6", name: "Legends Card", released: "1994-06-01", scryfall: "legends"},
		{set: "OLDA", number: "7", name: "Unpriced Card", released: "2015-01-01", scryfall: "unpriced"},
	})
	tcgLow := inventoryAt(map[string]float64{
		"OLDA-1": 10, "OLDA-1f": 99, "OLDA-1e": 99, "OLDA-2": 10, "OLDB-2": 2,
		"OLDA-3": 10, "NEWA-3": 10, "OLDA-4": 50, "OLDA-5": 50, "LEG-6": 50,
	})
	tcgMarket := inventoryAt(map[string]float64{"OLDB-1": 3, "OLDA-1": 1})

	names, reprints := getReprintsGlobal(b, tcgLow, tcgMarket)
	if !slices.Equal(names, []string{"Kept Card"}) || len(reprints) != 1 {
		t.Fatalf("names %v, reprints %v, want Kept Card alone", names, reprints)
	}
	var got []string
	for _, entry := range reprints["Kept Card"] {
		got = append(got, fmt.Sprintf("%s %.0f", entry.UUID, entry.Price))
	}
	if want := []string{"OLDB-1 3", "OLDA-1 10"}; !slices.Equal(got, want) {
		t.Errorf("Kept Card's printings %v, want %v", got, want)
	}
}

// buylistMetrics reads nothing for a store the site does not serve, nor
// without the price archive.
func TestBuylistMetricsNeedItsInputs(t *testing.T) {
	ck := mtgban.NewVendorFromBuylist(buylistAt(map[string]float64{"EXPA-1": 2}), mtgban.ScraperInfo{Shorthand: "CK"})
	b := sealedBackend(map[string]string{"EXPA": "expansion"}, []sealedCard{{set: "EXPA", number: "1", name: "A"}})
	p := fixtureSite(t, b, nil, []mtgban.Vendor{ck}).prices()
	saved := PricesArchiveDB
	t.Cleanup(func() { PricesArchiveDB = saved })
	PricesArchiveDB = nil

	reducers := map[string]buylistReducer{"highest": highestBuylistPrice}
	for _, store := range []string{"NOPE", "CK"} {
		if got := buylistMetrics(b, p, store, reducers); got != nil {
			t.Errorf("%s: %v, want nil", store, got)
		}
	}
}

// A run publishes the set values and the reprints together, reports to the
// job dashboard, and goes on without a catalog dump.
func TestRunSealedAnalysisPublishes(t *testing.T) {
	setTestJobs(t)
	withConfigCopy(t)
	Config().DatastorePath = t.TempDir() + "/allprintings5.json.xz"
	savedInfos, savedReprints, savedCatalog, savedSignals := infosPtr.Load(), reprintsPtr.Load(), tcgCatalogPtr.Load(), ckSignalsPtr.Load()
	t.Cleanup(func() {
		infosPtr.Store(savedInfos)
		reprintsPtr.Store(savedReprints)
		tcgCatalogPtr.Store(savedCatalog)
		ckSignalsPtr.Store(savedSignals)
	})

	b := sealedBackend(map[string]string{"OLDA": "expansion", "OLDB": "expansion"}, []sealedCard{
		{set: "OLDA", number: "1", name: "Kept Card", rarity: "rare", released: "2015-01-01", scryfall: "a"},
		{set: "OLDB", number: "1", name: "Kept Card", rarity: "rare", released: "2018-01-01", scryfall: "b"},
	})
	low := mtgban.NewSellerFromInventory(inventoryAt(map[string]float64{"OLDA-1": 10, "OLDB-1": 4}), mtgban.ScraperInfo{Shorthand: "TCGLow"})
	s := fixtureSite(t, b, []mtgban.Seller{low}, nil)

	s.runSealedAnalysis()

	infos := GetInfos()
	if got := infos["TotalValueByTcgLow"]; len(got) != 2 || got["OLDA"][0].Price != 10 || got["OLDB"][0].Price != 4 {
		t.Errorf("TotalValueByTcgLow = %v, want OLDA 10 and OLDB 4", got)
	}
	names, reprints := GetReprints()
	if !slices.Equal(names, []string{"Kept Card"}) || len(reprints["Kept Card"]) != 2 {
		t.Errorf("reprints %v %v, want Kept Card's two printings", names, reprints)
	}
	if row := jobRow(t, jobSetAnalysis); row.Problem != "" {
		t.Errorf("job row %+v, want no problem reported", row)
	}
	if tcgCatalogPtr.Load() != savedCatalog {
		t.Error("a catalog was published without a catalog dump")
	}
}

// TestSetAnalysisReport flags an analysis on the empty datastore, and on a
// site serving CK's buylist one without a P90.
func TestSetAnalysisReport(t *testing.T) {
	setTestVendors(t, buylistOf("CK", 1, time.Now()))

	card := mtgban.InventoryRecord{"a": {{Price: 1}}}
	loaded := time.Now()
	for _, tc := range []struct {
		name          string
		loadedAt      time.Time
		infos         map[string]mtgban.InventoryRecord
		result, probl string
	}{
		{"found its P90s", loaded, map[string]mtgban.InventoryRecord{"goodP90": card, "hotlist": card}, "1 P90s, 1 90d highs, 0 new highs", ""},
		{"no P90s", loaded, map[string]mtgban.InventoryRecord{}, "0 P90s, 0 90d highs, 0 new highs", "found no P90s"},
		{"before the datastore", time.Time{}, map[string]mtgban.InventoryRecord{}, "0 P90s, 0 90d highs, 0 new highs", "ran before the datastore loaded"},
	} {
		result, problem := setAnalysisReport(currentPrices(), tc.loadedAt, tc.infos)
		if result != tc.result || problem != tc.probl {
			t.Errorf("%s: got %q, %q, want %q, %q", tc.name, result, problem, tc.result, tc.probl)
		}
	}

	setTestVendors(t, buylistOf("SCG", 1, time.Now()))
	if result, problem := setAnalysisReport(currentPrices(), loaded, nil); result != "" || problem != "" {
		t.Errorf("no CK buylist, no P90s: got %q, %q, want nothing", result, problem)
	}
}
