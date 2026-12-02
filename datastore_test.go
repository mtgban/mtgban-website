package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/suggest"
)

// fixtureBackend builds a small in-memory Backend the way a game loader
// would: Sets and UUIDs filed directly, then indexed with the same exported
// builders a loader calls (IndexSets, IndexSetUUIDs, AddName). setCode must
// already be upper case, matching what GetSet looks up. Each cards entry is
// {name, number}; every card also carries a promo type and a finish named
// after the set, so the palette lists have something of this load's own.
func fixtureBackend(setCode, setName, releaseDate string, cards [][2]string) *matcher.Backend {
	b := &matcher.Backend{
		Game:  DefaultGame,
		Sets:  map[string]*matcher.Set{},
		UUIDs: map[string]*matcher.CardObject{},
	}
	set := &matcher.Set{
		Code:          setCode,
		Name:          setName,
		ReleaseDate:   releaseDate,
		Type:          "expansion",
		SealedProduct: []matcher.SealedProduct{{UUID: setCode + "-box"}},
	}
	for _, nameNumber := range cards {
		name, number := nameNumber[0], nameNumber[1]
		card := matcher.Card{
			UUID:        setCode + "-" + number,
			Name:        name,
			Number:      number,
			PlainNumber: number,
			SetCode:     setCode,
			Finish:      strings.ToLower(setCode),
			PromoTypes:  []string{strings.ToLower(setCode)},
		}
		set.Cards = append(set.Cards, card)
		b.UUIDs[card.UUID] = &matcher.CardObject{Card: card}
		b.AllUUIDs = append(b.AllUUIDs, card.UUID)
		b.AddName(name)
	}
	b.Sets[setCode] = set
	b.AllSets = append(b.AllSets, setCode)
	b.AllPromoTypes = []string{strings.ToLower(setCode)}
	b.IndexSets()
	b.IndexSetUUIDs()
	return b
}

// fixtureSite is a private site over b, serving sellers and vendors until
// the test ends (withPrices): real-shaped cards and prices without the
// datastore load, so a feature test runs under MTGBAN_TEST_DATASTORE=off.
// Stores registered later through updateSellers or updateVendors join the
// snapshot and are put back with it.
func fixtureSite(tb testing.TB, b *matcher.Backend, sellers []mtgban.Seller, vendors []mtgban.Vendor) *site {
	tb.Helper()
	s := newSite()
	s.ds.Store(s.newDatastore(b, time.Now()))
	sitePrices(tb, s, sellers, vendors)
	return s
}

// TestDatastorePublishSwapsEverySnapshotAtOnce publishes two small, distinct
// fixture backends in turn and checks that every derived snapshot - numbers,
// editions, names and the palette lists - describes the same load as the
// backend and loadedAt after each publish. A builder that reads the live
// datastore instead of the b it was handed indexes the previous load
// instead; this test catches it.
func TestDatastorePublishSwapsEverySnapshotAtOnce(t *testing.T) {
	fixtureA := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{
		{"Fixture Card Alpha", "1"},
		{"Fixture Card Alpha Two", "2"},
	})
	fixtureB := fixtureBackend("FIXTUREB", "Fixture Edition Beta", "2021-06-15", [][2]string{
		{"Fixture Card Beta", "3"},
		{"Fixture Card Beta Two", "4"},
	})
	loadedA := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	loadedB := time.Date(2021, 6, 15, 0, 0, 0, 0, time.UTC)

	// A private site, not testSite: publishing twice here must not leak
	// into any other test.
	s := newSite()
	s.ds.Store(s.newDatastore(fixtureA, loadedA))
	assertDatastoreDescribesLoad(t, s, "FIXTUREA", "1", "fixture card alpha", loadedA)

	s.ds.Store(s.newDatastore(fixtureB, loadedB))
	assertDatastoreDescribesLoad(t, s, "FIXTUREB", "3", "fixture card beta", loadedB)
}

// assertDatastoreDescribesLoad checks that the backend, numbers, editions,
// names and the palette lists of s's currently published datastore all
// resolve to the load named by setCode/number/namePrefix, rather than some
// other one.
func assertDatastoreDescribesLoad(t *testing.T, s *site, setCode, number, namePrefix string, loadedAt time.Time) {
	t.Helper()
	ds := s.datastore()
	wantUUID := setCode + "-" + number

	_, err := ds.backend.GetSet(setCode)
	if err != nil {
		t.Errorf("backend: GetSet(%q) = %v, want this load's own set", setCode, err)
	}

	uuids, ok := numberSeedUUIDs(ds.numbers, []FilterElem{{Name: "number", Values: []string{number}}})
	if !ok || !slices.Contains(uuids, wantUUID) {
		t.Errorf("numbers: seeding %q gave %v, want to find %q", number, uuids, wantUUID)
	}

	// Every edition view a load can appear in - getAllEditions,
	// getTreeEditions, getAllEditionsByCategory and getSealedEditions
	// each build their own, and newEditionsSnapshot itself reads
	// GetUUIDs directly - so a builder that reads the wrong backend
	// has nowhere to hide.
	editions := ds.editions
	var codes []string
	for _, entries := range [][]EditionEntry{
		{editions.AllEditionsMap[setCode]},
		editions.TreeEditionsMap[setCode],
		editions.AllEditionsByCategory["Expansions"],
		editions.SealedEditionsList["Expansions"],
	} {
		for _, entry := range entries {
			codes = append(codes, entry.Code)
		}
	}
	if !slices.Equal(codes, slices.Repeat([]string{setCode}, 4)) || editions.TotalUnique != len(ds.backend.GetUUIDs()) {
		t.Errorf("editions: views name %v over %d printings, want only %q", codes, editions.TotalUnique, setCode)
	}

	matches := ds.names.Matches(suggest.Fold(namePrefix), false)
	if len(matches) == 0 {
		t.Errorf("names: %q did not match this load's own name", namePrefix)
	}

	// The fixture gives each load a promo type and a finish named after its
	// set, so each palette list has one entry that says which load it is.
	for _, list := range []struct {
		serve     func(http.ResponseWriter, *http.Request)
		key, want string
	}{
		{s.palette.Sets, "code", setCode},
		{s.palette.Promos, "value", strings.ToLower(setCode)},
		{s.palette.Finishes, "value", strings.ToLower(setCode)},
	} {
		rec := httptest.NewRecorder()
		list.serve(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		var entries []map[string]any
		err = json.Unmarshal(rec.Body.Bytes(), &entries)
		if err != nil || len(entries) != 1 || entries[0][list.key] != list.want {
			t.Errorf("palette: listed %s, want only %q", rec.Body.Bytes(), list.want)
		}
	}

	if !ds.loadedAt.Equal(loadedAt) {
		t.Errorf("loadedAt = %v, want %v", ds.loadedAt, loadedAt)
	}
}

// A card row carries its own set symbol and TCG id in the page data it was
// given, so drawing it reads no datastore.
func TestCardRowKeepsItsDatastoreAcrossAReload(t *testing.T) {
	a := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}})
	a.Sets["FIXTUREA"].Symbol = "https://example.test/fixturea.webp"
	a.UUIDs["FIXTUREA-1"].Identifiers = map[string]string{"tcgplayerProductId": "4242"}
	card := uuid2card(a, currentPrices(), "FIXTUREA-1", false, nil)

	metadata := map[string]GenericCard{"FIXTUREA-1": card}
	search := PageVars{
		SearchVars: SearchVars{
			SearchRan:   true,
			AllKeys:     []string{"FIXTUREA-1"},
			SearchQuery: card.Name,
		},
		CardHashes: []string{"FIXTUREA-1"},
		Metadata:   metadata,
	}
	for _, page := range []string{"search.html", "mobile/search.html"} {
		if out := renderSearch(t, page, search); !strings.Contains(out, `src="https://example.test/fixturea.webp"`) {
			t.Errorf("%s: the row lost its set symbol to the datastore published after it was built", page)
		}
	}

	out := renderArbit(t, PageVars{ScraperShort: "TCGPlayer", UserNav: &NavElem{}, Metadata: metadata,
		Arb: []Arbitrage{{Name: "CK", Key: "CK", Arbit: []mtgban.ArbitEntry{{CardID: "FIXTUREA-1"}}}}})
	for _, want := range []string{`data-load-tcgid="4242"`, `1-4242||`} {
		if !strings.Contains(out, want) {
			t.Errorf("arbit.html does not carry %s", want)
		}
	}
}

// TestEmptyDatastoreServesPaletteListsUncached pins what a request gets
// before the first load completes: a backend with no cards, and every
// palette list empty and marked no-store, per the pre-stored datastore's
// nil palette snapshot.
func TestEmptyDatastoreServesPaletteListsUncached(t *testing.T) {
	// A private site, not testSite: this wants the state before anything
	// has published, which testSite left behind in TestMain.
	s := newSite()
	cards := s.datastore().backend.GetUUIDs()
	if len(cards) != 0 {
		t.Errorf("before the first load the backend held %d cards", len(cards))
	}
	for _, serve := range []func(http.ResponseWriter, *http.Request){
		s.palette.Sets, s.palette.Promos, s.palette.Finishes,
	} {
		rec := httptest.NewRecorder()
		serve(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Body.String() != "[]" {
			t.Errorf("before the first load a palette list answered %q, %s",
				rec.Header().Get("Cache-Control"), rec.Body.Bytes())
		}
	}
}

// The card builder reads the snapshot it is handed, not the published one:
// a snapshot whose SYP, Stocks and TCGplayer stores the published one lacks
// shows in the card, and the published one shows none of it.
func TestCardBuilderReadsTheSnapshotItIsHanded(t *testing.T) {
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}})
	withPrices(t, []mtgban.Seller{}, []mtgban.Vendor{})

	syp := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
		"FIXTUREA-1": {{BuyPrice: 1, Conditions: "NM"}},
	}, mtgban.ScraperInfo{Shorthand: "SYP"})
	stocks := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"FIXTUREA-1": {{Price: 1, Conditions: "NM", URL: "https://example.test/stocks"}},
	}, mtgban.ScraperInfo{Shorthand: "STKS"})
	tcgLow := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"FIXTUREA-1": {{Price: 1, Conditions: "NM", OriginalID: "4242"}},
	}, mtgban.ScraperInfo{Shorthand: "TCGLow"})
	p := newPrices(nil, []mtgban.Seller{stocks, tcgLow}, []mtgban.Vendor{syp}, scraperIndex{})

	card := uuid2card(b, p, "FIXTUREA-1", false, nil)
	if !card.SypList || card.StocksURL != "https://example.test/stocks" || card.TCGId != "4242" {
		t.Errorf("handed a snapshot, the card read elsewhere: syp %v, stocks %q, tcg id %q", card.SypList, card.StocksURL, card.TCGId)
	}
	plain := uuid2card(b, currentPrices(), "FIXTUREA-1", false, nil)
	if plain.SypList || plain.StocksURL != "" || plain.TCGId != "" {
		t.Errorf("handed the published snapshot, the card read the other: syp %v, stocks %q, tcg id %q", plain.SypList, plain.StocksURL, plain.TCGId)
	}
}

// benchCards returns a fixed prefix of the uuid index. Load sorts that
// index, so every run measures the same cards in the same order.
func benchCards(b *testing.B, n int) []string {
	skipWithoutDatastore(b)
	all := backend().GetUUIDs()
	return all[:min(n, len(all))]
}

// keptCards holds the escaping benchmark's result past the iteration that
// produced it, so the lookups below cannot be optimised away.
var keptCards []*matcher.CardObject

// The lookup on its own: the price every card-driven page pays per card.
func BenchmarkGetUUID(b *testing.B) {
	uuids := benchCards(b, 10000)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		co, err := backend().GetUUID(uuids[i%len(uuids)])
		if err != nil {
			b.Fatal(err)
		}
		if co.UUID == "" {
			b.Fatal("empty card")
		}
	}
}

// The same lookup where the result outlives the call. This is the shape
// anything collecting cards has - page data, a filter fed through an
// interface - so it separates the copy cost from the escape cost.
func BenchmarkGetUUIDEscaping(b *testing.B) {
	uuids := benchCards(b, 10000)
	const pageSize = 60
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		kept := make([]*matcher.CardObject, 0, pageSize)
		for j := 0; j < pageSize; j++ {
			co, err := backend().GetUUID(uuids[(i*pageSize+j)%len(uuids)])
			if err != nil {
				continue
			}
			kept = append(kept, co)
		}
		if len(kept) == 0 {
			b.Fatal("no cards kept")
		}
		keptCards = kept
	}
}

// uuid2card renders one card tile, and runs once per result on a page.
func BenchmarkUUID2Card(b *testing.B) {
	uuids := benchCards(b, 10000)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		uuid2card(backend(), currentPrices(), uuids[i%len(uuids)], false, nil)
	}
}

// searchAndFilter walks the candidate pool looking up every card it
// tests, which makes it the heaviest datastore consumer the site has.
// The three queries cover the seeding paths it can take: a filter with
// no index behind it, an edition filter served from the set index, and a
// numeric comparison over the whole pool.
func BenchmarkSearchAndFilter(b *testing.B) {
	skipWithoutDatastore(b)
	for _, query := range []string{"r:mythic", "s:MH2", "cn>300"} {
		b.Run(query, func(b *testing.B) {
			config := parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				out, err := searchAndFilter(currentDatastore(), currentPrices(), config)
				if err != nil {
					b.Fatal(err)
				}
				if len(out) == 0 {
					b.Fatalf("%s returned nothing", query)
				}
			}
		})
	}
}

// The datastore's day is its object's, UTC, when the site knows it and the
// load's otherwise; a reload of the same object leaves it where it was.
func TestDatastoreMatchDay(t *testing.T) {
	west := time.FixedZone("west", -5*3600)
	modified := time.Date(2026, 12, 1, 23, 30, 0, 0, west) // 04:30 UTC on the 2nd
	loaded := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	known := &datastore{loadedAt: loaded, modified: modified}
	if want := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC); !known.matchDay().Equal(want) {
		t.Errorf("known object: %v, want its UTC day %v", known.matchDay(), want)
	}
	reload := &datastore{loadedAt: loaded.Add(72 * time.Hour), modified: modified}
	if !reload.matchDay().Equal(known.matchDay()) {
		t.Errorf("a reload of the same object moved the day from %v to %v", known.matchDay(), reload.matchDay())
	}
	unknown := &datastore{loadedAt: time.Date(2026, 12, 5, 23, 30, 0, 0, west)}
	if want := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC); !unknown.matchDay().Equal(want) {
		t.Errorf("unknown object: %v, want the load's UTC day %v", unknown.matchDay(), want)
	}
}
