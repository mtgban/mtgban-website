package ebaylistings

import (
	"fmt"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/mtgban/go-mtgban/matcher"
)

var (
	testNow  = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	testSlab = Slab{Grader: "PSA", Grade: 10, Label: "base"}
)

func testStore(listings ...Listing) *Store {
	s := &Store{}
	s.Publish(&Snapshot{
		Game: "Pokemon",
		Cards: map[string]map[Slab]*Group{
			"card-1": {testSlab: {Listings: listings, Total: len(listings) + 3}},
		},
		Loaded: testNow,
	})
	return s
}

// forSlab is what For answers for one slab of a card.
func forSlab(s *Store, game string, live []string, cardID string, slab Slab, maxAge time.Duration) (Group, bool) {
	g, ok := s.For(game, live, cardID, maxAge, testNow)[slab]
	return g, ok
}

func TestForOnAnEmptyStore(t *testing.T) {
	var s Store
	if got := s.For("Pokemon", []string{"Pokemon"}, "card-1", DefaultMaxAge, testNow); got != nil {
		t.Errorf("got %v from an empty store", got)
	}
}

func TestForAnswersNothingWhenTheGameIsNotLive(t *testing.T) {
	s := testStore(Listing{ItemID: "a", SeenAt: testNow})
	for _, live := range [][]string{nil, {}, {"Lorcana"}} {
		if _, ok := forSlab(s, "Pokemon", live, "card-1", testSlab, DefaultMaxAge); ok {
			t.Errorf("answered with live %v", live)
		}
	}
	if _, ok := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, DefaultMaxAge); !ok {
		t.Error("no answer when the game is live")
	}
	if _, ok := forSlab(s, "Lorcana", []string{"Lorcana"}, "card-1", testSlab, DefaultMaxAge); ok {
		t.Error("answered for a game the snapshot does not hold")
	}
	if _, ok := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-2", testSlab, DefaultMaxAge); ok {
		t.Error("answered for an unknown card")
	}
	if _, ok := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", Slab{Grader: "PSA", Grade: 9}, DefaultMaxAge); ok {
		t.Error("answered for an unknown slab")
	}
}

func TestForLeavesOutListingsPastTheMaximumAge(t *testing.T) {
	s := testStore(
		Listing{ItemID: "fresh", SeenAt: testNow.Add(-time.Hour)},
		Listing{ItemID: "edge", SeenAt: testNow.Add(-DefaultMaxAge)},
		Listing{ItemID: "stale", SeenAt: testNow.Add(-DefaultMaxAge - time.Second)},
	)
	g, ok := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, DefaultMaxAge)
	if !ok || len(g.Listings) != 2 || g.Listings[0].ItemID != "fresh" || g.Listings[1].ItemID != "edge" {
		t.Fatalf("got %v, %v", g, ok)
	}
	if g.Total != 5 {
		t.Errorf("Total %d, want the snapshot's 6 less the one left out", g.Total)
	}
	if _, ok := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, time.Minute); ok {
		t.Error("a group left empty was returned")
	}
}

func TestForDoesNotReorder(t *testing.T) {
	// Not sorted by price on purpose: the snapshot's order is the answer's.
	s := testStore(
		Listing{ItemID: "c", Price: 30, SeenAt: testNow},
		Listing{ItemID: "a", Price: 10, SeenAt: testNow.Add(-DefaultMaxAge * 2)},
		Listing{ItemID: "b", Price: 20, SeenAt: testNow},
	)
	g, _ := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, DefaultMaxAge)
	if len(g.Listings) != 2 || g.Listings[0].ItemID != "c" || g.Listings[1].ItemID != "b" {
		t.Fatalf("got %v", g.Listings)
	}
	// The copy is the caller's: changing it leaves the snapshot alone.
	g.Listings[0].ItemID = "changed"
	again, _ := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, DefaultMaxAge)
	if again.Listings[0].ItemID != "c" {
		t.Error("the answer shares memory with the snapshot")
	}
}

// Total is the snapshot's count less the held listings left out for age, so
// "N more" does not promise listings the page will not draw.
func TestForSubtractsListingsLeftOutForAge(t *testing.T) {
	var ls []Listing
	for i := range 25 {
		seen := testNow
		if i < 5 {
			seen = testNow.Add(-2 * DefaultMaxAge)
		}
		ls = append(ls, Listing{ItemID: fmt.Sprint(i), SeenAt: seen})
	}
	s := &Store{}
	s.Publish(&Snapshot{Game: "Pokemon", Cards: map[string]map[Slab]*Group{"card-1": {testSlab: {Listings: ls, Total: 40}}}})
	g, ok := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, DefaultMaxAge)
	if !ok || len(g.Listings) != 20 || g.Total != 35 {
		t.Errorf("got %d listings, Total %d, want 20 and 35", len(g.Listings), g.Total)
	}
}

// A Total below the listings returned is raised to them.
func TestForNeverAnswersATotalBelowItsListings(t *testing.T) {
	s := &Store{}
	s.Publish(&Snapshot{Game: "Pokemon", Cards: map[string]map[Slab]*Group{"card-1": {testSlab: {
		Listings: []Listing{{ItemID: "a", SeenAt: testNow}, {ItemID: "b", SeenAt: testNow}, {ItemID: "c", SeenAt: testNow.Add(-2 * DefaultMaxAge)}},
		Total:    1,
	}}}})
	if g, _ := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, DefaultMaxAge); len(g.Listings) != 2 || g.Total != 2 {
		t.Errorf("got %d listings, Total %d, want 2 and 2", len(g.Listings), g.Total)
	}
}

// For answers every slab of the card with a listing within the age, each as
// held, whatever its grade or label; a slab left with none is not answered,
// and a card left with none is nil.
func TestForAnswersEverySlabOfTheCard(t *testing.T) {
	odd := Slab{Grader: "CGC", Grade: 9.25, Label: "Something New"}
	aged := Slab{Grader: "BGS", Grade: 9.5}
	s := &Store{}
	s.Publish(&Snapshot{Game: "Pokemon", Cards: map[string]map[Slab]*Group{"card-1": {
		testSlab: {Listings: []Listing{{ItemID: "a", SeenAt: testNow}}, Total: 1},
		odd:      {Listings: []Listing{{ItemID: "b", SeenAt: testNow}}, Total: 4},
		aged:     {Listings: []Listing{{ItemID: "c", SeenAt: testNow.Add(-2 * DefaultMaxAge)}}, Total: 1},
	}}})
	got := s.For("Pokemon", []string{"Pokemon"}, "card-1", DefaultMaxAge, testNow)
	if len(got) != 2 || got[testSlab].Listings[0].ItemID != "a" || got[odd].Listings[0].ItemID != "b" || got[odd].Total != 4 {
		t.Errorf("got %v", got)
	}
	if _, found := got[aged]; found {
		t.Error("a slab with every listing past the age is answered")
	}
	if got := s.For("Pokemon", []string{"Pokemon"}, "card-1", time.Nanosecond, testNow.Add(time.Hour)); got != nil {
		t.Errorf("a card with no listing within the age answered %v", got)
	}
}

func TestForWithoutAMaximumAgeUsesTheDefault(t *testing.T) {
	s := testStore(
		Listing{ItemID: "fresh", SeenAt: testNow.Add(-time.Hour)},
		Listing{ItemID: "stale", SeenAt: testNow.Add(-DefaultMaxAge - time.Hour)},
	)
	for _, age := range []time.Duration{0, -time.Hour} {
		g, ok := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, age)
		if !ok || len(g.Listings) != 1 || g.Listings[0].ItemID != "fresh" {
			t.Errorf("maxAge %v: got %v, %v", age, g, ok)
		}
	}
}

func TestPublishReplacesTheEarlierSnapshot(t *testing.T) {
	s := testStore(Listing{ItemID: "old", SeenAt: testNow})
	s.Publish(&Snapshot{Game: "Pokemon", Cards: map[string]map[Slab]*Group{
		"card-1": {testSlab: {Listings: []Listing{{ItemID: "new", SeenAt: testNow}}, Total: 1}},
	}})
	g, ok := forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, DefaultMaxAge)
	if !ok || len(g.Listings) != 1 || g.Listings[0].ItemID != "new" {
		t.Errorf("got %v, %v", g, ok)
	}
}

// Readers and a publisher at once; meaningful under -race.
func TestForWhileAnotherPublishes(t *testing.T) {
	s := testStore(Listing{ItemID: "a", SeenAt: testNow})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				forSlab(s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, DefaultMaxAge)
			}
		})
	}
	wg.Go(func() {
		for range 200 {
			s.Publish(&Snapshot{Game: "Pokemon", Cards: map[string]map[Slab]*Group{
				"card-1": {testSlab: {Listings: []Listing{{ItemID: "b", SeenAt: testNow}}, Total: 1}},
			}})
		}
	})
	wg.Wait()
}

func backendOf(t *testing.T) *matcher.Backend {
	t.Helper()
	return &matcher.Backend{Game: matcher.GamePokemon}
}

func TestDropIfStale(t *testing.T) {
	b, other := backendOf(t), backendOf(t)
	hold := func(s *Store, newest time.Time, held *matcher.Backend) {
		s.Publish(&Snapshot{Game: "Pokemon", Newest: newest, Backend: weak.Make(held),
			Cards: map[string]map[Slab]*Group{"card-1": {testSlab: {Total: 1}}}})
	}
	var empty Store
	if empty.DropIfStale(testNow, DefaultMaxAge, b) || empty.HeldCards() != 0 {
		t.Error("dropped from an empty store")
	}
	for _, tc := range []struct {
		name   string
		newest time.Time
		held   *matcher.Backend
		want   bool
	}{
		{"young, same backend", testNow.Add(-time.Hour), b, false},
		{"old, same backend", testNow.Add(-DefaultMaxAge - time.Minute), b, true},
		{"young, another backend", testNow.Add(-time.Hour), other, true},
	} {
		var s Store
		hold(&s, tc.newest, tc.held)
		if got := s.DropIfStale(testNow, DefaultMaxAge, b); got != tc.want {
			t.Errorf("%s: dropped %v, want %v", tc.name, got, tc.want)
		}
		if held := s.HeldCards(); (held == 0) != tc.want {
			t.Errorf("%s: %d cards held after", tc.name, held)
		}
		if _, ok := forSlab(&s, "Pokemon", []string{"Pokemon"}, "card-1", testSlab, DefaultMaxAge); ok && tc.want {
			t.Errorf("%s: still served after the drop", tc.name)
		}
	}
	// A snapshot with no backend recorded is of no datastore.
	var s Store
	s.Publish(&Snapshot{Game: "Pokemon", Newest: testNow, Cards: map[string]map[Slab]*Group{"c": {}}})
	if !s.DropIfStale(testNow, DefaultMaxAge, b) {
		t.Error("kept a snapshot of no backend")
	}
}
