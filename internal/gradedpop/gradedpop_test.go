package gradedpop

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
)

var now = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

// matchFixture knows two printings of product 1, and product 3 as the card
// product 1's Holofoil is.
func matchFixture(productID int64, printing string) string {
	switch {
	case productID == 1 && printing == "Holofoil", productID == 3:
		return "holo"
	case productID == 1 && printing == "Reverse Holofoil":
		return "reverse"
	}
	return ""
}

func row(product int64, printing, grader string, grade float64, label string, count int) Row {
	return Row{ProductID: product, Printing: printing, Grader: grader, Grade: grade, Label: label, Count: count, PulledAt: now}
}

// TestBuild pins which count is filed under which card and slab, and what is
// left out: a count on the wrong slab is worse than none.
func TestBuild(t *testing.T) {
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	for _, tc := range []struct {
		name          string
		rows          []Row
		want          map[string]map[mtgban.Slab]int
		kept, skipped int
	}{
		{"printings apart", []Row{row(1, "Holofoil", "PSA", 10, "", 1715), row(1, "Reverse Holofoil", "PSA", 10, "", 3)},
			map[string]map[mtgban.Slab]int{"holo": {psa10: 1715}, "reverse": {psa10: 3}}, 2, 0},
		{"labels apart", []Row{row(1, "Holofoil", "BGS", 10, "blackLabel", 5), row(1, "Holofoil", "BGS", 10, "pristine", 25)},
			map[string]map[mtgban.Slab]int{"holo": {
				{Grader: "BGS", Score: 10, Label: "Black Label"}: 5,
				{Grader: "BGS", Score: 10, Label: "Pristine"}:    25,
			}}, 2, 0},
		{"grader in any case", []Row{row(1, "Holofoil", "psa", 10, "gemMint", 9)},
			map[string]map[mtgban.Slab]int{"holo": {psa10: 9}}, 1, 0},
		{"unknown label", []Row{row(1, "Holofoil", "CGC", 10, "unsure", 9)}, nil, 0, 1},
		{"unknown grader", []Row{row(1, "Holofoil", "XYZ", 10, "", 9)}, nil, 0, 1},
		{"unknown card", []Row{row(2, "Holofoil", "PSA", 10, "", 9)}, nil, 0, 1},
		{"no such grade", []Row{row(1, "Holofoil", "PSA", 0, "", 9), row(1, "Holofoil", "PSA", 9.7, "", 9)}, nil, 0, 2},
		{"two products agree", []Row{row(1, "Holofoil", "PSA", 10, "", 9), row(3, "Holofoil", "PSA", 10, "", 9)},
			map[string]map[mtgban.Slab]int{"holo": {psa10: 9}}, 2, 0},
		{"two products disagree", []Row{row(1, "Holofoil", "PSA", 10, "", 9), row(3, "Holofoil", "PSA", 10, "", 8), row(1, "Holofoil", "PSA", 9, "", 4)},
			map[string]map[mtgban.Slab]int{"holo": {{Grader: "PSA", Score: 9}: 4}}, 1, 2},
	} {
		cards, kept, skipped := build(tc.rows, matchFixture)
		if kept != tc.kept || skipped != tc.skipped {
			t.Errorf("%s: kept %d, left out %d, want %d and %d", tc.name, kept, skipped, tc.kept, tc.skipped)
		}
		if len(cards) != len(tc.want) {
			t.Errorf("%s: %d cards, want %d", tc.name, len(cards), len(tc.want))
		}
		for cardID, want := range tc.want {
			got := map[mtgban.Slab]int{}
			for slab, count := range cards[cardID] {
				got[slab] = count.Copies
			}
			if !maps.Equal(got, want) {
				t.Errorf("%s: %s has %v, want %v", tc.name, cardID, got, want)
			}
		}
	}
}

// fixtureStore is a store whose loads resolve cards as matchFixture does.
func fixtureStore() *Store {
	return &Store{Matcher: func(*matcher.Backend) func(int64, string) string { return matchFixture }}
}

// fakeSource answers what it holds and counts the asks and the full reads.
type fakeSource struct {
	newest sql.NullTime
	err    error
	rows   []Row
	reads  int
	game   string
	// asked counts the newest pull's asks, newestGame is the last one's game.
	asked      int
	newestGame string
}

func (f *fakeSource) Newest(_ context.Context, game string) (sql.NullTime, error) {
	f.asked++
	f.newestGame = game
	return f.newest, f.err
}

func (f *fakeSource) Rows(_ context.Context, game string) ([]Row, error) {
	f.reads++
	f.game = game
	return f.rows, nil
}

// one is src as the only source, for Pokemon.
func one(src Source) []Named {
	return []Named{{Name: "pokemonpricetracker", Source: src, Game: "Pokemon"}}
}

// TestLoad pins when a load reads the table: once per pull and card index, and
// not while there is no table, which is no failure of the job's.
func TestLoad(t *testing.T) {
	ctx := context.Background()
	b, other := &matcher.Backend{}, &matcher.Backend{Game: matcher.GameMagic}
	s := &Store{}
	src := &fakeSource{err: &pq.Error{Code: "42P01"}}
	result, problem := s.Load(ctx, "Pokemon", one(src), b, now)
	if !strings.Contains(result, tableMissingNote) || problem != "" || src.reads != 0 {
		t.Errorf("no table: %q, %q after %d reads", result, problem, src.reads)
	}
	src.err = errors.New("down")
	_, problem = s.Load(ctx, "Pokemon", one(src), b, now)
	if !strings.Contains(problem, "down") {
		t.Errorf("a failed read: problem %q", problem)
	}
	src.err, src.newest = nil, sql.NullTime{Time: now, Valid: true}
	for _, tc := range []struct {
		name  string
		b     *matcher.Backend
		pull  time.Time
		reads int
	}{
		{"first", b, now, 1},
		{"nothing new", b, now, 1},
		{"another card index", other, now, 2},
		{"a newer pull", other, now.Add(time.Hour), 3},
	} {
		src.newest.Time = tc.pull
		_, problem = s.Load(ctx, "Pokemon", one(src), tc.b, now)
		if problem != "" || src.reads != tc.reads {
			t.Errorf("%s: %d reads, want %d, problem %q", tc.name, src.reads, tc.reads, problem)
		}
	}
}

// TestLoadReports pins what the job is told: a problem is cleared by the next
// good check, and a load that would leave the page with less is one.
func TestLoadReports(t *testing.T) {
	ctx := context.Background()
	b := &matcher.Backend{Game: matcher.GamePokemon}
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	s := &Store{}
	s.Publish("Pokemon", map[string]map[mtgban.Slab]Count{"holo": {psa10: {Copies: 1715, PulledAt: now}}}, now, b)
	src := &fakeSource{}
	unmatched := []Row{row(2, "Holofoil", "PSA", 10, "", 9)}
	for _, tc := range []struct {
		name            string
		err             error
		pull            time.Time
		rows            []Row
		at              time.Time
		result, problem string
		reads           int
	}{
		{"down", errors.New("down"), now, nil, now, "", "down", 0},
		{"up again, nothing new", nil, now, nil, now, "are the newest", "", 0},
		{"still nothing new", nil, now, nil, now, "", "", 0},
		{"a pull that matches nothing", nil, now.Add(time.Hour), unmatched, now, "", "none of 1", 1},
		{"a pull with no rows", nil, now.Add(time.Hour), nil, now, "", "none of 0", 2},
		{"no pull for too long", nil, now, nil, now.Add(StaleAfter + time.Second), "", "no new population counts since December 26, 2026", 2},
	} {
		src.err, src.rows, src.newest = tc.err, tc.rows, sql.NullTime{Time: tc.pull, Valid: true}
		result, problem := s.Load(ctx, "Pokemon", one(src), b, tc.at)
		if (result == "") != (tc.result == "") || !strings.Contains(result, tc.result) {
			t.Errorf("%s: result %q, want %q", tc.name, result, tc.result)
		}
		if (problem == "") != (tc.problem == "") || !strings.Contains(problem, tc.problem) {
			t.Errorf("%s: problem %q, want %q", tc.name, problem, tc.problem)
		}
		if got := s.For("Pokemon", "holo")[psa10].Copies; got != 1715 || src.reads != tc.reads {
			t.Errorf("%s: holds %d after %d reads, want 1715 after %d", tc.name, got, src.reads, tc.reads)
		}
	}
}

// TestFor pins that a count shows however old it is, and one of another game
// does not.
func TestFor(t *testing.T) {
	psa10, psa9 := mtgban.Slab{Grader: "PSA", Score: 10}, mtgban.Slab{Grader: "PSA", Score: 9}
	s := &Store{}
	if got := s.For("Pokemon", "holo"); got != nil {
		t.Errorf("an empty store answers %v", got)
	}
	s.cur.Store(&snapshot{game: "Pokemon", cards: map[string]map[mtgban.Slab]Count{"holo": {
		psa10: {Copies: 1715, PulledAt: now},
		psa9:  {Copies: 4, PulledAt: now.AddDate(-5, 0, 0)},
	}}})
	got := s.For("Pokemon", "holo")
	if len(got) != 2 || got[psa10].Copies != 1715 || got[psa9].Copies != 4 {
		t.Errorf("got %v, want the PSA 10 and the old PSA 9", got)
	}
	if got := s.For("Magic", "holo"); got != nil {
		t.Errorf("another game answers %v", got)
	}
}

// TestLoadMergesSources pins that a card's slab shows the count pulled last and
// that the second source fills the grades the first lacks, each count with the
// pull it came from.
func TestLoadMergesSources(t *testing.T) {
	ctx := context.Background()
	b := &matcher.Backend{Game: matcher.GamePokemon}
	earlier := now.Add(-48 * time.Hour)
	psa10, psa9 := mtgban.Slab{Grader: "PSA", Score: 10}, mtgban.Slab{Grader: "PSA", Score: 9}
	first := &fakeSource{newest: sql.NullTime{Time: now, Valid: true}, rows: []Row{row(1, "Holofoil", "PSA", 10, "", 1715)}}
	second := &fakeSource{newest: sql.NullTime{Time: earlier, Valid: true}, rows: []Row{
		{ProductID: 1, Printing: "Holofoil", Grader: "PSA", Grade: 10, Count: 1700, PulledAt: earlier},
		{ProductID: 1, Printing: "Holofoil", Grader: "PSA", Grade: 9, Count: 4, PulledAt: earlier},
		{ProductID: 1, Printing: "Reverse Holofoil", Grader: "PSA", Grade: 9, Count: 7, PulledAt: earlier},
	}}
	sources := []Named{
		{Name: "pokemonpricetracker", Source: first, Game: "Pokemon"},
		{Name: "graders", Source: second, Game: "Pokemon-auction"},
	}
	s := fixtureStore()
	result, problem := s.Load(ctx, "Pokemon", sources, b, now)
	if problem != "" || !strings.Contains(result, "pokemonpricetracker: read 1") || !strings.Contains(result, "graders: read 3") {
		t.Errorf("result %q, problem %q", result, problem)
	}
	if first.game != "Pokemon" || second.game != "Pokemon-auction" {
		t.Errorf("games asked: %q and %q", first.game, second.game)
	}
	holo := s.For("Pokemon", "holo")
	if len(holo) != 2 || holo[psa10].Copies != 1715 || !holo[psa10].PulledAt.Equal(now) {
		t.Errorf("holo has %v, want the first source's PSA 10", holo)
	}
	if holo[psa9].Copies != 4 || !holo[psa9].PulledAt.Equal(earlier) {
		t.Errorf("holo's PSA 9 is %v, want the second source's, pulled when it was", holo[psa9])
	}
	if got := s.For("Pokemon", "reverse"); got[psa9].Copies != 7 {
		t.Errorf("reverse has %v, want the second source's PSA 9", got)
	}
	// Nothing new at either source: no read; a newer pull at the second: one
	_, problem = s.Load(ctx, "Pokemon", sources, b, now)
	if problem != "" || first.reads != 1 || second.reads != 1 {
		t.Errorf("nothing new: %d and %d reads, problem %q", first.reads, second.reads, problem)
	}
	second.newest.Time = now
	s.Load(ctx, "Pokemon", sources, b, now)
	if first.reads != 2 || second.reads != 2 {
		t.Errorf("a newer pull of the second: %d and %d reads, want 2 and 2", first.reads, second.reads)
	}
}

// TestLoadShowsTheNewestCount pins that of two sources' counts of one slab the
// one pulled last shows, the first source's when both were pulled at once, and
// that a plain CGC 10 and a Gem Mint one are one slab.
func TestLoadShowsTheNewestCount(t *testing.T) {
	ctx := context.Background()
	b := &matcher.Backend{Game: matcher.GamePokemon}
	psa10, cgc10 := mtgban.Slab{Grader: "PSA", Score: 10}, mtgban.Slab{Grader: "CGC", Score: 10}
	at := func(pulled time.Time, grader, label string, count int) Row {
		return Row{ProductID: 1, Printing: "Holofoil", Grader: grader, Grade: 10, Label: label, Count: count, PulledAt: pulled}
	}
	for _, tc := range []struct {
		name          string
		first, second Row
		slab          mtgban.Slab
		shown         int
	}{
		{"the first's older", at(now.Add(-time.Hour), "PSA", "", 1715), at(now, "PSA", "", 1700), psa10, 1700},
		{"the second's older", at(now, "PSA", "", 1715), at(now.Add(-time.Hour), "PSA", "", 1700), psa10, 1715},
		{"pulled at once", at(now, "PSA", "", 1715), at(now, "PSA", "", 1700), psa10, 1715},
		{"a plain CGC 10 and a Gem Mint one", at(now, "CGC", "", 30), at(now, "CGC", "gemMint", 31), cgc10, 30},
	} {
		first := &fakeSource{newest: sql.NullTime{Time: now, Valid: true}, rows: []Row{tc.first}}
		second := &fakeSource{newest: sql.NullTime{Time: now, Valid: true}, rows: []Row{tc.second}}
		sources := []Named{{Name: "pokemonpricetracker", Source: first, Game: "Pokemon"}, {Name: "graders", Source: second, Game: "Pokemon"}}
		s := fixtureStore()
		if _, problem := s.Load(ctx, "Pokemon", sources, b, now); problem != "" {
			t.Fatalf("%s: problem %q", tc.name, problem)
		}
		if got := s.For("Pokemon", "holo"); len(got) != 1 || got[tc.slab].Copies != tc.shown {
			t.Errorf("%s: shows %v, want %d", tc.name, got, tc.shown)
		}
	}
}

// TestSources pins which sources a site reads: pokemonpricetracker's on the
// Pokemon site alone, so another game's site never asks it nor reports on it,
// and the graders' on every game they cover, asked for that game.
func TestSources(t *testing.T) {
	ctx := context.Background()
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	stale := sql.NullTime{Time: now.Add(-StaleAfter - 24*time.Hour), Valid: true}
	for _, tc := range []struct {
		game, graders string
		ppt           bool
	}{
		{"Pokemon", "Pokemon", true},
		{"Magic: The Gathering", "Magic", false},
		{"YuGiOh", "Yugioh", false},
		{"One Piece Card Game", "One-Piece", false},
		{"Disney Lorcana", "Lorcana", false},
		{"Riftbound: League of Legends Trading Card Game", "Riftbound", false},
		{"Gundam Card Game", "Gundam", false},
	} {
		ppt := &fakeSource{newest: stale}
		graders := &fakeSource{newest: sql.NullTime{Time: now, Valid: true}, rows: []Row{row(1, "Holofoil", "PSA", 10, "", 12)}}
		s := fixtureStore()
		result, problem := s.Load(ctx, tc.game, Sources(tc.game, ppt, graders), &matcher.Backend{}, now)
		told := strings.Contains(result+problem, "pokemonpricetracker")
		if told != tc.ppt || (ppt.asked > 0) != tc.ppt || (ppt.reads > 0) != tc.ppt {
			t.Errorf("%s: asked pokemonpricetracker %d times, result %q, problem %q", tc.game, ppt.asked, result, problem)
		}
		if tc.ppt && !strings.Contains(problem, "pokemonpricetracker: no new population counts since") {
			t.Errorf("%s: problem %q, want pokemonpricetracker's stale", tc.game, problem)
		}
		if graders.newestGame != tc.graders || graders.game != tc.graders {
			t.Errorf("%s: graders asked for %q and %q, want %q", tc.game, graders.newestGame, graders.game, tc.graders)
		}
		if got := s.For(tc.game, "holo")[psa10].Copies; got != 12 {
			t.Errorf("%s: shows %d, want the graders' 12", tc.game, got)
		}
	}
	if got := Sources("A game of no source", &fakeSource{}, &fakeSource{}); len(got) != 0 {
		t.Errorf("a game with neither source has %v", got)
	}
	// The graders' failure on a site they alone cover is that failure, not
	// that no count matched, and keeps what is shown
	magic := &matcher.Backend{Game: matcher.GameMagic}
	s := fixtureStore()
	s.Publish("Magic: The Gathering", map[string]map[mtgban.Slab]Count{"holo": {psa10: {Copies: 33, PulledAt: now}}}, now.Add(-time.Hour), magic)
	broken := &failingRows{fakeSource{newest: sql.NullTime{Time: now, Valid: true}}}
	_, problem := s.Load(ctx, "Magic: The Gathering", Sources("Magic: The Gathering", &fakeSource{}, broken), magic, now)
	if !strings.HasPrefix(problem, "graders: cannot read the population counts") || strings.Contains(problem, "none of") {
		t.Errorf("the graders down: problem %q", problem)
	}
	if got := s.For("Magic: The Gathering", "holo")[psa10].Copies; got != 33 {
		t.Errorf("the graders down: shows %d, want the last load's 33", got)
	}
}

// TestLoadOneSourceAlone pins that a source with no table, no counts, an
// unreadable table or only old counts does not stop the other from showing
// its own, that old counts are read and reported, and that a failed read is a
// problem under its name.
func TestLoadOneSourceAlone(t *testing.T) {
	ctx := context.Background()
	b := &matcher.Backend{Game: matcher.GamePokemon}
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	good := func() *fakeSource {
		return &fakeSource{newest: sql.NullTime{Time: now, Valid: true}, rows: []Row{row(1, "Holofoil", "PSA", 10, "", 12)}}
	}
	for _, tc := range []struct {
		name            string
		other           *fakeSource
		result, problem string
		reads           int
	}{
		{"no table", &fakeSource{err: &pq.Error{Code: "42P01"}}, tableMissingNote, "", 0},
		{"no counts yet", &fakeSource{}, "no population counts yet", "", 0},
		{"old counts", &fakeSource{newest: sql.NullTime{Time: now.Add(-StaleAfter - time.Hour), Valid: true}}, "graders: read 0", "graders: no new population counts since", 1},
		{"unreadable", &fakeSource{err: errors.New("down")}, "", "graders: cannot read", 0},
	} {
		for _, order := range []string{"first", "second"} {
			okSrc := good()
			tc.other.reads = 0
			sources := []Named{{Name: "pokemonpricetracker", Source: okSrc, Game: "Pokemon"}, {Name: "graders", Source: tc.other, Game: "Pokemon"}}
			if order == "second" {
				sources = []Named{{Name: "graders", Source: tc.other, Game: "Pokemon"}, {Name: "pokemonpricetracker", Source: okSrc, Game: "Pokemon"}}
			}
			s := fixtureStore()
			result, problem := s.Load(ctx, "Pokemon", sources, b, now)
			if tc.problem == "" && problem != "" || !strings.Contains(problem, strings.TrimPrefix(tc.problem, "graders: ")) {
				t.Errorf("%s (%s): problem %q, want %q", tc.name, order, problem, tc.problem)
			}
			if !strings.Contains(result, tc.result) {
				t.Errorf("%s (%s): result %q, want %q", tc.name, order, result, tc.result)
			}
			if tc.other.reads != tc.reads {
				t.Errorf("%s (%s): read the source %d times, want %d", tc.name, order, tc.other.reads, tc.reads)
			}
			if got := s.For("Pokemon", "holo")[psa10].Copies; got != 12 {
				t.Errorf("%s (%s): shows %d, want the other source's 12", tc.name, order, got)
			}
		}
	}
}

// failingRows is a source whose newest date is there and whose rows are not.
type failingRows struct{ fakeSource }

func (f *failingRows) Rows(context.Context, string) ([]Row, error) {
	f.reads++
	return nil, errors.New("rows down")
}

// TestLoadFailedSourceDoesNotBlockTheOther pins that a source whose read fails
// is a problem under its name while the other still publishes, and that when
// no card matched at all the last load is kept.
func TestLoadFailedSourceDoesNotBlockTheOther(t *testing.T) {
	ctx := context.Background()
	b := &matcher.Backend{Game: matcher.GamePokemon}
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	for _, tc := range []struct {
		name   string
		broken Source
	}{
		{"newest", &fakeSource{err: errors.New("newest down")}},
		{"rows", &failingRows{fakeSource{newest: sql.NullTime{Time: now, Valid: true}}}},
	} {
		good := &fakeSource{newest: sql.NullTime{Time: now, Valid: true}, rows: []Row{row(1, "Holofoil", "PSA", 10, "", 12)}}
		sources := []Named{{Name: "pokemonpricetracker", Source: good, Game: "Pokemon"}, {Name: "graders", Source: tc.broken, Game: "Pokemon"}}
		s := fixtureStore()
		result, problem := s.Load(ctx, "Pokemon", sources, b, now)
		if !strings.HasPrefix(problem, "graders: cannot read") || result == "" {
			t.Errorf("%s: result %q, problem %q", tc.name, result, problem)
		}
		if got := s.For("Pokemon", "holo")[psa10].Copies; got != 12 {
			t.Errorf("%s: shows %d, want the healthy source's 12", tc.name, got)
		}
		// Still failing and nothing new: the problem is told again
		_, problem = s.Load(ctx, "Pokemon", sources, b, now)
		if !strings.HasPrefix(problem, "graders: cannot read") {
			t.Errorf("%s: the second load's problem is %q", tc.name, problem)
		}
	}
	// Nothing matched anywhere keeps the last load
	s := fixtureStore()
	good := &fakeSource{newest: sql.NullTime{Time: now, Valid: true}, rows: []Row{row(1, "Holofoil", "PSA", 10, "", 12)}}
	sources := []Named{{Name: "pokemonpricetracker", Source: good, Game: "Pokemon"}, {Name: "graders", Source: &fakeSource{err: errors.New("down")}, Game: "Pokemon"}}
	s.Load(ctx, "Pokemon", sources, b, now)
	good.rows, good.newest.Time = []Row{row(2, "Holofoil", "PSA", 10, "", 5)}, now.Add(time.Hour)
	_, problem := s.Load(ctx, "Pokemon", sources, b, now)
	if !strings.Contains(problem, "none of 1") || s.For("Pokemon", "holo")[psa10].Copies != 12 {
		t.Errorf("problem %q, holds %v", problem, s.For("Pokemon", "holo"))
	}
}

// TestLoadFailedSourceKeepsItsCounts pins that a source failing after its
// counts were loaded does not take them off the page, until it reads again or
// the datastore is replaced.
func TestLoadFailedSourceKeepsItsCounts(t *testing.T) {
	ctx := context.Background()
	psa10, psa9 := mtgban.Slab{Grader: "PSA", Score: 10}, mtgban.Slab{Grader: "PSA", Score: 9}
	pull := func(at time.Time, grade float64, count int) *fakeSource {
		return &fakeSource{newest: sql.NullTime{Time: at, Valid: true}, rows: []Row{row(1, "Holofoil", "PSA", grade, "", count)}}
	}
	later := now.Add(time.Hour)
	for _, tc := range []struct {
		name   string
		broken Source
	}{
		{"newest", &fakeSource{err: errors.New("newest down")}},
		{"rows", &failingRows{fakeSource{newest: sql.NullTime{Time: later, Valid: true}}}},
	} {
		b := &matcher.Backend{Game: matcher.GamePokemon}
		s := fixtureStore()
		load := func(b *matcher.Backend, ppt, graders Source) string {
			_, problem := s.Load(ctx, "Pokemon", []Named{{Name: "pokemonpricetracker", Source: ppt, Game: "Pokemon"},
				{Name: "graders", Source: graders, Game: "Pokemon"}}, b, later)
			return problem
		}
		check := func(step string, want10, want9 int) {
			t.Helper()
			got := s.For("Pokemon", "holo")
			if got[psa10].Copies != want10 || got[psa9].Copies != want9 {
				t.Errorf("%s, %s: shows %d and %d, want %d and %d", tc.name, step, got[psa10].Copies, got[psa9].Copies, want10, want9)
			}
		}
		load(b, pull(now, 10, 12), pull(now, 9, 7))
		if problem := load(b, pull(later, 10, 13), tc.broken); !strings.HasPrefix(problem, "graders: cannot read") {
			t.Errorf("%s: problem %q", tc.name, problem)
		}
		check("failed", 12, 7)
		if problem := load(b, pull(later, 10, 13), pull(now, 9, 7)); problem != "" {
			t.Errorf("%s: problem %q once it reads again", tc.name, problem)
		}
		check("read again", 13, 7)
		replaced := &matcher.Backend{Game: matcher.GamePokemon}
		load(replaced, pull(later, 10, 13), tc.broken)
		check("another datastore", 13, 0)
	}
}

// TestLoadOnlyOneSourceHasCounts pins that a game the first source has none of
// shows the second's, and that a load matching no card of either keeps the last.
func TestLoadOnlyOneSourceHasCounts(t *testing.T) {
	ctx := context.Background()
	b := &matcher.Backend{Game: matcher.GamePokemon}
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	first := &fakeSource{newest: sql.NullTime{Time: now, Valid: true}}
	second := &fakeSource{newest: sql.NullTime{Time: now, Valid: true}, rows: []Row{row(1, "Holofoil", "PSA", 10, "", 33)}}
	sources := []Named{{Name: "pokemonpricetracker", Source: first, Game: "Pokemon"}, {Name: "graders", Source: second, Game: "Pokemon"}}
	s := fixtureStore()
	if _, problem := s.Load(ctx, "Pokemon", sources, b, now); problem != "" {
		t.Fatalf("problem %q", problem)
	}
	if got := s.For("Pokemon", "holo")[psa10].Copies; got != 33 {
		t.Errorf("shows %d, want the graders' 33", got)
	}
	second.rows, second.newest.Time = []Row{row(2, "Holofoil", "PSA", 10, "", 5)}, now.Add(time.Hour)
	_, problem := s.Load(ctx, "Pokemon", sources, b, now)
	if !strings.Contains(problem, "none of 1") {
		t.Errorf("problem %q, want none matched", problem)
	}
	if got := s.For("Pokemon", "holo")[psa10].Copies; got != 33 {
		t.Errorf("shows %d after a load matching nothing, want 33", got)
	}
}

// queryLog is what a stand-in driver was asked.
type queryLog struct {
	query string
	args  []driver.NamedValue
}

// fakeDriver answers any query with its rows and records it. It is a
// driver.Connector, so nothing is registered and a test can run twice.
type fakeDriver struct {
	log  *queryLog
	rows [][]driver.Value
}

func (d fakeDriver) Connect(context.Context) (driver.Conn, error) { return fakeConn(d), nil }
func (d fakeDriver) Driver() driver.Driver                        { return d }
func (d fakeDriver) Open(string) (driver.Conn, error)             { return fakeConn(d), nil }

type fakeConn fakeDriver

func (c fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not used") }
func (c fakeConn) Close() error                        { return nil }
func (c fakeConn) Begin() (driver.Tx, error)           { return nil, errors.New("not used") }
func (c fakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.log.query, c.log.args = query, args
	return &fakeRows{rows: c.rows}, nil
}

type fakeRows struct {
	rows [][]driver.Value
	next int
}

func (r *fakeRows) Columns() []string {
	if len(r.rows) > 0 && len(r.rows[0]) == 1 {
		return []string{"max"}
	}
	return []string{"tcgplayer_product_id", "printing", "grader", "grade", "grade_label", "count", "pulled_at"}
}
func (r *fakeRows) Close() error { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.next >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.next])
	r.next++
	return nil
}

// TestGradersRows pins what the graders' read asks and how it reads the
// answer: the game it is given, and only a card the matcher placed
// on a product since its wording last changed, with a count, a grade and a
// printing.
func TestGradersRows(t *testing.T) {
	log := &queryLog{}
	db := sql.OpenDB(fakeDriver{log: log, rows: [][]driver.Value{
		{int64(1), "Holofoil", "PSA", "10.0", "gemMint", int64(1715), now},
	}})
	defer db.Close()
	rows, err := Graders{DB: db}.Rows(context.Background(), "Magic")
	if err != nil {
		t.Fatal(err)
	}
	want := Row{ProductID: 1, Printing: "Holofoil", Grader: "PSA", Grade: 10, Label: "gemMint", Count: 1715, PulledAt: now}
	if len(rows) != 1 || rows[0] != want {
		t.Errorf("rows %+v, want %+v", rows, want)
	}
	if len(log.args) != 1 || log.args[0].Value != "Magic" {
		t.Errorf("asked with %v", log.args)
	}
	for _, clause := range []string{
		"FROM gradercountmodel c", "JOIN gradercardmodel g", "JOIN gradercardmatchmodel m ON m.kind = 'card'",
		"g.game = $1", "m.status = 'matched'", "m.tcgplayer_product_id IS NOT NULL",
		"c.count > 0", "c.grade IS NOT NULL", "m.matched_at >= g.changed_at",
	} {
		if !strings.Contains(log.query, clause) {
			t.Errorf("the query lacks %q", clause)
		}
	}
	if strings.Contains(log.query, "ppt") {
		t.Error("the graders' query reads a ppt table")
	}
}

// TestGradersNewest pins that the graders' newest pull is the game's own, so
// one game's crawl stopping is told on that game's site.
func TestGradersNewest(t *testing.T) {
	log := &queryLog{}
	db := sql.OpenDB(fakeDriver{log: log, rows: [][]driver.Value{{now}}})
	defer db.Close()
	newest, err := Graders{DB: db}.Newest(context.Background(), "Lorcana")
	if err != nil {
		t.Fatal(err)
	}
	if !newest.Valid || !newest.Time.Equal(now) {
		t.Errorf("newest %v, want %v", newest, now)
	}
	if len(log.args) != 1 || log.args[0].Value != "Lorcana" {
		t.Errorf("asked with %v", log.args)
	}
	for _, clause := range []string{"max(c.pulled_at)", "FROM gradercountmodel c", "JOIN gradercardmodel g", "g.game = $1"} {
		if !strings.Contains(log.query, clause) {
			t.Errorf("the query lacks %q", clause)
		}
	}
}
