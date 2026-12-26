package gradedpop

import (
	"context"
	"database/sql"
	"errors"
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

// fakeSource answers what it holds and counts the full reads.
type fakeSource struct {
	newest sql.NullTime
	err    error
	rows   []Row
	reads  int
	since  time.Time
}

func (f *fakeSource) Newest(context.Context) (sql.NullTime, error) { return f.newest, f.err }

func (f *fakeSource) Rows(_ context.Context, _ string, since time.Time) ([]Row, error) {
	f.reads++
	f.since = since
	return f.rows, nil
}

// TestLoad pins when a load reads the table: once per pull and card index, and
// not while there is no table, which is no failure of the job's.
func TestLoad(t *testing.T) {
	ctx := context.Background()
	b, other := &matcher.Backend{}, &matcher.Backend{Game: matcher.GameMagic}
	s := &Store{}
	src := &fakeSource{err: &pq.Error{Code: "42P01"}}
	result, problem := s.Load(ctx, src, b, "Pokemon", now)
	if result != tableMissingNote || problem != "" || src.reads != 0 {
		t.Errorf("no table: %q, %q after %d reads", result, problem, src.reads)
	}
	src.err = errors.New("down")
	_, problem = s.Load(ctx, src, b, "Pokemon", now)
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
		_, problem = s.Load(ctx, src, tc.b, "Pokemon", now)
		if problem != "" || src.reads != tc.reads {
			t.Errorf("%s: %d reads, want %d, problem %q", tc.name, src.reads, tc.reads, problem)
		}
	}
	if want := now.Add(-MaxAge); !src.since.Equal(want) {
		t.Errorf("read since %v, want %v", src.since, want)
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
		{"no pull for too long", nil, now, nil, now.Add(MaxAge + time.Second), "", "too old", 2},
	} {
		src.err, src.rows, src.newest = tc.err, tc.rows, sql.NullTime{Time: tc.pull, Valid: true}
		result, problem := s.Load(ctx, src, b, "Pokemon", tc.at)
		if (result == "") != (tc.result == "") || !strings.Contains(result, tc.result) {
			t.Errorf("%s: result %q, want %q", tc.name, result, tc.result)
		}
		if (problem == "") != (tc.problem == "") || !strings.Contains(problem, tc.problem) {
			t.Errorf("%s: problem %q, want %q", tc.name, problem, tc.problem)
		}
		if got := s.For("Pokemon", "holo", now)[psa10].Copies; got != 1715 || src.reads != tc.reads {
			t.Errorf("%s: holds %d after %d reads, want 1715 after %d", tc.name, got, src.reads, tc.reads)
		}
	}
}

// TestFor pins that a count too old, or of another game, is not shown.
func TestFor(t *testing.T) {
	psa10, psa9 := mtgban.Slab{Grader: "PSA", Score: 10}, mtgban.Slab{Grader: "PSA", Score: 9}
	s := &Store{}
	if got := s.For("Pokemon", "holo", now); got != nil {
		t.Errorf("an empty store answers %v", got)
	}
	s.cur.Store(&snapshot{game: "Pokemon", cards: map[string]map[mtgban.Slab]Count{"holo": {
		psa10: {Copies: 1715, PulledAt: now.Add(-MaxAge)},
		psa9:  {Copies: 4, PulledAt: now.Add(-MaxAge - time.Second)},
	}}})
	got := s.For("Pokemon", "holo", now)
	if len(got) != 1 || got[psa10].Copies != 1715 {
		t.Errorf("got %v, want the PSA 10 alone", got)
	}
	if got := s.For("Magic", "holo", now); got != nil {
		t.Errorf("another game answers %v", got)
	}
}
