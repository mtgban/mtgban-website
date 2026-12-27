package gradedpop

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

// MaxAge is how old a count may be. Counts move slowly, but one the newspaper
// stopped pulling is not shown for ever.
const MaxAge = 30 * 24 * time.Hour

// tableMissingNote is the result of a load that found no table to read, as
// before the newspaper first creates it.
const tableMissingNote = "the population table is not there yet"

// PokemonGame is the one game pokemonpricetracker counts, as the site names it.
const PokemonGame = "Pokemon"

// newestQuery is when the newspaper last pulled a count, NULL for never. The
// table holds Pokemon alone, so it is not asked by game.
const newestQuery = `SELECT max(pulled_at) FROM pptpopulationmodel`

// rowsQuery is game $1's counts pulled since $2. A row with no printing does
// not say which card it counts, a zero may be a count the source lacks, and up
// to 0.80 the source may have matched the card by its name and set alone.
const rowsQuery = `
	SELECT p.tcgplayer_product_id, p.printing, p.grader, p.grade, coalesce(p.grade_label, ''), p.count, p.pulled_at
	  FROM pptpopulationmodel p
	 WHERE p.pulled_at >= $2 AND p.count > 0 AND p.printing <> '' AND p.match_score > 0.80
	   AND p.tcgplayer_product_id IN (SELECT product_id FROM tcgplayerproductinfomodel WHERE game_name = $1)`

// Row is one row of rowsQuery.
type Row struct {
	ProductID int64
	Printing  string
	Grader    string
	Grade     float64
	// Label is a grade label key, as mtgban.SlabLabel takes it.
	Label    string
	Count    int
	PulledAt time.Time
}

// gradersNewestQuery is when the newspaper last pulled a grader's count of a
// card of game $1, NULL for never: one game's crawl stopping is that game's.
const gradersNewestQuery = `
	SELECT max(c.pulled_at)
	  FROM gradercountmodel c
	  JOIN gradercardmodel g ON g.grader = c.grader AND g.card_ref = c.card_ref
	 WHERE g.game = $1`

// gradersRowsQuery is the counts of game $1 (the auction games' name) pulled
// since $2, of the cards the matcher placed on a product. A card whose verdict
// is not matched has no product to count, nor has one whose wording changed
// after its verdict until it is matched again; a card with no printing does
// not say which one it is, a zero may be a count the grader lacks, and a count
// with no grade is not one a slab has.
const gradersRowsQuery = `
	SELECT m.tcgplayer_product_id, m.printing, c.grader, c.grade, coalesce(c.grade_label, ''), c.count, c.pulled_at
	  FROM gradercountmodel c
	  JOIN gradercardmodel g ON g.grader = c.grader AND g.card_ref = c.card_ref
	  JOIN gradercardmatchmodel m ON m.kind = 'card' AND m.source = c.grader AND m.item_id = c.card_ref
	 WHERE g.game = $1 AND m.status = 'matched' AND m.tcgplayer_product_id IS NOT NULL
	   AND m.printing IS NOT NULL AND m.printing <> '' AND m.matched_at >= g.changed_at
	   AND c.pulled_at >= $2 AND c.count > 0 AND c.grade IS NOT NULL`

// Source answers the reads a snapshot is built from; tests stand in for it.
type Source interface {
	// Newest is the newest pull's date of a game, spelled as the source
	// names it, invalid for never.
	Newest(ctx context.Context, game string) (sql.NullTime, error)
	// Rows is the counts of a game, spelled as the source names it, pulled
	// since a date.
	Rows(ctx context.Context, game string, since time.Time) ([]Row, error)
}

// Database is a Source read from the newspaper database: pokemonpricetracker's
// counts, which take the game as TCGplayer names it.
type Database struct{ DB *sql.DB }

// Newest reads newestQuery.
func (d Database) Newest(ctx context.Context, _ string) (newest sql.NullTime, err error) {
	err = d.DB.QueryRowContext(ctx, newestQuery).Scan(&newest)
	return newest, err
}

// Rows reads rowsQuery.
func (d Database) Rows(ctx context.Context, game string, since time.Time) ([]Row, error) {
	return queryRows(ctx, d.DB, rowsQuery, game, since)
}

// Graders is a Source read from the newspaper database: the graders' own
// counts, which take the game as the auction tables name it.
type Graders struct{ DB *sql.DB }

// Newest reads gradersNewestQuery.
func (g Graders) Newest(ctx context.Context, game string) (newest sql.NullTime, err error) {
	err = g.DB.QueryRowContext(ctx, gradersNewestQuery, game).Scan(&newest)
	return newest, err
}

// Rows reads gradersRowsQuery.
func (g Graders) Rows(ctx context.Context, game string, since time.Time) ([]Row, error) {
	return queryRows(ctx, g.DB, gradersRowsQuery, game, since)
}

// queryRows reads query's rows for a game and a date.
func queryRows(ctx context.Context, db *sql.DB, query, game string, since time.Time) ([]Row, error) {
	rows, err := db.QueryContext(ctx, query, game, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		err = rows.Scan(&r.ProductID, &r.Printing, &r.Grader, &r.Grade, &r.Label, &r.Count, &r.PulledAt)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Named is a source with its name in the job's report and the game as that
// source spells it.
type Named struct {
	Name   string
	Source Source
	Game   string
}

// Sources is what game's site reads, in merge order: ppt as
// pokemonpricetracker's on the Pokemon site alone, then graders as the
// graders' own on a game they cover.
func Sources(game string, ppt, graders Source) []Named {
	var sources []Named
	if game == PokemonGame {
		sources = append(sources, Named{Name: "pokemonpricetracker", Source: ppt, Game: game})
	}
	if auctionGame, found := salesvelocity.AuctionGame(game); found {
		sources = append(sources, Named{Name: "graders", Source: graders, Game: auctionGame})
	}
	return sources
}

// Count is how many copies a grader has given a grade.
type Count struct {
	Copies int
	// PulledAt is when the newspaper read the count.
	PulledAt time.Time
}

// snapshot is one load of one game's counts.
type snapshot struct {
	game string
	// cards holds each slab's counts in the order of the sources: For shows
	// the first one still young enough, so a later source fills once an
	// earlier one's count ages out.
	cards map[string]map[mtgban.Slab][]Count // card id (uuid) → slab
	// newest is the newest pull of each source, in the order they were read;
	// the zero time for a source with none.
	newest []time.Time
	// backend is the card index the counts were matched against, held weakly
	// so that a replaced one can be collected.
	backend weak.Pointer[matcher.Backend]
}

// Store holds the current counts. Its zero value is empty and ready to use.
type Store struct {
	// Matcher stands in for salesvelocity.CardMatcher, which resolves a product
	// and a printing to b's card id; only tests set it.
	Matcher func(b *matcher.Backend) func(productID int64, printing string) string
	cur     atomic.Pointer[snapshot]
	// loading is held for a whole load: one at a time.
	loading sync.Mutex
	// unsettled is whether the last load reported something a later one with
	// nothing to read has to clear. loading guards it.
	unsettled bool
}

// loadState is what one source said before its rows are read.
type loadState struct {
	named  Named
	index  int
	newest sql.NullTime
	// readable is whether the source has counts new enough to show.
	readable bool
}

// Load reads game's counts from each source once one has newer ones, or b
// replaced the card index the held ones were matched against; game is the
// site's, which For is asked by. Each source is read and built on its own, and
// for a card's slab the first source's count still young enough to show is
// shown, a later one's when it ages out. A source with no table, no counts or
// counts older than MaxAge adds nothing; one that cannot be read is a problem
// under its name and is left out until the next load, while the others still
// publish. When no source could be read, or what was read matches no card,
// what is held is kept. It answers what it did, both empty for nothing to do.
func (s *Store) Load(ctx context.Context, game string, sources []Named, b *matcher.Backend, now time.Time) (result, problem string) {
	if len(sources) == 0 {
		return "", ""
	}
	if !s.loading.TryLock() {
		return "", ""
	}
	defer s.loading.Unlock()
	cleared := s.unsettled
	s.unsettled = true

	var results, problems []string
	states := make([]loadState, len(sources))
	newests := make([]time.Time, len(sources))
	anyReadable := false
	for i, n := range sources {
		st := loadState{named: n, index: i}
		newest, err := n.Source.Newest(ctx, n.Game)
		switch {
		case tableMissing(err):
			results = append(results, n.Name+": "+tableMissingNote)
		case err != nil:
			problems = append(problems, n.Name+": cannot read the newest population count: "+err.Error())
		case !newest.Valid:
			results = append(results, n.Name+": no population counts yet")
		case now.Sub(newest.Time) > MaxAge:
			problems = append(problems, n.Name+": the newest population counts are of "+
				newest.Time.UTC().Format("January 2, 2006")+", too old to show")
			newests[i] = newest.Time
		default:
			st.newest, st.readable = newest, true
			newests[i] = newest.Time
			anyReadable = true
		}
		states[i] = st
	}
	held := s.cur.Load()
	if anyReadable && held != nil && held.game == game && held.backend.Value() == b &&
		slices.EqualFunc(held.newest, newests, time.Time.Equal) {
		if len(problems) > 0 {
			return "", strings.Join(problems, "; ")
		}
		s.unsettled = false
		if !cleared {
			return "", ""
		}
		for _, st := range states {
			if st.readable {
				results = append(results, st.named.Name+": the counts of "+
					st.newest.Time.UTC().Format("January 2, 2006")+" are the newest")
			}
		}
		return strings.Join(results, "; "), ""
	}
	if !anyReadable {
		return strings.Join(results, "; "), strings.Join(problems, "; ")
	}

	match := salesvelocity.CardMatcher(b)
	if s.Matcher != nil {
		match = s.Matcher(b)
	}
	merged := map[string]map[mtgban.Slab][]Count{}
	total, read := 0, false
	for _, st := range states {
		if !st.readable {
			continue
		}
		rows, err := st.named.Source.Rows(ctx, st.named.Game, now.Add(-MaxAge))
		if err != nil {
			problems = append(problems, st.named.Name+": cannot read the population counts: "+err.Error())
			// Not read: the next load reads it again
			newests[st.index] = time.Time{}
			continue
		}
		read = true
		cards, kept, skipped := build(rows, match)
		total += len(rows)
		for cardID, slabs := range cards {
			for slab, count := range slabs {
				if merged[cardID] == nil {
					merged[cardID] = map[mtgban.Slab][]Count{}
				}
				merged[cardID][slab] = append(merged[cardID][slab], count)
			}
		}
		results = append(results, fmt.Sprintf("%s: read %d counts, kept %d on %d cards, left out %d",
			st.named.Name, len(rows), kept, len(cards), skipped))
	}
	if !read {
		return "", strings.Join(problems, "; ")
	}
	holding := held != nil && held.game == game && len(held.cards) > 0
	if len(merged) == 0 && (total > 0 || holding) {
		problems = append(problems, fmt.Sprintf("none of %d population counts matched a card, keeping the last load", total))
		return "", strings.Join(problems, "; ")
	}
	s.unsettled = len(problems) > 0
	s.publish(game, merged, newests, b)
	return strings.Join(results, "; "), strings.Join(problems, "; ")
}

// Publish replaces what is held with game's cards, of a pull at newest and
// matched against b; the caller does not change cards afterwards.
func (s *Store) Publish(game string, cards map[string]map[mtgban.Slab]Count, newest time.Time, b *matcher.Backend) {
	held := make(map[string]map[mtgban.Slab][]Count, len(cards))
	for cardID, slabs := range cards {
		held[cardID] = make(map[mtgban.Slab][]Count, len(slabs))
		for slab, count := range slabs {
			held[cardID][slab] = []Count{count}
		}
	}
	s.publish(game, held, []time.Time{newest}, b)
}

// publish is Publish for the newest pull of each source, with each slab's
// counts in the order of the sources.
func (s *Store) publish(game string, cards map[string]map[mtgban.Slab][]Count, newest []time.Time, b *matcher.Backend) {
	s.cur.Store(&snapshot{game: game, cards: cards, newest: newest, backend: weak.Make(b)})
}

// tableMissing is whether err is PostgreSQL's undefined table (42P01).
func tableMissing(err error) bool {
	var pgErr *pq.Error
	return errors.As(err, &pgErr) && pgErr.Code == "42P01"
}

// build files rows under the card and slab each counts. A row of a card, a
// grader or a label the site does not know is left out, and so are the rows
// of one slab that disagree: no count is better than a wrong one.
func build(rows []Row, match func(productID int64, printing string) string) (cards map[string]map[mtgban.Slab]Count, kept, skipped int) {
	cards = map[string]map[mtgban.Slab]Count{}
	type key struct {
		cardID string
		slab   mtgban.Slab
	}
	filed := map[key]int{}
	disagree := map[key]bool{}
	for _, r := range rows {
		slab, known := slabOf(r)
		if !known {
			skipped++
			continue
		}
		cardID := match(r.ProductID, r.Printing)
		if cardID == "" {
			skipped++
			continue
		}
		k := key{cardID, slab}
		held, found := cards[cardID][slab]
		if found && held.Copies != r.Count {
			disagree[k] = true
		}
		if cards[cardID] == nil {
			cards[cardID] = map[mtgban.Slab]Count{}
		}
		if !found || r.PulledAt.After(held.PulledAt) {
			cards[cardID][slab] = Count{Copies: r.Count, PulledAt: r.PulledAt}
		}
		filed[k]++
	}
	for k, n := range filed {
		if !disagree[k] {
			kept += n
			continue
		}
		skipped += n
		delete(cards[k.cardID], k.slab)
		if len(cards[k.cardID]) == 0 {
			delete(cards, k.cardID)
		}
	}
	return cards, kept, skipped
}

// slabOf is the slab r counts, spelled as the stores' slabs are, and whether
// the Graded page can list it.
func slabOf(r Row) (mtgban.Slab, bool) {
	grader, listed := salesvelocity.SlabGrader(r.Grader)
	label, known := mtgban.SlabLabel(r.Label)
	// Written so a NaN fails too
	scored := r.Grade >= 1 && r.Grade <= 10 && r.Grade*2 == math.Trunc(r.Grade*2)
	if !listed || !known || !scored {
		return mtgban.Slab{}, false
	}
	return mtgban.Slab{Grader: grader, Score: r.Grade, Label: label}, true
}

// For is the only reader: the counts of cardID by slab, each the first
// source's not older than MaxAge at now, nil for none. A slab with no count is
// not in it: that is not a count of zero. The map is the caller's.
func (s *Store) For(game, cardID string, now time.Time) map[mtgban.Slab]Count {
	snap := s.cur.Load()
	if snap == nil || snap.game != game {
		return nil
	}
	var out map[mtgban.Slab]Count
	for slab, counts := range snap.cards[cardID] {
		i := slices.IndexFunc(counts, func(c Count) bool { return now.Sub(c.PulledAt) <= MaxAge })
		if i < 0 {
			continue
		}
		if out == nil {
			out = map[mtgban.Slab]Count{}
		}
		out[slab] = counts[i]
	}
	return out
}
