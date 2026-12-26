package gradedpop

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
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

// newestQuery is when the newspaper last pulled a count, NULL for never.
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

// Source answers the reads a snapshot is built from; tests stand in for it.
type Source interface {
	// Newest is newestQuery's answer, invalid for never.
	Newest(ctx context.Context) (sql.NullTime, error)
	// Rows is rowsQuery's rows for the newspaper's name of a game.
	Rows(ctx context.Context, newspaperGame string, since time.Time) ([]Row, error)
}

// Database is a Source read from the newspaper database.
type Database struct{ DB *sql.DB }

// Newest reads newestQuery.
func (d Database) Newest(ctx context.Context) (newest sql.NullTime, err error) {
	err = d.DB.QueryRowContext(ctx, newestQuery).Scan(&newest)
	return newest, err
}

// Rows reads rowsQuery.
func (d Database) Rows(ctx context.Context, newspaperGame string, since time.Time) ([]Row, error) {
	rows, err := d.DB.QueryContext(ctx, rowsQuery, newspaperGame, since)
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

// Count is how many copies a grader has given a grade.
type Count struct {
	Copies int
	// PulledAt is when the newspaper read the count.
	PulledAt time.Time
}

// snapshot is one load of one game's counts.
type snapshot struct {
	game   string
	cards  map[string]map[mtgban.Slab]Count // card id (uuid) → slab
	newest time.Time
	// backend is the card index the counts were matched against, held weakly
	// so that a replaced one can be collected.
	backend weak.Pointer[matcher.Backend]
}

// Store holds the current counts. Its zero value is empty and ready to use.
type Store struct {
	cur atomic.Pointer[snapshot]
	// loading is held for a whole load: one at a time.
	loading sync.Mutex
	// unsettled is whether the last load reported something a later one with
	// nothing to read has to clear. loading guards it.
	unsettled bool
}

// Load reads game's counts once the newspaper has newer ones, or b replaced the
// card index the held ones were matched against. It answers what it did, both
// empty for nothing to do; a load that fails or matches no card keeps what is
// held.
func (s *Store) Load(ctx context.Context, src Source, b *matcher.Backend, game string, now time.Time) (result, problem string) {
	if !s.loading.TryLock() {
		return "", ""
	}
	defer s.loading.Unlock()
	cleared := s.unsettled
	s.unsettled = true

	newest, err := src.Newest(ctx)
	if tableMissing(err) {
		return tableMissingNote, ""
	}
	if err != nil {
		return "", "cannot read the newest population count: " + err.Error()
	}
	if !newest.Valid {
		return "no population counts yet", ""
	}
	pulled := newest.Time.UTC().Format("January 2, 2006")
	// The date is of every game's counts, and Pokemon alone has any.
	if b.Game == matcher.GamePokemon && now.Sub(newest.Time) > MaxAge {
		return "", "the newest population counts are of " + pulled + ", too old to show"
	}
	held := s.cur.Load()
	if held != nil && held.game == game && held.newest.Equal(newest.Time) && held.backend.Value() == b {
		s.unsettled = false
		if cleared {
			return "the counts of " + pulled + " are the newest", ""
		}
		return "", ""
	}

	rows, err := src.Rows(ctx, game, now.Add(-MaxAge))
	if err != nil {
		return "", "cannot read the population counts: " + err.Error()
	}
	cards, kept, skipped := build(rows, salesvelocity.CardMatcher(b))
	holding := held != nil && held.game == game && len(held.cards) > 0
	if len(cards) == 0 && (len(rows) > 0 || holding) {
		return "", fmt.Sprintf("none of %d population counts matched a card, keeping the last load", len(rows))
	}
	s.unsettled = false
	s.Publish(game, cards, newest.Time, b)
	return fmt.Sprintf("read %d counts, kept %d on %d cards, left out %d", len(rows), kept, len(cards), skipped), ""
}

// Publish replaces what is held with game's cards, of a pull at newest and
// matched against b; the caller does not change cards afterwards.
func (s *Store) Publish(game string, cards map[string]map[mtgban.Slab]Count, newest time.Time, b *matcher.Backend) {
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

// For is the only reader: the counts of cardID by slab, those older than
// MaxAge at now left out, nil for none. A slab with no count is not in it: that
// is not a count of zero. The map is the caller's.
func (s *Store) For(game, cardID string, now time.Time) map[mtgban.Slab]Count {
	snap := s.cur.Load()
	if snap == nil || snap.game != game {
		return nil
	}
	var out map[mtgban.Slab]Count
	for slab, count := range snap.cards[cardID] {
		if now.Sub(count.PulledAt) > MaxAge {
			continue
		}
		if out == nil {
			out = map[mtgban.Slab]Count{}
		}
		out[slab] = count
	}
	return out
}
