package salesvelocity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"
	"weak"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/matcher"
)

// GradedQuery is game's graded sales since $2, but for the houses $3 our crawl
// reads instead, each one filed under a single product: a listing the source
// filed under several is some other card's too. A listing the source stopped
// returning is kept: it aged out of its window. The source gives no price
// basis.
const GradedQuery = `
	SELECT g.tcgplayer_product_id, g.printing, coalesce(g.printing_source, ''), g.grading_company, g.grade,
	       coalesce(g.grade_label, ''), round(g.price * 100)::bigint, g.sold_at, g.source, g.listing_id,
	       coalesce(g.best_offer_accepted, false), g.title, ''
	  FROM pptgradedsalemodel g
	 WHERE g.sold_at >= $2 AND g.source <> ALL($3)
	   AND g.tcgplayer_product_id IN (SELECT product_id FROM tcgplayerproductinfomodel WHERE game_name = $1)
	   AND NOT EXISTS (SELECT 1 FROM pptgradedsalemodel o
	                    WHERE o.source = g.source AND o.listing_id = g.listing_id
	                      AND o.tcgplayer_product_id <> g.tcgplayer_product_id)`

// GradedAnyQuery says whether game has a graded sale since $2 of a source not
// in $3: about a second where it has none, against GradedQuery reading the
// whole table to say so.
const GradedAnyQuery = `
	SELECT EXISTS (SELECT 1 FROM tcgplayerproductinfomodel i
	                 JOIN pptgradedsalemodel g ON g.tcgplayer_product_id = i.product_id
	                WHERE i.game_name = $1 AND g.sold_at >= $2 AND g.source <> ALL($3))`

// auctionGradedSales are our auction crawl's sales of game $1, the newspaper's
// name for it (AuctionGame), since $2, of the houses $3 it reads for game,
// that the matcher filed under one product and printing: paid or not known to
// be unpaid, still listed by their house, graded by the sale or the match, and
// priced in the dollars the page prints.
// A verdict older than the sale's last change is skipped: the matcher
// matches that sale again on its next run.
const auctionGradedSales = `
	  FROM auctionsalemodel s JOIN auctionmatchmodel m ON m.kind = 'sale' AND m.source = s.source AND m.item_id = s.sale_id
	 WHERE s.game = $1 AND s.sold_at >= $2 AND s.source = ANY($3) AND m.status = 'matched' AND s.removed_at IS NULL
	   AND m.tcgplayer_product_id IS NOT NULL AND m.printing IS NOT NULL AND m.matched_at >= s.updated_at
	   AND s.payment_status IS DISTINCT FROM 'unpaid' AND coalesce(m.grade, s.grade) IS NOT NULL AND s.currency = 'USD'`

// AuctionGradedQuery is our auction crawl's graded sales of game since $2, in
// GradedQuery's columns. The matcher read the printing off the sale, so it is
// no guess. The grade is the verdict's, the house's field only where the
// verdict has none: where the title and the house's field disagree (a CGC
// label on the old scale, "9.5", that the house's field converted to 10) the
// matcher settles it in the verdict, which stores the title's grade. The label
// is the sale's where its house gives one. The grader is the matcher's, which
// already folds in the house's where that names a grader: Fanatics writes
// "Other Approved" on some slabs, and the matcher reads those off the title.
const AuctionGradedQuery = `
	SELECT m.tcgplayer_product_id, m.printing, 'matched', coalesce(m.grader, nullif(s.grader,''), ''),
	       coalesce(m.grade, s.grade), coalesce(s.grade_label, m.grade_label, ''), round(s.price*100)::bigint,
	       s.sold_at, s.source, s.sale_id, false, coalesce(s.title, ''), coalesce(s.price_basis, '')` + auctionGradedSales

// AuctionGradedAnyQuery says whether AuctionGradedQuery has a row.
const AuctionGradedAnyQuery = `
	SELECT EXISTS (SELECT 1` + auctionGradedSales + `)`

// auctionGames is the newspaper's name for each site game, as
// auctionsalemodel.game stores it: the cli_name in the newspaper's
// mtgban_newspaper/games.py. The site's name, gameMap's, is TCGplayer's
// product line, which tcgplayerproductinfomodel.game_name stores instead.
// No test reads across the two repos: a game added to gameMap needs its
// cli_name checked in games.py by hand, and a missing one is refused at
// config load and admin save.
var auctionGames = map[string]string{
	"Magic: The Gathering": "Magic",
	"Pokemon":              "Pokemon",
	"One Piece Card Game":  "One-Piece",
	"YuGiOh":               "Yugioh",
	"Riftbound: League of Legends Trading Card Game": "Riftbound",
	"Disney Lorcana":              "Lorcana",
	"Flesh and Blood TCG":         "Flesh-and-Blood",
	"Gundam Card Game":            "Gundam",
	"Palworld OFFICIAL CARD GAME": "Palworld",
}

// AuctionGame is the newspaper's name for the site's game, as our auction
// tables store it, false for a game it has none for.
func AuctionGame(game string) (string, bool) {
	name, found := auctionGames[game]
	return name, found
}

// GradedSince is the oldest sale read, where the site's price history starts.
var GradedSince = time.Date(2025, time.September, 1, 0, 0, 0, 0, time.UTC)

// GradedReload is how old a load gets before Load reads again; a load matched
// against another backend, or read with other houses live, is read again at
// once.
const GradedReload = 6 * time.Hour

// Load reads game's graded sales, pokemonpricetracker's and our auction
// crawl's of the houses live, its auction_sales_live, into a new snapshot,
// unless the last one is on b, read with the same houses live and younger
// than GradedReload; a game with none gets an empty one without the full
// reads. A failure keeps the last one for the next run to retry. A load whose
// auction read failed is filed under the houses asked for, and retried with
// the rest at GradedReload.
func (s *GradedStore) Load(ctx context.Context, db *sql.DB, b *matcher.Backend, game string, live []string, now time.Time) (result, problem string) {
	if !s.loading.CompareAndSwap(false, true) {
		return "", ""
	}
	defer s.loading.Store(false)

	live = slices.Sorted(slices.Values(live))
	current := s.current.Load()
	if current != nil && current.Backend == weak.Make(b) && slices.Equal(current.Live, live) && now.Sub(current.Loaded) < GradedReload {
		return "", ""
	}

	gb := newGradedBuilder(cardMatcher(b), cardFacts(b), now)
	found, unavailable, err := readGraded(ctx, db, game, live, gb)
	if err != nil {
		return gradedFailure(err)
	}
	if !found {
		s.current.Store(&GradedSnapshot{Cards: map[string]*GradedCard{}, Day: startOfDay(now), Loaded: now, Backend: weak.Make(b), Live: live})
		if unavailable != "" {
			log.Println("graded sales:", unavailable)
		}
		return "", unavailable
	}

	snap := gb.snapshot()
	problem = gradedProblem(gb.st, len(snap.Cards), unavailable)
	if len(snap.Cards) == 0 && gb.st.rows > 0 {
		log.Println("graded sales:", problem)
		return "", problem
	}
	snap.Backend, snap.Live = weak.Make(b), live
	s.current.Store(snap)

	result = gb.st.report(len(snap.Cards))
	log.Println("graded sales:", result)
	if problem != "" {
		log.Println("graded sales:", problem)
	}
	return result, problem
}

// gradedProblem is a load's problem: that it kept no card of the sales it
// read, or else the builder's, and then unavailable, the auction tables' note.
func gradedProblem(st gradedStats, cards int, unavailable string) string {
	problem := st.problem()
	if cards == 0 && st.rows > 0 {
		problem = fmt.Sprintf("no cards kept of %d graded sales, keeping the previous load", st.rows)
	}
	if problem == "" || unavailable == "" {
		return problem + unavailable
	}
	return problem + "; " + unavailable
}

// readGraded reads game's graded sales into gb from each origin whose check
// finds one, found false where neither does: the houses live from our auction
// crawl alone, the rest from pokemonpricetracker alone, and our tables not at
// all with none live. Our auction read goes first, into a slice: if it fails
// for any reason (the tables missing or not granted, a timeout, a row that
// does not scan) none of its rows are kept, every house is read from
// pokemonpricetracker, so each still comes from one origin, and unavailable
// says so. The load's context ending fails the load instead.
func readGraded(ctx context.Context, q salesQuerier, game string, live []string, gb *gradedBuilder) (found bool, unavailable string, err error) {
	var ours []gradedRow
	if len(live) > 0 {
		ours, err = readAuctionGraded(ctx, q, game, pq.StringArray(slices.Clone(live)))
		if err != nil {
			if ctx.Err() != nil {
				return false, "", err
			}
			unavailable = auctionsUnavailable(err)
			ours, live = nil, nil
		}
	}
	// Never NULL, which <> ALL would read as excluding every source.
	houses := pq.StringArray(append([]string{}, live...))
	theirs, err := anyGraded(ctx, q, GradedAnyQuery, game, houses)
	if err != nil {
		return false, "", err
	}
	if theirs {
		err = scanGraded(ctx, q, GradedQuery, false, game, houses, gb.add)
		if err != nil {
			return false, "", err
		}
	}
	for _, row := range ours {
		gb.add(row)
	}
	return theirs || len(ours) > 0, unavailable, nil
}

// readAuctionGraded is our auction crawl's graded sales of game for the houses
// live, read under the newspaper's name for it, none where its check finds
// none; on an error, none at all.
func readAuctionGraded(ctx context.Context, q salesQuerier, game string, live pq.StringArray) ([]gradedRow, error) {
	name, named := AuctionGame(game)
	if !named {
		return nil, fmt.Errorf("no newspaper name for %q", game)
	}
	found, err := anyGraded(ctx, q, AuctionGradedAnyQuery, name, live)
	if err != nil || !found {
		return nil, err
	}
	var rows []gradedRow
	err = scanGraded(ctx, q, AuctionGradedQuery, true, name, live, func(row gradedRow) {
		rows = append(rows, row)
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// auctionsUnavailable is the note for our auction read failing with err: the
// tables missing, as they are before the newspaper first creates them, or not
// granted to the site, or any other error.
func auctionsUnavailable(err error) string {
	detail := err.Error()
	var pgErr *pq.Error
	if errors.As(err, &pgErr) {
		detail = pgErr.Message
	}
	return "auction sales unavailable, every house read from pokemonpricetracker: " + detail
}

// gradedFailure is a load's result and problem for err: a note for the table
// missing or unreadable, a problem for any other error.
func gradedFailure(err error) (result, problem string) {
	note := recentUnavailable(err)
	if note != "" {
		return strings.Replace(note, "recent sales", "graded sales", 1), ""
	}
	log.Println("graded sales:", err)
	return "", "cannot read graded sales: " + err.Error()
}

// anyGraded is an existence check's answer for game and the houses live.
func anyGraded(ctx context.Context, q salesQuerier, query, game string, live pq.StringArray) (bool, error) {
	rows, err := q.QueryContext(ctx, query, game, GradedSince, live)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var found bool
	if rows.Next() {
		err = rows.Scan(&found)
		if err != nil {
			return false, err
		}
	}
	return found, rows.Err()
}

// gradedRow is one row of GradedQuery or AuctionGradedQuery.
type gradedRow struct {
	ProductID int64
	Printing  string
	// How the source chose Printing: "default" is its guess at the card's
	// primary one, for a sale that names none.
	PrintingSource string
	Company        string
	Grade          float64
	Label          string
	Cents          int64
	At             time.Time
	Source         string
	ListingID      string
	BestOffer      bool
	Title          string
	// "hammer" for a price before the buyer's premium; only our auction
	// crawl's rows give one.
	PriceBasis string
	// Ours and Hammer are GradedSale's.
	Ours, Hammer bool
}

// scan reads rows' current row, from our auction crawl if ours.
func (row *gradedRow) scan(rows *sql.Rows, ours bool) error {
	err := rows.Scan(&row.ProductID, &row.Printing, &row.PrintingSource, &row.Company, &row.Grade,
		&row.Label, &row.Cents, &row.At, &row.Source, &row.ListingID, &row.BestOffer, &row.Title, &row.PriceBasis)
	row.setOrigin(ours)
	return err
}

// setOrigin marks row as our auction crawl's if ours, and a hammer price
// where its price basis says so; pokemonpricetracker's rows are neither.
func (row *gradedRow) setOrigin(ours bool) {
	row.Ours = ours
	row.Hammer = ours && row.PriceBasis == "hammer"
}

// scanGraded reads game's graded sales from query, GradedQuery or
// AuctionGradedQuery as ours says, for the houses live, handing add one row
// at a time.
func scanGraded(ctx context.Context, q salesQuerier, query string, ours bool, game string, live pq.StringArray, add func(gradedRow)) error {
	rows, err := q.QueryContext(ctx, query, game, GradedSince, live)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var row gradedRow
		err := row.scan(rows, ours)
		if err != nil {
			return err
		}
		add(row)
	}
	return rows.Err()
}
