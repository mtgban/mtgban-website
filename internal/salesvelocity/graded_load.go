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

// GradedQuery is game's graded sales since $2, less the houses $3 our crawl
// reads, each under one product: a listing filed under several is some other
// card's too. A listing that aged out is kept; the source states no basis.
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

// auctionGradedSales is our crawl's sales of game $1 since $2 of the houses $3,
// filed by a verdict newer than the sale under one product and printing, not
// unpaid nor removed, graded, priced and in dollars.
const auctionGradedSales = `
	  FROM auctionsalemodel s JOIN auctionmatchmodel m ON m.kind = 'sale' AND m.source = s.source AND m.item_id = s.sale_id
	 WHERE s.game = $1 AND s.sold_at >= $2 AND s.source = ANY($3) AND m.status = 'matched' AND s.removed_at IS NULL
	   AND m.tcgplayer_product_id IS NOT NULL AND m.printing IS NOT NULL AND m.matched_at >= s.updated_at
	   AND s.payment_status IS DISTINCT FROM 'unpaid' AND coalesce(m.grade, s.grade) IS NOT NULL AND s.price IS NOT NULL AND s.currency = 'USD'`

// auctionGradedQuery is auctionGradedSales in GradedQuery's columns: grader
// and grade the verdict's first, the house's as fallback, the label the
// sale's first, an empty one being none, as the lots read takes them
// (docs/adr/0013-auction-sales.md).
const auctionGradedQuery = `
	SELECT m.tcgplayer_product_id, m.printing, 'matched', coalesce(nullif(m.grader, ''), nullif(s.grader, ''), ''),
	       coalesce(m.grade, s.grade), coalesce(nullif(s.grade_label, ''), m.grade_label, ''), round(s.price*100)::bigint,
	       s.sold_at, s.source, s.sale_id, false, coalesce(s.title, ''), coalesce(s.price_basis, '')` + auctionGradedSales

// auctionGradedAnyQuery says whether auctionGradedQuery has a row.
const auctionGradedAnyQuery = `
	SELECT EXISTS (SELECT 1` + auctionGradedSales + `)`

// auctionGames is the newspaper's name for each site game: the cli_name in
// mtgban_newspaper/games.py, which no test here reads, so a game added to
// gameMap needs it checked there by hand.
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

// auctionSalesStaleAfter is how old a live house's newest matched sale may be:
// the houses close auctions every week, so a longer gap means our crawl or its
// matching stopped, which the fallback to pokemonpricetracker does not catch.
const auctionSalesStaleAfter = 8 * 24 * time.Hour

// GradedSince is the oldest sale read, where the site's price history starts.
var GradedSince = time.Date(2025, time.September, 1, 0, 0, 0, 0, time.UTC)

// GradedReload is how old a load gets before Load reads again; a load matched
// against another backend, or read with other houses live, is read again at
// once.
const GradedReload = 6 * time.Hour

// Load reads game's graded sales, pokemonpricetracker's and our crawl's of the
// houses live, into a new snapshot, unless the last one is on b with the same
// houses and younger than GradedReload. A failure keeps the last one.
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

	gb := newGradedBuilder(CardMatcher(b), cardFacts(b), now)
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

// readGraded reads game's graded sales into gb: the houses live from our
// crawl, the rest from pokemonpricetracker. Where our read fails, every house
// comes from pokemonpricetracker and unavailable says why; where it reads no
// recent sale of a live house, unavailable names it.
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
		newest := newestByHouse(ours)
		unavailable += quietHouses(live, newest, gb.now)
		gb.st.crawled = crawledLine(live, newest)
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
	found, err := anyGraded(ctx, q, auctionGradedAnyQuery, name, live)
	if err != nil || !found {
		return nil, err
	}
	var rows []gradedRow
	err = scanGraded(ctx, q, auctionGradedQuery, true, name, live, func(row gradedRow) {
		rows = append(rows, row)
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// newestByHouse is the time of the newest sale in ours of each house.
func newestByHouse(ours []gradedRow) map[string]time.Time {
	newest := map[string]time.Time{}
	for _, row := range ours {
		if row.At.After(newest[row.Source]) {
			newest[row.Source] = row.At
		}
	}
	return newest
}

// crawledLine is the result's word on each live house's newest crawled sale,
// as "newest crawled sale: fanatics 2026-12-07, goldin none".
func crawledLine(live []string, newest map[string]time.Time) string {
	if len(live) == 0 {
		return ""
	}
	houses := make([]string, len(live))
	for i, house := range live {
		at, found := newest[house]
		houses[i] = house + " none"
		if found {
			houses[i] = house + " " + at.UTC().Format(time.DateOnly)
		}
	}
	return "newest crawled sale: " + strings.Join(houses, ", ")
}

// quietHouses is the note on the houses live with no sale in newest within
// auctionSalesStaleAfter of now, empty where each has one.
func quietHouses(live []string, newest map[string]time.Time, now time.Time) string {
	var quiet []string
	for _, house := range live {
		at, found := newest[house]
		switch {
		case !found:
			quiet = append(quiet, house+" none")
		case now.Sub(at) > auctionSalesStaleAfter:
			quiet = append(quiet, house+" none since "+at.UTC().Format(time.DateOnly))
		}
	}
	if len(quiet) == 0 {
		return ""
	}
	return "matched auction sales, " + strings.Join(quiet, ", ") + ": the crawl or the matching may have stopped"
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

// gradedRow is one row of GradedQuery or auctionGradedQuery.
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
// auctionGradedQuery as ours says, for the houses live, handing add one row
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
