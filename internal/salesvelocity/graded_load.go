package salesvelocity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"time"
	"weak"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/matcher"
)

// GradedQuery is pokemonpricetracker's graded sales of game $1 since $2, each
// under one product: a listing filed under several is some other card's too. A
// listing that aged out is kept; the source states no basis.
const GradedQuery = `
	SELECT g.tcgplayer_product_id, g.printing, coalesce(g.printing_source, ''), g.grading_company, g.grade,
	       coalesce(g.grade_label, ''), round(g.price * 100)::bigint, g.sold_at, g.source, g.listing_id,
	       coalesce(g.best_offer_accepted, false), g.title, ''
	  FROM pptgradedsalemodel g
	 WHERE g.sold_at >= $2
	   AND g.tcgplayer_product_id IN (SELECT product_id FROM tcgplayerproductinfomodel WHERE game_name = $1)
	   AND NOT EXISTS (SELECT 1 FROM pptgradedsalemodel o
	                    WHERE o.source = g.source AND o.listing_id = g.listing_id
	                      AND o.tcgplayer_product_id <> g.tcgplayer_product_id)`

// GradedAnyQuery says whether GradedQuery has a row: about a second where it
// has none, against GradedQuery reading the whole table to say so.
const GradedAnyQuery = `
	SELECT EXISTS (SELECT 1 FROM tcgplayerproductinfomodel i
	                 JOIN pptgradedsalemodel g ON g.tcgplayer_product_id = i.product_id
	                WHERE i.game_name = $1 AND g.sold_at >= $2)`

// auctionGradedSales is our crawl's sales of game $1 since $2, of every house,
// filed by a verdict newer than the sale under one product and printing, not
// unpaid nor removed, graded, priced and in dollars.
const auctionGradedSales = `
	  FROM auctionsalemodel s JOIN auctionmatchmodel m ON m.kind = 'sale' AND m.source = s.source AND m.item_id = s.sale_id
	 WHERE s.game = $1 AND s.sold_at >= $2 AND m.status = 'matched' AND s.removed_at IS NULL
	   AND m.tcgplayer_product_id IS NOT NULL AND m.printing IS NOT NULL AND m.matched_at >= s.updated_at
	   AND s.payment_status IS DISTINCT FROM 'unpaid' AND coalesce(m.grade, s.grade) IS NOT NULL AND s.price IS NOT NULL AND s.currency = 'USD'`

// auctionGradedQuery is auctionGradedSales in GradedQuery's columns: grader
// and grade the verdict's first, the house's as fallback, the label the
// sale's where its grade is the one used, an empty one being none, else the
// verdict's, as the lots read takes them (docs/adr/0013-auction-sales.md).
const auctionGradedQuery = `
	SELECT m.tcgplayer_product_id, m.printing, 'matched', coalesce(nullif(m.grader, ''), nullif(s.grader, ''), ''),
	       coalesce(m.grade, s.grade), coalesce(CASE WHEN m.grade IS NULL OR m.grade = s.grade THEN nullif(s.grade_label, '') END, m.grade_label, ''), round(s.price*100)::bigint,
	       s.sold_at, s.source, s.sale_id, false, coalesce(s.title, ''), coalesce(s.price_basis, '')` + auctionGradedSales

// auctionGradedAnyQuery says whether auctionGradedQuery has a row.
const auctionGradedAnyQuery = `
	SELECT EXISTS (SELECT 1` + auctionGradedSales + `)`

// manaPoolGradedQuery is the slabs Mana Pool sold since $1, less those it has
// since taken out of its list. The seller's description stands for a title.
const manaPoolGradedQuery = `
	SELECT u.product_key, coalesce(p.tcgplayer_product_id, 0), u.language, u.finish, u.grader, u.grade,
	       u.price_cents, u.sold_at, coalesce(u.url, ''), u.description
	  FROM manapooluniquesalemodel u LEFT JOIN manapoolproductmodel p ON p.product_key = u.product_key
	 WHERE u.grader IS NOT NULL AND u.grade IS NOT NULL AND u.gone_at IS NULL AND u.sold_at >= $1`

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

// GradedSince is the oldest sale read, where the site's price history starts.
var GradedSince = time.Date(2025, time.September, 1, 0, 0, 0, 0, time.UTC)

// GradedReload is how old a load gets before Load reads again; a load matched
// against another backend is read again at once.
const GradedReload = 6 * time.Hour

// Load reads game's graded sales, pokemonpricetracker's, our crawl's and, for
// Magic, Mana Pool's, into a new snapshot, unless the last one is on b and
// younger than GradedReload. A failure keeps the last one.
func (s *GradedStore) Load(ctx context.Context, db *sql.DB, b *matcher.Backend, game string, now time.Time) (result, problem string) {
	if !s.loading.CompareAndSwap(false, true) {
		return "", ""
	}
	defer s.loading.Store(false)

	current := s.current.Load()
	if current != nil && current.Backend == weak.Make(b) && now.Sub(current.Loaded) < GradedReload {
		return "", ""
	}

	gb := newGradedBuilder(CardMatcher(b), cardFacts(b), now)
	if b.Game == matcher.GameMagic {
		gb.pool = &manaPoolMatcher{b: b}
	}
	found, unavailable, err := readGraded(ctx, db, game, gb)
	if err != nil {
		return gradedFailure(err)
	}
	if !found {
		s.current.Store(&GradedSnapshot{Cards: map[string]*GradedCard{}, Day: startOfDay(now), Loaded: now, Backend: weak.Make(b)})
		if unavailable != "" {
			log.Println("graded sales:", unavailable)
		}
		return "", unavailable
	}

	snap := gb.snapshot()
	problem = gradedProblem(gb.st, len(snap.Cards), unavailable)
	if len(snap.Cards) == 0 && gb.st.rows > 0 {
		log.Println("graded sales:", problem)
		return gb.st.crawled, problem
	}
	snap.Backend = weak.Make(b)
	s.current.Store(snap)

	result = gb.st.report(len(snap.Cards))
	log.Println("graded sales:", result)
	if problem != "" {
		log.Println("graded sales:", problem)
	}
	return result, problem
}

// gradedProblem is a load's problem: that it kept no card of the sales it
// read, or else the builder's, and then unavailable, the failed reads' note.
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

// readGraded reads game's graded sales into gb, our crawl's, Mana Pool's and
// pokemonpricetracker's, a sale both it and our crawl have from our crawl
// alone. Where our crawl's read or Mana Pool's fails, unavailable says why and
// the others are read without it.
func readGraded(ctx context.Context, q salesQuerier, game string, gb *gradedBuilder) (found bool, unavailable string, err error) {
	ours, err := readAuctionGraded(ctx, q, game)
	if err != nil {
		if ctx.Err() != nil {
			return false, "", err
		}
		unavailable = auctionsUnavailable(err)
	}
	pool, err := readManaPoolGraded(ctx, q, gb.pool)
	if err != nil {
		if ctx.Err() != nil {
			return false, "", err
		}
		if unavailable != "" {
			unavailable += "; "
		}
		unavailable += "Mana Pool's graded sales unavailable: " + errDetail(err)
	}
	gb.st.crawled = crawledLine(ours)
	crawled := map[listingKey]bool{}
	for _, row := range ours {
		crawled[row.listing()] = true
	}
	ours = append(ours, pool...)

	theirs, err := anyGraded(ctx, q, GradedAnyQuery, game)
	if err != nil {
		return false, "", err
	}
	if theirs {
		err = scanGraded(ctx, q, GradedQuery, false, game, func(row gradedRow) {
			if !crawled[row.listing()] {
				gb.add(row)
			}
		})
		if err != nil {
			return false, "", err
		}
	}
	for _, row := range ours {
		gb.add(row)
	}
	return theirs || len(ours) > 0, unavailable, nil
}

// readAuctionGraded is our auction crawl's graded sales of game, of every
// house, read under the newspaper's name for it, none where its check finds
// none; on an error, none at all.
func readAuctionGraded(ctx context.Context, q salesQuerier, game string) ([]gradedRow, error) {
	name, named := AuctionGame(game)
	if !named {
		return nil, fmt.Errorf("no newspaper name for %q", game)
	}
	found, err := anyGraded(ctx, q, auctionGradedAnyQuery, name)
	if err != nil || !found {
		return nil, err
	}
	var rows []gradedRow
	err = scanGraded(ctx, q, auctionGradedQuery, true, name, func(row gradedRow) {
		rows = append(rows, row)
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// readManaPoolGraded is the slabs Mana Pool sold, each under its card in pool,
// none where pool is nil; on an error, none at all.
func readManaPoolGraded(ctx context.Context, q salesQuerier, pool *manaPoolMatcher) ([]gradedRow, error) {
	if pool == nil {
		return nil, nil
	}
	rows, err := q.QueryContext(ctx, manaPoolGradedQuery, naive(GradedSince))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sales []gradedRow
	for rows.Next() {
		row := gradedRow{Source: sourceKeys[SourceManaPool], Ours: true}
		var product manaPoolProduct
		var key, language, finish string
		err := rows.Scan(&key, &product.TCGplayerID, &language, &finish, &row.Company, &row.Grade,
			&row.Cents, &row.At, &row.ListingID, &row.Title)
		if err != nil {
			return nil, err
		}
		row.At = asUTC(row.At)
		row.CardID, _ = pool.match(product, key, language, finish)
		sales = append(sales, row)
	}
	err = rows.Err()
	if err != nil {
		return nil, err
	}
	return sales, nil
}

// crawledLine is the result's word on the newest matched sale of each house in
// ours, as "newest matched sale: alt 2026-12-04, fanatics 2026-12-07", empty for
// none. It is a note, not a problem: a house may sell a game too seldom for any
// window.
func crawledLine(ours []gradedRow) string {
	newest := map[string]time.Time{}
	for _, row := range ours {
		if row.At.After(newest[row.Source]) {
			newest[row.Source] = row.At
		}
	}
	if len(newest) == 0 {
		return ""
	}
	var houses []string
	for _, house := range slices.Sorted(maps.Keys(newest)) {
		houses = append(houses, house+" "+newest[house].UTC().Format(time.DateOnly))
	}
	return "newest matched sale: " + strings.Join(houses, ", ")
}

// auctionsUnavailable is the note for our auction read failing with err: the
// tables missing, as they are before the newspaper first creates them, or not
// granted to the site, or any other error.
func auctionsUnavailable(err error) string {
	return "auction sales unavailable, pokemonpricetracker's read without them: " + errDetail(err)
}

// errDetail is the database's own message for err, else err's.
func errDetail(err error) string {
	var pgErr *pq.Error
	if errors.As(err, &pgErr) {
		return pgErr.Message
	}
	return err.Error()
}

// gradedFailure is a load's result and problem for err: a note for the table
// missing or unreadable, a problem for any other error.
func gradedFailure(err error) (result, problem string) {
	note := recentUnavailable("graded sales", err)
	if note != "" {
		return note, ""
	}
	log.Println("graded sales:", err)
	return "", "cannot read graded sales: " + err.Error()
}

// anyGraded is an existence check's answer for game.
func anyGraded(ctx context.Context, q salesQuerier, query, game string) (bool, error) {
	rows, err := q.QueryContext(ctx, query, game, GradedSince)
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

// gradedRow is one row of GradedQuery, auctionGradedQuery or
// manaPoolGradedQuery.
type gradedRow struct {
	// CardID is a Mana Pool sale's card, "" for none: the others are matched
	// by ProductID and Printing.
	CardID    string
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
	// "hammer" for a price before the buyer's premium, "unknown" for one the
	// house does not say; only our auction crawl's rows give one.
	PriceBasis string
	// Ours, Hammer and BasisUnknown are GradedSale's.
	Ours, Hammer, BasisUnknown bool
}

// listingKey names a sale by its house and the house's id for it.
type listingKey struct {
	source, id string
}

// listing is row's key, the same for both origins: pokemonpricetracker writes
// a Fanatics id "fanatics:WEEKLY1", our crawl "WEEKLY1".
func (row gradedRow) listing() listingKey {
	return listingKey{row.Source, strings.TrimPrefix(row.ListingID, row.Source+":")}
}

// scan reads rows' current row, from our auction crawl if ours.
func (row *gradedRow) scan(rows *sql.Rows, ours bool) error {
	err := rows.Scan(&row.ProductID, &row.Printing, &row.PrintingSource, &row.Company, &row.Grade,
		&row.Label, &row.Cents, &row.At, &row.Source, &row.ListingID, &row.BestOffer, &row.Title, &row.PriceBasis)
	row.setOrigin(ours)
	return err
}

// setOrigin marks row as our auction crawl's if ours, and a hammer price or a
// price of unknown basis where its price basis says so; pokemonpricetracker's
// rows are none of these.
func (row *gradedRow) setOrigin(ours bool) {
	row.Ours = ours
	row.Hammer = ours && row.PriceBasis == "hammer"
	row.BasisUnknown = ours && row.PriceBasis == "unknown"
}

// scanGraded reads game's graded sales from query, GradedQuery or
// auctionGradedQuery as ours says, handing add one row at a time.
func scanGraded(ctx context.Context, q salesQuerier, query string, ours bool, game string, add func(gradedRow)) error {
	rows, err := q.QueryContext(ctx, query, game, GradedSince)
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
