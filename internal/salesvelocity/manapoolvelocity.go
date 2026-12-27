package salesvelocity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math/bits"
	"slices"
	"time"
	"weak"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/matcher"
)

const (
	// How many days a product may be behind the pull before its sales say
	// nothing of how it sells now.
	maxBehind = 2
	// How old the newest finished pull may be; one runs every night.
	manaPoolStaleAfter = 36 * time.Hour
)

// ManaPoolRunQuery is the newest finished pull: the last day whose sales it
// read whole, and when it ended, naive UTC.
const ManaPoolRunQuery = `
	SELECT through_date, finished_at
	  FROM manapoolrunmodel
	 ORDER BY through_date DESC, id DESC
	 LIMIT 1`

// ManaPoolCatalogQuery is every product the pull reads, the languages it reads
// it in, and the days its sales are all known: from complete_from, null for
// all of them, to read_through.
const ManaPoolCatalogQuery = `
	SELECT product_key, kind, coalesce(tcgplayer_product_id, 0), languages, complete_from, read_through
	  FROM manapoolproductmodel`

// ManaPoolWindowQuery is, per product, language and finish with a sale since
// $1, the first and last of those days, the best graded of the last day's
// sales, and the copies, sales, days and median price from $2, or the
// product's first complete day, to $3, with the sales in the last $4 days,
// those before them from $5 on, and the copies in the last $4 days. The days are a bit each, the last one's the
// lowest. A sale has no time, so the last day's sales have no order.
const ManaPoolWindowQuery = `
	SELECT s.product_key, s.language, s.finish, min(s.sale_date), max(s.sale_date),
	       max(ARRAY[s.sale_date - $1::date,
	                 -coalesce(array_position(ARRAY['NM', 'LP', 'MP', 'HP', 'DMG'], s.condition), 6),
	                 -s.price_cents]),
	       coalesce(sum(s.quantity) FILTER (WHERE s.sale_date >= greatest($2::date, p.complete_from)), 0),
	       count(*) FILTER (WHERE s.sale_date >= greatest($2::date, p.complete_from)),
	       coalesce(bit_or(1 << ($3::date - s.sale_date)) FILTER (WHERE s.sale_date >= greatest($2::date, p.complete_from)), 0),
	       coalesce(percentile_cont(0.5) WITHIN GROUP (ORDER BY s.price_cents)
	                FILTER (WHERE s.sale_date >= greatest($2::date, p.complete_from)), 0) / 100,
	       count(*) FILTER (WHERE s.sale_date >= greatest($2::date, p.complete_from) AND s.sale_date > $3::date - $4::int),
	       count(*) FILTER (WHERE s.sale_date BETWEEN greatest($5::date, p.complete_from) AND $3::date - $4::int),
	       coalesce(sum(s.quantity) FILTER (WHERE s.sale_date >= greatest($2::date, p.complete_from) AND s.sale_date > $3::date - $4::int), 0)
	  FROM manapoolsalemodel s
	  JOIN manapoolproductmodel p USING (product_key)
	 WHERE s.sale_date BETWEEN $1::date AND $3::date
	   AND s.gone_at IS NULL
	 GROUP BY 1, 2, 3`

// ManaPoolOlderQuery is every product, language and finish last sold before $1.
const ManaPoolOlderQuery = `
	SELECT product_key, language, finish
	  FROM manapoolsalemodel
	 WHERE gone_at IS NULL
	 GROUP BY 1, 2, 3
	HAVING max(sale_date) < $1::date`

// manaPoolListing is one row of ManaPoolCatalogQuery, less its key.
type manaPoolListing struct {
	manaPoolProduct
	Languages []string
	// The first day of sales all known, zero for every one, and the last.
	From, Through time.Time
}

// span is the days of the window to day the listing's sales are all known over.
func (l manaPoolListing) span(day time.Time) int {
	from := day.AddDate(0, 0, 1-Window)
	if l.From.After(from) {
		from = l.From
	}
	through := day
	if l.Through.Before(through) {
		through = l.Through
	}
	return int(through.Sub(from)/(24*time.Hour)) + 1
}

// usualDays is the days showing its usual pace, for a window ending on day,
// that the sales of a listing known over that whole window are known over too,
// 0 for all of them.
func (l manaPoolListing) usualDays(day time.Time) int32 {
	from, to := usualRange(day)
	if !l.From.After(from) {
		return 0
	}
	return int32(to.Sub(l.From)/(24*time.Hour)) + 1
}

// rated reports whether the listing's sales are known well enough for a rate.
func (l manaPoolListing) rated(day time.Time) bool {
	return !l.Through.Before(day.AddDate(0, 0, -maxBehind)) && l.span(day) >= minSpan
}

// manaPoolSold is one row of ManaPoolWindowQuery.
type manaPoolSold struct {
	Product, Language, Finish string
	First, Last               time.Time
	// The last sale's day, its condition's place and its price, the last two negated.
	Newest         []int64
	Copies, Orders int32
	Days           uint32
	Price          float64
	RecentOrders   int32
	UsualOrders    int32
	RecentCopies   int32
}

// manaPoolOlder is one row of ManaPoolOlderQuery.
type manaPoolOlder struct {
	Product, Language, Finish string
}

// LoadManaPool is Load for Mana Pool's sales, which are all Magic's: it reads
// what the newest finished pull stored.
func (s *Store) LoadManaPool(ctx context.Context, db *sql.DB, b *matcher.Backend, now time.Time) (result, problem string) {
	if !s.loading.CompareAndSwap(false, true) {
		return "", ""
	}
	defer s.loading.Store(false)

	var day, finished time.Time
	err := db.QueryRowContext(ctx, ManaPoolRunQuery).Scan(&day, &finished)
	if errors.Is(err, sql.ErrNoRows) {
		return "no finished pull yet", ""
	}
	if err != nil {
		log.Println("Mana Pool velocity:", err)
		return "", "cannot read the newspaper: " + err.Error()
	}
	result, problem = s.loadDay(b, asUTC(day), "Mana Pool velocity", func(day time.Time) (*Snapshot, int, error) {
		return queryManaPool(ctx, db, b, day)
	})
	if problem == "" && now.Sub(asUTC(finished)) > manaPoolStaleAfter {
		problem = "has had no finished pull since " + finished.Format(time.DateOnly)
	}
	return result, problem
}

// queryManaPool is day's snapshot, and the products sold that no card matched.
func queryManaPool(ctx context.Context, db *sql.DB, b *matcher.Backend, day time.Time) (*Snapshot, int, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	catalog, err := readManaPoolCatalog(ctx, tx)
	if err != nil {
		return nil, 0, err
	}
	sold, err := readManaPoolSold(ctx, tx, day)
	if err != nil {
		return nil, 0, err
	}
	older, err := readManaPoolOlder(ctx, tx, day)
	if err != nil {
		return nil, 0, err
	}
	// The matching below needs no connection
	_ = tx.Rollback()

	cards, unmatched := buildManaPoolSales(catalog, sold, older, day, newManaPoolMatcher(b))
	if len(cards) == 0 {
		return nil, unmatched, fmt.Errorf("no cards matched in %d products to %s, keeping the previous load", len(catalog), day.Format(time.DateOnly))
	}
	countFromFirstSale(cards, day)
	short := 0
	for _, listing := range catalog {
		if !listing.rated(day) {
			short++
		}
	}
	snap := &Snapshot{
		Market: ManaPool, Day: day, Cards: cards, Window: Window, Bands: grade(cards), Busy: marketTrend(cards),
		Priced: pricedCount(cards), Backend: weak.Make(b),
	}
	if short > 0 {
		snap.Note = fmt.Sprintf("%d products with too few days on record for a rate", short)
	}
	return snap, unmatched, nil
}

// readManaPoolCatalog is every product the pull reads, by key.
func readManaPoolCatalog(ctx context.Context, q salesQuerier) (map[string]manaPoolListing, error) {
	rows, err := q.QueryContext(ctx, ManaPoolCatalogQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	catalog := map[string]manaPoolListing{}
	for rows.Next() {
		var key, kind string
		var listing manaPoolListing
		var from sql.NullTime
		err := rows.Scan(&key, &kind, &listing.TCGplayerID, pq.Array(&listing.Languages), &from, &listing.Through)
		if err != nil {
			return nil, err
		}
		listing.Sealed = kind == "sealed"
		if from.Valid {
			listing.From = asUTC(from.Time)
		}
		listing.Through = asUTC(listing.Through)
		catalog[key] = listing
	}
	return catalog, rows.Err()
}

// readManaPoolSold is what sold over the lookback to day.
func readManaPoolSold(ctx context.Context, q salesQuerier, day time.Time) ([]manaPoolSold, error) {
	since, from := day.AddDate(0, 0, 1-lookback), day.AddDate(0, 0, 1-Window)
	usualFrom, _ := usualRange(day)
	rows, err := q.QueryContext(ctx, ManaPoolWindowQuery,
		since.Format(time.DateOnly), from.Format(time.DateOnly), day.Format(time.DateOnly), TrendDays,
		usualFrom.Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var all []manaPoolSold
	for rows.Next() {
		var row manaPoolSold
		err := rows.Scan(&row.Product, &row.Language, &row.Finish, &row.First, &row.Last, pq.Array(&row.Newest),
			&row.Copies, &row.Orders, &row.Days, &row.Price, &row.RecentOrders, &row.UsualOrders, &row.RecentCopies)
		if err != nil {
			return nil, err
		}
		row.First, row.Last = asUTC(row.First), asUTC(row.Last)
		all = append(all, row)
	}
	return all, rows.Err()
}

// readManaPoolOlder is what last sold before the lookback to day.
func readManaPoolOlder(ctx context.Context, q salesQuerier, day time.Time) ([]manaPoolOlder, error) {
	since := day.AddDate(0, 0, 1-lookback)
	rows, err := q.QueryContext(ctx, ManaPoolOlderQuery, since.Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var all []manaPoolOlder
	for rows.Next() {
		var row manaPoolOlder
		err := rows.Scan(&row.Product, &row.Language, &row.Finish)
		if err != nil {
			return nil, err
		}
		all = append(all, row)
	}
	return all, rows.Err()
}

// buildManaPoolSales keys what sold by card, and gives a card of the catalog that
// sold none an entry of its own, since its rate is 0 rather than unknown. A
// token Mana Pool lists under each of its faces sells as the products together,
// and has no rate where they are not known over the same days. It counts the
// products, languages and finishes sold that no card matches.
func buildManaPoolSales(catalog map[string]manaPoolListing, sold []manaPoolSold, older []manaPoolOlder, day time.Time, m manaPoolMatcher) (map[string]*Sales, int) {
	cards := map[string]*Sales{}
	unrated := map[string]bool{}
	for key, listing := range catalog {
		rated := listing.rated(day)
		span := int32(listing.span(day))
		if span == Window {
			span = 0
		}
		usual := int32(0)
		if span == 0 {
			usual = listing.usualDays(day)
		}
		finishes := []string{"NF", "FO", "EF"}
		if listing.Sealed {
			finishes = []string{""}
		}
		for _, language := range listing.Languages {
			for _, finish := range finishes {
				cardID, _ := m.match(listing.manaPoolProduct, key, language, finish)
				if cardID == "" {
					continue
				}
				v := cards[cardID]
				if v == nil {
					cards[cardID] = &Sales{Span: span, UsualDays: usual}
				} else if usual > 0 && int(usual) < v.usualDays() {
					v.UsualDays = usual
				}
				if !rated || v != nil && v.Span != span {
					unrated[cardID] = true
				}
			}
		}
	}
	for cardID := range unrated {
		delete(cards, cardID)
	}
	unmatched := 0
	newest, days := map[string][]int64{}, map[string]uint32{}
	for _, row := range sold {
		listing := catalog[row.Product]
		cardID, _ := m.match(listing.manaPoolProduct, row.Product, row.Language, row.Finish)
		if cardID == "" {
			unmatched++
			continue
		}
		v := cards[cardID]
		if v == nil {
			continue
		}
		if row.Orders > v.Orders {
			v.Price = row.Price
		}
		v.Copies += row.Copies
		v.Orders += row.Orders
		v.RecentOrders += row.RecentOrders
		v.RecentCopies += row.RecentCopies
		v.UsualOrders += row.UsualOrders
		days[cardID] |= row.Days
		v.Days = int32(bits.OnesCount32(days[cardID]))
		if v.FirstSale.IsZero() || row.First.Before(v.FirstSale) {
			v.FirstSale = row.First
		}
		if len(row.Newest) == 3 && slices.Compare(row.Newest, newest[cardID]) > 0 {
			newest[cardID] = row.Newest
			v.LastSale = row.Last
			v.LastCondition = manaPoolConditions[-row.Newest[1]-1]
			v.LastPrice = float64(-row.Newest[2]) / 100
		}
	}
	soldBefore := map[string]bool{}
	for _, row := range older {
		cardID, _ := m.match(catalog[row.Product].manaPoolProduct, row.Product, row.Language, row.Finish)
		soldBefore[cardID] = true
	}
	for cardID, v := range cards {
		v.NeverSold = v.FirstSale.IsZero() && !soldBefore[cardID]
	}
	return cards, unmatched
}
