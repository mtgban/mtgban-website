// Package salesvelocity reads the copies a marketplace sells a day per card from
// the newspaper's sales tables, holds the last load, and watches the pull behind it.
package salesvelocity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"weak"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/currency"
)

const (
	// Window is the days the rate is taken over, ending on the last complete sale day.
	Window = 30
	// Days back the last sale is looked for.
	lookback = 365
	// How many days ago a card with none sold in the window may have last sold
	// and still show its 0 a day.
	quietAfter = 90
	// How long a sale day whose load failed waits before a retry.
	retryAfter = 6 * time.Hour
)

// Sales is one card's sales over the window and its last sale.
type Sales struct {
	Copies, Orders, Days int32
	// The days of the window the sales are counted over, 0 for all of them.
	Span int32
	// Whether Span is that short because the card first sold in the window.
	New bool
	// The copies and orders in the window's last TrendDays.
	RecentCopies, RecentOrders int32
	// The orders in the TrendBase days before those, and how many of the days
	// they are counted over, 0 for all of them.
	UsualOrders, UsualDays int32
	// The first and last sale over the lookback.
	FirstSale, LastSale time.Time
	// The newest order's price per copy, whether that is approximate, and its
	// condition abbreviated, all empty with none.
	LastPrice     float64
	LastApprox    bool
	LastCondition string
	// The median sale price over the window, weighted by orders.
	Price float64

	// How fast it sells against its price band, Bands[Band].
	Pace Pace
	Band int8
}

// Pace is how fast a card sells against cards of a like price.
type Pace int8

const (
	// PaceNone is a card with no sales loaded.
	PaceNone Pace = iota
	// PaceSlow is the slowest quarter of a price band, and a card with no
	// sale in the window.
	PaceSlow
	// PaceSteady is down to the slowest quarter.
	PaceSteady
	// PaceFast is the next three tenths after the fastest.
	PaceFast
	// PaceFastest is the fastest tenth of a price band.
	PaceFastest
)

// String names the pace, as the stylesheets' velocity-<name> classes do.
func (p Pace) String() string {
	switch p {
	case PaceSlow:
		return "slow"
	case PaceSteady:
		return "steady"
	case PaceFast:
		return "fast"
	case PaceFastest:
		return "fastest"
	}
	return ""
}

// Over is the days of a window the sales are counted over.
func (v Sales) Over(window int) int {
	if v.Span > 0 {
		return int(v.Span)
	}
	return window
}

// PerDay is the copies sold a day over window days, or those of them counted. A
// new card's is over its last TrendDays, as its sales change fast.
func (v Sales) PerDay(window int) float64 {
	if v.New {
		return float64(v.RecentCopies) / float64(min(v.Over(window), TrendDays))
	}
	return float64(v.Copies) / float64(v.Over(window))
}

const (
	// TrendDays is the end of the window a trend compares with the days before it.
	TrendDays = 7
	// TrendBase is how many days before those show a card's usual pace.
	TrendBase = 60
	// The fewest orders in the window a trend is read from, and how many times
	// its usual pace a card sells at to count as rising. One under
	// trendBusyOrders has to reach trendQuietFactor, as chance moves it further.
	trendMinOrders   = 10
	trendBusyOrders  = 30
	trendFactor      = 2.5
	trendQuietFactor = 4
	// The most times faster the details print: past it the days before hold
	// few orders, and the ratio says more about them than the trend.
	trendCap = 10
	// The fewest cards with a trend that show their market's.
	minTrends = 200
)

// trend is how many times its usual pace a card sold at over the last
// TrendDays, in orders, false with too few of them to tell from noise. A new
// card has no usual pace, and one whose sales are not all known over the window
// has no trend.
func (v Sales) trend() (float64, bool) {
	if v.Span > 0 || v.Orders < trendMinOrders || v.UsualOrders <= 0 {
		return 0, false
	}
	return float64(v.RecentOrders) / TrendDays / (float64(v.UsualOrders) / float64(v.usualDays())), true
}

// Rising is v's trend against its market's, busy, or 0 when that is too few
// times to tell from noise. A quiet market does not make a card rising.
func (v Sales) Rising(busy float64) float64 {
	ratio, _ := v.trend()
	ratio /= max(busy, 1)
	if ratio < trendFactor || v.Orders < trendBusyOrders && ratio < trendQuietFactor {
		return 0
	}
	return ratio
}

// usualDays is the days UsualOrders are counted over.
func (v Sales) usualDays() int {
	if v.UsualDays > 0 {
		return int(v.UsualDays)
	}
	return TrendBase
}

// marketTrend is the middle card's trend, so that a sale week, when every card
// sells more, does not have them all rising: 0 with too few cards to tell.
func marketTrend(cards map[string]*Sales) float64 {
	var trends []float64
	for _, v := range cards {
		if trend, ok := v.trend(); ok {
			trends = append(trends, trend)
		}
	}
	if len(trends) < minTrends {
		return 0
	}
	slices.Sort(trends)
	return trends[len(trends)/2]
}

// Snapshot is one load of the sales, keyed by card uuid.
type Snapshot struct {
	Market Market
	// The last complete sale day, which the window ends on.
	Day    time.Time
	Cards  map[string]*Sales
	Window int
	// The price bands each card's pace is judged within.
	Bands []Band
	// The market's own trend, which each card's is judged against.
	Busy float64
	// The cards with a last sale price, and why there are none when the
	// order table could not be read.
	Priced int
	Note   string

	// The backend whose card ids key Cards, held weakly so a snapshot
	// outliving a datastore reload does not keep the old backend alive
	Backend weak.Pointer[matcher.Backend]
}

// failure is the sale day whose load last failed, and when.
type failure struct {
	Day, At time.Time
}

// Store is the last load and what decides the next one. The zero value is
// empty and ready to use.
type Store struct {
	current atomic.Pointer[Snapshot]
	failed  atomic.Pointer[failure]
	// loading gates concurrent loads (datastore loads and cron).
	loading atomic.Bool
}

// Snapshot is the last load, nil before the first.
func (s *Store) Snapshot() *Snapshot {
	return s.current.Load()
}

// Publish makes snap the last load.
func (s *Store) Publish(snap *Snapshot) {
	s.current.Store(snap)
}

// DayQuery is the newest day this game has a sale, none over the window; the
// scrape lags today by a day. It walks the date index down to the first sale: a
// max() has to read every row a game has, which for Magic is a scan of the whole table.
const DayQuery = `
	SELECT sale_date
	  FROM tcgplayersalesdata
	 WHERE sale_date > current_date - $2::int
	   AND product_id IN (SELECT product_id FROM tcgplayerproductinfomodel WHERE game_name = $1)
	 ORDER BY sale_date DESC
	 LIMIT 1`

// GlobalDayQuery is the newest day any game has a sale, none over the window.
// It walks the same date index as DayQuery, with no game to keep to, so it
// stops at the first row rather than reading the whole table as a max() does.
const GlobalDayQuery = `
	SELECT sale_date
	  FROM tcgplayersalesdata
	 WHERE sale_date > current_date - $1::int
	 ORDER BY sale_date DESC
	 LIMIT 1`

// WindowQuery is the copies, orders, sale days and median sale price per
// product and printing of one game, and the orders and copies in its last $4 days.
const WindowQuery = `
	SELECT product_id, variant,
	       coalesce(sum(sales_count), 0), coalesce(sum(num_orders), 0), count(*),
	       coalesce(sum(median_price * num_orders) / nullif(sum(num_orders), 0), 0)::float8,
	       coalesce(sum(num_orders) FILTER (WHERE sale_date > $2::date - $4::int), 0),
	       coalesce(sum(sales_count) FILTER (WHERE sale_date > $2::date - $4::int), 0)
	  FROM tcgplayersalesdata
	 WHERE sale_date BETWEEN $1::date AND $2::date
	   AND product_id IN (SELECT product_id FROM tcgplayerproductinfomodel WHERE game_name = $3)
	 GROUP BY 1, 2`

// LastQuery is the last and first sale per product and printing of one game over
// the lookback, and its orders from $4 to $5.
const LastQuery = `
	SELECT product_id, variant, max(sale_date), min(sale_date),
	       coalesce(sum(num_orders) FILTER (WHERE sale_date BETWEEN $4::date AND $5::date), 0)
	  FROM tcgplayersalesdata
	 WHERE sale_date BETWEEN $1::date AND $2::date
	   AND product_id IN (SELECT product_id FROM tcgplayerproductinfomodel WHERE game_name = $3)
	 GROUP BY 1, 2`

// LastOrderQuery is the newest order per product and printing of one game,
// whatever its date, with its listing from the recent sales.
const LastOrderQuery = `
	SELECT product_id, variant, order_date, condition, round(purchase_price * 100)::bigint,
	       coalesce((SELECT max(r.custom_listing_id)
	                   FROM tcgplayerrecentsalemodel r
	                  WHERE r.product_id = l.product_id AND r.variant = l.variant
	                    AND r.condition = l.condition AND r.order_date = l.order_date
	                    AND r.purchase_price = l.purchase_price), '')
	  FROM tcgplayerlastsalemodel l
	 WHERE product_id IN (SELECT product_id FROM tcgplayerproductinfomodel WHERE game_name = $1)
	 ORDER BY product_id, variant`

// salesRow is one row of WindowQuery.
type salesRow struct {
	ProductID            int64
	Variant              string
	Copies, Orders, Days int32
	Price                float64
	RecentOrders         int32
	RecentCopies         int32
}

// lastRow is one row of LastQuery.
type lastRow struct {
	ProductID int64
	Variant   string
	Last      time.Time
	First     time.Time
	// The orders in the TrendBase days before the last TrendDays.
	UsualOrders int32
}

// orderRow is a product and printing's newest order, at an approximate price.
type orderRow struct {
	ProductID int64
	Variant   string
	At        time.Time
	Condition string
	Price     float64
}

// salesPair is a product in one printing, as the sales table keys it.
type salesPair struct {
	productID int64
	variant   string
}

// Load reads game's last complete sale day into the store once it is new. What it
// found goes in result or problem for the job's dashboard row, both empty while
// another load runs or a failed day waits out its retry, so that failure stands.
func (s *Store) Load(ctx context.Context, db *sql.DB, b *matcher.Backend, game string) (result, problem string) {
	if !s.loading.CompareAndSwap(false, true) {
		return "", ""
	}
	defer s.loading.Store(false)

	// This game's newest sale only says it sold in the window: the newspaper
	// writes a sale day for every game at once, so the partial one is the
	// newest across them all.
	var newest time.Time
	err := db.QueryRowContext(ctx, DayQuery, game, Window).Scan(&newest)
	if errors.Is(err, sql.ErrNoRows) {
		result = fmt.Sprintf("no sales in the last %d days", Window)
		log.Println("sales velocity:", result)
		return result, ""
	}
	if err == nil {
		err = db.QueryRowContext(ctx, GlobalDayQuery, Window).Scan(&newest)
	}
	if err != nil {
		log.Println("sales velocity:", err)
		return "", "cannot read the newspaper: " + err.Error()
	}
	return s.loadDay(b, lastCompleteSaleDay(newest), "sales velocity", func(day time.Time) (*Snapshot, int, error) {
		return query(ctx, db, b, game, day)
	})
}

// loadDay publishes what read makes of day for b's cards, once it is new. The
// log names the load by what.
func (s *Store) loadDay(b *matcher.Backend, day time.Time, what string, read func(day time.Time) (*Snapshot, int, error)) (result, problem string) {
	current := s.current.Load()
	// A datastore reload brings new card ids, so the day is read again for them
	if current != nil && current.Backend != weak.Make(b) {
		current = nil
	}
	if current != nil && current.Day.Equal(day) {
		return alreadyLoadedLine(current), ""
	}
	if !due(current, s.failed.Load(), day, time.Now()) {
		return "", ""
	}

	snap, unmatched, err := read(day)
	if err != nil {
		log.Println(what+":", err)
		s.failed.Store(&failure{Day: day, At: time.Now()})
		return "", "failed to load " + day.Format(time.DateOnly) + ": " + err.Error()
	}
	s.current.Store(snap)
	result = report(snap, unmatched)
	log.Println(what+":", result)
	return result, ""
}

// lastCompleteSaleDay is the day before the newest of any game: the newspaper
// writes a day as it pulls each product, so for hours the newest holds only part
// of its sales.
func lastCompleteSaleDay(newest time.Time) time.Time {
	return newest.AddDate(0, 0, -1)
}

// due reports whether day should load, given the loaded and the last failed one.
func due(current *Snapshot, failed *failure, day, now time.Time) bool {
	if current != nil && current.Day.Equal(day) {
		return false
	}
	return failed == nil || !failed.Day.Equal(day) || now.Sub(failed.At) >= retryAfter
}

// salesQuerier is a database or one of its transactions.
type salesQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// readSalesRows reads game's window ending on day, per product and printing.
func readSalesRows(ctx context.Context, q salesQuerier, game string, day time.Time) ([]salesRow, error) {
	from := day.AddDate(0, 0, 1-Window)
	rows, err := q.QueryContext(ctx, WindowQuery, from.Format(time.DateOnly), day.Format(time.DateOnly), game, TrendDays)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var all []salesRow
	for rows.Next() {
		var row salesRow
		err := rows.Scan(&row.ProductID, &row.Variant, &row.Copies, &row.Orders, &row.Days, &row.Price, &row.RecentOrders, &row.RecentCopies)
		if err != nil {
			return nil, err
		}
		all = append(all, row)
	}
	return all, rows.Err()
}

// usualRange is the first and last of the days showing how a card usually
// sells, for a window ending on day.
func usualRange(day time.Time) (from, to time.Time) {
	to = day.AddDate(0, 0, -TrendDays)
	return to.AddDate(0, 0, 1-TrendBase), to
}

// readLastRows reads game's last sale over the lookback ending on day, per product and printing.
func readLastRows(ctx context.Context, q salesQuerier, game string, day time.Time) ([]lastRow, error) {
	from := day.AddDate(0, 0, 1-lookback)
	usualFrom, usualTo := usualRange(day)
	rows, err := q.QueryContext(ctx, LastQuery, from.Format(time.DateOnly), day.Format(time.DateOnly), game,
		usualFrom.Format(time.DateOnly), usualTo.Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var all []lastRow
	for rows.Next() {
		var row lastRow
		err := rows.Scan(&row.ProductID, &row.Variant, &row.Last, &row.First, &row.UsualOrders)
		if err != nil {
			return nil, err
		}
		all = append(all, row)
	}
	return all, rows.Err()
}

// readOrderRows reads game's newest orders, per product and printing. Each is
// priced by newOrder as the Sales column's is: two prices near one paid would
// narrow it down.
func readOrderRows(ctx context.Context, q salesQuerier, game string) ([]orderRow, error) {
	rows, err := q.QueryContext(ctx, LastOrderQuery, game)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var all []orderRow
	for rows.Next() {
		var row orderRow
		var condition sql.NullString
		var cents int64
		var listing string
		err := rows.Scan(&row.ProductID, &row.Variant, &row.At, &condition, &cents, &listing)
		if err != nil {
			return nil, err
		}
		row.Condition = condition.String
		// A timestamp without zone holds UTC, whatever location the driver gives it.
		y, m, d := row.At.Date()
		hh, mm, ss := row.At.Clock()
		row.At = time.Date(y, m, d, hh, mm, ss, row.At.Nanosecond(), time.UTC)
		o, _ := newOrder(recentRow{ProductID: row.ProductID, Variant: row.Variant, At: row.At, Cents: cents, ListingID: listing})
		row.Price = float64(o.Cents) / 100
		all = append(all, row)
	}
	return all, rows.Err()
}

// ordersUnavailable is the note for err being the order table missing or
// unreadable, empty for any other error.
func ordersUnavailable(err error) string {
	var pgErr *pq.Error
	if errors.As(err, &pgErr) && (pgErr.Code == "42P01" || pgErr.Code == "42501") {
		return "last sale prices unavailable: " + pgErr.Message
	}
	return ""
}

// CardMatcher resolves a product and printing to b's card id, "" for none.
func CardMatcher(b *matcher.Backend) func(productID int64, variant string) string {
	return func(productID int64, variant string) string {
		cardID, err := b.Match(&matcher.InputCard{
			ID:     strconv.FormatInt(productID, 10),
			Finish: variant,
			Foil:   variant != "Normal",
		})
		if err != nil {
			return ""
		}
		return cardID
	}
}

// salesRead is what readSales read: the window, the lookback, the newest
// orders, and the note on why there are none.
type salesRead struct {
	rows   []salesRow
	last   []lastRow
	orders []orderRow
	note   string
}

// readSales reads game's window and lookback in one snapshot, then its newest
// orders, loading without them when their table is missing or unreadable.
func readSales(ctx context.Context, db *sql.DB, game string, day time.Time) (salesRead, error) {
	rows, last, err := readSnapshot(ctx, db, game, day)
	if err != nil {
		return salesRead{}, err
	}
	read := salesRead{rows: rows, last: last}
	orders, err := readOrderRows(ctx, db, game)
	read.orders, read.note, err = ordersOrNote(ctx, orders, err)
	if err != nil {
		return salesRead{}, err
	}
	return read, nil
}

// ordersOrNote is what an order read came to: its orders, or none and a note
// when their table is missing or unreadable, or its error.
func ordersOrNote(ctx context.Context, orders []orderRow, err error) ([]orderRow, string, error) {
	if err == nil {
		return orders, "", nil
	}
	note := ordersUnavailable(err)
	if note == "" || ctx.Err() != nil {
		return nil, "", err
	}
	return nil, note, nil
}

// readSnapshot reads the window and the lookback in one read-only repeatable read.
func readSnapshot(ctx context.Context, db *sql.DB, game string, day time.Time) ([]salesRow, []lastRow, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := readSalesRows(ctx, tx, game, day)
	if err != nil {
		return nil, nil, err
	}
	last, err := readLastRows(ctx, tx, game, day)
	if err != nil {
		return nil, nil, err
	}
	return rows, last, nil
}

// query reads game's sales to day, ends the transaction, then keys them by b's
// cards and grades their pace: day's snapshot, and the pairs no card matched.
func query(ctx context.Context, db *sql.DB, b *matcher.Backend, game string, day time.Time) (*Snapshot, int, error) {
	read, err := readSales(ctx, db, game, day)
	if err != nil {
		return nil, 0, err
	}
	cards, unmatched := build(read.rows, read.last, read.orders, CardMatcher(b))
	if len(cards) == 0 {
		return nil, unmatched, fmt.Errorf("no cards matched in %d pairs to %s, keeping the previous load", len(read.last), day.Format(time.DateOnly))
	}
	countFromFirstSale(cards, day)
	snap := &Snapshot{
		Day: day, Cards: cards, Window: Window, Bands: grade(cards), Busy: marketTrend(cards),
		Priced: pricedCount(cards), Note: read.note, Backend: weak.Make(b),
	}
	return snap, unmatched, nil
}

// pricedCount is the cards with a last sale price.
func pricedCount(cards map[string]*Sales) int {
	n := 0
	for _, v := range cards {
		if v.LastPrice > 0 {
			n++
		}
	}
	return n
}

// build keys the pairs by card uuid and counts the pairs no card matches.
func build(rows []salesRow, last []lastRow, orders []orderRow, match func(productID int64, variant string) string) (map[string]*Sales, int) {
	cards := map[string]*Sales{}
	resolved := map[salesPair]string{}
	unmatched := 0
	entry := func(productID int64, variant string) *Sales {
		key := salesPair{productID, variant}
		cardID, seen := resolved[key]
		if !seen {
			cardID = match(productID, variant)
			resolved[key] = cardID
			if cardID == "" {
				unmatched++
			}
		}
		if cardID == "" {
			return nil
		}
		v := cards[cardID]
		if v == nil {
			v = &Sales{}
			cards[cardID] = v
		}
		return v
	}
	for _, row := range last {
		v := entry(row.ProductID, row.Variant)
		if v == nil {
			continue
		}
		if row.Last.After(v.LastSale) {
			v.LastSale = row.Last
		}
		if v.FirstSale.IsZero() || row.First.Before(v.FirstSale) {
			v.FirstSale = row.First
		}
		v.UsualOrders += row.UsualOrders
	}
	// The newest order per card, picked before any date moves; a pair with no
	// card entry is not a sales pair, so it neither makes one nor counts.
	newest := map[*Sales]orderRow{}
	for _, o := range orders {
		key := salesPair{o.ProductID, o.Variant}
		cardID, seen := resolved[key]
		if !seen {
			cardID = match(o.ProductID, o.Variant)
			// A miss stays unrecorded, so a sales pair of it is still counted unmatched.
			if cardID != "" {
				resolved[key] = cardID
			}
		}
		v := cards[cardID]
		if cardID == "" || v == nil || o.Price <= 0 || startOfDay(o.At).Before(v.LastSale) {
			continue
		}
		if best, ok := newest[v]; !ok || o.At.After(best.At) {
			newest[v] = o
		}
	}
	for v, o := range newest {
		v.LastSale = startOfDay(o.At)
		v.LastPrice = o.Price
		v.LastApprox = true
		v.LastCondition = shortCondition(o.Condition)
	}
	for _, row := range rows {
		v := entry(row.ProductID, row.Variant)
		if v == nil {
			continue
		}
		if row.Orders > 0 {
			v.Price = (v.Price*float64(v.Orders) + row.Price*float64(row.Orders)) / float64(v.Orders+row.Orders)
		}
		v.Copies += row.Copies
		v.Orders += row.Orders
		v.RecentOrders += row.RecentOrders
		v.RecentCopies += row.RecentCopies
		// The larger count, not the sum: the rows can't say which days overlap.
		v.Days = max(v.Days, row.Days)
	}
	return cards, unmatched
}

const (
	// The fewest days known that a rate is taken over.
	minSpan = 7
	// The fewest orders that show a card first sold in the window to be new:
	// with fewer it may be an old one that seldom sells.
	newMinOrders = 5
)

// countFromFirstSale has a card's sales counted from the day it first sold,
// rather than over days it was not yet out: a new card's over the window ending
// on day, any other's over the days showing its usual pace. A card whose sales
// are not all known over the window keeps its span, as its first known sale may
// not be its first.
func countFromFirstSale(cards map[string]*Sales, day time.Time) {
	start := day.AddDate(0, 0, 1-Window)
	for _, v := range cards {
		if v.Span > 0 {
			continue
		}
		out := int(day.Sub(v.FirstSale)/(24*time.Hour)) + 1
		if v.Orders >= newMinOrders && v.FirstSale.After(start) {
			v.Span = int32(out)
			v.New = true
			continue
		}
		before := out - TrendDays
		if before > 0 && before < v.usualDays() {
			v.UsualDays = int32(before)
		}
	}
}

// startOfDay is t's UTC date at midnight, as the lookback's dates scan.
func startOfDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// shortCondition is the feed's grade abbreviated, "" for a sealed product's
// Unopened, anything else as sent.
func shortCondition(condition string) string {
	switch condition {
	case "Near Mint":
		return "NM"
	case "Lightly Played":
		return "LP"
	case "Moderately Played":
		return "MP"
	case "Heavily Played":
		return "HP"
	case "Damaged":
		return "DMG"
	case "Unopened":
		return ""
	}
	return condition
}

// priceText is the last sale's price and condition, "$ 12.34 LP", with a ~ before
// an approximate one, empty with no price.
func priceText(v Sales, d currency.Display) string {
	if v.LastPrice <= 0 {
		return ""
	}
	price := d.Format(v.LastPrice)
	if v.LastApprox {
		price = "~" + price
	}
	if c := v.LastCondition; c != "" {
		price += " " + c
	}
	return price
}

// lastSaleText is the last sale's price, condition and date, as the details
// print it, the date with its year only when that is not day's.
func lastSaleText(v Sales, day time.Time, d currency.Display) string {
	date := v.LastSale.Format("Jan 2")
	if v.LastSale.Year() != day.Year() {
		date = v.LastSale.Format("Jan 2, 2006")
	}
	if price := priceText(v, d); price != "" {
		return price + " · " + date
	}
	return date
}

// bandEdges split the cards, by price in dollars, into the bands a pace is
// judged within: copies sold a day hold level to about $30 and fall above it.
var bandEdges = []float64{1, 3, 10, 30, 100, 300}

// minBand is the fewest cards a band is graded on; a smaller one joins the
// band below it, or the lowest the one above.
const minBand = 200

// Band is the prices from Low up to High, with no bound where one is 0.
type Band struct {
	Low, High float64
}

// String is the band's prices: "under $1", "at $10–30", "at $300+", or empty
// for a band holding every price.
func (b Band) String() string {
	dollars := func(x float64) string { return strconv.FormatFloat(x, 'f', -1, 64) }
	switch {
	case b.Low == 0 && b.High == 0:
		return ""
	case b.Low == 0:
		return "under $" + dollars(b.High)
	case b.High == 0:
		return "at $" + dollars(b.Low) + "+"
	}
	return "at $" + dollars(b.Low) + "–" + dollars(b.High)
}

// grade sets each card's pace against the cards of its price band that sold
// in the window, and returns the bands. A card with no sale in it is slow.
func grade(cards map[string]*Sales) []Band {
	type group struct {
		band  Band
		cards []*Sales
	}
	groups := make([]group, len(bandEdges)+1)
	for i := range groups {
		if i > 0 {
			groups[i].band.Low = bandEdges[i-1]
		}
		if i < len(bandEdges) {
			groups[i].band.High = bandEdges[i]
		}
	}
	for _, v := range cards {
		if v.Copies == 0 {
			v.Pace = PaceSlow
			continue
		}
		i := sort.Search(len(bandEdges), func(i int) bool { return bandEdges[i] > v.Price })
		groups[i].cards = append(groups[i].cards, v)
	}
	for i := len(groups) - 1; i > 0; i-- {
		if len(groups[i].cards) < minBand {
			groups[i-1].cards = append(groups[i-1].cards, groups[i].cards...)
			groups[i-1].band.High = groups[i].band.High
			groups = slices.Delete(groups, i, i+1)
		}
	}
	if len(groups) > 1 && len(groups[0].cards) < minBand {
		groups[1].cards = append(groups[1].cards, groups[0].cards...)
		groups[1].band.Low = 0
		groups = groups[1:]
	}

	bands := make([]Band, len(groups))
	for i, g := range groups {
		bands[i] = g.band
		rates := make([]float64, len(g.cards))
		for j, v := range g.cards {
			rates[j] = v.PerDay(Window)
		}
		slices.Sort(rates)
		n := len(rates)
		for _, v := range g.cards {
			slower, _ := slices.BinarySearch(rates, v.PerDay(Window))
			v.Band = int8(i)
			// In whole counts, so a share on a cut-off is never a hair under it.
			switch {
			case 10*slower >= 9*n:
				v.Pace = PaceFastest
			case 10*slower >= 6*n:
				v.Pace = PaceFast
			case 4*slower >= n:
				v.Pace = PaceSteady
			default:
				v.Pace = PaceSlow
			}
		}
	}
	return bands
}

// For is a copy of a card's sales, false when it has none or s is nil.
func (s *Snapshot) For(cardID string) (Sales, bool) {
	if s == nil {
		return Sales{}, false
	}
	v, found := s.Cards[cardID]
	if !found {
		return Sales{}, false
	}
	return *v, true
}

// Shown reports whether a card's rate is worth showing: it sold in the last
// quietAfter days.
func (s *Snapshot) Shown(cardID string) bool {
	v, found := s.For(cardID)
	return found && (v.Copies > 0 || v.LastSale.After(s.Day.AddDate(0, 0, -quietAfter)))
}

// report is a load's line on the admin dashboard.
func report(snap *Snapshot, unmatched int) string {
	return fmt.Sprintf("%d cards over the %d days to %s, %d not matched%s",
		len(snap.Cards), snap.Window, snap.Day.Format(time.DateOnly), unmatched, pricedSuffix(snap.Priced, snap.Note))
}

// alreadyLoadedLine is the dashboard line for a load that finds snap's day loaded.
func alreadyLoadedLine(snap *Snapshot) string {
	return fmt.Sprintf("%d cards over the %d days to %s, already loaded%s",
		len(snap.Cards), snap.Window, snap.Day.Format(time.DateOnly), pricedSuffix(snap.Priced, snap.Note))
}

// pricedSuffix is the dashboard line's count of priced cards and its note, if any.
func pricedSuffix(priced int, note string) string {
	line := fmt.Sprintf(", %d with a last sale price", priced)
	if note != "" {
		line += "; " + note
	}
	return line
}

// paceNote says how a card sells against its price band, "Slow for a $10–30
// card", empty for a card not graded or with no sale in the window.
func paceNote(v Sales, bands []Band) string {
	if v.Pace == PaceNone || v.Copies == 0 || int(v.Band) >= len(bands) {
		return ""
	}
	before, after := "", ""
	band := bands[v.Band].String()
	price, priced := strings.CutPrefix(band, "at ")
	if priced {
		before = price + " "
	} else if band != "" {
		after = " " + band
	}
	if v.Pace == PaceFastest {
		return "Among the fastest " + before + "cards" + after
	}
	pace := v.Pace.String()
	return strings.ToUpper(pace[:1]) + pace[1:] + " for a " + before + "card" + after
}

// trendCells are the details' cells on a card rising the times given, ending
// the orders row, empty for one not rising.
func trendCells(rising float64) string {
	if rising == 0 {
		return ""
	}
	return fmt.Sprintf("|%d-day trend|%s", TrendDays, trendText(rising))
}

// trendText is how many times faster a card sells, as the pages print it.
func trendText(rising float64) string {
	if rising > trendCap {
		return fmt.Sprintf("over %d×", trendCap)
	}
	return fmt.Sprintf("%.1f×", rising)
}

// Heading names the details of a rate at market over days, for a tooltip
// showing them away from the sales row. The default marketplace goes unnamed.
func Heading(market Market, days int) string {
	where := ""
	if market == ManaPool {
		where = " on Mana Pool"
	}
	return fmt.Sprintf("**Sold%s in the last %d days**", where, days)
}

// text is a card's rate and its details (tip_html format) over the window of
// days to day: the counts two pairs a row, the trend ending the second, then
// after a blank line, which rules it off, the last sale. Fewer days than the
// window's say why.
func text(v Sales, window int, day time.Time, trend string, d currency.Display) (rate, detail string) {
	last := ""
	if !v.LastSale.IsZero() {
		last = "|last sale|" + lastSaleText(v, day, d)
	}
	over := v.Over(window)
	if v.Copies == 0 {
		detail = fmt.Sprintf("no sale in %d days", over)
		if last != "" {
			detail += "\n" + last
		}
		return "0/day", detail
	}

	perDay := v.PerDay(window)
	rate = strconv.FormatFloat(perDay, 'f', 1, 64) + "/day"
	switch {
	case perDay == 0:
		rate = "0/day"
	case perDay < 0.1:
		rate = "<0.1/day"
	}

	lines := []string{
		fmt.Sprintf("|copies|%d|days|%d/%d", v.Copies, v.Days, over),
		"|orders|" + strconv.Itoa(int(v.Orders)) + trend,
	}
	switch {
	case v.New:
		first := "first sold " + v.FirstSale.Format("Jan 2")
		if over > TrendDays {
			first += fmt.Sprintf(", rate over the last %d days", TrendDays)
		}
		lines = append(lines, first)
	case over < window:
		lines = append(lines, fmt.Sprintf("only %d days of sales on record", over))
	}
	if last != "" {
		lines = append(lines, "", last)
	}
	return rate, strings.Join(lines, "\n")
}

// notableFloor is the rate worth showing on a table of cards: anything lower
// prints as 0.1/day or less, which is noise there.
const notableFloor = 0.15

// View is a card's rate and details, prices in d, both empty without data,
// and whether it sells fast enough to show the rate on a table of cards.
func (s *Snapshot) View(cardID string, d currency.Display) (rate, detail string, notable bool) {
	v, found := s.For(cardID)
	if !found {
		return "", "", false
	}
	rate, detail = text(v, Window, s.Day, trendCells(v.Rising(s.Busy)), d)
	return rate, detail, v.PerDay(Window) >= notableFloor
}

// Rising reports whether a card sells markedly faster in the last TrendDays.
func (s *Snapshot) Rising(cardID string) bool {
	v, found := s.For(cardID)
	return found && v.Rising(s.Busy) > 0
}

// RisingTiers ranks the cards Rising reports from 1 to tiers, tiers holding
// those at trendCap or past it. The steps between are even on a log scale.
func (s *Snapshot) RisingTiers(tiers int) map[string]int {
	if s == nil {
		return nil
	}
	ranked := map[string]int{}
	for cardID, v := range s.Cards {
		times := v.Rising(s.Busy)
		if times == 0 {
			continue
		}
		share := math.Log(times/trendFactor) / math.Log(float64(trendCap)/trendFactor)
		ranked[cardID] = 1 + min(int(share*float64(tiers)), tiers-1)
	}
	return ranked
}

// TrendText is how many times faster than usual a rising card sells, and its
// copies a day, empty for a card not rising.
func (s *Snapshot) TrendText(cardID string) string {
	v, found := s.For(cardID)
	if !found {
		return ""
	}
	times := v.Rising(s.Busy)
	if times == 0 {
		return ""
	}
	return fmt.Sprintf("%s · %.1f/day", trendText(times), v.PerDay(Window))
}

// Pace is how fast a card sells for its price, PaceNone without data.
func (s *Snapshot) Pace(cardID string) Pace {
	v, _ := s.For(cardID)
	return v.Pace
}

// PaceNote says what a card's pace was judged against, for a tooltip on its
// rate, empty where the rate has no band behind it.
func (s *Snapshot) PaceNote(cardID string) string {
	v, found := s.For(cardID)
	if !found {
		return ""
	}
	return paceNote(v, s.Bands)
}

// Rates is the copies sold a day of each card with data.
func (s *Snapshot) Rates(cardIDs []string) map[string]float64 {
	rates := make(map[string]float64, len(cardIDs))
	for _, cardID := range cardIDs {
		v, found := s.For(cardID)
		if found {
			rates[cardID] = v.PerDay(Window)
		}
	}
	return rates
}
