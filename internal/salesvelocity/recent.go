package salesvelocity

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"maps"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/currency"
)

// Grades are the conditions an order is kept under: the feed's Near Mint
// through Damaged as the Buyers column heads its buylist, then the one a
// sealed product sells in.
var Grades = [...]string{"NM", "SP", "MP", "HP", "PO", unopened}

// unopened is the condition of every sealed order, and the grade it is kept under.
const unopened = "Unopened"

const (
	// RecentShown is the orders a grade shows before the rest fold away.
	RecentShown = 5
	// GradedShown is the sales a slab's grade shows before the rest fold
	// away: a card has many more grades than conditions.
	GradedShown = 3
	// The orders kept per card and grade, as the newspaper keeps them.
	recentDepth = 20
	// How far before the newest stamp read an incremental load reads again. The
	// newspaper writes each product in one short transaction stamped at its
	// start, so rows commit out of stamp order by seconds; repeats are dropped.
	recentOverlap = 10 * time.Minute
)

// Market is the marketplace an order sold on.
type Market uint8

// The marketplaces whose orders are loaded.
const (
	TCGplayer Market = iota
	ManaPool
	marketCount
)

// String is the market's name as the Sales pane prints it.
func (m Market) String() string {
	return [marketCount]string{"TCGplayer", "Mana Pool"}[m]
}

// Order is one order: when, the price of one copy, the copies.
type Order struct {
	// Seconds since the epoch, UTC. Mana Pool tells the day alone, so its
	// orders are at the start of it.
	At uint32
	// Cents is near the price paid where approximate moved it, see newOrder.
	Cents uint32
	// The rest of the newspaper's key, hashed, so two sales stay two:
	// the product, printing, listing and the date's fraction of a
	// second, or Mana Pool's product, language, finish and ordinal.
	ID     uint32
	Qty    uint16
	Market Market
}

// Recent is a card's newest orders per grade, Grades[i] in Grades[i], newest first.
type Recent struct {
	Grades [len(Grades)][]Order
	// Page is the card's page on Mana Pool, "" with no order from there.
	Page string
}

// RecentSnapshot is the loaded orders, keyed by card uuid.
type RecentSnapshot struct {
	Cards map[string]*Recent
	// The newest stamp read, by the newspaper's clock: the next load reads
	// what was written after it.
	Pulled time.Time
	// When the last full load ran.
	Full time.Time

	// The backend whose card ids key Cards, held weakly like Snapshot's.
	Backend weak.Pointer[matcher.Backend]
}

// For is the card's orders, if any were loaded.
func (s *RecentSnapshot) For(cardID string) (*Recent, bool) {
	if s == nil {
		return nil, false
	}
	r, found := s.Cards[cardID]
	return r, found
}

// Markets is the marketplaces' loaded orders, which the Sales pane shows as
// one, and the medians of them. NewMarkets makes one.
type Markets struct {
	TCGplayer, ManaPool *RecentSnapshot
	// Medians is each card's median per grade, as of At, over the orders For
	// answers.
	Medians map[string]Medians
	At      time.Time
}

// NewMarkets is the marketplaces' orders, nil for none, with their medians as
// of now.
func NewMarkets(tcg, pool *RecentSnapshot, now time.Time) Markets {
	m := Markets{TCGplayer: tcg, ManaPool: pool, At: now}
	var cards int
	for _, snap := range []*RecentSnapshot{tcg, pool} {
		if snap != nil {
			cards = max(cards, len(snap.Cards))
		}
	}
	m.Medians = make(map[string]Medians, cards)
	for _, snap := range []*RecentSnapshot{tcg, pool} {
		if snap == nil {
			continue
		}
		for cardID := range snap.Cards {
			_, found := m.Medians[cardID]
			if !found {
				m.Medians[cardID] = m.For(cardID).medians(now)
			}
		}
	}
	return m
}

// Has reports whether the card has orders on any marketplace.
func (m Markets) Has(cardID string) bool {
	_, found := m.TCGplayer.For(cardID)
	if !found {
		_, found = m.ManaPool.For(cardID)
	}
	return found
}

// For is the card's newest orders per grade over the marketplaces, nil for none.
func (m Markets) For(cardID string) *Recent {
	tcg, _ := m.TCGplayer.For(cardID)
	pool, _ := m.ManaPool.For(cardID)
	if tcg == nil || pool == nil {
		return cmp.Or(tcg, pool)
	}
	return tcg.with(pool)
}

// with is r and added together, each grade cut to its newest, in a new value.
func (r *Recent) with(added *Recent) *Recent {
	merged := &Recent{Page: cmp.Or(added.Page, r.Page)}
	for i := range merged.Grades {
		merged.Grades[i] = newestOrders(r.Grades[i], added.Grades[i])
	}
	return merged
}

// RecentStore is the last load of one marketplace's orders. The zero value is
// empty and ready to use.
type RecentStore struct {
	current atomic.Pointer[RecentSnapshot]
	loading atomic.Bool
}

// Snapshot is the last load, nil before the first.
func (s *RecentStore) Snapshot() *RecentSnapshot {
	return s.current.Load()
}

// RecentSales is the last load of every marketplace's orders with their
// medians. The zero value is empty and ready to use.
type RecentSales struct {
	tcgplayer, manaPool RecentStore

	refreshing sync.Mutex
	current    atomic.Pointer[Markets]
}

// Markets is the last loads, published with the medians of their orders.
func (s *RecentSales) Markets() Markets {
	m := s.current.Load()
	if m == nil {
		return Markets{}
	}
	return *m
}

// Publish makes m's orders and medians the last loads.
func (s *RecentSales) Publish(m Markets) {
	s.refreshing.Lock()
	defer s.refreshing.Unlock()
	s.tcgplayer.current.Store(m.TCGplayer)
	s.manaPool.current.Store(m.ManaPool)
	s.current.Store(&m)
}

// Load reads game's orders as RecentStore.Load does and works the medians out
// again.
func (s *RecentSales) Load(ctx context.Context, db *sql.DB, b *matcher.Backend, game string, now time.Time) (result, problem string) {
	result, problem = s.tcgplayer.Load(ctx, db, b, game, now)
	s.refresh(now)
	return result, problem
}

// LoadManaPool is Load for Mana Pool's sales.
func (s *RecentSales) LoadManaPool(ctx context.Context, db *sql.DB, b *matcher.Backend, now time.Time) (result, problem string) {
	result, problem = s.manaPool.LoadManaPool(ctx, db, b, now)
	s.refresh(now)
	return result, problem
}

// refresh publishes the stores' last loads with their medians as of now. It
// runs after a failed load too: the orders are then the same, but the days a
// median counts back have moved.
func (s *RecentSales) refresh(now time.Time) {
	s.refreshing.Lock()
	defer s.refreshing.Unlock()
	m := NewMarkets(s.tcgplayer.Snapshot(), s.manaPool.Snapshot(), now)
	s.current.Store(&m)
}

// RecentQuery is the orders of one game stamped after a time, naive UTC as
// the newspaper writes it.
const RecentQuery = `
	SELECT product_id, variant, condition, order_date,
	       round(purchase_price * 100)::bigint, quantity, custom_listing_id, pulled_at
	  FROM tcgplayerrecentsalemodel
	 WHERE pulled_at > $1
	   AND product_id IN (SELECT product_id FROM tcgplayerproductinfomodel WHERE game_name = $2)`

// recentRow is one row of RecentQuery.
type recentRow struct {
	ProductID int64
	Variant   string
	Condition string
	At        time.Time
	Cents     int64
	Qty       int64
	ListingID string
	Pulled    time.Time
}

// Load reads game's orders into a new snapshot: all of them when there is
// none or it read no order, the backend changed, or the last full load was
// another UTC day, otherwise only those written since the last load. A
// failure keeps the last snapshot for the next run to retry.
func (s *RecentStore) Load(ctx context.Context, db *sql.DB, b *matcher.Backend, game string, now time.Time) (result, problem string) {
	return s.load(b, now, "recent sales", func(since time.Time, rb *recentBuilder) error {
		rb.match = recentMatcher(b)
		return scanRecent(ctx, db, game, since, rb)
	})
}

// load is Load over scan, which reads the orders stamped after a time into a
// builder. The log names it by what.
func (s *RecentStore) load(b *matcher.Backend, now time.Time, what string, scan func(since time.Time, rb *recentBuilder) error) (result, problem string) {
	if !s.loading.CompareAndSwap(false, true) {
		return "", ""
	}
	defer s.loading.Store(false)

	current := s.current.Load()
	full := fullLoad(current, b, now)
	since := time.Time{}
	if !full {
		since = current.Pulled.Add(-recentOverlap)
	}

	var base *RecentSnapshot
	if !full {
		base = current
	}
	rb := newRecentBuilder(base, nil)
	err := scan(since, rb)
	if err != nil {
		note := recentUnavailable(what, err)
		if note != "" {
			return note, ""
		}
		log.Println(what+":", err)
		return "", "cannot read " + what + ": " + err.Error()
	}

	snap := rb.snapshot(base)
	stats := rb.st
	if full && len(snap.Cards) == 0 && stats.rows > 0 {
		return "", fmt.Sprintf("no cards matched in %d orders, keeping the previous load", stats.rows)
	}
	snap.Backend = weak.Make(b)
	snap.Full = now
	if !full {
		snap.Full = current.Full
	}
	s.current.Store(snap)

	result = stats.report(full, len(snap.Cards))
	log.Println(what+":", result)
	return result, ""
}

// fullLoad reports whether a load reads every order rather than those
// written since current: with none loaded or no order read, which leaves no
// stamp to read from, for a new backend, and once a day so orders deleted
// from the table leave the snapshot.
func fullLoad(current *RecentSnapshot, b *matcher.Backend, now time.Time) bool {
	return current == nil || current.Pulled.IsZero() || current.Backend != weak.Make(b) || !startOfDay(current.Full).Equal(startOfDay(now))
}

// scanRecent reads game's orders stamped after since into rb one row at a
// time, so a full load never holds them all.
func scanRecent(ctx context.Context, q salesQuerier, game string, since time.Time, rb *recentBuilder) error {
	rows, err := q.QueryContext(ctx, RecentQuery, naive(since), game)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var row recentRow
		err := rows.Scan(&row.ProductID, &row.Variant, &row.Condition, &row.At, &row.Cents, &row.Qty, &row.ListingID, &row.Pulled)
		if err != nil {
			return err
		}
		row.At = asUTC(row.At)
		row.Pulled = asUTC(row.Pulled)
		rb.add(row)
	}
	return rows.Err()
}

// naive is t's UTC wall clock, for comparing with a timestamp without zone.
func naive(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05.999999")
}

// asUTC reads a timestamp without zone as the UTC it holds, whatever
// location the driver gave it.
func asUTC(t time.Time) time.Time {
	y, m, d := t.Date()
	hh, mm, ss := t.Clock()
	return time.Date(y, m, d, hh, mm, ss, t.Nanosecond(), time.UTC)
}

// recentUnavailable is the note for err being the table of what missing or
// unreadable, empty for any other error.
func recentUnavailable(what string, err error) string {
	var pgErr *pq.Error
	if errors.As(err, &pgErr) && (pgErr.Code == "42P01" || pgErr.Code == "42501") {
		return what + " unavailable: " + pgErr.Message
	}
	return ""
}

// gradeIndex is condition's index in Grades, -1 for one that is not kept.
func gradeIndex(condition string) int {
	switch condition {
	case "Near Mint":
		return 0
	case "Lightly Played":
		return 1
	case "Moderately Played":
		return 2
	case "Heavily Played":
		return 3
	case "Damaged":
		return 4
	case unopened:
		return 5
	}
	return -1
}

// recentStats counts what a load read and could not keep.
type recentStats struct {
	rows, unmatched, undated int
	// Orders of a card the datastore has, but not in their language.
	foreign int
	// Orders per condition with no grade.
	dropped map[string]int
}

// report is the job's line for a load.
func (st recentStats) report(full bool, cards int) string {
	kind := "new"
	if full {
		kind = "full"
	}
	line := fmt.Sprintf("%d cards, %d orders read (%s)", cards, st.rows, kind)
	if st.unmatched > 0 {
		line += fmt.Sprintf(", %d unmatched", st.unmatched)
	}
	if st.foreign > 0 {
		line += fmt.Sprintf(", %d in a language with no card", st.foreign)
	}
	if len(st.dropped) > 0 {
		names := make([]string, 0, len(st.dropped))
		for condition, n := range st.dropped {
			names = append(names, fmt.Sprintf("%q %d", condition, n))
		}
		sort.Strings(names)
		line += ", no grade for " + strings.Join(names, ", ")
	}
	return line
}

// recentBuilder keys rows by card and grade, on top of a base snapshot for
// an incremental load.
type recentBuilder struct {
	match  func(row recentRow) string
	added  map[string]*Recent
	pulled time.Time
	st     recentStats
}

// recentMatcher resolves an order to b's id for what it sold, "" for none: a
// sealed order's product through the sealed products, since only Magic's
// datastore matches a sealed id, and any other as the velocity does.
func recentMatcher(b *matcher.Backend) func(row recentRow) string {
	card := CardMatcher(b)
	sealed := b.BuildSealedProductMap("tcgplayerProductId")
	return func(row recentRow) string {
		if row.Condition != unopened {
			return card(row.ProductID, row.Variant)
		}
		// Two products under one id cannot be told apart: every sealed
		// order's variant is Normal, a foil drop's included.
		uuids := sealed[int(row.ProductID)]
		if len(uuids) != 1 {
			return ""
		}
		return uuids[0]
	}
}

// newRecentBuilder starts a load on top of base, nil for a full one.
func newRecentBuilder(base *RecentSnapshot, match func(row recentRow) string) *recentBuilder {
	rb := &recentBuilder{match: match, added: map[string]*Recent{}}
	if base != nil {
		rb.pulled = base.Pulled
	}
	return rb
}

// add files row under its card and grade.
func (rb *recentBuilder) add(row recentRow) {
	rb.read(row.Pulled)
	grade := gradeIndex(row.Condition)
	if grade < 0 {
		rb.drop(row.Condition)
		return
	}
	order, ok := newOrder(row)
	if !ok {
		rb.st.undated++
		return
	}
	cardID := rb.match(row)
	if cardID == "" {
		rb.st.unmatched++
		return
	}
	rb.file(cardID, grade, order)
}

// read counts a row stamped at pulled.
func (rb *recentBuilder) read(pulled time.Time) {
	rb.st.rows++
	if pulled.After(rb.pulled) {
		rb.pulled = pulled
	}
}

// drop counts a row whose condition is no grade.
func (rb *recentBuilder) drop(condition string) {
	if rb.st.dropped == nil {
		rb.st.dropped = map[string]int{}
	}
	rb.st.dropped[condition]++
}

// file puts order under its card and grade, cutting a busy grade back to its
// newest as it grows, and answers the card's orders.
func (rb *recentBuilder) file(cardID string, grade int, order Order) *Recent {
	r := rb.added[cardID]
	if r == nil {
		r = &Recent{}
		rb.added[cardID] = r
	}
	r.Grades[grade] = append(r.Grades[grade], order)
	if len(r.Grades[grade]) >= 2*recentDepth {
		r.Grades[grade] = newestOrders(nil, r.Grades[grade])
	}
	return r
}

// snapshot is base with the cards the rows touched rebuilt; base is never changed.
func (rb *recentBuilder) snapshot(base *RecentSnapshot) *RecentSnapshot {
	cards := map[string]*Recent{}
	if base != nil {
		cards = maps.Clone(base.Cards)
	}
	for cardID, r := range rb.added {
		old := cards[cardID]
		if old == nil {
			old = &Recent{}
		}
		cards[cardID] = old.with(r)
	}
	return &RecentSnapshot{Cards: cards, Pulled: rb.pulled}
}

// newOrder is row as an Order at an approximate price, false when its date does
// not fit.
func newOrder(row recentRow) (Order, bool) {
	h := fnv.New32a()
	fmt.Fprintf(h, "%d\x00%s\x00%s\x00%d", row.ProductID, row.Variant, row.ListingID, row.At.Nanosecond())
	o, ok := clampOrder(TCGplayer, row.At, row.Cents, row.Qty, h.Sum32())
	o.Cents = approximate(o)
	return o, ok
}

// clampOrder is an order with its price and copies held to what fits, false
// when its date does not.
func clampOrder(market Market, when time.Time, cents, qty int64, id uint32) (Order, bool) {
	at := when.Unix()
	if at < 0 || at > math.MaxUint32 {
		return Order{}, false
	}
	return Order{
		At:     uint32(at),
		Cents:  uint32(min(max(cents, 0), math.MaxUint32)),
		ID:     id,
		Qty:    uint16(min(max(qty, 1), math.MaxUint16)),
		Market: market,
	}, true
}

// byNewest sorts orders newest first, then by price and copies, as the
// newspaper ranks them, then by identity so equal orders sit together.
type byNewest []Order

func (o byNewest) Len() int      { return len(o) }
func (o byNewest) Swap(i, j int) { o[i], o[j] = o[j], o[i] }
func (o byNewest) Less(i, j int) bool {
	if o[i].At != o[j].At {
		return o[i].At > o[j].At
	}
	if o[i].Cents != o[j].Cents {
		return o[i].Cents > o[j].Cents
	}
	if o[i].Qty != o[j].Qty {
		return o[i].Qty > o[j].Qty
	}
	return o[i].ID > o[j].ID
}

// newestOrders is kept and added together, each order once by its whole
// identity, newest first and at most recentDepth, in a new slice.
func newestOrders(kept, added []Order) []Order {
	if len(added) == 0 && len(kept) == 0 {
		return nil
	}
	all := make([]Order, 0, len(kept)+len(added))
	all = append(all, kept...)
	all = append(all, added...)
	sort.Sort(byNewest(all))
	out := all[:0]
	for i, o := range all {
		if i > 0 && o == all[i-1] {
			continue
		}
		out = append(out, o)
		if len(out) == recentDepth {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out[:len(out):len(out)]
}

// Line is one order as the Sales pane prints it.
type Line struct {
	Date       string
	Source     string
	Price, Qty string
	// Icon is a Lucide icon drawn in Qty's place.
	Icon string
	// Link is where Source sells the card in this grade, or a graded sale's
	// own listing, "" for a name with no link. Note explains the price.
	Link, Note string
	// Approx is a price near the sale's own, not the one paid.
	Approx bool
	// Sponsored is a Link that carries an affiliate campaign.
	Sponsored bool
}

// logos are the files under img/logo of the sources that have one.
var logos = map[string]string{
	"Mana Pool": "manapool.png",
	"eBay":      "ebay.png",
	"Fanatics":  "fanatics.png",
	"Goldin":    "goldin.png",
	"Alt":       "alt.png",
	"Heritage":  "heritage.png",
}

// Logo is the file under img/logo of Source's logo, "" for one with none.
func (l Line) Logo() string {
	return logos[l.Source]
}

// Group is one grade's orders: their median, the newest RecentShown, then the
// rest.
type Group struct {
	Grade string
	// Median, none where no order counts, and each line's Price are amounts in
	// the display currency whose sign is Symbol.
	Median string
	// MedianLabel is "90d median" for one of the last medianDays days' orders
	// alone, else "median", and MedianNote says how many it is of.
	MedianLabel string
	MedianNote  string
	Symbol      string
	Shown, More []Line
	// Approx is a group that lists approximate prices.
	Approx bool
	// Slab is a graded sale's grade, which names no condition.
	Slab bool
	// Link is where a slab's grade links to, empty for nowhere.
	Link string
	// Pop is a slab's population count as its heading prints it, empty for
	// none, and PopNote what it counts.
	Pop, PopNote string
}

// setMedian heads g with m in d, nothing for no median.
func (g *Group) setMedian(m Median, d currency.Display) {
	if m.Orders == 0 {
		return
	}
	g.Median, g.MedianLabel = centsText(uint64(m.Cents), d), "median"
	what := "order"
	if g.Slab {
		what = "paid sale"
	}
	switch {
	case m.Recent:
		g.MedianLabel = fmt.Sprintf("%dd median", medianDays)
		g.MedianNote = fmt.Sprintf("Median of the %d %ss in the last %d days", m.Orders, what, medianDays)
	case m.Orders == 1:
		g.MedianNote = fmt.Sprintf("The one %s listed", what)
	case m.Orders < medianMin:
		g.MedianNote = fmt.Sprintf("Median of the %d %ss listed", m.Orders, what)
	default:
		g.MedianNote = fmt.Sprintf("Median of the newest %d %ss", m.Orders, what)
	}
}

// Groups is r's orders per grade in Grades' order, priced in d; none for a
// grade with no order. medians are r's, as Markets holds them. link is where a market sells the card in a grade, asked
// once for each pair on show.
func (r *Recent) Groups(medians Medians, d currency.Display, link func(market Market, grade string) string) []Group {
	if r == nil {
		return nil
	}
	var groups []Group
	for i, orders := range r.Grades {
		if len(orders) == 0 {
			continue
		}
		g := Group{Grade: Grades[i], Symbol: d.Symbol()}
		g.setMedian(medians[i], d)
		var links [marketCount]*string
		for j, o := range orders {
			if links[o.Market] == nil {
				found := link(o.Market, Grades[i])
				links[o.Market] = &found
			}
			line := orderLine(o, d)
			line.Link = *links[o.Market]
			g.Approx = g.Approx || line.Approx
			if j < RecentShown {
				g.Shown = append(g.Shown, line)
			} else {
				g.More = append(g.More, line)
			}
		}
		groups = append(groups, g)
	}
	return groups
}

// orderLine is o's date, where it sold, its price per copy and, above one
// copy, the copies.
func orderLine(o Order, d currency.Display) Line {
	at := time.Unix(int64(o.At), 0).UTC()
	line := Line{
		Date:   at.Format(time.DateOnly),
		Source: o.Market.String(),
		Price:  centsText(uint64(o.Cents), d),
	}
	if o.Qty > 1 {
		line.Qty = fmt.Sprintf("×%d", o.Qty)
	}
	if o.Market == TCGplayer {
		line.Approx = true
	}
	return line
}

// approximate is o's price moved up or down: by 1 to 5 cents under a dollar,
// else by a share of itself that shrinks as the price grows. It is always the
// same for one order: a price that changed would average out to the one paid,
// and an order read twice would count as two.
func approximate(o Order) uint32 {
	h := fnv.New64a()
	var key [12]byte
	binary.LittleEndian.PutUint32(key[0:], o.At)
	binary.LittleEndian.PutUint32(key[4:], o.Cents)
	binary.LittleEndian.PutUint32(key[8:], o.ID)
	_, _ = h.Write(key[:])
	sum := h.Sum64()

	// between is low to high hundredths of a percent of the price
	between := func(low, high uint64) uint32 {
		return uint32(uint64(o.Cents) * (low + sum%(high-low+1)) / 10000)
	}
	var by uint32
	switch {
	case o.Cents == 0:
		return 0
	case o.Cents < 1_00:
		by = uint32(1 + sum%5)
	case o.Cents <= 100_00:
		by = between(100, 500)
	case o.Cents <= 10_000_00:
		by = between(50, 200)
	default:
		by = between(10, 50)
	}
	// A sale of a few cents only goes up, never to nothing
	if sum>>63 == 1 && by < o.Cents {
		return o.Cents - by
	}
	return o.Cents + by
}

// centsText is cents of a dollar as an amount in d, "12.34"; the page
// prints the sign.
func centsText(cents uint64, d currency.Display) string {
	return d.Amount(float64(cents) / 100)
}
