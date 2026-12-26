package salesvelocity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"sync/atomic"
	"time"
	"weak"

	"github.com/mtgban/go-mtgban/matcher"
)

// RunningLowStore is the shorthand of the section listing the cards a
// SupplySnapshot has running low.
const RunningLowStore = "RunningLow"

// RunningLowTip says which cards are running low, and what their price is.
var RunningLowTip = fmt.Sprintf("NM copies under the market price, of cards getting scarce\nUnder %d days of copies left at the current pace\nCopies listed down %d%% or more in %d weeks\nScarce cards rise more often, not always\nBefore fees and shipping",
	lowMaxDays, 100-lowMaxKept, supplyDays/7)

// The rule for a card running low, measured in docs/arbit-running-low.md.
const (
	// The days the listed copies would last at the pace they sell, and the
	// orders in the window that show a pace.
	lowMaxDays   = 30
	lowMinOrders = 8
	// The most copies still listed, and the least the price may have moved to,
	// in percent of supplyDays before.
	lowMaxKept  = 85
	lowMinPrice = 97
	// A card with this many listings is not scarce.
	lowListings = 40
	// The lowest market price, in dollars.
	lowFloor = 3

	// How many days back the supply is compared, and how many more to look
	// for a day the newspaper has prices of.
	supplyDays  = 28
	supplySlack = 3
	// A supply or sales older than this many days say nothing of today's.
	lowMaxAge = 3
)

// supplyBeforeQuery is the newest day with prices from $1 to $2.
const supplyBeforeQuery = `SELECT max(date) FROM tcgplayerproductpricesmodel WHERE date BETWEEN $1::date AND $2::date`

// supplyQuery is the copies listed, in every condition, and market price on $2
// and on $3 of one game's English printings with few listings. The newspaper
// keeps only a cheap product's cheapest listings, so a printing with fewer
// copies than listings (quantity_sellers) had some cut, and is left out.
const supplyQuery = `
	SELECT n.product_id, n.variant, n.quantity_for_sale, o.quantity_for_sale,
	       n.market_price::float8, o.market_price::float8
	  FROM tcgplayerproductpricesmodel n
	  JOIN tcgplayerproductpricesmodel o ON o.date = $3::date AND o.product_id = n.product_id AND o.sku_id = n.sku_id
	  JOIN tcgplayerproductinfomodel p ON p.product_id = n.product_id
	 WHERE p.game_name = $1 AND n.date = $2::date AND n.language = 'English'
	   AND n.quantity_sellers < $4 AND n.market_price >= $5
	   AND n.quantity_for_sale >= n.quantity_sellers AND o.quantity_for_sale >= o.quantity_sellers
	   AND o.quantity_for_sale > 0 AND o.market_price > 0`

// supplyRow is one row of supplyQuery: now, and supplyDays before.
type supplyRow struct {
	ProductID          int64
	Variant            string
	Copies, CopiesThen int
	Price, PriceThen   float64
}

// dwindling reports whether far fewer copies are listed than before, at a
// price that has not fallen.
func (r supplyRow) dwindling() bool {
	return r.Copies*100 < r.CopiesThen*lowMaxKept && r.Price*100 > r.PriceThen*lowMinPrice
}

// Supply is a dwindling card's copies listed, now and supplyDays before.
type Supply struct {
	Copies, CopiesThen int
}

// SupplySnapshot is one load of the dwindling cards, keyed by card uuid.
type SupplySnapshot struct {
	Day     time.Time
	Cards   map[string]Supply
	backend weak.Pointer[matcher.Backend]
}

// SupplyStore is the last load. The zero value is empty and ready to use.
type SupplyStore struct {
	current atomic.Pointer[SupplySnapshot]
	loading atomic.Bool
}

// Snapshot is the last load, nil before the first.
func (s *SupplyStore) Snapshot() *SupplySnapshot {
	return s.current.Load()
}

// Publish makes snap the last load.
func (s *SupplyStore) Publish(snap *SupplySnapshot) {
	s.current.Store(snap)
}

// Load reads the dwindling cards as of day, a finished scrape's, unless they
// are loaded for b. What it found goes in result or problem for the job's row,
// both empty while another load runs.
func (s *SupplyStore) Load(ctx context.Context, db *sql.DB, b *matcher.Backend, game string, day time.Time) (result, problem string) {
	if !s.loading.CompareAndSwap(false, true) {
		return "", ""
	}
	defer s.loading.Store(false)

	current := s.current.Load()
	if current == nil || !current.Day.Equal(day) || current.backend != weak.Make(b) {
		rows, err := readSupply(ctx, db, game, day)
		if err != nil {
			log.Println("running low:", err)
			return "", "failed to load " + day.Format(time.DateOnly) + ": " + err.Error()
		}
		current = &SupplySnapshot{Day: day, Cards: buildSupply(rows, CardMatcher(b)), backend: weak.Make(b)}
		s.current.Store(current)
		log.Println("running low:", len(current.Cards), "dwindling cards of", len(rows), "from", day.Format(time.DateOnly))
	}
	return fmt.Sprintf("%d dwindling cards from %s", len(current.Cards), day.Format(time.DateOnly)), ""
}

// readSupply reads day's supply against that of supplyDays before, or of the
// newest day before that with prices.
func readSupply(ctx context.Context, db *sql.DB, game string, day time.Time) ([]supplyRow, error) {
	last := day.AddDate(0, 0, -supplyDays)
	var before sql.NullTime
	err := db.QueryRowContext(ctx, supplyBeforeQuery, last.AddDate(0, 0, -supplySlack).Format(time.DateOnly), last.Format(time.DateOnly)).Scan(&before)
	if err != nil {
		return nil, err
	}
	if !before.Valid {
		return nil, fmt.Errorf("no prices from around %s to compare with", last.Format(time.DateOnly))
	}

	rows, err := db.QueryContext(ctx, supplyQuery, game, day.Format(time.DateOnly), before.Time.Format(time.DateOnly), lowListings, lowFloor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var all []supplyRow
	for rows.Next() {
		var row supplyRow
		err := rows.Scan(&row.ProductID, &row.Variant, &row.Copies, &row.CopiesThen, &row.Price, &row.PriceThen)
		if err != nil {
			return nil, err
		}
		all = append(all, row)
	}
	err = rows.Err()
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, errors.New("no printings listed on both days")
	}
	return all, nil
}

// buildSupply keys the dwindling rows by card uuid. Where a card has two
// products, the one with more copies listed stands for it.
func buildSupply(rows []supplyRow, match func(productID int64, variant string) string) map[string]Supply {
	most := map[string]supplyRow{}
	for _, row := range rows {
		cardID := match(row.ProductID, row.Variant)
		if cardID == "" {
			continue
		}
		best, found := most[cardID]
		if !found || row.Copies > best.Copies {
			most[cardID] = row
		}
	}
	cards := map[string]Supply{}
	for cardID, row := range most {
		if row.dwindling() {
			cards[cardID] = Supply{Copies: row.Copies, CopiesThen: row.CopiesThen}
		}
	}
	return cards
}

// LowStock is how scarce a card running low is.
type LowStock struct {
	// How many days the copies listed last at the pace they sell, rounded.
	DaysLeft int
	// The change in copies listed over supplyDays, in percent.
	Change int
}

// RunningLow is the dwindling cards that sell fast enough for the copies left
// to go soon, by the pace in sales, none once either is out of date.
func (s *SupplySnapshot) RunningLow(sales *Snapshot, now time.Time) map[string]LowStock {
	oldest := now.Add(-(lowMaxAge + 1) * 24 * time.Hour)
	if s == nil || sales == nil || s.Day.Before(oldest) || sales.Day.Before(oldest) {
		return nil
	}
	low := map[string]LowStock{}
	for cardID, supply := range s.Cards {
		v, found := sales.For(cardID)
		if !found || v.Orders < lowMinOrders {
			continue
		}
		// A new card's pace is of its last week, which may have had no sales
		pace := v.PerDay(sales.Window)
		if pace <= 0 {
			continue
		}
		days := float64(supply.Copies) / pace
		if days >= lowMaxDays {
			continue
		}
		low[cardID] = LowStock{
			// Never up to the limit the card is under
			DaysLeft: min(int(days+0.5), lowMaxDays-1),
			// Rounded toward zero, so -100 means none are left
			Change: -(100 * (supply.CopiesThen - supply.Copies) / supply.CopiesThen),
		}
	}
	return low
}
