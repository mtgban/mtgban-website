package salesvelocity

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
)

// saleOrders is an order a day at each price, newest first.
func saleOrders(now time.Time, cents ...uint32) []Order {
	var orders []Order
	for i, c := range cents {
		orders = append(orders, Order{At: uint32(now.AddDate(0, 0, -i-1).Unix()), Cents: c, Qty: 1})
	}
	return orders
}

// The median is the middle of the last 90 days' prices, or of the newest five
// where those are fewer, each counted once.
func TestMedianOf(t *testing.T) {
	now := recentNow
	limit := now.AddDate(0, 0, -medianDays)
	// Five recent orders, the oldest of them at the limit, over old cheaper ones
	at := func(oldest time.Time) []Order {
		orders := saleOrders(now, 1000, 900, 800, 700, 600)
		orders[4].At = uint32(oldest.Unix())
		return append(orders, saleOrders(limit.AddDate(0, 0, -1), 100, 100, 100, 100, 100, 100)...)
	}
	bulk := saleOrders(now, 1000, 900, 800, 700, 600)
	bulk[0].Qty = 500
	twenty := make([]uint32, recentDepth)
	for i := range twenty {
		twenty[i] = uint32(2000 - 100*i)
	}

	tests := []struct {
		name   string
		orders []Order
		want   Median
	}{
		{"none", nil, Median{}},
		{"one", saleOrders(now, 1000), Median{1000, 1, false}},
		{"two", saleOrders(now, 1000, 501), Median{751, 2, false}},
		{"too few recent", saleOrders(now, 1000, 900, 800, 700), Median{850, 4, false}},
		{"the middle order", saleOrders(now, 800, 600, 1000, 700, 900), Median{800, 5, true}},
		{"between the middle two", saleOrders(now, 100, 600, 300, 500, 200, 400), Median{350, 6, true}},
		{"rounded to the cent", saleOrders(now, 300, 300, 301, 302, 400, 400), Median{302, 6, true}},
		{"all the orders kept", saleOrders(now, twenty...), Median{1050, recentDepth, true}},
		{"a stray sale does not move it", saleOrders(now, 90000, 600, 800, 700, 900), Median{800, 5, true}},
		{"a bulk order counts once", bulk, Median{800, 5, true}},
		{"at no price", saleOrders(now, 0, 0, 0, 0, 0), Median{0, 5, true}},
		{"recent orders over old ones", at(limit), Median{800, 5, true}},
		{"the fifth turned too old", at(limit.Add(-time.Second)), Median{800, 5, false}},
		{"two recent and the newest old ones", append(saleOrders(now, 1000, 700), saleOrders(limit, 800, 600, 500, 100, 100, 100)...), Median{700, 5, false}},
		{"all old", saleOrders(limit, 600, 500, 400, 300, 200, 100), Median{400, 5, false}},
	}
	for _, tt := range tests {
		kept := slices.Clone(tt.orders)
		r := &Recent{}
		r.Grades[2] = tt.orders
		got := r.medians(now)
		if got[2] != tt.want || got[0] != (Median{}) {
			t.Errorf("%s: %+v, want %+v in MP alone", tt.name, got, tt.want)
		}
		if !slices.Equal(tt.orders, kept) {
			t.Errorf("%s: the snapshot's orders were changed", tt.name)
		}
	}
}

// A card on both marketplaces has the median of the orders its pane lists,
// neither one marketplace's nor of more than are kept, and Median Sales has the
// same price.
func TestMarketsMedians(t *testing.T) {
	now := recentNow
	// 15 a day apart from each, the two half a day apart: the newest 20 are
	// ten of each
	tcg, pool := &Recent{}, &Recent{}
	for d := range 15 {
		day := now.AddDate(0, 0, -d-1)
		tcg.Grades[1] = append(tcg.Grades[1], Order{At: uint32(day.Unix()), Cents: uint32(1000 + 10*d), Qty: 1})
		pool.Grades[1] = append(pool.Grades[1], Order{At: uint32(day.Add(-12 * time.Hour).Unix()), Cents: uint32(2000 + 100*d), Qty: 1, Market: ManaPool})
	}
	m := NewMarkets(
		&RecentSnapshot{Cards: map[string]*Recent{"both": tcg, "tcg": tcg}},
		&RecentSnapshot{Cards: map[string]*Recent{"both": pool, "pool": pool}}, now)
	for id, want := range map[string]uint32{"both": (1090 + 2000) / 2, "tcg": 1070, "pool": 2700} {
		got := m.Medians[id][1]
		if got.Cents != want || !got.Recent || int(got.Orders) != len(m.For(id).Grades[1]) {
			t.Errorf("%s: %+v, want %d cents over the %d orders listed", id, got, want, len(m.For(id).Grades[1]))
		}
	}

	stock := mtgban.InventoryRecord{"both": {{Conditions: "SP", Price: 1}}}
	listed := m.MedianSalesVendor(mtgban.NewSellerFromInventory(stock, mtgban.ScraperInfo{})).Buylist()["both"]
	if len(listed) != 2 || listed[1].BuyPrice != float64(m.Medians["both"][1].Cents)/100 {
		t.Errorf("Median Sales lists %+v, want the pane's %+v", listed, m.Medians["both"][1])
	}
}

// A load that fails keeps the orders and still counts their days back from now.
func TestRecentSalesFailedLoad(t *testing.T) {
	db := sql.OpenDB(noDriver{})
	db.Close()
	r := &Recent{}
	r.Grades[0] = saleOrders(recentNow, 500, 500, 500, 500, 500)
	var s RecentSales
	if m := s.Markets(); m.Has("opt") || m.For("opt") != nil {
		t.Error("nothing loaded has orders")
	}
	tcg := &RecentSnapshot{Cards: map[string]*Recent{"opt": r}}
	s.Publish(NewMarkets(tcg, nil, recentNow))

	later := recentNow.AddDate(0, 0, medianDays)
	_, problem := s.Load(t.Context(), db, &matcher.Backend{}, "Magic: The Gathering", later)
	if problem == "" {
		t.Fatal("a closed database loaded")
	}
	m := s.Markets()
	if m.TCGplayer != tcg || m.Medians["opt"][0] != (Median{500, 5, false}) || !m.At.Equal(later) {
		t.Errorf("after a failed load: orders kept %v, median %+v as of %v", m.TCGplayer == tcg, m.Medians["opt"][0], m.At)
	}
}

// noDriver opens no connection.
type noDriver struct{}

func (noDriver) Connect(context.Context) (driver.Conn, error) { return nil, driver.ErrBadConn }
func (noDriver) Driver() driver.Driver                        { return nil }

// Whatever loads run, the orders and the medians published are of one another.
func TestRecentSalesPublishedTogether(t *testing.T) {
	var s RecentSales
	// load is a load of store that finds one order of "opt", at a price of its own
	load := func(store *RecentStore, market Market, n int) {
		r := &Recent{}
		r.Grades[0] = []Order{{At: uint32(recentNow.Unix()), Cents: uint32(100 * n), Qty: 1, Market: market}}
		store.current.Store(&RecentSnapshot{Cards: map[string]*Recent{"opt": r}})
		s.refresh(recentNow)
	}
	var loads sync.WaitGroup
	loads.Go(func() {
		for n := range 200 {
			load(&s.tcgplayer, TCGplayer, n+1)
		}
	})
	loads.Go(func() {
		for n := range 200 {
			load(&s.manaPool, ManaPool, n+1)
		}
	})
	done := make(chan struct{})
	go func() {
		loads.Wait()
		close(done)
	}()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		m := s.Markets()
		if m.Medians["opt"] != m.For("opt").medians(m.At) {
			t.Fatal("the medians are of other orders than those published with them")
		}
	}
	m := s.Markets()
	if m.TCGplayer != s.tcgplayer.Snapshot() || m.ManaPool != s.manaPool.Snapshot() || m.ManaPool == nil {
		t.Error("the last load of a marketplace was not published")
	}
}

// MedianSalesVendor prices each of the seller's cards at its median sale per
// grade the seller lists, NM leading at no price where it lists none or has
// too few recent orders, and none under the floor.
func TestMedianSalesVendor(t *testing.T) {
	now := recentNow
	graded := &Recent{}
	graded.Grades[0] = saleOrders(now, 1250, 1250, 1250, 1250, 1250)
	graded.Grades[1] = saleOrders(now, 9000, 9000, 9000, 9000)
	graded.Grades[2] = saleOrders(now, 334, 334, 334, 334, 334)
	played := &Recent{}
	played.Grades[1] = saleOrders(now, 500, 500, 500, 500, 500)
	box := &Recent{}
	box.Grades[5] = saleOrders(now, 12000, 12000, 12000, 12000, 12000)
	half, otherHalf := &Recent{}, &Recent{}
	half.Grades[0] = saleOrders(now, 1000, 900)
	otherHalf.Grades[0] = saleOrders(now, 800, 700, 600)
	floor, old := &Recent{}, &Recent{}
	floor.Grades[0] = saleOrders(now, 300, 300, 300, 300, 300)
	floor.Grades[1] = saleOrders(now, 299, 299, 299, 299, 299)
	old.Grades[0] = saleOrders(now.AddDate(0, 0, -medianDays), 900, 900, 900, 900, 900)
	pool := &RecentSnapshot{Cards: map[string]*Recent{"both": otherHalf, "pool": played}}
	snap := &RecentSnapshot{Cards: map[string]*Recent{
		"both": half, "graded": graded, "played": played, "box": box, "unlisted": graded,
		"graded NM": graded, "graded MP": graded, "played NM": played,
		"floor": floor, "old": old,
	}}

	bl := func(grade mtgban.Condition, price float64) mtgban.BuylistEntry {
		return mtgban.BuylistEntry{Conditions: grade, BuyPrice: price}
	}
	want := map[string][]mtgban.BuylistEntry{
		"graded":    {bl("NM", 12.50), bl("MP", 3.34)},
		"graded NM": {bl("NM", 12.50)},
		"graded MP": {bl("NM", 0), bl("MP", 3.34)},
		"played":    {bl("NM", 0), bl("SP", 5)},
		"box":       {bl("NM", 120)},
		"both":      {bl("NM", 8)},
		"pool":      {bl("NM", 0), bl("SP", 5)},
		"floor":     {bl("NM", 3)},
	}

	listed := func(grades ...mtgban.Condition) []mtgban.InventoryEntry {
		var entries []mtgban.InventoryEntry
		for _, grade := range grades {
			entries = append(entries, mtgban.InventoryEntry{Conditions: grade, Price: 1})
		}
		return entries
	}
	stock := mtgban.InventoryRecord{
		"graded":    listed("NM", "SP", "MP", "HP", "PO"),
		"graded NM": listed("NM"),
		"graded MP": listed("MP", "MP"),
		"played":    listed("SP"),
		"played NM": listed("NM"),
		"box":       listed("NM"),
		"both":      listed("NM"),
		"pool":      listed("SP"),
		"floor":     listed("NM", "SP"),
		"old":       listed("NM"),
		"unsold":    listed("NM"),
	}
	sales := NewMarkets(snap, pool, now)
	vendor := sales.MedianSalesVendor(mtgban.NewSellerFromInventory(stock, mtgban.ScraperInfo{SealedMode: true}))
	if vendor == nil {
		t.Fatal("no vendor")
	}
	if vendor.Info().Shorthand != MedianSalesStore || !vendor.Info().SealedMode {
		t.Errorf("info %+v, want %s trading the seller's side", vendor.Info(), MedianSalesStore)
	}
	got := vendor.Buylist()
	if len(got) != len(want) {
		t.Errorf("%d cards priced, want %d: %v", len(got), len(want), got)
	}
	for id, entries := range want {
		same := slices.EqualFunc(got[id], entries, func(a, b mtgban.BuylistEntry) bool {
			return a.Conditions == b.Conditions && a.BuyPrice == b.BuyPrice
		})
		if !same {
			t.Errorf("%s priced %v, want %v", id, got[id], entries)
		}
	}

	unsold := mtgban.InventoryRecord{"unsold": stock["unsold"]}
	none := sales.MedianSalesVendor(mtgban.NewSellerFromInventory(unsold, mtgban.ScraperInfo{}))
	if none != nil {
		t.Errorf("a vendor with nothing sold: %v", none.Buylist())
	}
	none = Markets{}.MedianSalesVendor(mtgban.NewSellerFromInventory(stock, mtgban.ScraperInfo{}))
	if none != nil {
		t.Errorf("a vendor before the first load: %v", none.Buylist())
	}
}

// Arbit reads a vendor's price in the grade of the copy alone, so the prices
// of the listed grades draw every row those of all the grades draw.
func TestMedianSalesArbitRows(t *testing.T) {
	now := recentNow
	b := &matcher.Backend{UUIDs: map[string]*matcher.CardObject{}}
	snap := &RecentSnapshot{Cards: map[string]*Recent{}}
	stock, everyGrade := mtgban.InventoryRecord{}, mtgban.InventoryRecord{}
	// A card for each set of grades sold and each set of grades listed
	for sold := range 32 {
		for listed := range 32 {
			id := fmt.Sprintf("%05b %05b", sold, listed)
			r := &Recent{}
			for i := range 5 {
				entry := mtgban.InventoryEntry{Conditions: mtgban.Condition(Grades[i]), Price: 1, Quantity: 1}
				everyGrade[id] = append(everyGrade[id], entry)
				if listed&(1<<i) != 0 {
					stock[id] = append(stock[id], entry)
				}
				if sold&(1<<i) != 0 {
					cents := uint32(1000 - 100*i)
					r.Grades[i] = saleOrders(now, cents, cents, cents, cents, cents)
				}
			}
			snap.Cards[id] = r
			b.UUIDs[id] = &matcher.CardObject{}
		}
	}

	seller := mtgban.NewSellerFromInventory(stock, mtgban.ScraperInfo{})
	sales := NewMarkets(snap, nil, now)
	got := medianSalesRows(b, sales.MedianSalesVendor(seller), seller)
	want := medianSalesRows(b, sales.MedianSalesVendor(mtgban.NewSellerFromInventory(everyGrade, mtgban.ScraperInfo{})), seller)
	// Each of the 5 grades is both sold and listed on a quarter of the cards
	if len(want) != 5*1024/4 {
		t.Fatalf("%d rows, want %d", len(want), 5*1024/4)
	}
	if !slices.Equal(got, want) {
		t.Errorf("%d rows from the listed grades, %d from every grade, or they differ", len(got), len(want))
	}
}

// medianSalesRows are the rows of seller against vendor, one line each.
func medianSalesRows(b *matcher.Backend, vendor mtgban.Vendor, seller mtgban.Seller) []string {
	var rows []string
	for _, row := range mtgban.Arbit(b, &mtgban.ArbitOpts{}, vendor, seller) {
		rows = append(rows, fmt.Sprintf("%+v", row))
	}
	slices.Sort(rows)
	return rows
}
