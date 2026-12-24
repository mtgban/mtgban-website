package salesvelocity

import (
	"fmt"
	"slices"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
)

// MedianSalesStore is the shorthand MedianSalesVendor's prices go by.
const MedianSalesStore = "MedianSales"

// MedianSalesTip says what MedianSalesVendor's prices are.
var MedianSalesTip = fmt.Sprintf("Median of recent sales in the condition\nApproximate, within 5%%\nFrom %d to %d orders in the last %d days, $%d and up\nBefore fees and shipping",
	medianMin, recentDepth, medianDays, medianSalesFloor)

const (
	// The newest orders a median takes however old, which is also the fewest
	// recent ones MedianSalesVendor lists, and how many days back the rest go.
	medianMin  = 5
	medianDays = 90
	// The lowest median MedianSalesVendor lists, in dollars: under it the
	// marketplaces' prices part, and a card is seldom worth the trade.
	medianSalesFloor = 3
)

// Median is the middle price of a card's sales in one grade, the middle two's
// average for an even number, each sale counted once whatever its copies.
type Median struct {
	Cents uint32
	// Orders is the sales it is the median of, 0 for no median.
	Orders uint8
	// Recent is a median of the last medianDays days' sales alone, rather than
	// of the newest medianMin.
	Recent bool
}

// Medians is a card's median per grade, Medians[i] in Grades[i].
type Medians [len(Grades)]Median

// sale is what a median reads of a sale: when, and the price of one copy.
type sale struct {
	At, Cents uint32
}

// medianOf is the median of sales, newest first and at most recentDepth: of the
// last medianDays days', and never of fewer than the newest medianMin.
func medianOf(sales []sale, now time.Time) Median {
	since := now.AddDate(0, 0, -medianDays).Unix()
	recent := 0
	for recent < len(sales) && int64(sales[recent].At) >= since {
		recent++
	}
	sales = sales[:min(max(recent, medianMin), len(sales))]
	if len(sales) == 0 {
		return Median{}
	}
	cents := make([]uint32, 0, recentDepth)
	for _, s := range sales {
		cents = append(cents, s.Cents)
	}
	slices.Sort(cents)
	low, high := uint64(cents[(len(cents)-1)/2]), uint64(cents[len(cents)/2])
	return Median{
		Cents:  uint32((low + high + 1) / 2),
		Orders: uint8(len(cents)),
		Recent: recent >= medianMin,
	}
}

// medians is the median of r's orders in each grade, none for nil.
func (r *Recent) medians(now time.Time) Medians {
	var out Medians
	if r == nil {
		return out
	}
	for i, orders := range r.Grades {
		sales := make([]sale, 0, recentDepth)
		for _, o := range orders {
			sales = append(sales, sale{o.At, o.Cents})
		}
		out[i] = medianOf(sales, now)
	}
	return out
}

// MedianSalesVendor is the median sale as a store buying the cards seller sells,
// each grade seller lists at its own price, nil when none of them has enough
// recent orders.
func (m Markets) MedianSalesVendor(seller mtgban.Seller) mtgban.Vendor {
	if len(m.Medians) == 0 {
		return nil
	}
	info := mtgban.ScraperInfo{
		Name:       "Median Sales",
		Shorthand:  MedianSalesStore,
		SealedMode: seller.Info().SealedMode,
	}
	buylist := mtgban.BuylistRecord{}
	for cardID, stock := range seller.Inventory() {
		medians, found := m.Medians[cardID]
		if !found {
			continue
		}
		entries := medians.entries(stock)
		if len(entries) > 0 {
			buylist[cardID] = entries
		}
	}
	if len(buylist) == 0 {
		return nil
	}
	return mtgban.NewVendorFromBuylist(buylist, info)
}

// entries is the median in each grade stock lists with enough recent orders and
// not under medianSalesFloor, a sealed product's Unopened as NM. NM leads, at
// no price when it is not listed or has too few: mtgban.Arbit reads the first
// entry as NM, drops a trade at no price, and prices a copy in its own grade
// alone.
func (m Medians) entries(stock []mtgban.InventoryEntry) []mtgban.BuylistEntry {
	var entries []mtgban.BuylistEntry
	for i, median := range m {
		grade := mtgban.Condition(Grades[i])
		if Grades[i] == unopened {
			grade = mtgban.NM
		}
		if !median.Recent || median.Cents < medianSalesFloor*100 || !listsGrade(stock, grade) {
			continue
		}
		if entries == nil {
			entries = []mtgban.BuylistEntry{{Conditions: mtgban.NM}}
		}
		price := float64(median.Cents) / 100
		if grade == mtgban.NM {
			entries[0].BuyPrice = price
			continue
		}
		entries = append(entries, mtgban.BuylistEntry{
			Conditions: grade,
			BuyPrice:   price,
		})
	}
	return entries
}

// listsGrade reports whether stock has a copy in grade.
func listsGrade(stock []mtgban.InventoryEntry, grade mtgban.Condition) bool {
	for i := range stock {
		if stock[i].Conditions == grade {
			return true
		}
	}
	return false
}
