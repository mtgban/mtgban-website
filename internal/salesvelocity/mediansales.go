package salesvelocity

import (
	"slices"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
)

// MedianSalesStore is the shorthand MedianSalesVendor's prices go by.
const MedianSalesStore = "MedianSales"

// MedianSalesTip says what MedianSalesVendor's prices are.
const MedianSalesTip = "Median of recent sales in the condition\nApproximate, within 5%\nFrom 5 to 20 orders in the last 90 days, $3 and up\nBefore fees and shipping"

const (
	// The fewest orders a grade is priced from, and how far back they go.
	medianSalesMin  = 5
	medianSalesDays = 90
	// The lowest median listed: under it the marketplaces' prices part, and
	// a card is seldom worth the trade.
	medianSalesFloor = 3.00
)

// MedianSalesVendor is the median sale as a store buying the cards seller sells,
// each grade seller lists at its own price, nil when none of them has enough
// orders.
func (m Markets) MedianSalesVendor(seller mtgban.Seller, now time.Time) mtgban.Vendor {
	if m == (Markets{}) {
		return nil
	}
	info := mtgban.ScraperInfo{
		Name:       "Median Sales",
		Shorthand:  MedianSalesStore,
		SealedMode: seller.Info().SealedMode,
	}
	buylist := mtgban.BuylistRecord{}
	for cardID, stock := range seller.Inventory() {
		entries := m.medianSalesEntries(cardID, stock, now)
		if len(entries) > 0 {
			buylist[cardID] = entries
		}
	}
	if len(buylist) == 0 {
		return nil
	}
	return mtgban.NewVendorFromBuylist(buylist, info)
}

// medianSalesEntries is the card's median sale over the marketplaces in each
// grade stock lists with enough orders, a sealed product's Unopened as NM. NM leads, at no price when it is
// not listed or has too few: mtgban.Arbit reads the first entry as NM, drops a
// trade at no price, and prices a copy in its own grade alone.
func (m Markets) medianSalesEntries(cardID string, stock []mtgban.InventoryEntry, now time.Time) []mtgban.BuylistEntry {
	tcg, onTCG := m.TCGplayer.For(cardID)
	pool, onPool := m.ManaPool.For(cardID)
	if !onTCG && !onPool {
		return nil
	}
	entries := []mtgban.BuylistEntry{{Conditions: mtgban.NM}}
	for i := range Grades {
		grade := mtgban.Condition(Grades[i])
		if Grades[i] == unopened {
			grade = mtgban.NM
		}
		var orders, added []Order
		if onTCG {
			orders = tcg.Grades[i]
		}
		if onPool {
			added = pool.Grades[i]
		}
		if len(orders)+len(added) < medianSalesMin || !listsGrade(stock, grade) {
			continue
		}
		price := medianSales(orders, added, now)
		if price == 0 {
			continue
		}
		if grade == mtgban.NM {
			entries[0].BuyPrice = price
			continue
		}
		entries = append(entries, mtgban.BuylistEntry{
			Conditions: grade,
			BuyPrice:   price,
		})
	}
	if len(entries) == 1 && entries[0].BuyPrice == 0 {
		return nil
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

// medianSales is the median price of the newest recentDepth of two marketplaces'
// recent orders, each newest first: the middle two's average for an even
// number, each order counted once whatever its copies, in dollars to the cent,
// 0 with too few orders or under the floor.
func medianSales(a, b []Order, now time.Time) float64 {
	since := now.AddDate(0, 0, -medianSalesDays).Unix()
	var buf [recentDepth]uint32
	cents := buf[:0]
	for len(cents) < recentDepth && len(a)+len(b) > 0 {
		if len(a) == 0 || len(b) > 0 && b[0].At > a[0].At {
			a, b = b, a
		}
		if int64(a[0].At) < since {
			break
		}
		cents = append(cents, a[0].Cents)
		a = a[1:]
	}
	if len(cents) < medianSalesMin {
		return 0
	}
	slices.Sort(cents)
	low, high := uint64(cents[(len(cents)-1)/2]), uint64(cents[len(cents)/2])
	price := float64((low+high+1)/2) / 100
	if price < medianSalesFloor {
		return 0
	}
	return price
}
