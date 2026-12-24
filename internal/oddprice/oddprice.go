// Package oddprice judges when a store's price for a card is far enough from
// everyone else's to look like a mistake: a wrong printing, a typo or a
// stale listing.
package oddprice

import "slices"

const (
	// ratio is how many times over or under both references an odd price is.
	ratio = 5
	// floor is what the price or TCG Market has to reach, in dollars: cheap
	// cards differ by whole multiples between stores for no reason.
	floor = 5
	// minOthers is how many other stores it takes to call a price odd.
	minOthers = 2
)

// Against returns the middle of the other stores' prices when price looks
// odd: ratio times over or under both it and market, TCG Market's price. It
// returns 0 when price looks fine or there is too little to judge it by.
func Against(price, market float64, others []float64) float64 {
	if price <= 0 || market <= 0 || max(price, market) < floor || len(others) < minOthers {
		return 0
	}
	middle := median(others)
	over := price >= market*ratio && price >= middle*ratio
	under := price*ratio <= market && price*ratio <= middle
	if !over && !under {
		return 0
	}
	return middle
}

// median is the middle of values, which must not be empty: the mean of the
// two middle ones for an even count.
func median(values []float64) float64 {
	sorted := slices.Sorted(slices.Values(values))
	half := len(sorted) / 2
	if len(sorted)%2 == 0 {
		return (sorted[half-1] + sorted[half]) / 2
	}
	return sorted[half]
}
