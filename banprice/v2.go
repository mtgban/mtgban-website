package banprice

import (
	"slices"
	"time"
)

// FinishSealed is the finish a sealed product is filed under in V2, having
// no finish of its own.
const FinishSealed = "sealed"

// ConditionOrder are the conditions an Entry can carry, best first.
var ConditionOrder = []string{"NM", "SP", "MP", "HP", "PO"}

// Entry is one condition of one finish at one store. Condition is empty for
// an index price and for sealed product, which carry none. A slab's is its
// grade, as "PSA 9", or "Other slabs" with no grader it can be filed under;
// Grader, Score and Label are what its store says of it, each where it says,
// and empty on anything else. Qty is the
// copies the store's own listings in the condition hold, Price being the
// best of their prices; on a buylist, the copies it buys. Available is
// every copy in the condition on sale there at any price, where a source
// counts them. An empty Qty or Available is unknown, not zero, and an empty
// Qty on a buylist is no limit. Price is in the response's one currency.
type Entry struct {
	Condition string  `json:"condition,omitempty"`
	Grader    string  `json:"grader,omitempty"`
	Score     float64 `json:"score,omitempty"`
	Label     string  `json:"label,omitempty"`
	Price     float64 `json:"price"`
	Qty       int     `json:"qty,omitempty"`
	Available int     `json:"available,omitempty"`
}

// V2 is the price map of the v2 API: card id, then finish, then store, then
// that store's prices, one per condition, best condition first.
type V2 map[string]map[string]map[string][]Entry

// Merge files e into a store's entries and answers them, for the caller to
// store back. An entry of the same condition already there keeps the better
// of the two prices, the higher when buying and the lower otherwise, and
// the sums of their Qty and Available.
func Merge(entries []Entry, e Entry, buying bool) []Entry {
	rank := slices.Index(ConditionOrder, e.Condition)
	i := 0
	for ; i < len(entries); i++ {
		if entries[i].Condition == e.Condition {
			better := e.Price < entries[i].Price
			if buying {
				better = e.Price > entries[i].Price
			}
			if better {
				entries[i].Price = e.Price
			}
			entries[i].Qty += e.Qty
			entries[i].Available += e.Available
			return entries
		}
		if slices.Index(ConditionOrder, entries[i].Condition) > rank {
			break
		}
	}
	return slices.Insert(entries, i, e)
}

// Finish is one finish a v2 response keys prices by, as finishes.json lists
// it: the key, its display name, and how many cards or products carry it.
type Finish struct {
	Value string `json:"value"`
	Label string `json:"label"`
	Count int    `json:"count"`
}

// Store is one store a v2 response keys prices by, as stores.json lists it.
type Store struct {
	Shorthand string `json:"shorthand"`
	Name      string `json:"name"`
	Country   string `json:"country,omitempty"`

	// Currency is the one the store quotes, where that is not US dollars.
	Currency string `json:"currency,omitempty"`

	Sealed bool `json:"sealed,omitempty"`

	// Graded marks a store of slabs, which the graded endpoints alone price.
	Graded bool `json:"graded,omitempty"`

	// Index marks a store whose prices index a market rather than list its
	// own stock. Its entries carry a condition only where only the API serves
	// it, so a client reads Condition per entry.
	Index bool `json:"index,omitempty"`

	// Quantities marks a store whose prices carry a qty.
	Quantities bool `json:"quantities,omitempty"`

	// CreditMultiplier is what a vendor's store credit is worth against its
	// cash price: 1.3 pays 30% more in credit. Absent where it pays none.
	CreditMultiplier float64 `json:"credit_multiplier,omitempty"`

	// Updated is when the store's prices were last collected.
	Updated *time.Time `json:"updated,omitempty"`
}

// Stores is v2's stores.json: the stores a caller can read prices from,
// sellers and vendors apart, each sorted by shorthand.
type Stores struct {
	Sellers []Store `json:"sellers"`
	Vendors []Store `json:"vendors"`
}
