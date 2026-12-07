package ebaylistings

import (
	"slices"
	"sync/atomic"
	"time"
	"weak"

	"github.com/mtgban/go-mtgban/matcher"
)

const (
	// Setting is the infrastructure file's key that lists the games shown.
	Setting = "ebay_listings_live"
	// DefaultMaxAge is how old a listing may be when the setting names no age.
	DefaultMaxAge = 72 * time.Hour
	// MaxMaxAge is the oldest a setting may let a listing be: a week.
	MaxMaxAge = 168 * time.Hour
	// PerSlab is how many listings are held for one card and slab.
	PerSlab = 25
)

// Listing is one fixed-price listing of a slab.
type Listing struct {
	ItemID        string
	Price         float64 // USD
	Shipping      float64 // meaningful only when ShippingKnown
	ShippingKnown bool
	BestOffer     bool
	ImageURL      string
	URL           string // the affiliate link when there is one, else the plain link
	SeenAt        time.Time
}

// Slab names a grader, a grade and a label: the label as mtgban.SlabLabel in
// go-mtgban spells it ("" for none and for Gem Mint), as mtgban.Slab.Label
// holds it, not a key. It tells apart slabs of one grade with different labels.
type Slab struct {
	Grader string
	Grade  float64
	Label  string
}

// Group is the listings held for one card and slab.
type Group struct {
	Listings []Listing // at most PerSlab, cheapest first by Price + Shipping
	Total    int       // matched live listings of this card and slab when the snapshot was loaded, before the cap
}

// Snapshot is one load of one game's listings.
type Snapshot struct {
	Game   string
	Cards  map[string]map[Slab]*Group // card id (uuid) → slab
	Loaded time.Time
	Newest time.Time // the latest SeenAt held
	// Backend is the card index the snapshot was matched against, held weakly so
	// the loader's job can tell the index was replaced without keeping it alive.
	Backend weak.Pointer[matcher.Backend]
}

// Store holds the current snapshot.
type Store struct {
	cur atomic.Pointer[Snapshot]
}

// Publish replaces the snapshot; the caller does not change it afterwards.
func (s *Store) Publish(snap *Snapshot) {
	s.cur.Store(snap)
}

// DropIfStale clears the store when it holds a snapshot that must no longer be
// shown: its newest listing is older than maxAge at now (zero or less means
// DefaultMaxAge), or it was matched against a card index other than b, one
// that has since been collected included. It answers whether it cleared one;
// with nothing held, or a snapshot kept, it answers false.
func (s *Store) DropIfStale(now time.Time, maxAge time.Duration, b *matcher.Backend) (dropped bool) {
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	snap := s.cur.Load()
	if snap == nil {
		return false
	}
	if now.Sub(snap.Newest) <= maxAge && snap.Backend.Value() == b {
		return false
	}
	return s.cur.CompareAndSwap(snap, nil)
}

// HeldCards is how many cards the held snapshot has listings for, zero when
// none is held. It says nothing of their content.
func (s *Store) HeldCards() int {
	snap := s.cur.Load()
	if snap == nil {
		return 0
	}
	return len(snap.Cards)
}

// For is the only reader. It answers the slabs of cardID that have a listing
// seen within maxAge of now (zero or less means DefaultMaxAge), each with those
// listings in the snapshot's order; a slab left with none is not in the map,
// and the map is nil when the store is empty, when game is not among live or
// is not the snapshot's, or when the card has no such listing. A Group's Total
// is the snapshot's count less the held listings left out for age, never below
// the listings it holds. The map and its Groups are copies the caller may keep.
func (s *Store) For(game string, live []string, cardID string, maxAge time.Duration, now time.Time) map[Slab]Group {
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	snap := s.cur.Load()
	if snap == nil || snap.Game != game || !slices.Contains(live, game) {
		return nil
	}
	var out map[Slab]Group
	for slab, g := range snap.Cards[cardID] {
		if g == nil {
			continue
		}
		kept := make([]Listing, 0, len(g.Listings))
		for _, l := range g.Listings {
			if now.Sub(l.SeenAt) <= maxAge {
				kept = append(kept, l)
			}
		}
		if len(kept) == 0 {
			continue
		}
		if out == nil {
			out = map[Slab]Group{}
		}
		aged := len(g.Listings) - len(kept)
		out[slab] = Group{Listings: kept, Total: max(g.Total-aged, len(kept))}
	}
	return out
}
