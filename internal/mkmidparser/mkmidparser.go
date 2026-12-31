// Package mkmidparser resolves a Cardmarket product id to the card it names.
//
// The Cardmarket scrapers publish inventories keyed by uuid, with the
// product each entry priced carried alongside it. An upload carrying a
// Cardmarket id column, and an API request naming a card by one, ask the
// other direction, so Build reads the shelves the other way round, once,
// into an Index both resolve from.
//
// The Index is built wherever the sellers are published, beside the other
// indexes over them, so it always describes the shelves published with it:
// the site stores it on its prices snapshot beside the TCGplayer SKU index,
// and carries it across while the shelves Sellers picks are the ones it
// was built from.
package mkmidparser

import (
	"slices"
	"strings"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
)

// Index is, for each product id the Cardmarket shelves price, the uuids they
// price under it. A nil Index resolves nothing, which is what a game
// Cardmarket does not sell has.
type Index map[string][]string

// shelfNames are the Cardmarket scrapers that publish the product they
// priced, which is what makes this direction possible at all.
//
// The sealed shelf is one of them. A seller's offers are not all singles,
// and a sealed product's id is published by the sealed scraper rather than
// the two singles indexes, so leaving it out would resolve every card on a
// mixed page and none of the boxes.
var shelfNames = []string{"MKMTrend", "MKMLow", "MKMSealed"}

// Sellers picks the Cardmarket shelves out of a sellers snapshot, in the
// snapshot's order. Two snapshots whose Sellers are equal share an Index.
func Sellers(sellers []mtgban.Seller) []mtgban.Seller {
	var shelves []mtgban.Seller
	for _, seller := range sellers {
		if slices.ContainsFunc(shelfNames, func(shelf string) bool {
			return strings.EqualFold(seller.Info().Shorthand, shelf)
		}) {
			shelves = append(shelves, seller)
		}
	}
	return shelves
}

// Build walks the Cardmarket shelves among sellers once and records, for
// each product id they price, the uuids it is filed under. Every other
// seller is left alone: only the shelves publish the product they priced.
func Build(sellers []mtgban.Seller) Index {
	shelves := Sellers(sellers)
	if len(shelves) == 0 {
		return nil
	}

	ids := Index{}
	for _, seller := range shelves {
		for uuid, entries := range seller.Inventory() {
			for _, entry := range entries {
				if entry.OriginalID == "" || slices.Contains(ids[entry.OriginalID], uuid) {
					continue
				}
				ids[entry.OriginalID] = append(ids[entry.OriginalID], uuid)
			}
		}
	}
	return ids
}

// Resolve answers with the card a Cardmarket product id names in b, or "" if
// the id is unknown, and "" as well if it names more than one card.
//
// Cardmarket sells a printing's finishes as one product, so several uuids
// under one id still name one card where b has them as finishes of each
// other. The answer is the first of them b lists, the nonfoil where there is
// one: which finish is meant is for the caller to say.
//
// An id the shelves do not price is unknown, and one they disagree about
// names more than one card, which is the same answer: an upload's row falls
// back to its name and edition.
func (ids Index) Resolve(b *matcher.Backend, mkmID string) string {
	uuids := ids[mkmID]
	if len(uuids) == 0 {
		return ""
	}
	// A foil filed as a card of its own lists its own finishes first, so the
	// lowest uuid is asked, whichever order the shelves were read in.
	siblings := b.FinishSiblings(slices.Min(uuids))
	for _, uuid := range uuids {
		if !slices.Contains(siblings, uuid) {
			return ""
		}
	}
	return siblings[0]
}
