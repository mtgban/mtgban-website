package main

import (
	"slices"

	"github.com/mtgban/go-mtgban/mtgban"
)

// edgeOffer is the offer a Cards slide names at its edge, and an image grid
// tile under its picture when the reader's preferred store has none, for one
// side of a card: the first priced, unlocked offer of the first grade that
// has one, the page's grades best first and rows as the search ranked them.
// Card Kingdom's last known buylist is no offer: it is not paying those
// prices. Nil when none has.
func edgeOffer(grades []mtgban.Condition, found map[mtgban.Condition][]SearchEntry) *SearchEntry {
	for _, grade := range grades {
		if grade == "INDEX" {
			continue
		}
		entries := found[grade]
		for i := range entries {
			if !entries[i].Locked && entries[i].Shorthand != "CKBLLast" && entries[i].IsOffer() && entries[i].Price > 0 {
				return &entries[i]
			}
		}
	}
	return nil
}

// storeOffers is one store's offer on each card that has one, for one side:
// that of the best grade it prices, its reference price first. The entries are
// copies, since the page rewrites its rows after this. Nil for no store.
func storeOffers(found map[string]map[mtgban.Condition][]SearchEntry, store string) map[string]*SearchEntry {
	if store == "" {
		return nil
	}
	offers := map[string]*SearchEntry{}
	for cardID, conds := range found {
		for _, grade := range AllConditions {
			i := slices.IndexFunc(conds[grade], func(entry SearchEntry) bool {
				return entry.Shorthand == store && entry.IsOffer() && entry.Price > 0
			})
			if i >= 0 {
				offer := conds[grade][i]
				offers[cardID] = &offer
				break
			}
		}
	}
	return offers
}
