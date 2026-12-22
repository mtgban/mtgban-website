package main

import "github.com/mtgban/go-mtgban/mtgban"

// edgeOffer is the offer a Cards slide names at its edge, and an image grid
// tile under its picture, for one side of a card: the first priced, unlocked offer of the first grade that has one,
// the page's grades best first and rows as the search ranked them. Card
// Kingdom's last known buylist is no offer: it is not paying those prices.
// Nil when none has.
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
