package main

import (
	"slices"
	"strings"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/oddprice"
)

// oddPriceGrade is the grade odd prices are judged in, the one TCG Market
// quotes.
const oddPriceGrade mtgban.Condition = "NM"

// markOddPrices fills OddAgainst on the raw near-mint offers of the cards in
// metadata, judging each store's quoted price rather than the reader's
// discounted one.
func markOddPrices(p *prices, sellers map[string]map[mtgban.Condition][]SearchEntry, metadata map[string]GenericCard) {
	references := oddPriceReferences(p)
	for cardID, conds := range sellers {
		entries := conds[oddPriceGrade]
		market := metadata[cardID].TCGMarketPrice
		if len(entries) == 0 || market <= 0 {
			continue
		}
		stores := storePrices(p, references, cardID)
		for i := range entries {
			e := &entries[i]
			if !e.IsOffer() || e.Slab != nil {
				continue
			}
			price := e.Price
			if e.OrigPrice > 0 {
				price = e.OrigPrice
			}
			own := publisher(p, e.Shorthand)
			var others []float64
			for store, other := range stores {
				if store != own {
					others = append(others, other)
				}
			}
			e.OddAgainst = oddprice.Against(price, market, others)
		}
	}
}

// oddPriceReferences lists the stores whose prices others are judged by: the
// singles stores search shows, whatever the reader hides, less TCGplayer's,
// which TCG Market already speaks for.
func oddPriceReferences(p *prices) []mtgban.Seller {
	hidden := Config().siteRetailBlockList()
	var out []mtgban.Seller
	for _, seller := range p.storeSellers() {
		info := seller.Info()
		if info.MetadataOnly || info.QuantityPriority || !rawSingles(info) ||
			strings.HasPrefix(info.Shorthand, "TCG") || slices.Contains(hidden, info.Shorthand) {
			continue
		}
		out = append(out, seller)
	}
	return out
}

// storePrices is the lowest near-mint price of a card at each store, one for
// all the shorthands a store publishes.
func storePrices(p *prices, sellers []mtgban.Seller, cardID string) map[string]float64 {
	out := map[string]float64{}
	for _, seller := range sellers {
		store := publisher(p, seller.Info().Shorthand)
		for _, entry := range seller.Inventory()[cardID] {
			if entry.Conditions != oddPriceGrade || entry.Slab != nil || entry.Price <= 0 {
				continue
			}
			lowest, listed := out[store]
			if !listed || entry.Price < lowest {
				out[store] = entry.Price
			}
		}
	}
	return out
}

// publisher is the store behind a shorthand, or the shorthand itself where
// the dumps do not list it.
func publisher(p *prices, shorthand string) string {
	store, listed := p.storeOf(shorthand)
	if !listed {
		return shorthand
	}
	return store
}

// OddTip is the tooltip of a price OddAgainst marks: why it looks off, then
// the price beside TCG Market's and the middle one of the other stores.
func (e SearchEntry) OddTip(d currency.Display, market float64) string {
	price := e.Price
	if e.OrigPrice > 0 {
		price = e.OrigPrice
	}
	verdict := "at least five times the others."
	if price < market {
		verdict = "at most a fifth of the others."
	}
	return "**Price looks off**: " + verdict +
		"\n|This price|" + d.Format(price) +
		"\n|TCG Market|" + d.Format(market) +
		"\n|Other stores|" + d.Format(e.OddAgainst)
}
