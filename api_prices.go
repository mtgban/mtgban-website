package main

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/mtgban/go-mtgban/matcher/magic"

	"github.com/mtgban/mtgban-website/observability"
)

type PriceResult struct {
	SellPrice  *float64 `json:"sellPrice"`
	SellVendor string   `json:"sellVendor,omitempty"`
	BuyPrice   *float64 `json:"buyPrice"`
	BuyVendor  string   `json:"buyVendor,omitempty"`
	ImageURL   string   `json:"imageURL,omitempty"`
}

func (s *site) BatchPricesAPI(w http.ResponseWriter, r *http.Request) {
	b := s.backend()
	p := s.prices()
	// During warmup every answer would be empty; a 503 makes clients retry
	// later instead of caching blank prices and images for their tiles
	if !dataReady(b, p) {
		w.Header().Set("Cache-Control", "no-store")
		errorResponse(w, http.StatusServiceUnavailable, "not ready")
		return
	}

	sig := verifiedSignature(r)
	blocklistRetail, blocklistBuylist, personalized := getSearchBlocklists(r, sig)

	// The one store a side is read from: the reader's preferred store, sent for
	// favorites; it stands even if hidden from search, not past the signature.
	onlySeller := r.URL.Query().Get("seller")
	onlyVendor := r.URL.Query().Get("vendor")
	if onlySeller != "" || onlyVendor != "" {
		defaultRetail, defaultBuylist := getDefaultBlocklists(sig)
		if onlySeller != "" {
			blocklistRetail = defaultRetail
		}
		if onlyVendor != "" {
			blocklistBuylist = defaultBuylist
		}
	}

	idsParam := strings.TrimPrefix(r.URL.Path, "/data/prices/")
	if idsParam == "" {
		errorResponse(w, http.StatusBadRequest, "missing ids")
		return
	}

	ids := strings.Split(idsParam, ",")
	if len(ids) > 50 {
		ids = ids[:50]
	}

	results := map[string]PriceResult{}

	// Clean the ids once up front
	cardIDs := make([]string, 0, len(ids))
	// A saved list may still name a card by an older id; the answer keeps it.
	current := map[string]string{}
	for _, cardID := range ids {
		cardID = strings.TrimSpace(cardID)
		if cardID == "" {
			continue
		}
		cardIDs = append(cardIDs, cardID)
		current[cardID] = magic.CurrentID(b, cardID)
	}
	observe(r, "data.prices", observability.Bucket([]int64{1, 10, 25, 50}, int64(len(cardIDs))))

	// Walk each store once for all ids, rather than every store per id:
	// the Info() copies and blocklist checks are per store, and each
	// store's record map is probed once per id.
	bestSell := map[string]PriceResult{}
	for _, seller := range p.storeSellers() {
		info := seller.Info()
		if info.MetadataOnly || slices.Contains(blocklistRetail, info.Shorthand) {
			continue
		}
		if onlySeller != "" && info.Shorthand != onlySeller {
			continue
		}
		name := p.listedName(info.Shorthand)
		inventory := seller.Inventory()
		for _, cardID := range cardIDs {
			entries, found := inventory[current[cardID]]
			if !found {
				continue
			}
			for _, entry := range entries {
				if entry.Conditions != "NM" {
					continue
				}
				best := bestSell[cardID]
				// Lowest NM sell price wins
				if entry.Price > 0 && (best.SellPrice == nil || entry.Price < *best.SellPrice) {
					price := entry.Price
					best.SellPrice = &price
					best.SellVendor = name
					bestSell[cardID] = best
				}
			}
		}
	}

	bestBuy := map[string]PriceResult{}
	for _, vendor := range p.vendors {
		info := vendor.Info()
		if info.MetadataOnly || slices.Contains(blocklistBuylist, info.Shorthand) {
			continue
		}
		if onlyVendor != "" && info.Shorthand != onlyVendor {
			continue
		}
		name := p.scraperName(info.Shorthand)
		buylist := vendor.Buylist()
		for _, cardID := range cardIDs {
			entries, found := buylist[current[cardID]]
			if !found {
				continue
			}
			for _, entry := range entries {
				if entry.Conditions != "NM" {
					continue
				}
				best := bestBuy[cardID]
				// Highest NM buy price wins
				if entry.BuyPrice > 0 && (best.BuyPrice == nil || entry.BuyPrice > *best.BuyPrice) {
					price := entry.BuyPrice
					best.BuyPrice = &price
					best.BuyVendor = name
					bestBuy[cardID] = best
				}
			}
		}
	}

	for _, cardID := range cardIDs {
		result := PriceResult{
			SellPrice:  bestSell[cardID].SellPrice,
			SellVendor: bestSell[cardID].SellVendor,
			BuyPrice:   bestBuy[cardID].BuyPrice,
			BuyVendor:  bestBuy[cardID].BuyVendor,
		}

		// Prefer thumbnail for inline favorites/recents render; fall back to full.
		if co, err := b.GetUUID(current[cardID]); err == nil {
			if img, ok := co.Images["thumbnail"]; ok && img != "" {
				result.ImageURL = img
			} else if img, ok := co.Images["full"]; ok {
				result.ImageURL = img
			}
		}

		results[cardID] = result
	}

	// A response carrying no data at all (every id unknown or priceless)
	// is not worth poisoning caches with - serve it uncached
	hasData := false
	for _, result := range results {
		if result.SellPrice != nil || result.BuyPrice != nil || result.ImageURL != "" {
			hasData = true
			break
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if hasData {
		// The URL contains only card IDs, but the answer also depends on the
		// user's signature and store-preference cookies. Keep personalized
		// responses out of shared caches, or one user's filtered best price
		// could be served to another user. Private caching still helps that
		// user's own browser reuse the response for five minutes.
		if personalized {
			w.Header().Set("Cache-Control", "private, max-age=300")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=300")
		}
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	json.NewEncoder(w).Encode(results)
}
