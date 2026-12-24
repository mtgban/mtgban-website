package main

import (
	"cmp"
	"net/http"
	"slices"
	"strings"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
)

// postSeller is a seller the post filters ask about a card.
type postSeller struct {
	info      mtgban.ScraperInfo
	inventory mtgban.InventoryRecord
}

// postVendor is a vendor the post filters ask about a card.
type postVendor struct {
	info    mtgban.ScraperInfo
	buylist mtgban.BuylistRecord
}

// postStores holds the stores a search reads, as the post filters ask them
// about the cards found: each side by lower-case shorthand, as the any
// filter names them, and the stores that can offer biggest first, for the
// empty filter. Each store is asked only about the cards no store before it
// answered, so the post filters judge every card a search found without
// building the offers, which are built for the page shown.
type postStores struct {
	config          SearchConfig
	prices          *prices
	sellers         map[string]*postSeller
	vendors         map[string]*postVendor
	offeringSellers []*postSeller
	offeringVendors []*postVendor
	// custom prices cards by the custom buylist, nil unless a filter asks it
	custom *customPricer
	// ranges is the prices each card is offered between, nil unless the
	// search found more cards than it can show and they are built
	ranges map[string]offerRange
}

// newPostStores reads the stores the search's store filters keep, and the
// custom buylist's rules when a filter asks about it.
func newPostStores(b *matcher.Backend, p *prices, r *http.Request, config SearchConfig) *postStores {
	s := &postStores{
		config:  config,
		prices:  p,
		sellers: map[string]*postSeller{},
		vendors: map[string]*postVendor{},
	}

	if !config.SkipRetail {
		for _, seller := range p.storeSellers() {
			if shouldSkipStoreNG(seller, config.StoreFilters) {
				continue
			}
			if config.GradedOnly && !seller.Info().GradedMode {
				continue
			}
			if config.SkipGraded && seller.Info().GradedMode {
				continue
			}
			store := &postSeller{info: seller.Info(), inventory: seller.Inventory()}
			s.sellers[strings.ToLower(store.info.Shorthand)] = store
			// An index lists everything under INDEX, which is no offer
			if !store.info.MetadataOnly {
				s.offeringSellers = append(s.offeringSellers, store)
			}
		}
	}
	if !config.SkipBuylist {
		for _, vendor := range p.vendors {
			if shouldSkipStoreNG(vendor, config.StoreFilters) {
				continue
			}
			store := &postVendor{info: vendor.Info(), buylist: vendor.Buylist()}
			s.vendors[strings.ToLower(store.info.Shorthand)] = store
			// A sealed index keeps its conditions
			if !store.info.MetadataOnly || store.info.SealedMode {
				s.offeringVendors = append(s.offeringVendors, store)
			}
		}
	}
	slices.SortFunc(s.offeringSellers, func(a, b *postSeller) int {
		return cmp.Compare(len(b.inventory), len(a.inventory))
	})
	slices.SortFunc(s.offeringVendors, func(a, b *postVendor) int {
		return cmp.Compare(len(b.buylist), len(a.buylist))
	})

	if config.CustomBuylist && !config.SkipBuylist && asksCustom(config.PostFilters) {
		rules := withCustomEditions(r, readCustomBuylistRules(r))
		if len(rules) > 0 {
			s.custom = newCustomPricer(b, p, rules)
		}
	}

	return s
}

// asksCustom reports whether a filter reading the vendor side asks about the
// custom buylist: an empty filter does, and an any filter naming it.
func asksCustom(filters []FilterPostElem) bool {
	for _, filter := range filters {
		if filter.OnlyForSeller {
			continue
		}
		if filter.Name == "empty" || slices.Contains(filter.Values, "custom") {
			return true
		}
	}
	return false
}

// offersUnder reports whether an entry listed under cond counts as an offer
// for the empty filter: an INDEX quote does not.
func offersUnder(cond mtgban.Condition) bool {
	return cond != "INDEX"
}

// listsUnder reports whether an entry listed under cond counts for the any
// filter, which reads the known conditions alone.
func listsUnder(cond mtgban.Condition) bool {
	return slices.Contains(AllConditions, cond)
}

// withoutSellerOffers returns the cards in pending no seller offers under a
// condition other than INDEX, judged as searchSellers judges an entry. The
// biggest inventories go first, and each seller is asked only about the
// cards the ones before it did not offer, none about a card its price range
// rules out. pending is reused.
func (s *postStores) withoutSellerOffers(pending []string) []string {
	ruled := s.ruledOut(pending, true)
	asked := pending[ruled:]
	for _, store := range s.offeringSellers {
		if len(asked) == 0 {
			break
		}
		asked = slices.DeleteFunc(asked, func(cardID string) bool {
			return store.offers(cardID, s.prices, &s.config)
		})
	}
	return pending[:ruled+len(asked)]
}

// offered returns the cards of keys a seller offers, in order.
func (s *postStores) offered(keys []string) []string {
	missing := map[string]bool{}
	for _, cardID := range s.withoutSellerOffers(slices.Clone(keys)) {
		missing[cardID] = true
	}
	return slices.DeleteFunc(slices.Clone(keys), func(cardID string) bool {
		return missing[cardID]
	})
}

// withoutVendorOffers is withoutSellerOffers for the vendors and the custom
// buylist.
func (s *postStores) withoutVendorOffers(pending []string) []string {
	ruled := s.ruledOut(pending, false)
	asked := pending[ruled:]
	for _, store := range s.offeringVendors {
		if len(asked) == 0 {
			break
		}
		asked = slices.DeleteFunc(asked, func(cardID string) bool {
			return store.offers(cardID, s.prices, &s.config)
		})
	}
	pending = pending[:ruled+len(asked)]
	if s.custom != nil {
		pending = slices.DeleteFunc(pending, func(cardID string) bool {
			return s.custom.offers(cardID)
		})
	}
	return pending
}

// ruledOut moves to the front of pending the cards no store on the side can
// offer, going by the range of the prices they are listed at, and returns
// how many they are: none for a search that reads no ranges.
func (s *postStores) ruledOut(pending []string, seller bool) int {
	ruled := 0
	if s.ranges == nil {
		return ruled
	}
	for i, cardID := range pending {
		offered := s.ranges[cardID]
		listed := offered.buy
		if seller {
			listed = offered.sell
		}
		if s.outOfRange(cardID, listed, seller) {
			pending[i], pending[ruled] = pending[ruled], pending[i]
			ruled++
		}
	}
	return ruled
}

// outOfRange reports whether no entry of the card, priced within listed,
// passes the search's price filters: nothing is listed, or both ends fail a
// comparison every store's entries are judged by. A comparison keeps the
// prices on one side of a value, so it fails what lies between two it fails;
// an equality and a filter of some stores are left to the stores.
func (s *postStores) outOfRange(cardID string, listed priceRange, seller bool) bool {
	if listed == (priceRange{}) {
		return true
	}
	for _, filter := range s.config.PriceFilters {
		if filter.OnlyForSeller && !seller || filter.OnlyForVendor && seller {
			continue
		}
		if filter.ApplyTo != nil || strings.HasSuffix(filter.Name, "_equal") {
			continue
		}
		var buf [4]float64
		values := filter.appendPrices(buf[:0], s.prices, cardID)
		if applyPriceFilter(filter.Name, values, listed.low) != filter.Negate && applyPriceFilter(filter.Name, values, listed.high) != filter.Negate {
			return true
		}
	}
	return false
}

// withoutSellerListings returns the cards in pending none of the named
// sellers lists under a known condition, each seller asked only about the
// cards the ones before it did not list. pending is reused.
func (s *postStores) withoutSellerListings(pending []string, names []string) []string {
	for _, name := range names {
		store, found := s.sellers[name]
		if !found || len(pending) == 0 {
			continue
		}
		pending = slices.DeleteFunc(pending, func(cardID string) bool {
			return store.lists(cardID, s.prices, &s.config)
		})
	}
	return pending
}

// withoutVendorListings is withoutSellerListings for the vendors, the custom
// buylist named as custom.
func (s *postStores) withoutVendorListings(pending []string, names []string) []string {
	for _, name := range names {
		store, found := s.vendors[name]
		if found && len(pending) > 0 {
			pending = slices.DeleteFunc(pending, func(cardID string) bool {
				return store.lists(cardID, s.prices, &s.config)
			})
		}
		if name == "custom" && s.custom != nil {
			pending = slices.DeleteFunc(pending, func(cardID string) bool {
				return s.custom.lists(cardID)
			})
		}
	}
	return pending
}

// offers reports whether the seller offers the card under a condition other
// than INDEX.
func (store *postSeller) offers(cardID string, p *prices, config *SearchConfig) bool {
	for _, entry := range store.inventory[cardID] {
		if sellerEntryFound(p, store.info, cardID, entry, config) && offersUnder(sellerOfferCondition(store.info, entry)) {
			return true
		}
	}
	return false
}

// lists reports whether the seller lists the card under a known condition.
func (store *postSeller) lists(cardID string, p *prices, config *SearchConfig) bool {
	for _, entry := range store.inventory[cardID] {
		if sellerEntryFound(p, store.info, cardID, entry, config) && listsUnder(sellerOfferCondition(store.info, entry)) {
			return true
		}
	}
	return false
}

// offers reports whether the vendor buys the card under a condition other
// than INDEX.
func (store *postVendor) offers(cardID string, p *prices, config *SearchConfig) bool {
	for _, entry := range store.buylist[cardID] {
		if vendorEntryFound(p, store.info, cardID, entry, config) && offersUnder(vendorOfferCondition(store.info, entry)) {
			return true
		}
	}
	return false
}

// lists reports whether the vendor buys the card under a known condition.
func (store *postVendor) lists(cardID string, p *prices, config *SearchConfig) bool {
	for _, entry := range store.buylist[cardID] {
		if vendorEntryFound(p, store.info, cardID, entry, config) && listsUnder(vendorOfferCondition(store.info, entry)) {
			return true
		}
	}
	return false
}

// offers reports whether the custom buylist prices the card under a
// condition other than INDEX.
func (c *customPricer) offers(cardID string) bool {
	var buf [8]customOffer
	return slices.ContainsFunc(c.appendOffers(buf[:0], cardID), func(offer customOffer) bool {
		return offersUnder(offer.condition)
	})
}

// lists reports whether the custom buylist prices the card under a known
// condition.
func (c *customPricer) lists(cardID string) bool {
	var buf [8]customOffer
	return slices.ContainsFunc(c.appendOffers(buf[:0], cardID), func(offer customOffer) bool {
		return listsUnder(offer.condition)
	})
}
