package main

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/auctionlots"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

// otherSlabs is the group of the slabs with no grader the page can list them
// under: one it does not know, or no details at all.
const otherSlabs = mtgban.Condition("Other slabs")

// slabLabels is the order one score's labels run in, any other after them and
// the plain score last.
var slabLabels = []string{"Black Label", "Pristine"}

// rawSorts are the sorts the Graded page does not take, reading the prices
// and sales of raw copies.
var rawSorts = []string{"retail", "buylist", "velocity"}

// slabLabelRank is a label's place in its score.
func slabLabelRank(label string) int {
	if label == "" {
		return len(slabLabels) + 1
	}
	rank := slices.Index(slabLabels, label)
	if rank < 0 {
		return len(slabLabels)
	}
	return rank
}

// hasGradedStores says whether the Graded page has slabs to list: a loaded
// seller of slabs, or an auction house with a lot still open, which the page
// shows in its Live Auctions column. The menu asks it on every page, so it
// never walks an inventory. It cannot see the reader: where the config hides
// the stores that are no affiliates, a signed-out reader in a game with only
// lots sees the menu entry and empty searches (ADR-0015 decision 7).
func (p *prices) hasGradedStores() bool {
	return p.gradedAt(time.Now())
}

// gradedAt is hasGradedStores at now.
func (p *prices) gradedAt(now time.Time) bool {
	return p.lotsEnd.After(now) || slices.ContainsFunc(p.storeSellers(), func(seller mtgban.Seller) bool {
		return seller.Info().GradedMode
	})
}

// lastLotEnd is the latest end among the auction houses' lots in sellers, the
// zero time where none has one: worked out once per published snapshot.
func lastLotEnd(sellers []mtgban.Seller) time.Time {
	var last time.Time
	for _, seller := range sellers {
		if !auctionSeller(seller.Info()) {
			continue
		}
		for _, entries := range seller.Inventory() {
			for _, entry := range entries {
				if end := auctionEndsAt(entry.ExtraValues[auctionlots.ExtraEndsAt]); end.After(last) {
					last = end
				}
			}
		}
	}
	return last
}

// auctionSellers is the loaded auction houses, whose prices are bids. Only
// the Graded page's Live Auctions column reads them.
func (p *prices) auctionSellers() []mtgban.Seller {
	var out []mtgban.Seller
	for _, seller := range p.sellers {
		if auctionSeller(seller.Info()) {
			out = append(out, seller)
		}
	}
	return out
}

// liveLots is the auction houses' lots of cardIDs still open at now, by card
// and the condition each folds to, as searchSellers files the stores' offers.
// Each card is looked up in each house's inventory, so a call costs one map
// lookup per card and house. The store and condition filters apply as they do
// to the stores; the price filters do not, a bid being no price. nil where
// there is none.
func liveLots(p *prices, cardIDs []string, config SearchConfig, now time.Time) map[string]map[mtgban.Condition][]SearchEntry {
	houses := p.auctionSellers()
	if len(houses) == 0 {
		return nil
	}
	cardIDs = dedupeKeys(cardIDs)
	var lots map[string]map[mtgban.Condition][]SearchEntry
	for _, seller := range houses {
		if shouldSkipStoreNG(seller, config.StoreFilters) {
			continue
		}
		info := seller.Info()
		inventory := seller.Inventory()
		for _, cardID := range cardIDs {
			for _, entry := range inventory[cardID] {
				if shouldSkipEntryNG(entry, config.EntryFilters) {
					continue
				}
				res := auctionSearchEntry(p, info, entry)
				if !auctionLive(res, now) {
					continue
				}
				if lots == nil {
					lots = map[string]map[mtgban.Condition][]SearchEntry{}
				}
				if lots[cardID] == nil {
					lots[cardID] = map[mtgban.Condition][]SearchEntry{}
				}
				lots[cardID][entry.Conditions] = append(lots[cardID][entry.Conditions], res)
			}
		}
	}
	return lots
}

// gateLots locks or leaves out each card's lots as gateNonAffiliates does a
// store's offers for an open-mode reader, and drops the cards left with none.
func gateLots(lots map[string]map[mtgban.Condition][]SearchEntry, affiliates []string, hide bool) {
	for cardID, conds := range lots {
		gateNonAffiliates(conds, affiliates, hide)
		if len(conds) == 0 {
			delete(lots, cardID)
		}
	}
}

// BidWord says what a lot's amount is: its current bid, or the opening bid
// where no one has bid yet.
func (e SearchEntry) BidWord() string {
	if e.Bids == 0 {
		return "opening bid"
	}
	return "bid"
}

// BidCount is how many bids a lot has, empty where it has none.
func (e SearchEntry) BidCount() string {
	switch e.Bids {
	case 0:
		return ""
	case 1:
		return "1 bid"
	}
	return fmt.Sprintf("%d bids", e.Bids)
}

// PremiumNote is the buyer's premium the house adds to a lot's bid, empty
// where it states none.
func (e SearchEntry) PremiumNote() string {
	if e.PremiumPct <= 0 {
		return ""
	}
	return "+" + strconv.FormatFloat(e.PremiumPct, 'f', -1, 64) + "% buyer's premium"
}

// EndsISO is a lot's end in UTC, as its time element's datetime gives it.
func (e SearchEntry) EndsISO() string {
	return e.EndsAt.UTC().Format(time.RFC3339)
}

// EndsText is a lot's end in words, what the row says with scripts off.
func (e SearchEntry) EndsText() string {
	return "ends " + e.EndsAt.UTC().Format("Jan 2, 15:04 UTC")
}

// gradedSearch makes a search the Graded page's: of slabs alone, which no
// store has a buylist for. It replaces a not:graded asked before it.
func gradedSearch(config *SearchConfig) {
	config.GradedOnly = true
	config.SkipGraded = false
	config.SkipBuylist = true
}

// gradedSales is each card's Last Sold groups, as the Sales pane draws them:
// the sales of the grades a store lists it in, in the page's order of grades,
// or of every grade it sold in where no store lists it.
func gradedSales(snap *salesvelocity.GradedSnapshot, found map[string]map[mtgban.Condition][]SearchEntry, cardIDs []string, keys []mtgban.Condition, d currency.Display) map[string][]salesvelocity.Group {
	out := map[string][]salesvelocity.Group{}
	for _, cardID := range cardIDs {
		sales := snap.For(cardID)
		if sales == nil || out[cardID] != nil {
			continue
		}
		listed := found[cardID]
		if len(listed) == 0 {
			var sold []mtgban.Slab
			for slab := range sales.Grades {
				if slab.Grader != "" {
					sold = append(sold, slab)
				}
			}
			slices.SortFunc(sold, slabOrder)
			for _, slab := range sold {
				out[cardID] = append(out[cardID], sales.Grades[slab].Group(slabName(&slab), d))
			}
			continue
		}
		byGrade := map[mtgban.Condition]*salesvelocity.GradeSales{}
		for slab, grade := range sales.Grades {
			name, graded := slabGroup(&slab)
			if graded {
				byGrade[name] = grade
			}
		}
		for _, key := range keys {
			grade, found := byGrade[key]
			if found && len(listed[key]) > 0 {
				out[cardID] = append(out[cardID], grade.Group(string(key), d))
			}
		}
	}
	return out
}

// gradedVelocity puts the slabs' Sales Velocity in place of the raw copies'
// on each card, none where no slab of it sold.
func gradedVelocity(m cardMetadata, snap *salesvelocity.GradedSnapshot, keys []string, d currency.Display) {
	name := func(slab mtgban.Slab) string { return slabName(&slab) }
	var day time.Time
	if snap != nil {
		day = snap.Day
	}
	for _, cardID := range keys {
		card, found := m[cardID]
		if !found {
			continue
		}
		card.Velocity, card.VelocityDetail = snap.For(cardID).Velocity(day, name, d)
		card.VelocityPace, card.VelocityNote, card.VelocityRising = salesvelocity.PaceNone, "", false
		m[cardID] = card
	}
}

// slabGraders are the graders in the order the Graded page lists them.
var slabGraders = mtgban.Graders()

// slabOrder orders slabs as the Graded page lists them: by grader, best score
// first, its labels above the plain score and one with no score below them all.
func slabOrder(x, y mtgban.Slab) int {
	return cmp.Or(
		cmp.Compare(slices.Index(slabGraders, x.Grader), slices.Index(slabGraders, y.Grader)),
		cmp.Compare(y.Score, x.Score),
		cmp.Compare(slabLabelRank(x.Label), slabLabelRank(y.Label)),
		strings.Compare(x.Label, y.Label),
	)
}

// gradedKeys is the cards the Graded page lists of keys: those a graded store
// offers, those a slab of sold, where sold is not nil, and those lots holds an
// open auction lot of, in the order found. Where there are more than limit,
// the search's cap, the cards listed for a lot alone go after the others, so
// the cut never drops a store's card for one.
func gradedKeys(stores *postStores, keys []string, sold *salesvelocity.GradedSnapshot, lots map[string]map[mtgban.Condition][]SearchEntry, limit int) []string {
	offered := stores.offered(keys)
	if sold == nil && len(lots) == 0 {
		return offered
	}
	kept := map[string]bool{}
	for _, cardID := range offered {
		kept[cardID] = true
	}
	listed := func(cardID string) bool {
		return kept[cardID] || (sold != nil && sold.For(cardID) != nil)
	}
	out := slices.DeleteFunc(slices.Clone(keys), func(cardID string) bool {
		return !listed(cardID) && len(lots[cardID]) == 0
	})
	if len(out) > limit {
		slices.SortStableFunc(out, func(a, b string) int {
			return cmp.Compare(btoi(!listed(a)), btoi(!listed(b)))
		})
	}
	return out
}

// btoi is 1 for true, 0 for false.
func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// slabGroup is the group a slab is listed under, on the Graded page and in
// the API, and whether it has a grader to list it under.
func slabGroup(slab *mtgban.Slab) (mtgban.Condition, bool) {
	if slab == nil || slab.Grader == "" {
		return otherSlabs, false
	}
	return mtgban.Condition(slabName(slab)), true
}

// groupBySlab lists each card's offers under their slabs' grades rather than
// the conditions they fold to, and returns the grades in order: by grader,
// best score first, its labels above the plain score and one with no score
// below them all, the other slabs last. A grade's offers are cheapest first with byPrice, else
// in the order they came in.
func groupBySlab(found map[string]map[mtgban.Condition][]SearchEntry, byPrice bool) []mtgban.Condition {
	return regroupBySlab(found, offerOrder(byPrice)).keys()
}

// offerOrder is the order of a grade's offers: cheapest first with byPrice,
// else nil, the order they came in.
func offerOrder(byPrice bool) func(a, b SearchEntry) int {
	if !byPrice {
		return nil
	}
	return func(a, b SearchEntry) int {
		return cmp.Compare(a.Price, b.Price)
	}
}

// gradedGroups is groupBySlab over the stores' offers and the auction lots,
// each kept in its own map, and returns the grades of both in the page's
// order: a slab with lots and no offer has its place too. A grade's lots end
// soonest first.
func gradedGroups(sellers, lots map[string]map[mtgban.Condition][]SearchEntry, byPrice bool) []mtgban.Condition {
	set := regroupBySlab(sellers, offerOrder(byPrice))
	if len(lots) == 0 {
		return set.keys()
	}
	bids := regroupBySlab(lots, func(a, b SearchEntry) int {
		return cmp.Or(a.EndsAt.Compare(b.EndsAt), strings.Compare(a.Shorthand, b.Shorthand))
	})
	maps.Copy(set.slabs, bids.slabs)
	set.other = set.other || bids.other
	return set.keys()
}

// slabSet is the slabs some offers were grouped under, by their grades, and
// whether any had no grader.
type slabSet struct {
	slabs map[mtgban.Condition]mtgban.Slab
	other bool
}

// regroupBySlab files each card's offers in found under their slabs' grades
// in place of their conditions, each grade's in order where order is not nil.
func regroupBySlab(found map[string]map[mtgban.Condition][]SearchEntry, order func(a, b SearchEntry) int) slabSet {
	set := slabSet{slabs: map[mtgban.Condition]mtgban.Slab{}}
	for cardID, conds := range found {
		groups := map[mtgban.Condition][]SearchEntry{}
		for _, cond := range AllConditions {
			for _, entry := range conds[cond] {
				group, graded := slabGroup(entry.Slab)
				if graded {
					set.slabs[group] = *entry.Slab
				} else {
					set.other = true
				}
				groups[group] = append(groups[group], entry)
			}
		}
		if order != nil {
			for _, entries := range groups {
				slices.SortStableFunc(entries, order)
			}
		}
		found[cardID] = groups
	}
	return set
}

// keys is the grades in the page's order.
func (set slabSet) keys() []mtgban.Condition {
	var keys []mtgban.Condition
	for group := range set.slabs {
		keys = append(keys, group)
	}
	slices.SortFunc(keys, func(a, b mtgban.Condition) int {
		return slabOrder(set.slabs[a], set.slabs[b])
	})
	if set.other {
		keys = append(keys, otherSlabs)
	}
	return keys
}

// slabShowcaseSize is how many slabs the Graded page's landing shows, and how
// many cards each graded store puts forward for it.
const slabShowcaseSize = 24

// showcaseSlab is a slab the Graded page's landing can show: the dearest a
// graded store lists of one card, every entry of an inventory being a copy
// in stock.
type showcaseSlab struct {
	cardID    string
	shorthand string
	entry     mtgban.InventoryEntry
}

// slabShowcase is what the graded stores among sellers put forward for the
// Graded page's landing, dearest first: each store's slabShowcaseSize dearest
// cards in stock, so a reader who hides some stores still fills the carousel
// from the others.
func slabShowcase(sellers []mtgban.Seller) []showcaseSlab {
	var out []showcaseSlab
	for _, seller := range sellers {
		info := seller.Info()
		if !info.GradedMode || auctionSeller(info) {
			continue
		}
		var dearest []showcaseSlab
		for cardID, entries := range seller.Inventory() {
			best := -1
			for i, entry := range entries {
				if entry.Price > 0 && (best < 0 || entry.Price > entries[best].Price) {
					best = i
				}
			}
			if best >= 0 {
				dearest = append(dearest, showcaseSlab{cardID, info.Shorthand, entries[best]})
			}
		}
		slices.SortFunc(dearest, compareShowcase)
		out = append(out, dearest[:min(len(dearest), slabShowcaseSize)]...)
	}
	slices.SortFunc(out, compareShowcase)
	return out
}

// compareShowcase orders slabs dearest first, the same way on every load.
func compareShowcase(a, b showcaseSlab) int {
	return cmp.Or(
		cmp.Compare(b.entry.Price, a.entry.Price),
		strings.Compare(a.cardID, b.cardID),
		strings.Compare(a.shorthand, b.shorthand),
	)
}

// slabShowcaseFor is the showcase over sellers, carried across from prev, as
// mkmIDsFor carries its map, where the graded stores are the same ones.
func slabShowcaseFor(prev *prices, sellers []mtgban.Seller) []showcaseSlab {
	// An auction seller never reaches the showcase, so its refresh, every few
	// minutes, does not rebuild it
	raw := func(seller mtgban.Seller) bool {
		info := seller.Info()
		return !info.GradedMode || auctionSeller(info)
	}
	if prev != nil && slices.Equal(slices.DeleteFunc(slices.Clone(prev.sellers), raw), slices.DeleteFunc(slices.Clone(sellers), raw)) {
		return prev.showcase
	}
	return slabShowcase(sellers)
}

// fillSlabShowcase puts the Graded page's landing carousel on the page the
// way a search puts its results: the dearest slabs in stock at the stores the
// reader sees, one per card and under its grade, locked or left out where a
// search would lock or leave out that store.
func fillSlabShowcase(pageVars *PageVars, b *matcher.Backend, p *prices, blocked []string) {
	affiliates := Affiliates().List
	hide := Config().SearchHideNonAffiliates
	pageVars.FoundSellers = map[string]map[mtgban.Condition][]SearchEntry{}
	pageVars.Metadata = cardMetadata{}
	hidden := false
	for _, slab := range p.showcase {
		if len(pageVars.AllKeys) == slabShowcaseSize {
			break
		}
		_, shown := pageVars.FoundSellers[slab.cardID]
		if shown || slices.Contains(blocked, slab.shorthand) {
			continue
		}
		locked := pageVars.ListingLocked && !slices.Contains(affiliates, slab.shorthand)
		if locked && hide {
			hidden = true
			continue
		}
		group, _ := slabGroup(slab.entry.Slab)
		pageVars.FoundSellers[slab.cardID] = map[mtgban.Condition][]SearchEntry{
			group: {{
				ScraperName: p.scraperName(slab.shorthand),
				Shorthand:   slab.shorthand,
				Price:       slab.entry.Price,
				URL:         slab.entry.URL,
				Grade:       slab.entry.Conditions,
				Slab:        slab.entry.Slab,
				Locked:      locked,
			}},
		}
		pageVars.AllKeys = append(pageVars.AllKeys, slab.cardID)
		pageVars.Metadata.add(b, p, slab.cardID, false)
	}
	if hidden && len(pageVars.AllKeys) == 0 {
		pageVars.Notices = append(pageVars.Notices, SlabsLockedMessage)
	}
	if pageVars.CanSales {
		for _, sold := range soldSlabs() {
			pageVars.Metadata.add(b, p, sold.CardID, false)
		}
	}
}

// soldSlab is a card's newest slab sale, as the Graded page's landing shows it.
type soldSlab struct {
	CardID string
	Slab   mtgban.Slab
	Sale   salesvelocity.GradedSale
}

// SlabName is what the tile says of the slab sold.
func (s soldSlab) SlabName() string {
	return slabName(&s.Slab)
}

// Price is what the slab sold for, in dollars.
func (s soldSlab) Price() float64 {
	return float64(s.Sale.Cents) / 100
}

// Where is the marketplace the slab sold on, and the day.
func (s soldSlab) Where() string {
	return s.Sale.Source.String() + " · " + time.Unix(int64(s.Sale.At), 0).UTC().Format("Jan 2")
}

// soldShowcase is the landing's sold slabs, worked out from one load of the
// graded sales.
type soldShowcase struct {
	snap  *salesvelocity.GradedSnapshot
	slabs []soldSlab
}

var soldShowcasePtr atomic.Pointer[soldShowcase]

// soldSlabs is the slabShowcaseSize newest slab sales, one per card, worked
// out once per load of the graded sales.
func soldSlabs() []soldSlab {
	snap := gradedSalesStore.Snapshot()
	if snap == nil {
		return nil
	}
	cached := soldShowcasePtr.Load()
	if cached != nil && cached.snap == snap {
		return cached.slabs
	}
	slabs := newestSlabSales(snap)
	soldShowcasePtr.Store(&soldShowcase{snap, slabs})
	return slabs
}

// newestSlabSales is each card's newest sale, newest first, and the
// slabShowcaseSize newest of them. A best offer is passed over, its price
// being the ask rather than what was paid.
func newestSlabSales(snap *salesvelocity.GradedSnapshot) []soldSlab {
	var out []soldSlab
	for cardID, card := range snap.Cards {
		var newest *soldSlab
		for slab, grade := range card.Grades {
			for _, sale := range grade.Sales {
				if sale.BestOffer {
					continue
				}
				if newest == nil || cmp.Or(cmp.Compare(sale.At, newest.Sale.At), slabOrder(newest.Slab, slab)) > 0 {
					newest = &soldSlab{cardID, slab, sale}
				}
				break
			}
		}
		if newest != nil {
			out = append(out, *newest)
		}
	}
	slices.SortFunc(out, func(a, b soldSlab) int {
		return cmp.Or(cmp.Compare(b.Sale.At, a.Sale.At), strings.Compare(a.CardID, b.CardID))
	})
	return out[:min(len(out), slabShowcaseSize)]
}
