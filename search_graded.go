package main

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/ebaylistings"
	"github.com/mtgban/mtgban-website/internal/gradedpop"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// otherSlabs is the group of the slabs with no grader the page can list them
// under: one it does not know, or no details at all.
const otherSlabs = mtgban.Condition("Other slabs")

// slabLabels is the order one score's labels run in, any other after them and
// the plain score last: BGS's Black Label and CGC's Perfect are each grader's
// top tier, above its Pristine.
var slabLabels = []string{"Black Label", "Perfect", "Pristine"}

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

// hasGradedStores says whether a store sells slabs, which puts the Graded page
// in the menu.
func (p *prices) hasGradedStores() bool {
	return slices.ContainsFunc(p.storeSellers(), func(seller mtgban.Seller) bool {
		return seller.Info().GradedMode
	})
}

// liveLots is the auction houses' lots of cardIDs open at now, by card and
// condition, as searchSellers files the stores' offers: the store and
// condition filters apply, the price filters do not. nil where there is none.
func liveLots(p *prices, cardIDs []string, config SearchConfig, now time.Time) map[string]map[mtgban.Condition][]SearchEntry {
	if len(p.auctions) == 0 {
		return nil
	}
	cardIDs = dedupeKeys(cardIDs)
	var lots map[string]map[mtgban.Condition][]SearchEntry
	for _, seller := range p.auctions {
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
				res := sellerSearchEntry(info, p.scraperName(info.Shorthand), false, entry)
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

// PremiumNote is the percentage a house adds to a lot's bid, empty
// where it states none.
func (e SearchEntry) PremiumNote() string {
	if e.PremiumPct <= 0 {
		return ""
	}
	return "+" + strconv.FormatFloat(e.PremiumPct, 'f', -1, 64) + "%"
}

// EndsISO is a lot's end in UTC, as its time element's datetime gives it.
func (e SearchEntry) EndsISO() string {
	return e.EndsAt.UTC().Format(time.RFC3339)
}

// EndsText is a lot's end in words, what the row says with scripts off.
func (e SearchEntry) EndsText() string {
	return "ends " + e.EndsAt.UTC().Format("Jan 2, 15:04 UTC")
}

// canSeeLiveAuctions says whether the reader's signature carries
// SearchLiveAuctions, the ACL flag that shows the Graded page's Live Auctions.
func canSeeLiveAuctions(sig string) bool {
	canLots, _ := strconv.ParseBool(GetParamFromSig(sig, "SearchLiveAuctions"))
	return canLots || (DevMode && !SigCheck)
}

// gradedSearch makes a search the Graded page's: of slabs alone, which no
// store has a buylist for. It replaces a not:graded asked before it.
func gradedSearch(config *SearchConfig) {
	config.GradedOnly = true
	config.SkipGraded = false
	config.SkipBuylist = true
}

// gateGradedSearch is gradedSearch with the lots and the sales the reader may
// see.
func gateGradedSearch(config *SearchConfig, sig string) {
	gradedSearch(config)
	config.GradedLots = canSeeLiveAuctions(sig)
	if canSeeSales(sig) {
		config.GradedSales = gradedSalesStore.Snapshot()
		unlockLastSold(config.CardFilters, config.GradedSales)
	}
}

// slabFilters are the filters of a search that read a slab alone, grader: and
// score:, which judge its sales and eBay listings as well as its offers.
func slabFilters(config SearchConfig) []FilterEntryElem {
	var out []FilterEntryElem
	for _, filter := range config.EntryFilters {
		if filter.Name == "grader" || strings.HasPrefix(filter.Name, "score") {
			out = append(out, filter)
		}
	}
	return out
}

// keepsSlab reports whether slab passes filters, those slabFilters returns.
func keepsSlab(filters []FilterEntryElem, slab mtgban.Slab) bool {
	return !shouldSkipEntryNG(mtgban.InventoryEntry{Slab: &slab}, filters)
}

// soldAs reports whether snap has a sale of a slab of the card that passes
// filters.
func soldAs(snap *salesvelocity.GradedSnapshot, cardID string, filters []FilterEntryElem) bool {
	card := snap.For(cardID)
	if card == nil || len(filters) == 0 {
		return card != nil
	}
	for slab := range card.Grades {
		if keepsSlab(filters, slab) {
			return true
		}
	}
	return false
}

// withGraded is the cards of keys a Graded search's config lists, as
// gradedKeys orders them.
func withGraded(b *matcher.Backend, p *prices, r *http.Request, keys []string, config SearchConfig, limit int) []string {
	var lots map[string]map[mtgban.Condition][]SearchEntry
	if config.GradedLots {
		lots = liveLots(p, keys, config, time.Now())
	}
	return gradedKeys(newPostStores(b, p, r, config), keys, config.GradedSales, lots, limit)
}

// fillGradedSwitch fills the desktop sidebar's link between a card's singles
// and its graded copies: the two pages open to the same readers.
func fillGradedSwitch(pageVars *PageVars, r *http.Request, ds *datastore, p *prices, keys []string, miscSearchOpts searchMiscOpts, sig string) {
	if pageVars.IsMobile || pageVars.IsSealed || pageVars.ModalMode {
		return
	}
	pageVars.CanSwitchGraded = pageVars.IsGraded || p.hasGradedStores()
	if !pageVars.CanSwitchGraded || pageVars.IsGraded {
		return
	}
	retail, buylist := gradedBlocklists(r, sig)
	config := parseSearchPage(ds, p, "", false, false, retail, buylist, miscSearchOpts)
	gateGradedSearch(&config, sig)
	pageVars.HasGraded = map[string]bool{}
	for _, cardID := range withGraded(ds.backend, p, r, keys, config, len(keys)) {
		pageVars.HasGraded[cardID] = true
	}
}

// GradedURL is the card's SearchURL on the Graded page.
func (c GenericCard) GradedURL() string {
	return strings.Replace(c.SearchURL, "/search?", "/graded?", 1)
}

// gradeSearch is a Graded page's search, for its grades' headings and its
// graders' pills to narrow.
type gradeSearch struct {
	// query is empty for a store's or a scope's page.
	query string
	// params is nil for a search that takes no filter.
	params url.Values
}

// newGradeSearch is the search pageVars shows the results of, read as config
// from query.
func newGradeSearch(pageVars *PageVars, config SearchConfig, query string) gradeSearch {
	// Several cards asked for by id, and Scryfall's own syntax, are read whole.
	if config.SearchMode == "scryfall" || (config.SearchMode == "hashing" && config.FullQuery == "") {
		return gradeSearch{}
	}
	params := url.Values{}
	for name, value := range map[string]string{
		"scope": pageVars.SearchScope,
		"store": pageVars.SearchStore.Shorthand,
		"sort":  pageVars.SearchSort,
	} {
		if value != "" {
			params.Set(name, value)
		}
	}
	if pageVars.ReverseMode {
		params.Set("reverse", "true")
	}
	return gradeSearch{query: cmp.Or(config.FullQuery, query), params: params}
}

// link is the search narrowed to slab's grader and score, empty where it has
// neither to ask for or the search asks for both already.
func (g gradeSearch) link(slab mtgban.Slab) string {
	if g.params == nil || slab.Grader == "" || slab.Score == 0 {
		return ""
	}
	asked := strings.Fields(strings.ToLower(g.query))
	query := g.query
	for _, filter := range []string{"grader:" + slab.Grader, "score:" + strconv.FormatFloat(slab.Score, 'f', -1, 64)} {
		if !slices.Contains(asked, strings.ToLower(filter)) {
			query += " " + filter
		}
	}
	query = strings.TrimSpace(query)
	if query == strings.TrimSpace(g.query) || len(query) > MaxSearchQueryLen {
		return ""
	}
	return g.to(query)
}

// to is the page's address with query in place of its own.
func (g gradeSearch) to(query string) string {
	params := maps.Clone(g.params)
	params.Set("q", query)
	return "?" + params.Encode()
}

// links is each of set's grades' link, for those with one.
func (g gradeSearch) links(set slabSet) map[mtgban.Condition]string {
	out := map[mtgban.Condition]string{}
	for group, slab := range set.slabs {
		link := g.link(slab)
		if link != "" {
			out[group] = link
		}
	}
	return out
}

// SlabSales is a card's Last Sold: the grades it opens with, and the rest,
// held under "N more grades".
type SlabSales struct {
	Shown, More []salesvelocity.Group
}

// gradedSales is each card's Last Sold, the sales of every grade it sold in
// that passes filters, in slabOrder. It opens with the grades a store lists
// the card in or a house has a lot of, or with every one where none of those
// sold. Each grade's heading links to search narrowed to it.
func gradedSales(snap *salesvelocity.GradedSnapshot, found, lots map[string]map[mtgban.Condition][]SearchEntry, cardIDs []string, filters []FilterEntryElem, search gradeSearch, d currency.Display) map[string]SlabSales {
	out := map[string]SlabSales{}
	codes := Affiliates().Codes
	for _, cardID := range cardIDs {
		sales := snap.For(cardID)
		if sales == nil {
			continue
		}
		var sold []mtgban.Slab
		for slab := range sales.Grades {
			if slab.Grader != "" && keepsSlab(filters, slab) {
				sold = append(sold, slab)
			}
		}
		slices.SortFunc(sold, slabOrder)
		var card SlabSales
		for _, slab := range sold {
			group := sales.Grades[slab].Group(slabName(&slab), snap.Loaded, d, codes)
			group.Link = search.link(slab)
			grade, _ := slabGroup(&slab)
			if len(found[cardID][grade]) > 0 || len(lots[cardID][grade]) > 0 {
				card.Shown = append(card.Shown, group)
			} else {
				card.More = append(card.More, group)
			}
		}
		if len(card.Shown) == 0 {
			card.Shown, card.More = card.More, nil
		}
		out[cardID] = card
	}
	return out
}

// GradedPop is a grade's population count as its heading prints it.
type GradedPop struct {
	Text string // "Pop 1,715"
	Note string // whose count it is, and of when
}

// gradedPops is the population count of each of cardIDs' grades that has one,
// under its slab's group.
func gradedPops(store *gradedpop.Store, game string, cardIDs []string, now time.Time) map[string]map[mtgban.Condition]GradedPop {
	out := map[string]map[mtgban.Condition]GradedPop{}
	for _, cardID := range cardIDs {
		for slab, count := range store.For(game, cardID, now) {
			group, _ := slabGroup(&slab)
			if out[cardID] == nil {
				out[cardID] = map[mtgban.Condition]GradedPop{}
			}
			out[cardID][group] = GradedPop{
				Text: "Pop " + thousands(count.Copies),
				Note: fmt.Sprintf("Copies graded %s, as of %s", group, count.PulledAt.UTC().Format("January 2, 2006")),
			}
		}
	}
	return out
}

// popSales puts each card's population counts on the headings of its Last Sold.
func popSales(sales map[string]SlabSales, pops map[string]map[mtgban.Condition]GradedPop) {
	for cardID, card := range sales {
		for _, groups := range [][]salesvelocity.Group{card.Shown, card.More} {
			for i := range groups {
				pop := pops[cardID][mtgban.Condition(groups[i].Grade)]
				groups[i].Pop, groups[i].PopNote = pop.Text, pop.Note
			}
		}
	}
}

// hiddenGraded is what the Graded page holds of its cards in the sections it
// locks for a reader not logged in, each nil where the reader sees it.
type hiddenGraded struct {
	lots  map[string]map[mtgban.Condition][]SearchEntry
	ebay  map[string]map[mtgban.Condition]EbayBlock
	sales map[string]SlabSales
}

// LockedSources names the sources behind each section of a card locked for a
// reader not logged in, in name order: the houses with a live lot, eBay where it
// has a listing, and the marketplaces a slab sold on. It holds names alone, so
// no price, grade or link of theirs is in the page.
type LockedSources struct {
	Auctions, Ebay, Sales []string
}

// sources is the locked sources of each of cardIDs with any.
func (h hiddenGraded) sources(cardIDs []string) map[string]LockedSources {
	out := map[string]LockedSources{}
	for _, cardID := range cardIDs {
		var locked LockedSources
		for _, lots := range h.lots[cardID] {
			for _, lot := range lots {
				locked.Auctions = append(locked.Auctions, lot.ScraperName)
			}
		}
		if len(h.ebay[cardID]) > 0 {
			locked.Ebay = []string{salesvelocity.SourceEBay.String()}
		}
		for _, grade := range slices.Concat(h.sales[cardID].Shown, h.sales[cardID].More) {
			for _, line := range slices.Concat(grade.Shown, grade.More) {
				locked.Sales = append(locked.Sales, line.Source)
			}
		}
		locked.Auctions, locked.Sales = sortedNames(locked.Auctions), sortedNames(locked.Sales)
		if len(locked.Auctions)+len(locked.Ebay)+len(locked.Sales) > 0 {
			out[cardID] = locked
		}
	}
	return out
}

// sortedNames is names in order, each once.
func sortedNames(names []string) []string {
	slices.Sort(names)
	return slices.Compact(names)
}

// gradedVelocity puts the slabs' Sales Velocity in place of the raw copies'
// on each card, none where no slab of it sold.
func gradedVelocity(m cardMetadata, snap *salesvelocity.GradedSnapshot, keys []string, d currency.Display) {
	name := func(slab mtgban.Slab) string { return slabName(&slab) }
	var day time.Time
	var sources salesvelocity.SaleSources
	if snap != nil {
		day, sources = snap.Day, snap.Sources
	}
	for _, cardID := range keys {
		card, found := m[cardID]
		if !found {
			continue
		}
		card.VelocityRow, card.OtherVelocity = VelocityRow{}, VelocityRow{}
		card.Velocity, card.VelocityDetail = snap.For(cardID).Velocity(day, sources, name, d)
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
// offers, a slab of sold (where not nil) or a lot of lots, in order; past
// limit, the cards with a lot alone go last, so the cut drops them first.
func gradedKeys(stores *postStores, keys []string, sold *salesvelocity.GradedSnapshot, lots map[string]map[mtgban.Condition][]SearchEntry, limit int) []string {
	offered := stores.offered(keys)
	if sold == nil && len(lots) == 0 {
		return offered
	}
	slabs := slabFilters(stores.config)
	kept := map[string]bool{}
	for _, cardID := range offered {
		kept[cardID] = true
	}
	listed := func(cardID string) bool {
		return kept[cardID] || soldAs(sold, cardID, slabs)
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

// GraderPill is a pill over the Graded page's results: the search narrowed to
// one grader, or with an empty Grader, to none.
type GraderPill struct {
	Grader string
	Link   string
	Active bool
}

// withoutGrader is filters without those naming a grader.
func withoutGrader(filters []FilterEntryElem) []FilterEntryElem {
	return slices.DeleteFunc(slices.Clone(filters), func(filter FilterEntryElem) bool {
		return filter.Name == "grader"
	})
}

// foundGraders is the graders, in the page's order, the cards of keys have a
// slab from that a Graded search lists: whichever graders it names, and as
// its other filters judge the stores' offers, the lots and the sales.
func foundGraders(b *matcher.Backend, p *prices, r *http.Request, keys []string, config SearchConfig) []string {
	config.EntryFilters = withoutGrader(config.EntryFilters)
	seen := map[string]bool{}
	for _, store := range newPostStores(b, p, r, config).offeringSellers {
		for _, cardID := range keys {
			for _, entry := range store.inventory[cardID] {
				if entry.Slab != nil && !seen[entry.Slab.Grader] && sellerEntryFound(p, store.info, cardID, entry, &config) {
					seen[entry.Slab.Grader] = true
				}
			}
		}
	}
	if config.GradedLots {
		for _, lots := range liveLots(p, keys, config, time.Now()) {
			for _, entries := range lots {
				for _, entry := range entries {
					if entry.Slab != nil {
						seen[entry.Slab.Grader] = true
					}
				}
			}
		}
	}
	filters := slabFilters(config)
	for _, cardID := range keys {
		sales := config.GradedSales.For(cardID)
		if sales == nil {
			continue
		}
		for slab := range sales.Grades {
			if !seen[slab.Grader] && keepsSlab(filters, slab) {
				seen[slab.Grader] = true
			}
		}
	}
	var out []string
	for _, grader := range slabGraders {
		if seen[grader] {
			out = append(out, grader)
		}
	}
	return out
}

// graderPills is the pills for a search whose cards have slabs from graders,
// filters its slabFilters: one for each, keeping the score asked for, after
// one that drops both. None where there is nothing to pick between, or the
// search takes no filter.
func graderPills(search gradeSearch, filters []FilterEntryElem, graders []string) []GraderPill {
	if search.params == nil || len(graders) == 0 || len(graders) == 1 && len(filters) == 0 {
		return nil
	}
	pills := []GraderPill{{Link: search.to(dropFilters(search.query, "grader", "score")), Active: len(filters) == 0}}
	base := dropFilters(search.query, "grader")
	for _, grader := range graders {
		pills = append(pills, GraderPill{
			Grader: grader,
			Link:   search.to(strings.TrimSpace(base + " grader:" + grader)),
			Active: slices.ContainsFunc(filters, func(filter FilterEntryElem) bool {
				return filter.Name == "grader" && !filter.Negate && slices.ContainsFunc(filter.Values, func(value string) bool {
					return strings.EqualFold(value, grader)
				})
			}),
		})
	}
	return pills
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

// gradedGroups lists each card's offers under their slabs' grades rather
// than the conditions they fold to, the stores' offers and the lots each kept
// in its own map, and returns the slabs of both, with those of ebay among
// them, which have eBay listings and maybe nothing else. A grade's offers are
// cheapest first with byPrice, else in the order they came in; its lots end
// soonest first.
func gradedGroups(sellers, lots map[string]map[mtgban.Condition][]SearchEntry, byPrice bool, ebay ...mtgban.Slab) slabSet {
	set := regroupBySlab(sellers, offerOrder(byPrice))
	if len(lots) > 0 {
		bids := regroupBySlab(lots, func(a, b SearchEntry) int {
			return cmp.Or(a.EndsAt.Compare(b.EndsAt), strings.Compare(a.Shorthand, b.Shorthand))
		})
		maps.Copy(set.slabs, bids.slabs)
		set.other = set.other || bids.other
	}
	for _, slab := range ebay {
		group, graded := slabGroup(&slab)
		if !graded {
			set.other = true
			continue
		}
		if _, found := set.slabs[group]; !found {
			set.slabs[group] = slab
		}
	}
	return set
}

// ebayShown is how many of a slab's eBay listings are drawn before "N more".
const ebayShown = 5

// EbayBlock is the eBay listings of one card's slab as the Graded page draws
// them: the first ebayShown, the rest held under "N more", and how many eBay
// had when the snapshot was loaded. Nothing in it is worked out across the
// listings: no lowest, no average, and none of it is ever the slab's price.
type EbayBlock struct {
	Shown, More []EbayRow
	Total       int
	// Leads marks the best of its grader's slabs on the card: the one a
	// phone leaves its first listing out of the fold for.
	Leads bool
}

// EbayRow is one listing as its row draws it.
type EbayRow struct {
	// Price is the amount in the display currency, without its sign;
	// Shipping "shipping unknown" where the listing states none, "free
	// shipping" or "+ $4.99 shipping".
	Price, Shipping string
	BestOffer       bool
	// Image and Link are eBay's, as the snapshot holds them.
	Image, Link string
	// SeenISO is when the listing was last seen, in UTC, and SeenText how
	// long before the page was drawn: "captured 3 hours ago".
	SeenISO, SeenText string
	// Title is the seller's; Listed how long ago it was listed, "listed 2
	// months ago"; From where the item is, "from Japan", "" in the US.
	Title, Listed, From string
	// Doubt says a price is too low for the slab by the card's own sales,
	// "far below PSA 8 sales", "" where it is not or there is nothing to
	// judge by.
	Doubt string
	// Slab is the listing's own slab under Other slabs ("KSA 10"), "" under
	// a grade.
	Slab string
}

// Top is the block with its first listing alone drawn, the others under
// "N more".
func (b EbayBlock) Top() EbayBlock {
	b.Shown, b.More = b.Shown[:1], slices.Concat(b.Shown[1:], b.More)
	return b
}

// MoreCount is how many listings past those drawn the slab has: the ones
// "N more" opens, and those eBay has past them. Zero where there is none.
func (b EbayBlock) MoreCount() int {
	return max(b.Total-len(b.Shown), 0)
}

// Others is how many listings eBay had past those held, which the page
// names and does not draw. Zero where there is none.
func (b EbayBlock) Others() int {
	return max(b.Total-len(b.Shown)-len(b.More), 0)
}

// TotalText is how many listings eBay had, in words: what a phone's closed
// slab says.
func (b EbayBlock) TotalText() string {
	if b.Total == 1 {
		return "1 listing"
	}
	return strconv.Itoa(b.Total) + " listings"
}

// ebayBlocks is the eBay block of each of cardIDs' slabs with a listing seen
// within maxAge of now that passes filters, by card and by the slab's group
// (slabGroup, as a lot's), in the display currency d; the slabs found, for the
// page to give them groups. Both are nil where no card has a listing. sales is
// what a listing's price is doubted by.
func ebayBlocks(store *ebaylistings.Store, sales *salesvelocity.GradedSnapshot, game string, maxAge time.Duration, cardIDs []string, filters []FilterEntryElem,
	d currency.Display, now time.Time) (blocks map[string]map[mtgban.Condition]EbayBlock, slabs []mtgban.Slab) {
	for _, cardID := range dedupeKeys(cardIDs) {
		best := map[string]mtgban.Slab{} // by grader, "" the other slabs
		for held, group := range store.For(game, cardID, maxAge, now) {
			slab := mtgban.Slab{Grader: held.Grader, Score: held.Grade, Label: held.Label}
			if !keepsSlab(filters, slab) {
				continue
			}
			key, _ := slabGroup(&slab)
			if blocks == nil {
				blocks = map[string]map[mtgban.Condition]EbayBlock{}
			}
			if blocks[cardID] == nil {
				blocks[cardID] = map[mtgban.Condition]EbayBlock{}
			}
			under, lower := sales.For(cardID).Doubt(slab, now)
			blocks[cardID][key] = ebayBlock(group, under, lower, d, now)
			if !slices.Contains(slabs, slab) {
				slabs = append(slabs, slab)
			}
			first, found := best[slab.Grader]
			if !found || slabOrder(slab, first) < 0 {
				best[slab.Grader] = slab
			}
		}
		for _, slab := range best {
			key, _ := slabGroup(&slab)
			block := blocks[cardID][key]
			block.Leads = true
			blocks[cardID][key] = block
		}
	}
	return blocks, slabs
}

// ebayBlock is one slab's listings as its block draws them: ebayShown, then
// the rest the snapshot holds of a slab. A listing that asks less than under
// cents, its shipping counted, is doubted by what the slab lower sells for.
func ebayBlock(group ebaylistings.Group, under uint32, lower mtgban.Slab, d currency.Display, now time.Time) EbayBlock {
	block := EbayBlock{Total: group.Total}
	for i, listing := range group.Listings {
		row := EbayRow{
			Price:     d.Amount(listing.Price),
			Shipping:  ebayShipping(listing, d),
			BestOffer: listing.BestOffer,
			Image:     listing.ImageURL,
			Link:      listing.URL,
			SeenISO:   listing.SeenAt.UTC().Format(time.RFC3339),
			SeenText:  seenText(now.Sub(listing.SeenAt)),
			Slab:      listing.Slab,
			Title:     listing.Title,
			Listed:    listedText(listing.ListedAt, now),
			From:      fromText(listing.Country),
		}
		if (listing.Price+listing.Shipping)*100 < float64(under) {
			row.Doubt = "far below " + slabName(&lower) + " sales"
		}
		if i < ebayShown {
			block.Shown = append(block.Shown, row)
		} else {
			block.More = append(block.More, row)
		}
	}
	return block
}

// ebayShipping is what a row says of a listing's shipping, in the display
// currency d. A listing whose shipping eBay calculates at checkout, or which
// names none, says it is unknown.
func ebayShipping(listing ebaylistings.Listing, d currency.Display) string {
	switch {
	case !listing.ShippingKnown:
		return "shipping unknown"
	case listing.Shipping == 0:
		return "free shipping"
	}
	return "+ " + d.Symbol() + d.Amount(listing.Shipping) + " shipping"
}

// seenText is how long ago a listing was seen, in words, age before the page
// was drawn; js/search-auctions.js keeps it current in the same words.
func seenText(age time.Duration) string {
	n, unit := int(age/(24*time.Hour)), "day"
	switch {
	case age < time.Hour:
		n, unit = max(int(age/time.Minute), 1), "minute"
	case age < 24*time.Hour:
		n, unit = int(age/time.Hour), "hour"
	}
	return "captured " + countAgo(n, unit)
}

// countAgo is n units ago in words: "1 day ago", "3 hours ago".
func countAgo(n int, unit string) string {
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s ago", n, unit)
}

// listedText is how long before now a listing was put up, in days, then
// months of 30 days, then years; "" where the time is not known.
func listedText(at, now time.Time) string {
	if at.IsZero() {
		return ""
	}
	days := int(now.Sub(at) / (24 * time.Hour))
	switch {
	case days < 1:
		return "listed today"
	case days < 30:
		return "listed " + countAgo(days, "day")
	case days < 365:
		return "listed " + countAgo(min(days/30, 11), "month")
	}
	return "listed " + countAgo(days/365, "year")
}

// fromText names the country an item is in, by its ISO 3166 code: "from
// Japan". "" for the US, where most are, and for a code naming no country.
func fromText(code string) string {
	region, err := language.ParseRegion(code)
	if err != nil || !region.IsCountry() || region.String() == "US" {
		return ""
	}
	return "from " + display.English.Regions().Name(region)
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

// keys is the grades in the page's order: by grader, best score first, its
// labels above the plain score and one with no score below them all, the
// other slabs last.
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
		if !info.GradedMode {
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

// slabShowcaseFor is the showcase over stores, carried across from prev, as
// mkmIDsFor carries its map, where the graded stores are the same ones. It
// reads the stores alone, so an auction seller's refresh does not rebuild it.
func slabShowcaseFor(prev *prices, stores []mtgban.Seller) []showcaseSlab {
	if sameGradedStores(prev, stores) {
		return prev.showcase
	}
	return slabShowcase(stores)
}

// sameGradedStores reports whether the graded stores among stores are the
// ones prev was built from.
func sameGradedStores(prev *prices, stores []mtgban.Seller) bool {
	raw := func(seller mtgban.Seller) bool { return !seller.Info().GradedMode }
	return prev != nil && slices.Equal(slices.DeleteFunc(slices.Clone(prev.stores), raw), slices.DeleteFunc(slices.Clone(stores), raw))
}

// storeGradersFor is the graders each graded store of stores has slabs of, by
// shorthand, carried across from prev as slabShowcaseFor does.
func storeGradersFor(prev *prices, stores []mtgban.Seller) map[string]map[string]bool {
	if sameGradedStores(prev, stores) {
		return prev.graders
	}
	out := map[string]map[string]bool{}
	for _, seller := range stores {
		info := seller.Info()
		if !info.GradedMode {
			continue
		}
		graders := map[string]bool{}
		for _, entries := range seller.Inventory() {
			for _, entry := range entries {
				if entry.Slab != nil {
					graders[entry.Slab.Grader] = true
				}
			}
		}
		out[info.Shorthand] = graders
	}
	return out
}

// pageGraders is the graders the stores listed on the Graded page have slabs
// of, in the page's order.
func pageGraders(p *prices, stores []searchStore) []string {
	var out []string
	for _, grader := range slabGraders {
		if slices.ContainsFunc(stores, func(store searchStore) bool {
			return slices.ContainsFunc(strings.Split(store.Shorthand, ","), func(shorthand string) bool {
				return p.graders[shorthand][grader]
			})
		}) {
			out = append(out, grader)
		}
	}
	return out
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
// slabShowcaseSize newest of them. A sale whose price is not what was paid, a
// best offer's ask, a hammer price or one of unknown basis, is passed over, and
// so is one too cheap for its grade.
func newestSlabSales(snap *salesvelocity.GradedSnapshot) []soldSlab {
	var out []soldSlab
	for cardID, card := range snap.Cards {
		var newest *soldSlab
		for slab, grade := range card.Grades {
			for _, sale := range grade.Sales {
				if !sale.Paid() || sale.Doubtful {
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
