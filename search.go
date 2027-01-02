package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	cm "github.com/mtgban/go-cardmarket"

	"github.com/BlueMonday/go-scryfall"

	"github.com/mtgban/go-mtgban/auctionmatch"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/go-mtgban/tcgplayer"
	"github.com/mtgban/mtgban-website/internal/auctionlots"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/ebaylistings"
	"github.com/mtgban/mtgban-website/internal/natcmp"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/internal/siteorigin"
	"github.com/mtgban/mtgban-website/internal/suggest"
)

const (
	MaxSearchQueryLen = 1000
	MaxSearchResults  = 100
	// A phone pages at 25: the 100-result page was 2.6 MB of HTML.
	MaxSearchResultsMobile = 25
	TooLongMessage         = "Your query planeswalked away, try a shorter one"
	TooManyMessage         = "Too many results, try adjusting your filters"
	SlabsLockedMessage     = "Join BAN to see the graded stores' slabs"
	TransferCutMessage     = "Only the first 9,999 results go to the Uploader and the CSV download"
	NoResultsMessage       = "No products matching your search could be found"
	NoPromosMessage        = "No products matching your search could be found - some promos may be hidden"
	NoCardsMessage         = "No products matching your search could be found"
	VelocityLockedMessage  = "Increase your tier to filter by sales velocity"
	LastSoldLockedMessage  = "Increase your tier to filter by last sold"
	LastSoldGradedMessage  = "is:lastsold only filters slabs, on the Graded page"

	MaxSearchTotalResults = 10000
	// MaxUploadTransfer is the most results the Uploader transfer posts: a
	// form value each, plus the mode, under the 10,000 values Go's form
	// parser takes before it hands back an empty form.
	MaxUploadTransfer = 9999
	// MaxAPISearchResults is the most cards a price API search or a search
	// CSV export answers with: each builds every card's offers, not a page's.
	MaxAPISearchResults = MaxUploadTransfer
)

var (
	defaultSellerPriorityOpt = []string{"TCGMarket", "TCGLow", "TCGSealed"}
	defaultVendorPriorityOpt = []string{"CK", "SCG", "SS"}
)

type SearchEntry struct {
	ScraperName  string
	Shorthand    string
	Price        float64
	Credit       float64
	MarketCredit float64
	Ratio        float64
	Quantity     int
	URL          string
	BundleIcon   string

	// Listings is TCGplayer's sellers/copies for the grade, on the TCGplayer
	// store's rows (tcglistings.go), and ListingsTitle says what they count.
	Listings      string
	ListingsTitle string

	// RuleTip spells the rule behind a custom buylist row.
	RuleTip string

	// PriceUnit says what the number in this row's price slot is worth: an
	// offer to rank and show as currency (the zero value), a store's count
	// of copies wanted (the scraper declares it), or a synthetic row's
	// expected count of copies (built here). PriceSymbol/PriceAmount spell
	// it; IsOffer says whether it belongs in the ranking at all.
	PriceUnit PriceUnit

	// Quoted is the currency the store quotes its prices in, zero for
	// dollars and for a row no one store's dump made.
	Quoted storeCurrency

	Country string
	// DomesticOnly marks a seller that ships only within Country, or the US
	// where that is empty.
	DomesticOnly bool

	Secondary float64
	// SecondaryTip says what Secondary is, where the row does not say it.
	SecondaryTip string
	// PriceTip says what Price is, where Secondary needs telling apart.
	PriceTip string

	ExtraValues map[string]float64

	Locked bool

	// Restricted marks a store the config's default search blocklist hides,
	// so only a tier that lifts it sees the row.
	Restricted bool
	// Selected marks a store the search's store filter names.
	Selected bool
	// IsEV marks a row produced by the sealed expected-value collapse. The
	// EV/Median/StdDev columns only mean anything for those, so the header
	// naming them follows this rather than the mere presence of index rows.
	IsEV       bool
	NoQuantity bool
	// OrigPrice and OrigCredit hold the quoted number when a user's store
	// adjustment rewrote Price or Credit (store_factors.go); zero otherwise.
	OrigPrice  float64
	OrigCredit float64
	// DiscountPct is the percent a store discount took off Price; zero otherwise.
	DiscountPct int

	// Grade is the entry's own condition, which an index row's INDEX
	// bucket does not show.
	Grade mtgban.Condition

	// Slab is a graded copy's slab, nil for a raw one.
	Slab *mtgban.Slab

	// Bids, EndsAt and PremiumPct are an auction lot's bid count, end time
	// and buyer's premium in percent (0 where the house states none), read
	// from the entry's ExtraValues; zero on every other row.
	Bids       int
	EndsAt     time.Time
	PremiumPct float64
}

// storeCurrency is the currency a store quotes, and the rate that turned its
// prices into dollars.
type storeCurrency struct {
	code  string
	toUSD float64
}

// quotedIn reads a store's currency off the half of it that is listed: its
// retail and its buylist can come from runs at different rates.
func quotedIn(info mtgban.ScraperInfo) storeCurrency {
	return storeCurrency{info.Currency, info.CurrencyRate}
}

// Display is d for this row's dollar amounts: the store's own prices for a
// reader in its currency. Anything a row compares them to keeps d.
func (e SearchEntry) Display(d currency.Display) currency.Display {
	return d.For(e.Quoted.code, e.Quoted.toUSD)
}

// SlabName is what the row says of its slab, empty on a raw row.
func (e SearchEntry) SlabName() string {
	return slabName(e.Slab)
}

// slabName is what a graded copy's row says of its slab: the grader, the score
// and the label, or "Graded" where the store gives none. A raw copy, which has
// no slab, has no name.
func slabName(slab *mtgban.Slab) string {
	if slab == nil {
		return ""
	}
	// The wording of an unread slab tends to name its own grader
	if slab.Grader != "" && strings.Contains(strings.ToUpper(slab.Label), slab.Grader) {
		return slab.Label
	}
	var parts []string
	if slab.Grader != "" {
		parts = append(parts, slab.Grader)
	}
	if slab.Score > 0 {
		parts = append(parts, strconv.FormatFloat(slab.Score, 'f', -1, 64))
	}
	if slab.Label != "" {
		parts = append(parts, slab.Label)
	}
	return cmp.Or(strings.Join(parts, " "), "Graded")
}

// marketValue is what a buylist offer is worth on the market: its store
// credit at the market rate, or its cash price where the store pays no
// credit or its credit has no market rate.
func (e SearchEntry) marketValue() float64 {
	if e.MarketCredit == 0 {
		return e.Price
	}
	return e.MarketCredit
}

// PriceUnit is what SearchEntry.PriceUnit names: what a row's price slot
// measures, since not every row's number is a dollar amount to rank.
type PriceUnit int

const (
	PriceUnitDollar        PriceUnit = iota // an offer: ranked, shown as currency
	PriceUnitCount                          // a store's want-count, shown as # N
	PriceUnitExpectedCount                  // an average count of copies, shown as a bare number
)

// quantityUnit reads a scraper's own QuantityPriority flag into the unit its
// rows carry - the only place that boundary is crossed, so a name change on
// either side of it stays a one-line fix.
func quantityUnit(quantityPriority bool) PriceUnit {
	if quantityPriority {
		return PriceUnitCount
	}
	return PriceUnitDollar
}

// IsOffer reports whether a row's price is a real offer: ranked against the
// others' and worth comparing to a reference like a 90-day high.
func (e SearchEntry) IsOffer() bool {
	return e.PriceUnit == PriceUnitDollar
}

// PriceSymbol is the mark before a row's price-slot amount: the display
// currency's sign for an offer, a hash before a want-count, or nothing
// before an expected count, which is not a currency and not a count of
// anything on a shelf.
func (e SearchEntry) PriceSymbol(d currency.Display) string {
	switch e.PriceUnit {
	case PriceUnitCount:
		return "#"
	case PriceUnitExpectedCount:
		return ""
	default:
		if e.Price == 0 {
			return ""
		}
		return d.Symbol()
	}
}

// PriceAmount is the number itself, spelled the way its unit is: the
// display currency's decimals for an offer, a bare count for a want-count, or an expected count
// trimmed to as many decimals as it needs - never a percentage, since
// summing the same card across more than one slot can carry it past what a
// probability could mean.
func (e SearchEntry) PriceAmount(d currency.Display) string {
	switch e.PriceUnit {
	case PriceUnitCount:
		return strconv.Itoa(e.Quantity)
	case PriceUnitExpectedCount:
		return formatExpectedCount(e.Price)
	default:
		if e.Price == 0 {
			return ""
		}
		return e.Display(d).Amount(e.Price)
	}
}

// PriceLabel is PriceSymbol and PriceAmount joined as one string, for a
// price cell that isn't styled as two spans: a space between them where the
// unit leads with a symbol, none where it doesn't - an expected count
// carries no mark of its own, so there is nothing to space it from.
func (e SearchEntry) PriceLabel(d currency.Display) string {
	symbol, amount := e.PriceSymbol(d), e.PriceAmount(d)
	if amount == "" {
		return ""
	}
	if symbol == "" {
		return amount
	}
	return symbol + " " + amount
}

var AllConditions = []mtgban.Condition{"INDEX", mtgban.NM, mtgban.SP, mtgban.MP, mtgban.HP, mtgban.PO}

// scopeFilters reads the pinned bar into the filters it contributes.
//
// The two bars are parsed apart and merged as filters, never as text.
// The finish shorthand reads the literal last byte of a query - the
// backtick of "abrade`" is what makes it foil and altfoil - and the bot
// syntax splits on position, so gluing the two strings together would
// quietly change what the main bar said.
//
// Parsed without the reader's display options, unlike the main query:
// hidePromos and hidePrelPack add filters of their own, and the main
// query's parse has already added them. A second set here would only
// collide with the first.
//
// Only card filters come back, the store, condition and price ones being
// in scopeConfig: a card name typed into the pinned bar is dropped,
// because pinning a name is what the main bar is for.
func scopeFilters(ds *datastore, p *prices, scope string, sealed, bareIDs bool) []FilterElem {
	return scopeConfig(ds, p, scope, sealed, bareIDs).CardFilters
}

// scopeConfig is the pinned bar's whole parse, the zero config for an empty bar.
func scopeConfig(ds *datastore, p *prices, scope string, sealed, bareIDs bool) SearchConfig {
	if scope == "" {
		return SearchConfig{}
	}
	return parseSearchPage(ds, p, scope, sealed, bareIDs, nil, nil, nil)
}

// searchStore is a store a search can be kept to, by the store list beside
// the pinned bar or a button on the Graded landing. Shorthand is a
// comma-separated list for a store whose sides are listed under two.
type searchStore struct {
	Name      string
	Shorthand string
}

// pageStores is the stores the search page at path lists offers of, by
// name: the sellers of slabs on the Graded page, the sealed stores on the
// Sealed one, the rest elsewhere. A store blocked on every side it trades on
// is left out, and so is a seller gateNonAffiliates hides from a reader with
// locked listings.
func pageStores(p *prices, path string, blockedRetail, blockedBuylist []string, listingLocked bool) []searchStore {
	graded := path == "/graded"
	sold := func(info mtgban.ScraperInfo) bool {
		if graded {
			return info.GradedMode
		}
		return info.SealedMode == (path == "/sealed")
	}
	affiliatesOnly := listingLocked && Config().SearchHideNonAffiliates
	affiliates := Affiliates().List

	keys := p.filterSellers(func(info mtgban.ScraperInfo) bool {
		return sold(info) && !slices.Contains(blockedRetail, info.Shorthand) &&
			(!affiliatesOnly || info.MetadataOnly || slices.Contains(affiliates, info.Shorthand))
	})
	if !graded {
		keys = append(keys, p.filterVendors(func(info mtgban.ScraperInfo) bool {
			return sold(info) && !slices.Contains(blockedBuylist, info.Shorthand)
		})...)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)

	out := make([]searchStore, 0, len(keys))
	for _, shorthand := range sortKeysByScraperName(p, keys) {
		name := p.listedName(shorthand)
		if graded {
			name = p.scraperName(shorthand)
		}
		last := len(out) - 1
		if last >= 0 && out[last].Name == name {
			out[last].Shorthand += "," + shorthand
			continue
		}
		out = append(out, searchStore{name, shorthand})
	}
	return out
}

// pickedStore is the first of stores under one of pick's shorthands, else the
// zero value: a url can name any store, or a side this reader does not see.
func pickedStore(stores []searchStore, pick string) searchStore {
	picks := strings.Split(pick, ",")
	i := slices.IndexFunc(stores, func(s searchStore) bool {
		return slices.ContainsFunc(strings.Split(s.Shorthand, ","), func(shorthand string) bool {
			return slices.Contains(picks, shorthand)
		})
	})
	if i < 0 {
		return searchStore{}
	}
	return stores[i]
}

// storeConfig is the search for the cards a store lists, the zero config for
// no store.
func storeConfig(ds *datastore, p *prices, store searchStore) SearchConfig {
	if store.Shorthand == "" {
		return SearchConfig{}
	}
	return scopeConfig(ds, p, "store:"+store.Shorthand, false, false)
}

// scopeApplies is whether the pinned bar's parse holds anything the search
// applies: a card filter, or one on the offers (store:, cond:, price>).
func scopeApplies(pinned SearchConfig) bool {
	return len(pinned.CardFilters) > 0 || scopeNarrowsOffers(pinned)
}

// scopeNarrowsOffers is whether the pinned bar filters the offers shown
// rather than the cards, which no finish typed in the main bar overrides.
func scopeNarrowsOffers(pinned SearchConfig) bool {
	return len(pinned.StoreFilters) > 0 || len(pinned.PriceFilters) > 0 ||
		len(pinned.EntryFilters) > 0 || len(pinned.PostFilters) > 0 ||
		pinned.SkipRetail || pinned.SkipBuylist || pinned.GradedOnly || pinned.SkipGraded
}

// parseSearchPage parses what a reader typed into a search's bars. A sealed
// search parses without the numbers snapshot: sealed products carry no
// collector numbers, so a number there stays an id or a name's words. With
// bareIDs a number searched alone stays one too, as the price API's callers
// ask by TCGplayer product id; a number after a name is a collector number.
func parseSearchPage(ds *datastore, p *prices, query string, sealed, bareIDs bool, blocklistRetail, blocklistBuylist []string, miscSearchOpts []string) SearchConfig {
	if sealed {
		return parseSearchOptionsNG(ds.backend, p, query, blocklistRetail, blocklistBuylist, miscSearchOpts)
	}
	budget := maxPools
	return parseSearchOptionsDepth(ds.backend, p, ds.numbers, bareIDs, query, blocklistRetail, blocklistBuylist, miscSearchOpts, 0, &budget)
}

// applySearchScope folds the pinned bar's filters into the search the
// main bar asked for, and returns the pinned ones the main bar overrode.
// Store, condition and price filters join beside the card ones.
//
// Filters are ANDed, so a pinned "s:sos" under a typed "s:mh3" does
// answer nothing - but that is what the reader asked for twice, and the
// empty page names the bar that narrowed it and offers to drop it.
// Deciding in general which of two filters wins means knowing whether
// they share an axis - two editions do, "is foil" and "is promo" do
// not - and every guess at that was wrong for somebody.
//
// Finish is the one axis known for certain: a finish the main bar names
// replaces a pinned one, the way the last of "&*" is the one that
// counts, and the bar is marked as overridden rather than read as applied.
// A typed is:graded or not:graded likewise replaces a pinned one.
func applySearchScope(config *SearchConfig, pinned SearchConfig) []FilterElem {
	if !scopeApplies(pinned) {
		return nil
	}
	// A query that names its own cards, or that we hand to another
	// syntax whole, is not ours to narrow.
	if config.SearchMode == "hashing" || config.SearchMode == "scryfall" {
		return nil
	}

	config.StoreFilters = append(config.StoreFilters, pinned.StoreFilters...)
	config.PriceFilters = append(config.PriceFilters, pinned.PriceFilters...)
	config.EntryFilters = append(config.EntryFilters, pinned.EntryFilters...)
	config.PostFilters = append(config.PostFilters, pinned.PostFilters...)
	config.SkipRetail = config.SkipRetail || pinned.SkipRetail
	// A pinned is:graded already skips the buylist, so its skip goes with it.
	typedGraded := config.GradedOnly || config.SkipGraded
	if !typedGraded || !pinned.GradedOnly {
		config.SkipBuylist = config.SkipBuylist || pinned.SkipBuylist
	}
	if !typedGraded {
		config.GradedOnly = pinned.GradedOnly
		config.SkipGraded = pinned.SkipGraded
	}

	typedFinish := slices.ContainsFunc(config.CardFilters, asksFinish)
	var overridden []FilterElem
	for _, filter := range pinned.CardFilters {
		if typedFinish && asksFinish(filter) {
			overridden = append(overridden, filter)
			continue
		}
		config.CardFilters = append(config.CardFilters, filter)
	}
	return overridden
}

// asksFinish is a filter asking for a finish ("*", "f:foil", "is:foil"),
// not one leaving a finish out ("-f:foil") or an is: that also takes
// another axis ("is:foil,promo" is foil or promo).
func asksFinish(filter FilterElem) bool {
	if filter.Negate {
		return false
	}
	switch filter.Name {
	case "finish":
		return true
	case "is":
		return !slices.ContainsFunc(filter.Values, func(value string) bool {
			return value != "foil" && value != "nonfoil"
		})
	}
	return false
}

// appliedPinnedTokens drops from the pinned bar's tokens the finishes the
// main bar replaced, read through the same parse and rule as the merge.
func appliedPinnedTokens(ds *datastore, p *prices, tokens []string, sealed bool) []string {
	return slices.DeleteFunc(slices.Clone(tokens), func(token string) bool {
		filters := scopeFilters(ds, p, token, sealed, false)
		return len(filters) > 0 && !slices.ContainsFunc(filters, func(filter FilterElem) bool {
			return !asksFinish(filter)
		})
	})
}

// searchSuggestions adapts a parsed search that found nothing into the
// suggest package's inputs. Each did-you-mean is a whole query: one of the
// closest names, the collector number read off the words, and the filters
// typed, each read under the key that finds that name's cards (see
// rekeyFilters). The ones a filter rekeyed for come first, since that
// proves they find cards, nearest first among them. packs holds the
// reader's backpacks, by on: value.
func searchSuggestions(ds *datastore, p *prices, rawQuery string, config SearchConfig, pinned []FilterElem, packs map[string]map[string]bool, sealed bool) ([]string, []suggest.AltSearch) {
	if config.SearchMode == "hashing" {
		return nil, nil
	}
	b := ds.backend
	params := suggest.Params{
		RawQuery:       rawQuery,
		CleanQuery:     quoteIfFilter(config.CleanQuery),
		SearchMode:     config.SearchMode,
		AppliedFilters: config.AppliedFilters,
		Sealed:         sealed,
		Backend:        b,
		PromoAliases:   isKnownPromo,
		UnknownSets:    unknownSets(b, rawQuery),
	}
	alts := suggest.Build(params)

	// A set filter naming no set sits in the name's words, so no name is
	// close until it is read as a set, or under the key that takes its
	// value: "s:foil" names no set, "f:foil" a finish.
	var sets []string
	if len(params.UnknownSets) != 0 {
		rest := rawQuery
		for _, field := range params.UnknownSets {
			rest = suggest.ReplaceField(rest, field, "")
		}
		named := parseSearchPage(ds, p, rest, sealed, false, nil, nil, nil)
		rekeyed := rekeyText(ds, p, rawQuery, params.UnknownSets, named, pinned, packs, sealed)
		if rekeyed != "" {
			sets = append(sets, rekeyed)
		}
		params.Printings = rewriteFrom(ds, p, config, params)
	}
	sets = append(sets, suggest.Sets(params)...)
	if len(sets) != 0 {
		return sets, alts
	}

	names := suggest.Closest(b, config.CleanQuery, sealed)
	corrected := len(names) != 0
	if !corrected {
		names = []string{config.CleanQuery}
	}
	var queries, asTyped []string
	reads := map[string]bool{}
	for _, name := range names {
		var query []string
		if name != "" {
			query = append(query, quoteIfFilter(name))
		}
		if config.NumberTerms != "" {
			query = append(query, config.NumberTerms)
		}
		filters, rekeyed := rekeyFilters(ds, p, query, config.AppliedFilters, pinned, packs, sealed, reads)
		whole := strings.Join(append(query, filters...), " ")
		if rekeyed {
			queries = append(queries, whole)
		} else {
			asTyped = append(asTyped, whole)
		}
	}
	if !corrected && len(queries) == 0 {
		if len(params.UnknownSets) == 0 {
			params.Printings = rewriteFrom(ds, p, config, params)
		}
		return suggest.Tags(params), alts
	}
	return append(queries, asTyped...), alts
}

// rewriteFrom is what the search that found nothing finds without the
// filters a set or is: rewrite replaces: its set typos, which the parser
// read as words of the name, or else the is: filters holding a typo. It is
// nil where nothing else narrows the search.
func rewriteFrom(ds *datastore, p *prices, config SearchConfig, params suggest.Params) []string {
	if len(params.UnknownSets) != 0 {
		config.CleanQuery = suggest.Name(params)
	} else {
		typos := suggest.TagTypos(params)
		config.CardFilters = slices.DeleteFunc(slices.Clone(config.CardFilters), func(f FilterElem) bool {
			return f.Name == "is" && !f.Negate && slices.ContainsFunc(f.Values, func(v string) bool {
				return slices.Contains(typos, v)
			})
		})
	}
	if config.CleanQuery == "" && len(config.CardFilters) == 0 {
		return nil
	}
	uuids, _ := searchAndFilter(ds, p, config)
	if uuids == nil {
		return []string{}
	}
	return uuids
}

// filterText is the part of query the parser reads filters from: without
// a trailing &*~` flag, its in: terms and its quoted names.
func filterText(query string) string {
	_, _, rest := splitQuery(strings.TrimRight(query, "&*~`"))
	return rest
}

// searchFallback re-reads a search whose name matched nothing, in the order a
// searcher is likely to have meant it. "metal" names no card, but on the games
// that print treatments as promo types it names a finish, and a storefront
// lists the card under it. Failing that the word is read as a set: someone
// typing "shadows" wants what is in the sets called that.
//
// Every filter the query already carried is kept, so "s:OGN metal" still means
// that set; only the name is read a second way. A hashing search names its own
// cards and is left alone.
func searchFallback(ds *datastore, p *prices, config SearchConfig) []string {
	if config.CleanQuery == "" || config.SearchMode == "hashing" {
		return nil
	}

	query := config.CleanQuery
	config.CleanQuery = ""
	config.FullQuery = ""
	base := slices.Clone(config.CardFilters)

	if promoTypes := promoTypeMatches(ds.backend, query); len(promoTypes) > 0 {
		config.CardFilters = append(slices.Clone(base), FilterElem{
			Name:   "is",
			Values: promoTypes,
		})
		if keys, err := searchAndFilter(ds, p, config); err == nil && len(keys) > 0 {
			return keys
		}
	}

	// A set the query already narrowed to is not up for reinterpretation:
	// "s:OGN shadows" asked about OGN, and answering with every set named
	// shadows would throw away what the searcher did say.
	if _, narrowed := editionSeedCodes(base); narrowed {
		return nil
	}

	if codes := setCodeMatches(ds.backend, query); len(codes) > 0 {
		config.CardFilters = append(slices.Clone(base), FilterElem{
			Name:   "edition",
			Values: codes,
		})
		if keys, err := searchAndFilter(ds, p, config); err == nil && len(keys) > 0 {
			return keys
		}
	}

	return nil
}

// isValidChartID reports whether a chart= piece is a plausibly chartable id: a
// matcher id, a ban:/tcg:/scryfall:/mtgjson: prefixed id, a bare number (a
// TCGplayer id), or something shaped like an mtgjson uuid. Full resolution
// happens at render time.
//
// The uuid shape has to pass even when matcher does not carry it, because
// resolution has a fallback for exactly that case: a printing the datastore
// retired but the archive still holds prices for charts from our own history.
// Refusing it here is what decides it never gets asked about.
func isValidChartID(b *matcher.Backend, part string) bool {
	if _, err := b.GetUUID(magic.CurrentID(b, part)); err == nil {
		return true
	}
	switch prefix, _ := splitIDPrefix(part); prefix {
	case "ban", "tcg", "scryfall", "mtgjson":
		return true
	}
	if maybeUUIDString(part) {
		return true
	}
	_, err := strconv.Atoi(part)
	return err == nil
}

// magicFinishSearchID re-tags an mtgjson uuid with the finish of the variant it
// came from. The variants table stores the finish beside the base uuid, while
// matcher gives each finish its own id ("_f", "_e"), so handing the bare uuid
// back to the search always lands on the nonfoil printing. Falls back to the
// uuid when the finish has no id of its own.
func magicFinishSearchID(b *matcher.Backend, uuid string, foil, etched bool) string {
	uuid = magic.CurrentID(b, uuid)
	if matched, err := b.MatchID(uuid, foil, etched); err == nil {
		return matched
	}
	return uuid
}

// chartIDsDroppedNotice tells the reader that part of the roster was left out
// of the chart and why.
func chartIDsDroppedNotice(dropped, total int, why string) string {
	if dropped == 1 {
		return "One of the charted cards " + why + " and was left out."
	}
	return fmt.Sprintf("%d of the %d charted cards %s and were left out.", dropped, total, why)
}

// chartSearchID names the results-table row for a roster id. The resolved
// target already knows it - resolving is what reads the archive, and the chart
// needs that same answer - so the table and the chart cannot disagree about
// which printing a roster id means.
//
// A target is nil when nothing resolved, and on a deployment with no archive at
// all, where the matcher can still map a plain id. ok=false means the id is
// handed back as it came: the results table will find no row for it, so the
// card drops out of the page it was asked for. The caller says so rather than
// letting it vanish.
func chartSearchID(b *matcher.Backend, id string, target *chartTarget) (string, bool) {
	if target != nil {
		if target.SearchID != "" {
			return target.SearchID, true
		}
		// The resolver already tried every id space it knows and came back
		// without a row id, so there is no row. Asking the matcher again
		// from the raw string second-guesses that, and the raw string is
		// exactly what cannot be read twice: a ban_id and a TCGplayer
		// product id can be the same number, which is the trap
		// resolveChartTarget's precedence exists to avoid.
		return id, false
	}

	// Nothing resolved, so there is no archive to have resolved against -
	// a deployment without one, where the matcher still places a plain id.
	current := magic.CurrentID(b, id)
	if _, err := b.GetUUID(current); err == nil {
		return current, true // already a matcher id (bare uuid / variant string)
	}
	prefix, val := splitIDPrefix(id)
	// ban: names our own surrogate. That integer means nothing to the
	// matcher's external map, where the same number belongs to a product.
	if prefix == "ban" {
		return id, false
	}

	// tcg:, scryfall:, mtgjson:, or a bare id matcher maps through its external
	// id table (a TCGplayer product id, a Scryfall id, or an mtgjson uuid).
	if matched, merr := b.MatchID(val); merr == nil {
		return matched, true
	}
	return id, false
}

// parseChartIDs splits a chart=... param (comma-separated UUIDs) into a
// validated, de-duplicated list, each as the datastore spells it now. Pieces that don't resolve via matcher are
// dropped silently, mirroring how single-UUID chart= used to be handled.
//
// The roster is capped at the palette size: the multi-card chart can only
// render that many distinguishable lines, and it bounds the per-UUID DB
// fan-out (a resolution and a price read per card) triggered on this public
// handler by a crafted many-UUID chart= URL. truncated reports whether at
// least one otherwise-valid, distinct card was dropped for exceeding the cap,
// so the caller can tell the user instead of silently swallowing it.
func parseChartIDs(b *matcher.Backend, chartParam string) (ids []string, truncated bool) {
	if chartParam == "" {
		return nil, false
	}
	for _, part := range strings.Split(chartParam, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !isValidChartID(b, part) {
			continue
		}
		part = magic.CurrentID(b, part)
		if slices.Contains(ids, part) {
			continue
		}
		if len(ids) >= len(multiCardPalette) {
			truncated = true
			break
		}
		ids = append(ids, part)
	}
	return ids, truncated
}

// SearchVars are the PageVars fields only the search page fills and reads.
type SearchVars struct {
	// StoreFactorOptions is the mobile settings drawer's store-factor editor
	// data: the stores it lists, named, and which of them sell or buy
	StoreFactorOptions string

	Embed struct {
		OEmbedURL    string
		PageURL      string
		Title        string
		ImageURL     string
		ImageCropURL string
		Description  string
		RetailLabel  string
		RetailPrice  float64
		BuylistLabel string
		BuylistPrice float64
	}

	AllKeys        []string
	CardQuantities map[string]int
	ListingLocked  bool
	SearchSort     string
	AlphaSort      string
	CondKeys       []mtgban.Condition
	FoundSellers   map[string]map[mtgban.Condition][]SearchEntry
	FoundVendors   map[string]map[mtgban.Condition][]SearchEntry
	// What the reader's Preferred Stores ask and offer for each card, for
	// the image grid; a card their store has no price for is not in it
	PreferredAsks   map[string]*SearchEntry
	PreferredOffers map[string]*SearchEntry
	// Which of SellerKeys and VendorKeys trade sealed product
	SealedStores map[string]bool
	SetKeyrunes  map[string]string
	NoSort       bool
	HasAvailable bool
	// The sellers of slabs among SellerKeys, which the Graded page lists
	GradedSellerKeys []string
	// The stores a search here can be kept to, for the store list beside the
	// pinned bar and the Graded landing's buttons, and the one the reader
	// picked, apart from the bars; the zero value for none
	SearchStores []searchStore
	SearchStore  searchStore
	// The graders the Graded landing has a button for
	SlabGraders []string

	// A search ran for this request. Not the same as SearchQuery being set:
	// a pinned filter searches on its own, and the page has results to draw
	// (or an empty-handed answer to give) with the box above it empty.
	SearchRan    bool
	CanRawRecord bool

	// Suggestions shown when a search returns no results
	DidYouMean         []string
	DidYouMeanScope    string // the pinned bar DidYouMean's links carry, where not the reader's own
	AltSearches        []suggest.AltSearch
	CanDownloadCSV     bool
	VelocityOpen       bool
	ResultsView        string // the desktop results' view: "rows" or "grid"
	OfflineModeAllowed bool
	MaxLookbackDays    int
	// ChartLoadedDays is how much history the page actually rendered inline:
	// the window the chart first draws, or everything the tier allows when
	// that window holds no prices. The front-end fetches the rest from
	// /data/chart only if the viewer asks for a wider range.
	ChartLoadedDays   int
	AxisLabels        []string
	Datasets          []Dataset
	Checkpoints       []ChartCheckpoint
	ChartID           string
	ChartIDs          []string
	MaxChartCards     int
	ChartReferences   []string
	Alternative       string
	StocksURL         string
	AltEtchedID       string
	EditionFilterList []EditionEntry

	SearchQuery string

	// The sticky filter bar: what the searcher pinned once and does not
	// retype, kept apart from SearchQuery so either bar can change without
	// disturbing the other. CanScope is what draws it at all, since the
	// navbar is shared with pages that run no search.
	SearchScope string
	CanScope    bool
	// The clean query as a link writes it, quoted when the name looks like a filter.
	ShowAllQuery string
	// The bar holds something that parses to no filter at all, so the
	// search passes over it whole.
	ScopeIgnored bool
	// The main bar named a finish, so the one pinned here does not apply;
	// with ScopeAllOverridden, nothing pinned does.
	ScopeOverridden    bool
	ScopeAllOverridden bool

	// The switch between the three readings of a sealed product's contents,
	// nil unless the search is one of them over a product that has all three
	Contents *ContentsViews
	// The Graded page's switch between the graders found, nil for none
	GraderPills []GraderPill

	FlatEditions []FlatEditionEntry
	IsMultiChart bool

	EditionSort []string
	EditionList map[string][]EditionEntry
	IsSealed    bool
	IsGraded    bool
	TotalSets   int
	TotalCards  int
	TotalUnique int

	// CanVelocity shows the sales velocity row to the newspaper tiers.
	CanVelocity bool

	// The Buyers column's mode, "buylist" or "sales", whether the reader's
	// tier shows the sales, and the cards with any order on record
	// (docs/adr/0009).
	BuyersMode string
	CanSales   bool
	HasSales   map[string]bool
	// BuylistSecondary is what a buyer row prints beside its price, from
	// SearchBuylistSecondary: "creditPrice", "marketCredit", or else the ratio.
	BuylistSecondary string
	// The Graded page's Last Sold column, per card: its sold grades' sales,
	// drawn as the Sales pane draws the recent orders.
	GradedSales map[string]SlabSales
	// GradedPops is each card's population counts by grade, under the keys
	// CondKeys uses, for its headings; a grade with no count has none.
	GradedPops map[string]map[mtgban.Condition]GradedPop
	// GradeLinks is the search narrowed to each of the Graded page's CondKeys,
	// for its heading; a grade it cannot narrow to has none.
	GradeLinks map[mtgban.Condition]string
	// FoundAuctions is the Graded page's Live Auctions column: each card's
	// open auction lots by slab, bids that never join FoundSellers; nil
	// where no card shown has one.
	FoundAuctions map[string]map[mtgban.Condition][]SearchEntry
	// AuctionsAt is when the Live Auctions were drawn, in UTC, for the
	// script to set its clock by.
	AuctionsAt string
	// FoundEbay is the Graded page's eBay block: each card's fixed-price eBay
	// listings by slab, under the keys CondKeys uses, never among the
	// stores' offers or the lots; nil where no card shown has one.
	FoundEbay map[string]map[mtgban.Condition]EbayBlock
	// EbayAt is when the eBay block was drawn, in UTC, for the script to
	// keep the listings' ages by.
	EbayAt string
	// CanSwitchGraded says whether the desktop sidebar links the card on show
	// to the other of the Search and Graded pages, and HasGraded the cards
	// the Graded page would list for this reader.
	CanSwitchGraded bool
	HasGraded       map[string]bool
	// FilterNotices are the notices about a filter the search did not use, for
	// the phone's empty page, which quotes the query instead of listing them all.
	FilterNotices []string

	// Printings is the results' printings rows for the sidebar, from
	// cardPrintings, each distinct row once.
	Printings printingRows

	// Notices are what the page tells the reader about this request, in the
	// order they were raised: why a search shows few or no cards, what a
	// chart left out, a caution about the figures. Each is a sentence of its
	// own, and none replaces another.
	Notices []string
}

func (s *site) Search(w http.ResponseWriter, r *http.Request) {
	ds := s.datastore()
	b := ds.backend
	p := s.prices()
	sig := verifiedSignature(r)

	pageVars := genPageNav(s, r, "Search", sig)
	pageVars.AlertChannelList = readerAlertChannels(s, r)
	pageVars.CanAlerts = pageVars.AlertChannelList != ""
	pageVars.CanRawRecord = canRawRecord(r)
	pageVars.CanVelocity = newspaperTier(sig)

	blocklistRetail, blocklistBuylist, _ := getSearchBlocklists(r, sig)

	query := strings.TrimSpace(r.FormValue("q"))
	// The pinned bar lives in the url alone, so a page opened without it
	// starts with nothing pinned.
	pageVars.IsSealed = r.URL.Path == "/sealed"
	pageVars.IsGraded = r.URL.Path == "/graded"
	if pageVars.IsGraded {
		blocklistRetail, blocklistBuylist = gradedBlocklists(r, sig)
	}
	scope := strings.TrimSpace(r.FormValue("scope"))
	pinnedConfig := scopeConfig(ds, p, scope, pageVars.IsSealed, false)
	pinned := pinnedConfig.CardFilters
	pageVars.SearchScope = scope
	pageVars.CanScope = true
	// Something is pinned, and none of it is a filter: the search will pass
	// over it whole, and the bar has to say so rather than sit there looking
	// like it is doing the work.
	pageVars.ScopeIgnored = scope != "" && !scopeApplies(pinnedConfig)

	isSetsPage := r.URL.Path == "/sets"

	// A pinned filter names a set of cards the same way a query does, so a
	// bar with something in it is a search even when the box above it is
	// empty: searchAndFilter already seeds from an edition, a number or a
	// store when there is no text to search. A bar the parser made no filter
	// of is not one - it would seed nothing and find nothing, which the
	// landing page says better than an empty result does.
	//
	// The editions tree on /sets is a page rather than a placeholder waiting
	// for a query, so it keeps its own empty state either way.
	scopeOnly := query == "" && scopeApplies(pinnedConfig) && !isSetsPage

	// No slab is sealed in a product, so the Graded page lists none.
	pageVars.HasAvailable = !pageVars.IsGraded && len(b.GetSealedUUIDs()) > 0
	_, pageVars.OfflineModeAllowed = offlineModeAllowed(r)
	fillSearchStoreLists(&pageVars, p)

	page := r.FormValue("page")
	if page == "options" {
		http.Redirect(w, r, r.URL.Path+"?settings=1", http.StatusFound)
		return
	}

	fillSearchAccess(&pageVars, r, sig)
	pageVars.SearchStores = pageStores(p, r.URL.Path, blocklistRetail, blocklistBuylist, pageVars.ListingLocked)
	pageVars.SearchStore = pickedStore(pageVars.SearchStores, r.FormValue("store"))

	if len(query) > MaxSearchQueryLen {
		pageVars.ErrorMessage = TooLongMessage

		render(w, "search.html", pageVars)
		return
	}

	roster, query := fillChartRoster(&pageVars.SearchVars, r, b, query, pageVars.DisableChart)
	pageVars.ModalMode = roster.modal
	pageVars.ChartIDsCSV = strings.Join(roster.ids, ",")
	storeOnly := pageVars.SearchStore.Shorthand != "" && !isSetsPage
	landing := query == "" && !scopeOnly && !storeOnly
	pageVars.Title = searchTitle(pageVars.Title, roster.id != "", pageVars.IsSealed, pageVars.IsGraded, isSetsPage && landing)

	// If neither bar holds anything there is nothing to do
	if landing {
		sortOpt := r.FormValue("sort")
		if isSetsPage {
			pageVars.SortOption = sortOpt
		}
		tmpl := fillSearchLanding(&pageVars.SearchVars, ds, isSetsPage, sortOpt)
		if pageVars.IsGraded {
			pageVars.CanSales = canSeeSales(sig)
			pageVars.SlabGraders = pageGraders(p, pageVars.SearchStores)
			fillSlabShowcase(&pageVars, b, p, blocklistRetail)
		}
		if isPageView(r) {
			observeFacts(r, nil, searchLandingFacts(searchPageName(r.URL.Path), sortOpt, searchChartKind(roster)))
		}
		render(w, tmpl, pageVars)
		return
	}

	// Past here the request is a search, whichever bar asked for it. The page
	// draws results rather than the landing panes on the strength of this
	// rather than of a query being present, since a scope-only search has
	// none - including when it finds nothing, which is a result too.
	pageVars.SearchRan = true

	start := time.Now()

	miscSearchOpts := readSearchMiscOpts(r)
	preferFlavor := miscSearchOpts.has("preferFlavor")

	fillSearchQuery(&pageVars, r, query, miscSearchOpts)

	config := parseSearchPage(ds, p, query, pageVars.IsSealed, false, blocklistRetail, blocklistBuylist, miscSearchOpts)
	// A typed not:graded asks for the search page without the graded stores.
	if config.SkipGraded && pageVars.IsGraded {
		http.Redirect(w, r, "/search?"+r.URL.RawQuery, http.StatusFound)
		return
	}
	overridden := applySearchScope(&config, pinnedConfig)
	applySearchScope(&config, storeConfig(ds, p, pageVars.SearchStore))
	config = config.refuseStores(getDefaultBlocklists(sig))
	// is:graded asks for the Graded page's search, which that page draws:
	// its slabs' sales and velocity, and none of the raw copies' extras.
	if config.GradedOnly && r.URL.Path == "/search" {
		http.Redirect(w, r, "/graded?"+r.URL.RawQuery, http.StatusFound)
		return
	}
	pageVars.ScopeOverridden = len(overridden) > 0
	pageVars.ScopeAllOverridden = pageVars.ScopeOverridden && len(overridden) == len(pinned) && !scopeNarrowsOffers(pinnedConfig)
	otherSales := gateSearchConfig(&pageVars, &config, r, sig)
	packs := resolveBackpacks(r.Context(), sig, b, &config)

	// Only a reader whose signature was checked gets the custom buylist
	canUploadCustom, _ := strconv.ParseBool(GetParamFromSig(sig, "UploadCustom"))
	config.CustomBuylist = canUploadCustom || (DevMode && !SigCheck)

	pageVars.CleanSearchQuery = config.CleanQuery
	pageVars.ShowAllQuery = quoteIfFilter(config.CleanQuery)
	pageVars.SearchSort = readSearchSort(r, config)
	pinnedTokens := pinnedConfig.AppliedFilters
	if pageVars.ScopeOverridden {
		pinnedTokens = appliedPinnedTokens(ds, p, pinnedTokens, pageVars.IsSealed)
	}
	// Only a search that will be counted reads what it ran with.
	counting := FeatureCounter != nil && isPageView(r)
	var run searchRun
	if counting {
		run = buildSearchRun(r, b, config, pinnedTokens, scope, pageVars.ScopeIgnored, pageVars.ListingLocked, roster, packs)
	}
	// A sort the reader may not use leaves the pills up, its own greyed out.
	pageVars.NoSort = config.SortMode != "" && config.SortMode == pageVars.SearchSort

	result := runSearch(r, ds, p, config)
	if result.message != "" {
		pageVars.Notices = append(pageVars.Notices, result.message)
	}
	if len(result.keys) == 0 {
		pageVars.PopularSearches = getPopularSearches(ds, p)
		// A pinned filter under the wrong key finds nothing whatever is
		// typed, so its fix is the only suggestion worth following.
		pageVars.DidYouMeanScope = rekeyText(ds, p, scope, pinnedTokens, config, nil, packs, pageVars.IsSealed)
		if pageVars.DidYouMeanScope != "" {
			pageVars.DidYouMean = []string{query}
		} else {
			pageVars.DidYouMean, pageVars.AltSearches = searchSuggestions(ds, p, query, config, pinned, packs, pageVars.IsSealed)
		}
		if counting {
			// The mobile empty page draws no popular list.
			observeSearch(r, run, searchOutcome{
				DidYouMean: len(pageVars.DidYouMean) > 0,
				TryOneOf:   len(pageVars.AltSearches) > 0,
				Popular:    len(pageVars.PopularSearches) > 0 && !pageVars.IsMobile,
				AnyStore:   pageVars.SearchStore.Shorthand != "",
				Unpin:      scope != "" && !pageVars.ScopeIgnored && !pageVars.ScopeAllOverridden,
				Took:       time.Since(start),
			})
		}
		render(w, "search.html", pageVars)
		return
	}
	// A pinned set filter naming no set narrows nothing, so the page shows
	// cards it was meant to leave out.
	noSets := unknownSets(b, scope)
	if len(noSets) != 0 {
		pageVars.DidYouMeanScope = rekeyText(ds, p, scope, noSets, config, pinned, packs, pageVars.IsSealed)
		if pageVars.DidYouMeanScope != "" {
			pageVars.DidYouMean = []string{query}
		}
	}
	fillResultLinks(&pageVars, ds, config, result)

	// Sort sets as requested, default to chronological
	shown := orderSearchKeys(r, ds, p, result, config.Sales, pageVars.SearchSort, readSearchReverse(r, config))
	pageVars.ReverseMode = shown.reversed
	pageVars.Pagination = shown.pagination

	result.sellers, result.vendors = collectOffers(b, p, r, config, shown.keys)
	applyStoreFactors(result, readStoreFactors(r))

	pageVars.Metadata, pageVars.Printings = searchMetadata(ds, p, config.Sales, otherSales, pageVars.Currency, shown.keys, preferFlavor)
	// The recent sales are of raw copies
	if !pageVars.IsGraded {
		fillRecentSales(&pageVars.SearchVars, recentSales.Markets(), r, sig, shown.keys)
	}

	// Optionally sort according to price
	byPrice := !pageVars.ListingLocked && readCookie(r, "SearchListingPriority") != "stores"
	if byPrice {
		sortOfferRows(r, shown.keys, result)
	}

	preview := searchPreview(r, b, p, shown.keys, result)
	fillEmbed(&pageVars.SearchVars, pageVars.Metadata, b, p, preview, shown.keys)

	if pageVars.IsGraded {
		fillGradedResults(&pageVars, p, query, config, result, shown, byPrice, sig)
	} else {
		// Read before the index rows fold TCG Market into TCG Low's. A
		// logged-out reader's stores may be locked, so they keep the default.
		if !pageVars.ListingLocked {
			pageVars.PreferredAsks = storeOffers(result.sellers, readCookie(r, "SearchSellersPriority"))
			pageVars.PreferredOffers = storeOffers(result.vendors, readCookie(r, "SearchVendorsPriority"))
		}
		rebuildIndexRows(&pageVars.SearchVars, pageVars.Metadata, b, p, config, shown.keys, result)
	}
	fillGradedSwitch(&pageVars, r, ds, p, shown.keys, miscSearchOpts, sig)

	fillSearchResults(&pageVars.SearchVars, b, query, config, result, shown.keys)

	// CHART ALL THE THINGS
	if roster.id != "" {
		fillChartPage(&pageVars.SearchVars, pageVars.Metadata, r, ds, p, roster)
	}

	if counting {
		observeSearch(r, run, searchOutcome{Unique: len(result.keys), Total: result.total, DidYouMean: len(pageVars.DidYouMean) > 0, Took: time.Since(start)})
	}
	notifyFromSearch(r, query, roster, start)

	if DevMode {
		start = time.Now()
	}
	render(w, "search.html", pageVars)
	if DevMode {
		log.Println("render took", time.Since(start))
	}
}

// fillSearchQuery fills what a result page says about its search: the
// query, the urls an unfurler reads, the conditions and the upsell.
func fillSearchQuery(pageVars *PageVars, r *http.Request, query string, miscSearchOpts searchMiscOpts) {
	// Keep track of what was searched
	pageVars.SearchQuery = query
	pageVars.Embed.PageURL = absoluteURL(r, r.URL.String())
	// Point the consumer at the very page it is unfurling: a fixed /search?q=
	// names a different url than og:url on /sealed, or under any parameter
	// the reader arrived with.
	pageVars.Embed.OEmbedURL = absoluteURL(r, "/search/oembed?format=json&url="+url.QueryEscape(pageVars.Embed.PageURL))
	pageVars.CondKeys = AllConditions
	pageVars.ShowUpsell = !miscSearchOpts.has("noUpsell")
}

// fillSearchStoreLists fills the store lists of the mobile settings drawer.
func fillSearchStoreLists(pageVars *PageVars, p *prices) {
	// Only the mobile page lists the stores in its own settings drawer; the
	// desktop modal asks /api/settings/modal for them when it opens.
	if pageVars.IsMobile {
		pageVars.SellerKeys, pageVars.VendorKeys = searchSettingsKeys(p)
		pageVars.SealedStores = p.sealedStores()
		pageVars.GradedSellerKeys = onlyGraded(p, pageVars.SellerKeys, true)
		pageVars.StoreNames = p.storeNames()
		pageVars.StoreFactorOptions = storeFactorOptions(p, pageVars.SellerKeys, pageVars.VendorKeys)
	}
}

// fillSearchAccess sets what the page lets the reader use, by tier and
// page, and the preferences their cookies hold.
func fillSearchAccess(pageVars *PageVars, r *http.Request, sig string) {
	// For open mode (Any), disable history charts and keep each card's
	// stores in name order, whatever the listing priority cookie says
	pageVars.DisableChart = sig == "" && SigCheck
	pageVars.ListingLocked = pageVars.DisableChart
	// The charts, the alerts and the exports are all of raw copies
	if pageVars.IsGraded {
		pageVars.DisableChart = true
		pageVars.CanAlerts = false
	}
	pageVars.SealedContents = sealedContentsPref(readCookie(r, "SearchSealedContents"))
	fillSearchPrefs(&pageVars.SearchVars, r)
	pageVars.CanDownloadCSV = pageVars.CanDownloadCSV && !pageVars.IsGraded
}

// unsupportedFilters is the filters of a query the search passed over because
// their key does not take the operator, as typed. A scryfall query is
// Scryfall's syntax, and an in: term is parsed on its own.
func unsupportedFilters(config SearchConfig) []string {
	if config.SearchMode == "scryfall" {
		return nil
	}
	var out []string
	for _, token := range config.AppliedFilters {
		_, pool := poolKeyAt(token, 0)
		if pool {
			continue
		}
		_, _, _, _, ok := splitFilterToken(token)
		if !ok && !slices.Contains(out, token) {
			out = append(out, token)
		}
	}
	return out
}

// gateSearchConfig sets what the search reads by the reader's tier and the
// page: sales velocity, the sealed mode, the slabs' sales, and a notice for
// each filter left locked or unsupported. It returns the sales of the
// marketplace the reader puts second, which only the rows show.
func gateSearchConfig(pageVars *PageVars, config *SearchConfig, r *http.Request, sig string) *salesvelocity.Snapshot {
	sales, otherSales := velocityFor(r)
	config.Sales = sales
	pageVars.HasVelocity = config.Sales != nil
	if pageVars.CanVelocity {
		unlockVelocity(config.CardFilters, config.Sales)
		config.VelocitySort = true
	} else if lockedVelocity(config.CardFilters) {
		pageVars.FilterNotices = append(pageVars.FilterNotices, VelocityLockedMessage)
		pageVars.Notices = append(pageVars.Notices, VelocityLockedMessage)
	}
	unsupported := unsupportedFilters(*config)
	if len(unsupported) != 0 {
		notice := "Unsupported operator: " + strings.Join(unsupported, ", ")
		pageVars.FilterNotices = append(pageVars.FilterNotices, notice)
		pageVars.Notices = append(pageVars.Notices, notice)
	}
	if pageVars.IsSealed {
		config.SearchMode = "sealed"
	}
	if pageVars.IsGraded {
		gateGradedSearch(config, sig)
	}
	if lockedLastSoldFilter(config.CardFilters) {
		notice := LastSoldGradedMessage
		if pageVars.IsGraded {
			notice = LastSoldLockedMessage
		}
		pageVars.Notices = append(pageVars.Notices, notice)
	}
	return otherSales
}

// fillResultLinks fills what leads on from a result: the cards handed to
// Upload, the "search all" link and the mobile edition filter.
func fillResultLinks(pageVars *PageVars, ds *datastore, config SearchConfig, result searchResults) {
	pageVars.CardHashes = result.hashes[:min(len(result.hashes), MaxUploadTransfer)]
	if len(result.hashes) > MaxUploadTransfer {
		pageVars.Notices = append(pageVars.Notices, TransferCutMessage)
	}

	// Allow displaying the "search all" link only when something
	// was searched and no options were specified for it
	pageVars.CanShowAll = !pageVars.IsSealed && config.CleanQuery != "" && (len(config.CardFilters) != 0 || len(config.UUIDs) != 0)

	if pageVars.IsMobile && !pageVars.IsSealed {
		pageVars.EditionFilterList = editionsForSearch(ds, result.keys)
	}
}

// fillGradedResults fills the Graded page's results: its offers grouped by
// slab beside the auction houses' open lots, and their sales and velocity.
func fillGradedResults(pageVars *PageVars, p *prices, query string, config SearchConfig, result searchResults, shown searchPage, byPrice bool, sig string) {
	// The auction houses' open lots, in a column of their own beside the
	// stores' asks and never among them, for the readers the ACL shows them to
	drawn := time.Now()
	graded := gradedSalesStore.Snapshot()
	var lots map[string]map[mtgban.Condition][]SearchEntry
	if config.GradedLots {
		lots = liveLots(p, shown.keys, config, drawn)
	}
	// No index quotes a slab, so there are no index rows to rebuild
	if pageVars.ListingLocked {
		for _, cardID := range shown.keys {
			gateNonAffiliates(result.sellers[cardID], Affiliates().List, Config().SearchHideNonAffiliates)
		}
	}
	// The eBay listings, in a block of their own, for the readers the ACL
	// shows them to; a slab with listings has its group though no store or
	// house has it
	var ebayFound []mtgban.Slab
	if canSeeEbay(sig) {
		game, _ := auctionmatch.StoredName(datastoreGame())
		maxAge := ebaylistings.MaxAge(Infrastructure().EbayListingMaxAgeHours)
		pageVars.FoundEbay, ebayFound = ebayBlocks(ebayListingsStore, graded, game, maxAge, shown.keys, slabFilters(config), pageVars.Currency, drawn)
		pageVars.EbayAt = drawn.UTC().Format(time.RFC3339)
	}
	grades := gradedGroups(result.sellers, lots, byPrice, ebayFound...)
	search := newGradeSearch(pageVars, config, query)
	pageVars.CondKeys, pageVars.GradeLinks = grades.keys(), search.links(grades)
	pageVars.GraderPills = graderPills(search, slabFilters(config), result.graders)
	pageVars.FoundAuctions = lots
	pageVars.AuctionsAt = drawn.UTC().Format(time.RFC3339)
	pageVars.Embed.RetailLabel, pageVars.Embed.BuylistLabel = "", ""
	// Filled for every reader: the template shows a locked reader the
	// upsell only where there are sales to unlock.
	pageVars.CanSales = canSeeSales(sig)
	pageVars.GradedSales = gradedSales(graded, shown.keys, slabFilters(config), search, pageVars.Currency)
	pageVars.GradedPops = gradedPops(gradedPopStore, gameMap[Config().Game], shown.keys)
	popSales(pageVars.GradedSales, pageVars.GradedPops)
	gradedVelocity(pageVars.Metadata, graded, shown.keys, pageVars.Currency)
}

// searchTitle names the page for what it shows: a chart, the sealed products,
// the graded cards, the editions tree, or a search. A chart of sealed products is a chart.
func searchTitle(title string, charting, sealed, graded, editions bool) string {
	switch {
	case charting:
		return strings.Replace(title, "Search", "Chart", 1)
	case sealed:
		return strings.Replace(title, "Search", "Sealed Search", 1)
	case graded:
		return strings.Replace(title, "Search", "Graded Search", 1)
	case editions:
		return strings.Replace(title, "Search", "Editions", 1)
	}
	return title
}

// printingRows is the printings rows of the cards on a page, each distinct
// row once: every printing of a card shares one, so a search for a single
// card would otherwise send the same row with every result.
type printingRows struct {
	Of   map[string]int // a card id's index in Rows
	Rows []string
}

// searchMetadata reads what the page shows of each card on it: its details,
// its sales, and its printings row for the sidebar. It does not use
// cardMetadata.add, because ChartID is set before the card is stored.
func searchMetadata(ds *datastore, p *prices, sales, otherSales *salesvelocity.Snapshot, d currency.Display, keys []string, preferFlavor bool) (cardMetadata, printingRows) {
	b := ds.backend
	metadata := cardMetadata{}
	printings := printingRows{Of: map[string]int{}}
	rowIndex := map[string]int{}

	// Load up image links and other metadata
	for _, cardID := range keys {
		_, found := metadata[cardID]
		if found {
			continue
		}
		// Only the search page says how likely each product is to open the
		// card, so only it hands uuid2card the datastore's odds.
		card := uuid2card(b, p, cardID, preferFlavor, ds.odds)
		// Search results chart cards, so upgrade the chart handle to the cached
		// ban:<id> here rather than inside uuid2card, which also feeds pages
		// that never chart.
		card.ChartID = chartIDForCard(b, cardID)
		card.VelocityRow = velocityRow(sales, cardID, d)
		card.OtherVelocity = velocityRow(otherSales, cardID, d)
		metadata[cardID] = card
		row := cardPrintings(b, cardID, d)
		i, found := rowIndex[row]
		if !found {
			i = len(printings.Rows)
			rowIndex[row] = i
			printings.Rows = append(printings.Rows, row)
		}
		printings.Of[cardID] = i
	}

	return metadata, printings
}

// canRawRecord says the reader gets each result's link to its raw matcher
// record, which /search/raw/ opens to the same readers.
func canRawRecord(r *http.Request) bool {
	canAdmin, _ := strconv.ParseBool(GetParamFromSig(verifiedSignature(r), "Admin"))
	return canAdmin || (DevMode && !SigCheck)
}

// readerAlertChannels is the delivery channels the alert modal offers the
// reader, comma-joined, "" when the page may not offer them the alert link:
// the navbar leaves alerts out, or their tier has no allowance or no channel.
func readerAlertChannels(s *site, r *http.Request) string {
	sigParams := parseSig(verifiedSignature(r))
	if !navOffers(s, sigParams, "Alerts") || alertAllowance(sigParams) <= 0 {
		return ""
	}
	return alertChannelList(sigParams)
}

// CanGrid says whether the results can show as a grid of images: more than
// one card, and no chart above them, whose rows add and remove its cards.
func (v PageVars) CanGrid() bool {
	return len(v.AllKeys) > 1 && v.ChartID == "" && !v.ModalMode
}

// fillSearchPrefs puts the reader's search preferences on the page: from
// their cookies, and from their signature what their tier may see and
// download.
func fillSearchPrefs(pageVars *SearchVars, r *http.Request) {
	sig := verifiedSignature(r)

	// Not only for the chart page: every mobile results page carries the
	// chart drawer, whose range select locks what the tier does not reach.
	pageVars.MaxLookbackDays = chartLookback(sig).Days()

	pageVars.VelocityOpen = readCookie(r, "SearchVelocityOpen") == "open"
	pageVars.BuylistSecondary = readCookie(r, "SearchBuylistSecondary")
	pageVars.ResultsView = "rows"
	if readCookie(r, "SearchResultsView") == "grid" {
		pageVars.ResultsView = "grid"
	}

	// The Alphabetical button asks for the sort grouped by set where that is
	// the reader's saved default, and for plain alpha otherwise
	pageVars.AlphaSort = "alpha"
	if readCookie(r, "SearchDefaultSort") == "hybrid" {
		pageVars.AlphaSort = "hybrid"
	}

	// Load whether a user can download CSV and validate the query parameter
	canDownloadCSV, _ := strconv.ParseBool(GetParamFromSig(sig, "SearchDownloadCSV"))
	canDownloadCSV = canDownloadCSV || (DevMode && !SigCheck)
	pageVars.CanDownloadCSV = canDownloadCSV
}

// readSearchSort is the order a search asks for: the one its own syntax
// names, else the sort parameter, else the reader's saved default. Velocity
// counts only for a reader a handler has unlocked it for; otherwise it is as if
// not asked, so the next one still applies.
func readSearchSort(r *http.Request, config SearchConfig) string {
	sort, _ := searchSortFrom(r, config)
	return sort
}

// readSearchReverse says whether a search runs its order backwards: -sort:
// in its own syntax, where that is the order used, or the reverse parameter.
func readSearchReverse(r *http.Request, config SearchConfig) bool {
	_, from := searchSortFrom(r, config)
	if from == "operator" && config.SortReverse {
		return true
	}
	reversed, _ := strconv.ParseBool(r.FormValue("reverse"))
	return reversed
}

// searchSortFrom is readSearchSort's order and where it came from: operator,
// param, cookie, or default when none applies.
func searchSortFrom(r *http.Request, config SearchConfig) (sort, from string) {
	for _, asked := range [...]struct{ sort, from string }{
		{config.SortMode, "operator"},
		{r.FormValue("sort"), "param"},
		{readCookie(r, "SearchDefaultSort"), "cookie"},
	} {
		// The order alone would say which cards sell fastest.
		if asked.sort == "velocity" && !config.VelocitySort {
			continue
		}
		// These order by what raw copies go for.
		if config.GradedOnly && slices.Contains(rawSorts, asked.sort) {
			continue
		}
		if asked.sort != "" {
			return asked.sort, asked.from
		}
	}
	return "", "default"
}

// fillChartRoster reads the chart= roster: it puts the roster on the page for
// the add-to-chart affordance, and when chart= comes alone, it returns the
// roster to chart and turns the query into its cards' search ids. A reader
// the charts are locked to gets no roster.
func fillChartRoster(pageVars *SearchVars, r *http.Request, b *matcher.Backend, query string, locked bool) (chartRoster, string) {
	chartParam := r.FormValue("chart")

	// The front-end enforces the same cap when batching cards, so let the JS
	// disable the affordance at the boundary instead of dropping silently.
	pageVars.MaxChartCards = len(multiCardPalette)

	roster := chartRoster{
		modal: r.FormValue("modal") == "1",
		// Roster id -> resolved search id, computed once per request: a ban:<id>
		// resolution costs a DB round-trip and each id is consulted three times
		// (results query, display query, metadata aliasing).
		searchIDs: map[string]string{},
		targets:   chartTargetCache{},
	}
	var chartTruncated bool
	roster.ids, chartTruncated = parseChartIDs(b, chartParam)
	if len(roster.ids) > 0 && !locked {
		// A crafted or over-long chart= URL that names more cards than the chart
		// can render lands here; say so rather than silently dropping the tail.
		if chartTruncated {
			pageVars.Notices = append(pageVars.Notices, fmt.Sprintf("Charts show up to %d cards; the extras were left off.", len(multiCardPalette)))
		}

		// Always expose the chart roster so the "add to chart" affordance on
		// result rows can target it even when we're rendering a regular search
		// (e.g. the user typed a query while on a chart page).
		pageVars.ChartIDs = roster.ids

		// Only enter chart-render mode when chart= is alone (no q=). With both
		// present the user is searching for cards to add to the chart, so we
		// keep the chart roster as context but render the search results page.
		// In modal mode the iframe is the add-to-chart picker, so never render
		// a chart inside it even when no query is set yet.
		if query == "" && !roster.modal {
			roster.id = roster.ids[0]
			// Drive the results table off the same trimmed/validated IDs the
			// chart plots (not the raw chartParam), so a URL like
			// ?chart=uuidA,%20uuidB doesn't leave card B off the results/remove
			// controls just because fixupIDs won't trim the leading space.
			searchIDs := make([]string, len(roster.ids))
			var unresolved int
			for i, id := range roster.ids {
				searchID, ok := chartSearchID(b, id, roster.targets.target(r.Context(), b, id))
				if !ok {
					unresolved++
				}
				searchIDs[i] = searchID
				roster.searchIDs[id] = searchIDs[i]
			}
			// An id that resolved to nothing matches no row, so the card is
			// simply absent from the table below the chart. Say which way it
			// went: a roster the user built by hand, or a link they were sent,
			// otherwise comes back quietly short.
			if unresolved > 0 {
				pageVars.Notices = append(pageVars.Notices, chartIDsDroppedNotice(unresolved, len(roster.ids), "could not be matched to a printing"))
			}
			query = strings.Join(searchIDs, ",")
		}
	} else {
		// Stay on the same probable query page
		if query == "" {
			query = chartParam
		}
		roster.ids = nil
	}

	return roster, query
}

// fillSearchLanding fills the page for a request with nothing to search: the
// sealed list on /sealed, the editions tree on /sets in sortOpt's order, else
// the search landing. It returns the template to render it with.
func fillSearchLanding(pageVars *SearchVars, ds *datastore, isSetsPage bool, sortOpt string) string {
	editions := ds.editions
	// Hijack sealed list
	if pageVars.IsSealed {
		pageVars.EditionSort = editions.SealedEditionsSorted
		pageVars.EditionList = editions.SealedEditionsList
		return "search.html"
	} else if isSetsPage {
		pageVars.TotalSets = editions.TotalSets
		pageVars.TotalCards = editions.TotalCards
		pageVars.TotalUnique = editions.TotalUnique

		sortedKeys := sortedEditionKeys(editions, sortOpt)

		pageVars.FlatEditions = flattenEditions(sortedKeys, editions.TreeEditionsMap)

		return "sets.html"
	}

	pageVars.SetKeyrunes = getSetKeyrunes(ds.backend)
	return "search.html"
}

// sortedEditionKeys orders the editions tree for /sets: in the tree's own
// order, or by name or by size as sortOpt asks.
func sortedEditionKeys(editions *editionsSnapshot, sortOpt string) []string {
	sortedKeys := editions.TreeEditionsKeys

	if sortOpt == "name" {
		namedSort := make([]string, len(editions.TreeEditionsKeys))
		copy(namedSort, editions.TreeEditionsKeys)
		sort.SliceStable(namedSort, func(i, j int) bool {
			return strings.ToLower(editions.TreeEditionsMap[namedSort[i]][0].Name) < strings.ToLower(editions.TreeEditionsMap[namedSort[j]][0].Name)
		})
		sortedKeys = namedSort
	} else if sortOpt == "size" {
		sizeSort := make([]string, len(editions.TreeEditionsKeys))
		copy(sizeSort, editions.TreeEditionsKeys)
		sort.SliceStable(sizeSort, func(i, j int) bool {
			if editions.TreeEditionsMap[sizeSort[i]][0].Size == editions.TreeEditionsMap[sizeSort[j]][0].Size {
				return strings.ToLower(editions.TreeEditionsMap[sizeSort[i]][0].Name) < strings.ToLower(editions.TreeEditionsMap[sizeSort[j]][0].Name)
			}
			return editions.TreeEditionsMap[sizeSort[i]][0].Size > editions.TreeEditionsMap[sizeSort[j]][0].Size
		})
		sortedKeys = sizeSort
	}

	return sortedKeys
}

// searchResults are the cards a search found and, once collectOffers filled
// sellers and vendors, what the cards it was given are offered at.
// hashes lists every card found, a decklist's repeats included, and keys each
// card once; the two share an array unless a repeat was folded, so ordering
// keys in place orders hashes with it. total is how many cards matched when
// that is not len(keys), copies counts the repeats of a folded card, and
// message says why the search shows none of them, or not all.
type searchResults struct {
	keys    []string
	hashes  []string
	copies  map[string]int
	total   int
	sellers map[string]map[mtgban.Condition][]SearchEntry
	vendors map[string]map[mtgban.Condition][]SearchEntry
	odds    map[string]float64
	// graders is a Graded search's foundGraders
	graders []string
	message string
}

// runSearch finds the cards a search asks for, every one of them judged by
// the post filters; collectOffers then gathers the offers of the ones shown.
func runSearch(r *http.Request, ds *datastore, p *prices, config SearchConfig) searchResults {
	b := ds.backend

	var result searchResults

	// Perform search, resolving the pools once for it and the fallback both
	var allKeys []string
	filters, err := resolvePools(ds, p, config)
	if err == nil {
		config.CardFilters = filters
		allKeys, err = searchAndFilter(ds, p, config)
	}
	if err != nil {
		// No card carries the name, so read it another way before giving up.
		// Only here: further down the results are empty because the cards that
		// were found carry no listing, which is a fact about stock rather than
		// an invitation to answer a different question. An empty pool stays
		// empty however the name is read.
		if !errors.Is(err, errEmptyPool) {
			allKeys = searchFallback(ds, p, config)
		}
		if len(allKeys) == 0 {
			result.message = NoCardsMessage
			return result
		}
	}

	if config.SkipSealed {
		allKeys = withoutSealed(b, allKeys)
	}
	if config.GradedOnly {
		result.graders = foundGraders(b, p, r, allKeys, config)
		allKeys = withGraded(b, p, r, allKeys, config, MaxSearchTotalResults)
	}

	// A post filter reads what each card is offered at, so it judges every
	// card found; the offers themselves are built for the page shown
	// (collectOffers), so the filters ask the stores about each card here.
	if len(config.PostFilters) > 0 {
		allKeys = PostSearchFilter(config, allKeys, newPostStores(b, p, r, config))
	}

	// Limit results to avoid hogging the website with large queries, last so
	// that only cards every filter kept count towards the limit
	if len(allKeys) > MaxSearchTotalResults {
		result.total = len(allKeys)
		result.message = TooManyMessage
		allKeys = allKeys[:MaxSearchTotalResults]
	}

	// Early exit if there no matches are found
	if len(allKeys) == 0 {
		result.message = NoResultsMessage
		miscSearchOpts := readSearchMiscOpts(r)
		if miscSearchOpts.has("hidePromos") || miscSearchOpts.has("hidePrelPack") {
			result.message = NoPromosMessage
		}
		return result
	}

	// hashes carries the full result list (with the per-copy repeats that
	// decklist/hashing searches produce) so transferring to the Uploader keeps
	// the quantities. Rendering shows each unique card once, so dedupe the keys
	// used for display — otherwise a 4-of card is drawn (and linked) 4 times.
	// Only multi-result hashing searches can repeat a key (hashing also serves
	// single-uuid lookups), so skip the work for everything else.
	result.hashes = allKeys
	result.keys = allKeys
	if config.SearchMode == "hashing" && len(allKeys) > 1 {
		if uniqueKeys := dedupeKeys(allKeys); len(uniqueKeys) < len(allKeys) {
			if result.total == 0 {
				result.total = len(allKeys)
			}
			// Record how many copies each card had so the deduped block can show it.
			result.copies = make(map[string]int, len(uniqueKeys))
			for _, k := range allKeys {
				result.copies[k]++
			}
			result.keys = uniqueKeys
		}
	}

	result.odds = dropOdds(b, config)

	return result
}

// collectOffers gathers what keys are offered at, retail and buylist, the
// reader's custom buylist included. A page calls it for the cards it shows:
// the sort reads prices on its own, and runSearch has judged the post
// filters, so the rest of the result never needs its offers built.
func collectOffers(b *matcher.Backend, p *prices, r *http.Request, config SearchConfig, keys []string) (sellers, vendors map[string]map[mtgban.Condition][]SearchEntry) {
	sellers, vendors = searchParallel(p, keys, config)
	if config.CustomBuylist && !config.SkipBuylist {
		searchCustomBuylist(b, p, r, keys, vendors)
	}
	return sellers, vendors
}

// withoutSealed returns keys without the sealed products, in a new slice.
func withoutSealed(b *matcher.Backend, keys []string) []string {
	var out []string
	for _, key := range keys {
		co, err := b.GetUUID(key)
		if err == nil && co.Sealed {
			continue
		}
		out = append(out, key)
	}
	return out
}

// fillSearchResults puts the cards found on the page: the page of them with
// their offers, how many there are, and the contents switch for a sealed
// product that has one.
func fillSearchResults(pageVars *SearchVars, b *matcher.Backend, query string, config SearchConfig, result searchResults, keys []string) {
	// Offered once the search has found cards to switch between. A product
	// that holds nothing but other products answers with those products: rows
	// on the page, but not cards, and reading them another way finds nothing.
	if containsSingles(b, result.keys) {
		pageVars.Contents = contentsViews(b, query, config)
	}

	// Only used in hashing searches, fill in data with what is available
	if config.FullQuery != "" {
		pageVars.SearchQuery = config.FullQuery
	}

	pageVars.TotalUnique = len(result.keys)
	pageVars.TotalCards = result.total
	pageVars.CardQuantities = result.copies
	pageVars.AllKeys = keys
	pageVars.FoundSellers = result.sellers
	pageVars.FoundVendors = result.vendors
}

// searchPage is the page of results to show: its cards in the order asked
// for, whether that order is reversed, and where the page sits among the rest.
type searchPage struct {
	keys       []string
	reversed   bool
	pagination Pagination
}

// searchPageSize is how many results one page shows for this request: the
// size its link names, MaxSearchResults for a page index without one, as
// desktop links and every link before phones paged at 25 were written,
// else the layout's.
func searchPageSize(r *http.Request) int {
	size, _ := strconv.Atoi(r.FormValue("ps"))
	if size == MaxSearchResultsMobile || size == MaxSearchResults {
		return size
	}
	if r.FormValue("p") == "" && isMobileRequest(r) {
		return MaxSearchResultsMobile
	}
	return MaxSearchResults
}

// orderSearchKeys sorts the results as the reader asked and returns the page
// of them to show. The sort works in place: CardHashes is the same slice, and
// the Uploader transfer posts it in this order.
func orderSearchKeys(r *http.Request, ds *datastore, p *prices, result searchResults, sales *salesvelocity.Snapshot, sortMode string, reversed bool) searchPage {
	var shown searchPage
	shown.reversed = reversed
	sortSearchKeys(r, ds, p, result.keys, result.odds, sales, sortMode, reversed)

	// If results can't fit in one page, chunk response and enable pagination
	shown.keys = result.keys
	pageSize := searchPageSize(r)
	if len(shown.keys) > pageSize {
		pageIndex, _ := strconv.Atoi(r.FormValue("p"))
		shown.keys, shown.pagination = Paginate(result.keys, pageIndex, pageSize, MaxSearchTotalResults)
		if pageSize != MaxSearchResults {
			shown.pagination.PageSize = pageSize
		}
	}

	return shown
}

// sortSearchKeys orders keys in place by sortMode, backwards when reversed,
// odds being what a variable search's cards are expected at and sales what
// they sell at.
func sortSearchKeys(r *http.Request, ds *datastore, p *prices, allKeys []string, odds map[string]float64, sales *salesvelocity.Snapshot, sortMode string, reversed bool) {
	b := ds.backend
	sortData := resolveSortingData(b, allKeys)

	// A reversed sort swaps what it compares, and so turns every field
	// around but the finish, negated here so one card's finishes keep
	// their order
	if reversed {
		negateFinishes(sortData)
	}

	// A price API caller has no saved store: a key reads only its scope
	isAPI := strings.HasPrefix(r.URL.Path, "/api/")

	var less func(i, j int) bool
	switch sortMode {
	case "odds":
		// Ascending by default, unlike every other field here: what a
		// variable search is for is finding the card expected in the fewest
		// copies, and that card sorts to the top only this way round.
		//
		// A card never covered is not a card expected at zero - a missing
		// entry and a real zero read the same off the map, and an ascending
		// sort would otherwise put every uncovered card ahead of the ones
		// an expected count is actually known for. Missing sorts last
		// regardless of direction, ranked among itself by the fallback the
		// other fields use.
		less = func(i, j int) bool {
			oddsI, hasI := odds[allKeys[i]]
			oddsJ, hasJ := odds[allKeys[j]]
			// A reversed sort hands i and j over swapped
			if hasI != hasJ {
				return hasI != reversed
			}
			if !hasI || oddsI == oddsJ {
				return cmpSets(sortData[allKeys[i]], sortData[allKeys[j]])
			}
			return oddsI < oddsJ
		}
	case "velocity":
		// Fastest first. A card with no data is not one selling none, so as
		// with odds it sorts last in either direction.
		rates := sales.Rates(allKeys)
		less = func(i, j int) bool {
			rateI, hasI := rates[allKeys[i]]
			rateJ, hasJ := rates[allKeys[j]]
			// A reversed sort hands i and j over swapped
			if hasI != hasJ {
				return hasI != reversed
			}
			if rateI == rateJ {
				return cmpSets(sortData[allKeys[i]], sortData[allKeys[j]])
			}
			return rateI > rateJ
		}
	case "alpha":
		less = func(i, j int) bool {
			return cmpSetsAlphabetical(sortData[allKeys[i]], sortData[allKeys[j]])
		}
	case "hybrid":
		fileReprintsUnderParent(sortData, ds.editions.ReprintParents)
		less = func(i, j int) bool {
			return cmpSetsAlphabeticalSet(sortData[allKeys[i]], sortData[allKeys[j]])
		}
	case "number":
		less = func(i, j int) bool {
			return cmpNumberAndFinish(sortData[allKeys[i]], sortData[allKeys[j]], false)
		}
	case "retail":
		retSellers := defaultSellerPriorityOpt
		retSeller := readCookie(r, "SearchSellersPriority")
		refused, _ := getDefaultBlocklists(verifiedRequestSignature(r))
		if retSeller != "" && !isAPI && !listsStore(refused, retSeller) {
			retSellers = append([]string{retSeller}, defaultSellerPriorityOpt...)
		}

		prices := resolveBestPrices(p, allKeys, retSellers, price4seller)
		less = func(i, j int) bool {
			priceI, priceJ := prices[allKeys[i]], prices[allKeys[j]]
			if priceI == priceJ {
				return cmpSets(sortData[allKeys[i]], sortData[allKeys[j]])
			}
			return priceI > priceJ
		}
	case "buylist":
		blVendors := defaultVendorPriorityOpt
		blVendor := readCookie(r, "SearchVendorsPriority")
		_, refused := getDefaultBlocklists(verifiedRequestSignature(r))
		if blVendor != "" && !isAPI && !listsStore(refused, blVendor) {
			blVendors = append([]string{blVendor}, defaultVendorPriorityOpt...)
		}

		buyPrices := resolveBestPrices(p, allKeys, blVendors, price4vendor)
		retPrices := resolveBestPrices(p, allKeys, defaultSellerPriorityOpt, price4seller)
		less = func(i, j int) bool {
			priceI, priceJ := buyPrices[allKeys[i]], buyPrices[allKeys[j]]
			if priceI != priceJ {
				return priceI > priceJ
			}
			priceI, priceJ = retPrices[allKeys[i]], retPrices[allKeys[j]]
			if priceI != priceJ {
				return priceI > priceJ
			}
			return cmpSets(sortData[allKeys[i]], sortData[allKeys[j]])
		}
	default:
		less = func(i, j int) bool {
			return cmpSets(sortData[allKeys[i]], sortData[allKeys[j]])
		}
	}

	if reversed {
		sort.Slice(allKeys, func(i, j int) bool { return less(j, i) })
	} else {
		sort.Slice(allKeys, less)
	}
}

// negateFinishes negates every finish rank cmpNumberAndFinish reads: the
// nonfoil-foil-etched one, and the rank of the finish's name among the
// sort's, which stands in for the name it otherwise compares.
func negateFinishes(sortData map[string]*SortingData) {
	var names []string
	for _, sorting := range sortData {
		if sorting != nil && !slices.Contains(names, sorting.finishName) {
			names = append(names, sorting.finishName)
		}
	}
	slices.Sort(names)
	for _, sorting := range sortData {
		if sorting != nil {
			sorting.finish = -sorting.finish
			sorting.finishRank = -slices.Index(names, sorting.finishName)
		}
	}
}

// sortOfferRows orders each card's offers in place, condition by condition:
// retail cheapest first, buylists by the reader's listing priority.
func sortOfferRows(r *http.Request, allKeys []string, result searchResults) {
	blSortPref := readCookie(r, "SearchListingPriority")

	for _, cardID := range allKeys {
		// This skips INDEX and PO conditions
		for _, cond := range mtgban.DefaultGradeTags {
			_, found := result.sellers[cardID][cond]
			if found {
				sort.Slice(result.sellers[cardID][cond], func(i, j int) bool {
					return result.sellers[cardID][cond][i].Price < result.sellers[cardID][cond][j].Price
				})
			}
			_, found = result.vendors[cardID][cond]
			if found {
				switch blSortPref {
				default:
					sort.Slice(result.vendors[cardID][cond], func(i, j int) bool {
						if result.vendors[cardID][cond][i].Price == result.vendors[cardID][cond][j].Price {
							if result.vendors[cardID][cond][i].Credit == result.vendors[cardID][cond][j].Credit {
								return result.vendors[cardID][cond][i].MarketCredit > result.vendors[cardID][cond][j].MarketCredit
							}
							return result.vendors[cardID][cond][i].Credit > result.vendors[cardID][cond][j].Credit
						}
						return result.vendors[cardID][cond][i].Price > result.vendors[cardID][cond][j].Price
					})
				case "credit":
					sort.Slice(result.vendors[cardID][cond], func(i, j int) bool {
						if result.vendors[cardID][cond][i].Credit == result.vendors[cardID][cond][j].Credit {
							return result.vendors[cardID][cond][i].MarketCredit > result.vendors[cardID][cond][j].MarketCredit
						}
						return result.vendors[cardID][cond][i].Credit > result.vendors[cardID][cond][j].Credit
					})
				case "market":
					sort.Slice(result.vendors[cardID][cond], func(i, j int) bool {
						return result.vendors[cardID][cond][i].marketValue() > result.vendors[cardID][cond][j].marketValue()
					})
				}
			}
		}
		// Poor offers keep the stores' order, those the store filter names
		// first: the ones hidden behind NM and SP then trail the rows shown.
		slices.SortStableFunc(result.sellers[cardID][mtgban.PO], func(a, b SearchEntry) int {
			if a.Selected == b.Selected {
				return 0
			}
			if a.Selected {
				return -1
			}
			return 1
		})
	}
}

// rebuildIndexRows replaces each card's INDEX rows with its collapsed
// reference rows and the fallback marketplace links, adds the average-count
// row to its buylist, and where the listing is locked, locks the offers a
// logged-out reader may not see.
func rebuildIndexRows(pageVars *SearchVars, metadata cardMetadata, b *matcher.Backend, p *prices, config SearchConfig, allKeys []string, result searchResults) {
	cautioned := false

	// When the user asked to drop index data (skip:index), don't synthesize the
	// no-price TCGplayer/CardMarket fallback links below.
	skipIndex := false
	for _, f := range config.StoreFilters {
		if f.Name == "index" && !f.Negate {
			skipIndex = true
			break
		}
	}

	// The two fallback rows below stand in for a price this site does not
	// have, with a link to go and look it up - which is worth offering only
	// where the site carries that marketplace at all.
	hasTCGScraper := marketplaceLoaded(p, "TCG")
	hasMKMScraper := marketplaceLoaded(p, "MKM")

	// Rebuild each card's INDEX rows. collapseIndex/collapseSealedEV scan the
	// array themselves, so there's no per-entry dispatch here — just collapse
	// each known source directly and pass the rest through, then sort the
	// resulting reference rows alphabetically by store name.
	for _, cardID := range allKeys {
		indexArray := result.sellers[cardID]["INDEX"]
		evShorts := p.scrapers.byStore["sealed_ev"]["retail"]

		tcgRow, hasTCG := collapseIndex(indexArray, "TCGLow", "TCGMarket", "", "", "TCG (Low / Market)")
		mkmRow, hasMKM := collapseIndex(indexArray, "MKMLow", "MKMTrend", "Cardmarket Low", "Cardmarket Trend", "CM (Low / Trend)")
		evRows, hasEV := collapseSealedEV(indexArray, evShorts)

		var tmp []SearchEntry
		if hasTCG {
			tmp = append(tmp, tcgRow)
		}
		if hasMKM {
			tmp = append(tmp, mkmRow)
		}
		tmp = append(tmp, evRows...)

		// Pass through everything the collapsers didn't consume.
		consumed := append([]string{"TCGLow", "TCGMarket", "MKMLow", "MKMTrend"}, evShorts...)
		tmp = append(tmp, passthroughIndex(indexArray, consumed)...)

		// A card is bought back, never sold, at the count it might come out
		// of a pack at, so the row sits with what someone would buy it back
		// for rather than with the offers to sell it. It is a count, not a
		// chance: the same card drawn from more than one slot is added in,
		// same as an EV row sums every slot's contribution to a price, so a
		// common enough card averages more than one copy per product and
		// reads as such rather than as a percentage past what one can mean.
		// "(est.)" says the number is read off that count, not off a shelf,
		// the same qualifier an estimated buylist quote already wears.
		count, ok := result.odds[cardID]
		if ok {
			if result.vendors[cardID] == nil {
				result.vendors[cardID] = map[mtgban.Condition][]SearchEntry{}
			}
			result.vendors[cardID]["INDEX"] = append(result.vendors[cardID]["INDEX"], SearchEntry{
				ScraperName: "Avg Copies (est.)",
				// A real shorthand, so it reads as its own scraper rather
				// than an empty one: buylist_badge compares Shorthand
				// against a card's hotlist store, and both default to "",
				// which put Card Kingdom's 3-month star on every row for a
				// card that isn't hotlisted.
				Shorthand:  "AvgCopies",
				Price:      count,
				PriceUnit:  PriceUnitExpectedCount,
				NoQuantity: true,
			})
		}

		if hasEV && !cautioned && getTCGSimulationIQR(p, cardID) > IQRThreshold {
			pageVars.Notices = append(pageVars.Notices, "CAUTION - This search includes products with a high IQR, please check the FAQs to understand how it may impact the computed values")
			cautioned = true
		}

		// If no TCG reference was present, we manually add one to get the link
		if !hasTCG && hasTCGScraper && !metadata[cardID].Sealed && !skipIndex {
			var link string
			if metadata[cardID].TCGId == "" {
				link = "https://www.tcgplayer.com/search/all/product?q=" + url.QueryEscape(metadata[cardID].Name) + "&utm_medium=" + Affiliates().Codes["TCG"] + "&utm_source=" + Affiliates().Codes["TCG"]
			} else {
				tcgID, _ := strconv.Atoi(metadata[cardID].TCGId)

				link = tcgplayer.GenerateProductURL(tcgID, "", Affiliates().Codes["TCG"], "", "", false)
			}
			tmp = append(tmp, SearchEntry{
				ScraperName: "TCGplayer",
				URL:         link,
				NoQuantity:  true,
			})
		}

		// Same for CM
		if !hasMKM && hasMKMScraper && !metadata[cardID].Sealed && !skipIndex {
			co, err := b.GetUUID(cardID)
			if err == nil {
				var link string

				game := cm.GameFromName(string(b.Game))
				id, err := strconv.Atoi(co.Identifiers["mcmId"])
				if err != nil || id == 0 {
					// Cardmarket names the game in every product path, so the
					// name-only fallback has to carry it too.
					link = cm.SearchURL(game, metadata[cardID].Name, cm.URLOption{
						Signed:    cm.None,
						Altered:   cm.None,
						Affiliate: Affiliates().Codes["MKM"],
					})
				} else {
					foil := cm.Any
					if co.Foil || co.Etched {
						foil = cm.Only
					}
					link = cm.BuildURL(game, id, cm.URLOption{
						Foil:    foil,
						Signed:  cm.None,
						Altered: cm.None,
						// Note that Chinese languages are spelled
						// differently, they will be skipped
						Language:  cm.LanguageFromName(co.Language),
						Affiliate: Affiliates().Codes["MKM"],
					})
				}
				tmp = append(tmp, SearchEntry{
					ScraperName: "CardMarket",
					URL:         link,
					NoQuantity:  true,
				})
			}
		}

		// Show the index reference rows in alphabetical order by store name.
		sort.SliceStable(tmp, func(i, j int) bool {
			return strings.ToLower(tmp[i].ScraperName) < strings.ToLower(tmp[j].ScraperName)
		})

		// An empty INDEX key reads to the template as offers, hiding "No offers"
		if len(tmp) > 0 {
			if result.sellers[cardID] == nil {
				result.sellers[cardID] = map[mtgban.Condition][]SearchEntry{}
			}
			result.sellers[cardID]["INDEX"] = tmp
		}

		if pageVars.ListingLocked {
			hide := Config().SearchHideNonAffiliates
			gateNonAffiliates(result.sellers[cardID], Affiliates().List, hide)
			gateNonAffiliates(result.vendors[cardID], Affiliates().BuylistList, hide)
		}
	}
}

// gateNonAffiliates locks, in one card's offers for a logged-out reader,
// every entry whose store is not in affiliates; with hide, it removes them
// instead, and a condition left with none. Index/reference prices stay
// visible to everyone.
func gateNonAffiliates(conds map[mtgban.Condition][]SearchEntry, affiliates []string, hide bool) {
	for cond, entries := range conds {
		if cond == "INDEX" {
			continue
		}
		if !hide {
			for i := range entries {
				entries[i].Locked = !slices.Contains(affiliates, entries[i].Shorthand)
			}
			continue
		}
		entries = slices.DeleteFunc(entries, func(entry SearchEntry) bool {
			return !slices.Contains(affiliates, entry.Shorthand)
		})
		if len(entries) == 0 {
			delete(conds, cond)
			continue
		}
		conds[cond] = entries
	}
}

// notifyFromSearch posts the search to the user webhook and logs it: what was
// searched, where the request came from, who asked and how long it took.
func notifyFromSearch(r *http.Request, query string, roster chartRoster, start time.Time) {
	sig := verifiedSignature(r)

	var source string
	notifyTitle := "search"
	utm := r.FormValue("utm_source")
	if utm == "banbot" {
		id := r.FormValue("utm_affiliate")
		source = fmt.Sprintf("banbot (%s)", id)
	} else if utm == "autocard" {
		source = "autocard anywhere"
	} else if roster.id != "" {
		source = "chart page"
		notifyTitle = "chart"
	} else {
		source = refererSource(r.Referer())
	}
	user := GetParamFromSig(sig, "UserEmail")
	if user == "" {
		user = fmt.Sprintf("anonymous (%s / %s)", r.Header.Get("X-Forwarded-For"), r.RemoteAddr)
	}
	msg := fmt.Sprintf("[%s] from %s by %s (took %v)", query, source, user, time.Since(start))
	UserNotify(notifyTitle, msg)
	LogPages["Search"].Println(msg)
}

// refererSource names where a search came from for the search log: the path
// alone for one of the site's own pages, whose query may hold a share id, or
// the whole link of another site's.
func refererSource(referer string) string {
	u, err := url.Parse(referer)
	if err != nil {
		log.Println(err)
		return "n/a"
	}
	if ownSiteHost(u.Host) {
		return u.Path
	}
	// Avoid automatic URL expansion in Discord
	return fmt.Sprintf("<%s>", u.String())
}

// ownSiteHost reports whether a link's host is one of the site's own.
func ownSiteHost(host string) bool {
	// Trusted reads a forwarded header's first entry, so a comma is not ours.
	return !strings.Contains(host, ",") && siteorigin.Trusted(host)
}

// fillChartPage fills a chart page for the roster: the display query, the
// roster's card details, the chart from the long-form price tables, and the
// single card's sidebar. It adds the roster's ban ids to metadata, which
// holds the results by their matcher ids.
func fillChartPage(pageVars *SearchVars, metadata cardMetadata, r *http.Request, ds *datastore, p *prices, roster chartRoster) {
	b := ds.backend
	isMultiChart := len(roster.ids) > 1

	chartEditions := ds.editions
	pageVars.EditionSort = chartEditions.SealedEditionsSorted
	pageVars.EditionList = chartEditions.SealedEditionsList

	// Rebuild a display query from the (first) chart card. Use the resolved
	// matcher id (a ban:<id> doesn't parse as a query), so SearchQuery is
	// non-empty and the template renders the results+chart layout rather than
	// the empty-query editions browse.
	cfg := parseSearchOptionsNG(b, p, roster.searchIDs[roster.id], nil, nil, nil)
	pageVars.SearchQuery = cfg.FullQuery

	// Retrieve data
	pageVars.ChartID = roster.id
	pageVars.IsMultiChart = isMultiChart

	// The template keys card metadata off ChartID and the roster ids, but the
	// results Metadata map is keyed by the resolved matcher id. Alias each
	// ban:<id> roster entry to its resolved card so those lookups resolve.
	for _, id := range roster.ids {
		sid := roster.searchIDs[id]
		if sid == "" || sid == id {
			continue
		}
		card, found := metadata[sid]
		if found {
			metadata[id] = card
		}
	}

	if PricesArchiveDB == nil {
		pageVars.Notices = append(pageVars.Notices, "No chart data available")
	} else {
		fillLongFormChart(pageVars, r, ds, roster)
	}

	// Sidebar foil/etched switch and Stocks link are inherently per-card,
	// and sealed products have no foil/etched variants, so leave them empty
	// and let the sidebar's self-checks hide them. The switches key off the
	// resolved matcher id, since a ban:<id> roster entry means nothing to
	// the matcher.
	if !isMultiChart {
		fillChartSidebar(pageVars, metadata, b, roster)
	}
}

// fillLongFormChart charts the roster from the long-form price tables, over
// the window the viewer last chose, widened to the whole history when the
// cards have no prices inside it.
func fillLongFormChart(pageVars *SearchVars, r *http.Request, ds *datastore, roster chartRoster) {
	b := ds.backend
	sig := verifiedSignature(r)
	isMultiChart := len(roster.ids) > 1

	// Render the window the chart draws, taken from the viewer's own
	// last choice so it is not drawn once and redrawn at theirs. A
	// roster's select starts on "All", so absent a choice it renders
	// the lot. See docs/chart-page-loading.md.
	lb, maxDays := chartWindow(sig, chartInitialRange(r, isMultiChart))
	pageVars.ChartLoadedDays = lb.Days()

	// Generic path: resolve every roster id to a target and chart it by
	// whatever providers have data — one path for every game, keyed on the
	// cached ban_id. The ?chart= url keeps the matcher id (the search
	// UI's identity for favorites/roster/legend); the ban_id is internal.
	//
	// Resolution stays here, on the request's own goroutine, because
	// roster.targets is an unlocked per-request map; only the archive
	// reads that follow are issued together.
	resolved := roster.targets.series(r.Context(), b, roster.ids)
	series := fetchRosterPrices(r.Context(), resolved, lb)
	// An empty window hides the chart and the select that could widen it,
	// so a card whose prices all predate the window reads the ceiling. A
	// read that failed is not an empty window, so it is not retried wider.
	priced := slices.ContainsFunc(series, func(cs chartSeries) bool { return len(cs.Prices) > 0 })
	if lb.Days() < maxDays && archiveAnswered(series) && !priced {
		lb, _ = chartWindow(sig, 0)
		pageVars.ChartLoadedDays = lb.Days()
		series = fetchRosterPrices(r.Context(), resolved, lb)
	}

	plot := plotSeries(ds, series, lb, isMultiChart)
	if plot.axis == nil {
		pageVars.Notices = append(pageVars.Notices, "No chart data available")
	} else {
		pageVars.AxisLabels = plot.axis
		pageVars.Datasets = plot.datasets
		pageVars.ChartReferences = plot.references
		pageVars.Checkpoints = plot.checkpoints
		// A card the archive did not answer for is missing from the chart,
		// which says nothing about its prices: never call such a chart
		// empty, and when the rest drew, say what was left out.
		failed := readFailures(series)
		switch {
		case len(pageVars.Datasets) == 0 && failed > 0:
			pageVars.Notices = append(pageVars.Notices, "Failed to load chart")
		case len(pageVars.Datasets) == 0:
			pageVars.Notices = append(pageVars.Notices, "No chart data available")
		case failed > 0:
			pageVars.Notices = append(pageVars.Notices, chartIDsDroppedNotice(failed, len(roster.ids), "failed to load"))
		}
	}
}

// fillChartSidebar sets the single card's foil and etched switches and its
// Stocks link, all of which a sealed product goes without.
func fillChartSidebar(pageVars *SearchVars, metadata cardMetadata, b *matcher.Backend, roster chartRoster) {
	searchID := roster.searchIDs[roster.id]
	co, gerr := b.GetUUID(searchID)
	if gerr == nil && !co.Sealed {
		altID, err := b.Match(&matcher.InputCard{
			ID:   searchID,
			Foil: !co.Foil,
		})
		if err == nil && altID != searchID {
			pageVars.Alternative = altID
		}

		altID, err = b.Match(&matcher.InputCard{
			ID:        searchID,
			Variation: "Etched",
		})
		if err == nil && altID != searchID {
			pageVars.AltEtchedID = altID
		}

		pageVars.StocksURL = metadata[roster.id].StocksURL
	}
}

// chartRoster is the cards a chart page names: the ids in its chart=
// parameter, the one the page charts first (none when it draws no chart),
// the search id each resolved to, and their chart targets. modal says the
// page is the add-to-chart picker, which never draws a chart.
type chartRoster struct {
	modal     bool
	id        string
	ids       []string
	searchIDs map[string]string
	targets   chartTargetCache
}

// chartTargetCache resolves roster ids to chart targets once per request. The
// results table and the chart both need this, and it is the archive
// round-trip that makes it worth doing once: the page used to ask for the
// same card twice, and a roster did so per card. Owned by one request alone,
// so a plain map with no locking - a nil entry is a resolution that already
// failed and is not retried.
type chartTargetCache map[string]*chartTarget

// target returns the chart target of a roster id, resolving it on first ask.
func (cache chartTargetCache) target(ctx context.Context, b *matcher.Backend, id string) *chartTarget {
	if target, asked := cache[id]; asked {
		return target
	}
	target, err := resolveChartTarget(ctx, b, id)
	if err != nil {
		target = nil
	}
	cache[id] = target
	return target
}

// series is the roster ids that resolve, in order, each as the series the
// chart reads it into, named and labelled by its target.
func (cache chartTargetCache) series(ctx context.Context, b *matcher.Backend, ids []string) []chartSeries {
	resolved := make([]chartSeries, 0, len(ids))
	for _, id := range ids {
		target := cache.target(ctx, b, id)
		if target == nil {
			continue
		}
		resolved = append(resolved, chartSeries{CardID: id, Name: target.Name, Label: target.Label, target: target})
	}
	return resolved
}

// marketplaceLoaded reports whether this site serves a seller from the named
// scraper family. Sellers only: the rows it gates stand in for a reference
// price, which is a seller's to give.
func marketplaceLoaded(p *prices, family string) bool {
	for _, seller := range p.storeSellers() {
		if p.familyKey(seller.Info()) == strings.ToLower(family) {
			return true
		}
	}

	return false
}

// collapseIndex folds a paired low/market reference (e.g. TCGLow + TCGMarket)
// from a card's INDEX entries into a single row: the low price as the primary
// and the market price as the secondary, under the merged label. The first of
// each shorthand is used (so repeats are deduped), and the pair merges
// regardless of the order the two entries appear in. When only one side is
// present it's returned on its own, renamed to its solo label (an empty solo
// label keeps the scraper's own name). Returns false when neither is found.
func collapseIndex(entries []SearchEntry, lowShort, marketShort, lowSolo, marketSolo, merged string) (SearchEntry, bool) {
	var low, market *SearchEntry
	for i := range entries {
		switch entries[i].Shorthand {
		case lowShort:
			if low == nil {
				low = &entries[i]
			}
		case marketShort:
			if market == nil {
				market = &entries[i]
			}
		}
	}

	switch {
	case low != nil && market != nil:
		row := *low
		row.Secondary = market.Price
		row.ScraperName = merged
		if low.Quoted != market.Quoted {
			row.Quoted = storeCurrency{}
		}
		return row, true
	case low != nil:
		row := *low
		if lowSolo != "" {
			row.ScraperName = lowSolo
		}
		return row, true
	case market != nil:
		row := *market
		if marketSolo != "" {
			row.ScraperName = marketSolo
		}
		return row, true
	default:
		return SearchEntry{}, false
	}
}

// collapseSealedEV folds the sealed expected-value rows from a card's INDEX
// entries into one row per price source: an EV entry and its Sim sibling,
// paired by the shorthand they share but for that suffix (MKMEV and MKMSim),
// become EV price primary and simulated price secondary. evShorts is the set
// of sealed-EV scraper shorthands. Returns the collapsed rows and whether any
// EV entry was present (so the caller can flag a high-IQR caution).
func collapseSealedEV(entries []SearchEntry, evShorts []string) (rows []SearchEntry, seen bool) {
	pos := map[string]int{}
	for i := range entries {
		if !slices.Contains(evShorts, entries[i].Shorthand) {
			continue
		}
		seen = true

		source, isSim := strings.CutSuffix(entries[i].Shorthand, "Sim")
		source = strings.TrimSuffix(source, "EV")

		idx, found := pos[source]
		if !found {
			rows = append(rows, entries[i])
			idx = len(rows) - 1
			pos[source] = idx
			rows[idx].IsEV = true
		}

		if isSim {
			rows[idx].Secondary = entries[i].Price
			rows[idx].ExtraValues = entries[i].ExtraValues
		} else {
			rows[idx].Price = entries[i].Price
		}
	}
	return rows, seen
}

// passthroughIndex returns the INDEX entries whose shorthand isn't in consumed
// — i.e. everything not already folded into a collapsed row — preserving their
// original order.
func passthroughIndex(entries []SearchEntry, consumed []string) []SearchEntry {
	var out []SearchEntry
	for i := range entries {
		if slices.Contains(consumed, entries[i].Shorthand) {
			continue
		}
		out = append(out, entries[i])
	}
	return out
}

// sellerEntryFound reports whether a seller's entry for a card passes a
// search's condition and price filters. An index's entries carry no
// condition, so only its price is filtered, unless the API files it by
// condition.
func sellerEntryFound(p *prices, info mtgban.ScraperInfo, cardID string, entry mtgban.InventoryEntry, config *SearchConfig) bool {
	if pricesByCondition(info) && shouldSkipEntryNG(entry, config.EntryFilters) {
		return false
	}
	return !shouldSkipPrice(p, cardID, entry, config.PriceFilters, info.Shorthand)
}

// vendorEntryFound reports whether a vendor's entry for a card passes a
// search's condition and price filters.
func vendorEntryFound(p *prices, info mtgban.ScraperInfo, cardID string, entry mtgban.BuylistEntry, config *SearchConfig) bool {
	if shouldSkipEntryNG(entry, config.EntryFilters) {
		return false
	}
	return !shouldSkipPrice(p, cardID, entry, config.PriceFilters, info.Shorthand)
}

// sellerOfferCondition is the condition a seller's entry is listed under: an
// index source quotes one price, so its entries sit under INDEX, at the top
// of the results.
func sellerOfferCondition(info mtgban.ScraperInfo, entry mtgban.InventoryEntry) mtgban.Condition {
	if info.MetadataOnly {
		return "INDEX"
	}
	return entry.Conditions
}

// vendorOfferCondition is the same for a vendor's entry; a sealed index
// keeps the conditions it lists.
func vendorOfferCondition(info mtgban.ScraperInfo, entry mtgban.BuylistEntry) mtgban.Condition {
	if info.MetadataOnly && !info.SealedMode {
		return "INDEX"
	}
	return entry.Conditions
}

func searchSellers(p *prices, cardIDs []string, config SearchConfig) (foundSellers map[string]map[mtgban.Condition][]SearchEntry) {
	// Allocate memory
	foundSellers = map[string]map[mtgban.Condition][]SearchEntry{}

	// Decklist/hashing searches repeat a key once per copy; the output is
	// keyed by the unique card, so walking a repeated key could only append
	// the same rows once more
	cardIDs = dedupeKeys(cardIDs)

	// The TCGplayer rows carry their item price beside the delivered one;
	// the store it comes from has no rows of its own (api_only_stores)
	itemLow, _ := p.sellerInventory(tcgItemLowStore)

	// Search sellers; an auction house's bids are not offers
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

		// Get inventory
		inventory := seller.Inventory()

		// Fetch the seller info (a struct copy) and its display name once
		// per store instead of once per entry
		info := seller.Info()
		name := p.scraperName(info.Shorthand)
		restricted := slices.Contains(Config().Stores.SearchRetailBlockList, info.Shorthand)
		selected := storeSelected(config.PostFilters, info.Shorthand, true)

		for _, cardID := range cardIDs {
			entries, found := inventory[cardID]
			if !found {
				continue
			}

			// Loop thorugh available conditions
			for _, entry := range entries {
				if !sellerEntryFound(p, info, cardID, entry, &config) {
					continue
				}

				// Check if card already has any entry
				_, found := foundSellers[cardID]
				if !found {
					foundSellers[cardID] = map[mtgban.Condition][]SearchEntry{}
				}

				conditions := sellerOfferCondition(info, entry)

				// Prepare all the deets
				res := sellerSearchEntry(info, name, restricted, entry)
				res.Selected = selected
				if info.Shorthand == tcgListingsStore {
					res.Listings, res.ListingsTitle = tcgListingsFor(cardID, conditions)
					res.Secondary = tcgItemLowFor(itemLow[cardID], entry.InstanceID)
					if res.Secondary > 0 {
						res.PriceTip = "Price with Shipping"
						res.SecondaryTip = "Price without Shipping"
					}
				}

				// Touchdown
				foundSellers[cardID][conditions] = append(foundSellers[cardID][conditions], res)
			}
		}
	}

	return
}

// sellerSearchEntry is the one place a seller's inventory entry becomes a
// search entry, name the store's display name. An auction seller's also gets
// its bids, end and buyer's premium from ExtraValues (internal/auctionlots).
func sellerSearchEntry(info mtgban.ScraperInfo, name string, restricted bool, entry mtgban.InventoryEntry) SearchEntry {
	res := SearchEntry{
		ScraperName: name,
		Shorthand:   info.Shorthand,
		Price:       entry.Price,
		Quantity:    entry.Quantity,
		URL:         entry.URL,
		NoQuantity:  info.NoQuantityInventory || info.MetadataOnly,
		BundleIcon:  Config().ScraperConfig.Icons[info.Shorthand],
		PriceUnit:   quantityUnit(info.QuantityPriority),
		Quoted:      quotedIn(info),
		Country:     Country2flag[info.CountryFlag],
		ExtraValues: entry.ExtraValues,
		Restricted:  restricted,
		Grade:       entry.Conditions,
		Slab:        entry.Slab,

		DomesticOnly: info.DomesticOnly,
	}
	if info.CreditMultiplier > 0 {
		res.Credit = entry.Price / info.CreditMultiplier
	}
	if auctionSeller(info) {
		res.Bids = int(entry.ExtraValues[auctionlots.ExtraBids])
		res.EndsAt = time.Unix(int64(entry.ExtraValues[auctionlots.ExtraEndsAt]), 0).UTC()
		res.PremiumPct = entry.ExtraValues[auctionlots.ExtraPremiumPct]
	}
	return res
}

// auctionLive reports whether an auction entry is still open for bids at now,
// so a lot that ended since the crawl read it is never shown.
func auctionLive(e SearchEntry, now time.Time) bool {
	return e.EndsAt.After(now)
}

// tcgItemLowStore is TCGplayer's lowest listing per sku without its
// shipping, which go-mtgban's tcg_market publishes beside TCGPlayer.
const tcgItemLowStore = "TCGItemLow"

// tcgItemLowFor is the item price of a TCGplayer sku's lowest listing, or 0:
// the entry of the same sku, which both stores name in InstanceID.
func tcgItemLowFor(entries []mtgban.InventoryEntry, sku string) float64 {
	if sku == "" {
		return 0
	}
	for _, entry := range entries {
		if entry.InstanceID == sku {
			return entry.Price
		}
	}
	return 0
}

func searchVendors(p *prices, cardIDs []string, config SearchConfig) (foundVendors map[string]map[mtgban.Condition][]SearchEntry) {
	foundVendors = map[string]map[mtgban.Condition][]SearchEntry{}

	cardIDs = dedupeKeys(cardIDs)

	for _, vendor := range p.vendors {
		if shouldSkipStoreNG(vendor, config.StoreFilters) {
			continue
		}

		buylist := vendor.Buylist()

		// Fetch the vendor info and its display name once per store, like
		// in searchSellers
		info := vendor.Info()
		name := p.scraperName(info.Shorthand)
		restricted := slices.Contains(Config().Stores.SearchBuylistBlockList, info.Shorthand)
		selected := storeSelected(config.PostFilters, info.Shorthand, false)

		for _, cardID := range cardIDs {
			entries, found := buylist[cardID]
			if !found {
				continue
			}

			for _, entry := range entries {
				if !vendorEntryFound(p, info, cardID, entry, &config) {
					continue
				}

				_, found = foundVendors[cardID]
				if !found {
					foundVendors[cardID] = map[mtgban.Condition][]SearchEntry{}
				}

				conditions := vendorOfferCondition(info, entry)

				icon := Config().ScraperConfig.Icons[info.Shorthand]

				res := SearchEntry{
					ScraperName:  name,
					Shorthand:    info.Shorthand,
					Price:        entry.BuyPrice,
					Credit:       entry.BuyPrice * info.CreditMultiplier,
					MarketCredit: entry.BuyPrice * info.CreditMultiplier * Config().BuylistMarketCredit[info.Shorthand],
					Ratio:        entry.PriceRatio,
					Quantity:     entry.Quantity,
					URL:          entry.URL,
					BundleIcon:   icon,
					PriceUnit:    quantityUnit(info.QuantityPriority),
					Quoted:       quotedIn(info),
					Country:      Country2flag[info.CountryFlag],
					Restricted:   restricted,
					Selected:     selected,
					Grade:        entry.Conditions,
				}

				foundVendors[cardID][conditions] = append(foundVendors[cardID][conditions], res)
			}
		}
	}

	return
}

// customBuylistSkipSets holds the editions whose cards the custom buylist
// never prices: the Collectors' Editions, 30th Anniversary Edition and the
// World Championship Decks, PTC included. Their sealed products are priced.
var customBuylistSkipSets = append([]string{"CED", "CEI", "30A"}, wcSets...)

// customBuylistMinAge is how long a card or sealed product has to have been
// out before the custom buylist prices it.
const customBuylistMinAge = 14 * 24 * time.Hour

// customBuylistSkips reports whether the custom buylist leaves co unpriced:
// a card of customBuylistSkipSets, an oversized card, or anything not known
// to be out by releasedBy.
func customBuylistSkips(b *matcher.Backend, co *matcher.CardObject, releasedBy time.Time) bool {
	return EntryRule{SkipSets: customBuylistSkipSets, SkipOversized: true, ReleasedBy: releasedBy}.skips(b, co)
}

// customBuylistRule is one rule of the reader's custom buylist, for singles
// or for sealed, as the upload settings save it: the reference seller's
// prices at a rate, from a minimum price.
// With a fallback set, a price index fills in the grades a singles
// reference does not price, and another sealed seller the products a
// sealed reference does not. A sealed rule may cover one category of
// product, one kind, or one kind of one category, as the datastore labels
// them. The editions the reader gave a rate of their own are the same for
// every rule, nil for none.
type customBuylistRule struct {
	rate, minPrice   float64
	seller, fallback string
	product, kind    string
	sealed           bool
	editions         *customEditionRates
}

// covers reports whether the rule is one for co: of its kind, and for a
// sealed product of the category and kind the rule names, if any. No rule
// covers an edition whose rate is 0.
func (rule customBuylistRule) covers(co *matcher.CardObject) bool {
	return rule.sealed == co.Sealed &&
		(rule.product == "" || rule.product == co.Layout) &&
		(rule.kind == "" || rule.kind == co.Side) &&
		rule.at(co).rate > 0
}

// at is the rule as it prices co: at the rate of its edition, if it has one.
func (rule customBuylistRule) at(co *matcher.CardObject) customBuylistRule {
	if rule.editions == nil {
		return rule
	}
	rate, found := rule.editions.rates[co.SetCode]
	if found {
		rule.rate = rate
	}
	return rule
}

// customEditionRates is the rate that replaces the singles rules' own, or
// the sealed ones', for some editions, by set code, 0 leaving them unpriced,
// and the lines that spell it in a tooltip.
type customEditionRates struct {
	rates map[string]float64
	tip   string
}

// parseCustomEditionRates reads the UploadCustomEditions preference, or
// UploadCustomSealedEditions, items of "rate:SET|SET" joined by commas, or
// nil when it names no edition. An item at no valid rate is dropped, and an
// edition named twice keeps its first rate.
func parseCustomEditionRates(raw string) *customEditionRates {
	rates := map[string]float64{}
	var lines []string
	for _, item := range strings.Split(raw, ",") {
		field, codes, _ := strings.Cut(item, ":")
		rate, err := strconv.ParseFloat(field, 64)
		if err != nil || !(rate >= 0) || math.IsInf(rate, 1) {
			continue
		}
		before := len(rates)
		for _, code := range strings.Split(codes, "|") {
			_, found := rates[code]
			if code != "" && !found {
				rates[code] = rate
			}
		}
		named := len(rates) - before
		if named == 0 {
			continue
		}
		editions := fmt.Sprintf("%d editions", named)
		if named == 1 {
			editions = "1 edition"
		}
		if rate == 0 {
			lines = append(lines, "Skips "+editions)
		} else {
			lines = append(lines, fmt.Sprintf("%.4g%% instead on %s", rate*100, editions))
		}
	}
	if len(rates) == 0 {
		return nil
	}
	return &customEditionRates{rates: rates, tip: strings.Join(lines, "\n")}
}

// withCustomEditions gives rules the edition rates the reader has synced,
// the singles rules theirs and the sealed ones theirs, and drops from them
// the stores Settings would not offer the reader. It reads the database, so
// only what prices cards calls it.
func withCustomEditions(r *http.Request, rules []customBuylistRule) []customBuylistRule {
	if len(rules) == 0 {
		return rules
	}
	sig := verifiedSignature(r)
	singles := parseCustomEditionRates(syncedPreference(r.Context(), sig, "UploadCustomEditions"))
	sealed := parseCustomEditionRates(syncedPreference(r.Context(), sig, "UploadCustomSealedEditions"))
	hidden, _ := getDefaultBlocklists(sig)
	// The index prices are offered to everyone, and sealed has its own list
	hidden = slices.DeleteFunc(slices.Clone(hidden), func(store string) bool {
		return listsStore(UploadIndexComparePriceList, store)
	})
	hiddenSealed := slices.Concat(Config().Stores.UploadSealedBlockList, Config().Stores.APIOnlyStores)
	for i := range rules {
		rules[i].editions = singles
		refused := hidden
		if rules[i].sealed {
			rules[i].editions = sealed
			refused = hiddenSealed
		}
		// A rule with no reference prices nothing, its fallback included
		if listsStore(refused, rules[i].seller) {
			rules[i].seller, rules[i].fallback = "", ""
		}
		if listsStore(refused, rules[i].fallback) {
			rules[i].fallback = ""
		}
	}
	return rules
}

// newSealedKinds is the kinds of sealed product each category holds, as the
// datastore labels them, which only Magic's does.
func newSealedKinds(b *matcher.Backend) map[string][]string {
	kinds := map[string][]string{}
	for _, uuid := range b.GetSealedUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil || co.Layout == "" || co.Side == "" || slices.Contains(kinds[co.Layout], co.Side) {
			continue
		}
		kinds[co.Layout] = append(kinds[co.Layout], co.Side)
	}
	for _, names := range kinds {
		slices.Sort(names)
	}
	return kinds
}

// maxCustomBuylistRules caps the singles chain and the sealed one each,
// whatever a tier's UploadCustomMax says.
const maxCustomBuylistRules = 10

// customBuylistRulesMax is how many custom buylist rules a verified sig
// allows for singles, and as many again for sealed: its UploadCustomMax,
// one where it sets none, and every rule in dev without signing.
func customBuylistRulesMax(sig string) int {
	if DevMode && !SigCheck {
		return maxCustomBuylistRules
	}
	n, err := strconv.Atoi(GetParamFromSig(sig, "UploadCustomMax"))
	if err != nil || n < 1 {
		return 1
	}
	return min(n, maxCustomBuylistRules)
}

// readCustomBuylistRules reads the reader's custom buylist rules in the
// order they apply, the singles ones and then the sealed ones, as many of
// each as their tier allows, none when the custom buylist is off.
func readCustomBuylistRules(r *http.Request) []customBuylistRule {
	customOpts := strings.Split(readCookie(r, "UploadCustomOpts"), ",")
	if !slices.Contains(customOpts, "enabled") {
		return nil
	}

	singles := [6]string{
		readCookie(r, "UploadCustomRate"),
		readCookie(r, "UploadCustomMinPrice"),
		readCookie(r, "UploadCustomBuyer"),
		readCookie(r, "UploadCustomSinglesFallback"),
	}
	sealed := [6]string{
		readCookie(r, "UploadCustomSealedRate"),
		readCookie(r, "UploadCustomSealedMinPrice"),
		readCookie(r, "UploadCustomSealedBuyer"),
		readCookie(r, "UploadCustomSealedFallback"),
		readCookie(r, "UploadCustomSealedProduct"),
		readCookie(r, "UploadCustomSealedKind"),
	}
	limit := customBuylistRulesMax(verifiedSignature(r))
	return slices.Concat(
		parseCustomBuylistRules(singles, readCookie(r, "UploadCustomRules"), limit, false),
		parseCustomBuylistRules(sealedFirstRule(singles, sealed), readCookie(r, "UploadCustomSealedRules"), limit, true),
	)
}

// sealedFirstRule is the first sealed rule's settings, at the first singles
// rule's rate and minimum price where it has no rate of its own.
func sealedFirstRule(singles, sealed [6]string) [6]string {
	if sealed[0] == "" {
		sealed[0], sealed[1] = singles[0], singles[1]
	}
	return sealed
}

// parseCustomBuylistRules is the singles chain, or the sealed one, up to
// limit rules: the first rule, then those extra holds, each
// "rate:min:seller:fallback", with ":product:kind" after it for sealed,
// joined by commas. A rule at no valid rate is dropped, and so is an item
// short of four fields; any past those of its chain are ignored.
func parseCustomBuylistRules(first [6]string, extra string, limit int, sealed bool) []customBuylistRule {
	var rules []customBuylistRule
	rule, ok := newCustomBuylistRule(first, sealed)
	if ok {
		rules = append(rules, rule)
	}
	if extra == "" || len(rules) >= limit {
		return rules
	}
	for _, item := range strings.SplitN(extra, ",", maxCustomBuylistRules) {
		if len(rules) == limit {
			break
		}
		var fields [6]string
		parts := strings.Split(item, ":")
		if len(parts) < 4 {
			continue
		}
		copy(fields[:], parts)
		rule, ok := newCustomBuylistRule(fields, sealed)
		if ok {
			rules = append(rules, rule)
		}
	}
	return rules
}

// newCustomBuylistRule is the singles or sealed rule its rate, minimum
// price, reference and fallback spell, with a sealed one's product and kind,
// false at no valid rate.
func newCustomBuylistRule(fields [6]string, sealed bool) (customBuylistRule, bool) {
	rate := customBuylistSetting(fields[0])
	if rate == 0 {
		return customBuylistRule{}, false
	}
	rule := customBuylistRule{
		rate:     rate,
		minPrice: customBuylistSetting(fields[1]),
		seller:   fields[2],
		fallback: fields[3],
		sealed:   sealed,
	}
	if sealed {
		rule.product, rule.kind = fields[4], fields[5]
	}
	return rule, true
}

// customBuylistRef is one rule with the inventories it prices off, looked
// up once a request.
type customBuylistRef struct {
	rule                customBuylistRule
	inventory, fallback mtgban.InventoryRecord
	isIndex             bool
}

// customBuylistRefs looks up what each rule prices off.
func customBuylistRefs(p *prices, rules []customBuylistRule) []customBuylistRef {
	refs := make([]customBuylistRef, 0, len(rules))
	for _, rule := range rules {
		inventory, _ := p.sellerInventory(rule.seller)
		refs = append(refs, customBuylistRef{
			rule:      rule,
			inventory: inventory,
			fallback:  customBuylistFallback(p, rule),
			isIndex:   slices.Contains(UploadIndexComparePriceList, rule.seller),
		})
	}
	return refs
}

// reference is what the rule prices one card or sealed product off.
func (ref customBuylistRef) reference(cardID string) []mtgban.InventoryEntry {
	return customBuylistReference(ref.inventory[cardID], ref.fallback[cardID], ref.isIndex || ref.rule.sealed)
}

// customBuylistTips spells each singles or sealed rule naming a reference,
// one line each, for a column or section that any of them may have priced,
// then the editions at rates of their own.
func customBuylistTips(p *prices, rules []customBuylistRule, sealed bool) string {
	var lines []string
	var editions *customEditionRates
	for _, rule := range rules {
		if rule.sealed == sealed && rule.seller != "" {
			lines = append(lines, rule.tip(p))
			editions = rule.editions
		}
	}
	if editions != nil {
		lines = append(lines, editions.tip)
	}
	return strings.Join(lines, "\n")
}

// customBuylistFallback is the inventory of the fallback a rule names, nil
// when it names no price index, or for a sealed rule no sealed seller.
func customBuylistFallback(p *prices, rule customBuylistRule) mtgban.InventoryRecord {
	if !rule.sealed {
		if !slices.Contains(UploadIndexComparePriceList, rule.fallback) {
			return nil
		}
		inventory, _ := p.sellerInventory(rule.fallback)
		return inventory
	}
	seller, found := p.storeSellerFold(rule.fallback)
	if !found || !seller.Info().SealedMode {
		return nil
	}
	return seller.Inventory()
}

// customBuylistReference is what the rule prices one card off: the
// reference's listings, best grade first, plus a price at every grade the
// reference does not price: the lowest of the fallback's and those listed at
// better grades. An index reference, like a sealed one, has one price
// whatever the grade, so the fallback only stands in for a missing one.
func customBuylistReference(entries, fallback []mtgban.InventoryEntry, isIndex bool) []mtgban.InventoryEntry {
	priced := func(e mtgban.InventoryEntry) bool { return !unpriced(e.Price) }
	first := slices.IndexFunc(fallback, priced)
	if first < 0 {
		return entries
	}
	if isIndex {
		if slices.ContainsFunc(entries, priced) {
			return entries
		}
		return fallback[first : first+1]
	}

	lowest := fallback[first].Price
	merged := make([]mtgban.InventoryEntry, 0, len(entries)+len(mtgban.FullGradeTags))
	for _, grade := range mtgban.FullGradeTags {
		listed := false
		for _, entry := range entries {
			if entry.Conditions != grade {
				continue
			}
			merged = append(merged, entry)
			if priced(entry) {
				listed = true
				lowest = min(lowest, entry.Price)
			}
		}
		if !listed {
			merged = append(merged, mtgban.InventoryEntry{Conditions: grade, Price: lowest})
		}
	}
	// Anything filed outside the grades keeps its place behind them
	for _, entry := range entries {
		if !slices.Contains(mtgban.FullGradeTags, entry.Conditions) {
			merged = append(merged, entry)
		}
	}
	return merged
}

// customBuylistSetting reads a custom buylist rate or minimum price, 0 for
// one that is unset or not a positive finite number: ParseFloat reads
// "NaN" and "Inf" too, which no price can be taken at.
func customBuylistSetting(s string) float64 {
	v, _ := strconv.ParseFloat(s, 64)
	if !(v > 0) || math.IsInf(v, 1) {
		return 0
	}
	return v
}

// tip spells the rule on one line for a tooltip:
// 80% of CK (or TCG Low) if ≥ $7.00, or for a sealed rule that names them
// 80% of CKSealed on booster box, collector.
func (rule customBuylistRule) tip(p *prices) string {
	tip := fmt.Sprintf("%.4g%% of %s", rule.rate*100, customBuylistTipName(p, rule.seller))
	if rule.fallback != rule.seller && customBuylistFallback(p, rule) != nil {
		tip += " (or " + customBuylistTipName(p, rule.fallback) + ")"
	}
	covered := slices.DeleteFunc([]string{rule.product, rule.kind}, func(s string) bool { return s == "" })
	if len(covered) > 0 {
		tip += " on " + strings.ReplaceAll(strings.Join(covered, ", "), "_", " ")
	}
	if rule.minPrice > 0 {
		tip += fmt.Sprintf(" if ≥ $%.2f", rule.minPrice)
	}
	return tip
}

// customBuylistTipName is how the tip names a reference: a store by its
// shorthand, an index by its name.
func customBuylistTipName(p *prices, shorthand string) string {
	if !slices.Contains(UploadIndexComparePriceList, shorthand) {
		return shorthand
	}
	return cmp.Or(p.scraperName(shorthand), shorthand)
}

// Append a virtual buylist to search results, priced off the reference
// seller inventories by the first custom buylist rule that applies
func searchCustomBuylist(b *matcher.Backend, p *prices, r *http.Request, cardIDs []string, foundVendors map[string]map[mtgban.Condition][]SearchEntry) {
	rules := withCustomEditions(r, readCustomBuylistRules(r))
	offers := customBuylistOffers(b, p, rules, cardIDs)
	if len(offers) == 0 {
		return
	}
	tips := map[customBuylistRule]string{}
	for _, offer := range offers {
		rule := rules[offer.rule]
		rule.rate = offer.rate
		if tips[rule] == "" {
			tips[rule] = rule.tip(p)
		}
		if foundVendors[offer.cardID] == nil {
			foundVendors[offer.cardID] = map[mtgban.Condition][]SearchEntry{}
		}
		foundVendors[offer.cardID][offer.condition] = append(foundVendors[offer.cardID][offer.condition], SearchEntry{
			ScraperName: "Custom Buylist",
			Shorthand:   "CUSTOM",
			Price:       offer.price,
			RuleTip:     tips[rule],
		})
	}
}

// customOffer is one price the custom buylist puts on a card, and the
// index of the rule that priced it, with the rate it did so at.
type customOffer struct {
	cardID    string
	condition mtgban.Condition
	price     float64
	rate      float64
	rule      uint8
}

// customBuylistOffers is what the custom buylist's rules offer for cardIDs,
// each card once.
func customBuylistOffers(b *matcher.Backend, p *prices, rules []customBuylistRule, cardIDs []string) []customOffer {
	if len(rules) == 0 {
		return nil
	}
	pricer := newCustomPricer(b, p, rules)

	var offers []customOffer
	// Decklist/hashing searches repeat a key once per copy; the offers are
	// per card, so dedupe to avoid pricing a card once per copy.
	for _, cardID := range dedupeKeys(cardIDs) {
		offers = pricer.appendOffers(offers, cardID)
	}
	return offers
}

// customPricer prices cards by the custom buylist's rules, off the reference
// seller inventories. It only reads, so goroutines can share one.
type customPricer struct {
	backend    *matcher.Backend
	refs       []customBuylistRef
	releasedBy time.Time
}

func newCustomPricer(b *matcher.Backend, p *prices, rules []customBuylistRule) *customPricer {
	return &customPricer{
		backend:    b,
		refs:       customBuylistRefs(p, rules),
		releasedBy: time.Now().Add(-customBuylistMinAge),
	}
}

// appendOffers adds to offers what the first rule covering the card that
// applies offers for it: a price at every condition the reference lists, or
// at INDEX when the reference is a price index, which has one meaningful
// price. A rule applies when its reference has a best price, at least the
// rule's minimum.
func (c *customPricer) appendOffers(offers []customOffer, cardID string) []customOffer {
	co, err := c.backend.GetUUID(cardID)
	if err != nil || customBuylistSkips(c.backend, co, c.releasedBy) {
		return offers
	}

	for i, ref := range c.refs {
		if !ref.rule.covers(co) {
			continue
		}
		entries := ref.reference(cardID)
		// The rule applies to the first priced listing, as upload reads it
		first := slices.IndexFunc(entries, func(e mtgban.InventoryEntry) bool { return !unpriced(e.Price) })
		if first < 0 || entries[first].Price < ref.rule.minPrice {
			continue
		}

		rate := ref.rule.at(co).rate
		for _, entry := range entries {
			if unpriced(entry.Price) {
				continue
			}
			condition := mtgban.Condition("INDEX")
			if !ref.isIndex {
				condition = entry.Conditions
			}
			offers = append(offers, customOffer{cardID: cardID, condition: condition, price: entry.Price * rate, rate: rate, rule: uint8(i)})
		}
		break
	}
	return offers
}

// dedupeKeys returns the keys with duplicates removed, preserving first-seen
// order. It allocates a new slice so the caller's original (e.g. CardHashes)
// keeps its repeats.
func dedupeKeys(keys []string) []string {
	seen := make(map[string]struct{}, len(keys))
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	return out
}

// contentsSeedUUIDs returns what the products of the first contents filter
// that exactly bounds the result set can hold, and whether one did: the
// uuids whose SourceProducts name them, from the snapshot built at load. The
// contents filter still runs over them; the seed spares the walk over every
// uuid. Only the mixed mode, which is what contents: and variable: set.
func contentsSeedUUIDs(sources *sourcesSnapshot, mode string, filters []FilterElem) ([]string, bool) {
	if sources == nil || mode != "mixed" {
		return nil, false
	}
	for i := range filters {
		if filters[i].Name != "contents" || filters[i].Negate || filters[i].ApplyTo != nil || len(filters[i].Values) == 0 {
			continue
		}
		seen := make(map[string]bool)
		var uuids []string
		for _, product := range filters[i].Values {
			for _, uuid := range sources.byProduct[product] {
				if !seen[uuid] {
					seen[uuid] = true
					uuids = append(uuids, uuid)
				}
			}
		}
		return uuids, true
	}
	return nil, false
}

// editionSeedCodes returns the set codes of the first filter that exactly
// bounds the result set: a non-negated edition filter that applies to every
// set. Anything else (negations, ApplyTo-scoped filters) cannot seed.
func editionSeedCodes(filters []FilterElem) ([]string, bool) {
	for i := range filters {
		if filters[i].Name == "edition" && !filters[i].Negate &&
			filters[i].ApplyTo == nil && len(filters[i].Values) > 0 {
			return filters[i].Values, true
		}
	}
	return nil, false
}

// The three readings of a sealed product's contents: everything it can hold,
// only what it always holds, only what it might. They name the filter that
// searches for each.
const (
	ContentsAll      = "contents"
	ContentsFixed    = "decklist"
	ContentsVariable = "variable"
)

// containsSingles answers whether a result set holds a card, as opposed to
// holding only the products that cards come in.
func containsSingles(b *matcher.Backend, cardIDs []string) bool {
	for _, cardID := range cardIDs {
		co, err := b.GetUUID(cardID)
		if err == nil && !co.Sealed {
			return true
		}
	}

	return false
}

// ContentsViews is the switch between those three, for a product that has
// something on both sides of it.
type ContentsViews struct {
	// The product, for the titles that say what is being switched
	Product string

	// Which reading is showing
	Mode string

	// The query for each, the current one included
	All      string
	Fixed    string
	Variable string
}

// contentsViews answers whether a contents:/decklist:/variable: search can be
// read another way, and with which queries.
//
// A drop that can hold bonus cards lists every one of them beside the few it
// always holds - a Secret Lair's cards arrive buried in the ones that might
// come with them. Only where all three readings mean something: a product with
// nothing guaranteed has no fixed list, one with no bonus cards has no
// variable list, and neither has anything to switch between.
// dropOdds is the expected number of copies of each card opening the
// product a variable search asked about yields, on average, summed where a
// card can come out more than one way - which is why it is a count and not
// a chance: a common enough card, drawn from more than one slot, averages
// more than one copy per product, past what any single chance could read
// as. Nil for every other search.
//
// Asked of the matcher on each request rather than kept from load: over
// every product in the datastore it answers in half a second, the slowest
// single product in 4ms and the slowest with a variable part in 1.4ms,
// against a search that then prices every card found.
func dropOdds(b *matcher.Backend, config SearchConfig) map[string]float64 {
	if config.ContentsMode != ContentsVariable || config.ContentsProduct == "" {
		return nil
	}
	co, err := b.GetUUID(config.ContentsProduct)
	if err != nil {
		LogPages["Search"].Println("dropOdds:", config.ContentsProduct, err)
		return nil
	}
	entries, err := sealed.ProductCounts(b, co.SetCode, co.UUID)
	if err != nil {
		LogPages["Search"].Println("dropOdds:", co.Name, err)
		return nil
	}

	// An entry's ExpectedCount is per copy of the product it comes from;
	// Total counts every copy, a box's 36 packs included.
	counts := make(map[string]float64, len(entries))
	for _, entry := range entries {
		counts[entry.UUID] += entry.Total()
	}
	return counts
}

// indexOutsidePools returns the first index of substr in query that is not
// inside an in: term, or -1.
func indexOutsidePools(query, substr string) int {
	i := 0
	for i < len(query) {
		if start, ok := poolKeyAt(query, i); ok {
			end, _, _ := poolValue(query, start)
			i = end
			continue
		}
		if strings.HasPrefix(query[i:], substr) {
			return i
		}
		i++
	}
	return -1
}

func contentsViews(b *matcher.Backend, query string, config SearchConfig) *ContentsViews {
	if config.ContentsProduct == "" || config.ContentsMode == "" {
		return nil
	}

	co, err := b.GetUUID(config.ContentsProduct)
	if err != nil {
		return nil
	}
	if !sealed.HasDecklist(b, co.SetCode, co.UUID) {
		return nil
	}
	if !sealed.IsRandom(b, co.SetCode, co.UUID) {
		return nil
	}

	// The filter is swapped in the query as it was typed, so whatever else it
	// carries is carried over with it. Outside any pool: a contents: inside
	// an in: term is that search's, not this one's.
	swap := func(to string) string {
		at := indexOutsidePools(query, config.ContentsMode+":")
		if at == -1 {
			return query
		}
		return query[:at] + to + query[at+len(config.ContentsMode):]
	}

	return &ContentsViews{
		Product:  co.Name,
		Mode:     config.ContentsMode,
		All:      swap(ContentsAll),
		Fixed:    swap(ContentsFixed),
		Variable: swap(ContentsVariable),
	}
}

// numberSeedUUIDs returns the uuids of the first filter that exactly bounds
// the result set by collector number, and whether one did.
//
// The disqualifications are the edition seed's, for the edition seed's
// reasons: a negated filter names what to leave out rather than what to keep,
// and an ApplyTo-scoped one passes every card outside its scope untouched, so
// neither bounds anything. A filter carrying subfilters is a range, which
// names no key of its own.
func numberSeedUUIDs(numbers *numbersSnapshot, filters []FilterElem) ([]string, bool) {
	if numbers == nil {
		return nil, false
	}
	for i := range filters {
		if filters[i].Negate || filters[i].ApplyTo != nil ||
			len(filters[i].Values) == 0 || len(filters[i].Subfilters) != 0 {
			continue
		}
		var buckets []map[string][]string
		switch filters[i].Name {
		case "number", "number_total":
			buckets = append(buckets, numbers.loose, numbers.strict)
		case "number_strict":
			buckets = append(buckets, numbers.strict)
		default:
			continue
		}
		// Values are already prepared by fixupNumberNG for the filter.
		// Use them verbatim, just as the scan does, and a number_total
		// value by its number too, for the scan to check the total.
		var uuids []string
		for _, value := range filters[i].Values {
			for _, bucket := range buckets {
				uuids = append(uuids, bucket[value]...)
				if filters[i].Name == "number_total" {
					uuids = append(uuids, bucket[strings.Split(value, "/")[0]]...)
				}
			}
		}
		return dedupeKeys(uuids), true
	}
	return nil, false
}

// storeSeedUUIDs returns the uuids a plain store:/seller:/vendor: query
// names, and whether one did. That filter ("vendor:TEST") is a PostFilter,
// not a CardFilter - PostSearchFilter only runs once the search has found
// its candidates, well after this function returns - so on its own it
// bounds nothing at this stage the way an edition or number filter does.
// Without a seed here, the empty-query fallback below degrades to the whole
// datastore, and every card in it gets a full pass over every loaded scraper
// only to be thrown away later by the very filter that could have picked its
// candidates directly to begin with.
//
// The first store-naming ("any") PostFilter present seeds. Other
// PostFilters can ride alongside it - an automatic "hide empty" from qty>
// or skip:empty, or a second store filter from seller:/vendor: combined -
// and still run later via PostSearchFilter exactly as they would have
// without this seed; this only needs a pool guaranteed to contain the final
// answer, not the smallest one a second filter could in principle produce.
// Disqualified the same way a number filter is when negated: -vendor:TEST
// names what a card must not have among possibly many others it does, which
// is not a set this can name by enumerating one store's keys - and a
// negated store filter carries no Values to enumerate regardless. A store the
// search's own store filters drop seeds nothing.
func storeSeedUUIDs(b *matcher.Backend, p *prices, config SearchConfig) ([]string, bool) {
	var f *FilterPostElem
	for i := range config.PostFilters {
		if config.PostFilters[i].Name == "any" && len(config.PostFilters[i].Values) > 0 {
			f = &config.PostFilters[i]
			break
		}
	}
	if f == nil {
		return nil, false
	}

	var inventories []mtgban.InventoryRecord
	if !f.OnlyForVendor {
		for _, seller := range p.storeSellers() {
			if slices.Contains(f.Values, strings.ToLower(seller.Info().Shorthand)) && !shouldSkipStoreNG(seller, config.StoreFilters) {
				inventories = append(inventories, seller.Inventory())
			}
		}
	}
	var buylists []mtgban.BuylistRecord
	if !f.OnlyForSeller {
		for _, vendor := range p.vendors {
			if slices.Contains(f.Values, strings.ToLower(vendor.Info().Shorthand)) && !shouldSkipStoreNG(vendor, config.StoreFilters) {
				buylists = append(buylists, vendor.Buylist())
			}
		}
	}

	// Walked in the datastore's order and not the stores' own, which are maps:
	// a search past the result cap keeps the same cards on every page. The
	// walk holds no sealed product, which is what the modes that reach this
	// (see searchAndFilter) return.
	var uuids []string
	for _, cardID := range b.GetUUIDs() {
		if listedInAny(inventories, cardID) || listedInAny(buylists, cardID) {
			uuids = append(uuids, cardID)
		}
	}
	// A store filter is applicable the moment it names a shorthand to seed
	// from, whether or not that shorthand turns out to match a registered
	// scraper or carry the requested card: same principle as the edition and
	// number seeds above, seeded-but-empty answers "found nothing" directly
	// rather than falling back to the whole pool to rediscover the same
	// emptiness the slow way.
	return uuids, true
}

// listedInAny reports whether one of the stores' records lists the card.
func listedInAny[R ~map[string][]E, E any](records []R, cardID string) bool {
	for _, record := range records {
		_, found := record[cardID]
		if found {
			return true
		}
	}
	return false
}

// errEmptyPool is the answer of a search inside a pool that holds nothing:
// an error, as a name no card carries is, so the page says no cards rather
// than showing an empty result.
var errEmptyPool = errors.New("pool holds no cards")

// resolvePools returns the config's card filters with every pool's members
// filled in from its own search. A new slice: the pinned bar and the
// fallback share the one on the config. A sub-search that chose no mode
// inherits sealed or mixed from the outer search, so a pool on the sealed
// tab names products. A resolved pool drops its sub-search, so handing the
// filters back in runs no sub-search again.
func resolvePools(ds *datastore, p *prices, config SearchConfig) ([]FilterElem, error) {
	filters := slices.Clone(config.CardFilters)
	for i := range filters {
		if filters[i].Name != "pool" {
			continue
		}
		// The parser resolves an empty in: itself, to nothing.
		if filters[i].Pool == nil {
			if len(filters[i].Members) == 0 && !filters[i].Negate {
				return nil, errEmptyPool
			}
			continue
		}
		sub := *filters[i].Pool
		if (sub.SearchMode == "" || sub.DefaultMode) && (config.SearchMode == "sealed" || config.SearchMode == "mixed") {
			sub.SearchMode = config.SearchMode
			sub.DefaultMode = false
		}
		members := map[string]bool{}
		uuids, err := searchAndFilter(ds, p, sub)
		if err == nil {
			for _, uuid := range poolOffered(ds.backend, p, sub, uuids) {
				members[uuid] = true
			}
		}
		// The sealed tab never answers with a single.
		if config.SearchMode == "sealed" {
			maps.DeleteFunc(members, func(uuid string, _ bool) bool {
				co, err := ds.backend.GetUUID(uuid)
				return err != nil || !co.Sealed
			})
		}
		if len(members) == 0 && !filters[i].Negate {
			return nil, errEmptyPool
		}
		filters[i].Members = members
		filters[i].Pool = nil
	}
	return filters, nil
}

// poolOffered returns the cards of uuids a pool's store, price and quantity
// terms keep, as runSearch judges the cards of a search. A pool has no custom
// buylist, the one thing newPostStores reads off a request.
func poolOffered(b *matcher.Backend, p *prices, sub SearchConfig, uuids []string) []string {
	if len(uuids) == 0 || len(sub.PostFilters) == 0 && !sub.GradedOnly {
		return uuids
	}
	stores := newPostStores(b, p, nil, sub)
	if sub.GradedOnly {
		uuids = stores.offered(uuids)
	}
	return PostSearchFilter(sub, uuids, stores)
}

// poolSeedUUIDs returns the members of the first pool that exactly bounds
// the result set, and whether one did. A negated pool names what to leave
// out and a scoped one passes every card outside its scope, so neither
// bounds anything; a hashing search names its own uuids and a scryfall one
// is not ours to seed.
func poolSeedUUIDs(mode string, filters []FilterElem) ([]string, bool) {
	if mode == "hashing" || mode == "scryfall" {
		return nil, false
	}
	for i := range filters {
		if filters[i].Name != "pool" || filters[i].Negate || filters[i].ApplyTo != nil || filters[i].Members == nil {
			continue
		}
		return slices.Sorted(maps.Keys(filters[i].Members)), true
	}
	return nil, false
}

func searchAndFilter(ds *datastore, p *prices, config SearchConfig) ([]string, error) {
	query := config.CleanQuery
	filters, err := resolvePools(ds, p, config)
	if err != nil {
		return nil, err
	}

	var uuids []string
	var seeded bool

	// With no text to search, the mode switch below degrades to seeding
	// from the whole uuid pool. A positive edition filter names its exact
	// result set, so seed from the set index instead: s:EXP,INV becomes
	// the union of two set buckets. Only the modes whose empty-query
	// fallback is the full pool are eligible, and the seeded uuids flow
	// into the same filtering loop as every other search.
	//
	// A seed that finds nothing has still answered. Reading that as "did
	// not seed" sent the search back to the whole pool to rediscover the
	// same emptiness.
	if query == "" {
		// A pool names its exact result set, ahead of every other seed.
		uuids, seeded = poolSeedUUIDs(config.SearchMode, filters)
		if !seeded {
			uuids, seeded = contentsSeedUUIDs(ds.sources, config.SearchMode, filters)
		}
		if !seeded {
			if codes, ok := editionSeedCodes(filters); ok {
				for _, code := range codes {
					switch config.SearchMode {
					case "", "prefix", "any":
						uuids = append(uuids, ds.backend.GetUUIDsInSet(code)...)
						seeded = true
					case "sealed":
						uuids = append(uuids, ds.backend.GetSealedUUIDsInSet(code)...)
						seeded = true
					}
				}
			}
		}
		// A number bounds the set the same way an edition does, and the
		// numbers snapshot holds cards alone, so the sealed modes keep to
		// the set index above.
		if !seeded {
			switch config.SearchMode {
			case "", "prefix", "any":
				uuids, seeded = numberSeedUUIDs(ds.numbers, filters)
			}
		}
		// A plain store:/seller:/vendor: query names its own exact result
		// set the same way. Kept to the same modes as the number seed above:
		// a store's inventory can hold sealed products and cards both (a
		// store dealing in both normally registers as two scrapers, one per
		// SealedMode, but nothing here can assume that of an arbitrary
		// shorthand), and only these modes already mean "cards, not sealed
		// product listings" on their own - seeding them here keeps that
		// scoping rather than handing the sealed page a card row or a
		// regular search a sealed one.
		if !seeded {
			switch config.SearchMode {
			case "", "prefix", "any":
				uuids, seeded = storeSeedUUIDs(ds.backend, p, config)
			}
		}
	}

	if !seeded {
		switch config.SearchMode {
		case "exact":
			uuids, err = ds.backend.SearchEquals(query)
		case "any":
			// A name typed whole, "Mew", asks for the cards carrying it as
			// words of their own, not for Mewtwo. As with Magic's exact
			// names below, filters that reject all of them widen the search.
			if config.DefaultMode && query != "" {
				uuids = wholeWordMatches(ds, query)
				selected := filterUUIDs(ds.backend, p, uuids, filters)
				if len(selected) != 0 {
					return selected, nil
				}
			}
			uuids, err = ds.backend.SearchContains(query)
		case "prefix":
			uuids, err = ds.backend.SearchHasPrefix(query)
		case "hashing":
			uuids = config.UUIDs
		case "regexp":
			uuids, err = ds.backend.SearchRegexp(query)
		case "sealed":
			uuids, err = ds.backend.SearchSealedEquals(query)
			if err != nil {
				uuids, err = ds.backend.SearchSealedContains(query)
			}
		case "scryfall":
			uuids, err = searchScryfall(ds.backend, query)
		case "mixed":
			uuids, err = ds.backend.SearchSealedEquals(query)
			if err != nil {
				uuids, err = ds.backend.SearchSealedContains(query)
			}
			moreUUIDs, _ := ds.backend.SearchEquals(query)
			uuids = append(uuids, moreUUIDs...)
		default:
			uuids, err = ds.backend.SearchEquals(query)
			// An exact name match can be a red herring: "serra" names a
			// Vanguard card, so "s:leb serra" would stop at it and then
			// filter it out, finding nothing. When the filters reject every
			// exact match, widen to the prefix pool - exactly what the
			// query would have used had the exact name not existed. The
			// surviving exact matches return directly so the filters run
			// once either way.
			if err == nil && len(filters) != 0 {
				selected := filterUUIDs(ds.backend, p, uuids, filters)
				if len(selected) != 0 {
					return selected, nil
				}
				moreUUIDs, moreErr := ds.backend.SearchHasPrefix(query)
				if moreErr == nil {
					uuids = moreUUIDs
				}
			}
			if err != nil {
				uuids, err = ds.backend.SearchHasPrefix(query)
				if err != nil {
					uuids, err = ds.backend.SearchRegexp(query)
				}
			}
		}
		// attemptMatch reads the query as a card name, which is no answer on
		// the sealed tab: what is asked there is which product carries the
		// name, and none is a better answer than a card nobody asked for.
		if err != nil && config.SearchMode != "sealed" {
			uuids, err = attemptMatch(ds.backend, query)
		}
		if err != nil {
			return nil, err
		}
	}

	return filterUUIDs(ds.backend, p, uuids, filters), nil
}

// uncached pads a string past normalizeCacheMaxKey, 160 in go-mtgban's
// matcher/replacer.go, the longest matcher.Normalize caches. Normalize trims
// the spaces off before anything else.
var uncached = strings.Repeat(" ", 161)

// newWholeWords files under each card name the other names carrying it as
// whole words, all as Normalize spells them, for wholeWordMatches. Magic
// never searches by substring unless asked to, so it gets none.
func newWholeWords(b *matcher.Backend) map[string][]string {
	if b.Game == DefaultGame {
		return nil
	}
	printed := map[string][]string{}
	for _, name := range b.Names(matcher.NameFormCanonical, false) {
		key := matcher.Normalize(name)
		printed[key] = append(printed[key], name)
	}
	whole := map[string][]string{}
	for _, key := range b.Names(matcher.NameFormNormalized, false) {
		for _, name := range printed[key] {
			for _, needle := range wordRuns(name) {
				_, found := b.Hashes[needle]
				carriers := whole[needle]
				if !found || needle == key || !strings.Contains(key, needle) || (len(carriers) != 0 && carriers[len(carriers)-1] == key) {
					continue
				}
				whole[needle] = append(carriers, key)
			}
		}
	}
	return whole
}

// wholeWordMatches returns the printings whose name carries query as whole
// words, or nil when query is not itself a card's name.
func wholeWordMatches(ds *datastore, query string) []string {
	b := ds.backend
	exact, err := b.SearchEquals(query)
	if err != nil || ds.whole == nil {
		return nil
	}
	uuids := slices.Clone(exact)
	for _, key := range ds.whole[matcher.Normalize(query)] {
		uuids = append(uuids, b.Hashes[key]...)
	}
	return dedupeKeys(uuids)
}

// wordRuns returns every run of name's words as Normalize spells it. Each
// run is cut out of the name as printed, since Normalize drops the spaces
// that end a word, and never at a space Normalize would trim off the cut.
func wordRuns(name string) []string {
	inWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsDigit(r) }
	var starts []int
	var runs []string
	prev := ' '
	for i, r := range name {
		if !inWord(r) || !inWord(prev) {
			if !unicode.IsSpace(prev) {
				for _, start := range starts {
					runs = append(runs, matcher.Normalize(name[start:i]+uncached))
				}
			}
			if !unicode.IsSpace(r) {
				starts = append(starts, i)
			}
		}
		prev = r
	}
	for _, start := range starts {
		runs = append(runs, matcher.Normalize(name[start:]+uncached))
	}
	return runs
}

// filterUUIDs returns the uuids that pass every card filter.
func filterUUIDs(b *matcher.Backend, p *prices, uuids []string, filters []FilterElem) []string {
	var selected []string
	for _, uuid := range uuids {
		if shouldSkipCardNG(b, p, uuid, filters) {
			continue
		}
		// Doubled when full: append grows a long slice by a quarter, which
		// on a pool the size of the datastore allocates five times its ids.
		if len(selected) == cap(selected) {
			selected = slices.Grow(selected, len(selected)+1)
		}
		selected = append(selected, uuid)
	}
	return selected
}

func editionsForSearch(ds *datastore, allKeys []string) []EditionEntry {
	codes := map[string]bool{}
	seenNames := map[string]bool{}
	for _, cardID := range allKeys {
		co, err := ds.backend.GetUUID(cardID)
		if err != nil || seenNames[co.Name] {
			continue
		}
		seenNames[co.Name] = true
		printings, err := ds.backend.Printings4Card(co.Name)
		if err != nil {
			continue
		}
		for _, code := range printings {
			codes[code] = true
		}
	}
	if len(codes) == 0 {
		return nil
	}

	editions := ds.editions
	out := make([]EditionEntry, 0, len(codes))
	for code := range codes {
		if entry, ok := editions.AllEditionsMap[code]; ok {
			out = append(out, entry)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// addFinishVariants appends id's foil and etched finishes to uuids, skipping
// any that don't exist, equal id, or are already present.
func addFinishVariants(b *matcher.Backend, uuids []string, id string) []string {
	foilID, _ := b.MatchID(id, true)
	etchedID, _ := b.MatchID(id, false, true)
	for _, otherFinishID := range []string{foilID, etchedID} {
		if otherFinishID != "" && otherFinishID != id && !slices.Contains(uuids, otherFinishID) {
			uuids = append(uuids, otherFinishID)
		}
	}
	return uuids
}

func searchScryfall(b *matcher.Backend, query string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(time.Second*30))
	defer cancel()

	client, err := scryfall.NewClient()
	if err != nil {
		return nil, err
	}

	i := 1
	var out []string
	for {
		sco := scryfall.SearchCardsOptions{
			Unique:        scryfall.UniqueModePrints,
			IncludeExtras: true,
			Page:          i,
		}

		result, err := client.SearchCards(ctx, query, sco)
		if err != nil {
			return nil, err
		}

		// Sort through the results, add the possible foil and etched variants
		for _, card := range result.Cards {
			id := b.ConvertID(matcher.IDSpaceScryfall, card.ID)
			if id == "" {
				continue
			}
			if !slices.Contains(out, id) {
				out = append(out, id)
			}
			out = addFinishVariants(b, out, id)
		}

		// Exit the loop when there are no more results
		// or when too many got pulled in
		if !result.HasMore || i > 5 {
			break
		}
		i++
	}

	return out, nil
}

// Try searching for cards usign the Match algorithm
func attemptMatch(b *matcher.Backend, query string) ([]string, error) {
	var uuids []string
	uuid, err := b.Match(&matcher.InputCard{
		Name: query,
	})
	if err != nil {
		var alias *matcher.AliasingError
		if errors.As(err, &alias) {
			uuids = alias.Probe()
		} else {
			// Unsupported case, give up
			return nil, err
		}
	} else {
		uuids = append(uuids, uuid)
	}

	// Repeat for foil and etched (only add if not previously found)
	// Add as needed depending on the previous query result
	for _, id := range uuids {
		uuids = addFinishVariants(b, uuids, id)
	}

	return uuids, nil
}

func searchParallel(p *prices, cardIDs []string, config SearchConfig) (foundSellers map[string]map[mtgban.Condition][]SearchEntry, foundVendors map[string]map[mtgban.Condition][]SearchEntry) {
	// Initialize up front so callers can always assign into them; when retail or
	// buylist is skipped the corresponding search is never run and the map would
	// otherwise stay nil, panicking on the first write (e.g. the INDEX block).
	foundSellers = map[string]map[mtgban.Condition][]SearchEntry{}
	foundVendors = map[string]map[mtgban.Condition][]SearchEntry{}

	// Each scan recovers its own panic, which then costs only its side: the
	// map it would have filled stays empty.
	var wg sync.WaitGroup
	wg.Go(func() {
		defer recoverJob("search sellers scan")
		if !config.SkipRetail {
			foundSellers = searchSellers(p, cardIDs, config)
		}
	})
	wg.Go(func() {
		defer recoverJob("search vendors scan")
		if !config.SkipBuylist {
			foundVendors = searchVendors(p, cardIDs, config)
		}
	})

	wg.Wait()

	return
}

type SortingData struct {
	co          *matcher.CardObject
	releaseDate time.Time
	parentCode  string

	// Lowercased fields the comparators order by, so the N log N
	// comparisons don't re-lower them every time.
	nameLower    string
	editionLower string

	// The edition the hybrid sort files this card under: its own, or its
	// parent's for an edition that reprints the parent's card list.
	groupLower string
	reprint    bool

	// The set code the card's number is written after (setCodePrefix),
	// which the default order reads before the number.
	numberPrefix string

	// The finish cmpNumberAndFinish orders by: its nonfoil-foil-etched rank
	// (finishOrder), then its name, which negateFinishes ranks for a
	// reversed sort; the rank is zero otherwise, leaving the name to order.
	finish     int
	finishName string
	finishRank int
}

func getSortingData(b *matcher.Backend, uuid string) (*SortingData, error) {
	co, err := b.GetUUID(uuid)
	if err != nil {
		return nil, err
	}
	set, err := b.GetSet(co.SetCode)
	if err != nil {
		return nil, err
	}
	releaseDate, err := b.CardReleaseDate(uuid)
	if err != nil {
		return nil, err
	}
	sorting := &SortingData{
		co:           co,
		releaseDate:  releaseDate,
		parentCode:   set.ParentCode,
		nameLower:    strings.ToLower(co.Name),
		editionLower: strings.ToLower(co.Edition),
	}
	sorting.groupLower = sorting.editionLower
	sorting.numberPrefix = setCodePrefix(co.Number)
	sorting.finish = finishOrder(co)
	sorting.finishName = co.Finish
	return sorting, nil
}

// setCodePrefix is the set code a collector number is written after, ""
// for none: the part before the last dash, holding a letter, with a digit
// after the dash. So a year, "2024-10", and a variant, "2J-b", have none.
// No game's set code ends in three digits; "LGS360-FUN001" is a card's own
// number with a variant behind it.
func setCodePrefix(number string) string {
	dash := strings.LastIndex(number, "-")
	if dash < 0 {
		return ""
	}
	prefix := number[:dash]
	if !strings.ContainsFunc(prefix, unicode.IsLetter) ||
		!strings.ContainsFunc(number[dash+1:], func(r rune) bool { return !isNotDigit(r) }) {
		return ""
	}
	digits := len(prefix) - len(strings.TrimRightFunc(prefix, func(r rune) bool { return !isNotDigit(r) }))
	if digits >= 3 {
		return ""
	}
	return prefix
}

// fileReprintsUnderParent has the hybrid sort file every card of an
// edition in parents (editionsSnapshot.ReprintParents) under its parent.
func fileReprintsUnderParent(sortData map[string]*SortingData, parents map[string]string) {
	for _, sorting := range sortData {
		if sorting == nil {
			continue
		}
		parent, found := parents[sorting.co.SetCode]
		if found {
			sorting.groupLower = parent
			sorting.reprint = true
		}
	}
}

// resolveSortingData resolves the sorting data of every given id up
// front, so the N log N comparisons of a sort look each card up instead
// of re-resolving it every time they see it; a sort visits all of its
// elements, so nothing is saved by resolving lazily. Unknown ids get a
// nil entry, which the cmp* comparators sort last.
func resolveSortingData(b *matcher.Backend, cardIDs []string) map[string]*SortingData {
	data := make(map[string]*SortingData, len(cardIDs))
	for _, cardID := range cardIDs {
		_, found := data[cardID]
		if found {
			continue
		}
		sorting, _ := getSortingData(b, cardID)
		data[cardID] = sorting
	}
	return data
}

// resolveBestPrices records the highest price every given id fetches
// among the listed stores: each price4seller/price4vendor call walks
// the scraper list, so the price sorts must not repeat it per
// comparison, let alone N log N times.
func resolveBestPrices(p *prices, cardIDs []string, stores []string, price4 func(*prices, string, string) float64) map[string]float64 {
	prices := make(map[string]float64, len(cardIDs))
	for _, cardID := range cardIDs {
		_, found := prices[cardID]
		if found {
			continue
		}
		var best float64
		for _, store := range stores {
			price := price4(p, cardID, store)
			if price > best {
				best = price
			}
		}
		prices[cardID] = best
	}
	return prices
}

// cmpNumberAndFinish sorts cards by their collector number and finish
// (nonfoil-foil-etched); nil data (an unknown id) sorts like the lookup
// error it stands for.
func cmpNumberAndFinish(sortingI, sortingJ *SortingData, strip bool) bool {
	if sortingI == nil || sortingJ == nil {
		return false
	}
	cI := sortingI.co
	cJ := sortingJ.co

	numI := cI.Card.Number
	numJ := cJ.Card.Number

	// Every number is read one way, so a sort sees one order: comparing
	// plain numbers by value and the rest as strings put 800, 1553 and
	// 1553★ in a loop. Stripped, only the value of the digits counts first,
	// read after the set code prefix the caller already compared.
	if strip {
		valI, hasI := digitsValue(numI[len(sortingI.numberPrefix):])
		valJ, hasJ := digitsValue(numJ[len(sortingJ.numberPrefix):])
		if hasI != hasJ {
			return hasI
		}
		if valI != valJ {
			return valI < valJ
		}
	} else if c := natcmp.Compare(numI, numJ); c != 0 {
		return c < 0
	}

	// Numbers sharing a value (1 and 1★, 3a and 3b) stay apart
	natural := natcmp.Compare(numI, numJ)
	if natural != 0 {
		return natural < 0
	}
	// One number: nonfoil, foil, then etched, and within a finish by promo
	// types, whatever their count (they are presorted anyway), then language
	if sortingI.finish != sortingJ.finish {
		return sortingI.finish < sortingJ.finish
	}
	promos := slices.Compare(cI.PromoTypes, cJ.PromoTypes)
	if promos != 0 {
		return promos < 0
	}
	if cI.Card.Language != cJ.Card.Language {
		return cI.Card.Language < cJ.Card.Language
	}
	// Two finishes the flags above read alike (holofoil, reverse holofoil),
	// then the uuid, so no two printings tie and the order is total.
	if sortingI.finishRank != sortingJ.finishRank {
		return sortingI.finishRank < sortingJ.finishRank
	}
	if sortingI.finishName != sortingJ.finishName {
		return sortingI.finishName < sortingJ.finishName
	}
	return cI.UUID < cJ.UUID
}

// finishOrder ranks a printing's finish for the number sort: nonfoil,
// foil, then etched.
func finishOrder(co *matcher.CardObject) int {
	switch {
	case co.Etched:
		return 2
	case co.Foil:
		return 1
	}
	return 0
}

// digitsValue is the value of a number's first run of digits, and whether
// it has one.
func digitsValue(number string) (int, bool) {
	start := strings.IndexFunc(number, func(r rune) bool { return !isNotDigit(r) })
	if start < 0 {
		return 0, false
	}
	end := start
	for end < len(number) && isDigit(number[end]) {
		end++
	}
	value, err := strconv.Atoi(number[start:end])
	return value, err == nil
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

// Sort cards grouping them by edition, and then by their collector number
func sortSets(b *matcher.Backend, uuidI, uuidJ string) bool {
	sortingI, _ := getSortingData(b, uuidI)
	sortingJ, _ := getSortingData(b, uuidJ)
	return cmpSets(sortingI, sortingJ)
}

// cmpSets is sortSets over already-resolved sorting data.
func cmpSets(sortingI, sortingJ *SortingData) bool {
	if sortingI == nil || sortingJ == nil {
		return sortingI != nil
	}
	cI, setDateI := sortingI.co, sortingI.releaseDate
	cJ, setDateJ := sortingJ.co, sortingJ.releaseDate

	// If the two sets have the same release date, let's dig more
	if setDateI.Equal(setDateJ) {
		// If they are part of the same edition, check for their collector number
		// taking their foiling into consideration
		if cI.Edition == cJ.Edition {
			// Special case for sealed products
			if cI.Sealed && cJ.Sealed {
				// Always keep these products in this order
				for _, prodTag := range []string{"Booster Box", "Booster Pack", "Bundle", "Fat Pack"} {
					bbI := strings.Contains(cI.Name, prodTag) && !strings.Contains(cI.Name, "Case")
					bbJ := strings.Contains(cJ.Name, prodTag) && !strings.Contains(cJ.Name, "Case")
					if bbI && !bbJ {
						return true
					} else if !bbI && bbJ {
						return false
					}
				}

				// Keep Cases and sets last
				bbI := strings.Contains(cI.Name, "Case") || strings.Contains(cI.Name, "Display") || strings.Contains(cI.Name, "Set of")
				bbJ := strings.Contains(cJ.Name, "Case") || strings.Contains(cJ.Name, "Display") || strings.Contains(cJ.Name, "Set of")
				if bbI && !bbJ {
					return false
				} else if !bbI && bbJ {
					return true
				}

				return sortingI.nameLower < sortingJ.nameLower
			}

			// Numbers with a set code prefix sort by prefix, after the plain
			// ones, so a prefix's digits never interleave two prefixes.
			c := natcmp.Compare(sortingI.numberPrefix, sortingJ.numberPrefix)
			if c != 0 {
				return c < 0
			}
			return cmpNumberAndFinish(sortingI, sortingJ, true)
			// For the special case of set promos, always keeps them after
		} else if sortingI.parentCode == "" && sortingJ.parentCode != "" {
			return true
		} else if sortingJ.parentCode == "" && sortingI.parentCode != "" {
			return false
		}
		return sortingI.editionLower < sortingJ.editionLower
	}

	return setDateI.After(setDateJ)
}

// cmpSetsAlphabetical sorts cards by their names, trying to keep cards
// grouped by edition, following the same rules as sortSets.
//
// The English name is what orders the list, even for a card displayed
// under its localized name. A Japanese printing keyed on its own name
// lands wherever the first code point of the kanji happens to fall,
// which is not an order anybody reading an A-to-Z list is following;
// and a localized name, Latin script or not, files the card away from
// the English printing it reprints - "Pocion de alabastro" would sit
// under P, chapters away from "Alabaster Potion".
func cmpSetsAlphabetical(sortingI, sortingJ *SortingData) bool {
	if sortingI == nil || sortingJ == nil {
		return sortingI != nil
	}
	cI, setDateI := sortingI.co, sortingI.releaseDate
	cJ, setDateJ := sortingJ.co, sortingJ.releaseDate

	// One name in two spellings ("Ho-Oh", "Ho-oh") is one name, or its
	// printings tie and the sort scatters them, finishes and all
	if sortingI.nameLower == sortingJ.nameLower {
		if setDateI.Equal(setDateJ) {
			// Same number in two editions is a tie the number can't break
			if cI.Edition != cJ.Edition && cI.Card.Number == cJ.Card.Number {
				return cmpSets(sortingI, sortingJ)
			}
			// We need not to strip to keep set ordered wrt Promos etc
			return cmpNumberAndFinish(sortingI, sortingJ, false)
		}

		return setDateI.After(setDateJ)
	}

	return sortingI.nameLower < sortingJ.nameLower
}

// cmpSetsAlphabeticalSet sorts cards by their names, keeping cards grouped
// by edition alphabetically. An edition reprinting its parent's card list
// sorts right after the parent, once fileReprintsUnderParent has run.
func cmpSetsAlphabeticalSet(sortingI, sortingJ *SortingData) bool {
	if sortingI == nil || sortingJ == nil {
		return sortingI != nil
	}
	cI := sortingI.co
	cJ := sortingJ.co

	if cI.SetCode == cJ.SetCode {
		return cmpSetsAlphabetical(sortingI, sortingJ)
	}
	if sortingI.groupLower != sortingJ.groupLower {
		return sortingI.groupLower < sortingJ.groupLower
	}
	if sortingI.reprint != sortingJ.reprint {
		return sortingJ.reprint
	}

	return sortingI.editionLower < sortingJ.editionLower
}
