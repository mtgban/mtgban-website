package main

import (
	"context"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

const (
	MaxArbitResults = 450
	MaxPriceRatio   = 120.0
	MinSpread       = 10.0
	MaxSpreadGlobal = 1000
	MinSpreadGlobal = 200.0

	MaxResultsGlobal      = 300
	MaxResultsGlobalLimit = 50
	MinSpreadGlobalPro    = 50

	// Global's Median Sales section, below the page's floors: a median is
	// harder to beat than one listing
	MinSpreadMedian    = 50
	MinSpreadMedianPro = 25

	// Global sealed's Median Sales section starts from this spread, above
	// the selling fees that eat a narrower one
	MinSpreadMedianSealed = 25

	MinSpreadNegative = -30
	MinDiffNegative   = -100

	DefaultSortingOption = "profitability"

	// For sealed simulations
	IQRThreshold = 150
)

var FilteredEditions = []string{
	"Collectors’ Edition",
	"Foreign Black Border",
	"Foreign White Border",
	"Intl. Collectors’ Edition",
	"Limited Edition Alpha",
	"Limited Edition Beta",
	"Unlimited Edition",
	"Legends Italian",
	"The Dark Italian",
	"Rinascimento",
	"Chronicles Japanese",
	"Foreign Black Border",
	"Fourth Edition Black Border",
}

// The on/off options, in the order the filter bar lists them. Every
// threshold is a field of arbitState instead.
var FilterOptKeys = []string{
	"rl",
	"abu4h",
	"nocollector",
	"nooversize",
	"notoken",
	"decklists",
	"syp",
	"stocks",
	"legit",
	"stable",
	"tradable",
}

type FilterOpt struct {
	Title string
	Func  func(*prices, *mtgban.ArbitOpts)

	ArbitOnly  bool
	GlobalOnly bool
	NoSealed   bool
	SealedOnly bool

	// Shown only on the reverse page, whose two sides are a seller to buy
	// from and a buylist to sell into
	ReverseOnly bool

	// The shorthand of the store Func takes prices from, so the rows it
	// filters hold only while that store stays the same
	PriceSource string
}

// Shown reports whether an arbitrage page offers the option, given which
// page it is and whether the source is sealed. The filter bar asks it, and
// arbitState.applied applies only the options it shows.
func (opt FilterOpt) Shown(globalMode, reverseMode, sealedSource bool) bool {
	switch {
	case opt.ArbitOnly && globalMode,
		opt.GlobalOnly && !globalMode,
		opt.ReverseOnly && !reverseMode,
		opt.NoSealed && sealedSource,
		opt.SealedOnly && !sealedSource:
		return false
	}
	return true
}

// User-readable option name and associated function/visibility option
var FilterOptConfig = map[string]FilterOpt{
	"rl": {
		Title: "only RL",
		Func: func(p *prices, opts *mtgban.ArbitOpts) {
			opts.OnlyReserveList = true
		},
		NoSealed: true,
	},
	"abu4h": {
		Title: "only ABU4H",
		Func: func(p *prices, opts *mtgban.ArbitOpts) {
			opts.OnlyEditions = ABU4H
		},
		ArbitOnly: true,
		NoSealed:  true,
	},
	"nocollector": {
		Title: "no CE/30A/WCD",
		Func: func(p *prices, opts *mtgban.ArbitOpts) {
			opts.Editions = slices.Concat(opts.Editions, customBuylistSkipSets)
		},
		NoSealed: true,
	},
	"nooversize": {
		Title: "no Oversize",
		Func: func(p *prices, opts *mtgban.ArbitOpts) {
			oldFunc := opts.CustomCardFilter
			opts.CustomCardFilter = func(co *matcher.CardObject) (float64, bool) {
				if co.IsOversized {
					return 0, true
				}
				if oldFunc != nil {
					return oldFunc(co)
				}
				return 1, false
			}
		},
		NoSealed: true,
	},
	"notoken": {
		Title: "no Tokens",
		Func: func(p *prices, opts *mtgban.ArbitOpts) {
			oldFunc := opts.CustomCardFilter
			opts.CustomCardFilter = func(co *matcher.CardObject) (float64, bool) {
				if co.Layout == "token" {
					return 0, true
				}
				if oldFunc != nil {
					return oldFunc(co)
				}
				return 1, false
			}
		},
		NoSealed: true,
	},
	"decklists": {
		Title: "only Decklists",
		Func: func(p *prices, opts *mtgban.ArbitOpts) {
			opts.SealedDecklist = true
		},
		SealedOnly: true,
	},
	"syp": {
		Title: "only SYP",
		Func: func(p *prices, opts *mtgban.ArbitOpts) {
			oldFunc := opts.CustomCardFilter
			// Looked up once: the filter runs per card per scraper, and the
			// lookup scans every vendor. A missing SYP is a nil map, on
			// which nothing is listed.
			syp, _ := p.vendorBuylist("SYP")
			opts.CustomCardFilter = func(co *matcher.CardObject) (float64, bool) {
				_, onSypList := syp[co.UUID]
				if !onSypList {
					return 0, true
				}
				if oldFunc != nil {
					return oldFunc(co)
				}
				return 1, false
			}
		},
		NoSealed:    true,
		GlobalOnly:  true,
		PriceSource: "SYP",
	},
	"stocks": {
		Title: "only Stocks",
		Func: func(p *prices, opts *mtgban.ArbitOpts) {
			oldFunc := opts.CustomCardFilter
			inv, _ := p.sellerInventory("STKS")
			opts.CustomCardFilter = func(co *matcher.CardObject) (float64, bool) {
				_, onStocks := inv[co.UUID]
				if !onStocks {
					return 0, true
				}
				if oldFunc != nil {
					return oldFunc(co)
				}
				return 1, false
			}
		},
		NoSealed:    true,
		GlobalOnly:  true,
		PriceSource: "STKS",
	},
	"legit": {
		Title: "only Legit",
		Func: func(p *prices, opts *mtgban.ArbitOpts) {
			oldFunc := opts.CustomPriceFilter
			tcgMarket, _ := p.sellerInventory("TCGMarket")
			opts.CustomPriceFilter = func(cardId string, invEntry mtgban.InventoryEntry) (float64, bool) {
				if invalidDirectIn(tcgMarket, cardId, invEntry.Price) {
					return 0, true
				}
				if oldFunc != nil {
					return oldFunc(cardId, invEntry)
				}
				return 1, false
			}
		},
		GlobalOnly:  true,
		NoSealed:    true,
		PriceSource: "TCGMarket",
	},
	"stable": {
		Title: "only Stable",
		Func: func(p *prices, opts *mtgban.ArbitOpts) {
			oldFunc := opts.CustomPriceFilter
			opts.CustomPriceFilter = func(cardId string, invEntry mtgban.InventoryEntry) (float64, bool) {
				if getTCGSimulationIQR(p, cardId) > IQRThreshold {
					return 0, true
				}
				if oldFunc != nil {
					return oldFunc(cardId, invEntry)
				}
				return 1, false
			}
		},
		GlobalOnly:  true,
		SealedOnly:  true,
		PriceSource: "TCGLowSim",
	},
	"tradable": {
		Title:       "only Tradable",
		ReverseOnly: true,
	},
}

var BadConditions = []mtgban.Condition{mtgban.MP, mtgban.HP, mtgban.PO}

var ABU4H = []string{
	"Limited Edition Alpha",
	"Limited Edition Beta",
	"Unlimited Edition",
	"Arabian Nights",
	"Antiquities",
	"Legends",
	"The Dark",
}

func init() {
	if len(FilterOptKeys) != len(FilterOptConfig) {
		panic("FilterOptKeys length differs from FilterOptConfig")
	}
}

// arbitCardIDs collects the card id of every entry, for resolving their
// sorting data in one pass.
func arbitCardIDs(entries []mtgban.ArbitEntry) []string {
	cardIDs := make([]string, len(entries))
	for i := range entries {
		cardIDs[i] = entries[i].CardID
	}
	return cardIDs
}

// arbitLess returns the comparator for sorting entries in the given
// mode, or nil for unknown modes (caller leaves the slice unsorted,
// matching the prior switch's absence of a default case).
func arbitLess(b *matcher.Backend, entries []mtgban.ArbitEntry, mode string, globalMode bool) func(i, j *mtgban.ArbitEntry) bool {
	switch mode {
	case "available":
		return func(i, j *mtgban.ArbitEntry) bool {
			return i.InventoryEntry.Quantity > j.InventoryEntry.Quantity
		}
	case "sell_price":
		return func(i, j *mtgban.ArbitEntry) bool {
			return i.InventoryEntry.Price > j.InventoryEntry.Price
		}
	case "buy_price":
		if globalMode {
			return func(i, j *mtgban.ArbitEntry) bool {
				return i.ReferenceEntry.Price > j.ReferenceEntry.Price
			}
		}
		return func(i, j *mtgban.ArbitEntry) bool {
			return i.BuylistEntry.BuyPrice > j.BuylistEntry.BuyPrice
		}
	case "profitability":
		return func(i, j *mtgban.ArbitEntry) bool {
			// Every row with no profit scores zero, so spread orders them
			if i.Profitability != j.Profitability {
				return i.Profitability > j.Profitability
			}
			return i.Spread > j.Spread
		}
	case "diff":
		return func(i, j *mtgban.ArbitEntry) bool {
			return i.Difference > j.Difference
		}
	case "spread":
		return func(i, j *mtgban.ArbitEntry) bool {
			return i.Spread > j.Spread
		}
	case "edition":
		sortData := resolveSortingData(b, arbitCardIDs(entries))
		return func(i, j *mtgban.ArbitEntry) bool {
			if i.CardID == j.CardID {
				return i.InventoryEntry.Conditions < j.InventoryEntry.Conditions
			}
			return cmpSets(sortData[i.CardID], sortData[j.CardID])
		}
	case "alpha":
		sortData := resolveSortingData(b, arbitCardIDs(entries))
		return func(i, j *mtgban.ArbitEntry) bool {
			if i.CardID == j.CardID {
				return i.InventoryEntry.Conditions < j.InventoryEntry.Conditions
			}
			return cmpSetsAlphabetical(sortData[i.CardID], sortData[j.CardID])
		}
	}
	return nil
}

type Arbitrage struct {
	Name  string
	Key   string
	Arbit []mtgban.ArbitEntry

	// RuleTip says where the prices of a section with no buylist come from
	RuleTip string

	// BuyCart loads the store bought from and SellCart the buylist sold
	// into, as the cart bookmarklet fills them; SellCart is empty on Global
	BuyCart, SellCart cartLoad

	// Optional multipler to obtain the store credit value
	CreditMultiplier float64

	// Disable the Trade Price column
	HasNoCredit bool

	// Disable the Quantity column
	HasNoQty bool

	// Disable the Conditions column
	HasNoConds bool

	// The section sells at the median sale, which has no buylist's ratio
	MedianSales bool

	// How scarce each card of the Running Low section is, nil for any other
	Supply map[string]salesvelocity.LowStock

	// List of cardId:marketPrice that might not have the best prices
	SussyList map[string]float64
}

// ArbitVars are the PageVars fields only the arbitrage pages (arbit, global,
// reverse) fill and read.
type ArbitVars struct {
	ExtraNav        []NavElem
	DirectStockNote string
	GlobalMode      bool

	// The filter bar, and the state as a query (no source, no sort) for the
	// sort links
	ArbitBar   arbitBar
	ArbitQuery string

	// The cookie the page saves the reader's filters in
	ArbitCookie string

	// Whether the source trades sealed product
	SealedSource bool

	// The sellers of slabs, listed apart from the raw stores
	GradedStores []string
}

func (s *site) Arbit(w http.ResponseWriter, r *http.Request) {
	arbit(s, w, r, false)
}

func (s *site) Reverse(w http.ResponseWriter, r *http.Request) {
	arbit(s, w, r, true)
}

func arbit(s *site, w http.ResponseWriter, r *http.Request, reverse bool) {
	sig := verifiedSignature(r)
	p := s.prices()

	pageName := "Arbitrage"
	if reverse {
		pageName = "Reverse"
	}
	pageVars := genPageNav(s, r, pageName, sig)
	pageVars.ReverseMode = reverse

	var allowlistSellers []string
	allowlistSellersOpt := GetParamFromSig(sig, "ArbitEnabled")

	if allowlistSellersOpt == "ALL" || (DevMode && !SigCheck) {
		allowlistSellers = p.filterSellers(func(info mtgban.ScraperInfo) bool {
			return !info.MetadataOnly
		})
	} else if allowlistSellersOpt != "" {
		allowlistSellers = strings.Split(allowlistSellersOpt, ",")
	}
	// No store only the price API serves is a source, whatever the grant says
	allowlistSellers = slices.DeleteFunc(slices.Clone(allowlistSellers), Config().apiOnly)

	blocklistVendors := arbitBlockedVendors(sig)

	// The reader's custom buylist is one more vendor to sell to
	var customRules []customBuylistRule
	canUploadCustom, _ := strconv.ParseBool(GetParamFromSig(sig, "UploadCustom"))
	if !reverse && (canUploadCustom || (DevMode && !SigCheck)) {
		customRules = withCustomEditions(r, readCustomBuylistRules(r))
	}

	// So are the median sale and the market price of the cards running low, for
	// a reader the recent sales show to
	var recent salesvelocity.Markets
	var runningLow map[string]salesvelocity.LowStock
	if !reverse && canSeeSales(sig) {
		recent = recentSales.Markets()
		runningLow = runningLowSupply.Snapshot().RunningLow(salesVelocityStore.Snapshot(), time.Now())
	}

	if r.FormValue("page") == "options" {
		http.Redirect(w, r, r.URL.Path+"?settings=1", http.StatusFound)
		return
	}
	cookieName := "ArbitVendorsList"
	if reverse {
		cookieName = "ReverseVendorsList"
	}

	filters := strings.Split(readCookie(r, cookieName), ",")
	for _, code := range filters {
		if !slices.Contains(blocklistVendors, code) {
			blocklistVendors = append(blocklistVendors, code)
		}
	}

	start := time.Now()

	s.scraperCompare(w, r, p, pageVars, allowlistSellers, blocklistVendors, scraperCompareOpts{
		AllResults:      true,
		CustomBuylist:   customRules,
		RecentSales:     recent,
		RunningLow:      runningLow,
		ExcludedVendors: nonEmpty(filters),
	})

	user := GetParamFromSig(sig, "UserEmail")
	msg := fmt.Sprintf("Request by %s took %v", user, time.Since(start))
	UserNotify("arbit", msg)
	LogPages["Arbitrage"].Println(msg)
}

func (s *site) Global(w http.ResponseWriter, r *http.Request) {
	sig := verifiedSignature(r)
	p := s.prices()

	pageVars := genPageNav(s, r, "Global", sig)
	pageVars.GlobalMode = true

	anyEnabledOpt := GetParamFromSig(sig, "AnyEnabled")
	anyEnabled, _ := strconv.ParseBool(anyEnabledOpt)

	anyExperimentOpt := GetParamFromSig(sig, "AnyExperimentsEnabled")
	anyExperiment, _ := strconv.ParseBool(anyExperimentOpt)

	anySpreadOpt := GetParamFromSig(sig, "AnySpread")
	anySpread, _ := strconv.ParseBool(anySpreadOpt)

	anyEnabled = anyEnabled || (DevMode && !SigCheck)
	anyExperiment = anyExperiment || (DevMode && !SigCheck)
	anySpread = anySpread || (DevMode && !SigCheck)

	// The "menu" section, the store bought from
	allowlistSellers := p.filterSellers(func(info mtgban.ScraperInfo) bool {
		if Config().apiOnly(info.Shorthand) || !comparableSeller(info) {
			return false
		}
		if anyEnabled {
			// This is the list of allowed global sellers, minus the ones blocked from search
			return slices.Contains(Config().Stores.GlobalAllowList, info.Shorthand) &&
				(anyExperiment || !slices.Contains(Config().Stores.SearchRetailBlockList, info.Shorthand))
		}
		// These are hardcoded to provide a preview of the tool
		return info.Shorthand == "TCGMarket" || info.Shorthand == "MKMTrend"
	})

	// The "Jump to" section, the probe
	blocklistVendors := globalProbeBlocklist(p)

	if r.FormValue("page") == "options" {
		http.Redirect(w, r, r.URL.Path+"?settings=1", http.StatusFound)
		return
	}

	cookieName := "GlobalVendorsList"

	filters := strings.Split(readCookie(r, cookieName), ",")
	for _, code := range filters {
		if !slices.Contains(blocklistVendors, code) {
			blocklistVendors = append(blocklistVendors, code)
		}
	}

	// A sealed index is a section of the sealed stores' pages, and an old
	// link naming it as source lands on the picker, with a note where the
	// picker offers a sealed store
	var note string
	index, found := p.storeSeller(r.FormValue("source"))
	if found && !comparableSeller(index.Info()) {
		r.Form.Del("source")
		sealed := func(code string) bool {
			seller, ok := p.storeSeller(code)
			return ok && seller.Info().SealedMode
		}
		if slices.ContainsFunc(allowlistSellers, sealed) {
			note = p.listedName(index.Info().Shorthand) + " is a section of the sealed stores' pages: pick the store to buy from"
		}
	}

	// The median sale is one more section, for a reader the recent sales
	// show to
	var recent salesvelocity.Markets
	if canSeeSales(sig) {
		recent = recentSales.Markets()
	}

	start := time.Now()

	s.scraperCompare(w, r, p, pageVars, allowlistSellers, blocklistVendors, scraperCompareOpts{
		AllResults:      anyEnabled,
		AnySpread:       anySpread,
		RecentSales:     recent,
		ExcludedVendors: nonEmpty(filters),
		Note:            note,
	})

	user := GetParamFromSig(sig, "UserEmail")
	msg := fmt.Sprintf("Request by %s took %v", user, time.Since(start))
	UserNotify("global", msg)
	LogPages["Global"].Println(msg)
}

// scraperCompareOpts gates the behavior of scraperCompare for its three
// callers (Arbit, Reverse, Global). Replaces the previous positional
// `flags ...bool` whose meaning was decoded from flags[0]/[1]/[2] inside
// the function and required reading the body to understand each call.
type scraperCompareOpts struct {
	AllResults bool // false caps the result list (MaxArbitResults, or MaxResultsGlobalLimit in global mode)
	AnySpread  bool // lower Global's spread floor to MinSpreadGlobalPro

	// The reader's custom buylist rules, compared against as a vendor;
	// none without a rule
	CustomBuylist []customBuylistRule

	// The sales whose median is compared against as a vendor, zero for none
	RecentSales salesvelocity.Markets

	// The cards running low, compared against their market price as a vendor;
	// none for a reader the sales are hidden from
	RunningLow map[string]salesvelocity.LowStock

	// Stores the reader's hidden-stores cookie names, for the count
	ExcludedVendors int

	// What the landing says beside the store picker, empty for nothing
	Note string
}

// fillCarts gives the section its cart buttons for the page: the store
// bought at is the section's on reverse, as scraperCompare picks its
// seller, and Global sells nowhere.
func (entry *Arbitrage) fillCarts(p *prices, pageVars *PageVars) {
	buyKey, sellKey := pageVars.ScraperShort, entry.Key
	if pageVars.ReverseMode {
		buyKey, sellKey = entry.Key, pageVars.ScraperShort
	}
	entry.BuyCart = cartLoadForArbit(p, buyKey, false, entry.Arbit)
	if !pageVars.GlobalMode {
		entry.SellCart = cartLoadForArbit(p, sellKey, true, entry.Arbit)
	}
}

// hasNoQty tells whether a table has no quantity column: a store keeping no
// quantities, but for TCGplayer Direct's own stock on reverse, where its
// copies are the table's.
func hasNoQty(scraper mtgban.Scraper, reverseMode bool) bool {
	_, stocked := scraper.(*directStockSeller)
	if reverseMode && stocked && tcgDirectSnapshot(time.Now()) != nil {
		return false
	}
	return scraper.Info().MetadataOnly || scraper.Info().NoQuantityInventory
}

// suspectPriceFor answers the price on a row that one overpriced TCG Direct
// listing can inflate, and nil where the page shows no such price.
//
// Which price it is depends on the page. Global compares against the reference
// seller's own listing, the only mode that fills ReferenceEntry at all. Reverse
// never sees that listing directly, but TCG Direct (net) derives its buy price
// from it, so a single overpriced Direct listing reaches the page as an offer
// to buy.
//
// The derived price is the same price wherever it is shown, so the side it
// arrives on is what names it rather than the page: reverse reads it off the
// source, and arbit off the vendor whose table it is. Keying on the source
// alone left it unwarned on every arbit page, which is where most of it is
// read - one Scrap Trawler offering $23934.02 against a $483.56 listing, and
// a Mox Pearl offering $6941.24 on the pages of five separate sellers.
func suspectPriceFor(globalMode, reverseMode bool, sourceShort, scraperShort string) func(mtgban.ArbitEntry) float64 {
	switch {
	case globalMode && scraperShort == "TCGDirect":
		return func(res mtgban.ArbitEntry) float64 {
			return res.ReferenceEntry.Price
		}
	case reverseMode && sourceShort == "TCGDirectNet":
		return func(res mtgban.ArbitEntry) float64 {
			return res.BuylistEntry.BuyPrice
		}
	case !globalMode && !reverseMode && scraperShort == "TCGDirectNet":
		return func(res mtgban.ArbitEntry) float64 {
			return res.BuylistEntry.BuyPrice
		}
	}
	return nil
}

// gradedLast moves the sections of the graded stores after the raw ones,
// each keeping its order.
func gradedLast(arb []Arbitrage, graded []string) {
	slices.SortStableFunc(arb, func(a, b Arbitrage) int {
		gradedA, gradedB := slices.Contains(graded, a.Key), slices.Contains(graded, b.Key)
		switch {
		case gradedA == gradedB:
			return 0
		case gradedA:
			return 1
		}
		return -1
	})
}

// comparableSeller reports whether a seller can be bought from, as Global's
// source and Reverse's sections are: a sealed index prices nothing anyone
// can buy.
func comparableSeller(info mtgban.ScraperInfo) bool {
	return !info.SealedMode || !info.MetadataOnly
}

// customBuylistVendor is the reader's custom buylist as a vendor: each
// card at the first rule's rate whose reference prices it, for the cards
// one seller sells, built for one request.
type customBuylistVendor struct {
	info    mtgban.ScraperInfo
	buylist mtgban.BuylistRecord
}

func (v *customBuylistVendor) Load(context.Context) error    { return nil }
func (v *customBuylistVendor) Info() mtgban.ScraperInfo      { return v.info }
func (v *customBuylistVendor) Buylist() mtgban.BuylistRecord { return v.buylist }

// newCustomBuylistVendor prices the cards seller sells by the first rule
// that pays for each, the sealed rules when seller trades sealed, or nil
// when none of them has its reference loaded.
func newCustomBuylistVendor(b *matcher.Backend, p *prices, rules []customBuylistRule, seller mtgban.Seller) *customBuylistVendor {
	sealed := seller.Info().SealedMode
	shorthand := customStore
	if sealed {
		shorthand = customSealedStore
	}
	refs := slices.DeleteFunc(customBuylistRefs(p, rules), func(ref customBuylistRef) bool {
		_, err := p.sellerInventory(ref.rule.seller)
		return err != nil || ref.rule.sealed != sealed
	})
	if len(refs) == 0 {
		return nil
	}

	buylist := mtgban.BuylistRecord{}
	releasedBy := time.Now().Add(-customBuylistMinAge)
	for cardID := range seller.Inventory() {
		co, err := b.GetUUID(cardID)
		if err != nil || customBuylistSkips(b, co, releasedBy) {
			continue
		}
		for _, ref := range refs {
			if !ref.rule.covers(co) {
				continue
			}
			// An index files its one price under whatever grade its scraper
			// uses, so it buys at NM only
			entries := customBuylistEntries(ref.reference(cardID), ref.rule.at(co), ref.isIndex)
			if len(entries) > 0 {
				buylist[cardID] = entries
				break
			}
		}
	}

	return &customBuylistVendor{
		info: mtgban.ScraperInfo{
			Name:       "Custom Buylist",
			Shorthand:  shorthand,
			SealedMode: sealed,
		},
		buylist: buylist,
	}
}

// runningLowMinAge is how long a card has to have been out before it counts as
// running low: a new set's prices mostly fall while its supply settles.
const runningLowMinAge = 120 * 24 * time.Hour

// runningLowSkipSets are the editions Running Low leaves out: 30th Anniversary
// Edition, its tokens too, and the World Championship Decks.
var runningLowSkipSets = append([]string{"30A", "T30A"}, wcSets...)

// newRunningLowVendor buys the cards of low that seller sells at their market
// price, NM alone, which is what that price is of. Oversized cards, promo
// packs, prereleases and runningLowSkipSets are left out. It is nil with none,
// or for a seller of sealed or slabs.
func newRunningLowVendor(b *matcher.Backend, p *prices, low map[string]salesvelocity.LowStock, seller mtgban.Seller) mtgban.Vendor {
	info := seller.Info()
	market, err := p.sellerInventory("TCGMarket")
	if err != nil || info.SealedMode || info.GradedMode {
		return nil
	}
	rule := EntryRule{SkipSets: runningLowSkipSets, SkipOversized: true, ReleasedBy: time.Now().Add(-runningLowMinAge)}
	inventory := seller.Inventory()
	buylist := mtgban.BuylistRecord{}
	for cardID := range low {
		if len(inventory[cardID]) == 0 || len(market[cardID]) == 0 || unpriced(market[cardID][0].Price) {
			continue
		}
		co, err := b.GetUUID(cardID)
		if err != nil || rule.skips(b, co) ||
			co.HasPromoType(magic.PromoTypePromoPack) || co.HasPromoType(magic.PromoTypePrerelease) {
			continue
		}
		buylist[cardID] = []mtgban.BuylistEntry{{Conditions: mtgban.NM, BuyPrice: market[cardID][0].Price}}
	}
	if len(buylist) == 0 {
		return nil
	}
	return mtgban.NewVendorFromBuylist(buylist, mtgban.ScraperInfo{
		Name:      "Running Low",
		Shorthand: salesvelocity.RunningLowStore,
	})
}

// customBuylistEntries is what the rule pays for one card: the reference's
// best price of each grade at the rate, NM first as Arbit reads it. The
// minimum price gates the card on its best price, and a card the reference
// lists no NM copy of is not bought.
func customBuylistEntries(inventory []mtgban.InventoryEntry, rule customBuylistRule, isIndex bool) []mtgban.BuylistEntry {
	var entries []mtgban.BuylistEntry
	for _, entry := range inventory {
		if unpriced(entry.Price) {
			continue
		}
		grade := entry.Conditions
		if isIndex {
			grade = mtgban.NM
		}
		if len(entries) == 0 && (grade != mtgban.NM || entry.Price < rule.minPrice) {
			return nil
		}
		if slices.ContainsFunc(entries, func(e mtgban.BuylistEntry) bool { return e.Conditions == grade }) {
			continue
		}
		entries = append(entries, mtgban.BuylistEntry{
			Conditions: grade,
			BuyPrice:   entry.Price * rule.rate,
		})
		if isIndex {
			break
		}
	}
	return entries
}

func (s *site) scraperCompare(w http.ResponseWriter, r *http.Request, p *prices, pageVars PageVars, allowlistSellers []string, blocklistVendors []string, cmp scraperCompareOpts) {
	start := time.Now()
	ds := s.datastore()
	r.ParseForm()
	b := ds.backend

	limitedResults := !cmp.AllResults

	offer := newArbitOffer(ds)
	savedCookie := arbitSavedCookie(pageVars.GlobalMode)
	state := requestArbitState(r.Form, readCookie(r, savedCookie), offer)
	sorting := state.Sort
	if sorting == "" {
		sorting = DefaultSortingOption
	}

	source, message := arbitSource(r, p, pageVars.ReverseMode, pageVars.GlobalMode, allowlistSellers, blocklistVendors)

	if message != "" {
		pageVars.Title = "Errors have been made"
		pageVars.ErrorMessage = message

		render(w, "arbit.html", pageVars)
		return
	}

	// Set up menu bar, by selecting which scrapers should be selectable as source
	menuScrapers := arbitMenuScrapers(p, pageVars.ReverseMode, allowlistSellers, blocklistVendors)

	// Populate the menu bar with the pool selected above
	fillArbitMenu(&pageVars, r, p, state, source, menuScrapers)

	if source == nil {
		if limitedResults {
			pageVars.InfoMessage = "Increase your tier to discover more cards and more markets!"
		}
		if cmp.Note != "" {
			pageVars.InfoMessage = cmp.Note
		}

		if countArbit(r) {
			observeFacts(r, p, arbitFacts(readArbitRun(r, pageVars, cmp, state, arbitMode{}, nil, sorting, start)))
		}
		render(w, "arbit.html", pageVars)
		return
	}

	pageVars.ScraperShort = source.Info().Shorthand
	pageVars.StoreNames = p.storeNames()
	pageVars.SealedSource = p.isSealedScraper(source.Info().Shorthand)

	pageVars.Arb = []Arbitrage{}
	pageVars.Metadata = map[string]GenericCard{}

	mode := arbitMode{
		Global:    pageVars.GlobalMode,
		Reverse:   pageVars.ReverseMode,
		Sealed:    source.Info().SealedMode,
		AnySpread: cmp.AnySpread,
	}
	// A preview draws its sample at the page's defaults, the reader's
	// limits applying only within it
	engineState := state
	if limitedResults && mode.Global {
		engineState = state.unbounded()
	}
	opts, rows := engineState.apply(b, p, mode)
	view := newArbitView(engineState, mode)
	readerRows := arbitRowFilter{limits: state.limits(mode), global: mode.Global}
	applied := state.applied(mode)

	query := state.values()
	query.Del("sort")
	pageVars.ArbitQuery = query.Encode()
	pageVars.ArbitBar = newArbitBar(state, mode, offer, b, p, source.Info().Shorthand)
	pageVars.ArbitBar.Open = readCookie(r, "ArbitFiltersOpen") == "1"
	pageVars.ArbitCookie = savedCookie

	preferFlavor := readSearchMiscOpts(r).has("preferFlavor")

	// The sealed rows here carry the same link into a product's contents as
	// the search results do, so they follow the same setting.
	pageVars.SealedContents = sealedContentsPref(readCookie(r, "SearchSealedContents"))

	pageVars.DirectStockNote = tcgDirectStockNote()

	// The pool of scrapers that source will be compared against
	scrapers := arbitPool(b, p, mode, cmp, source)

	// The grades the reader dropped, which TCGDirect's own below must not
	// carry over to the scrapers after it.
	conditions := opts.Conditions
	for _, scraper := range scrapers {
		if scraper.Info().Shorthand == source.Info().Shorthand {
			continue
		}
		if slices.Contains(blocklistVendors, scraper.Info().Shorthand) {
			continue
		}

		// An index price is a statistic, not an offer, and reverse buys from
		// the scraper side: where an index has no supply to average it
		// reports a fraction of a cent, and dividing a real buy price by that
		// puts every such row above every real listing on the page. Global
		// keeps them, since there the index is the reference the probe is
		// measured against rather than a side of the trade
		if applied["tradable"] && scraper.Info().MetadataOnly {
			continue
		}

		// Set custom scraper options
		opts.Conditions = conditions
		if pageVars.GlobalMode && scraper.Info().Shorthand == "TCGDirect" {
			opts.Conditions = slices.Clone(conditions)
			for _, grade := range BadConditions {
				if !slices.Contains(opts.Conditions, grade) {
					opts.Conditions = append(opts.Conditions, grade)
				}
			}
		}

		// A Global section may run at limits and toggles of its own
		section := sectionMode(mode, scraper)
		engineOpts, engineRows, shownRows, sectionView := opts, rows, readerRows, view
		if section != mode {
			engineOpts, engineRows = engineState.apply(b, p, section)
			sectionView = newArbitView(engineState, section)
			shownRows = arbitRowFilter{limits: state.limits(section), global: true}
		}

		// The side whose copies a row buys: the source but on Reverse
		seller := source
		if pageVars.ReverseMode {
			seller = scraper
		}
		var arbit []mtgban.ArbitEntry
		for _, res := range p.arbitRows(b, sectionView, engineOpts, source, scraper) {
			if engineRows.keep(res, seller.Info().NoQuantityInventory) {
				arbit = append(arbit, res)
			}
		}
		if !pageVars.GlobalMode && seller.Info().Shorthand == tcgDirectStore {
			arbit = rankDirectAsOneCopy(arbit, engineRows.limits.MinProf)
		}
		if len(arbit) == 0 {
			continue
		}

		// For Global, drop results before sorting, to add some extra
		// variance; the held rows come in one order, so shuffle the copy
		if pageVars.GlobalMode {
			rand.Shuffle(len(arbit), func(i, j int) {
				arbit[i], arbit[j] = arbit[j], arbit[i]
			})
		}
		if pageVars.GlobalMode && limitedResults {
			arbit = previewSample(arbit, shownRows, seller.Info().NoQuantityInventory)
			if len(arbit) == 0 {
				continue
			}
		} else if pageVars.GlobalMode && len(arbit) > MaxResultsGlobal {
			arbit = arbit[:MaxResultsGlobal]
		}

		suspectPrice := suspectPriceFor(pageVars.GlobalMode, pageVars.ReverseMode,
			source.Info().Shorthand, scraper.Info().Shorthand)

		// The same option drops the derived buy prices the market contradicts.
		// "only Legit" cannot reach them: it filters through CustomPriceFilter,
		// which only ever sees the seller's side of the trade. Nor can it reach
		// a Global comparison's reference price because
		// Mismatch hands the filter the probe's entry rather than the
		// reference's: the TCGDirect price it vetted is the reference there,
		// and a Direct listing above twice the market passed. Both are dropped
		// here, on the price suspectPriceFor names for the mode.
		if suspectPrice != nil && (applied["tradable"] || applied["legit"]) {
			tcgMarket, _ := p.sellerInventory("TCGMarket")
			arbit = slices.DeleteFunc(arbit, func(res mtgban.ArbitEntry) bool {
				return invalidDirectIn(tcgMarket, res.CardID, suspectPrice(res))
			})
			if len(arbit) == 0 {
				continue
			}
		}

		simulated := scraper.Info().SealedMode && !section.Unsimulated &&
			scraper.Info().Shorthand != salesvelocity.MedianSalesStore
		sussy := arbitSussy(p, applied, suspectPrice, simulated, arbit)

		// Sort as requested
		less := arbitLess(b, arbit, sorting, pageVars.GlobalMode)
		if less != nil {
			sort.Slice(arbit, func(i, j int) bool { return less(&arbit[i], &arbit[j]) })
		}
		pageVars.SortOption = sorting

		// For Arbit, drop any excessive results after sorting
		if !pageVars.GlobalMode && len(arbit) > MaxArbitResults {
			arbit = arbit[:MaxArbitResults]
		}

		entry := newArbitTable(b, p, mode, cmp, source, scraper, arbit, sussy)
		entry.fillCarts(p, &pageVars)

		pageVars.Arb = append(pageVars.Arb, entry)
		for i := range arbit {
			pageVars.Metadata.add(b, p, arbit[i].CardID, preferFlavor)
		}
	}
	sales, _ := velocityFor(r)
	pageVars.Metadata.fillSales(sales, pageVars.Currency)
	gradedLast(pageVars.Arb, pageVars.GradedStores)

	if len(pageVars.Arb) == 0 {
		pageVars.InfoMessage = "No arbitrage available!"
	}

	fillArbitTitle(&pageVars, p, source)

	if countArbit(r) {
		observeFacts(r, p, arbitFacts(readArbitRun(r, pageVars, cmp, state, mode, source, sorting, start)))
	}
	render(w, "arbit.html", pageVars)
}

// arbitSource is the store the request names as source, or the message
// saying why there is none.
func arbitSource(r *http.Request, p *prices, reverse, global bool, allowlistSellers, blocklistVendors []string) (mtgban.Scraper, string) {
	var source mtgban.Scraper
	var message string

	for k, v := range r.Form {
		switch k {
		case "source":
			// Source can be a Seller or Vendor depending on operation mode
			if reverse {
				if slices.Contains(blocklistVendors, v[0]) {
					log.Println("Unauthorized attempt with", v[0])
					message = "Unknown " + v[0] + " seller"
					break
				}

				vendor, found := p.index.vendor[v[0]]
				if found {
					source = vendor
				}
			} else {
				if !slices.Contains(allowlistSellers, v[0]) {
					log.Println("Unauthorized attempt with", v[0])
					message = "Unknown " + v[0] + " seller"
					break
				}

				seller, found := p.storeSeller(v[0])
				if found {
					source = seller
					// Global prices against Direct; its stock caps no
					// trade there.
					if !global {
						source = withDirectStock(seller)
					}
				}
			}
			if source == nil {
				message = "Unknown " + v[0] + " source"
			}
		}
	}
	return source, message
}

// arbitMenuScrapers is the stores the reader may pick as source, by name.
func arbitMenuScrapers(p *prices, reverse bool, allowlistSellers, blocklistVendors []string) []mtgban.Scraper {
	var menuScrapers []mtgban.Scraper
	if reverse {
		for _, vendor := range p.vendors {
			if slices.Contains(blocklistVendors, vendor.Info().Shorthand) {
				continue
			}
			menuScrapers = append(menuScrapers, vendor)
		}
	} else {
		for _, seller := range p.storeSellers() {
			if !slices.Contains(allowlistSellers, seller.Info().Shorthand) {
				continue
			}
			menuScrapers = append(menuScrapers, seller)
		}
	}

	// Keep the menu in a stable alphabetical order. The scraper snapshots are
	// kept in load order (updates replace entries in place), so without this the
	// menu follows config order instead of name order.
	sort.SliceStable(menuScrapers, func(i, j int) bool {
		return strings.ToLower(p.listedName(menuScrapers[i].Info().Shorthand)) <
			strings.ToLower(p.listedName(menuScrapers[j].Info().Shorthand))
	})
	return menuScrapers
}

// fillArbitMenu fills the menu bar with a link to each store, carrying the
// filters asked for.
func fillArbitMenu(pageVars *PageVars, r *http.Request, p *prices, state arbitState, source mtgban.Scraper, menuScrapers []mtgban.Scraper) {
	pageVars.GradedStores = gradedStores(p)
	for _, scraper := range menuScrapers {
		var link string
		if pageVars.GlobalMode {
			link = "/global"
		} else {
			link = "/arbit"
			if pageVars.ReverseMode {
				link = "/reverse"
			}
		}

		nav := NavElem{
			Name:  p.listedName(scraper.Info().Shorthand),
			Short: scraper.Info().Shorthand,
			Link:  link,
		}

		if scraper.Info().SealedMode && !strings.Contains(nav.Name, "Sealed") {
			nav.Name += " Sealed"
		}

		// A store link carries the filters it was asked for, and none where
		// it was asked for none, so the page's defaults still apply there
		v := url.Values{}
		if r.Form.Has(arbitMarker) || !state.isZero() {
			v = state.values()
		}
		v.Set("source", scraper.Info().Shorthand)

		nav.Link += "?" + v.Encode()

		if source != nil && source.Info().Shorthand == scraper.Info().Shorthand {
			nav.Active = true
		}
		pageVars.ExtraNav = append(pageVars.ExtraNav, nav)
	}
}

// arbitPool is the scrapers source is compared against: sellers on Global
// and Reverse, with the median sales on Global, and vendors on Arbit with
// the custom buylist, median sales and the cards running low.
func arbitPool(b *matcher.Backend, p *prices, mode arbitMode, cmp scraperCompareOpts, source mtgban.Scraper) []mtgban.Scraper {
	var scrapers []mtgban.Scraper
	if mode.Global || mode.Reverse {
		for _, seller := range p.storeSellers() {
			// Global compares against a sealed index, Reverse buys from none
			if mode.Reverse && !comparableSeller(seller.Info()) {
				continue
			}

			// Keep categories separate
			if source.Info().SealedMode != seller.Info().SealedMode {
				continue
			}

			// Reverse buys Direct's own stock.
			if mode.Reverse {
				seller = withDirectStock(seller)
			}
			scrapers = append(scrapers, seller)
		}

		if mode.Global {
			medianSales := cmp.RecentSales.MedianSalesVendor(source.(mtgban.Seller))
			if medianSales != nil {
				scrapers = append(scrapers, medianSales)
			}
		}
	} else {
		for _, vendor := range p.vendors {
			if source.Info().SealedMode != vendor.Info().SealedMode {
				continue
			}

			scrapers = append(scrapers, vendor)
		}

		if len(cmp.CustomBuylist) > 0 {
			custom := newCustomBuylistVendor(b, p, cmp.CustomBuylist, source.(mtgban.Seller))
			if custom != nil {
				scrapers = append(scrapers, custom)
			}
		}

		medianSales := cmp.RecentSales.MedianSalesVendor(source.(mtgban.Seller))
		if medianSales != nil {
			scrapers = append(scrapers, medianSales)
		}

		runningLow := newRunningLowVendor(b, p, cmp.RunningLow, source.(mtgban.Seller))
		if runningLow != nil {
			scrapers = append(scrapers, runningLow)
		}
	}
	return scrapers
}

// arbitSussy is the price each row whose price is suspect is flagged with,
// by card: the TCG Market price beside a doubtful Direct one, or, where the
// section's price is simulated, the spread of a sealed product's contents.
func arbitSussy(p *prices, applied map[string]bool, suspectPrice func(mtgban.ArbitEntry) float64, simulated bool, arbit []mtgban.ArbitEntry) map[string]float64 {
	var sussy map[string]float64
	if !applied["legit"] && !applied["tradable"] && suspectPrice != nil {
		sussy = map[string]float64{}

		tcgMarket, _ := p.sellerInventory("TCGMarket")
		for _, res := range arbit {
			isSussy := invalidDirectIn(tcgMarket, res.CardID, suspectPrice(res))
			if isSussy {
				sussy[res.CardID] = tcgMarketPriceIn(tcgMarket, res.CardID)
			}
		}
	}
	if !applied["stable"] && simulated {
		sussy = map[string]float64{}

		for _, res := range arbit {
			iqr := getTCGSimulationIQR(p, res.CardID)
			if iqr > 150 {
				sussy[res.CardID] = iqr
			}
		}
	}
	return sussy
}

// newArbitTable is the table of one scraper's rows against source: its
// name, credit, the columns it lacks and the tips its rows carry.
func newArbitTable(b *matcher.Backend, p *prices, mode arbitMode, cmp scraperCompareOpts, source, scraper mtgban.Scraper, arbit []mtgban.ArbitEntry, sussy map[string]float64) Arbitrage {
	// The trade credit belongs to whichever side is the vendor: the
	// per-table scraper normally, the shared source in reverse mode
	// (there the scrapers are sellers and the trade-in happens at the
	// source, so its credit policy applies to every table).
	creditInfo := scraper.Info()
	if mode.Reverse {
		creditInfo = source.Info()
	}

	name := p.listedName(scraper.Info().Shorthand)
	if name == "" {
		name = scraper.Info().Name
	}
	entry := Arbitrage{
		Name:             name,
		Key:              scraper.Info().Shorthand,
		Arbit:            arbit,
		HasNoCredit:      creditInfo.CreditMultiplier == 0,
		HasNoQty:         hasNoQty(scraper, mode.Reverse),
		CreditMultiplier: creditInfo.CreditMultiplier,
		SussyList:        sussy,
	}
	_, isCustom := scraper.(*customBuylistVendor)
	if isCustom {
		entry.RuleTip = customBuylistTips(p, cmp.CustomBuylist, scraper.Info().SealedMode)
	}
	if scraper.Info().Shorthand == salesvelocity.MedianSalesStore {
		entry.RuleTip = salesvelocity.MedianSalesTip
		entry.MedianSales = true
		if mode.Global && mode.Sealed {
			// The filter bar shows the page's default, not the section's
			entry.RuleTip += fmt.Sprintf("\nSpread from %g%% by default", arbitDefaults(sectionMode(mode, scraper)).MinSpread)
		} else if mode.Global {
			// The filter bar shows the page's floor, not the section's
			floor, _ := sectionMode(mode, scraper).floors()
			entry.RuleTip += fmt.Sprintf("\nSpread from %g%%", floor)
		} else {
			// The rows are this request's own copies
			for i := range arbit {
				arbit[i].BuylistEntry.URL = salesLink(b, p, arbit[i].CardID, arbit[i].InventoryEntry.Conditions)
			}
		}
	}
	if scraper.Info().Shorthand == salesvelocity.RunningLowStore {
		entry.RuleTip = salesvelocity.RunningLowTip
		entry.Supply = cmp.RunningLow
		// The rows are this request's own copies
		for i := range arbit {
			arbit[i].BuylistEntry.URL = salesLink(b, p, arbit[i].CardID, arbit[i].InventoryEntry.Conditions)
		}
	}
	if mode.Global {
		// The quantity shown is the source's, the copies bought
		entry.HasNoQty = hasNoQty(source, false)
		entry.HasNoCredit = true
		entry.HasNoConds = source.Info().MetadataOnly || source.Info().SealedMode
	} else if source.Info().SealedMode {
		entry.HasNoConds = scraper.Info().MetadataOnly
	}
	return entry
}

// fillArbitTitle names the page after its mode and source.
func fillArbitTitle(pageVars *PageVars, p *prices, source mtgban.Scraper) {
	if pageVars.GlobalMode {
		pageVars.Title = "Market Imbalance in " + p.listedName(source.Info().Shorthand)
	} else {
		pageVars.Title = "Arbitrage"
		if pageVars.ReverseMode {
			pageVars.Title += " towards "
		} else {
			pageVars.Title += " from "
		}
		pageVars.Title += p.listedName(source.Info().Shorthand)
	}
}
