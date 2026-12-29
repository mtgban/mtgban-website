package main

import (
	"context"
	"database/sql"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/gradedpop"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

// salesVelocityStore holds the loaded sales. A request reads its snapshot once
// and hands it to the row, filters and sort.
var salesVelocityStore = &salesvelocity.Store{}

// manaPoolVelocityStore is salesVelocityStore for Mana Pool's sales.
var manaPoolVelocityStore = &salesvelocity.Store{}

// velocityMarketCookie names the marketplace whose rates a reader puts first,
// velocityManaPool; anything else is the default one.
const (
	velocityMarketCookie = "SalesVelocityMarket"
	velocityManaPool     = "manapool"
)

// velocityLabel names a rate by its marketplace, the default one left out.
func velocityLabel(market salesvelocity.Market) string {
	if market == salesvelocity.ManaPool {
		return "Mana Pool Velocity"
	}
	return "Sales Velocity"
}

// velocityFor is the loaded sales of the marketplace the reader puts first,
// which filters, sorts and every page but search go by, and of the other. The
// default comes first where Mana Pool's are not loaded.
func velocityFor(r *http.Request) (first, other *salesvelocity.Snapshot) {
	defaults, manaPool := salesVelocityStore.Snapshot(), manaPoolVelocityStore.Snapshot()
	if manaPool != nil && readCookie(r, velocityMarketCookie) == velocityManaPool {
		return manaPool, defaults
	}
	return defaults, manaPool
}

// refreshNewspaper reloads what the site reads from the newspaper: its pages,
// then the sales, which load only when the newspaper has a new sale day. Each
// is a job of its own, so the dashboard times them apart and neither panic
// stops the other.
func (s *site) refreshNewspaper() {
	s.queued(jobNewspaper, s.cacheNewspaper)()
	s.queued(jobSalesVelocity, s.loadSalesVelocity)()
	if readsManaPoolSales() {
		s.queued(jobManaPoolRates, s.loadManaPoolVelocity)()
	}
}

// loadSalesVelocity loads the newspaper's last complete sale day once it is new.
func (s *site) loadSalesVelocity() {
	game, found := gameMap[Config().Game]
	if !found || SkipNewspaper || NewNewspaperDB == nil {
		return
	}
	b := s.backend()
	if len(b.GetUUIDs()) == 0 {
		// No datastore yet: its load runs this once it is in.
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	result, problem := salesVelocityStore.Load(ctx, NewNewspaperDB, b, game)
	if result != "" || problem != "" {
		backgroundJobs.Report(jobSalesVelocity, result, problem)
	}
}

// loadManaPoolVelocity loads the newspaper's newest pull of Mana Pool once it is new.
func (s *site) loadManaPoolVelocity() {
	b := s.backend()
	if !readsManaPoolSales() || len(b.GetUUIDs()) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	result, problem := manaPoolVelocityStore.LoadManaPool(ctx, NewNewspaperDB, b, time.Now())
	if result != "" || problem != "" {
		backgroundJobs.Report(jobManaPoolRates, result, problem)
	}
}

// recentSales holds ADR-0009's recent orders per card, Mana Pool's sales and the
// medians of the two. A request reads its Markets once, like the velocity's.
var recentSales = &salesvelocity.RecentSales{}

// loadRecentSales reads the orders the newspaper wrote since the last load, or
// all of them on a new day or datastore.
func (s *site) loadRecentSales() {
	game, found := gameMap[Config().Game]
	if !found || SkipNewspaper || NewNewspaperDB == nil {
		return
	}
	b := s.backend()
	if len(b.GetUUIDs()) == 0 {
		// No datastore yet: its load runs this once it is in.
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	result, problem := recentSales.Load(ctx, NewNewspaperDB, b, game, time.Now())
	if result != "" || problem != "" {
		backgroundJobs.Report(jobRecentSales, result, problem)
	}
}

// readsManaPoolSales says whether this site shows Mana Pool's sales: it sells
// Magic alone.
func readsManaPoolSales() bool {
	return Config().Game == matcher.GameMagic && !SkipNewspaper && NewNewspaperDB != nil
}

// loadManaPoolSales is loadRecentSales for Mana Pool.
func (s *site) loadManaPoolSales() {
	b := s.backend()
	if !readsManaPoolSales() || len(b.GetUUIDs()) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	result, problem := recentSales.LoadManaPool(ctx, NewNewspaperDB, b, time.Now())
	if result != "" || problem != "" {
		backgroundJobs.Report(jobManaPoolSales, result, problem)
	}
}

// runningLowSupply holds the cards whose copies listed are dwindling, for
// Arbitrage's Running Low section (docs/arbit-running-low.md).
var runningLowSupply = &salesvelocity.SupplyStore{}

// readsRunningLow says whether this site has a Running Low section: the rule
// was measured on Magic alone.
func readsRunningLow() bool {
	return Config().Game == matcher.GameMagic && !SkipNewspaper && NewNewspaperDB != nil
}

// loadRunningLow loads the newspaper's last finished scrape once it is new.
func (s *site) loadRunningLow() {
	b := s.backend()
	if !readsRunningLow() || len(b.GetUUIDs()) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	game := gameMap[Config().Game]
	var day sql.NullTime
	err := NewNewspaperDB.QueryRowContext(ctx, tcgListingsDayQuery, game).Scan(&day)
	if err != nil {
		log.Println("running low:", err)
		backgroundJobs.Report(jobRunningLow, "", "cannot read the newspaper: "+err.Error())
		return
	}
	if !day.Valid {
		return
	}
	result, problem := runningLowSupply.Load(ctx, NewNewspaperDB, b, game, day.Time)
	if result != "" || problem != "" {
		backgroundJobs.Report(jobRunningLow, result, problem)
	}
}

// gradedSalesStore holds the slabs' sales, for the Graded page's Last Sold
// column and nothing else (docs/adr/0012-graded-sales.md).
var gradedSalesStore = &salesvelocity.GradedStore{}

// loadGradedSales reads the slabs' sales the newspaper pulls and crawls.
func (s *site) loadGradedSales() {
	game, found := gameMap[Config().Game]
	if !found || SkipNewspaper || NewNewspaperDB == nil {
		return
	}
	b := s.backend()
	if len(b.GetUUIDs()) == 0 {
		// No datastore yet: its load runs this once it is in.
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	result, problem := gradedSalesStore.Load(ctx, NewNewspaperDB, b, game, time.Now())
	if result != "" || problem != "" {
		backgroundJobs.Report(jobGradedSales, result, problem)
	}
}

// gradedPopStore holds the graders' counts, for the Graded page's headings and
// nothing else (docs/adr/0019-graded-population.md).
var gradedPopStore = &gradedpop.Store{}

// loadGradedPop reads the population counts the newspaper pulls of the site's
// game: pokemonpricetracker's on the Pokemon site, then the graders' own.
func (s *site) loadGradedPop() {
	game, found := gameMap[Config().Game]
	if !found || SkipNewspaper || NewNewspaperDB == nil {
		return
	}
	b := s.backend()
	if len(b.GetUUIDs()) == 0 {
		// No datastore yet: its load runs this once it is in.
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	sources := gradedpop.Sources(game, gradedpop.Database{DB: NewNewspaperDB}, gradedpop.Graders{DB: NewNewspaperDB})
	result, problem := gradedPopStore.Load(ctx, game, sources, b, time.Now())
	if result != "" || problem != "" {
		backgroundJobs.Report(jobGradedPop, result, problem)
	}
}

// The Buyers column's two modes, as the SearchBuyersMode cookie stores them.
const (
	buyersBuylist = "buylist"
	buyersSales   = "sales"
)

// buyersMode is the mode the reader chose, else the game's default.
func buyersMode(chosen, gameDefault string) string {
	switch chosen {
	case buyersBuylist, buyersSales:
		return chosen
	}
	if gameDefault == buyersSales {
		return buyersSales
	}
	return buyersBuylist
}

// canSeeSales says whether the reader's signature grants the recent sales.
func canSeeSales(sig string) bool {
	canSales, _ := strconv.ParseBool(GetParamFromSig(sig, "SearchSales"))
	return canSales || (DevMode && !SigCheck)
}

// fillRecentSales sets the Buyers column's mode for the reader and which
// cards have orders, the buylist and none for a reader the sales are hidden
// from. The search draws no sales: the page fetches the panes (third column,
// or the Buyers column's switch where there is no room) from /data/sales/
// once one is on show, so no mode costs a search.
func fillRecentSales(v *SearchVars, recent salesvelocity.Markets, r *http.Request, sig string, keys []string) {
	v.CanSales = canSeeSales(sig)
	v.BuyersMode = buyersBuylist
	if !v.CanSales {
		return
	}
	v.BuyersMode = buyersMode(readCookie(r, "SearchBuyersMode"), Config().SearchBuyersDefault)
	v.HasSales = map[string]bool{}
	for _, cardID := range keys {
		if recent.Has(cardID) {
			v.HasSales[cardID] = true
		}
	}
}

// checkNewspaperSales reports on the job's row when the newspaper's sales pull
// looks signed out or stopped, which checkJobHealth then announces.
func checkNewspaperSales() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	result, problem := salesvelocity.CheckPull(ctx, NewNewspaperDB)
	backgroundJobs.Report(jobNewspaperSales, result, problem)
}

// cardFilterVelocity keeps the cards whose rate passes the comparison name ends
// with, and skips one with no data, which is not the same as selling none.
func cardFilterVelocity(name string, sales *salesvelocity.Snapshot, limit float64, co *matcher.CardObject) bool {
	v, found := sales.For(co.UUID)
	if !found {
		return true
	}
	// Read at the tenth the row prints, and under 0.1, which it prints as
	// "<0.1/day", as it is.
	rate := v.PerDay(salesvelocity.Window)
	if rate >= 0.1 {
		rate = math.Round(rate*10) / 10
	}
	return !compared(name, compareCents(rate, limit))
}

// A velocity filter or is:lastsold parses locked and a locked one matches
// nothing, so no way into the parser reveals which cards sell without having
// read the reader's tier.
const (
	lockedFilterPrefix = "locked_"
	lockedVelocityName = lockedFilterPrefix + "velocity_"
	lockedLastSold     = lockedFilterPrefix + "lastsold"
)

// unlockVelocity opens a query's velocity filters, those in its pools too, for
// a handler that checked the reader's signature, to judge cards by sales.
func unlockVelocity(filters []FilterElem, sales *salesvelocity.Snapshot) {
	for i := range filters {
		if filters[i].Pool != nil {
			unlockVelocity(filters[i].Pool.CardFilters, sales)
		}
		if strings.HasPrefix(filters[i].Name, lockedVelocityName) {
			filters[i].Name = strings.TrimPrefix(filters[i].Name, lockedFilterPrefix)
		}
		filters[i].Sales = sales
	}
}

// unlockLastSold opens a query's is:lastsold filters, those in its pools too,
// for the Graded page of a reader who may see the slabs' sales.
func unlockLastSold(filters []FilterElem, sales *salesvelocity.GradedSnapshot) {
	for i := range filters {
		if filters[i].Pool != nil {
			unlockLastSold(filters[i].Pool.CardFilters, sales)
		}
		if filters[i].Name == lockedLastSold {
			filters[i].Name = "lastsold"
			filters[i].Graded = sales
		}
	}
}

// lockedVelocity reports whether a query holds a velocity filter still locked.
func lockedVelocity(filters []FilterElem) bool {
	return lockedFilter(filters, func(name string) bool { return strings.HasPrefix(name, lockedVelocityName) })
}

// lockedLastSoldFilter reports whether a query holds is:lastsold still locked.
func lockedLastSoldFilter(filters []FilterElem) bool {
	return lockedFilter(filters, func(name string) bool { return name == lockedLastSold })
}

// lockedFilter reports whether a query, its pools included, holds a filter
// whose name is one locked says is.
func lockedFilter(filters []FilterElem, locked func(string) bool) bool {
	for i := range filters {
		if locked(filters[i].Name) {
			return true
		}
		if filters[i].Pool != nil && lockedFilter(filters[i].Pool.CardFilters, locked) {
			return true
		}
	}
	return false
}
