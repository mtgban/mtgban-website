package main

import (
	"context"
	"fmt"
	"log"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/auctionlots"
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
	tracked(jobNewspaper, s.cacheNewspaper)()
	tracked(jobSalesVelocity, s.loadSalesVelocity)()
	if readsManaPoolSales() {
		tracked(jobManaPoolRates, s.loadManaPoolVelocity)()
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

// recentSalesStore holds ADR-0009's recent orders per card. A request reads
// its snapshot once, like the velocity's.
var recentSalesStore = &salesvelocity.RecentStore{}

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

	result, problem := recentSalesStore.Load(ctx, NewNewspaperDB, b, game, time.Now())
	if result != "" || problem != "" {
		backgroundJobs.Report(jobRecentSales, result, problem)
	}
}

// manaPoolSalesStore holds Mana Pool's recent sales per card.
var manaPoolSalesStore = &salesvelocity.RecentStore{}

// recentMarkets is the last load of each marketplace's orders.
func recentMarkets() salesvelocity.Markets {
	return salesvelocity.Markets{TCGplayer: recentSalesStore.Snapshot(), ManaPool: manaPoolSalesStore.Snapshot()}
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

	result, problem := manaPoolSalesStore.LoadManaPool(ctx, NewNewspaperDB, b, time.Now())
	if result != "" || problem != "" {
		backgroundJobs.Report(jobManaPoolSales, result, problem)
	}
}

// liveSetting is an infrastructure key that switches auction houses on by
// game, checked against the site's games, and the note of what the last load
// of the file dropped from it as this build does not know it.
type liveSetting struct {
	rules   salesvelocity.LiveSetting
	dropped atomic.Pointer[string]
}

// auctionSalesLive and auctionLotsLive are the two such keys: the houses
// whose sales come from our crawl, and those built into a seller of bids.
var (
	auctionSalesLive = &liveSetting{rules: salesvelocity.SalesLive()}
	auctionLotsLive  = &liveSetting{rules: auctionlots.Live()}
)

// check refuses a setting that names a game gameMap does not, or a house
// the site does not know.
func (l *liveSetting) check(live map[string][]string) error {
	return l.rules.Check(live, slices.Collect(maps.Values(gameMap)))
}

// checkAdded refuses what the infrastructure file live would add to running,
// the file it replaces, that check refuses.
func (l *liveSetting) checkAdded(live, running map[string][]string) error {
	return l.rules.CheckAdded(live, running, slices.Collect(maps.Values(gameMap)))
}

// known is the part of live, read from path, that check accepts; the rest is
// logged and noted for withDropped, not refused, so a newer build's house or
// game never stops an older site from starting (ADR-0013, decision 6).
func (l *liveSetting) known(path string, live map[string][]string) map[string][]string {
	kept, dropped := l.rules.Known(live, slices.Collect(maps.Values(gameMap)))
	var note string
	if len(dropped) > 0 {
		note = fmt.Sprintf("infrastructure %s: dropped what this build does not know: %s", path, strings.Join(dropped, "; "))
		log.Println(note)
	}
	l.dropped.Store(&note)
	return kept
}

// withDropped is a job's problem with the note of what the infrastructure
// file lost from the key after it, so the job reports it while the file
// holds it.
func (l *liveSetting) withDropped(problem string) string {
	note := ""
	dropped := l.dropped.Load()
	if dropped != nil {
		note = *dropped
	}
	if problem == "" || note == "" {
		return problem + note
	}
	return problem + "; " + note
}

// checkLiveSettings is loadVars' check of the config's own two keys: a bad one
// stops the load naming it, but in dev mode only that key is dropped, as dev
// mode keeps a config that decoded only in part.
func checkLiveSettings(config *ConfigType) error {
	for _, key := range []struct {
		setting *liveSetting
		value   *map[string][]string
	}{{auctionSalesLive, &config.AuctionSalesLive}, {auctionLotsLive, &config.AuctionLotsLive}} {
		err := key.setting.check(*key.value)
		if err == nil {
			continue
		}
		if !DevMode {
			return err
		}
		log.Println(err, "- ignoring", key.setting.rules.Name, "in dev mode")
		*key.value = nil
	}
	return nil
}

// gradedSalesStore holds the slabs' sales, for the Graded page's Last Sold
// column and nothing else (docs/adr/0012-graded-sales.md).
var gradedSalesStore = &salesvelocity.GradedStore{}

// loadGradedSales reads the slabs' sales the newspaper pulls, each house's
// from the one origin auction_sales_live gives it for the game.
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

	live := Infrastructure().AuctionSalesLive[game]
	result, problem := gradedSalesStore.Load(ctx, NewNewspaperDB, b, game, live, time.Now())
	if result != "" || problem != "" {
		backgroundJobs.Report(jobGradedSales, result, auctionSalesLive.withDropped(problem))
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
