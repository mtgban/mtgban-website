package main

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

// salesVelocityStore holds the loaded sales. A request reads its snapshot once
// and hands it to the row, filters and sort.
var salesVelocityStore = &salesvelocity.Store{}

// refreshNewspaper reloads what the site reads from the newspaper: its pages,
// then the sales, which load only when the newspaper has a new sale day. Each
// is a job of its own, so the dashboard times them apart and neither panic
// stops the other.
func (s *site) refreshNewspaper() {
	tracked(jobNewspaper, s.cacheNewspaper)()
	tracked(jobSalesVelocity, s.loadSalesVelocity)()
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

// recentSalesStore holds TCGplayer's recent orders per card. A request reads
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

// checkAuctionSalesLive refuses an auction_sales_live a config or the
// infrastructure file sets that names a game gameMap does not, or a house
// the site does not know.
func checkAuctionSalesLive(live map[string][]string) error {
	return salesvelocity.CheckAuctionSalesLive(live, slices.Collect(maps.Values(gameMap)))
}

// knownAuctionSalesLive is the part of live checkAuctionSalesLive accepts,
// and a line for each entry it drops.
func knownAuctionSalesLive(live map[string][]string) (map[string][]string, []string) {
	return salesvelocity.KnownAuctionSalesLive(live, slices.Collect(maps.Values(gameMap)))
}

// checkAddedAuctionSalesLive refuses what the infrastructure file live would
// add to running, the file it replaces, that checkAuctionSalesLive refuses.
func checkAddedAuctionSalesLive(live, running map[string][]string) error {
	return salesvelocity.CheckAddedAuctionSalesLive(live, running, slices.Collect(maps.Values(gameMap)))
}

// auctionSalesLiveDropped is what the last load of the infrastructure file
// dropped from its auction_sales_live as this build does not know it, nil or
// empty when nothing.
var auctionSalesLiveDropped atomic.Pointer[string]

// auctionSalesLiveDroppedNote is auctionSalesLiveDropped's note, empty when
// nothing was dropped.
func auctionSalesLiveDroppedNote() string {
	note := auctionSalesLiveDropped.Load()
	if note == nil {
		return ""
	}
	return *note
}

// withAuctionSalesLiveDropped is a graded load's problem with the note of
// what the infrastructure file's auction_sales_live lost after it, so the
// job reports it while the file holds it.
func withAuctionSalesLiveDropped(problem string) string {
	note := auctionSalesLiveDroppedNote()
	if problem == "" || note == "" {
		return problem + note
	}
	return problem + "; " + note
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
		backgroundJobs.Report(jobGradedSales, result, withAuctionSalesLiveDropped(problem))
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
func fillRecentSales(v *SearchVars, recent *salesvelocity.RecentSnapshot, r *http.Request, sig string, keys []string) {
	v.CanSales = canSeeSales(sig)
	v.BuyersMode = buyersBuylist
	if !v.CanSales {
		return
	}
	v.BuyersMode = buyersMode(readCookie(r, "SearchBuyersMode"), Config().SearchBuyersDefault)
	v.HasSales = map[string]bool{}
	for _, cardID := range keys {
		_, found := recent.For(cardID)
		if found {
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

// cardFilterVelocityGreaterThan skips a card selling at most the rate asked,
// and one with no data, which is not the same as selling none.
func cardFilterVelocityGreaterThan(sales *salesvelocity.Snapshot, limit float64, co *matcher.CardObject) bool {
	v, found := sales.For(co.UUID)
	if !found {
		return true
	}
	return v.PerDay(salesvelocity.Window) <= limit
}

// cardFilterVelocityLessThan skips a card selling at least the rate asked, and
// one with no data.
func cardFilterVelocityLessThan(sales *salesvelocity.Snapshot, limit float64, co *matcher.CardObject) bool {
	v, found := sales.For(co.UUID)
	if !found {
		return true
	}
	return v.PerDay(salesvelocity.Window) >= limit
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
