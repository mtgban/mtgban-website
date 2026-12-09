package main

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/auctionlots"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

const (
	// auctionLotsSchedule is every 15 minutes, off the matching job's minutes:
	// the lots crawl runs about hourly, so a bid moves only as it saw it.
	auctionLotsSchedule = "7,22,37,52 * * * *"
	// auctionLotsTimeout stops a read that has lost its way; one house's
	// lots are a few hundred to a few thousand rows.
	auctionLotsTimeout = 2 * time.Minute
	// auctionLotsStaleAfter is how old the lots crawl's last sight of a house's
	// open lots may be before the seller is taken down: a crawl that stopped
	// leaves every lot "live" until its end time, with bids frozen at that moment.
	auctionLotsStaleAfter = auctionlots.StaleAfter
)

// auctionLotsLoad is auctionlots.LoadFrom, so a test can stand in for it.
type auctionLotsLoad func(ctx context.Context, src auctionlots.Source, b *matcher.Backend, game matcher.Game,
	gameName string, house auctionlots.House, now time.Time) (mtgban.Seller, time.Time, map[string]int, error)

// auctionLotsJob builds the live lots of each house auction_lots_live names
// for the site's game into a seller, and takes down any other house's. It only
// reads the newspaper, so it runs in dev mode too (ADR-0015).
type auctionLotsJob struct {
	src      auctionlots.Source
	game     matcher.Game
	gameName string
	// datastore is the live backend; live the houses switched on for the game
	// as this build knows them, named the ones the file names, known or not.
	datastore func() *matcher.Backend
	live      func() []string
	named     func() []string
	// heldAt is when the crawl last saw an open lot of the seller served under
	// shorthand, as of its build.
	heldAt  func(shorthand string) (time.Time, bool)
	load    auctionLotsLoad
	install func(mtgban.Seller) error
	remove  func(shorthand string) bool
	now     func() time.Time
	// ctx is the process's: a read that ends because it is cancelled is the
	// server stopping, not the job failing.
	ctx    context.Context
	report func(result, problem string)
	note   func(result string)
	// running is held for a whole run: one at a time.
	running sync.Mutex
	// reported is the problem the last report named, which a pass with nothing
	// else to say reports again only once it changed; held under running.
	reported string
}

// newAuctionLotsJob is the site's lots job, nil, and logging nothing, where
// there is no newspaper connection, the site skips the newspaper, or the game
// has no newspaper name.
func (s *site) newAuctionLotsJob() *auctionLotsJob {
	game := datastoreGame()
	gameName, found := gameMap[game]
	if !found || NewNewspaperDB == nil || SkipNewspaper {
		return nil
	}
	_, named := salesvelocity.AuctionGame(gameName)
	if !named {
		return nil
	}
	return &auctionLotsJob{
		src:       auctionlots.Database{DB: NewNewspaperDB},
		game:      game,
		gameName:  gameName,
		datastore: s.backend,
		live:      func() []string { return Infrastructure().AuctionLotsLive[gameName] },
		named: func() []string {
			return Config().Config.Over(infrastructureFile()).AuctionLotsLive[gameName]
		},
		heldAt:  s.auctionSellerTime,
		load:    auctionlots.LoadFrom,
		install: s.installAuctionSeller,
		remove:  s.removeAuctionSeller,
		now:     time.Now,
		ctx:     ServerContext,
		report:  func(result, problem string) { backgroundJobs.Report(jobAuctionLots, result, problem) },
		note:    func(result string) { backgroundJobs.Note(jobAuctionLots, result) },
	}
}

// run is one scheduled run, one at a time. A datastore that reloads during a
// pass gets one more pass on the new backend, as the matching job's does, and
// none once the server is stopping.
func (j *auctionLotsJob) run() {
	if !j.running.TryLock() {
		j.note("still running")
		return
	}
	defer j.running.Unlock()

	if j.pass() && j.ctx.Err() == nil {
		j.pass()
	}
}

// pass refreshes each house the setting names and takes down the others, on
// the datastore as it is now, reporting once and only when it had a house to
// read or take down, or a problem reported before to clear. It answers whether
// the datastore was replaced meanwhile.
func (j *auctionLotsJob) pass() (replaced bool) {
	b := j.datastore()
	if len(b.GetUUIDs()) == 0 {
		// No datastore yet: its load runs this once it is in.
		return false
	}
	live := j.live()
	var results, problems []string
	named := j.named()
	if len(live) == 0 && len(named) > 0 {
		// The file names houses, none of them known to this build: the
		// drop note says which, but rides on a report only.
		problems = append(problems, fmt.Sprintf("%s names no house this build builds lots for under %s: %s",
			auctionlots.Setting, j.gameName, strings.Join(named, ", ")))
	}
	houses := auctionlots.Houses()
	for _, source := range slices.Sorted(maps.Keys(houses)) {
		house := houses[source]
		if !slices.Contains(live, source) {
			if j.remove(house.Shorthand) {
				results = append(results, house.Name+": taken down, not switched on for "+j.gameName)
			}
			continue
		}
		result, problem := j.refresh(b, house)
		if result != "" {
			results = append(results, result)
		}
		if problem != "" {
			problems = append(problems, problem)
		}
	}
	replaced = j.datastore() != b
	if j.ctx.Err() != nil {
		// The server is stopping: the reads cut short are no problem of the job's.
		return replaced
	}
	problem := auctionLotsLive.withDropped(strings.Join(problems, "; "))
	if len(results) == 0 && len(problems) == 0 {
		if problem == j.reported {
			return replaced
		}
		results = append(results, "no house switched on for "+j.gameName)
	}
	j.report(strings.Join(results, "; "), problem)
	j.reported = problem
	return replaced
}

// refresh reads one house's lots and installs the seller built from them, or
// takes it down (a stale crawl, no lots, a failed read past
// auctionLotsStaleAfter), answering its result line and problem (ADR-0015, 3).
func (j *auctionLotsJob) refresh(b *matcher.Backend, house auctionlots.House) (result, problem string) {
	ctx, cancel := context.WithTimeout(j.ctx, auctionLotsTimeout)
	defer cancel()
	now := j.now()

	seller, read, skipped, err := j.load(ctx, j.src, b, j.game, j.gameName, house, now)
	if err != nil {
		problem = fmt.Sprintf("%s: %v", house.Name, err)
		held, installed := j.heldAt(house.Shorthand)
		if installed && now.Sub(held) > auctionLotsStaleAfter {
			j.remove(house.Shorthand)
			problem += fmt.Sprintf("; taken down, the crawl last saw its open lots at %s, over %s ago", held.UTC().Format(time.RFC3339), auctionLotsStaleAfter)
		}
		return "", problem
	}
	lots := 0
	for _, entries := range seller.Inventory() {
		lots += len(entries)
	}
	left := skippedNote(skipped)

	// Lots the crawl last saw over auctionLotsStaleAfter ago are not read, so
	// a stopped crawl shows as open lots and none returned.
	if !read.IsZero() && now.Sub(read) > auctionLotsStaleAfter {
		j.remove(house.Shorthand)
		return house.Name + ": taken down, the lots crawl is stale", fmt.Sprintf("%s: the lots crawl is stale, it last saw an open lot at %s, over %s ago",
			house.Name, read.UTC().Format(time.RFC3339), auctionLotsStaleAfter)
	}
	if lots == 0 {
		j.remove(house.Shorthand)
		return house.Name + ": no live lots" + left, ""
	}
	err = j.install(seller)
	if err != nil {
		return "", fmt.Sprintf("%s: %v", house.Name, err)
	}
	return fmt.Sprintf("%s: %d lots%s", house.Name, lots, left), ""
}

// skippedNote is the lots left out, by reason, as ", skipped 3 grader, 1 card",
// empty for none.
func skippedNote(skipped map[string]int) string {
	var parts []string
	for _, reason := range slices.Sorted(maps.Keys(skipped)) {
		parts = append(parts, fmt.Sprintf("%d %s", skipped[reason], reason))
	}
	if len(parts) == 0 {
		return ""
	}
	return ", skipped " + strings.Join(parts, ", ")
}
