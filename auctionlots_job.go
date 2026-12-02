package main

import (
	"context"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	// auctionLotsStaleAfter is how old the lots crawl's last sight of a house
	// may be before the seller is taken down: a crawl that stopped leaves
	// every lot "live" until its end time, with bids frozen at that moment.
	auctionLotsStaleAfter = 12 * time.Hour
)

// checkAuctionLotsLive checks the auction_lots_live setting: the houses whose
// live lots the site builds into a seller, by game.
func checkAuctionLotsLive(live map[string][]string) error {
	return auctionlots.CheckLive(live, slices.Collect(maps.Values(gameMap)))
}

// checkAuctionLotsLiveSetting is loadVars' check of the config's own
// auction_lots_live: a bad one stops the load naming it, but in dev mode only
// the key is dropped, as auction_sales_live's is, and no seller is built.
func checkAuctionLotsLiveSetting(config *ConfigType) error {
	err := checkAuctionLotsLive(config.AuctionLotsLive)
	if err == nil {
		return nil
	}
	if !DevMode {
		return err
	}
	log.Println(err, "- ignoring auction_lots_live in dev mode")
	config.AuctionLotsLive = nil
	return nil
}

// knownAuctionLotsLive is the part of live checkAuctionLotsLive accepts, and a
// line for each entry it drops.
func knownAuctionLotsLive(live map[string][]string) (map[string][]string, []string) {
	return auctionlots.KnownLive(live, slices.Collect(maps.Values(gameMap)))
}

// checkAddedAuctionLotsLive refuses what the infrastructure file live would
// add to running, the file it replaces, that checkAuctionLotsLive refuses.
func checkAddedAuctionLotsLive(live, running map[string][]string) error {
	return auctionlots.CheckAddedLive(live, running, slices.Collect(maps.Values(gameMap)))
}

// auctionLotsLiveDropped is what the last load of the infrastructure file
// dropped from its auction_lots_live as this build does not know it, nil or
// empty when nothing.
var auctionLotsLiveDropped atomic.Pointer[string]

// auctionLotsLiveDroppedNote is auctionLotsLiveDropped's note, empty when
// nothing was dropped.
func auctionLotsLiveDroppedNote() string {
	note := auctionLotsLiveDropped.Load()
	if note == nil {
		return ""
	}
	return *note
}

// withAuctionLotsLiveDropped is a run's problem with the note of what the
// infrastructure file's auction_lots_live lost after it, so the job reports it
// while the file holds it.
func withAuctionLotsLiveDropped(problem string) string {
	note := auctionLotsLiveDroppedNote()
	if problem == "" || note == "" {
		return problem + note
	}
	return problem + "; " + note
}

// auctionLotsLoad is auctionlots.LoadFrom, so a test can stand in for it.
type auctionLotsLoad func(ctx context.Context, src auctionlots.Source, b *matcher.Backend, game matcher.Game,
	gameName string, house auctionlots.House, now time.Time) (mtgban.Seller, time.Time, map[string]int, error)

// auctionLotsJob builds each auction house's live lots into a seller, for the
// houses auction_lots_live names for the site's game, and takes down the seller
// of any other house. It only reads the newspaper database, through
// NewNewspaperDB, and so runs wherever that connection is: dev mode included,
// where the scheduler does not run and a datastore load starts it once, as it
// does the graded sales (docs/adr/0015-auction-lots-seller.md).
type auctionLotsJob struct {
	src      auctionlots.Source
	game     matcher.Game
	gameName string
	// datastore is the live backend; live the houses switched on for the game
	// as this build knows them, named the ones the file names, known or not.
	datastore func() *matcher.Backend
	live      func() []string
	named     func() []string
	// heldAt is when the lots of the seller served under shorthand were read.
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
	// running is held for a whole run: one at a time, the site's.
	running *sync.Mutex
}

// newAuctionLotsJob is the site's lots job, nil where it does not exist: no
// newspaper connection, a site that skips the newspaper, or a game with no
// newspaper name to read lots under. A site without the job logs nothing
// about it.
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
		running: &s.lotsMu,
	}
}

// run is one scheduled run. A datastore that reloads during a pass is gone
// round once more on the new backend, before the guard is released, as the
// matching job does: the entries of the first pass were resolved against the
// old datastore, and the load that replaced it found the guard held. Never more
// than two passes, and none once the server is stopping.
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
// read or take down. It answers whether the datastore was replaced meanwhile.
func (j *auctionLotsJob) pass() (replaced bool) {
	b := j.datastore()
	if len(b.GetUUIDs()) == 0 {
		// No datastore yet: its load runs this once it is in.
		return false
	}
	live := j.live()
	var results, problems []string
	if named := j.named(); len(live) == 0 && len(named) > 0 {
		// The file names houses, none of them known to this build: the
		// drop note says which, but rides on a report only.
		problems = append(problems, fmt.Sprintf("%s names no house this build builds lots for under %s: %s",
			auctionlots.Setting, j.gameName, strings.Join(named, ", ")))
	}
	for _, source := range slices.Sorted(maps.Keys(auctionlots.Houses())) {
		house := auctionlots.Houses()[source]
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
	if len(results) == 0 && len(problems) == 0 {
		return replaced
	}
	j.report(strings.Join(results, "; "), withAuctionLotsLiveDropped(strings.Join(problems, "; ")))
	return replaced
}

// refresh reads one house's lots and installs the seller built from them, or
// takes it down (no lots, a stale crawl, a failed read past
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
			problem += fmt.Sprintf("; taken down, its lots were read at %s, over %s ago", held.UTC().Format(time.RFC3339), auctionLotsStaleAfter)
		}
		return "", problem
	}
	lots := 0
	for _, entries := range seller.Inventory() {
		lots += len(entries)
	}
	left := skippedNote(skipped)

	if lots == 0 {
		j.remove(house.Shorthand)
		return house.Name + ": no live lots" + left, ""
	}
	if now.Sub(read) > auctionLotsStaleAfter {
		j.remove(house.Shorthand)
		return house.Name + ": taken down, the lots crawl is stale", fmt.Sprintf("%s: the lots crawl is stale, it last saw the house at %s, over %s ago",
			house.Name, read.UTC().Format(time.RFC3339), auctionLotsStaleAfter)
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
