package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mtgban/go-mtgban/auctionmatch"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/slabtitle"
	"github.com/mtgban/mtgban-website/internal/ebaylistings"
)

const (
	// ebayListingsSchedule is minutes 20 and 50 of every hour, ten minutes after
	// the match job's 10 and 40, so a run reads what that one has just matched.
	ebayListingsSchedule = "20,50 * * * *"
	// ebayListingsTimeout stops a read that has lost its way; a run is two
	// small queries and one over the live listings of a game.
	ebayListingsTimeout = 5 * time.Minute
	// ebayListingsStaleAfter is how long the crawl may go without seeing a
	// listing of the game before the job reports it dead.
	ebayListingsStaleAfter = 12 * time.Hour
)

// ebayListingsJob reads the matched fixed-price eBay listings of the site's
// game into the snapshot the Graded page shows, where the game is in
// ebay_listings_live. It only reads the newspaper, so it runs in dev mode too.
type ebayListingsJob struct {
	src      ebaylistings.Source
	game     matcher.Game
	gameName string
	// datastore is the live backend the listings are matched to cards of.
	datastore func() *matcher.Backend
	// live is the games the setting in effect shows, maxAge how old a listing
	// may be, graders the graders the Graded page lists.
	live    func() []string
	maxAge  func() time.Duration
	graders []string
	// publish makes a snapshot the one served; dropIfStale clears the one held
	// when it is older than the given age or matched to another backend, and
	// heldCards is how many cards the one held has listings for.
	publish     func(*ebaylistings.Snapshot)
	dropIfStale func(now time.Time, maxAge time.Duration, b *matcher.Backend) bool
	heldCards   func() int
	now         func() time.Time
	// ctx is the process's: a read that ends because it is cancelled is the
	// server stopping, not the job failing.
	ctx    context.Context
	report func(result, problem string)
	note   func(result string)
	// running is held for a whole run: one at a time.
	running sync.Mutex
}

// newEbayListingsJob is the site's eBay listings job, nil, and logging nothing,
// where there is no newspaper connection, the site skips the newspaper, or the
// game has no newspaper name or marketplace reading.
func (s *site) newEbayListingsJob() *ebayListingsJob {
	game := datastoreGame()
	gameName, found := auctionmatch.StoredName(game)
	if !found || NewNewspaperDB == nil || SkipNewspaper || !slices.Contains(slabtitle.MarketplaceGames(), game) {
		return nil
	}
	return &ebayListingsJob{
		src:         ebaylistings.Database{DB: NewNewspaperDB},
		game:        game,
		gameName:    gameName,
		datastore:   s.backend,
		live:        func() []string { return Infrastructure().EbayListingsLive },
		maxAge:      func() time.Duration { return ebaylistings.MaxAge(Infrastructure().EbayListingMaxAgeHours) },
		graders:     slabGraders,
		publish:     ebayListingsStore.Publish,
		dropIfStale: ebayListingsStore.DropIfStale,
		heldCards:   ebayListingsStore.HeldCards,
		now:         time.Now,
		ctx:         ServerContext,
		report:      func(result, problem string) { backgroundJobs.Report(jobEbayListings, result, problem) },
		note:        func(result string) { backgroundJobs.Note(jobEbayListings, result) },
	}
}

// run is one scheduled run, one at a time. A datastore that reloads during a
// pass gets one more pass on the new backend, as the matching job's does, and
// none once the server is stopping.
func (j *ebayListingsJob) run() {
	if !j.running.TryLock() {
		j.note("still running")
		return
	}
	defer j.running.Unlock()

	if j.pass() && j.ctx.Err() == nil {
		j.pass()
	}
}

// emptySnapshot is what is published to show nothing of the game.
func (j *ebayListingsJob) emptySnapshot(now time.Time) *ebaylistings.Snapshot {
	return &ebaylistings.Snapshot{Game: j.gameName, Cards: map[string]map[ebaylistings.Slab]*ebaylistings.Group{}, Loaded: now}
}

// pass is one read on the datastore as it is now, reporting once. It answers
// whether the datastore was replaced while it ran.
func (j *ebayListingsJob) pass() (replaced bool) {
	now := j.now()
	if !slices.Contains(j.live(), j.gameName) {
		// Not shown: whatever is held goes, and the database is not asked.
		if j.heldCards() > 0 {
			j.publish(j.emptySnapshot(now))
		}
		j.report("off", ebayListingsLive.withDropped(""))
		return false
	}
	b := j.datastore()
	if len(b.GetUUIDs()) == 0 {
		// No datastore yet: its load runs this once it is in.
		return false
	}
	// Whether the datastore was replaced is decided as the pass returns, after
	// every read it made: the deferred closure sets replaced, over any return.
	defer func() { replaced = j.datastore() != b }()
	maxAge := j.maxAge()
	ctx, cancel := context.WithTimeout(j.ctx, ebayListingsTimeout)
	defer cancel()

	snap, read, skipped, err := ebaylistings.Load(ctx, j.src, b, j.gameName, j.gameName, j.graders, maxAge, now)
	if err != nil {
		if j.ctx.Err() != nil {
			// The server is stopping: the read cut short is no problem of the job's.
			j.note("stopped with the server")
			return false
		}
		// What is held stays while it is young and of this datastore.
		dropped := j.dropIfStale(now, maxAge, b)
		if ebayTablesMissing(err) {
			// No failure of the job's: the newspaper has not created them yet
			result := ebayTablesMissingNote
			if dropped {
				result += "; listings dropped"
			}
			j.report(result, ebayListingsLive.withDropped(""))
			return false
		}
		problem := err.Error()
		if dropped {
			problem += "; listings dropped"
		}
		j.report("", ebayListingsLive.withDropped(problem))
		return false
	}
	j.publish(snap)

	var problems []string
	cycle, seen, err := j.src.Crawl(ctx, j.gameName)
	if err != nil && j.ctx.Err() != nil {
		j.note("stopped with the server")
		return false
	}
	switch {
	case err != nil:
		problems = append(problems, err.Error())
	case !seen.Valid || now.Sub(seen.Time) > ebayListingsStaleAfter:
		problems = append(problems, fmt.Sprintf("no eBay listing seen for %s in the last %d hours", j.gameName,
			int(ebayListingsStaleAfter/time.Hour)))
	}
	if err == nil && cycle.Valid && now.Sub(cycle.Time) > 2*maxAge {
		problems = append(problems, fmt.Sprintf("no full crawl of %s in %d hours", j.gameName, int(2*maxAge/time.Hour)))
	}

	shown := 0
	slabs := 0
	for _, bySlab := range snap.Cards {
		slabs += len(bySlab)
		for _, g := range bySlab {
			shown += len(g.Listings)
		}
	}
	noun := "slabs"
	if slabs == 1 {
		noun = "slab"
	}
	result := fmt.Sprintf("read %d, shown %d in %d %s%s", read, shown, slabs, noun, skippedNote(skipped))
	if err == nil && !cycle.Valid {
		result += "; no full cycle yet"
	}
	j.report(result, ebayListingsLive.withDropped(strings.Join(problems, "; ")))
	return false
}
