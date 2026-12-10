package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/ebaymatch"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/slabtitle"
)

const (
	// ebayMatchSchedule is minutes 10 and 40 of every hour, clear of the
	// auction match job's minutes 5 and 35, so the two never start together.
	// A run with nothing pending is a few indexed queries.
	ebayMatchSchedule = "10,40 * * * *"
	// ebayMatchTimeout stops a run that has lost its way. It is longer than the
	// auction job's: a run reads the listings, the products with a record and
	// then every product without one in a single read.
	ebayMatchTimeout = 25 * time.Minute
	// ebayTablesMissingNote is the result of a run that found the eBay tables
	// missing, as they are before the newspaper first creates them.
	ebayTablesMissingNote = "the eBay tables are not there yet"
)

// ebayTablesMissing is whether err is PostgreSQL's undefined table (42P01).
func ebayTablesMissing(err error) bool {
	var pgErr *pq.Error
	return errors.As(err, &pgErr) && pgErr.Code == "42P01"
}

// ebayMatchRun is ebaymatch.Run, so a test can stand in for it.
type ebayMatchRun func(ctx context.Context, db *sql.DB, game matcher.Game, m slabtitle.Matcher,
	pm slabtitle.ProductMatcher, datastoreDate time.Time, opts ebaymatch.Options) (ebaymatch.Result, error)

// ebayMatchJob matches one game's stored eBay listings and products that have
// no verdict and saves the verdicts through db, the write login, never
// NewNewspaperDB (docs/adr/0014-auction-match-writer.md). It runs for every
// game with a marketplace reading, whether or not the game is shown to readers.
type ebayMatchJob struct {
	db   *sql.DB
	game matcher.Game
	// ctx is the process's: a run that ends because it is cancelled is the
	// server stopping, not the job failing.
	ctx context.Context
	// datastore answers the live backend and its day (datastore.matchDay) as
	// one pair, read once per pass.
	datastore func() (*matcher.Backend, time.Time)
	match     ebayMatchRun
	build     func(game matcher.Game, b *matcher.Backend) (slabtitle.Matcher, error)
	// buildProduct makes the product matcher from the listing matcher build
	// answered, so the two read through one index of the catalog.
	buildProduct func(game matcher.Game, listing slabtitle.Matcher) (slabtitle.ProductMatcher, error)
	report       func(result, problem string)
	note         func(result string)

	mu             sync.Mutex // held for a whole run: one at a time
	built          *matcher.Backend
	matcher        slabtitle.Matcher        // built from built, kept until the backend changes
	productMatcher slabtitle.ProductMatcher // likewise
}

// newEbayMatchJob is the site's eBay matching job, nil, and logging nothing,
// without the write login (never opened in dev mode), on a site that skips the
// newspaper, or for a game with no marketplace reading.
func (s *site) newEbayMatchJob() *ebayMatchJob {
	game := datastoreGame()
	if AuctionMatchDB == nil || SkipNewspaper || !slices.Contains(slabtitle.MarketplaceGames(), game) {
		return nil
	}
	return &ebayMatchJob{
		db:   AuctionMatchDB,
		game: game,
		ctx:  ServerContext,
		datastore: func() (*matcher.Backend, time.Time) {
			ds := s.datastore()
			return ds.backend, ds.matchDay()
		},
		match:        ebaymatch.Run,
		build:        slabtitle.NewMarketplace,
		buildProduct: slabtitle.NewMarketplaceProduct,
		report:       func(result, problem string) { backgroundJobs.Report(jobEbayMatch, result, problem) },
		note:         func(result string) { backgroundJobs.Note(jobEbayMatch, result) },
	}
}

// run is one scheduled run. It reports once per pass, with the counts and the
// failure if there was one; a failure is the job's problem, never a fallback to
// another connection, and the next run starts from what was saved.
func (j *ebayMatchJob) run() {
	if !j.mu.TryLock() {
		j.note("still running")
		return
	}
	defer j.mu.Unlock()

	// A datastore that reloads during a pass is matched by one more pass, on
	// the new backend: the load's own start found the guard held. Never more
	// than two passes, and none once the server is stopping.
	if j.pass() && j.ctx.Err() == nil {
		j.pass()
	}
}

// pass is one match on the datastore as it is now, reporting once. It answers
// whether the datastore was replaced while it ran; the old backend is let go
// then.
func (j *ebayMatchJob) pass() (replaced bool) {
	// Backend, matchers and date are taken here, once, and the pass holds
	// them: a datastore that reloads meanwhile is the next pass's.
	b, day := j.datastore()
	if len(b.GetUUIDs()) == 0 {
		// No datastore yet: the next run finds it.
		return false
	}
	if j.built != b {
		j.built, j.matcher, j.productMatcher = nil, nil, nil
		m, err := j.build(j.game, b)
		if err != nil {
			j.report("", fmt.Sprintf("building the %s eBay listing matcher: %v", j.game, err))
			return false
		}
		pm, err := j.buildProduct(j.game, m)
		if err != nil {
			j.report("", fmt.Sprintf("building the %s eBay product matcher: %v", j.game, err))
			return false
		}
		j.built, j.matcher, j.productMatcher = b, m, pm
	}
	// The verdicts carry the datastore's day: a datastore of a later day
	// makes the rows that matched nothing pending again.
	ctx, cancel := context.WithTimeout(j.ctx, ebayMatchTimeout)
	defer cancel()
	opts := ebaymatch.Options{Log: func(format string, args ...any) { log.Printf("eBay match: "+format, args...) }}
	result, err := j.match(ctx, j.db, j.game, j.matcher, j.productMatcher, day, opts)
	current, _ := j.datastore()
	if current != b {
		// The datastore reloaded meanwhile: let go of the old backend now.
		j.built, j.matcher, j.productMatcher = nil, nil, nil
		replaced = true
	}
	if err != nil && j.ctx.Err() != nil {
		// The server is stopping: the rows not matched are pending for the
		// next process, and that is no problem of the job's.
		j.note("stopped with the server")
		return replaced
	}

	if ebayTablesMissing(err) {
		// No failure of the job's: the newspaper has not created them yet
		j.report(ebayTablesMissingNote, "")
		return replaced
	}

	l, p := result.Listings, result.Products
	line := fmt.Sprintf("listings read %d: %d matched, %d ambiguous, %d rejected, %d unmatched; "+
		"products read %d: %d matched (%d by record, %d by listings); %d pruned",
		l.Read, l.Matched, l.Ambiguous, l.Rejected, l.Unmatched,
		p.Read, p.Matched, result.ProductsFromRecord, result.ProductsFromListings, l.Pruned+p.Pruned)
	problem := ""
	if err != nil {
		problem = err.Error()
	}
	j.report(line, problem)
	return replaced
}
