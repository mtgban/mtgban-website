package main

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/mtgban/go-mtgban/auctionmatch"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/slabtitle"
)

const (
	// auctionMatchSchedule is minutes 5 and 35: a row the newspaper stores
	// waits at most half an hour for its verdict, and a run with nothing
	// pending is two indexed queries.
	auctionMatchSchedule = "5,35 * * * *"
	// auctionMatchTimeout stops a run that has lost its way. A full
	// re-match of 36,000 Pokemon rows takes about a minute.
	auctionMatchTimeout = 20 * time.Minute
)

// auctionMatchRun is auctionmatch.Run, so a test can stand in for it.
type auctionMatchRun func(ctx context.Context, db *sql.DB, game matcher.Game, m slabtitle.Matcher,
	datastoreDate time.Time, opts auctionmatch.Options) (auctionmatch.Result, error)

// auctionMatchJob matches the auction rows of one game that have no verdict
// from the matcher the site holds, and saves the verdicts through db, the
// write login (docs/adr/0014-auction-match-writer.md). It never touches
// NewNewspaperDB, which only reads.
type auctionMatchJob struct {
	db   *sql.DB
	game matcher.Game
	// ctx is the process's: a run that ends because it is cancelled is the
	// server stopping, not the job failing.
	ctx context.Context
	// datastore answers the live backend and its day (datastore.matchDay) as
	// one pair, read once per run.
	datastore func() (*matcher.Backend, time.Time)
	match     auctionMatchRun
	build     func(game matcher.Game, b *matcher.Backend) (slabtitle.Matcher, error)
	report    func(result, problem string)
	note      func(result string)

	mu      sync.Mutex // held for a whole run: one at a time
	built   *matcher.Backend
	matcher slabtitle.Matcher // built from built, kept until the backend changes
}

// newAuctionMatchJob is the site's matching job, nil where it does not exist:
// no write connection, a site that skips the newspaper, or a game with no
// title matcher. A site without the job logs nothing about it.
func (s *site) newAuctionMatchJob() *auctionMatchJob {
	game := datastoreGame()
	// Dev mode runs no scheduler and must never write the shared newspaper:
	// without a job there is nothing for the scheduler or a datastore load
	// to start. The scheduler's only other gate is DevMode itself.
	if DevMode || AuctionMatchDB == nil || SkipNewspaper || !slices.Contains(slabtitle.Games(), game) {
		return nil
	}
	return &auctionMatchJob{
		db:   AuctionMatchDB,
		game: game,
		ctx:  ServerContext,
		datastore: func() (*matcher.Backend, time.Time) {
			ds := s.datastore()
			return ds.backend, ds.matchDay()
		},
		match:  auctionmatch.Run,
		build:  slabtitle.New,
		report: func(result, problem string) { backgroundJobs.Report(jobAuctionMatch, result, problem) },
		note:   func(result string) { backgroundJobs.Note(jobAuctionMatch, result) },
	}
}

// auctionMatch is the site's one matching job, built on first use so the
// datastore load and the scheduler share its mutex and its matcher; nil where
// newAuctionMatchJob answers nil. A job built for another connection or game
// (a test's) is replaced.
func (s *site) auctionMatch() *auctionMatchJob {
	s.matchJobMu.Lock()
	defer s.matchJobMu.Unlock()
	if s.matchJob != nil && s.matchJob.db == AuctionMatchDB && s.matchJob.game == datastoreGame() {
		return s.matchJob
	}
	s.matchJob = s.newAuctionMatchJob()
	return s.matchJob
}

// run is one scheduled run. It reports once, with the counts and the failure
// if there was one; a failure is the job's problem, never a fallback to
// another connection, and the next run starts from what was saved.
func (j *auctionMatchJob) run() {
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
func (j *auctionMatchJob) pass() (replaced bool) {
	// Backend, matcher and date are taken here, once, and the pass holds
	// them: a datastore that reloads meanwhile is the next pass's.
	b, day := j.datastore()
	if len(b.GetUUIDs()) == 0 {
		// No datastore yet: the next run finds it.
		return false
	}
	if j.built != b {
		j.built, j.matcher = nil, nil
		m, err := j.build(j.game, b)
		if err != nil {
			j.report("", fmt.Sprintf("building the %s matcher: %v", j.game, err))
			return false
		}
		j.built, j.matcher = b, m
	}
	// The verdicts carry the datastore's day: a datastore of a later day
	// makes the rows that matched nothing pending again.
	ctx, cancel := context.WithTimeout(j.ctx, auctionMatchTimeout)
	defer cancel()
	result, err := j.match(ctx, j.db, j.game, j.matcher, day, auctionmatch.Options{})
	if current, _ := j.datastore(); current != b {
		// The datastore reloaded meanwhile: let go of the old backend now.
		j.built, j.matcher = nil, nil
		replaced = true
	}
	if err != nil && j.ctx.Err() != nil {
		// The server is stopping: the rows not matched are pending for the
		// next process, and that is no problem of the job's.
		j.note("stopped with the server")
		return replaced
	}

	line := fmt.Sprintf("read %d: %d matched, %d ambiguous, %d rejected, %d unmatched; %d pruned",
		result.Read, result.Matched, result.Ambiguous, result.Rejected, result.Unmatched, result.Pruned)
	problem := ""
	if err != nil {
		problem = err.Error()
	}
	j.report(line, problem)
	return replaced
}
