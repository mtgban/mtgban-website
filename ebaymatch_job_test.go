package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/ebaymatch"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/slabtitle"
	"github.com/mtgban/mtgban-website/timeseries"
	"gopkg.in/robfig/cron.v2"
)

// fakeEbayMatch records what the job handed ebaymatch.Run and answers a result.
type fakeEbayMatch struct {
	mu     sync.Mutex
	calls  int
	db     *sql.DB
	game   matcher.Game
	m      slabtitle.Matcher
	pm     slabtitle.ProductMatcher
	date   time.Time
	opts   ebaymatch.Options
	result ebaymatch.Result
	err    error
	during func() // runs inside the call, while the run is going
}

func (f *fakeEbayMatch) run(_ context.Context, db *sql.DB, game matcher.Game, m slabtitle.Matcher,
	pm slabtitle.ProductMatcher, date time.Time, opts ebaymatch.Options) (ebaymatch.Result, error) {
	f.mu.Lock()
	f.calls++
	f.db, f.game, f.m, f.pm, f.date, f.opts = db, game, m, pm, date, opts
	f.mu.Unlock()
	if f.during != nil {
		f.during()
	}
	return f.result, f.err
}

type tagProductMatcher struct{ tag string }

func (tagProductMatcher) Match(slabtitle.ProductRow) slabtitle.Verdict { return slabtitle.Verdict{} }

// ebayMatchRig is a job over a fake runner, fake matcher builders and a
// datastore the test swaps.
type ebayMatchRig struct {
	job          *ebayMatchJob
	fake         *fakeEbayMatch
	built        []*matcher.Backend
	builtProduct []slabtitle.Matcher // the listing matchers the product matchers were made from
	buildOf      error
	buildProdOf  error
	mu           sync.Mutex
	backend      *matcher.Backend
	loaded       time.Time
	result       string
	problem      string
	noted        []string
}

func newEbayMatchRig(t *testing.T) *ebayMatchRig {
	t.Helper()
	rig := &ebayMatchRig{fake: &fakeEbayMatch{}, backend: loadedBackend(), loaded: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	rig.job = &ebayMatchJob{
		db:   new(sql.DB),
		game: matcher.GamePokemon,
		ctx:  context.Background(),
		datastore: func() (*matcher.Backend, time.Time) {
			rig.mu.Lock()
			defer rig.mu.Unlock()
			return rig.backend, rig.loaded
		},
		match: rig.fake.run,
		build: func(_ matcher.Game, b *matcher.Backend) (slabtitle.Matcher, error) {
			rig.built = append(rig.built, b)
			if rig.buildOf != nil {
				return nil, rig.buildOf
			}
			return tagMatcher{tag: string(rune('a' + len(rig.built) - 1))}, nil
		},
		buildProduct: func(_ matcher.Game, listing slabtitle.Matcher) (slabtitle.ProductMatcher, error) {
			rig.builtProduct = append(rig.builtProduct, listing)
			if rig.buildProdOf != nil {
				return nil, rig.buildProdOf
			}
			return tagProductMatcher{tag: string(rune('a' + len(rig.builtProduct) - 1))}, nil
		},
		report: func(result, problem string) { rig.result, rig.problem = result, problem },
		note:   func(result string) { rig.noted = append(rig.noted, result) },
	}
	return rig
}

func (r *ebayMatchRig) swapDatastore(b *matcher.Backend, loaded time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backend, r.loaded = b, loaded
}

// With no second connection the site has no job, and the read connection is
// never put in its place.
func TestEbayMatchJobNeedsItsOwnConnection(t *testing.T) {
	withConfigCopy(t)
	Config().Game = matcher.GamePokemon
	savedRead, savedWrite, savedSkip := NewNewspaperDB, AuctionMatchDB, SkipNewspaper
	t.Cleanup(func() { NewNewspaperDB, AuctionMatchDB, SkipNewspaper = savedRead, savedWrite, savedSkip })
	SkipNewspaper = false
	NewNewspaperDB, AuctionMatchDB = new(sql.DB), nil

	if job := testSite.newEbayMatchJob(); job != nil {
		t.Fatalf("a job with only the read connection: %+v", job)
	}

	AuctionMatchDB = new(sql.DB)
	job := testSite.newEbayMatchJob()
	if job == nil {
		t.Fatal("no job with the write connection")
	}
	if job.db != AuctionMatchDB || job.db == NewNewspaperDB {
		t.Errorf("the job holds %p, want AuctionMatchDB %p and not the read connection %p", job.db, AuctionMatchDB, NewNewspaperDB)
	}
	if job.game != matcher.GamePokemon {
		t.Errorf("game %q, want the site's", job.game)
	}

	SkipNewspaper = true
	if testSite.newEbayMatchJob() != nil {
		t.Error("a job on an instance that skips the newspaper")
	}
}

// A game without a marketplace reading gets no job and no log line.
func TestEbayMatchJobNeedsAGameWithAMarketplaceReading(t *testing.T) {
	withConfigCopy(t)
	savedWrite, savedSkip := AuctionMatchDB, SkipNewspaper
	t.Cleanup(func() { AuctionMatchDB, SkipNewspaper = savedWrite, savedSkip })
	SkipNewspaper = false
	AuctionMatchDB = new(sql.DB)

	for _, game := range []matcher.Game{matcher.GameFleshAndBlood, matcher.GamePalworld} {
		Config().Game = game
		if slabtitle.MarketplaceVersion(game) != "" {
			t.Fatalf("%s now has a marketplace reading: move it to the games below", game)
		}
		if testSite.newEbayMatchJob() != nil {
			t.Errorf("%s has no marketplace reading and got a job", game)
		}
	}
	for _, game := range slabtitle.MarketplaceGames() {
		Config().Game = game
		if testSite.newEbayMatchJob() == nil {
			t.Errorf("%s has a marketplace reading and got no job", game)
		}
	}
}

func TestEbayMatchRunBeforeTheDatastoreLoadsDoesNothing(t *testing.T) {
	rig := newEbayMatchRig(t)
	rig.swapDatastore(&matcher.Backend{Game: matcher.GamePokemon}, time.Time{})

	rig.job.run()

	if rig.fake.calls != 0 || len(rig.built) != 0 || len(rig.builtProduct) != 0 {
		t.Errorf("ran before the datastore loaded: %d runs, %d and %d matchers built", rig.fake.calls, len(rig.built),
			len(rig.builtProduct))
	}
	if rig.result != "" || rig.problem != "" || len(rig.noted) != 0 {
		t.Errorf("reported %q %q %q for a run that did nothing", rig.result, rig.problem, rig.noted)
	}
}

func TestEbayMatchRunPassesTheDatastoresDayAndTheDefaults(t *testing.T) {
	rig := newEbayMatchRig(t)
	rig.fake.result = ebaymatch.Result{
		Listings:             ebaymatch.Counts{Read: 12, Matched: 7, Ambiguous: 1, Rejected: 2, Unmatched: 2, Pruned: 3},
		Products:             ebaymatch.Counts{Read: 9, Matched: 6, Pruned: 4},
		ProductsFromRecord:   5,
		ProductsFromListings: 4,
	}

	rig.job.run()

	f := rig.fake
	if f.calls != 1 || f.db != rig.job.db || f.game != matcher.GamePokemon {
		t.Fatalf("calls %d, db %p, game %q", f.calls, f.db, f.game)
	}
	if f.m == nil || f.pm == nil {
		t.Errorf("the run was given the matchers %v and %v, want both", f.m, f.pm)
	}
	if want := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC); !f.date.Equal(want) {
		t.Errorf("datastore date %v, want the load's UTC day %v", f.date, want)
	}
	if f.opts.Batch != 0 || f.opts.All || f.opts.DryRun || len(f.opts.Kinds) != 0 {
		t.Errorf("options %+v, want the zero value: the library's batch, pending rows, both kinds", f.opts)
	}
	if f.opts.Log == nil {
		t.Error("the run was given no log")
	} else {
		var out strings.Builder
		saved, flags := log.Writer(), log.Flags()
		log.SetOutput(&out)
		log.SetFlags(0)
		f.opts.Log("read %d rows", 3)
		log.SetOutput(saved)
		log.SetFlags(flags)
		if got := strings.TrimSpace(out.String()); got != "eBay match: read 3 rows" {
			t.Errorf("a library log line came out as %q, want the job's prefix", got)
		}
	}
	want := "listings read 12: 7 matched, 1 ambiguous, 2 rejected, 2 unmatched; " +
		"products read 9: 6 matched (5 by record, 4 by listings); 7 pruned"
	if rig.result != want || rig.problem != "" {
		t.Errorf("reported %q / %q, want %q", rig.result, rig.problem, want)
	}
}

func TestEbayMatchRunKeepsItsMatchersUntilTheBackendChanges(t *testing.T) {
	rig := newEbayMatchRig(t)
	rig.job.run()
	rig.job.run()
	if len(rig.built) != 1 || len(rig.builtProduct) != 1 {
		t.Fatalf("built %d and %d matchers for one backend", len(rig.built), len(rig.builtProduct))
	}

	next := loadedBackend()
	rig.swapDatastore(next, rig.loaded.Add(24*time.Hour))
	first, firstProduct := rig.fake.m, rig.fake.pm
	rig.job.run()

	if len(rig.built) != 2 || rig.built[1] != next || len(rig.builtProduct) != 2 || rig.builtProduct[1] != rig.fake.m {
		t.Fatalf("a backend swap built %d and %d matchers, want one of each on %p, the product one from the new listing one",
			len(rig.built), len(rig.builtProduct), next)
	}
	if rig.fake.m == first || rig.fake.pm == firstProduct {
		t.Error("the run after the swap used an old matcher")
	}
	if want := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC); !rig.fake.date.Equal(want) {
		t.Errorf("date %v after the swap, want %v", rig.fake.date, want)
	}
}

// A second run that starts while the first is going calls nothing, and says so
// without wiping the first run's problem or its result.
func TestEbayMatchRunWhileRunningCallsNothing(t *testing.T) {
	rig := newEbayMatchRig(t)
	inner := 0
	rig.fake.during = func() {
		rig.job.run()
		inner = rig.fake.calls
	}
	rig.job.run()

	if inner != 1 || rig.fake.calls != 1 {
		t.Errorf("runner called %d times by the end, %d when the second run came back; want one", rig.fake.calls, inner)
	}
	if len(rig.noted) != 1 || rig.noted[0] != "still running" {
		t.Errorf("noted %q, want a single still running", rig.noted)
	}
	if rig.problem != "" {
		t.Errorf("a clean run left the problem %q", rig.problem)
	}
}

// A failure of the library, a permission error included, is the job's
// problem, once, and the job neither retries nor changes connection.
func TestEbayMatchRunErrorIsTheJobsProblem(t *testing.T) {
	rig := newEbayMatchRig(t)
	rig.fake.result = ebaymatch.Result{Listings: ebaymatch.Counts{Read: 5, Matched: 4, Unmatched: 1}}
	rig.fake.err = errors.New("saving verdicts after 0 saved: pq: permission denied for table ebaymatchmodel")
	reports := 0
	inner := rig.job.report
	rig.job.report = func(result, problem string) { reports++; inner(result, problem) }

	rig.job.run()

	if reports != 1 || rig.fake.calls != 1 {
		t.Errorf("%d reports and %d runs for one failed run, want one each", reports, rig.fake.calls)
	}
	if !strings.Contains(rig.problem, "permission denied") {
		t.Errorf("problem %q does not carry the database's reason", rig.problem)
	}
	if !strings.HasPrefix(rig.result, "listings read 5: 4 matched") {
		t.Errorf("result %q does not carry the counts so far", rig.result)
	}
	if rig.fake.db != rig.job.db {
		t.Error("the run used a connection other than the job's own")
	}

	rig.fake.err = nil
	rig.job.run()
	if rig.problem != "" {
		t.Errorf("a clean run after the failure left the problem %q", rig.problem)
	}
}

// A matcher that cannot be built is the job's problem, whichever of the two,
// and the next run builds again.
func TestEbayMatchMatcherFailureIsTheJobsProblemAndRetriesNextRun(t *testing.T) {
	rig := newEbayMatchRig(t)
	rig.buildOf = errors.New("no catalog")

	rig.job.run()
	if rig.fake.calls != 0 || !strings.Contains(rig.problem, "no catalog") {
		t.Fatalf("calls %d, problem %q", rig.fake.calls, rig.problem)
	}

	rig.buildOf = nil
	rig.buildProdOf = errors.New("no product reading")
	rig.job.run()
	if rig.fake.calls != 0 || !strings.Contains(rig.problem, "no product reading") {
		t.Fatalf("calls %d, problem %q", rig.fake.calls, rig.problem)
	}

	rig.buildProdOf = nil
	rig.job.run()
	if rig.fake.calls != 1 || rig.problem != "" {
		t.Errorf("after the catalog came back: calls %d, problem %q", rig.fake.calls, rig.problem)
	}
}

// A datastore replaced during a pass is matched by one more pass in the same
// call, on the new backend and its day; a second replacement during that pass
// does not cause a third.
func TestEbayMatchSecondPassOnAReplacedDatastore(t *testing.T) {
	rig := newEbayMatchRig(t)
	first := rig.backend
	second, third := loadedBackend(), loadedBackend()
	day1 := rig.loaded
	day2 := rig.loaded.Add(24 * time.Hour)
	var days []time.Time
	rig.fake.during = func() {
		days = append(days, rig.fake.date)
		switch rig.fake.calls {
		case 1:
			rig.swapDatastore(second, day2)
		case 2:
			rig.swapDatastore(third, day2.Add(24*time.Hour))
		}
	}

	rig.job.run()

	if rig.fake.calls != 2 || len(rig.built) != 2 || rig.built[0] != first || rig.built[1] != second {
		t.Fatalf("calls %d, built %v: want two passes, on the first then the second backend", rig.fake.calls, rig.built)
	}
	if !days[0].Equal(day1) || !days[1].Equal(day2) {
		t.Errorf("days %v, want %v then %v", days, day1, day2)
	}
	if rig.job.built != nil {
		t.Error("the job keeps a backend that a second swap replaced")
	}
}

// A run the server's shutdown cut short is no problem of the job's: nothing is
// reported as one, and an earlier problem is not wiped. No second pass either.
func TestEbayMatchShutdownIsNotTheJobsProblem(t *testing.T) {
	rig := newEbayMatchRig(t)
	ctx, stop := context.WithCancel(context.Background())
	rig.job.ctx = ctx
	rig.fake.err = fmt.Errorf("interrupted after 10 listings matched (all saved): %w", context.Canceled)
	rig.fake.during = func() {
		rig.swapDatastore(loadedBackend(), rig.loaded.Add(24*time.Hour))
		stop()
	}
	rig.job.report = func(result, problem string) { t.Errorf("reported %q / %q for a shutdown", result, problem) }

	rig.job.run()

	if len(rig.noted) != 1 || !strings.Contains(rig.noted[0], "stopped") {
		t.Errorf("noted %q, want a plain note that the run stopped", rig.noted)
	}
	if rig.fake.calls != 1 {
		t.Errorf("%d passes on a stopping server", rig.fake.calls)
	}
}

// Before the newspaper has created the eBay tables every run fails on them:
// that is noted, with no problem and none of the database's text, and a
// failure of any other kind on a table is still the job's problem.
func TestEbayMatchMissingTablesAreNoProblem(t *testing.T) {
	rig := newEbayMatchRig(t)
	rig.fake.err = fmt.Errorf("reading the listings: %w", &pq.Error{Code: "42P01", Message: `relation "ebaylistingmodel" does not exist`})

	rig.job.run()

	if rig.result != "the eBay tables are not there yet" || rig.problem != "" {
		t.Errorf("reported %q / %q, want the tables noted missing and no problem", rig.result, rig.problem)
	}

	rig.fake.err = fmt.Errorf("reading the listings: %w", &pq.Error{Code: "42501", Message: "permission denied for table ebaylistingmodel"})
	rig.job.run()
	if !strings.Contains(rig.problem, "permission denied") {
		t.Errorf("a refused read reported the problem %q", rig.problem)
	}
}

// A run's own timeout, with the server still up, is the job's problem.
func TestEbayMatchTimeoutIsTheJobsProblem(t *testing.T) {
	rig := newEbayMatchRig(t)
	rig.fake.err = fmt.Errorf("interrupted: %w", context.DeadlineExceeded)
	rig.job.run()
	if !strings.Contains(rig.problem, "deadline") {
		t.Errorf("problem %q", rig.problem)
	}
}

// The schedule fires at minutes 10 and 40 of every hour, away from the auction
// job's 5 and 35.
func TestEbayMatchScheduleIsMinutesTenAndForty(t *testing.T) {
	schedule, err := cron.Parse(ebayMatchSchedule)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	for _, want := range []string{"14:10", "14:40", "15:10"} {
		at = schedule.Next(at)
		if got := at.Format("15:04"); got != want {
			t.Errorf("next run %s, want %s", got, want)
		}
	}
	if ebayMatchTimeout != 25*time.Minute {
		t.Errorf("timeout %v, want 25 minutes", ebayMatchTimeout)
	}
}

// scheduleCrons registers the job only where newEbayMatchJob answers one.
func TestEbayMatchJobIsScheduledOnlyWithItsConnection(t *testing.T) {
	withConfigCopy(t)
	Config().Game = matcher.GamePokemon
	savedWrite, savedSkip := AuctionMatchDB, SkipNewspaper
	t.Cleanup(func() { AuctionMatchDB, SkipNewspaper = savedWrite, savedSkip })
	SkipNewspaper = false

	for _, tc := range []struct {
		name string
		db   *sql.DB
		want bool
	}{{"with the write connection", new(sql.DB), true}, {"without it", nil, false}} {
		setTestJobs(t)
		AuctionMatchDB = tc.db
		newSite().scheduleCrons()
		scheduled := false
		for _, row := range backgroundJobs.Rows() {
			scheduled = scheduled || row.Name == jobEbayMatch
		}
		if scheduled != tc.want {
			t.Errorf("%s: scheduled %v, want %v", tc.name, scheduled, tc.want)
		}
	}
}

// Dev mode has no scheduler and must not write the shared newspaper: no job,
// and a datastore load starts no run.
func TestEbayMatchNeverExistsInDevMode(t *testing.T) {
	setTestJobs(t)
	savedDev := DevMode
	t.Cleanup(func() { DevMode = savedDev })
	DevMode = true
	withMatchGlobals(t, openAuctionMatchDB(&timeseries.SQLConfig{Host: "127.0.0.1", DBName: "newspaper", User: "writer"}))
	s := newSite()

	if AuctionMatchDB != nil || s.ebayMatch() != nil {
		t.Fatal("a job exists in dev mode")
	}
	s.installDatastore(loadedBackend(), time.Time{})
	waitForDatastoreJobs(t)
	for _, row := range backgroundJobs.Rows() {
		if row.Name == jobEbayMatch {
			t.Errorf("a datastore load ran the job in dev mode: %+v", row)
		}
	}
	s.scheduleCrons()
	for _, row := range backgroundJobs.Rows() {
		if row.Name == jobEbayMatch {
			t.Error("the scheduler registered the job in dev mode")
		}
	}
}

// The job matches every stored listing of its game, shown to readers or not.
// This test must gain a case with the shown-games setting naming the game and
// one with it not naming the game once that setting exists; until then it can
// only show that building the job consults no such list, and that a run reaches
// the library with the site's game and both matchers.
func TestEbayMatchRunsWhetherOrNotTheGameIsShown(t *testing.T) {
	withMatchGlobals(t, new(sql.DB))
	s := newSite()
	s.ds.Store(&datastore{backend: loadedBackend(), loadedAt: time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)})
	job := s.newEbayMatchJob()
	if job == nil {
		t.Fatal("no job for a game nobody has chosen to show")
	}
	fake := &fakeEbayMatch{}
	job.match = fake.run
	job.build = func(matcher.Game, *matcher.Backend) (slabtitle.Matcher, error) { return tagMatcher{}, nil }
	job.buildProduct = func(matcher.Game, slabtitle.Matcher) (slabtitle.ProductMatcher, error) {
		return tagProductMatcher{}, nil
	}
	job.report = func(string, string) {}

	job.run()

	if fake.calls != 1 || fake.game != matcher.GamePokemon || fake.m == nil || fake.pm == nil {
		t.Errorf("calls %d, game %q, matchers %v and %v", fake.calls, fake.game, fake.m, fake.pm)
	}
}

// The site's job reads the backend and the day of the same datastore in one
// load, so a reload cannot pair one datastore's matcher with another's date.
func TestEbayMatchJobReadsBackendAndDateOfOneDatastore(t *testing.T) {
	withMatchGlobals(t, new(sql.DB))

	s := newSite()
	first := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	b := loadedBackend()
	s.ds.Store(&datastore{backend: b, loadedAt: first})
	job := s.newEbayMatchJob()

	gotB, gotAt := job.datastore()
	if day := first.Truncate(24 * time.Hour); gotB != b || !gotAt.Equal(day) {
		t.Fatalf("datastore %p at %v, want %p at %v", gotB, gotAt, b, day)
	}
	s.ds.Store(&datastore{backend: loadedBackend(), loadedAt: first.Add(24 * time.Hour)})
	gotB, gotAt = job.datastore()
	if gotB == b || !gotAt.Equal(first.Add(24*time.Hour).Truncate(24*time.Hour)) {
		t.Errorf("after a reload %p at %v, want the new pair", gotB, gotAt)
	}
}

// The site's job hands Run the datastore's day, from the object's time.
func TestEbayMatchJobHandsRunTheObjectsDay(t *testing.T) {
	withMatchGlobals(t, new(sql.DB))
	s := newSite()
	west := time.FixedZone("west", -5*3600)
	s.ds.Store(&datastore{backend: loadedBackend(), loadedAt: time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC),
		modified: time.Date(2026, 12, 1, 23, 30, 0, 0, west)})
	job := s.newEbayMatchJob()
	fake := &fakeEbayMatch{}
	job.match = fake.run
	job.build = func(matcher.Game, *matcher.Backend) (slabtitle.Matcher, error) { return tagMatcher{}, nil }
	job.buildProduct = func(matcher.Game, slabtitle.Matcher) (slabtitle.ProductMatcher, error) {
		return tagProductMatcher{}, nil
	}
	job.report = func(string, string) {}

	job.run()

	if want := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC); !fake.date.Equal(want) {
		t.Errorf("Run was given %v, want the object's UTC day %v", fake.date, want)
	}
}

// ebayRecorder is a database/sql driver that answers the first page of the
// pending listings and products with one row and logs what the library sends.
type ebayRecorder struct {
	mu     sync.Mutex
	events []string
}

func (r *ebayRecorder) log(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, fmt.Sprintf(format, args...))
}

type ebayRecConn struct{ r *ebayRecorder }

func (r *ebayRecorder) Open(string) (driver.Conn, error) { return ebayRecConn{r}, nil }

func (ebayRecConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }

func (ebayRecConn) Close() error { return nil }

func (c ebayRecConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c ebayRecConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.r.log("begin")
	return ebayRecTx(c), nil
}

type ebayRecTx struct{ r *ebayRecorder }

func (t ebayRecTx) Commit() error { t.r.log("commit"); return nil }

func (t ebayRecTx) Rollback() error { t.r.log("rollback"); return nil }

func (c ebayRecConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	switch {
	case strings.Contains(query, "INSERT INTO ebaymatchmodel"):
		c.r.log("save %d args", len(args))
	case strings.Contains(query, "DELETE FROM ebaymatchmodel"):
		c.r.log("prune %d args", len(args))
	default:
		c.r.log("unknown exec")
	}
	return driver.RowsAffected(3), nil
}

func (c ebayRecConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	rows := &ebayRecRows{}
	switch {
	case strings.Contains(query, "FROM ebaylistingmodel l\nLEFT JOIN"):
		c.r.log("pending listing")
		if args[2].Value == "" { // the last row read: empty on the first page
			rows.rows = [][]driver.Value{{"ebay", "item-1", "a title", "", int64(0), "", int64(0), recReadAt}}
		}
		rows.columns = []string{"source", "id", "title", "grader", "grade", "card_number", "year", "read_at"}
	case strings.Contains(query, "FROM ebayproductmodel p\nLEFT JOIN"):
		c.r.log("pending product")
		if args[2].Value == "" {
			rows.rows = [][]driver.Value{{"epid-1", "a title", "25", "a set", "a name", "", "", recReadAt}}
		}
		rows.columns = []string{"epid", "title", "number", "set", "name", "finish", "language", "read_at"}
	case strings.Contains(query, "min(m.card_id)"):
		c.r.log("product groups")
		rows.columns = []string{"epid", "product", "printing", "card", "listings", "titles", "read_at"}
	default:
		c.r.log("unknown query")
		return nil, errors.New("unknown query")
	}
	return rows, nil
}

type ebayRecRows struct {
	columns []string
	rows    [][]driver.Value
	next    int
}

func (r *ebayRecRows) Columns() []string { return r.columns }

func (*ebayRecRows) Close() error { return nil }

func (r *ebayRecRows) Next(dest []driver.Value) error {
	if r.next >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.next])
	r.next++
	return nil
}

type ebayAllMatched struct{}

func (ebayAllMatched) Match(slabtitle.ProductRow) slabtitle.Verdict {
	return slabtitle.Verdict{Status: slabtitle.Matched, ProductID: 42, Printing: "Holofoil"}
}

// The real job's defaults are the library's own, and one run through a
// database/sql driver sends the library's queries on the job's connection,
// the first of them reading the stored listings.
func TestEbayMatchJobWiring(t *testing.T) {
	rec := &ebayRecorder{}
	name := fmt.Sprintf("ebaymatch-job-recorder-%p", rec) // a driver's name registers once
	sql.Register(name, rec)
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	withMatchGlobals(t, db)

	s := newSite()
	s.ds.Store(&datastore{backend: loadedBackend(), loadedAt: time.Now()})
	job := s.newEbayMatchJob()
	if fmt.Sprintf("%p", job.match) != fmt.Sprintf("%p", ebayMatchRun(ebaymatch.Run)) {
		t.Error("the job does not run ebaymatch.Run")
	}
	if fmt.Sprintf("%p", job.build) != fmt.Sprintf("%p", slabtitle.NewMarketplace) {
		t.Error("the job does not build its matcher with slabtitle.NewMarketplace")
	}
	if fmt.Sprintf("%p", job.buildProduct) != fmt.Sprintf("%p", slabtitle.NewMarketplaceProduct) {
		t.Error("the job does not build its product matcher with slabtitle.NewMarketplaceProduct")
	}
	job.build = func(matcher.Game, *matcher.Backend) (slabtitle.Matcher, error) { return allMatched{}, nil }
	job.buildProduct = func(matcher.Game, slabtitle.Matcher) (slabtitle.ProductMatcher, error) {
		return ebayAllMatched{}, nil
	}
	var result, problem string
	job.report = func(r, p string) { result, problem = r, p }

	job.run()

	saved := "save 19 args"
	want := []string{"pending listing", saved, "pending listing", "prune 2 args",
		"pending product", saved, "pending product", "product groups", "prune 2 args"}
	if len(rec.events) == 0 || rec.events[0] != "pending listing" {
		t.Errorf("the first statement was %v, want the pending listings", rec.events)
	}
	// The library's own transactions and prunes are its business: compare the
	// statements alone.
	got := slices.DeleteFunc(slices.Clone(rec.events), func(e string) bool {
		return e == "begin" || e == "commit" || e == "rollback"
	})
	if !slices.Equal(got, want) {
		t.Errorf("events\n%v\nwant\n%v", got, want)
	}
	if problem != "" || !strings.HasPrefix(result, "listings read 1: 1 matched") {
		t.Errorf("result %q, problem %q", result, problem)
	}
}
