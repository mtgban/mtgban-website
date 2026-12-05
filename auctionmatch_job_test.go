package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/auctionmatch"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/slabtitle"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/timeseries"
	"gopkg.in/robfig/cron.v2"
)

// fakeMatch records what the job handed auctionmatch.Run and answers a result.
type fakeMatch struct {
	mu     sync.Mutex
	calls  int
	db     *sql.DB
	game   matcher.Game
	m      slabtitle.Matcher
	date   time.Time
	opts   auctionmatch.Options
	result auctionmatch.Result
	err    error
	during func() // runs inside the call, while the run is going
}

func (f *fakeMatch) run(_ context.Context, db *sql.DB, game matcher.Game, m slabtitle.Matcher, date time.Time,
	opts auctionmatch.Options) (auctionmatch.Result, error) {
	f.mu.Lock()
	f.calls++
	f.db, f.game, f.m, f.date, f.opts = db, game, m, date, opts
	f.mu.Unlock()
	if f.during != nil {
		f.during()
	}
	return f.result, f.err
}

type tagMatcher struct{ tag string }

func (tagMatcher) Match(slabtitle.Row) slabtitle.Verdict { return slabtitle.Verdict{} }

// matchRig is a job over a fake runner, a fake matcher builder and a datastore
// the test swaps.
type matchRig struct {
	job     *auctionMatchJob
	fake    *fakeMatch
	built   []*matcher.Backend
	buildOf error
	mu      sync.Mutex
	backend *matcher.Backend
	loaded  time.Time
	result  string
	problem string
	noted   []string
}

func loadedBackend() *matcher.Backend {
	return &matcher.Backend{Game: matcher.GamePokemon, AllUUIDs: []string{"u1"}}
}

func newMatchRig(t *testing.T) *matchRig {
	t.Helper()
	rig := &matchRig{fake: &fakeMatch{}, backend: loadedBackend(), loaded: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	rig.job = &auctionMatchJob{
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
		report: func(result, problem string) { rig.result, rig.problem = result, problem },
		note:   func(result string) { rig.noted = append(rig.noted, result) },
	}
	return rig
}

func (r *matchRig) swapDatastore(b *matcher.Backend, loaded time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backend, r.loaded = b, loaded
}

// With no second connection the site has no job, and the read connection is
// never put in its place.
func TestAuctionMatchJobNeedsItsOwnConnection(t *testing.T) {
	withConfigCopy(t)
	Config().Game = matcher.GamePokemon
	savedRead, savedWrite, savedSkip := NewNewspaperDB, AuctionMatchDB, SkipNewspaper
	t.Cleanup(func() { NewNewspaperDB, AuctionMatchDB, SkipNewspaper = savedRead, savedWrite, savedSkip })
	SkipNewspaper = false
	NewNewspaperDB, AuctionMatchDB = new(sql.DB), nil

	if job := testSite.newAuctionMatchJob(); job != nil {
		t.Fatalf("a job with only the read connection: %+v", job)
	}

	AuctionMatchDB = new(sql.DB)
	job := testSite.newAuctionMatchJob()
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
	if testSite.newAuctionMatchJob() != nil {
		t.Error("a job on an instance that skips the newspaper")
	}
}

// A game without a title matcher gets no job and no log line.
func TestAuctionMatchJobNeedsAGameWithAMatcher(t *testing.T) {
	withConfigCopy(t)
	savedWrite, savedSkip := AuctionMatchDB, SkipNewspaper
	t.Cleanup(func() { AuctionMatchDB, SkipNewspaper = savedWrite, savedSkip })
	SkipNewspaper = false
	AuctionMatchDB = new(sql.DB)

	for _, game := range []matcher.Game{matcher.GameFleshAndBlood, matcher.GamePalworld} {
		Config().Game = game
		if slabtitle.Version(game) != "" {
			t.Fatalf("%s now has a matcher: move it to the games below", game)
		}
		if testSite.newAuctionMatchJob() != nil {
			t.Errorf("%s has no matcher and got a job", game)
		}
	}
	for _, game := range slabtitle.Games() {
		Config().Game = game
		if testSite.newAuctionMatchJob() == nil {
			t.Errorf("%s has a matcher and got no job", game)
		}
	}
}

// The job's game must be stored under the name the lot loader reads: the
// library's StoredName and the site's AuctionGame agree for every game a
// matcher exists for.
func TestAuctionMatchStoredNamesAgreeWithTheSite(t *testing.T) {
	for _, game := range slabtitle.Games() {
		written, found := auctionmatch.StoredName(game)
		if !found {
			t.Errorf("%s has a matcher but no stored name", game)
			continue
		}
		read, found := salesvelocity.AuctionGame(gameMap[game])
		if !found || read != written {
			t.Errorf("%s: the job writes verdicts under %q, the site reads under %q (%v)", game, written, read, found)
		}
	}
}

func TestAuctionMatchRunBeforeTheDatastoreLoadsDoesNothing(t *testing.T) {
	rig := newMatchRig(t)
	rig.swapDatastore(&matcher.Backend{Game: matcher.GamePokemon}, time.Time{})

	rig.job.run()

	if rig.fake.calls != 0 || len(rig.built) != 0 {
		t.Errorf("ran before the datastore loaded: %d runs, %d matchers built", rig.fake.calls, len(rig.built))
	}
	if rig.result != "" || rig.problem != "" || len(rig.noted) != 0 {
		t.Errorf("reported %q %q %q for a run that did nothing", rig.result, rig.problem, rig.noted)
	}
}

func TestAuctionMatchRunPassesTheDatastoresDayAndTheDefaults(t *testing.T) {
	rig := newMatchRig(t)
	rig.fake.result = auctionmatch.Result{Read: 12, Matched: 7, Ambiguous: 1, Rejected: 2, Unmatched: 2, Pruned: 3}

	rig.job.run()

	f := rig.fake
	if f.calls != 1 || f.db != rig.job.db || f.game != matcher.GamePokemon {
		t.Fatalf("calls %d, db %p, game %q", f.calls, f.db, f.game)
	}
	if want := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC); !f.date.Equal(want) {
		t.Errorf("datastore date %v, want the load's UTC day %v", f.date, want)
	}
	if f.opts.Batch != 0 || f.opts.All || f.opts.DryRun || len(f.opts.Kinds) != 0 {
		t.Errorf("options %+v, want the zero value: the library's batch, pending rows, both kinds", f.opts)
	}
	want := "read 12: 7 matched, 1 ambiguous, 2 rejected, 2 unmatched; 3 pruned"
	if rig.result != want || rig.problem != "" {
		t.Errorf("reported %q / %q, want %q", rig.result, rig.problem, want)
	}
}

func TestAuctionMatchRunKeepsItsMatcherUntilTheBackendChanges(t *testing.T) {
	rig := newMatchRig(t)
	rig.job.run()
	rig.job.run()
	if len(rig.built) != 1 {
		t.Fatalf("built %d matchers for one backend", len(rig.built))
	}

	next := loadedBackend()
	rig.swapDatastore(next, rig.loaded.Add(24*time.Hour))
	first := rig.fake.m
	rig.job.run()

	if len(rig.built) != 2 || rig.built[1] != next {
		t.Fatalf("a backend swap built %d matchers, the second on %p, want one on %p", len(rig.built), rig.built, next)
	}
	if rig.fake.m == first {
		t.Error("the run after the swap used the old matcher")
	}
	if want := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC); !rig.fake.date.Equal(want) {
		t.Errorf("date %v after the swap, want %v", rig.fake.date, want)
	}
}

// A reload while a pass is going changes nothing for that pass, which ends
// on the backend, matcher and date it began with; the pass that follows in
// the same run takes the new ones.
func TestAuctionMatchRunSurvivesADatastoreReloadMidRun(t *testing.T) {
	rig := newMatchRig(t)
	old := rig.backend
	oldDay := rig.loaded
	var firstMatcher slabtitle.Matcher
	var firstDate time.Time
	rig.fake.during = func() {
		if rig.fake.calls != 1 {
			return
		}
		firstMatcher, firstDate = rig.fake.m, rig.fake.date
		rig.swapDatastore(loadedBackend(), time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	}

	rig.job.run()

	if len(rig.built) != 2 || rig.built[0] != old || rig.built[1] == old {
		t.Fatalf("matchers built on %v, want the first datastore's, then the new one's", rig.built)
	}
	if firstMatcher == rig.fake.m || !firstDate.Equal(oldDay) {
		t.Errorf("the first pass had matcher %v and date %v, want the first datastore's and %v", firstMatcher, firstDate, oldDay)
	}
	if want := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC); !rig.fake.date.Equal(want) {
		t.Errorf("the second pass's date %v, want the new datastore's %v", rig.fake.date, want)
	}
}

// A second run that starts while the first is going calls nothing, and says so
// without wiping the first run's problem or its result.
func TestAuctionMatchRunWhileRunningCallsNothing(t *testing.T) {
	rig := newMatchRig(t)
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
func TestAuctionMatchRunErrorIsTheJobsProblem(t *testing.T) {
	rig := newMatchRig(t)
	rig.fake.result = auctionmatch.Result{Read: 5, Matched: 4, Unmatched: 1}
	rig.fake.err = errors.New("saving verdicts for lots after 0 saved: pq: permission denied for table auctionmatchmodel")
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
	if !strings.HasPrefix(rig.result, "read 5: 4 matched") {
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

func TestAuctionMatchMatcherFailureIsTheJobsProblemAndRetriesNextRun(t *testing.T) {
	rig := newMatchRig(t)
	rig.buildOf = errors.New("no catalog")

	rig.job.run()
	if rig.fake.calls != 0 || !strings.Contains(rig.problem, "no catalog") {
		t.Fatalf("calls %d, problem %q", rig.fake.calls, rig.problem)
	}

	rig.buildOf = nil
	rig.job.run()
	if rig.fake.calls != 1 || rig.problem != "" || len(rig.built) != 2 {
		t.Errorf("after the catalog came back: calls %d, problem %q, built %d", rig.fake.calls, rig.problem, len(rig.built))
	}
}

// The schedule fires at minutes 5 and 35 of every hour.
func TestAuctionMatchScheduleIsMinutesFiveAndThirtyFive(t *testing.T) {
	schedule, err := cron.Parse(auctionMatchSchedule)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	for _, want := range []string{"14:05", "14:35", "15:05"} {
		at = schedule.Next(at)
		if got := at.Format("15:04"); got != want {
			t.Errorf("next run %s, want %s", got, want)
		}
	}
}

// scheduleCrons registers the job only where newAuctionMatchJob answers one.
func TestAuctionMatchJobIsScheduledOnlyWithItsConnection(t *testing.T) {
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
			scheduled = scheduled || row.Name == jobAuctionMatch
		}
		if scheduled != tc.want {
			t.Errorf("%s: scheduled %v, want %v", tc.name, scheduled, tc.want)
		}
	}
}

// The site's job reads the backend and the day of the same datastore in one
// load, so a reload cannot pair one datastore's matcher with another's date.
func TestAuctionMatchJobReadsBackendAndDateOfOneDatastore(t *testing.T) {
	withConfigCopy(t)
	Config().Game = matcher.GamePokemon
	savedWrite, savedSkip := AuctionMatchDB, SkipNewspaper
	t.Cleanup(func() { AuctionMatchDB, SkipNewspaper = savedWrite, savedSkip })
	SkipNewspaper = false
	AuctionMatchDB = new(sql.DB)

	s := newSite()
	first := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	b := loadedBackend()
	s.ds.Store(&datastore{backend: b, loadedAt: first})
	job := s.newAuctionMatchJob()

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

// withMatchGlobals sets up a Pokemon site that has (or has not) the matching
// connection, and puts the globals back.
func withMatchGlobals(t *testing.T, db *sql.DB) {
	t.Helper()
	withConfigCopy(t)
	Config().Game = matcher.GamePokemon
	savedWrite, savedSkip := AuctionMatchDB, SkipNewspaper
	t.Cleanup(func() { AuctionMatchDB, SkipNewspaper = savedWrite, savedSkip })
	SkipNewspaper = false
	AuctionMatchDB = db
}

// A run the server's shutdown cut short is no problem of the job's: nothing is
// reported as one, and an earlier problem is not wiped.
func TestAuctionMatchShutdownIsNotTheJobsProblem(t *testing.T) {
	rig := newMatchRig(t)
	ctx, stop := context.WithCancel(context.Background())
	rig.job.ctx = ctx
	rig.fake.err = fmt.Errorf("interrupted after 10 lots matched (all saved): %w", context.Canceled)
	rig.fake.during = stop
	rig.job.report = func(result, problem string) { t.Errorf("reported %q / %q for a shutdown", result, problem) }

	rig.job.run()

	if len(rig.noted) != 1 || !strings.Contains(rig.noted[0], "stopped") {
		t.Errorf("noted %q, want a plain note that the run stopped", rig.noted)
	}
}

// A run's own timeout, with the server still up, is the job's problem.
func TestAuctionMatchTimeoutIsTheJobsProblem(t *testing.T) {
	rig := newMatchRig(t)
	rig.fake.err = fmt.Errorf("interrupted: %w", context.DeadlineExceeded)
	rig.job.run()
	if !strings.Contains(rig.problem, "deadline") {
		t.Errorf("problem %q", rig.problem)
	}
}

// The site's job hands Run the datastore's day, from the object's time.
func TestAuctionMatchJobHandsRunTheObjectsDay(t *testing.T) {
	withMatchGlobals(t, new(sql.DB))
	s := newSite()
	west := time.FixedZone("west", -5*3600)
	s.ds.Store(&datastore{backend: loadedBackend(), loadedAt: time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC),
		modified: time.Date(2026, 12, 1, 23, 30, 0, 0, west)})
	job := s.newAuctionMatchJob()
	fake := &fakeMatch{}
	job.match = fake.run
	job.build = func(matcher.Game, *matcher.Backend) (slabtitle.Matcher, error) { return tagMatcher{}, nil }
	job.report = func(string, string) {}

	job.run()

	if want := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC); !fake.date.Equal(want) {
		t.Errorf("Run was given %v, want the object's UTC day %v", fake.date, want)
	}
}

// A load that lands while a run is going starts no second run of its own: the
// guard refuses it, and the running run goes round once more on the new
// datastore before it lets go, so nothing waits for the next half hour.
func TestAuctionMatchLoadDuringARunStartsNoSecondRun(t *testing.T) {
	rig := newMatchRig(t)
	old := rig.backend
	next := loadedBackend()
	rig.fake.during = func() {
		if rig.fake.calls != 1 {
			return
		}
		rig.swapDatastore(next, rig.loaded.Add(24*time.Hour))
		rig.job.run() // what the datastore load's trigger does
	}
	rig.job.run()
	if len(rig.noted) != 1 {
		t.Errorf("notes %v: want the overlapping start refused once", rig.noted)
	}
	if rig.fake.calls != 2 || len(rig.built) != 2 || rig.built[0] != old || rig.built[1] != next {
		t.Fatalf("calls %d, built %v: want a second pass on the new backend", rig.fake.calls, rig.built)
	}
	// Nothing is left for the next scheduled run to rebuild.
	rig.fake.during = nil
	rig.job.run()
	if len(rig.built) != 2 {
		t.Errorf("the next run rebuilt: %v", rig.built)
	}
}

// recReadAt is the database's clock at the read the recorder answers: a
// pending page carries it as its last column, and the save must bind it as
// matched_at.
var recReadAt = time.Date(2026, 12, 1, 12, 30, 0, 0, time.UTC)

// recMatchedAtArg is where the library's save binds matched_at ($17).
const recMatchedAtArg = 16

// recorder is a database/sql driver that answers the pending queries with one
// row for the first page of each kind and logs what the library sends.
type recorder struct {
	mu     sync.Mutex
	events []string
}

func (r *recorder) log(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, fmt.Sprintf(format, args...))
}

type recConn struct{ r *recorder }

func (r *recorder) Open(string) (driver.Conn, error) { return recConn{r}, nil }

func (recConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }

func (recConn) Close() error { return nil }

func (c recConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c recConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.r.log("begin")
	return recTx(c), nil
}

type recTx struct{ r *recorder }

func (t recTx) Commit() error { t.r.log("commit"); return nil }

func (t recTx) Rollback() error { t.r.log("rollback"); return nil }

func (c recConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	switch {
	case strings.Contains(query, "INSERT INTO auctionmatchmodel"):
		matchedAt := "not the read time"
		if at, ok := args[recMatchedAtArg].Value.(time.Time); ok && at.Equal(recReadAt) {
			matchedAt = "the read time"
		}
		c.r.log("save %d args, matched_at %s", len(args), matchedAt)
	case strings.Contains(query, "DELETE FROM auctionmatchmodel"):
		c.r.log("prune %d args", len(args))
	default:
		c.r.log("unknown exec")
	}
	return driver.RowsAffected(3), nil
}

func (c recConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	kind := ""
	switch {
	case strings.Contains(query, "FROM auctionsalemodel"):
		kind = "sale"
	case strings.Contains(query, "FROM auctionlotmodel"):
		kind = "lot"
	default:
		c.r.log("unknown query")
		return nil, errors.New("unknown query")
	}
	c.r.log("pending %s", kind)
	rows := &recRows{}
	if args[2].Value == "" { // the last row read: empty on the first page
		rows.rows = [][]driver.Value{{"fanatics", kind + "-1", "a title", "PSA", int64(10), "25", int64(1999), recReadAt}}
	}
	return rows, nil
}

type recRows struct {
	rows [][]driver.Value
	next int
}

func (*recRows) Columns() []string {
	return []string{"source", "id", "title", "grader", "grade", "card_number", "year", "read_at"}
}

func (*recRows) Close() error { return nil }

func (r *recRows) Next(dest []driver.Value) error {
	if r.next >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.next])
	r.next++
	return nil
}

type allMatched struct{}

func (allMatched) Match(slabtitle.Row) slabtitle.Verdict {
	return slabtitle.Verdict{Status: slabtitle.Matched, ProductID: 42, Printing: "Holofoil"}
}

// The real job's defaults are the library's own, and one run through a
// database/sql driver sends the library's queries on the job's connection.
func TestAuctionMatchJobWiring(t *testing.T) {
	rec := &recorder{}
	name := fmt.Sprintf("auctionmatch-job-recorder-%p", rec) // a driver's name registers once
	sql.Register(name, rec)
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	withMatchGlobals(t, db)

	s := newSite()
	s.ds.Store(&datastore{backend: loadedBackend(), loadedAt: time.Now()})
	job := s.newAuctionMatchJob()
	if fmt.Sprintf("%p", job.match) != fmt.Sprintf("%p", auctionMatchRun(auctionmatch.Run)) {
		t.Error("the job does not run auctionmatch.Run")
	}
	if fmt.Sprintf("%p", job.build) != fmt.Sprintf("%p", slabtitle.New) {
		t.Error("the job does not build its matcher with slabtitle.New")
	}
	job.build = func(matcher.Game, *matcher.Backend) (slabtitle.Matcher, error) { return allMatched{}, nil }
	var result, problem string
	job.report = func(r, p string) { result, problem = r, p }

	job.run()

	saved := "save 19 args, matched_at the read time"
	want := []string{"pending sale", saved, "pending sale", "pending lot", saved, "pending lot", "prune 2 args"}
	if !slices.Equal(rec.events, want) {
		t.Errorf("events\n%v\nwant\n%v", rec.events, want)
	}
	if problem != "" || !strings.HasPrefix(result, "read 2: 2 matched") {
		t.Errorf("result %q, problem %q", result, problem)
	}
}

// Dev mode has no scheduler and must not write the shared newspaper: no job,
// and a datastore load starts no run. The rule is the open's: dev mode never
// opens the login, and a site without it has no job.
func TestAuctionMatchNeverExistsInDevMode(t *testing.T) {
	setTestJobs(t)
	savedDev := DevMode
	t.Cleanup(func() { DevMode = savedDev })
	DevMode = true
	withMatchGlobals(t, openAuctionMatchDB(&timeseries.SQLConfig{Host: "127.0.0.1", DBName: "newspaper", User: "writer"}))
	s := newSite()

	if AuctionMatchDB != nil || s.auctionMatch() != nil {
		t.Fatal("a job exists in dev mode")
	}
	s.installDatastore(loadedBackend(), time.Time{})
	waitForDatastoreJobs(t)
	for _, row := range backgroundJobs.Rows() {
		if row.Name == jobAuctionMatch {
			t.Errorf("a datastore load ran the job in dev mode: %+v", row)
		}
	}
	s.scheduleCrons()
	for _, row := range backgroundJobs.Rows() {
		if row.Name == jobAuctionMatch {
			t.Error("the scheduler registered the job in dev mode")
		}
	}
}

// A datastore that is replaced during a pass is matched by one more pass in the
// same call, on the new backend and its day; a second replacement during that
// pass does not cause a third.
func TestAuctionMatchSecondPassOnAReplacedDatastore(t *testing.T) {
	rig := newMatchRig(t)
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

// No second pass while the server is stopping.
func TestAuctionMatchNoSecondPassOnShutdown(t *testing.T) {
	rig := newMatchRig(t)
	ctx, stop := context.WithCancel(context.Background())
	rig.job.ctx = ctx
	rig.fake.during = func() {
		rig.swapDatastore(loadedBackend(), rig.loaded.Add(24*time.Hour))
		stop()
	}
	rig.job.run()
	if rig.fake.calls != 1 {
		t.Errorf("%d passes on a stopping server", rig.fake.calls)
	}
}
