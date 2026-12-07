package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/ebaymatch"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/slabtitle"
	"github.com/mtgban/mtgban-website/internal/ebaylistings"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"gopkg.in/robfig/cron.v2"
)

// An invented datastore: product 1001 is the one card the listings below
// match to.
const ebayListingsDatastore = `{"data": {
 "game": "pokemon",
 "sets": {
  "TST": {"abbreviation": "TST", "baseSetSize": 10, "name": "Test Set", "releaseDate": "2020-01-01"}
 },
 "cards": [
  {"externalLinks": {"tcgPlayerId": 1001}, "finish": "Holofoil", "id": "1-10_1001_holofoil", "name": "Testmon", "number": "1", "rarity": "Rare", "setCode": "TST", "total": "10"}
 ]
}}`

var ebayListingsNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// fakeEbayListingsSource answers the two reads a snapshot is built from.
type fakeEbayListingsSource struct {
	mu          sync.Mutex
	rows        []ebaylistings.Row
	rowsErr     error
	cycle, seen sql.NullTime
	crawlErr    error
	rowsCalls   int
	crawlCalls  int
	gotGame     string
	gotSince    time.Time
	onCrawl     func()
}

func (f *fakeEbayListingsSource) Rows(_ context.Context, game string, since time.Time) ([]ebaylistings.Row, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rowsCalls++
	f.gotGame, f.gotSince = game, since
	return f.rows, f.rowsErr
}

func (f *fakeEbayListingsSource) Crawl(context.Context, string) (sql.NullTime, sql.NullTime, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.crawlCalls++
	if f.onCrawl != nil {
		f.onCrawl()
	}
	return f.cycle, f.seen, f.crawlErr
}

func ebayListingsRow(item string, price float64, seenAgo time.Duration) ebaylistings.Row {
	return ebaylistings.Row{
		ItemID: item, URL: "https://www.ebay.com/itm/" + item, ImageURL: "https://i.ebayimg.com/images/" + item + ".jpg",
		Price: price, SeenAt: ebayListingsNow.Add(-seenAgo), TitleChangedAt: ebayListingsNow.Add(-48 * time.Hour),
		Listing: &ebaymatch.Verdict{
			Kind: ebaymatch.KindListing, ItemID: item, Status: slabtitle.Matched, ProductID: 1001, Printing: "Holofoil",
			Grader: "PSA", Grade: 10, MatchedAt: ebayListingsNow.Add(-24 * time.Hour),
		},
	}
}

type ebayListingsRig struct {
	job     *ebayListingsJob
	src     *fakeEbayListingsSource
	backend *matcher.Backend
	mu      sync.Mutex
	live    []string
	hours   int
	now     time.Time
	store   ebaylistings.Store
	puts    []*ebaylistings.Snapshot
	result  string
	problem string
	reports int
	noted   []string
}

func newEbayListingsRig(t *testing.T) *ebayListingsRig {
	t.Helper()
	b, err := matcher.Open(matcher.GamePokemon, strings.NewReader(ebayListingsDatastore))
	if err != nil {
		t.Fatal(err)
	}
	rig := &ebayListingsRig{src: &fakeEbayListingsSource{}, backend: b, live: []string{"Pokemon"}, now: ebayListingsNow}
	rig.src.seen = sql.NullTime{Time: ebayListingsNow.Add(-time.Hour), Valid: true}
	rig.src.cycle = sql.NullTime{Time: ebayListingsNow.Add(-time.Hour), Valid: true}
	rig.job = &ebayListingsJob{
		src:      rig.src,
		game:     matcher.GamePokemon,
		gameName: "Pokemon",
		datastore: func() *matcher.Backend {
			rig.mu.Lock()
			defer rig.mu.Unlock()
			return rig.backend
		},
		live:    func() []string { return rig.live },
		maxAge:  func() time.Duration { return ebaylistings.MaxAge(rig.hours) },
		graders: []string{"PSA", "BGS", "CGC"},
		publish: func(snap *ebaylistings.Snapshot) {
			rig.puts = append(rig.puts, snap)
			rig.store.Publish(snap)
		},
		dropIfStale: rig.store.DropIfStale,
		now:         func() time.Time { return rig.now },
		ctx:         context.Background(),
		report: func(result, problem string) {
			rig.result, rig.problem = result, problem
			rig.reports++
		},
		note: func(result string) { rig.noted = append(rig.noted, result) },
	}
	return rig
}

func (r *ebayListingsRig) swapDatastore(b *matcher.Backend) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backend = b
}

// hold puts into the store, as an earlier run would have, a snapshot of one
// listing matched to the rig's backend whose newest sight was ago before
// the rig's now.
func (r *ebayListingsRig) hold(ago time.Duration) {
	seen := r.now.Add(-ago)
	r.store.Publish(&ebaylistings.Snapshot{
		Game: "Pokemon", Loaded: seen, Newest: seen, Backend: weak.Make(r.backend),
		Cards: map[string]map[ebaylistings.Slab]*ebaylistings.Group{"1-10_1001_holofoil": {
			{Grader: "PSA", Grade: 10}: {Listings: []ebaylistings.Listing{{ItemID: "old", Price: 9, SeenAt: seen}}, Total: 1},
		}},
	})
}

// held is how many listings of the card hold puts that the store answers,
// whatever their age.
func (r *ebayListingsRig) held() int {
	n := 0
	for _, g := range r.store.For("Pokemon", []string{"Pokemon"}, "1-10_1001_holofoil", 1000*time.Hour, r.now) {
		n += len(g.Listings)
	}
	return n
}

func (r *ebayListingsRig) lastPublished(t *testing.T) *ebaylistings.Snapshot {
	t.Helper()
	if len(r.puts) == 0 {
		t.Fatal("nothing was published")
	}
	return r.puts[len(r.puts)-1]
}

// With no read connection, a skipped newspaper or a game without a stored name
// or a marketplace reading the site has no job. The write connection is no
// stand-in: the job never uses it.
func TestEbayListingsJobNeedsTheReadConnection(t *testing.T) {
	withConfigCopy(t)
	Config().Game = matcher.GamePokemon
	savedRead, savedWrite, savedSkip := NewNewspaperDB, AuctionMatchDB, SkipNewspaper
	t.Cleanup(func() { NewNewspaperDB, AuctionMatchDB, SkipNewspaper = savedRead, savedWrite, savedSkip })
	SkipNewspaper = false
	NewNewspaperDB, AuctionMatchDB = nil, new(sql.DB)

	if job := testSite.newEbayListingsJob(); job != nil {
		t.Fatalf("a job with only the write connection: %+v", job)
	}

	NewNewspaperDB = new(sql.DB)
	job := testSite.newEbayListingsJob()
	if job == nil {
		t.Fatal("no job with the read connection")
	}
	if job.game != matcher.GamePokemon || job.gameName != "Pokemon" {
		t.Errorf("game %q, name %q, want the site's", job.game, job.gameName)
	}
	if db, ok := job.src.(ebaylistings.Database); !ok || db.DB != NewNewspaperDB {
		t.Errorf("source %#v, want the newspaper's read connection", job.src)
	}

	SkipNewspaper = true
	if testSite.newEbayListingsJob() != nil {
		t.Error("a job on an instance that skips the newspaper")
	}
	SkipNewspaper = false

	for _, game := range []matcher.Game{matcher.GameFleshAndBlood, matcher.GamePalworld} {
		Config().Game = game
		if slabtitle.MarketplaceVersion(game) != "" {
			t.Fatalf("%s now has a marketplace reading: move it to the games below", game)
		}
		if testSite.newEbayListingsJob() != nil {
			t.Errorf("%s has no marketplace reading and got a job", game)
		}
	}
	for _, game := range slabtitle.MarketplaceGames() {
		Config().Game = game
		if testSite.newEbayListingsJob() == nil {
			t.Errorf("%s has a marketplace reading and got no job", game)
		}
	}
}

// A game the setting does not name is shown nothing: nil is published in place
// of the snapshot held, with no query.
func TestEbayListingsOffPublishesNothingAndAsksNothing(t *testing.T) {
	rig := newEbayListingsRig(t)
	rig.live = []string{"Magic"}
	rig.hold(time.Hour)

	rig.job.run()

	if rig.src.rowsCalls != 0 || rig.src.crawlCalls != 0 {
		t.Errorf("asked the database %d and %d times while off", rig.src.rowsCalls, rig.src.crawlCalls)
	}
	if len(rig.puts) != 1 || rig.puts[0] != nil {
		t.Errorf("published %v, want nil once", rig.puts)
	}
	if rig.held() != 0 {
		t.Errorf("held %d listings while off, want none", rig.held())
	}
	if rig.result != "off" || rig.problem != "" {
		t.Errorf("reported %q %q, want off and no problem", rig.result, rig.problem)
	}
}

func TestEbayListingsResultLine(t *testing.T) {
	rig := newEbayListingsRig(t)
	rig.src.rows = []ebaylistings.Row{
		ebayListingsRow("a", 10, time.Hour),
		ebayListingsRow("b", 12, time.Hour),
		{ItemID: "c", URL: "https://www.ebay.com/itm/c", ImageURL: "https://i.ebayimg.com/images/c.jpg", Price: 5,
			SeenAt: ebayListingsNow.Add(-time.Hour), TitleChangedAt: ebayListingsNow.Add(-time.Hour)},
	}
	rig.hours = 24

	rig.job.run()

	if want := "read 3, shown 2 in 1 slab, skipped 1 " + ebaymatch.NoMatchUnmatched; rig.result != want {
		t.Errorf("result %q, want %q", rig.result, want)
	}
	if rig.problem != "" {
		t.Errorf("problem %q for a healthy crawl", rig.problem)
	}
	if rig.src.gotGame != "Pokemon" || !rig.src.gotSince.Equal(ebayListingsNow.Add(-24*time.Hour)) {
		t.Errorf("read %q since %v, want the game's name and the setting's 24 hours", rig.src.gotGame, rig.src.gotSince)
	}
	snap := rig.lastPublished(t)
	if len(snap.Cards) != 1 || snap.Game != "Pokemon" {
		t.Errorf("published %+v, want one card of the game", snap)
	}
	if rig.reports != 1 {
		t.Errorf("reported %d times, want once", rig.reports)
	}
}

// A failed read keeps what is held while it is younger than the listing age and
// of this datastore, then drops it.
func TestEbayListingsKeepsThenDropsOnFailedRead(t *testing.T) {
	rig := newEbayListingsRig(t)
	rig.src.rowsErr = errors.New("connection refused")
	rig.hours = 24
	rig.hold(23 * time.Hour)

	rig.job.run()

	if rig.held() != 1 || len(rig.puts) != 0 {
		t.Errorf("held %d listings, published %d: a snapshot of 23 hours is kept", rig.held(), len(rig.puts))
	}
	if !strings.Contains(rig.problem, "connection refused") || strings.Contains(rig.problem, "dropped") || rig.result != "" {
		t.Errorf("reported %q %q, want the failure alone", rig.result, rig.problem)
	}

	rig.now = rig.now.Add(2 * time.Hour)
	rig.job.run()

	if rig.held() != 0 {
		t.Errorf("held %d listings after 25 hours, want none", rig.held())
	}
	if !strings.Contains(rig.problem, "connection refused; listings dropped") {
		t.Errorf("problem %q, want the failure and that the listings were dropped", rig.problem)
	}
}

// Before the newspaper has created the eBay tables the read fails on them:
// that is noted, with no problem and none of the database's text.
func TestEbayListingsMissingTablesAreNoProblem(t *testing.T) {
	rig := newEbayListingsRig(t)
	// Load wraps the source's error
	rig.src.rowsErr = &pq.Error{Code: "42P01", Message: `relation "ebaylistingmodel" does not exist`}

	rig.job.run()

	if rig.result != "the eBay tables are not there yet" || rig.problem != "" {
		t.Errorf("reported %q / %q, want the tables noted missing and no problem", rig.result, rig.problem)
	}
	if len(rig.puts) != 0 || rig.src.crawlCalls != 0 {
		t.Errorf("published %d snapshots and read the crawl %d times after a failed read", len(rig.puts), rig.src.crawlCalls)
	}
}

// A snapshot matched to another datastore goes with it, however young.
func TestEbayListingsFailedReadAfterDatastoreSwapDropsHeld(t *testing.T) {
	rig := newEbayListingsRig(t)
	rig.src.rowsErr = errors.New("connection refused")
	rig.hold(time.Hour)
	other, err := matcher.Open(matcher.GamePokemon, strings.NewReader(ebayListingsDatastore))
	if err != nil {
		t.Fatal(err)
	}
	rig.swapDatastore(other)

	rig.job.run()

	if rig.held() != 0 {
		t.Errorf("held %d listings matched to the old datastore", rig.held())
	}
	if !strings.Contains(rig.problem, "; listings dropped") {
		t.Errorf("problem %q, want that the listings were dropped", rig.problem)
	}
}

// A malformed row fails the whole read as any other failure.
func TestEbayListingsFailedCrawlReadIsAProblem(t *testing.T) {
	rig := newEbayListingsRig(t)
	rig.src.crawlErr = errors.New("no crawl table")

	rig.job.run()

	if !strings.Contains(rig.problem, "no crawl table") {
		t.Errorf("problem %q, want the failure", rig.problem)
	}
}

func TestEbayListingsDeadCrawlBySeenTime(t *testing.T) {
	rig := newEbayListingsRig(t)
	rig.src.seen = sql.NullTime{Time: ebayListingsNow.Add(-ebayListingsStaleAfter - time.Minute), Valid: true}

	rig.job.run()

	if want := "no eBay listing seen for Pokemon in the last 12 hours"; !strings.Contains(rig.problem, want) {
		t.Errorf("problem %q, want %q", rig.problem, want)
	}

	rig.src.seen = sql.NullTime{}
	rig.job.run()
	if !strings.Contains(rig.problem, "no eBay listing seen for Pokemon") {
		t.Errorf("problem %q for a game never seen", rig.problem)
	}

	rig.src.seen = sql.NullTime{Time: ebayListingsNow.Add(-ebayListingsStaleAfter + time.Minute), Valid: true}
	rig.job.run()
	if rig.problem != "" {
		t.Errorf("problem %q for a crawl seen within 12 hours", rig.problem)
	}
}

func TestEbayListingsDeadCrawlByCycle(t *testing.T) {
	rig := newEbayListingsRig(t)
	rig.hours = 24
	rig.src.cycle = sql.NullTime{Time: ebayListingsNow.Add(-49 * time.Hour), Valid: true}

	rig.job.run()

	if want := "no full crawl of Pokemon in 48 hours"; !strings.Contains(rig.problem, want) {
		t.Errorf("problem %q, want %q", rig.problem, want)
	}

	rig.src.cycle = sql.NullTime{Time: ebayListingsNow.Add(-47 * time.Hour), Valid: true}
	rig.job.run()
	if rig.problem != "" {
		t.Errorf("problem %q for a cycle finished 47 hours ago", rig.problem)
	}
}

func TestEbayListingsNullCycleIsNotAProblem(t *testing.T) {
	rig := newEbayListingsRig(t)
	rig.src.cycle = sql.NullTime{}
	rig.src.rows = []ebaylistings.Row{ebayListingsRow("a", 10, time.Hour)}

	rig.job.run()

	if rig.problem != "" {
		t.Errorf("problem %q for a crawl that has not finished a cycle yet", rig.problem)
	}
	if want := "read 1, shown 1 in 1 slab; no full cycle yet"; rig.result != want {
		t.Errorf("result %q, want %q", rig.result, want)
	}
}

// A setting that names a game this build has no reading for is ignored, and
// the load says what it dropped, for as long as the file holds it.
func TestEbayListingsUnknownGameInSettingIsReportedAndIgnored(t *testing.T) {
	withInfrastructureConfig(t, "infrastructure.json")
	t.Cleanup(func() { ebayListingsLive.dropped.Store(nil) })

	publishInfrastructure("infrastructure.json", infrastructure.Config{
		GoogleCredentials: "file.json",
		EbayListingsLive:  []string{"Pokemon", "Some Future Game", "Pokemon"},
	})
	infra := Infrastructure()
	if len(infra.EbayListingsLive) != 1 || infra.EbayListingsLive[0] != "Pokemon" {
		t.Errorf("ebay_listings_live %v, want Pokemon alone", infra.EbayListingsLive)
	}
	if written := infrastructureFile().EbayListingsLive; len(written) != 3 {
		t.Errorf("the file as written lost entries: %v", written)
	}
	if infra.GoogleCredentials != "file.json" {
		t.Errorf("lost the rest of the file: %+v", infra)
	}
	note := ebayListingsLive.withDropped("")
	for _, want := range []string{`"Some Future Game"`, "infrastructure.json", ebaylistings.Setting} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q does not name %s", note, want)
		}
	}
	if got := ebayListingsLive.withDropped("boom"); got != "boom; "+note {
		t.Errorf("problem %q, want boom then the note", got)
	}

	rig := newEbayListingsRig(t)
	rig.job.run()
	if !strings.Contains(rig.problem, "Some Future Game") {
		t.Errorf("problem %q, want the dropped game", rig.problem)
	}

	publishInfrastructure("infrastructure.json", infrastructure.Config{EbayListingsLive: []string{"Pokemon"}})
	if note := ebayListingsLive.withDropped(""); note != "" {
		t.Errorf("note %q after a clean file, want none", note)
	}
}

// The job runs ten minutes after the match job, to read what it has just
// matched, and a run is stopped after five minutes.
func TestEbayListingsScheduleFollowsTheMatchJob(t *testing.T) {
	schedule, err := cron.Parse(ebayListingsSchedule)
	if err != nil {
		t.Fatal(err)
	}
	match, err := cron.Parse(ebayMatchSchedule)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	matched := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	for _, want := range []string{"14:20", "14:50", "15:20"} {
		at, matched = schedule.Next(at), match.Next(matched)
		if got := at.Format("15:04"); got != want {
			t.Errorf("next run %s, want %s", got, want)
		}
		if gap := at.Sub(matched); gap != 10*time.Minute {
			t.Errorf("run at %s follows the match job at %s by %v, want 10 minutes", at.Format("15:04"), matched.Format("15:04"), gap)
		}
	}
	if ebayListingsTimeout != 5*time.Minute || ebayListingsStaleAfter != 12*time.Hour {
		t.Errorf("timeout %v, stale after %v, want 5 minutes and 12 hours", ebayListingsTimeout, ebayListingsStaleAfter)
	}
}

func TestEbayListingsRunWhileRunningCallsNothing(t *testing.T) {
	rig := newEbayListingsRig(t)
	rig.job.running.Lock()
	rig.job.run()
	rig.job.running.Unlock()

	if rig.src.rowsCalls != 0 || len(rig.puts) != 0 || rig.reports != 0 {
		t.Errorf("a run while running read %d times, published %d, reported %d", rig.src.rowsCalls, len(rig.puts), rig.reports)
	}
	if len(rig.noted) != 1 || rig.noted[0] != "still running" {
		t.Errorf("noted %q, want still running", rig.noted)
	}
}

// Before the datastore has loaded there is nothing to match against, and the
// run says nothing; one that reloads meanwhile is read once more on the new
// backend.
func TestEbayListingsDatastoreLoadingAndReloading(t *testing.T) {
	rig := newEbayListingsRig(t)
	loaded := rig.backend
	rig.swapDatastore(&matcher.Backend{Game: matcher.GamePokemon})
	rig.job.run()
	if rig.src.rowsCalls != 0 || rig.reports != 0 {
		t.Errorf("ran before the datastore loaded: %d reads, %d reports", rig.src.rowsCalls, rig.reports)
	}

	rig.swapDatastore(loaded)
	other, err := matcher.Open(matcher.GamePokemon, strings.NewReader(ebayListingsDatastore))
	if err != nil {
		t.Fatal(err)
	}
	rig.job.datastore = func() *matcher.Backend {
		rig.mu.Lock()
		defer rig.mu.Unlock()
		if rig.src.rowsCalls == 1 {
			rig.backend = other
		}
		return rig.backend
	}
	rig.job.run()
	if rig.src.rowsCalls != 2 {
		t.Errorf("read %d times, want one pass and one more on the new datastore", rig.src.rowsCalls)
	}
}

// A datastore that reloads while the crawl is read still gets its second pass.
func TestEbayListingsReloadDuringCrawlGetsASecondPass(t *testing.T) {
	rig := newEbayListingsRig(t)
	other, err := matcher.Open(matcher.GamePokemon, strings.NewReader(ebayListingsDatastore))
	if err != nil {
		t.Fatal(err)
	}
	rig.src.onCrawl = func() {
		if rig.src.crawlCalls == 1 {
			rig.swapDatastore(other)
		}
	}
	rig.job.run()
	if rig.src.rowsCalls != 2 {
		t.Errorf("read %d times, want a second pass for the reload during the crawl", rig.src.rowsCalls)
	}
}

// A server that is stopping is no problem of the job's, whichever read it cut.
func TestEbayListingsShutdownReportsNothing(t *testing.T) {
	for _, tc := range []string{"load", "crawl"} {
		rig := newEbayListingsRig(t)
		ctx, cancel := context.WithCancel(context.Background())
		rig.job.ctx = ctx
		if tc == "load" {
			rig.src.rowsErr = context.Canceled
			cancel()
		} else {
			rig.src.crawlErr = context.Canceled
			rig.src.onCrawl = cancel
		}
		rig.job.run()
		if rig.reports != 0 || rig.problem != "" {
			t.Errorf("%s: reported %q %q while stopping", tc, rig.result, rig.problem)
		}
		if len(rig.noted) != 1 || rig.noted[0] != "stopped with the server" {
			t.Errorf("%s: noted %q, want stopped with the server", tc, rig.noted)
		}
	}
}
