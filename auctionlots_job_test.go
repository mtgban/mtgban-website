package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/auctionlots"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
)

var lotsNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

const fanatics = "FCAuction"

// lotsSeller is the Fanatics seller as the loader builds it, n lots of its own
// cards, read at ts.
func lotsSeller(n int, ts time.Time) mtgban.Seller {
	return lotsSellerOf(auctionlots.Houses()["fanatics"], n, ts)
}

// lotsSellerOf is house's seller as the loader builds it, n lots read at ts.
func lotsSellerOf(house auctionlots.House, n int, ts time.Time) mtgban.Seller {
	inv := mtgban.InventoryRecord{}
	for i := range n {
		inv[fmt.Sprintf("lot-card-%d", i)] = []mtgban.InventoryEntry{{
			Conditions: mtgban.NM, Price: 5, Quantity: 1, InstanceID: fmt.Sprint(i),
			Slab: &mtgban.Slab{Grader: "PSA", Score: 10},
		}}
	}
	return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
		Name: house.Name, Shorthand: house.Shorthand, GradedMode: true, AuctionMode: true,
		Game: matcher.GamePokemon, InventoryTimestamp: &ts,
	})
}

// lotsRig is the job over the site's real install and remove, a fake read and
// a clock the test sets.
type lotsRig struct {
	job     *auctionLotsJob
	reads   []string // the houses read, in order
	answer  func(house auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error)
	live    []string
	named   []string // what the file names for the game, known houses or not
	backend *matcher.Backend
	result  string
	problem string
	noted   []string
	during  func()
}

func loadedLotsBackend() *matcher.Backend {
	return &matcher.Backend{Game: matcher.GamePokemon, AllUUIDs: []string{"u1"}}
}

func newLotsRig(t *testing.T, stores ...mtgban.Seller) *lotsRig {
	t.Helper()
	withPrices(t, stores, nil)
	rig := &lotsRig{live: []string{"fanatics"}, backend: loadedLotsBackend()}
	rig.job = &auctionLotsJob{
		game:      matcher.GamePokemon,
		gameName:  "Pokemon",
		datastore: func() *matcher.Backend { return rig.backend },
		live:      func() []string { return rig.live },
		named: func() []string {
			if rig.named != nil {
				return rig.named
			}
			return rig.live
		},
		heldAt: testSite.auctionSellerTime,
		load: func(_ context.Context, _ auctionlots.Source, _ *matcher.Backend, _ matcher.Game, _ string,
			house auctionlots.House, _ time.Time) (mtgban.Seller, time.Time, map[string]int, error) {
			rig.reads = append(rig.reads, house.Source)
			if rig.during != nil {
				rig.during()
			}
			return rig.answer(house)
		},
		install: testSite.installAuctionSeller,
		remove:  testSite.removeAuctionSeller,
		now:     func() time.Time { return lotsNow },
		ctx:     context.Background(),
		report:  func(result, problem string) { rig.result, rig.problem = result, problem },
		note:    func(result string) { rig.noted = append(rig.noted, result) },
	}
	return rig
}

// lotsServed is the auction seller currently served under Fanatics' shorthand.
func lotsServed() (mtgban.Seller, bool) {
	return lotsServedUnder(fanatics)
}

// lotsServedUnder is the seller currently served under shorthand.
func lotsServedUnder(shorthand string) (mtgban.Seller, bool) {
	for _, seller := range currentPrices().sellers {
		if seller.Info().Shorthand == shorthand {
			return seller, true
		}
	}
	return nil, false
}

func lotsServedCount() int {
	seller, found := lotsServed()
	if !found {
		return -1
	}
	return len(seller.Inventory())
}

// A house the setting does not name is never read, and a site with the setting
// empty reports nothing.
func TestAuctionLotsJobNeverReadsAHouseNotSwitchedOn(t *testing.T) {
	rig := newLotsRig(t)
	rig.live = nil
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		t.Error("read a house that is not switched on")
		return nil, time.Time{}, nil, nil
	}
	rig.job.run()
	if len(rig.reads) != 0 || rig.result != "" || rig.problem != "" || len(rig.noted) != 0 {
		t.Errorf("reads %v, reported %q %q %q", rig.reads, rig.result, rig.problem, rig.noted)
	}
	if lotsServedCount() != -1 {
		t.Error("a seller appeared")
	}
}

func TestAuctionLotsJobInstallsTheSeller(t *testing.T) {
	rig := newLotsRig(t)
	read := lotsNow.Add(-10 * time.Minute)
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return lotsSeller(3, read), read, map[string]int{"grader": 2, "card": 1}, nil
	}
	rig.job.run()
	if lotsServedCount() != 3 {
		t.Fatalf("served %d lots, want 3", lotsServedCount())
	}
	if want := "Fanatics Collect: 3 lots, skipped 1 card, 2 grader"; rig.result != want || rig.problem != "" {
		t.Errorf("reported %q, %q, want %q", rig.result, rig.problem, want)
	}
	if !slices.Equal(rig.reads, []string{"fanatics"}) {
		t.Errorf("reads %v", rig.reads)
	}
}

// The seller is replaced by a smaller one, down to none, where updateSellers
// would refuse both: lots that ended must not stay on the page.
func TestAuctionLotsJobReplacesAndEmptiesTheSeller(t *testing.T) {
	rig := newLotsRig(t)
	size := 300
	read := lotsNow.Add(-time.Hour)
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		read = read.Add(time.Minute)
		return lotsSeller(size, read), read, nil, nil
	}
	rig.job.run()
	if lotsServedCount() != 300 {
		t.Fatalf("served %d, want 300", lotsServedCount())
	}

	size = 3
	rig.job.run()
	if lotsServedCount() != 3 || rig.problem != "" {
		t.Errorf("served %d after the shrink to 3, problem %q: the half-size refusal must not apply", lotsServedCount(), rig.problem)
	}

	size = 0
	rig.job.run()
	if lotsServedCount() != -1 {
		t.Errorf("served %d after the last lot ended, want no seller", lotsServedCount())
	}
	if rig.problem != "" || !strings.Contains(rig.result, "no live lots") {
		t.Errorf("reported %q, %q: a house between auctions is not a problem", rig.result, rig.problem)
	}
	// ...and a further run with none is still quiet.
	rig.job.run()
	if lotsServedCount() != -1 || rig.problem != "" {
		t.Errorf("served %d, problem %q", lotsServedCount(), rig.problem)
	}

	size = 5
	rig.job.run()
	if lotsServedCount() != 5 {
		t.Errorf("served %d when lots came back, want 5", lotsServedCount())
	}
}

// A crawl that stopped leaves its lots live until their end times with bids
// frozen, and the read leaves them out: no lots, and an open lot last seen
// long ago. The seller is taken down and the problem says why.
func TestAuctionLotsJobTakesDownASellerOfAStaleCrawl(t *testing.T) {
	rig := newLotsRig(t, lotsSeller(10, lotsNow.Add(-time.Hour)))
	read := lotsNow.Add(-auctionLotsStaleAfter - time.Hour)
	lots := 0
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return lotsSeller(lots, read), read, nil, nil
	}
	rig.job.run()
	if lotsServedCount() != -1 {
		t.Errorf("served %d lots from a crawl over %v old", lotsServedCount(), auctionLotsStaleAfter)
	}
	if !strings.Contains(rig.problem, "stale") || !strings.Contains(rig.problem, "Fanatics Collect") {
		t.Errorf("problem %q, want the stale crawl named", rig.problem)
	}

	// Just inside the limit it is served.
	read, lots = lotsNow.Add(-auctionLotsStaleAfter+time.Minute), 10
	rig.job.run()
	if lotsServedCount() != 10 || rig.problem != "" {
		t.Errorf("served %d, problem %q for a crawl just inside the limit", lotsServedCount(), rig.problem)
	}
}

// A house between auctions is no stale crawl: it has no open lot to have seen,
// so the seller is taken down and the run says so plainly.
func TestAuctionLotsJobHouseBetweenAuctionsIsNoProblem(t *testing.T) {
	rig := newLotsRig(t, lotsSeller(10, lotsNow.Add(-time.Hour)))
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return lotsSeller(0, time.Time{}), time.Time{}, nil, nil
	}
	rig.job.run()
	if lotsServedCount() != -1 {
		t.Errorf("served %d, want the seller taken down", lotsServedCount())
	}
	if rig.problem != "" || !strings.Contains(rig.result, "no live lots") {
		t.Errorf("reported %q, %q: a house with no open lot is not a problem", rig.result, rig.problem)
	}
}

// A failed read keeps a fresh seller and takes down one built from a sighting
// over auctionLotsStaleAfter old, saying so.
func TestAuctionLotsJobAFailedReadKeepsOnlyAFreshSeller(t *testing.T) {
	boom := func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return nil, time.Time{}, nil, errors.New("connection refused")
	}
	fresh := newLotsRig(t, lotsSeller(4, lotsNow.Add(-auctionLotsStaleAfter+time.Minute)))
	fresh.answer = boom
	fresh.job.run()
	if lotsServedCount() != 4 || !strings.Contains(fresh.problem, "connection refused") || strings.Contains(fresh.problem, "taken down") {
		t.Errorf("served %d, problem %q: a seller read just inside the limit stays", lotsServedCount(), fresh.problem)
	}

	old := newLotsRig(t, lotsSeller(4, lotsNow.Add(-auctionLotsStaleAfter-time.Minute)))
	old.answer = boom
	old.job.run()
	if lotsServedCount() != -1 {
		t.Errorf("served %d lots read over %v ago after a failed read", lotsServedCount(), auctionLotsStaleAfter)
	}
	if !strings.Contains(old.problem, "connection refused") || !strings.Contains(old.problem, "taken down") {
		t.Errorf("problem %q, want the failure and the seller taken down", old.problem)
	}
}

// A setting that names only houses this build does not know builds nothing; the
// run says so, with what the file dropped.
func TestAuctionLotsJobReportsASettingOfUnknownHousesOnly(t *testing.T) {
	rig := newLotsRig(t)
	rig.live = nil
	rig.named = []string{"sothebys"}
	note := "infrastructure x: dropped what this build does not know: auction_lots_live: nope"
	auctionLotsLive.dropped.Store(&note)
	t.Cleanup(func() { auctionLotsLive.dropped.Store(nil) })
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		t.Error("read a house")
		return nil, time.Time{}, nil, nil
	}
	rig.job.run()
	if !strings.Contains(rig.problem, "sothebys") || !strings.Contains(rig.problem, "Pokemon") || !strings.Contains(rig.problem, "infrastructure x") {
		t.Errorf("problem %q, want the unknown house, the game and the file's note", rig.problem)
	}
	// With nothing named at all the run clears the houses' problem once,
	// keeping the file's note, and then says nothing.
	rig.named = []string{}
	rig.job.run()
	if strings.Contains(rig.problem, "sothebys") || rig.problem != note {
		t.Errorf("problem %q for an empty setting, want the file's note alone", rig.problem)
	}
	rig.result, rig.problem = "", ""
	rig.job.run()
	if rig.result != "" || rig.problem != "" {
		t.Errorf("a run after the clearing one reported %q, %q", rig.result, rig.problem)
	}
	// The file fixed, the note it left is cleared once.
	auctionLotsLive.dropped.Store(nil)
	rig.problem = note
	rig.job.run()
	if rig.result == "" || rig.problem != "" {
		t.Errorf("reported %q, %q once the file dropped nothing, want the note cleared", rig.result, rig.problem)
	}
}

// A datastore that reloads while a run is going is gone round once more on the
// new one before the guard is released, and no more than once.
func TestAuctionLotsJobGoesRoundAgainOnAReplacedDatastore(t *testing.T) {
	rig := newLotsRig(t)
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return lotsSeller(2, lotsNow), lotsNow, nil, nil
	}
	var seen []*matcher.Backend
	rig.job.load = func(_ context.Context, _ auctionlots.Source, b *matcher.Backend, _ matcher.Game, _ string,
		house auctionlots.House, _ time.Time) (mtgban.Seller, time.Time, map[string]int, error) {
		seen = append(seen, b)
		rig.backend = loadedLotsBackend() // every read finds the datastore replaced
		return rig.answer(house)
	}
	first := rig.backend
	rig.job.run()
	if len(seen) != 2 || seen[0] != first || seen[1] == first {
		t.Errorf("read on %d backends, want 2, the second a new one", len(seen))
	}

	// No second pass for a server that is stopping.
	rig2 := newLotsRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	rig2.job.ctx = ctx
	rig2.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		rig2.backend = loadedLotsBackend()
		cancel()
		return lotsSeller(2, lotsNow), lotsNow, nil, nil
	}
	rig2.job.run()
	if len(rig2.reads) != 1 {
		t.Errorf("read %d times with the server stopping, want 1", len(rig2.reads))
	}
}

// A store dump arriving under an auction seller's shorthand is refused, and the
// seller stays; a store's own shorthand is still replaced.
func TestUpdateSellersRefusesAStoreDumpOnAnAuctionShorthand(t *testing.T) {
	store := inventoryOf("ZZSTORE", 2, lotsNow)
	withPrices(t, []mtgban.Seller{store}, nil)
	err := testSite.installAuctionSeller(lotsSeller(3, lotsNow))
	if err != nil {
		t.Fatal(err)
	}
	for _, shorthand := range []string{fanatics, strings.ToLower(fanatics)} {
		err = testSite.updateSellers(inventoryOf(shorthand, 5, lotsNow.Add(time.Hour)))
		if err == nil || !strings.Contains(err.Error(), "auction seller") {
			t.Errorf("%s: err %v, want the store dump refused as an auction seller's shorthand", shorthand, err)
		}
	}
	if seller, found := lotsServed(); !found || !auctionSeller(seller.Info()) || lotsServedCount() != 3 {
		t.Errorf("served %v after the refusal", found)
	}
	err = testSite.updateSellers(inventoryOf("ZZSTORE", 3, lotsNow.Add(time.Hour)))
	if err != nil {
		t.Errorf("a store's own update was refused: %v", err)
	}
}

// Two houses switched on for one game have a seller each, built from their own
// read, and neither overwrites the other; switching one off takes down that
// one alone.
func TestAuctionLotsJobKeepsEachHousesSellerApart(t *testing.T) {
	rig := newLotsRig(t)
	rig.live = []string{"fanatics", "goldin"}
	read := lotsNow.Add(-10 * time.Minute)
	counts := map[string]int{"fanatics": 3, "goldin": 5, "alt": 7}
	rig.answer = func(house auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return lotsSellerOf(house, counts[house.Source], read), read, nil, nil
	}
	rig.job.run()
	for source, shorthand := range map[string]string{"fanatics": "FCAuction", "goldin": "GDAuction"} {
		seller, found := lotsServedUnder(shorthand)
		if !found || len(seller.Inventory()) != counts[source] || seller.Info().Name != auctionlots.Houses()[source].Name {
			t.Errorf("%s: served %v (%v), want %d lots of its own", source, seller, found, counts[source])
		}
	}
	if _, found := lotsServedUnder("ALTAuction"); found {
		t.Error("alt is not switched on and has a seller")
	}
	if !slices.Equal(rig.reads, []string{"fanatics", "goldin"}) {
		t.Errorf("reads %v", rig.reads)
	}

	// Alt joins, Fanatics leaves: only Fanatics goes.
	rig.live = []string{"goldin", "alt"}
	rig.job.run()
	if _, found := lotsServedUnder("FCAuction"); found {
		t.Error("fanatics was switched off and is still served")
	}
	for _, shorthand := range []string{"GDAuction", "ALTAuction"} {
		if _, found := lotsServedUnder(shorthand); !found {
			t.Errorf("%s is missing after fanatics was switched off", shorthand)
		}
	}
	if seller, _ := lotsServedUnder("GDAuction"); len(seller.Inventory()) != 5 {
		t.Errorf("goldin's seller holds %d lots, want its own 5", len(seller.Inventory()))
	}
	if !strings.Contains(rig.result, "Fanatics Collect: taken down") {
		t.Errorf("reported %q", rig.result)
	}
}

// A house taken out of the setting is taken down on the next run, and read no
// more.
func TestAuctionLotsJobTakesDownAHouseSwitchedOff(t *testing.T) {
	rig := newLotsRig(t, lotsSeller(10, lotsNow.Add(-time.Hour)))
	rig.live = nil
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		t.Error("read a house that is switched off")
		return nil, time.Time{}, nil, nil
	}
	rig.job.run()
	if lotsServedCount() != -1 {
		t.Errorf("served %d lots of a house switched off", lotsServedCount())
	}
	if rig.problem != "" || !strings.Contains(rig.result, "taken down") {
		t.Errorf("reported %q, %q", rig.result, rig.problem)
	}
	rig.result = ""
	rig.job.run()
	if rig.result != "" {
		t.Errorf("a second run reported %q", rig.result)
	}

	// A house that failed to read, switched off, clears its problem once.
	rig.live = []string{"fanatics"}
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return nil, time.Time{}, nil, errors.New("the read broke")
	}
	rig.job.run()
	if !strings.Contains(rig.problem, "the read broke") {
		t.Fatalf("a failed read reported %q", rig.problem)
	}
	rig.live = nil
	rig.job.run()
	if rig.problem != "" || rig.result == "" {
		t.Errorf("switching the house off left %q, %q", rig.result, rig.problem)
	}
	rig.result = ""
	rig.job.run()
	if rig.result != "" {
		t.Errorf("a run after the clearing one reported %q", rig.result)
	}
}

// A store that happens to carry the shorthand is never taken down by a house
// switched off.
func TestAuctionLotsJobLeavesAStoreOfTheSameShorthand(t *testing.T) {
	rig := newLotsRig(t, inventoryOf(fanatics, 3, lotsNow))
	rig.live = nil
	rig.job.run()
	if lotsServedCount() != 3 || rig.result != "" {
		t.Errorf("served %d, reported %q", lotsServedCount(), rig.result)
	}
}

// A seller older than the one held is refused and the held one stays; so is a
// read that fails, which reports the problem and keeps what is served.
func TestAuctionLotsJobKeepsTheSellerOnARefusalOrAFailedRead(t *testing.T) {
	held := lotsNow.Add(-10 * time.Minute)
	rig := newLotsRig(t, lotsSeller(4, held))
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		older := held.Add(-time.Minute)
		return lotsSeller(9, older), older, nil, nil
	}
	rig.job.run()
	if lotsServedCount() != 4 || !strings.Contains(rig.problem, "older") {
		t.Errorf("served %d, problem %q, want the older seller refused", lotsServedCount(), rig.problem)
	}

	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return nil, time.Time{}, nil, errors.New("connection refused")
	}
	rig.job.run()
	if lotsServedCount() != 4 || !strings.Contains(rig.problem, "connection refused") {
		t.Errorf("served %d, problem %q after a failed read", lotsServedCount(), rig.problem)
	}

	// The run after it, answering, clears the problem.
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return lotsSeller(6, lotsNow), lotsNow, nil, nil
	}
	rig.job.run()
	if lotsServedCount() != 6 || rig.problem != "" {
		t.Errorf("served %d, problem %q", lotsServedCount(), rig.problem)
	}
}

func TestAuctionLotsJobReportsWhatTheInfrastructureFileDropped(t *testing.T) {
	rig := newLotsRig(t)
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return nil, time.Time{}, nil, errors.New("boom")
	}
	note := "infrastructure x: dropped what this build does not know: auction_lots_live: nope"
	auctionLotsLive.dropped.Store(&note)
	t.Cleanup(func() { auctionLotsLive.dropped.Store(nil) })
	rig.job.run()
	if !strings.Contains(rig.problem, "boom; infrastructure x") {
		t.Errorf("problem %q, want the failure then the note", rig.problem)
	}
}

func TestAuctionLotsJobWaitsForTheDatastore(t *testing.T) {
	rig := newLotsRig(t)
	rig.backend = &matcher.Backend{Game: matcher.GamePokemon}
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		t.Error("read before the datastore loaded")
		return nil, time.Time{}, nil, nil
	}
	rig.job.run()
	if rig.result != "" || len(rig.noted) != 0 {
		t.Errorf("reported %q %q", rig.result, rig.noted)
	}
}

func TestAuctionLotsJobRunsOneAtATime(t *testing.T) {
	rig := newLotsRig(t)
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		return lotsSeller(1, lotsNow), lotsNow, nil, nil
	}
	rig.during = func() {
		rig.during = nil
		rig.job.run()
	}
	rig.job.run()
	if len(rig.reads) != 1 || !slices.Equal(rig.noted, []string{"still running"}) {
		t.Errorf("reads %v, noted %q", rig.reads, rig.noted)
	}
}

// A server that is stopping reports nothing of the reads it cut short.
func TestAuctionLotsJobStoppingWithTheServerReportsNothing(t *testing.T) {
	rig := newLotsRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	rig.job.ctx = ctx
	rig.answer = func(auctionlots.House) (mtgban.Seller, time.Time, map[string]int, error) {
		cancel()
		return nil, time.Time{}, nil, context.Canceled
	}
	rig.job.run()
	if rig.result != "" || rig.problem != "" {
		t.Errorf("reported %q, %q", rig.result, rig.problem)
	}
}

// The job exists where the newspaper is read, in dev mode too: it only reads.
func TestAuctionLotsJobExistsWhereTheNewspaperIsRead(t *testing.T) {
	withConfigCopy(t)
	Config().Game = matcher.GamePokemon
	savedRead, savedSkip, savedDev := NewNewspaperDB, SkipNewspaper, DevMode
	t.Cleanup(func() { NewNewspaperDB, SkipNewspaper, DevMode = savedRead, savedSkip, savedDev })
	SkipNewspaper, DevMode = false, false

	NewNewspaperDB = nil
	if testSite.newAuctionLotsJob() != nil {
		t.Error("a job with no newspaper connection")
	}
	NewNewspaperDB = new(sql.DB)
	job := testSite.newAuctionLotsJob()
	if job == nil || job.gameName != "Pokemon" || job.game != matcher.GamePokemon {
		t.Fatalf("job %+v, want one for Pokemon", job)
	}
	DevMode = true
	if testSite.newAuctionLotsJob() == nil {
		t.Error("no job in dev mode, where the datastore load starts it once")
	}
	SkipNewspaper = true
	if testSite.newAuctionLotsJob() != nil {
		t.Error("a job on an instance that skips the newspaper")
	}
	SkipNewspaper = false
	Config().Game = "nonesuch"
	if testSite.newAuctionLotsJob() != nil {
		t.Error("a job for a game the site does not know")
	}
}

// auctionLotsJob.live reads the setting under the site's game name, from the
// infrastructure in effect.
func TestAuctionLotsJobReadsTheInfrastructureSetting(t *testing.T) {
	withConfigCopy(t)
	Config().Game = matcher.GamePokemon
	savedRead, savedSkip := NewNewspaperDB, SkipNewspaper
	t.Cleanup(func() { NewNewspaperDB, SkipNewspaper = savedRead, savedSkip })
	SkipNewspaper, NewNewspaperDB = false, new(sql.DB)
	Config().AuctionLotsLive = map[string][]string{"Pokemon": {"fanatics"}, "Disney Lorcana": {"goldin"}}
	job := testSite.newAuctionLotsJob()
	if got := job.live(); !slices.Equal(got, []string{"fanatics"}) {
		t.Errorf("live %v, want Pokemon's fanatics", got)
	}
}

func TestInstallAuctionSellerPlacesAndRefuses(t *testing.T) {
	zz := inventoryOf("ZZSTORE", 2, lotsNow)
	aa := inventoryOf("AASTORE", 2, lotsNow)
	withPrices(t, []mtgban.Seller{aa, zz}, nil)

	err := testSite.installAuctionSeller(lotsSeller(2, lotsNow))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := servedShorthands()
	// By name: AASTORE, Fanatics Collect, ZZSTORE.
	if want := []string{"AASTORE", fanatics, "ZZSTORE"}; !slices.Equal(got, want) {
		t.Errorf("served %v, want %v", got, want)
	}
	for _, store := range currentPrices().storeSellers() {
		if store.Info().Shorthand == fanatics {
			t.Error("the auction seller is among the store sellers")
		}
	}
	if _, found := currentPrices().scraperInfo(fanatics); !found {
		t.Error("the seller's name cannot be looked up")
	}

	before := currentPrices()
	for name, seller := range map[string]mtgban.Seller{
		"older":                     lotsSeller(2, lotsNow.Add(-time.Second)),
		"same name":                 mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "AASTORE", AuctionMode: true, InventoryTimestamp: &lotsNow}),
		"same name in another case": mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "aastore", AuctionMode: true, InventoryTimestamp: &lotsNow}),
	} {
		err := testSite.installAuctionSeller(seller)
		if err == nil {
			t.Errorf("%s was installed", name)
		}
	}
	if currentPrices() != before {
		t.Error("a refusal published a snapshot")
	}

	// The same time is not older.
	err = testSite.installAuctionSeller(lotsSeller(7, lotsNow))
	if err != nil || lotsServedCount() != 7 {
		t.Errorf("same-time install: %v, %d served", err, lotsServedCount())
	}
	if !testSite.removeAuctionSeller(fanatics) || testSite.removeAuctionSeller(fanatics) {
		t.Error("remove should report the first removal alone")
	}
	got, _ = servedShorthands()
	if want := []string{"AASTORE", "ZZSTORE"}; !slices.Equal(got, want) {
		t.Errorf("served %v after the removal, want the stores", got)
	}
}

// removeAuctionSeller never removes a store, whatever its shorthand, and
// dropping a session store never removes an auction seller.
func TestRemoveAuctionSellerLeavesStores(t *testing.T) {
	withPrices(t, []mtgban.Seller{inventoryOf(fanatics, 2, lotsNow)}, nil)
	if testSite.removeAuctionSeller(fanatics) {
		t.Error("removed a store")
	}
	if got, _ := servedShorthands(); !slices.Equal(got, []string{fanatics}) {
		t.Errorf("served %v", got)
	}

	withPrices(t, []mtgban.Seller{lotsSeller(2, lotsNow)}, nil)
	testSite.dropSessionScraper(sessionstore.Retail, fanatics)
	if _, found := lotsServed(); !found {
		t.Error("dropping a session store removed the auction seller")
	}
}

// The deployment's own config is checked when it is read, and a bad
// auction_lots_live stops the load naming the house; in dev mode only the key is
// dropped, as auction_sales_live's is, and the rest of the file still loads.
func TestAuctionLotsLiveSettingAtLoad(t *testing.T) {
	savedDev := DevMode
	t.Cleanup(func() { DevMode = savedDev })

	bad := ConfigType{Port: "8099", Config: infrastructure.Config{AuctionLotsLive: map[string][]string{"Pokemon": {"sothebys"}}}}
	DevMode = false
	config := bad
	err := checkLiveSettings(&config)
	if err == nil || !strings.Contains(err.Error(), `"sothebys"`) || config.AuctionLotsLive == nil {
		t.Errorf("err %v, setting %v: want the load refused naming sothebys", err, config.AuctionLotsLive)
	}

	DevMode = true
	config = bad
	err = checkLiveSettings(&config)
	if err != nil || config.AuctionLotsLive != nil || config.Port != "8099" {
		t.Errorf("dev mode: err %v, setting %v, port %q: want the key dropped and nothing else", err, config.AuctionLotsLive, config.Port)
	}

	config = ConfigType{Config: infrastructure.Config{AuctionLotsLive: map[string][]string{"Pokemon": {"fanatics"}}}}
	err = checkLiveSettings(&config)
	if err != nil || len(config.AuctionLotsLive["Pokemon"]) != 1 {
		t.Errorf("a good setting: err %v, setting %v", err, config.AuctionLotsLive)
	}
}
