package main

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/auctionlots"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
)

func TestIsStale(t *testing.T) {
	now := time.Now()
	fresh := now.Add(-time.Hour)
	old := now.Add(-49 * time.Hour)
	atTheThreshold := now.Add(-StaleAfter)

	tests := []struct {
		name string
		ts   *time.Time
		want bool
	}{
		{"an hour old", &fresh, false},
		{"49 hours old", &old, true},
		{"exactly 48h old is not yet stale", &atTheThreshold, false},
		{"never loaded", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isStale(tt.ts, now)
			if got != tt.want {
				t.Errorf("isStale(%v) = %v, want %v", tt.ts, got, tt.want)
			}
		})
	}
}

func TestStaleBadge(t *testing.T) {
	now := time.Now()
	fresh := now.Add(-time.Hour)
	threeDays := now.Add(-72 * time.Hour)

	tests := []struct {
		name string
		ts   *time.Time
		want string
	}{
		{"fresh", &fresh, ""},
		{"3 days stale", &threeDays, "stale 3d"},
		{"never loaded", nil, "stale"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := staleBadge(tt.ts, now)
			if got != tt.want {
				t.Errorf("staleBadge(%v) = %q, want %q", tt.ts, got, tt.want)
			}
		})
	}
}

func TestClassifyStaleTransition(t *testing.T) {
	tests := []struct {
		name    string
		was, is bool
		want    staleTransition
	}{
		{"fresh, stays fresh", false, false, noStaleTransition},
		{"stale, stays stale", true, true, noStaleTransition},
		{"fresh goes stale", false, true, becameStale},
		{"stale recovers", true, false, staleRecovered},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyStaleTransition(tt.was, tt.is)
			if got != tt.want {
				t.Errorf("classifyStaleTransition(%v, %v) = %v, want %v", tt.was, tt.is, got, tt.want)
			}
		})
	}
}

// Pins that a stale/recovered transition notifies exactly once, and a
// repeat check while a row stays stale does not notify again.
func TestCheckStalenessTracksTransitionsOverRepeatedChecks(t *testing.T) {
	prevState := staleAlarmState.stale
	prevNotify := notifyStale
	t.Cleanup(func() {
		staleAlarmState.stale = prevState
		notifyStale = prevNotify
	})
	staleAlarmState.stale = map[string]bool{}

	var notices []string
	notifyStale = func(kind, message string) error {
		notices = append(notices, message)
		return nil
	}

	old := time.Now().Add(-72 * time.Hour)
	fresh := time.Now()
	sellers := []mtgban.Seller{inventoryOf("ZZSTALE", 1, old), inventoryOf("ZZFRESH", 1, fresh)}
	var noVendors []mtgban.Vendor
	withPrices(t, sellers, noVendors)

	testSite.checkStaleness()
	if !staleAlarmState.stale["ZZSTALE/retail"] {
		t.Fatal("first check did not record ZZSTALE/retail as stale")
	}
	if staleAlarmState.stale["ZZFRESH/retail"] {
		t.Fatal("first check wrongly recorded ZZFRESH/retail as stale")
	}
	if len(notices) != 1 {
		t.Fatalf("after going stale: %d notices, want 1: %v", len(notices), notices)
	}

	// A second check with nothing changed must not un-record the stale row,
	// nor notify again while it stays stale.
	testSite.checkStaleness()
	if !staleAlarmState.stale["ZZSTALE/retail"] {
		t.Fatal("second check lost ZZSTALE/retail's stale state")
	}
	if len(notices) != 1 {
		t.Fatalf("after a repeat check while still stale: %d notices, want still 1: %v", len(notices), notices)
	}

	// ZZSTALE loads fresh data: the next check must flip it back and notify
	// exactly once more, for the recovery.
	recovered := []mtgban.Seller{inventoryOf("ZZSTALE", 1, time.Now()), inventoryOf("ZZFRESH", 1, fresh)}
	withPrices(t, recovered, currentPrices().vendors)
	testSite.checkStaleness()
	if staleAlarmState.stale["ZZSTALE/retail"] {
		t.Fatal("check after a fresh load still reads ZZSTALE/retail as stale")
	}
	if len(notices) != 2 {
		t.Fatalf("after recovering: %d notices, want 2: %v", len(notices), notices)
	}
}

// Pins that checkStaleness never alarms on a session store, matching the
// dashboard's own stale banner.
func TestCheckStalenessSkipsSessionStores(t *testing.T) {
	prevState := staleAlarmState.stale
	prevNotify := notifyStale
	prevSessions := Sessions
	t.Cleanup(func() {
		staleAlarmState.stale = prevState
		notifyStale = prevNotify
		Sessions = prevSessions
	})
	staleAlarmState.stale = map[string]bool{}
	Sessions = sessionstore.New(sessionHooks(testSite))

	var notices []string
	notifyStale = func(kind, message string) error {
		notices = append(notices, message)
		return nil
	}

	var noSellers []mtgban.Seller
	var noVendors []mtgban.Vendor
	withPrices(t, noSellers, noVendors)

	// Publish stamps the served copy "now"; back-date it directly so the
	// row reads stale while Sessions still claims the shorthand.
	rows := []UploadEntry{{CardID: "uuid-a", OriginalPrice: 1}}
	_, err := Sessions.Publish(backend(), sessionstore.Retail, sessionInfo("ZZUPLOAD"), rows)
	if err != nil {
		t.Fatalf("publishing the session store: %s", err)
	}
	old := time.Now().Add(-72 * time.Hour)
	sellers := []mtgban.Seller{inventoryOf("ZZUPLOAD", 1, old)}
	withPrices(t, sellers, currentPrices().vendors)

	testSite.checkStaleness()
	if len(notices) != 0 {
		t.Errorf("a session store triggered the alarm: %v", notices)
	}
	if staleAlarmState.stale["ZZUPLOAD/retail"] {
		t.Error("a session store was recorded as stale")
	}
}

// withStaleAlarm serves sellers and starts the alarm from nothing, with post
// standing in for Discord.
func withStaleAlarm(t *testing.T, sellers []mtgban.Seller, post func(message string) error) {
	t.Helper()
	prevState := staleAlarmState.stale
	prevNotify := notifyStale
	t.Cleanup(func() {
		staleAlarmState.stale = prevState
		notifyStale = prevNotify
	})
	staleAlarmState.stale = map[string]bool{}
	notifyStale = func(_, message string) error { return post(message) }
	var noVendors []mtgban.Vendor
	withPrices(t, sellers, noVendors)
}

// The rows that go stale in one check are announced in one message, so a
// burst of them does not run into Discord's rate limit.
func TestCheckStalenessAnnouncesOneCheckTogether(t *testing.T) {
	old := time.Now().Add(-72 * time.Hour)
	var notices []string
	withStaleAlarm(t, []mtgban.Seller{inventoryOf("ZZA", 1, old), inventoryOf("ZZB", 1, old), inventoryOf("ZZC", 1, old)},
		func(message string) error {
			notices = append(notices, message)
			return nil
		})

	testSite.checkStaleness()
	if len(notices) != 1 || strings.Count(notices[0], "has not updated in") != 3 {
		t.Errorf("notices = %q, want one message naming all three", notices)
	}
}

// A message Discord refuses is not recorded as announced, so the next check
// posts it again; once it goes through, the row stays quiet.
func TestCheckStalenessRetriesARefusedAlarm(t *testing.T) {
	old := time.Now().Add(-72 * time.Hour)
	refuse := true
	var notices []string
	withStaleAlarm(t, []mtgban.Seller{inventoryOf("ZZSTALE", 1, old)}, func(message string) error {
		notices = append(notices, message)
		if refuse {
			return errors.New("429 Too Many Requests")
		}
		return nil
	})

	testSite.checkStaleness()
	if staleAlarmState.stale["ZZSTALE/retail"] {
		t.Error("a refused alarm was recorded as announced")
	}
	refuse = false
	testSite.checkStaleness()
	testSite.checkStaleness()
	if len(notices) != 2 || notices[0] != notices[1] {
		t.Errorf("notices = %q, want the refused alarm posted once more, then quiet", notices)
	}
	if !staleAlarmState.stale["ZZSTALE/retail"] {
		t.Error("the delivered alarm was not recorded")
	}
}

// Changes that do not fit one message go out in several; those in a
// message that went through are recorded even when a later one is refused.
func TestCheckStalenessSplitsWhatDoesNotFit(t *testing.T) {
	old := time.Now().Add(-72 * time.Hour)
	var sellers []mtgban.Seller
	for i := range 60 {
		sellers = append(sellers, inventoryOf(fmt.Sprintf("ZZSTORE%02d", i), 1, old))
	}
	var notices []string
	withStaleAlarm(t, sellers, func(message string) error {
		notices = append(notices, message)
		if len(notices) > 1 {
			return errors.New("429 Too Many Requests")
		}
		return nil
	})

	testSite.checkStaleness()
	if len(notices) != 2 || len(notices[0]) > staleMessageBudget {
		t.Fatalf("posted %d messages, the first of %d bytes: want two, within %d", len(notices), len(notices[0]), staleMessageBudget)
	}
	announced := strings.Count(notices[0], "\n") + 1
	var recorded int
	for _, stale := range staleAlarmState.stale {
		if stale {
			recorded++
		}
	}
	if recorded != announced || announced >= len(sellers) {
		t.Errorf("recorded %d rows, want the %d the first message announced of %d", recorded, announced, len(sellers))
	}
}

// withDropState starts each drop test from served sellers and vendors, no
// drops on record and a fresh alarm, and puts all of it back afterwards.
func withDropState(t *testing.T, sellers []mtgban.Seller, vendors []mtgban.Vendor) *[]string {
	t.Helper()
	prevDropped := droppedStoresPtr.Load()
	prevState := staleAlarmState.stale
	prevNotify := notifyStale
	prevSessions := Sessions
	prevSignals := ckSignalsPtr.Load()
	t.Cleanup(func() {
		droppedStoresPtr.Store(prevDropped)
		staleAlarmState.stale = prevState
		notifyStale = prevNotify
		Sessions = prevSessions
		ckSignalsPtr.Store(prevSignals)
	})
	withPrices(t, sellers, vendors)
	droppedStoresPtr.Store(nil)
	staleAlarmState.stale = map[string]bool{}
	Sessions = sessionstore.New(sessionHooks(testSite))

	var notices []string
	notifyStale = func(kind, message string) error {
		notices = append(notices, message)
		return nil
	}
	return &notices
}

func servedShorthands() (sellers, vendors []string) {
	for _, seller := range currentPrices().sellers {
		sellers = append(sellers, seller.Info().Shorthand)
	}
	for _, vendor := range currentPrices().vendors {
		vendors = append(vendors, vendor.Info().Shorthand)
	}
	return sellers, vendors
}

// A store whose data is past DropAfter stops being served on either side,
// while a merely stale one, a session store and one with no update time stay;
// a fresh load serves it again.
func TestDropStaleStoresStopsServingOnlyOldData(t *testing.T) {
	now := time.Now()
	old, stale := now.Add(-8*24*time.Hour), now.Add(-3*24*time.Hour)
	undated := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"uuid-0": {{Price: 1}}}, mtgban.ScraperInfo{Name: "ZZUNDATED", Shorthand: "ZZUNDATED"})
	withDropState(t, nil, []mtgban.Vendor{buylistOf("ZZOLDV", 1, old), buylistOf("ZZFRESHV", 1, now)})
	_, err := Sessions.Publish(backend(), sessionstore.Retail, sessionInfo("ZZUPLOAD"), []UploadEntry{{CardID: "uuid-a", OriginalPrice: 1}})
	if err != nil {
		t.Fatalf("publishing the session store: %s", err)
	}
	// Publish served the session store anew; serve the back-dated copy.
	sellers := []mtgban.Seller{inventoryOf("ZZOLD", 1, old), inventoryOf("ZZSTALE", 1, stale), inventoryOf("ZZUPLOAD", 1, old), undated}
	withPrices(t, sellers, currentPrices().vendors)

	testSite.dropStaleStores(now)

	gotSellers, gotVendors := servedShorthands()
	if !slices.Equal(gotSellers, []string{"ZZSTALE", "ZZUPLOAD", "ZZUNDATED"}) || !slices.Equal(gotVendors, []string{"ZZFRESHV"}) {
		t.Errorf("served sellers %v, vendors %v; want ZZOLD and ZZOLDV dropped", gotSellers, gotVendors)
	}
	if got := droppedStoresOf(currentPrices(), sessionstore.Retail); len(got) != 1 || got[0].info.Shorthand != "ZZOLD" {
		t.Errorf("dropped retail = %v, want ZZOLD", got)
	}

	err = testSite.updateSellers(inventoryOf("ZZOLD", 1, now))
	if err != nil {
		t.Fatalf("a fresh load was refused: %s", err)
	}
	if got := droppedStoresOf(currentPrices(), sessionstore.Retail); len(got) != 0 {
		t.Errorf("ZZOLD is served again but still listed as dropped: %v", got)
	}
}

// The alarm says once that a store is no longer served, and once that it is
// again; the dashboard lists it as dropped in between.
func TestCheckStalenessAnnouncesADropAndItsReturn(t *testing.T) {
	notices := withDropState(t, []mtgban.Seller{inventoryOf("ZZFRESH", 1, time.Now()), inventoryOf("ZZOLD", 1, time.Now().Add(-8*24*time.Hour))}, nil)

	testSite.checkStaleness()
	testSite.checkStaleness()
	if len(*notices) != 1 || !strings.Contains((*notices)[0], "(ZZOLD) is no longer served, not updated in 8d") {
		t.Fatalf("after two checks: %q, want one drop notice", *notices)
	}

	var pv PageVars
	adminScraperTable(currentPrices(), sessionstore.Retail, time.Now(), &pv)
	if len(pv.Tables) != 1 || len(pv.Tables[0]) != 2 || pv.Tables[0][1][1] != "ZZOLD" || pv.Tables[0][1][8] != "dropped 8d" {
		t.Errorf("dashboard = %q, want ZZOLD marked dropped 8d", pv.Tables)
	}

	sellers := []mtgban.Seller{inventoryOf("ZZFRESH", 1, time.Now()), inventoryOf("ZZOLD", 1, time.Now())}
	withPrices(t, sellers, currentPrices().vendors)
	testSite.checkStaleness()
	if len(*notices) != 2 || !strings.Contains((*notices)[1], "(ZZOLD) is served again") {
		t.Errorf("after a fresh load: %q, want a served-again notice", *notices)
	}
}

// Dropping CK takes its signals with it rather than leaving the last ones up.
func TestDroppingCKClearsItsSignals(t *testing.T) {
	withDropState(t, nil, []mtgban.Vendor{buylistOf("CK", 1, time.Now().Add(-8*24*time.Hour)), buylistOf("ZZFRESHV", 1, time.Now())})
	signals := map[string]ckView{"uuid-0": {PauseLabel: "paused"}}
	ckSignalsPtr.Store(&signals)

	testSite.dropStaleStores(time.Now())
	if ckSignalsPtr.Load() != nil {
		t.Error("CK was dropped but its signals are still served")
	}
}

// The sweep asks Sessions before taking testSite.scrapersMu: a session publish
// takes them the other way round, Sessions' lock and then, to install,
// testSite.scrapersMu, so holding both in the opposite order can deadlock.
func TestDropStaleStoresAsksSessionsBeforeLocking(t *testing.T) {
	withDropState(t, []mtgban.Seller{inventoryOf("ZZOLD", 1, time.Now().Add(-8*24*time.Hour))}, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	hooks := sessionHooks(testSite)
	hooks.Install = func(string, mtgban.Scraper) error {
		close(entered)
		<-release
		return nil
	}
	Sessions = sessionstore.New(hooks)

	published := make(chan error)
	go func() {
		_, err := Sessions.Publish(backend(), sessionstore.Retail, sessionInfo("ZZUPLOAD"), []UploadEntry{{CardID: "uuid-a", OriginalPrice: 1}})
		published <- err
	}()
	<-entered // the publish now holds Sessions' lock

	swept := make(chan struct{})
	go func() {
		testSite.dropStaleStores(time.Now())
		close(swept)
	}()
	// Wait for the sweep to block on Sessions, then see what it holds
	waitForStack(t, "takeStaleStores", "sessionstore.(*Registry).Is(")
	free := testSite.scrapersMu.TryLock()
	if free {
		testSite.scrapersMu.Unlock()
	}
	close(release)
	err := <-published
	if err != nil {
		t.Fatalf("publishing: %s", err)
	}
	<-swept
	if !free {
		t.Error("the sweep held testSite.scrapersMu while waiting on Sessions")
	}
}

// A store back from a drop is held to the size it had then, as a served
// store is: the first dump after an outage is the likeliest to be partial.
func TestAStoreBackFromADropIsHeldToItsSize(t *testing.T) {
	old := time.Now().Add(-8 * 24 * time.Hour)
	withDropState(t, []mtgban.Seller{inventoryOf("ZZFRESH", 1, time.Now()), inventoryOf("ZZOLD", 200, old)}, []mtgban.Vendor{buylistOf("ZZFRESHV", 1, time.Now()), buylistOf("ZZOLDV", 200, old)})
	testSite.dropStaleStores(time.Now())

	if testSite.updateSellers(inventoryOf("ZZOLD", 10, time.Now())) == nil {
		t.Error("a store dropped with 200 entries came back with 10")
	}
	if testSite.updateVendors(buylistOf("ZZOLDV", 10, time.Now())) == nil {
		t.Error("a buylist dropped with 200 entries came back with 10")
	}
	err := testSite.updateSellers(inventoryOf("ZZOLD", 150, time.Now()))
	if err != nil {
		t.Errorf("a store dropped with 200 entries was refused back with 150: %s", err)
	}
}

// A store announced stale, then dropped, is announced once more on its
// return, as served again, not also as fresh again.
func TestAReturnAfterADropIsAnnouncedOnce(t *testing.T) {
	notices := withDropState(t, []mtgban.Seller{inventoryOf("ZZFRESH", 1, time.Now()), inventoryOf("ZZOLD", 1, time.Now().Add(-3*24*time.Hour))}, nil)
	testSite.checkStaleness()

	sellers := []mtgban.Seller{inventoryOf("ZZFRESH", 1, time.Now()), inventoryOf("ZZOLD", 1, time.Now().Add(-8*24*time.Hour))}
	withPrices(t, sellers, currentPrices().vendors)
	testSite.checkStaleness()

	back := []mtgban.Seller{inventoryOf("ZZFRESH", 1, time.Now()), inventoryOf("ZZOLD", 1, time.Now())}
	withPrices(t, back, currentPrices().vendors)
	testSite.checkStaleness()

	// One check's lines go out as one message
	if len(*notices) != 3 || !strings.Contains((*notices)[2], "(ZZOLD) is served again") || strings.Contains((*notices)[2], "fresh again") {
		t.Errorf("notices = %q, want stale, dropped, then served again alone", *notices)
	}
}

// goroutinesIn counts the live goroutines whose stacks run through every one
// of frames.
func goroutinesIn(frames ...string) int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	for n == len(buf) {
		buf = make([]byte, 2*len(buf))
		n = runtime.Stack(buf, true)
	}
	var count int
	for stack := range strings.SplitSeq(string(buf[:n]), "\n\n") {
		if !slices.ContainsFunc(frames, func(frame string) bool { return !strings.Contains(stack, frame) }) {
			count++
		}
	}
	return count
}

// waitForStack waits until some goroutine's stack runs through every one of
// frames, so a test can act once another goroutine is known to be blocked.
func waitForStack(t *testing.T, frames ...string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if goroutinesIn(frames...) > 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("no goroutine reached %q", frames)
}

// waitForGoroutines waits until exactly want goroutines' stacks run through
// every one of frames. Past the deadline it fails the test but returns, for a
// test that has something held to let go of.
func waitForGoroutines(t *testing.T, want int, frames ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := goroutinesIn(frames...)
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("%d goroutines in %q, want %d", got, frames, want)
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// A drop announced to no one yet keeps the store's stale row as it was: if
// the store is back by the next check, that row still says it is fresh.
func TestARefusedDropLineKeepsTheStaleRow(t *testing.T) {
	notices := withDropState(t, []mtgban.Seller{inventoryOf("ZZFRESH", 1, time.Now()), inventoryOf("ZZOLD", 1, time.Now().Add(-3*24*time.Hour))}, nil)
	testSite.checkStaleness()

	sellers := []mtgban.Seller{inventoryOf("ZZFRESH", 1, time.Now()), inventoryOf("ZZOLD", 1, time.Now().Add(-8*24*time.Hour))}
	withPrices(t, sellers, currentPrices().vendors)
	notifyStale = func(string, string) error { return errors.New("refused") }
	testSite.checkStaleness()

	notifyStale = func(kind, message string) error {
		*notices = append(*notices, message)
		return nil
	}
	back := []mtgban.Seller{inventoryOf("ZZFRESH", 1, time.Now()), inventoryOf("ZZOLD", 1, time.Now())}
	withPrices(t, back, currentPrices().vendors)
	testSite.checkStaleness()

	if len(*notices) != 2 || !strings.Contains((*notices)[1], "(ZZOLD) is fresh again") {
		t.Errorf("notices = %q, want stale and then fresh again", *notices)
	}
}

// A fresh session store is not a real store left on its side: removing it
// would empty the side, so the last real store stays served beside it, where
// it was in the name-sorted snapshot.
func TestDropStaleStoresKeepsTheLastRealStoreBesideASessionStore(t *testing.T) {
	now := time.Now()
	withDropState(t, nil, nil)
	_, err := Sessions.Publish(backend(), sessionstore.Retail, sessionInfo("ZZUPLOAD"), []UploadEntry{{CardID: "uuid-a", OriginalPrice: 1}})
	if err != nil {
		t.Fatalf("publishing the session store: %s", err)
	}
	_, err = Sessions.Publish(backend(), sessionstore.Buylist, sessionInfo("ZZUPLOADV"), []UploadEntry{{CardID: "uuid-a", OriginalPrice: 1}})
	if err != nil {
		t.Fatalf("publishing the session store: %s", err)
	}
	sellers := append([]mtgban.Seller{inventoryOf("AAOLD", 1, now.Add(-8*24*time.Hour)), inventoryOf("AAOLDER", 1, now.Add(-9*24*time.Hour))}, currentPrices().sellers...)
	withPrices(t, sellers, currentPrices().vendors)
	vendors := append([]mtgban.Vendor{buylistOf("AAOLDV", 1, now.Add(-8*24*time.Hour)), buylistOf("AAOLDERV", 1, now.Add(-9*24*time.Hour))}, currentPrices().vendors...)
	withPrices(t, currentPrices().sellers, vendors)

	testSite.dropStaleStores(now)

	gotSellers, gotVendors := servedShorthands()
	if !slices.Equal(gotSellers, []string{"AAOLD", "ZZUPLOAD"}) || !slices.Equal(gotVendors, []string{"AAOLDV", "ZZUPLOADV"}) {
		t.Errorf("served sellers %v, vendors %v; want AAOLD and AAOLDV kept in place beside the session stores", gotSellers, gotVendors)
	}
}

// An undated store has no age to be fresh by, so it is not a real store left
// on its side: the dated one past DropAfter stays served beside it.
func TestDropStaleStoresKeepsTheLastDatedStoreBesideAnUndatedOne(t *testing.T) {
	now := time.Now()
	old := now.Add(-8 * 24 * time.Hour)
	undatedSeller := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"uuid-0": {{Price: 1}}}, mtgban.ScraperInfo{Shorthand: "ZZUNDATED"})
	undatedVendor := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{"uuid-0": {{BuyPrice: 1}}}, mtgban.ScraperInfo{Shorthand: "ZZUNDATEDV"})
	withDropState(t, []mtgban.Seller{undatedSeller, inventoryOf("ZZOLD", 1, old)}, []mtgban.Vendor{undatedVendor, buylistOf("ZZOLDV", 1, old)})

	testSite.dropStaleStores(now)

	gotSellers, gotVendors := servedShorthands()
	if !slices.Equal(gotSellers, []string{"ZZUNDATED", "ZZOLD"}) || !slices.Equal(gotVendors, []string{"ZZUNDATEDV", "ZZOLDV"}) {
		t.Errorf("served sellers %v, vendors %v; want ZZOLD and ZZOLDV kept beside the undated stores", gotSellers, gotVendors)
	}
}

// A store served while the sweep asks Sessions about the others is asked
// about too before the sweep decides: a fresh real one lets the old store go,
// a session store does not.
func TestDropStaleStoresAsksAgainAfterALoadMeanwhile(t *testing.T) {
	for _, tc := range []struct {
		name string
		real bool
		want []string
	}{
		{"a real store", true, []string{"ZZFRESH"}},
		{"a session store", false, []string{"ZZUPLOAD", "ZZOLD"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			withDropState(t, []mtgban.Seller{inventoryOf("ZZOLD", 1, now.Add(-8*24*time.Hour))}, nil)
			entered, release := make(chan struct{}), make(chan struct{})
			hooks := sessionHooks(testSite)
			hooks.Install = func(kind string, scraper mtgban.Scraper) error {
				close(entered)
				<-release
				if tc.real {
					return nil
				}
				return testSite.installSessionScraper(kind, scraper)
			}
			Sessions = sessionstore.New(hooks)

			published := make(chan error)
			go func() {
				_, err := Sessions.Publish(backend(), sessionstore.Retail, sessionInfo("ZZUPLOAD"), []UploadEntry{{CardID: "uuid-a", OriginalPrice: 1}})
				published <- err
			}()
			<-entered // the publish now holds Sessions' lock

			swept := make(chan struct{})
			go func() {
				testSite.dropStaleStores(now)
				close(swept)
			}()
			waitForStack(t, "takeStaleStores", "sessionstore.(*Registry).Is(")
			if tc.real {
				testSite.scrapersMu.Lock()
				sellers := append(currentPrices().sellers, inventoryOf("ZZFRESH", 1, now))
				withPrices(t, sellers, currentPrices().vendors)
				testSite.scrapersMu.Unlock()
			}
			close(release)
			err := <-published
			if err != nil {
				t.Fatalf("publishing: %s", err)
			}
			<-swept

			gotSellers, _ := servedShorthands()
			if !slices.Equal(gotSellers, tc.want) {
				t.Errorf("served sellers %v, want %v", gotSellers, tc.want)
			}
		})
	}
}

// A side whose every store is past DropAfter keeps its freshest one served,
// so /healthz still passes, and the alarm says so once, with @here.
func TestDropStaleStoresKeepsTheLastStoreOnASide(t *testing.T) {
	now := time.Now()
	notices := withDropState(t,
		[]mtgban.Seller{inventoryOf("ZZOLDER", 1, now.Add(-9*24*time.Hour)), inventoryOf("ZZOLD", 1, now.Add(-8*24*time.Hour))},
		[]mtgban.Vendor{buylistOf("ZZOLDV", 1, now.Add(-8*24*time.Hour))})

	testSite.checkStaleness()
	testSite.checkStaleness()

	gotSellers, gotVendors := servedShorthands()
	if !slices.Equal(gotSellers, []string{"ZZOLD"}) || !slices.Equal(gotVendors, []string{"ZZOLDV"}) {
		t.Errorf("served sellers %v, vendors %v; want ZZOLD and ZZOLDV kept", gotSellers, gotVendors)
	}
	dropped := droppedStoresOf(currentPrices(), sessionstore.Retail)
	if len(dropped) != 1 || dropped[0].info.Shorthand != "ZZOLDER" {
		t.Errorf("dropped retail = %v, want ZZOLDER", dropped)
	}
	if len(*notices) != 1 || strings.Count((*notices)[0], "@here") != 2 ||
		!strings.Contains((*notices)[0], "(ZZOLD) is still served, not updated in 8d: it is the last retail store left") ||
		!strings.Contains((*notices)[0], "(ZZOLDV) is still served, not updated in 8d: it is the last buylist store left") {
		t.Errorf("notices = %q, want one message calling out both kept stores", *notices)
	}

	// A fresh store back on the side lets the kept one go
	sellers := append(currentPrices().sellers, inventoryOf("ZZFRESH", 1, now))
	withPrices(t, sellers, currentPrices().vendors)
	testSite.dropStaleStores(now)
	gotSellers, _ = servedShorthands()
	if !slices.Equal(gotSellers, []string{"ZZFRESH"}) {
		t.Errorf("served sellers %v, want ZZFRESH alone", gotSellers)
	}
}

// A reload lists a dropped store again, and the dump it finds is the one the
// store was dropped with: that stays out, as does an undated one, and only a
// newer one comes back.
func TestADroppedStoresOldDumpStaysOutOnReload(t *testing.T) {
	now := time.Now()
	old := now.Add(-6 * 24 * time.Hour)
	withDropState(t,
		[]mtgban.Seller{inventoryOf("ZZFRESH", 1, now), inventoryOf("ZZOLD", 1, old)},
		[]mtgban.Vendor{buylistOf("ZZFRESHV", 1, now), buylistOf("ZZOLDV", 1, old)})
	// Dropped two days from now, its dump is not yet past DropAfter today
	testSite.dropStaleStores(now.Add(2 * 24 * time.Hour))

	for _, err := range []error{
		testSite.updateSellers(inventoryOf("ZZOLD", 1, old)),
		testSite.updateVendors(buylistOf("ZZOLDV", 1, old)),
		testSite.updateSellers(inventoryOf("ZZOLD", 1, now.Add(-8*24*time.Hour))),
		testSite.updateSellers(mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"uuid-0": {{Price: 1}}}, mtgban.ScraperInfo{Shorthand: "ZZOLD"})),
		testSite.updateVendors(mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{"uuid-0": {{BuyPrice: 1}}}, mtgban.ScraperInfo{Shorthand: "ZZOLDV"})),
	} {
		if !errors.Is(err, errDroppedDump) {
			t.Errorf("an old dump was answered %v, want errDroppedDump", err)
		}
	}
	gotSellers, gotVendors := servedShorthands()
	if !slices.Equal(gotSellers, []string{"ZZFRESH"}) || !slices.Equal(gotVendors, []string{"ZZFRESHV"}) {
		t.Errorf("served sellers %v, vendors %v; want the old dumps left out", gotSellers, gotVendors)
	}

	err := testSite.updateSellers(inventoryOf("ZZOLD", 1, old.Add(time.Hour)))
	if err != nil {
		t.Fatalf("a newer dump was refused: %s", err)
	}
	gotSellers, _ = servedShorthands()
	if !slices.Equal(gotSellers, []string{"ZZFRESH", "ZZOLD"}) {
		t.Errorf("served sellers %v, want ZZOLD back on a newer dump", gotSellers)
	}
}

func TestStrayPricesSayAtLeastAtTheBound(t *testing.T) {
	var notes []string
	prevNotify, prevRows, prevLimit := strayNotify, strayPriceRows, strayRowLimit
	t.Cleanup(func() { strayNotify, strayPriceRows, strayRowLimit = prevNotify, prevRows, prevLimit })
	strayNotify = func(kind, msg string) { notes = append(notes, kind+": "+msg) }
	strayRowLimit = 50
	strayPriceRows = func(context.Context) (int64, error) { return 50, nil }
	prevState := staleAlarmState.strayPrices
	t.Cleanup(func() { staleAlarmState.strayPrices = prevState })
	staleAlarmState.strayPrices = false

	checkStrayPrices()
	if len(notes) != 1 || !strings.Contains(notes[0], "at least 50 price rows") {
		t.Fatalf("notes = %q, want one alarm saying at least 50", notes)
	}
}

func TestStrayPricesAnnounceOnceUntilClear(t *testing.T) {
	var notes []string
	prevNotify, prevStray := strayNotify, strayPriceRows
	t.Cleanup(func() { strayNotify, strayPriceRows = prevNotify, prevStray })
	strayNotify = func(kind, msg string) { notes = append(notes, kind+": "+msg) }
	prevState := staleAlarmState.strayPrices
	t.Cleanup(func() { staleAlarmState.strayPrices = prevState })
	staleAlarmState.strayPrices = false
	count := int64(3)
	strayPriceRows = func(context.Context) (int64, error) { return count, nil }

	checkStrayPrices()
	checkStrayPrices()
	if len(notes) != 1 || !strings.Contains(notes[0], "3 price rows") {
		t.Fatalf("notes = %q, want one alarm naming 3 rows", notes)
	}
	count = 0
	checkStrayPrices()
	count = 1
	checkStrayPrices()
	if len(notes) != 3 {
		t.Fatalf("notes = %q, want the clear and the new alarm announced", notes)
	}
}

// An auction seller that has not been read for three days, past the store
// alarm's 48 hours and a week short of its drop, raises nothing.
func TestCheckStalenessLeavesAnAuctionSellerOut(t *testing.T) {
	now := time.Now()
	old := now.Add(-3 * 24 * time.Hour)
	notices := withDropState(t, []mtgban.Seller{inventoryOf("ZZFRESH", 1, now), auctionSellerOf("uuid-0", old)}, nil)

	testSite.checkStaleness()
	testSite.checkStaleness()
	if len(*notices) != 0 {
		t.Errorf("an old auction seller raised %q", *notices)
	}
	for key := range staleAlarmState.stale {
		if strings.HasPrefix(key, auctionShorthand) || strings.Contains(key, "/"+auctionShorthand+"/") {
			t.Errorf("the alarm recorded %q for an auction seller", key)
		}
	}
	if len(staleAlarmState.stale) != 0 {
		t.Errorf("alarm state %v, want none: nothing here is stale", staleAlarmState.stale)
	}
}

// ...while a store of the same age still does, beside it.
func TestCheckStalenessStillAlarmsOnAStoreBesideAnAuctionSeller(t *testing.T) {
	old := time.Now().Add(-3 * 24 * time.Hour)
	notices := withDropState(t, []mtgban.Seller{inventoryOf("ZZSTALE", 1, old), auctionSellerOf("uuid-0", old)}, nil)

	testSite.checkStaleness()
	if len(*notices) != 1 || !strings.Contains((*notices)[0], "(ZZSTALE) has not updated in 3d") || strings.Contains((*notices)[0], auctionShorthand) {
		t.Fatalf("notices %q, want one for ZZSTALE alone", *notices)
	}
	if !staleAlarmState.stale["ZZSTALE/retail"] || len(staleAlarmState.stale) != 1 {
		t.Errorf("alarm state %v, want ZZSTALE/retail alone", staleAlarmState.stale)
	}
}

// An auction seller a week old is not dropped, not remembered as dropped and
// not listed as dropped; the store beside it goes as before.
func TestAuctionSellerIsNeverDroppedOrListed(t *testing.T) {
	now := time.Now()
	old := now.Add(-8 * 24 * time.Hour)
	notices := withDropState(t, []mtgban.Seller{inventoryOf("ZZFRESH", 1, now), inventoryOf("ZZOLD", 1, old), auctionSellerOf("uuid-0", old)}, nil)

	testSite.checkStaleness()
	gotSellers, _ := servedShorthands()
	if len(gotSellers) != 2 || gotSellers[1] != auctionShorthand {
		t.Errorf("served %v, want ZZFRESH and the auction seller, ZZOLD dropped", gotSellers)
	}
	record := droppedStoresPtr.Load()
	if record == nil || len(*record) != 1 || (*record)["ZZOLD/"+sessionstore.Retail].entries != 1 {
		t.Errorf("dropped record %v, want ZZOLD alone", record)
	}
	if got := droppedStoresOf(currentPrices(), sessionstore.Retail); len(got) != 1 || got[0].info.Shorthand != "ZZOLD" {
		t.Errorf("dropped listing %v, want ZZOLD alone", got)
	}
	if len(*notices) != 1 || !strings.Contains((*notices)[0], "(ZZOLD) is no longer served") {
		t.Errorf("notices %q, want the one drop", *notices)
	}
}

// Serving an auction seller under a shorthand is not serving a store of it.
func TestServedStoreIsNotAnAuctionSeller(t *testing.T) {
	now := time.Now()
	withPrices(t, []mtgban.Seller{inventoryOf("ZZFRESH", 1, now), auctionSellerOf("uuid-0", now)}, nil)
	if servedStore(currentPrices(), sessionstore.Retail, auctionShorthand) {
		t.Error("servedStore took the auction seller for a store")
	}
	if !servedStore(currentPrices(), sessionstore.Retail, "ZZFRESH") {
		t.Error("servedStore lost the store")
	}
}

// An outage that makes every real store stale must still keep the freshest
// one served, whatever an auction seller (always fresh) says: it is neither
// the real store left nor the one kept nor dropped by this rule.
func TestAuctionSellerDoesNotCountAsARealStoreWhenDroppingStaleStores(t *testing.T) {
	now := time.Now()
	old, older := now.Add(-8*24*time.Hour), now.Add(-9*24*time.Hour)
	withDropState(t, []mtgban.Seller{
		inventoryOf("ZZOLD", 1, old), inventoryOf("ZZOLDER", 1, older), auctionSellerOf("uuid-0", now),
	}, []mtgban.Vendor{buylistOf("ZZFRESHV", 1, now)})

	testSite.dropStaleStores(now)

	gotSellers, _ := servedShorthands()
	if want := []string{"ZZOLD", auctionShorthand}; !slices.Equal(gotSellers, want) {
		t.Errorf("served sellers %v, want %v: the freshest real store kept, the auction house untouched", gotSellers, want)
	}
	// An auction seller that is itself old is left to the lots job, which takes
	// a house down once its crawl goes quiet; it is not dropped here
	withDropState(t, []mtgban.Seller{
		inventoryOf("ZZOLD", 1, old), auctionSellerOf("uuid-0", older),
	}, []mtgban.Vendor{buylistOf("ZZFRESHV", 1, now)})
	testSite.dropStaleStores(now)
	gotSellers, _ = servedShorthands()
	if want := []string{"ZZOLD", auctionShorthand}; !slices.Equal(gotSellers, want) {
		t.Errorf("with an old auction seller served sellers %v, want %v", gotSellers, want)
	}
}

// A drop among several houses takes exactly the stale stores, keeps both houses
// and the fresh stores in the order they were served, and the new snapshot's
// split matches it.
func TestStaleDropKeepsEveryAuctionSellerInOrder(t *testing.T) {
	now := time.Now()
	old := now.Add(-8 * 24 * time.Hour)
	houses := auctionlots.Houses()
	withDropState(t, []mtgban.Seller{
		inventoryOf("ZZA", 1, now), lotsSellerOf(houses["fanatics"], 1, now), inventoryOf("ZZB", 1, old),
		inventoryOf("ZZC", 1, now), lotsSellerOf(houses["goldin"], 1, now), inventoryOf("ZZD", 1, old),
		inventoryOf("ZZE", 1, now),
	}, []mtgban.Vendor{buylistOf("ZZFRESHV", 1, now)})

	testSite.dropStaleStores(now)

	fc, gd := houses["fanatics"].Shorthand, houses["goldin"].Shorthand
	if got, _ := servedShorthands(); !slices.Equal(got, []string{"ZZA", fc, "ZZC", gd, "ZZE"}) {
		t.Errorf("served sellers %v, want the fresh stores and both houses in order", got)
	}
	shorthands := func(sellers []mtgban.Seller) []string {
		var out []string
		for _, seller := range sellers {
			out = append(out, seller.Info().Shorthand)
		}
		return out
	}
	p := currentPrices()
	if got := shorthands(p.stores); !slices.Equal(got, []string{"ZZA", "ZZC", "ZZE"}) {
		t.Errorf("stores %v, want the fresh stores", got)
	}
	if got := shorthands(p.auctions); !slices.Equal(got, []string{fc, gd}) {
		t.Errorf("auctions %v, want both houses", got)
	}
}
