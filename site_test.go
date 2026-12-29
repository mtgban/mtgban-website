package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/palette"
)

// TestSitesServeIndependentDatastores checks that a handler needing no
// scrapers or templates answers from the site it is called on, never the
// other one's: two sites each publish their own fixture, and each is then
// asked for the other's card, set and name.
func TestSitesServeIndependentDatastores(t *testing.T) {
	withSigMode(t, true, false)

	siteA := newSite()
	siteA.ds.Store(siteA.newDatastore(fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01",
		[][2]string{{"Fixture Card Alpha", "1"}}), time.Now()))

	siteB := newSite()
	siteB.ds.Store(siteB.newDatastore(fixtureBackend("FIXTUREB", "Fixture Edition Beta", "2021-06-15",
		[][2]string{{"Fixture Card Beta", "1"}}), time.Now()))

	t.Run("RawCardAPI", func(t *testing.T) {
		rec := httptest.NewRecorder()
		siteA.RawCardAPI(rec, httptest.NewRequest(http.MethodGet, "/search/raw/FIXTUREA-1", nil))
		if rec.Code != http.StatusOK {
			t.Errorf("site A for its own card FIXTUREA-1 = %d, want %d", rec.Code, http.StatusOK)
		}

		rec = httptest.NewRecorder()
		siteB.RawCardAPI(rec, httptest.NewRequest(http.MethodGet, "/search/raw/FIXTUREA-1", nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("site B for site A's card FIXTUREA-1 = %d, want %d", rec.Code, http.StatusNotFound)
		}
	})

	t.Run("palette Sets", func(t *testing.T) {
		rec := httptest.NewRecorder()
		siteA.palette.Sets(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		bodyA := rec.Body.String()
		if !strings.Contains(bodyA, "FIXTUREA") || strings.Contains(bodyA, "FIXTUREB") {
			t.Errorf("site A's sets = %s, want FIXTUREA only", bodyA)
		}

		rec = httptest.NewRecorder()
		siteB.palette.Sets(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		bodyB := rec.Body.String()
		if !strings.Contains(bodyB, "FIXTUREB") || strings.Contains(bodyB, "FIXTUREA") {
			t.Errorf("site B's sets = %s, want FIXTUREB only", bodyB)
		}
	})

	t.Run("SuggestAPI", func(t *testing.T) {
		q := "/api/suggest?q=" + url.QueryEscape("Fixture Card Alpha")

		rec := httptest.NewRecorder()
		siteA.SuggestAPI(rec, httptest.NewRequest(http.MethodGet, q, nil))
		if !suggestedTheName(t, rec.Body.Bytes()) {
			t.Errorf("site A did not suggest its own card: %s", rec.Body)
		}

		rec = httptest.NewRecorder()
		siteB.SuggestAPI(rec, httptest.NewRequest(http.MethodGet, q, nil))
		if suggestedTheName(t, rec.Body.Bytes()) {
			t.Errorf("site B suggested site A's card: %s", rec.Body)
		}
	})
}

// suggestedTheName reports whether a SuggestAPI response carries a real
// match rather than the empty-suggestions placeholder: the query itself is
// always echoed back as the response's first element, matched or not, so
// the body has to be decoded rather than searched for the queried name.
func suggestedTheName(t *testing.T, body []byte) bool {
	t.Helper()
	var decoded []any
	err := json.Unmarshal(body, &decoded)
	if err != nil {
		t.Fatalf("SuggestAPI response is not json: %v (%s)", err, body)
	}
	if len(decoded) < 2 {
		return false
	}
	suggestions, ok := decoded[1].([]any)
	if !ok || len(suggestions) == 0 {
		return false
	}
	name, ok := suggestions[0].(string)
	return ok && name != ""
}

// TestSiteDoesNotPinAReplacedDatastore checks that once a site stops serving
// a datastore, nothing it holds keeps that datastore's backend reachable: A
// is served, then replaced by B, and the site outlives the check.
func TestSiteDoesNotPinAReplacedDatastore(t *testing.T) {
	withSigMode(t, true, false)

	s := newSite()
	cleaned := make(chan struct{})

	func() {
		// A's backend is referenced only from here and from the site.
		backendA := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01",
			[][2]string{{"Fixture Card Alpha", "1"}})
		runtime.AddCleanup(backendA, func(done chan struct{}) { close(done) }, cleaned)
		s.ds.Store(s.newDatastore(backendA, time.Now()))
		exerciseSite(s, "FIXTUREA-1", "Fixture Card Alpha")

		s.ds.Store(s.newDatastore(fixtureBackend("FIXTUREB", "Fixture Edition Beta", "2021-06-15",
			[][2]string{{"Fixture Card Beta", "1"}}), time.Now()))
		exerciseSite(s, "FIXTUREB-1", "Fixture Card Beta")
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		select {
		case <-cleaned:
			return
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture A's backend was never collected: something still pins it")
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		// A site collected with what it holds would hide a pin.
		runtime.KeepAlive(s)
	}
}

// exerciseSite serves a card, a suggestion, the palette sets and an offline
// manifest refresh from the site's current datastore.
func exerciseSite(s *site, cardID, name string) {
	s.RawCardAPI(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/search/raw/"+cardID, nil))
	s.SuggestAPI(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/suggest?q="+url.QueryEscape(name), nil))
	s.palette.Sets(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	s.offline.RefreshManifest()
}

// TestSiteConcurrentPublishAndReadDontRace hammers one site's read side while
// another goroutine keeps replacing its datastore, so that a handler mutating
// the backend's shared data in place, which every other reader sees too,
// shows up as a race under -race rather than passing quietly.
func TestSiteConcurrentPublishAndReadDontRace(t *testing.T) {
	withSigMode(t, true, false)

	s := newSite()
	dsA := s.newDatastore(fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01",
		[][2]string{{"Fixture Card Alpha", "1"}}), time.Now())
	dsB := s.newDatastore(fixtureBackend("FIXTUREB", "Fixture Edition Beta", "2021-06-15",
		[][2]string{{"Fixture Card Beta", "1"}}), time.Now())
	s.ds.Store(dsA)

	deadline := time.Now().Add(750 * time.Millisecond)
	var wg sync.WaitGroup

	wg.Go(func() {
		toggle := false
		for time.Now().Before(deadline) {
			if toggle {
				s.ds.Store(dsA)
			} else {
				s.ds.Store(dsB)
			}
			toggle = !toggle
		}
	})

	const readers = 8
	for i := 0; i < readers; i++ {
		wg.Go(func() {
			for time.Now().Before(deadline) {
				rec := httptest.NewRecorder()
				s.RawCardAPI(rec, httptest.NewRequest(http.MethodGet, "/search/raw/FIXTUREA-1", nil))

				rec = httptest.NewRecorder()
				s.SuggestAPI(rec, httptest.NewRequest(http.MethodGet, "/api/suggest?q=Fixture", nil))

				rec = httptest.NewRecorder()
				s.palette.Sets(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			}
		})
	}

	wg.Wait()
}

// A datastore ping while a reload runs is queued behind it, and the reply
// names the running reload's start.
func TestLoadDatastoreQueuesBehindTheRunningReload(t *testing.T) {
	t.Setenv("BAN_SECRET", "test-secret")
	savedPath := Config().DatastorePath
	t.Cleanup(func() { Config().DatastorePath = savedPath })
	// The queued load then fails fast instead of reading a real datastore.
	Config().DatastorePath = filepath.Join(t.TempDir(), "missing.json")

	s := newSite()
	release := make(chan struct{})
	started := make(chan struct{})
	s.reloads.Start("admin", "held", func() error {
		close(started)
		<-release
		return nil
	})
	<-started
	running := s.reloads.Status()

	body := fmt.Sprintf(`{"ts": %d}`, time.Now().Unix())
	mac := hmac.New(sha256.New, []byte("test-secret"))
	mac.Write([]byte(body))
	req := httptest.NewRequest(http.MethodPost, "/api/load/datastore", strings.NewReader(body))
	req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	rec := httptest.NewRecorder()
	s.LoadDatastoreFromCloud(rec, req)

	want := fmt.Sprintf(`{"status": "ok", "state": "queued", "after": %q}`, running.StartedAt.UTC().Format(time.RFC3339))
	if rec.Code != http.StatusAccepted || rec.Body.String() != want {
		t.Errorf("reply %d %s, want %d %s", rec.Code, rec.Body.String(), http.StatusAccepted, want)
	}
	if !s.reloads.Status().Queued {
		t.Error("the ping was not queued")
	}

	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for state := s.reloads.Status(); state.Running || state.Source != "api"; state = s.reloads.Status() {
		if time.Now().After(deadline) {
			t.Fatalf("status = %+v, want the queued reload to have run", state)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestColorsEndpoint checks the colour list served for the loaded game:
// every name a c: query carries, colorless and multicolor last.
func TestColorsEndpoint(t *testing.T) {
	if len(backend().AllSets) == 0 {
		t.Skip("no datastore loaded; skipping colour endpoint test")
	}

	rec := httptest.NewRecorder()
	testSite.palette.Colors(rec, httptest.NewRequest(http.MethodGet, "/api/palette/colors.json", nil))
	if got := rec.Header().Get("Cache-Control"); got == "no-store" {
		t.Fatal("the list was never built, so the endpoint served an empty answer")
	}

	var colors []palette.Color
	err := json.Unmarshal(rec.Body.Bytes(), &colors)
	if err != nil {
		t.Fatal(err)
	}
	if len(colors) < 2 {
		t.Fatalf("served %d colours", len(colors))
	}
	last := colors[len(colors)-2:]
	if last[0].Value != "colorless" || last[1].Value != "multicolor" {
		t.Errorf("the list ends %v, want colorless then multicolor", last)
	}
}

// TestPromosEndpoint exercises the promo type list the guide and the palette
// read instead of a hardcoded table. It asks the loaded game, so what it
// answers with depends on which datastore is up - only that it answers at
// all, spells every type, and puts the commonest first, is fixed.
func TestPromosEndpoint(t *testing.T) {
	if len(backend().AllPromoTypes) == 0 {
		t.Skip("no datastore loaded; skipping promo endpoint test")
	}

	rec := httptest.NewRecorder()
	testSite.palette.Promos(rec, httptest.NewRequest(http.MethodGet, "/api/palette/promos.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got == "no-store" {
		t.Fatal("the list was never built, so the endpoint served an empty answer")
	}

	var promos []palette.Promo
	if err := json.Unmarshal(rec.Body.Bytes(), &promos); err != nil {
		t.Fatal(err)
	}
	if len(promos) != len(backend().AllPromoTypes) {
		t.Errorf("served %d types, the game declares %d", len(promos), len(backend().AllPromoTypes))
	}

	for _, promo := range promos {
		if promo.Value == "" || promo.Label == "" {
			t.Errorf("%+v has no value or no label", promo)
		}
		// The value is what an is: query carries, so it has to survive
		// being typed: one word, no capitals.
		if matcher.PromoTypeSlug(promo.Value) != promo.Value {
			t.Errorf("value %q is not a token a query can carry", promo.Value)
		}
	}

	// Commonest first, so a caller showing only the head shows the types
	// most of the game wears.
	for i := 1; i < len(promos); i++ {
		if promos[i-1].Count < promos[i].Count {
			t.Errorf("%q (%d) sorts before %q (%d)",
				promos[i-1].Value, promos[i-1].Count, promos[i].Value, promos[i].Count)
			break
		}
	}

	// A shorthand is offered beside the type it stands for, so the guide can
	// show "is:bf" without a table of its own.
	for _, promo := range promos {
		if promo.Value != "boosterfun" {
			continue
		}
		for _, shorthand := range []string{"bf", "v"} {
			if !slices.Contains(promo.Aliases, shorthand) {
				t.Errorf("boosterfun does not offer the shorthand %q (got %v)", shorthand, promo.Aliases)
			}
		}
	}
}

// TestRaritiesEndpoint checks the rarity list the guide and the palette read
// for the loaded game: every rarity it ranks that a printing carries, rarest
// first, each a word an r: query can carry.
func TestRaritiesEndpoint(t *testing.T) {
	if len(backend().Rarities) == 0 {
		t.Skip("no datastore loaded; skipping rarity endpoint test")
	}

	rec := httptest.NewRecorder()
	testSite.palette.Rarities(rec, httptest.NewRequest(http.MethodGet, "/api/palette/rarities.json", nil))
	if got := rec.Header().Get("Cache-Control"); got == "no-store" {
		t.Fatal("the list was never built, so the endpoint served an empty answer")
	}

	var rarities []palette.Rarity
	err := json.Unmarshal(rec.Body.Bytes(), &rarities)
	if err != nil {
		t.Fatal(err)
	}
	if len(rarities) == 0 {
		t.Fatal("the game's printings carry no rarity the list offers")
	}
	last := -1
	for _, rarity := range rarities {
		rank, ranked := backend().RarityRank(rarity.Value)
		if !ranked || rank <= last {
			t.Errorf("%q is out of the game's order", rarity.Value)
		}
		last = rank
		if rarity.Label == "" || rarity.Count == 0 {
			t.Errorf("%+v has no label or no printings", rarity)
		}
	}
}

// The palette offers store: only for the stores search would show the
// reader: the block lists apply unless their own signature lifts them, and
// the API-only stores apply whatever it says.
func TestPaletteStoresFollowTheBlockLists(t *testing.T) {
	signingEnabled(t, false)
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Open Shop", Shorthand: "OPENSHOP"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Blocked Shop", Shorthand: "BLOCKSHOP"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "API Shop", Shorthand: "APISHOP"}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "Open Buyer", Shorthand: "OPENBUY"}),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "Blocked Buyer", Shorthand: "BLOCKBUY"}),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "API Buyer", Shorthand: "APIBUY"}),
	})
	withConfigCopy(t)
	Config().Stores.SearchRetailBlockList = []string{"BLOCKSHOP"}
	Config().Stores.SearchBuylistBlockList = []string{"BLOCKBUY"}
	Config().Stores.APIOnlyStores = []string{"APISHOP", "APIBUY"}

	stores := func(cookie string) (sellers, vendors []string) {
		req := httptest.NewRequest(http.MethodGet, "/api/palette/stores.json", nil)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: cookie})
		}
		rec := httptest.NewRecorder()
		testSite.palette.Stores(rec, req)
		if rec.Header().Get("Cache-Control") != "private, no-cache" {
			t.Errorf("Cache-Control %q", rec.Header().Get("Cache-Control"))
		}
		var out palette.StoresResponse
		err := json.Unmarshal(rec.Body.Bytes(), &out)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range out.Sellers {
			sellers = append(sellers, s.Shorthand)
		}
		for _, v := range out.Vendors {
			vendors = append(vendors, v.Shorthand)
		}
		return sellers, vendors
	}

	sellers, vendors := stores("")
	if !slices.Equal(sellers, []string{"OPENSHOP"}) || !slices.Equal(vendors, []string{"OPENBUY"}) {
		t.Errorf("unsigned: sellers %v, vendors %v", sellers, vendors)
	}

	lifted := "SearchDisabled=NONE&SearchBuylistDisabled=NONE"
	fields, _ := url.ParseQuery(lifted)
	sellers, vendors = stores(signedAs(t, fields, time.Now().Add(time.Hour)))
	if !slices.Equal(sellers, []string{"BLOCKSHOP", "OPENSHOP"}) || !slices.Equal(vendors, []string{"BLOCKBUY", "OPENBUY"}) {
		t.Errorf("block lists lifted: sellers %v, vendors %v", sellers, vendors)
	}

	forged := base64.StdEncoding.EncodeToString([]byte(lifted))
	sellers, vendors = stores(forged)
	if !slices.Equal(sellers, []string{"OPENSHOP"}) || !slices.Equal(vendors, []string{"OPENBUY"}) {
		t.Errorf("forged: sellers %v, vendors %v", sellers, vendors)
	}
}

// backend, currentDatastore and currentPrices read testSite, which TestMain loads; a test
// with a site of its own reads that site. Production code declares neither,
// and one reintroduced there would collide with these.
func backend() *matcher.Backend    { return testSite.backend() }
func currentDatastore() *datastore { return testSite.datastore() }
func currentPrices() *prices       { return testSite.prices() }

// waitForDatastoreJobs waits until every goroutine a datastore load started
// has returned, so that what the load did not start can be told from what has
// not started yet.
func waitForDatastoreJobs(t *testing.T) {
	t.Helper()
	waitForGoroutines(t, 0, "created by github.com/mtgban/mtgban-website.(*site).installDatastore ")
	// The stacks order nothing for the race detector. Each job ends under this
	// lock, so taking it puts their reads before the test's cleanups.
	backgroundJobs.Rows()
}

// A datastore load runs the eBay listings job and the auction lots job once
// each, on the new backend: the two jobs that read verdicts the newspaper's
// runner writes. Each job's datastore hook counts its runs; the jobs stop
// there, on a datastore that holds no card. Until the turn is let go, as
// after the start-up load, every job the load started waits for it.
func TestInstallDatastoreStartsTheReadJobs(t *testing.T) {
	setTestJobs(t)
	s := newSite()
	empty := &matcher.Backend{Game: DefaultGame}
	var listingsRuns, lotsRuns atomic.Int32
	s.ebayListings = func() *ebayListingsJob {
		return &ebayListingsJob{
			now:       time.Now,
			datastore: func() *matcher.Backend { listingsRuns.Add(1); return empty },
		}
	}
	s.auctionLots = func() *auctionLotsJob {
		return &auctionLotsJob{
			datastore: func() *matcher.Backend { lotsRuns.Add(1); return empty },
		}
	}

	s.jobTurn.Lock()
	s.installDatastore(fixtureBackend("FIXTURE", "Fixture Edition", "2020-01-01", [][2]string{{"Fixture Card", "1"}}))
	const started = "created by github.com/mtgban/mtgban-website.(*site).installDatastore "
	waitForStack(t, started, "sync.(*Mutex).Lock")
	// Read first: a job blocked here stays blocked, so the counts meet only
	// once every job still there is.
	for blocked := goroutinesIn(started, "sync.(*Mutex).Lock"); blocked != goroutinesIn(started); {
		time.Sleep(time.Millisecond)
		blocked = goroutinesIn(started, "sync.(*Mutex).Lock")
	}
	if listingsRuns.Load() != 0 || lotsRuns.Load() != 0 {
		t.Error("a job ran before its turn")
	}
	s.jobTurn.Unlock()
	waitForDatastoreJobs(t)

	if got := listingsRuns.Load(); got != 1 {
		t.Errorf("the eBay listings job ran %d times after the load, want 1", got)
	}
	if got := lotsRuns.Load(); got != 1 {
		t.Errorf("the auction lots job ran %d times after the load, want 1", got)
	}
}
