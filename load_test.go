package main

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/tcgskuparser"
	"github.com/mtgban/simplecloud"
)

func TestLoadSummary(t *testing.T) {
	tests := []struct {
		name   string
		loaded int
		failed []string
		want   string
	}{
		{
			name:   "all loaded",
			loaded: 3,
			want:   "Server loaded 3/3 scrapers",
		},
		{
			name:   "unloaded scrapers still count towards the total",
			loaded: 1,
			failed: []string{"a/retail/A: no such object"},
			want: "Server loaded 1/2 scrapers\n" +
				"not loaded (1): a/retail/A: no such object",
		},
		{
			name:   "listed in a stable order whatever order they finished in",
			loaded: 0,
			failed: []string{"c/retail/C: timeout", "a/retail/A: timeout"},
			want: "Server loaded 0/2 scrapers\n" +
				"not loaded (2): a/retail/A: timeout; c/retail/C: timeout",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := loadSummary(test.loaded, test.failed)
			if got != test.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, test.want)
			}
		})
	}
}

// buylistOf builds a vendor holding n cards, stamped at ts so the freshness
// check has something to compare.
func buylistOf(shorthand string, n int, ts time.Time) mtgban.Vendor {
	bl := mtgban.BuylistRecord{}
	for i := range n {
		bl[fmt.Sprintf("uuid-%d", i)] = []mtgban.BuylistEntry{{BuyPrice: 1}}
	}
	return mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, BuylistTimestamp: &ts,
	})
}

func inventoryOf(shorthand string, n int, ts time.Time) mtgban.Seller {
	inv := mtgban.InventoryRecord{}
	for i := range n {
		inv[fmt.Sprintf("uuid-%d", i)] = []mtgban.InventoryEntry{{Price: 1}}
	}
	return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, InventoryTimestamp: &ts,
	})
}

// An empty dump is the case the shrink check cannot see - it asks for half the
// previous size, and zero is not half of anything - so it gets its own test on
// both paths a scraper can arrive by.
func TestBuildNextVendorsRejectsEmpty(t *testing.T) {
	old := time.Now().Add(-time.Hour)
	now := time.Now()

	t.Run("first registration", func(t *testing.T) {
		next, err := buildNextVendors(nil, buylistOf("CK", 0, now), -1)
		if err == nil {
			t.Fatalf("empty buylist registered %d vendors, want an error", len(next))
		}
	})

	t.Run("replacing a loaded one", func(t *testing.T) {
		current := []mtgban.Vendor{buylistOf("CK", 500, old)}
		_, err := buildNextVendors(current, buylistOf("CK", 0, now), 0)
		if err == nil {
			t.Fatal("empty buylist replaced 500 entries, want an error")
		}
	})

	t.Run("a full one still replaces", func(t *testing.T) {
		current := []mtgban.Vendor{buylistOf("CK", 500, old)}
		next, err := buildNextVendors(current, buylistOf("CK", 500, now), 0)
		if err != nil {
			t.Fatalf("full buylist rejected: %s", err)
		}
		if len(next[0].Buylist()) != 500 {
			t.Errorf("got %d entries, want 500", len(next[0].Buylist()))
		}
	})

	t.Run("a halved one is still rejected", func(t *testing.T) {
		current := []mtgban.Vendor{buylistOf("CK", 500, old)}
		_, err := buildNextVendors(current, buylistOf("CK", 100, now), 0)
		if err == nil {
			t.Fatal("buylist missing 80% of its entries accepted, want an error")
		}
	})
}

func TestBuildNextSellersRejectsEmpty(t *testing.T) {
	old := time.Now().Add(-time.Hour)
	now := time.Now()

	t.Run("first registration", func(t *testing.T) {
		next, err := buildNextSellers(nil, inventoryOf("CK", 0, now), -1)
		if err == nil {
			t.Fatalf("empty inventory registered %d sellers, want an error", len(next))
		}
	})

	t.Run("replacing a loaded one", func(t *testing.T) {
		current := []mtgban.Seller{inventoryOf("CK", 500, old)}
		_, err := buildNextSellers(current, inventoryOf("CK", 0, now), 0)
		if err == nil {
			t.Fatal("empty inventory replaced 500 entries, want an error")
		}
	})

	t.Run("a full one still replaces", func(t *testing.T) {
		current := []mtgban.Seller{inventoryOf("CK", 500, old)}
		next, err := buildNextSellers(current, inventoryOf("CK", 500, now), 0)
		if err != nil {
			t.Fatalf("full inventory rejected: %s", err)
		}
		if len(next[0].Inventory()) != 500 {
			t.Errorf("got %d entries, want 500", len(next[0].Inventory()))
		}
	})
}

// The reload endpoint answers with what the install decided, so the decision
// has to travel: a refusal that only reached the notification channel left
// the endpoint reporting ok while the site went on serving what it had.
func TestUpdateAnswersTheInstall(t *testing.T) {
	keepPrices(t)

	now := time.Now()
	old := now.Add(-time.Hour)

	err := testSite.updateVendors(buylistOf("ZZV", 500, now))
	if err != nil {
		t.Fatalf("first registration refused: %s", err)
	}
	err = testSite.updateVendors(buylistOf("ZZV", 500, old))
	if err == nil {
		t.Fatal("older buylist installed, want the refusal answered")
	}
	for _, vendor := range currentPrices().vendors {
		if vendor.Info().Shorthand == "ZZV" && !vendor.Info().BuylistTimestamp.Equal(now) {
			t.Error("refused buylist replaced the served one anyway")
		}
	}

	err = testSite.updateSellers(inventoryOf("ZZS", 500, now))
	if err != nil {
		t.Fatalf("first registration refused: %s", err)
	}
	err = testSite.updateSellers(inventoryOf("ZZS", 0, now))
	if err == nil {
		t.Fatal("empty inventory installed, want the refusal answered")
	}
}

func TestParseDumpKey(t *testing.T) {
	tests := []struct {
		name          string
		key           string
		wantStore     string
		wantKind      string
		wantShorthand string
		wantOK        bool
	}{
		{
			name: "a retail dump", key: "magic/cardkingdom/retail/CK.json.xz",
			wantStore: "cardkingdom", wantKind: "retail", wantShorthand: "CK", wantOK: true,
		},
		{
			name: "a buylist dump", key: "magic/cardkingdom/buylist/CK.json.xz",
			wantStore: "cardkingdom", wantKind: "buylist", wantShorthand: "CK", wantOK: true,
		},
		{name: "a different game's prefix", key: "lorcana/coolstuffinc/retail/CSI.json.xz"},
		{name: "a kind that is neither retail nor buylist", key: "magic/cardkingdom/graded/CK.json.xz"},
		{name: "an extension other than json.xz", key: "magic/cardkingdom/retail/CK.json"},
		{name: "too few path segments", key: "magic/cardkingdom/CK.json.xz"},
		{name: "too many path segments", key: "magic/cardkingdom/retail/sub/CK.json.xz"},
		{name: "no filename at all", key: "magic/cardkingdom/retail/.json.xz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, kind, shorthand, ok := parseDumpKey(tt.key, "magic")
			if ok != tt.wantOK || store != tt.wantStore || kind != tt.wantKind || shorthand != tt.wantShorthand {
				t.Errorf("parseDumpKey(%q) = (%q, %q, %q, %v), want (%q, %q, %q, %v)",
					tt.key, store, kind, shorthand, ok,
					tt.wantStore, tt.wantKind, tt.wantShorthand, tt.wantOK)
			}
		})
	}
}

// writeSellerDump writes seller to path (relative to the current directory)
// the way loadScraper reads it back, xz-compressed for the .json.xz suffix.
func writeSellerDump(t *testing.T, path string, seller mtgban.Seller) {
	t.Helper()
	w, err := simplecloud.InitWriter(context.Background(), &simplecloud.FileBucket{}, path)
	if err != nil {
		t.Fatal(err)
	}
	err = mtgban.WriteSellerToJSON(seller, w)
	if err != nil {
		t.Fatal(err)
	}
	err = w.Close()
	if err != nil {
		t.Fatal(err)
	}
}

// writeVendorDump is writeSellerDump for the buylist side.
func writeVendorDump(t *testing.T, path string, vendor mtgban.Vendor) {
	t.Helper()
	w, err := simplecloud.InitWriter(context.Background(), &simplecloud.FileBucket{}, path)
	if err != nil {
		t.Fatal(err)
	}
	err = mtgban.WriteVendorToJSON(vendor, w)
	if err != nil {
		t.Fatal(err)
	}
	err = w.Close()
	if err != nil {
		t.Fatal(err)
	}
}

// t.Chdir stands in for the bucket root: a FileBucket resolves keys relative
// to the process's current directory.
func TestListDumpsLocalDirectory(t *testing.T) {
	t.Chdir(t.TempDir())

	writeSellerDump(t, filepath.Join("magic", "cardkingdom", "retail", "CK.json.xz"), inventoryOf("CK", 3, time.Now()))
	writeVendorDump(t, filepath.Join("magic", "cardkingdom", "buylist", "CK.json.xz"), buylistOf("CK", 3, time.Now()))
	writeSellerDump(t, filepath.Join("magic", "sealed_ev", "retail", "CKEV.json.xz"), inventoryOf("CKEV", 1, time.Now()))
	// Stray, unrecognized entries a real bucket could hold, none of which
	// should stop the listing or appear in the result.
	writeSellerDump(t, filepath.Join("magic", "cardkingdom", "graded", "CKG.json.xz"), inventoryOf("CKG", 1, time.Now()))
	err := os.MkdirAll("magic", 0755)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join("magic", "README.txt"), []byte("not a dump"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	writeSellerDump(t, filepath.Join("lorcana", "coolstuffinc", "retail", "CSI.json.xz"), inventoryOf("CSI", 1, time.Now()))

	idx, err := listDumps(context.Background(), &simplecloud.FileBucket{}, "magic", "magic/")
	if err != nil {
		t.Fatalf("listDumps: %v", err)
	}

	if !slices.Equal(idx.byStore["cardkingdom"]["retail"], []string{"CK"}) {
		t.Errorf("cardkingdom retail = %v, want [CK]", idx.byStore["cardkingdom"]["retail"])
	}
	if !slices.Equal(idx.byStore["cardkingdom"]["buylist"], []string{"CK"}) {
		t.Errorf("cardkingdom buylist = %v, want [CK]", idx.byStore["cardkingdom"]["buylist"])
	}
	if !slices.Equal(idx.byStore["sealed_ev"]["retail"], []string{"CKEV"}) {
		t.Errorf("sealed_ev retail = %v, want [CKEV]", idx.byStore["sealed_ev"]["retail"])
	}
	if _, found := idx.byStore["cardkingdom"]["graded"]; found {
		t.Error("the graded/ stray key was not skipped")
	}
	if _, found := idx.byStore["coolstuffinc"]; found {
		t.Error("lorcana's dump leaked into a magic-prefixed listing")
	}
	if got, want := idx.byShorthand["CK"], "cardkingdom"; got != want {
		t.Errorf("byShorthand[CK] = %q, want %q", got, want)
	}
}

// The end-to-end path: loadScrapersNG lists a local directory, installs each
// dump through the existing WorkerPool/loadScraper path, and publishes the
// index alongside the served sellers/vendors.
func TestLoadScrapersNGFromLocalDirectory(t *testing.T) {
	t.Chdir(t.TempDir())

	prevGame := Config().Game
	var noSellers []mtgban.Seller
	var noVendors []mtgban.Vendor
	withPrices(t, noSellers, noVendors)
	Config().Game = "magic"
	t.Cleanup(func() {
		Config().Game = prevGame
	})

	now := time.Now()
	writeSellerDump(t, filepath.Join("magic", "cardkingdom", "retail", "CK.json.xz"), inventoryOf("CK", 3, now))
	writeVendorDump(t, filepath.Join("magic", "cardkingdom", "buylist", "CK.json.xz"), buylistOf("CK", 3, now))
	writeSellerDump(t, filepath.Join("magic", "abugames", "retail", "ABU.json.xz"), inventoryOf("ABU", 2, now))

	err := testSite.loadScrapersNG(&simplecloud.FileBucket{}, nil)
	if err != nil {
		t.Fatalf("loadScrapersNG: %v", err)
	}

	sellers := currentPrices().sellers
	if len(sellers) != 2 {
		t.Fatalf("got %d sellers, want 2: %+v", len(sellers), sellers)
	}
	vendors := currentPrices().vendors
	if len(vendors) != 1 || vendors[0].Info().Shorthand != "CK" {
		t.Fatalf("got %d vendors, want 1 CK: %+v", len(vendors), vendors)
	}
	store, ok := currentPrices().storeOf("ABU")
	if !ok || store != "abugames" {
		t.Errorf("currentPrices().storeOf(ABU) = %q, %v, want abugames, true", store, ok)
	}
	store, ok = currentPrices().storeOf("CK")
	if !ok || store != "cardkingdom" {
		t.Errorf("currentPrices().storeOf(CK) = %q, %v, want cardkingdom, true", store, ok)
	}
}

// A store list narrows the load and the index alike, and a name the listing
// lacks does not fail the load.
func TestLoadScrapersNGLoadsOnlyTheNamedStores(t *testing.T) {
	withLocalDumpsBucket(t, "magic")

	now := time.Now()
	writeSellerDump(t, filepath.Join("magic", "cardkingdom", "retail", "CK.json.xz"), inventoryOf("CK", 3, now))
	writeVendorDump(t, filepath.Join("magic", "cardkingdom", "buylist", "CK.json.xz"), buylistOf("CK", 3, now))
	writeSellerDump(t, filepath.Join("magic", "abugames", "retail", "ABU.json.xz"), inventoryOf("ABU", 2, now))
	writeVendorDump(t, filepath.Join("magic", "abugames", "buylist", "ABU.json.xz"), buylistOf("ABU", 2, now))

	err := testSite.loadScrapersNG(&simplecloud.FileBucket{}, []string{"cardkingdom", "nosuchstore"})
	if err != nil {
		t.Fatalf("loadScrapersNG: %v", err)
	}

	sellers := currentPrices().sellers
	if len(sellers) != 1 || sellers[0].Info().Shorthand != "CK" {
		t.Errorf("got %d sellers, want CK alone", len(sellers))
	}
	vendors := currentPrices().vendors
	if len(vendors) != 1 || vendors[0].Info().Shorthand != "CK" {
		t.Errorf("got %d vendors, want CK alone", len(vendors))
	}
	stores := slices.Sorted(maps.Keys(currentPrices().scrapers.byStore))
	if !slices.Equal(stores, []string{"cardkingdom"}) {
		t.Errorf("indexed stores = %v, want [cardkingdom]", stores)
	}
	_, ok := currentPrices().storeOf("ABU")
	if ok {
		t.Error("ABU, outside the store list, is indexed")
	}
}

// A shorthand two named stores publish goes to the store the full listing
// gives it, whatever order the two were named in.
func TestOnlyStoresKeepsASharedShorthandsOwner(t *testing.T) {
	idx := newScraperIndex()
	idx.add("cardmarket", "retail", "MKMLow")
	idx.add("tcg_index", "retail", "MKMLow")

	for _, stores := range [][]string{{"cardmarket", "tcg_index"}, {"tcg_index", "cardmarket"}} {
		got := onlyStores(idx, stores).byShorthand["MKMLow"]
		if got != "tcg_index" {
			t.Errorf("onlyStores(%v) gives MKMLow to %q, want tcg_index", stores, got)
		}
	}
}

// A FileBucket rooted at a directory laid out like the bucket serves it
// wherever the process runs: it lists the bucket's own keys and loads each
// from under its Root, as -dumps does.
func TestLoadScrapersNGFromADumpsDirectory(t *testing.T) {
	dir := t.TempDir()

	prevGame := Config().Game
	var noSellers []mtgban.Seller
	var noVendors []mtgban.Vendor
	withPrices(t, noSellers, noVendors)
	Config().Game = "magic"
	t.Cleanup(func() {
		Config().Game = prevGame
	})

	now := time.Now()
	writeSellerDump(t, filepath.Join(dir, "magic", "cardkingdom", "retail", "CK.json.xz"), inventoryOf("CK", 3, now))
	writeVendorDump(t, filepath.Join(dir, "magic", "abugames", "buylist", "ABU.json.xz"), buylistOf("ABU", 2, now))

	err := testSite.loadScrapersNG(&simplecloud.FileBucket{Root: dir}, nil)
	if err != nil {
		t.Fatalf("loadScrapersNG: %v", err)
	}

	sellers := currentPrices().sellers
	if len(sellers) != 1 || sellers[0].Info().Shorthand != "CK" {
		t.Errorf("got %d sellers, want CK alone", len(sellers))
	}
	vendors := currentPrices().vendors
	if len(vendors) != 1 || vendors[0].Info().Shorthand != "ABU" {
		t.Errorf("got %d vendors, want ABU alone", len(vendors))
	}
	store, ok := currentPrices().storeOf("CK")
	if !ok || store != "cardkingdom" {
		t.Errorf("currentPrices().storeOf(CK) = %q, %v, want cardkingdom, true", store, ok)
	}
	store, ok = currentPrices().storeOf("ABU")
	if !ok || store != "abugames" {
		t.Errorf("currentPrices().storeOf(ABU) = %q, %v, want abugames, true", store, ok)
	}
}

// A fresh listing replaces one store's entries and leaves every other
// store alone.
func TestUpdateScraperIndexStoreReplacesOnlyThatStore(t *testing.T) {

	withScraperIndex(t, buildScraperIndex(map[string]map[string][]string{
		"cardkingdom": {"retail": {"CK"}, "buylist": {"CKBLLast"}},
		"abugames":    {"retail": {"ABU"}},
	}))

	// cardkingdom's fresh listing dropped CKBLLast and picked up a new
	// retail-only shorthand.
	testSite.updateScraperIndexStore("cardkingdom", map[string][]string{"retail": {"CK", "CKNew"}})

	idx := (&currentPrices().scrapers)
	if !slices.Equal(idx.byStore["cardkingdom"]["retail"], []string{"CK", "CKNew"}) {
		t.Errorf("cardkingdom retail = %v, want [CK CKNew]", idx.byStore["cardkingdom"]["retail"])
	}
	if _, found := idx.byStore["cardkingdom"]["buylist"]; found {
		t.Error("cardkingdom's dropped buylist kind is still indexed")
	}
	if _, found := idx.byShorthand["CKBLLast"]; found {
		t.Error("the dropped shorthand still resolves in the reverse index")
	}
	if got, want := idx.byShorthand["CKNew"], "cardkingdom"; got != want {
		t.Errorf("byShorthand[CKNew] = %q, want %q", got, want)
	}
	// abugames was not touched by cardkingdom's update.
	if !slices.Equal(idx.byStore["abugames"]["retail"], []string{"ABU"}) {
		t.Errorf("abugames retail = %v, want [ABU]", idx.byStore["abugames"]["retail"])
	}
}

// Reloading one store gives it a shared shorthand; reloading an unrelated
// store, however many times, must never move it.
func TestUpdateScraperIndexStoreLeavesASharedShorthandsOwnerAlone(t *testing.T) {

	withScraperIndex(t, buildScraperIndex(map[string]map[string][]string{
		"tcg_index":  {"retail": {"MKMLow"}},
		"cardmarket": {"retail": {"MKMLow"}},
		"abugames":   {"retail": {"ABU"}},
	}))

	testSite.updateScraperIndexStore("cardmarket", map[string][]string{"retail": {"MKMLow"}})
	if got, want := currentPrices().scrapers.byShorthand["MKMLow"], "cardmarket"; got != want {
		t.Fatalf("byShorthand[MKMLow] = %q after cardmarket's own reload, want %q", got, want)
	}

	for i := range 5 {
		testSite.updateScraperIndexStore("abugames", map[string][]string{"retail": {"ABU"}})
		if got, want := currentPrices().scrapers.byShorthand["MKMLow"], "cardmarket"; got != want {
			t.Fatalf("byShorthand[MKMLow] = %q after abugames reload #%d, want %q unchanged", got, i, want)
		}
	}
}

// A dump already past DropAfter at startup is left out by the load itself,
// rather than served until the hourly staleness job gets to it.
func TestLoadScrapersNGLeavesOutADumpPastDropAfter(t *testing.T) {
	dir := t.TempDir()

	prevDropped := droppedStoresPtr.Load()
	prevGame := Config().Game
	var noSellers []mtgban.Seller
	var noVendors []mtgban.Vendor
	withPrices(t, noSellers, noVendors)
	Config().Game = "magic"
	t.Cleanup(func() {
		droppedStoresPtr.Store(prevDropped)
		Config().Game = prevGame
	})

	writeSellerDump(t, filepath.Join(dir, "magic", "starcitygames", "retail", "SCG.json.xz"), inventoryOf("SCG", 3, time.Now()))
	writeVendorDump(t, filepath.Join(dir, "magic", "starcitygames", "buylist", "SCG.json.xz"), buylistOf("SCG", 3, time.Now()))
	writeVendorDump(t, filepath.Join(dir, "magic", "abugames", "buylist", "ABU.json.xz"), buylistOf("ABU", 2, time.Now().Add(-8*24*time.Hour)))

	err := testSite.loadScrapersNG(&simplecloud.FileBucket{Root: dir}, nil)
	if err != nil {
		t.Fatalf("loadScrapersNG: %v", err)
	}
	if len(currentPrices().sellers) != 1 || len(currentPrices().vendors) != 1 || currentPrices().vendors[0].Info().Shorthand != "SCG" {
		t.Errorf("served %d sellers and %d vendors, want SCG alone, ABU's 8-day-old buylist left out", len(currentPrices().sellers), len(currentPrices().vendors))
	}
}

// A dump that names no time is refused on both sides, first registration or
// not: the age check of the next one, the staleness alarm and the stash all
// read it.
func TestBuildNextRejectsAnUndatedDump(t *testing.T) {
	now := time.Now()
	undatedInv := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"uuid-0": {{Price: 1}}}, mtgban.ScraperInfo{Name: "CK", Shorthand: "CK"})
	undatedBl := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{"uuid-0": {{BuyPrice: 1}}}, mtgban.ScraperInfo{Name: "CK", Shorthand: "CK"})
	if _, err := buildNextSellers(nil, undatedInv, -1); err == nil {
		t.Error("an undated inventory registered")
	}
	if _, err := buildNextSellers([]mtgban.Seller{inventoryOf("CK", 1, now)}, undatedInv, 0); err == nil {
		t.Error("an undated inventory replaced a dated one")
	}
	if _, err := buildNextVendors(nil, undatedBl, -1); err == nil {
		t.Error("an undated buylist registered")
	}
	if _, err := buildNextVendors([]mtgban.Vendor{buylistOf("CK", 1, now)}, undatedBl, 0); err == nil {
		t.Error("an undated buylist replaced a dated one")
	}
}

// A retail publish keeps the SKU index while the TCGplayer sellers are the
// ones it was built from, and builds it again as soon as one is new. Each
// publish here builds from the snapshot it replaces, as a load does.
func TestTCGSKUIndexFollowsItsSellers(t *testing.T) {
	singles := tcgShelf("TCGPlayer", [][3]string{{"uuid-aaa", "100", "NM"}})
	other := tcgShelf("CK", [][3]string{{"uuid-aaa", "ck-1", "NM"}})
	withPrices(t, []mtgban.Seller{singles}, currentPrices().vendors)
	marked := *currentPrices()
	marked.tcgSKUs = maps.Clone(marked.tcgSKUs)
	marked.tcgSKUs["sentinel"] = tcgskuparser.SKU{UUID: "kept"}
	testSite.pricesPtr.Store(&marked)

	// Another store published: a new slice, the same TCGplayer seller.
	withPrices(t, []mtgban.Seller{singles, other}, currentPrices().vendors)
	if got := currentPrices().tcgSKUs.Resolve("sentinel"); got != "kept" {
		t.Errorf("a publish of another store rebuilt the index: sentinel = %q", got)
	}
	if got := currentPrices().tcgSKUs.Resolve("ck-1"); got != "" {
		t.Errorf("another store's SKU resolves: %q", got)
	}

	// The TCGplayer seller published again: its index is new.
	withPrices(t, []mtgban.Seller{tcgShelf("TCGPlayer", [][3]string{{"uuid-bbb", "200", "NM"}}), other}, currentPrices().vendors)
	if got := currentPrices().tcgSKUs.Resolve("sentinel"); got != "" {
		t.Errorf("a new TCGplayer seller kept the old index: sentinel = %q", got)
	}
	if got := currentPrices().tcgSKUs.Resolve("200"); got != "uuid-bbb" {
		t.Errorf("UUID(200) = %q, want uuid-bbb", got)
	}
	if got := currentPrices().tcgSKUs.Resolve("100"); got != "" {
		t.Errorf("the replaced seller's SKU still resolves: %q", got)
	}

	// Dropped: the index goes with it.
	withPrices(t, []mtgban.Seller{other}, currentPrices().vendors)
	if idx := currentPrices().tcgSKUs; idx != nil {
		t.Errorf("no TCGplayer seller, yet an index of %d SKUs", len(idx))
	}
}

// mkmShelf is one Cardmarket shelf, keyed by uuid with the product each
// entry priced carried alongside it - the shape the scrapers publish.
func mkmShelf(shorthand string, byUUID map[string]string) mtgban.Seller {
	inv := mtgban.InventoryRecord{}
	for uuid, mkmID := range byUUID {
		inv.Add(uuid, &mtgban.InventoryEntry{OriginalID: mkmID, Price: 1})
	}
	return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, MetadataOnly: true,
	})
}

// The Cardmarket id map is built with the sellers it describes and read off
// the published snapshot: a buylist publish carries it across as it is, and
// an upload resolves from the one published, not from a walk of its own.
func TestUploadResolvesCardmarketIDFromThePublishedSnapshot(t *testing.T) {
	quietUploadLog(t)
	b := fixtureBackend("FIXTUREMKM", "Fixture Cardmarket", "2020-01-01", [][2]string{
		{"Fixture Cardmarket Card", "1"},
	})
	sellers := []mtgban.Seller{mkmShelf("MKMTrend", map[string]string{"FIXTUREMKM-1": "265854"})}
	withPrices(t, sellers, currentPrices().vendors)

	// A mark a rebuild would not carry, so "was it rebuilt" is answerable
	// without timing anything. It is published as a snapshot of its own:
	// nothing in a published value is changed in place.
	marked := *currentPrices()
	marked.mkmIDs = maps.Clone(marked.mkmIDs)
	marked.mkmIDs["sentinel"] = "kept"
	testSite.pricesPtr.Store(&marked)

	// A buylist-only publish, the way a buylist load does it: the sellers,
	// and the map, are carried across. The withPrices above restores it.
	vendor := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "CK", Shorthand: "CK"})
	vendors := []mtgban.Vendor{vendor}
	testSite.pricesPtr.Store(withVendors(currentPrices(), vendors))
	if got := currentPrices().mkmIDs["sentinel"]; got != "kept" {
		t.Errorf("a buylist publish rebuilt the map: sentinel = %q", got)
	}

	parser := newUploadParser(b, currentPrices())
	if got := parser.MKMIDToUUID("sentinel"); got != "kept" {
		t.Errorf("the parser resolves from a map of its own, not the published one: %q", got)
	}

	entries, err := loadCsv(parser, strings.NewReader("Name,Cardmarket ID\nNot Its Name,265854\n"), ',', uploadRowLimit)
	if err != nil {
		t.Fatalf("loadCsv: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	if entries[0].CardID != "FIXTUREMKM-1" {
		t.Errorf("CardID = %q, want FIXTUREMKM-1 (MismatchError %v)", entries[0].CardID, entries[0].MismatchError)
	}
}

// A retail publish keeps the Cardmarket id map while the shelves are the
// ones it was built from, and builds it again as soon as one is new. Each
// publish here builds from the snapshot it replaces, as a load does.
func TestMKMIDIndexFollowsItsShelves(t *testing.T) {
	shelf := mkmShelf("MKMTrend", map[string]string{"uuid-aaa": "100"})
	other := mkmShelf("CK", map[string]string{"uuid-aaa": "ck-1"})
	withPrices(t, []mtgban.Seller{shelf}, currentPrices().vendors)
	marked := *currentPrices()
	marked.mkmIDs = maps.Clone(marked.mkmIDs)
	marked.mkmIDs["sentinel"] = "kept"
	testSite.pricesPtr.Store(&marked)

	// Another store published: a new slice, the same shelf.
	withPrices(t, []mtgban.Seller{shelf, other}, currentPrices().vendors)
	if got := currentPrices().mkmIDs.Resolve("sentinel"); got != "kept" {
		t.Errorf("a publish of another store rebuilt the map: sentinel = %q", got)
	}
	if got := currentPrices().mkmIDs.Resolve("ck-1"); got != "" {
		t.Errorf("another store's id resolves: %q", got)
	}

	// The shelf published again: its map is new.
	withPrices(t, []mtgban.Seller{mkmShelf("MKMTrend", map[string]string{"uuid-bbb": "200"}), other}, currentPrices().vendors)
	if got := currentPrices().mkmIDs.Resolve("sentinel"); got != "" {
		t.Errorf("a new shelf kept the old map: sentinel = %q", got)
	}
	if got := currentPrices().mkmIDs.Resolve("200"); got != "uuid-bbb" {
		t.Errorf("Resolve(200) = %q, want uuid-bbb", got)
	}
	if got := currentPrices().mkmIDs.Resolve("100"); got != "" {
		t.Errorf("the replaced shelf's id still resolves: %q", got)
	}

	// Dropped: the map goes with it.
	withPrices(t, []mtgban.Seller{other}, currentPrices().vendors)
	if ids := currentPrices().mkmIDs; ids != nil {
		t.Errorf("no shelf, yet a map of %d ids", len(ids))
	}
}

// benchDump reads one store's dump out of the directory MTGBAN_BENCH_DUMPS
// names, flat, as <shorthand>.json.xz; the benchmark skips when it is unset.
func benchDump(b *testing.B, shorthand string) mtgban.Seller {
	b.Helper()
	dir := os.Getenv("MTGBAN_BENCH_DUMPS")
	if dir == "" {
		b.Skip("MTGBAN_BENCH_DUMPS not set")
	}
	reader, err := simplecloud.InitReader(context.Background(), &simplecloud.FileBucket{Root: dir}, shorthand+"."+dumpFormat)
	if err != nil {
		b.Fatal(err)
	}
	defer reader.Close()
	seller, err := mtgban.ReadSellerFromJSON(reader)
	if err != nil {
		b.Fatal(err)
	}
	return seller
}

// The two inverted indexes over the retail side, each over the real dumps
// it reads: what a publish of one of their sellers pays to build each.
// Every other publish carries both across.
func BenchmarkBuildMKMIDIndex(b *testing.B) {
	sellers := []mtgban.Seller{benchDump(b, "MKMTrend"), benchDump(b, "MKMLow"), benchDump(b, "MKMSealed")}
	b.ResetTimer()
	for range b.N {
		// The dumps in memory make a collection a large share of a run,
		// so each build starts from a collected heap.
		b.StopTimer()
		runtime.GC()
		b.StartTimer()
		newPrices(nil, sellers, nil, *newScraperIndex())
	}
	b.ReportMetric(float64(len(newPrices(nil, sellers, nil, *newScraperIndex()).mkmIDs)), "ids")
}

func BenchmarkBuildTCGSKUIndex(b *testing.B) {
	sellers := []mtgban.Seller{benchDump(b, "TCGPlayer"), benchDump(b, "TCGSealed")}
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		runtime.GC()
		b.StartTimer()
		tcgskuparser.Build(sellers)
	}
	b.ReportMetric(float64(len(tcgskuparser.Build(sellers))), "skus")
}

// withPrices publishes sellers and vendors as testSite's served snapshot,
// keeping the dumps listing, and puts the snapshot it replaced back when
// the test ends. Never from a test that calls t.Parallel().
func withPrices(tb testing.TB, sellers []mtgban.Seller, vendors []mtgban.Vendor) {
	tb.Helper()
	sitePrices(tb, testSite, sellers, vendors)
}

// sitePrices publishes sellers and vendors as s's served snapshot, keeping
// its dumps listing, and puts the snapshot it replaced back when the test
// ends. It publishes the way a load does, newPrices then one Store, but
// without scrapersMu, which a test may hold. Never from a test that calls
// t.Parallel().
func sitePrices(tb testing.TB, s *site, sellers []mtgban.Seller, vendors []mtgban.Vendor) {
	tb.Helper()
	prev := s.prices()
	tb.Cleanup(func() { s.pricesPtr.Store(prev) })
	s.pricesPtr.Store(newPrices(prev, sellers, vendors, prev.scrapers))
}

// keepPrices puts the snapshot testSite serves now back when the test ends,
// for a test that registers its stores through updateSellers or
// updateVendors. Never from a test that calls t.Parallel().
func keepPrices(tb testing.TB) {
	tb.Helper()
	keepSitePrices(tb, testSite)
}

// keepSitePrices is keepPrices for a site of the test's own.
func keepSitePrices(tb testing.TB, s *site) {
	tb.Helper()
	prev := s.prices()
	tb.Cleanup(func() { s.pricesPtr.Store(prev) })
}

// withScraperIndex publishes idx as testSite's dumps listing, an empty one
// for nil, keeping both sides, and puts the snapshot it replaced back when
// the test ends. Never from a test that calls t.Parallel().
func withScraperIndex(tb testing.TB, idx *scraperIndex) {
	tb.Helper()
	if idx == nil {
		idx = newScraperIndex()
	}
	prev := testSite.prices()
	tb.Cleanup(func() { testSite.pricesPtr.Store(prev) })
	next := *prev
	next.scrapers = *idx
	testSite.pricesPtr.Store(&next)
}

func storeIndexFixture(t testing.TB) {
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"a": nil}, mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"b": nil}, mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom Twice"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "CKSealed", Name: "Card Kingdom", SealedMode: true}),
	}
	vendors := []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom Buylist"}),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Shorthand: "ABU", Name: "ABU Games"}),
	}
	withPrices(t, sellers, vendors)
}

// The index answers as the scans it replaced did: the name lookups match the
// shorthand exactly and a seller before a vendor, the inventory lookups fold
// case, and the first of two stores sharing a shorthand wins.
func TestStoreIndexMatchesTheScans(t *testing.T) {
	storeIndexFixture(t)

	if got := currentPrices().scraperName("CK"); got != "Card Kingdom" {
		t.Errorf("currentPrices().scraperName(CK) = %q, want the first seller", got)
	}
	if got := currentPrices().scraperName("ABU"); got != "ABU Games" {
		t.Errorf("currentPrices().scraperName(ABU) = %q, want the vendor", got)
	}
	if got := currentPrices().scraperName("ck"); got != "" {
		t.Errorf("currentPrices().scraperName(ck) = %q, want nothing: the name lookup is exact", got)
	}
	if !currentPrices().isSealedScraper("CKSealed") || currentPrices().isSealedScraper("CK") || currentPrices().isSealedScraper("cksealed") {
		t.Error("isSealedScraper should match the exact shorthand only")
	}
	inv, err := currentPrices().sellerInventory("ck")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := inv["a"]; !ok {
		t.Error("currentPrices().sellerInventory(ck) should fold case and return the first CK seller")
	}
	if _, err := currentPrices().vendorBuylist("abu"); err != nil {
		t.Errorf("currentPrices().vendorBuylist(abu) = %v, want the vendor", err)
	}
	if _, err := currentPrices().vendorBuylist("CKSealed"); err == nil {
		t.Error("currentPrices().vendorBuylist(CKSealed) should not find a seller")
	}
}

// Two stores whose shorthands differ only by case are told apart by the exact
// lookups and folded together by the case-insensitive ones, as the scans did.
func TestStoreIndexCaseOnlyCollision(t *testing.T) {
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"first": nil}, mtgban.ScraperInfo{Shorthand: "Ck", Name: "Mixed Case"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"second": nil}, mtgban.ScraperInfo{Shorthand: "CK", Name: "Upper Case", SealedMode: true}),
	}
	withPrices(t, sellers, currentPrices().vendors)

	if got := currentPrices().scraperName("CK"); got != "Upper Case" {
		t.Errorf("currentPrices().scraperName(CK) = %q, want the exact match listed second", got)
	}
	if got := currentPrices().scraperName("Ck"); got != "Mixed Case" {
		t.Errorf("currentPrices().scraperName(Ck) = %q, want the exact match listed first", got)
	}
	if !currentPrices().isSealedScraper("CK") || currentPrices().isSealedScraper("Ck") {
		t.Error("isSealedScraper should tell the two apart")
	}
	inv, err := currentPrices().sellerInventory("ck")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := inv["first"]; !ok {
		t.Error("currentPrices().sellerInventory(ck) should fold to the first listed")
	}
}

// A snapshot stored anywhere, the tests included, is seen by the next lookup,
// and one that drops a store takes it out of the index.
func TestStoreIndexFollowsTheSnapshot(t *testing.T) {
	storeIndexFixture(t)
	if _, err := currentPrices().sellerInventory("TCG"); err == nil {
		t.Fatal("TCG should not be loaded yet")
	}

	withTCG := append(slices.Clone(currentPrices().sellers), mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "TCG", Name: "TCGplayer"}))
	withPrices(t, withTCG, currentPrices().vendors)
	if got := currentPrices().scraperName("TCG"); got != "TCGplayer" {
		t.Errorf("after a new snapshot, currentPrices().scraperName(TCG) = %q", got)
	}

	withoutTCG := slices.Clone(withTCG[:len(withTCG)-1])
	withPrices(t, withoutTCG, currentPrices().vendors)
	if got := currentPrices().scraperName("TCG"); got != "" {
		t.Errorf("after a snapshot without it, currentPrices().scraperName(TCG) = %q", got)
	}

	withPrices(t, nil, nil)
	if got := currentPrices().scraperName("CK"); got != "" {
		t.Errorf("with no snapshot, currentPrices().scraperName(CK) = %q", got)
	}
}

func BenchmarkScraperName(b *testing.B) {
	var sellers []mtgban.Seller
	var vendors []mtgban.Vendor
	for i := range 60 {
		sh := fmt.Sprintf("S%02d", i)
		sellers = append(sellers, mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: sh, Name: "Seller " + sh}))
	}
	for i := range 40 {
		sh := fmt.Sprintf("V%02d", i)
		vendors = append(vendors, mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Shorthand: sh, Name: "Vendor " + sh}))
	}
	withPrices(b, sellers, vendors)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if currentPrices().scraperName("V39") == "" {
			b.Fatal("V39 not found")
		}
		if _, err := currentPrices().sellerInventory("s59"); err != nil {
			b.Fatal(err)
		}
	}
}
