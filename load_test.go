package main

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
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

// A dump written by another go-mtgban release lands on the ids the loaded
// datastore gives its cards, and the key overrides apply to those.
func TestLoadScraperRespellsAnotherReleasesIDs(t *testing.T) {
	withLocalDumpsBucket(t, "magic")
	keyOverridesStore.Set(KeyOverrides{"CK": {
		overrideKindRetail:  {"wrong": "card"},
		overrideKindBuylist: {"wrong": "card"},
	}})
	t.Cleanup(func() { keyOverridesStore.Set(KeyOverrides{}) })

	s := newSite()
	s.ds.Store(&datastore{backend: &matcher.Backend{UUIDs: map[string]*matcher.CardObject{
		"card":  {Card: matcher.Card{Finish: matcher.FinishNonfoil}},
		"foil":  {Card: matcher.Card{Finish: matcher.FinishFoil}},
		"wrong": {Card: matcher.Card{Finish: matcher.FinishNonfoil}},
	}}})
	now := time.Now()
	info := mtgban.ScraperInfo{Name: "Card Kingdom", Shorthand: "CK", InventoryTimestamp: &now, BuylistTimestamp: &now}
	writeSellerDump(t, filepath.Join("magic", "cardkingdom", "retail", "CK.json.xz"), mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
		"foil_f": {{Price: 3}}, "wrong_nf": {{Price: 1}}, "card_f": {{Price: 9}},
	}, info))
	writeVendorDump(t, filepath.Join("magic", "cardkingdom", "buylist", "CK.json.xz"), mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
		"foil_f": {{BuyPrice: 2}}, "wrong_nf": {{BuyPrice: 1}},
	}, info))

	for _, kind := range []string{"retail", "buylist"} {
		err := s.loadScraper(DataBucket, "magic", "cardkingdom", kind, "CK")
		if err != nil {
			t.Fatal(err)
		}
	}
	inv := s.prices().sellers[0].Inventory()
	if len(inv) != 3 || len(inv["foil"]) != 1 || len(inv["card"]) != 1 || inv["card"][0].Price != 1 {
		t.Errorf("inventory = %v, want the foil, the overridden card and the unknown finish apart", inv)
	}
	bl := s.prices().vendors[0].Buylist()
	if len(bl) != 2 || len(bl["foil"]) != 1 || len(bl["card"]) != 1 {
		t.Errorf("buylist = %v, want the foil and the overridden card", bl)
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
	marked.mkmIDs["sentinel"] = []string{"FIXTUREMKM-1"}
	testSite.pricesPtr.Store(&marked)

	// A buylist-only publish, the way a buylist load does it: the sellers,
	// and the map, are carried across. The withPrices above restores it.
	vendor := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "CK", Shorthand: "CK"})
	vendors := []mtgban.Vendor{vendor}
	testSite.pricesPtr.Store(withVendors(currentPrices(), vendors))
	if got := currentPrices().mkmIDs["sentinel"]; got == nil {
		t.Error("a buylist publish rebuilt the map: no sentinel")
	}

	parser := newUploadParser(b, currentPrices())
	if got := parser.MKMIDToUUID("sentinel"); got != "FIXTUREMKM-1" {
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
	marked.mkmIDs["sentinel"] = []string{"kept"}
	testSite.pricesPtr.Store(&marked)

	// Another store published: a new slice, the same shelf.
	withPrices(t, []mtgban.Seller{shelf, other}, currentPrices().vendors)
	if got := currentPrices().mkmIDs["sentinel"]; got == nil {
		t.Error("a publish of another store rebuilt the map: no sentinel")
	}
	if got := currentPrices().mkmIDs["ck-1"]; got != nil {
		t.Errorf("another store's id resolves: %q", got)
	}

	// The shelf published again: its map is new.
	withPrices(t, []mtgban.Seller{mkmShelf("MKMTrend", map[string]string{"uuid-bbb": "200"}), other}, currentPrices().vendors)
	if got := currentPrices().mkmIDs["sentinel"]; got != nil {
		t.Errorf("a new shelf kept the old map: sentinel = %q", got)
	}
	if got := currentPrices().mkmIDs["200"]; !slices.Equal(got, []string{"uuid-bbb"}) {
		t.Errorf("200 is filed under %q, want uuid-bbb", got)
	}
	if got := currentPrices().mkmIDs["100"]; got != nil {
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

// A store's dump half the size of the one before is refused as ever, with an
// auction seller served beside it.
func TestStoreHalfSizeDumpStillRefusedBesideAnAuctionSeller(t *testing.T) {
	now := time.Now()
	current := []mtgban.Seller{inventoryOf("CK", 500, now.Add(-time.Hour)), auctionSellerOf("uuid-0", now)}
	if _, err := buildNextSellers(current, inventoryOf("CK", 100, now), 0); err == nil {
		t.Error("a store dump missing 80% of its entries was accepted")
	}
	if _, err := buildNextSellers(current, inventoryOf("CK", 0, now), 0); err == nil {
		t.Error("an empty store dump was accepted")
	}
}

// An auction house's prices are bids, not asks: one at $5 beside a store
// that asks $500 for the same card must never reach a place that compares
// or serves store prices. The tests of each consumer hold this fixture
// seller to that.
const (
	auctionShorthand = "ZZAUCTION"
	auctionName      = "Zz Auction House"
	rawShorthand     = "ZZRAWSHOP"
	slabShorthand    = "ZZSLABSHOP"
)

// auctionSellerOf is the auction house's seller: one slab of the card at a
// $5 bid, open for two more days. It is a seller of slabs, as the site
// builds it, and its lot is one the Graded page's Live Auctions column shows.
func auctionSellerOf(cardID string, ts time.Time) mtgban.Seller {
	return mtgban.NewSellerFromInventory(mtgban.InventoryRecord{cardID: {{
		Conditions: "NM", Price: 5, Quantity: 1, URL: "https://auction.example/lot/1",
		Slab:        &mtgban.Slab{Grader: "PSA", Score: 10},
		ExtraValues: map[string]float64{"bids": 2, "endsAt": float64(time.Now().Add(48 * time.Hour).Unix()), "premiumPct": 20},
	}}}, mtgban.ScraperInfo{
		Name: auctionName, Shorthand: auctionShorthand, Family: "ZZAUCTIONFAMILY", GradedMode: true, AuctionMode: true, InventoryTimestamp: &ts,
	})
}

// auctionStores serves a raw store asking $500 for a card, a store of slabs
// asking $900 for it, and the auction house's $5 bid, and returns the card.
// The raw and slab stores are what keep these tests from passing on an empty
// site.
func auctionStores(t *testing.T) string {
	t.Helper()
	skipWithoutDatastore(t)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	cardID := somePlainCardUUIDs(t, 1)[0]
	now := time.Now()
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{cardID: {{Conditions: "NM", Price: 500, Quantity: 1, URL: "u"}}},
			mtgban.ScraperInfo{Name: rawShorthand, Shorthand: rawShorthand, Family: "ZZRAWFAMILY", InventoryTimestamp: &now}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{cardID: {{
			Conditions: "NM", Price: 900, Quantity: 1, URL: "u", Slab: &mtgban.Slab{Grader: "PSA", Score: 10},
		}}}, mtgban.ScraperInfo{Name: slabShorthand, Shorthand: slabShorthand, GradedMode: true, InventoryTimestamp: &now}),
		auctionSellerOf(cardID, now),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{cardID: {{Conditions: "NM", BuyPrice: 300, URL: "u"}}},
			mtgban.ScraperInfo{Name: rawShorthand, Shorthand: rawShorthand, Family: "ZZRAWFAMILY", BuylistTimestamp: &now}),
	})
	withConfigCopy(t)
	Config().Stores.APIDemoStores = []string{rawShorthand, slabShorthand, auctionShorthand}
	return cardID
}

func notAuction(t *testing.T, where, body string) {
	t.Helper()
	if strings.Contains(body, auctionShorthand) || strings.Contains(body, auctionName) {
		t.Errorf("%s names the auction house: %.300s", where, body)
	}
}

// Sleepers, the upload store lists, the settings modal's grids and the v2
// store list leave an auction seller out: they walk the stores alone, and
// rawSingles and comparableSeller are only ever asked of a store.
func TestAuctionSellerLeftOutOfRawSinglesConsumers(t *testing.T) {
	cardID := auctionStores(t)
	p := currentPrices()
	// A seller that is only an auction, with GradedMode false, so that only the
	// auction clauses can leave it out of Sleepers, the uploads and the modal
	now := time.Now()
	alone := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{cardID: {{Conditions: "NM", Price: 5, Quantity: 1}}},
		mtgban.ScraperInfo{Name: "Alone", Shorthand: "ZZALONE", AuctionMode: true, InventoryTimestamp: &now})
	raw, _ := p.storeSeller(rawShorthand)
	withPrices(t, []mtgban.Seller{raw, alone}, p.vendors)
	p = currentPrices()

	for _, pair := range sleeperPairs(p, nil, nil) {
		if auctionSeller(pair.seller.Info()) {
			t.Errorf("a Sleepers pair holds %s", pair.seller.Info().Shorthand)
		}
	}
	keys, _ := sleepModalKeys(p, nil, nil)
	singles, _, _, _ := uploadStoreLists(p, "")
	global := globalVendorKeys(p, nil)
	for where, list := range map[string][]string{"sleepers modal": keys, "upload stores": singles, "global vendors": global} {
		if !slices.Equal(list, []string{rawShorthand}) {
			t.Errorf("%s %v, want the raw store alone", where, list)
		}
	}
	for where, list := range map[string][]string{"sleepers modal": keys, "upload stores": singles, "global vendors": global} {
		for _, shorthand := range list {
			if shorthand == auctionShorthand || shorthand == "ZZALONE" {
				t.Errorf("%s lists %s", where, shorthand)
			}
		}
	}
	if got := p.filterSellers(func(info mtgban.ScraperInfo) bool { return rawSingles(info) }); len(got) != 1 || got[0] != rawShorthand {
		t.Errorf("raw singles = %v, want %s alone", got, rawShorthand)
	}
	v2 := v2StoreList(p, []string{auctionShorthand, "ZZALONE", rawShorthand}, nil, "singles")
	for _, store := range v2.Sellers {
		if store.Shorthand != rawShorthand {
			t.Errorf("v2 singles stores list %s", store.Shorthand)
		}
	}
	// Banprice v2 treats an unfiltered stores list the same way
	for _, store := range v2StoreList(p, []string{auctionShorthand, rawShorthand}, nil, "").Sellers {
		if store.Shorthand == auctionShorthand {
			t.Error("v2 stores list the auction house")
		}
	}
}

// The price reference lookups read through the matcher only for stores that
// ask a price, so a lookup of the auction house's shorthand finds nothing.
func TestAuctionSellerNotFoundByShorthand(t *testing.T) {
	auctionStores(t)
	p := currentPrices()
	if _, ok := p.storeSeller(auctionShorthand); ok {
		t.Error("storeSeller finds the auction house")
	}
	if _, ok := p.storeSeller(rawShorthand); !ok {
		t.Error("storeSeller loses a store")
	}
	if got := p.storeSellers(); len(got) != 2 {
		t.Errorf("storeSellers = %d sellers, want the raw and slab stores", len(got))
	}
	if _, ok := p.storeSellerFold(strings.ToLower(auctionShorthand)); ok {
		t.Error("storeSellerFold finds the auction house")
	}
	if !p.auctionShorthand(strings.ToLower(auctionShorthand)) || p.auctionShorthand(rawShorthand) {
		t.Error("auctionShorthand does not tell the auction house from a store")
	}
	// Whoever wants the auction house itself still has it in the snapshot
	if _, ok := p.index.sellerExact[auctionShorthand]; !ok {
		t.Error("the snapshot lost the auction seller, which the Live Auctions column and the lots job's age check read")
	}
}

// storeSellers is read-only: appending to it never writes into the published
// snapshot, with an auction seller loaded or not.
func TestStoreSellersIsReadOnly(t *testing.T) {
	now := time.Now()
	for _, withAuction := range []bool{false, true} {
		backing := make([]mtgban.Seller, 0, 6)
		backing = append(backing, inventoryOf("ZZA", 1, now), inventoryOf("ZZB", 1, now))
		if withAuction {
			backing = append(backing, auctionSellerOf("uuid-0", now))
		}
		p := newPrices(nil, backing, nil, *newScraperIndex())
		got := p.storeSellers()
		_ = append(got, inventoryOf("ZZINTRUDER", 1, now))
		if spare := backing[:cap(backing)][len(backing)]; spare != nil {
			t.Errorf("auction=%v: appending to storeSellers wrote %v into the snapshot's array", withAuction, spare.Info().Shorthand)
		}
	}
}

// A snapshot's ranges are built beside the first reader to ask, who is told
// there are none yet; an auction house's bid is in no range, and a snapshot
// made by hand has none to build.
func TestOfferRangesBuildBesideTheReader(t *testing.T) {
	now := time.Now()
	sellers := []mtgban.Seller{inventoryOf("ZZA", 1, now), auctionSellerOf("uuid-0", now), auctionSellerOf("uuid-bid", now)}
	p := newPrices(nil, sellers, nil, *newScraperIndex())

	deadline := now.Add(5 * time.Second)
	for p.offerRanges() == nil {
		if time.Now().After(deadline) {
			t.Fatal("the ranges were never built")
		}
		runtime.Gosched()
	}
	want := map[string]offerRange{"uuid-0": {sell: priceRange{low: 1, high: 1}}}
	got := p.offerRanges()
	if !maps.Equal(got, want) {
		t.Errorf("ranges = %v, want %v", got, want)
	}

	got = (&prices{}).offerRanges()
	if got != nil {
		t.Errorf("a snapshot made by hand has ranges %v", got)
	}
}

// With only the auction house's bids loaded beside a buylist, the site has
// no store to price from: every readiness check says so.
func TestAuctionSellerAloneIsNotReady(t *testing.T) {
	cardID := auctionStores(t)
	now := time.Now()
	vendor := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{cardID: {{Conditions: "NM", BuyPrice: 300, URL: "u"}}},
		mtgban.ScraperInfo{Name: rawShorthand, Shorthand: rawShorthand, Family: "ZZRAWFAMILY", BuylistTimestamp: &now})
	withPrices(t, []mtgban.Seller{auctionSellerOf(cardID, now)}, []mtgban.Vendor{vendor})
	p := currentPrices()

	if dataReady(backend(), p) {
		t.Error("dataReady is true with only an auction seller")
	}
	rec := httptest.NewRecorder()
	testSite.Healthz(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("/healthz = %d, want 503", rec.Code)
	}
	// The alerts are ready on either side, so only with no buylist either
	if !alertsReady(backend(), p) {
		t.Error("alerts are not ready with a buylist loaded")
	}
	withPrices(t, []mtgban.Seller{auctionSellerOf(cardID, now)}, nil)
	if alertsReady(backend(), currentPrices()) {
		t.Error("alerts are ready with only an auction seller")
	}
	withPrices(t, []mtgban.Seller{auctionSellerOf(cardID, now)}, []mtgban.Vendor{vendor})
	withSigMode(t, true, false)
	mux := gradedAPIMux()
	for _, target := range []string{"/api/mtgban/stores.json", "/api/v2/stores.json", "/api/mtgban/search/retail/" + cardID + ".json"} {
		body := getBody(mux, 3, target)
		if strings.Contains(body, auctionShorthand) {
			t.Errorf("%s answers with the auction house: %.200s", target, body)
		}
	}
	rec = httptest.NewRecorder()
	testSite.APIStores(rec, httptest.NewRequest(http.MethodGet, "/api-plans/stores.json", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("the API plans' stores = %d, want 503 while the stores load", rec.Code)
	}
	rec = httptest.NewRecorder()
	testSite.PriceAPI(rec, httptest.NewRequest(http.MethodGet, "/api/mtgban/stores.json", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("the price API = %d, want 503 while the stores load", rec.Code)
	}
}

// The search filters answer what they did before an auction seller was
// loaded. Each query goes through the pages (the parser, the post filters,
// the offer collection and the sort) once without the auction seller and once
// with it.
func TestAuctionSellerChangesNoSearchFilterResult(t *testing.T) {
	cardID := auctionStores(t)
	withSigMode(t, true, false)
	co, err := backend().GetUUID(cardID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	at := uint32(now.AddDate(0, 0, -1).Unix())
	slab := mtgban.Slab{Grader: "PSA", Score: 10}
	previous := gradedSalesStore.Snapshot()
	t.Cleanup(func() { gradedSalesStore.Publish(previous) })
	gradedSalesStore.Publish(&salesvelocity.GradedSnapshot{Day: now, Cards: map[string]*salesvelocity.GradedCard{
		cardID: {Grades: map[mtgban.Slab]*salesvelocity.GradeSales{slab: {Sales: []salesvelocity.GradedSale{{At: at, Cents: 5000, ListingID: "100"}}}}},
	}})

	with := currentPrices()
	var stores []mtgban.Seller
	for _, seller := range with.sellers {
		if !auctionSeller(seller.Info()) {
			stores = append(stores, seller)
		}
	}
	name := `"` + co.Name + `" s:` + co.SetCode
	queries := []string{
		name,
		name + " not:graded",
		name + " is:graded",
		name + " -sort:retail",
		name + " price>400",
		name + " store:" + rawShorthand,
		name + " store:" + slabShorthand + " is:graded",
		name + " store:" + auctionShorthand,
		name + " not:graded store:" + auctionShorthand,
		"is:lastsold s:" + co.SetCode,
		"not:lastsold " + name,
	}
	// serveOn answers the page a query lands on for a browser (agent), and
	// whether it is the Graded page
	serveOn := func(path, query, agent string) (string, bool) {
		get := func(path string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodGet, path+"?q="+url.QueryEscape(query), nil)
			req.Header.Set("User-Agent", agent)
			rec := httptest.NewRecorder()
			testSite.Search(rec, req)
			return rec
		}
		rec := get(path)
		if rec.Code == http.StatusFound {
			path = "/graded"
			rec = get(path)
		}
		return rec.Body.String(), path == "/graded" && rec.Code == http.StatusOK
	}
	serve := func(path, query string) string {
		body, _ := serveOn(path, query, "")
		return body
	}
	// The pages are compared whole, scripts and inline data hooks included, on
	// the desktop and on a phone. The search page does not change at all, so
	// an offer leaking into it would fail. The Graded page (where is:graded
	// sends a search too) changes by its Live Auctions alone: the Sellers and
	// Last Sold columns are the same to the byte, the bid is in the new column
	// and nowhere else, and the page without that column, its script and its
	// body's mark (on a phone: without the pane, with the sellers' arrow pointing
	// at the picture, and the left edge button aside, which opens the lots) is the page
	// without the auction house, but for whitespace.
	shownLots := map[string]int{}
	for _, agent := range []string{"", iPhone} {
		for _, path := range []string{"/search", "/graded"} {
			for _, query := range queries {
				withPrices(t, stores, with.vendors)
				want, _ := serveOn(path, query, agent)
				withPrices(t, with.sellers, with.vendors)
				got, graded := serveOn(path, query, agent)
				if strings.Contains(query, "store:"+auctionShorthand) && strings.Contains(got, `data-card-id="`+cardID+`"`) {
					t.Errorf("%q %s %q finds the card through the auction house", agent, path, query)
				}
				if got == want {
					// The page echoes the query, which may name the auction house; its offers are rows
					if strings.Contains(got, `data-track-value="`+auctionShorthand+`"`) || strings.Contains(got, "auction.example") {
						t.Errorf("%q %s %q shows an auction offer", agent, path, query)
					}
					continue
				}
				lots := column(got, "Live Auctions")
				if !graded || lots == "" {
					t.Errorf("%q %s %q: the page changes with an auction seller loaded\nwithout: %.600s\nwith: %.600s", agent, path, query, want, got)
					continue
				}
				shownLots[agent]++
				if column(got, "Sellers") != column(want, "Sellers") || column(got, "Last Sold") != column(want, "Last Sold") {
					t.Errorf("%q %s %q: the Sellers or Last Sold column changes with an auction seller loaded", agent, path, query)
				}
				if !strings.Contains(lots, `<span class="amt">5.00</span>`) || !strings.Contains(lots, "https://auction.example/lot/1") {
					t.Errorf("%q %s %q: the Live Auctions column lacks the bid: %s", agent, path, query, lots)
				}
				for _, mark := range []string{"auction.example", `data-track-value="` + auctionShorthand + `"`, auctionName, ">5.00<"} {
					if strings.Count(got, mark) != strings.Count(lots, mark) || strings.Contains(want, mark) {
						t.Errorf("%q %s %q: %q is outside the Live Auctions column", agent, path, query, mark)
					}
				}
				bare, err := withoutLiveAuctions(got)
				if err != nil {
					t.Errorf("%q %s %q: %v", agent, path, query, err)
				} else if strings.Join(strings.Fields(bare), " ") != strings.Join(strings.Fields(leftEdge.ReplaceAllString(want, "")), " ") {
					t.Errorf("%q %s %q: the page changes by more than its Live Auctions\nwithout: %.600s\nwith: %.600s", agent, path, query, want, bare)
				}
			}
		}
	}
	if shownLots[""] == 0 || shownLots[iPhone] == 0 {
		t.Errorf("a Graded page showed the auction house's lot %d times on the desktop and %d on a phone: a comparison is vacuous", shownLots[""], shownLots[iPhone])
	}
	// A search of the store gives the store's offer, so the queries above are not all empty
	if body := serve("/search", name); !strings.Contains(body, `data-card-id="`+cardID+`"`) {
		t.Errorf("the plain search finds nothing: %.300s", body)
	}
	if body := serve("/search", name+" store:"+rawShorthand); !strings.Contains(body, rawShorthand) {
		t.Errorf("store:%s finds nothing: %.300s", rawShorthand, body)
	}
}

// A bid is not an ask: the default for any place that reads seller prices is
// to leave an auction seller out. These tests walk the source, so a new
// reader of the sellers cannot appear without someone deciding which it is.
//
// A read of the whole seller list, or of the by-shorthand index, goes through
// prices.storeSellers, storeSeller or storeSellerFold, which leave the auction
// sellers out. Every other selector named sellers, auctions (the snapshot's
// auction houses), sellerExact or sellerLower (the store index's two seller
// maps, named so that no other field is), on any receiver and over any number
// of lines, is
// listed here by the function that holds it, with how many it holds and why
// each may see an auction seller. A read in a new function, a further read in
// a listed one and a listed read that is gone each fail the test.

// sellerRead is what a function is allowed: n reads, for one reason.
type sellerRead struct {
	n      int
	reason string
}

const (
	searchResultsField = "result.sellers is the search's own offers by card, not the snapshot's sellers"
	bookkeeping        = "snapshot bookkeeping or a name by shorthand, no price"
	postStoresMap      = "the post filters' own map of the stores storeSellers handed them"
)

var sellerReads = map[string]sellerRead{
	"admin.go|adminScraperTable":                          {1, "the admin dashboard lists every seller and its last sighting; an auction row is never marked stale"},
	"admin_metrics.go|metricsStores":                      {1, bookkeeping},
	"admin_metrics_stores.go|metricsStoreNames":           {1, "a display name by shorthand, an auction house's too, no price"},
	"api.go|writeSearchCSV":                               {2, searchResultsField},
	"api_banprice.go|SimplePrice2CSV":                     {1, "marks the columns of index stores among keys already priced"},
	"arbit_cache.go|prices.publishes":                     {1, "which store a snapshot serves, no price"},
	"arbit_cache.go|prices.sameStores":                    {2, "whether two snapshots serve the same store, no price"},
	"load.go|mkmIDsFor":                                   {1, "the Cardmarket id map reads Cardmarket shelves by family"},
	"load.go|tcgSKUsFor":                                  {1, "the TCGplayer SKU index reads TCGplayer shelves by family"},
	"load.go|prices.scraperInfo":                          {1, "a store's own info by shorthand, for its name and kind"},
	"load.go|prices.sealedStores":                         {2, "a flag by shorthand, no price"},
	"load.go|prices.storeNames":                           {2, "a display name by shorthand for the pages that name stores, no price"},
	"load.go|prices.storeSeller":                          {1, "storeSeller itself"},
	"load.go|prices.storeSellerFold":                      {1, "storeSellerFold itself"},
	"load.go|prices.auctionShorthand":                     {1, "tells an auction house from a store, no price"},
	"load.go|buildStoreIndex":                             {4, "builds the index over every seller"},
	"load.go|site.auctionSellerTime":                      {1, "the age of an auction seller by shorthand, no price"},
	"load.go|site.installAuctionSeller":                   {4, "installs an auction seller over its slot or beside the others; it reads the list only to place it"},
	"load.go|site.removeAuctionSeller":                    {2, "takes an auction seller off the list; it reads the list only to find it"},
	"load.go|site.updateSellers":                          {1, "installs a seller over its slot"},
	"load.go|withVendors":                                 {3, "carries the sellers, the auction houses and their index across"},
	"metrics.go|metricValidators":                         {1, bookkeeping},
	"search_graded.go|liveLots":                           {2, "the auction houses alone, for the Live Auctions column: bids in a column of their own, never among the stores' asks"},
	"search.go|fillSearchResults":                         {1, searchResultsField},
	"search.go|rebuildIndexRows":                          {5, searchResultsField},
	"search.go|fillGradedResults":                         {2, searchResultsField},
	"search.go|site.Search":                               {2, searchResultsField},
	"search.go|sortOfferRows":                             {5, searchResultsField},
	"search_presence.go|newPostStores":                    {1, postStoresMap},
	"search_presence.go|postStores.withoutSellerListings": {1, postStoresMap},
	"session_store.go|sessionHooks":                       {1, "which shorthand an uploaded store is served under, no price"},
	"session_store.go|site.dropSessionScraper":            {1, "dropping an uploaded store from the snapshot"},
	"sleep.go|sleeperPairs":                               {1, "a fixed TCGplayer shorthand"},
	"sleep_metrics.go|sleepersFacts":                      {1, "a count the Sleepers run reports"},
	"staleness.go|site.takeStaleStores":                   {1, "rebuilds the list less the dropped stores, which keeps every auction seller"},
	"store_factors.go|applyStoreFactors":                  {1, searchResultsField},
	"store_factors.go|metadataOnly":                       {1, "whether a store is a reference index, no price"},
	"urlpreview.go|searchPreview":                         {1, searchResultsField},
	"urlpreview.go|site.SearchOEmbed":                     {1, searchResultsField},
}

// walkFiles calls visit with the path, relative to dir, of every non-test Go
// file of the module under dir.
func walkFiles(t *testing.T, dir string, visit func(path string)) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".worktrees", ".claude", "node_modules", "pg-data":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			rel, _ := filepath.Rel(dir, path)
			visit(filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// funcName is a declaration's name, with its receiver type for a method.
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := fn.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}
	if id, ok := recv.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// countByFunc counts, per file and enclosing declaration ("file|Recv.Func",
// "file|<package>" outside a function), the nodes of the module count says
// yes to. A function literal counts toward the declaration around it.
func countByFunc(t *testing.T, dir string, count func(path string, n ast.Node) bool) map[string]int {
	t.Helper()
	found := map[string]int{}
	fset := token.NewFileSet()
	walkFiles(t, dir, func(path string) {
		file, err := parser.ParseFile(fset, filepath.Join(dir, path), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			key := path + "|<package>"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				key = path + "|" + funcName(fn)
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if count(path, n) {
					found[key]++
				}
				return true
			})
		}
	})
	return found
}

// isSellerRead says whether n reads the snapshot's sellers: a selector named
// sellers or auctions, or one of the store index's two seller maps, on any
// receiver (an alias of the index, a method of storeIndex or a parameter of
// its type included), or a call of a hook's Sellers() outside the packages the
// site hands hooks to.
func isSellerRead(path string, n ast.Node) bool {
	switch x := n.(type) {
	case *ast.SelectorExpr:
		switch x.Sel.Name {
		case "sellers", "sellerExact", "sellerLower", "auctions":
			return true
		}
		return false
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "Sellers" && len(x.Args) == 0 && !strings.HasPrefix(path, "internal/")
	}
	return false
}

func TestEverySellerReadDecidesAboutAuctionSellers(t *testing.T) {
	found := countByFunc(t, ".", isSellerRead)
	for key, n := range found {
		allowed, listed := sellerReads[key]
		switch {
		case !listed:
			t.Errorf("%s reads the sellers %d time(s) and is not listed: use p.storeSellers(), p.storeSeller or p.storeSellerFold, or list it in sellerReads with the reason it may see a bid", key, n)
		case n != allowed.n:
			t.Errorf("%s reads the sellers %d time(s), sellerReads allows %d (%s): decide about the difference", key, n, allowed.n, allowed.reason)
		}
	}
	for key := range sellerReads {
		if found[key] == 0 {
			t.Errorf("sellerReads lists %s, which no longer reads the sellers", key)
		}
	}
	// A read listed as the search's own offers counts only on the search
	// result: the same function may hold the prices too
	for _, bad := range sellersNotOnTheResult(t, ".") {
		t.Errorf("%s: listed as %q, but it reads .sellers on something that is not the search result", bad, searchResultsField)
	}
}

// sellersNotOnTheResult walks the functions sellerReads lists as reading the
// search's own offers and names, as "file|Func: expression", each .sellers
// read whose receiver is not a variable of type searchResults: a parameter or
// var of that type, or one assigned from a call of a function returning it.
// The types are read off the syntax, without go/types.
func sellersNotOnTheResult(t *testing.T, dir string) []string {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	walkFiles(t, dir, func(path string) {
		file, err := parser.ParseFile(fset, filepath.Join(dir, path), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files[path] = file
	})
	isResult := func(e ast.Expr) bool {
		if star, ok := e.(*ast.StarExpr); ok {
			e = star.X
		}
		id, ok := e.(*ast.Ident)
		return ok && id.Name == "searchResults"
	}
	// The functions whose first result is a searchResults, by name
	returnsResult := map[string]bool{}
	for _, file := range files {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Type.Results != nil && len(fn.Type.Results.List) > 0 && isResult(fn.Type.Results.List[0].Type) {
				returnsResult[fn.Name.Name] = true
			}
		}
	}
	callsResult := func(e ast.Expr) bool {
		call, ok := e.(*ast.CallExpr)
		if !ok {
			return false
		}
		switch f := call.Fun.(type) {
		case *ast.Ident:
			return returnsResult[f.Name]
		case *ast.SelectorExpr:
			return returnsResult[f.Sel.Name]
		}
		return false
	}
	var bad []string
	for path, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			key := path + "|" + funcName(fn)
			if sellerReads[key].reason != searchResultsField {
				continue
			}
			results := map[string]bool{}
			for _, field := range fn.Type.Params.List {
				if isResult(field.Type) {
					for _, name := range field.Names {
						results[name.Name] = true
					}
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.ValueSpec:
					for i, name := range x.Names {
						if (x.Type != nil && isResult(x.Type)) || (i < len(x.Values) && callsResult(x.Values[i])) {
							results[name.Name] = true
						}
					}
				case *ast.AssignStmt:
					if len(x.Lhs) == len(x.Rhs) {
						for i, lhs := range x.Lhs {
							if id, ok := lhs.(*ast.Ident); ok && callsResult(x.Rhs[i]) {
								results[id.Name] = true
							}
						}
					}
				}
				return true
			})
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "sellers" {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); !ok || !results[id.Name] {
					bad = append(bad, fmt.Sprintf("%s: .sellers on %s", key, fset.Position(sel.Pos())))
				}
				return true
			})
		}
	}
	slices.Sort(bad)
	return bad
}

// gradedModeReaders are the files that read a seller's GradedMode, and what
// each does about an auction seller. A seller of slabs is not an auction one,
// so a new reader decides.
var gradedModeReaders = map[string]string{
	"api_banprice_v2.go": "stores.json's graded flag and filter, over the store list, which leaves auction sellers out",
	"api_graded.go":      "the graded endpoints, over p.storeSellers()",
	"arbit.go":           "newRunningLowVendor leaves a source of slabs out; an arbitrage source is one of p.storeSellers()",
	"load.go":            "gradedName marks a name; rawSingles is only asked of the stores (storeSellers, filterSellers)",
	"search.go":          "searchSellers' GradedOnly and SkipGraded, over p.storeSellers()",
	"search_graded.go":   "hasGradedStores over p.storeSellers(); slabShowcase reads the stores alone",
	"search_presence.go": "the post filters, over p.storeSellers()",
	"utils.go":           "findSellerByName and randomGradedUUID, over p.storeSellers()",
}

func TestEveryGradedModeReaderDecidesAboutAuctionSellers(t *testing.T) {
	byFile := map[string]bool{}
	for key := range countByFunc(t, ".", func(_ string, n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "GradedMode"
	}) {
		file, _, _ := strings.Cut(key, "|")
		byFile[file] = true
	}
	for path := range byFile {
		if _, listed := gradedModeReaders[path]; !listed {
			t.Errorf("%s reads GradedMode and is not in gradedModeReaders: say what it does about an auction seller", path)
		}
	}
	for path := range gradedModeReaders {
		if !byFile[path] {
			t.Errorf("gradedModeReaders lists %s, which no longer reads GradedMode", path)
		}
	}
}
