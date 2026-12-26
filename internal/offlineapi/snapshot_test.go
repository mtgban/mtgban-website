package offlineapi

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
)

// The catalog and the images manifest are not made of prices - the first is
// the datastore, the second is written by the mirror worker - but both used to
// run below the "no scrapers loaded" return, so a site whose scrapers had not
// landed served none of it. The images manifest is the half observable without
// a datastore, so it stands in for the pair.
func TestRefreshWithoutScrapersStillLoadsTheImagesManifest(t *testing.T) {
	s, dir := newTestService(t)
	s.deps.Sellers = func() []mtgban.Seller { return nil }
	s.deps.Vendors = func() []mtgban.Vendor { return nil }

	raw, err := json.Marshal(ImagesManifest{"NEO": {Hash: "abc123", Count: 302, Bytes: 24800000}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "images-manifest.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	s.refreshManifest()

	if info, found := s.imagesStore.Get()["NEO"]; !found || info.Hash != "abc123" {
		t.Errorf("images manifest is %+v, want it loaded despite no scrapers", s.imagesStore.Get())
	}
}

// A catalog with no cards is not a catalog: serving one would answer a sync
// with an empty world instead of saying the server is not ready yet.
func TestCatalogIsNotBuiltWithoutCards(t *testing.T) {
	s, _ := newTestService(t)
	s.deps.Sellers = func() []mtgban.Seller { return nil }
	s.deps.Vendors = func() []mtgban.Vendor { return nil }

	b, source := s.deps.Datastore()
	s.refreshCatalog(b, source)

	if v := s.catalogVersion(); v != "" {
		t.Errorf("catalog version is %q with no datastore, want it unbuilt", v)
	}
}

// Scrapers being loaded is not the same as their holding prices: a reload in
// flight leaves them empty for a moment. Publishing that empty result tells
// every client there is nothing to sync, so the last manifest stands.
func TestRefreshKeepsTheLastManifestWhenNoSetIsPriced(t *testing.T) {
	s, _ := newTestService(t)
	s.manifest.Store(&manifest{Sets: map[string]string{"NEO": "abc123"}})

	s.deps.Sellers = func() []mtgban.Seller { return []mtgban.Seller{emptySeller{}} }
	s.deps.Vendors = func() []mtgban.Vendor { return nil }

	s.refreshManifest()

	got := s.currentManifest().Sets
	if len(got) != 1 || got["NEO"] != "abc123" {
		t.Errorf("manifest = %v, want the previous one untouched", got)
	}
}

// A set's version is its fingerprint: a restarted service, which keeps
// nothing, serves the same one for the same prices, and a price change moves it.
func TestManifestVersionIsTheFingerprint(t *testing.T) {
	b := &matcher.Backend{UUIDs: map[string]*matcher.CardObject{
		"X-1": {Card: matcher.Card{UUID: "X-1", SetCode: "X"}},
	}}
	versionAt := func(price float64) string {
		s, _ := newTestService(t)
		s.deps.Datastore = func() (*matcher.Backend, time.Time) { return b, time.Time{} }
		inv := mtgban.InventoryRecord{"X-1": {{Conditions: "NM", Price: price, Quantity: 1}}}
		s.deps.Sellers = func() []mtgban.Seller {
			return []mtgban.Seller{mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "A"})}
		}
		s.deps.Vendors = func() []mtgban.Vendor { return nil }
		s.refreshManifest()
		return s.currentManifest().Sets["X"]
	}
	first, restarted, repriced := versionAt(10), versionAt(10), versionAt(11)
	if first == "" || first != restarted || first == repriced {
		t.Errorf("versions %q, after a restart %q, repriced %q: want the first two equal and the third different", first, restarted, repriced)
	}
}

// A slab regraded at the same price is a change to its set, which a client
// must download again to see.
func TestFingerprintReadsTheSlab(t *testing.T) {
	s, _ := newTestService(t)
	s.deps.Vendors = func() []mtgban.Vendor { return nil }
	b := &matcher.Backend{UUIDs: map[string]*matcher.CardObject{
		"X-1": {Card: matcher.Card{UUID: "X-1", SetCode: "X"}},
	}}
	fingerprint := func(slab *mtgban.Slab) string {
		inv := mtgban.InventoryRecord{"X-1": {{Conditions: "NM", Price: 10, Quantity: 1, Slab: slab}}}
		s.deps.Sellers = func() []mtgban.Seller {
			return []mtgban.Seller{mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "SLAB", GradedMode: true})}
		}
		return s.computeFingerprints(b)["X"]
	}
	raw := fingerprint(nil)
	psa9 := fingerprint(&mtgban.Slab{Grader: "PSA", Score: 9})
	psa10 := fingerprint(&mtgban.Slab{Grader: "PSA", Score: 10})
	pristine := fingerprint(&mtgban.Slab{Grader: "PSA", Score: 10, Label: "Pristine"})
	if raw == "" || raw == psa9 || psa9 == psa10 || psa10 == pristine {
		t.Errorf("fingerprints raw %q, PSA 9 %q, PSA 10 %q, Pristine %q: want all different", raw, psa9, psa10, pristine)
	}
}

// A blocked store is in no payload, so its prices moving must not make a
// client download the set again. Each side reads its own list.
func TestFingerprintLeavesOutBlockedStores(t *testing.T) {
	b := &matcher.Backend{UUIDs: map[string]*matcher.CardObject{
		"X-1": {Card: matcher.Card{UUID: "X-1", SetCode: "X"}},
	}}
	fingerprint := func(retailBlock, buylistBlock []string, retail, buylist float64) string {
		s, _ := newTestService(t)
		s.deps.RetailBlockList = func() []string { return retailBlock }
		s.deps.BuylistBlockList = func() []string { return buylistBlock }
		seller := func(shorthand string, price float64) mtgban.Seller {
			inv := mtgban.InventoryRecord{"X-1": {{Conditions: "NM", Price: price, Quantity: 1}}}
			return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: shorthand})
		}
		bl := mtgban.BuylistRecord{"X-1": {{Conditions: "NM", BuyPrice: buylist, Quantity: 1}}}
		s.deps.Sellers = func() []mtgban.Seller { return []mtgban.Seller{seller("SHOWN", 5), seller("STORE", retail)} }
		s.deps.Vendors = func() []mtgban.Vendor {
			return []mtgban.Vendor{mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{Shorthand: "STORE"})}
		}
		return s.computeFingerprints(b)["X"]
	}
	store := []string{"STORE"}
	for _, tt := range []struct {
		name                      string
		retailBlock, buylistBlock []string
		retailMoves, buylistMoves bool
	}{
		{"shown on both sides", nil, nil, true, true},
		{"blocked on retail", store, nil, false, true},
		{"blocked on buylist", nil, store, true, false},
		{"blocked on both", store, store, false, false},
	} {
		base := fingerprint(tt.retailBlock, tt.buylistBlock, 10, 4)
		if base == "" {
			t.Errorf("%s: no fingerprint, want one from the shown store", tt.name)
		}
		if moved := fingerprint(tt.retailBlock, tt.buylistBlock, 11, 4) != base; moved != tt.retailMoves {
			t.Errorf("%s: a retail change moved the fingerprint: %v, want %v", tt.name, moved, tt.retailMoves)
		}
		if moved := fingerprint(tt.retailBlock, tt.buylistBlock, 10, 5) != base; moved != tt.buylistMoves {
			t.Errorf("%s: a buylist change moved the fingerprint: %v, want %v", tt.name, moved, tt.buylistMoves)
		}
	}
}

// emptySeller is a scraper that has loaded but holds no prices yet.
type emptySeller struct{}

func (emptySeller) Inventory() mtgban.InventoryRecord { return mtgban.InventoryRecord{} }
func (emptySeller) Load(context.Context) error        { return nil }
func (emptySeller) Info() mtgban.ScraperInfo          { return mtgban.ScraperInfo{Shorthand: "EMPTY"} }
