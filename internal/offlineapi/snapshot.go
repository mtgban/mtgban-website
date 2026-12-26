package offlineapi

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/offline"
)

// manifest is what a refresh publishes: each priced set's fingerprint, which
// is its version, so a set's version moves exactly when its prices do, alike
// across restarts and instances with nothing stored.
type manifest struct {
	Generated string
	Sets      map[string]string
}

// computeFingerprints hashes every in-memory price tuple, per set, resolving
// each uuid's set code against b. A store on a side's block list is in no
// payload, so its prices are left out of that side's hash too.
func (s *Service) computeFingerprints(b *matcher.Backend) map[string]string {
	fps := map[string]*offline.Fingerprint{}
	add := func(store, uuid, tag string, price float64, qty int) {
		co, err := b.GetUUID(uuid)
		if err != nil {
			return
		}
		f := fps[co.SetCode]
		if f == nil {
			f = &offline.Fingerprint{}
			fps[co.SetCode] = f
		}
		f.Add(uuid, store, tag, uint64(math.Round(price*100)), qty)
	}

	retailBlock := s.deps.RetailBlockList()
	for _, seller := range s.deps.Sellers() {
		shorthand := seller.Info().Shorthand
		if slices.Contains(retailBlock, shorthand) {
			continue
		}
		for uuid, entries := range seller.Inventory() {
			for _, e := range entries {
				add(shorthand, uuid, slabTag(e), e.Price, e.Quantity)
			}
		}
	}
	buylistBlock := s.deps.BuylistBlockList()
	for _, vendor := range s.deps.Vendors() {
		shorthand := vendor.Info().Shorthand
		if slices.Contains(buylistBlock, shorthand) {
			continue
		}
		for uuid, entries := range vendor.Buylist() {
			for _, e := range entries {
				add(shorthand, uuid, string(e.Conditions), e.BuyPrice, e.Quantity)
			}
		}
	}

	out := make(map[string]string, len(fps))
	for code, f := range fps {
		out[code] = strconv.FormatUint(f.Sum(), 16)
	}
	return out
}

// slabTag is the tag a listing is hashed under: its condition, and for a slab
// its grader, score and label, so a set changes when a slab is regraded.
func slabTag(e mtgban.InventoryEntry) string {
	if e.Slab == nil {
		return string(e.Conditions)
	}
	return fmt.Sprintf("%s|%s|%g|%s", e.Conditions, e.Slab.Grader, e.Slab.Score, e.Slab.Label)
}

// refreshManifest recomputes every set's fingerprint and publishes them.
func (s *Service) refreshManifest() {
	s.mu.Lock()
	defer s.mu.Unlock()

	// One read for the whole refresh: the catalog's cards and the
	// fingerprints' set-code lookups both resolve against the same backend.
	b, source := s.deps.Datastore()

	// Neither of these is made of prices: the catalog is cards and sets out
	// of the datastore, with only its store list coming from the scrapers,
	// and the images manifest is written by the mirror worker. They ran
	// below the scraper check, so a site whose scrapers had not landed (or
	// never load at all) served "catalog not ready" for as long as that was
	// true, though most of the answer was sitting in memory.
	s.refreshCatalog(b, source)
	s.refreshImagesManifest()

	if len(s.deps.Sellers()) == 0 && len(s.deps.Vendors()) == 0 {
		log.Println("offline: no scrapers loaded, skipping manifest refresh")
		return
	}

	start := time.Now()
	prev := s.currentManifest().Sets
	next := manifest{Generated: start.UTC().Format(time.RFC3339), Sets: s.computeFingerprints(b)}

	// Scrapers being loaded is not the same as their holding prices, so a
	// reload in flight can find none. Publishing that would tell every client
	// there is nothing to sync; the last good manifest stands instead.
	if len(next.Sets) == 0 {
		log.Println("offline: manifest refresh found no priced sets, keeping the last one")
		return
	}

	changed := 0
	for code, fp := range next.Sets {
		if prev[code] != fp {
			changed++
		}
	}
	s.manifest.Store(&next)
	log.Printf("offline: manifest refreshed in %v, %d/%d sets changed", time.Since(start), changed, len(next.Sets))
}

// currentManifest is the last manifest published, empty before the first.
func (s *Service) currentManifest() manifest {
	m := s.manifest.Load()
	if m == nil {
		return manifest{}
	}
	return *m
}

// serveManifest returns per-set version strings for sync diffing.
func (s *Service) serveManifest(w http.ResponseWriter, r *http.Request) {
	current := s.currentManifest()
	sets := current.Sets
	if sets == nil {
		sets = map[string]string{}
	}
	doc := map[string]any{
		"version":   1,
		"generated": current.Generated,
		"catalog":   s.catalogVersion(),
		"sets":      sets,
	}
	if images := s.imagesStore.Get(); len(images) > 0 {
		doc["images"] = images
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, max-age=300")
	json.NewEncoder(w).Encode(doc)
}
