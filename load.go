package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/alerts"
	"github.com/mtgban/mtgban-website/internal/mkmidparser"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
	"github.com/mtgban/mtgban-website/internal/tcgskuparser"
	"github.com/mtgban/simplecloud"
)

const (
	// Maximum time allowed for a single scraper file download+parse.
	// Normal loads complete in <2s; this guards against hung B2 connections
	// that would otherwise block the reload goroutine indefinitely and
	// cause the GC to stall (pinning CPU).
	scraperLoadTimeout = 2 * time.Minute

	// Number of retry attempts for a failed/timed-out scraper load.
	scraperLoadRetries = 3

	// How many scrapers are fetched at once during a full load. Each one in
	// flight holds a decoded inventory, so the ceiling here is memory rather
	// than anything the bucket imposes.
	scraperLoadConcurrency = 6

	// blazer's range parallelism within a single object. It multiplies with
	// the fan-out above, hence lower than what a serial loader could afford.
	bucketConcurrentDownloads = 4

	// dumpsBucket is where bantool publishes every game's dumps, each at
	// <game>/<store>/<kind>/<shorthand>.<dumpFormat>.
	dumpsBucket = "mtgban-dumps"
	dumpFormat  = "json.xz"
)

var DataBucket simplecloud.Reader

// prices is one published snapshot of the loaded stores: the retail and
// buylist sides, the by-shorthand index over them, the Cardmarket product
// ids and the TCGplayer SKUs the retail side prices, the dumps the bucket
// listed, and the Sleepers tiers' hits and the arbitrage comparisons
// found so far. A writer builds the next one whole and publishes it in a
// single Store, so a reader sees sides and indexes from the same publish.
// Nothing in a published value is changed in place: its slices and
// maps are shared and read-only.
type prices struct {
	sellers []mtgban.Seller
	vendors []mtgban.Vendor
	// sellers apart: the stores, whose prices are asks (storeSellers), and
	// the auction houses, whose prices are bids (splitSellers)
	stores   []mtgban.Seller
	auctions []mtgban.Seller
	index    storeIndex
	mkmIDs   mkmidparser.Index
	tcgSKUs  tcgskuparser.Index
	scrapers scraperIndex

	// The Sleepers tiers' hits per pair of these stores
	sleepers *sleeperCache

	// The arbitrage pages' comparisons of these stores
	arbit *arbitCache

	// The prices each card is offered between (offerRanges)
	ranges *offerRanges

	// The slabs the Graded page's landing can show
	showcase []showcaseSlab

	// The graders each graded store has slabs of, for the landing's buttons
	graders map[string]map[string]bool
}

// emptyPrices is what a site serves before its first publish, so a reader
// is never handed nil whatever reads first.
var emptyPrices = newPrices(nil, nil, nil, *newScraperIndex())

// newPrices builds the snapshot to publish from its parts, indexing the
// stores by shorthand. The Cardmarket id map and the TCGplayer SKU index
// are prev's where the sellers each reads are the ones prev's was built
// from, and built again otherwise, and prev's Sleepers pairs and
// arbitrage comparisons carry across where their stores do; prev is the
// snapshot being replaced, nil before the first publish.
func newPrices(prev *prices, sellers []mtgban.Seller, vendors []mtgban.Vendor, scrapers scraperIndex) *prices {
	stores, auctions := splitSellers(sellers)
	p := &prices{
		sellers:  sellers,
		vendors:  vendors,
		stores:   stores,
		auctions: auctions,
		index:    buildStoreIndex(sellers, vendors),
		mkmIDs:   mkmIDsFor(prev, sellers),
		tcgSKUs:  tcgSKUsFor(prev, sellers),
		scrapers: scrapers,
		showcase: slabShowcaseFor(prev, stores),
		graders:  storeGradersFor(prev, stores),
		ranges:   &offerRanges{},
	}
	p.sleepers = sleeperTiersFor(prev, p)
	p.arbit = arbitHeldFor(prev, p)
	return p
}

// mkmIDsFor returns the Cardmarket id map over sellers. A published seller
// is never changed in place, so where the shelves are the ones prev's map
// was built from, that map describes them still and is carried across; a
// build walks every Cardmarket offer, so it is paid only when a shelf is
// new. prev is nil before the first publish.
func mkmIDsFor(prev *prices, sellers []mtgban.Seller) mkmidparser.Index {
	if prev != nil && slices.Equal(mkmidparser.Sellers(prev.sellers), mkmidparser.Sellers(sellers)) {
		return prev.mkmIDs
	}
	return mkmidparser.Build(sellers)
}

// tcgSKUsFor is mkmIDsFor for the TCGplayer SKU index.
func tcgSKUsFor(prev *prices, sellers []mtgban.Seller) tcgskuparser.Index {
	if prev != nil && slices.Equal(tcgskuparser.Sellers(prev.sellers), tcgskuparser.Sellers(sellers)) {
		return prev.tcgSKUs
	}
	return tcgskuparser.Build(sellers)
}

// withVendors builds the snapshot to publish from p with vendors in place of
// its buylist side. The sellers and the two indexes built from them carry
// across as they are, and the Sleepers pairs and arbitrage comparisons
// whose vendor does; only the store index is built again, over both sides.
func withVendors(p *prices, vendors []mtgban.Vendor) *prices {
	next := &prices{
		sellers:  p.sellers,
		vendors:  vendors,
		stores:   p.stores,
		auctions: p.auctions,
		index:    buildStoreIndex(p.sellers, vendors),
		mkmIDs:   p.mkmIDs,
		tcgSKUs:  p.tcgSKUs,
		scrapers: p.scrapers,
		showcase: p.showcase,
		graders:  p.graders,
		ranges:   &offerRanges{},
	}
	next.sleepers = sleeperTiersFor(p, next)
	next.arbit = arbitHeldFor(p, next)
	return next
}

// filterSellers is the shorthand of every loaded store predicate keeps; an
// auction house's is never one.
func (p *prices) filterSellers(predicate func(mtgban.ScraperInfo) bool) []string {
	var out []string
	for _, seller := range p.storeSellers() {
		info := seller.Info()
		if predicate(info) {
			out = append(out, info.Shorthand)
		}
	}
	return out
}

// filterVendors is filterSellers for the buylist side.
func (p *prices) filterVendors(predicate func(mtgban.ScraperInfo) bool) []string {
	var out []string
	for _, vendor := range p.vendors {
		info := vendor.Info()
		if predicate(info) {
			out = append(out, info.Shorthand)
		}
	}
	return out
}

// sellerInventory is the inventory of the loaded store with this shorthand,
// any case, or an error naming none; an auction house's is never found.
func (p *prices) sellerInventory(shorthand string) (mtgban.InventoryRecord, error) {
	seller, ok := p.storeSellerFold(shorthand)
	if !ok {
		return nil, errors.New("seller not found")
	}
	return seller.Inventory(), nil
}

// vendorBuylist is sellerInventory for the buylist side.
func (p *prices) vendorBuylist(shorthand string) (mtgban.BuylistRecord, error) {
	vendor, ok := p.index.vendorFold[strings.ToLower(shorthand)]
	if !ok {
		return nil, errors.New("vendor not found")
	}
	return vendor.Buylist(), nil
}

// credit is the store credit multiplier of the loaded vendor with this
// shorthand, any case, or 0 for none.
func (p *prices) credit(shorthand string) float64 {
	vendor, found := p.index.vendorFold[strings.ToLower(shorthand)]
	if !found {
		return 0
	}
	return vendor.Info().CreditMultiplier
}

// scraperInfo is the loaded store with exactly this shorthand, seller
// first, as the scans it replaced did.
func (p *prices) scraperInfo(shorthand string) (mtgban.ScraperInfo, bool) {
	if seller, ok := p.index.sellerExact[shorthand]; ok {
		return seller.Info(), true
	}
	if vendor, ok := p.index.vendor[shorthand]; ok {
		return vendor.Info(), true
	}
	return mtgban.ScraperInfo{}, false
}

// scraperName is the display name of the store with this shorthand: the
// config's override for its name, else its name; for a shorthand no store
// has, the config's override for the shorthand itself.
func (p *prices) scraperName(shorthand string) string {
	info, ok := p.scraperInfo(shorthand)
	if !ok {
		return Config().ScraperConfig.NameOverride[shorthand]
	}
	override, found := Config().ScraperConfig.NameOverride[info.Name]
	if found {
		return override
	}
	return info.Name
}

// listedName is scraperName where stores are listed side by side: a seller
// of slabs is marked, since it can share its store's name.
func (p *prices) listedName(shorthand string) string {
	info, _ := p.scraperInfo(shorthand)
	return gradedName(info, p.scraperName(shorthand))
}

// gradedName is a store's name, marked where it sells slabs.
func gradedName(info mtgban.ScraperInfo, name string) string {
	if info.GradedMode {
		return name + " (Graded)"
	}
	return name
}

// storeNames is every loaded store's listed name by shorthand, with the
// configured overrides, for the pages that name stores by key.
func (p *prices) storeNames() map[string]string {
	names := make(map[string]string, len(p.sellers)+len(p.vendors))
	for _, seller := range p.sellers {
		shorthand := seller.Info().Shorthand
		names[shorthand] = p.listedName(shorthand)
	}
	for _, vendor := range p.vendors {
		shorthand := vendor.Info().Shorthand
		names[shorthand] = p.listedName(shorthand)
	}
	for shorthand, name := range Config().ScraperConfig.NameOverride {
		if _, loaded := names[shorthand]; !loaded {
			names[shorthand] = name
		}
	}
	return names
}

// isSealedScraper says whether the loaded store with this shorthand trades
// sealed product rather than singles.
func (p *prices) isSealedScraper(shorthand string) bool {
	info, _ := p.scraperInfo(shorthand)
	return info.SealedMode
}

// auctionSeller reports a seller whose prices are bids.
func auctionSeller(info mtgban.ScraperInfo) bool { return info.AuctionMode }

// splitSellers is sellers apart: the stores and the auction houses. stores
// shares sellers' array where there is no house, and is clipped, so an
// append to it copies rather than write into the snapshot.
func splitSellers(sellers []mtgban.Seller) (stores, auctions []mtgban.Seller) {
	isAuction := func(seller mtgban.Seller) bool { return auctionSeller(seller.Info()) }
	if !slices.ContainsFunc(sellers, isAuction) {
		return slices.Clip(sellers), nil
	}
	for _, seller := range sellers {
		if isAuction(seller) {
			auctions = append(auctions, seller)
		} else {
			stores = append(stores, seller)
		}
	}
	return slices.Clip(stores), auctions
}

// storeSellers is the loaded sellers whose prices are asks: all but the
// auction houses'. Whatever compares or serves store prices walks this, not
// p.sellers (load_test.go's walking test). The result is read-only.
func (p *prices) storeSellers() []mtgban.Seller {
	return p.stores
}

// priceRange is the lowest and highest of the prices a card is listed at,
// zero where it is listed at none.
type priceRange struct {
	low, high float64
}

// add widens the range to hold price, unless it is no price.
func (r *priceRange) add(price float64) {
	if unpriced(price) {
		return
	}
	if *r == (priceRange{}) {
		*r = priceRange{low: price, high: price}
	}
	r.low = min(r.low, price)
	r.high = max(r.high, price)
}

// offerRange is the prices a card is sold and bought between, by the stores
// whose entries are offers: all but the indexes, a sealed vendor index
// aside.
type offerRange struct {
	sell, buy priceRange
}

// offerRanges holds every card's offerRange for one prices snapshot. A
// build reads every store's entries, so it starts when a search first asks
// and runs beside it: cards is nil until it ends.
type offerRanges struct {
	once  sync.Once
	cards atomic.Pointer[map[string]offerRange]
}

// offerRanges returns each card's offerRange once they are built, the first
// call starting the build, and nil until then, as for a snapshot made with
// none to build.
func (p *prices) offerRanges() map[string]offerRange {
	if p.ranges == nil {
		return nil
	}
	p.ranges.once.Do(func() {
		go func() {
			defer recoverJob("offer ranges")
			cards := buildOfferRanges(p.storeSellers(), p.vendors)
			p.ranges.cards.Store(&cards)
		}()
	})
	cards := p.ranges.cards.Load()
	if cards == nil {
		return nil
	}
	return *cards
}

// buildOfferRanges works out the offerRange of every card stores or vendors
// offer; a card none of them does has none.
func buildOfferRanges(stores []mtgban.Seller, vendors []mtgban.Vendor) map[string]offerRange {
	cards := map[string]offerRange{}
	for _, seller := range stores {
		if seller.Info().MetadataOnly {
			continue
		}
		for cardID, entries := range seller.Inventory() {
			listed := cards[cardID]
			for i := range entries {
				listed.sell.add(entries[i].Price)
			}
			cards[cardID] = listed
		}
	}
	for _, vendor := range vendors {
		info := vendor.Info()
		if info.MetadataOnly && !info.SealedMode {
			continue
		}
		for cardID, entries := range vendor.Buylist() {
			listed := cards[cardID]
			for i := range entries {
				listed.buy.add(entries[i].BuyPrice)
			}
			cards[cardID] = listed
		}
	}
	return cards
}

// auctionShorthand says whether the loaded seller with this shorthand, in any
// case, is an auction house's: for a store list a key or a request names.
func (p *prices) auctionShorthand(shorthand string) bool {
	seller, ok := p.index.sellerLower[strings.ToLower(shorthand)]
	return ok && auctionSeller(seller.Info())
}

// storeSeller is the loaded store with exactly this shorthand, and not an
// auction house's.
func (p *prices) storeSeller(shorthand string) (mtgban.Seller, bool) {
	seller, ok := p.index.sellerExact[shorthand]
	if !ok || auctionSeller(seller.Info()) {
		return nil, false
	}
	return seller, true
}

// storeSellerFold is storeSeller for a shorthand in any case.
func (p *prices) storeSellerFold(shorthand string) (mtgban.Seller, bool) {
	seller, ok := p.index.sellerLower[strings.ToLower(shorthand)]
	if !ok || auctionSeller(seller.Info()) {
		return nil, false
	}
	return seller, true
}

// rawSingles says whether a store trades singles that are not slabs.
func rawSingles(info mtgban.ScraperInfo) bool {
	return !info.SealedMode && !info.GradedMode
}

// sealedStores is isSealedScraper's answer for every loaded shorthand, for
// a page listing stores.
func (p *prices) sealedStores() map[string]bool {
	sealed := make(map[string]bool, len(p.index.sellerExact)+len(p.index.vendor))
	for shorthand, seller := range p.index.sellerExact {
		sealed[shorthand] = seller.Info().SealedMode
	}
	for shorthand, vendor := range p.index.vendor {
		_, listed := sealed[shorthand]
		if !listed {
			sealed[shorthand] = vendor.Info().SealedMode
		}
	}
	return sealed
}

// storeOf is the store that publishes shorthand, per the dumps listing.
func (p *prices) storeOf(shorthand string) (string, bool) {
	store, ok := p.scrapers.byShorthand[shorthand]
	return store, ok
}

// storeIndex is the by-shorthand lookup over one snapshot's sides, keyed
// both exactly and in lower case so each lookup keeps the match the scan it
// replaced made. It is built with the snapshot it indexes, so it cannot
// describe another one.
type storeIndex struct {
	// sellerExact and vendor are keyed by the exact shorthand, sellerLower and
	// vendorFold by its lower case. No other field has the seller maps' names,
	// which load_test.go's walking test counts.
	sellerExact map[string]mtgban.Seller
	vendor      map[string]mtgban.Vendor
	sellerLower map[string]mtgban.Seller
	vendorFold  map[string]mtgban.Vendor
}

// buildStoreIndex indexes the stores by shorthand. First wins on a
// duplicate, as the scans this replaced did.
func buildStoreIndex(sellers []mtgban.Seller, vendors []mtgban.Vendor) storeIndex {
	idx := storeIndex{
		sellerExact: make(map[string]mtgban.Seller, len(sellers)),
		vendor:      make(map[string]mtgban.Vendor, len(vendors)),
		sellerLower: make(map[string]mtgban.Seller, len(sellers)),
		vendorFold:  make(map[string]mtgban.Vendor, len(vendors)),
	}
	for _, seller := range sellers {
		key := seller.Info().Shorthand
		if _, dup := idx.sellerExact[key]; !dup {
			idx.sellerExact[key] = seller
		}
		// The first of two shorthands equal in any case wins here too. A
		// house's and a store's never are: installAuctionSeller and
		// updateSellers refuse the second.
		key = strings.ToLower(key)
		if _, dup := idx.sellerLower[key]; !dup {
			idx.sellerLower[key] = seller
		}
	}
	for _, vendor := range vendors {
		key := vendor.Info().Shorthand
		if _, dup := idx.vendor[key]; !dup {
			idx.vendor[key] = vendor
		}
		key = strings.ToLower(key)
		if _, dup := idx.vendorFold[key]; !dup {
			idx.vendorFold[key] = vendor
		}
	}
	return idx
}

type ScraperConfig struct {
	Icons        map[string]string `json:"icons"`
	NameOverride map[string]string `json:"name_override"`
	Stores       []string          `json:"stores"`
}

// scraperIndex is a snapshot of what the dumps bucket publishes: byStore is
// store -> kind -> shorthands, byShorthand is the reverse lookup the admin
// dashboard uses. Immutable once published.
type scraperIndex struct {
	byStore     map[string]map[string][]string
	byShorthand map[string]string
}

func newScraperIndex() *scraperIndex {
	return &scraperIndex{byStore: map[string]map[string][]string{}, byShorthand: map[string]string{}}
}

// add records one dump. Safe to call more than once for the same triple.
func (idx *scraperIndex) add(store, kind, shorthand string) {
	if idx.byStore[store] == nil {
		idx.byStore[store] = map[string][]string{}
	}
	if !slices.Contains(idx.byStore[store][kind], shorthand) {
		idx.byStore[store][kind] = append(idx.byStore[store][kind], shorthand)
	}
	idx.byShorthand[shorthand] = store
}

// replaceStore replaces store's entries with kinds, dropping any shorthand
// not in kinds from the reverse lookup.
func (idx *scraperIndex) replaceStore(store string, kinds map[string][]string) {
	for sh, s := range idx.byShorthand {
		if s == store {
			delete(idx.byShorthand, sh)
		}
	}
	delete(idx.byStore, store)
	for kind, list := range kinds {
		for _, sh := range list {
			idx.add(store, kind, sh)
		}
	}
}

// buildScraperIndex derives a scraperIndex - including the reverse
// shorthand->store lookup - from a store -> kind -> shorthands map, the shape
// a listing produces and tests already build by hand.
func buildScraperIndex(byStore map[string]map[string][]string) *scraperIndex {
	idx := newScraperIndex()
	for store, kinds := range byStore {
		for kind, list := range kinds {
			for _, sh := range list {
				idx.add(store, kind, sh)
			}
		}
	}
	return idx
}

// publishScrapers publishes the snapshot with scrapers in place of the
// listing it holds. Only loadScrapersNG (full replace) and
// updateScraperIndexStore (single-store replace) call it, holding
// scrapersMu.
func (s *site) publishScrapers(scrapers scraperIndex) {
	next := *s.prices()
	next.scrapers = scrapers
	s.pricesPtr.Store(&next)
}

// updateScraperIndexStore replaces store's entry in the published index
// with kinds. It copies the current maps rather than rebuilding them, so
// the store takes the shorthands it publishes and every other entry keeps
// its owner. Serialized on scrapersMu.
func (s *site) updateScraperIndexStore(store string, kinds map[string][]string) {
	s.scrapersMu.Lock()
	defer s.scrapersMu.Unlock()

	current := &s.prices().scrapers
	next := newScraperIndex()
	maps.Copy(next.byStore, current.byStore)
	maps.Copy(next.byShorthand, current.byShorthand)
	next.replaceStore(store, kinds)
	s.publishScrapers(*next)
}

// parseDumpKey parses a bucket key of the form
// "<game>/<store>/<kind>/<shorthand>.json.xz", or reports ok=false for a
// stray object, a wrong kind, or the wrong extension.
func parseDumpKey(key string, game matcher.Game) (store, kind, shorthand string, ok bool) {
	rest, ok := strings.CutPrefix(key, string(game)+"/")
	if !ok {
		return "", "", "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 {
		return "", "", "", false
	}
	store, kind, filename := parts[0], parts[1], parts[2]
	if kind != "retail" && kind != "buylist" {
		return "", "", "", false
	}
	shorthand, ok = strings.CutSuffix(filename, "."+dumpFormat)
	if !ok || store == "" || shorthand == "" {
		return "", "", "", false
	}
	return store, kind, shorthand, true
}

// listDumps lists every dump under prefix and returns it as a scraperIndex,
// parsing each key against game+"/" regardless of how much further prefix
// narrows it. bucket must implement simplecloud.Lister.
func listDumps(ctx context.Context, bucket simplecloud.Reader, game matcher.Game, prefix string) (*scraperIndex, error) {
	lister, ok := bucket.(simplecloud.Lister)
	if !ok {
		return nil, fmt.Errorf("%T cannot list dumps", bucket)
	}

	idx := newScraperIndex()
	for obj, err := range lister.List(ctx, prefix) {
		if err != nil {
			return nil, err
		}
		store, kind, shorthand, ok := parseDumpKey(obj.Key, game)
		if !ok {
			log.Printf("ignoring unrecognized dump key %q", obj.Key)
			continue
		}
		idx.add(store, kind, shorthand)
	}
	return idx, nil
}

// listDumpsWithRetry is listDumps with loadScraperWithRetry's policy: each
// attempt times out after scraperLoadTimeout, and only a timeout is
// retried.
func listDumpsWithRetry(bucket simplecloud.Reader, game matcher.Game, prefix string) (*scraperIndex, error) {
	var lastErr error
	for attempt := range scraperLoadRetries {
		if attempt > 0 {
			delay := time.Duration(attempt) * 5 * time.Second
			log.Printf("retrying listing %s (attempt %d/%d) after %v", prefix, attempt+1, scraperLoadRetries, delay)
			time.Sleep(delay)
		}

		ctx, cancel := context.WithTimeout(context.Background(), scraperLoadTimeout)
		idx, err := listDumps(ctx, bucket, game, prefix)
		cancel()
		if err == nil {
			return idx, nil
		}
		lastErr = err
		if !isTimeout(lastErr) {
			return nil, lastErr
		}
		log.Printf("listing %s timed out: %v", prefix, lastErr)
	}
	return nil, lastErr
}

// openDumpsBucket opens dumpsBucket with its bucket_keys key pair.
func openDumpsBucket(ctx context.Context) (*simplecloud.B2Bucket, error) {
	bucket, err := newB2ClientFor(ctx, dumpsBucket)
	if err != nil {
		return nil, err
	}
	bucket.ConcurrentDownloads = bucketConcurrentDownloads
	return bucket, nil
}

// onlyStores narrows idx to stores, logging each one it does not list. It
// adds them sorted, the order a listing adds them in, so a shorthand two of
// them publish keeps the owner the full listing gives it.
func onlyStores(idx *scraperIndex, stores []string) *scraperIndex {
	log.Println("Loading only these stores:", strings.Join(stores, ", "))

	next := newScraperIndex()
	for _, store := range slices.Sorted(slices.Values(stores)) {
		kinds, found := idx.byStore[store]
		if !found {
			log.Println("Store", store, "is not in the dumps listing")
			continue
		}
		for kind, list := range kinds {
			for _, shorthand := range list {
				next.add(store, kind, shorthand)
			}
		}
	}
	return next
}

// startScraperLoad opens the dumps, in dumpsDir or else the mtgban-dumps
// bucket, and loads the stores' prices from them in the background once
// datastoreLoaded closes. Failing to open or to load ends the process.
func (s *site) startScraperLoad(dumpsDir string, stores []string, datastoreLoaded <-chan struct{}) {
	// Opened before the loader and the server start, so a request that
	// reloads a store finds DataBucket already set.
	var bucket simplecloud.Reader
	if dumpsDir != "" {
		// A missing directory would list nothing and load nothing.
		_, err := os.Stat(dumpsDir)
		if err != nil {
			log.Fatalln("error opening the dumps directory:", err)
		}
		bucket = &simplecloud.FileBucket{Root: dumpsDir}
	} else {
		b2, err := openDumpsBucket(context.Background())
		if err != nil {
			log.Fatalln("error opening the dumps bucket:", err)
		}
		bucket = b2
	}
	DataBucket = bucket
	go func() {
		// The dumps' ids are read against the datastore (respellRecord), and
		// so is all that follows them.
		<-datastoreLoaded
		log.Println("Loading scrapers")
		err := s.loadScrapersNG(bucket, stores)
		if err != nil {
			log.Fatalln("error loading scrapers:", err)
		}
		// Card Kingdom's stock history and buylist signals (ckbuylist.go),
		// where the prices just loaded include CK's buylist.
		if ckAvailable(s.prices()) {
			go tracked(jobCKSignals, s.refreshCKSignals)()
		}

		// Alerts wait for both the datastore and the prices.
		s.pricesLoaded.Store(true)
		s.alerts.RequestEvaluate(alerts.SideRetail, alerts.SideBuylist)
		// A panic here costs the set analysis's outputs (sealed pages,
		// reprints, TCG catalog) until the next run, not the process.
		tracked(jobSetAnalysis, s.runSealedAnalysis)()
		// runSealedAnalysis loads the catalog, which is what names this
		// site's own TCGplayer category, so the variant scope is only
		// complete now.
		warmVariantCacheIfEnabled()
		s.offline.RefreshManifest()
	}()
}

// loadScrapersNG lists the dumps in bucket, publishes the index and loads
// every dump. A non-empty stores narrows both to those stores.
func (s *site) loadScrapersNG(bucket simplecloud.Reader, stores []string) error {
	idx, err := listDumpsWithRetry(bucket, Config().Game, string(Config().Game)+"/")
	if err != nil {
		return fmt.Errorf("listing dumps: %w", err)
	}
	if len(stores) > 0 {
		idx = onlyStores(idx, stores)
	}

	// Publish before loading, so no reader sees every store as unknown
	// during the load, and a concurrent /api/load isn't overwritten.
	s.scrapersMu.Lock()
	s.publishScrapers(*idx)
	s.scrapersMu.Unlock()

	type scraperLoad struct {
		name      string
		kind      string
		shorthand string
	}

	var loads []scraperLoad
	for name, scrapersConfig := range idx.byStore {
		for kind, list := range scrapersConfig {
			for _, shorthand := range list {
				loads = append(loads, scraperLoad{name, kind, shorthand})
			}
		}
	}
	log.Println("Loading", len(loads), "scrapers")

	// failed needs no lock: WorkerPool runs consume on this goroutine, and
	// publishing is already serialized by updateSellers/updateVendors. The
	// pool logs no error, since loadScraperWithRetry already has.
	var failed []string
	lost := mtgban.WorkerPool(context.Background(), scraperLoadConcurrency, loads,
		func(ctx context.Context, load scraperLoad, failures chan<- string) error {
			err := s.loadScraperWithRetry(bucket, Config().Game, load.name, load.kind, load.shorthand)
			if err != nil {
				failures <- fmt.Sprintf("%s/%s/%s: %s", load.name, load.kind, load.shorthand, err)
			}
			return err
		},
		func(failure string) { failed = append(failed, failure) },
		nil,
	)

	// A dump already past DropAfter is not served even for the hour until
	// the staleness job would drop it.
	s.dropStaleStores(time.Now())

	// No @here: at startup nothing has loaded yet, so an absent scraper is
	// the ordinary state rather than news. Breakage worth waking someone for
	// is a scraper that was serving and stopped, which is the reload path.
	ServerNotify("reload", loadSummary(len(loads)-lost, failed))

	return nil
}

func loadSummary(loaded int, failed []string) string {
	var b strings.Builder

	slices.Sort(failed)

	fmt.Fprintf(&b, "Server loaded %d/%d scrapers", loaded, loaded+len(failed))
	if len(failed) > 0 {
		fmt.Fprintf(&b, "\nnot loaded (%d): %s", len(failed), strings.Join(failed, "; "))
	}

	return b.String()
}

// isTimeout reports whether err is the hung-connection case scraperLoadTimeout
// exists to catch, which is the only thing worth a second attempt here: the B2
// client already retries what it considers transient before returning, and
// everything else, an unpublished dump most of all, is permanent.
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (s *site) loadScraperWithRetry(bucket simplecloud.Reader, game matcher.Game, name, kind, shorthand string) error {
	var lastErr error
	for attempt := range scraperLoadRetries {
		if attempt > 0 {
			delay := time.Duration(attempt) * 5 * time.Second
			log.Printf("retrying %s/%s/%s (attempt %d/%d) after %v",
				name, kind, shorthand, attempt+1, scraperLoadRetries, delay)
			time.Sleep(delay)
		}

		lastErr = s.loadScraper(bucket, game, name, kind, shorthand)
		if lastErr == nil {
			return nil
		}
		if !isTimeout(lastErr) {
			return lastErr
		}

		log.Printf("load %s/%s/%s timed out: %v", name, kind, shorthand, lastErr)
	}
	return lastErr
}

func (s *site) loadScraper(bucket simplecloud.Reader, game matcher.Game, name, kind, shorthand string) error {
	key := path.Join(string(game), name, kind, shorthand) + "." + dumpFormat

	log.Println("loading", key)

	ctx, cancel := context.WithTimeout(context.Background(), scraperLoadTimeout)
	defer cancel()

	reader, err := simplecloud.InitReader(ctx, bucket, key)
	if err != nil {
		return err
	}

	// Force-close reader when context deadline expires, unblocking any
	// in-progress Read() that the context alone cannot interrupt.
	go func() {
		<-ctx.Done()
		reader.Close()
	}()

	var installErr error
	switch kind {
	case "retail":
		scraper, err := mtgban.ReadSellerFromJSON(reader)
		if err != nil {
			cancel()
			reader.Close()
			return err
		}
		respellRecord(s.backend(), scraper.Inventory())
		installErr = s.updateSellers(scraper)
	case "buylist":
		scraper, err := mtgban.ReadVendorFromJSON(reader)
		if err != nil {
			cancel()
			reader.Close()
			return err
		}
		respellRecord(s.backend(), scraper.Buylist())
		installErr = s.updateVendors(scraper)
	}

	cancel()
	reader.Close()
	// CK's buylist signals are computed from its buylist and stock.
	if installErr == nil && strings.EqualFold(shorthand, "CK") {
		rebuildCKSignals(s.prices())
	}
	return installErr
}

// respellRecord files a dump's cards under the ids the loaded datastore gives
// them: scrapers may run another go-mtgban release, which spells them its own
// way. It runs before the key overrides, which name the datastore's ids.
func respellRecord[E any](b *matcher.Backend, record map[string][]E) {
	for _, id := range slices.Collect(maps.Keys(record)) {
		uuid := magic.CurrentID(b, id)
		if uuid != id {
			record[uuid] = append(record[uuid], record[id]...)
			delete(record, id)
		}
	}
}

// errDroppedDump is updateSellers' and updateVendors' answer for a dropped
// store's dump that droppedDump keeps out: not a failure, nothing installed.
var errDroppedDump = errors.New("dump is undated, past DropAfter or no newer than when the store was dropped")

// updateSellers installs the seller over its registered slot, answering with
// the refusal where buildNextSellers turns the swap down. It posts nothing:
// the caller reports the answer, once, to whoever asked for the load.
func (s *site) updateSellers(scraper mtgban.Scraper) error {
	seller := applyInventoryOverrides(s.backend(), scraper.(mtgban.Seller))

	s.scrapersMu.Lock()
	defer s.scrapersMu.Unlock()

	p := s.prices()
	current := p.sellers

	sellerIndex := -1
	for i, s := range current {
		if s.Info().Shorthand == seller.Info().Shorthand {
			sellerIndex = i
			break
		}
	}

	// Any reload lists a dropped store again; its old dump stays out quietly
	if sellerIndex < 0 && droppedDump(sessionstore.Retail, seller.Info().Shorthand, seller.Info().InventoryTimestamp, time.Now()) {
		log.Printf("%s inventory left out: %s", seller.Info().Shorthand, errDroppedDump)
		return errDroppedDump
	}

	// A store's dump never replaces an auction seller of its shorthand, in
	// any case, and is never filed beside it either, where the index would
	// hide one of the two: the auction seller is built by its own job.
	if p.auctionShorthand(seller.Info().Shorthand) && !auctionSeller(seller.Info()) {
		return fmt.Errorf("%s is an auction seller's shorthand, not replaced by a store's dump", seller.Info().Shorthand)
	}

	next, err := buildNextSellers(current, seller, sellerIndex)
	if err != nil {
		return err
	}
	s.pricesPtr.Store(newPrices(p, next, p.vendors, p.scrapers))

	log.Printf("%s inventory updated at position %d", scraper.Info().Shorthand, sellerIndex)
	return nil
}

// sellersWith is current and seller, a shorthand it has none of, in the order
// the store list runs: by name, then shorthand. current is left as it is.
func sellersWith(current []mtgban.Seller, seller mtgban.Seller) []mtgban.Seller {
	next := make([]mtgban.Seller, len(current)+1)
	copy(next, current)
	next[len(current)] = seller

	slices.SortFunc(next, func(a, b mtgban.Seller) int {
		ret := strings.Compare(a.Info().Name, b.Info().Name)
		if ret == 0 {
			ret = strings.Compare(a.Info().Shorthand, b.Info().Shorthand)
		}
		return ret
	})
	return next
}

// installAuctionSeller is updateSellers for a seller auctionlots built: over
// the one held under its shorthand or beside the others, never over a store,
// without buildNextSellers' size refusals (ADR-0015, 2).
func (s *site) installAuctionSeller(seller mtgban.Seller) error {
	info := seller.Info()
	s.scrapersMu.Lock()
	defer s.scrapersMu.Unlock()

	p := s.prices()
	_, store := p.storeSellerFold(info.Shorthand)
	if store {
		return fmt.Errorf("%s is a store's shorthand", info.Shorthand)
	}
	at := slices.IndexFunc(p.sellers, func(held mtgban.Seller) bool {
		return held.Info().Shorthand == info.Shorthand
	})
	var next []mtgban.Seller
	if at < 0 {
		next = sellersWith(p.sellers, seller)
	} else {
		if info.InventoryTimestamp.Before(*p.sellers[at].Info().InventoryTimestamp) {
			return errors.New("new inventory is older than current one")
		}
		next = slices.Clone(p.sellers)
		next[at] = seller
	}
	s.pricesPtr.Store(newPrices(p, next, p.vendors, p.scrapers))
	return nil
}

// auctionSellerTime is when the lots of the auction seller served under
// shorthand were read, false where there is none.
func (s *site) auctionSellerTime(shorthand string) (time.Time, bool) {
	seller, found := s.prices().index.sellerExact[shorthand]
	if !found || !auctionSeller(seller.Info()) {
		return time.Time{}, false
	}
	return *seller.Info().InventoryTimestamp, true
}

// removeAuctionSeller takes the auction seller under shorthand off the served
// snapshot, answering whether there was one; a store of that shorthand stays.
// An empty seller would still be listed, aged and compared, so none is kept.
func (s *site) removeAuctionSeller(shorthand string) bool {
	s.scrapersMu.Lock()
	defer s.scrapersMu.Unlock()

	p := s.prices()
	at := slices.IndexFunc(p.sellers, func(held mtgban.Seller) bool {
		info := held.Info()
		return info.Shorthand == shorthand && auctionSeller(info)
	})
	if at < 0 {
		return false
	}
	next := slices.Delete(slices.Clone(p.sellers), at, at+1)
	s.pricesPtr.Store(newPrices(p, next, p.vendors, p.scrapers))
	return true
}

func buildNextSellers(current []mtgban.Seller, seller mtgban.Seller, i int) ([]mtgban.Seller, error) {
	inv := seller.Inventory()

	// A dump holding nothing is the most broken one there is, and it used to be
	// the only one accepted without question: the shrink check below asks for
	// half the previous size, which no empty dump can fail, and a first
	// registration is not checked at all. Refuse it here, so a scraper that
	// published nothing keeps serving what it had instead of answering every
	// lookup with "no".
	if len(inv) == 0 {
		return nil, errors.New("new inventory has no entries")
	}
	// The age checks below, the staleness alarm and every stash read it
	if seller.Info().InventoryTimestamp == nil {
		return nil, errors.New("new inventory names no time")
	}

	if i < 0 {
		// A store back from a drop is held to the size it had then
		dropped := droppedEntries(sessionstore.Retail, seller.Info().Shorthand)
		if len(inv) < dropped/2 && dropped > 100 {
			return nil, errors.New("new inventory is missing too many entries")
		}

		return sellersWith(current, seller), nil
	}

	if seller.Info().InventoryTimestamp.Before(*current[i].Info().InventoryTimestamp) {
		return nil, errors.New("new inventory is older than current one")
	}

	old := current[i].Inventory()
	if len(inv) < len(old)/2 && len(old) > 100 {
		return nil, errors.New("new inventory is missing too many entries")
	}

	next := make([]mtgban.Seller, len(current))
	copy(next, current)
	next[i] = seller
	return next, nil
}

// updateVendors is updateSellers for the buylist side.
func (s *site) updateVendors(scraper mtgban.Scraper) error {
	vendor := applyBuylistOverrides(s.backend(), scraper.(mtgban.Vendor))

	s.scrapersMu.Lock()
	defer s.scrapersMu.Unlock()

	p := s.prices()
	current := p.vendors

	vendorIndex := -1
	for i, v := range current {
		if v.Info().Shorthand == vendor.Info().Shorthand {
			vendorIndex = i
			break
		}
	}

	if vendorIndex < 0 && droppedDump(sessionstore.Buylist, vendor.Info().Shorthand, vendor.Info().BuylistTimestamp, time.Now()) {
		log.Printf("%s buylist left out: %s", vendor.Info().Shorthand, errDroppedDump)
		return errDroppedDump
	}

	next, err := buildNextVendors(current, vendor, vendorIndex)
	if err != nil {
		return err
	}
	s.pricesPtr.Store(withVendors(p, next))

	log.Printf("%s buylist updated at position %d", scraper.Info().Shorthand, vendorIndex)
	return nil
}

func buildNextVendors(current []mtgban.Vendor, vendor mtgban.Vendor, i int) ([]mtgban.Vendor, error) {
	bl := vendor.Buylist()

	// Empty is refused for the same reason as an inventory, and it matters more
	// here: the buylist metrics reduce over whatever this record holds, so an
	// empty one does not report "no card qualifies", it reports nothing at all
	// and takes the hotlist down with it.
	if len(bl) == 0 {
		return nil, errors.New("new buylist has no entries")
	}
	if vendor.Info().BuylistTimestamp == nil {
		return nil, errors.New("new buylist names no time")
	}

	if i < 0 {
		// A store back from a drop is held to the size it had then
		dropped := droppedEntries(sessionstore.Buylist, vendor.Info().Shorthand)
		if len(bl) < dropped/2 && dropped > 100 {
			return nil, errors.New("new buylist is missing too many entries")
		}

		next := make([]mtgban.Vendor, len(current)+1)
		copy(next, current)
		next[len(current)] = vendor

		slices.SortFunc(next, func(a, b mtgban.Vendor) int {
			ret := strings.Compare(a.Info().Name, b.Info().Name)
			if ret == 0 {
				ret = strings.Compare(a.Info().Shorthand, b.Info().Shorthand)
			}
			return ret
		})
		return next, nil
	}

	if vendor.Info().BuylistTimestamp.Before(*current[i].Info().BuylistTimestamp) {
		return nil, errors.New("new buylist is older than current one")
	}

	old := current[i].Buylist()
	if len(bl) < len(old)/2 && len(old) > 100 {
		return nil, errors.New("new buylist is missing too many entries")
	}

	next := make([]mtgban.Vendor, len(current))
	copy(next, current)
	next[i] = vendor
	return next, nil
}
