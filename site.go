package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/go-mtgban/tcgplayer"
	"github.com/mtgban/mtgban-website/internal/alerts"
	"github.com/mtgban/mtgban-website/internal/bulkrates"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/dsreload"
	"github.com/mtgban/mtgban-website/internal/offline"
	"github.com/mtgban/mtgban-website/internal/offlineapi"
	"github.com/mtgban/mtgban-website/internal/palette"
	"github.com/mtgban/mtgban-website/internal/suggest"
	"github.com/mtgban/simplecloud"
)

// site is one deployment: the live datastore, its page handlers and jobs,
// the palette and offline services they read, the datastore loader and the
// reload tracker.
type site struct {
	ds atomic.Pointer[datastore]
	// pricesPtr holds the published prices snapshot, nil until the first
	// publish; prices() serves emptyPrices until then. scrapersMu
	// serializes its writers, so concurrent publishes do not lose each
	// other's changes during the read-build-publish cycle.
	pricesPtr atomic.Pointer[prices]
	// rates are the display currency rates, nil until the first good fetch;
	// every reader sees dollars until then.
	rates      atomic.Pointer[currency.Rates]
	scrapersMu sync.Mutex
	palette    *palette.Service
	offline    *offlineapi.Service
	reloads    dsreload.Tracker

	// auctionMatch and auctionLots are the auction jobs, each built once, on
	// first use, so the datastore load and the scheduler share it; nil where
	// the site has none. The first use follows openDBs (main).
	auctionMatch func() *auctionMatchJob
	auctionLots  func() *auctionLotsJob
	// ebayMatch is the eBay matching job, built once likewise.
	ebayMatch func() *ebayMatchJob
	// ebayListings is the job that reads the eBay listings the Graded page
	// shows, built once likewise.
	ebayListings func() *ebayListingsJob

	// alerts is the price alerts service; openDBs attaches its store.
	alerts *alerts.Service
	// alertsSend lets dev mode deliver real DMs and mail (-alerts-send).
	alertsSend bool
	// popularVotes records search votes; openDBs attaches the observability
	// client, and nil means the endpoint answers 204 without recording.
	popularVotes popularVoteStore
	// popularRanks is where the hourly ranking and the admin Searches tab
	// read votes, attached with popularVotes; nil means neither has any.
	popularRanks popularRankStore
	// pricesLoaded is set once the startup load has published every store:
	// it publishes them one by one, and alerts priced on part of them fire.
	pricesLoaded atomic.Bool
	// mailTemplates are the alert digest bodies, loaded once at startup.
	mailTemplates alerts.MailTemplates
	// mailEventsSecret is the decoded RESEND_WEBHOOK_SECRET, nil when unset.
	mailEventsSecret []byte

	// fetchLastSold is how the Discord $$ lookup fetches a printing's recent
	// sales: getLastSold, held here so a test can answer in its place.
	fetchLastSold func(ctx context.Context, b *matcher.Backend, p *prices, cardID string, anyLang bool) ([]tcgplayer.LatestSalesData, error)
}

// newSite builds the services a deployment serves through. It runs at
// startup, before any datastore has loaded, so every hook below reads the
// site's current datastore at call time rather than now.
func newSite() *site {
	s := &site{fetchLastSold: getLastSold}
	s.auctionMatch = sync.OnceValue(s.newAuctionMatchJob)
	s.auctionLots = sync.OnceValue(s.newAuctionLotsJob)
	s.ebayMatch = sync.OnceValue(s.newEbayMatchJob)
	s.ebayListings = sync.OnceValue(s.newEbayListingsJob)

	// Pre-stored before the first load, so s.ds is never nil: nil numbers,
	// names and palette keep the pre-load answers scan, 204 and no-store.
	s.ds.Store(&datastore{
		backend:  &matcher.Backend{Game: datastoreGame()},
		editions: &editionsSnapshot{},
	})

	s.palette = &palette.Service{
		Backend:      s.backend,
		PromoAliases: func() map[string]string { return isKnownPromo },
		FinishLabel:  finishListLabel,
		FinishNames:  finishNames,
		Snapshot:     func() *palette.Snapshot { return s.datastore().palette },

		Sellers:      func() []mtgban.Seller { return s.prices().storeSellers() },
		Vendors:      func() []mtgban.Vendor { return s.prices().vendors },
		HiddenStores: requestBlocklists,
		SellerName:   func(info mtgban.ScraperInfo) string { return gradedName(info, info.Name) },
	}

	s.offline = offlineapi.NewService(offlineapi.Deps{
		Datastore: func() (*matcher.Backend, time.Time) {
			ds := s.datastore()
			return ds.backend, ds.loadedAt
		},
		Allow:   offlineModeAllowed,
		Observe: requestObserver,

		CanonicalSetCode: func(b *matcher.Backend, setCode string) (string, error) {
			set, err := b.GetSet(setCode)
			if err != nil {
				return "", err
			}
			return set.Code, nil
		},

		BuildSetPayload: func(b *matcher.Backend, setCode string, sellers, vendors []string) (*offline.SetPayload, error) {
			p := s.prices()
			set, err := b.GetSet(setCode)
			if err != nil {
				return nil, err
			}
			retail := getSellerPrices(b, p, "", "", sellers, set.Code, nil, "", true, true, false, "")
			buylist := getVendorPrices(b, p, "", "", vendors, set.Code, nil, "", true, true, false, "")
			for id, m := range getSellerPrices(b, p, "", "", sellers, set.Code, nil, "", true, true, true, "") {
				if retail[id] == nil {
					retail[id] = m
					continue
				}
				for store, entry := range m {
					retail[id][store] = entry
				}
			}
			for id, m := range getVendorPrices(b, p, "", "", vendors, set.Code, nil, "", true, true, true, "") {
				if buylist[id] == nil {
					buylist[id] = m
					continue
				}
				for store, entry := range m {
					buylist[id][store] = entry
				}
			}
			payload := banprice2offline(set.Code, time.Now().UTC(), retail, buylist)
			addSlabTags(b, p, set.Code, sellers, payload.Retail)
			return payload, nil
		},

		EnabledStores: func() (sellers, vendors []string) {
			p := s.prices()
			retailBlock, buylistBlock := Config().siteRetailBlockList(), Config().siteBuylistBlockList()
			for _, seller := range p.storeSellers() {
				shorthand := seller.Info().Shorthand
				if !slices.Contains(retailBlock, shorthand) && !slices.Contains(sellers, shorthand) {
					sellers = append(sellers, shorthand)
				}
			}
			for _, vendor := range p.vendors {
				shorthand := vendor.Info().Shorthand
				if !slices.Contains(buylistBlock, shorthand) && !slices.Contains(vendors, shorthand) {
					vendors = append(vendors, shorthand)
				}
			}
			return sellers, vendors
		},

		Sellers: func() []mtgban.Seller { return s.prices().storeSellers() },
		Vendors: func() []mtgban.Vendor { return s.prices().vendors },

		ScraperName:       func(shorthand string) string { return s.prices().listedName(shorthand) },
		CardObjectSources: cardobject2sources,
		FinishNames:       finishNames,
		Finishes:          s.palette.FinishList,

		ManifestBucket: func(ctx context.Context) (simplecloud.ReadWriter, string, error) {
			omPath := Config().Offline.ManifestPath
			if omPath == "" {
				return nil, "", errors.New("offline.manifest_path not configured")
			}
			u, err := url.Parse(omPath)
			if err != nil {
				return nil, "", err
			}
			switch {
			case u.Scheme == "" || len(u.Scheme) == 1:
				return &simplecloud.FileBucket{}, omPath, nil
			case u.Scheme == "b2":
				bucket, err := newB2ClientFor(ctx, u.Host)
				return bucket, omPath, err
			default:
				return nil, "", fmt.Errorf("unsupported offline manifest path scheme: %s", u.Scheme)
			}
		},

		ImagesManifestBucket: func(ctx context.Context) (simplecloud.ReadWriter, string, error) {
			bucket, base, err := offlineImagesFactory(ctx)
			if err != nil {
				return nil, "", err
			}
			return bucket, offlineapi.JoinBucketPath(base, "images-manifest.json"), nil
		},

		ImagesBucket: offlineImagesFactory,

		ImagesDownloadAuth: offlineImagesDownloadAuth,

		Game: func() matcher.Game { return Config().Game },

		ManifestPathConfigured: func() bool { return Config().Offline.ManifestPath != "" },
		ManifestReadOnly:       DevMode,
		ImagesPathConfigured:   func() bool { return Config().Offline.ImagesPath != "" },

		WatermarkSecret: func() []byte { return []byte(os.Getenv("BAN_SECRET")) },

		RetailBlockList:  func() []string { return Config().siteRetailBlockList() },
		BuylistBlockList: func() []string { return Config().siteBuylistBlockList() },
	})

	s.alerts = alerts.NewService(nil, s.alertEvalDeps(), s.alertAPIDeps())

	return s
}

// datastore returns the live datastore. Never nil: newSite pre-stores the
// empty one above, and loadDatastore is the only thing that replaces it.
func (s *site) datastore() *datastore {
	return s.ds.Load()
}

// prices returns the served price snapshot, or the empty one before the
// first publish: read once per unit of work where it starts and handed
// down. Never nil.
func (s *site) prices() *prices {
	p := s.pricesPtr.Load()
	if p == nil {
		return emptyPrices
	}
	return p
}

func (s *site) backend() *matcher.Backend {
	return s.datastore().backend
}

// newDatastore builds every derived snapshot from b; an empty backend gives
// empty snapshots.
func (s *site) newDatastore(b *matcher.Backend, loadedAt time.Time) *datastore {
	sources := newSourcesSnapshot(b)
	names, pairs := suggest.SplitPairs(b)
	return &datastore{
		backend:  b,
		numbers:  newNumbersSnapshot(b),
		sources:  sources,
		names:    suggest.NewNames(names, pairs, b.Names(matcher.NameFormCanonical, true)),
		singles:  slices.Concat(names, pairs),
		editions: newEditionsSnapshot(b),
		palette:  s.palette.NewSnapshot(b),
		finishes: v2FinishList(b),
		odds:     newProductOdds(b, sources),
		bulk:     bulkrates.New(b),
		kinds:    newSealedKinds(b),
		loadedAt: loadedAt,
	}
}

// Bucket serving the datastore and any other file living alongside it,
// created once at startup
func (s *site) loadDatastore(path string) error {
	log.Println("Loading datastore from", path)

	reader, err := openBucketPath(context.Background(), path)
	if err != nil {
		return err
	}
	defer reader.Close()

	// LoadDatastore would read the file whole and try every registered loader.
	backend, err := matcher.Open(datastoreGame(), reader)
	if err != nil {
		return err
	}
	modified, known := bucketPathModTime(context.Background(), path)
	if !known {
		log.Println("datastore modification time unknown, dating its auction matches by the load:", path)
	}
	s.installDatastore(backend, modified)
	return nil
}

// installDatastore publishes backend and starts what waits for a datastore.
// modified is when its object was last modified, zero where unknown.
func (s *site) installDatastore(backend *matcher.Backend, modified time.Time) {
	// Build every derived snapshot - including the palette lists - before
	// publishing: one read of the datastore gives the backend and the
	// snapshots of the same load.
	ds := s.newDatastore(backend, time.Now())
	ds.modified = modified
	s.ds.Store(ds)

	ServerNotify("init", "Datastore installed")

	// The reload tracker recovers this load, not a goroutine it starts.
	go s.refreshNewspaper()
	// TCGplayer's listing counts wait for a datastore to match them to.
	go tracked(jobTCGListings, s.loadTCGListings)()
	// So do TCGplayer's recent orders, and the graded sales.
	go tracked(jobRecentSales, s.loadRecentSales)()
	go tracked(jobGradedSales, s.loadGradedSales)()
	// Matching builds its matcher on the new backend at once, which drops the
	// old one, instead of waiting for the next half hour.
	match := s.auctionMatch()
	if match != nil {
		go tracked(jobAuctionMatch, match.run)()
	}
	if job := s.ebayMatch(); job != nil {
		go tracked(jobEbayMatch, job.run)()
	}
	// Listings are matched to cards of the new backend likewise.
	if job := s.ebayListings(); job != nil {
		go tracked(jobEbayListings, job.run)()
	}
	// Live lots resolve their cards against the new backend too; a dev site,
	// where nothing is scheduled, builds them here once.
	lots := s.auctionLots()
	if lots != nil {
		go tracked(jobAuctionLots, lots.run)()
	}
	// The landing strip's ranking resolves its tiles against the datastore,
	// only where the observability database holds the votes.
	if ObservabilityDB != nil {
		go tracked(jobPopular, s.refreshPopularSearches)()
	}
}

// startDatastoreReload loads the datastore in the background, reporting
// whether this call is the one that started it. See dsreload.Tracker.Start.
//
// The path is all it takes: openBucketPath reads the backend off the scheme,
// so a datastore and a backup living in different places are the same call.
func (s *site) startDatastoreReload(path, source string) bool {
	return s.reloads.Start(source, path, func() error {
		err := s.loadDatastore(path)
		if err != nil {
			return err
		}
		// What the endpoint used to do once the load returned. The offline
		// manifest is derived from the datastore, so a reload that leaves it
		// alone leaves it describing the previous one; the admin action never
		// asked for the refresh at all, and now does.
		ServerNotify("reload", "Datastore reloaded from "+path)
		s.offline.RequestRefresh()
		s.alerts.RequestEvaluate(alerts.SideRetail, alerts.SideBuylist)
		return nil
	})
}
