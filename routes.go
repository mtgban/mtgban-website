package main

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
)

// staticCacheControl: nothing kept in dev or a build without a commit, a day
// without a hash, 30 days at this build's.
func staticCacheControl(r *http.Request) string {
	if DevMode || BuildCommit == "" {
		return "no-store"
	}
	hash := r.URL.Query().Get("hash")
	if hash == "" {
		return "public, max-age=86400"
	}
	if hash != BuildCommit {
		return "no-cache" // mid-deploy, an old instance can answer for a new hash
	}
	return "public, max-age=2592000, immutable"
}

func ServeFile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", staticCacheControl(r))
	http.ServeFile(w, r, r.URL.Path[1:])
}

// assetHash is the ?hash= every asset URL carries: the commit, plus the
// start time in dev, since local edits keep the commit.
func assetHash() string {
	if DevMode {
		return BuildCommit + "-" + strconv.FormatInt(StartTime.UnixNano(), 10)
	}
	return BuildCommit
}

// mountNav serves a page and its sub-pages on mux behind enforceSigning; a
// NoSigning sub-page gets its own Handle unsigned, never the parent's.
// signing matches a link's path exactly, whatever mux pattern routes to it.
func (s *site) mountNav(mux *http.ServeMux, nav *NavElem) {
	handler := enforceSigning(s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nav.Handle(s, w, r)
	}))
	mux.Handle(nav.Link, handler)

	// The settings modal on any page reads this page's cookies from here
	if nav.SettingsTab != "" {
		mux.Handle(nav.Link+"/settings-values", noSigning(http.HandlerFunc(SettingsValues)))
	}

	// Add any additional endpoints to it
	for _, subPage := range nav.SubPages {
		if !subPage.NoSigning {
			mux.Handle(subPage.Link, handler)
			continue
		}
		if subPage.Handle == nil {
			panic(fmt.Sprintf("nav %s: unsigned sub-page %s has no Handle of its own", nav.Name, subPage.Link))
		}
		handle := subPage.Handle
		mux.Handle(subPage.Link, noSigning(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handle(s, w, r)
		})))
	}
}

// registerRoutes serves every page, redirect and API on the default mux,
// each behind the signing it needs, and opens each page's log.
func (s *site) registerRoutes() {
	// Serve everything in known folders as a file
	http.HandleFunc("/css/", ServeFile)
	http.HandleFunc("/img/", ServeFile)
	http.HandleFunc("/js/", ServeFile)
	http.HandleFunc("/openapi/", ServeFile)
	http.HandleFunc("/favicon.ico", ServeFile)
	http.HandleFunc("/robots.txt", ServeFile)
	// Dedicated handler: the service worker must revalidate on every deploy
	http.HandleFunc("/sw.js", ServeServiceWorker)

	// custom redirector
	http.Handle("/go/", noSigning(http.HandlerFunc(s.Redirect)))
	http.Handle("/http:/", noSigning(http.HandlerFunc(UploadURLRedirect)))
	http.Handle("/https:/", noSigning(http.HandlerFunc(UploadURLRedirect)))
	http.Handle("/card/", noSigning(http.HandlerFunc(s.CardRedirect)))
	http.Handle("/sealed/", noSigning(http.HandlerFunc(s.SealedRedirect)))
	http.Handle("/random", noSigning(http.HandlerFunc(s.RandomSearch)))
	http.Handle("/randomsealed", noSigning(http.HandlerFunc(s.RandomSealedSearch)))
	http.Handle("/randomgraded", noSigning(http.HandlerFunc(s.RandomGradedSearch)))
	http.Handle("/discord", noSigning(http.HandlerFunc(discordRedirect)))

	// Public changelog sourced from the Discord announcement channel.
	http.Handle("/changelog", publicPage(http.HandlerFunc(s.Changelog)))
	// Public account page: the tier table, and the reader's own account when signed in.
	http.Handle("/user", publicPage(http.HandlerFunc(s.User)))

	// when navigating to /home it should serve the home page
	http.Handle("/", publicPage(http.HandlerFunc(s.Home)))

	// Public guide page
	http.Handle("/guide", publicPage(http.HandlerFunc(s.Guide)))

	// Public privacy policy (cookie + Amazon Associates disclosures)
	http.Handle("/privacy", publicPage(http.HandlerFunc(s.Privacy)))
	// Public terms of service of the price API
	http.Handle("/api-terms", publicPage(http.HandlerFunc(s.APITerms)))

	// Offline shell page, precached by the service worker
	http.Handle("/offline", publicPage(http.HandlerFunc(s.OfflinePage)))

	// Mobile/desktop view toggle
	http.Handle("/toggle-mobile", noSigning(http.HandlerFunc(toggleMobileView)))

	for _, nav := range ExtraNavs {
		s.mountNav(http.DefaultServeMux, nav)
	}

	// The upload handoff sits under /upload but is its own page: the nav
	// entry registers an exact path, so it needs naming here.
	//
	// Served without the signing middleware, which would answer a reader
	// who has no signature with the home page. This one is worth reaching
	// signed out: somebody sent here by an extension arrives knowing
	// nothing about the site, and the page can say what it is and what it
	// would take to use it. It grants nothing by being read - the rows it
	// receives are posted to /upload, which is enforced as it always was -
	// and it checks the signature itself before it agrees to receive any.
	http.Handle("/upload/handoff", noSigning(http.HandlerFunc(s.UploadHandoff)))

	http.Handle("/search/oembed", noSigning(http.HandlerFunc(s.SearchOEmbed)))
	// trapPath, the honeypot link (honeypot.go)
	http.Handle("/search/all", noSigning(http.HandlerFunc(s.Trap)))
	// The downloads and the raw record a search result links to
	http.Handle("/search/decklist/tcgplayer/", enforceSigning(s, http.HandlerFunc(s.TCGHandler)))
	http.Handle("/search/decklist/cardmarket/", enforceSigning(s, http.HandlerFunc(s.MKMHandler)))
	http.Handle("/search/export/", enforceSigning(s, http.HandlerFunc(s.SearchExport)))
	http.Handle("/search/raw/", enforceSigning(s, http.HandlerFunc(s.RawCardAPI)))
	http.Handle("/data/", enforceDataSigning(s, s.dataRoutes()))
	http.Handle("/api/mtgban/search/", enforceAPISigning(http.HandlerFunc(s.SearchAPI)))
	http.Handle("/api/mtgban/", enforceAPISigning(http.HandlerFunc(s.PriceAPI)))
	http.Handle("/api/v2/search/", enforceAPISigning(http.HandlerFunc(s.SearchAPI)))
	http.Handle("/api/v2/history/", enforceAPISigning(http.HandlerFunc(s.HistoryAPI)))
	http.Handle("/api/v2/newspaper/", enforceAPISigning(http.HandlerFunc(s.NewspaperAPI)))
	http.Handle("/api/v2/", enforceAPISigning(http.HandlerFunc(s.PriceAPIv2)))
	http.Handle("/api/suggest", noSigning(http.HandlerFunc(s.SuggestAPI)))
	http.Handle("/api/settings/modal", noSigning(http.HandlerFunc(s.SettingsModal)))
	http.Handle("/api/userstate/", noSigning(http.HandlerFunc(s.UserStateAPI)))
	// Unsigned: a reader who never signed in has saved cards too.
	http.Handle("/api/card-ids", noSigning(http.HandlerFunc(s.CardIDsAPI)))
	// Stores a results page's rows for a share link; it checks the reader's
	// own signature for the Upload grant.
	http.Handle("/api/upload/share", noSigning(http.HandlerFunc(UploadShareAPI)))
	http.Handle("/api/popular/vote", noSigning(http.HandlerFunc(s.PopularVoteAPI)))
	http.Handle("/api/metrics", noSigning(http.HandlerFunc(s.MetricsAPI)))
	http.Handle("/api/metrics/settings.json", noSigning(http.HandlerFunc(MetricsSettings)))
	// Its closures read the live datastore and prices per request.
	http.Handle("/api/alerts/", noSigning(s.alerts.API()))
	// Resend's webhook: the Svix signature is the credential.
	http.Handle("/alerts/mail-events", noSigning(http.HandlerFunc(s.AlertsMailEvents)))
	// Patreon's member webhook: the signature is the credential, and it
	// answers 404 until the deployment has a secret to check it with.
	http.Handle("/webhook/patreon", noSigning(http.HandlerFunc(PatreonWebhook)))
	http.Handle("/api/opensearch.xml", noSigning(http.HandlerFunc(OpenSearchDesc)))
	http.Handle("/api/load/datastore", noSigning(http.HandlerFunc(s.LoadDatastoreFromCloud)))
	http.Handle("/api/load/", enforceAPISigning(http.HandlerFunc(s.LoadFromCloud)))
	http.Handle("/api/palette/card/", noSigning(paletteChip("card", s.palette.CardMeta)))
	http.Handle("/api/palette/sealed/", noSigning(paletteChip("sealed", s.palette.Sealed)))
	http.Handle("/api/palette/sets.json", noSigning(paletteList("sets", s.palette.Sets)))
	http.Handle("/api/palette/stores.json", noSigning(paletteList("stores", s.palette.Stores)))
	// The gateway reads the store families without a signature, so this
	// cannot hang off the API page: a sub-page is served unsigned only when
	// the ACL's Any tier grants the page (see enforceSigning).
	http.Handle("/api-plans/stores.json", noSigning(http.HandlerFunc(s.APIStores)))
	http.Handle("/api/palette/promos.json", noSigning(paletteList("promos", s.palette.Promos)))
	http.Handle("/api/palette/finishes.json", noSigning(paletteList("finishes", s.palette.Finishes)))
	http.Handle("/api/palette/rarities.json", noSigning(paletteList("rarities", s.palette.Rarities)))
	http.Handle("/api/palette/colors.json", noSigning(paletteList("colors", s.palette.Colors)))
	http.Handle("/api/offline/", noSigning(http.HandlerFunc(s.offline.Handle)))

	http.Handle("/monroecards", noSigning(http.HandlerFunc(partnerRedirect)))

	http.Handle("/auth", noSigning(http.HandlerFunc(s.Auth)))

	http.Handle("/healthz", noSigning(http.HandlerFunc(s.Healthz)))
}

// Healthz answers 200 only if dependencies are OK: the datastore, a store that
// asks prices and a buylist. An auction house's bids are not store prices, so
// a site holding only them is not ready. With ?stores=all, which a droplet's
// deploy asks, it also waits for the startup load, over once every store was
// tried; App Platform's own check gives up sooner than a retrying store does.
func (s *site) Healthz(w http.ResponseWriter, r *http.Request) {
	uuids := len(s.backend().GetUUIDs())
	p := s.prices()
	sellers, vendors := len(p.storeSellers()), len(p.vendors)
	loading := r.FormValue("stores") == "all" && !s.pricesLoaded.Load()
	if uuids == 0 || sellers == 0 || vendors == 0 || loading {
		log.Printf("healthz: not ready (uuids=%d, sellers=%d, vendors=%d, loading=%t)", uuids, sellers, vendors, loading)
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok"))
}

// dataRoutes serves what the site's own pages fetch with the reader's cookie,
// all behind the one enforceDataSigning registered for /data/.
func (s *site) dataRoutes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/data/chart/", http.HandlerFunc(s.ChartDataAPI))
	mux.Handle("/data/prices/", http.HandlerFunc(s.BatchPricesAPI))
	mux.Handle("/data/sales/", http.HandlerFunc(s.SalesPaneAPI))
	return mux
}
