package main

import (
	"log"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/time/rate"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/docparse"
	"github.com/mtgban/mtgban-website/ratelimit"
	"github.com/mtgban/mtgban-website/userstate"
)

// The public page's limiters, by client address: the page's is loose, since
// link unfurlers share addresses, and the CSV's is strict.
var (
	uploadSharedPageLimiter = ratelimit.NewLimiter(2, 5)
	uploadSharedCSVLimiter  = ratelimit.NewLimiter(rate.Every(10*time.Second), 3)
)

// uploadSharedSlots caps the shares priced for the public page at once,
// and uploadSharedWait is how long a request waits for a slot: a
// 15,000-row share takes about five seconds, and the page is anyone's.
var (
	uploadSharedSlots = make(chan struct{}, 2)
	uploadSharedWait  = 10 * time.Second
)

// redirectToPublicShare sends a refused GET /upload?share=<key> to the
// share's public page, and reports whether it did.
func redirectToPublicShare(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet || r.URL.Path != "/upload" {
		return false
	}
	key := r.URL.Query().Get("share")
	if !userstate.ValidUploadShareKey(key) {
		return false
	}
	http.Redirect(w, r, "/upload/shared?share="+key, http.StatusSeeOther)
	return true
}

// UploadShared serves /upload/shared: a shared upload list, read-only, to
// anyone holding its link. It is priced as a reader with no signature sees
// a list, on the retail side, with every row of the share, and its CSV to
// a reader who is logged in.
func (s *site) UploadShared(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// The query string is the share secret; keep it from the image hosts.
	w.Header().Set("Referrer-Policy", "same-origin")
	if r.Method != http.MethodGet {
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	sig := verifiedSignature(r)
	pageVars := genPageNav(s, r, "Upload", sig)
	pageVars.PublicShare = true
	pageVars.NoBackpack = true
	// The CSV is for logged-in readers, of any tier
	pageVars.ShareCSV = sig != "" || (DevMode && !SigCheck)
	download := r.FormValue("download") == "true"
	if download && !pageVars.ShareCSV {
		http.Error(w, "Log in to download this list", http.StatusUnauthorized)
		return
	}

	if !allowUploadShared(r, download) {
		observe(r, "ratelimit.reject", "upload_shared")
		pageVars.InfoMessage = "Too many requests, try again in a moment."
		render(&statusOnWrite{ResponseWriter: w, status: http.StatusTooManyRequests}, "upload.html", pageVars)
		return
	}

	key := r.FormValue("share")
	share, found := loadUploadShare(r.Context(), uploadShareSource(), key)
	if !found {
		if isPageView(r) {
			observe(r, "upload_share.open", "public_gone")
		}
		pageVars.InfoMessage = uploadShareMissingMsg
		render(&statusOnWrite{ResponseWriter: w, status: http.StatusNotFound}, "upload.html", pageVars)
		return
	}
	pageVars.ShareKey = key

	if !takeUploadSharedSlot(r) {
		observe(r, "ratelimit.reject", "upload_shared")
		pageVars.InfoMessage = "Too many shared lists are being priced right now, try again in a moment."
		render(&statusOnWrite{ResponseWriter: w, status: http.StatusTooManyRequests}, "upload.html", pageVars)
		return
	}
	defer func() { <-uploadSharedSlots }()

	ds := s.datastore()
	start := time.Now()
	run := priceSharedRows(w, r, ds.backend, s.prices(), share)

	if download {
		serveSharedCSV(w, r, ds.backend, s.prices(), run)
		return
	}

	fillSharedResults(&pageVars, r, ds, s.prices(), run)
	pageVars.SharePreview = uploadSharePreview(ds.backend, share)

	LogPages["Upload"].Printf("public share %.6s: %d entries, took %v", key, len(run.ids.cardIDs), time.Since(start))
	if isPageView(r) {
		observe(r, "upload_share.open", "public")
	}
	render(w, "upload.html", pageVars)
}

// allowUploadShared spends a request of the client's address on the page,
// or on its CSV.
func allowUploadShared(r *http.Request, download bool) bool {
	key := r.RemoteAddr
	ip, err := apiLimitAddress(r)
	if err == nil && ip != nil {
		key = ip.String()
	}
	if download {
		return uploadSharedCSVLimiter.Allow(key)
	}
	return uploadSharedPageLimiter.Allow(key)
}

// takeUploadSharedSlot waits up to uploadSharedWait for a pricing slot,
// and reports whether it took one.
func takeUploadSharedSlot(r *http.Request) bool {
	timer := time.NewTimer(uploadSharedWait)
	defer timer.Stop()
	select {
	case uploadSharedSlots <- struct{}{}:
		return true
	case <-timer.C:
		return false
	case <-r.Context().Done():
		return false
	}
}

// sharedRun is a share's rows priced for its public page: the settings and
// stores of a reader with no signature, on the retail side.
type sharedRun struct {
	st       uploadSettings
	selected uploadStores
	in       uploadInput
	rows     []UploadEntry
	ids      uploadIDs
	prices   uploadPrices
}

// priceSharedRows prices every row of share as a reader with no signature,
// cookies or settings of their own would see it.
func priceSharedRows(w http.ResponseWriter, r *http.Request, b *matcher.Backend, p *prices, share userstate.UploadShare) sharedRun {
	pub := publicShareRequest(r)
	st := readUploadSettings(pub, false)
	// Dev mode grants these to any reader; the public page has none of them
	st.canChangeStores, st.canUploadCustom, st.canPublishStore, st.publishStore = false, false, false, false

	run := sharedRun{st: st}
	run.selected = selectUploadStores(w, pub, p, false, st)
	run.in = withSharedRows(uploadInput{}, share.Rows)
	currentIDs(b, run.in.hashes)
	rows, _, err := loadUploadEntries(pub, b, p, run.in, MaxUploadTotalEntries)
	if err != nil {
		log.Println("public share:", err)
	}
	run.rows = docparse.MergeIdenticalEntries(rows)
	run.ids = splitUploadIDs(b, run.rows, st)
	run.prices = fetchUploadPrices(pub, b, p, false, st, run.selected, run.ids)
	return run
}

// publicShareRequest is r as a reader with no signature, cookies or form
// of their own sends it, so the uploader's readers fall back to their
// defaults and write nothing back.
func publicShareRequest(r *http.Request) *http.Request {
	pub := r.Clone(r.Context())
	pub.Header.Del("Cookie")
	pub.URL.RawQuery = ""
	pub.Form = url.Values{}
	pub.PostForm = url.Values{}
	pub.MultipartForm = nil
	return pub
}

// serveSharedCSV answers the public page's Get CSV with every row's prices.
func serveSharedCSV(w http.ResponseWriter, r *http.Request, b *matcher.Backend, p *prices, run sharedRun) {
	rows := withoutOpenedProducts(run.rows)
	err := writePricesCSV(w, publicShareRequest(r), b, p, run.st, run.selected, run.ids, run.prices, rows)
	if err != nil {
		log.Println("public share csv:", err)
		http.Error(w, "Unable to download CSV right now", http.StatusInternalServerError)
		return
	}
	observe(r, "upload_share.open", "public_csv")
}

// fillSharedResults fills the Results the public page shows: no Optimizer,
// no alerts, nothing that posts back to the uploader.
func fillSharedResults(pageVars *PageVars, r *http.Request, ds *datastore, p *prices, run sharedRun) {
	b := ds.backend
	pageVars.MagicOnlyExports = run.st.magicOnlyExports
	fillUploadStoreKeys(pageVars, p, run.selected)

	indexes := fetchUploadIndexes(b, p, false, run.st, run.selected, run.ids, run.prices)
	fillUploadKeys(&pageVars.UploadVars, false, run.selected, run.ids, run.prices, indexes)
	fillUploadEntries(&pageVars.UploadVars, publicShareRequest(r), b, run.in, "", run.rows)
	pageVars.Metadata = uploadMetadata(b, p, run.st, run.rows)
	pageVars.SortKeys = uploadSortKeys(b, p, run.rows)

	priced := priceUploadRows(b, false, run.st, run.prices, indexes, ds.bulk, run.rows)
	fillUploadTotals(pageVars, run.in, run.st, priced)
	fillUploadResults(&pageVars.UploadVars, b, p, ds.editions.ReprintParents, run.st, run.ids, run.prices, priced, run.rows)

	// The Optimizer is the uploader's; without these its tab, panel,
	// scripts and forms are not drawn
	pageVars.Optimized, pageVars.OptimizedKeys = nil, nil
	pageVars.NotBought, pageVars.FilteredOut, pageVars.CartLoads = nil, nil, nil
}
