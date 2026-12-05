package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/ratelimit"
	"github.com/mtgban/mtgban-website/userstate"
)

// A share link the uploader refuses opens the share's public page; one it
// admits stays in the uploader, and anything else is refused as before.
func TestShareLinkRedirectsWhenRefused(t *testing.T) {
	signingEnabled(t, true)
	savedLimiter := UserRateLimiter
	t.Cleanup(func() { UserRateLimiter = savedLimiter })

	reached := false
	page := enforceSigning(testSite, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	hour := time.Now().Add(time.Hour)
	uploader := signedAs(t, url.Values{"UserEmail": {"a@example.com"}, "UserTier": {"Test"}, "Upload": {"true"}}, hour)
	noUpload := signedAs(t, url.Values{"UserEmail": {"b@example.com"}, "UserTier": {"Test"}}, hour)
	expired := signedAs(t, url.Values{"UserEmail": {"c@example.com"}, "UserTier": {"Test"}, "Upload": {"true"}}, time.Now().Add(-time.Hour))
	public := "/upload/shared?share=" + goodShareKey

	for _, tc := range []struct {
		name      string
		target    string
		sig       string
		throttled bool
		want      string // the redirect, or "" for none
		reach     bool
	}{
		{"no signature", "/upload?share=" + goodShareKey, "", false, public, false},
		{"tier without Upload", "/upload?share=" + goodShareKey, noUpload, false, public, false},
		{"expired signature", "/upload?share=" + goodShareKey, expired, false, public, false},
		{"throttled, no signature", "/upload?share=" + goodShareKey, "", true, public, false},
		{"Upload holder", "/upload?share=" + goodShareKey, uploader, false, "", true},
		{"throttled Upload holder", "/upload?share=" + goodShareKey, uploader, true, "", false},
		{"malformed key", "/upload?share=nope", "", false, "", false},
		{"no key", "/upload", "", false, "", false},
		{"another page", "/arbit?share=" + goodShareKey, "", false, "", false},
	} {
		reached = false
		UserRateLimiter = ratelimit.NewLimiter(1000, 1000)
		if tc.throttled {
			UserRateLimiter = ratelimit.NewLimiter(0, 0)
		}
		req := httptest.NewRequest(http.MethodGet, tc.target, nil)
		if tc.sig != "" {
			req.AddCookie(&http.Cookie{Name: signatureCookie, Value: tc.sig})
		}
		rec := httptest.NewRecorder()
		page.ServeHTTP(rec, req)
		if reached != tc.reach {
			t.Errorf("%s: reached the uploader %v, want %v", tc.name, reached, tc.reach)
		}
		got := ""
		if rec.Code == http.StatusSeeOther {
			got = rec.Header().Get("Location")
		}
		if got != tc.want {
			t.Errorf("%s: redirect %q (status %d), want %q", tc.name, got, rec.Code, tc.want)
		}
	}
}

// sharedPage runs the public page for a share of ids, from a distinct
// client address per test so each test spends a limiter budget of its own.
func sharedPage(t *testing.T, target, addr string, share userstate.UploadShare, found bool, sig string) *httptest.ResponseRecorder {
	t.Helper()
	signingEnabled(t, true)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	savedSrc, savedLog := uploadShareSource, LogPages["Upload"]
	t.Cleanup(func() { uploadShareSource, LogPages["Upload"] = savedSrc, savedLog })
	LogPages["Upload"] = log.New(io.Discard, "", 0)
	uploadShareSource = func() uploadShareReader { return &fakeShareReader{share: share, found: found} }
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = addr
	if sig != "" {
		req.AddCookie(&http.Cookie{Name: signatureCookie, Value: sig})
	}
	rec := httptest.NewRecorder()
	testSite.UploadShared(rec, req)
	return rec
}

// sharedRowsOf packs ids as a share stores them, two copies each.
func sharedRowsOf(ids []string) string {
	var lines []string
	for _, id := range ids {
		lines = append(lines, id+"\t2\t\t\t\t\t")
	}
	return strings.Join(lines, "\n")
}

// The public page shows every row of the share on the retail side, read
// only, opening on cards and without the totals strips above them, with its
// link preview; the CSV waits for a login.
func TestUploadSharedShowsTheWholeListReadOnly(t *testing.T) {
	ids := sharedIDs(t, MaxUploadEntries+50)
	// A sealed product splits the Results into tabs, each with a strip
	sealed := backend().GetSealedUUIDs()
	if len(sealed) == 0 {
		t.Skip("no sealed products in the datastore")
	}
	rows := sharedRowsOf(ids) + "\n" + sealed[0] + "\t1\t\t\t\t\t"
	share := userstate.UploadShare{Key: goodShareKey, Rows: rows, Buylist: true, ExpiresAt: time.Now().Add(time.Hour)}
	rec := sharedPage(t, "/upload/shared?share="+goodShareKey, "198.51.100.1:1", share, true, "")
	body := rec.Body.String()

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	for _, id := range ids {
		if !strings.Contains(body, `data-hash="`+id+`"`) {
			t.Fatalf("row %s missing: the page holds %d rows, want %d", id, strings.Count(body, `<tr data-hash=`), len(ids))
		}
	}
	for _, want := range []string{
		"Retail mode",
		`data-start-view="cards"`,
		"Log in to download this list as CSV",
		`<meta property="og:title" content="Shared buylist" />`,
		`data-track="ui.upload.public"`,
		"ures-block-sealed",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	for _, absent := range []string{
		`id="panel-optimizer"`,
		`id="upload_form"`,
		"copyShareLink",
		"ures-remove-btn",
		"ures-edit-btn",
		"ures-pick-btn",
		"/js/upload-edit.js",
		"/js/upload-share.js",
		"/js/backpack.js",
		"BAN_UPLOAD_PRINTINGS",
		"Back to Uploader",
		"download=true",
		`class="res-summary"`,
	} {
		if strings.Contains(body, absent) {
			t.Errorf("page carries %s", absent)
		}
	}
	if got := rec.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("page sets cookies %v, want none", got)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Referrer-Policy") != "same-origin" {
		t.Errorf("headers %v, want no-store and same-origin", rec.Header())
	}
}

// Every layout the Results take leaves out its summary strip on the public
// page: one category, the other, and a product's opened contents.
func TestUploadSharedShowsNoSummaryStrips(t *testing.T) {
	ids := sharedIDs(t, 5)
	sealed := backend().GetSealedUUIDs()
	if len(sealed) == 0 {
		t.Skip("no sealed products in the datastore")
	}
	var opened []string
	for _, id := range ids {
		opened = append(opened, id+"\t1\t\t\t\t"+sealed[0]+"\t1")
	}
	for i, tc := range []struct {
		name, rows, layout string
	}{
		{"singles only", sharedRowsOf(ids), `class="ures-wrap"`},
		{"sealed only", sharedRowsOf(sealed[:1]), `class="ures-wrap"`},
		{"opened product", strings.Join(opened, "\n"), "ures-block-unpacked"},
	} {
		share := userstate.UploadShare{Key: goodShareKey, Rows: tc.rows, ExpiresAt: time.Now().Add(time.Hour)}
		body := sharedPage(t, "/upload/shared?share="+goodShareKey, fmt.Sprintf("198.51.100.6:%d", i), share, true, "").Body.String()
		if !strings.Contains(body, tc.layout) || strings.Contains(body, "ures-subtabs") {
			t.Errorf("%s: not the layout under test (want %s and no tabs)", tc.name, tc.layout)
		}
		if strings.Contains(body, `class="res-summary"`) {
			t.Errorf("%s: page carries a summary strip", tc.name)
		}
	}
}

// The CSV holds every row of the share, for a reader who is logged in,
// whatever their tier; one who is not gets no list.
func TestUploadSharedCSVHoldsEveryRow(t *testing.T) {
	ids := sharedIDs(t, MaxUploadEntries+50)
	share := userstate.UploadShare{Key: goodShareKey, Rows: sharedRowsOf(ids), ExpiresAt: time.Now().Add(time.Hour)}
	target := "/upload/shared?share=" + goodShareKey + "&download=true"

	out := sharedPage(t, target, "198.51.100.2:1", share, true, "")
	if out.Code != http.StatusUnauthorized || strings.Contains(out.Body.String(), ",") {
		t.Errorf("logged out: status %d; want 401 and no CSV", out.Code)
	}

	sig := signedAs(t, url.Values{"UserEmail": {"d@example.com"}, "UserTier": {"Test"}}, time.Now().Add(time.Hour))
	page := sharedPage(t, "/upload/shared?share="+goodShareKey, "198.51.100.2:2", share, true, sig)
	if !strings.Contains(page.Body.String(), `href="/upload/shared?share=`+goodShareKey+`&amp;download=true"`) {
		t.Error("a logged-in reader's page lacks the CSV")
	}
	rec := sharedPage(t, target, "198.51.100.2:3", share, true, sig)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), "ban_prices.csv") {
		t.Fatalf("status %d, headers %v; want the CSV", rec.Code, rec.Header())
	}
	lines := strings.Count(strings.TrimSpace(rec.Body.String()), "\n")
	if lines != len(ids) {
		t.Errorf("CSV holds %d rows, want %d", lines, len(ids))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("CSV Cache-Control %q, want no-store", rec.Header().Get("Cache-Control"))
	}
}

// A gone share, a request past the limiter or with every pricing slot
// taken, and a POST are each answered on their own, never with the list.
func TestUploadSharedRefusals(t *testing.T) {
	share := userstate.UploadShare{Key: goodShareKey, Rows: "uuid-1\t1\t\t\t\t\t", ExpiresAt: time.Now().Add(time.Hour)}

	rec := sharedPage(t, "/upload/shared?share="+goodShareKey, "198.51.100.3:1", userstate.UploadShare{}, false, "")
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), uploadShareMissingMsg) {
		t.Errorf("gone share: status %d; want 404 and %q", rec.Code, uploadShareMissingMsg)
	}

	saved := uploadSharedPageLimiter
	t.Cleanup(func() { uploadSharedPageLimiter = saved })
	uploadSharedPageLimiter = ratelimit.NewLimiter(0, 0)
	rec = sharedPage(t, "/upload/shared?share="+goodShareKey, "198.51.100.4:1", share, true, "")
	if rec.Code != http.StatusTooManyRequests || strings.Contains(rec.Body.String(), "data-hash=") {
		t.Errorf("throttled: status %d; want 429 and no rows", rec.Code)
	}

	uploadSharedPageLimiter = ratelimit.NewLimiter(1000, 1000)
	savedWait := uploadSharedWait
	t.Cleanup(func() { uploadSharedWait = savedWait })
	uploadSharedWait = 0
	for range cap(uploadSharedSlots) {
		uploadSharedSlots <- struct{}{}
	}
	rec = sharedPage(t, "/upload/shared?share="+goodShareKey, "198.51.100.5:1", share, true, "")
	for range cap(uploadSharedSlots) {
		<-uploadSharedSlots
	}
	if rec.Code != http.StatusTooManyRequests || strings.Contains(rec.Body.String(), "data-hash=") {
		t.Errorf("every slot taken: status %d; want 429 and no rows", rec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/upload/shared?share="+goodShareKey, nil)
	post := httptest.NewRecorder()
	testSite.UploadShared(post, req)
	if post.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d, want 405", post.Code)
	}
}

// A shared upload list's public page prices its rows as a reader with no
// signature: from the stores, never from the auction house's bid, on the
// page and in its CSV.
func TestAuctionSellerLeftOutOfTheSharedUpload(t *testing.T) {
	cardID := auctionStores(t)
	// A reader who cannot pick stores is priced from the affiliates, here
	// the auction house among them
	saved := affiliatesPtr.Load()
	t.Cleanup(func() { affiliatesPtr.Store(saved) })
	affiliatesPtr.Store(&AffiliatesConfig{List: []string{rawShorthand, auctionShorthand}})
	share := userstate.UploadShare{Key: goodShareKey, Rows: sharedRowsOf([]string{cardID}), ExpiresAt: time.Now().Add(time.Hour)}
	p := currentPrices()
	req := httptest.NewRequest(http.MethodGet, "/upload/shared?share="+goodShareKey, nil)
	run := priceSharedRows(httptest.NewRecorder(), req, backend(), p, share)
	for where, list := range map[string][]string{
		"enabled stores": run.prices.enabledStores, "singles sellers": run.selected.singlesSellers,
	} {
		if slices.Contains(list, auctionShorthand) {
			t.Errorf("the shared upload's %s hold the auction house: %v", where, list)
		}
	}
	if !slices.Contains(run.prices.enabledStores, rawShorthand) {
		t.Errorf("the shared upload prices from %v, not the raw store", run.prices.enabledStores)
	}
	for id, byStore := range run.prices.results {
		if _, found := byStore[auctionShorthand]; found {
			t.Errorf("%s is priced from the auction house", id)
		}
	}
	csv := httptest.NewRecorder()
	serveSharedCSV(csv, req, backend(), p, run)
	if !strings.Contains(csv.Body.String(), rawShorthand) {
		t.Errorf("the shared upload's CSV has no raw store: %.300s", csv.Body.String())
	}
	notAuction(t, "the shared upload's CSV", csv.Body.String())
	page := sharedPage(t, "/upload/shared?share="+goodShareKey, "198.51.100.77:1", share, true, "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), rawShorthand) {
		t.Fatalf("the shared upload's page: status %d, no raw store in %.300s", page.Code, page.Body.String())
	}
	notAuction(t, "the shared upload's page", page.Body.String())
}
