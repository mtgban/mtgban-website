package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/embed"
)

// A reader with no signature, which is what a link unfurler is, is refused
// on a page that names the section it asked for.
func TestRefusalPreviewsTheSection(t *testing.T) {
	handler := anyTierNav(t, "")
	ExtraNavs["Gated"].Description = "Locked away"

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/gated?page=gap", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`<meta property="og:title" content="BAN Gated" />`,
		`<meta property="og:description" content="Locked away" />`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("refusal lacks %s", want)
		}
	}
}

// An unfurl is shown to readers with no signature, so the endpoint previews
// only the pages Search draws for them: not another section's page, not one
// this site hides, and none at all once the ACL keeps Search behind a login.
func TestOEmbedPreviewsOnlyPagesOpenToEveryone(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)

	oembed := func(page string) string {
		return "/search/oembed?format=json&url=" + url.QueryEscape("https://mtgban.com"+page)
	}
	probe := func(name, acl, page string, status int) {
		t.Helper()
		withACL(t, acl)
		w := httptest.NewRecorder()
		testSite.SearchOEmbed(w, httptest.NewRequest(http.MethodGet, oembed(page), nil))
		if w.Code != status {
			t.Errorf("%s: answered %d, want %d", name, w.Code, status)
		}
	}

	open := `{"Any": {"Search": {}}, "Legacy": {"Search": {}, "Upload": {}}}`
	probe("the search page", open, "/search?q=Counterspell", http.StatusOK)
	probe("the sets page", open, "/sets?q=Counterspell", http.StatusOK)
	probe("a page of another section", open, "/upload?q=Counterspell", http.StatusNotFound)
	probe("a sub-page this site hides", open, "/search/shared?q=Counterspell", http.StatusNotFound)
	probe("a path no page answers", open, "/searching?q=Counterspell", http.StatusNotFound)

	gated := `{"Legacy": {"Search": {}, "Upload": {}}}`
	probe("the search page behind a login", gated, "/search?q=Counterspell", http.StatusNotFound)
}

// The endpoint is declared as application/json+oembed, so every answer it
// gives has to be one, errors included: a consumer asking for json cannot
// read an html page.
func TestOEmbedAlwaysAnswersInJSON(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	openSearch(t)

	for _, probe := range []struct {
		name   string
		url    string
		status int
	}{
		{"a format we do not serve", "/search/oembed?format=xml&url=https%3A%2F%2Fmtgban.com%2Fsearch%3Fq%3DCounterspell", http.StatusNotImplemented},
		{"a page that is not ours", "/search/oembed?format=json&url=https%3A%2F%2Fexample.com%2Fsearch%3Fq%3DCounterspell", http.StatusNotFound},
		{"a search with no cards", "/search/oembed?format=json&url=https%3A%2F%2Fmtgban.com%2Fsearch%3Fq%3Dzzzznotacardzzzz", http.StatusNotFound},
		{"a card we do carry", "/search/oembed?format=json&url=https%3A%2F%2Fmtgban.com%2Fsearch%3Fq%3DCounterspell", http.StatusOK},
	} {
		w := httptest.NewRecorder()
		testSite.SearchOEmbed(w, httptest.NewRequest(http.MethodGet, probe.url, nil))
		res := w.Result()
		body, _ := io.ReadAll(res.Body)

		if res.StatusCode != probe.status {
			t.Errorf("%s: answered %d, want %d", probe.name, res.StatusCode, probe.status)
		}
		if ct := res.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s: answered %q, want application/json", probe.name, ct)
		}
		if !json.Valid(body) {
			head := string(body)
			if len(head) > 60 {
				head = head[:60]
			}
			t.Errorf("%s: body is not json: %q", probe.name, head)
		}
	}
}

// The unfurl is the page it names: the first card it previews is the one the
// page leads with, in the page's own sort, order, page of results and pinned
// bar.
func TestOEmbedPreviewsThePageItNames(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	openSearch(t)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}

	ogTitle := regexp.MustCompile(`<meta property="og:title" content="([^"]*)"`)
	for _, page := range []string{
		"/search?q=s%3AM10&reverse=true",
		"/search?q=s%3AM10&sort=alpha",
		"/search?q=s%3AM10&p=2",
		"/search?q=s%3AM10&scope=r%3Acommon",
	} {
		w := httptest.NewRecorder()
		testSite.Search(w, httptest.NewRequest(http.MethodGet, page, nil))
		m := ogTitle.FindStringSubmatch(w.Body.String())
		if m == nil {
			t.Fatalf("%s: the page has no og:title", page)
		}

		w = httptest.NewRecorder()
		testSite.SearchOEmbed(w, httptest.NewRequest(http.MethodGet, "/search/oembed?url="+url.QueryEscape("https://mtgban.com"+page), nil))
		var preview embed.OEmbed
		if err := json.Unmarshal(w.Body.Bytes(), &preview); err != nil {
			t.Fatalf("%s: %v", page, err)
		}
		if want := html.UnescapeString(m[1]); preview.Title != want {
			t.Errorf("%s: previews %q, the page leads with %q", page, preview.Title, want)
		}
	}
}

// An unfurl is shown to everyone who sees the link, and the endpoint runs
// behind noSigning: the preview quotes the stores any reader is shown,
// whatever signature the request carries.
func TestOEmbedQuotesWhatAnyReaderSees(t *testing.T) {
	skipWithoutDatastore(t)
	signingEnabled(t, false)
	openSearch(t)

	ids, _ := backend().SearchEquals("Counterspell")
	inventory := mtgban.InventoryRecord{}
	for _, id := range ids {
		inventory.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 1, Quantity: 1})
	}
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "SHOWNIDX", Name: "Shown Index", MetadataOnly: true}),
		mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "HIDDENIDX", Name: "Hidden Index", MetadataOnly: true}),
	}
	vendors := []mtgban.Vendor{}
	withPrices(t, sellers, vendors)

	withConfigCopy(t)
	Config().Stores.SearchRetailBlockList = []string{"HIDDENIDX"}

	expires := time.Now().Add(time.Hour)
	forged := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("Expires=%d&SearchDisabled=NONE", expires.Unix())))
	signed := signedAs(t, url.Values{"UserName": {"Reader"}, "UserTier": {"Pro"}, "SearchDisabled": {"NONE"}}, expires)
	_, ok := signatureIsValid(signed)
	if !ok {
		t.Fatal("refused a signature it had just written")
	}

	page := "https://mtgban.com/search?q=Counterspell"
	oembed := func(page string) string {
		return "/search/oembed?format=json&url=" + url.QueryEscape(page)
	}
	handler := noSigning(http.HandlerFunc(testSite.SearchOEmbed))

	for _, probe := range []struct {
		name   string
		target string
		cookie string
	}{
		{"no signature", oembed(page), ""},
		{"a forged cookie", oembed(page), forged},
		{"a forged sig", oembed(page) + "&sig=" + url.QueryEscape(forged), ""},
		{"a forged sig in the page url", oembed(page + "&sig=" + url.QueryEscape(forged)), ""},
		{"a cookie this host signed", oembed(page), signed},
	} {
		req := httptest.NewRequest(http.MethodGet, probe.target, nil)
		if probe.cookie != "" {
			req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: probe.cookie})
		}
		req.AddCookie(&http.Cookie{Name: "SearchStoreFactors", Value: "SHOWNIDX:50:"})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		var preview embed.OEmbed
		err := json.Unmarshal(w.Body.Bytes(), &preview)
		if err != nil {
			t.Fatalf("%s: answered %d, not an oEmbed: %v", probe.name, w.Code, err)
		}
		if !strings.Contains(preview.HTML, "Shown Index") {
			t.Errorf("%s: preview quotes no store:\n%s", probe.name, preview.HTML)
		}
		if strings.Contains(preview.HTML, "Hidden Index") {
			t.Errorf("%s: preview quotes a store the blocklist hides:\n%s", probe.name, preview.HTML)
		}
		if strings.Contains(preview.HTML, "0.50") {
			t.Errorf("%s: preview applied the reader's store discount:\n%s", probe.name, preview.HTML)
		}
		if !strings.Contains(preview.HTML, "1.00") {
			t.Errorf("%s: preview does not quote the store's own price:\n%s", probe.name, preview.HTML)
		}
	}
}

// The custom buylist is the reader's own, priced off a store they pick: it
// belongs on their search page, never in an unfurl everyone sees, whatever
// signature comes with the request.
func TestOEmbedLeavesOutTheCustomBuylist(t *testing.T) {
	skipWithoutDatastore(t)
	signingEnabled(t, true)
	openSearch(t)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}

	// One store stocks Counterspell and the blocklist hides it, so in a
	// search that skips cards nobody offers, only a custom buylist priced
	// off that store keeps the card.
	ids, _ := backend().SearchEquals("Counterspell")
	inventory := mtgban.InventoryRecord{}
	for _, id := range ids {
		inventory.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 10, Quantity: 1})
	}
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "HIDDENSTORE", Name: "Hidden Store"}),
	}
	vendors := []mtgban.Vendor{}
	withPrices(t, sellers, vendors)

	withConfigCopy(t)
	Config().Stores.SearchRetailBlockList = []string{"HIDDENSTORE"}

	expires := time.Now().Add(time.Hour)
	signed := signedAs(t, url.Values{"UserName": {"Reader"}, "UserTier": {"Pro"}, "UploadCustom": {"true"}}, expires)
	forged := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("Expires=%d&UploadCustom=true", expires.Unix())))
	withCookies := func(req *http.Request, sig string) *http.Request {
		for name, value := range map[string]string{
			"BAN_SIG":           sig,
			"SearchMiscOpts":    "skipEmpty",
			"UploadCustomOpts":  "enabled",
			"UploadCustomRate":  "0.5",
			"UploadCustomBuyer": "HIDDENSTORE",
		} {
			req.AddCookie(&http.Cookie{Name: name, Value: value})
		}
		return req
	}

	w := httptest.NewRecorder()
	testSite.Search(w, withCookies(httptest.NewRequest(http.MethodGet, "/search?q=Counterspell", nil), signed))
	if !strings.Contains(w.Body.String(), "Custom Buylist") {
		t.Fatal("the reader's own page shows no custom buylist")
	}

	target := "/search/oembed?format=json&url=" + url.QueryEscape("https://mtgban.com/search?q=Counterspell")
	handler := noSigning(http.HandlerFunc(testSite.SearchOEmbed))
	for _, probe := range []struct {
		name   string
		cookie string
	}{
		{"a cookie this host signed", signed},
		{"a forged cookie", forged},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, withCookies(httptest.NewRequest(http.MethodGet, target, nil), probe.cookie))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s: answered %d with a card only the custom buylist keeps:\n%s", probe.name, w.Code, w.Body.String())
		}
	}
}

// The Graded page's unfurl finds the cards the page lists for an open reader,
// a card with only a lot among them, and names the card without a bid: the
// preview is built from the stores' offers alone.
func TestGradedOEmbedNamesALotsCardWithoutItsBid(t *testing.T) {
	cards := liveAuctionFixture(t)
	withSigMode(t, true, true)
	openSearch(t)
	withConfigCopy(t)
	unfurl := func() (int, string) {
		w := httptest.NewRecorder()
		target := "/search/oembed?format=json&url=" + url.QueryEscape("https://mtgban.com/graded?q="+cards[1])
		testSite.SearchOEmbed(w, httptest.NewRequest(http.MethodGet, target, nil))
		return w.Code, w.Body.String()
	}
	code, body := unfurl()
	name := currentDatastore().backend.UUIDs[cards[1]].Name
	if code != http.StatusOK || !strings.Contains(body, name) {
		t.Fatalf("the unfurl of a card with only a lot = %d %.300s", code, body)
	}
	for _, not := range []string{"lots.example", "Zz Fanatics", "ZZFAN", "12.00", "12 ", "bid"} {
		if strings.Contains(body, not) {
			t.Errorf("the unfurl carries %q: %s", not, body)
		}
	}
	// Where an open reader is shown no lot, the unfurl finds no card for one
	Config().SearchHideNonAffiliates = true
	if code, body := unfurl(); code != http.StatusNotFound {
		t.Errorf("with the houses hidden, the unfurl = %d %.300s", code, body)
	}
}

// The Graded page's unfurl keeps to the store the link picked.
func TestGradedOEmbedKeepsToThePickedStore(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, true)
	openSearch(t)
	card := somePlainCardUUIDs(t, 2)
	slabs := func(name, cardID string) mtgban.Seller {
		return mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cardID: {{Conditions: "NM", Price: 40, URL: "u", Slab: &mtgban.Slab{Grader: "PSA", Score: 9}}},
		}, mtgban.ScraperInfo{Name: name, Shorthand: name, GradedMode: true})
	}
	withPrices(t, []mtgban.Seller{slabs("SLABSHOP", card[0]), slabs("OTHERSLABS", card[1])}, nil)

	name := url.QueryEscape(currentDatastore().backend.UUIDs[card[0]].Name)
	for store, want := range map[string]int{
		"":           http.StatusOK,
		"SLABSHOP":   http.StatusOK,
		"OTHERSLABS": http.StatusNotFound,
	} {
		w := httptest.NewRecorder()
		target := "/search/oembed?format=json&url=" + url.QueryEscape("https://mtgban.com/graded?q="+name+"&store="+store)
		testSite.SearchOEmbed(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != want {
			t.Errorf("store=%s: the unfurl = %d %.200s, want %d", store, w.Code, w.Body.String(), want)
		}
	}
}
