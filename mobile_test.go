package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/alerts"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
)

// rangeOption reads one option of the chart drawer's range select: its days,
// its attributes and its label.
var rangeOption = regexp.MustCompile(`<option value="(\d+)"([^>]*)>([^<]*)</option>`)

// Every mobile results page carries the chart drawer, and its range select
// locks the ranges past the viewer's tier, on every page, not only the
// chart page.
func TestMobileChartRangeFollowsTheTier(t *testing.T) {
	// DevMode so render reads templates from disk; SigCheck so the tier comes
	// from the signature rather than dev mode's ten years.
	signingEnabled(t, true)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}

	for _, tc := range []struct {
		loopback string
		forged   bool
		reach    int
	}{
		{"", false, 30}, // no grant reads as a month
		{"365", false, 365},
		{"3650", false, 3650},
		{"3650", true, 0}, // search is open to everyone: forged reads as signed out
	} {
		t.Run(fmt.Sprintf("%d days forged %v", tc.reach, tc.forged), func(t *testing.T) {
			fields := url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}}
			if tc.loopback != "" {
				fields.Set("SearchChartLoopback", tc.loopback)
			}
			sig := signedAs(t, fields, time.Now().Add(time.Hour))
			if tc.forged {
				fields.Set("Signature", "forged")
				sig = base64.StdEncoding.EncodeToString([]byte(fields.Encode()))
			}
			// A search that finds nothing still draws the results page, drawer
			// included, and needs no stores to do it.
			req := httptest.NewRequest(http.MethodGet, "/search?q=zzzznotacard", nil)
			req.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
			req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
			rec := httptest.NewRecorder()
			testSite.Search(rec, req)

			page := rec.Body.String()
			if rec.Code != http.StatusOK || !strings.Contains(page, "zzzznotacard") {
				t.Fatalf("no results page: status %d (%d bytes)", rec.Code, len(page))
			}
			start := strings.Index(page, `id="m-chart-range"`)
			if tc.forged {
				if start >= 0 {
					t.Fatal("a forged signature drew the chart, which signed-out readers do not get")
				}
				return
			}
			if start < 0 {
				t.Fatalf("no chart range select on the page (%d bytes)", len(page))
			}
			end := strings.Index(page[start:], "</select>")
			if end < 0 {
				t.Fatal("the chart range select is never closed")
			}
			options := rangeOption.FindAllStringSubmatch(page[start:start+end], -1)
			if len(options) != 7 {
				t.Fatalf("found %d range options, want 7", len(options))
			}
			for _, option := range options {
				days, _ := strconv.Atoi(option[1])
				want := days > tc.reach
				if disabled := strings.Contains(option[2], "disabled"); disabled != want {
					t.Errorf("%d days: disabled=%v, want %v", days, disabled, want)
				}
				if locked := strings.Contains(option[3], "🔒"); locked != want {
					t.Errorf("%d days: label %q, locked want %v", days, option[3], want)
				}
			}
		})
	}
}

// The setting that picks which reading a product's link opens is offered in
// the mobile drawer as on the desktop settings panel; the drawer has its own
// markup and its own cookie wiring.
func TestMobileSettingsOfferSealedContents(t *testing.T) {
	// The drawer's markup sits in the results block, its cookie wiring in
	// js/mobile-search.js, which the page loads, so each is read from where it lives.
	drawer := renderMobileSearch(t, sealedPageVars("abc"))
	for _, want := range []string{
		`id="m-set-sealed-contents"`,
		`data-val="contents"`,
		`data-val="decklist"`,
		`data-val="variable"`,
	} {
		if !strings.Contains(drawer, want) {
			t.Errorf("mobile settings drawer lacks %s", want)
		}
	}

	page := renderPage(t, "search.html", true, PageVars{UserNav: &NavElem{Short: "b"}, IsMobile: true})
	if !strings.Contains(page, `src="/js/mobile-search.js`) {
		t.Error("the mobile search page does not load its settings script")
	}
	script, err := os.ReadFile("js/mobile-search.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`getCookie('SearchSealedContents')`,
		`set('SearchSealedContents'`, // writeDrawer hands it to the save's setCookie
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("mobile settings script lacks %s", want)
		}
	}
}

// renderMobileSearch renders the mobile results block with the templates the
// server parses, so the panels are exercised rather than only parsed. The
// block rather than the whole page: the base dispatches to it, and everything
// around it is chrome this has nothing to say about.
func renderMobileSearch(t *testing.T, pageVars PageVars) string {
	t.Helper()
	return renderMobileBlock(t, "m-search-results", pageVars)
}

// renderMobileBlock renders one named block of the mobile search page.
func renderMobileBlock(t *testing.T, block string, pageVars PageVars) string {
	t.Helper()
	baseName, files := renderTemplateFiles("search.html", true)
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatalf("parsing mobile search.html: %v", err)
	}
	var b bytes.Buffer
	if err := tmpl.ExecuteTemplate(&b, block, pageVars); err != nil {
		t.Fatalf("rendering %s: %v", block, err)
	}
	return b.String()
}

// sealedPageVars is one sealed product with the index rows the collapse
// produces - market references, then the simulated values - and offers on
// both sides of it.
func sealedPageVars(cardIDs ...string) PageVars {
	vars := PageVars{
		SearchVars: SearchVars{
			CondKeys:     []mtgban.Condition{"INDEX", "NM"},
			FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{},
			FoundVendors: map[string]map[mtgban.Condition][]SearchEntry{},
		},
		Metadata: map[string]GenericCard{},
	}
	for _, cardID := range cardIDs {
		vars.AllKeys = append(vars.AllKeys, cardID)
		vars.Metadata[cardID] = GenericCard{Name: "A Booster Box", Edition: "Foundations", Sealed: true}
		vars.FoundSellers[cardID] = map[mtgban.Condition][]SearchEntry{
			"INDEX": {
				{ScraperName: "TCG (Low / Market)", Price: 402.10, URL: "https://example.test"},
				{ScraperName: "TCG Low EV", Price: 406.83, IsEV: true},
				{ScraperName: "CT Zero EV", Price: 538.53, IsEV: true},
			},
			"NM": {{ScraperName: "TCGplayer", Price: 908.99, URL: "https://example.test"}},
		}
		vars.FoundVendors[cardID] = map[mtgban.Condition][]SearchEntry{
			"NM": {{ScraperName: "Card Kingdom", Price: 780.00, URL: "https://example.test"}},
		}
	}
	return vars
}

// A phone's lists are the desktop table: each pane holds the shared column,
// under the pane's own heading, with the sealed sections the desktop names.
func TestMobileListsAreTheDesktopTable(t *testing.T) {
	out := renderMobileSearch(t, sealedPageVars("sealed-1"))

	for markup, want := range map[string]int{
		`<div class="result-col">`:                     1 * 2,
		`<div class="m-pane-head">`:                    2,
		`<div class="price-cond-header">Sell to</div>`: 1,
	} {
		if got := strings.Count(out, markup); got != want {
			t.Errorf("got %d %q, want %d", got, markup, want)
		}
	}

	// The offers' header falls after the simulated index rows and before
	// the first listing, as on desktop.
	ev := strings.LastIndex(out, "CT Zero EV")
	header := strings.Index(out, "Purchase from</div>")
	offer := strings.Index(out, "TCGplayer")
	if ev < 0 || header < 0 || offer < 0 || !(ev < header && header < offer) {
		t.Errorf("want the index rows, then Purchase from, then the offers: ev=%d header=%d offer=%d", ev, header, offer)
	}
}

// A priced row's store icon is drawn beside the name and in the quantity's
// column, for the width to pick from; a row with a second price has none.
func TestStoreIconBesideNameAndInQuantity(t *testing.T) {
	vars := sealedPageVars("c")
	vars.FoundSellers["c"]["NM"] = []SearchEntry{
		{ScraperName: "With Icon", Price: 2, BundleIcon: "/icon.png"},
		{ScraperName: "Two Prices", Price: 3, Secondary: 4, BundleIcon: "/icon.png"},
	}
	out := renderMobileSearch(t, vars)

	_, first, found := strings.Cut(out, "With Icon")
	if !found {
		t.Fatal("the row with an icon is not on the page")
	}
	first, second, found := strings.Cut(first, "Two Prices")
	if !found {
		t.Fatal("the row with two prices is not on the page")
	}
	cell, rest, _ := strings.Cut(first, `<span class="price-right`)
	for where, part := range map[string]string{"the store's cell": cell, "the quantity's column": rest} {
		if got := strings.Count(part, `class="bundle-icon"`); got != 1 {
			t.Errorf("%s holds %d icons, want 1", where, got)
		}
	}
	if strings.Contains(second, `class="bundle-icon"`) {
		t.Error("the row with two prices has an icon")
	}
}

// A card with orders on record gets a Sales list after its buyers, or
// before them where the reader's Buyers column opens on Sales, with the edge
// button leading to whichever comes first; a sealed product as well.
func TestMobileSalesList(t *testing.T) {
	for _, c := range []struct {
		mode   string
		sealed bool
		order  []string
	}{
		{"buylist", false, []string{`id="sellers-c"`, `id="buyers-c"`, `id="sales-c"`}},
		{"sales", false, []string{`id="sellers-c"`, `id="sales-c"`, `id="buyers-c"`}},
		{"buylist", true, []string{`id="sellers-c"`, `id="buyers-c"`, `id="sales-c"`}},
		{"sales", true, []string{`id="sellers-c"`, `id="sales-c"`, `id="buyers-c"`}},
	} {
		vars := sealedPageVars("c")
		card := vars.Metadata["c"]
		card.Sealed = c.sealed
		vars.Metadata["c"] = card
		vars.BuyersMode = c.mode
		vars.HasSales = map[string]bool{"c": true}
		out := renderMobileSearch(t, vars)

		at := -1
		for _, want := range c.order {
			i := strings.Index(out, want)
			if i < at {
				t.Errorf("mode %s, sealed %v: %s out of order (want %v)", c.mode, c.sealed, want, c.order)
			}
			at = i
		}
		if !strings.Contains(out, `<div class="sales-pane" data-card="c" data-pending>`) {
			t.Errorf("mode %s, sealed %v: the Sales list has no pane to fill", c.mode, c.sealed)
		}
		first := `class="m-edge m-edge-buy" data-pane="buyers"`
		if c.mode == "sales" {
			first = `class="m-edge m-edge-buy" data-pane="sales"`
		}
		if !strings.Contains(out, first) {
			t.Errorf("mode %s, sealed %v: no edge button with %s", c.mode, c.sealed, first)
		}
	}
}

// Each list's heading has an arrow to the pane on either side of it, in the
// order the panes come in, and none where the card ends.
func TestMobileListArrows(t *testing.T) {
	type arrows struct{ prev, next string }
	for _, c := range []struct {
		mode            string
		sellers, buyers bool
		sales           bool
		want            map[string]arrows
	}{
		{"buylist", true, true, true, map[string]arrows{"sellers": {"", "picture"}, "buyers": {"picture", "sales"}, "sales": {"buyers", ""}}},
		{"sales", true, true, true, map[string]arrows{"sellers": {"", "picture"}, "sales": {"picture", "buyers"}, "buyers": {"sales", ""}}},
		{"buylist", true, true, false, map[string]arrows{"sellers": {"", "picture"}, "buyers": {"picture", ""}}},
		{"buylist", true, false, true, map[string]arrows{"sellers": {"", "picture"}, "sales": {"picture", ""}}},
		{"buylist", false, true, true, map[string]arrows{"buyers": {"picture", "sales"}, "sales": {"buyers", ""}}},
	} {
		vars := sealedPageVars("c")
		vars.BuyersMode = c.mode
		vars.HasSales = map[string]bool{"c": c.sales}
		if !c.sellers {
			delete(vars.FoundSellers, "c")
		}
		if !c.buyers {
			delete(vars.FoundVendors, "c")
		}
		out := renderMobileSearch(t, vars)

		for _, list := range []string{"sellers", "buyers", "sales"} {
			want, shown := c.want[list]
			_, panel, found := strings.Cut(out, `id="`+list+`-c"`)
			if found != shown {
				t.Errorf("%+v: %s list drawn %v, want %v", c, list, found, shown)
				continue
			}
			if !shown {
				continue
			}
			head, _, _ := strings.Cut(panel, "</div>")
			for class, pane := range map[string]string{"m-pane-prev": want.prev, "m-pane-next": want.next} {
				got := strings.Contains(head, class)
				if got != (pane != "") {
					t.Errorf("%+v: %s has %s %v, want %q", c, list, class, got, pane)
				}
				if pane != "" && !strings.Contains(head, `class="`+class+`" data-pane="`+pane+`"`) {
					t.Errorf("%+v: %s's %s does not lead to the %s", c, list, class, pane)
				}
			}
		}
	}
}

// The sealed landing has the search landing's shape: the editions scroll in
// the lists area above the search bar at the foot, the category button
// left of the box and search right of it, so the box sits centred.
func TestMobileSealedLandingBarAtFoot(t *testing.T) {
	vars := PageVars{SearchVars: SearchVars{
		EditionSort: []string{"Booster Boxes"},
		EditionList: map[string][]EditionEntry{"Booster Boxes": {{Name: "Foundations", Code: "FDN"}}},
	}}
	html := renderMobileBlock(t, "m-sealed-landing", vars)
	for _, want := range []string{`<div class="m-page m-landing">`, `<div class="m-landing-lists">`, `id="m-sealed-booster-boxes"`, `/js/search-cards.js`} {
		if !strings.Contains(html, want) {
			t.Errorf("the sealed landing lacks %s", want)
		}
	}
	category := strings.Index(html, `title="Jump to category"`)
	box := strings.Index(html, `id="searchbox"`)
	search := strings.Index(html, `title="Search"`)
	if category < 0 || box < 0 || search < 0 || category > box || box > search {
		t.Errorf("the bar reads category %d, box %d, search %d; want them in that order", category, box, search)
	}
	if bar, lists := strings.Index(html, `m-search-bar-sticky`), strings.Index(html, `m-landing-lists`); lists < bar {
		t.Error("the editions come before the bar's markup; the landing's CSS orders the bar last")
	}
}

// The drawer under the last card says where the results end: on an only
// page, and on the last of several, beside the pager.
func TestMobileEndDrawer(t *testing.T) {
	const line = `<p class="m-end-line">End of results</p>`
	for _, c := range []struct {
		at    Pagination
		end   string
		pager bool
	}{
		{Pagination{}, line, false},
		{Pagination{CurrentIndex: 1, TotalIndex: 3, NextIndex: 2}, "", true},
		{Pagination{CurrentIndex: 3, TotalIndex: 3, PrevIndex: 2}, line, true},
	} {
		vars := sealedPageVars("a", "b")
		vars.Pagination = c.at
		out := renderMobileSearch(t, vars)
		if !strings.Contains(out, `<div class="m-results-end">`) {
			t.Errorf("page %d of %d has no drawer", c.at.CurrentIndex, c.at.TotalIndex)
		}
		if c.end == "" && strings.Contains(out, line) {
			t.Errorf("page %d of %d says the results end", c.at.CurrentIndex, c.at.TotalIndex)
		}
		if !strings.Contains(out, c.end) {
			t.Errorf("page %d of %d lacks %s", c.at.CurrentIndex, c.at.TotalIndex, c.end)
		}
		if got := strings.Contains(out, `<div class="m-pagination">`); got != c.pager {
			t.Errorf("page %d of %d: pager %v, want %v", c.at.CurrentIndex, c.at.TotalIndex, got, c.pager)
		}
	}
	if out := renderMobileSearch(t, PageVars{}); strings.Contains(out, "m-results-end") {
		t.Error("a search with no results has the drawer")
	}
}

// The toggle takes where to go back to from the query string, so it is the one
// place a stranger's link can choose a destination. Anything that leaves this
// site has to come back as "/" instead.
func TestToggleMobileOnlyGoesBackIntoThisSite(t *testing.T) {
	for _, tt := range []struct {
		name     string
		redirect string
		want     string
	}{
		{"a page here", "/search?q=bolt", "/search?q=bolt"},
		{"the root", "/", "/"},
		{"nothing asked for", "", "/"},
		{"protocol relative", "//evil.test/x", "/"},
		{"backslash authority", "/\\evil.test/x", "/"},
		{"backslash pair", "/\\/evil.test", "/"},
		{"absolute", "https://evil.test/x", "/"},
		{"scheme", "javascript:alert(1)", "/"},
		{"bare host", "evil.test", "/"},
		{"tab smuggled in", "/\t/evil.test", "/"},
		{"newline smuggled in", "/\n/evil.test", "/"},
		{"carriage return", "/\r/evil.test", "/"},
		{"backslash pair doubled", "/\\\\evil.test", "/"},
		{"scheme in caps", "JavaScript:alert(1)", "/"},
		{"a fragment only", "#top", "/"},
		{"path with a query and fragment", "/search?q=a+b#x", "/search?q=a+b#x"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/toggle-mobile", nil)
			q := req.URL.Query()
			q.Set("redirect", tt.redirect)
			req.URL.RawQuery = q.Encode()

			rec := httptest.NewRecorder()
			toggleMobileView(rec, req)

			if got := rec.Header().Get("Location"); got != tt.want {
				t.Errorf("redirect=%q sent the reader to %q, want %q", tt.redirect, got, tt.want)
			}
		})
	}
}

// The same escapes again, written the way a link would carry them: FormValue
// decodes before any of this runs, so a percent-encoded tab or backslash has
// to be refused by the check rather than by the encoding hiding it.
func TestToggleMobileDecodesBeforeItDecides(t *testing.T) {
	for _, tt := range []struct {
		name  string
		query string
		want  string
	}{
		{"encoded tab", "redirect=%2F%09%2Fevil.test", "/"},
		{"encoded backslash", "redirect=%2F%5Cevil.test", "/"},
		{"encoded newline", "redirect=%2F%0A%2Fevil.test", "/"},
		{"encoded double slash", "redirect=%2F%2Fevil.test", "/"},
		{"an ordinary page", "redirect=%2Fsearch%3Fq%3Dbolt", "/search?q=bolt"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/toggle-mobile?"+tt.query, nil)
			rec := httptest.NewRecorder()
			toggleMobileView(rec, req)
			if got := rec.Header().Get("Location"); got != tt.want {
				t.Errorf("%s sent the reader to %q, want %q", tt.query, got, tt.want)
			}
		})
	}
}

// genPageNav marks the mobile view for every page a phone asks for, the
// error pages included, except the desktop-only ones. A request for no
// page, the settings modal reading the nav, keeps every entry.
func TestGenPageNavMarksTheMobileView(t *testing.T) {
	withSigMode(t, true, false)

	for _, c := range []struct {
		page   string
		mobile bool
	}{
		{"Search", true},
		{"Error", true},
		{"Upload", true},
		{"Arbitrage", false},
		{"Reverse", false},
		{"Global", false},
		{"", false},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
		pageVars := genPageNav(testSite, req, c.page, "")
		if pageVars.IsMobile != c.mobile {
			t.Errorf("%q on a phone: IsMobile %v, want %v", c.page, pageVars.IsMobile, c.mobile)
		}
		trimmed := !slices.ContainsFunc(pageVars.Nav, func(n NavElem) bool { return n.Name == "Arbitrage" })
		if trimmed != c.mobile {
			t.Errorf("%q on a phone: navbar trimmed %v, want %v", c.page, trimmed, c.mobile)
		}

		desktop := genPageNav(testSite, httptest.NewRequest(http.MethodGet, "/", nil), c.page, "")
		if desktop.IsMobile {
			t.Errorf("%q on a desktop is marked mobile", c.page)
		}
	}

	// A reader without the grant has no Arbitrage entry in their navbar, and
	// its BANned notice still keeps the desktop layout.
	withSigMode(t, true, true)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
	pageVars := genPageNav(testSite, req, "Arbitrage", "")
	if slices.ContainsFunc(pageVars.Nav, func(n NavElem) bool { return n.Name == "Arbitrage" }) {
		t.Fatal("a reader with no signature has Arbitrage in their navbar")
	}
	if pageVars.IsMobile {
		t.Error("Arbitrage's BANned notice on a phone is marked mobile")
	}
}

// A desktop-only page shows a phone the desktop menu, whose view switch
// names the view the toggle leads to from the reader's own view.
func TestDesktopOnlyMenuNamesTheViewTheToggleLeadsTo(t *testing.T) {
	withSigMode(t, true, false)
	const iPhone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"

	for _, c := range []struct {
		reader, cookie, agent, label, cookieAfter string
	}{
		{"mobile view", "true", "", "Switch to Desktop View", "false"},
		{"desktop view", "false", "", "Switch to Mobile View", "true"},
		{"a phone on auto-detect", "", iPhone, "Switch to Desktop View", "false"},
		{"a desktop on auto-detect", "", "", "Switch to Mobile View", "true"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/arbit", nil)
		toggle := httptest.NewRequest(http.MethodGet, "/toggle-mobile?redirect=%2Farbit", nil)
		for _, r := range []*http.Request{req, toggle} {
			if c.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "MobileView", Value: c.cookie})
			}
			if c.agent != "" {
				r.Header.Set("User-Agent", c.agent)
			}
		}

		pageVars := genPageNav(testSite, req, "Arbitrage", "")
		page := renderPage(t, "arbit.html", pageVars.IsMobile, pageVars)
		if !strings.Contains(page, c.label) {
			t.Errorf("%s: the menu does not say %q", c.reader, c.label)
		}

		w := httptest.NewRecorder()
		toggleMobileView(w, toggle)
		got := ""
		for _, ck := range w.Result().Cookies() {
			if ck.Name == "MobileView" {
				got = ck.Value
			}
		}
		if got != c.cookieAfter {
			t.Errorf("%s: %q sets MobileView=%q, want %q", c.reader, c.label, got, c.cookieAfter)
		}
	}
}

// The search page offers the alerts link on a phone as on a desktop: it
// asks whether the navbar offers Alerts, not whether the phone's trimmed
// navbar kept it.
func TestSearchOffersAlertsOnAPhone(t *testing.T) {
	withSigMode(t, true, false)
	s := newSite()
	s.alerts.SetStore(&alerts.Store{})

	saved := mobileEnabledPages
	t.Cleanup(func() { mobileEnabledPages = saved })
	mobileEnabledPages = slices.DeleteFunc(slices.Clone(saved), func(name string) bool { return name == "Alerts" })

	req := httptest.NewRequest(http.MethodGet, "/search", nil)
	req.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
	if readerAlertChannels(s, req) == "" {
		t.Error("a phone whose navbar leaves Alerts out gets no alerts link")
	}
}

// A phone's settings drawer lists the stores to sort by. The desktop page
// leaves them to its settings modal, which asks for its own.
func TestMobileSearchListsTheStores(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}
	withPrices(t,
		[]mtgban.Seller{mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "TCGMarket", Name: "TCG Market"})},
		[]mtgban.Vendor{mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom"})})

	req := httptest.NewRequest(http.MethodGet, "/search?q=Counterspell", nil)
	req.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
	w := httptest.NewRecorder()
	testSite.Search(w, req)
	for _, store := range []string{"TCGMarket", "CK"} {
		if !strings.Contains(w.Body.String(), `<option value="`+store+`">`) {
			t.Errorf("the phone's settings drawer does not list %s", store)
		}
	}
}

// The desktop search page builds no store lists: its settings modal asks for
// its own. A stub stands in for the page's template to print what it was given.
func TestSearchListsTheStoresOnlyForAPhone(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, false, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}
	withPrices(t,
		[]mtgban.Seller{mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "TCGMarket", Name: "TCG Market"})},
		[]mtgban.Vendor{mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom"})})
	prevCache := TemplateCache
	t.Cleanup(func() { TemplateCache = prevCache })
	stub := template.Must(template.New("search.html").Parse(`{{len .SellerKeys}} {{len .VendorKeys}}`))
	TemplateCache = map[string]*template.Template{"search.html": stub, "mobile/search.html": stub}

	for _, c := range []struct {
		reader string
		mobile bool
		want   string
	}{
		{"a desktop", false, "0 0"},
		{"a phone", true, "1 1"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/search?q=Counterspell", nil)
		if c.mobile {
			req.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
		}
		w := httptest.NewRecorder()
		testSite.Search(w, req)
		got := w.Body.String()
		if got != c.want {
			t.Errorf("%s: the page got %q store keys, want %q", c.reader, got, c.want)
		}
	}
}

// A phone's menu lists the Screener, the TCG Syp List and Upload: each
// renders in the mobile layout (the Syp list as phone cards), and none is
// desktop only.
func TestPhoneMenuListsTheResponsivePages(t *testing.T) {
	nav := filterNavForMobile([]NavElem{
		{Name: "Newspaper"}, {Name: "TCG Syp List"}, {Name: "Screener (Beta)"}, {Name: "Upload"}, {Name: "Arbitrage"},
	})
	var names []string
	for _, n := range nav {
		names = append(names, n.Name)
	}
	want := []string{"Newspaper", "TCG Syp List", "Screener (Beta)", "Upload"}
	if !slices.Equal(names, want) {
		t.Errorf("phone menu %v, want %v", names, want)
	}
	for _, name := range []string{"TCG Syp List", "Screener (Beta)", "Upload"} {
		if desktopOnly(name) {
			t.Errorf("%s is desktop only, so a phone menu link would leave the mobile view", name)
		}
	}
}

// A phone page that links to the settings opens them on its own tab, which
// takes the modal's shell, its scripts and the icons it draws.
func TestPhoneSettingsLinksOpenTheModal(t *testing.T) {
	for _, dir := range []string{"templates", "templates/mobile"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || strings.HasPrefix(name, "base") {
				continue
			}
			_, files := renderTemplateFiles(name, true)
			page := dir + "/" + name
			if !slices.Contains(files, page) {
				continue
			}
			body, err := os.ReadFile(page)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(body), `settings=1"`) && !slices.Contains(files, "templates/partials/settings-modal.html") {
				t.Errorf("%s links to the settings and carries no modal", page)
			}
		}
	}
	for _, name := range []string{"upload.html", "news.html", "sleep.html", "user.html"} {
		pv := PageVars{IsMobile: true, UserNav: &NavElem{}, User: &UserVars{}, SettingsTab: "the-tab"}
		page := renderPage(t, name, true, pv)
		for _, want := range []string{`id="settings-modal"`, `src="/js/settings-loader.js`, `src="/js/utils.js`, `src="/js/offline/offline-images-ui.js`, `src="/js/icons.js`, `BAN_SETTINGS = { tab: "the-tab" }`} {
			n := strings.Count(page, want)
			if n != 1 {
				t.Errorf("%s on a phone: %d of %s, want 1", name, n, want)
			}
		}
	}
}

// Upload has its settings on a phone and on a desktop, by a link of its own
// on the phone, where a desktop has the navbar's gear.
func TestUploadOnAPhoneKeepsItsSettings(t *testing.T) {
	results := PageVars{UploadVars: UploadVars{UploadEntries: []UploadEntry{{}}}}
	for _, c := range []struct {
		name   string
		mobile bool
		pv     PageVars
		links  int
	}{
		{"the form on a phone", true, PageVars{}, 1},
		{"the results on a phone", true, results, 1},
		{"the form on a desktop", false, PageVars{}, 0},
		{"the results on a desktop", false, results, 0},
	} {
		c.pv.IsMobile = c.mobile
		c.pv.UserNav = &NavElem{}
		page := renderPage(t, "upload.html", c.mobile, c.pv)
		for _, want := range []string{`id="settings-modal"`, `src="/js/settings-loader.js`, `src="/js/utils.js`} {
			n := strings.Count(page, want)
			if n != 1 {
				t.Errorf("%s: %d of %s, want 1", c.name, n, want)
			}
		}
		n := strings.Count(page, `class="upload-share-link upload-settings-link"`)
		if n != c.links {
			t.Errorf("%s: %d settings links, want %d", c.name, n, c.links)
		}
	}
}
