package main

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
)

func TestGenPageNavLabelsThePage(t *testing.T) {
	withSigMode(t, true, false)
	for _, c := range []struct{ target, tab, want string }{
		{"/", "Home", "home"},
		{"/search?q=bolt", "Search", "search"},
		{"/newspaper?page=syp", "Newspaper", "newspaper/syp"},
		{"/offline", "Offline", "offline"},
		{"/newspaper", "Error", ""},
		{"/wp-login.php", "Home", "other"},
	} {
		r := httptest.NewRequest(http.MethodGet, c.target, nil)
		pv := genPageNav(testSite, r, c.tab, "")
		if pv.MetricsPage != c.want {
			t.Errorf("%s as %s: MetricsPage = %q, want %q", c.target, c.tab, pv.MetricsPage, c.want)
		}
		if want := pageLabel(r.URL.Path, r.FormValue("page")); c.tab != "Error" && pv.MetricsPage != want {
			t.Errorf("%s: MetricsPage %q differs from the page hit's label %q", c.target, pv.MetricsPage, want)
		}
	}
	if got := genPageNav(testSite, nil, "Home", "").MetricsPage; got != "" {
		t.Errorf("no request: MetricsPage = %q, want empty", got)
	}
}

func TestGenPageNavSwitchesMetricsWithTheCounter(t *testing.T) {
	withSigMode(t, true, false)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if genPageNav(testSite, r, "Home", "").MetricsOn {
		t.Error("MetricsOn with no counter")
	}
	withFeatureCounter(t)
	if !genPageNav(testSite, r, "Home", "").MetricsOn {
		t.Error("MetricsOn is false with a counter running")
	}
}

// A binary with no commit renders no build, so the script sends no error rows.
func TestGenPageNavRendersNoBuildWithoutACommit(t *testing.T) {
	withSigMode(t, true, false)
	prevCommit, prevDev := BuildCommit, DevMode
	t.Cleanup(func() { BuildCommit, DevMode = prevCommit, prevDev })
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, dev := range []bool{false, true} {
		DevMode = dev
		BuildCommit = ""
		if got := genPageNav(testSite, r, "Home", "").MetricsBuild; got != "" {
			t.Errorf("dev=%v, no commit: MetricsBuild = %q, want empty", dev, got)
		}
		BuildCommit = strings.Repeat("0f", 20)
		if got := genPageNav(testSite, r, "Home", "").MetricsBuild; got != assetHash() || !strings.HasPrefix(got, BuildCommit) {
			t.Errorf("dev=%v: MetricsBuild = %q, want %q", dev, got, assetHash())
		}
	}
}

// Each base hands the script its flag before loading it, deferred.
func TestEveryBaseLoadsMetrics(t *testing.T) {
	for _, c := range []struct {
		tmpl   string
		mobile bool
	}{{"search.html", false}, {"home.html", false}, {"search.html", true}, {"home.html", true}} {
		pv := PageVars{UserNav: &NavElem{Short: "b"}, Hash: "abc", MetricsVars: MetricsVars{MetricsOn: true, MetricsBuild: "abc", MetricsPage: "search"}}
		page := renderPage(t, c.tmpl, c.mobile, pv)
		flag := strings.Index(page, `window.BAN_METRICS = {on: true, page: "search", build: "abc"};`)
		tag := strings.Index(page, `<script type="text/javascript" src="/js/metrics.js?hash=abc" defer></script>`)
		if flag < 0 || tag < 0 || flag > tag {
			t.Errorf("%s (mobile=%v): flag at %d, script at %d", c.tmpl, c.mobile, flag, tag)
		}
		if strings.Count(page, `src="/js/metrics.js?`) != 1 {
			t.Errorf("%s (mobile=%v): metrics.js is not loaded exactly once", c.tmpl, c.mobile)
		}
		pv.MetricsOn = false
		if off := renderPage(t, c.tmpl, c.mobile, pv); !strings.Contains(off, `window.BAN_METRICS = {on: false, page: "search", build: "abc"};`) {
			t.Errorf("%s (mobile=%v): the switch does not render off", c.tmpl, c.mobile)
		}
	}
}

// The label reaches the script through JS string escaping, never raw.
func TestMetricsPageIsEscapedInTheScript(t *testing.T) {
	const label = `a"b</script><b>`
	u := func(hex string) string { return `\` + "u00" + hex }
	want := `window.BAN_METRICS = {on: true, page: "a` + u("22") + "b" + u("3c") + `\/script` + u("3e") + u("3c") + "b" + u("3e") + `", build: "abc"};`
	for _, c := range []struct {
		tmpl   string
		mobile bool
	}{{"search.html", false}, {"home.html", false}, {"search.html", true}} {
		pv := PageVars{UserNav: &NavElem{Short: "b"}, Hash: "abc", MetricsVars: MetricsVars{MetricsOn: true, MetricsBuild: "abc", MetricsPage: label}}
		page := renderPage(t, c.tmpl, c.mobile, pv)
		if strings.Contains(page, label) {
			t.Errorf("%s (mobile=%v): the label is printed unescaped", c.tmpl, c.mobile)
		}
		if !strings.Contains(page, want) {
			t.Errorf("%s (mobile=%v): want %s", c.tmpl, c.mobile, want)
		}
	}
}

// No load is reported for a page that shows an error or sits in the chart's iframe.
func TestMetricsPageIsEmptyWhereNoPageWasShown(t *testing.T) {
	const empty = `window.BAN_METRICS = {on: true, page: "", build: "abc"};`
	const home = `window.BAN_METRICS = {on: true, page: "home", build: "abc"};`
	base := PageVars{UserNav: &NavElem{Short: "b"}, Hash: "abc", MetricsVars: MetricsVars{MetricsOn: true, MetricsBuild: "abc", MetricsPage: "home"}}
	withError, inModal := base, base
	withError.ErrorMessage = "Your session has expired"
	inModal.ModalMode = true
	for _, c := range []struct {
		name, tmpl string
		mobile     bool
		pv         PageVars
		want       string
	}{
		{"an error on base.html", "search.html", false, withError, empty},
		{"an error on the phone base", "search.html", true, withError, empty},
		{"an error on the landing page", "home.html", false, withError, empty},
		{"the landing page", "home.html", false, base, home},
		{"the iframe on base.html", "search.html", false, inModal, empty},
		{"the iframe on the landing page", "home.html", false, inModal, empty},
	} {
		if page := renderPage(t, c.tmpl, c.mobile, c.pv); !strings.Contains(page, c.want) {
			t.Errorf("%s: want %s", c.name, c.want)
		}
	}
}

// The shell is fetched with no cookies and still carries the instance's switch.
func TestOfflineShellCarriesTheMetricsFlag(t *testing.T) {
	withSigMode(t, true, false)
	withFeatureCounter(t)
	for _, mobile := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodGet, "/offline", nil)
		if mobile {
			r.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
		}
		w := httptest.NewRecorder()
		testSite.OfflinePage(w, r)
		body := w.Body.String()
		if !strings.Contains(body, `window.BAN_METRICS = {on: true, page: "offline", build: "`) || !strings.Contains(body, `src="/js/metrics.js?`) {
			t.Errorf("mobile=%v: the offline shell does not carry the metrics flag and script", mobile)
		}
	}
}

// renderPage runs one page the way the server does.
func renderPage(t *testing.T, name string, mobile bool, pv PageVars) string {
	t.Helper()
	baseName, files := renderTemplateFiles(name, mobile)
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatalf("parsing %s (mobile=%v): %v", name, mobile, err)
	}
	var b bytes.Buffer
	if err := tmpl.ExecuteTemplate(&b, baseName, pv); err != nil {
		t.Fatalf("rendering %s (mobile=%v): %v", name, mobile, err)
	}
	return b.String()
}

// loadedScript returns the js/ file a rendered page loads, failing the test
// when the page does not load it.
func loadedScript(t *testing.T, page, name string) string {
	t.Helper()
	if !strings.Contains(page, `src="/js/`+name+`?`) {
		t.Fatalf("the page does not load js/%s", name)
	}
	script, err := os.ReadFile("js/" + name)
	if err != nil {
		t.Fatalf("reading js/%s: %v", name, err)
	}
	return string(script)
}

// The card-corner rules key on the set a card belongs to, which cannot say
// "every card in this game". Yu-Gi-Oh needs that, so the body carries the game
// for CSS to select on - and it has to be on every base template, since a page
// rendered through one that lacks it would round its cards.
func TestBodyCarriesTheGame(t *testing.T) {
	prev := Config().Game
	t.Cleanup(func() { Config().Game = prev })

	for _, page := range []struct {
		name   string
		mobile bool
	}{
		{"search.html", false}, // base.html
		{"home.html", false},   // base-landing.html
		{"search.html", true},  // base-mobile.html
	} {
		for _, game := range []matcher.Game{"yugioh", DefaultGame} {
			Config().Game = game
			rendered := renderPage(t, page.name, page.mobile, PageVars{UserNav: &NavElem{Short: "b"}, IsMobile: page.mobile})

			body := rendered[strings.Index(rendered, "<body"):]
			body = body[:strings.Index(body, ">")+1]
			if want := `data-game="` + string(game) + `"`; !strings.Contains(body, want) {
				t.Errorf("%s (mobile=%v), game %q: body is %q, want it to carry %s",
					page.name, page.mobile, game, body, want)
			}
		}
	}
}

// listInputs are the hidden inputs a load form sends a whole list in.
var listInputs = regexp.MustCompile(`<input type="hidden" name="(?:c|sList|deck|json)"[^>]*>`)

// Every list a load button sends on the upload and arbit pages is one
// js/load-lists.js can rebuild from the rows left ticked: each names its
// format, and each row its place in the lists.
func TestLoadListsAreMarked(t *testing.T) {
	stubCartStores(t)
	entries := []OptimizedUploadEntry{{CardID: "card-a", Quantity: 2}}
	arbit := []mtgban.ArbitEntry{{
		CardID:         "card-a",
		InventoryEntry: mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1},
		Quantity:       2,
	}}

	upload := func(buylist bool, keys ...string) string {
		optimized := map[string][]OptimizedUploadEntry{}
		totals := map[string]float64{}
		for _, key := range keys {
			optimized[key] = entries
			totals[key] = 1
		}
		return renderUpload(t, PageVars{UploadVars: UploadVars{
			IsBuylist:       buylist,
			Optimized:       optimized,
			OptimizedKeys:   keys,
			OptimizedTotals: totals,
		}})
	}

	type page struct {
		out     string
		formats []string
	}
	pages := map[string]page{
		"upload retail":  {upload(false, "CK", "CSI", "TCGPlayer", "MP", "ABUScans"), []string{"ck", "csi", "tcg", "manapool", "cart"}},
		"upload buylist": {upload(true, "CK", "ABUGames"), []string{"ckbuylist", "cart"}},
	}
	for _, source := range []string{"CK", "CSI", "TCGPlayer", "MP", "ABUScans"} {
		out := renderArbit(t, PageVars{
			ScraperShort: source,
			UserNav:      &NavElem{Short: "beta"},
			Arb:          []Arbitrage{{Name: "CK", Key: "CK", Arbit: arbit}, {Name: "CSI", Key: "CSI", Arbit: arbit}},
		})
		pages["arbit "+source] = page{out: out}
	}

	var arbitAll strings.Builder
	for name, p := range pages {
		for _, input := range listInputs.FindAllString(p.out, -1) {
			if !strings.Contains(input, `data-load-list="`) {
				t.Errorf("%s: a list names no format: %s", name, input)
			}
		}
		for _, format := range p.formats {
			if !strings.Contains(p.out, `data-load-list="`+format+`"`) {
				t.Errorf("%s: no %s list", name, format)
			}
		}
		if !strings.Contains(p.out, `data-load-idx="0"`) {
			t.Errorf("%s: its rows carry no place in the lists", name)
		}
		if strings.HasPrefix(name, "arbit") {
			arbitAll.WriteString(p.out)
		}
	}
	for _, format := range []string{"ck", "csi", "tcg", "manapool", "ckbuylist", "cart"} {
		if !strings.Contains(arbitAll.String(), `data-load-list="`+format+`"`) {
			t.Errorf("arbit: no %s list", format)
		}
	}
	if !strings.Contains(arbitAll.String(), `data-load-items="301"`) {
		t.Error("arbit: a cart button carries no item ids")
	}
}

// TestMetaDescriptionActiveNav fills the meta tag from the active nav
// entry's subtitle, turned into a sentence.
func TestMetaDescriptionActiveNav(t *testing.T) {
	pv := PageVars{
		UserNav: &NavElem{Short: "b"},
		Nav: []NavElem{
			{Name: "Search", Description: "Find a card by name", Active: true},
		},
	}
	out := renderPage(t, "home.html", false, pv)
	want := `content="BAN Search: Find a card by name."`
	if !strings.Contains(out, want) {
		t.Fatalf("expected %q in rendered page, got:\n%s", want, out)
	}
}

// TestMetaDescriptionSiteLine falls back to the site's own line when the
// active nav entry has no subtitle.
func TestMetaDescriptionSiteLine(t *testing.T) {
	pv := PageVars{
		UserNav: &NavElem{Short: "b"},
		Nav: []NavElem{
			{Name: "Home", Active: true},
		},
	}
	out := renderPage(t, "home.html", false, pv)
	want := `content="Card prices and buylist offers from every major store, compared in one search."`
	if !strings.Contains(out, want) {
		t.Fatalf("expected %q in rendered page, got:\n%s", want, out)
	}
}

// TestMetaDescriptionCardPage keeps the embed text search.go produced for
// a card page, instead of the active nav entry's subtitle.
func TestMetaDescriptionCardPage(t *testing.T) {
	var pv PageVars
	pv.UserNav = &NavElem{Short: "b"}
	pv.Embed.Title = "Lightning Bolt"
	pv.Embed.Description = "Printed in many sets."
	out := renderPage(t, "search.html", false, pv)
	want := `content="Lightning Bolt prices across stores and buylists. Printed in many sets."`
	if !strings.Contains(out, want) {
		t.Fatalf("expected %q in rendered page, got:\n%s", want, out)
	}
}

// TestMetaDescriptionCardPageMobile keeps the same embed text on a phone
// card page, which renders through its own template.
func TestMetaDescriptionCardPageMobile(t *testing.T) {
	var pv PageVars
	pv.UserNav = &NavElem{Short: "b"}
	pv.IsMobile = true
	pv.Embed.Title = "Lightning Bolt"
	pv.Embed.Description = "Printed in many sets."
	out := renderPage(t, "search.html", true, pv)
	want := `content="Lightning Bolt prices across stores and buylists. Printed in many sets."`
	if !strings.Contains(out, want) {
		t.Fatalf("expected %q in rendered page, got:\n%s", want, out)
	}
}

// tierSig is a signature carrying one tier and nothing else that matters here.
func tierSig(tier string) string {
	v := url.Values{}
	v.Set("Expires", strconv.FormatInt(time.Now().AddDate(1, 0, 0).Unix(), 10))
	v.Set("UserEmail", "someone@example.com")
	v.Set("UserTier", tier)
	return base64.StdEncoding.EncodeToString([]byte(v.Encode()))
}

// The bar wears the tier of whoever is reading, so the tier has to reach the
// page - lowercased, since it is a CSS selector by the time it is used.
func TestPageNavCarriesTheTier(t *testing.T) {
	for _, tt := range []struct {
		sig, want string
	}{
		{tierSig("Vintage"), "vintage"},
		{tierSig("Pioneer"), "pioneer"},
		// A reader who is not signed in has no tier to wear.
		{"", ""},
	} {
		got := genPageNav(testSite, nil, "Search", tt.sig).UserTier
		if got != tt.want {
			t.Errorf("tier %q, want %q", got, tt.want)
		}
	}
}

// Both bars carry it, and neither draws anything for a reader without one.
func TestNavbarWearsTheTier(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		out := renderPage(t, "search.html", mobile, PageVars{
			UserNav: &NavElem{}, IsMobile: mobile, UserTier: "legacy",
		})
		if !strings.Contains(out, `data-tier="legacy"`) {
			t.Errorf("mobile=%v: the bar does not say which tier is reading", mobile)
		}

		out = renderPage(t, "search.html", mobile, PageVars{
			UserNav: &NavElem{}, IsMobile: mobile,
		})
		if strings.Contains(out, "data-tier") {
			t.Errorf("mobile=%v: a signed-out reader is given a tier", mobile)
		}
	}
}

// Every tier has its colour, and the wash is drawn per tier rather than for
// anything carrying the attribute - a tier named nowhere would otherwise wash
// the bar in whatever the fallback is.
func TestEveryPickedTierHasItsColour(t *testing.T) {
	for _, file := range []string{"css/navbar.css", "css/mobile.css"} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		css := string(body)

		for tier, tint := range map[string]string{
			"vintage": "155, 89, 182",
			"legacy":  "52, 152, 219",
			"modern":  "231, 76, 60",
			"pioneer": "26, 188, 156",
			// Not tiers the issue picked: nobody subscribes to them, and they
			// share gold from the same family the other four come from.
			"admin":     "241, 196, 15",
			"root":      "241, 196, 15",
			"mods":      "241, 196, 15",
			"lost boys": "241, 196, 15",
		} {
			var declared bool
			for _, line := range strings.Split(css, "\n") {
				if strings.Contains(line, `[data-tier="`+tier+`"]`) &&
					strings.Contains(line, "--tier-tint: "+tint) {
					declared = true
					break
				}
			}
			if !declared {
				t.Errorf("%s: %s is missing its colour", file, tier)
			}
		}

		// The gradient names its tiers; a bare [data-tier] would catch the rest.
		for _, line := range strings.Split(css, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "[data-tier] {" ||
				strings.HasSuffix(trimmed, " [data-tier] {") && strings.Contains(trimmed, "nav") {
				t.Errorf("%s: %q would tint a tier that has no colour", file, trimmed)
			}
		}
	}
}

// Both bars fill with one flat colour, every tier at one strength over the
// page background, so a tier looks the same in either view and the strip
// Safari paints above the page can copy the bar's colour (js/nightmode.js).
func TestBothBarsFillWithOneFlatTierColour(t *testing.T) {
	const fill = "background-color: color-mix(in srgb, rgb(var(--tier-tint)) 26%, var(--background));"
	for _, file := range []string{"css/navbar.css", "css/mobile.css"} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		css := string(body)

		if strings.Count(css, fill) != 1 {
			t.Errorf("%s: the tiers do not share the one flat fill", file)
		}
		if strings.Contains(css, "rgba(var(--tier-tint), 0)") {
			t.Errorf("%s: the tier still fades out across the bar", file)
		}
	}
}

// withNewspaperUUIDs installs a cache of n uuids for the duration of a test.
func withNewspaperUUIDs(t *testing.T, n int) {
	t.Helper()
	prev := newspaperUUIDsPtr.Load()
	t.Cleanup(func() { newspaperUUIDsPtr.Store(prev) })

	set := map[string]struct{}{}
	for i := 0; i < n; i++ {
		set[strconv.Itoa(i)] = struct{}{}
	}
	newspaperUUIDsPtr.Store(&set)
}

// Every newspaper page is built from the cached uuids, so with none the
// section is a stack of empty tables - a game with no newspaper data, or one
// whose database was never configured, should not be offered it at all.
func TestNewspaperHiddenWhenNothingCached(t *testing.T) {
	nav := ExtraNavs["Newspaper"]
	if nav.ShouldHide == nil {
		t.Fatal("the Newspaper section has no ShouldHide, so an empty cache cannot hide it")
	}

	withNewspaperUUIDs(t, 0)
	if !nav.ShouldHide(testSite) {
		t.Error("nothing cached, want the section hidden")
	}

	withNewspaperUUIDs(t, 3)
	if nav.ShouldHide(testSite) {
		t.Error("uuids cached, want the section shown")
	}
}

// The nav loop used to consult ShouldHide only for subpages, so a hidden
// section still rendered its own button.
func TestNavHonoursShouldHideOnASection(t *testing.T) {
	withSigMode(t, true, false)

	names := func() []string {
		var out []string
		for _, n := range genPageNav(testSite, nil, "Search", "").Nav {
			out = append(out, n.Name)
		}
		return out
	}

	withNewspaperUUIDs(t, 5)
	shown := names()
	if !contains(shown, "Newspaper") {
		t.Fatalf("precondition: Newspaper missing from %v", shown)
	}

	withNewspaperUUIDs(t, 0)
	hidden := names()
	if contains(hidden, "Newspaper") {
		t.Errorf("Newspaper still in the nav with nothing cached: %v", hidden)
	}
	// Its subpages go with it rather than dangling.
	for _, sub := range ExtraNavs["Newspaper"].SubPages {
		if contains(hidden, sub.Name) {
			t.Errorf("subpage %q outlived its hidden section", sub.Name)
		}
	}
	// And nothing else was dropped along the way: what disappeared is exactly
	// the section plus whichever of its subpages had been showing (some hide
	// themselves for their own reasons).
	gone := map[string]bool{}
	for _, name := range shown {
		if !contains(hidden, name) {
			gone[name] = true
		}
	}
	expected := map[string]bool{"Newspaper": true}
	for _, sub := range ExtraNavs["Newspaper"].SubPages {
		if contains(shown, sub.Name) {
			expected[sub.Name] = true
		}
	}
	for name := range gone {
		if !expected[name] {
			t.Errorf("%q disappeared and should not have", name)
		}
	}
	for name := range expected {
		if !gone[name] {
			t.Errorf("%q should have disappeared with its section", name)
		}
	}
}

func contains(all []string, want string) bool {
	for _, s := range all {
		if strings.EqualFold(s, want) {
			return true
		}
	}
	return false
}

var _ = time.Now

// The scripts that gate on the signature cookie read two flags off <html>
// instead. Every page carries them, taken from the cookie the request came
// with and neither verified nor checked for expiry, as the scripts' own
// test of the cookie was.
func TestHTMLCarriesTheScriptFlags(t *testing.T) {
	signingEnabled(t, true)
	offline := url.Values{"UserEmail": {"reader@example.com"}, "SearchOfflineMode": {"true"}}

	for _, c := range []struct {
		name              string
		cookie            string
		signedIn, offline bool
	}{
		{"no cookie", "", false, false},
		{"a signature without the flag", signedAs(t, url.Values{"UserEmail": {"reader@example.com"}}, time.Now().Add(time.Hour)), true, false},
		{"a signature with the flag", signedAs(t, offline, time.Now().Add(time.Hour)), true, true},
		{"an expired signature with the flag", signedAs(t, offline, time.Now().Add(-time.Hour)), true, true},
		{"a cookie that is not a signature", "x", true, false},
	} {
		for _, page := range []struct {
			name    string
			handler http.HandlerFunc
		}{
			{"home", testSite.Home},
			{"offline", testSite.OfflinePage},
		} {
			for _, mobile := range []bool{false, true} {
				// Neither page is behind the signing check: the flags come
				// from the request alone
				handler := noSigning(page.handler)
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.AddCookie(&http.Cookie{Name: "MobileView", Value: strconv.FormatBool(mobile)})
				if c.cookie != "" {
					req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: c.cookie})
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("%s, %s (mobile=%v): status %d", c.name, page.name, mobile, rec.Code)
				}

				rendered := rec.Body.String()
				root := rendered[strings.Index(rendered, "<html"):]
				root = root[:strings.Index(root, ">")+1]
				body := rendered[strings.Index(rendered, "<body"):]
				body = body[:strings.Index(body, ">")+1]
				for attr, want := range map[string]bool{"data-signed-in": c.signedIn, "data-offline-mode": c.offline} {
					if got := attr + `="` + strconv.FormatBool(want) + `"`; !strings.Contains(root, got) {
						t.Errorf("%s, %s (mobile=%v): <html> is %q, want it to carry %s", c.name, page.name, mobile, root, got)
					}
					if strings.Contains(body, attr) {
						t.Errorf("%s, %s (mobile=%v): <body> is %q, want it free of %s", c.name, page.name, mobile, body, attr)
					}
				}
			}
		}
	}
}
