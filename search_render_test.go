package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/suggest"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
	"github.com/mtgban/mtgban-website/observability"
)

// track is the attribute run a tracked control ends its opening tag with.
func track(name, value, scope string) string {
	s := `data-track="` + name + `"`
	if value != "" {
		s += ` data-track-value="` + value + `"`
	}
	if scope != "" {
		s += ` data-track-scope="` + scope + `"`
	}
	return s
}

// wantTracks fails for each attribute run that does not occur exactly n times.
func wantTracks(t *testing.T, page, out string, want map[string]int) {
	t.Helper()
	for attr, n := range want {
		if got := strings.Count(out, attr); got != n {
			t.Errorf("%s: %s occurs %d times, want %d", page, attr, got, n)
		}
	}
}

var (
	markedTag = regexp.MustCompile(`<[a-zA-Z][^>]*\bdata-track(?:-value|-scope)?="[^>]*>`)
	trackAttr = regexp.MustCompile(`\bdata-track(-value|-scope)?="([^"]*)"`)
)

// closedTrackSet fails for each value or scope in out outside its name's
// registered set, with no store shorthand among them.
func closedTrackSet(t *testing.T, page, out string) {
	t.Helper()
	for _, p := range trackSetProblems(out, nil) {
		t.Errorf("%s: %s", page, p)
	}
}

// trackSetProblems lists each marked tag in out whose name, value or scope the registry refuses.
func trackSetProblems(out string, stores []string) []string {
	var problems []string
	for _, tag := range markedTag.FindAllString(out, -1) {
		attrs := map[string]string{}
		for _, m := range trackAttr.FindAllStringSubmatch(tag, -1) {
			attrs[m[1]] = m[2]
		}
		name, ok := attrs[""]
		n, found := observability.Lookup(name)
		if !ok || !found {
			problems = append(problems, tag+" carries no registered name")
			continue
		}
		if v, ok := attrs["-value"]; ok && !trackValueAllowed(n, v, stores) {
			problems = append(problems, fmt.Sprintf("%s value %q is outside its registered set", name, v))
		}
		if s, ok := attrs["-scope"]; ok && !trackScopeAllowed(n, s, stores) {
			problems = append(problems, fmt.Sprintf("%s scope %q is outside its registered set", name, s))
		}
	}
	return problems
}

// The closed set refuses what the registry does not list, and passes what it does.
func TestTrackSetProblems(t *testing.T) {
	good := `<a data-track="ui.row.store" data-track-value="CK" data-track-scope="seller"><b data-track="ui.home" data-track-value="random">`
	if p := trackSetProblems(good, []string{"CK"}); len(p) != 0 {
		t.Errorf("listed values flagged: %q", p)
	}
	for _, bad := range []string{
		`<a data-track="ui.home" data-track-value="zzquery">`,
		`<a data-track="ui.row.store" data-track-value="ZZ" data-track-scope="seller">`,
		`<a data-track="ui.row.store" data-track-value="CK" data-track-scope="zz">`,
		`<a data-track="ui.sealed.toc" data-track-value="ZZA">`,
		`<a data-track-value="open">`,
	} {
		if p := trackSetProblems(bad, []string{"CK"}); len(p) != 1 {
			t.Errorf("%s: want one problem, got %q", bad, p)
		}
	}
}

func trackValueAllowed(n observability.Name, v string, stores []string) bool {
	switch n.Values {
	case observability.ValueNone:
		return v == ""
	case observability.ValueEnum, observability.ValueBucket:
		return slices.Contains(n.Enum, v)
	case observability.ValueFlag:
		return v == "on" || v == "off"
	case observability.ValueStore:
		return v == "other" || slices.Contains(stores, v)
	}
	return false
}

func trackScopeAllowed(n observability.Name, s string, stores []string) bool {
	switch n.Scope {
	case observability.ScopeEnum:
		return slices.Contains(n.Scopes, s)
	case observability.ScopeStore:
		return slices.Contains(stores, s)
	}
	return false
}

// noTrackText fails when a marker is not on the page, or appears in any data-track attribute of out.
func noTrackText(t *testing.T, page, out string, markers ...string) {
	t.Helper()
	for _, marker := range markers {
		if !strings.Contains(strings.ToLower(out), strings.ToLower(marker)) {
			t.Errorf("%s: %q is not on the page, so its absence proves nothing", page, marker)
		}
	}
	for _, m := range trackAttr.FindAllStringSubmatch(out, -1) {
		for _, marker := range markers {
			if strings.Contains(strings.ToLower(m[2]), strings.ToLower(marker)) {
				t.Errorf("%s: %q reached a count attribute: %s", page, marker, m[0])
			}
		}
	}
}

// trackPage is one card, not sealed, with everything a result header can show.
func trackPage() PageVars {
	const id = "card"
	return PageVars{
		UserNav:     &NavElem{Short: "b"},
		PatreonIDs:  map[string]string{"ban": "client"},
		HasVelocity: true,
		ShowUpsell:  true,
		CanAlerts:   true,
		Metadata: cardMetadata{id: {
			UUID: id, ChartID: id, Name: "A Card", SetCode: "TST", Edition: "Test Set", Date: "2020-01-02",
			Treatments: []string{"galaxyfoil"}, PromoTypes: []string{"showcase"},
			PromoLabels:  map[string]string{"galaxyfoil": "Galaxy Foil", "showcase": "Showcase"},
			SourceSealed: []string{"box"}, TCGId: "1",
			DeckboxURL: "https://example.test/d", CKRestockURL: "https://example.test/r", ScryfallURL: "https://example.test/s",
			VelocityRow: VelocityRow{Velocity: "1.2"},
		}},
		SearchVars: SearchVars{
			SearchRan: true, SearchQuery: "a card", AllKeys: []string{id},
			CondKeys:     []mtgban.Condition{"INDEX", "NM", "SP"},
			FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{},
			FoundVendors: map[string]map[mtgban.Condition][]SearchEntry{},
			CanRawRecord: true, HasAvailable: true,
		},
	}
}

// A seller that ships only at home carries a lock beside its flag, or alone
// for a US store, which has no flag; the same store's buylist carries none.
func TestDomesticOnlySellerLock(t *testing.T) {
	pv := trackPage()
	pv.FoundSellers["card"] = map[mtgban.Condition][]SearchEntry{"NM": {
		{ScraperName: "Home CA", Shorthand: "ZZCA", URL: "https://example.test/ca", Price: 1, Quantity: 1, Country: "🇨🇦", DomesticOnly: true},
		{ScraperName: "Home US", Shorthand: "ZZUS", URL: "https://example.test/us", Price: 1, Quantity: 1, DomesticOnly: true},
		{ScraperName: "Abroad", Shorthand: "ZZEU", URL: "https://example.test/eu", Price: 1, Quantity: 1, Country: "🇪🇺"},
	}}
	pv.FoundVendors["card"] = map[mtgban.Condition][]SearchEntry{"NM": {
		{ScraperName: "Home CA", Shorthand: "ZZCA", URL: "https://example.test/ca", Price: 1, Quantity: 1, Country: "🇨🇦"},
	}}
	out := renderPage(t, "search.html", false, pv)

	const lock = ` <span class="store-domestic" role="img" aria-label="Only ships domestically" title="Only ships domestically">🔒</span></a>`
	for _, want := range []string{`Home CA <span class="store-flag">🇨🇦</span>` + lock, `Home US ` + lock} {
		if !strings.Contains(out, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if got := strings.Count(out, `class="store-domestic"`); got != 2 {
		t.Errorf("%d locks drawn, want 2", got)
	}
}

func TestResultHeaderTracks(t *testing.T) {
	desktop := renderPage(t, "search.html", false, trackPage())
	want := map[string]int{
		track("ui.result.link", "set_icon", ""):          1,
		track("ui.result.link", "name", ""):              1,
		track("ui.result.link", "treatment", ""):         1,
		track("ui.result.link", "set_title", ""):         1,
		track("ui.result.link", "found_in_products", ""): 1,
		track("ui.result.link", "promo_type", ""):        1,
		track("ui.result.icon_menu", "open", ""):         1,
		track("ui.result.image", "focus_search", ""):     1,
	}
	for _, v := range []string{"admin_raw", "find_in_sealed", "copy_name", "deckbox", "ck_restock",
		"scryfall", "tcg_inventory", "chart_view", "view_image", "star_add", "pack_add", "pack_take", "bell"} {
		want[track("ui.result.icon", v, "header")] = 1
	}
	want[`data-track-scope="menu"`] = 0 // the kebab moves icons there at click time
	wantTracks(t, "desktop", desktop, want)

	mv := trackPage()
	mv.IsMobile = true
	mobile := renderPage(t, "search.html", true, mv)
	want = map[string]int{
		track("ui.result.link", "treatment", ""):       1,
		track("ui.result.link", "promo_type", ""):      1,
		track("ui.result.link", "name", ""):            1,
		track("ui.result.icon_menu", "open", ""):       1,
		track("ui.result.image", "reveal_warning", ""): 0, // no warning on this card
	}
	for _, v := range []string{"star_add", "pack_add", "pack_take", "chart_view"} {
		want[track("ui.result.icon", v, "header")] = 1
	}
	for _, v := range []string{"star_add", "pack_add", "pack_take", "bell", "chart_view", "find_in_sealed",
		"copy_name", "deckbox", "ck_restock", "scryfall", "tcg_inventory"} {
		want[track("ui.result.icon", v, "menu")] = 1
	}
	wantTracks(t, "mobile", mobile, want)

	// The landscape image counts only where tapping it reveals a warning.
	mv.Metadata["card"] = withWarning(mv.Metadata["card"])
	wantTracks(t, "mobile warning", renderPage(t, "search.html", true, mv), map[string]int{
		track("ui.result.image", "reveal_warning", ""): 1,
	})
}

func withWarning(c GenericCard) GenericCard {
	c.HasContentWarning = true
	return c
}

// The sealed-only icons and the two chart roster links.
func TestSealedAndRosterIconsTrack(t *testing.T) {
	sealed := func(mobile bool) PageVars {
		v := trackPage()
		v.IsMobile = mobile
		c := v.Metadata["card"]
		c.Sealed, c.Booster, c.HasDeck = true, true, true
		v.Metadata["card"] = c
		return v
	}
	for _, c := range []struct {
		mobile bool
		scope  string
	}{{false, "header"}, {true, "menu"}} {
		out := renderPage(t, "search.html", c.mobile, sealed(c.mobile))
		want := map[string]int{track("ui.result.icon", "find_in_sealed", c.scope): 0}
		for _, v := range []string{"unpack", "decklist_tcg", "decklist_mkm", "contents"} {
			want[track("ui.result.icon", v, c.scope)] = 1
		}
		wantTracks(t, "sealed "+c.scope, out, want)
	}

	v := trackPage()
	v.ChartIDsCSV, v.ChartIDs = "other", []string{"other"}
	wantTracks(t, "roster without the card", renderPage(t, "search.html", false, v), map[string]int{
		track("ui.result.icon", "chart_add", "header"):  1,
		track("ui.result.icon", "chart_view", "header"): 0,
	})
	v.ChartIDsCSV, v.ChartIDs = "card,other", []string{"card", "other"}
	wantTracks(t, "roster with the card", renderPage(t, "search.html", false, v), map[string]int{
		track("ui.result.icon", "chart_remove", "header"): 1,
	})

	// The sole card on a chart shows a static glyph, which is not a control.
	v.ChartIDsCSV, v.ChartIDs = "card", []string{"card"}
	out := renderPage(t, "search.html", false, v)
	if i := strings.Index(out, `title="The only card on this chart"`); i < 0 {
		t.Error("the sole-card glyph is not rendered")
	} else if tag := out[strings.LastIndex(out[:i], "<"):i]; strings.Contains(tag, "data-track") {
		t.Errorf("the sole-card glyph is tracked: %s", tag)
	}
}

// The grid carries a tile per result and opens as the cookie says; one card
// or a charted page has rows only.
func TestImageGrid(t *testing.T) {
	page := func(view string) PageVars {
		v := trackPage()
		v.AllKeys = []string{"card", "card"}
		v.ResultsView = view
		v.FoundSellers["card"] = map[mtgban.Condition][]SearchEntry{"NM": {{Shorthand: "TCGLow", Price: 12.5, URL: "https://example.test/s"}}}
		return v
	}
	for _, view := range []string{"rows", "grid"} {
		out := renderPage(t, "search.html", false, page(view))
		wantTracks(t, view, out, map[string]int{
			track("ui.result.link", "tile", ""):              2,
			track("ui.search.grid", "", ""):                  1,
			`<div class="search-results" data-view="` + view: 1,
			`<span>Retail</span> $ 12.50`:                    2,
			`<span>Buylist</span>`:                           0,
			`/js/search-grid.js`:                             1,
		})
		for _, p := range trackSetProblems(out, []string{"TCGLow"}) {
			t.Errorf("%s: %s", view, p)
		}
	}

	// A preferred store's price goes ahead of the best one, a side at a time
	preferred := page("grid")
	preferred.PreferredAsks = map[string]*SearchEntry{"card": {ScraperName: "Card Kingdom", Price: 15}}
	out := renderPage(t, "search.html", false, preferred)
	wantTracks(t, "preferred", out, map[string]int{
		`title="Card Kingdom"><span>Retail</span> $ 15.00`: 2,
		`<span>Retail</span> $ 12.50`:                      0,
		`<span>Buylist</span>`:                             0,
	})

	one, chart, modal := page("grid"), page("grid"), page("grid")
	one.AllKeys = one.AllKeys[:1]
	chart.ChartID = "card"
	modal.ModalMode = true
	for name, v := range map[string]PageVars{"one card": one, "chart": chart, "modal": modal} {
		out := renderPage(t, "search.html", false, v)
		wantTracks(t, name, out, map[string]int{`class="result-tile"`: 0, `data-view=`: 0, `gridToggle`: 0, `search-grid.js`: 0})
	}
}

func TestSortBarTracks(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		v := trackPage()
		v.IsMobile = mobile
		v.SearchSort = "retail"
		v.AlphaSort = "hybrid"
		v.TotalUnique = 1
		v.CanVelocity = false
		v.Contents = &ContentsViews{Product: "A Box", Mode: "variable", All: "a", Fixed: "b", Variable: "c"}
		out := renderPage(t, "search.html", mobile, v)
		want := map[string]int{
			track("ui.search.sort", "chrono", "sort"):          1,
			track("ui.search.sort", "alpha", "sort"):           1,
			track("ui.search.sort", "number", "sort"):          1,
			track("ui.search.sort", "retail", "reverse"):       1,
			track("ui.search.sort", "buylist", "sort"):         1,
			track("ui.search.sort", "odds", "sort"):            1,
			track("ui.search.sort", "velocity", "sort"):        0,
			track("ui.search.sort_locked", "velocity", ""):     1,
			track("ui.search.contents_mode", "everything", ""): 1,
			track("ui.search.contents_mode", "fixed", ""):      1,
			track("ui.search.contents_mode", "variable", ""):   1,
			`data-track-value="hybrid"`:                        0,
		}
		if mobile {
			want[`data-track="ui.search.chart_top"`] = 0
		}
		wantTracks(t, fmt.Sprintf("mobile=%v", mobile), out, want)
	}
}

// With no sort chosen the chronological pill is the active one.
func TestDefaultSortIsReversedByItsOwnPill(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		v := trackPage()
		v.IsMobile = mobile
		v.TotalUnique = 1
		v.CanVelocity = true
		wantTracks(t, fmt.Sprintf("mobile=%v", mobile), renderPage(t, "search.html", mobile, v), map[string]int{
			track("ui.search.sort", "chrono", "reverse"): 1,
			track("ui.search.sort", "chrono", "sort"):    0,
			track("ui.search.sort", "velocity", "sort"):  1,
			`data-track="ui.search.sort_locked"`:         0,
			`data-track="ui.search.contents_mode"`:       0, // no product, no contents row
			track("ui.search.sort", "retail", "reverse"): 0,
		})
	}
}

func TestSidebarTracks(t *testing.T) {
	v := trackPage()
	v.CanShowAll = true
	v.Alternative, v.AltEtchedID = "x", "y"
	v.StocksURL = "https://example.test/m"
	v.CanDownloadCSV = true
	v.CardHashes = []string{"card"}
	v.AllKeys = []string{"card", "card2"}
	v.Metadata["card2"] = GenericCard{UUID: "card2", ChartID: "card2", Name: "B Card", SetCode: "TST"}
	want := map[string]int{
		track("ui.search.chart_top", "", ""): 1,
	}
	for _, l := range []string{"show_all_versions", "switch_foil", "switch_etched", "mtgstocks"} {
		want[track("ui.sidebar.link", l, "")] = 1
	}
	for _, e := range []string{"retail", "buylist", "list"} {
		want[track("ui.sidebar.export", e, "")] = 1
	}
	for _, u := range []string{"retail", "buylist"} {
		want[track("ui.sidebar.upload", u, "")] = 1
	}
	out := renderPage(t, "search.html", false, v)
	wantTracks(t, "desktop", out, want)
	// The Available In toggle counts by script, not by a mark.
	if i := strings.Index(out, `id="productsToggle"`); i < 0 {
		t.Error("the products toggle is not rendered")
	} else if tag := out[strings.LastIndex(out[:i], "<") : i+strings.Index(out[i:], ">")]; strings.Contains(tag, "data-track") {
		t.Errorf("the products toggle is marked: %s", tag)
	}
}

// rowsPage is trackPage with offers: a store with a link, a fallback row with a link and no
// shorthand, a row with no link, and a locked row, on both sides.
func rowsPage() PageVars {
	v := trackPage()
	rows := func() []SearchEntry {
		return []SearchEntry{
			{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 5, Credit: 4, URL: "https://example.test/ck"},
			{ScraperName: "TCGplayer", URL: "https://example.test/tcg", NoQuantity: true},
			{ScraperName: "No Link Games", Shorthand: "NL", Price: 4},
			{ScraperName: "Gated", Shorthand: "GT", Locked: true},
		}
	}
	v.FoundSellers["card"] = map[mtgban.Condition][]SearchEntry{"NM": rows()}
	v.FoundVendors["card"] = map[mtgban.Condition][]SearchEntry{"NM": rows()}
	return v
}

func TestRowStoreTracks(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		v := rowsPage()
		v.IsMobile = mobile
		out := renderPage(t, "search.html", mobile, v)
		wantTracks(t, fmt.Sprintf("mobile=%v", mobile), out, map[string]int{
			track("ui.row.store", "CK", "seller"):    1,
			track("ui.row.store", "CK", "buyer"):     1,
			track("ui.row.store", "other", "seller"): 1,
			track("ui.row.store", "other", "buyer"):  1,
			`data-track="ui.row.store"`:              4, // the row with no link and the locked row have none
			`data-track-value="NL"`:                  0,
			`data-track-value="GT"`:                  0,
			`data-track-value="TCGplayer"`:           0, // a display name is never a value
			`data-track-value="Card Kingdom"`:        0,
			track("ui.row.locked", "join", ""):       2,
			track("ui.row.locked", "login", ""):      2,
		})
	}

	// The sealed index rows sit in a grid of their own on desktop, and on mobile in the INDEX group.
	for _, mobile := range []bool{false, true} {
		v := rowsPage()
		v.IsMobile = mobile
		c := v.Metadata["card"]
		c.Sealed = true
		v.Metadata["card"] = c
		v.FoundSellers["card"]["INDEX"] = []SearchEntry{{ScraperName: "TCG (Low / Market)", Shorthand: "TCGLow", Price: 9, URL: "https://example.test/i"}}
		wantTracks(t, fmt.Sprintf("sealed mobile=%v", mobile), renderPage(t, "search.html", mobile, v), map[string]int{
			track("ui.row.store", "TCGLow", "seller"): 1,
		})
	}
}

func TestRowControlsTrack(t *testing.T) {
	v := rowsPage()
	v.CanVelocity = false
	wantTracks(t, "desktop", renderPage(t, "search.html", false, v), map[string]int{
		track("ui.row.locked", "velocity_upsell", ""): 1,
	})

	pages := []struct {
		at   Pagination
		want map[string]int
	}{
		{Pagination{CurrentIndex: 2, TotalIndex: 3, PrevIndex: 1, NextIndex: 3}, map[string]int{
			track("ui.search.pager", "first", ""): 1, track("ui.search.pager", "prev", ""): 1,
			track("ui.search.pager", "next", ""): 1, track("ui.search.pager", "last", ""): 1,
		}},
		{Pagination{CurrentIndex: 1, TotalIndex: 3, NextIndex: 2}, map[string]int{
			track("ui.search.pager", "first", ""): 0, track("ui.search.pager", "prev", ""): 0,
			track("ui.search.pager", "next", ""): 1, track("ui.search.pager", "last", ""): 1,
		}},
	}
	for _, mobile := range []bool{false, true} {
		for _, p := range pages {
			v := rowsPage()
			v.IsMobile = mobile
			v.Pagination = p.at
			wantTracks(t, fmt.Sprintf("pager %d mobile=%v", p.at.CurrentIndex, mobile), renderPage(t, "search.html", mobile, v), p.want)
		}
	}

	v = rowsPage()
	v.IsMobile = true
	v.CanVelocity = false
	wantTracks(t, "mobile", renderPage(t, "search.html", true, v), map[string]int{
		track("ui.cards.pane", "sellers", "tap"):      1,
		track("ui.cards.pane", "buyers", "tap"):       1,
		track("ui.row.locked", "velocity_upsell", ""): 1,
	})
	// The phone drawer's Join link shows only while the listing priority is locked.
	wantTracks(t, "mobile drawer unlocked", renderPage(t, "search.html", true, v), map[string]int{
		track("ui.row.locked", "listing_priority", ""): 0,
	})
	v.ListingLocked = true
	wantTracks(t, "mobile drawer locked", renderPage(t, "search.html", true, v), map[string]int{
		track("ui.row.locked", "listing_priority", ""): 1,
	})
}

func TestEmptyResultSuggestionsTrack(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		v := trackPage()
		v.IsMobile = mobile
		v.AllKeys = nil
		v.SearchScope = "f:foil"
		v.SearchStore = searchStore{"Shop", "SHOP"}
		v.DidYouMean = []string{"bolt"}
		v.AltSearches = []suggest.AltSearch{{Label: "x", Query: "y"}}
		v.PopularSearches = []PopularSearch{{Label: "p", URL: "/search?q=p"}}
		want := map[string]int{
			track("ui.search.suggestion", "unpin_scope", ""):  1,
			track("ui.search.suggestion", "any_store", ""):    1,
			track("ui.search.suggestion", "did_you_mean", ""): 1,
			track("ui.search.suggestion", "try_one_of", ""):   1,
			track("ui.search.suggestion", "popular", ""):      1,
		}
		if mobile {
			want[track("ui.search.suggestion", "popular", "")] = 0
		}
		wantTracks(t, fmt.Sprintf("mobile=%v", mobile), renderPage(t, "search.html", mobile, v), want)
	}
}

// A tap the header's own handler never sees must not be counted as the header's.
func TestStopPropagationControlsAreTracked(t *testing.T) {
	v := rowsPage()
	v.IsMobile = true
	out := renderPage(t, "search.html", true, v)
	tags := regexp.MustCompile(`<[a-z]+ [^>]*event\.stopPropagation\(\)[^>]*>`).FindAllString(out, -1)
	if len(tags) == 0 {
		t.Fatal("no control stops propagation: the pattern no longer reads the page")
	}
	for _, tag := range tags {
		if !strings.Contains(tag, `data-track="`) {
			t.Errorf("stops propagation with no data-track of its own: %s", tag)
		}
	}
}

// mobileOf is v on the mobile templates.
func mobileOf(v PageVars) PageVars {
	v.IsMobile = true
	return v
}

// modalOf is v inside the chart's "Add card" iframe.
func modalOf(v PageVars) PageVars {
	v.ModalMode = true
	return v
}

func TestSearchBarsTrack(t *testing.T) {
	scoped := func(v PageVars) PageVars { v.CanScope = true; return v }
	for _, c := range []struct {
		page, tmpl string
		mobile     bool
		vars       PageVars
		want       map[string]int
	}{
		{"desktop results", "search.html", false, scoped(trackPage()), map[string]int{
			track("ui.searchbar.submit", "nav", ""): 1,
			`data-track="ui.scope.clear"`:           1,
		}},
		{"desktop home", "home.html", false, PageVars{UserNav: &NavElem{Short: "b"}}, map[string]int{
			track("ui.searchbar.submit", "home", ""): 1,
		}},
		{"mobile home", "home.html", true, PageVars{UserNav: &NavElem{Short: "b"}, IsMobile: true}, map[string]int{
			track("ui.searchbar.submit", "home", ""): 1,
			track("ui.searchbar.submit", "nav", ""):  1,
		}},
		{"mobile results", "search.html", true, scoped(mobileOf(trackPage())), map[string]int{
			track("ui.searchbar.submit", "results", ""): 1,
			track("ui.searchbar.submit", "nav", ""):     1,
			`data-track="ui.scope.clear"`:               1,
			`data-track="ui.mfilter.open"`:              2,
		}},
		{"desktop landing", "search.html", false, PageVars{UserNav: &NavElem{Short: "b"}}, map[string]int{
			track("ui.search.landing_random", "card", ""): 1,
		}},
		{"mobile landing", "search.html", true, PageVars{UserNav: &NavElem{Short: "b"}, IsMobile: true}, map[string]int{
			track("ui.searchbar.submit", "landing", ""):   1,
			track("ui.search.landing_random", "card", ""): 1,
			`data-track="ui.mfilter.open"`:                1, // the navbar's; the page has no sheet to open
		}},
		{"mobile sealed landing", "search.html", true, PageVars{UserNav: &NavElem{Short: "b"}, IsMobile: true, SearchVars: SearchVars{EditionSort: []string{"Boxes"}}}, map[string]int{
			track("ui.searchbar.submit", "landing", ""): 1,
			`data-track="ui.mfilter.open"`:              1, // its own button opens the category sheet
		}},
		{"the chart modal's home", "home.html", false, modalOf(PageVars{UserNav: &NavElem{Short: "b"}}), map[string]int{
			track("ui.searchbar.submit", "modal", ""): 1,
			track("ui.searchbar.submit", "home", ""):  0,
			track("ui.searchbar.submit", "nav", ""):   0, // the iframe has no navbar
		}},
	} {
		wantTracks(t, c.page, renderPage(t, c.tmpl, c.mobile, c.vars), c.want)
	}
}

// applyFilters is a page function no render test runs.
func TestMobileFilterApplyIsCounted(t *testing.T) {
	src, err := os.ReadFile("js/mobile-search.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `BAN.track('ui.mfilter.apply', setVal && finish ? 'both' : setVal ? 'set' : finish ? 'finish' : 'none')`) {
		t.Error("applyFilters does not count what it applied")
	}
}

func TestChartControlsTrack(t *testing.T) {
	v := trackPage()
	v.ChartID = "card"
	v.ChartIDs = []string{"card"}
	v.ChartIDsCSV = "card"
	v.MaxChartCards = 10
	v.MaxLookbackDays = 3650
	v.AxisLabels = []string{"2026-01-01"}
	v.Datasets = []Dataset{{}}
	out := renderPage(t, "search.html", false, v)
	wantTracks(t, "desktop chart", out, map[string]int{
		`data-track="ui.chart.download"`:              1,
		track("ui.chart.add_modal", "open", ""):       1,
		track("ui.chart.add_modal", "new_search", ""): 1,
		track("ui.chart.add_modal", "commit", ""):     1,
		track("ui.chart.add_modal", "close", ""):      0, // closeChartAddModal counts every way it closes
	})
	if !strings.Contains(out, `src="/js/search-track.js?`) {
		t.Error("the chart page does not load search-track.js, which counts roster links")
	}

	// A full chart draws its Add card as a span, which opens nothing.
	v.MaxChartCards = 1
	wantTracks(t, "full chart", renderPage(t, "search.html", false, v), map[string]int{
		`data-track="ui.chart.add_modal"`: 2,
	})

	m := trackPage()
	m.IsMobile = true
	wantTracks(t, "mobile drawer", renderPage(t, "search.html", true, m), map[string]int{
		`data-track="ui.mchart.reset_zoom"`: 1,
	})
}

func TestSealedIndexTracks(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		v := PageVars{UserNav: &NavElem{Short: "b"}, IsMobile: mobile, SearchVars: SearchVars{
			IsSealed:    true,
			EditionSort: []string{"Zzcategory"},
			EditionList: map[string][]EditionEntry{"Zzcategory": {{Name: "Zzname A", Code: "ZZA"}, {Name: "Zzname B", Code: "ZZB"}}},
		}}
		page := fmt.Sprintf("mobile=%v", mobile)
		out := renderPage(t, "search.html", mobile, v)
		wantTracks(t, page, out, map[string]int{
			`data-track="ui.sealed.toc"`:                    1,
			`data-track="ui.sealed.edition"`:                2,
			track("ui.search.landing_random", "sealed", ""): 1,
		})
		closedTrackSet(t, page, out)
		noTrackText(t, page, out, "Zzcategory", "Zzname A", "ZZA")
	}
}

func TestEditionsPageTracks(t *testing.T) {
	edition := FlatEditionEntry{
		EditionEntry: EditionEntry{Name: "Zzname", Code: "ZZC", Rarities: []string{"rare"}},
		Finishes:     []FinishOption{{Query: "zzfinish", Label: "Zzlabel"}},
		ColorHex:     []ColorEntry{{Name: "zzcolor", Hex: "#ffffff"}},
	}
	for _, c := range []struct {
		mobile bool
		file   string
	}{{false, "templates/sets.html"}, {true, "templates/mobile/sets.html"}} {
		v := PageVars{UserNav: &NavElem{Short: "b"}, IsMobile: c.mobile, SearchVars: SearchVars{FlatEditions: []FlatEditionEntry{edition}}}
		out := renderPage(t, "sets.html", c.mobile, v)
		wantTracks(t, c.file, out, map[string]int{
			track("ui.sets", "set", ""):        1,
			track("ui.sets", "finish_tag", ""): 1,
			track("ui.sets", "color_tag", ""):  1,
			track("ui.sets", "rarity_tag", ""): 1,
		})
		closedTrackSet(t, c.file, out)
		noTrackText(t, c.file, out, "Zzname", "ZZC", "zzfinish", "Zzlabel", "zzcolor", "rare")
		src, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		wantTracks(t, c.file+" source", string(src), map[string]int{
			`BAN.track('ui.sets', 'expand')`:      1,
			`BAN.track('ui.sets', 'filter_used')`: 1,
			`{once: true}`:                        1,
		})
	}
}

func TestHomeTracks(t *testing.T) {
	home := PageVars{
		UserNav: &NavElem{Short: "b"},
		Nav:     []NavElem{{Name: "Home", Link: "/"}, {Name: "Zztool", Short: "Zs", Link: "/zzlink"}, {Name: "Account", Link: "/user"}},
		PopularSearches: []PopularSearch{
			{Label: "zzlabel one", URL: "/search?q=zzone", ImageURL: "/img/zza.jpg"},
			{Label: "zzlabel two", URL: "/search?q=zztwo", ImageURL: "/img/zzb.jpg"},
		},
		MetricsVars: MetricsVars{MetricsPage: "home"},
	}
	desktop := renderPage(t, "home.html", false, home)
	wantTracks(t, "desktop", desktop, map[string]int{
		track("ui.home", "tool_tile", ""):                                         1,
		track("ui.home", "popular_card", ""):                                      4, // the strip is drawn twice for its loop
		track("ui.home", "random", ""):                                            1,
		`data-track="ui.home"`:                                                    6,
		track("ui.nav.link", "account", ""):                                       1,
		track("ui.nav.link", "guide", ""):                                         1,
		track("ui.nav.link", "discord", ""):                                       1,
		track("ui.account", "logout", ""):                                         1,
		`BAN.track('ui.home', collapsed ? 'popular_collapse' : 'popular_expand')`: 1,
	})
	closedTrackSet(t, "desktop", desktop)
	noTrackText(t, "desktop", desktop, "zzlabel", "zzone", "zza.jpg", "Zztool", "Zs", "zzlink")
	// Signed out: the blurb's links and the footer's log in; the noscript twin cannot count.
	out := home
	out.PatreonLogin = true
	out.PatreonIDs = map[string]string{"zzref": "zzid"}
	signedOut := renderPage(t, "home.html", false, out)
	wantTracks(t, "signed out", signedOut, map[string]int{
		track("ui.home", "random", ""):    2, // the action button and the blurb's link
		track("ui.home", "sets", ""):      1,
		track("ui.home", "sealed", ""):    1,
		track("ui.account", "login", ""):  1,
		track("ui.account", "logout", ""): 0,
	})
	closedTrackSet(t, "signed out", signedOut)
	noTrackText(t, "signed out", signedOut, "zzref", "zzid")
	signedOutMobile := renderPage(t, "home.html", true, mobileOf(out))
	wantTracks(t, "signed out, mobile", signedOutMobile, map[string]int{
		track("ui.account", "login", ""): 1,
		`data-track-value="sets"`:        0,
	})
	wantTracks(t, "modal", renderPage(t, "home.html", false, modalOf(home)), map[string]int{
		track("ui.home", "tool_tile", ""):    0,
		track("ui.home", "popular_card", ""): 0,
		track("ui.home", "random", ""):       0,
		`data-track="ui.home"`:               0,
		`data-track="ui.nav.link"`:           0,
		`data-track="ui.account"`:            0,
	})
	mobile := renderPage(t, "home.html", true, mobileOf(home))
	wantTracks(t, "mobile", mobile, map[string]int{
		track("ui.home", "tool_tile", ""):                                                        1,
		track("ui.home", "popular_card", ""):                                                     0,
		`data-track-value="random"`:                                                              0,
		track("ui.account", "logout", ""):                                                        1,
		`title="Account" data-track="ui.nav.link" data-track-value="account"`:                    1,
		`title="Guide" data-track="ui.nav.link" data-track-value="guide"`:                        1,
		`login-btn discord" href="/discord" data-track="ui.nav.link" data-track-value="discord"`: 1,
	})
	closedTrackSet(t, "mobile", mobile)
	// A refusal borrows the template with no page label; a home error sends no load either.
	refused, withError := home, home
	refused.MetricsPage = ""
	refused.ErrorMessage = "Unauthorized"
	withError.ErrorMessage = "Your session has expired"
	for _, c := range []struct {
		name string
		pv   PageVars
	}{{"refusal", refused}, {"refusal, mobile", mobileOf(refused)}, {"home error", withError}, {"home error, mobile", mobileOf(withError)}} {
		wantTracks(t, c.name, renderPage(t, "home.html", c.pv.IsMobile, c.pv), map[string]int{
			`data-track="ui.home"`:                          0,
			`BAN.track('ui.home'`:                           0,
			`data-track="ui.account"`:                       0,
			`title="Account" data-track`:                    0,
			`title="Guide" data-track`:                      0,
			`login-btn discord" href="/discord" data-track`: 0,
		})
	}
}

func TestSearchResultHoverAndInitialArt(t *testing.T) {
	out := renderPage(t, "search.html", false, sealedPage(nil))

	if !strings.Contains(out, `data-hover="`) {
		t.Error("result header lacks data-hover")
	}
	if strings.Contains(out, "onmouseenter=") {
		t.Error("inline hover handler still rendered")
	}
	if !strings.Contains(loadedScript(t, out, "search-sidebar.js"), "__sidebarCardKey") {
		t.Error("search sidebar hover handler does not deduplicate the current result")
	}
}

// TestSearchResultHoverPayloadIsScalarsOnly checks that the HTML the hover
// panels need (printings, products) travels as a per-result <template>
// rather than as text in data-hover, which only carries the eight scalars.
func TestSearchResultHoverPayloadIsScalarsOnly(t *testing.T) {
	page := sealedPage(nil)
	page.AllKeys = []string{"first", "second"}
	page.Metadata = map[string]GenericCard{
		"first":  {Name: "First Product", SetCode: "ONE", Sealed: true},
		"second": {Name: "Second Product", SetCode: "TWO", Sealed: true},
	}
	out := renderPage(t, "search.html", false, page)

	args := firstHoverArgs(t, out)
	if len(args) != 8 {
		t.Errorf("data-hover has %d elements, want 8 (the HTML panels moved to a <template>): %v", len(args), args)
	}

	const marker = `data-hover="`
	for rest := out; ; {
		start := strings.Index(rest, marker)
		if start < 0 {
			break
		}
		rest = rest[start+len(marker):]
		end := strings.Index(rest, `"`)
		if end < 0 {
			t.Fatal("data-hover attribute has no closing quote")
		}
		if strings.Contains(html.UnescapeString(rest[:end]), "<") {
			t.Errorf("data-hover carries HTML: %s", rest[:end])
		}
		rest = rest[end:]
	}

	if want, got := 2, strings.Count(out, `<template class="result-hover">`); got != want {
		t.Errorf("rendered %d <template class=\"result-hover\"> blocks, want %d (one per result)", got, want)
	}
	if want, got := 2, strings.Count(out, `class="hover-printings"`); got != want {
		t.Errorf("rendered %d .hover-printings divs, want %d", got, want)
	}

	// Two results with one printings row send it once, and both name it.
	page.Printings = printingRows{Of: map[string]int{"first": 0, "second": 0}, Rows: []string{`<a class="printing-symbol">ONE</a>`}}
	out = renderPage(t, "search.html", false, page)
	if want, got := 1, strings.Count(out, `<template id="printings-row-0"><a class="printing-symbol">ONE</a></template>`); got != want {
		t.Errorf("rendered the shared row %d times, want %d", got, want)
	}
	if want, got := 2, strings.Count(out, `<div class="hover-printings" data-row="0"></div>`); got != want {
		t.Errorf("%d results name row 0, want %d", got, want)
	}
	if want, got := 2, strings.Count(out, `class="hover-products"`); got != want {
		t.Errorf("rendered %d .hover-products divs, want %d", got, want)
	}
}

// firstHoverArgs returns the parsed data-hover payload of the first result
// header in a rendered page: the eight scalars data-hover carries, in
// hover_args's call order (src, isFoil, isEtched, setCode, hasWarning,
// productsCount, releaseDate, cardName).
func firstHoverArgs(t *testing.T, out string) []any {
	t.Helper()
	const marker = `data-hover="`
	start := strings.Index(out, marker)
	if start < 0 {
		t.Fatal("rendered search page has no data-hover payload")
	}
	rest := out[start+len(marker):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		t.Fatal("data-hover attribute has no closing quote")
	}
	raw := html.UnescapeString(rest[:end])
	var args []any
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		t.Fatalf("data-hover is not valid JSON: %v (%s)", err, raw)
	}
	return args
}

// TestSearchResultHoverProductsRenderAsUnescapedHTML pins that
// GenericCard.Products reaches the template through trusted_html, not
// plain {{...}} escaping: swapping one for the other would turn the "<a"
// below into "&lt;a" and this test would catch it.
func TestSearchResultHoverProductsRenderAsUnescapedHTML(t *testing.T) {
	page := sealedPage(nil)
	page.Metadata = map[string]GenericCard{
		"prod": {Name: "A Sealed Thing", Sealed: true, SetCode: "TST", Products: `<a href="/sealed?q=x">Linked Product</a>`},
	}

	out := renderPage(t, "search.html", false, page)

	if !strings.Contains(out, `<div class="hover-products"><a href="/sealed?q=x">Linked Product</a></div>`) {
		t.Errorf("Products HTML was not rendered unescaped inside the template:\n%s", out)
	}
}

func TestSearchInitialArtKeepsFirstResultMetadata(t *testing.T) {
	page := sealedPage(nil)
	page.AllKeys = []string{"first", "second"}
	page.Metadata = map[string]GenericCard{
		"first":  {Name: "First Product", SetCode: "ONE", Date: "2020-01-02", Sealed: true},
		"second": {Name: "Second Product", SetCode: "TWO", Sealed: true, FullImageURL: "second.jpg", Foil: true},
	}

	out := renderPage(t, "search.html", false, page)
	args := firstHoverArgs(t, out)
	// [src, isFoil, isEtched, setCode, hasWarning, productsCount, releaseDate, cardName]
	if args[3] != "ONE" || args[6] != "2020-01-02" || args[7] != "First Product" {
		t.Errorf("first result's hover payload used the wrong metadata: %v", args)
	}
	if args[3] == "TWO" || args[1] == true || args[7] == "Second Product" {
		t.Errorf("first result's hover payload leaked the second result's metadata: %v", args)
	}
}

// TestSearchResultProductsKeepOddsMarkup checks the odds span survives the
// template: Products is trusted HTML in the result's hover template.
func TestSearchResultProductsKeepOddsMarkup(t *testing.T) {
	page := sealedPage(nil)
	page.AllKeys = []string{"first"}
	page.Metadata = map[string]GenericCard{
		"first": {
			Name:        "Some Card",
			SetCode:     "ONE",
			Products:    `<h4><a href=/sealed?q=abc>Some Box <span class="product-odds">1 in 12</span></a></h4>`,
			NumProducts: 1,
		},
	}
	out := renderPage(t, "search.html", false, page)

	want := `<div class="hover-products"><h4><a href=/sealed?q=abc>Some Box <span class="product-odds">1 in 12</span></a></h4></div>`
	if !strings.Contains(out, want) {
		t.Errorf("rendered page lacks the odds span unescaped; want %s", want)
	}
	css, err := os.ReadFile("css/search.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".sidebar-products-list .product-odds") {
		t.Error("search.css has no .sidebar-products-list .product-odds rule")
	}
}

// orderInBar reports where each of the three controls sits in the rendered
// bar. A control that is missing comes back as -1, which fails the ordering
// below rather than passing it by accident.
func orderInBar(out string) (boxAt, goAt, clearAt int) {
	return strings.Index(out, `id="nav-scopebox"`),
		strings.Index(out, `id="nav-scope-go"`),
		strings.Index(out, `id="nav-scope-clear"`)
}

// GO belongs between the box and CLEAR: the one that acts on what was typed,
// then the one that throws it away. Drawn on every surface that draws the bar
// at all - the desktop navbar, and both of the mobile page's own copies.
func TestScopeGoSitsBetweenTheBoxAndClear(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mobile   bool
		pageVars PageVars
	}{
		{"desktop navbar", false, PageVars{}},
		{"mobile, before a search", true, PageVars{}},
		// SearchRan is what puts the mobile page on its results surface,
		// which draws a bar of its own - so this reaches the second copy
		// rather than rendering the first one twice.
		{"mobile, over results", true, PageVars{SearchVars: SearchVars{SearchRan: true, SearchQuery: "bolt"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.pageVars.UserNav = &NavElem{Short: "b"}
			tc.pageVars.CanScope = true

			out := renderPage(t, "search.html", tc.mobile, tc.pageVars)
			boxAt, goAt, clearAt := orderInBar(out)

			if boxAt < 0 || goAt < 0 || clearAt < 0 {
				t.Fatalf("the bar is missing a control: box=%d go=%d clear=%d", boxAt, goAt, clearAt)
			}
			if !(boxAt < goAt && goAt < clearAt) {
				t.Errorf("the controls run box=%d go=%d clear=%d, want GO between the other two",
					boxAt, goAt, clearAt)
			}
		})
	}
}

// The bar is drawn only where a search can be run from it, so the button it
// gained is drawn on the same terms rather than on its own.
func TestScopeGoIsDrawnOnlyWithTheBar(t *testing.T) {
	out := renderPage(t, "search.html", false, PageVars{UserNav: &NavElem{Short: "b"}})

	if strings.Contains(out, `id="nav-scope-go"`) {
		t.Error("the GO button is drawn on a page that has no pinned bar to run")
	}
}

// A did-you-mean for the pinned bar links to the corrected bar and names it.
func TestDidYouMeanLinksTheRekeyedScope(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		v := PageVars{UserNav: &NavElem{Short: "b"}, Metadata: map[string]GenericCard{}}
		v.CanScope, v.SearchRan = true, true
		v.Notices = []string{NoResultsMessage}
		v.SearchQuery, v.SearchScope = "Ornithopter", "is:arn"
		v.DidYouMean, v.DidYouMeanScope = []string{"Ornithopter"}, "s:arn"
		out := renderPage(t, "search.html", mobile, v)
		for _, want := range []string{`<a href="?q=Ornithopter&scope=s%3aarn"`, `>Ornithopter s:arn</a>?`} {
			if !strings.Contains(out, want) {
				t.Errorf("mobile=%v: page is missing %s", mobile, want)
			}
		}
	}
}

// A pinned set filter naming no set leaves every result up, and the page
// offers the bar that narrows them.
func TestDidYouMeanOverResults(t *testing.T) {
	skipWithoutDatastore(t)
	readyToRender(t)
	for _, mobile := range []bool{false, true} {
		for scope, want := range map[string]bool{"s:borderless": true, "is:borderless": false, "s:zzq": false} {
			r := httptest.NewRequest(http.MethodGet, "/search?q=Lightning+Bolt&scope="+scope, nil)
			if mobile {
				r.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
			}
			w := httptest.NewRecorder()
			testSite.Search(w, r)
			if got := strings.Contains(w.Body.String(), `<a href="?q=Lightning%20Bolt&scope=is%3aborderless"`); got != want {
				t.Errorf("mobile=%v: pinned %s: link shown %v, want %v", mobile, scope, got, want)
			}
		}
	}
}

// An empty bar stays out of every url the page draws: no bare scope= on
// the links, and a disabled field so the search form does not send one.
func TestEmptyScopeStaysOutOfTheURL(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		for _, scope := range []string{"", "f:foil"} {
			out := renderPage(t, "search.html", mobile, PageVars{
				UserNav:  &NavElem{Short: "b"},
				Metadata: map[string]GenericCard{},
				SearchVars: SearchVars{
					Notices:     []string{NoCardsMessage},
					CanScope:    true,
					SearchRan:   true,
					SearchQuery: "s:M19 bolt",
					SearchScope: scope,
					DidYouMean:  []string{"Lightning Bolt"},
					AltSearches: []suggest.AltSearch{{Query: "bolt", Label: "without s:M19"}},
				},
			})

			links := strings.Count(out, "&scope=") + strings.Count(out, "&amp;scope=") + strings.Count(out, "?scope=")
			disabled := strings.Contains(out, `name="scope" value="" disabled`)
			if scope == "" && (links > 0 || !disabled) {
				t.Errorf("mobile=%v: an empty bar left %d scope links, field disabled %v", mobile, links, disabled)
			}
			if scope != "" && (links == 0 || disabled) {
				t.Errorf("mobile=%v: %s left %d scope links, field disabled %v", mobile, scope, links, disabled)
			}
		}
	}
}

// TestSearchLoadsTheRowReaderBeforeFavorites pins the script order both
// layouts rely on: favorites.js and backpack.js read rows through
// window.CardRow.
func TestSearchLoadsTheRowReaderBeforeFavorites(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		page := renderPage(t, "search.html", mobile, PageVars{UserNav: &NavElem{Short: "b"}})
		reader := strings.Index(page, `src="/js/card-row.js?`)
		for _, script := range []string{"favorites.js", "backpack.js"} {
			at := strings.Index(page, `src="/js/`+script+`?`)
			if reader < 0 || at < 0 || reader > at {
				t.Errorf("mobile=%v: card-row at %d, %s at %d", mobile, reader, script, at)
			}
		}
	}
}

// TestSearchCarriesTheBackpack pins what search hands the backpack in both
// layouts.
func TestSearchCarriesTheBackpack(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		page := renderPage(t, "search.html", mobile, PageVars{UserNav: &NavElem{Short: "b"}})
		for _, want := range []string{`id="nav-backpack"`, `id="nav-backpack-count"`, `/js/backpack.js?`, `/css/backpack.css?`} {
			if !strings.Contains(page, want) {
				t.Errorf("mobile=%v: page is missing %s", mobile, want)
			}
		}
		if !strings.Contains(page, `aria-controls="backpack-panel" aria-expanded="false">`) {
			t.Errorf("mobile=%v: the navbar button is not visible as served", mobile)
		}
	}
	for _, mobile := range []bool{false, true} {
		for _, can := range []bool{false, true} {
			pv := PageVars{UserNav: &NavElem{Short: "b"}, CanUpload: can}
			page := renderPage(t, "search.html", mobile, pv)
			want := `window.BAN_BACKPACK = {canUpload: ` + strconv.FormatBool(can) + `};`
			gate := strings.Index(page, want)
			if gate < 0 || gate > strings.Index(page, `src="/js/backpack.js?`) {
				t.Errorf("mobile=%v: %s is missing or after backpack.js", mobile, want)
			}
		}
	}
	for tmpl, wants := range map[string][]string{
		"templates/search.html":        {`class="pack-btn"`},
		"templates/mobile/search.html": {`m-pack-btn pack-btn`, `m-actions-pack`},
	} {
		src, err := os.ReadFile(tmpl)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range append(wants, `addToBackpack(this)`, `takeFromBackpack(this)`) {
			if !strings.Contains(string(src), want) {
				t.Errorf("%s is missing %s", tmpl, want)
			}
		}
	}
}

// TestEveryPageWithANavbarLoadsTheBackpack sweeps each page's sources in both
// layouts: the button is served visible, its script and sheet load once, and
// so does each script it needs, since a sync script running twice would sync
// twice. NoBackpack leaves them out at render, for the shell test below.
func TestEveryPageWithANavbarLoadsTheBackpack(t *testing.T) {
	pages, err := filepath.Glob("templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range pages {
		for _, mobile := range []bool{false, true} {
			name := filepath.Base(path)
			if strings.HasPrefix(name, "base") {
				continue // the layouts themselves, not pages
			}
			baseName, files := renderTemplateFiles(name, mobile)
			if strings.HasSuffix(baseName, "base-landing.html") {
				continue // draws no navbar
			}
			var src strings.Builder
			for _, file := range files {
				body, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				src.Write(body)
			}
			for _, want := range []string{
				`src="/js/list-storage.js?`, `src="/js/user-state.js?`, `src="/js/confirm-dialog.js?`,
				`src="/js/backpack.js?`, `href="/css/backpack.css?`, `id="nav-backpack"`,
			} {
				if got := strings.Count(src.String(), want); got != 1 {
					t.Errorf("%s (mobile=%v): %s appears %d times, want 1", name, mobile, want, got)
				}
			}
			if strings.Contains(src.String(), `aria-expanded="false" hidden`) {
				t.Errorf("%s (mobile=%v): the navbar button is hidden as served", name, mobile)
			}
		}
	}
}

// TestPagesSayWhetherTheBackpackMaySendToUpload reads the grant the navbar
// reads, on any page rather than search's alone.
func TestPagesSayWhetherTheBackpackMaySendToUpload(t *testing.T) {
	oldCheck := SigCheck
	SigCheck = true
	t.Cleanup(func() { SigCheck = oldCheck })

	for _, tc := range []struct {
		name string
		sig  string
		want bool
	}{
		{"signed out", "", false},
		{"without the grant", testSig(map[string]string{"Search": "true"}), false},
		{"with the grant", testSig(map[string]string{"Upload": "true"}), true},
	} {
		r := httptest.NewRequest(http.MethodGet, "/guide", nil)
		if got := genPageNav(testSite, r, "Guide", tc.sig).CanUpload; got != tc.want {
			t.Errorf("%s: CanUpload = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestOfflineShellHasNoBackpack pins the page the service worker precaches
// without cookies, in both layouts: a backpack edited on it would not sync.
func TestOfflineShellHasNoBackpack(t *testing.T) {
	oldDev := DevMode
	DevMode = true
	t.Cleanup(func() { DevMode = oldDev })

	for _, mobile := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodGet, "/offline", nil)
		if mobile {
			r.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
		}
		page := httptest.NewRecorder()
		testSite.OfflinePage(page, r)
		body := page.Body.String()
		if !strings.Contains(body, "offline-page") || strings.Contains(body, `class="light-theme mobile`) != mobile {
			t.Fatalf("mobile=%v: the offline shell did not render in that layout", mobile)
		}
		for _, gone := range []string{`id="nav-backpack"`, `/js/backpack.js?`, `/css/backpack.css?`, `/js/user-state.js?`, `/js/list-storage.js?`, `/js/confirm-dialog.js?`, `window.BAN_BACKPACK = `} {
			if strings.Contains(body, gone) {
				t.Errorf("mobile=%v: the offline shell carries %s", mobile, gone)
			}
		}
	}
}

// TestUploadHandsTheBackpackItsResults pins what backpack.js reads on Upload:
// the ids a hashes POST priced, and null on a page without results.
func TestUploadHandsTheBackpackItsResults(t *testing.T) {
	rows := []UploadEntry{{CardID: "a"}, {CardID: "b"}}
	for _, tc := range []struct {
		name string
		pv   PageVars
		want string
	}{
		{"the bare form", PageVars{}, `priced: null`},
		{"a POST that failed", PageVars{WarningMessage: "No card list arrived with that request"}, `priced: null`},
		{"a file's results", PageVars{UploadVars: UploadVars{UploadEntries: rows}}, `priced: null`},
		{"the backpack's results", PageVars{CardHashes: []string{"a", "b"}, UploadVars: UploadVars{UploadEntries: rows}}, `priced: ["a","b"]`},
	} {
		tc.pv.UserNav = &NavElem{Short: "b"}
		tc.pv.Metadata = map[string]GenericCard{"a": {}, "b": {}}
		page := renderPage(t, "upload.html", false, tc.pv)
		want := `window.BAN_BACKPACK = {canUpload: true, ` + tc.want + `};`
		gate := strings.Index(page, want)
		if gate < 0 || gate > strings.Index(page, `src="/js/backpack.js?`) {
			t.Errorf("%s: %s is missing or after backpack.js", tc.name, want)
		}
		if !strings.Contains(page, `/css/backpack.css?`) {
			t.Errorf("%s: the page does not load backpack.css", tc.name)
		}
	}
}

// A Direct price is judged against TCG Market's price for the same card on
// the same page: under twice the market it carries no warning, over it it
// does.
func TestDirectPriceWarnsOnlyOverTwiceTheMarket(t *testing.T) {
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Fine", "1"}, {"Fixture Off", "2"}})
	market, direct := mtgban.InventoryRecord{}, mtgban.InventoryRecord{}
	for _, id := range []string{"FIXTUREA-1", "FIXTUREA-2"} {
		market.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 10, Quantity: 1, URL: "u"})
	}
	direct.Add("FIXTUREA-1", &mtgban.InventoryEntry{Conditions: "NM", Price: 15, Quantity: 1, URL: "u"})
	direct.Add("FIXTUREA-2", &mtgban.InventoryEntry{Conditions: "NM", Price: 25, Quantity: 1, URL: "u"})
	s := fixtureSite(t, b, []mtgban.Seller{
		mtgban.NewSellerFromInventory(market, mtgban.ScraperInfo{Name: "TCG Market", Shorthand: "TCGMarket"}),
		mtgban.NewSellerFromInventory(direct, mtgban.ScraperInfo{Name: "TCG Direct", Shorthand: "TCGDirect"}),
	}, nil)

	for _, tc := range []struct {
		id   string
		warn bool
	}{
		{"FIXTUREA-1", false},
		{"FIXTUREA-2", true},
	} {
		rec := httptest.NewRecorder()
		s.Search(rec, httptest.NewRequest(http.MethodGet, "/search?q="+tc.id, nil))
		page := rec.Body.String()
		if !strings.Contains(page, "TCG Direct") {
			t.Fatalf("%s: the Direct row is not on the page", tc.id)
		}
		if got := strings.Contains(page, "price-warn"); got != tc.warn {
			t.Errorf("%s: Direct price flagged = %v, want %v", tc.id, got, tc.warn)
		}
	}
}

// A retail price shows one tooltip: the market warning where it has one, or
// else what it costs in store credit.
func TestRetailPriceCarriesOneTooltip(t *testing.T) {
	// No TCGMarket price, so every Direct price of a dollar or more looks off.
	var none []mtgban.Seller
	withPrices(t, none, currentPrices().vendors)

	const id = "card"
	out := renderPage(t, "search.html", false, PageVars{
		UserNav: &NavElem{Short: "b"},
		SearchVars: SearchVars{
			SearchRan: true,
			AllKeys:   []string{id},
			CondKeys:  []mtgban.Condition{"NM"},
			FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{
				id: {"NM": {
					{ScraperName: "TCG Direct", Shorthand: "TCGDirect", Price: 5, Credit: 4},
					{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 5, Credit: 3.85},
				}},
			},
			FoundVendors: map[string]map[mtgban.Condition][]SearchEntry{id: {}},
			SearchQuery:  "a card",
		},
		Metadata: map[string]GenericCard{id: {Name: "A Card", SetCode: "TST"}},
	})

	if !strings.Contains(out, `title="Price looks off: TCG Market has no price for it.
This price: $ 5.00
TCG Market: none" data-tip="**Price looks off**: TCG Market has no price for it.
|This price|$ 5.00
|TCG Market|none"`) {
		t.Fatal("the Direct price does not look off")
	}
	if strings.Contains(out, "paid with credit: $ 4.00") {
		t.Error("the price that looks off carries its credit title as well")
	}
	if !strings.Contains(out, `title="Equivalent price if paid with credit: $ 3.85"`) {
		t.Error("a price that looks fine lost its credit title")
	}
}

// TestDirectPriceWarning tables a flagged price beside TCG Market's, and
// says so where TCG Market has none.
func TestDirectPriceWarning(t *testing.T) {
	for _, tc := range []struct {
		price, market float64
		want          string
	}{
		{23934.02, 483.56, "**Price looks off**: over twice TCG Market.\n|This price|$ 23934.02\n|TCG Market|$ 483.56"},
		{5, 0, "**Price looks off**: TCG Market has no price for it.\n|This price|$ 5.00\n|TCG Market|none"},
	} {
		if got := directPriceWarning(currency.Display{}, tc.price, tc.market); got != tc.want {
			t.Errorf("%.2f against %.2f:\n%s\nwant:\n%s", tc.price, tc.market, got, tc.want)
		}
	}
}

// A buylist offer that looks off stays red, though it reaches the P90 that
// turns any other offer green.
func TestBuylistPriceThatLooksOffIsNotBest(t *testing.T) {
	var none []mtgban.Seller
	withPrices(t, none, currentPrices().vendors)

	const id = "card"
	pv := PageVars{
		UserNav: &NavElem{Short: "b"},
		SearchVars: SearchVars{
			SearchRan:    true,
			AllKeys:      []string{id},
			CondKeys:     []mtgban.Condition{"NM"},
			FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{id: {}},
			FoundVendors: map[string]map[mtgban.Condition][]SearchEntry{
				id: {"NM": {
					{ScraperName: "TCG Direct", Shorthand: "TCGDirectNet", Price: 5},
					{ScraperName: "ABU Games", Shorthand: "ABU", Price: 5},
				}},
			},
			SearchQuery: "a card",
		},
		Metadata: map[string]GenericCard{id: {Name: "A Card", SetCode: "TST", GoodBuylist: 4}},
	}

	out := renderPage(t, "search.html", false, pv)
	if strings.Count(out, `class="price price-warn"`) != 1 {
		t.Error("the Direct offer is not flagged on its own")
	}
	if strings.Count(out, "price-best") != 1 {
		t.Error("want only the offer that looks fine green")
	}

	pv.IsMobile = true
	if n := strings.Count(renderPage(t, "search.html", true, pv), "price-best"); n != 1 {
		t.Errorf("mobile: %d offers green, want only the one that looks fine", n)
	}
}

// An adjusted retail price carries one two-line tooltip and is marked.
func TestAdjustedRetailPriceTooltip(t *testing.T) {
	var none []mtgban.Seller
	withPrices(t, none, currentPrices().vendors)

	const id = "card"
	out := renderPage(t, "search.html", false, PageVars{
		UserNav: &NavElem{Short: "b"},
		SearchVars: SearchVars{
			SearchRan: true,
			AllKeys:   []string{id},
			CondKeys:  []mtgban.Condition{"NM"},
			FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{
				id: {"NM": {
					{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 8, Credit: 6.4, OrigPrice: 10, DiscountPct: 20},
					{ScraperName: "Star City Games", Shorthand: "SCG", Price: 9, OrigPrice: 10, DiscountPct: 10},
					{ScraperName: "TCGplayer", Shorthand: "TCG", Price: 9.5},
					{ScraperName: "TCG Direct", Shorthand: "TCGDirect", Price: 4.5, OrigPrice: 5, DiscountPct: 10},
				}},
			},
			FoundVendors: map[string]map[mtgban.Condition][]SearchEntry{id: {"NM": {
				{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 5, Credit: 3.25, MarketCredit: 2.6, OrigCredit: 6.5},
				{ScraperName: "Star City Games", Shorthand: "SCG", Price: 5.5, Credit: 6},
			}}},
			SearchQuery: "a card",
		},
		Metadata: map[string]GenericCard{id: {Name: "A Card", SetCode: "TST"}},
	})

	if !strings.Contains(out, `class="price price-adjusted" title="Equivalent price if paid with credit: $ 6.40
Store price $ 10.00, your 20% discount applied"`) {
		t.Error("the discounted CK price does not carry the credit and store-price lines in one title")
	}
	if !strings.Contains(out, `class="price price-adjusted" title="Store price $ 10.00, your 10% discount applied"`) {
		t.Error("the discounted SCG price, with no credit, does not carry the store-price title")
	}
	if strings.Count(out, "price-adjusted") != 3 {
		t.Errorf("price-adjusted appears %d times, want 3 (the unadjusted TCG row is not marked)", strings.Count(out, "price-adjusted"))
	}
	// The warning judges the store's own price and keeps the discount line
	warn := regexp.MustCompile(`class="price price-warn price-adjusted" title="([^"]*)"`).FindStringSubmatch(out)
	if warn == nil {
		t.Fatal("the TCG Direct row with no market price is not warned")
	}
	if !strings.Contains(warn[1], "This price: $ 5.00") || !strings.Contains(warn[1], "Store price $ 5.00, your 10% discount applied") {
		t.Errorf("the warning title %q lacks the store price or the discount line", warn[1])
	}
	if !strings.Contains(out, "Credit: $ 3.25\nCredit at face: $ 6.50\nMarket: $ 2.60") {
		t.Error("the buylist row title does not show the adjusted credit with its face value")
	}
	if !strings.Contains(out, `class="buylist-extra adjusted"`) {
		t.Error("the adjusted vendor's secondary span is not marked")
	}
	if strings.Count(out, `buylist-extra adjusted`) != 1 {
		t.Error("the unadjusted SCG vendor row is marked")
	}
}

// The phone's table marks an adjusted number as desktop does, the quoted one
// in its title.
func TestAdjustedPricesOnMobile(t *testing.T) {
	var none []mtgban.Seller
	withPrices(t, none, currentPrices().vendors)

	const id = "card"
	out := renderPage(t, "search.html", true, PageVars{
		IsMobile: true,
		UserNav:  &NavElem{Short: "b"},
		SearchVars: SearchVars{
			SearchRan: true,
			AllKeys:   []string{id},
			CondKeys:  []mtgban.Condition{"NM"},
			FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{
				id: {"NM": {
					{ScraperName: "Star City Games", Shorthand: "SCG", Price: 9, OrigPrice: 10, DiscountPct: 10},
					{ScraperName: "TCGplayer", Shorthand: "TCG", Price: 9.5},
				}},
			},
			FoundVendors: map[string]map[mtgban.Condition][]SearchEntry{id: {"NM": {
				{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 5, Credit: 3.25, MarketCredit: 2.6, OrigCredit: 6.5},
			}}},
			SearchQuery: "a card",
		},
		Metadata: map[string]GenericCard{id: {Name: "A Card", SetCode: "TST"}},
	})

	if !strings.Contains(out, `class="price price-adjusted" title="Store price $ 10.00, your 10% discount applied"`) {
		t.Error("the discounted seller's price is not the adjusted one with the store price in its title")
	}
	if strings.Count(out, "price-adjusted") != 1 {
		t.Errorf("price-adjusted appears %d times, want 1 (the unadjusted TCG row is not marked)", strings.Count(out, "price-adjusted"))
	}
	if !strings.Contains(out, "Credit: $ 3.25\nCredit at face: $ 6.50") || !strings.Contains(out, `class="buylist-extra adjusted"`) {
		t.Error("the buylist row does not show the adjusted credit with its face value")
	}
}

// A buyer row prints the figure the reader's SearchBuylistSecondary picks, on
// desktop and phone, with the ratio for an unset or unknown value.
func TestBuylistSecondaryPrinted(t *testing.T) {
	var none []mtgban.Seller
	withPrices(t, none, currentPrices().vendors)

	const id = "card"
	cell := regexp.MustCompile(`<span class="buylist-extra">([^<]*)</span>`)
	for cookie, want := range map[string]string{
		"":             "62.50 %",
		"priceRatio":   "62.50 %",
		"creditPrice":  "$ 3.25",
		"marketCredit": "$ 2.60",
		"unknown":      "62.50 %",
	} {
		r := httptest.NewRequest(http.MethodGet, "/search?q=a+card", nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "SearchBuylistSecondary", Value: cookie})
		}
		var vars SearchVars
		fillSearchPrefs(&vars, r)
		vars.SearchRan = true
		vars.AllKeys = []string{id}
		vars.CondKeys = []mtgban.Condition{"NM"}
		vars.FoundVendors = map[string]map[mtgban.Condition][]SearchEntry{id: {"NM": {
			{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 5, Ratio: 62.5, Credit: 3.25, MarketCredit: 2.6},
		}}}
		vars.SearchQuery = "a card"
		for _, mobile := range []bool{false, true} {
			out := renderPage(t, "search.html", mobile, PageVars{
				IsMobile:   mobile,
				UserNav:    &NavElem{Short: "b"},
				SearchVars: vars,
				Metadata:   map[string]GenericCard{id: {Name: "A Card", SetCode: "TST"}},
			})
			got := cell.FindStringSubmatch(out)
			if got == nil {
				t.Errorf("cookie %q (mobile=%v): no buyer secondary cell", cookie, mobile)
				continue
			}
			if got[1] != want {
				t.Errorf("cookie %q (mobile=%v): the cell prints %q, want %q", cookie, mobile, got[1], want)
			}
		}
	}
}

// quantityPriorityPage is a PriceUnitCount vendor's row as searchVendors
// builds it. Both templates print the quantity where the price would go,
// each deciding that on its own, so the check renders both.
func quantityPriorityPage(mobile bool) PageVars {
	const id = "card"
	return PageVars{
		UserNav:  &NavElem{Short: "b"},
		IsMobile: mobile,
		SearchVars: SearchVars{
			SearchRan: true,
			AllKeys:   []string{id},
			CondKeys:  []mtgban.Condition{"INDEX", "NM"},
			FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{
				id: {},
			},
			FoundVendors: map[string]map[mtgban.Condition][]SearchEntry{
				id: {"INDEX": {
					{ScraperName: "SYP", Shorthand: "SYP", Price: 5.00, Quantity: 12, PriceUnit: PriceUnitCount},
				}},
			},
			SearchQuery: "a card",
		},
		Metadata: map[string]GenericCard{id: {Name: "A Card", SetCode: "TST"}},
	}
}

func TestQuantityPriorityRendersAsCountNotPrice(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		out := renderPage(t, "search.html", mobile, quantityPriorityPage(mobile))

		// The slot itself: a bare "12" is on every page already, in the
		// favicon link's sizes="120x120".
		want := `<span class="cur">#</span><span class="amt">12</span>`
		if !strings.Contains(out, want) {
			t.Errorf("mobile=%v: the price slot does not read %s", mobile, want)
		}
		if strings.Contains(out, "5.00") {
			t.Errorf("mobile=%v: the price (5.00) rendered even though the vendor's unit is a count", mobile)
		}
	}
}

// The "chart the top results" button leads to a page only a logged-in user can
// see rendered: charts are gated server-side. It follows DisableChart, not
// PatreonLogin, which is set when the login button is needed and so marks
// exactly the visitors whose chart would come back empty.
func TestChartButtonFollowsTheChart(t *testing.T) {
	pv := PageVars{
		UserNav: &NavElem{Short: "b"},
		SearchVars: SearchVars{
			AllKeys:     []string{"a", "b"},
			SearchRan:   true,
			SearchQuery: "query",
		},
		PatreonLogin: true,
	}

	pv.DisableChart = true
	if strings.Contains(renderPage(t, "search.html", false, pv), "Chart the top") {
		t.Error("a page that cannot chart offered to chart the top results")
	}

	pv.DisableChart = false
	pv.PatreonLogin = false
	if !strings.Contains(renderPage(t, "search.html", false, pv), "Chart the top") {
		t.Error("a page that can chart hid the button from a logged-in user")
	}
}

// renderSearch runs a search page the way the server does, so what the page
// hands the recent-searches script is exercised rather than only parsed.
func renderSearch(t *testing.T, template string, pageVars PageVars) string {
	t.Helper()
	baseName, files := renderTemplateFiles(template, strings.HasPrefix(template, "mobile/"))
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatalf("parsing %s: %v", template, err)
	}
	pageVars.UserNav = &NavElem{}
	var b bytes.Buffer
	if err := tmpl.ExecuteTemplate(&b, baseName, pageVars); err != nil {
		t.Fatalf("rendering %s: %v", template, err)
	}
	return b.String()
}

func TestSearchSidebarResetsArtFallbackOnHover(t *testing.T) {
	out := renderSearch(t, "search.html", PageVars{
		SearchVars: SearchVars{
			SearchRan:   true,
			AllKeys:     []string{"some-uuid"},
			SearchQuery: "Lightning Bolt",
		},
		CardHashes: []string{"some-uuid"},
	})
	if !strings.Contains(loadedScript(t, out, "search-sidebar.js"), "window.setCardArtSource(img, src);") {
		t.Error("search sidebar does not reset the reused image's fallback marker")
	}
}

// A search that found nothing says so, and the recent list drops it on that
// word alone - the page is the only thing that knows.
func TestTheSearchPageSaysWhetherItFoundAnything(t *testing.T) {
	for _, template := range []string{"search.html", "mobile/search.html"} {
		found := renderSearch(t, template, PageVars{
			SearchVars: SearchVars{
				SearchRan:   true,
				SearchQuery: "Lightning Bolt",
			},
			CardHashes: []string{"some-uuid"},
		})
		if !strings.Contains(found, "found: true") {
			t.Errorf("%s: a page with results does not report found: true", template)
		}

		empty := renderSearch(t, template, PageVars{
			SearchVars: SearchVars{
				Notices:     []string{NoResultsMessage},
				SearchRan:   true,
				SearchQuery: "Lightning Bolt",
			},
		})
		if !strings.Contains(empty, "found: false") {
			t.Errorf("%s: a page with no results does not report found: false", template)
		}
	}
}

// A uuid search is rebuilt into the card's own name, set and number, and that
// is the label the recent list gets. An ordinary search is already readable,
// so it carries itself.
func TestTheSearchPageHandsOverTheReadableQuery(t *testing.T) {
	for _, template := range []string{"search.html", "mobile/search.html"} {
		out := renderSearch(t, template, PageVars{
			SearchVars: SearchVars{
				SearchRan:   true,
				SearchQuery: "Plaguecrafter s:SLD cn:1116jpn f:nonfoil",
			},
			CardHashes: []string{"some-uuid"},
		})
		if !strings.Contains(out, `label: "Plaguecrafter s:SLD cn:1116jpn f:nonfoil"`) {
			t.Errorf("%s: the rebuilt query is not handed to the recent list", template)
		}
	}
}

// A search that named one printing hands over that printing's own canonical
// path, so the recent list links to /card/SLD/1116jpn/nonfoil rather than
// rebuilding a query string. A search with many results names no single card
// and carries no link.
func TestASingleResultHandsOverItsCanonicalLink(t *testing.T) {
	skipWithoutDatastore(t)
	uuids, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsWrapper("Plaguecrafter s:SLD cns:1116jpn f:nonfoil"))
	if err != nil || len(uuids) != 1 {
		t.Skipf("expected one printing, got %d (%v)", len(uuids), err)
	}
	card := uuid2card(backend(), currentPrices(), uuids[0], false, nil)
	if card.SearchURL == "" {
		t.Fatal("the printing carries no SearchURL to hand over")
	}

	for _, template := range []string{"search.html", "mobile/search.html"} {
		one := renderSearch(t, template, PageVars{
			SearchVars: SearchVars{
				SearchRan:   true,
				SearchQuery: "Plaguecrafter s:SLD cn:1116jpn f:nonfoil",
			},
			CardHashes: uuids,
			Metadata:   map[string]GenericCard{uuids[0]: card},
		})
		if !strings.Contains(one, "url: \""+card.SearchURL+"\"") {
			t.Errorf("%s: a single result does not hand over %q", template, card.SearchURL)
		}

		many := renderSearch(t, template, PageVars{
			SearchVars: SearchVars{
				SearchRan:   true,
				SearchQuery: "Plaguecrafter",
			},
			CardHashes: []string{"a", "b"},
			Metadata:   map[string]GenericCard{"a": card},
		})
		if !strings.Contains(many, `url: "",`) {
			t.Errorf("%s: a multi-result page hands over a link it has no right to", template)
		}
	}
}

// The label rides through Go's JS escaping, so a name carrying a quote cannot
// end the string it sits in.
func TestTheReadableQueryCannotBreakOutOfItsString(t *testing.T) {
	out := renderSearch(t, "search.html", PageVars{
		SearchVars: SearchVars{
			SearchRan:   true,
			SearchQuery: `Hero's Downfall" ; alert(1); "`,
		},
		CardHashes: []string{"some-uuid"},
	})
	if !strings.Contains(out, `label: "Hero's Downfall\" ; alert(1); \"",`) {
		t.Error("a quote in the query did not survive as an escaped quote")
	}
}

func TestCardArtFallbackLoadsBeforeContent(t *testing.T) {
	for _, path := range []string{"templates/base.html", "templates/mobile/base-mobile.html"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		fallback := strings.Index(s, "card-art-fallback.js")
		content := strings.Index(s, `block "content"`)
		if fallback < 0 || content < 0 {
			t.Fatalf("%s: missing card-art-fallback.js or content block", path)
		}
		if fallback > content {
			t.Fatalf("%s: card-art-fallback.js must load before content (search seeds sidebar mid-page)", path)
		}
	}
}

// Search's modal calls sameSiteURL as it loads, from inside the content.
func TestUtilsLoadsBeforeContent(t *testing.T) {
	raw, err := os.ReadFile("templates/base.html")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	utils := strings.Index(s, "/js/utils.js")
	content := strings.Index(s, `block "content"`)
	if utils < 0 || content < 0 {
		t.Fatal("base.html: missing utils.js or content block")
	}
	if utils > content {
		t.Fatal("base.html: utils.js must load before content")
	}
}

// A store: filter naming the auction house beside two stores bolds the
// stores' rows and none of the house's: it is never among the stores, and the
// Graded page's Live Auctions rows carry no mark of a filter.
func TestAuctionSellerNotBoldedByAStoreFilter(t *testing.T) {
	cardID := auctionStores(t)
	withSigMode(t, true, false)
	co, err := backend().GetUUID(cardID)
	if err != nil {
		t.Fatal(err)
	}
	query := url.QueryEscape(`"` + co.Name + `" s:` + co.SetCode + " store:" + strings.ToLower(rawShorthand+","+slabShorthand+","+auctionShorthand))
	selected := regexp.MustCompile(`class="store-name[^"]*store-selected"[^>]*>([^<]*)<`)
	for path, want := range map[string]string{"/search": rawShorthand, "/graded": slabShorthand} {
		rec := httptest.NewRecorder()
		testSite.Search(rec, httptest.NewRequest(http.MethodGet, path+"?q="+query, nil))
		var bold []string
		for _, m := range selected.FindAllStringSubmatch(rec.Body.String(), -1) {
			bold = append(bold, strings.TrimSpace(m[1]))
		}
		if !slices.Contains(bold, want) {
			t.Errorf("%s: the stores in bold are %q, without %s", path, bold, want)
		}
		for _, name := range bold {
			if strings.Contains(name, auctionName) || strings.Contains(name, auctionShorthand) {
				t.Errorf("%s: the auction house is in bold: %q", path, bold)
			}
		}
	}
	rec := httptest.NewRecorder()
	testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/graded?q="+query, nil))
	lots := column(rec.Body.String(), "Live Auctions")
	if !strings.Contains(lots, auctionName) || strings.Contains(lots, "store-selected") {
		t.Errorf("the Live Auctions column lacks the lot or marks it selected:\n%s", lots)
	}
}
