package main

import (
	"context"
	"database/sql"
	"fmt"
	"html"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/auctionlots"
	"github.com/mtgban/mtgban-website/internal/ebaylistings"
	"github.com/mtgban/mtgban-website/internal/gradedpop"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/observability"
)

func TestRegroupBySlab(t *testing.T) {
	row := func(store string, price float64, slab mtgban.Slab) SearchEntry {
		return SearchEntry{Shorthand: store, Price: price, Slab: &slab}
	}
	gather := func() map[string]map[mtgban.Condition][]SearchEntry {
		return map[string]map[mtgban.Condition][]SearchEntry{"card": {
			"NM": {
				row("A", 50, mtgban.Slab{Grader: "CGC", Score: 10}),
				row("B", 30, mtgban.Slab{Grader: "BGS", Score: 9.5}),
				row("C", 90, mtgban.Slab{Grader: "CGC", Score: 10, Label: "Pristine"}),
				row("D", 20, mtgban.Slab{Grader: "CGC", Score: 10}),
				row("E", 10, mtgban.Slab{Label: "SGC 9"}),
				row("F", 70, mtgban.Slab{Grader: "PSA", Score: 10}),
				row("I", 80, mtgban.Slab{Grader: "BGS", Score: 10, Label: "Pristine"}),
				row("J", 85, mtgban.Slab{Grader: "BGS", Score: 10, Label: "Black Label"}),
				row("K", 60, mtgban.Slab{Grader: "BGS", Score: 10}),
				row("N", 95, mtgban.Slab{Grader: "CGC", Score: 10, Label: "Perfect"}),
				row("L", 40, mtgban.Slab{Grader: "AiGrading", Score: 10}),
				row("M", 45, mtgban.Slab{Grader: "GRAAD", Score: 9.5}),
			},
			"SP": {
				row("G", 15, mtgban.Slab{Grader: "CGC", Label: "Less than 8"}),
				row("H", 5, mtgban.Slab{}),
			},
		}}
	}

	for byPrice, wantCGC := range map[bool]string{true: "DA", false: "AD"} {
		found := gather()
		keys := regroupBySlab(found, offerOrder(byPrice)).keys()
		want := []mtgban.Condition{"PSA 10", "BGS 10 Black Label", "BGS 10 Pristine", "BGS 10", "BGS 9.5", "CGC 10 Perfect", "CGC 10 Pristine", "CGC 10", "CGC Less than 8", "GRAAD 9.5", "AiGrading 10", otherSlabs}
		if !slices.Equal(keys, want) {
			t.Errorf("byPrice %v: groups = %q, want %q", byPrice, keys, want)
		}
		var stores string
		for _, entry := range found["card"]["CGC 10"] {
			stores += entry.Shorthand
		}
		if stores != wantCGC {
			t.Errorf("byPrice %v: CGC 10 lists %s, want %s", byPrice, stores, wantCGC)
		}
		if len(found["card"][otherSlabs]) != 2 {
			t.Errorf("byPrice %v: other slabs = %+v, want two", byPrice, found["card"][otherSlabs])
		}
		if len(found["card"]["NM"]) != 0 {
			t.Errorf("byPrice %v: a row is left under its condition", byPrice)
		}
	}

	if keys := regroupBySlab(map[string]map[mtgban.Condition][]SearchEntry{}, offerOrder(true)).keys(); len(keys) != 0 {
		t.Errorf("groups of nothing = %q", keys)
	}
}

// The Graded page finds only the cards a slab seller offers, lists that
// seller's slabs under their grades and no buylist, while the search keeps
// every store.
func TestGradedPage(t *testing.T) {
	skipWithoutDatastore(t)
	// DevMode so render reads templates from disk
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	cards := somePlainCardUUIDs(t, 2)
	stock := func(name string, graded bool, inv mtgban.InventoryRecord) mtgban.Seller {
		return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Name: name, Shorthand: name, GradedMode: graded})
	}
	withPrices(t, []mtgban.Seller{
		stock("RAWSHOP", false, mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 10, URL: "u"}},
			cards[1]: {{Conditions: "NM", Price: 10, URL: "u"}},
		}),
		stock("SLABSHOP", true, mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 40, URL: "u", Slab: &mtgban.Slab{Grader: "PSA", Score: 9}}},
		}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{cards[0]: {{Conditions: "NM", BuyPrice: 5, URL: "u"}}},
			mtgban.ScraperInfo{Name: "BUYSHOP", Shorthand: "BUYSHOP"}),
	})

	row := func(store string) string { return `data-track-value="` + store + `"` }
	card := func(i int) string { return `data-card-id="` + cards[i] + `"` }
	serve := func(path, agent string) string {
		req := httptest.NewRequest(http.MethodGet, path+"?q="+strings.Join(cards, ","), nil)
		req.Header.Set("User-Agent", agent)
		rec := httptest.NewRecorder()
		testSite.Search(rec, req)
		return rec.Body.String()
	}
	for _, agent := range []string{"", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148"} {
		body := serve("/graded", agent)
		for _, want := range []string{row("SLABSHOP"), ">PSA 9</div>", "Last Sold", "No sales on record", card(0)} {
			if !strings.Contains(body, want) {
				t.Errorf("graded, %q: %q is missing", agent, want)
			}
		}
		for _, not := range []string{row("RAWSHOP"), row("BUYSHOP"), "Condition: NM", card(1), "/search/export/", "data-buyers-set"} {
			if strings.Contains(body, not) {
				t.Errorf("graded, %q: %q is shown", agent, not)
			}
		}

		// The phone's panel names its landscape column too.
		if agent != "" && !strings.Contains(body, `role="region" aria-label="Last Sold"`) {
			t.Errorf("graded, %q: the Last Sold panel is not named", agent)
		}

		body = serve("/search", agent)
		for _, want := range []string{row("RAWSHOP"), row("SLABSHOP"), row("BUYSHOP"), "Condition: NM", card(0), card(1)} {
			if !strings.Contains(body, want) {
				t.Errorf("search, %q: %q is missing", agent, want)
			}
		}
		if agent != "" && !strings.Contains(body, `role="region" aria-label="Buyers"`) {
			t.Errorf("search, %q: the Buyers panel is not named", agent)
		}

		// The phone's drawer lists the Graded page's own sellers, the slabs' alone.
		if agent != "" {
			_, graded, _ := strings.Cut(body, `id="m-set-graded-sellers"`)
			graded, _, _ = strings.Cut(graded, "m-settings-section")
			if !strings.Contains(graded, `name="SLABSHOP"`) || strings.Contains(graded, `name="RAWSHOP"`) {
				t.Errorf("search, %q: the Graded page's sellers are not SLABSHOP alone:\n%s", agent, graded)
			}
		}
	}

	// The Graded page hides the stores its own list names, and search those
	// of its list: hiding a seller of slabs on one leaves it on the other.
	for _, tc := range []struct {
		path, cookie string
		shown        bool
	}{
		{"/graded", "SearchSellersList=SLABSHOP,", true},
		{"/graded", "SearchGradedSellersList=SLABSHOP,", false},
		{"/search", "SearchGradedSellersList=SLABSHOP,", true},
		{"/search", "SearchSellersList=SLABSHOP,", false},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path+"?q="+strings.Join(cards, ","), nil)
		req.Header.Set("Cookie", tc.cookie)
		rec := httptest.NewRecorder()
		testSite.Search(rec, req)
		if strings.Contains(rec.Body.String(), row("SLABSHOP")) != tc.shown {
			t.Errorf("%s with %s: SLABSHOP shown %v, want %v", tc.path, tc.cookie, !tc.shown, tc.shown)
		}
	}
}

// is:graded on the search page hands the search to the Graded page, query
// and pinned bar intact, which keeps the graded stores alone; not:graded
// stays on the search page without them.
func TestSearchIsGraded(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	cards := somePlainCardUUIDs(t, 2)
	stock := func(name string, graded bool, inv mtgban.InventoryRecord) mtgban.Seller {
		return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Name: name, Shorthand: name, GradedMode: graded})
	}
	withPrices(t, []mtgban.Seller{
		stock("RAWSHOP", false, mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 10, URL: "u"}},
			cards[1]: {{Conditions: "NM", Price: 10, URL: "u"}},
		}),
		stock("SLABSHOP", true, mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 40, URL: "u", Slab: &mtgban.Slab{Grader: "PSA", Score: 9}}},
		}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{cards[0]: {{Conditions: "NM", BuyPrice: 5, URL: "u"}}},
			mtgban.ScraperInfo{Name: "BUYSHOP", Shorthand: "BUYSHOP"}),
	})

	// A list of ids names its own cards and no filter narrows it, so the
	// search is by the first card's name.
	name := currentDatastore().backend.UUIDs[cards[0]].Name
	row := func(store string) string { return `data-track-value="` + store + `"` }
	serve := func(filter, scope string) string {
		query := "q=" + url.QueryEscape(name+" "+filter) + "&scope=" + url.QueryEscape(scope)
		rec := httptest.NewRecorder()
		testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/search?"+query, nil))
		if rec.Code != http.StatusFound {
			return rec.Body.String()
		}
		if where := rec.Header().Get("Location"); where != "/graded?"+query {
			t.Errorf("%q, pinned %q: sent to %q", filter, scope, where)
			return ""
		}
		rec = httptest.NewRecorder()
		testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/graded?"+query, nil))
		return rec.Body.String()
	}
	slabsOnly := []string{row("SLABSHOP"), "Last Sold"}
	for _, tc := range []struct {
		filter, scope string
		shown         []string
		notShown      []string
	}{
		{"is:graded", "", slabsOnly, []string{row("RAWSHOP"), row("BUYSHOP")}},
		{"", "is:graded", slabsOnly, []string{row("RAWSHOP"), row("BUYSHOP")}},
		{"not:graded", "", []string{row("RAWSHOP"), row("BUYSHOP")}, []string{row("SLABSHOP"), "Last Sold"}},
		{"", "not:graded", []string{row("RAWSHOP"), row("BUYSHOP")}, []string{row("SLABSHOP"), "Last Sold"}},
		{"is:graded", "not:graded", slabsOnly, []string{row("RAWSHOP"), row("BUYSHOP")}},
		{"not:graded", "is:graded", []string{row("RAWSHOP"), row("BUYSHOP")}, []string{row("SLABSHOP"), "Last Sold"}},
	} {
		body := serve(tc.filter, tc.scope)
		for _, want := range tc.shown {
			if !strings.Contains(body, want) {
				t.Errorf("%q, pinned %q: %q is missing", tc.filter, tc.scope, want)
			}
		}
		for _, not := range tc.notShown {
			if strings.Contains(body, not) {
				t.Errorf("%q, pinned %q: %q is shown", tc.filter, tc.scope, not)
			}
		}
	}

	// On the Graded page a typed not:graded goes back to the search page,
	// while a pinned one gives way to the page.
	query := "q=" + url.QueryEscape(name+" not:graded")
	rec := httptest.NewRecorder()
	testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/graded?"+query, nil))
	if where := rec.Header().Get("Location"); rec.Code != http.StatusFound || where != "/search?"+query {
		t.Errorf("not:graded on the Graded page: %d to %q", rec.Code, where)
	}
	query = "q=" + url.QueryEscape(name) + "&scope=" + url.QueryEscape("not:graded")
	rec = httptest.NewRecorder()
	testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/graded?"+query, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), row("SLABSHOP")) {
		t.Errorf("pinned not:graded on the Graded page: %d, SLABSHOP missing", rec.Code)
	}
}

// Each card links to the other page: from Search where the Graded page lists
// it for this reader, and from Graded always. The phone, the sealed page and
// the chart pop-up have no links, nor does a site with no slabs.
func TestGradedSwitch(t *testing.T) {
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	b := fixtureBackend("FIXTUREW", "Fixture Edition Switch", "2020-01-01", [][2]string{{"Fixture Card Slab", "1"}, {"Fixture Card Bare", "2"}})
	stock := func(name string, graded bool, inv mtgban.InventoryRecord) mtgban.Seller {
		return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Name: name, Shorthand: name, GradedMode: graded})
	}
	raw := stock("RAWSHOP", false, mtgban.InventoryRecord{
		"FIXTUREW-1": {{Conditions: "NM", Price: 10, URL: "u"}},
		"FIXTUREW-2": {{Conditions: "NM", Price: 10, URL: "u"}},
	})
	slabs := stock("SLABSHOP", true, mtgban.InventoryRecord{
		"FIXTUREW-1": {{Conditions: "NM", Price: 40, URL: "u", Slab: &mtgban.Slab{Grader: "PSA", Score: 9}}},
	})
	const toGraded, toSingles = "Show graded copies", "Show raw singles"
	const both = "q=FIXTUREW-1,FIXTUREW-2"
	phone := "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148"
	for _, tc := range []struct {
		name, path, agent, hidden string
		sellers                   []mtgban.Seller
		want                      [2]int
	}{
		{"search", "/search?" + both, "", "", []mtgban.Seller{raw, slabs}, [2]int{1, 0}},
		{"search, the store hidden", "/search?" + both, "", "SLABSHOP", []mtgban.Seller{raw, slabs}, [2]int{}},
		{"graded", "/graded?" + both, "", "", []mtgban.Seller{raw, slabs}, [2]int{0, 1}},
		{"phone", "/search?" + both, phone, "", []mtgban.Seller{raw, slabs}, [2]int{}},
		{"chart pop-up", "/search?modal=1&" + both, "", "", []mtgban.Seller{raw, slabs}, [2]int{}},
		{"no slabs", "/search?" + both, "", "", []mtgban.Seller{raw}, [2]int{}},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("User-Agent", tc.agent)
		if tc.hidden != "" {
			req.AddCookie(&http.Cookie{Name: "SearchGradedSellersList", Value: tc.hidden})
		}
		rec := httptest.NewRecorder()
		fixtureSite(t, b, tc.sellers, nil).Search(rec, req)
		body := rec.Body.String()
		got := [2]int{strings.Count(body, toGraded), strings.Count(body, toSingles)}
		if got != tc.want {
			t.Errorf("%s: to graded, to singles = %v, want %v", tc.name, got, tc.want)
		}
		if tc.want[0] > 0 && !strings.Contains(body, `href="/graded?q=Fixture`) {
			t.Errorf("%s: no link to the card on the Graded page", tc.name)
		}
	}
}

// is:graded is a search of graded stores, never a card property, so beside
// another is: value it leaves that value's filter alone.
func TestParseIsGraded(t *testing.T) {
	b := colorBackend(matcher.GamePokemon, map[string][]string{"a": nil})
	for _, tc := range []struct {
		query  string
		graded bool
		skip   bool
		is     []string
	}{
		{"pikachu is:graded", true, false, nil},
		{"pikachu is:foil,graded", true, false, []string{"foil"}},
		{"pikachu not:graded", false, true, nil},
		{"pikachu not:graded is:graded", true, false, nil},
		{"pikachu is:foil", false, false, []string{"foil"}},
		{"pikachu grader:PSA", true, false, nil},
		{"pikachu score>=9", true, false, nil},
		{"pikachu -grader:PSA -score:9", false, false, nil},
		{"pikachu score:best", false, false, nil},
	} {
		config := parseSearchOptionsNG(b, currentPrices(), tc.query, nil, nil, nil)
		var is []string
		for _, filter := range config.CardFilters {
			if filter.Name == "is" {
				is = append(is, filter.Values...)
			}
		}
		if config.GradedOnly != tc.graded || config.SkipBuylist != tc.graded || config.SkipGraded != tc.skip || !slices.Equal(is, tc.is) || config.CleanQuery != "pikachu" {
			t.Errorf("%q: graded %v, skip buylist %v, skip graded %v, is %v, query %q; want graded %v, skip graded %v, is %v, query pikachu",
				tc.query, config.GradedOnly, config.SkipBuylist, config.SkipGraded, is, config.CleanQuery, tc.graded, tc.skip, tc.is)
		}
	}
}

// grader: and score: keep the slabs they name; a raw copy, a buylist's offer
// and a slab that states no score pass only where they are negated.
func TestSlabFilters(t *testing.T) {
	b := colorBackend(matcher.GamePokemon, map[string][]string{"a": nil})
	offers := map[string]mtgban.InventoryEntry{
		"raw":     {},
		"PSA 9":   {Slab: &mtgban.Slab{Grader: "PSA", Score: 9}},
		"PSA 10":  {Slab: &mtgban.Slab{Grader: "PSA", Score: 10}},
		"BGS 9.5": {Slab: &mtgban.Slab{Grader: "BGS", Score: 9.5}},
		"CGC":     {Slab: &mtgban.Slab{Grader: "CGC", Label: "Authentic"}},
	}
	for query, want := range map[string][]string{
		"grader:PSA":          {"PSA 10", "PSA 9"},
		"grader:psa,cgc":      {"CGC", "PSA 10", "PSA 9"},
		"-grader:PSA":         {"BGS 9.5", "CGC", "raw"},
		"score:10":            {"PSA 10"},
		"score=9.5":           {"BGS 9.5"},
		"score:9,10":          {"PSA 10", "PSA 9"},
		"score>9":             {"BGS 9.5", "PSA 10"},
		"score>=9.5":          {"BGS 9.5", "PSA 10"},
		"score<9.5":           {"PSA 9"},
		"score<=9.5":          {"BGS 9.5", "PSA 9"},
		"-score:10":           {"BGS 9.5", "CGC", "PSA 9", "raw"},
		"grader:PSA score:10": {"PSA 10"},
	} {
		filters := parseSearchOptionsNG(b, currentPrices(), query, nil, nil, nil).EntryFilters
		var got []string
		for name, offer := range offers {
			if !shouldSkipEntryNG(offer, filters) {
				got = append(got, name)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s keeps %q, want %q", query, got, want)
		}
		if bought := !shouldSkipEntryNG(mtgban.BuylistEntry{}, filters); bought != slices.Contains(want, "raw") {
			t.Errorf("%s keeps a buylist's offer: %v", query, bought)
		}
	}
}

// The sorts that read raw copies' prices and sales do not order the Graded
// page, wherever they were asked for.
func TestGradedPageSort(t *testing.T) {
	config := SearchConfig{VelocitySort: true}
	gradedSearch(&config)
	for _, sort := range []string{"retail", "buylist", "velocity"} {
		req := httptest.NewRequest(http.MethodGet, "/graded?sort="+sort, nil)
		req.AddCookie(&http.Cookie{Name: "SearchDefaultSort", Value: sort})
		asked := config
		asked.SortMode = sort
		if got := readSearchSort(req, asked); got != "" {
			t.Errorf("sort %s orders the page by %q", sort, got)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/graded?sort=retail", nil)
	req.AddCookie(&http.Cookie{Name: "SearchDefaultSort", Value: "number"})
	if got := readSearchSort(req, config); got != "number" {
		t.Errorf("the saved sort gives %q, want number", got)
	}
}

// The Graded page is in the menu only where a store lists slabs.
func TestGradedPageHiddenWithoutSlabs(t *testing.T) {
	nav, found := ExtraNavs["Search"].pageAt("/graded")
	if !found {
		t.Fatal("no /graded page")
	}
	for _, graded := range []bool{false, true} {
		withPrices(t, []mtgban.Seller{
			mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "SHOP", GradedMode: graded}),
		}, nil)
		if nav.hiddenOn(testSite) == graded {
			t.Errorf("with a graded store %v: hidden = %v", graded, !graded)
		}
	}
}

// The Last Sold column opens with the slabs' Sales Velocity, then draws the
// sales of the grades a store lists the card in as the Sales pane draws the
// recent orders, in the page's order, and shows a reader without the sales an
// upsell instead.
func TestGradedPageLastSold(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	cards := somePlainCardUUIDs(t, 1)
	psa9 := mtgban.Slab{Grader: "PSA", Score: 9}
	pristine := mtgban.Slab{Grader: "CGC", Score: 10, Label: "Pristine"}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[0]: {
				{Conditions: "NM", Price: 40, URL: "u", Slab: &psa9},
				{Conditions: "NM", Price: 90, URL: "u", Slab: &pristine},
			},
		}, mtgban.ScraperInfo{Name: "SLABSHOP", Shorthand: "SLABSHOP", GradedMode: true}),
	}, nil)

	now := time.Now()
	at := func(days int) uint32 { return uint32(now.AddDate(0, 0, -days).Unix()) }
	previous := gradedSalesStore.Snapshot()
	t.Cleanup(func() { gradedSalesStore.Publish(previous) })
	gradedSalesStore.Publish(&salesvelocity.GradedSnapshot{Day: now, Cards: map[string]*salesvelocity.GradedCard{
		cards[0]: {
			Grades: map[mtgban.Slab]*salesvelocity.GradeSales{
				psa9: {Sales: []salesvelocity.GradedSale{
					{At: at(1), Cents: 51500, ListingID: "111"},
					{At: at(3), Cents: 70000, ListingID: "222", BestOffer: true},
				}},
				pristine: {Sales: []salesvelocity.GradedSale{{At: at(200), Cents: 99900, Source: salesvelocity.SourceFanatics, ListingID: "fanatics:W1"}}},
				// No store lists a PSA 10 of it, so it is folded.
				{Grader: "PSA", Score: 10}: {Sales: []salesvelocity.GradedSale{{At: at(1), Cents: 123400, ListingID: "333"}}},
			},
			Sales: 3, Days: 2,
			Last: salesvelocity.GradedSale{At: at(1), Cents: 51500}, LastSlab: psa9,
		},
	}})

	req := httptest.NewRequest(http.MethodGet, "/graded?q="+cards[0], nil)
	rec := httptest.NewRecorder()
	testSite.Search(rec, req)
	body := rec.Body.String()
	for _, want := range []string{
		">PSA 9</a></span><span class=\"sales-median\" title=\"The one paid sale listed\">median <b>$ 515.00</b>",
		`href="https://www.ebay.com/itm/111?nordt=true"`,
		`data-track="ui.graded.sale" data-track-value="eBay"`,
		`data-track="ui.graded.sale" data-track-value="Fanatics"`,
		`<span class="sales-qty">B.O.</span>`,
		">CGC 10 Pristine</a></span><span class=\"sales-median\" title=\"The one paid sale listed\">median <b>$ 999.00</b>",
		`href="https://sales-history.fanaticscollect.com/items/W1"`,
		`<span class="store-name dim">Sales Velocity</span>`,
		">0.1/day<",
		"$ 515.00 PSA 9",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("Last Sold: %q is missing", want)
		}
	}
	psa, cgc, unlisted := strings.Index(body, "ebay.com/itm/111"), strings.Index(body, "items/W1"), strings.Index(body, "ebay.com/itm/333")
	if psa < 0 || cgc < 0 || psa > cgc || cgc > unlisted {
		t.Error("Last Sold does not list the grades on offer in the page's order, then the other sold ones")
	}
	fold := strings.Index(body, `<details class="sales-more-grades"><summary><span class="sales-more-open">1 more grade</span>`)
	if fold < cgc || fold > unlisted {
		t.Error("Last Sold does not fold the one grade not on offer")
	}
	if strings.Contains(body, "No sales on record") || strings.Contains(body, "Condition: PSA") {
		t.Error("Last Sold says there are no sales, or heads a grade as a condition")
	}

	// The velocity sits in the sidebar, where the products a card comes in
	// are listed elsewhere, and heads the sales only where that is hidden.
	var sidebar string
	if hover := strings.Index(body, `<div class="hover-velocity">`); hover >= 0 {
		sidebar, _, _ = strings.Cut(body[hover:], "</template>")
	}
	if !strings.Contains(body, `id="sidebarVelocity"`) ||
		!strings.Contains(sidebar, `<div class="sales-velocity sales-velocity-fixed">`) ||
		!strings.Contains(sidebar, `<span class="store-name dim">Sales Velocity</span>`) || strings.Contains(sidebar, "<details") ||
		!strings.Contains(body, `<div class="graded-velocity-col">`) || strings.Contains(body, `id="productsCard"`) {
		t.Error("the sidebar does not carry the velocity, always open, in place of the products")
	}

	// A grade only a house's lot has is on offer too, ahead of one nobody has.
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 40, URL: "u", Slab: &psa9}},
		}, mtgban.ScraperInfo{Name: "SLABSHOP", Shorthand: "SLABSHOP", GradedMode: true}),
		house("Zz Fanatics", "ZZFAN", mtgban.InventoryRecord{cards[0]: {
			lot("https://lots.example/open", 5, 3, mtgban.Slab{Grader: "PSA", Score: 10}, now.Add(time.Hour), 20),
		}}),
	}, nil)
	rec = httptest.NewRecorder()
	testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/graded?q="+cards[0], nil))
	body = rec.Body.String()
	inLot, listed, neither := strings.Index(body, "ebay.com/itm/333"), strings.Index(body, "ebay.com/itm/111"), strings.Index(body, "items/W1")
	fold = strings.Index(body, `<details class="sales-more-grades">`)
	if inLot < 0 || inLot > listed || listed > fold || fold > neither {
		t.Error("Last Sold does not list the grade of a lot among those on offer, or folds one")
	}

	// Without the sales, the column says how to get them.
	withSigMode(t, true, true)
	rec = httptest.NewRecorder()
	testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/graded?q="+cards[0], nil))
	body = rec.Body.String()
	if strings.Contains(body, "ebay.com/itm/111") || strings.Contains(body, ">0.1/day<") || strings.Contains(body, "$ 515.00 PSA 9") ||
		strings.Contains(body, `<div class="hover-velocity">`) || !strings.Contains(body, `data-track-value="sales_upsell"`) {
		t.Error("a reader without the sales sees them or their velocity, or no upsell")
	}

	// With no sales to unlock, the column only says so.
	gradedSalesStore.Publish(&salesvelocity.GradedSnapshot{Day: now})
	rec = httptest.NewRecorder()
	testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/graded?q="+cards[0], nil))
	body = rec.Body.String()
	if strings.Contains(body, `data-track-value="sales_upsell"`) || !strings.Contains(body, "No sales on record") {
		t.Error("a reader without the sales gets an upsell for a card with none")
	}
}

// The Graded page's random card is always one a graded store the reader sees
// lists, never a raw card or one only a blocked or hidden store lists.
func TestRandomGradedSearch(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	cards := somePlainCardUUIDs(t, 3)
	slab := &mtgban.Slab{Grader: "PSA", Score: 9}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 10, URL: "u"}},
		}, mtgban.ScraperInfo{Name: "RAWSHOP", Shorthand: "RAWSHOP"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[1]: {{Conditions: "NM", Price: 40, URL: "u", Slab: slab}},
		}, mtgban.ScraperInfo{Name: "SLABSHOP", Shorthand: "SLABSHOP", GradedMode: true}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[2]: {{Conditions: "NM", Price: 40, URL: "u", Slab: slab}},
		}, mtgban.ScraperInfo{Name: "HIDDENSLABS", Shorthand: "HIDDENSLABS", GradedMode: true}),
	}, nil)
	withConfigCopy(t)
	Config().Stores.SearchRetailBlockList = []string{"HIDDENSLABS"}

	for range 30 {
		rec := httptest.NewRecorder()
		testSite.RandomGradedSearch(rec, httptest.NewRequest(http.MethodGet, "/randomgraded", nil))
		want := "/graded?q=" + cards[1]
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != want {
			t.Fatalf("redirect %d to %q, want %q", rec.Code, rec.Header().Get("Location"), want)
		}
	}

	// A store the reader hid from the Graded page is skipped too, and one
	// hidden from search alone is not.
	Config().Stores.SearchRetailBlockList = nil
	req := httptest.NewRequest(http.MethodGet, "/randomgraded", nil)
	req.Header.Set("Cookie", "SearchSellersList=SLABSHOP,HIDDENSLABS,")
	rec := httptest.NewRecorder()
	testSite.RandomGradedSearch(rec, req)
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/graded?q=") {
		t.Fatalf("with both hidden from search, redirect %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	for range 30 {
		req := httptest.NewRequest(http.MethodGet, "/randomgraded", nil)
		req.Header.Set("Cookie", "SearchGradedSellersList=SLABSHOP,")
		rec := httptest.NewRecorder()
		testSite.RandomGradedSearch(rec, req)
		want := "/graded?q=" + cards[2]
		if rec.Header().Get("Location") != want {
			t.Fatalf("with SLABSHOP hidden, redirect to %q, want %q", rec.Header().Get("Location"), want)
		}
	}
}

// The Graded page's landing shows the dearest slabs in stock at the graded
// stores the reader sees, one per card, in place of the recent searches and
// favorites the other search pages keep.
func TestGradedLandingShowcase(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	quietSearchLog(t)
	cards := somePlainCardUUIDs(t, 4)
	psa9 := &mtgban.Slab{Grader: "PSA", Score: 9}
	psa10 := &mtgban.Slab{Grader: "PSA", Score: 10}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 5000, URL: "u"}},
		}, mtgban.ScraperInfo{Name: "RAWSHOP", Shorthand: "RAWSHOP"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[1]: {
				{Conditions: "NM", Price: 40, URL: "u", Slab: psa9},
				{Conditions: "NM", Price: 90, URL: "u", Slab: psa10},
			},
			cards[2]: {{Conditions: "NM", Price: 20, URL: "u", Slab: psa9}},
		}, mtgban.ScraperInfo{Name: "SLABSHOP", Shorthand: "SLABSHOP", GradedMode: true}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[1]: {{Conditions: "NM", Price: 60, URL: "u", Slab: &mtgban.Slab{Grader: "BGS", Score: 9.5}}},
		}, mtgban.ScraperInfo{Name: "OTHERSLABS", Shorthand: "OTHERSLABS", GradedMode: true}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[3]: {{Conditions: "NM", Price: 9000, URL: "u", Slab: &mtgban.Slab{Grader: "CGC", Score: 10}}},
		}, mtgban.ScraperInfo{Name: "HIDDENSLABS", Shorthand: "HIDDENSLABS", GradedMode: true}),
	}, nil)
	withConfigCopy(t)
	Config().Stores.SearchRetailBlockList = []string{"HIDDENSLABS"}

	landing := func(path string) string {
		rec := httptest.NewRecorder()
		testSite.Search(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Body.String()
	}
	body := landing("/graded")
	// Each tile is drawn twice, for the carousel's loop.
	for link, want := range map[string]int{
		`href="/graded?q=` + cards[0] + `"`: 0,
		`href="/graded?q=` + cards[1] + `"`: 2,
		`href="/graded?q=` + cards[2] + `"`: 2,
		`href="/graded?q=` + cards[3] + `"`: 0,
	} {
		if got := strings.Count(body, link); got != want {
			t.Errorf("%s occurs %d times, want %d", link, got, want)
		}
	}
	for _, want := range []string{
		`<span class="slab-showcase-slab">PSA 10</span>`,
		`<span class="landing-popular-label">SLABSHOP</span>`,
		`90.00</span>`,
		`<a href="/randomgraded"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the showcase is missing %q", want)
		}
	}
	button := func(shorthand string) string {
		return `<a class="slab-store" href="/graded?store=` + shorthand + `"`
	}
	if !strings.Contains(body, button("SLABSHOP")) || strings.Index(body, button("OTHERSLABS")) > strings.Index(body, button("SLABSHOP")) ||
		!strings.Contains(body, button("OTHERSLABS")) {
		t.Error("the graded stores have no buttons, or not by name")
	}
	if strings.Contains(body, button("RAWSHOP")) || strings.Contains(body, button("HIDDENSLABS")) {
		t.Error("a store of raw cards or a hidden one has a button")
	}
	// A button per grader with a slab at a store the reader sees; the hidden
	// store's CGC slab earns none.
	grader := func(name string) string {
		return `<a class="slab-store" href="/graded?q=grader%3A` + name + `" data-track="ui.graded.grader"`
	}
	if !strings.Contains(body, grader("PSA")) || !strings.Contains(body, grader("BGS")) || strings.Index(body, grader("PSA")) > strings.Index(body, grader("BGS")) {
		t.Error("the graders in stock have no buttons, or not in the page's order")
	}
	if strings.Contains(body, grader("CGC")) || strings.Contains(body, grader("TAG")) {
		t.Error("a grader the reader is shown no slab of has a button")
	}
	bgs := landing("/graded?q=grader%3ABGS")
	if !strings.Contains(bgs, cards[1]) || strings.Contains(bgs, cards[2]) || !strings.Contains(bgs, "BGS 9.5") || regexp.MustCompile(`PSA \d`).MatchString(bgs) {
		t.Error("a grader's button does not search for its slabs alone")
	}
	results := landing("/graded?store=OTHERSLABS")
	if !strings.Contains(results, cards[1]) || strings.Contains(results, cards[2]) {
		t.Error("a store's button does not search for the cards it has slabs of")
	}
	for page, body := range map[string]string{"landing": body, "results": results} {
		if !strings.Contains(body, `<option value="SLABSHOP">SLABSHOP</option>`) || strings.Contains(body, `<option value="HIDDENSLABS"`) {
			t.Errorf("the %s's store list is not the graded stores the reader sees", page)
		}
	}
	// The picked store is on the list alone, and rides on the page's links
	// and its next search.
	for _, want := range []string{
		`<option value="OTHERSLABS" selected>`,
		`<input type="hidden" name="store" value="OTHERSLABS">`,
		`&store=OTHERSLABS&sort=alpha`,
		`id="nav-pin-btn" type="button" title="Store: OTHERSLABS" aria-controls="nav-scope" aria-expanded="false"`,
	} {
		if !strings.Contains(results, want) {
			t.Errorf("the results of a picked store lack %q", want)
		}
	}
	if strings.Contains(results, " has-scope") {
		t.Error("a picked store opens the pinned bar")
	}
	if strings.Contains(results, "store:OTHERSLABS") {
		t.Error("the picked store is written into a search bar")
	}
	for card, want := range map[string]bool{cards[1]: true, cards[2]: false} {
		name := url.QueryEscape(currentDatastore().backend.UUIDs[card].Name)
		if !strings.Contains(landing("/graded?q="+name), card) {
			t.Errorf("a search for %s does not find it", name)
		}
		if strings.Contains(landing("/graded?store=OTHERSLABS&q="+name), card) != want {
			t.Errorf("a search for %s under a picked store: found = %v, want %v", name, !want, want)
		}
	}
	if !strings.Contains(landing("/graded?store=HIDDENSLABS"), "slab-showcase") {
		t.Error("a store the reader does not see is picked from the url")
	}
	if strings.Contains(body, `<span class="landing-popular-label">OTHERSLABS</span>`) || strings.Contains(body, "40.00") {
		t.Error("the showcase shows a card's cheaper slab")
	}
	if strings.Index(body, cards[1]) > strings.Index(body, cards[2]) {
		t.Error("the showcase is not dearest first")
	}
	if strings.Contains(body, `id="desktop-favorites"`) {
		t.Error("the Graded page's landing still shows the favorites")
	}

	body = landing("/search")
	if strings.Contains(body, "slab-showcase") || !strings.Contains(body, `id="desktop-favorites"`) {
		t.Error("the search landing lost its favorites, or shows slabs")
	}
}

// A card no graded store lists is on the Graded page for a reader who may see
// the slabs' sales, with every grade it sold in, and is:lastsold keeps the
// cards with a slab sold. Any other reader gets neither, and a notice.
func TestGradedLastSoldCards(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	cards := somePlainCardUUIDs(t, 3)
	psa9 := mtgban.Slab{Grader: "PSA", Score: 9}
	bgs10 := mtgban.Slab{Grader: "BGS", Score: 10}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 40, URL: "u", Slab: &psa9}},
			cards[2]: {{Conditions: "NM", Price: 40, URL: "u", Slab: &psa9}},
		}, mtgban.ScraperInfo{Name: "SLABSHOP", Shorthand: "SLABSHOP", GradedMode: true}),
	}, nil)
	now := time.Now()
	at := uint32(now.AddDate(0, 0, -1).Unix())
	previous := gradedSalesStore.Snapshot()
	t.Cleanup(func() { gradedSalesStore.Publish(previous) })
	sold := func(listing string) *salesvelocity.GradeSales {
		return &salesvelocity.GradeSales{Sales: []salesvelocity.GradedSale{{At: at, Cents: 5000, ListingID: listing}}}
	}
	gradedSalesStore.Publish(&salesvelocity.GradedSnapshot{Day: now, Cards: map[string]*salesvelocity.GradedCard{
		cards[0]: {Grades: map[mtgban.Slab]*salesvelocity.GradeSales{psa9: sold("100"), {Grader: "CGC", Score: 9}: sold("103")}},
		cards[1]: {Grades: map[mtgban.Slab]*salesvelocity.GradeSales{psa9: sold("101"), bgs10: sold("102")}},
	}})

	search := func(path string) string {
		rec := httptest.NewRecorder()
		testSite.Search(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Body.String()
	}
	shows := func(body, cardID string) bool {
		return strings.Contains(body, `data-card-id="`+cardID+`"`)
	}

	body := search("/graded?q=" + cards[1])
	if !shows(body, cards[1]) || !strings.Contains(body, "No offers") {
		t.Fatal("a card no store lists is not on the Graded page with its sales")
	}
	bgs, psa := strings.Index(body, "ebay.com/itm/102"), strings.Index(body, "ebay.com/itm/101")
	if psa < 0 || bgs < 0 || psa > bgs {
		t.Error("Last Sold does not list every grade sold, in the page's order")
	}
	if strings.Contains(body, "sales-more-grades") {
		t.Error("Last Sold folds one of two grades of a card with none on offer")
	}

	body = search("/graded?q=" + url.QueryEscape("is:lastsold"))
	if !shows(body, cards[0]) || !shows(body, cards[1]) || shows(body, cards[2]) {
		t.Error("is:lastsold does not keep exactly the cards a slab of sold")
	}
	body = search("/graded?q=" + url.QueryEscape("not:lastsold"))
	if !shows(body, cards[2]) || shows(body, cards[0]) || shows(body, cards[1]) {
		t.Error("not:lastsold does not keep exactly the cards no slab of sold")
	}

	// A slab filter judges the sales of a card no store lists.
	body = search("/graded?q=" + url.QueryEscape("grader:BGS score:10"))
	if !shows(body, cards[1]) || shows(body, cards[0]) || shows(body, cards[2]) {
		t.Error("grader: does not keep exactly the cards a slab of its sold")
	}
	if !strings.Contains(body, "ebay.com/itm/102") || strings.Contains(body, "ebay.com/itm/101") {
		t.Error("Last Sold lists a sale the slab filters leave out")
	}

	// It also judges the grades sold of a card a store lists.
	body = search("/graded?q=" + url.QueryEscape("grader:PSA"))
	if !strings.Contains(body, "ebay.com/itm/100") || strings.Contains(body, "ebay.com/itm/103") {
		t.Error("Last Sold of a card a store lists has a sale the slab filters leave out, or lacks one they keep")
	}

	// A grade's heading leads to a page with that grade alone.
	body = search("/graded?q=" + url.QueryEscape("is:lastsold"))
	link := regexp.MustCompile(`<a class="grade-link" href="(\?q=[^"]*)"[^>]*>BGS 10</a>`).FindStringSubmatch(body)
	if link == nil {
		t.Fatal("no heading links to the BGS 10s")
	}
	body = search("/graded" + html.UnescapeString(link[1]))
	if !shows(body, cards[1]) || !strings.Contains(body, "ebay.com/itm/102") || strings.Contains(body, "ebay.com/itm/101") || shows(body, cards[0]) {
		t.Error("the BGS 10 heading does not lead to the BGS 10s alone")
	}
	if strings.Contains(body, `class="grade-link"`) {
		t.Error("a page narrowed to one grade links its heading to itself")
	}

	// So does one on a store's own page, whose search has no query.
	body = search("/graded?store=SLABSHOP")
	if !strings.Contains(body, `href="?q=grader%3APSA&#43;score%3A9&amp;`) || !strings.Contains(body, "store=SLABSHOP") {
		t.Error("a store's page does not link its PSA 9 heading")
	}

	// The pills offer every grader the search has slabs from, whichever it
	// names, and only those with a slab of the score asked for.
	pills := func(body string) []string {
		var out []string
		for _, m := range regexp.MustCompile(`search-grader-pill( active)?" [^>]*>([^<]*)<`).FindAllStringSubmatch(body, -1) {
			out = append(out, m[2]+m[1])
		}
		return out
	}
	for query, want := range map[string][]string{
		"is:lastsold":                     {"All active", "PSA", "BGS", "CGC"},
		"is:lastsold grader:bgs":          {"All", "PSA", "BGS active", "CGC"},
		"is:lastsold grader:BGS score:10": {"All", "BGS active"},
		"not:lastsold":                    nil,
	} {
		got := pills(search("/graded?q=" + url.QueryEscape(query)))
		if !slices.Equal(got, want) {
			t.Errorf("%s: pills = %q, want %q", query, got, want)
		}
	}

	// Without the sales, neither the card nor the filter reads them.
	withSigMode(t, true, true)
	if shows(search("/graded?q="+cards[1]), cards[1]) {
		t.Error("a reader without the sales finds a card no store lists")
	}
	body = search("/graded?q=" + url.QueryEscape("is:lastsold"))
	if shows(body, cards[0]) || !strings.Contains(body, LastSoldLockedMessage) {
		t.Error("is:lastsold judges cards for a reader without the sales, or says nothing")
	}
	withSigMode(t, true, false)
	body = search("/search?q=" + url.QueryEscape("is:lastsold"))
	if shows(body, cards[0]) || !strings.Contains(body, LastSoldGradedMessage) {
		t.Error("is:lastsold runs off the Graded page, or says nothing")
	}

	// Of five grades none of which is on offer, the first three are open.
	five := map[mtgban.Slab]*salesvelocity.GradeSales{}
	for i := range 5 {
		five[mtgban.Slab{Grader: "PSA", Score: float64(10 - i)}] = sold(fmt.Sprint(200 + i))
	}
	gradedSalesStore.Publish(&salesvelocity.GradedSnapshot{Day: now, Cards: map[string]*salesvelocity.GradedCard{cards[1]: {Grades: five}}})
	body = search("/graded?q=" + cards[1])
	shown, folded, _ := strings.Cut(body, `<details class="sales-more-grades"><summary><span class="sales-more-open">2 more grades</span>`)
	for i, listing := range []string{"200", "201", "202", "203", "204"} {
		link := "ebay.com/itm/" + listing
		open, under := strings.Contains(shown, link), strings.Contains(folded, link)
		if open != (i < 3) || under != (i >= 3) {
			t.Errorf("grade %d of a card with none on offer: open %t, folded %t", i+1, open, under)
		}
	}
}

// A reader who may see the slabs' sales gets the newest slab sold of each card,
// newest first and never a best offer, a hammer price, a price of unknown basis
// or one too cheap for its grade; no other reader gets the carousel.
func TestGradedLandingSoldSlabs(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	cards := somePlainCardUUIDs(t, 3)
	psa9 := mtgban.Slab{Grader: "PSA", Score: 9}
	bgs10 := mtgban.Slab{Grader: "BGS", Score: 10}
	withPrices(t, nil, nil)
	now := time.Now()
	at := func(days int) uint32 { return uint32(now.AddDate(0, 0, -days).Unix()) }
	previous := gradedSalesStore.Snapshot()
	t.Cleanup(func() { gradedSalesStore.Publish(previous) })
	gradedSalesStore.Publish(&salesvelocity.GradedSnapshot{Day: now, Cards: map[string]*salesvelocity.GradedCard{
		cards[0]: {Grades: map[mtgban.Slab]*salesvelocity.GradeSales{
			psa9: {Sales: []salesvelocity.GradedSale{{At: at(1), Cents: 99900, BestOffer: true}, {At: at(5), Cents: 12300}}},
			bgs10: {Sales: []salesvelocity.GradedSale{
				{At: at(1), Cents: 11100, Doubtful: true},
				{At: at(1), Cents: 33300, Source: salesvelocity.SourceFanatics, Hammer: true},
				{At: at(2), Cents: 22200, Source: salesvelocity.SourceFanatics, BasisUnknown: true},
				{At: at(3), Cents: 45600, Source: salesvelocity.SourceFanatics},
			}},
		}},
		cards[1]: {Grades: map[mtgban.Slab]*salesvelocity.GradeSales{
			psa9: {Sales: []salesvelocity.GradedSale{{At: at(2), Cents: 7800}}},
		}},
	}})

	landing := func() string {
		rec := httptest.NewRecorder()
		testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/graded", nil))
		return rec.Body.String()
	}
	body := landing()
	for _, want := range []string{
		`href="/graded?q=is%3Alastsold"`,
		`<span class="slab-showcase-slab">BGS 10</span>`,
		`<span class="slab-showcase-price">$ 456.00</span>`,
		"Fanatics · ",
		`<span class="slab-showcase-price">$ 78.00</span>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the sold carousel is missing %q", want)
		}
	}
	if strings.Contains(body, "999.00") || strings.Contains(body, "333.00") || strings.Contains(body, "222.00") || strings.Contains(body, "111.00") || strings.Contains(body, "123.00") {
		t.Error("the sold carousel shows a best offer, a hammer price, a price of unknown basis, a doubtful price, or a card's older sale")
	}
	if strings.Index(body, `href="/graded?q=`+cards[1]+`"`) > strings.Index(body, `href="/graded?q=`+cards[0]+`"`) {
		t.Error("the sold carousel is not newest first")
	}
	if strings.Contains(body, cards[2]) {
		t.Error("the sold carousel shows a card with no sale")
	}

	withSigMode(t, true, true)
	if strings.Contains(landing(), "Graded slabs sold lately") {
		t.Error("a reader without the sales gets the sold carousel")
	}
}

// An open-mode reader sees a store that is no affiliate locked, or nothing of
// it where the config hides those stores, and is told why the carousel is empty.
func TestGradedLandingLocked(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, true)
	cards := somePlainCardUUIDs(t, 2)
	psa9 := &mtgban.Slab{Grader: "PSA", Score: 9}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 40, URL: "u", Slab: psa9}},
		}, mtgban.ScraperInfo{Name: "PARTNERSLABS", Shorthand: "PARTNERSLABS", GradedMode: true}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[1]: {{Conditions: "NM", Price: 77, URL: "u", Slab: psa9}},
		}, mtgban.ScraperInfo{Name: "OTHERSLABS", Shorthand: "OTHERSLABS", GradedMode: true}),
	}, nil)
	saved := affiliatesPtr.Load()
	t.Cleanup(func() { affiliatesPtr.Store(saved) })
	affiliatesPtr.Store(&AffiliatesConfig{List: []string{"PARTNERSLABS"}})
	withConfigCopy(t)

	landing := func() string {
		rec := httptest.NewRecorder()
		testSite.Search(rec, httptest.NewRequest(http.MethodGet, "/graded", nil))
		return rec.Body.String()
	}
	body := landing()
	if !strings.Contains(body, "40.00</span>") || strings.Contains(body, "77.00") || !strings.Contains(body, `data-lucide="lock"`) {
		t.Error("an open-mode reader does not see the affiliate's price and the other store locked")
	}

	Config().SearchHideNonAffiliates = true
	body = landing()
	if strings.Contains(body, `href="/graded?q=`+cards[1]+`"`) || !strings.Contains(body, `href="/graded?q=`+cards[0]+`"`) {
		t.Error("a hidden store's slab is on the carousel, or the affiliate's is not")
	}
	if strings.Contains(body, "store=OTHERSLABS") || !strings.Contains(body, "store=PARTNERSLABS") {
		t.Error("a hidden store has a button, or the affiliate has none")
	}
	affiliatesPtr.Store(&AffiliatesConfig{})
	body = landing()
	if !strings.Contains(body, "Join BAN to see the graded stores&#39; slabs") {
		t.Error("an empty carousel does not say the slabs are hidden")
	}
}

// Landing, random card and showcase: a slab shown with a price is a store's.
func TestAuctionSellerLeftOutOfTheGradedLanding(t *testing.T) {
	cardID := auctionStores(t)
	p := currentPrices()
	for _, slab := range p.showcase {
		if slab.shorthand == auctionShorthand {
			t.Errorf("the showcase carries the auction house's %v", slab.entry.Price)
		}
	}
	if len(p.showcase) == 0 || p.showcase[0].entry.Price != 900 {
		t.Errorf("showcase = %+v, want the store's 900", p.showcase)
	}
	if got := randomGradedUUID(p, []string{slabShorthand}); got != "" {
		t.Errorf("randomGradedUUID = %q with only the auction house left, want none", got)
	}
	if got := randomGradedUUID(p, nil); got != cardID {
		t.Errorf("randomGradedUUID = %q, want %q", got, cardID)
	}
	if _, err := findSellerByName(p, auctionName, false); err == nil {
		t.Error("an inventory is found by the auction house's name")
	}
	// A game whose only slabs are bids has no store: the menu, which cannot
	// see whether the reader is shown the lots, leaves the page out
	now := time.Now()
	withPrices(t, []mtgban.Seller{auctionSellerOf(cardID, now)}, nil)
	p = currentPrices()
	if p.hasGradedStores() {
		t.Error("an auction house alone puts the Graded page in the menu")
	}
	if len(p.showcase) != 0 || randomGradedUUID(p, nil) != "" || len(p.storeSellers()) != 0 {
		t.Errorf("with only the auction house, showcase %+v, random %q", p.showcase, randomGradedUUID(p, nil))
	}
}

// Swapping only an auction seller leaves the Graded landing's showcase as it
// was: it is rebuilt when a store of slabs changes, not at every auction
// refresh.
func TestAuctionSellerSwapDoesNotRebuildTheShowcase(t *testing.T) {
	now := time.Now()
	slabs := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"uuid-0": {{
		Conditions: "NM", Price: 900, Quantity: 1, Slab: &mtgban.Slab{Grader: "PSA", Score: 10},
	}}}, mtgban.ScraperInfo{Name: "Slabs", Shorthand: "ZZSLABS", GradedMode: true, InventoryTimestamp: &now})
	first := newPrices(nil, []mtgban.Seller{slabs, auctionSellerOf("uuid-0", now)}, nil, *newScraperIndex())
	if len(first.showcase) != 1 {
		t.Fatalf("showcase = %+v, want the store's slab", first.showcase)
	}
	swapped := newPrices(first, []mtgban.Seller{slabs, auctionSellerOf("uuid-1", now)}, nil, *newScraperIndex())
	if &swapped.showcase[0] != &first.showcase[0] {
		t.Error("swapping the auction seller rebuilt the showcase")
	}
	other := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"uuid-0": {{
		Conditions: "NM", Price: 800, Quantity: 1, Slab: &mtgban.Slab{Grader: "PSA", Score: 10},
	}}}, mtgban.ScraperInfo{Name: "Slabs", Shorthand: "ZZSLABS", GradedMode: true, InventoryTimestamp: &now})
	changed := newPrices(first, []mtgban.Seller{other, auctionSellerOf("uuid-0", now)}, nil, *newScraperIndex())
	if changed.showcase[0].entry.Price != 800 {
		t.Errorf("changing a store of slabs left the showcase at %v", changed.showcase[0].entry.Price)
	}
}

// lot is an auction house's entry for a slab: a bid, its count, its end and
// the house's premium, as internal/auctionlots builds one.
func lot(url string, bid float64, bids int, slab mtgban.Slab, ends time.Time, premium float64) mtgban.InventoryEntry {
	extra := map[string]float64{auctionlots.ExtraBids: float64(bids)}
	if !ends.IsZero() {
		extra[auctionlots.ExtraEndsAt] = float64(ends.Unix())
	}
	if premium > 0 {
		extra[auctionlots.ExtraPremiumPct] = premium
	}
	return mtgban.InventoryEntry{Conditions: "NM", Price: bid, Quantity: 1, URL: url, Slab: &slab, ExtraValues: extra, OriginalID: url, InstanceID: url}
}

// house is an auction house's seller over inv.
func house(name, shorthand string, inv mtgban.InventoryRecord) mtgban.Seller {
	now := time.Now()
	return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
		Name: name, Shorthand: shorthand, GradedMode: true, AuctionMode: true, InventoryTimestamp: &now,
	})
}

func quietSearchLog(t *testing.T) {
	t.Helper()
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
}

func TestGradedGroupsKeepLotsApart(t *testing.T) {
	now := time.Now()
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	psa9 := mtgban.Slab{Grader: "PSA", Score: 9}
	cgc10 := mtgban.Slab{Grader: "CGC", Score: 10}
	offer := func(store string, price float64, slab mtgban.Slab) SearchEntry {
		return SearchEntry{Shorthand: store, Price: price, Slab: &slab}
	}
	bid := func(store string, price float64, slab mtgban.Slab, ends time.Duration) SearchEntry {
		return SearchEntry{Shorthand: store, Price: price, Slab: &slab, EndsAt: now.Add(ends)}
	}
	sellers := map[string]map[mtgban.Condition][]SearchEntry{"card": {"NM": {
		offer("SHOPB", 950, psa10), offer("SHOPA", 900, psa10), offer("SHOPA", 400, cgc10),
	}}}
	lots := map[string]map[mtgban.Condition][]SearchEntry{"card": {"NM": {
		bid("HOUSEA", 5, psa10, 48*time.Hour), bid("HOUSEB", 7, psa9, 3*time.Hour), bid("HOUSEB", 6, psa10, time.Hour),
	}}}

	keys := gradedGroups(sellers, lots, true).keys()
	if want := []mtgban.Condition{"PSA 10", "PSA 9", "CGC 10"}; !slices.Equal(keys, want) {
		t.Errorf("grades = %q, want %q: a slab with lots alone keeps its place", keys, want)
	}
	if got := sellers["card"]["PSA 10"]; len(got) != 2 || got[0].Price != 900 {
		t.Errorf("the PSA 10 offers are %+v, want the two stores cheapest first", got)
	}
	if len(sellers["card"]["PSA 9"]) != 0 {
		t.Error("a lot is among the stores' offers")
	}
	if got := lots["card"]["PSA 10"]; len(got) != 2 || got[0].Shorthand != "HOUSEB" || got[1].Shorthand != "HOUSEA" {
		t.Errorf("the PSA 10 lots are %+v, want the one ending soonest first", got)
	}
	for _, entries := range lots["card"] {
		for _, entry := range entries {
			if entry.Price >= 400 {
				t.Errorf("a store's offer is among the lots: %+v", entry)
			}
		}
	}

	// With no lots the grades are regroupBySlab's, and so are the offers
	fresh := func() map[string]map[mtgban.Condition][]SearchEntry {
		return map[string]map[mtgban.Condition][]SearchEntry{"card": {"NM": {
			offer("SHOPB", 950, psa10), offer("SHOPA", 900, psa10), offer("SHOPA", 400, cgc10), offer("SHOPC", 10, mtgban.Slab{}),
		}}}
	}
	for _, byPrice := range []bool{false, true} {
		got, want := fresh(), fresh()
		gotKeys, wantKeys := gradedGroups(got, nil, byPrice).keys(), regroupBySlab(want, offerOrder(byPrice)).keys()
		if !slices.Equal(gotKeys, wantKeys) || groupsText(got) != groupsText(want) {
			t.Errorf("byPrice %v: without lots the grades are %q and %v, regroupBySlab gives %q and %v", byPrice, gotKeys, got, wantKeys, want)
		}
	}
}

// An eBay listing of a grader the page does not list comes as the zero slab:
// it adds Other slabs, once and last, beside the stores' own.
func TestGradedGroupsFileUnlistedEbayGradersUnderOtherSlabs(t *testing.T) {
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	sellers := map[string]map[mtgban.Condition][]SearchEntry{"card": {"NM": {{Shorthand: "SHOPA", Price: 900, Slab: &psa10}}}}
	keys := gradedGroups(sellers, nil, true, mtgban.Slab{Grader: "CGC", Score: 10}, mtgban.Slab{}).keys()
	want := []mtgban.Condition{"PSA 10", "CGC 10", otherSlabs}
	if !slices.Equal(keys, want) {
		t.Errorf("grades = %q, want %q", keys, want)
	}
	other := mtgban.Slab{}
	sellers = map[string]map[mtgban.Condition][]SearchEntry{"card": {"NM": {
		{Shorthand: "SHOPA", Price: 900, Slab: &psa10}, {Shorthand: "SHOPB", Price: 5, Slab: &other},
	}}}
	keys = gradedGroups(sellers, nil, true, mtgban.Slab{}).keys()
	want = []mtgban.Condition{"PSA 10", otherSlabs}
	if !slices.Equal(keys, want) {
		t.Errorf("with a store's other slab too, grades = %q, want %q", keys, want)
	}
}

// groupsText spells each card's groups in order, the store, price and slab of each row.
func groupsText(found map[string]map[mtgban.Condition][]SearchEntry) string {
	var out strings.Builder
	for _, cardID := range slices.Sorted(maps.Keys(found)) {
		for _, group := range slices.Sorted(maps.Keys(found[cardID])) {
			fmt.Fprintf(&out, "%s %s:", cardID, group)
			for _, e := range found[cardID][group] {
				fmt.Fprintf(&out, " %s %v %s", e.Shorthand, e.Price, e.SlabName())
			}
			out.WriteString("\n")
		}
	}
	return out.String()
}

func TestAuctionRowWords(t *testing.T) {
	ends := time.Date(2026, 12, 6, 18, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		entry                      SearchEntry
		word, count, premium, text string
	}{
		{SearchEntry{Bids: 3, PremiumPct: 20, EndsAt: ends}, "bid", "3 bids", "+20%", "ends Dec 6, 18:30 UTC"},
		{SearchEntry{Bids: 1, PremiumPct: 17.5, EndsAt: ends}, "bid", "1 bid", "+17.5%", "ends Dec 6, 18:30 UTC"},
		{SearchEntry{Bids: 0, EndsAt: ends.In(time.FixedZone("EST", -5*3600))}, "opening bid", "", "", "ends Dec 6, 18:30 UTC"},
	} {
		e := tc.entry
		if e.BidWord() != tc.word || e.BidCount() != tc.count || e.PremiumNote() != tc.premium || e.EndsText() != tc.text {
			t.Errorf("%+v: %q %q %q %q, want %q %q %q %q", e, e.BidWord(), e.BidCount(), e.PremiumNote(), e.EndsText(), tc.word, tc.count, tc.premium, tc.text)
		}
		if e.EndsISO() != "2026-12-06T18:30:00Z" {
			t.Errorf("%+v: datetime %q", e, e.EndsISO())
		}
	}
}

// liveAuctionFixture serves a store asking $900 for a PSA 10 of a card and two
// houses' lots: a $5 bid on the same slab, an opening bid on a PSA 9 no store
// has, an ended lot, a lot with no end, and a lot from a house that states no
// premium; and a second card no store lists, with one lot. It returns both cards.
func liveAuctionFixture(t *testing.T) []string {
	t.Helper()
	skipWithoutDatastore(t)
	quietSearchLog(t)
	cards := somePlainCardUUIDs(t, 2)
	now := time.Now()
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	psa9 := mtgban.Slab{Grader: "PSA", Score: 9}
	cgc10 := mtgban.Slab{Grader: "CGC", Score: 10}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 900, Quantity: 1, URL: "https://slabs.example/1", Slab: &psa10}},
		}, mtgban.ScraperInfo{Name: "SLABSHOP", Shorthand: "SLABSHOP", GradedMode: true, InventoryTimestamp: &now}),
		house("Zz Fanatics", "ZZFAN", mtgban.InventoryRecord{
			cards[0]: {
				lot("https://lots.example/later", 5, 3, psa10, now.Add(50*time.Hour), 20),
				lot("https://lots.example/opening", 7, 0, psa9, now.Add(3*time.Hour), 20),
				lot("https://lots.example/ended", 6, 4, psa10, now.Add(-time.Hour), 20),
				lot("https://lots.example/noend", 8, 2, psa10, time.Time{}, 20),
			},
			cards[1]: {lot("https://lots.example/alone", 12, 2, psa10, now.Add(5*time.Hour), 20)},
		}),
		house("Zz Alt", "ZZALT", mtgban.InventoryRecord{
			cards[0]: {
				lot("https://lots.example/sooner", 11, 1, psa10, now.Add(26*time.Hour), 0),
				lot("https://lots.example/cgc", 9, 1, cgc10, now.Add(26*time.Hour), 0),
			},
		}),
	}, nil)
	return cards
}

// A pill puts its grader in place of the one asked for and keeps the rest of
// the search; All drops the score as well.
func TestGraderPills(t *testing.T) {
	psa := FilterEntryElem{Name: "grader", Values: []string{"psa"}}
	score := FilterEntryElem{Name: "score", ValuesFloat64: []float64{10}}
	store := url.Values{"store": {"SLABSHOP"}}
	both := []string{"PSA", "BGS"}
	cases := []struct {
		name    string
		search  gradeSearch
		filters []FilterEntryElem
		graders []string
		want    []GraderPill
	}{
		{"plain", gradeSearch{"bayou f:foil", url.Values{}}, nil, both, []GraderPill{
			{"", "?q=bayou+f%3Afoil", true}, {"PSA", "?q=bayou+f%3Afoil+grader%3APSA", false}, {"BGS", "?q=bayou+f%3Afoil+grader%3ABGS", false},
		}},
		{"a grade", gradeSearch{"bayou grader:psa score:10", url.Values{}}, []FilterEntryElem{psa, score}, both, []GraderPill{
			{"", "?q=bayou", false}, {"PSA", "?q=bayou+score%3A10+grader%3APSA", true}, {"BGS", "?q=bayou+score%3A10+grader%3ABGS", false},
		}},
		{"a store's page", gradeSearch{"", store}, nil, both, []GraderPill{
			{"", "?q=&store=SLABSHOP", true}, {"PSA", "?q=grader%3APSA&store=SLABSHOP", false}, {"BGS", "?q=grader%3ABGS&store=SLABSHOP", false},
		}},
		{"takes no filter", gradeSearch{}, nil, both, nil},
		{"one grader", gradeSearch{"bayou", url.Values{}}, nil, []string{"PSA"}, nil},
		{"one grader, asked for", gradeSearch{"bayou grader:psa", url.Values{}}, []FilterEntryElem{psa}, []string{"PSA"}, []GraderPill{
			{"", "?q=bayou", false}, {"PSA", "?q=bayou+grader%3APSA", true},
		}},
	}
	for _, c := range cases {
		got := graderPills(c.search, c.filters, c.graders)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: pills = %+v, want %+v", c.name, got, c.want)
		}
	}
}

// Every grader a button or a pill can name is a value its count registers, and
// is in the palette's grader: menu.
func TestGraderButtonsTracked(t *testing.T) {
	name, _ := observability.Lookup("ui.graded.grader")
	if !slices.Equal(name.Enum, mtgban.Graders()) {
		t.Errorf("ui.graded.grader registers %q, want %q", name.Enum, mtgban.Graders())
	}
	pills, _ := observability.Lookup("ui.graded.grader_filter")
	if want := append([]string{"all"}, mtgban.Graders()...); !slices.Equal(pills.Enum, want) {
		t.Errorf("ui.graded.grader_filter registers %q, want %q", pills.Enum, want)
	}
	menu, err := os.ReadFile("js/palette-providers.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, grader := range mtgban.Graders() {
		if !strings.Contains(string(menu), "{ value: '"+grader+"', label:") {
			t.Errorf("the palette's grader: menu lacks %s", grader)
		}
	}
}

// Each house is counted under its own shorthand, a value ui.graded.lot
// registers, and a phone's pane under "auctions".
func TestGradedLotTrackedByHouse(t *testing.T) {
	name, ok := observability.Lookup("ui.graded.lot")
	if !ok {
		t.Fatal("ui.graded.lot is not registered")
	}
	var shorthands []string
	for _, h := range auctionlots.Houses() {
		shorthands = append(shorthands, h.Shorthand)
	}
	slices.Sort(shorthands)
	enum := slices.Sorted(slices.Values(name.Enum))
	if !slices.Equal(enum, shorthands) {
		t.Errorf("ui.graded.lot's values are %q, the houses' shorthands %q", enum, shorthands)
	}
	pane, ok := observability.Lookup("ui.cards.pane")
	if !ok || !slices.Contains(pane.Enum, "auctions") {
		t.Error("ui.cards.pane does not take auctions")
	}
}

// A broad search cut at the cap keeps the cards stores offer over the cards
// listed for a lot alone, which go after them only when the cap would cut.
func TestGradedCapKeepsStoreCardsOverLots(t *testing.T) {
	cards := liveAuctionFixture(t)
	p := currentPrices()
	config := SearchConfig{}
	gradedSearch(&config)
	keys := []string{cards[1], cards[0]}
	lots := liveLots(p, keys, config, time.Now())
	stores := newPostStores(backend(), p, httptest.NewRequest(http.MethodGet, "/graded", nil), config)
	if got := gradedKeys(stores, keys, nil, lots, 10); !slices.Equal(got, keys) {
		t.Errorf("under the cap the cards are %q, want %q in the order found", got, keys)
	}
	got := gradedKeys(stores, keys, nil, lots, 1)
	if len(got) != 2 || got[0] != cards[0] {
		t.Errorf("over the cap the cards are %q, want the store's %s first", got, cards[0])
	}
}

// A grade's heading adds what the search lacks of its grader and score, keeps
// the page's other parameters and links nowhere once both are asked for.
func TestGradeSearchLink(t *testing.T) {
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	sorted := PageVars{ReverseMode: true, SearchVars: SearchVars{SearchSort: "alpha", SearchScope: "f:foil"}}
	cases := []struct {
		name   string
		vars   PageVars
		config SearchConfig
		query  string
		slab   mtgban.Slab
		want   string
	}{
		{name: "plain", query: "bayou s:3ED", slab: psa10, want: "?q=bayou+s%3A3ED+grader%3APSA+score%3A10"},
		{name: "half step and label", query: "bayou", slab: mtgban.Slab{Grader: "BGS", Score: 9.5, Label: "Gem Mint"}, want: "?q=bayou+grader%3ABGS+score%3A9.5"},
		{name: "parameters", vars: sorted, query: "bayou", slab: psa10, want: "?q=bayou+grader%3APSA+score%3A10&reverse=true&scope=f%3Afoil&sort=alpha"},
		{name: "store alone", vars: PageVars{SearchVars: SearchVars{SearchStore: searchStore{Shorthand: "SLABSHOP"}}}, slab: psa10, want: "?q=grader%3APSA+score%3A10&store=SLABSHOP"},
		{name: "scope alone", vars: PageVars{SearchVars: SearchVars{SearchScope: "f:foil"}}, slab: psa10, want: "?q=grader%3APSA+score%3A10&scope=f%3Afoil"},
		{name: "grader asked", query: "bayou grader:psa", slab: psa10, want: "?q=bayou+grader%3Apsa+score%3A10"},
		{name: "both asked", query: "bayou score:10 grader:PSA", slab: psa10},
		{name: "no score", query: "bayou", slab: mtgban.Slab{Grader: "PSA", Label: "Authentic"}},
		{name: "a card by id", config: SearchConfig{SearchMode: "hashing", FullQuery: "Bayou s:3ED"}, query: "some-id", slab: psa10, want: "?q=Bayou+s%3A3ED+grader%3APSA+score%3A10"},
		{name: "cards by id", config: SearchConfig{SearchMode: "hashing"}, query: "id-1,id-2", slab: psa10},
		{name: "scryfall", config: SearchConfig{SearchMode: "scryfall", FullQuery: "bayou sm:scryfall"}, query: "bayou sm:scryfall", slab: psa10},
		{name: "too long", query: strings.Repeat("a", MaxSearchQueryLen), slab: psa10},
	}
	for _, c := range cases {
		got := newGradeSearch(&c.vars, c.config, c.query).link(c.slab)
		if got != c.want {
			t.Errorf("%s: link = %q, want %q", c.name, got, c.want)
		}
	}
}

// popSource is a stand-in for a population source: its newest pull and rows.
type popSource struct{ rows []gradedpop.Row }

func (p popSource) Newest(context.Context, string) (sql.NullTime, error) {
	return sql.NullTime{Time: time.Now(), Valid: len(p.rows) > 0}, nil
}

func (p popSource) Rows(context.Context, string, time.Time) ([]gradedpop.Row, error) {
	return p.rows, nil
}

// publishPop makes counts the population counts of ebayCard until the test
// ends, as the first source gives them.
func publishPop(t *testing.T, counts map[mtgban.Slab]int) { t.Helper(); publishPopVia(t, counts, 0) }

// publishPopFromGraders is publishPop with the counts the second source's.
func publishPopFromGraders(t *testing.T, counts map[mtgban.Slab]int) {
	t.Helper()
	publishPopVia(t, counts, 1)
}

// publishPopVia loads the store with sources of which only the one at index
// holds counts.
func publishPopVia(t *testing.T, counts map[mtgban.Slab]int, index int) {
	t.Helper()
	var rows []gradedpop.Row
	for slab, copies := range counts {
		if slab.Label != "" {
			t.Fatalf("publishPop has no label key for %q", slab.Label)
		}
		rows = append(rows, gradedpop.Row{ProductID: 1, Printing: "Normal", Grader: slab.Grader, Grade: slab.Score, Count: copies, PulledAt: time.Now()})
	}
	game := gameMap[Config().Game]
	sources := []gradedpop.Named{
		{Name: "pokemonpricetracker", Source: popSource{}, Game: game},
		{Name: "graders", Source: popSource{}, Game: "Fixture"},
	}
	sources[index].Source = popSource{rows: rows}
	gradedPopStore.Matcher = func(*matcher.Backend) func(int64, string) string {
		return func(int64, string) string { return ebayCard }
	}
	t.Cleanup(func() {
		gradedPopStore.Matcher = nil
		gradedPopStore.Publish("", nil, time.Time{}, nil)
	})
	if _, problem := gradedPopStore.Load(context.Background(), game, sources, &matcher.Backend{}, time.Now()); problem != "" {
		t.Fatalf("publishing the counts: %s", problem)
	}
}

// A grade's population count follows it in every column that heads it, on
// desktop and phone, and a grade with no count says nothing of one. The
// grade's own name, which its link and the other columns go by, is unchanged.
func TestGradedPageShowsPopulationCounts(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(1, ebayListing(1, 100, time.Hour))})
	publishPop(t, map[mtgban.Slab]int{psa10: 1715, {Grader: "PSA", Score: 3}: 42})
	heading := regexp.MustCompile(`>PSA 10(?:</a>)? <span class="grade-pop" title="Copies graded PSA 10, as of [^"]+">Pop 1,715</span>`)
	for _, agent := range []string{"", iPhone} {
		body := renderGraded(t, s, agent)
		if got := len(heading.FindAllString(body, -1)); got < 2 {
			t.Errorf("%q: %d PSA 10 headings with the count, want the Sellers' and eBay's", agent, got)
		}
		if all, tens := strings.Count(body, `class="grade-pop"`), strings.Count(body, "Pop 1,715"); all != tens {
			t.Errorf("%q: %d counts drawn, %d of them the PSA 10's: a grade without one shows one", agent, all, tens)
		}
		if !strings.Contains(body, "CGC 9.5") {
			t.Errorf("%q: the CGC 9.5, which has no count, is not listed", agent)
		}
	}
}

// Last Sold's headings take the counts of their own card and grade.
func TestPopSales(t *testing.T) {
	sales := map[string]SlabSales{
		"a": {Shown: []salesvelocity.Group{{Grade: "PSA 10"}}, More: []salesvelocity.Group{{Grade: "PSA 9"}, {Grade: "BGS 10 Black Label"}}},
		"b": {Shown: []salesvelocity.Group{{Grade: "PSA 10"}}},
	}
	popSales(sales, map[string]map[mtgban.Condition]GradedPop{"a": {"PSA 10": {Text: "Pop 5"}, "BGS 10 Black Label": {Text: "Pop 1"}}})
	got := []string{sales["a"].Shown[0].Pop, sales["a"].More[0].Pop, sales["a"].More[1].Pop, sales["b"].Shown[0].Pop}
	if want := []string{"Pop 5", "", "Pop 1", ""}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
