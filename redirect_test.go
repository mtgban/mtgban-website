package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
)

// A scryfall link reaches the same card here: swap the host, keep the path.
func TestCardRedirectFollowsScryfallsShape(t *testing.T) {
	skipWithoutDatastore(t)
	for _, tt := range []struct {
		name string
		path string
		want string
	}{
		{"set and number", "/card/lea/1", "Animate Wall s:lea cns:1"},
		{"the name scryfall appends", "/card/otj/1/another-round", "Another Round s:otj cns:1"},
		{"anything else past it", "/card/10e/1%E2%98%85/ancestors-chosen/en", "Ancestor's Chosen s:10e cns:1★"},
		{"a trailing slash", "/card/sld/1/", "Snow-Covered Plains s:sld cns:1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			testSite.CardRedirect(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))

			if rec.Code != http.StatusFound {
				t.Fatalf("%s answered %d, want a redirect", tt.path, rec.Code)
			}
			got, err := url.Parse(rec.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			if got.Path != "/search" {
				t.Errorf("landed on %q, want the search", got.Path)
			}
			if q := got.Query().Get("q"); q != tt.want {
				t.Errorf("asked %q, want %q", q, tt.want)
			}
		})
	}
}

// Every part is optional from the right, and a path that names less asks for
// more rather than for nothing.
func TestCardRedirectWidensAShortPath(t *testing.T) {
	for _, tt := range []struct {
		name string
		path string
		want string
	}{
		{"a set alone is the set", "/card/lea", "s:lea"},
		{"with a trailing slash", "/card/lea/", "s:lea"},
		{"nothing at all is the search", "/card/", ""},
		{"and so is a number with no set", "/card//1", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			testSite.CardRedirect(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))

			if rec.Code != http.StatusFound {
				t.Fatalf("%s answered %d, want a redirect", tt.path, rec.Code)
			}
			got, err := url.Parse(rec.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			if got.Path != "/search" {
				t.Errorf("landed on %q, want the search", got.Path)
			}
			if q := got.Query().Get("q"); q != tt.want {
				t.Errorf("asked %q, want %q", q, tt.want)
			}
			// Nothing to ask for is no question at all, not an empty one.
			if tt.want == "" && got.RawQuery != "" {
				t.Errorf("landed on %q, want the bare search", got.RawQuery)
			}
		})
	}
}

// And a set alone reaches the set.
func TestCardRedirectSetAloneFindsTheSet(t *testing.T) {
	skipWithoutDatastore(t)
	set, err := backend().GetSet("LEA")
	if err != nil {
		t.Skip("this datastore has no LEA")
	}

	rec := httptest.NewRecorder()
	testSite.CardRedirect(rec, httptest.NewRequest(http.MethodGet, "/card/lea", nil))
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), loc.Query().Get("q"), nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) < len(set.Cards) {
		t.Errorf("the set came to %d results, want at least its %d cards", len(keys), len(set.Cards))
	}
	for _, key := range keys {
		co, err := backend().GetUUID(key)
		if err != nil {
			t.Fatal(err)
		}
		if co.SetCode != "LEA" {
			t.Errorf("landed on a %s card, want only LEA", co.SetCode)
			break
		}
	}
}

// And the query it hands over is one the search resolves to that printing -
// every finish of it, which is the reason it is a search and not a lookup.
func TestCardRedirectLandsOnThePrinting(t *testing.T) {
	skipWithoutDatastore(t)
	set, err := backend().GetSet("LEA")
	if err != nil || len(set.Cards) == 0 {
		t.Skip("this datastore has no LEA")
	}
	card := set.Cards[0]

	rec := httptest.NewRecorder()
	testSite.CardRedirect(rec, httptest.NewRequest(http.MethodGet, "/card/lea/"+card.Number, nil))
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}

	keys, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), loc.Query().Get("q"), nil, nil, nil))
	if err != nil {
		t.Fatalf("the query the redirect hands over does not run: %v", err)
	}
	if len(keys) == 0 {
		t.Fatalf("%q found nothing, want %s", loc.Query().Get("q"), card.Name)
	}
	for _, key := range keys {
		co, err := backend().GetUUID(key)
		if err != nil {
			t.Fatal(err)
		}
		if co.Name != card.Name {
			t.Errorf("landed on %s, want %s", co.Name, card.Name)
		}
	}
}

// The third part is a finish, and scryfall fills the same position with the
// card's name, so it counts only when it names one.
func TestCardRedirectTakesAFinishOrTheName(t *testing.T) {
	skipWithoutDatastore(t)
	if _, err := backend().GetSet("OTJ"); err != nil {
		t.Skip("this datastore has no OTJ")
	}

	for _, tt := range []struct{ path, want string }{
		{"/card/otj/1/foil", "Another Round s:otj cns:1 f:foil"},
		{"/card/otj/1/nonfoil", "Another Round s:otj cns:1 f:nonfoil"},
		// Scryfall's own link, whose third part is the card
		{"/card/otj/1/another-round", "Another Round s:otj cns:1"},
		// A finish this printing is not sold in is not one of its finishes
		{"/card/otj/1/etched", "Another Round s:otj cns:1"},
	} {
		rec := httptest.NewRecorder()
		testSite.CardRedirect(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))
		got, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if q := got.Query().Get("q"); q != tt.want {
			t.Errorf("%s asked %q, want %q", tt.path, q, tt.want)
		}
	}
}

// And the finish narrows the search to that one printing rather than to
// nothing, which is the only reason to pass it on.
func TestCardRedirectFinishNarrowsTheResults(t *testing.T) {
	skipWithoutDatastore(t)
	if _, err := backend().GetSet("OTJ"); err != nil {
		t.Skip("this datastore has no OTJ")
	}

	run := func(path string) []string {
		rec := httptest.NewRecorder()
		testSite.CardRedirect(rec, httptest.NewRequest(http.MethodGet, path, nil))
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		keys, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), loc.Query().Get("q"), nil, nil, nil))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return keys
	}

	family := run("/card/otj/1")
	if len(family) < 2 {
		t.Fatalf("the whole printing came to %d results, want its finishes", len(family))
	}
	foil := run("/card/otj/1/foil")
	if len(foil) != 1 {
		t.Fatalf("asking for the foil came to %d results, want 1", len(foil))
	}
	co, err := backend().GetUUID(foil[0])
	if err != nil {
		t.Fatal(err)
	}
	if !co.Foil {
		t.Errorf("asking for the foil landed on the %s printing", co.Finish)
	}
}

// The number is matched as printed: a star or a dagger is what tells two
// printings of one number apart, and cn: answered both.
func TestCardRedirectKeepsTheNumberAsPrinted(t *testing.T) {
	skipWithoutDatastore(t)
	if _, err := backend().GetSet("4ED"); err != nil {
		t.Skip("this datastore has no 4ED")
	}

	rec := httptest.NewRecorder()
	testSite.CardRedirect(rec, httptest.NewRequest(http.MethodGet, "/card/4ed/107†", nil))
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), loc.Query().Get("q"), nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) == 0 {
		t.Fatal("the daggered number found nothing")
	}
	for _, key := range keys {
		co, err := backend().GetUUID(key)
		if err != nil {
			t.Fatal(err)
		}
		if co.Number != "107†" {
			t.Errorf("landed on #%s (%s), want the daggered printing", co.Number, co.Name)
		}
	}
}

// A card whose name is a finish. The word is read as the finish either way,
// so scryfall's link for Foil, /card/uma/55/foil, lands on the foil printing
// of it: the position means one thing wherever it is read, and the card entire
// is the same link without the word.
func TestCardRedirectReadsAFinishOverAName(t *testing.T) {
	skipWithoutDatastore(t)
	ids, err := backend().SearchEquals("Foil")
	if err != nil || len(ids) == 0 {
		t.Skip("this datastore has no card named Foil")
	}
	co, err := backend().GetUUID(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if !backend().HasFoilPrinting(co.Name, co.SetCode) {
		t.Skip("the card named Foil has no foil printing here, so nothing collides")
	}

	ask := func(path string) (string, []string) {
		t.Helper()
		rec := httptest.NewRecorder()
		testSite.CardRedirect(rec, httptest.NewRequest(http.MethodGet, path, nil))
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		query := loc.Query().Get("q")
		keys, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		return query, keys
	}

	base := "/card/" + co.SetCode + "/" + co.Number
	query, keys := ask(base + "/foil")
	if !strings.Contains(query, "f:foil") {
		t.Errorf("asked %q, want the finish", query)
	}
	if len(keys) != 1 {
		t.Fatalf("%q came to %d results, want the one foil printing", query, len(keys))
	}
	card, err := backend().GetUUID(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	if card.Name != co.Name || !card.Foil {
		t.Errorf("landed on %s (foil=%v), want the foil of %s", card.Name, card.Foil, co.Name)
	}

	// The card entire is the same link without the word.
	query, keys = ask(base)
	if strings.Contains(query, "f:") {
		t.Errorf("asked %q, want no finish at all", query)
	}
	if len(keys) < 2 {
		t.Errorf("%q came to %d results, want every finish of the card", query, len(keys))
	}
}

// cardPath is the /card/<set>/<number>[/<finish>] shape a link to a printing
// arrives in, escaped the way a browser sends it.
func cardPath(co *matcher.CardObject, finish string) string {
	path := "/card/" + url.PathEscape(co.SetCode) + "/" + url.PathEscape(co.Number)
	if finish != "" {
		path += "/" + url.PathEscape(finish)
	}
	return path
}

// A path that names a finish comes back with the name in front: the filters
// find the printing, the name is what the search box shows for it.
func TestCardPathComesBackWithItsName(t *testing.T) {
	skipWithoutDatastore(t)
	set, err := backend().GetSet("LEA")
	if err != nil || len(set.Cards) == 0 {
		t.Skip("this datastore has no LEA")
	}

	for _, id := range backend().FinishSiblings(set.Cards[0].UUID) {
		co, err := backend().GetUUID(id)
		if err != nil {
			t.Fatal(err)
		}
		path := cardPath(co, co.Finish)

		rec := httptest.NewRecorder()
		testSite.CardRedirect(rec, httptest.NewRequest(http.MethodGet, path, nil))
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		query := loc.Query().Get("q")
		if !strings.HasPrefix(query, co.Name+" ") {
			t.Errorf("%s asked %q, want it to open with %s", path, query, co.Name)
		}
		keys, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 1 || keys[0] != id {
			t.Errorf("%q came to %v, want just %s", query, keys, id)
		}
	}
}

// The name a query opens with is a label, and it only goes in where the number
// it labels named one card. This is the rule itself, with no datastore behind
// it: the games that break it are not the game CI loads, so the cases live
// here as cards rather than as a datastore to find them in.
func TestOpeningNameLabelsWithoutNarrowing(t *testing.T) {
	cards := func(names ...string) []matcher.Card {
		out := make([]matcher.Card, len(names))
		for i, name := range names {
			out[i] = matcher.Card{Name: name, Number: "1", SetCode: "TST"}
		}
		return out
	}

	for _, tc := range []struct {
		why   string
		cards []matcher.Card
		want  string
	}{{
		why:   "the one card at a number is named",
		cards: cards("Black Lotus"),
		want:  "Black Lotus",
	}, {
		why:   "every printing of the one name still names it",
		cards: cards("Forest", "Forest", "Forest"),
		want:  "Forest",
	}, {
		why:   "one name spelled two ways is still one name",
		cards: cards("Elemental HERO Rampart Blaster", "Elemental Hero Rampart Blaster"),
		want:  "Elemental HERO Rampart Blaster",
	}, {
		why:   "two names under one number name neither: HS SEA083//SEA247",
		cards: cards("Marlynn // Treasure Island", "Marlynn // Arrows Back"),
		want:  "",
	}, {
		why:   "and the order they come in does not pick one",
		cards: cards("Marlynn // Arrows Back", "Marlynn // Treasure Island"),
		want:  "",
	}, {
		why:   "a number no card sits at is not named",
		cards: nil,
		want:  "",
	}} {
		t.Run(tc.why, func(t *testing.T) {
			if got := openingName(tc.cards); got != tc.want {
				t.Errorf("openingName(%v) = %q, want %q", tc.cards, got, tc.want)
			}
		})
	}
}

// A request line in absolute form names a host of the client's choosing; the
// redirect stays on this site whatever it names.
func TestRedirectsIgnoreRequestHost(t *testing.T) {
	for _, c := range []struct {
		target string
		handle func(http.ResponseWriter, *http.Request)
		want   string
	}{
		{"http://evil.example/card/", testSite.CardRedirect, "/search"},
	} {
		rec := httptest.NewRecorder()
		c.handle(rec, httptest.NewRequest(http.MethodGet, c.target, nil))
		if got := rec.Header().Get("Location"); got != c.want {
			t.Errorf("%s: Location %q, want %q", c.target, got, c.want)
		}
	}
}

func TestRandomRedirectIsCounted(t *testing.T) {
	rows := withFeatureCounter(t)
	testSite.RandomSearch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/random", nil))
	testSite.RandomSearch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/random?chart=a,b&modal=1", nil))
	testSite.RandomSealedSearch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/randomsealed", nil))
	got := rows.rows()
	wantRow(t, got, "", "redirect.random", "card", 1)
	wantRow(t, got, "", "redirect.random", "chart_modal", 1)
	wantRow(t, got, "", "redirect.random", "sealed", 1)
}

func TestViewToggleIsCounted(t *testing.T) {
	rows := withFeatureCounter(t)
	desktop := httptest.NewRequest(http.MethodGet, "/toggle-mobile?redirect=/search", nil)
	desktop.AddCookie(&http.Cookie{Name: "MobileView", Value: "false"})
	toggleMobileView(httptest.NewRecorder(), desktop)
	mobile := httptest.NewRequest(http.MethodGet, "/toggle-mobile", nil)
	mobile.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
	toggleMobileView(httptest.NewRecorder(), mobile)
	got := rows.rows()
	wantRow(t, got, "", "view.toggle", "to_mobile", 1)
	wantRow(t, got, "", "view.toggle", "to_desktop", 1)
}

// goClickSite has one store, TEST, selling and buying the fixture card.
func goClickSite(t *testing.T) *site {
	t.Helper()
	info := mtgban.ScraperInfo{Name: "Test Store", Shorthand: "TEST"}
	inv := mtgban.InventoryRecord{"FIXTUREA-1": {{Conditions: "NM", Price: 1.25, Quantity: 1, URL: "https://store.example/sell"}}}
	bl := mtgban.BuylistRecord{"FIXTUREA-1": {{Conditions: "NM", BuyPrice: 0.8, Quantity: 1, URL: "https://store.example/buy"}}}
	sellers := []mtgban.Seller{mtgban.NewSellerFromInventory(inv, info)}
	vendors := []mtgban.Vendor{mtgban.NewVendorFromBuylist(bl, info)}
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01",
		[][2]string{{"Fixture Card Alpha", "1"}})
	return fixtureSite(t, b, sellers, vendors)
}

func TestGoClickIsCounted(t *testing.T) {
	s := goClickSite(t)
	rows := withFeatureCounter(t)
	for _, c := range []struct{ path, location string }{
		{"/go/r/TEST/FIXTUREA-1", "https://store.example/sell"},
		{"/go/i/TEST/FIXTUREA-1", "https://store.example/sell"},
		{"/go/b/TEST/FIXTUREA-1", "https://store.example/buy"},
		{"/go/TEST/FIXTUREA-1", "https://store.example/sell"},
		{"/go/r/test%20store/FIXTUREA-1", "https://store.example/sell"},
		{"/go/b/test%20store/FIXTUREA-1", "https://store.example/buy"},
	} {
		rec := httptest.NewRecorder()
		s.Redirect(rec, httptest.NewRequest(http.MethodGet, c.path, nil))
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != c.location {
			t.Errorf("%s = %d %q, want 302 %q", c.path, rec.Code, rec.Header().Get("Location"), c.location)
		}
	}
	rec := httptest.NewRecorder()
	s.Redirect(rec, httptest.NewRequest(http.MethodGet, "/go/r/NOPE/FIXTUREA-1", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown store = %d, want 404", rec.Code)
	}
	got := rows.rows()
	wantRow(t, got, "TEST", "go.click", "r", 3)
	wantRow(t, got, "TEST", "go.click", "i", 1)
	wantRow(t, got, "TEST", "go.click", "b", 2)
	wantRow(t, got, "TEST", "click.priced", "link_retail", 4)
	wantRow(t, got, "TEST", "click.cents", "link_retail", 500)
	wantRow(t, got, "TEST", "click.priced", "link_buylist", 2)
	wantRow(t, got, "TEST", "click.cents", "link_buylist", 160)
	if n := len(find(got, "go.click")); n != 3 {
		t.Errorf("go.click rows = %d, want 3", n)
	}
}

func TestDeepLinksAreCounted(t *testing.T) {
	rows := withFeatureCounter(t)
	testSite.CardRedirect(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/card/uma/55", nil))
	testSite.SealedRedirect(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/sealed/uma", nil))
	got := rows.rows()
	wantRow(t, got, "", "redirect.card", "", 1)
	wantRow(t, got, "", "redirect.sealed", "", 1)
}

func TestPartnerAndDiscordLinksAreCounted(t *testing.T) {
	rows := withFeatureCounter(t)
	rec := httptest.NewRecorder()
	partnerRedirect(rec, httptest.NewRequest(http.MethodGet, "/monroecards", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/screener" {
		t.Errorf("partner = %d %q, want 302 /screener", rec.Code, rec.Header().Get("Location"))
	}
	discordRedirect(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/discord", nil))
	got := rows.rows()
	wantRow(t, got, "", "redirect.partner", "", 1)
	wantRow(t, got, "", "redirect.discord", "", 1)
}

// sealedRedirectQuery is what a path redirects the sealed tab to ask.
func sealedRedirectQuery(t *testing.T, path string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	testSite.SealedRedirect(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("%s answered %d, want a redirect", path, rec.Code)
	}
	got, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Path != "/sealed" {
		t.Errorf("%s landed on %q, want the sealed tab", path, got.Path)
	}
	return got.Query().Get("q")
}

// sealedPath is the /sealed/<set>/<slug> shape an inbound link arrives in.
func sealedPath(co *matcher.CardObject) string {
	return "/sealed/" + url.PathEscape(co.SetCode) + "/" + sealedSlug(co.Name)
}

// A product has no number to be named by, so its path carries its name as a
// slug, and the slug is enough to find it again: every product in the
// datastore, spelled as a path, comes back as itself.
func TestSealedPathRoundTrips(t *testing.T) {
	skipWithoutDatastore(t)

	var products int
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			co, err := backend().GetUUID(product.UUID)
			if err != nil {
				continue
			}
			products++
			path := sealedPath(co)
			if got := sealedRedirectQuery(t, path); got != product.Name {
				t.Errorf("%s asks for %q, want %q", path, got, product.Name)
			}
		}
	}
	if products == 0 {
		t.Fatal("no products")
	}
}

// Each part narrows the one before it, and a path that stops early stops
// narrowing rather than failing.
func TestSealedPathNamesLessAsksForMore(t *testing.T) {
	skipWithoutDatastore(t)
	for _, tt := range []struct{ path, want string }{
		{"/sealed/", ""},
		{"/sealed/sld", "s:sld"},
		{"/sealed/sld/", "s:sld"},
		{"/sealed/sld/no-such-drop", "s:sld no such drop"},
	} {
		if got := sealedRedirectQuery(t, tt.path); got != tt.want {
			t.Errorf("%s asks %q, want %q", tt.path, got, tt.want)
		}
	}
}

// The path is only as good as the search it lands on: followed through the
// redirect into the sealed tab, a product's path shows that product.
func TestSealedPathLandsOnTheProduct(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}

	set, err := backend().GetSet("SLD")
	if err != nil || len(set.SealedProduct) == 0 {
		t.Skip("no SLD products")
	}
	product := set.SealedProduct[0]
	co, _ := backend().GetUUID(product.UUID)

	rec := httptest.NewRecorder()
	testSite.SealedRedirect(rec, httptest.NewRequest(http.MethodGet, sealedPath(co), nil))
	landing := rec.Header().Get("Location")

	page := httptest.NewRecorder()
	testSite.Search(page, httptest.NewRequest(http.MethodGet, landing, nil))
	body := page.Body.String()
	if !strings.Contains(body, product.UUID) {
		t.Errorf("%s -> %s does not show %q", sealedPath(co), landing, product.Name)
	}
}

// A number can carry a slash - Flesh and Blood numbers a double-faced card
// WTR040//WTR039 - and it travels escaped. The path is split as written rather
// than as it decodes, so the slash stays inside the part it belongs to.
func TestCardRedirectReadsAnEscapedSlash(t *testing.T) {
	rec := httptest.NewRecorder()
	testSite.CardRedirect(rec, httptest.NewRequest(http.MethodGet,
		"/card/WTR/"+url.PathEscape("WTR040//WTR039")+"/1steditionnormal", nil))

	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := loc.Query().Get("q"); got != "s:WTR cns:WTR040//WTR039" {
		t.Errorf("asked %q, want the number whole", got)
	}
}

// The same against the datastore that numbers this way, where one is at hand.
func TestSplitNumbersAgainstTheGameThatHasThem(t *testing.T) {
	t.Parallel()
	b := gameDatastore(t, "fleshandblood").backend

	// A private site, not testSite: CardRedirect below must resolve
	// against this datastore, not whatever testSite has loaded.
	s := newSite()
	ds := s.newDatastore(b, time.Now())
	s.ds.Store(ds)

	var split int
	for _, uuid := range ds.backend.GetUUIDs() {
		co, err := ds.backend.GetUUID(uuid)
		if err != nil || co.Sealed || !strings.Contains(co.Number, "/") {
			continue
		}
		split++

		link := cardPath(co, "")
		if !strings.Contains(link, "%2F") {
			t.Fatalf("%s escapes as %q, want the slash escaped", co.Number, link)
		}

		rec := httptest.NewRecorder()
		s.CardRedirect(rec, httptest.NewRequest(http.MethodGet, link, nil))
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		query := loc.Query().Get("q")
		keys, err := searchAndFilter(ds, currentPrices(), parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil))
		if err != nil {
			t.Fatal(err)
		}

		var found bool
		for _, key := range keys {
			if key == uuid {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s asks %q and does not find %s #%s (%d results)",
				link, query, co.SetCode, co.Number, len(keys))
		}
	}

	if split == 0 {
		t.Skip("this datastore numbers nothing with a slash")
	}
	t.Logf("%d printings numbered with a slash, all found", split)
}
