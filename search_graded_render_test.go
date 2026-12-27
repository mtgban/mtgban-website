package main

import (
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/ebaylistings"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/observability"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite the Graded page's golden renders in testdata/")

// What differs between two renders of one page that is not the page: the
// assets' cache-busting hash and the footer's current year.
var (
	goldenHash = regexp.MustCompile(`hash(=|: ")-?[0-9a-f]+`)
	goldenYear = regexp.MustCompile(`2019(–|&ndash;)\d{4}`)
)

// gradedGoldenPage renders a small Graded page with no auction data, on a
// fixture backend of its own so no datastore changes it: two cards, one a
// store offers in two slabs, one nobody lists.
func gradedGoldenPage(t *testing.T, agent string) string {
	t.Helper()
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	b := fixtureBackend("FIXTUREG", "Fixture Edition Graded", "2020-01-01", [][2]string{{"Fixture Card Slab", "1"}, {"Fixture Card Bare", "2"}})
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	cgc95 := mtgban.Slab{Grader: "CGC", Score: 9.5}
	s := fixtureSite(t, b, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"FIXTUREG-1": {
			{Conditions: "NM", Price: 900, Quantity: 1, URL: "https://slabs.example/1", Slab: &psa10},
			{Conditions: "NM", Price: 310, Quantity: 2, URL: "https://slabs.example/2", Slab: &cgc95},
		}}, mtgban.ScraperInfo{Name: "Slab Shop", Shorthand: "SLABSHOP", GradedMode: true, InventoryTimestamp: &at}),
	}, nil)
	req := httptest.NewRequest(http.MethodGet, "/graded?q=FIXTUREG-1,FIXTUREG-2", nil)
	req.Header.Set("User-Agent", agent)
	rec := httptest.NewRecorder()
	s.Search(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	body := goldenHash.ReplaceAllString(rec.Body.String(), "hash${1}HASH")
	return goldenYear.ReplaceAllString(body, "2019${1}YEAR")
}

// A Graded page with no auction data is the page it was before the Live
// Auctions column: these renders were written by upstream's build at the
// last rebase on master, and -update-golden rewrites them from this
// build:
//
//	go test -run TestGradedPageGolden -update-golden .
func TestGradedPageGolden(t *testing.T) {
	for name, agent := range map[string]string{
		"desktop.html": "",
		"phone.html":   "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148",
	} {
		compareGolden(t, filepath.Join("testdata", "graded-golden", name), gradedGoldenPage(t, agent))
	}
}

// compareGolden fails where page is not the golden render at path, naming
// the first line that differs; with -update-golden it writes page there.
func compareGolden(t *testing.T, path, page string) {
	t.Helper()
	// The goldens are LF. A checkout with CRLF line endings renders CRLF
	// inside the elements the templates' collapse leaves as written
	// (script, style), and reads the golden back as CRLF, so both sides
	// are compared with LF line endings and nothing else is changed.
	got := strings.ReplaceAll(page, "\r\n", "\n")
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		gotLines, wantLines := strings.Split(got, "\n"), strings.Split(strings.ReplaceAll(string(want), "\r\n", "\n"), "\n")
		for i := range max(len(gotLines), len(wantLines)) {
			var g, w string
			if i < len(gotLines) {
				g = gotLines[i]
			}
			if i < len(wantLines) {
				w = wantLines[i]
			}
			if g != w {
				t.Fatalf("%s differs at line %d\n- want: %q\n+ got:  %q", path, i+1, w, g)
			}
		}
	}
}

// What differs between two renders of a page with eBay listings that is not
// the page: the time the block was drawn and the times the listings were
// seen, which follow the clock. The ages the rows say are kept: each
// listing is seen well inside its hour or day, so they do not move.
var (
	goldenEbayNow  = regexp.MustCompile(`data-now="[^"]*"`)
	goldenEbaySeen = regexp.MustCompile(`<time datetime="[^"]*">`)
)

// gradedGoldenPageWithEbay is gradedGoldenPage's page, drawn for a reader
// the eBay listings are shown to, with a snapshot of two slabs of the first
// card: a PSA 10 the store also lists, with seven listings (one with Best
// Offer and its shipping, one with free shipping, one whose shipping is
// unknown), and a BGS 9.5 Black Label nobody else has, with one.
func gradedGoldenPageWithEbay(t *testing.T, agent string) string {
	t.Helper()
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	offer := ebayListing(1, 1234.5, 3*time.Hour+10*time.Minute)
	offer.Shipping, offer.ShippingKnown, offer.BestOffer = 4.99, true, true
	offer.Title, offer.Country = "Fixture Card PSA 10 GEM MINT", "JP"
	offer.ListedAt = time.Now().Add(-75 * 24 * time.Hour)
	free := ebayListing(2, 1300, 2*24*time.Hour+6*time.Hour)
	free.ShippingKnown = true
	unknown := ebayListing(3, 1400, 20*time.Minute)
	psa10 := []ebaylistings.Listing{offer, free, unknown}
	for i := range 4 {
		known := ebayListing(4+i, float64(1500+100*i), 5*time.Hour+30*time.Minute)
		known.Shipping, known.ShippingKnown = 12, true
		psa10 = append(psa10, known)
	}
	black := ebayListing(8, 8800, 30*time.Hour)
	black.ShippingKnown = true
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{
		ebayPSA10: ebayGroup(7, psa10...),
		ebayBGS95: ebayGroup(1, black),
	})
	body := renderGraded(t, s, agent)
	body = goldenHash.ReplaceAllString(body, "hash${1}HASH")
	body = goldenYear.ReplaceAllString(body, "2019${1}YEAR")
	body = goldenEbayNow.ReplaceAllString(body, `data-now="NOW"`)
	return goldenEbaySeen.ReplaceAllString(body, `<time datetime="SEEN">`)
}

// The Graded page with eBay listings, for a reader the listings are shown
// to: the golden page above with the block in it and, outside the block,
// only what the block brings. -update-golden rewrites these renders:
//
//	go test -run TestGradedPageGoldenWithEbay -update-golden .
func TestGradedPageGoldenWithEbay(t *testing.T) {
	for name, agent := range map[string]string{
		"desktop-ebay.html": "",
		"phone-ebay.html":   iPhone,
	} {
		t.Run(name, func(t *testing.T) {
			compareGolden(t, filepath.Join("testdata", "graded-golden", name), gradedGoldenPageWithEbay(t, agent))
		})
	}
}

// column is the markup of the result column headed title, up to the next
// column or the end of the card.
func column(body, title string) string {
	_, rest, found := strings.Cut(body, `<div class="result-col-header">`+title+`</div>`)
	if !found {
		return ""
	}
	end := len(rest)
	for _, next := range []string{`<div class="result-col`, `<div class="m-tab-panel`, `<div class="result-header`, `<div id="`, `<div class="m-card`, `<script`} {
		if i := strings.Index(rest, next); i >= 0 && i < end {
			end = i
		}
	}
	// Whatever closes around the column is not its own
	text := strings.TrimSpace(rest[:end])
	for strings.HasSuffix(text, "</div>") {
		text = strings.TrimSpace(strings.TrimSuffix(text, "</div>"))
	}
	return text
}

var liveAuctionsScript = regexp.MustCompile(`<script type="text/javascript" src="/js/search-auctions\.js\?hash=[^"]*" defer></script>`)

// A phone's picture's left edge, and the parts of one its lots change: the
// button that opens them, and the arrow to them from the list before.
var leftEdge = regexp.MustCompile(`(?s)<button type="button" class="m-edge m-edge-sell".*?</button>`)

const (
	toAuctions = `data-pane="auctions" aria-label="On to the auctions" data-track="ui.cards.pane" data-track-value="auctions" data-track-scope="arrow"`
	toPicture  = `data-pane="picture" aria-label="On to the picture" data-track="ui.cards.pane" data-track-value="picture" data-track-scope="arrow"`
)

// withoutLiveAuctions is a page without what its Live Auctions add: on the
// desktop each column and its result body's mark, on a phone each pane, with
// the arrow that points at it put back to the picture, and the column's
// script. A phone's left edge buttons go too, as the lots' stands in place of
// the sellers' and its price. It fails where a phone's card with a pane does
// not have one such button and arrow.
func withoutLiveAuctions(body string) (string, error) {
	panes := 0
	for _, start := range []string{`<div class="m-tab-panel active" id="auctions-`, `<div class="result-col auctions-col"`} {
		for block := divAt(body, start); block != ""; block = divAt(body, start) {
			body = strings.Replace(body, block, "", 1)
			if strings.HasPrefix(start, `<div class="m-tab-panel`) {
				panes++
			}
		}
	}
	edges := strings.Count(body, `class="m-edge m-edge-sell" data-pane="auctions"`)
	if arrows := strings.Count(body, toAuctions); edges != panes || arrows != panes {
		return "", fmt.Errorf("%d Live Auctions panes, %d left edges and %d arrows pointing at them", panes, edges, arrows)
	}
	body = strings.ReplaceAll(leftEdge.ReplaceAllString(body, ""), toAuctions, toPicture)
	body = strings.ReplaceAll(body, " with-auctions", "")
	return liveAuctionsScript.ReplaceAllString(body, ""), nil
}

func serveGraded(t *testing.T, query, agent string, cookies ...*http.Cookie) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/graded?q="+query, nil)
	req.Header.Set("User-Agent", agent)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	testSite.Search(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/graded?q=%s: status %d", query, rec.Code)
	}
	return rec.Body.String()
}

const iPhone = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148"

// The Graded page's Live Auctions column: the auction houses' open lots of a
// card, under the slab headers the Sellers use but in a column of their own,
// each a bid with its count and the time left.
func TestGradedLiveAuctionsColumn(t *testing.T) {
	cards := liveAuctionFixture(t)
	withSigMode(t, true, false)

	for _, agent := range []string{"", iPhone} {
		body := serveGraded(t, cards[0], agent)
		sellers, lots, sold := column(body, "Sellers"), column(body, "Live Auctions"), column(body, "Last Sold")
		if sellers == "" || lots == "" || sold == "" {
			t.Fatalf("%q: a column is missing: sellers %v, lots %v, last sold %v", agent, sellers != "", lots != "", sold != "")
		}
		if s, l, ls := strings.Index(body, `col-header">Sellers<`), strings.Index(body, `col-header">Live Auctions<`), strings.Index(body, `col-header">Last Sold<`); !(s < l && l < ls) {
			t.Errorf("%q: the columns are not Sellers, Live Auctions, Last Sold", agent)
		}
		// Bids never sit among the asks, nor asks among the bids
		for _, not := range []string{"lots.example", "ZZFAN", "ZZALT", "bid"} {
			if strings.Contains(sellers, not) || strings.Contains(sold, not) {
				t.Errorf("%q: %q is in the Sellers or Last Sold column", agent, not)
			}
		}
		if !strings.Contains(sellers, "900.00") || strings.Contains(lots, "900.00") || strings.Contains(lots, "SLABSHOP") {
			t.Errorf("%q: the store's ask is not in the Sellers column alone", agent)
		}
		for _, want := range []string{
			`href="https://lots.example/later" target="_blank" rel="nofollow" data-track-price="500" data-track="ui.graded.lot" data-track-value="ZZFAN">Zz Fanatics</a>`,
			`data-track="ui.graded.lot" data-track-value="ZZALT">Zz Alt</a>`,
			`<span class="cur">$</span><span class="amt">5.00</span></span> <span class="auction-kind">bid</span><span class="auction-kind auction-count">3 bids</span>`,
			`<span class="amt">7.00</span></span> <span class="auction-kind">opening bid</span>`,
			`<span class="auction-bids">3 bids</span>`, `<span class="auction-bids">1 bid</span>`,
			`<span>&#43;20%<span class="auction-whose"> buyer's</span> premium</span>`,
			`<time class="auction-ends" datetime="`,
			`class="price-row auction-row" data-ends="`,
		} {
			if !strings.Contains(lots, want) {
				t.Errorf("%q: the Live Auctions column lacks %q\n%s", agent, want, lots)
			}
		}
		for _, not := range []string{"lots.example/ended", "lots.example/noend", "/go/r/", "<span>0 bids</span>"} {
			if strings.Contains(body, not) {
				t.Errorf("%q: %q is on the page", agent, not)
			}
		}
		// Alt states no premium, so its rows have no note
		altRow := lots[strings.Index(lots, "lots.example/sooner"):]
		altRow, _, _ = strings.Cut(altRow, `<div class="price-row`)
		if strings.Contains(altRow, "premium") {
			t.Errorf("%q: a house with no premium shows one: %s", agent, altRow)
		}
		// The slab headers of the Sellers, in their order, the PSA 9 no store has among them; a slab's lots end soonest first
		heads := regexp.MustCompile(`auction-group"><a class="grade-link"[^>]*>([^<]*)<`).FindAllStringSubmatch(lots, -1)
		var names []string
		for _, h := range heads {
			names = append(names, h[1])
		}
		if want := []string{"PSA 10", "PSA 9", "CGC 10"}; !slices.Equal(names, want) {
			t.Errorf("%q: the Live Auctions headers are %q, want %q", agent, names, want)
		}
		if sooner, later := strings.Index(lots, "lots.example/sooner"), strings.Index(lots, "lots.example/later"); sooner < 0 || later < sooner {
			t.Errorf("%q: the PSA 10 lots are not soonest end first", agent)
		}
		if !regexp.MustCompile(`<div class="result-col auctions-col" data-now="20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ">`).MatchString(body) {
			t.Errorf("%q: the column does not say when it was drawn", agent)
		}
		if !strings.Contains(body, `src="/js/search-auctions.js?hash=`) {
			t.Errorf("%q: the countdown script is not loaded", agent)
		}
	}

	// The desktop gives the card's body a third column; the phone a pane of its own between the sellers and the picture
	body := serveGraded(t, cards[0], "")
	if !strings.Contains(body, `with-auctions`) {
		t.Error("the desktop result body is not marked for its third column")
	}
	body = serveGraded(t, cards[0], iPhone)
	asks, lots, sold := strings.Index(body, `id="sellers-`+cards[0]), strings.Index(body, `id="auctions-`+cards[0]), strings.Index(body, `id="buyers-`+cards[0])
	if asks < 0 || lots < asks || sold < lots {
		t.Errorf("phone: the panes are not the sellers, the lots, Last Sold: at %d, %d, %d", asks, lots, sold)
	}
	if !strings.Contains(body, `class="m-edge m-edge-sell" data-pane="auctions" aria-label="Live Auctions"`) {
		t.Error("phone: the picture's left edge does not open the lots")
	}
	// With no store's ask the lots are the only list left of the picture
	body = serveGraded(t, cards[1], iPhone)
	for _, want := range []string{
		`class="m-edge m-edge-sell" data-pane="auctions" aria-label="Live Auctions"`,
		`id="auctions-` + cards[1] + `" role="region" aria-label="Live Auctions"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("phone: a card with lots alone lacks %q", want)
		}
	}

	if card := divAt(body, `<div class="m-card`); strings.Contains(card, "No offers") {
		t.Error("phone: a card with a lot says it has no offers, over the button to it")
	}

	// A card no store lists is on the page for its lot, with no offers beside it
	body = serveGraded(t, cards[1], "")
	if !strings.Contains(body, `data-card-id="`+cards[1]+`"`) || !strings.Contains(column(body, "Sellers"), "No offers") ||
		!strings.Contains(column(body, "Live Auctions"), "lots.example/alone") {
		t.Error("a card with a lot and no store offer is not listed with its lot alone")
	}
}

// A reader on euros sees a lot's bid in euros, as the Sellers' asks beside it:
// the bid is converted by the same helpers, never left in dollars.
func TestGradedLiveAuctionsInDisplayCurrency(t *testing.T) {
	cards := liveAuctionFixture(t)
	withSigMode(t, true, false)
	euros := testEuros(t)
	rates, err := currency.FromFeed(map[string]float64{"cad": 0.8, "eur": 1 / 0.9, "gbp": 1.25, "jpy": 1 / 150.0}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	saved := testSite.rates.Load()
	t.Cleanup(func() { testSite.rates.Store(saved) })
	testSite.rates.Store(rates)

	for _, agent := range []string{"", iPhone} {
		req := httptest.NewRequest(http.MethodGet, "/graded?q="+cards[0], nil)
		req.Header.Set("User-Agent", agent)
		req.AddCookie(&http.Cookie{Name: displayCurrencyCookie, Value: "EUR"})
		rec := httptest.NewRecorder()
		testSite.Search(rec, req)
		body := rec.Body.String()
		sellers, lots := column(body, "Sellers"), column(body, "Live Auctions")
		if lots == "" {
			t.Fatalf("%q: no Live Auctions column", agent)
		}
		ask := `<span class="cur">€</span><span class="amt">` + euros.Amount(900) + `</span>`
		bid := `<span class="cur">€</span><span class="amt">` + euros.Amount(5) + `</span></span> <span class="auction-kind">bid</span>`
		if !strings.Contains(sellers, ask) {
			t.Errorf("%q: the Sellers column has no %s:\n%s", agent, ask, sellers)
		}
		if !strings.Contains(lots, bid) {
			t.Errorf("%q: the Live Auctions column has no %s:\n%s", agent, bid, lots)
		}
		if strings.Contains(lots, `<span class="cur">$</span>`) {
			t.Errorf("%q: a bid still prints dollars:\n%s", agent, lots)
		}
	}
}

// An auction house whose lots have all ended, or have no end, changes nothing
// on the page: no column, no placeholder, no script. That the page without
// lots is the page before the column is TestGradedPageGolden's to prove.
func TestGradedPageUnchangedByClosedLots(t *testing.T) {
	cards := liveAuctionFixture(t)
	withSigMode(t, true, false)
	p := currentPrices()
	var stores []mtgban.Seller
	for _, seller := range p.sellers {
		if !auctionSeller(seller.Info()) {
			stores = append(stores, seller)
		}
	}
	now := time.Now()
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	closed := house("Zz Closed", "ZZCLOSED", mtgban.InventoryRecord{cards[0]: {
		lot("https://lots.example/over", 6, 4, psa10, now.Add(-time.Minute), 20),
		lot("https://lots.example/never", 8, 2, psa10, time.Time{}, 20),
	}})
	for _, agent := range []string{"", iPhone} {
		withPrices(t, stores, nil)
		want := serveGraded(t, cards[0], agent)
		withPrices(t, append(slices.Clone(stores), closed), nil)
		got := serveGraded(t, cards[0], agent)
		if got != want {
			t.Errorf("%q: an auction house with no open lot changes the page", agent)
		}
		for _, not := range []string{"Live Auctions", "auctions-col", "auction-row", "with-auctions", "search-auctions.js", "lots.example", "Zz Closed"} {
			if strings.Contains(got, not) {
				t.Errorf("%q: %q is on a page with no open lot", agent, not)
			}
		}
	}
}

// The lots are shown to a reader whose signature carries SearchLiveAuctions. To
// one logged in without it, the page is the one drawn with no auction house at
// all; one not logged in is told which houses have the card and nothing of
// their lots. Neither has a card listed for its lot alone.
func TestGradedLiveAuctionsOnlyWithTheACLFlag(t *testing.T) {
	cards := liveAuctionFixture(t)
	signingEnabled(t, true)
	withHouses := currentPrices().sellers
	stores := slices.Clone(currentPrices().storeSellers())
	signed := func(granted bool) *http.Cookie {
		fields := url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}}
		if granted {
			fields.Set("SearchLiveAuctions", "true")
		}
		return &http.Cookie{Name: "BAN_SIG", Value: signedAs(t, fields, time.Now().Add(time.Hour))}
	}
	for _, agent := range []string{"", iPhone} {
		for _, card := range cards[:2] {
			withPrices(t, stores, nil)
			want := serveGraded(t, card, agent, signed(false))
			withPrices(t, withHouses, nil)
			got := serveGraded(t, card, agent, signed(false))
			if got != want {
				t.Errorf("%q: the auction houses change the page of %s without the flag", agent, card)
			}
		}

		unsigned := serveGraded(t, cards[0], agent)
		if strings.Contains(unsigned, "lots.example") || strings.Contains(unsigned, "auction-bid") || strings.Contains(unsigned, "search-auctions.js") {
			t.Errorf("%q: a lot is on the page of a reader not logged in", agent)
		}
		locked := column(unsigned, "Live Auctions")
		if strings.Count(locked, "price-row-locked") != 2 || !strings.Contains(locked, ">Zz Alt<") || strings.Index(locked, ">Zz Alt<") > strings.Index(locked, ">Zz Fanatics<") {
			t.Errorf("%q: want the two houses locked, in name order:\n%s", agent, locked)
		}
		if strings.Contains(serveGraded(t, cards[1], agent), `data-card-id="`+cards[1]+`"`) {
			t.Errorf("%q: a card is listed for its lot alone", agent)
		}

		lots := column(serveGraded(t, cards[0], agent, signed(true)), "Live Auctions")
		if !strings.Contains(lots, "lots.example/later") {
			t.Errorf("%q: a reader with the flag has no lots: %s", agent, lots)
		}
		if !strings.Contains(serveGraded(t, cards[1], agent, signed(true)), "lots.example/alone") {
			t.Errorf("%q: a reader with the flag is not shown a card with a lot alone", agent)
		}
	}
}

// renderSalesPane is the Sales pane's markup for groups, the sales-pane
// partial alone run as the pages run it.
func renderSalesPane(t *testing.T, groups []salesvelocity.Group) string {
	t.Helper()
	tmpl, err := template.New("").Funcs(funcMap).ParseFiles("templates/partials/sales-pane.html")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	err = tmpl.ExecuteTemplate(&out, "sales-pane", groups)
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// Every source a graded sale can come from is counted under its own label,
// a value ui.graded.sale registers, wherever its line links to a listing.
func TestGradedSaleTrackedBySource(t *testing.T) {
	sale, ok := observability.Lookup("ui.graded.sale")
	if !ok {
		t.Fatal("ui.graded.sale is not registered")
	}
	tracked := regexp.MustCompile(`data-track="ui\.graded\.sale" data-track-value="([^"]*)"`)
	sources := 0
	for s := salesvelocity.SourceEBay; s.String() != ""; s++ {
		sources++
		label := s.String()
		if !slices.Contains(sale.Enum, label) {
			t.Errorf("%s is not one of ui.graded.sale's values %q", label, sale.Enum)
		}
		line := salesvelocity.Line{Date: "2026-11-26", Source: label, Price: "1.00", Link: "https://example.com/lot"}
		body := renderSalesPane(t, []salesvelocity.Group{{Grade: "PSA 10", Slab: true, Shown: []salesvelocity.Line{line}}})
		m := tracked.FindAllStringSubmatch(body, -1)
		if len(m) != 1 || m[0][1] != label {
			t.Errorf("%s's linked line is tracked as %q, want once as %q:\n%s", label, m, label, body)
		}
		if strings.Contains(body, `data-track-value=""`) || strings.Contains(body, "ui.row.store") {
			t.Errorf("%s's line is tracked as something else:\n%s", label, body)
		}

		// As the drawer builds it: a line without a link is not tracked.
		ours := salesvelocity.GradedSale{At: 1, Cents: 100, Source: s, Ours: true, ListingID: "WEEKLY1"}
		group := (&salesvelocity.GradeSales{Sales: []salesvelocity.GradedSale{ours}}).Group("PSA 10", time.Now(), currency.Display{}, nil)
		body = renderSalesPane(t, []salesvelocity.Group{group})
		linked := group.Shown[0].Link != ""
		if got := strings.Contains(body, `data-track="ui.graded.sale" data-track-value="`+label+`"`); got != linked {
			t.Errorf("%s: link %q, tracked %v", label, group.Shown[0].Link, got)
		}
		if !linked && strings.Contains(body, "data-track") {
			t.Errorf("%s's unlinked line is tracked:\n%s", label, body)
		}

		// A hammer price draws its mark beside the price, the note as its
		// tooltip; a price with the premium draws none.
		if strings.Contains(body, `<span class="sales-qty"><i data-lucide="gavel"></i></span>`) {
			t.Errorf("%s's price with the premium is marked with a gavel:\n%s", label, body)
		}
		ours.Hammer = true
		body = renderSalesPane(t, []salesvelocity.Group{(&salesvelocity.GradeSales{Sales: []salesvelocity.GradedSale{ours}}).Group("PSA 10", time.Now(), currency.Display{}, nil)})
		if !strings.Contains(body, `<span class="sales-qty"><i data-lucide="gavel"></i></span>`) || !strings.Contains(body, `before buyer&#39;s premium`) {
			t.Errorf("%s's hammer price is not marked:\n%s", label, body)
		}
	}
	if sources != 6 {
		t.Errorf("%d sources, want 6", sources)
	}
	if len(sale.Enum) != sources {
		t.Errorf("ui.graded.sale's values %q are not the %d sources'", sale.Enum, sources)
	}
}

// A slab's line has its marketplace's logo, name and listing, and Mana Pool's
// orders count as a store's.
func TestGradedSaleLines(t *testing.T) {
	ebay := salesvelocity.Line{Date: "2026-11-26", Source: "eBay", Price: "515.00", Qty: "B.O.",
		Note: "Best offer accepted: this is the asking price, the buyer paid less", Link: "https://www.ebay.com/itm/111?nordt=true"}
	fanatics := salesvelocity.Line{Date: "2026-11-25", Source: "Fanatics", Price: "999.00",
		Link: "https://sales-history.fanaticscollect.com/items/WEEKLY5559473"}
	body := renderSalesPane(t, []salesvelocity.Group{{Grade: "PSA 10", Slab: true, Symbol: "$", Shown: []salesvelocity.Line{ebay, fanatics}}})
	for _, want := range []string{
		// A slab's rows, which a phone keeps one to a line with their marks
		`<div class="sales-rows sales-slab-rows">`,
		`<div class="price-row sales-row"><a class="sales-src" href="https://www.ebay.com/itm/111?nordt=true" target="_blank" rel="nofollow" data-track="ui.graded.sale" data-track-value="eBay"><img class="sales-src-icon" src="/img/logo/ebay.png" alt="" title="eBay" width="14" height="14"><span class="sales-src-name">eBay</span></a><span class="sales-date">2026-11-26</span><span class="sales-price" title="Best offer accepted: this is the asking price, the buyer paid less"><span class="price"><span class="cur">$</span><span class="amt">515.00</span></span><span class="sales-qty">B.O.</span></span></div>`,
		`<div class="price-row sales-row"><a class="sales-src" href="https://sales-history.fanaticscollect.com/items/WEEKLY5559473" target="_blank" rel="nofollow" data-track="ui.graded.sale" data-track-value="Fanatics"><img class="sales-src-icon" src="/img/logo/fanatics.png" alt="" title="Fanatics" width="14" height="14"><span class="sales-src-name">Fanatics</span></a><span class="sales-date">2026-11-25</span><span class="sales-price"><span class="price"><span class="cur">$</span><span class="amt">999.00</span></span><span class="sales-qty"></span></span></div>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("line changed, want\n%s\nin\n%s", want, body)
		}
	}

	// A link carrying an affiliate campaign is marked sponsored.
	ebay.Sponsored = true
	body = renderSalesPane(t, []salesvelocity.Group{{Grade: "PSA 10", Slab: true, Symbol: "$", Shown: []salesvelocity.Line{ebay}}})
	if !strings.Contains(body, `rel="sponsored nofollow" data-track="ui.graded.sale" data-track-value="eBay"`) {
		t.Errorf("sponsored line not marked:\n%s", body)
	}

	pool := salesvelocity.Line{Date: "2026-11-26", Source: "Mana Pool", Price: "5.00", Link: "https://manapool.com/x"}
	body = renderSalesPane(t, []salesvelocity.Group{{Grade: "Near Mint", Shown: []salesvelocity.Line{pool}}})
	if !strings.Contains(body, `data-track="ui.row.store" data-track-value="MP" data-track-scope="sales"`) || strings.Contains(body, "ui.graded.sale") || !strings.Contains(body, `<div class="sales-rows">`) {
		t.Errorf("Mana Pool line tracked otherwise:\n%s", body)
	}
}
