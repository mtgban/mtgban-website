package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/auctionmatch"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/ebaylistings"
)

// The slabs of the eBay fixtures: the PSA 10 the fixture store also lists,
// and a BGS 9.5 Black Label nobody else has.
var (
	ebayPSA10 = ebaylistings.Slab{Grader: "PSA", Grade: 10}
	ebayBGS95 = ebaylistings.Slab{Grader: "BGS", Grade: 9.5, Label: "Black Label"}
)

// ebayCard is the fixture card the eBay listings are of; the store lists it in
// PSA 10 and CGC 9.5.
const ebayCard = "FIXTUREG-1"

// ebayFixture is a fixture site as gradedGoldenPage builds it, with lots
// added to its sellers, whose game is live for the eBay block until the test
// ends. It answers the site and the game's name as the snapshot holds it.
func ebayFixture(t *testing.T, lots ...mtgban.Seller) (*site, string) {
	t.Helper()
	quietSearchLog(t)
	withConfigCopy(t)
	b := fixtureBackend("FIXTUREG", "Fixture Edition Graded", "2020-01-01", [][2]string{{"Fixture Card Slab", "1"}, {"Fixture Card Bare", "2"}})
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	cgc95 := mtgban.Slab{Grader: "CGC", Score: 9.5}
	sellers := append([]mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{ebayCard: {
			{Conditions: "NM", Price: 900, Quantity: 1, URL: "https://slabs.example/1", Slab: &psa10},
			{Conditions: "NM", Price: 310, Quantity: 2, URL: "https://slabs.example/2", Slab: &cgc95},
		}}, mtgban.ScraperInfo{Name: "Slab Shop", Shorthand: "SLABSHOP", GradedMode: true, InventoryTimestamp: &at}),
	}, lots...)
	s := fixtureSite(t, b, sellers, nil)
	game, found := auctionmatch.StoredName(datastoreGame())
	if !found {
		t.Fatalf("the site's game %q has no stored name", datastoreGame())
	}
	Config().Config.EbayListingsLive = []string{game}
	t.Cleanup(func() { ebayListingsStore.Publish(nil) })
	return s, game
}

// publishEbay makes the snapshot of game hold slabs of ebayCard.
func publishEbay(game string, slabs map[ebaylistings.Slab]*ebaylistings.Group) {
	ebayListingsStore.Publish(&ebaylistings.Snapshot{
		Game:   game,
		Cards:  map[string]map[ebaylistings.Slab]*ebaylistings.Group{ebayCard: slabs},
		Loaded: time.Now(),
		Newest: time.Now(),
	})
}

// ebayListing is a made-up listing n seen age ago, priced at price.
func ebayListing(n int, price float64, age time.Duration) ebaylistings.Listing {
	return ebaylistings.Listing{
		ItemID:   fmt.Sprintf("v1|9000000%05d|0", n),
		Price:    price,
		ImageURL: fmt.Sprintf("https://i.ebayimg.com/images/g/fixture%05d/s-l225.jpg", n),
		URL:      fmt.Sprintf("https://www.ebay.com/itm/9000000%05d?campid=fixture", n),
		SeenAt:   time.Now().Add(-age),
	}
}

// ebayGroup is a group of listings counted total when it was loaded.
func ebayGroup(total int, listings ...ebaylistings.Listing) *ebaylistings.Group {
	return &ebaylistings.Group{Listings: listings, Total: total}
}

// renderGraded is s's Graded page of both fixture cards for agent.
func renderGraded(t *testing.T, s *site, agent string, cookies ...*http.Cookie) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/graded?q=FIXTUREG-1,FIXTUREG-2", nil)
	req.Header.Set("User-Agent", agent)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	s.Search(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	return rec.Body.String()
}

// divAt is the markup of the div that starts with open in body, up to the
// close that balances it, "" where body has no such div.
func divAt(body, open string) string {
	start := strings.Index(body, open)
	if start < 0 {
		return ""
	}
	depth := 0
	for i := start; i < len(body); {
		switch {
		case strings.HasPrefix(body[i:], "<div"):
			depth++
			i += len("<div")
		case strings.HasPrefix(body[i:], "</div>"):
			depth--
			i += len("</div>")
			if depth == 0 {
				return body[start:i]
			}
		default:
			i++
		}
	}
	return ""
}

// ebayCol is the eBay block of the page.
func ebayCol(body string) string {
	return divAt(body, `<div class="result-col ebay-col"`)
}

var htmlTags = regexp.MustCompile(`<[^>]*>`)

// text is markup without its tags.
func text(markup string) string {
	return htmlTags.ReplaceAllString(markup, " ")
}

// A matched slab's listing is drawn with its price, its shipping apart, a
// Best Offer, eBay's image, its link and how long ago it was seen.
func TestEbayBlockDrawnForAMatchedSlab(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	offer := ebayListing(1, 1234.5, 3*time.Hour+10*time.Minute)
	offer.Shipping, offer.ShippingKnown, offer.BestOffer = 4.99, true, true
	free := ebayListing(2, 1300, 2*24*time.Hour)
	free.ShippingKnown = true
	unknown := ebayListing(3, 1400, 20*time.Minute)
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(3, offer, free, unknown)})

	for _, agent := range []string{"", iPhone} {
		body := renderGraded(t, s, agent)
		block := ebayCol(body)
		if block == "" {
			t.Fatalf("%q: no eBay block", agent)
		}
		for _, want := range []string{
			`<div class="result-col-header">eBay</div>`,
			`PSA 10`,
			`<span class="cur">$</span><span class="amt">1234.50</span>`,
			`&#43; $4.99 shipping`,
			`free shipping`,
			`or Best Offer`,
			`<img class="ebay-img" src="https://i.ebayimg.com/images/g/fixture00001/s-l225.jpg" alt="" width="48" height="48" loading="lazy">`,
			`href="https://www.ebay.com/itm/900000000001?campid=fixture" target="_blank" rel="sponsored nofollow noopener noreferrer" data-track="ui.graded.ebay" aria-label="View the PSA 10 listing on eBay at $1234.50"`,
			`<time datetime="` + offer.SeenAt.UTC().Format(time.RFC3339) + `">seen 3 h ago</time>`,
			`>seen 2 d ago</time>`,
			`>seen 20 min ago</time>`,
		} {
			if !strings.Contains(block, want) {
				t.Errorf("%q: the eBay block lacks %q\n%s", agent, want, block)
			}
		}
		// Unknown shipping says nothing of it
		row := block[strings.Index(block, "fixture00003"):]
		row, _, _ = strings.Cut(row, "</time>")
		if strings.Contains(row, "shipping") {
			t.Errorf("%q: a listing with unknown shipping states one: %s", agent, row)
		}
		if strings.Count(block, `class="price-row ebay-row"`) != 3 {
			t.Errorf("%q: want three rows:\n%s", agent, block)
		}
		if !regexp.MustCompile(`<div class="result-col ebay-col" data-now="20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ">`).MatchString(body) {
			t.Errorf("%q: the block does not say when it was drawn", agent)
		}
		if !strings.Contains(body, `src="/js/search-auctions.js?hash=`) {
			t.Errorf("%q: the script that keeps the ages current is not loaded", agent)
		}
	}

	// The phone gives the block a pane of its own after the picture, before
	// Last Sold, each slab closed to its name and count
	body := renderGraded(t, s, iPhone)
	for _, want := range []string{
		`id="ebay-` + ebayCard + `" role="region" aria-label="eBay"`,
		`<details class="ebay-slab"><summary class="price-cond-header ebay-group"><span>PSA 10</span> <span class="ebay-count">3 listings</span><i class="ebay-chevron" data-lucide="chevron-down"></i></summary>`,
		`data-pane="ebay" aria-label="Back to eBay"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("phone: %q is missing", want)
		}
	}
	if strings.Contains(body, "the ebay") {
		t.Error("phone: an arrow names the eBay pane by its id")
	}
	if e, b := strings.Index(body, `id="ebay-`+ebayCard), strings.Index(body, `id="buyers-`+ebayCard); e < 0 || b < e {
		t.Error("phone: the eBay pane is not before Last Sold")
	}

	// The desktop draws the block after the card's columns, Last Sold
	// included, as the last thing in the card's body, so the order on the
	// page is the order in the markup
	body = renderGraded(t, s, "")
	cardBody := divAt(body, `<div class="result-body`)
	if !strings.HasSuffix(strings.TrimSpace(strings.TrimSuffix(cardBody, "</div>")), ebayCol(body)) {
		t.Errorf("desktop: the eBay block is not the last thing in the card's body:\n%s", cardBody)
	}
	if e, l := strings.Index(cardBody, `<div class="result-col ebay-col"`), strings.Index(cardBody, ">Last Sold<"); l < 0 || e < l {
		t.Error("desktop: the eBay block comes before Last Sold")
	}
}

// Five listings are drawn, then "N more" opens the rest held, at most
// twenty more, and says how many others eBay has past those, with no link.
func TestEbayBlockShowsFiveThenMore(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	var many []ebaylistings.Listing
	for i := range 30 {
		many = append(many, ebayListing(i+1, float64(100+i), time.Hour))
	}
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(300, many...)})

	for _, agent := range []string{"", iPhone} {
		block := ebayCol(renderGraded(t, s, agent))
		before, more, found := strings.Cut(block, `<details class="ebay-more">`)
		if !found {
			t.Fatalf("%q: no disclosure:\n%s", agent, block)
		}
		if n := strings.Count(before, `class="price-row ebay-row"`); n != 5 {
			t.Errorf("%q: %d rows before the disclosure, want 5", agent, n)
		}
		if n := strings.Count(more, `class="price-row ebay-row"`); n != 20 {
			t.Errorf("%q: %d rows in the disclosure, want 20", agent, n)
		}
		for _, want := range []string{"<summary>295 more</summary>", `<div class="ebay-others">and 275 others on eBay</div>`} {
			if !strings.Contains(more, want) {
				t.Errorf("%q: the disclosure lacks %q", agent, want)
			}
		}
		if strings.Contains(block, "fixture00026") {
			t.Errorf("%q: a listing past the twenty-fifth is drawn", agent)
		}
	}

	// One past those held is one other
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(26, many[:25]...)})
	if block := ebayCol(renderGraded(t, s, "")); !strings.Contains(block, `<div class="ebay-others">and 1 other on eBay</div>`) {
		t.Errorf("twenty-six of twenty-five held: want and 1 other on eBay:\n%s", block)
	}

	// Seven held of seven: two more and no others line; three: no disclosure
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(7, many[:7]...)})
	block := ebayCol(renderGraded(t, s, ""))
	if !strings.Contains(block, "<summary>2 more</summary>") || strings.Contains(block, "ebay-others") {
		t.Errorf("seven listings: want 2 more and no others line:\n%s", block)
	}
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(3, many[:3]...)})
	if block := ebayCol(renderGraded(t, s, "")); strings.Contains(block, "ebay-more") {
		t.Errorf("three listings: want no disclosure:\n%s", block)
	}
}

// With lots and eBay listings on one slab, each is an element of its own:
// no eBay row inside the Live Auctions column, no lot inside the eBay block.
func TestEbayBlockIsItsOwnElement(t *testing.T) {
	withSigMode(t, true, false)
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	s, game := ebayFixture(t, house("Zz Fanatics", "ZZFAN", mtgban.InventoryRecord{ebayCard: {
		lot("https://lots.example/open", 5, 3, psa10, time.Now().Add(5*time.Hour), 20),
	}}))
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(1, ebayListing(1, 777, time.Hour))})

	for _, agent := range []string{"", iPhone} {
		body := renderGraded(t, s, agent)
		lots, ebay := divAt(body, `<div class="result-col auctions-col"`), ebayCol(body)
		if lots == "" || ebay == "" {
			t.Fatalf("%q: lots %v, eBay %v", agent, lots != "", ebay != "")
		}
		for _, not := range []string{"ebay-row", "ebay.com", "ebayimg.com", "777.00"} {
			if strings.Contains(lots, not) {
				t.Errorf("%q: %q is inside the Live Auctions column", agent, not)
			}
		}
		for _, not := range []string{"auction-row", "lots.example", "ZZFAN", "5.00"} {
			if strings.Contains(ebay, not) {
				t.Errorf("%q: %q is inside the eBay block", agent, not)
			}
		}
		if strings.Index(body, `<div class="result-col auctions-col"`) > strings.Index(body, `<div class="result-col ebay-col"`) {
			t.Errorf("%q: the eBay block comes before the Live Auctions column", agent)
		}
	}
}

// A phone's card with lots and eBay listings runs its panes picture, Live
// Auctions, eBay, Last Sold, each arrow pointing at the pane beside it and
// naming it.
func TestEbayPhonePanesWithLots(t *testing.T) {
	withSigMode(t, true, false)
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	s, game := ebayFixture(t, house("Zz Fanatics", "ZZFAN", mtgban.InventoryRecord{ebayCard: {
		lot("https://lots.example/open", 5, 3, psa10, time.Now().Add(5*time.Hour), 20),
	}}))
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(1, ebayListing(1, 777, time.Hour))})

	body := renderGraded(t, s, iPhone)
	var got []string
	for _, m := range regexp.MustCompile(`id="([a-z]+)-`+ebayCard+`"|data-pane="([a-z]*)" aria-label="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		if m[1] != "" {
			got = append(got, "pane "+m[1])
		} else {
			got = append(got, m[2]+": "+m[3])
		}
	}
	want := []string{
		// The picture's edges
		"sellers: Sellers", "auctions: Live Auctions",
		"pane sellers", "picture: On to the picture",
		"pane auctions", "picture: Back to the picture", "ebay: On to eBay",
		"pane ebay", "auctions: Back to the auctions", "buyers: On to the buyers",
		"pane buyers", "ebay: Back to eBay",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the phone's panes and arrows run\n%q\nwant\n%q", got, want)
	}
}

// A slab with eBay listings and nothing else still has its group: the block
// draws it, the Sellers have nothing under it, and its price is nowhere but
// in the block.
func TestGradedSlabWithOnlyEbayListings(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayBGS95: ebayGroup(1, ebayListing(1, 4321, time.Hour))})

	for _, agent := range []string{"", iPhone} {
		body := renderGraded(t, s, agent)
		block := ebayCol(body)
		if !strings.Contains(block, "BGS 9.5 Black Label") || !strings.Contains(block, `<span class="amt">4321.00</span>`) {
			t.Fatalf("%q: the slab's group is not drawn:\n%s", agent, block)
		}
		sellers := column(body, "Sellers")
		if strings.Contains(sellers, "BGS") || strings.Contains(column(body, "Last Sold"), "BGS") {
			t.Errorf("%q: the Sellers or Last Sold show the eBay-only slab:\n%s", agent, sellers)
		}
		if strings.Count(body, "4321") != strings.Count(block, "4321") {
			t.Errorf("%q: the eBay price is on the page outside the block", agent)
		}
	}
}

// The setting emptied, the same snapshot shows nothing: the page is the one
// drawn with no snapshot at all.
func TestEbayBlockGoneWhenGameSwitchedOff(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	for _, agent := range []string{"", iPhone} {
		Config().Config.EbayListingsLive = nil
		ebayListingsStore.Publish(nil)
		want := goldenHash.ReplaceAllString(renderGraded(t, s, agent), "hash${1}HASH")

		Config().Config.EbayListingsLive = []string{game}
		publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{
			ebayPSA10: ebayGroup(1, ebayListing(1, 555, time.Hour)),
			ebayBGS95: ebayGroup(1, ebayListing(2, 556, time.Hour)),
		})
		if ebayCol(renderGraded(t, s, agent)) == "" {
			t.Fatalf("%q: no block with the game on", agent)
		}

		Config().Config.EbayListingsLive = nil
		got := goldenHash.ReplaceAllString(renderGraded(t, s, agent), "hash${1}HASH")
		if got != want {
			t.Errorf("%q: the page with the game switched off differs from the page without a snapshot", agent)
		}
		for _, not := range []string{"ebay-col", "ebay.com", "555.00", "BGS", "search-auctions.js"} {
			if strings.Contains(got, not) {
				t.Errorf("%q: %q is on the page with the game switched off", agent, not)
			}
		}
	}
}

// The block is shown to whom the Live Auctions are: an open-mode reader sees
// its rows locked, and no block where the stores' gating hides the houses.
func TestEbayBlockFollowsTheLiveAuctionsGate(t *testing.T) {
	withSigMode(t, true, true)
	s, game := ebayFixture(t)
	offer := ebayListing(1, 888, time.Hour)
	offer.Shipping, offer.ShippingKnown, offer.BestOffer = 4.99, true, true
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(1, offer)})

	// What a locked lot row shows, and the age: the name, the call to join
	for _, agent := range []string{"", iPhone} {
		block := ebayCol(renderGraded(t, s, agent))
		if !strings.Contains(block, `class="price-row ebay-row price-row-locked"`) || !strings.Contains(block, `data-track="ui.row.locked" data-track-value="join"`) ||
			!strings.Contains(block, `<span class="store-name dim">eBay</span>`) {
			t.Errorf("%q: an open-mode reader does not see the rows locked:\n%s", agent, block)
		}
		for _, not := range []string{"ebay.com", `data-track="ui.graded.ebay"`, `class="amt"`, "888", "ebayimg.com", "<img", "shipping", "Best Offer"} {
			if strings.Contains(block, not) {
				t.Errorf("%q: a locked row carries %q", agent, not)
			}
		}
		if !strings.Contains(block, ">seen 1 h ago</time>") {
			t.Errorf("%q: a locked row does not show its age:\n%s", agent, block)
		}
	}

	Config().SearchHideNonAffiliates = true
	for _, agent := range []string{"", iPhone} {
		body := renderGraded(t, s, agent)
		if ebayCol(body) != "" || strings.Contains(body, "ebayimg.com") {
			t.Errorf("%q: the eBay block is shown to a reader the Live Auctions are hidden from", agent)
		}
	}
}

// A locked row's data holds the age alone of the listing, so no template can
// draw more of it.
func TestEbayLockedRowCarriesNothingButItsAge(t *testing.T) {
	now := time.Now()
	l := ebayListing(1, 888, time.Hour)
	l.Shipping, l.ShippingKnown, l.BestOffer = 4.99, true, true
	block := ebayBlock(ebaylistings.Group{Listings: []ebaylistings.Listing{l}, Total: 9}, currency.Display{}, true, now)
	row := block.Shown[0]
	if want := (EbayRow{SeenISO: row.SeenISO, SeenText: "seen 1 h ago", Locked: true}); row != want || row.SeenISO == "" {
		t.Errorf("locked row %+v, want the age alone", row)
	}
	if block.Total != 9 {
		t.Errorf("Total %d, want 9", block.Total)
	}
}

// A listing seen longer ago than the maximum age is not drawn, and a slab
// left with none has no block.
func TestEbayBlockHidesListingsPastTheMaximumAge(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{
		ebayPSA10: ebayGroup(2, ebayListing(1, 600, 2*time.Hour), ebayListing(2, 601, 80*time.Hour)),
		ebayBGS95: ebayGroup(1, ebayListing(3, 602, 80*time.Hour)),
	})

	block := ebayCol(renderGraded(t, s, ""))
	if !strings.Contains(block, "fixture00001") {
		t.Fatalf("the listing within the default age is not drawn:\n%s", block)
	}
	for _, not := range []string{"fixture00002", "fixture00003", "BGS"} {
		if strings.Contains(block, not) {
			t.Errorf("%q is drawn past the default maximum age", not)
		}
	}

	// The listing left out for age is not counted as one more: the slab has one
	if strings.Contains(block, "ebay-more") {
		t.Errorf("a listing left out for age is offered as one more:\n%s", block)
	}
	if phone := ebayCol(renderGraded(t, s, iPhone)); !strings.Contains(phone, `<span class="ebay-count">1 listing</span>`) {
		t.Errorf("phone: the slab does not say 1 listing:\n%s", phone)
	}

	Config().Config.EbayListingMaxAgeHours = 1
	if body := renderGraded(t, s, ""); ebayCol(body) != "" || strings.Contains(body, "fixture0000") {
		t.Error("listings older than a one-hour maximum age are drawn")
	}
}

// Of 25 held of 40, five past the age: 20 rows are drawn and the slab counts
// 35, so "N more" and the others line count only what is still there.
func TestEbayBlockCountsWithoutListingsPastTheMaximumAge(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	var held []ebaylistings.Listing
	for i := range 25 {
		age := time.Hour
		if i%5 == 0 {
			age = 80 * time.Hour
		}
		held = append(held, ebayListing(i+1, float64(100+i), age))
	}
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(40, held...)})

	block := ebayCol(renderGraded(t, s, ""))
	if n := strings.Count(block, `class="price-row ebay-row"`); n != 20 {
		t.Errorf("%d rows, want 20", n)
	}
	for _, want := range []string{"<summary>30 more</summary>", "and 15 others on eBay"} {
		if !strings.Contains(block, want) {
			t.Errorf("the block lacks %q:\n%s", want, block)
		}
	}
	if phone := ebayCol(renderGraded(t, s, iPhone)); !strings.Contains(phone, `<span class="ebay-count">35 listings</span>`) {
		t.Errorf("phone: the slab does not say 35 listings:\n%s", phone)
	}
}

// With no held listing left to open but more on eBay than those drawn, the
// others are named plainly, with no empty disclosure.
func TestEbayBlockNamesOthersWithNothingLeftToOpen(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	var held []ebaylistings.Listing
	for i := range 25 {
		age := 80 * time.Hour
		if i < 3 {
			age = time.Hour
		}
		held = append(held, ebayListing(i+1, float64(100+i), age))
	}
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(30, held...)})

	for _, agent := range []string{"", iPhone} {
		block := ebayCol(renderGraded(t, s, agent))
		if n := strings.Count(block, `class="price-row ebay-row"`); n != 3 {
			t.Errorf("%q: %d rows, want 3", agent, n)
		}
		if strings.Contains(block, "ebay-more") || strings.Contains(block, " more</summary>") {
			t.Errorf("%q: a disclosure with nothing in it:\n%s", agent, block)
		}
		if !strings.Contains(block, `<div class="ebay-others">and 5 others on eBay</div>`) {
			t.Errorf("%q: the block does not name the 5 others:\n%s", agent, block)
		}
	}
}

// A slab the snapshot holds is drawn whatever its score or label, ordered by
// the page's own slab order; one with no grader to list it under cannot be
// keyed, and the page logs how many it left out.
func TestEbayBlockDrawsEverySlabTheSnapshotHolds(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	var logged strings.Builder
	saved := LogPages["Search"]
	LogPages["Search"] = log.New(&logged, "", 0)
	t.Cleanup(func() { LogPages["Search"] = saved })
	odd := ebaylistings.Slab{Grader: "CGC", Grade: 9.25, Label: "Something New"}
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{
		odd:        ebayGroup(1, ebayListing(1, 700, time.Hour)),
		ebayPSA10:  ebayGroup(1, ebayListing(2, 701, time.Hour)),
		{Grade: 9}: ebayGroup(1, ebayListing(3, 702, time.Hour)),
	})

	block := ebayCol(renderGraded(t, s, ""))
	heads := regexp.MustCompile(`ebay-group">([^<]*)<`).FindAllStringSubmatch(block, -1)
	var names []string
	for _, h := range heads {
		names = append(names, h[1])
	}
	if want := []string{"PSA 10", "CGC 9.25 Something New"}; !slices.Equal(names, want) {
		t.Errorf("the eBay slabs are %q, want %q", names, want)
	}
	if strings.Contains(block, "fixture00003") {
		t.Error("a slab with no grader is drawn")
	}
	if !strings.Contains(logged.String(), "1 eBay slabs with no grader") {
		t.Errorf("the slab left out is not logged: %q", logged.String())
	}
}

// The block gives no figure worked out across listings: no average, no
// lowest, no "from", no market price.
func TestEbayBlockHasNoComputedFigure(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	var many []ebaylistings.Listing
	for i := range 8 {
		l := ebayListing(i+1, float64(200+i), time.Hour)
		l.ShippingKnown, l.BestOffer = i%2 == 0, i%3 == 0
		many = append(many, l)
	}
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{
		ebayPSA10: ebayGroup(40, many...),
		ebayBGS95: ebayGroup(1, many[0]),
	})

	for _, agent := range []string{"", iPhone} {
		words := strings.ToLower(text(ebayCol(renderGraded(t, s, agent))))
		if words == "" {
			t.Fatalf("%q: no eBay block", agent)
		}
		for _, not := range []string{"avg", "from", "low", "market"} {
			if strings.Contains(words, not) {
				t.Errorf("%q: the block's text holds %q: %s", agent, not, words)
			}
		}
	}
}

// A reader on euros sees each listing's price and shipping in euros, as the
// Sellers' asks beside it.
func TestEbayPricesInDisplayCurrency(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	euros := testEuros(t)
	rates, err := currency.FromFeed(map[string]float64{"cad": 0.8, "eur": 1 / 0.9, "gbp": 1.25, "jpy": 1 / 150.0}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s.rates.Store(rates)
	l := ebayListing(1, 100, time.Hour)
	l.Shipping, l.ShippingKnown = 4.99, true
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(1, l)})

	for _, agent := range []string{"", iPhone} {
		block := ebayCol(renderGraded(t, s, agent, &http.Cookie{Name: displayCurrencyCookie, Value: "EUR"}))
		for _, want := range []string{
			`<span class="cur">€</span><span class="amt">` + euros.Amount(100) + `</span>`,
			`&#43; €` + euros.Amount(4.99) + ` shipping`,
			`aria-label="View the PSA 10 listing on eBay at €` + euros.Amount(100) + `"`,
		} {
			if !strings.Contains(block, want) {
				t.Errorf("%q: the eBay block lacks %q:\n%s", agent, want, block)
			}
		}
		if strings.Contains(block, "$") {
			t.Errorf("%q: the eBay block still prints dollars:\n%s", agent, block)
		}
	}
}
