package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/auctionmatch"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/ebaylistings"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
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
// added to its sellers, whose eBay snapshot is emptied when the test ends. It
// answers the site and the game's name as the snapshot holds it.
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

// A grader the page does not list is drawn under Other slabs, each listing
// naming its own slab.
func TestEbayBlockDrawsUnlistedGradersUnderOtherSlabs(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	ksa := ebayListing(1, 300, time.Hour)
	ksa.Slab = "KSA 10"
	dsg := ebayListing(2, 200, time.Hour)
	dsg.Slab = "DSG 9.5"
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{{}: ebayGroup(2, dsg, ksa)})

	block := ebayCol(renderGraded(t, s, ""))
	for _, want := range []string{
		`Other slabs`,
		`<span class="ebay-grade">KSA 10</span>`,
		`<span class="ebay-grade">DSG 9.5</span>`,
		`aria-label="View the DSG 9.5 listing on eBay at $200.00"`,
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the eBay block lacks %q\n%s", want, block)
		}
	}
}

// A matched slab's listing is drawn with its price, its shipping apart, a
// Best Offer, eBay's image, its link, the seller's title, how long ago it was
// seen and listed, and the country it is in outside the US.
func TestEbayBlockDrawnForAMatchedSlab(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	offer := ebayListing(1, 1234.5, 3*time.Hour+10*time.Minute)
	offer.Shipping, offer.ShippingKnown, offer.BestOffer = 4.99, true, true
	offer.Title, offer.Country = "Card <One> PSA 10", "JP"
	offer.ListedAt = time.Now().Add(-65 * 24 * time.Hour)
	free := ebayListing(2, 1300, 2*24*time.Hour)
	free.ShippingKnown, free.Country = true, "US"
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
			`<time datetime="` + offer.SeenAt.UTC().Format(time.RFC3339) + `">captured 3 hours ago</time>`,
			`<span class="ebay-title">Card &lt;One&gt; PSA 10</span>`,
			`<span>listed 2 months ago</span><span>from Japan</span>`,
			`>captured 2 days ago</time></span>`,
			`>captured 20 minutes ago</time>`,
		} {
			if !strings.Contains(block, want) {
				t.Errorf("%q: the eBay block lacks %q\n%s", agent, want, block)
			}
		}
		// Unknown shipping says so, and names no cost
		row := block[strings.Index(block, "fixture00003"):]
		row, _, _ = strings.Cut(row, "</time>")
		if !strings.Contains(row, "shipping unknown") || strings.Contains(row, "+ ") || strings.Contains(row, "free shipping") {
			t.Errorf("%q: a listing with unknown shipping does not say so: %s", agent, row)
		}
		if strings.Count(block, `class="price-row ebay-row`) != 3 {
			t.Errorf("%q: want three rows:\n%s", agent, block)
		}
		if !regexp.MustCompile(`<div class="result-col ebay-col" data-now="20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ">`).MatchString(body) {
			t.Errorf("%q: the block does not say when it was drawn", agent)
		}
		if !strings.Contains(body, `src="/js/search-auctions.js?hash=`) {
			t.Errorf("%q: the script that keeps the ages current is not loaded", agent)
		}
	}

	// The phone gives the block a pane of its own between the sellers
	// and the picture, the best of a grader's slabs open on its
	// first listing
	body := renderGraded(t, s, iPhone)
	for _, want := range []string{
		`id="ebay-` + ebayCard + `" role="region" aria-label="eBay"`,
		`<span class="ebay-count">3 listings</span></div>`, `<span class="ebay-more-open">2 more</span>`,
		`data-pane="ebay" aria-label="On to eBay"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("phone: %q is missing", want)
		}
	}
	if strings.Contains(body, "the ebay") {
		t.Error("phone: an arrow names the eBay pane by its id")
	}
	if e, b := strings.Index(body, `id="ebay-`+ebayCard), strings.Index(body, `id="sellers-`+ebayCard); e < 0 || b < 0 || e < b {
		t.Error("phone: the eBay pane is not after the sellers")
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

// Five listings are drawn, one on a phone, then "N more" opens the rest held,
// at most twenty-five in all, and says how many more offers eBay has past those,
// with no link.
func TestEbayBlockShowsFiveThenMore(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	var many []ebaylistings.Listing
	for i := range ebaylistings.PerSlab {
		many = append(many, ebayListing(i+1, float64(100+i), time.Hour))
	}
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(300, many...)})

	for agent, drawn := range map[string]int{"": 5, iPhone: 1} {
		block := ebayCol(renderGraded(t, s, agent))
		before, more, found := strings.Cut(block, `<details class="ebay-more">`)
		if !found {
			t.Fatalf("%q: no disclosure:\n%s", agent, block)
		}
		if n := strings.Count(before, `class="price-row ebay-row`); n != drawn {
			t.Errorf("%q: %d rows before the disclosure, want %d", agent, n, drawn)
		}
		if n := strings.Count(more, `class="price-row ebay-row ebay-row-more"`); n != 25-drawn {
			t.Errorf("%q: %d rows the disclosure folds, want %d", agent, n, 25-drawn)
		}
		for _, want := range []string{fmt.Sprintf(`<span class="ebay-more-open">%d more</span>`, 300-drawn), `<span class="ebay-others">and 275 more offers on eBay</span>`} {
			if !strings.Contains(more, want) {
				t.Errorf("%q: the disclosure lacks %q", agent, want)
			}
		}
	}

	// One past those held is one more offer
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(26, many[:25]...)})
	if block := ebayCol(renderGraded(t, s, "")); !strings.Contains(block, `<span class="ebay-others">and 1 more offer on eBay</span>`) {
		t.Errorf("twenty-six of twenty-five held: want and 1 more offer on eBay:\n%s", block)
	}

	// Seven held of seven: two more and no line for eBay's; three: no disclosure
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(7, many[:7]...)})
	block := ebayCol(renderGraded(t, s, ""))
	if !strings.Contains(block, `<span class="ebay-more-open">2 more</span>`) || strings.Contains(block, "ebay-others") {
		t.Errorf("seven listings: want 2 more and no line for eBay's:\n%s", block)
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
		// After the lots on the desktop, before them on a phone
		if after := strings.Index(body, ebay) > strings.Index(body, lots); after != (agent == "") {
			t.Errorf("%q: the eBay block comes after the Live Auctions column: %v", agent, after)
		}
	}
}

// A phone's card runs its panes sellers, eBay, Live Auctions, picture, Last
// Sold, whichever it has, each arrow pointing at the pane beside it and
// naming it.
func TestEbayPhonePanesWithLots(t *testing.T) {
	const lotsAlone = "FIXTUREG-2"
	withSigMode(t, true, false)
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	open := lot("https://lots.example/open", 5, 3, psa10, time.Now().Add(5*time.Hour), 20)
	s, game := ebayFixture(t, house("Zz Fanatics", "ZZFAN", mtgban.InventoryRecord{ebayCard: {open}, lotsAlone: {open}}))
	slabs := map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(1, ebayListing(1, 777, time.Hour))}
	ebayListingsStore.Publish(&ebaylistings.Snapshot{
		Game:   game,
		Cards:  map[string]map[ebaylistings.Slab]*ebaylistings.Group{ebayCard: slabs, lotsAlone: slabs},
		Loaded: time.Now(),
		Newest: time.Now(),
	})

	body := renderGraded(t, s, iPhone)
	for _, id := range []string{ebayCard, lotsAlone} {
		if !strings.Contains(body, `href="#ebay-`+id+`"`) {
			t.Errorf("%s's header has no link to its eBay listings", id)
		}
	}

	var got []string
	for _, m := range regexp.MustCompile(`id="(ebay|sellers|auctions|buyers)-(FIXTUREG-\d)"|data-pane="([a-z]*)" aria-label="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		if m[1] != "" {
			got = append(got, m[1]+" of "+m[2])
		} else {
			got = append(got, m[3]+": "+m[4])
		}
	}
	want := []string{
		// Each card's picture's edges, then its panes
		"auctions: Live Auctions", "buyers: Last Sold",
		"sellers of " + ebayCard, "ebay: On to eBay",
		"ebay of " + ebayCard, "sellers: Back to the sellers", "auctions: On to the auctions",
		"auctions of " + ebayCard, "ebay: Back to eBay", "picture: On to the picture",
		"buyers of " + ebayCard, "picture: Back to the picture",
		"auctions: Live Auctions", "buyers: Last Sold",
		"ebay of " + lotsAlone, "auctions: On to the auctions",
		"auctions of " + lotsAlone, "ebay: Back to eBay", "picture: On to the picture",
		"buyers of " + lotsAlone, "picture: Back to the picture",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the phone's panes and arrows run\n%q\nwant\n%q", got, want)
	}
}

// A phone draws one listing of each grader, the first of its best slab on the
// card, and of the other slabs; the rest are under "N more" and in the closed
// slabs. The desktop closes no slab.
func TestEbayPhoneShowsEachGradersTopListing(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	psa9 := ebaylistings.Slab{Grader: "PSA", Grade: 9}
	cgc9 := ebaylistings.Slab{Grader: "CGC", Grade: 9}
	ksa := ebayListing(8, 80, time.Hour)
	ksa.Slab = "KSA 10"
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{
		psa9:      ebayGroup(1, ebayListing(1, 10, time.Hour)),
		ebayPSA10: ebayGroup(9, ebayListing(2, 20, time.Hour), ebayListing(3, 30, time.Hour)),
		ebayBGS95: ebayGroup(1, ebayListing(4, 40, time.Hour)),
		cgc9:      ebayGroup(1, ebayListing(5, 50, time.Hour)),
		{}:        ebayGroup(1, ksa),
	})

	item := regexp.MustCompile(`itm/90000000000(\d)`)
	folded := regexp.MustCompile(`(?s)<details class="ebay-slab">.*?</details>|<div class="price-row ebay-row ebay-row-more">.*?</div>`)
	drawn := func(agent string) string {
		block, items := ebayCol(renderGraded(t, s, agent)), ""
		for _, m := range item.FindAllStringSubmatch(folded.ReplaceAllString(block, ""), -1) {
			items += m[1]
		}
		if n := len(item.FindAllString(block, -1)); n != 6 {
			t.Errorf("%q: the block holds %d listings, want all 6", agent, n)
		}
		return items
	}
	if got := drawn(iPhone); got != "2458" {
		t.Errorf("a phone draws listings %s outside a fold, want 2458", got)
	}
	if got := drawn(""); got != "231458" {
		t.Errorf("the desktop draws listings %s outside a fold, want 231458", got)
	}
	if block := ebayCol(renderGraded(t, s, iPhone)); !strings.Contains(block, `<span class="ebay-more-open">8 more</span>`) || !strings.Contains(block, "and 7 more offers on eBay") {
		t.Errorf("phone: the PSA 10's other listings are not counted:\n%s", block)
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

// ebaySig is a signed reader's BAN_SIG cookie, carrying SearchEbayListings
// where granted.
func ebaySig(t *testing.T, granted bool) *http.Cookie {
	t.Helper()
	fields := url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}}
	if granted {
		fields.Set("SearchEbayListings", "true")
	}
	return &http.Cookie{Name: "BAN_SIG", Value: signedAs(t, fields, time.Now().Add(time.Hour))}
}

// A slab filter leaves the eBay listings of the other slabs off the page.
func TestEbayBlockKeepsToTheSlabFilters(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{
		ebayPSA10: ebayGroup(1, ebayListing(1, 700, time.Hour)),
		ebayBGS95: ebayGroup(1, ebayListing(2, 650, time.Hour)),
	})
	for query, want := range map[string][2]bool{"is:graded": {true, true}, "grader:PSA": {true, false}, "grader:CGC": {false, false}} {
		rec := httptest.NewRecorder()
		s.Search(rec, httptest.NewRequest(http.MethodGet, "/graded?q="+url.QueryEscape(query), nil))
		body := rec.Body.String()
		got := [2]bool{strings.Contains(body, "itm/900000000001"), strings.Contains(body, "itm/900000000002")}
		if got != want || !strings.Contains(body, "slabs.example") {
			t.Errorf("%s draws the PSA and BGS listings %v, want %v", query, got, want)
		}
	}
}

// The block is shown to a reader whose signature carries SearchEbayListings. To
// one logged in without it, the page is the one drawn with no snapshot at all;
// one not logged in is told eBay has the card and nothing of its listings.
// With the flag on the Any tier, both are shown it.
func TestEbayBlockOnlyWithTheACLFlag(t *testing.T) {
	signingEnabled(t, true)
	s, game := ebayFixture(t)
	offer := ebayListing(1, 888, time.Hour)
	offer.Shipping, offer.ShippingKnown, offer.BestOffer = 4.99, true, true
	for _, agent := range []string{"", iPhone} {
		ebayListingsStore.Publish(nil)
		want := goldenHash.ReplaceAllString(renderGraded(t, s, agent, ebaySig(t, false)), "hash${1}HASH")

		publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{
			ebayPSA10: ebayGroup(1, offer),
			ebayBGS95: ebayGroup(1, ebayListing(2, 556, time.Hour)),
		})
		got := goldenHash.ReplaceAllString(renderGraded(t, s, agent, ebaySig(t, false)), "hash${1}HASH")
		if got != want {
			t.Errorf("%q: the page without the flag differs from the page without a snapshot", agent)
		}

		unsigned := renderGraded(t, s, agent)
		for _, not := range []string{"ebay.com", "ebayimg.com", "888.00", "BGS", "Best Offer", "search-auctions.js"} {
			if strings.Contains(unsigned, not) {
				t.Errorf("%q: %q is on the page of a reader not logged in", agent, not)
			}
		}
		locked := column(unsigned, "eBay")
		if strings.Count(locked, "price-row-locked") != 1 || !strings.Contains(locked, `<span class="store-name dim">eBay</span>`) || !strings.Contains(locked, `data-track-value="join"`) {
			t.Errorf("%q: eBay is not one locked row:\n%s", agent, locked)
		}

		t.Run("Any "+agent, func(t *testing.T) {
			withACL(t, `{"Any": {"Search": {"SearchEbayListings": "true"}}}`)
			for _, cookies := range [][]*http.Cookie{nil, {ebaySig(t, false)}} {
				body := renderGraded(t, s, agent, cookies...)
				if block := ebayCol(body); !strings.Contains(block, "888.00") || strings.Contains(body, "locked-col") {
					t.Errorf("%d cookies: the block is not open to everyone:\n%s", len(cookies), block)
				}
			}
		})

		block := ebayCol(renderGraded(t, s, agent, ebaySig(t, true)))
		for _, want := range []string{"888.00", "ebay.com", `data-track="ui.graded.ebay"`, "BGS 9.5"} {
			if !strings.Contains(block, want) {
				t.Errorf("%q: the block lacks %q for a reader with the flag:\n%s", agent, want, block)
			}
		}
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
	if n := strings.Count(block, `class="price-row ebay-row`); n != 20 {
		t.Errorf("%d rows, want 20", n)
	}
	for _, want := range []string{`<span class="ebay-more-open">30 more</span>`, "and 15 more offers on eBay"} {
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
	// As many still fresh as the page draws outside the disclosure
	for agent, fresh := range map[string]int{"": 3, iPhone: 1} {
		var held []ebaylistings.Listing
		for i := range 25 {
			age := 80 * time.Hour
			if i < fresh {
				age = time.Hour
			}
			held = append(held, ebayListing(i+1, float64(100+i), age))
		}
		publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(30, held...)})
		block := ebayCol(renderGraded(t, s, agent))
		if n := strings.Count(block, `class="price-row ebay-row`); n != fresh {
			t.Errorf("%q: %d rows, want %d", agent, n, fresh)
		}
		if strings.Contains(block, "ebay-more") {
			t.Errorf("%q: a disclosure with nothing in it:\n%s", agent, block)
		}
		if !strings.Contains(block, `<span class="ebay-others">and 5 more offers on eBay</span>`) {
			t.Errorf("%q: the block does not name the 5 more:\n%s", agent, block)
		}
	}
}

// A slab the snapshot holds is drawn whatever its score or label, ordered by
// the page's own slab order.
func TestEbayBlockDrawsEverySlabTheSnapshotHolds(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	odd := ebaylistings.Slab{Grader: "CGC", Grade: 9.25, Label: "Something New"}
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{
		odd:       ebayGroup(1, ebayListing(1, 700, time.Hour)),
		ebayPSA10: ebayGroup(1, ebayListing(2, 701, time.Hour)),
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
}

// How long ago a listing was put up, and the country it is in, in words.
func TestEbayListedAndFromText(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	for age, want := range map[time.Duration]string{
		time.Hour: "listed today", day: "listed 1 day ago", 29 * day: "listed 29 days ago",
		30 * day: "listed 1 month ago", 364 * day: "listed 11 months ago",
		365 * day: "listed 1 year ago", 800 * day: "listed 2 years ago",
	} {
		if got := listedText(now.Add(-age), now); got != want {
			t.Errorf("listed %v ago reads %q, want %q", age, got, want)
		}
	}
	if got := listedText(time.Time{}, now); got != "" {
		t.Errorf("no listed time reads %q", got)
	}
	for code, want := range map[string]string{
		"JP": "from Japan", "GB": "from United Kingdom", "US": "", "": "", "??": "", "ZZ": "",
	} {
		if got := fromText(code); got != want {
			t.Errorf("country %q reads %q, want %q", code, got, want)
		}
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

// A listing asking under half of what the card's 8s sell for says so, its
// shipping counted; one of a slab that is not a 10, or of a card whose 8s have
// not sold, does not.
func TestEbayBlockDoubtsCheapTens(t *testing.T) {
	withSigMode(t, true, false)
	s, game := ebayFixture(t)
	t.Cleanup(func() { gradedSalesStore.Publish(nil) })
	shipped := ebayListing(2, 45, time.Hour)
	shipped.Shipping, shipped.ShippingKnown = 5, true
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{
		ebayPSA10: ebayGroup(2, ebayListing(1, 45, time.Hour), shipped),
		ebayBGS95: ebayGroup(1, ebayListing(3, 1, time.Hour)),
	})

	eights := &salesvelocity.GradeSales{}
	for i := range 5 {
		at := uint32(time.Now().AddDate(0, 0, -i).Unix())
		eights.Sales = append(eights.Sales, salesvelocity.GradedSale{At: at, Cents: 10000})
	}
	for _, c := range []struct {
		name  string
		sales *salesvelocity.GradedSnapshot
		want  int
	}{
		{"8s sold", &salesvelocity.GradedSnapshot{Cards: map[string]*salesvelocity.GradedCard{
			ebayCard: {Grades: map[mtgban.Slab]*salesvelocity.GradeSales{{Grader: "PSA", Score: 8}: eights}},
		}}, 1},
		{"no sales", nil, 0},
	} {
		gradedSalesStore.Publish(c.sales)
		for _, agent := range []string{"", iPhone} {
			block := ebayCol(renderGraded(t, s, agent))
			if n := strings.Count(block, "far below PSA 8 sales"); n != c.want {
				t.Errorf("%s, %q: %d listings doubted, want %d:\n%s", c.name, agent, n, c.want, block)
			}
			if c.want > 0 && strings.Index(block, "far below") > strings.Index(block, "fixture00002") {
				t.Errorf("%s, %q: the listing doubted is not the cheap one", c.name, agent)
			}
		}
	}
}
