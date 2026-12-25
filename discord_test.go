package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bwmarrin/discordgo"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/go-mtgban/tcgplayer"
	"github.com/mtgban/mtgban-website/observability"
)

// Discord sends GuildCreate on every connect for each guild the bot is
// already in, so only a guild joined moments ago is a new install.
func TestJoinedRecently(t *testing.T) {
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		joinedAt time.Time
		want     bool
	}{
		{"joined seconds ago", now.Add(-5 * time.Second), true},
		{"joined months ago", now.AddDate(0, -6, 0), false},
		{"joined two minutes ago", now.Add(-2 * time.Minute), false},
		{"no join time", time.Time{}, false},
	} {
		got := joinedRecently(&discordgo.Guild{JoinedAt: tc.joinedAt}, now)
		if got != tc.want {
			t.Errorf("%s: joinedRecently = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// fakeDiscord answers the bot's REST calls in Discord's place, keeping the
// embed of each message sent and each edit. With refuseSends it answers a
// send as Discord does a bot missing a permission in the channel, and
// counts it in refused.
type fakeDiscord struct {
	refuseSends bool

	sent    []*discordgo.MessageEmbed
	refused int
	edited  []*discordgo.MessageEmbed
}

func (f *fakeDiscord) RoundTrip(req *http.Request) (*http.Response, error) {
	var body struct {
		Embeds []*discordgo.MessageEmbed `json:"embeds"`
	}
	err := json.NewDecoder(req.Body).Decode(&body)
	if err != nil {
		return nil, err
	}

	status, reply := http.StatusOK, `{"id":"1"}`
	switch {
	case req.Method == http.MethodPost && f.refuseSends:
		f.refused++
		status, reply = http.StatusForbidden, `{"code":50013,"message":"Missing Permissions"}`
	case req.Method == http.MethodPost:
		f.sent = append(f.sent, body.Embeds...)
	case req.Method == http.MethodPatch:
		f.edited = append(f.edited, body.Embeds...)
	}
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprint(status, " ", http.StatusText(status)),
		Body:       io.NopCloser(strings.NewReader(reply)),
		Request:    req,
	}, nil
}

// describe sums up embeds for a failure message: what each one says, and
// how many fields it carries.
func describe(embeds []*discordgo.MessageEmbed) []string {
	var out []string
	for _, e := range embeds {
		out = append(out, fmt.Sprintf("%q with %d fields", e.Description, len(e.Fields)))
	}
	return out
}

// fakeSession is a bot session that makes its REST calls to the fake
// rather than to Discord.
func fakeSession(t *testing.T, discord *fakeDiscord) *discordgo.Session {
	t.Helper()
	session, err := discordgo.New("Bot test")
	if err != nil {
		t.Fatal(err)
	}
	session.Client = &http.Client{Transport: discord}
	return session
}

// lastSoldFetch is the type of site.fetchLastSold.
type lastSoldFetch = func(context.Context, *matcher.Backend, *prices, string, bool) ([]tcgplayer.LatestSalesData, error)

// lastSoldSite is a site holding one English card, whose $$ lookup fetches
// through fetch. Its startup load is done, with a seller and a vendor: until
// then the handler ignores every message.
func lastSoldSite(t *testing.T, fetch lastSoldFetch) *site {
	t.Helper()
	info := mtgban.ScraperInfo{Name: "Test Store", Shorthand: "TEST"}
	sellers := []mtgban.Seller{mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, info)}
	vendors := []mtgban.Vendor{mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, info)}
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01",
		[][2]string{{"Fixture Card Alpha", "1"}})
	b.UUIDs["FIXTUREA-1"].Language = "English"

	s := fixtureSite(t, b, sellers, vendors)
	s.fetchLastSold = fetch
	s.pricesLoaded.Store(true)
	return s
}

// lastSoldLookup is a reader's $$ lookup of the fixture's card.
func lastSoldLookup() *discordgo.MessageCreate {
	return &discordgo.MessageCreate{Message: &discordgo.Message{
		Content:   "$$Fixture Card Alpha",
		Author:    &discordgo.User{},
		ChannelID: "channel",
		GuildID:   "guild",
	}}
}

// A $$ lookup replies at once that it is fetching, then edits the sales in
// rather than a timeout: on synctest's fake clock, a handler left waiting
// on a nil channel times out at once. Under -race it also catches the
// fetching goroutine sharing the handler's own variables: its error,
// fields and channel.
func TestLastSoldEditsTheSalesIn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := lastSoldSite(t, func(context.Context, *matcher.Backend, *prices, string, bool) ([]tcgplayer.LatestSalesData, error) {
			return []tcgplayer.LatestSalesData{{
				Language:      "English",
				PurchasePrice: 4.5,
				OrderDate:     time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC),
			}}, nil
		})
		discord := &fakeDiscord{}

		s.messageCreate(fakeSession(t, discord), lastSoldLookup())

		if len(discord.sent) != 1 || !strings.Contains(discord.sent[0].Description, "hang tight") || len(discord.sent[0].Fields) != 0 {
			t.Fatalf("sent %v, want one reply that is still fetching", describe(discord.sent))
		}
		if len(discord.edited) != 1 || len(discord.edited[0].Fields) != 1 || strings.Contains(discord.edited[0].Description, "time out") {
			t.Fatalf("edited %v, want the reply edited once, with the one sale and no timeout", describe(discord.edited))
		}
		field := discord.edited[0].Fields[0]
		if field.Name != "2026-09-01" || field.Value != "$4.50" {
			t.Errorf("sale %q %q, want 2026-09-01 $4.50", field.Name, field.Value)
		}
	})
}

// fetchOnRelease is a last-sold fetch that counts its calls and finds
// nothing once release is closed, whatever its context says: one still
// running after the handler has stopped waiting for it.
func fetchOnRelease(release <-chan struct{}, calls *int) lastSoldFetch {
	return func(context.Context, *matcher.Backend, *prices, string, bool) ([]tcgplayer.LatestSalesData, error) {
		*calls++
		<-release
		return nil, nil
	}
}

// The handler stops waiting for the $$ lookup's goroutine when its reply
// times out, and when Discord refuses the reply. Either way the goroutine
// must still exit once its fetch returns: synctest.Test fails on one left
// blocked, and its fake clock runs the 30 s timeout at once. Each case also
// checks, once the goroutine has settled, that the fetch ran: a lookup that
// never gets that far cannot pass.
func TestLastSoldGoroutineExits(t *testing.T) {
	t.Run("after a timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			var calls int
			s := lastSoldSite(t, fetchOnRelease(release, &calls))
			discord := &fakeDiscord{}

			s.messageCreate(fakeSession(t, discord), lastSoldLookup())

			synctest.Wait()
			if calls != 1 {
				t.Errorf("fetches = %d, want 1", calls)
			}
			if len(discord.edited) != 1 || !strings.Contains(discord.edited[0].Description, "Connection time out") {
				t.Errorf("edited %v, want the reply edited once, to say it timed out", describe(discord.edited))
			}
			close(release)
			synctest.Wait()
		})
	})

	t.Run("after a refused reply", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			var calls int
			s := lastSoldSite(t, fetchOnRelease(release, &calls))
			discord := &fakeDiscord{refuseSends: true}

			s.messageCreate(fakeSession(t, discord), lastSoldLookup())

			synctest.Wait()
			if calls != 1 || discord.refused != 1 {
				t.Errorf("fetches = %d, refused sends = %d; want 1 each", calls, discord.refused)
			}
			if len(discord.edited) != 0 {
				t.Errorf("edited %v, want no edit of a reply never sent", describe(discord.edited))
			}
			close(release)
			synctest.Wait()
		})
	})
}

// offeredPrinting is the printing a reply offers on this site: the uuid its
// second line asks for, or "" where it offered none. Reading it back out of
// the rendered description rather than off an intermediate is the point - it
// is the address the reader's click actually goes to.
func offeredPrinting(t *testing.T, reply *discordgo.MessageEmbed) string {
	t.Helper()
	if reply == nil {
		return ""
	}

	offer := offeredLinkRE.FindStringSubmatch(reply.Description)
	if offer == nil {
		return ""
	}
	parsed, err := url.Parse(offer[1])
	if err != nil {
		t.Fatalf("the offer in %q is not a URL: %v", reply.Description, err)
	}
	return parsed.Query().Get("q")
}

// offeredLinkRE picks the markdown link out of a reply's second line.
var offeredLinkRE = regexp.MustCompile(`\]\((https://[^)]+)\)`)

// tcgplayerProductIDOf is the id TCGplayer files a printing under: the etched
// product where the printing is etched, the plain one otherwise. The two are
// one id space, which is what lets a single lookup answer either.
func tcgplayerProductIDOf(co *matcher.CardObject) string {
	if co.Etched {
		return co.Identifiers["tcgplayerEtchedProductId"]
	}
	return co.Identifiers["tcgplayerProductId"]
}

// tcgplayerLinkFor spells the address TCGplayer files a printing under, the
// way a reader pastes it: the product id, and the Printing parameter the page
// carries for a foil. The slug is deliberately not the card's name - a name
// holding one of the store's Skip words ("Helpful ...") would have the bot
// ignore the message, which is a property of the skip list and not of the
// mapping these tests are about.
func tcgplayerLinkFor(co *matcher.CardObject) string {
	id := tcgplayerProductIDOf(co)
	if id == "" {
		return ""
	}
	link := "https://www.tcgplayer.com/product/" + id + "/magic-product"
	if co.Foil {
		link += "?Printing=Foil"
	}
	return link
}

// tcgplayerSharedProductIDs are the ids more than one printing answers to, so
// no lookup can tell which of them a link meant. TCGplayer sells a Secret
// Lair's English and Japanese printings as one product - SLD #1112 and
// #1112jpn both file under 450544 - and a handful of dagger variants the same
// way, as it does a foreign black-bordered set's languages: FBB, FBBFR and
// FBBDE #121 all file under 109645. matcher keeps the first filer and drops
// the rest, deterministically, so the answer is a real printing of the right
// card under the right name; it just is not always the one a caller started
// from.
func tcgplayerSharedProductIDs() map[string]bool {
	printings := map[string]map[string]bool{}
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil {
			continue
		}
		id := tcgplayerProductIDOf(co)
		if id == "" {
			continue
		}
		if printings[id] == nil {
			printings[id] = map[string]bool{}
		}
		printings[id][co.SetCode+" "+co.Number] = true
	}

	shared := map[string]bool{}
	for id, under := range printings {
		if len(under) > 1 {
			shared[id] = true
		}
	}
	return shared
}

// manapoolLinkFor spells the address Mana Pool files a printing under: its set
// and its number as printed, with the finish in the query rather than in the
// path. A two-sided token sheet's two numbers are joined by a dash, as in
// tm21/10-14 for Beast // Construct.
func manapoolLinkFor(co *matcher.CardObject) string {
	finish := "nonfoil"
	if co.Etched {
		finish = "etched"
	} else if co.Foil {
		finish = "foil"
	}
	return fmt.Sprintf("https://manapool.com/card/%s/%s/a-card?conditions=NM&finish=%s",
		strings.ToLower(co.SetCode), strings.ReplaceAll(strings.ToLower(co.Number), "//", "-"), finish)
}

// manapoolAddressed reports whether a printing has an address to ask: a
// number, and for a two-sided token sheet both faces in the sheet's own set.
// A sheet across two sets carries numbers the address's one set cannot name.
func manapoolAddressed(co *matcher.CardObject) bool {
	if co.Identifiers["derivedTokenPair"] != "true" {
		return co.Number != ""
	}
	faceA, errA := backend().GetUUID(co.Identifiers["tokenPairPartA"])
	faceB, errB := backend().GetUUID(co.Identifiers["tokenPairPartB"])
	return errA == nil && errB == nil && faceA.SetCode == co.SetCode && faceB.SetCode == co.SetCode
}

// sheetFoilAnswer is what a token sheet's foil address answers where the
// sheet's foil is sold only as a treatment: that treatment, or nothing where
// there are two. ok is false for every other printing.
func sheetFoilAnswer(co *matcher.CardObject) (answer string, ok bool) {
	if !co.Foil || co.Identifiers["derivedTokenPair"] != "true" {
		return "", false
	}
	plain := co
	if co.Identifiers["tokenPairTreatment"] != "" {
		id := magic.MatchTokenPairingByUUIDs(backend(), co.Identifiers["tokenPairPartA"], co.Identifiers["tokenPairPartB"], false)
		uuid, err := backend().MatchID(id)
		if err != nil {
			return "", false
		}
		plain, err = backend().GetUUID(uuid)
		if err != nil {
			return "", false
		}
	}
	treated := plain.Identifiers["tokenPairFoilTreatments"]
	if treated == "" {
		return "", false
	}
	if strings.Contains(treated, ",") {
		return "", true
	}
	return treated, true
}

// manapoolLinkPrintings are the printings each Mana Pool address answers to.
// More than one is a set filing a card in two languages under one number -
// F16 #10 in English and in German - which an address naming no language
// cannot tell apart.
func manapoolLinkPrintings() map[string]map[string]bool {
	printings := map[string]map[string]bool{}
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed || !manapoolAddressed(co) {
			continue
		}
		link := manapoolLinkFor(co)
		if printings[link] == nil {
			printings[link] = map[string]bool{}
		}
		printings[link][co.UUID] = true
	}
	return printings
}

// A store link the bot answers has to name the printing it points at, or name
// nothing: the website link built from it is the reader's next click, and one
// that lands on a different card is worse than one that is not offered.
//
// The fixtures are built from the datastore rather than written down, so the
// test asks the question for whatever cards this datastore holds instead of
// going stale against a set it no longer carries. Every printing is asked,
// not a sample: a wrong answer is one card, and a sample that misses it
// reads exactly like a population that does not hold it. Some 300k lookups,
// about three seconds beside the datastore's own load.
func TestMatchStoreLinkResolvesTheProductItNames(t *testing.T) {
	t.Parallel()
	skipWithoutDatastore(t)

	shared := tcgplayerSharedProductIDs()
	answering := manapoolLinkPrintings()

	var checkedTCG, checkedMP, sharedTCG int
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed {
			continue
		}

		if link := tcgplayerLinkFor(co); link != "" {
			// An id several printings answer to cannot name one of them, so
			// asking it to would be testing the datastore's filing order.
			if shared[tcgplayerProductIDOf(co)] {
				sharedTCG++
			} else {
				checkedTCG++
				got := offeredPrinting(t, storeLinkReply(backend(), discordGuildID(), "look at "+link))
				if got == "" {
					t.Errorf("%s %s #%s: %s offered no printing", co.Name, co.SetCode, co.Number, link)
				} else if got != co.UUID {
					t.Errorf("%s offers %s, want %s %s #%s (%s)",
						link, got, co.Name, co.SetCode, co.Number, co.UUID)
				}
			}
		}

		if manapoolAddressed(co) {
			link := manapoolLinkFor(co)
			checkedMP++
			reply := storeLinkReply(backend(), discordGuildID(), link)
			got := offeredPrinting(t, reply)
			title := printingTitle(co) + " at Manapool"
			if want, ok := sheetFoilAnswer(co); ok {
				if got != want {
					t.Errorf("%s offers %q, want %q for %s %s #%s (%s)",
						link, got, want, co.Name, co.SetCode, co.Number, co.UUID)
				}
			} else if got == "" {
				// A number two cards answer to names neither of them. Magic
				// files one name per number, so this does not fire here; it
				// keeps the test honest against a datastore for a game that
				// does - see openingName in redirect.go.
				sheet := co.Identifiers["derivedTokenPair"] == "true"
				if !sheet && openingName(printingsAt(backend(), co.SetCode, co.Number)) == "" {
					continue
				}
				t.Errorf("%s %s #%s: %s offered no printing", co.Name, co.SetCode, co.Number, link)
			} else if !answering[link][got] {
				// Any printing the address answers to is the right card
				// under the right name, so it is not asked to pick one.
				t.Errorf("%s offers %s, want %s %s #%s (%s)",
					link, got, co.Name, co.SetCode, co.Number, co.UUID)
			} else if !strings.HasSuffix(reply.Title, title) {
				// The tail is no name, so a title read off the URL says
				// "A Card".
				t.Errorf("%s is titled %q, want %q", link, reply.Title, title)
			}
		}
	}

	if checkedTCG == 0 || checkedMP == 0 {
		t.Fatalf("nothing was checked: %d tcgplayer, %d mana pool", checkedTCG, checkedMP)
	}
	t.Logf("%d tcgplayer printings, %d mana pool; %d printings share a product id with another and were not asked",
		checkedTCG, checkedMP, sharedTCG)

	// The shared ids are a property of how TCGplayer sells Secret Lairs and
	// a set's other languages, not of this code, but a jump would mean the id
	// space had stopped naming one printing - which is the assumption the
	// link rests on. 6,484 of 165,342 printings, 3.9%, on the November
	// datastore; this fires at 6%.
	if sharedTCG*100 > (checkedTCG+sharedTCG)*6 {
		t.Errorf("%d of %d printings share a product id, well past the 3.9%% this datastore has carried",
			sharedTCG, checkedTCG+sharedTCG)
	}
}

// A finish the printing was never sold in is answered with nothing, not with
// the finish the set happens to file first. Mana Pool priced one row; the
// other is a different card at a different price, and offering it would be
// the wrong-card mistake wearing the right name.
func TestManaPoolFinishItDoesNotSellNamesNothing(t *testing.T) {
	skipWithoutDatastore(t)

	var checked int
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed || co.Number == "" || co.Etched {
			continue
		}
		if backend().FinishUUID(&co.Card, "etched") != "" {
			continue
		}

		link := fmt.Sprintf("https://manapool.com/card/%s/%s/a-card?finish=etched",
			strings.ToLower(co.SetCode), strings.ToLower(co.Number))
		if got := offeredPrinting(t, storeLinkReply(backend(), discordGuildID(), link)); got != "" {
			t.Errorf("%s %s #%s is not sold etched, yet %s offers %s",
				co.Name, co.SetCode, co.Number, link, got)
		}

		checked++
		if checked >= 50 {
			break
		}
	}

	if checked == 0 {
		t.Skip("every printing in this datastore is sold etched")
	}
}

// An etched product is one TCGplayer sells under an id of its own while its
// page still says Printing=Foil, so reading the finish off the URL lands on
// the plain foil wherever the printing has one. Reading it off the id does
// not, and this is the whole population rather than a sample: the one card
// that still misses is a printing this datastore holds no etched sibling for,
// which no finish flag can conjure.
func TestTCGplayerEtchedIDNamesTheEtchedPrinting(t *testing.T) {
	skipWithoutDatastore(t)

	var checked, missed int
	for id, uuid := range backend().ExternalIdentifiers[matcher.IDSpaceTCGplayer] {
		base, err := backend().GetUUID(uuid)
		if err != nil || base.Identifiers["tcgplayerEtchedProductId"] != id {
			continue
		}
		checked++

		// The finish the page would carry, which is the misleading half.
		link, err := url.Parse("https://www.tcgplayer.com/product/" + id + "/magic-product?Printing=Foil")
		if err != nil {
			t.Fatalf("parsing the link for %s: %v", id, err)
		}
		co := tcgplayerCard(backend(), link)
		if co == nil {
			t.Errorf("etched product %s named no printing", id)
			continue
		}
		if !co.Etched {
			missed++
			if missed < 4 {
				t.Logf("etched product %s names %s %s #%s, which is not etched (it has no etched sibling here: %v)",
					id, co.Name, co.SetCode, co.Number, backend().FinishUUID(&co.Card, "etched") == "")
			}
		}
	}

	if checked == 0 {
		t.Skip("this datastore files no etched products")
	}
	// One card over 1,219 ids as measured on the September datastore. A
	// regression here is a resolver reading the URL again, which moves this
	// into the hundreds, not a datastore gaining one more odd printing.
	if missed > checked/100 {
		t.Errorf("%d of %d etched products name a printing that is not etched", missed, checked)
	}
}

// A store whose links carry no identifier of ours is answered with the
// affiliate link alone. The website link is the part that needs one, and
// guessing it is the mistake this pins shut.
//
// Cool Stuff Inc is the fixture that matters: its addresses are /p/<id> with
// an id of its own (coolstuffinc.go:653), so a resolver that reads "the first
// whole number in the path" the way the TCGplayer one does would answer with
// whatever card TCGplayer happens to file under that number. The number here
// is a real TCGplayer product id, so that mistake cannot pass quietly.
func TestMatchStoreLinkNamesNothingItCannotResolve(t *testing.T) {
	skipWithoutDatastore(t)

	for _, tt := range []struct{ name, message string }{
		{"card kingdom", "https://www.cardkingdom.com/mtg/revised-edition/goblin-king"},
		{"card kingdom buylist", "https://www.cardkingdom.com/purchasing/mtg_singles?filter[name]=Goblin+King"},
		{"cool stuff inc", "https://www.coolstuffinc.com/p/1435"},
		{"star city games", "https://starcitygames.com/goblin-king-sgl-mtg-3ed-en/"},
		{"cardtrader", "https://www.cardtrader.com/cards/goblin-king"},
		{"amazon", "https://www.amazon.com/dp/B0123456"},
		{"a tcgplayer product this datastore does not hold", "https://www.tcgplayer.com/product/999999999/magic-product"},
		{"a mana pool set this datastore does not hold", "https://manapool.com/card/zzz/1/a-card"},
		{"a mana pool card across every set", "https://manapool.com/card/caravan-vigil"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reply := storeLinkReply(backend(), discordGuildID(), tt.message)
			if reply == nil {
				t.Fatal("the store's own link went unanswered")
			}
			if reply.Title == "" || reply.URL == "" {
				t.Fatalf("the affiliate link itself went missing: title=%q url=%q", reply.Title, reply.URL)
			}
			if got := offeredPrinting(t, reply); got != "" {
				t.Errorf("offered %s, want nothing", got)
			}
		})
	}
}

// A store's name can sit anywhere in a link, and the reply would carry that
// link under the store's name, with the printing it seems to name offered on
// this site beside it. Only the store's own host is a store link, and a host of
// the store's that sells no cards, as Star City's convention site, is not one.
func TestMatchStoreLinkAnswersOnlyTheStoresOwnHost(t *testing.T) {
	for _, message := range []string{
		"https://evil.example/card/lea/232/x?manapool.com/card",
		"https://evil.example/x/tcgplayer.com/product/1435/magic-product",
		"https://tcgplayer.com.evil.example/product/1435/magic-product",
		"https://evil.example/cardkingdom.com/mtg/revised-edition/goblin-king",
		"https://scgcon.starcitygames.com/",
	} {
		reply := storeLinkReply(backend(), discordGuildID(), message)
		if reply != nil {
			t.Errorf("%s was answered as %q", message, reply.Title)
		}
	}
}

// An eBay link comes back tagged with the campaign. An item link loses
// everything but its variation, and a link already carrying a campaign is
// someone's own and goes unanswered, as is every eBay link while no campaign
// is set.
func TestMatchStoreLinkTagsEbay(t *testing.T) {
	saved := affiliatesPtr.Load()
	t.Cleanup(func() { affiliatesPtr.Store(saved) })
	affiliatesPtr.Store(&AffiliatesConfig{})
	if reply := storeLinkReply(backend(), discordGuildID(), "https://www.ebay.com/itm/357409617632"); reply != nil {
		t.Errorf("answered with no campaign set: %s", reply.URL)
	}
	affiliatesPtr.Store(&AffiliatesConfig{Codes: map[string]string{"EBAY": "1234567890"}})

	tag := "campid=1234567890&mkcid=1&mkevt=1&mkrid=711-53200-19255-0&toolid=10001"
	for _, c := range []struct{ message, title, url string }{
		{"https://www.ebay.com/itm/357409617632?_trksid=p1&ssuid=someone&var=42",
			"Your listing at eBay", "https://www.ebay.com/itm/357409617632?" + tag + "&var=42"},
		{"look https://www.ebay.com/itm/357409617632 here",
			"Your listing at eBay", "https://www.ebay.com/itm/357409617632?" + tag},
		{"https://www.ebay.com/sch/i.html?_nkw=charizard+psa+10",
			"Your search at eBay", "https://www.ebay.com/sch/i.html?_nkw=charizard+psa+10&" + tag},
	} {
		reply := storeLinkReply(backend(), discordGuildID(), c.message)
		if reply == nil {
			t.Errorf("%s went unanswered", c.message)
			continue
		}
		if reply.Title != c.title || reply.URL != c.url {
			t.Errorf("%s: %q %s, want %q %s", c.message, reply.Title, reply.URL, c.title, c.url)
		}
	}
	for _, message := range []string{
		"https://www.ebay.com/itm/357409617632?mkevt=1&campid=5555555555",
		"https://i.ebayimg.com/images/g/x/s-l1600.jpg",
		"https://evil.example/www.ebay.com/itm/357409617632",
	} {
		if reply := storeLinkReply(backend(), discordGuildID(), message); reply != nil {
			t.Errorf("%s was answered as %s", message, reply.URL)
		}
	}
}

// The bot speaks for one guild and one game. Everything below rides on
// matchStoreLink, so these are the gates that keep it off every other server.
func TestMatchStoreLinkStaysOnItsOwnGuildAndGame(t *testing.T) {
	message := "https://www.tcgplayer.com/product/1435/magic-product"

	if reply := storeLinkReply(backend(), "some-other-guild", message); reply != nil {
		t.Errorf("another guild was answered: %q", reply.Title)
	}

	previous := backend().Game
	backend().Game = "lorcana"
	defer func() { backend().Game = previous }()

	if reply := storeLinkReply(backend(), discordGuildID(), message); reply != nil {
		t.Errorf("another game was answered: %q", reply.Title)
	}
}

// The website link is the one the bot has always built for a card lookup, so
// it goes to the page that answers for the product's kind and keeps the tags
// that attribute the visit back to the bot.
func TestBanSearchLinkAddressesThePrinting(t *testing.T) {
	skipWithoutDatastore(t)

	single, err := backend().GetUUID(randomUUID(backend(), false))
	if err != nil {
		t.Fatalf("a single: %v", err)
	}
	sealed, err := backend().GetUUID(randomUUID(backend(), true))
	if err != nil {
		t.Fatalf("a sealed product: %v", err)
	}

	for _, tt := range []struct {
		co   *matcher.CardObject
		page string
	}{
		{single, "https://www.mtgban.com/search"},
		{sealed, "https://www.mtgban.com/sealed"},
	} {
		link := banSearchLink(tt.co, "1234")
		if !strings.HasPrefix(link, tt.page+"?") {
			t.Errorf("%s links to %q, want the %s page", tt.co.Name, link, tt.page)
			continue
		}

		parsed, err := url.Parse(link)
		if err != nil {
			t.Errorf("parsing %q: %v", link, err)
			continue
		}
		v := parsed.Query()
		if got := v.Get("q"); got != tt.co.UUID {
			t.Errorf("%s asks %q, want %q", tt.co.Name, got, tt.co.UUID)
		}
		if got := v.Get("utm_source"); got != "banbot" {
			t.Errorf("%s is attributed to %q, want %q", tt.co.Name, got, "banbot")
		}
		if got := v.Get("utm_affiliate"); got != "1234" {
			t.Errorf("%s names guild %q, want %q", tt.co.Name, got, "1234")
		}
	}
}

// The reply's wording is what the reader actually sees, and it is the one
// part of this that a live Discord session would otherwise be the first to
// render. A store link that named no printing has to read exactly as it did
// before any of this existed.
func TestStoreLinkDescriptionOffersOnlyWhatItResolved(t *testing.T) {
	skipWithoutDatastore(t)

	const affiliateLine = "Support **BAN** by using this link"

	if got := storeLinkDescription(nil, "1234"); got != affiliateLine {
		t.Errorf("a link that named nothing reads %q, want %q", got, affiliateLine)
	}

	single, err := backend().GetUUID(randomUUID(backend(), false))
	if err != nil {
		t.Fatalf("a single: %v", err)
	}
	sealed, err := backend().GetUUID(randomUUID(backend(), true))
	if err != nil {
		t.Fatalf("a sealed product: %v", err)
	}

	for _, tt := range []struct {
		name string
		co   *matcher.CardObject
		want string
	}{
		{"a card", single, "[Check the card on our website too](" + banSearchLink(single, "1234") + ")"},
		{"a sealed product", sealed, "[Check the product on our website too](" + banSearchLink(sealed, "1234") + ")"},
	} {
		got := storeLinkDescription(tt.co, "1234")
		if !strings.HasPrefix(got, affiliateLine+"\n") {
			t.Errorf("%s dropped the affiliate line: %q", tt.name, got)
		}
		if !strings.HasSuffix(got, tt.want) {
			t.Errorf("%s offers %q, want it to end with %q", tt.name, got, tt.want)
		}
	}
}

// The link has to find the printing it was made for, the way the site's own
// links are held to it. A uuid query is answered by searchAndFilter directly,
// so this asks the search the same question the reader's click does.
func TestBanSearchLinkFindsItsPrinting(t *testing.T) {
	skipWithoutDatastore(t)

	uuids := backend().GetUUIDs()
	step := len(uuids) / 100
	if step < 1 {
		step = 1
	}

	var checked, missed int
	for i := 0; i < len(uuids); i += step {
		co, err := backend().GetUUID(uuids[i])
		if err != nil {
			continue
		}
		checked++

		parsed, err := url.Parse(banSearchLink(co, "1234"))
		if err != nil {
			t.Fatalf("parsing the link for %s: %v", co.Name, err)
		}
		query := parsed.Query().Get("q")
		keys, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil))
		if err != nil {
			t.Errorf("%s %s #%s: %v", co.Name, co.SetCode, co.Number, err)
			continue
		}

		var found bool
		for _, key := range keys {
			if key == co.UUID {
				found = true
				break
			}
		}
		if !found {
			missed++
			if missed < 6 {
				t.Errorf("the bot's link for %s %s #%s asks %q and does not find it (%d results)",
					co.Name, co.SetCode, co.Number, query, len(keys))
			}
		}
	}

	if checked == 0 {
		t.Fatal("no cards were checked")
	}
	if missed != 0 {
		t.Errorf("%d of %d links miss the printing they point at", missed, checked)
	}
}

// Nothing posted in the changelog channel gets a reply, which the changelog
// page would otherwise publish beside the announcement: not a store link,
// not a bot command. The same messages anywhere else do.
func TestBotAnswersNothingInTheChangelogChannel(t *testing.T) {
	s := lastSoldSite(t, nil)
	oldGuild, oldChannel := Config().Discord.GuildID, Config().Discord.ChangelogChannelID
	t.Cleanup(func() { Config().Discord.GuildID, Config().Discord.ChangelogChannelID = oldGuild, oldChannel })
	Config().Discord.GuildID = "guild"
	Config().Discord.ChangelogChannelID = "news"

	for _, content := range []string{
		"https://www.cardkingdom.com/mtg/fixture-edition-alpha/fixture-card-alpha",
		"!Fixture Card Alpha",
	} {
		discord := &fakeDiscord{}
		session := fakeSession(t, discord)
		post := func(channel string) {
			s.messageCreate(session, &discordgo.MessageCreate{Message: &discordgo.Message{
				Content:   content,
				Author:    &discordgo.User{},
				ChannelID: channel,
				GuildID:   "guild",
			}})
		}
		post("chat")
		answered := len(discord.sent)
		if answered == 0 {
			t.Fatalf("%q in chat got no reply", content)
		}
		post("news")
		if len(discord.sent) != answered {
			t.Errorf("%q in the changelog channel was answered: %v", content, describe(discord.sent[answered:]))
		}
	}
}

// A trigger is matched against the link's host in any case it is written.
func TestOnStoreReadsTheTriggerDomainInAnyCase(t *testing.T) {
	u, err := url.Parse("https://www.tcgplayer.com/product/1435/magic-product")
	if err != nil {
		t.Fatal(err)
	}
	if !onStore(u, "TCGplayer.com/product") {
		t.Error("a mixed-case trigger did not match its own store's link")
	}
}

func TestDiscordForm(t *testing.T) {
	for _, c := range []struct {
		content string
		chat    bool
		want    string
	}{
		{"!Lightning Bolt", false, "card"}, {"?Alpha Booster Box", false, "sealed"}, {"$$Black Lotus", false, "last_sold"},
		{"anyone seen [[Black Lotus]] lately", true, "brackets"},
		{"anyone seen [[Black Lotus]] lately", false, ""}, // brackets only in the three channels
		{"price of {{Mox Pearl}}?", false, "pricefall"},
		{"[[a]] and {{b}}", true, "brackets"},
		{"good morning", true, ""},
	} {
		if got := discordForm(c.content, c.chat); got != c.want {
			t.Errorf("discordForm(%q, %v) = %q, want %q", c.content, c.chat, got, c.want)
		}
	}
}

// Every store the bot answers for has a registry value.
func TestDiscordStoresMatchTheCode(t *testing.T) {
	entry, _ := observability.Lookup("discord.store_link")
	seen := map[string]bool{}
	for _, store := range AffiliateStores {
		v := discordStore(store.Name)
		if v == "" || !slices.Contains(entry.Enum, v) {
			t.Errorf("%s has no registry value (%q)", store.Name, v)
		}
		seen[v] = true
	}
	if len(seen) != len(entry.Enum) {
		t.Errorf("the registry lists %d stores, the code answers for %d", len(entry.Enum), len(seen))
	}
}

// The bot says nothing until the startup load is done, stores or not.
func TestBotIsQuietWhileStoresLoad(t *testing.T) {
	withBotGuild(t)
	s := lastSoldSite(t, nil)
	for _, loaded := range []bool{false, true} {
		s.pricesLoaded.Store(loaded)
		discord := &fakeDiscord{}
		postToBot(t, s, discord, "chat", "!Fixture Card Alpha")
		answered := len(discord.sent) > 0
		if answered != loaded {
			t.Errorf("loaded %v: answered %v", loaded, answered)
		}
	}
}

// postToBot posts content in channel of the guild the test configured.
func postToBot(t *testing.T, s *site, discord *fakeDiscord, channel, content string) {
	t.Helper()
	s.messageCreate(fakeSession(t, discord), &discordgo.MessageCreate{Message: &discordgo.Message{
		Content: content, Author: &discordgo.User{}, ChannelID: channel, GuildID: "guild",
	}})
}

// withBotGuild sets the main guild and the chat channel, restored at cleanup.
func withBotGuild(t *testing.T) {
	t.Helper()
	oldGuild, oldChat := Config().Discord.GuildID, Config().Discord.ChatChannelID
	t.Cleanup(func() { Config().Discord.GuildID, Config().Discord.ChatChannelID = oldGuild, oldChat })
	Config().Discord.GuildID, Config().Discord.ChatChannelID = "guild", "chat"
}

// Each bracketed card re-enters the lookup; it is one brackets message, not card lookups too.
func TestBracketsCountOnce(t *testing.T) {
	s := lastSoldSite(t, nil)
	rows := withFeatureCounter(t)
	withBotGuild(t)

	discord := &fakeDiscord{}
	postToBot(t, s, discord, "chat", "look at [[Fixture Card Alpha]] and [[Fixture Card Alpha|FIXTUREA]]")
	if len(discord.sent) != 2 {
		t.Fatalf("the bot sent %d replies, want 2", len(discord.sent))
	}
	got := rows.rows()
	wantRow(t, got, "", "discord.message", "brackets", 1)
	if n := len(find(got, "discord.message")); n != 1 {
		t.Fatalf("%d discord.message rows, want 1", n)
	}
	if row := find(got, "discord.message")[0]; row.Device != "discord" {
		t.Errorf("device = %q", row.Device)
	}
}

// One message starts at most five lookups, however many cards it names.
func TestOneMessageStartsFewLookups(t *testing.T) {
	s := lastSoldSite(t, nil)
	withBotGuild(t)
	for _, card := range []string{"[[Fixture Card Alpha]]", "{{Fixture Card Alpha}}"} {
		discord := &fakeDiscord{}
		postToBot(t, s, discord, "chat", strings.Repeat(card, 8))
		if len(discord.sent) != 5 {
			t.Errorf("eight %s got %d replies, want 5", card, len(discord.sent))
		}
	}
}

// A store link answered with an affiliate link counts the store, not a message.
func TestAStoreLinkIsCounted(t *testing.T) {
	s := lastSoldSite(t, nil)
	rows := withFeatureCounter(t)
	withBotGuild(t)

	discord := &fakeDiscord{}
	postToBot(t, s, discord, "chat", "https://www.cardkingdom.com/mtg/fixture-edition-alpha/fixture-card-alpha")
	if len(discord.sent) != 1 {
		t.Fatalf("the bot sent %d replies, want 1", len(discord.sent))
	}
	got := rows.rows()
	wantRow(t, got, "", "discord.store_link", "ck", 1)
	wantNoRow(t, got, "discord.message")
}

func TestAPrefixedLookupIsCounted(t *testing.T) {
	s := lastSoldSite(t, nil)
	rows := withFeatureCounter(t)
	withBotGuild(t)

	discord := &fakeDiscord{}
	postToBot(t, s, discord, "chat", "!Fixture Card Alpha")
	if len(discord.sent) != 1 {
		t.Fatalf("the bot sent %d replies, want 1", len(discord.sent))
	}
	got := rows.rows()
	wantRow(t, got, "", "discord.message", "card", 1)
	wantNoRow(t, got, "discord.store_link")
}

// A message the bot ignores counts nothing.
func TestAnIgnoredMessageCountsNothing(t *testing.T) {
	s := lastSoldSite(t, nil)
	rows := withFeatureCounter(t)
	withBotGuild(t)

	discord := &fakeDiscord{}
	postToBot(t, s, discord, "chat", "good morning")
	s.messageCreate(fakeSession(t, discord), &discordgo.MessageCreate{Message: &discordgo.Message{
		Content: "!Fixture Card Alpha", Author: &discordgo.User{Bot: true}, ChannelID: "chat", GuildID: "guild",
	}})
	if len(discord.sent) != 0 {
		t.Fatalf("the bot sent %d replies, want 0", len(discord.sent))
	}
	got := rows.rows()
	wantNoRow(t, got, "discord.message")
	wantNoRow(t, got, "discord.store_link")
}

// panicSend panics on every message the bot sends.
type panicSend struct{}

func (panicSend) RoundTrip(*http.Request) (*http.Response, error) {
	panic("the reply broke")
}

// A lookup that panics is recovered and reported by itself, so the loop over a
// message's brackets goes on. Driven directly: discordgo leaves its rate-limit
// bucket locked when a send panics, so a second send in the same channel would hang.
func TestADiscordLookupRecoversAlone(t *testing.T) {
	s := lastSoldSite(t, nil)
	posts := serverWebhook(t)

	session, err := discordgo.New("Bot test")
	if err != nil {
		t.Fatal(err)
	}
	session.Client = &http.Client{Transport: panicSend{}}
	m := &discordgo.MessageCreate{Message: &discordgo.Message{
		Content: "!Fixture Card Alpha", Author: &discordgo.User{}, ChannelID: "chat", GuildID: "guild",
	}}
	s.discordLookup(session, m, s.datastore(), s.prices())

	message, _, source := panicReport(t, posts)
	if message != "the reply broke" || source != "source job: discord messageCreate" {
		t.Errorf("report %q from %q, want the send's panic from the handler", message, source)
	}
}

// storeLinkReply is matchStoreLink's reply alone.
func storeLinkReply(b *matcher.Backend, guildID, content string) *discordgo.MessageEmbed {
	reply, _ := matchStoreLink(b, guildID, content)
	return reply
}
