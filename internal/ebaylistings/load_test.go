package ebaylistings

import (
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"weak"

	"github.com/mtgban/go-mtgban/ebaymatch"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/slabtitle"

	_ "github.com/mtgban/go-mtgban/matcher/pokemon"
)

// loadDatastore is an invented Pokemon datastore: product 1001 sold only in
// holofoil, 1002 only in normal, and 1003 in normal and reverse holofoil, so a
// test can tell which verdict's printing a card was resolved from.
const loadDatastore = `{"data": {
 "game": "pokemon",
 "sets": {
  "TST": {"abbreviation": "TST", "baseSetSize": 10, "name": "Test Set", "releaseDate": "2020-01-01"}
 },
 "cards": [
  {"externalLinks": {"tcgPlayerId": 1001}, "finish": "Holofoil", "id": "1-10_1001_holofoil", "name": "Testmon", "number": "1", "rarity": "Rare", "setCode": "TST", "total": "10"},
  {"externalLinks": {"tcgPlayerId": 1002}, "finish": "Normal", "id": "2-10_1002", "name": "Samplemon", "number": "2", "rarity": "Common", "setCode": "TST", "total": "10"},
  {"externalLinks": {"tcgPlayerId": 1003}, "finish": "Normal", "id": "3-10_1003", "name": "Fixturemon", "number": "3", "rarity": "Common", "setCode": "TST", "total": "10"},
  {"externalLinks": {"tcgPlayerId": 1003}, "finish": "Reverse Holofoil", "id": "3-10_1003_reverseholofoil", "name": "Fixturemon", "number": "3", "rarity": "Common", "setCode": "TST", "total": "10"}
 ]
}}`

const (
	cardHolo        = "1-10_1001_holofoil"
	cardNormal      = "2-10_1002"
	cardThreeNormal = "3-10_1003"
	cardThreeRev    = "3-10_1003_reverseholofoil"
)

var testGraders = []string{"PSA", "BGS", "CGC"}

func loadBackend(t *testing.T) *matcher.Backend {
	t.Helper()
	b, err := matcher.Open(matcher.GamePokemon, strings.NewReader(loadDatastore))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeSource hands Load the rows a test chooses.
type fakeSource struct {
	rows      []Row
	err       error
	gotGame   string
	gotSince  time.Time
	rowsCalls int
}

func (f *fakeSource) Rows(_ context.Context, newspaperGame string, since time.Time) ([]Row, error) {
	f.rowsCalls++
	f.gotGame, f.gotSince = newspaperGame, since
	return f.rows, f.err
}

func (f *fakeSource) Crawl(context.Context, string) (sql.NullTime, sql.NullTime, error) {
	return sql.NullTime{}, sql.NullTime{}, nil
}

// matched is a fresh listing verdict matched to product, printing and slab.
func matched(product int64, printing, grader string, grade float64, label string) *ebaymatch.Verdict {
	return &ebaymatch.Verdict{
		Kind: ebaymatch.KindListing, ItemID: "x", Status: slabtitle.Matched, ProductID: product,
		Printing: printing, Grader: grader, Grade: grade, GradeLabel: label,
		MatchedAt: testNow.Add(-time.Hour),
	}
}

// listingVerdict is a fresh listing verdict of status with a PSA 10 slab read.
func listingVerdict(status slabtitle.Status, product int64, printing, reason string, candidates ...int64) *ebaymatch.Verdict {
	return &ebaymatch.Verdict{
		Kind: ebaymatch.KindListing, ItemID: "x", Status: status, ProductID: product, Printing: printing,
		Reason: reason, Candidates: candidates, Grader: "PSA", Grade: 10, MatchedAt: testNow.Add(-time.Hour),
	}
}

// productVerdict is a fresh product verdict of the Pokemon marketplace
// matcher, the one whose product verdict may supply a listing's match;
// product verdicts carry no slab.
func productVerdict(status slabtitle.Status, product int64, printing string, candidates ...int64) *ebaymatch.Verdict {
	return &ebaymatch.Verdict{
		Kind: ebaymatch.KindProduct, ItemID: "500", Status: status, ProductID: product, Printing: printing,
		Candidates: candidates, MatcherVersion: slabtitle.PokemonMarketVersion, MatchedAt: testNow.Add(-time.Hour),
	}
}

func noSlab(v *ebaymatch.Verdict) *ebaymatch.Verdict {
	v.Grader, v.Grade, v.GradeLabel = "", 0, ""
	return v
}

// row is a live listing with an eBay link and image, seen an hour ago, whose
// title last changed two hours ago.
func row(item string, price float64, listing *ebaymatch.Verdict) Row {
	return Row{
		ItemID: item, URL: "https://www.ebay.com/itm/" + item, ImageURL: "https://i.ebayimg.com/images/" + item + ".jpg",
		Price: price, SeenAt: testNow.Add(-time.Hour), TitleChangedAt: testNow.Add(-2 * time.Hour), Listing: listing,
	}
}

func load(t *testing.T, rows ...Row) (*Snapshot, int, map[string]int) {
	t.Helper()
	snap, read, skipped, err := Load(context.Background(), &fakeSource{rows: rows}, loadBackend(t), "Pokemon", "Pokemon",
		testGraders, DefaultMaxAge, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return snap, read, skipped
}

// shownAs answers the card and slab the snapshot holds item under, and whether
// it holds it at all.
func shownAs(snap *Snapshot, item string) (string, Slab, bool) {
	for card, slabs := range snap.Cards {
		for slab, g := range slabs {
			for _, l := range g.Listings {
				if l.ItemID == item {
					return card, slab, true
				}
			}
		}
	}
	return "", Slab{}, false
}

func TestLoadGroupsByCardAndSlab(t *testing.T) {
	b := loadBackend(t)
	full := row("full", 120, matched(1001, "Holofoil", "PSA", 10, ""))
	full.AffiliateURL = "https://www.ebay.com/itm/full?campid=1"
	full.Shipping = sql.NullFloat64{Float64: 4.5, Valid: true}
	full.BestOffer = true
	full.SeenAt = testNow.Add(-10 * time.Minute)
	full.Title, full.ListedAt, full.Country = " Card One PSA 10 ", testNow.Add(-240*time.Hour), "JP"
	src := &fakeSource{rows: []Row{
		full,
		row("same-slab", 130, matched(1001, "Holofoil", "PSA", 10, "gemMint")),
		row("nine", 60, matched(1001, "Holofoil", "PSA", 9, "")),
		row("pristine", 300, matched(1001, "Holofoil", "BGS", 9.5, "pristine")),
		row("other-card", 20, matched(1002, "Normal", "PSA", 10, "")),
	}}
	snap, read, skipped, err := Load(context.Background(), src, b, "Pokemon", "PokemonNewspaper", testGraders, 48*time.Hour, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if read != 5 || len(skipped) != 0 {
		t.Errorf("read %d, skipped %v; want 5 and none", read, skipped)
	}
	if src.gotGame != "PokemonNewspaper" || !src.gotSince.Equal(testNow.Add(-48*time.Hour)) {
		t.Errorf("asked for %q since %v; want the newspaper's name since now less the maximum age", src.gotGame, src.gotSince)
	}
	if snap.Game != "Pokemon" || !snap.Loaded.Equal(testNow) || !snap.Newest.Equal(full.SeenAt) || snap.Backend != weak.Make(b) {
		t.Errorf("snapshot game %q, loaded %v, newest %v, backend matches %v", snap.Game, snap.Loaded, snap.Newest, snap.Backend == weak.Make(b))
	}

	psa10 := Slab{Grader: "PSA", Grade: 10, Label: ""}
	want := map[string]map[Slab]int{
		cardHolo: {
			psa10:                     2,
			{Grader: "PSA", Grade: 9}: 1,
			{Grader: "BGS", Grade: 9.5, Label: "Pristine"}: 1,
		},
		cardNormal: {psa10: 1},
	}
	if len(snap.Cards) != len(want) {
		t.Fatalf("cards %v; want %v", snap.Cards, want)
	}
	for card, slabs := range want {
		if len(snap.Cards[card]) != len(slabs) {
			t.Errorf("%s slabs %v; want %v", card, snap.Cards[card], slabs)
		}
		for slab, total := range slabs {
			g := snap.Cards[card][slab]
			if g == nil || g.Total != total || len(g.Listings) != total {
				t.Errorf("%s %+v: %+v; want %d listings", card, slab, g, total)
			}
		}
	}

	got := snap.Cards[cardHolo][psa10].Listings[0]
	wantListing := Listing{
		ItemID: "full", Price: 120, Shipping: 4.5, ShippingKnown: true, BestOffer: true,
		ImageURL: "https://i.ebayimg.com/images/full.jpg", URL: "https://www.ebay.com/itm/full?campid=1", SeenAt: full.SeenAt,
		Title: "Card One PSA 10", ListedAt: full.ListedAt, Country: "JP",
	}
	if got != wantListing {
		t.Errorf("listing %+v; want %+v", got, wantListing)
	}
	if other := snap.Cards[cardHolo][psa10].Listings[1]; other.ShippingKnown || other.Shipping != 0 || other.BestOffer {
		t.Errorf("a listing with no shipping stated: %+v", other)
	}
}

// A row with no price, a price that is not a number, or no grade above zero
// is counted, not shown.
func TestLoadCountsAMissingPriceOrGrade(t *testing.T) {
	negativeGrade := matched(1001, "Holofoil", "PSA", 10, "")
	negativeGrade.Grade = -1
	snap, _, skipped := load(t,
		row("free", 0, matched(1001, "Holofoil", "PSA", 10, "")),
		row("negative", -5, matched(1001, "Holofoil", "PSA", 10, "")),
		row("nan", math.NaN(), matched(1001, "Holofoil", "PSA", 10, "")),
		row("negative-grade", 10, negativeGrade),
		row("priced", 0.01, matched(1001, "Holofoil", "PSA", 10, "")),
	)
	if len(skipped) != 2 || skipped[SkipPrice] != 3 || skipped[SkipGrade] != 1 {
		t.Errorf("skipped %v; want price 3, grade 1", skipped)
	}
	if _, _, shown := shownAs(snap, "priced"); !shown {
		t.Error("a listing at one cent is not shown")
	}
}

func TestLoadReportsAReadThatFailed(t *testing.T) {
	src := &fakeSource{err: errors.New("connection refused")}
	snap, _, _, err := Load(context.Background(), src, loadBackend(t), "Pokemon", "Pokemon", testGraders, DefaultMaxAge, testNow)
	if err == nil || snap != nil {
		t.Errorf("snapshot %v, err %v; want an error and no snapshot", snap, err)
	}
}

// A listing verdict older than the listing's last title change is dropped
// before the verdicts are combined: the listing is then unmatched, even with a
// product verdict that would have given it a card.
func TestLoadDropsAStaleListingVerdict(t *testing.T) {
	stale := row("stale", 10, matched(1001, "Holofoil", "PSA", 10, ""))
	stale.Listing.MatchedAt = stale.TitleChangedAt.Add(-time.Second)
	staleDeferring := row("stale-deferring", 10, listingVerdict(slabtitle.Unmatched, 0, "", slabtitle.ReasonNoCard))
	staleDeferring.Listing.MatchedAt = staleDeferring.TitleChangedAt.Add(-time.Second)
	staleDeferring.Product = productVerdict(slabtitle.Matched, 1002, "Normal")
	same := row("same-instant", 10, matched(1001, "Holofoil", "PSA", 10, ""))
	same.Listing.MatchedAt = same.TitleChangedAt

	snap, _, skipped := load(t, stale, staleDeferring, same)
	for _, item := range []string{"stale", "stale-deferring"} {
		if _, _, shown := shownAs(snap, item); shown {
			t.Errorf("%s shown on a stale verdict", item)
		}
	}
	if _, _, shown := shownAs(snap, "same-instant"); !shown {
		t.Error("a verdict made at the title's change is not stale, but was dropped")
	}
	if skipped[ebaymatch.NoMatchUnmatched] != 2 || len(skipped) != 1 {
		t.Errorf("skipped %v; want two unmatched", skipped)
	}
}

// A product verdict older than its record's last change is dropped: a matched
// listing it would have contradicted stands, and an ambiguous listing it would
// have settled stays unmatched. With no record change known it is kept.
func TestLoadDropsAStaleProductVerdict(t *testing.T) {
	recordChanged := sql.NullTime{Time: testNow.Add(-30 * time.Minute), Valid: true}

	contradicted := row("contradicted", 10, matched(1001, "Holofoil", "PSA", 10, ""))
	contradicted.Product = productVerdict(slabtitle.Matched, 1002, "Normal")
	contradicted.RecordChangedAt = recordChanged // the verdict is an hour old

	settled := row("settled", 10, listingVerdict(slabtitle.Ambiguous, 0, "", "", 1001, 1002))
	settled.Product = productVerdict(slabtitle.Matched, 1002, "Normal")
	settled.RecordChangedAt = recordChanged

	fresh := row("fresh", 10, matched(1001, "Holofoil", "PSA", 10, ""))
	fresh.Product = productVerdict(slabtitle.Matched, 1002, "Normal")
	fresh.RecordChangedAt = sql.NullTime{Time: fresh.Product.MatchedAt, Valid: true}

	noRecord := row("no-record", 10, matched(1001, "Holofoil", "PSA", 10, ""))
	noRecord.Product = productVerdict(slabtitle.Matched, 1002, "Normal")

	snap, _, skipped := load(t, contradicted, settled, fresh, noRecord)
	if card, _, shown := shownAs(snap, "contradicted"); !shown || card != cardHolo {
		t.Errorf("contradicted by a stale product verdict: shown %v as %q; want shown as %s", shown, card, cardHolo)
	}
	for _, item := range []string{"settled", "fresh", "no-record"} {
		if _, _, shown := shownAs(snap, item); shown {
			t.Errorf("%s shown", item)
		}
	}
	want := map[string]int{ebaymatch.NoMatchUnmatched: 1, ebaymatch.NoMatchMismatch: 2}
	if len(skipped) != len(want) || skipped[ebaymatch.NoMatchUnmatched] != 1 || skipped[ebaymatch.NoMatchMismatch] != 2 {
		t.Errorf("skipped %v; want %v", skipped, want)
	}
}

// Each row of the combination rule ebaymatch.Effective implements, as the
// loader meets it: shown under the card the right verdict's printing names, or
// counted under the reason Effective gives.
func TestLoadThroughEffective(t *testing.T) {
	tests := []struct {
		name     string
		listing  *ebaymatch.Verdict
		product  *ebaymatch.Verdict
		wantCard string // "" when not shown
		wantWhy  string
	}{
		// A listing matched to P, with no product verdict ruling P out.
		{"matched, no product verdict", matched(1003, "Reverse Holofoil", "PSA", 10, ""), nil, cardThreeRev, ""},
		{"matched, product unmatched", matched(1003, "Reverse Holofoil", "PSA", 10, ""), productVerdict(slabtitle.Unmatched, 0, ""), cardThreeRev, ""},
		{"matched, product rejected", matched(1003, "Reverse Holofoil", "PSA", 10, ""), productVerdict(slabtitle.Rejected, 0, ""), cardThreeRev, ""},
		{"matched, product ambiguous without candidates", matched(1003, "Reverse Holofoil", "PSA", 10, ""), productVerdict(slabtitle.Ambiguous, 0, ""), cardThreeRev, ""},
		{"matched, product ambiguous with P among candidates", matched(1003, "Reverse Holofoil", "PSA", 10, ""), productVerdict(slabtitle.Ambiguous, 0, "", 1003, 1002), cardThreeRev, ""},
		{"matched, product matched to P keeps the listing's printing", matched(1003, "Reverse Holofoil", "PSA", 10, ""), productVerdict(slabtitle.Matched, 1003, "Normal"), cardThreeRev, ""},
		// A listing matched to P that the product verdict rules out.
		{"matched, product ambiguous with candidates leaving P out", matched(1003, "Reverse Holofoil", "PSA", 10, ""), productVerdict(slabtitle.Ambiguous, 0, "", 1001, 1002), "", ebaymatch.NoMatchMismatch},
		{"matched, product matched to another", matched(1003, "Reverse Holofoil", "PSA", 10, ""), productVerdict(slabtitle.Matched, 1002, "Normal"), "", ebaymatch.NoMatchMismatch},
		{"matched without a slab, product matched to another", noSlab(matched(1003, "Normal", "PSA", 10, "")), productVerdict(slabtitle.Matched, 1002, "Normal"), "", ebaymatch.NoMatchMismatch},
		{"matched without a slab", noSlab(matched(1003, "Normal", "PSA", 10, "")), nil, "", ebaymatch.NoMatchNoSlab},
		{"matched with a grader but no grade", func() *ebaymatch.Verdict { v := matched(1003, "Normal", "PSA", 10, ""); v.Grade = 0; return v }(), nil, "", ebaymatch.NoMatchNoSlab},
		{"matched to no product", matched(0, "Normal", "PSA", 10, ""), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchUnmatched},
		// An ambiguous listing.
		{"ambiguous with P among candidates, product matched to P takes the product's printing", listingVerdict(slabtitle.Ambiguous, 0, "", "", 1003, 1002), productVerdict(slabtitle.Matched, 1003, "Normal"), cardThreeNormal, ""},
		{"ambiguous with P among candidates, product matched to P by a Magic reading, which may not supply a card the title left open", listingVerdict(slabtitle.Ambiguous, 0, "", "", 1003, 1002), func() *ebaymatch.Verdict {
			v := productVerdict(slabtitle.Matched, 1003, "Normal")
			v.MatcherVersion = slabtitle.MagicMarketVersion
			return v
		}(), "", ebaymatch.NoMatchUnmatched},
		{"ambiguous with P among candidates stating another printing than the product's", listingVerdict(slabtitle.Ambiguous, 0, "Reverse Holofoil", "", 1003, 1002), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchMismatch},
		{"ambiguous with candidates leaving P out, product matched to P", listingVerdict(slabtitle.Ambiguous, 0, "", "", 1001, 1002), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchMismatch},
		{"ambiguous with no candidates, product matched", listingVerdict(slabtitle.Ambiguous, 0, "", ""), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchUnmatched},
		{"ambiguous with candidates, no product verdict", listingVerdict(slabtitle.Ambiguous, 0, "", "", 1003, 1002), nil, "", ebaymatch.NoMatchUnmatched},
		{"ambiguous with candidates, product not matched", listingVerdict(slabtitle.Ambiguous, 0, "", "", 1003, 1002), productVerdict(slabtitle.Ambiguous, 0, "", 1003), "", ebaymatch.NoMatchUnmatched},
		{"ambiguous with P among candidates, no slab", noSlab(listingVerdict(slabtitle.Ambiguous, 0, "", "", 1003, 1002)), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchNoSlab},
		// An unmatched or rejected listing.
		{"unmatched, deferring reason, product matched", listingVerdict(slabtitle.Unmatched, 0, "", slabtitle.ReasonNoCard), productVerdict(slabtitle.Matched, 1003, "Normal"), cardThreeNormal, ""},
		{"rejected, no reason, product matched", listingVerdict(slabtitle.Rejected, 0, "", ""), productVerdict(slabtitle.Matched, 1002, "Normal"), cardNormal, ""},
		{"unmatched, refusing reason, product matched", listingVerdict(slabtitle.Unmatched, 0, "", slabtitle.ReasonLanguage), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchRefused},
		{"rejected, refusing reason, product matched", listingVerdict(slabtitle.Rejected, 0, "", slabtitle.ReasonSeveralCards), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchRefused},
		{"rejected, refusing reason, no product verdict", listingVerdict(slabtitle.Rejected, 0, "", slabtitle.ReasonVariant), nil, "", ebaymatch.NoMatchRefused},
		{"unmatched, deferring reason, no product verdict", listingVerdict(slabtitle.Unmatched, 0, "", slabtitle.ReasonNoCard), nil, "", ebaymatch.NoMatchUnmatched},
		{"unmatched, deferring reason, product not matched", listingVerdict(slabtitle.Unmatched, 0, "", slabtitle.ReasonYear), productVerdict(slabtitle.Unmatched, 0, ""), "", ebaymatch.NoMatchUnmatched},
		{"unmatched with candidates, product matched", listingVerdict(slabtitle.Unmatched, 0, "", slabtitle.ReasonNumberMismatch, 1003), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchUnmatched},
		{"unmatched, a reason in neither list, product matched", listingVerdict(slabtitle.Unmatched, 0, "", "never_heard_of"), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchUnmatched},
		{"unmatched, deferring reason, product matched, no slab", noSlab(listingVerdict(slabtitle.Unmatched, 0, "", slabtitle.ReasonPrinting)), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchNoSlab},
		// Anything else.
		{"no listing verdict, product matched", nil, productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchUnmatched},
		{"no verdict at all", nil, nil, "", ebaymatch.NoMatchUnmatched},
		{"an unknown status", listingVerdict("odd", 0, "", ""), productVerdict(slabtitle.Matched, 1003, "Normal"), "", ebaymatch.NoMatchUnmatched},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := row("item", 10, tt.listing)
			r.Product = tt.product
			snap, _, skipped := load(t, r)
			card, slab, shown := shownAs(snap, "item")
			if tt.wantCard != "" {
				if !shown || card != tt.wantCard || slab != (Slab{Grader: "PSA", Grade: 10}) || len(skipped) != 0 {
					t.Errorf("shown %v as %q %+v, skipped %v; want shown as %s PSA 10", shown, card, slab, skipped, tt.wantCard)
				}
				return
			}
			if shown || len(skipped) != 1 || skipped[tt.wantWhy] != 1 {
				t.Errorf("shown %v as %q, skipped %v; want counted as %q", shown, card, skipped, tt.wantWhy)
			}
		})
	}
}

// A match the site's catalog cannot place (a printing left empty among them,
// which the catalog would read as a foil) and a grade label the site does not
// know are each counted, not shown. The grader is spelled as the list spells
// it, and the label as SlabLabel does.
func TestLoadCountsUnknownProductAndLabel(t *testing.T) {
	snap, _, skipped := load(t,
		row("unknown-product", 10, matched(9999, "Normal", "PSA", 10, "")),
		row("unsold-printing", 10, matched(1001, "Normal", "PSA", 10, "")),
		row("no-printing", 10, matched(1002, "", "PSA", 10, "")),
		row("unknown-label", 10, matched(1001, "Holofoil", "BGS", 10, "sparkly")),
		row("lower-case", 10, matched(1001, "Holofoil", "psa", 10, "")),
		row("black-label", 10, matched(1001, "Holofoil", "BGS", 10, "blackLabel")),
	)
	want := map[string]int{SkipProduct: 3, SkipLabel: 1}
	if len(skipped) != len(want) {
		t.Errorf("skipped %v; want %v", skipped, want)
	}
	for reason, n := range want {
		if skipped[reason] != n {
			t.Errorf("skipped %v; want %v", skipped, want)
		}
	}
	if _, slab, shown := shownAs(snap, "lower-case"); !shown || slab != (Slab{Grader: "PSA", Grade: 10}) {
		t.Errorf("lower-case grader: shown %v as %+v; want PSA 10", shown, slab)
	}
	if _, slab, shown := shownAs(snap, "black-label"); !shown || slab != (Slab{Grader: "BGS", Grade: 10, Label: "Black Label"}) {
		t.Errorf("black label: shown %v as %+v; want BGS 10 Black Label", shown, slab)
	}
}

// A grader the Graded page does not list is filed under the zero Slab, the
// page's Other slabs, one group for every such grader, each listing keeping
// its own slab; a listed grader's listing keeps none.
func TestLoadFilesUnlistedGradersTogether(t *testing.T) {
	snap, _, skipped := load(t,
		row("ksa", 30, matched(1001, "Holofoil", "KSA", 10, "")),
		row("dsg", 20, matched(1001, "Holofoil", "DSG", 9.5, "")),
		row("authentication", 10, matched(1001, "Holofoil", "PSA/DNA", 10, "")),
		row("psa", 40, matched(1001, "Holofoil", "PSA", 10, "")),
	)
	if len(skipped) != 0 {
		t.Errorf("skipped %v; want none", skipped)
	}
	var other []string
	for slab, g := range snap.Cards[cardHolo] {
		for _, l := range g.Listings {
			if slab == (Slab{}) {
				other = append(other, l.ItemID+" "+l.Slab)
			} else if l.Slab != "" {
				t.Errorf("%s under %+v keeps slab %q; want none", l.ItemID, slab, l.Slab)
			}
		}
	}
	want := []string{"authentication PSA/DNA 10", "dsg DSG 9.5", "ksa KSA 10"}
	if !slices.Equal(other, want) {
		t.Errorf("other slabs %q; want %q, cheapest first", other, want)
	}
}

// Only an https link to eBay and an https image on eBay's image host are
// shown; anything else would put a foreign link or image on a public page.
func TestLoadDropsListingsWithForeignHosts(t *testing.T) {
	const goodLink, goodImage = "https://www.ebay.com/itm/1", "https://i.ebayimg.com/x.jpg"
	tests := []struct {
		name, link, image, want string
	}{
		{"an eBay link and image", goodLink, goodImage, ""},
		{"the bare domains", "https://ebay.com/itm/1", "https://ebayimg.com/x.jpg", ""},
		{"upper case with a port", "https://WWW.EBAY.COM:443/itm/1", "https://I.EBAYIMG.COM/x.jpg", ""},
		{"plain http", "http://www.ebay.com/itm/1", goodImage, SkipLink},
		{"eBay's name as a subdomain", "https://ebay.com.evil.example/itm/1", goodImage, SkipLink},
		{"eBay's name in the query", "https://evil.example/?u=ebay.com", goodImage, SkipLink},
		{"eBay's name as the user", "https://ebay.com@evil.example/", goodImage, SkipLink},
		{"user info on eBay's host", "https://user:pass@www.ebay.com/itm/1", goodImage, SkipLink},
		{"a name ending in ebay.com", "https://notebay.com/itm/1", goodImage, SkipLink},
		{"no host", "https:///itm/1", goodImage, SkipLink},
		{"no scheme", "//www.ebay.com/itm/1", goodImage, SkipLink},
		{"opaque", "https:www.ebay.com", goodImage, SkipLink},
		{"unparseable", "https://www.ebay.com/%zz", goodImage, SkipLink},
		{"another scheme", "javascript://www.ebay.com/%0aalert(1)", goodImage, SkipLink},
		{"no link", "", goodImage, SkipLink},
		{"an image on another host", goodLink, "https://evil.example/x.jpg", SkipImage},
		{"an image on eBay's site, not its image host", goodLink, "https://www.ebay.com/x.jpg", SkipImage},
		{"an image over http", goodLink, "http://i.ebayimg.com/x.jpg", SkipImage},
		{"an image under eBay's image host's name as the user", goodLink, "https://ebayimg.com@evil.example/x.jpg", SkipImage},
		{"no image", goodLink, "", SkipImage},
		{"a fullwidth slash before eBay's name", "https://evil.example／.ebay.com/itm/1", goodImage, SkipLink},
		{"a fullwidth at before eBay's name", "https://evil.example＠.ebay.com/itm/1", goodImage, SkipLink},
		{"an empty first label", "https://.ebay.com/itm/1", goodImage, SkipLink},
		{"an empty label inside", "https://www..ebay.com/itm/1", goodImage, SkipLink},
		{"a trailing dot", "https://www.ebay.com./itm/1", goodImage, SkipLink},
		{"an underscore in the host", "https://evil_host.ebay.com/itm/1", goodImage, SkipLink},
		{"a fullwidth slash before eBay's image host", goodLink, "https://evil.example／.ebayimg.com/x.jpg", SkipImage},
		{"an image host with an empty label", goodLink, "https://.ebayimg.com/x.jpg", SkipImage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := row("item", 10, matched(1001, "Holofoil", "PSA", 10, ""))
			r.URL, r.ImageURL = tt.link, tt.image
			snap, _, skipped := load(t, r)
			_, _, shown := shownAs(snap, "item")
			if tt.want == "" {
				if !shown || len(skipped) != 0 {
					t.Errorf("shown %v, skipped %v; want shown", shown, skipped)
				}
				return
			}
			if shown || len(skipped) != 1 || skipped[tt.want] != 1 {
				t.Errorf("shown %v, skipped %v; want counted as %q", shown, skipped, tt.want)
			}
		})
	}
}

// The affiliate link is the one shown when there is one, and it is the one
// checked: a foreign affiliate link is not replaced by the plain link.
func TestLoadPrefersTheAffiliateLink(t *testing.T) {
	affiliate := row("affiliate", 10, matched(1001, "Holofoil", "PSA", 10, ""))
	affiliate.AffiliateURL = "https://www.ebay.com/itm/affiliate?campid=1"
	plain := row("plain", 10, matched(1001, "Holofoil", "PSA", 10, ""))
	foreign := row("foreign", 10, matched(1001, "Holofoil", "PSA", 10, ""))
	foreign.AffiliateURL = "https://evil.example/itm/foreign"

	snap, _, skipped := load(t, affiliate, plain, foreign)
	urls := map[string]string{}
	for _, l := range snap.Cards[cardHolo][Slab{Grader: "PSA", Grade: 10}].Listings {
		urls[l.ItemID] = l.URL
	}
	want := map[string]string{"affiliate": affiliate.AffiliateURL, "plain": plain.URL}
	if len(urls) != len(want) || urls["affiliate"] != want["affiliate"] || urls["plain"] != want["plain"] {
		t.Errorf("links %v; want %v", urls, want)
	}
	if len(skipped) != 1 || skipped[SkipLink] != 1 {
		t.Errorf("skipped %v; want the foreign affiliate link counted", skipped)
	}
}

// Of 40 listings of one card and slab, Total counts 40 and the 25 cheapest by
// price plus shipping are held, cheapest first: unknown shipping orders as
// free, and a tie goes to the lower item id.
func TestLoadKeepsTwentyFiveCheapestPerSlab(t *testing.T) {
	var rows []Row
	for i := range 40 {
		r := row(fmt.Sprintf("item-%02d", i), float64(10+i%20), matched(1001, "Holofoil", "PSA", 10, ""))
		if i >= 20 {
			// item-20 costs 10 with free shipping, as item-00 does with none stated
			r.Shipping = sql.NullFloat64{Float64: float64(i%2) / 2, Valid: true}
		}
		rows = append(rows, r)
	}
	// Handed over most expensive first, so the order is the loader's
	slices.Reverse(rows)
	snap, read, _ := load(t, rows...)
	if read != 40 {
		t.Errorf("read %d; want 40", read)
	}
	g := snap.Cards[cardHolo][Slab{Grader: "PSA", Grade: 10}]
	if g == nil || g.Total != 40 || len(g.Listings) != PerSlab {
		t.Fatalf("group %+v; want Total 40 and %d held", g, PerSlab)
	}
	cost := func(l Listing) float64 { return l.Price + l.Shipping }
	sorted := slices.IsSortedFunc(g.Listings, func(a, b Listing) int {
		return cmp.Or(cmp.Compare(cost(a), cost(b)), strings.Compare(a.ItemID, b.ItemID))
	})
	if !sorted {
		t.Errorf("listings not cheapest first: %+v", g.Listings)
	}
	var ids []string
	for _, l := range g.Listings[:5] {
		ids = append(ids, l.ItemID)
	}
	if want := []string{"item-00", "item-20", "item-01", "item-21", "item-02"}; !slices.Equal(ids, want) {
		t.Errorf("first held %v; want %v", ids, want)
	}
	if last := g.Listings[PerSlab-1]; last.ItemID != "item-12" || cost(last) != 22 {
		t.Errorf("the 25th held is %s at %v; want item-12 at 22", last.ItemID, cost(last))
	}
}

// rowsQuery reads the columns the site needs and nothing it does not: of
// the raw payload the country alone, and no product id in the select list.
func TestRowsQueryReadsOnlyWhatTheSiteShows(t *testing.T) {
	for _, column := range []string{
		"l.item_id", "l.url", "l.affiliate_url", "l.image_url", "l.price", "l.shipping_cost", "l.best_offer",
		"l.last_seen_at", "l.title_changed_at", "l.title,", "l.listed_at", "l.game = $1", "l.status = 'live'", "l.currency = 'USD'",
		"l.last_seen_at >= $2", "(lm.status = 'matched' OR pm.status = 'matched')", "p.record_changed_at", "p.epid = l.epid",
		"lm.kind = 'listing'", "lm.item_id = l.item_id", "pm.kind = 'product'", "pm.item_id = l.epid",
		"FROM ebaylistingmodel l", "LEFT JOIN ebaymatchmodel lm", "LEFT JOIN ebayproductmodel p", "LEFT JOIN ebaymatchmodel pm",
		ebaymatch.VerdictColumns("lm"), ebaymatch.VerdictColumns("pm"),
	} {
		if !strings.Contains(rowsQuery, column) {
			t.Errorf("rowsQuery lacks %q", column)
		}
	}
	country := "coalesce(l.raw #>> '{itemLocation,country}', '')"
	if !strings.Contains(rowsQuery, country) || len(regexp.MustCompile(`\braw\b`).FindAllString(rowsQuery, -1)) != 1 {
		t.Errorf("rowsQuery reads raw for something but %s", country)
	}
	selected := rowsQuery[:strings.Index(rowsQuery, "FROM")]
	if strings.Contains(selected, "epid") {
		t.Error("rowsQuery selects an epid")
	}
}

// queryDB answers rowsQuery and the two crawl queries with canned rows, to read
// a Database.
type queryDB struct {
	args  map[string][]driver.Value
	rows  [][]driver.Value
	cycle driver.Value
	seen  driver.Value
}

func (d *queryDB) Connect(context.Context) (driver.Conn, error) { return queryConn{d}, nil }
func (d *queryDB) Driver() driver.Driver                        { return nil }

type queryConn struct{ d *queryDB }

func (c queryConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no prepare") }
func (c queryConn) Close() error                        { return nil }
func (c queryConn) Begin() (driver.Tx, error)           { return nil, errors.New("no begin") }

func (c queryConn) QueryContext(_ context.Context, query string, named []driver.NamedValue) (driver.Rows, error) {
	args := make([]driver.Value, len(named))
	for i, n := range named {
		args[i] = n.Value
	}
	if c.d.args == nil {
		c.d.args = map[string][]driver.Value{}
	}
	switch query {
	case rowsQuery:
		c.d.args["rows"] = args
		return &queryRows{cols: len(c.d.rows[0]), vals: c.d.rows}, nil
	case cycleQuery:
		c.d.args["cycle"] = args
		return &queryRows{cols: 1, vals: [][]driver.Value{{c.d.cycle}}}, nil
	case lastSeenQuery:
		c.d.args["seen"] = args
		return &queryRows{cols: 1, vals: [][]driver.Value{{c.d.seen}}}, nil
	}
	return nil, errors.New("unexpected query")
}

type queryRows struct {
	cols int
	vals [][]driver.Value
	at   int
}

func (r *queryRows) Columns() []string {
	cols := make([]string, r.cols)
	for i := range cols {
		cols[i] = "c"
	}
	return cols
}
func (r *queryRows) Close() error { return nil }
func (r *queryRows) Next(dest []driver.Value) error {
	if r.at >= len(r.vals) {
		return io.EOF
	}
	copy(dest, r.vals[r.at])
	r.at++
	return nil
}

// verdictValues is a written verdict row in the order VerdictColumns lists.
func verdictValues(kind, item string, at time.Time) []driver.Value {
	return []driver.Value{
		kind, item, "matched", int64(1001), "Holofoil", "card", "PSA", 10.0, "pristine",
		"method", "", 0.9, "[1001]", "pokemon-1", at, at,
	}
}

// The listing's columns land in their Row fields, numeric money arrives as
// text, a written verdict is read through ebaymatch.Scan, and a verdict the
// LEFT JOIN did not find (every column NULL) is a nil pointer, not a zero
// verdict.
func TestDatabaseReadsEachColumnIntoItsField(t *testing.T) {
	seen, changed, record := testNow.Add(-time.Hour), testNow.Add(-2*time.Hour), testNow.Add(-3*time.Hour)
	listed := testNow.Add(-4 * time.Hour)
	listingCols := []driver.Value{
		"v1|1|0", "https://www.ebay.com/itm/1", "https://www.ebay.com/itm/1?campid=1", "https://i.ebayimg.com/x.jpg",
		[]byte("12.34"), []byte("0.50"), true, seen, changed,
		"Card PSA 10", listed, "JP",
	}
	withVerdicts := append(append(append(slices.Clone(listingCols), record),
		verdictValues("listing", "v1|1|0", seen)...), verdictValues("product", "500", seen)...)
	bare := append(append(append(slices.Clone(listingCols[:4]), []byte("7"), nil, false, seen, changed, "", listed, ""), nil),
		make([]driver.Value, 32)...)
	bare[0] = "v1|2|0"

	db := &queryDB{rows: [][]driver.Value{withVerdicts, bare}}
	got, err := Database{sql.OpenDB(db)}.Rows(context.Background(), "Pokemon", testNow.Add(-DefaultMaxAge))
	if err != nil {
		t.Fatal(err)
	}
	if args := db.args["rows"]; len(args) != 2 || args[0] != "Pokemon" || !args[1].(time.Time).Equal(testNow.Add(-DefaultMaxAge)) {
		t.Errorf("args %v", args)
	}
	if len(got) != 2 {
		t.Fatalf("rows %+v", got)
	}
	first := got[0]
	if first.ItemID != "v1|1|0" || first.URL != "https://www.ebay.com/itm/1" || first.AffiliateURL != "https://www.ebay.com/itm/1?campid=1" ||
		first.ImageURL != "https://i.ebayimg.com/x.jpg" || first.Price != 12.34 || first.Shipping != (sql.NullFloat64{Float64: 0.5, Valid: true}) ||
		!first.BestOffer || !first.SeenAt.Equal(seen) || !first.TitleChangedAt.Equal(changed) ||
		first.Title != "Card PSA 10" || !first.ListedAt.Equal(listed) || first.Country != "JP" ||
		!first.RecordChangedAt.Valid || !first.RecordChangedAt.Time.Equal(record) {
		t.Errorf("listing columns %+v", first)
	}
	if first.Listing == nil || first.Listing.Kind != ebaymatch.KindListing || first.Listing.ItemID != "v1|1|0" ||
		first.Listing.Status != slabtitle.Matched || first.Listing.ProductID != 1001 || first.Listing.GradeLabel != "pristine" ||
		!slices.Equal(first.Listing.Candidates, []int64{1001}) || !first.Listing.MatchedAt.Equal(seen) {
		t.Errorf("listing verdict %+v", first.Listing)
	}
	if first.Product == nil || first.Product.Kind != ebaymatch.KindProduct || first.Product.ItemID != "500" {
		t.Errorf("product verdict %+v", first.Product)
	}
	second := got[1]
	if second.Listing != nil || second.Product != nil {
		t.Errorf("verdicts the join did not find: listing %+v, product %+v; want nil", second.Listing, second.Product)
	}
	if second.Price != 7 || second.Shipping.Valid || second.BestOffer || second.RecordChangedAt.Valid {
		t.Errorf("second row %+v", second)
	}
}

func TestDatabaseCrawl(t *testing.T) {
	cycle, seen := testNow.Add(-time.Hour), testNow.Add(-time.Minute)
	db := &queryDB{cycle: cycle, seen: seen}
	d := Database{sql.OpenDB(db)}
	gotCycle, gotSeen, err := d.Crawl(context.Background(), "Pokemon")
	if err != nil || !gotCycle.Valid || !gotCycle.Time.Equal(cycle) || !gotSeen.Valid || !gotSeen.Time.Equal(seen) {
		t.Errorf("crawl %v, %v, %v", gotCycle, gotSeen, err)
	}
	if db.args["cycle"][0] != "Pokemon" || db.args["seen"][0] != "Pokemon" {
		t.Errorf("args %v", db.args)
	}
	db.cycle, db.seen = nil, nil
	gotCycle, gotSeen, err = d.Crawl(context.Background(), "Pokemon")
	if err != nil || gotCycle.Valid || gotSeen.Valid {
		t.Errorf("a game never crawled: %v, %v, %v", gotCycle, gotSeen, err)
	}
}
