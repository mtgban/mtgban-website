package salesvelocity

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/currency"
)

// manaPoolBackend holds a card in English, with a foil and a Japanese copy,
// two tokens known by their TCGplayer ids, and one sealed product.
func manaPoolBackend() *matcher.Backend {
	card := func(uuid, language string, foil bool) *matcher.CardObject {
		co := &matcher.CardObject{Foil: foil, Card: matcher.Card{UUID: uuid, Name: "Opt", Language: language}}
		co.Finishes = []string{"nonfoil"}
		if foil {
			co.Finishes = []string{"foil"}
		}
		return co
	}
	opt := card("opt", "English", false)
	opt.ForeignData = slices.Grow(opt.ForeignData, 1)[:1]
	opt.ForeignData[0].Language, opt.ForeignData[0].UUID = "Japanese", "opt-ja"
	treated := card("treated", "English", true)
	treated.Identifiers = map[string]string{"tokenPairFoilTreatments": "a,b"}
	return &matcher.Backend{
		AllSealedUUIDs: []string{"box"},
		UUIDs: map[string]*matcher.CardObject{
			"opt":     opt,
			"opt-f":   card("opt-f", "English", true),
			"opt-ja":  card("opt-ja", "Japanese", false),
			"token":   card("token", "English", false),
			"treated": treated,
			"box": {Sealed: true, Card: matcher.Card{
				UUID: "box", Name: "Box", Identifiers: map[string]string{"tcgplayerProductId": "10"},
			}},
		},
		ExternalIdentifiers: map[matcher.IDSpace]map[string]string{
			matcher.IDSpaceTCGplayer: {"20": "token", "30": "treated"},
		},
	}
}

var manaPoolProducts = map[string]manaPoolProduct{
	"opt":   {TCGplayerID: 1, URL: "https://manapool.com/card/opt"},
	"opt-f": {TCGplayerID: 1, URL: "https://manapool.com/card/opt"},
	"mp-1":  {Sealed: true, TCGplayerID: 10, URL: "https://manapool.com/sealed/box"},
	"mp-2":  {Sealed: true},
	"mp-3":  {TCGplayerID: 20, URL: "https://manapool.com/card/token"},
	"mp-4":  {TCGplayerID: 30, URL: "https://manapool.com/card/treated"},
}

func buildManaPool(base *RecentSnapshot, rows []manaPoolRow) (*RecentSnapshot, recentStats) {
	rb := newRecentBuilder(base, nil)
	mb := newManaPoolBuilder(rb, manaPoolBackend(), manaPoolProducts)
	for _, row := range rows {
		mb.add(row)
	}
	return rb.snapshot(base), rb.st
}

func poolSale(product, language, condition string, days int, cents, ordinal int64) manaPoolRow {
	return manaPoolRow{
		Product: product, Language: language, Finish: "NF", Condition: condition,
		Day: recentAt(days, 0), Cents: cents, Qty: 1, Ordinal: ordinal, Pulled: recentNow,
	}
}

func cents(orders []Order) []uint32 {
	var out []uint32
	for _, o := range orders {
		out = append(out, o.Cents)
	}
	return out
}

func TestManaPoolFilesByCardAndGrade(t *testing.T) {
	foil := poolSale("opt-f", "EN", "NM", 1, 900, 0)
	foil.Finish = "FO"
	sealed := poolSale("mp-1", "EN", "", 1, 12000, 0)
	sealed.Finish = ""
	treated := foil
	treated.Product = "mp-4"
	unknown := sealed
	unknown.Product = "mp-2"
	snap, st := buildManaPool(nil, []manaPoolRow{
		poolSale("opt", "EN", "NM", 1, 100, 0),
		poolSale("opt", "EN", "LP", 1, 80, 0),
		poolSale("opt", "EN", "DMG", 1, 20, 0),
		poolSale("opt", "JA", "NM", 1, 300, 0),
		// The site has no French or Klingon copy, and no card is sealed.
		poolSale("opt", "FR", "NM", 1, 400, 0),
		poolSale("opt", "TLH", "NM", 1, 500, 0),
		poolSale("opt", "EN", "", 1, 600, 0),
		poolSale("gone", "EN", "NM", 1, 700, 0),
		poolSale("mp-3", "EN", "NM", 1, 150, 0),
		foil, treated, sealed, unknown,
	})
	for _, c := range []struct {
		cardID string
		grade  int
		want   uint32
	}{
		{"opt", 0, 100}, {"opt", 1, 80}, {"opt", 4, 20}, {"opt-ja", 0, 300}, {"opt-f", 0, 900}, {"token", 0, 150}, {"box", 5, 12000},
	} {
		r, found := snap.For(c.cardID)
		if !found || !slices.Equal(cents(r.Grades[c.grade]), []uint32{c.want}) {
			t.Errorf("%s %s = %+v, want one at %d", c.cardID, Grades[c.grade], r, c.want)
		}
	}
	if len(snap.Cards) != 5 {
		t.Errorf("%d cards, want 5", len(snap.Cards))
	}
	if snap.Cards["opt-ja"].Page != "https://manapool.com/card/opt" {
		t.Errorf("the Japanese copy's page is %q", snap.Cards["opt-ja"].Page)
	}
	if st.foreign != 2 || st.unmatched != 3 || st.dropped[""] != 1 {
		t.Errorf("stats = %+v, want 2 foreign, 3 unmatched, 1 dropped", st)
	}
	if report := st.report(true, 5); !strings.Contains(report, "2 in a language with no card") {
		t.Errorf("report = %q", report)
	}
}

func TestManaPoolKeepsEqualSalesAndDropsRepeats(t *testing.T) {
	rows := []manaPoolRow{
		poolSale("opt", "EN", "NM", 1, 100, 0),
		poolSale("opt", "EN", "NM", 1, 100, 1),
	}
	snap, _ := buildManaPool(nil, rows)
	again, _ := buildManaPool(snap, rows)
	for name, s := range map[string]*RecentSnapshot{"one load": snap, "read again": again} {
		if got := len(s.Cards["opt"].Grades[0]); got != 2 {
			t.Errorf("%s: %d orders, want the 2 equal sales", name, got)
		}
	}
	if again.Cards["opt"].Page == "" {
		t.Error("the second load lost the card's page")
	}
}

func TestMarkets(t *testing.T) {
	tcg, _ := buildRecent(nil, []recentRow{
		row(1, "Normal", "Near Mint", recentAt(1, 10), 500),
		row(1, "Normal", "Near Mint", recentAt(3, 10), 700),
		row(3, "Normal", "Unopened", recentAt(1, 10), 9000),
	}, func(row recentRow) string {
		if row.ProductID == 3 {
			return "box"
		}
		return "opt"
	})
	pool, _ := buildManaPool(nil, []manaPoolRow{
		poolSale("opt", "EN", "NM", 1, 100, 0),
		poolSale("opt", "EN", "NM", 2, 200, 0),
		poolSale("opt", "JA", "NM", 2, 200, 0),
	})
	m := Markets{TCGplayer: tcg, ManaPool: pool}

	for cardID, want := range map[string]bool{"opt": true, "opt-ja": true, "box": true, "none": false} {
		if m.Has(cardID) != want || (m.For(cardID) != nil) != want {
			t.Errorf("%s: Has %v, For %+v, want %v", cardID, m.Has(cardID), m.For(cardID), want)
		}
	}
	if (Markets{}).For("opt") != nil {
		t.Error("nothing loaded has orders")
	}

	// Newest first over both, Mana Pool's below the other's of the same day.
	both := m.For("opt")
	sold := tcg.Cards["opt"].Grades[0]
	if got := cents(both.Grades[0]); !slices.Equal(got, []uint32{sold[0].Cents, 100, 200, sold[1].Cents}) || !nearPaid(sold[0], 500) || !nearPaid(sold[1], 700) {
		t.Errorf("NM = %v", got)
	}
	if len(tcg.Cards["opt"].Grades[0]) != 2 || len(pool.Cards["opt"].Grades[0]) != 2 {
		t.Error("merging changed a snapshot")
	}

	asked := map[Market]int{}
	groups := both.Groups(both.medians(recentNow), currency.Display{}, func(market Market, grade string) string {
		asked[market]++
		return market.String() + " " + grade
	})
	if len(groups) != 1 || !groups[0].Approx {
		t.Fatalf("groups = %+v, want one, its median approximate", groups)
	}
	day := recentAt(1, 0).Format(time.DateOnly)
	want := []Line{
		{Date: day, Source: "TCGplayer", Price: shownPrice(both.Grades[0][0]), Link: "TCGplayer NM", Note: approxNote, Approx: true},
		{Date: day, Source: "Mana Pool", Price: "1.00", Link: "Mana Pool NM"},
	}
	if got := groups[0].Shown[:2]; !slices.Equal(got, want) {
		t.Errorf("lines = %+v, want %+v", got, want)
	}
	if asked[TCGplayer] != 1 || asked[ManaPool] != 1 {
		t.Errorf("links asked for %v times, want once a market", asked)
	}
}

func TestMarketsCutTheTwoTogether(t *testing.T) {
	var orders []recentRow
	var sales []manaPoolRow
	for d := range recentDepth {
		orders = append(orders, row(1, "Normal", "Near Mint", recentAt(2*d, 10), 500))
		sales = append(sales, poolSale("opt", "EN", "NM", 2*d+1, 100, 0))
	}
	tcg, _ := buildRecent(nil, orders, func(recentRow) string { return "opt" })
	pool, _ := buildManaPool(nil, sales)
	got := Markets{TCGplayer: tcg, ManaPool: pool}.For("opt").Grades[0]
	if len(got) != recentDepth || got[recentDepth-1].At != uint32(recentAt(recentDepth-1, 0).Unix()) {
		t.Errorf("%d orders to %v, want the newest %d of the two", len(got), dates(got)[len(got)-1], recentDepth)
	}
}

func TestManaPoolCondition(t *testing.T) {
	for grade, want := range map[string]string{"NM": "NM", "SP": "LP", "MP": "MP", "HP": "HP", "PO": "DMG", "Unopened": "", "bogus": ""} {
		if got := ManaPoolCondition(grade); got != want {
			t.Errorf("ManaPoolCondition(%q) = %q, want %q", grade, got, want)
		}
	}
}
