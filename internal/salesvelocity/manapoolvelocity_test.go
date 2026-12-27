package salesvelocity

import (
	"strings"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/internal/currency"
)

var poolDay = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

// poolListing is a card's listing, its sales known for days, 0 for all of them.
func poolListing(product string, days int, languages ...string) manaPoolListing {
	listing := manaPoolListing{manaPoolProduct: manaPoolProducts[product], Languages: languages, Through: poolDay}
	if days > 0 {
		listing.From = poolDay.AddDate(0, 0, 1-days)
	}
	return listing
}

func poolSold(product, language, finish string, copies int32) manaPoolSold {
	return manaPoolSold{
		Product: product, Language: language, Finish: finish, First: poolDay.AddDate(0, 0, -200), Last: poolDay,
		Newest: []int64{364, -2, -123}, Copies: copies, Orders: copies, Days: 0b10111, Price: 1.5, RecentOrders: 2, UsualOrders: 3, RecentCopies: 2,
	}
}

// TestManaPoolSpan counts the days of the window whose sales are all known,
// and rates a product on no fewer than minSpan and none too far behind.
func TestManaPoolSpan(t *testing.T) {
	for _, tc := range []struct {
		name         string
		days, behind int
		span         int
		rated        bool
	}{
		{"all known", 0, 0, 30, true},
		{"since before the window", 45, 0, 30, true},
		{"twelve days", 12, 0, 12, true},
		{"seven days", 7, 0, 7, true},
		{"six days", 6, 0, 6, false},
		{"two days behind", 0, 2, 28, true},
		{"three days behind", 0, 3, 27, false},
	} {
		listing := poolListing("opt", tc.days, "EN")
		listing.Through = poolDay.AddDate(0, 0, -tc.behind)
		if got := listing.span(poolDay); got != tc.span || listing.rated(poolDay) != tc.rated {
			t.Errorf("%s: got %d days, rated %v; want %d, %v", tc.name, got, listing.rated(poolDay), tc.span, tc.rated)
		}
	}
}

// TestBuildManaPoolSales files each sale under its card, language and finish,
// a rate of 0 under a card that sold none, and none under one not known well.
func TestBuildManaPoolSales(t *testing.T) {
	m := newManaPoolMatcher(manaPoolBackend())
	cards, unmatched := buildManaPoolSales(map[string]manaPoolListing{
		"opt":  poolListing("opt", 12, "EN", "JA"),
		"mp-1": poolListing("mp-1", 0, "EN"),
		"mp-3": poolListing("mp-3", 3, "EN"),
		"mp-4": poolListing("mp-4", 0, "EN"),
	}, []manaPoolSold{
		poolSold("opt", "EN", "NF", 24),
		poolSold("mp-3", "EN", "NF", 90),
		poolSold("mp-4", "EN", "FO", 6),
		poolSold("opt", "FR", "NF", 1),
	}, []manaPoolOlder{{"mp-1", "EN", "NF"}}, poolDay, m)

	if unmatched != 2 {
		t.Errorf("unmatched: got %d, want the foil of two treatments and the French copy", unmatched)
	}
	want := map[string]Sales{
		"opt": {
			Copies: 24, Orders: 24, Days: 4, Span: 12, RecentOrders: 2, UsualOrders: 3, RecentCopies: 2, Price: 1.5,
			FirstSale: poolDay.AddDate(0, 0, -200), LastSale: poolDay, LastPrice: 1.23, LastCondition: "LP",
		},
		"opt-ja": {Span: 12, NeverSold: true},
		"box":    {},
	}
	for id, sales := range want {
		if cards[id] == nil || *cards[id] != sales {
			t.Errorf("%s: got %+v, want %+v", id, cards[id], sales)
		}
	}
	for _, id := range []string{"token", "treated"} {
		if cards[id] != nil {
			t.Errorf("%s: got %+v, want no data", id, cards[id])
		}
	}
}

// TestBuildManaPoolSalesAddsProducts adds up two products of one card, a day
// both sold on counted once and the last sale the best graded of that day's.
func TestBuildManaPoolSalesAddsProducts(t *testing.T) {
	m := newManaPoolMatcher(manaPoolBackend())
	listing := poolListing("mp-3", 12, "EN")
	first, second := poolSold("mp-3", "EN", "NF", 4), poolSold("token", "EN", "NF", 10)
	first.Newest = []int64{364, -1, -900}
	second.First = poolDay.AddDate(0, 0, -300)
	second.Days = 0b11000
	second.Price = 2.5
	for _, sold := range [][]manaPoolSold{{first, second}, {second, first}} {
		cards, _ := buildManaPoolSales(map[string]manaPoolListing{"mp-3": listing, "token": listing}, sold, nil, poolDay, m)
		want := Sales{
			Copies: 14, Orders: 14, Days: 5, Span: 12, RecentOrders: 4, UsualOrders: 6, RecentCopies: 4, Price: 2.5,
			FirstSale: poolDay.AddDate(0, 0, -300), LastSale: poolDay, LastPrice: 9, LastCondition: "NM",
		}
		if cards["token"] == nil || *cards["token"] != want {
			t.Errorf("got %+v, want %+v", cards["token"], want)
		}
	}

	// Known over the window but not all the days before it, the pace is over the fewer
	for _, days := range [][2]int{{0, 50}, {50, 0}, {58, 50}} {
		cards, _ := buildManaPoolSales(map[string]manaPoolListing{
			"mp-3": poolListing("mp-3", days[0], "EN"), "token": poolListing("mp-3", days[1], "EN"),
		}, []manaPoolSold{first, second}, nil, poolDay, m)
		if cards["token"] == nil || cards["token"].Span != 0 || cards["token"].UsualDays != 43 {
			t.Errorf("%v days: got %+v, want a usual pace over 43", days, cards["token"])
		}
	}

	// Products known over different days, or one not known well, give no rate
	for _, days := range []int{0, 20, 3} {
		cards, _ := buildManaPoolSales(map[string]manaPoolListing{
			"mp-3": listing, "token": poolListing("mp-3", days, "EN"),
		}, []manaPoolSold{first, second}, nil, poolDay, m)
		if cards["token"] != nil {
			t.Errorf("12 days and %d: got %+v, want no data", days, cards["token"])
		}
	}
}

// TestGradeComparesRates ranks a card known for fewer days by its rate, not its copies.
func TestGradeComparesRates(t *testing.T) {
	cards := map[string]*Sales{"short": {Copies: 20, Span: 10}}
	for i := range 9 {
		cards[strings.Repeat("x", i+1)] = &Sales{Copies: 30}
	}
	grade(cards)
	if got := cards["short"].Pace; got != PaceFastest {
		t.Errorf("2 a day among cards of 1 a day: got %v, want the fastest", got)
	}
}

// TestTextOverFewerDays prints a rate over the days known, and says how many.
func TestTextOverFewerDays(t *testing.T) {
	rate, detail := text(Sales{Copies: 24, Orders: 20, Days: 9, Span: 12}, Window, poolDay, "", currency.Display{})
	if rate != "2.0/day" || detail != "|copies|24|days|9/12\n|orders|20\nonly 12 days of sales on record" {
		t.Errorf("got %q, %q", rate, detail)
	}
	rate, detail = text(Sales{Span: 12}, Window, poolDay, "", currency.Display{})
	if rate != "0/day" || detail != "no sale in 12 days" {
		t.Errorf("no sale: got %q, %q", rate, detail)
	}
}
