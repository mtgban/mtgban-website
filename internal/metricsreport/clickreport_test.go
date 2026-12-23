package metricsreport

import (
	"slices"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/observability"
)

func TestClicks(t *testing.T) {
	to := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	row := func(period int, name, scope, value string, n int64) observability.DayTotal {
		return observability.DayTotal{Period: period, Name: name, Scope: scope, Value: value, Tier: "Any", Device: "mobile", N: n}
	}
	magic := []observability.DayTotal{
		row(0, "ui.row.store", "seller", "CK", 5),
		row(2, "ui.row.store", "seller", "CKSealed", 3),
		row(2, "ui.row.store", "buyer", "CK", 2),
		row(0, ClicksPriced, "CK", "search_retail", 4),
		row(0, ClicksCents, "CK", "search_retail", 1001),
		row(0, "ui.cart", "CK", "open", 1),
		row(0, "ui.optimizer.send", "CK", "csv", 50),
	}
	pokemon := []observability.DayTotal{row(0, "ui.graded.ebay", "", "", 6), row(0, "ui.row.store", "seller", "ZZGraded", 1)}
	sites := []ClickRows{{"magic", magic, magic}, {"pokemon", pokemon, pokemon}}
	stores := map[string]string{"CK": "Card Kingdom"} // CKSealed is found without its kind

	got := Clicks(sites, stores, ClickFilter{}, to)
	want := ClickRow{N: 18, Retail: 15, Buylist: 2, Cart: 1, Singles: 7, Sealed: 3, Graded: 7, Unsorted: 1, Priced: 4, Cents: 1001}
	if got.Total != want {
		t.Errorf("total = %+v, want %+v", got.Total, want)
	}
	if got.Total.Average() != 250 {
		t.Errorf("average = %d, want 250", got.Total.Average())
	}
	labels := func(rows []ClickRow) (out []string) {
		for _, r := range rows {
			out = append(out, r.Label)
		}
		return out
	}
	for _, c := range []struct {
		what      string
		got, want []string
	}{
		{"stores", labels(got.Stores), []string{"Card Kingdom", "eBay", "ZZ"}},
		{"sides", labels(got.Sides), []string{"Retail", "Buylist", "Cart buttons"}},
		{"places", labels(got.Places), []string{"Search results", "eBay listings", "Cart buttons"}},
		{"sites", labels(got.Sites), []string{"magic", "pokemon"}},
		{"tiers", labels(got.Tiers), []string{"Any"}},
		{"devices", labels(got.Devices), []string{"mobile"}},
		{"days", labels(got.Days), []string{"2026-11-10", "2026-11-09", "2026-11-08"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %v, want %v", c.what, c.got, c.want)
		}
	}
	if got.Days[0].N != 13 || got.Days[0].Cents != 1001 || got.Days[1].N != 0 || got.Days[2].N != 5 {
		t.Errorf("days = %+v", got.Days)
	}
	if s := got.TopStores[0]; s.Label != "Card Kingdom" || !slices.Equal(s.Data, []int64{5, 0, 6}) {
		t.Errorf("top store by day = %+v", s)
	}

	only := Clicks(sites, stores, ClickFilter{Side: SideRetail, Kind: KindSealed}, to)
	if only.Total.N != 3 || only.Total.Cents != 0 || len(only.Stores) != 1 {
		t.Errorf("retail sealed = %+v", only.Total)
	}
	if none := Clicks(nil, nil, ClickFilter{}, to); none.Total.N != 0 || none.Days != nil {
		t.Errorf("no rows = %+v", none)
	}
}
