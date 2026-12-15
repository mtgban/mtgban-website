package alerts

import (
	"slices"
	"testing"
)

func TestDeepLink(t *testing.T) {
	for _, c := range []struct{ edit, card, remove, want string }{
		{"12", "", "", "edit"}, {"", "abc", "", "card"}, {"12", "abc", "", "edit"}, {"", "", "12", "remove"}, {"", "", "", ""},
	} {
		if got := DeepLink(c.edit, c.card, c.remove); got != c.want {
			t.Errorf("DeepLink(%q, %q, %q) = %q, want %q", c.edit, c.card, c.remove, got, c.want)
		}
	}
}

// ?remove= names one of the reader's alerts.
func TestRemoving(t *testing.T) {
	views := []View{{Alert: Alert{ID: 3, CardID: "card-1", Status: StatusActive}}}
	for _, c := range []struct {
		remove string
		want   int64
	}{{"3", 3}, {"4", 0}, {"x", 0}, {"", 0}} {
		if got := Removing(views, c.remove); got != c.want {
			t.Errorf("Removing(%q) = %d, want %d", c.remove, got, c.want)
		}
	}
}

// Each Optimize button sends its own side's alerts at the copies they note
// or 1, their target as the row's price. A card and grade watched on both
// sides is in both lists; twice on one side, its first alert is sent.
func TestOptimizeRows(t *testing.T) {
	sell := Alert{CardID: "a", Side: SideBuylist, Condition: "NM", ReferencePrice: 10,
		Above: Threshold{Kind: KindPct, Value: 20}, Below: Threshold{Kind: KindAbs, Value: 5}}
	buy := Alert{CardID: "b", Side: SideRetail, Condition: "SP", Quantity: 3, ReferencePrice: 10,
		Below: Threshold{Kind: KindAbs, Value: 7.5}}
	// The same card and grade as sell: watched on retail, and again on buylist.
	rebuy := Alert{CardID: "a", Side: SideRetail, Condition: "NM", Quantity: 2,
		Below: Threshold{Kind: KindAbs, Value: 8}}
	resell := Alert{CardID: "a", Side: SideBuylist, Condition: "NM", Quantity: 4,
		Above: Threshold{Kind: KindAbs, Value: 15}}
	played := sell
	played.Condition = "MP"

	for name, tc := range map[string]struct {
		alerts      []Alert
		wantRetail  []OptimizeRow
		wantBuylist []OptimizeRow
	}{
		"each on its side":     {[]Alert{sell, buy}, []OptimizeRow{{"b", 3, "SP", "7.50"}}, []OptimizeRow{{"a", 1, "NM", "12.00"}}},
		"one card, both sides": {[]Alert{rebuy, sell}, []OptimizeRow{{"a", 2, "NM", "8.00"}}, []OptimizeRow{{"a", 1, "NM", "12.00"}}},
		"one card, one side":   {[]Alert{resell, sell}, nil, []OptimizeRow{{"a", 4, "NM", "15.00"}}},
		"two grades":           {[]Alert{sell, played}, nil, []OptimizeRow{{"a", 1, "NM", "12.00"}, {"a", 1, "MP", "12.00"}}},
		"none":                 {nil, nil, nil},
	} {
		views := make([]View, len(tc.alerts))
		for i, a := range tc.alerts {
			views[i] = View{Alert: a}
		}
		retail := OptimizeRows(views, SideRetail)
		if !slices.Equal(retail, tc.wantRetail) {
			t.Errorf("%s: retail = %v, want %v", name, retail, tc.wantRetail)
		}
		buylist := OptimizeRows(views, SideBuylist)
		if !slices.Equal(buylist, tc.wantBuylist) {
			t.Errorf("%s: buylist = %v, want %v", name, buylist, tc.wantBuylist)
		}
	}
}
