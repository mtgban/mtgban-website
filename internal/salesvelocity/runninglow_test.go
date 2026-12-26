package salesvelocity

import (
	"maps"
	"testing"
	"time"
)

// A card dwindles when under 85% of its copies are left at over 97% of its
// price, judged on the product with the most copies.
func TestBuildSupply(t *testing.T) {
	match := func(productID int64, variant string) string {
		switch productID {
		case 1, 2:
			return "card"
		case 3:
			return ""
		}
		return variant
	}
	dwindled := supplyRow{ProductID: 1, Copies: 84, CopiesThen: 100, Price: 9.8, PriceThen: 10}
	kept := map[string]Supply{"card": {Copies: 84, CopiesThen: 100}}
	for _, tt := range []struct {
		desc string
		rows []supplyRow
		want map[string]Supply
	}{
		{"dwindled", []supplyRow{dwindled}, kept},
		{"enough copies left", []supplyRow{{ProductID: 1, Copies: 85, CopiesThen: 100, Price: 10, PriceThen: 10}}, nil},
		{"the price fell", []supplyRow{{ProductID: 1, Copies: 50, CopiesThen: 100, Price: 9.7, PriceThen: 10}}, nil},
		{"no card", []supplyRow{{ProductID: 3, Copies: 50, CopiesThen: 100, Price: 10, PriceThen: 10}}, nil},
		{"a smaller second product", []supplyRow{{ProductID: 2, Copies: 1, CopiesThen: 1, Price: 10, PriceThen: 10}, dwindled}, kept},
		{"a larger second product", []supplyRow{dwindled, {ProductID: 2, Copies: 200, CopiesThen: 200, Price: 10, PriceThen: 10}}, nil},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			got := buildSupply(tt.rows, match)
			if !maps.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// A dwindling card runs low when its copies last under 30 days at a pace that
// 8 orders show, and nothing does once the supply or the sales are days old.
func TestRunningLow(t *testing.T) {
	day := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	supply := &SupplySnapshot{Day: day, Cards: map[string]Supply{
		"low": {Copies: 20, CopiesThen: 50}, "slow": {Copies: 30, CopiesThen: 100},
		"seldom": {Copies: 1, CopiesThen: 10}, "unsold": {Copies: 1, CopiesThen: 10},
		"stopped": {Copies: 0, CopiesThen: 10}, "gone": {Copies: 0, CopiesThen: 10},
		"last": {Copies: 1, CopiesThen: 300}, "nearly": {Copies: 297, CopiesThen: 400},
	}}
	// A copy a day each, but for the one that seldom sells
	sales := &Snapshot{Day: day, Window: Window, Cards: map[string]*Sales{
		"low": {Copies: Window, Orders: 8}, "slow": {Copies: Window, Orders: 30},
		"seldom": {Copies: Window, Orders: 7}, "other": {Copies: Window, Orders: 30},
		// Its pace is of the last week alone, when none sold
		"stopped": {Copies: 10, Orders: 10, New: true, Span: Window}, "gone": {Copies: Window, Orders: 30},
		// 29.7 days of copies
		"last": {Copies: Window, Orders: 30}, "nearly": {Copies: 10 * Window, Orders: 30},
	}}
	aged := func(days int) *Snapshot {
		return &Snapshot{Day: day.AddDate(0, 0, -days), Window: Window, Cards: sales.Cards}
	}
	want := map[string]LowStock{
		"low": {DaysLeft: 20, Change: -60}, "gone": {DaysLeft: 0, Change: -100},
		"last": {DaysLeft: 1, Change: -99}, "nearly": {DaysLeft: 29, Change: -25},
	}
	for _, tt := range []struct {
		desc   string
		supply *SupplySnapshot
		sales  *Snapshot
		now    time.Time
		want   map[string]LowStock
	}{
		{"current", supply, sales, day.Add(30 * time.Hour), want},
		{"three days on", supply, sales, day.Add(95 * time.Hour), want},
		{"stale", &SupplySnapshot{Day: day.AddDate(0, 0, -4), Cards: supply.Cards}, sales, day.Add(time.Hour), nil},
		{"sales three days behind", supply, aged(3), day.Add(23 * time.Hour), want},
		{"stale sales", supply, aged(4), day.Add(time.Hour), nil},
		{"no supply", nil, sales, day, nil},
		{"no sales", supply, nil, day, nil},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			got := tt.supply.RunningLow(tt.sales, tt.now)
			if !maps.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
