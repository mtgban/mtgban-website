package main

import (
	"math"
	"testing"
)

// A click is filed with the store's own price, and with none where the row
// quotes no offer or the price cannot be filed.
func TestClickCents(t *testing.T) {
	for _, c := range []struct {
		name string
		row  SearchEntry
		want int64
	}{
		{"an offer", SearchEntry{Price: 12.345}, 1235},
		{"a reader's adjusted price", SearchEntry{Price: 9, OrigPrice: 10}, 1000},
		{"a count of copies", SearchEntry{Price: 4, PriceUnit: PriceUnitCount}, 0},
		{"an expected value", SearchEntry{Price: 4, IsEV: true}, 0},
		{"no price", SearchEntry{}, 0},
		{"past the limit", SearchEntry{Price: 100_000.01}, 0},
		{"not a number", SearchEntry{Price: math.NaN()}, 0},
	} {
		if got := c.row.ClickCents(); got != c.want {
			t.Errorf("%s: %d cents, want %d", c.name, got, c.want)
		}
	}
}
