package oddprice

import "testing"

func TestAgainst(t *testing.T) {
	for _, tc := range []struct {
		name          string
		price, market float64
		others        []float64
		want          float64
	}{
		{"far under both", 0.60, 6.46, []float64{4.50, 5.50, 5}, 5},
		{"far over both", 60, 6, []float64{5, 7}, 6},
		{"exactly five times over", 50, 10, []float64{10, 10}, 10},
		{"exactly a fifth", 2, 10, []float64{10, 10}, 10},
		{"just short of five times", 49.99, 10, []float64{10, 10}, 0},
		{"TCG Market is the odd one", 1.49, 13.89, []float64{2.49, 2.75}, 0},
		{"the other stores are the odd ones", 10, 9, []float64{1, 1.50}, 0},
		{"over one and under the other", 10, 1, []float64{90, 100}, 0},
		{"one other store", 0.60, 6.46, []float64{5}, 0},
		{"no TCG Market price", 60, 0, []float64{5, 7}, 0},
		{"a cheap card", 4.99, 0.10, []float64{0.10, 0.20}, 0},
		{"no price", 0, 10, []float64{10, 10}, 0},
	} {
		if got := Against(tc.price, tc.market, tc.others); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
