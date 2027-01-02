package currency

import (
	"math"
	"testing"
	"time"
)

var feed = map[string]float64{
	"cad": 1 / 1.25,
	"eur": 1 / 0.9,
	"gbp": 1 / 0.8,
	"jpy": 1 / 150.0,
	"chf": 1 / 0.88,
}

func TestFromFeed(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	rates, err := FromFeed(feed, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	for c, want := range map[Code]float64{USD: 1, CAD: 1.25, EUR: 0.9, GBP: 0.8, JPY: 150} {
		got, found := rates.Rate(c)
		if !found || math.Abs(got-want) > 1e-9 {
			t.Errorf("%s: got %v (%v), want %v", c, got, found, want)
		}
	}
	if _, found := rates.All()["USD"]; found {
		t.Error("All lists the dollar")
	}
	if len(rates.All()) != 4 {
		t.Errorf("All: %v", rates.All())
	}
	if !rates.Fetched.Equal(now) {
		t.Errorf("Fetched: %v", rates.Fetched)
	}
}

func TestFromFeedRefuses(t *testing.T) {
	prev, err := FromFeed(feed, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]map[string]float64{
		"missing": {"cad": 0.8, "eur": 1.1, "gbp": 1.25},
		"zero":    {"cad": 0.8, "eur": 1.1, "gbp": 1.25, "jpy": 0},
		"inf":     {"cad": 0.8, "eur": 1.1, "gbp": 1.25, "jpy": math.Inf(1)},
		"nan":     {"cad": 0.8, "eur": 1.1, "gbp": 1.25, "jpy": math.NaN()},
		"jump":    {"cad": 0.8, "eur": 1.1, "gbp": 1.25, "jpy": 1 / 400.0},
		"drop":    {"cad": 0.8, "eur": 1.1, "gbp": 1.25, "jpy": 1 / 70.0},
	}
	for name, in := range cases {
		_, err := FromFeed(in, prev, time.Now())
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Outside a currency's range is refused even with nothing to compare to.
	_, err = FromFeed(map[string]float64{"cad": 0.8, "eur": 1.1, "gbp": 1.25, "jpy": 1 / 1.5}, nil, time.Now())
	if err == nil {
		t.Error("a first fetch with JPY at 1.5 was accepted")
	}
	// Within the drift bound is fine.
	_, err = FromFeed(map[string]float64{"cad": 0.8, "eur": 1.1, "gbp": 1.25, "jpy": 1 / 200.0}, prev, time.Now())
	if err != nil {
		t.Errorf("within bound: %v", err)
	}
}

func TestResolveAndFormat(t *testing.T) {
	rates, err := FromFeed(feed, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		code string
		r    *Rates
		usd  float64
		want string
	}{
		{"USD", rates, 12.345, "$ 12.35"},
		{"eur", rates, 10, "€ 9.00"},
		{"GBP", rates, 10, "£ 8.00"},
		{"CAD", rates, 10, "C$ 12.50"},
		{"JPY", rates, 13.17, "¥ 1976"},
		{"EUR", rates, -2, "€ -1.80"},
		{"CHF", rates, 10, "$ 10.00"},
		{"", rates, 10, "$ 10.00"},
		{"EUR", nil, 10, "$ 10.00"},
	}
	for _, c := range cases {
		got := Resolve(c.code, c.r).Format(c.usd)
		if got != c.want {
			t.Errorf("%q %v: got %q, want %q", c.code, c.usd, got, c.want)
		}
	}
}

// A store's own price comes back whole for a reader in its currency, and
// every other pairing keeps the site's rate.
func TestDisplayFor(t *testing.T) {
	rates, err := FromFeed(feed, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	const cad, jpy = 0.6911849506144205, 0.0061357656914524505
	cases := []struct {
		name   string
		reader string
		code   string
		toUSD  float64
		usd    float64
		want   string
	}{
		{"cad", "CAD", "CAD", cad, 1234.99 * cad, "C$ 1234.99"},
		{"jpy", "JPY", "JPY", jpy, 15001 * jpy, "¥ 15001"},
		{"another currency", "CAD", "EUR", 1.05, 10, "C$ 12.50"},
		{"dollar reader", "USD", "CAD", cad, 10, "$ 10.00"},
		{"dollar store", "CAD", "", 0, 10, "C$ 12.50"},
		{"no rate", "CAD", "CAD", 0, 10, "C$ 12.50"},
		{"absurd rate", "CAD", "CAD", 0.006, 10, "C$ 12.50"},
		{"nan rate", "CAD", "CAD", math.NaN(), 10, "C$ 12.50"},
	}
	for _, c := range cases {
		got := Resolve(c.reader, rates).For(c.code, c.toUSD).Format(c.usd)
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	var zero Display
	if zero.For("CAD", cad).Format(1) != "$ 1.00" {
		t.Error("the zero display left dollars")
	}
}

func TestZeroDisplayIsDollars(t *testing.T) {
	var d Display
	if d.Format(1.5) != "$ 1.50" || d.Code() != USD || d.Symbol() != "$" || d.Convert(2) != 2 {
		t.Errorf("zero display: %q %q %q %v", d.Format(1.5), d.Code(), d.Symbol(), d.Convert(2))
	}
}

func TestSymbolsCoverCodes(t *testing.T) {
	for _, c := range Codes {
		if Symbol(c) == "" {
			t.Errorf("%s has no symbol", c)
		}
	}
}

// An amount rounds to its currency's smallest coin.
func TestRound(t *testing.T) {
	for _, c := range []struct {
		d    Display
		usd  float64
		want float64
	}{
		{Display{}, 1.239, 1.24},
		{Display{code: CAD, decimals: 2, rate: 1.25}, 1.239, 1.55},
		{Display{code: JPY, decimals: 0, rate: 150}, 1.239, 186},
	} {
		got := c.d.Round(c.usd)
		if got != c.want {
			t.Errorf("%s: %v rounds to %v, want %v", c.d.Code(), c.usd, got, c.want)
		}
	}
}
