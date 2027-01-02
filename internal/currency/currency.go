// Package currency converts the site's USD prices into the reader's display
// currency: the rates snapshot, its validation, and the formatting.
// js/currency.js mirrors the table and the formatting for prices built in
// the browser.
package currency

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Code names a display currency.
type Code string

// The display currencies, in the order the settings list them.
const (
	USD Code = "USD"
	CAD Code = "CAD"
	EUR Code = "EUR"
	GBP Code = "GBP"
	JPY Code = "JPY"
)

// Codes lists the display currencies in settings order.
var Codes = []Code{USD, CAD, EUR, GBP, JPY}

// unit is how a currency prints, and the range a dollar's worth in it must
// fall in to be believed: wide of decades of rates, so only a broken feed
// lands outside.
type unit struct {
	symbol   string
	decimals int
	lo, hi   float64
}

var units = map[Code]unit{
	USD: {"$", 2, 1, 1},
	CAD: {"C$", 2, 0.8, 2.5},
	EUR: {"€", 2, 0.5, 1.5},
	GBP: {"£", 2, 0.4, 1.2},
	JPY: {"¥", 0, 50, 400},
}

// Symbol is the sign printed before an amount in c, "" for an unknown code.
func Symbol(c Code) string {
	return units[c].symbol
}

// Rates is one validated fetch of the conversion rates: what a dollar is
// worth in each display currency. Never modified once built.
type Rates struct {
	usdTo   map[Code]float64
	Fetched time.Time
}

// Rate is what a dollar is worth in c.
func (r *Rates) Rate(c Code) (float64, bool) {
	if r == nil {
		return 0, false
	}
	rate, found := r.usdTo[c]
	return rate, found
}

// All copies every rate but the dollar's, keyed by code, for the browser.
func (r *Rates) All() map[string]float64 {
	if r == nil {
		return nil
	}
	out := make(map[string]float64, len(r.usdTo))
	for c, rate := range r.usdTo {
		if c != USD {
			out[string(c)] = rate
		}
	}
	return out
}

// maxDrift bounds how far a rate may move from the last good one in a single
// fetch: past it, the feed is taken to be wrong rather than the market.
const maxDrift = 2.0

// FromFeed builds Rates from the feed's currency-to-USD factors, keyed by
// lower-case code as go-mtgban's GetExchangeRates returns them. Every
// display currency must be quoted within its unit's range, and none may
// move more than maxDrift times from prev, when there is one.
func FromFeed(toUSD map[string]float64, prev *Rates, now time.Time) (*Rates, error) {
	usdTo := map[Code]float64{USD: 1}
	for _, c := range Codes {
		if c == USD {
			continue
		}
		factor := toUSD[strings.ToLower(string(c))]
		if factor <= 0 || math.IsInf(factor, 0) || math.IsNaN(factor) {
			return nil, fmt.Errorf("no usable rate for %s", c)
		}
		rate := 1 / factor
		u := units[c]
		if rate < u.lo || rate > u.hi {
			return nil, fmt.Errorf("%s at %g is outside %g-%g", c, rate, u.lo, u.hi)
		}
		old, found := prev.Rate(c)
		if found && (rate > old*maxDrift || rate < old/maxDrift) {
			return nil, fmt.Errorf("%s moved from %g to %g", c, old, rate)
		}
		usdTo[c] = rate
	}
	return &Rates{usdTo: usdTo, Fetched: now}, nil
}

// Display is how one reader sees prices. The zero value shows dollars.
type Display struct {
	code     Code
	symbol   string
	decimals int
	rate     float64
}

var dollars = Display{code: USD, symbol: "$", decimals: 2, rate: 1}

// Resolve is the display for code under rates. An unknown code, or one
// without a rate, shows dollars: a dollar price under "$" is right, under
// any other sign it is wrong.
func Resolve(code string, rates *Rates) Display {
	c := Code(strings.ToUpper(code))
	u, found := units[c]
	if !found {
		return dollars
	}
	rate, found := rates.Rate(c)
	if !found {
		return dollars
	}
	return Display{code: c, symbol: u.symbol, decimals: u.decimals, rate: rate}
}

// For is the display for the prices of a store that quotes code, toUSD being
// the rate its dollar prices were made with: where the reader sees that
// currency, one that turns them back into the store's own. Any other store,
// or a rate outside the currency's range, keeps d.
func (d Display) For(code string, toUSD float64) Display {
	u := units[d.code]
	if d.code == USD || string(d.code) != code || !(toUSD > 0) {
		return d
	}
	rate := 1 / toUSD
	if rate < u.lo || rate > u.hi {
		return d
	}
	d.rate = rate
	return d
}

func (d Display) orDollars() Display {
	if d.rate == 0 {
		return dollars
	}
	return d
}

// Code is the currency shown.
func (d Display) Code() Code {
	return d.orDollars().code
}

// Symbol is the sign printed before an amount.
func (d Display) Symbol() string {
	return d.orDollars().symbol
}

// Convert turns a USD amount into the display currency.
func (d Display) Convert(usd float64) float64 {
	return usd * d.orDollars().rate
}

// Round turns a USD amount into the display currency, to its smallest coin.
func (d Display) Round(usd float64) float64 {
	d = d.orDollars()
	scale := 1.0
	for range d.decimals {
		scale *= 10
	}
	return math.Round(usd*d.rate*scale) / scale
}

// Amount prints a USD amount converted, without its sign.
func (d Display) Amount(usd float64) string {
	d = d.orDollars()
	return strconv.FormatFloat(usd*d.rate, 'f', d.decimals, 64)
}

// Format prints a USD amount converted, after its sign: "€ 12.34".
func (d Display) Format(usd float64) string {
	return d.Symbol() + " " + d.Amount(usd)
}
