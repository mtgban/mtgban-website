package main

import (
	"math"
	"net/http"

	"github.com/mtgban/mtgban-website/internal/dailycap"
	"github.com/mtgban/mtgban-website/internal/metricsreport"
	"github.com/mtgban/mtgban-website/observability"
)

// maxClickCents is the most one client address may add to the price sums in a
// UTC day, and so the highest price a click is filed with. Past it a click is
// counted without its price.
const maxClickCents = 20_000_00

// clickCentsCaps holds each client address to maxClickCents a day.
var clickCentsCaps = dailycap.New(maxClickCents, 0)

// priceCents is a USD price in cents, zero for one that cannot be filed.
func priceCents(usd float64) int64 {
	cents := math.Round(usd * 100)
	if !(cents > 0 && cents <= maxClickCents) {
		return 0
	}
	return int64(cents)
}

// ClickCents is the price a click on the row's store link is filed with: the
// store's own, before the reader's adjustment, and zero for a row that quotes none.
func (e SearchEntry) ClickCents() int64 {
	if !e.IsOffer() || e.IsEV {
		return 0
	}
	if e.OrigPrice != 0 {
		return priceCents(e.OrigPrice)
	}
	return priceCents(e.Price)
}

// countClickPrice files the price behind n clicks already counted under name;
// a click that opens no store, has no price in range, or would pass address's
// day files nothing, and that last one uses up what was left of the day.
func countClickPrice(d observability.Dims, p *prices, address, scope, name, value string, cents, n int64) {
	click, ok := metricsreport.StoreClick(name, scope, value)
	if !ok || !click.TakesPrice() || cents <= 0 || cents > maxClickCents {
		return
	}
	if clickCentsCaps.For(metricsNow()).Take(address, "", cents*n) < cents*n {
		return
	}
	countN(d, p, click.Store, "click.priced", click.Place, n)
	countN(d, p, click.Store, "click.cents", click.Place, cents*n)
}

// observeClickPrice files the USD price behind one click the server counted about r.
func observeClickPrice(r *http.Request, p *prices, scope, name, value string, usd float64) {
	if FeatureCounter == nil {
		return
	}
	countClickPrice(metricDims(r), p, limitedAddress(r), scope, name, value, priceCents(usd), 1)
}
