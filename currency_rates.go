package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
)

// displayCurrencyCookie holds the reader's display currency code, written
// by the settings modal; js/cookies.js keeps it at the root path.
const displayCurrencyCookie = "DisplayCurrency"

// refreshRates fetches the conversion rates and publishes them when they
// pass currency.FromFeed; a failure keeps the last good ones.
func (s *site) refreshRates() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	toUSD, err := mtgban.GetExchangeRates(ctx)
	if err != nil {
		backgroundJobs.Report(jobCurrencyRates, "", "cannot fetch: "+err.Error())
		return
	}
	rates, err := currency.FromFeed(toUSD, s.rates.Load(), time.Now())
	if err != nil {
		backgroundJobs.Report(jobCurrencyRates, "", "refused: "+err.Error())
		return
	}
	s.rates.Store(rates)

	var parts []string
	for _, c := range currency.Codes {
		if c == currency.USD {
			continue
		}
		rate, _ := rates.Rate(c)
		parts = append(parts, fmt.Sprintf("%s %.4g", c, rate))
	}
	backgroundJobs.Report(jobCurrencyRates, strings.Join(parts, ", "), "")
}

// displayCurrency is the display currency of the reader behind r.
func (s *site) displayCurrency(r *http.Request) currency.Display {
	return currency.Resolve(readCookie(r, displayCurrencyCookie), s.rates.Load())
}

// currencyClient is what js/currency.js reads from window.BAN_CURRENCY: every
// rate, so a later switch or offline mode can use any of them.
type currencyClient struct {
	Rates   map[string]float64 `json:"rates"`
	Fetched int64              `json:"fetched"`
}

// currencyClientVars is the page's BAN_CURRENCY, nil before the first fetch.
func (s *site) currencyClientVars() *currencyClient {
	rates := s.rates.Load()
	if rates == nil {
		return nil
	}
	return &currencyClient{Rates: rates.All(), Fetched: rates.Fetched.Unix()}
}

// currencyOption is one currency the settings offer.
type currencyOption struct {
	Code   currency.Code
	Symbol string
}

func currencyOptions() []currencyOption {
	out := make([]currencyOption, 0, len(currency.Codes))
	for _, c := range currency.Codes {
		out = append(out, currencyOption{Code: c, Symbol: currency.Symbol(c)})
	}
	return out
}
