package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/observability"
)

func testEuros(t *testing.T) currency.Display {
	t.Helper()
	rates, err := currency.FromFeed(map[string]float64{"cad": 0.8, "eur": 1 / 0.9, "gbp": 1.25, "jpy": 1 / 150.0}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return currency.Resolve("EUR", rates)
}

// The settings registry and the settings list the same currencies.
func TestDisplayCurrencyRegistered(t *testing.T) {
	setting, found := observability.LookupSetting(displayCurrencyCookie)
	if !found {
		t.Fatal("DisplayCurrency is not in the settings registry")
	}
	var codes []string
	for _, c := range currency.Codes {
		codes = append(codes, string(c))
	}
	if !slices.Equal(setting.Enum, codes) {
		t.Errorf("registry enum %v, currencies %v", setting.Enum, codes)
	}
}

// A reader in a store's currency sees its own prices, each half's at the rate
// of its own run, beside another store's converted at the site's; a reader in
// another currency sees both converted.
func TestSearchPricesInTheStoresCurrency(t *testing.T) {
	skipWithoutDatastore(t)
	id := somePlainCardUUIDs(t, 1)[0]
	const retail, buylist = 1.0541408201000535, 1.0472
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{id: {{Conditions: "NM", Price: 1234.99 * retail, URL: "u"}}},
			mtgban.ScraperInfo{Name: "EUROSHOP", Shorthand: "EUROSHOP", Currency: "EUR", CurrencyRate: retail}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{id: {{Conditions: "NM", Price: 10, URL: "u"}}},
			mtgban.ScraperInfo{Name: "USSHOP", Shorthand: "USSHOP"}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{id: {{Conditions: "NM", BuyPrice: 800.5 * buylist, URL: "u"}}},
			mtgban.ScraperInfo{Name: "EUROSHOP", Shorthand: "EUROSHOP", Currency: "EUR", CurrencyRate: buylist, CreditMultiplier: 2}),
	})
	vars := SearchVars{
		SearchRan:        true,
		AllKeys:          []string{id},
		CondKeys:         []mtgban.Condition{"NM"},
		FoundSellers:     searchSellers(currentPrices(), []string{id}, SearchConfig{}),
		FoundVendors:     searchVendors(currentPrices(), []string{id}, SearchConfig{}),
		BuylistSecondary: "creditPrice",
		SearchQuery:      "a card",
	}
	euros := []string{`<span class="amt">1234.99</span>`, `<span class="amt">9.00</span>`, `<span class="amt">800.50</span>`, `€ 1601.00`}
	for _, mobile := range []bool{false, true} {
		for _, reader := range []struct {
			currency currency.Display
			shown    bool
		}{{testEuros(t), true}, {currency.Display{}, false}} {
			out := renderPage(t, "search.html", mobile, PageVars{
				IsMobile:   mobile,
				UserNav:    &NavElem{Short: "b"},
				SearchVars: vars,
				Metadata:   map[string]GenericCard{id: {Name: "A Card", SetCode: "TST"}},
				Currency:   reader.currency,
			})
			for _, want := range euros {
				if strings.Contains(out, want) != reader.shown {
					t.Errorf("mobile=%v %s: %s shown is not %v", mobile, reader.currency.Code(), want, reader.shown)
				}
			}
		}
	}
}

// A reader on euros sees euros in the price cells and their tooltips, while
// the cells sort by the dollar amount.
func TestSearchPricesInDisplayCurrency(t *testing.T) {
	var none []mtgban.Seller
	withPrices(t, none, currentPrices().vendors)

	const id = "card"
	vars := SearchVars{
		SearchRan: true,
		AllKeys:   []string{id},
		CondKeys:  []mtgban.Condition{"NM"},
		FoundSellers: map[string]map[mtgban.Condition][]SearchEntry{id: {"NM": {
			{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 10, Credit: 7.7},
		}}},
		FoundVendors: map[string]map[mtgban.Condition][]SearchEntry{id: {"NM": {
			{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 5, Credit: 6.5},
		}}},
		SearchQuery: "a card",
	}
	for _, mobile := range []bool{false, true} {
		out := renderPage(t, "search.html", mobile, PageVars{
			IsMobile:   mobile,
			UserNav:    &NavElem{Short: "b"},
			SearchVars: vars,
			Metadata:   map[string]GenericCard{id: {Name: "A Card", SetCode: "TST"}},
			Currency:   testEuros(t),
		})
		for _, want := range []string{
			`<span class="cur">€</span><span class="amt">9.00</span>`,
			`<span class="cur">€</span><span class="amt">4.50</span>`,
			`title="Equivalent price if paid with credit: € 6.93"`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("mobile=%v: no %s", mobile, want)
			}
		}
		if strings.Contains(out, `<span class="cur">$</span>`) {
			t.Errorf("mobile=%v: a price cell still prints dollars", mobile)
		}
	}
}
