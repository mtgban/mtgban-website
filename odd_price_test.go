package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
)

// oddStore is a store selling one card at one price and grade.
func oddStore(shorthand, cardID string, grade mtgban.Condition, price float64, info mtgban.ScraperInfo) mtgban.Seller {
	info.Name, info.Shorthand = shorthand, shorthand
	inventory := mtgban.InventoryRecord{}
	inventory.Add(cardID, &mtgban.InventoryEntry{Conditions: grade, Price: price, Quantity: 1, URL: "u"})
	return mtgban.NewSellerFromInventory(inventory, info)
}

// TestMarkOddPrices pins which offers are judged and which stores they are
// judged by; the rule itself is internal/oddprice's.
func TestMarkOddPrices(t *testing.T) {
	const id = "card"
	single, index := mtgban.ScraperInfo{}, mtgban.ScraperInfo{MetadataOnly: true}
	other := func(shorthand string, price float64) mtgban.Seller {
		return oddStore(shorthand, id, "NM", price, single)
	}
	scrapers := newScraperIndex()
	for _, shorthand := range []string{"CT", "CT0", "CT1DR"} {
		scrapers.add("cardtrader", "retail", shorthand)
	}
	for _, tc := range []struct {
		name   string
		entry  SearchEntry
		grade  mtgban.Condition
		others []mtgban.Seller
		want   float64
	}{
		{"far under", SearchEntry{Shorthand: "SZ", Price: 1}, "NM", []mtgban.Seller{other("CK", 9), other("SCG", 11)}, 10},
		{"its own price is not another store's", SearchEntry{Shorthand: "SZ", Price: 1}, "NM", []mtgban.Seller{other("SZ", 1), other("CK", 9)}, 0},
		{"a store's shorthands are one store", SearchEntry{Shorthand: "SZ", Price: 1}, "NM", []mtgban.Seller{other("CT", 9), other("CT0", 10), other("CT1DR", 11)}, 0},
		{"a store's other shorthand is not another store", SearchEntry{Shorthand: "CT", Price: 1}, "NM", []mtgban.Seller{other("CT0", 9), other("CK", 9)}, 0},
		{"TCGplayer is not another store", SearchEntry{Shorthand: "SZ", Price: 1}, "NM", []mtgban.Seller{other("TCGPlayer", 9), other("CK", 9)}, 0},
		{"nor is an index", SearchEntry{Shorthand: "SZ", Price: 1}, "NM", []mtgban.Seller{oddStore("MKMTrend", id, "NM", 9, index), other("CK", 9)}, 0},
		{"nor a played copy", SearchEntry{Shorthand: "SZ", Price: 1}, "NM", []mtgban.Seller{oddStore("SCG", id, "HP", 9, single), other("CK", 9)}, 0},
		{"a played offer is not judged", SearchEntry{Shorthand: "SZ", Price: 1}, "HP", []mtgban.Seller{other("CK", 9), other("SCG", 11)}, 0},
		{"the store's price, not the discounted one", SearchEntry{Shorthand: "SZ", Price: 1.90, OrigPrice: 2.10}, "NM", []mtgban.Seller{other("CK", 9), other("SCG", 11)}, 0},
		{"a slab is not judged", SearchEntry{Shorthand: "SZ", Price: 1, Slab: &mtgban.Slab{}}, "NM", []mtgban.Seller{other("CK", 9), other("SCG", 11)}, 0},
	} {
		sellers := map[string]map[mtgban.Condition][]SearchEntry{id: {tc.grade: {tc.entry}}}
		p := newPrices(nil, tc.others, nil, *scrapers)
		markOddPrices(p, sellers, map[string]GenericCard{id: {TCGMarketPrice: 10}})
		if got := sellers[id][tc.grade][0].OddAgainst; got != tc.want {
			t.Errorf("%s: judged against %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestOddTip says which way the price is off, and quotes the store's own
// price where the reader has a discount.
func TestOddTip(t *testing.T) {
	for _, tc := range []struct {
		entry SearchEntry
		want  string
	}{
		{SearchEntry{Price: 0.60, OddAgainst: 5}, "**Price looks off**: at most a fifth of the others.\n|This price|$ 0.60\n|TCG Market|$ 6.46\n|Other stores|$ 5.00"},
		{SearchEntry{Price: 54, OrigPrice: 60, OddAgainst: 5}, "**Price looks off**: at least five times the others.\n|This price|$ 60.00\n|TCG Market|$ 6.46\n|Other stores|$ 5.00"},
	} {
		if got := tc.entry.OddTip(currency.Display{}, 6.46); got != tc.want {
			t.Errorf("got:\n%s\nwant:\n%s", got, tc.want)
		}
	}
}

// TestSearchFlagsAnOddPrice runs a search over a card one store sells for far
// less than the others: only that store's price is red.
func TestSearchFlagsAnOddPrice(t *testing.T) {
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	const id = "FIXTUREA-1"
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Odd", "1"}})
	single := mtgban.ScraperInfo{}
	s := fixtureSite(t, b, []mtgban.Seller{
		oddStore("TCGMarket", id, "NM", 6.46, mtgban.ScraperInfo{MetadataOnly: true}),
		oddStore("SZ", id, "NM", 0.60, single),
		oddStore("CK", id, "NM", 5.50, single),
		oddStore("SCG", id, "NM", 4.50, single),
	}, nil)

	rec := httptest.NewRecorder()
	s.Search(rec, httptest.NewRequest(http.MethodGet, "/search?q="+id, nil))
	page := rec.Body.String()
	if n := strings.Count(page, "price-warn"); n != 1 {
		t.Fatalf("%d prices flagged, want 1", n)
	}
	if !strings.Contains(page, "This price: $ 0.60\nTCG Market: $ 6.46\nOther stores: $ 5.00") {
		t.Error("the flagged price's tooltip does not set it beside the others")
	}
}
