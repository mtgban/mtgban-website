package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"

	"github.com/mtgban/mtgban-website/apisig"
	"github.com/mtgban/mtgban-website/banprice"
	"github.com/mtgban/mtgban-website/internal/currency"
)

// gradedAPIStores loads a raw seller and a slab one of a plain card, and
// returns the card.
func gradedAPIStores(t *testing.T) string {
	t.Helper()
	skipWithoutDatastore(t)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}
	cardID := somePlainCardUUIDs(t, 1)[0]
	slab := func(price float64, quantity int, slab mtgban.Slab) mtgban.InventoryEntry {
		return mtgban.InventoryEntry{Conditions: "NM", Price: price, Quantity: quantity, URL: "u", Slab: &slab}
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{cardID: {{Conditions: "NM", Price: 10, URL: "u"}}},
			mtgban.ScraperInfo{Name: "RAWSHOP", Shorthand: "RAWSHOP"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{cardID: {
			slab(15, 1, mtgban.Slab{Label: "SGC 9"}),
			slab(20, 1, mtgban.Slab{Grader: "CGC", Score: 10}),
			slab(25, 2, mtgban.Slab{Grader: "CGC", Score: 10}),
			slab(30, 1, mtgban.Slab{Grader: "CGC", Score: 10, Label: "Pristine"}),
			slab(40, 1, mtgban.Slab{Grader: "PSA", Score: 9}),
			slab(12, 1, mtgban.Slab{}),
		}}, mtgban.ScraperInfo{Name: "SLABSHOP", Shorthand: "SLABSHOP", GradedMode: true}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{cardID: {{Conditions: "NM", BuyPrice: 5, URL: "u"}}},
			mtgban.ScraperInfo{Name: "RAWSHOP", Shorthand: "RAWSHOP"}),
	})
	withConfigCopy(t)
	Config().Stores.APIDemoStores = []string{"RAWSHOP", "SLABSHOP"}
	return cardID
}

func gradedAPIMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/api/mtgban/search/", http.HandlerFunc(testSite.SearchAPI))
	mux.Handle("/api/mtgban/", http.HandlerFunc(testSite.PriceAPI))
	mux.Handle("/api/v2/search/", http.HandlerFunc(testSite.SearchAPI))
	mux.Handle("/api/v2/", http.HandlerFunc(testSite.PriceAPIv2))
	return mux
}

// getBody answers a request from an address of its own: the API limiter is
// shared and keyed on it.
func getBody(mux *http.ServeMux, host int, target string) string {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", host)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Body.String()
}

// Every v2 price request answers in the currency it asks for: a store quoting
// it gives its own price, any other its dollars at the site's rate. What it
// cannot answer in that currency is an error.
func TestAPICurrency(t *testing.T) {
	cardID := gradedAPIStores(t)
	withSigMode(t, true, false)
	saved := testSite.rates.Load()
	t.Cleanup(func() { testSite.rates.Store(saved) })
	rates, err := currency.FromFeed(map[string]float64{"cad": 0.8, "eur": 1.1, "gbp": 1.3, "jpy": 0.007}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// The same dollars at a store quoting none, and at one whose run took
	// 12.34 Canadian dollars at another rate than the site's
	const cad = 0.7213
	local := mtgban.ScraperInfo{Name: "RAWSHOP", Shorthand: "RAWSHOP", Currency: "CAD", CurrencyRate: cad}
	other := mtgban.ScraperInfo{Name: "SLABSHOP", Shorthand: "SLABSHOP"}
	slabs := local
	slabs.Name, slabs.Shorthand, slabs.GradedMode = "CADSLABS", "CADSLABS", true
	inventory := mtgban.InventoryRecord{cardID: {{Conditions: "NM", Price: 12.34 * cad, URL: "u"}}}
	buylist := mtgban.BuylistRecord{cardID: {{Conditions: "NM", BuyPrice: 12.34 * cad, URL: "u"}}}
	graded := mtgban.InventoryRecord{cardID: {{Conditions: "NM", Price: 12.34 * cad, URL: "u", Slab: &mtgban.Slab{Grader: "PSA", Score: 9}}}}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(inventory, local),
		mtgban.NewSellerFromInventory(inventory, other),
		mtgban.NewSellerFromInventory(graded, slabs),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(buylist, local),
		mtgban.NewVendorFromBuylist(buylist, other),
	})

	mux := gradedAPIMux()
	host := 10
	for _, path := range []string{"retail/", "buylist/", "singles/", "graded/", "search/retail/", "search/buylist/", "search/retail/graded/"} {
		target := "/api/v2/" + path + cardID
		for _, tc := range []struct {
			option, code  string
			quoted, other string
		}{
			{"", "USD", "8.9", "8.9"},
			{"&currency=USD", "USD", "8.9", "8.9"},
			{"&currency=cad", "CAD", "12.34", "11.13"},
			{"&currency=EUR", "EUR", "8.09", "8.09"},
			{"&currency=JPY", "JPY", "1272", "1272"},
		} {
			testSite.rates.Store(rates)
			host++
			body := getBody(mux, host, target+".json?id=ban"+tc.option)
			if !strings.Contains(body, `"currency":"`+tc.code+`"`) || !strings.Contains(body, `"price":`+tc.quoted) {
				t.Errorf("%s%s: want %s of %s: %s", target, tc.option, tc.quoted, tc.code, body)
			}
			if !strings.Contains(path, "graded") && !strings.Contains(body, `"SLABSHOP":[{"condition":"NM","price":`+tc.other) {
				t.Errorf("%s%s: want the dollar store at %s: %s", target, tc.option, tc.other, body)
			}
		}
		host++
		body := getBody(mux, host, target+".json?id=ban&currency=AUD")
		if !strings.Contains(body, `unknown currency \"AUD\"`) || strings.Contains(body, `"price"`) {
			t.Errorf("%s answers in AUD: %s", target, body)
		}
		testSite.rates.Store(nil)
		host++
		body = getBody(mux, host, target+".json?id=ban&currency=CAD")
		if !strings.Contains(body, "no exchange rate for CAD") || strings.Contains(body, `"price"`) {
			t.Errorf("%s answers in CAD without a rate: %s", target, body)
		}
	}
	testSite.rates.Store(rates)
	body := getBody(mux, 9, "/api/v2/retail/"+cardID+".csv?currency=CAD")
	if !strings.Contains(body, "currency applies to JSON alone") {
		t.Errorf("the CSV takes a currency: %s", body)
	}
	body = getBody(mux, 9, "/api/v2/stores.json")
	if !strings.Contains(body, `"currency":"CAD"`) {
		t.Errorf("stores.json does not name RAWSHOP's currency: %s", body)
	}
}

// Every price endpoint and search but graded's leaves the slab seller out,
// in both versions, and graded's serve nothing else.
func TestAPIKeepsSlabsToGraded(t *testing.T) {
	cardID := gradedAPIStores(t)
	// DevMode with no signature opens every endpoint as DEV_ACCESS
	withSigMode(t, true, false)
	co, err := backend().GetUUID(cardID)
	if err != nil {
		t.Fatal(err)
	}
	mux := gradedAPIMux()
	for _, tc := range []struct {
		target    string
		raw, slab bool
	}{
		{"/api/mtgban/stores.json", true, false},
		{"/api/mtgban/stores.json?filter=singles", true, false},
		{"/api/mtgban/retail.json", true, false},
		{"/api/mtgban/retail/" + co.SetCode + ".json", true, false},
		{"/api/mtgban/retail/" + cardID + ".json", true, false},
		{"/api/mtgban/all/" + cardID + ".json", true, false},
		{"/api/mtgban/retail/" + cardID + ".csv", true, false},
		{"/api/mtgban/search/retail/" + cardID + ".json", true, false},
		{"/api/mtgban/search/retail/" + cardID + ".csv", true, false},
		{"/api/mtgban/graded/" + cardID + ".json", false, false},
		{"/api/mtgban/search/retail/graded/" + cardID + ".json", false, false},
		{"/api/v2/stores.json", true, true},
		{"/api/v2/stores.json?filter=singles", true, false},
		{"/api/v2/stores.json?filter=graded", false, true},
		{"/api/v2/retail.json", true, false},
		{"/api/v2/singles.json", true, false},
		{"/api/v2/singles/" + cardID + ".csv", false, false},
		{"/api/v2/retail/" + cardID + ".json", true, false},
		{"/api/v2/retail/" + cardID + ".json?vendor=SLABSHOP", false, false},
		{"/api/v2/search/retail/" + cardID + ".json", true, false},
		{"/api/v2/graded.json", false, true},
		{"/api/v2/graded/" + co.SetCode + ".json", false, true},
		{"/api/v2/graded/" + cardID + ".json", false, true},
		{"/api/v2/graded/" + cardID + ".json?vendor=RAWSHOP", false, false},
		{"/api/v2/graded/" + cardID + ".csv", false, false},
		{"/api/v2/search/retail/graded/" + cardID + ".json", false, true},
		{"/api/v2/search/buylist/graded/" + cardID + ".json", false, false},
		{"/api/v2/search/retail/graded/" + cardID + ".csv", false, false},
	} {
		body := getBody(mux, 1, tc.target)
		if strings.Contains(body, "RAWSHOP") != tc.raw || strings.Contains(body, "SLABSHOP") != tc.slab {
			t.Errorf("%s: want raw %v, slab %v: %s", tc.target, tc.raw, tc.slab, body)
		}
	}
}

// A slab's condition is its grade, in the Graded page's order, and only
// copies of one grade and label are one entry.
func TestAPIGradedEntries(t *testing.T) {
	cardID := gradedAPIStores(t)
	withSigMode(t, true, false)
	mux := gradedAPIMux()
	want := []banprice.Entry{
		{Condition: "PSA 9", Grader: "PSA", Score: 9, Price: 40, Qty: 1},
		{Condition: "CGC 10 Pristine", Grader: "CGC", Score: 10, Label: "Pristine", Price: 30, Qty: 1},
		{Condition: "CGC 10", Grader: "CGC", Score: 10, Price: 20, Qty: 3},
		{Condition: "Other slabs", Label: "SGC 9", Price: 15, Qty: 1},
		{Condition: "Other slabs", Price: 12, Qty: 1},
	}
	for _, target := range []string{
		"/api/v2/graded/" + cardID + ".json?id=ban",
		"/api/v2/search/retail/graded/" + cardID + ".json?id=ban",
	} {
		var out PriceAPIOutputV2
		body := getBody(mux, 1, target)
		err := json.Unmarshal([]byte(body), &out)
		if err != nil {
			t.Fatalf("%s: %v\n%s", target, err, body)
		}
		var got []banprice.Entry
		for _, stores := range out.Retail[cardID] {
			got = append(got, stores["SLABSHOP"]...)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", target, got, want)
		}
		if len(out.Buylist) != 0 {
			t.Errorf("%s answers a buylist", target)
		}
	}
}

// A key reads the slabs its scope names with the graded mode alone.
func TestAPIGradedNeedsItsMode(t *testing.T) {
	cardID := gradedAPIStores(t)
	signingEnabled(t, true)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")
	mux := http.NewServeMux()
	mux.Handle("/api/", enforceAPISigning(gradedAPIMux()))
	requests := 0
	for _, tc := range []struct {
		scope, modes string
		want         bool
	}{
		{"ALL_ACCESS", "retail,buylist,sealed", false},
		{"ALL_ACCESS", "retail,buylist,sealed,graded", true},
		{"RAWSHOP,SLABSHOP", "graded", true},
		{"RAWSHOP", "graded", false},
	} {
		key := apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
			API:     tc.scope,
			Fields:  url.Values{"APImode": {tc.modes}, "UserEmail": {"plan@example.com"}},
			Expires: time.Now().Add(time.Hour).Unix(),
		})
		for _, path := range []string{"/api/v2/graded/", "/api/v2/search/retail/graded/"} {
			requests++
			body := getBody(mux, requests, path+cardID+".json?sig="+url.QueryEscape(key))
			if strings.Contains(body, "SLABSHOP") != tc.want {
				t.Errorf("%s, %s %s: want slabs %v: %s", path, tc.scope, tc.modes, tc.want, body)
			}
		}
		requests++
		body := getBody(mux, requests, "/api/v2/retail/"+cardID+".json?sig="+url.QueryEscape(key))
		if strings.Contains(body, "SLABSHOP") {
			t.Errorf("retail, %s %s: serves slabs: %s", tc.scope, tc.modes, body)
		}
	}
}
