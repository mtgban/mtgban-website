package main

import (
	"maps"
	"testing"

	"github.com/mtgban/go-mtgban/mtgban"
)

func TestEdgeOffer(t *testing.T) {
	locked := SearchEntry{ScraperName: "Locked", Price: 9, Locked: true}
	want := SearchEntry{ScraperName: "Want", Price: 0, Quantity: 4, PriceUnit: PriceUnitCount}
	nm := SearchEntry{ScraperName: "NM store", Price: 5}
	sp := SearchEntry{ScraperName: "SP store", Price: 4}
	last := SearchEntry{ScraperName: "Last known", Shorthand: "CKBLLast", Price: 7}
	index := SearchEntry{ScraperName: "Market", Price: 3}

	tests := []struct {
		name  string
		found map[mtgban.Condition][]SearchEntry
		want  string
	}{
		{"nothing", nil, ""},
		{"index rows are references, not offers", map[mtgban.Condition][]SearchEntry{"INDEX": {index}}, ""},
		{"the best grade wins over a cheaper worse one", map[mtgban.Condition][]SearchEntry{"INDEX": {index}, mtgban.NM: {nm}, mtgban.SP: {sp}}, "NM store"},
		{"locked and unpriced rows are skipped", map[mtgban.Condition][]SearchEntry{mtgban.NM: {locked, want, nm}}, "NM store"},
		{"a grade with no priced row passes to the next", map[mtgban.Condition][]SearchEntry{mtgban.NM: {locked}, mtgban.SP: {sp}}, "SP store"},
		{"a last known price is not on offer", map[mtgban.Condition][]SearchEntry{mtgban.NM: {last}, mtgban.SP: {sp}}, "SP store"},
		{"only locked rows", map[mtgban.Condition][]SearchEntry{mtgban.NM: {locked}}, ""},
	}
	for _, tc := range tests {
		got := edgeOffer(AllConditions, tc.found)
		name := ""
		if got != nil {
			name = got.ScraperName
		}
		if name != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, name, tc.want)
		}
	}
}

func TestStoreOffers(t *testing.T) {
	found := map[string]map[mtgban.Condition][]SearchEntry{
		"index": {
			"INDEX":   {{Shorthand: "TCGLow", Price: 3}, {Shorthand: "TCGMarket", Price: 5}},
			mtgban.NM: {{Shorthand: "CK", Price: 4}},
		},
		"played":  {mtgban.NM: {{Shorthand: "SCG", Price: 9}}, mtgban.SP: {{Shorthand: "CK", Price: 6}}, mtgban.MP: {{Shorthand: "CK", Price: 2}}},
		"wanted":  {mtgban.NM: {{Shorthand: "CK", Price: 8, PriceUnit: PriceUnitCount}}},
		"unpaid":  {mtgban.NM: {{Shorthand: "CK"}}},
		"nothing": nil,
	}
	tests := []struct {
		store string
		want  map[string]float64
	}{
		{"", nil},
		{"CK", map[string]float64{"index": 4, "played": 6}},
		{"TCGMarket", map[string]float64{"index": 5}},
		{"SCG", map[string]float64{"played": 9}},
		{"GONE", nil},
	}
	for _, tc := range tests {
		got := map[string]float64{}
		for cardID, offer := range storeOffers(found, tc.store) {
			got[cardID] = offer.Price
		}
		if !maps.Equal(got, tc.want) {
			t.Errorf("%q: got %v, want %v", tc.store, got, tc.want)
		}
	}
}
