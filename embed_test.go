package main

import (
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/embed"
)

// A row whose unit isn't a dollar offer - an average count of copies, or a
// store's want-count - has nothing an embed's price columns can show.
func TestSearchEntries2embedDropsNonOfferRows(t *testing.T) {
	out := searchEntries2embed([]SearchEntry{
		{ScraperName: "TCGplayer", Price: 1.50},
		{ScraperName: "Avg Copies", Price: 0.92, PriceUnit: PriceUnitExpectedCount},
	}, nil)
	if len(out) != 1 || out[0].ScraperName != "TCGplayer" {
		t.Errorf("got %+v, want only the priced row", out)
	}
}

// Nil in, nil out: an embed with nothing to say builds no entries at all.
func TestSearchEntries2embedNilOnNoResults(t *testing.T) {
	if got := searchEntries2embed(nil, nil); got != nil {
		t.Errorf("got %+v, want nil", got)
	}
}

// A grade travels beside the store name, so shortening the name to fit its
// column cannot cut it off.
func TestEmbedSellerEntriesGrade(t *testing.T) {
	out := EmbedSellerEntries(currentPrices(), map[string]map[mtgban.Condition][]SearchEntry{
		"abcd": {
			"NM": {{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 10}},
			"SP": {
				{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 8},
				{ScraperName: "TCGplayer Direct", Shorthand: "TCGDirect", Price: 9},
			},
		},
	}, "abcd", false)
	want := []embed.Entry{
		{ScraperName: "Card Kingdom", Shorthand: "CK", Price: 10},
		{ScraperName: "TCGplayer Direct", Shorthand: "TCGDirect", Price: 9, Grade: "SP"},
	}
	if !slices.Equal(out, want) {
		t.Errorf("got %+v, want %+v", out, want)
	}
}

// A seller of slabs sharing its store's name neither hides the store's raw
// offer nor passes for it.
func TestEmbedSellerEntriesKeepsARawOfferBesideASlab(t *testing.T) {
	s := gradedTwins(t)
	slab := &mtgban.Slab{Grader: "PSA", Score: 9}
	found := map[string]map[mtgban.Condition][]SearchEntry{
		"abcd": {
			"NM": {
				{ScraperName: "Same Store", Shorthand: "ZZSLAB", Price: 400, Slab: slab},
			},
			"SP": {{ScraperName: "Same Store", Shorthand: "ZZSAME", Price: 8}},
		},
	}
	out := EmbedSellerEntries(s.prices(), found, "abcd", false)
	want := []embed.Entry{
		{ScraperName: "Same Store (Graded)", Shorthand: "ZZSLAB", Price: 400},
		{ScraperName: "Same Store", Shorthand: "ZZSAME", Price: 8, Grade: "SP"},
	}
	if !slices.Equal(out, want) {
		t.Errorf("got %+v, want %+v", out, want)
	}
	if found["abcd"]["NM"][0].ScraperName != "Same Store" {
		t.Error("the page's own row was renamed")
	}
}

func TestPublicURLFallbacks(t *testing.T) {
	if got := absoluteURL(nil, "/go/"); got != "/go/" {
		t.Fatalf("absoluteURL(nil) = %q, want /go/", got)
	}
	if got := externalURL(nil); got != DefaultExternalURL {
		t.Fatalf("externalURL(nil) = %q, want %q", got, DefaultExternalURL)
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "onepiece.mtgban.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	if got := absoluteURL(req, "/go/"); got != "https://onepiece.mtgban.com/go/" {
		t.Fatalf("absoluteURL = %q, want request origin", got)
	}
}
