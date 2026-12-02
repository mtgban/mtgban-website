package main

import (
	"html/template"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/observability"
)

// renderSalesPane is the Sales pane's markup for groups, the sales-pane
// partial alone run as the pages run it.
func renderSalesPane(t *testing.T, groups []salesvelocity.Group) string {
	t.Helper()
	tmpl, err := template.New("").Funcs(funcMap).ParseFiles("templates/partials/sales-pane.html")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	err = tmpl.ExecuteTemplate(&out, "sales-pane", groups)
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// Every source a graded sale can come from is counted under its own label,
// a value ui.graded.sale registers, wherever its line links to a listing.
func TestGradedSaleTrackedBySource(t *testing.T) {
	sale, ok := observability.Lookup("ui.graded.sale")
	if !ok {
		t.Fatal("ui.graded.sale is not registered")
	}
	tracked := regexp.MustCompile(`data-track="ui\.graded\.sale" data-track-value="([^"]*)"`)
	sources := 0
	for s := salesvelocity.SourceEBay; s.String() != ""; s++ {
		sources++
		label := s.String()
		if !slices.Contains(sale.Enum, label) {
			t.Errorf("%s is not one of ui.graded.sale's values %q", label, sale.Enum)
		}
		line := salesvelocity.Line{Date: "2026-11-26", Source: label, Price: "1.00", Link: "https://example.com/lot"}
		body := renderSalesPane(t, []salesvelocity.Group{{Grade: "PSA 10", Slab: true, Shown: []salesvelocity.Line{line}}})
		m := tracked.FindAllStringSubmatch(body, -1)
		if len(m) != 1 || m[0][1] != label {
			t.Errorf("%s's linked line is tracked as %q, want once as %q:\n%s", label, m, label, body)
		}
		if strings.Contains(body, `data-track-value=""`) || strings.Contains(body, "ui.row.store") {
			t.Errorf("%s's line is tracked as something else:\n%s", label, body)
		}

		// As the drawer builds it: a line without a link is not tracked.
		ours := salesvelocity.GradedSale{At: 1, Cents: 100, Source: s, Ours: true, ListingID: "WEEKLY1"}
		group := (&salesvelocity.GradeSales{Sales: []salesvelocity.GradedSale{ours}}).Group("PSA 10", currency.Display{})
		body = renderSalesPane(t, []salesvelocity.Group{group})
		linked := group.Shown[0].Link != ""
		if got := strings.Contains(body, `data-track="ui.graded.sale" data-track-value="`+label+`"`); got != linked {
			t.Errorf("%s: link %q, tracked %v", label, group.Shown[0].Link, got)
		}
		if !linked && strings.Contains(body, "data-track") {
			t.Errorf("%s's unlinked line is tracked:\n%s", label, body)
		}

		// A hammer price draws its mark beside the price, the note as its
		// tooltip; a price with the premium draws none.
		if strings.Contains(body, `<span class="sales-qty">hammer</span>`) {
			t.Errorf("%s's price with the premium is marked hammer:\n%s", label, body)
		}
		ours.Hammer = true
		body = renderSalesPane(t, []salesvelocity.Group{(&salesvelocity.GradeSales{Sales: []salesvelocity.GradedSale{ours}}).Group("PSA 10", currency.Display{})})
		if !strings.Contains(body, `<span class="sales-qty">hammer</span>`) || !strings.Contains(body, `before buyer&#39;s premium`) {
			t.Errorf("%s's hammer price is not marked:\n%s", label, body)
		}
	}
	if sources != 5 {
		t.Errorf("%d sources, want 5", sources)
	}
	if len(sale.Enum) != sources {
		t.Errorf("ui.graded.sale's values %q are not the %d sources'", sale.Enum, sources)
	}
}

// eBay's and pokemonpricetracker's Fanatics lines draw as they did before
// other houses were read, and TCGplayer's orders still count as a store's.
func TestGradedSaleLinesUnchanged(t *testing.T) {
	ebay := salesvelocity.Line{Date: "2026-11-26", Time: "2026-11-26 12:00 UTC", Source: "eBay", Price: "515.00", Qty: "offer",
		Note: "Best offer accepted: this is the asking price, the buyer paid less", Link: "https://www.ebay.com/itm/111?nordt=true"}
	fanatics := salesvelocity.Line{Date: "2026-11-25", Time: "2026-11-25 08:30 UTC", Source: "Fanatics", Price: "999.00",
		Link: "https://sales-history.fanaticscollect.com/items/WEEKLY5559473"}
	body := renderSalesPane(t, []salesvelocity.Group{{Grade: "PSA 10", Slab: true, Symbol: "$", Shown: []salesvelocity.Line{ebay, fanatics}}})
	for _, want := range []string{
		`<div class="price-row sales-row"><a class="sales-src" href="https://www.ebay.com/itm/111?nordt=true" target="_blank" rel="nofollow" data-track="ui.graded.sale" data-track-value="eBay"><span class="sales-src-name">eBay</span></a><span class="sales-date" title="2026-11-26 12:00 UTC">2026-11-26</span><span class="sales-price" title="Best offer accepted: this is the asking price, the buyer paid less"><span class="price"><span class="cur">$</span><span class="amt">515.00</span></span><span class="sales-qty">offer</span></span></div>`,
		`<div class="price-row sales-row"><a class="sales-src" href="https://sales-history.fanaticscollect.com/items/WEEKLY5559473" target="_blank" rel="nofollow" data-track="ui.graded.sale" data-track-value="Fanatics"><span class="sales-src-name">Fanatics</span></a><span class="sales-date" title="2026-11-25 08:30 UTC">2026-11-25</span><span class="sales-price"><span class="price"><span class="cur">$</span><span class="amt">999.00</span></span><span class="sales-qty"></span></span></div>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("line changed, want\n%s\nin\n%s", want, body)
		}
	}

	tcg := salesvelocity.Line{Date: "2026-11-26", Source: "TCGplayer", Price: "5.00"}
	body = renderSalesPane(t, []salesvelocity.Group{{Grade: "Near Mint", Link: "https://tcgplayer.com/x", Shown: []salesvelocity.Line{tcg}}})
	if !strings.Contains(body, `data-track="ui.row.store" data-track-value="TCGPlayer" data-track-scope="sales"`) || strings.Contains(body, "ui.graded.sale") {
		t.Errorf("TCGplayer line tracked otherwise:\n%s", body)
	}
}
