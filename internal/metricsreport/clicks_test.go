package metricsreport

import (
	"slices"
	"testing"

	"github.com/mtgban/mtgban-website/observability"
)

func TestStoreClick(t *testing.T) {
	for _, c := range []struct {
		name, scope, value string
		want               Click
	}{
		{"ui.row.store", "seller", "CKSealed", Click{"search_retail", "CKSealed", SideRetail, KindSealed}},
		{"ui.row.store", "buyer", "CK", Click{"search_buylist", "CK", SideBuylist, KindSingles}},
		{"ui.row.store", "seller", "other", Click{"search_retail", "other", SideRetail, ""}},
		{"go.click", "CKGraded", "i", Click{"link_retail", "CKGraded", SideRetail, KindGraded}},
		{"ui.arbit.quick_link", "SCG", "sell", Click{"arbit_buylist", "SCG", SideBuylist, KindSingles}},
		{"ui.optimizer.send", "ABUSealed", "sellcart", Click{"upload_sell_list", "ABUSealed", SideBuylist, KindSealed}},
		{"ui.cart", "CK", "open", Click{"cart", "CK", "", ""}},
		{"ui.graded.lot", "", "FCAuction", Click{"graded_lot", "FCAuction", SideRetail, KindGraded}},
		{"ui.graded.ebay", "", "", Click{"graded_ebay", "eBay", SideRetail, KindGraded}},
		{"ui.result.icon", "header", "decklist_mkm", Click{"result_deck_mkm", "MKM", SideRetail, KindSingles}},
		{"ui.result.icon", "menu", "ck_restock", Click{"result_restock", "CK", SideRetail, KindSingles}},
		{"ui.optimizer", "", "bulk_link", Click{"upload_bulk", "CSI", SideBuylist, KindSingles}},
		{"ui.news.syp", "", "buy_link", Click{"syp", "TCG", SideRetail, KindSingles}},
	} {
		got, ok := StoreClick(c.name, c.scope, c.value)
		if !ok || got != c.want {
			t.Errorf("%s %q %q = %+v, %v, want %+v", c.name, c.scope, c.value, got, ok, c.want)
		}
	}
	for _, c := range [][3]string{
		{"ui.optimizer.send", "CK", "csv"}, {"ui.cart", "CK", "help"}, {"ui.cart", "CK", "prompt_shown"},
		{"ui.result.icon", "header", "scryfall"}, {"ui.optimizer", "", "row_check"}, {"ui.news.syp", "", "sort"}, {"upload.tag", "CK", "load_at"}, {ClicksCents, "CK", "search_retail"}, {"ui.load", "search", ""},
	} {
		if got, ok := StoreClick(c[0], c[1], c[2]); ok {
			t.Errorf("%v opens no store, read as %+v", c, got)
		}
	}
}

// Every name, scope and value a click is read from is one the registry
// counts, and the places whose prices are filed are the ones it registers.
func TestClicksMatchTheRegistry(t *testing.T) {
	for name, parts := range clickNames {
		n, ok := observability.Lookup(name)
		if !ok {
			t.Errorf("%s is not registered", name)
			continue
		}
		listed := n.Enum
		if slices.Contains(clickStoreIsValue, name) {
			listed = n.Scopes
		}
		for part, place := range parts {
			if part != "" && !slices.Contains(listed, part) {
				t.Errorf("%s: %q is not one of %v", name, part, listed)
			}
			if clickPlaces[place].label == "" {
				t.Errorf("%s: no place %q", name, place)
			}
		}
	}
	for _, name := range []string{ClicksPriced, ClicksCents} {
		n, ok := observability.Lookup(name)
		if !ok {
			t.Fatalf("%s is not registered", name)
		}
		for place, at := range clickPlaces {
			if at.priced != slices.Contains(n.Enum, place) {
				t.Errorf("%s: place %q priced %v, registered %v", name, place, at.priced, !at.priced)
			}
		}
	}
}
