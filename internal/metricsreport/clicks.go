package metricsreport

import (
	"cmp"
	"slices"
	"strings"
)

// The sides and kinds a store click is told apart by; "" is a click that does not say.
const (
	SideRetail  = "retail"
	SideBuylist = "buylist"

	KindSingles = "singles"
	KindSealed  = "sealed"
	KindGraded  = "graded"
)

// The names the prices behind store clicks are summed under: the clicks that
// had one, and their cents. Both are scoped by store and take a click's place.
const (
	ClicksPriced = "click.priced"
	ClicksCents  = "click.cents"
)

// Click is one count of readers leaving for a store.
type Click struct {
	Place string // its key in clickPlaces, the value its price is filed under
	Store string // a store's shorthand or cart prefix, a marketplace's name, or other
	Side  string // SideRetail, SideBuylist, or "" for a cart button, which serves both
	Kind  string // KindSingles, KindSealed, KindGraded, or "" where the click does not say
}

// clickPlace is where on the site a click was made.
type clickPlace struct {
	label string
	side  string
	kind  string // the only kind sold there, "" to read it off the store
	store string // the only store it leads to, "" to read it off the row
	// priced says a click there is on one offer whose price may be summed.
	// A list, a cart and a past sale have none, and no figure is computed
	// over eBay listings (docs/adr/0016-ebay-listings-own-block.md).
	priced bool
}

var clickPlaces = map[string]clickPlace{
	"search_retail":    {label: "Search results", side: SideRetail, priced: true},
	"search_buylist":   {label: "Search results", side: SideBuylist, priced: true},
	"search_sales":     {label: "Recent sales", side: SideRetail},
	"arbit_retail":     {label: "Arbitrage rows", side: SideRetail, priced: true},
	"arbit_buylist":    {label: "Arbitrage rows", side: SideBuylist, priced: true},
	"arbit_buy_list":   {label: "Arbitrage lists", side: SideRetail},
	"arbit_sell_list":  {label: "Arbitrage lists", side: SideBuylist},
	"upload_buy_list":  {label: "Upload lists", side: SideRetail},
	"upload_sell_list": {label: "Upload lists", side: SideBuylist},
	"cart":             {label: "Cart buttons"},
	"link_retail":      {label: "Direct links", side: SideRetail, priced: true},
	"link_buylist":     {label: "Direct links", side: SideBuylist, priced: true},
	"graded_sale":      {label: "Graded sales", side: SideRetail, kind: KindGraded},
	"graded_lot":       {label: "Live auctions", side: SideRetail, kind: KindGraded, priced: true},
	"graded_ebay":      {label: "eBay listings", side: SideRetail, kind: KindGraded, store: "eBay"},
	"result_deck_tcg":  {label: "Decklist links", side: SideRetail, store: "TCG"},
	"result_deck_mkm":  {label: "Decklist links", side: SideRetail, store: "MKM"},
	"result_restock":   {label: "Restock notices", side: SideRetail, store: "CK"},
	"upload_bulk":      {label: "Bulk offers", side: SideBuylist, store: "CSI"},
	"syp":              {label: "SYP list", side: SideRetail, store: "TCG", priced: true},
}

// clickNames maps each counted name that sends a reader to a store, by the
// scope or value beside its store, to the place clicked. A value left out
// (a CSV download, a cart's help) opens no store.
var clickNames = map[string]map[string]string{
	"ui.row.store":        {"seller": "search_retail", "buyer": "search_buylist", "sales": "search_sales"},
	"go.click":            {"r": "link_retail", "i": "link_retail", "b": "link_buylist"},
	"ui.arbit.quick_link": {"buy": "arbit_retail", "buy_reference": "arbit_retail", "sell": "arbit_buylist"},
	"ui.arbit.send":       {"deck_builder": "arbit_buy_list", "mass_entry": "arbit_buy_list", "load_at": "arbit_buy_list", "sellcart": "arbit_sell_list"},
	"ui.optimizer.send":   {"deck_builder": "upload_buy_list", "mass_entry": "upload_buy_list", "load_at": "upload_buy_list", "sellcart": "upload_sell_list"},
	"ui.optimizer":        {"bulk_link": "upload_bulk"},
	"ui.result.icon":      {"decklist_tcg": "result_deck_tcg", "decklist_mkm": "result_deck_mkm", "ck_restock": "result_restock"},
	"ui.cart":             {"open": "cart", "prompt_skip": "cart"},
	"ui.graded.sale":      {"": "graded_sale"},
	"ui.graded.lot":       {"": "graded_lot"},
	"ui.graded.ebay":      {"": "graded_ebay"},
	"ui.news.syp":         {"buy_link": "syp"},
}

// clickStoreIsValue are the click names whose store is the value, not the scope.
var clickStoreIsValue = []string{"ui.row.store", "ui.graded.sale", "ui.graded.lot"}

// StoreClick reads a stored count as a click that left for a store; ok is
// false for any other count, the prices' own included.
func StoreClick(name, scope, value string) (click Click, ok bool) {
	store, part := scope, value
	if slices.Contains(clickStoreIsValue, name) {
		store, part = value, scope
	}
	place, ok := clickNames[name][part]
	if !ok {
		return Click{}, false
	}
	return placedClick(place, store), true
}

// TakesPrice reports whether the price behind the click may be filed.
func (c Click) TakesPrice() bool {
	return clickPlaces[c.Place].priced
}

// placedClick is a click at a place on store.
func placedClick(place, store string) Click {
	at := clickPlaces[place]
	c := Click{Place: place, Store: cmp.Or(at.store, store, "other"), Side: at.side, Kind: at.kind}
	if c.Kind == "" && c.Side != "" && c.Store != "other" {
		c.Kind = storeKind(c.Store)
	}
	return c
}

// storeKind reads what a scraper sells off its shorthand.
func storeKind(shorthand string) string {
	switch {
	case strings.HasSuffix(shorthand, "Sealed"):
		return KindSealed
	case strings.HasSuffix(shorthand, "Graded"):
		return KindGraded
	}
	return KindSingles
}
