package auctionlots

import (
	"maps"
	"slices"

	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

// Setting is the infrastructure file's key that switches houses on, by game:
// {"Pokemon": ["fanatics"]}. It is checked, filtered and saved by the rules of
// auction_sales_live (salesvelocity.LiveSetting).
const Setting = "auction_lots_live"

// Live is the setting's rules: a game must be one of the site's and have a
// newspaper name, a house one Houses names, listed once. Saves refuse what
// its Check refuses.
func Live() salesvelocity.LiveSetting {
	return salesvelocity.LiveSetting{
		Name:      Setting,
		Houses:    houseSources(),
		Read:      "auction lots",
		HouseKind: "an auction house the site builds lots for",
	}
}

// houseSources are the sources Houses names, sorted.
func houseSources() []string {
	return slices.Sorted(maps.Keys(Houses()))
}
