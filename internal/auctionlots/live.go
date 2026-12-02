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

// live is the setting's rules: a game must be one of the site's and have a
// newspaper name, a house one Houses names, listed once.
func live() salesvelocity.LiveSetting {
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

// CheckLive checks the auction_lots_live setting against games, the site's
// game names as gameMap spells them. Saves refuse what it refuses.
func CheckLive(setting map[string][]string, games []string) error {
	return live().Check(setting, games)
}

// CheckAddedLive refuses what a save adds to running, as
// salesvelocity.LiveSetting.CheckAdded does.
func CheckAddedLive(setting, running map[string][]string, games []string) error {
	return live().CheckAdded(setting, running, games)
}

// KnownLive is the part of setting CheckLive accepts and a line for each entry
// it drops, as salesvelocity.LiveSetting.Known does.
func KnownLive(setting map[string][]string, games []string) (kept map[string][]string, dropped []string) {
	return live().Known(setting, games)
}
