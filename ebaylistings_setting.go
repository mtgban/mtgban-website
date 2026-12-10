package main

import (
	"fmt"
	"log"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mtgban/go-mtgban/auctionmatch"
	"github.com/mtgban/go-mtgban/slabtitle"
	"github.com/mtgban/mtgban-website/internal/ebaylistings"
)

// ebayListingsStore holds the eBay listings the Graded page shows; only the
// job below fills it and only ebaylistings.For reads it.
var ebayListingsStore = &ebaylistings.Store{}

// ebayListingsLiveSetting is the ebay_listings_live key, and the note of what
// the last load of the infrastructure file dropped from it.
type ebayListingsLiveSetting struct {
	dropped atomic.Pointer[string]
}

var ebayListingsLive = &ebayListingsLiveSetting{}

// ebayListingsGames are the games the key may name: those this build has a
// marketplace reading and a newspaper name for, by that name.
func ebayListingsGames() []string {
	var games []string
	for _, game := range slabtitle.MarketplaceGames() {
		name, found := auctionmatch.StoredName(game)
		if found {
			games = append(games, name)
		}
	}
	return games
}

// check refuses a setting that names a game this build shows no eBay listings
// for: one without a marketplace reading or a newspaper name, or not spelled
// as the newspaper names it.
func (l *ebayListingsLiveSetting) check(live []string) error {
	_, dropped := ebaylistings.Known(live, ebayListingsGames())
	if len(dropped) > 0 {
		return fmt.Errorf("%s: game %q is not one this build shows eBay listings for %q", ebaylistings.Setting,
			dropped[0], ebayListingsGames())
	}
	return nil
}

// checkAdded refuses what check refuses in live unless running, the setting
// live replaces, holds it as often: a save keeps a game a newer build added,
// and adds none.
func (l *ebayListingsLiveSetting) checkAdded(live, running []string) error {
	games := ebayListingsGames()
	left := slices.Clone(running)
	for _, game := range live {
		if slices.Contains(games, game) {
			continue
		}
		at := slices.Index(left, game)
		if at < 0 {
			return fmt.Errorf("%s: game %q is not one this build shows eBay listings for %q, nor one the file already held",
				ebaylistings.Setting, game, games)
		}
		left = slices.Delete(left, at, at+1)
	}
	return nil
}

// checkEbayMaxAge refuses an ebay_listing_max_age_hours below zero or above
// ebaylistings.MaxMaxAge; zero is the default age.
func checkEbayMaxAge(hours int) error {
	most := int(ebaylistings.MaxMaxAge / time.Hour)
	if hours < 0 || hours > most {
		return fmt.Errorf("ebay_listing_max_age_hours %d is not between 0 and %d", hours, most)
	}
	return nil
}

// known is the part of live, read from path, that this build has a reading for;
// the rest is logged and noted for withDropped, not refused, so a newer build's
// game never stops an older site from starting.
func (l *ebayListingsLiveSetting) known(path string, live []string) []string {
	kept, dropped := ebaylistings.Known(live, ebayListingsGames())
	var note string
	if len(dropped) > 0 {
		quoted := make([]string, len(dropped))
		for i, game := range dropped {
			quoted[i] = fmt.Sprintf("%q", game)
		}
		note = fmt.Sprintf("infrastructure %s: dropped what this build does not know: %s: %s", path, ebaylistings.Setting,
			strings.Join(quoted, ", "))
		log.Println(note)
	}
	l.dropped.Store(&note)
	return kept
}

// withDropped is the job's problem with the note of what the infrastructure
// file lost from the key after it, so the job reports it while the file holds
// it.
func (l *ebayListingsLiveSetting) withDropped(problem string) string {
	note := ""
	p := l.dropped.Load()
	if p != nil {
		note = *p
	}
	if problem == "" || note == "" {
		return problem + note
	}
	return problem + "; " + note
}
