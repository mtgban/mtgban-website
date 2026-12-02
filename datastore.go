package main

import (
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/banprice"
	"github.com/mtgban/mtgban-website/internal/bulkrates"
	"github.com/mtgban/mtgban-website/internal/palette"
	"github.com/mtgban/mtgban-website/internal/suggest"
)

// datastore is one loaded card datastore and the snapshots the site derives
// from it, built together and published together. Immutable once published.
//
// Only backend and editions are non-nil in the empty datastore newSite
// pre-stores (site.go), the value served before the first load completes:
// numbers (exact-number searches scan instead, and a number searched alone
// is no collector number), sources (contents: searches scan instead), names
// (SuggestAPI answers 204), palette (lists served no-store), odds (no
// labels) and bulk (no bulk offers) all wait for an actual load.
type datastore struct {
	backend  *matcher.Backend
	numbers  *numbersSnapshot
	sources  *sourcesSnapshot
	names    *suggest.Names
	singles  []string // single names, token pairs last
	editions *editionsSnapshot
	palette  *palette.Snapshot
	finishes []banprice.Finish
	odds     *productOdds
	bulk     *bulkrates.Rates
	kinds    map[string][]string // sealed product kinds per category
	loadedAt time.Time
	// modified is when the object the datastore was read from was last
	// modified, zero where the site cannot know (bucketPathModTime).
	modified time.Time
}

// matchDay is the datastore's day, UTC, as the auction matcher stamps its
// verdicts with it: the day of the object it was read from, so a restart or a
// reload of the same object leaves it alone, and the day it loaded where the
// object's time is not known.
func (d *datastore) matchDay() time.Time {
	at := d.modified
	if at.IsZero() {
		at = d.loadedAt
	}
	return at.UTC().Truncate(24 * time.Hour)
}
