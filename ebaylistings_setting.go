package main

import (
	"fmt"
	"strconv"
	"time"

	"github.com/mtgban/mtgban-website/internal/ebaylistings"
)

// ebayListingsStore holds the eBay listings the Graded page shows; only the
// job below fills it and only ebaylistings.For reads it.
var ebayListingsStore = &ebaylistings.Store{}

// canSeeEbay says whether the reader's signature carries SearchEbayListings,
// the ACL flag that shows the Graded page's eBay block.
func canSeeEbay(sig string) bool {
	canEbay, _ := strconv.ParseBool(GetParamFromSig(sig, "SearchEbayListings"))
	return canEbay || (DevMode && !SigCheck)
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
