// Package ebaylistings holds, in memory, the fixed-price eBay listings of a
// graded card that the newspaper database matched to a card and a slab, for the
// block of their own on the Graded page
// (docs/adr/0016-ebay-listings-own-block.md).
//
// The listings are display only: they are reachable through Store.For and
// nowhere else, and are never served through an API, a feed, an export, a
// seller, a price or an alert, and no figure is computed across them.
package ebaylistings
