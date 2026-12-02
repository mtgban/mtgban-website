// Package auctionlots builds an auction house's live lots into a seller whose
// prices are bids, for the Graded page's auction group.
//
// The lots and their verdicts are rows of the newspaper database (the lots
// crawl writes auctionlotmodel, the matching job auctionmatchmodel); this
// package only reads them. A seller is built whole from one read and
// replaces the last one: it is never changed in place. The house's name,
// shorthand and the settings that switch a house on are in houses.go and
// live.go.
package auctionlots
