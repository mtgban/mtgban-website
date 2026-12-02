# ADR-0015: Live auction lots are a seller whose prices are bids

**Status:** Accepted
**Date:** 2026-12-01
**Deciders:** Robert Pratt

## Context

The newspaper's lots crawl stores each auction house's open lots in
`auctionlotmodel`, and the matching job (ADR-0014) files a verdict for each in
`auctionmatchmodel`. The Graded page is to show them, in a group of their own,
with the current bid, the bid count and the time left. A bid is not an ask: the
places that compare or serve store prices must never see one, and
`prices.storeSellers()` and the walking test keep them out
(`TestEverySellerReadDecidesAboutAuctionSellers`, `load_test.go`).

## Decision

1. `auctionLotsJob` (`auctionlots_job.go`, "Auction lots") builds the lots of
   each house `auction_lots_live` names for the site's game into a seller
   (`internal/auctionlots`) with `ScraperInfo.AuctionMode` set, one entry per lot
   (the lot id is the instance, so two slabs of one card and grade stay two).
   It reads the newspaper through `NewNewspaperDB`, which only reads, and never
   talks to an auction house.
2. The seller is installed by `installAuctionSeller` and taken down by
   `removeAuctionSeller` (`load.go`), not by `updateSellers`. Lots are rebuilt
   whole each run and go from hundreds to none between two auctions, so the
   empty and half-size refusals of `buildNextSellers` do not apply; the refusals
   of a seller with no time or older than the one held do.
3. A house with no live lots, one taken out of the setting, and one whose lots
   come back with a newest sighting over `auctionLotsStaleAfter` (12 hours) old
   has its seller removed, not emptied. An empty seller would still be listed,
   aged and walked by the places that read every seller (the admin table, the
   staleness alarm), and gives them nothing to say that its absence does not.
   A stale crawl with lots returned is the job's problem; a house with no lots
   is not, whatever the age of its last one. That is a limit: the lots table's
   `last_seen_at` moves only on lots the crawl sees, with no heartbeat row per
   run, so a crawl that died after the last lot ended looks the same as a house
   between auctions, and this job cannot tell them apart. The newspaper's own
   alerts cover a dead crawl. A read that fails keeps the seller while its lots
   were read within 12 hours, and takes it down with a problem after that.
4. A lot is shown only when its verdict is `matched` and at least as new as the
   lot's last change in what a matcher reads, it is `live`, it ends after now (a
   lot with no end time is never live), it has started (`starts_at` null or past:
   Fanatics' next week's lots are stored a week before they open), it is priced
   in dollars, and its grader is one the stores list. `PSA/DNA`, a signed item's
   authentication, is not a PSA grade and is counted under `grader`, never shown
   as PSA. A verdict's label (`gemMint`, `pristine`, `blackLabel`, `perfect`) is
   translated to the stores' wording by the table the Graded page's sales use
   (`salesvelocity.SlabLabel`); one outside it is counted under `label`, not
   passed through. The slab's grade is the verdict's, and the house's own grade
   field only where the verdict has none. Where the title and the house's field
   disagree (verdict reason `grade_mismatch`) it is the title that is right: all
   18 such lots seen were one pattern, a CGC slab whose label reads the old
   scale ("Gem Mint 9.5") that the house's structured field converted to "CGC
   10", confirmed on three slab photographs (2026-12-01, the owner's decision).
   The matcher settles the disagreement in the verdict, which stores the title's
   grade, so the lot is shown at 9.5, not left out. Last Sold takes the same
   rule for the sales it reads. A lot with bids but no current
   bid stated is skipped under `price`, not shown at its starting bid, which
   would be below what it has reached.
5. The job needs no write right, so it runs in dev mode too, where the
   scheduler does not: a datastore load starts it once, as it does the graded
   sales.
6. `auction_lots_live` (infrastructure file, by game, a list of house source
   names) switches it on. It is checked at config load and on the admin saves,
   and filtered from the shared file, as `auction_sales_live` is, by
   `internal/auctionlots`; the setting is off by default. The houses are the
   rows of `auctionlots.Houses()`: Fanatics Collect (`fanatics`, `FCAuction`),
   Goldin (`goldin`, `GDAuction`) and Alt (`alt`, `ALTAuction`); the setting, the
   job and the checks all follow that table, and no two houses share a
   shorthand in any letter case. The houses differ only in data, which the one
   loader handles for all: Goldin's `Preview` lots are stored live with a
   `starts_at` in the future and are held back by the `starts_at` rule; Goldin
   states its buyer's premium (22) per lot, Alt states none, so an Alt entry has
   no `premiumPct`; Alt has no starting bid, so an Alt lot with no bids and no
   current bid is counted under `price`; a label outside the stores' wording
   is counted under `label` for every house. A binary without the
   exclusion of `load_test.go`'s walking test must not name a house in it.
