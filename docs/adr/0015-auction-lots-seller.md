# ADR-0015: Live auction lots are a seller whose prices are bids

**Status:** Accepted
**Date:** 2026-12-01
**Deciders:** Robert Pratt

## Context

The newspaper's lots crawl stores each auction house's open lots in
`auctionlotmodel`, and the matching (ADR-0014, since moved off the site by
ADR-0017) files a verdict for each in `auctionmatchmodel`. The Graded page is
to show them, in a group of their own, with the current bid, the bid count and
the time left. A bid is not an ask: the places that compare or serve store
prices must never see one, and `prices.storeSellers()` and the walking test
keep them out (`TestEverySellerReadDecidesAboutAuctionSellers`, `load_test.go`).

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
3. A house with no live lots, one taken out of the setting, and one whose
   open lots (`live`, ending after now) the crawl last saw over
   `auctionLotsStaleAfter` ago has its seller removed, not emptied.
   An empty seller would still be listed, aged and walked by the places that
   read every seller (the admin table, the staleness alarm), and gives them
   nothing to say that its absence does not. A lot the crawl last saw longer ago
   than that is left out of the read (`auctionlots.StaleAfter`), so a page it
   stopped reaching does not keep its bid frozen while the rest of the house
   moves on. A stale crawl is the job's problem: the newspaper ends a lot a run
   did not see on a complete read, and otherwise at its end time, so a crawl
   that stopped leaves open lots whose newest sighting ages, while a house
   between auctions has no open lot and is no problem. Some cases read
   otherwise. A crawl that died after the last lot ended looks the same as a
   house between auctions; the newspaper's own alerts cover that. A lot pulled
   from a house's index before its end, at a house with no other open lot,
   reads as a stale crawl until that end, as the newspaper's own empty-lots
   alert reads it. A read that
   fails keeps the seller while the crawl saw its open lots within that time,
   and takes it down with a problem after that. The
   Graded page hides a lot whose end has passed by the clock, not by the
   crawl's age: at render (`auctionLive`) and, while the page is open, in the
   reader's browser (decision 7).
4. A lot is shown only when its verdict is `matched` and at least as new as the
   lot's last change in what a matcher reads, it is `live`, it ends after now (a
   lot with no end time is never live), it has started (`starts_at` null or past:
   Fanatics' next week's lots are stored a week before they open), it is priced
   in dollars, and its grader is one the stores list. `PSA/DNA`, a signed item's
   authentication, is not a PSA grade and is counted under `grader`, never shown
   as PSA. A verdict's label (`gemMint`, `pristine`, `blackLabel`, `perfect`) is
   translated to the stores' wording by the table the Graded page's sales use
   (go-mtgban's `mtgban.SlabLabel`); one outside it is counted under `label`, not
   passed through. The slab's grade is the verdict's, and the house's own grade
   field only where the verdict has none. Where the title and the house's field
   disagree (verdict reason `grade_mismatch`) it is the title that is right: all
   18 such lots seen were one pattern, a CGC slab whose label reads the old
   scale ("Gem Mint 9.5") that the house's structured field converted to "CGC
   10", confirmed on three slab photographs (2026-12-01, the owner's decision).
   The matcher settles the disagreement in the verdict, which stores the title's
   grade, so the lot is shown at 9.5, not left out. The label is the house's
   only where its grade is the one shown, and otherwise the verdict's, so a
   corrected grade never takes a label from the grade it replaced ("BGS 9.5
   Pristine", which no slab carries). Last Sold takes the same rules for the
   sales it reads. A lot with bids but no current
   bid stated is skipped under `price`, not shown at its starting bid, which
   would be below what it has reached; a negative bid count or buyer's
   premium is skipped under `negative`.
5. The job needs no write right, so it runs in dev mode too, where the
   scheduler does not: a datastore load starts it once, as it does the graded
   sales. A dev server's seller is that one build: never refreshed, never
   aged out, and its lots hidden by the page as they end.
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
7. The Graded page shows the lots in a column of their own, Live Auctions,
   between Sellers and Last Sold (a pane of its own between the picture and
   Last Sold on a phone), under the slab headers the Sellers use, a slab's
   lots soonest end first; never among the stores' asks (layout A of the
   mockups, chosen 2026-12-01). `liveLots` (`search_graded.go`) looks each
   card up in each house's inventory, one map lookup per card and house, and
   builds each row with `sellerSearchEntry`; the only read of the auction
   sellers is the snapshot's `auctions`, split from the stores once per
   publish. A row is the house's name linking to
   the lot's own page (`ui.graded.lot`, by shorthand), the bid ("opening bid"
   with none; in the reader's display currency, as the Sellers' asks are),
   the bid count, the end and the buyer's premium where the house states one.
   The end is an absolute UTC time in a `<time>` element, which
   `js/search-auctions.js` turns into the time left and keeps current, hiding
   a lot once it ends. A card with an open lot is listed though no store
   offers it, and the page is in the menu where a house has a lot open
   (`hasGradedStores`, against the latest end among the lots, worked out
   once per published snapshot so the menu never walks an inventory), but
   the landing's showcase and random card stay the stores' alone, so a game
   with only lots has a landing with no slab at a price. The menu entry
   cannot see the reader: in a game with only lots and the config hiding
   the stores that are no affiliates, a signed-out reader sees the entry
   and every search empty. The page's unfurl (`SearchOEmbed`) finds the
   cards the page lists for a reader with no signature, a card with only a
   lot among them, and names it; its preview reads the stores' offers alone,
   so it never quotes a bid. Lots follow the Sellers' gating (locked, or hidden, for an
   open-mode reader where a store that is no affiliate is) and the store and
   condition filters, not the price filters; a card with no open lot renders
   as it did before the column.
