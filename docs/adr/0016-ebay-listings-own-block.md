# ADR-0016: eBay listings are a block of their own, not a seller

**Status:** Accepted
**Date:** 2026-12-07
**Deciders:** Robert Pratt

## Context

The newspaper crawls eBay for fixed-price listings of graded cards, and the
site's matching job (`ebaymatch_job.go`) files a verdict for each in
`ebaymatchmodel`. The Graded page is to show them. The terms eBay's programme
sets are narrow: a listing may be shown on our own pages, as itself, and may
not be handed on or turned into a figure of ours. So:

- eBay data is display only, as the pokemonpricetracker sales are (ADR-0012).
  It is not in the price API, an export, a feed, the arbitrage, upload or
  alert features, nor the Discord lookup.
- No figure is computed across eBay listings: no average, median, low or high
  "market" price. A listing is shown as itself.
- An eBay listing is never a row in a list that holds another source's rows.
- Only fixed-price listings are kept: a listing that offers auction buying is
  never stored by the crawl. A Best Offer listing is still a fixed-price one.
- The site never calls eBay; the newspaper's crawl does, and the site reads
  what it stored.

ADR-0015 made the auction houses' lots a seller whose prices are bids, and
kept them from the places that read store prices with a guard
(`prices.storeSellers()` and the walking test,
`TestEverySellerReadDecidesAboutAuctionSellers`, `load_test.go`). The same
shape was considered for eBay and is not used.

## Decision

1. `ebayListingsJob` (`ebaylistings_job.go`, "eBay listings", at minutes 20 and
   50 and once after every datastore load, which dev mode has too) reads the live,
   dollar-priced listings of the site's game that the crawl saw within the
   maximum age, with their verdicts, through `NewNewspaperDB`, which only
   reads. It builds them into a snapshot (`internal/ebaylistings`) and
   publishes it to `ebayListingsStore`. It runs only where `ebay_listings_live`
   names the game; with the key empty it reads nothing and the held snapshot
   is cleared.
2. The snapshot has one reader, `Store.For(game, live, cardID, maxAge, now)`,
   which answers a card's slabs and is the only way to the listings. It is
   card-level and returns copies. A slab is a grader, a grade and a label
   (the stores' wording, as `mtgban.SlabLabel` spells it). Per slab at most 25
   listings are held, cheapest first by price plus shipping, a listing that
   states no shipping counted as shipping nothing, with the count
   the load saw before the cap (`Total`); `For` leaves out held listings
   older than the maximum age and takes them off `Total`. No seller, search
   result, price, upload, export or alert code reads it.
3. A listing is held only when its verdicts agree on a card, a printing and a
   slab (go-mtgban's `ebaymatch.Effective`), the verdict is at least as new
   as what the matcher reads, the grader is one the Graded page lists, the
   grade is above zero, the label is one the stores' wording has, the price is
   above zero, its link is https on `ebay.com` or a subdomain and its image
   is https on `ebayimg.com` or a subdomain. The query reads only listings
   one of whose verdicts is a match, the only ones `Effective` can keep. The
   loader counts what it drops of those by reason: the four no-match reasons
   of the library, then `product`, `grader`, `label`, `grade`, `price`,
   `link` and `image`. A row the database returns malformed fails the whole
   read, not that row.
4. A read that fails keeps the held snapshot, with the error as the job's
   problem, until its newest listing passes the maximum age or the card
   datastore it was matched against is replaced; then it is dropped and the
   problem says so. A crawl that has seen no listing of the game in 12 hours,
   or finished no cycle in twice the maximum age, is reported as a problem.
5. The Graded page shows the listings in a block of its own, headed "eBay": a
   frame after the page's other columns on a desktop, a pane of its own
   between Live Auctions and Last Sold on a phone; never among the stores'
   asks or the lots. It has a group per slab, under the slab headers the
   Sellers use. Each slab draws five
   listings and holds the rest of its up to 25 under "N more", which also
   says how many others eBay had. A row is eBay's image, the price in the
   reader's display currency, the shipping apart from it ("shipping not
   stated" where eBay calculates it at checkout or names none), a Best Offer
   mark and how long ago the listing was seen, kept current in the reader's
   browser by `js/search-auctions.js`. The link goes to the listing, carries
   the affiliate parameters where the crawl stored them, has
   `rel="sponsored nofollow noopener noreferrer"`, and its clicks count as
   `ui.graded.ebay`.
6. The block follows the Live Auctions' gating. A reader who is not entitled
   to them sees a locked row, "eBay", the listing's age and the invitation to
   join; no price, image or link is in the markup.
7. An eBay price never orders slabs and never becomes a slab's price. A slab
   with eBay listings is listed though no store or house has it, but a card
   with only eBay listings is not brought onto the page: the block adds to
   cards the search already finds. The ordering inside a slab is decided in
   `ebaylistings.Load`, so it can change in one place.
8. `ebay_listings_live` (infrastructure file, a list of games) switches it on,
   and `ebay_listing_max_age_hours` (default 72, zero or less means the
   default, at most a week: more is held to 168) sets the oldest listing
   shown. A game this build has no marketplace reading for is logged and
   noted on the job's row, not refused, so a newer file never stops an older
   site from starting. The admin editors check both as they check
   `auction_lots_live`: a save that adds such a game, or sets an age below 0
   or above 168, is refused; a game the file already holds is kept. Both
   are off, or at the default, when absent, and with the first empty the
   Graded page is unchanged (`TestGradedPageGolden`).
9. The header is the text "eBay"; there is no logo file yet.

## Alternatives considered

- **A seller, as in ADR-0015.** The install, removal, staleness and
  admin-table machinery would be reused. But a seller is a thing the whole
  site reads: the search, the arbitrage, uploads, the API and the alerts walk
  sellers, and the guard that keeps lots out of them is a list of the
  functions that may read one. eBay data is display only and must reach none
  of those, so a seller would make the safe default the wrong one, and every
  new read of sellers would have to be proved not to reach eBay. The guard
  should not grow to carry a second kind of seller. The snapshot has one
  reader instead, and tests hold it to that: in `ebay_guard_test.go`,
  `TestOnlyTheGradedPageReadsEbayListings` pins every use of the store and
  of the package's names outside it, and
  `TestEbayDataLeavesOnlyThroughTheGradedPage` checks that no answer but the
  Graded page's carries a listing; `TestExportedAPIIsPinned`
  (`internal/ebaylistings/api_test.go`) pins what the package exports, so a
  new accessor is a decision. With the key empty the page is unchanged,
  which `TestGradedPageGolden` holds.
- **Fetching eBay when a page opens.** The freshest data, but the site would
  call eBay for a reader's page, with a rate to keep, a failure to render
  around and a latency to add. The crawl already reads on a schedule and
  keeps the quota; the site reads what it stored.
- **Computing a market price from the listings.** It would let eBay order
  slabs and fill gaps in the stores' prices. It is barred by the terms
  above, and a figure over asking prices is not a price paid.

## Consequences

- A listing can be as much out of date as the maximum age: it may have sold
  or ended since the crawl saw it. The row says when it was seen, and the
  crawl's cadence, not the page, decides how old that gets.
- eBay's rules for its Buy API bar a partner from sorting items, and whether
  the cheapest-first order may stand is waiting on eBay's answer. If it may
  not, the order becomes eBay's own, newest listed first, and `ebaylistings.Load`
  alone decides it.
- Each slab's up to 25 rows are in the page's HTML for a reader who is
  entitled to them, drawn or not; a card with many slabs makes the page
  larger by as many as 25 rows each.
- The matching job's verdicts have a reader now. Its row on the jobs page and
  this one's are read together: a listing the match job has not filed does
  not show.
- Rollout is by a person: merge with the key empty, confirm the matching
  result for a game, put eBay's logo file in place for the header, turn the
  game on on a staging or local site and read fifty blocks against eBay,
  then turn it on in production and watch the "eBay listings" and "eBay
  match" rows and the `ui.graded.ebay` count.
