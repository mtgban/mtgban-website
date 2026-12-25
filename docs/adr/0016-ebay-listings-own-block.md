# ADR-0016: eBay listings are a block of their own, not a seller

**Status:** Accepted
**Date:** 2026-12-07
**Deciders:** Robert Pratt

## Context

The newspaper crawls eBay for fixed-price listings of graded cards, and the
matching (at first the site's own job, since ADR-0017 the newspaper's runner)
files a verdict for each in `ebaymatchmodel`. The Graded page is to show
them. The terms eBay's programme sets are narrow: a listing may be shown on
our own pages, as itself, and may not be handed on or turned into a figure of
ours. So:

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

1. `ebayListingsJob` (`ebaylistings_job.go`, "eBay listings", on its cron
   and once after every datastore load, which dev mode has too) reads the live,
   dollar-priced listings of the site's game that the crawl saw within the
   maximum age, with their verdicts, through `NewNewspaperDB`, which only
   reads. It builds them into a snapshot (`internal/ebaylistings`) and
   publishes it to `ebayListingsStore`. It runs in every game with a
   newspaper name and a marketplace reading.
2. The snapshot has one reader, `Store.For(game, cardID, maxAge, now)`,
   which answers a card's slabs and is the only way to the listings. It is
   card-level and returns copies. A slab is a grader, a grade and a label
   (the stores' wording, as `mtgban.SlabLabel` spells it). Per slab at most
   `PerSlab` listings are held, cheapest first by price plus shipping, a
   listing that
   states no shipping counted as shipping nothing, with the count
   the load saw before the cap (`Total`); `For` leaves out held listings
   older than the maximum age and takes them off `Total`. No seller, search
   result, price, upload, export or alert code reads it.
3. A listing is held only when its verdicts agree on a card, a printing and a
   slab (go-mtgban's `ebaymatch.Effective`), the verdict is at least as new as
   what the matcher reads, the grade is above zero, the label is one the
   stores' wording has, the price is above zero, its link is https on
   `ebay.com` or a subdomain and its image is https on `ebayimg.com` or a
   subdomain. The query reads only listings one of whose verdicts is a match,
   the only ones `Effective` can keep. The loader counts what it drops of
   those by reason: the no-match reasons of the library, then `product`,
   `label`, `grade`, `price`, `link` and `image`. A row the database returns
   malformed fails the whole read, not that row. A grader the Graded page does
   not list files the listing under the slab with no grader, the page's Other
   slabs, one group for every such grader, the listing naming its own slab
   ("KSA 10").
4. A read that fails keeps the held snapshot, with the error as the job's
   problem, until its newest listing passes the maximum age or the card
   datastore it was matched against is replaced; then it is dropped and the
   problem says so. A crawl that has seen no listing of the game in
   `ebayListingsStaleAfter`, or finished no cycle in a multiple of the
   maximum age, is reported as a problem.
5. The Graded page shows the listings in a block of its own, headed "eBay": a
   frame after the page's other columns on a desktop, a pane of its own
   between the sellers and Live Auctions on a phone (held sideways, under the
   lists beside the picture, with a link to it in the card's header); never
   among the stores' asks or the lots. It has a group per slab, under the
   slab headers the Sellers use. Each slab draws `ebayShown` listings and
   holds the rest it has under "N more", which opens to them over a "Hide" in
   its place and, on the same line, how many more offers eBay had. A phone
   closes each slab to its name and count, but draws the first listing of each grader's best
   slab on the card, and of the other slabs, so no grader is hidden behind a
   tap. A row is eBay's image, the price in the reader's display currency,
   the shipping apart from it ("shipping unknown" where eBay calculates it at
   checkout or names none), a Best Offer mark and how long ago the listing
   was seen, kept current in the reader's browser by `js/search-auctions.js`.
   It also says how long ago it was listed, the country it is in outside the
   US and, where the block is wide enough, the seller's title, so a reader
   can judge the match. The whole row is one link: it goes to the listing,
   carries the affiliate parameters where the crawl stored them, has
   `rel="sponsored nofollow noopener noreferrer"`, and its clicks count as
   `ui.graded.ebay`.
6. The block is shown to a signature carrying `SearchEbayListings`, a flag
   on the ACL's Search entry; on the Any tier the flag shows it to every
   reader, signed or not. Otherwise a reader not logged in gets one locked row
   naming eBay for a card it has listings of (`LockedSources`), with no
   listing, slab, count or link; one logged in without the flag gets the page
   drawn with no snapshot.
7. An eBay price never orders slabs and never becomes a slab's price. A slab
   with eBay listings is listed though no store or house has it, but a card
   with only eBay listings is not brought onto the page: the block adds to
   cards the search already finds. The ordering inside a slab is decided in
   `ebaylistings.Load`, so it can change in one place.
8. `ebay_listing_max_age_hours` (infrastructure file; zero or less means
   `ebaylistings.DefaultMaxAge`, and more than `ebaylistings.MaxMaxAge` is
   held to it) sets the oldest listing shown. The admin editors refuse an
   age below 0 or above that.
9. A 10 asking less than half of what the card's 8s sell for, shipping
   counted, says so in its row ("far below PSA 8 sales"): it is likely a fake
   or another card, and the cheapest-first order puts it on top. It keeps its
   place. The price is held against the card's sales (ADR-0012,
   `GradedCard.Doubt`), never against other listings, so it is no figure
   across them.
10. The header is the text "eBay"; there is no logo file yet.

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
  new accessor is a decision.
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
- Each slab's rows, up to `PerSlab`, are in the page's HTML for a reader who is
  entitled to them, drawn or not; a card with many slabs makes the page
  larger by up to that many rows each.
- The matching's verdicts have a reader now: a listing that has no verdict yet
  does not show.
- Rollout is by a person, through the ACL: grant `SearchEbayListings` to a
  tier, read fifty blocks against eBay, widen it, and watch the "eBay
  listings" row and the `ui.graded.ebay` count. A newly
  granted flag reaches a reader at their next login or signature renewal, but
  one on the Any tier everyone at once.
