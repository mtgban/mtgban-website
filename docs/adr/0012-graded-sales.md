# ADR-0012: Graded sales on the Graded page

**Status:** Accepted
**Date:** 2026-11-26
**Deciders:** Vittorio Giovara

## Context

No store buys slabs, so the Graded page's second column is Last Sold. The
newspaper pulls pokemonpricetracker's graded Pokemon sales nightly into
`pptgradedsalemodel`: eBay and Fanatics Collect sales, each filed by the
source under a TCGplayer product and printing, with the grader, grade and
slab tier read from the listing title. It holds 1.82M sales from 2020-10 on.
Its per-grade summary table is computed from the same sales.

The source's terms let the site show the data on its own pages, and forbid
passing it on through any API, feed, export or dataset.

An audit of the stored sales (2026-11-26) found the source's filing mostly
right and wrong in repeatable ways on eBay; Fanatics was clean:

- About 11k listings sit under two or more products. At least one filing of
  each is wrong.
- A few cards, mostly Pikachu World Collection promos, are catch-alls: of
  Pikachu (Portuguese) PW 9's 3,663 sales, 45 titles say Portuguese.
- A title can spell a collector number that is not the card's: Base Set 2's
  Charizard 4/130 filed under Base Set's 4/102, Hidden Fates SV49 under 9/68.
- A reprint that keeps its original's number passes that check: 30th
  Celebration and Celebrations both print Base Set's Charizard as 4/102.
- A few titles name the right card at a price no real one sells for: Base
  Set's Charizard as a PSA 10 for $182, four of them in one day, beside one
  at $30,000. They are fakes, raffle entries or other cards, and the title
  does not say which.

## Decision

The site loads the sales into a snapshot every `GradedReload` and on every
datastore load, one that met a load running at the job's next run
(`GradedStore`), and filters them before anything reads them:

1. Only sales from 2025-09-01 on are read, where the site's price history
   starts; eBay's coverage only gets dense in August 2025.
2. A listing filed under more than one product is dropped, in the query. A
   listing the source stopped returning is kept: it aged out of the
   source's window, which says nothing against it.
3. A title naming another language (Japanese, Japan, JPN, Korean, Chinese,
   German, French, Italian, Spanish, Portuguese) is dropped, unless the
   catalog carries the card as a non-English one: a datastore language other
   than English, or a Japanese promo's total (XY-P, SM-P, S-P, ADV-P), which
   the datastore gives no language. The source already keeps each card's
   sales to its language, so this drops nothing today; English catalog cards
   that are Japanese products (Hoopa 155/XY-P) keep their sales, and a
   European copy, which prints the English set's numbers, cannot reach an
   English card.
4. A lot is dropped: a title saying "lot" or "N pcs". Not "bundle", which
   names a card (Iron Bundle) and the products single promos came in, nor
   "set of", which names the V-Union cards printed in four pieces.
5. Where the source guessed the printing (`printing_source = 'default'`), a
   title naming another is dropped: 1st Edition guessed and not named, or
   named and not guessed, or a reverse holo named against any other guess.
   Sellers spell 1st Edition "1st", "1ED" or "first ed"; a bare "first"
   names promos ("First Partner").
6. A sale whose title spells a collector number as a fraction, none of which
   is the card's digits over its printed total, is dropped. A subgrade
   ("10/10/10") and a TAG rank are not read as numbers.
7. A card with `catchAllSales` sales or more, under `catchAllShare` of whose
   titles carry its number outside the grade, is dropped whole.
8. A grader the Graded page has no group for (ACE) is left out.
9. A title naming Celebrations or 30th, filed under a card of another set
   whose number that set's Classic Collection reprints, is dropped
   (`reprintSets`). The title's year is no test: promo sets run for years,
   and sellers misdate real cards.

Outliers stay listed: about 0.24% of sales are ten times off their median,
and dropping one would mean deciding a real sale is wrong. A 10 sold for
under half the card's median 8 under the same grader is marked and left out
of the median (`markDoubtful`), where the 8s have `medianMin` sales to judge
by. A card with fewer 8s, or a grade other than 10, is not judged. The
sidebar's last sale is the newest one not marked.

Each card and grade keeps its newest sales, as many as the recent TCGplayer
orders keep of a condition (ADR-0009), and Last Sold draws them with the same
Sales pane: the grade heads its rows with their median
(`docs/search-sales-velocity.md`), the newest
follow and the rest fold away, each row linking to its listing. A best offer
is marked and left out of the median: eBay shows its ask, not the price
paid. Nothing reads the source's summary table.

The Sales Velocity row raw cards head Buyers with is counted from these
sales over the same window: the rate is slabs sold a day, and its drawer
the sales and days with one, each marketplace's share, and the last
sale with its grade. On desktop it sits in the sidebar, in place of the
products a card comes in, which no slab does, and follows the card on show;
where the sidebar is hidden, on a narrow window and on the phone, it opens
Last Sold. Last Sold opens with the grades a store lists the card in or an
auction house has a live lot of, and folds the others it sold in under "N
more grades", each part in the page's order; where none on offer sold, the
first `gradesShown` are open. A grade draws `GradedShown` sales, fewer than
a condition's, since a card sells in many more grades and Last Sold is
usually the longest column, with eBay's listings under it. Both need a signature carrying `SearchSales`; a reader without one gets an upsell where the card has
either, and "No sales on record" where it has neither.

For a reader with `SearchSales`, the Graded page also lists a card no store
has for sale where a slab of it sold. `is:lastsold` keeps the cards a slab of sold, and `not:lastsold`
the others. It reads the sales only on the Graded page and only for those
readers; for anyone else it matches nothing and the page says why.

## Consequences

- The data never leaves the page: not the price API, `/data/prices`,
  alerts, CSV exports nor the offline download. A new reader of
  `gradedSalesStore` has to keep to that.
- Of the 1.60M sales since September 2025, the filters drop about 2.5%
  (2026-11-26): 32,268 of other graders, 45 lots, 217 against a guessed
  printing, 1,887 naming another number, 3,562 on 16 catch-all cards and
  1,419 unmatched; none in another language. Nearly all the unmatched are
  on ids TCGplayer has deleted, which the datastore, built from its
  catalog, does not have: Japanese products it moved to Pokemon Japan
  under new ids (Red's Pikachu, the Ash vs Team Rocket Deck Kit) and
  duplicates it merged into another product (Charcadet 022, Jolteon 169).
  The number check costs some sound sales whose seller mistyped the total,
  the price of catching look-alikes; a look-alike whose title carries no
  number still gets through, as does a lot that only says "bundle".
- Of the sales kept, about 200 are marked too cheap for a 10, in about 110
  grades. Base Set's Charizard goes from a $182 median as a PSA 10 to
  $30,000, and its Shadowless 1st Edition from $1,000 to $480,000. A grade
  with no other sale shows no median.
- The snapshot holds about 67 MB on the Pokemon site, read in about 30 s.
  The listing titles are read for the filters and not kept: they would add
  62 MB.
- `TestGradedSalesLive` prints each filter's drops with samples, for
  rechecking the filters against the newspaper.
