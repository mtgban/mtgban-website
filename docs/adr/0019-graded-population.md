# ADR-0019: Population counts on the Graded page

**Status:** Proposed
**Date:** 2026-12-26

## Context

A slab's price depends on how many copies its grader has given the same grade
(mtgban/mtgban-website#1927). The newspaper can pull those counts for Pokemon
from the source it already takes graded sales from (ADR-0012), whose terms let
the site show the data on its own pages and forbid handing it out through an
API, a feed or an export. Reading the graders' own sites needs their permission.

## Decision

1. **The count follows the grade in its heading**, "PSA 10 · Pop 1,715", in
   every column of the Graded page that heads a grade, on desktop and phone.
   Every reader of the page sees it: it has no flag of its own, unlike the
   sales (`SearchSales`). A Last Sold heading with no room for it drops it
   whole.
2. **A grade with no count shows nothing.** A missing count is not a zero, and
   a zero is not shown either, as the source may mean a count it lacks.
3. **A wrong count is worse than none.** A row is left out when it names no
   printing, when the source did not check its card number (a match score of
   0.80 or less), when its card, grader or label is not one the site knows, or
   when two rows of one slab disagree.
4. **The counts have a store of their own** (`internal/gradedpop`), which only
   the Graded page reads. They are never part of a slab's name or group, which
   the API, the offline payload and Arbitrage read too.
   `TestEbayDataLeavesOnlyThroughTheGradedPage` checks that the APIs, exports
   and other pages it lists carry none; a new reader of `gradedPopStore` has
   to keep to that.
5. **A count older than 30 days is not shown.** The heading's title says when
   it was pulled.

## Table

The newspaper owns `pptpopulationmodel`; the site reads `tcgplayer_product_id`,
`printing`, `grader`, `grade`, `grade_label` (a `mtgban.SlabLabel` key),
`count`, `match_score` and `pulled_at`. Until it exists the job says so and
nothing is shown.

## Consequences

- The source gives no count for a plain BGS 10, nor for a half grade but 9.5,
  and names no printing for a card our crawl does not visit: none of those is
  shown.
- Pokemon alone has counts. Another game needs another source, under its own
  terms.
