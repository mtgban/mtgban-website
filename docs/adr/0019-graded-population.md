# ADR-0019: Population counts on the Graded page

**Status:** Proposed
**Date:** 2026-12-26

## Context

A slab's price depends on how many copies its grader has given the same grade
(mtgban/mtgban-website#1927). The newspaper can pull those counts for Pokemon
from the source it already takes graded sales from (ADR-0012), whose terms let
the site show the data on its own pages and forbid handing it out through an
API, a feed or an export. The newspaper also pulls the graders' own counts,
which cover other games and the graders that source lacks, and matches each of
their cards to a TCGplayer product. Reading the graders' own services was
decided for the project on 2026-12-26 and is recorded, with its limits, in the
newspaper's `AGENTS.md` and `docs/SPEC.md` §6.14: CGC's population service at
no more than one request a second, and PSA's public API with our own token.
Their counts are shown on the site's own pages only, as the first source's are.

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
   when two rows of one slab from the same source disagree. A grader's own
   count is used only for a card the newspaper's matcher has placed on a
   product (a verdict of matched) since the card's wording last changed: a
   card the grader reworded shows no count until it is matched again. Where
   several of a grader's cards land on the same product, printing, grade and
   label and agree, the count is shown once.
4. **The counts have a store of their own** (`internal/gradedpop`), which only
   the Graded page reads. They are never part of a slab's name or group, which
   the API, the offline payload and Arbitrage read too.
   `TestEbayDataLeavesOnlyThroughTheGradedPage` checks that the APIs, exports
   and other pages it lists carry none; a new reader of `gradedPopStore` has
   to keep to that.
5. **A count shows for as long as there is one**, whatever its age. Counts
   move slowly, and the heading's title says when it was pulled. A source with
   no new counts for 30 days is reported in the jobs panel.
6. **Counts come from two sources, merged.** Each is read and checked on its
   own: pokemonpricetracker's first, on the Pokemon site alone, since it counts
   no other game, then the graders' own, on every game they cover. For a card
   and slab, the count pulled last is shown, the first source's when both were
   pulled at once; each source fills the slabs the other lacks, and each count
   keeps the pull date of the source it came from. A plain grade and its Gem
   Mint label are one slab, so a CGC 10 from either source is the same one. The
   sources are not compared with each other, so a disagreement between them is
   not looked for. A source with no table yet or no counts is left out and says
   so in the job's report, and the other still shows its counts. So is one whose
   read fails, unless the site already holds its counts for the same datastore:
   then the whole last load stays until the source can be read. The graders' age
   is judged per game, so a game whose crawl stopped is told on that game's
   site. When the first source drops a grade because
   its own rows disagree, the graders' own count for that grade is shown, since
   it is that grader's own figure. A load that leaves no card with a count
   keeps the last one.

## Table

The newspaper owns `pptpopulationmodel`; the site reads `tcgplayer_product_id`,
`printing`, `grader`, `grade`, `grade_label` (a `mtgban.SlabLabel` key),
`count`, `match_score` and `pulled_at`. For the graders' own counts it reads
`gradercountmodel` (`grader`, `grade`, `grade_label`, `count`, `pulled_at`),
`gradercardmodel` (`game`, `changed_at`) and the matcher's verdicts in
`gradercardmatchmodel` (`tcgplayer_product_id`, `printing`, `status`,
`matched_at`); the two sets of tables are
never joined to each other. Until a table exists the job says so and nothing
is shown from it.

## Consequences

- The source gives no count for a plain BGS 10, nor for a half grade but 9.5,
  and names no printing for a card our crawl does not visit: none of those is
  shown.
- Counts come from two sources: pokemonpricetracker's, for Pokemon alone, and
  the graders' own, for the games the newspaper has them for and has matched.
  Another game or grader needs another source, under its own terms. The
  graders' own counts show only for cards the matcher has placed, so a card it
  could not place shows none.
