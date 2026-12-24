# ADR-0018: Mana Pool's sales in search

**Status:** Accepted
**Date:** 2026-12-22
**Deciders:** Vittorio Giovara

## Context

Search's Sales column shows each card's newest orders per condition, from
the one marketplace ADR-0009 reads. Mana Pool lets us show its sales too,
and its API answers each product's newest ones. The newspaper reads them
every night into tables of their own; `manapoolrecentsalemodel` keeps the
newest 20 per product, language, finish and condition.

A Mana Pool sale differs from one of ADR-0009's orders:

- It has a day and no time, and no id. Two equal sales of a day are two
  sales, which the newspaper tells apart by an ordinal.
- It is in any language, on the English card's product.
- Its card is named by MTGJSON's uuid, but for a two-sided token, which is a
  product of Mana Pool's own.
- It is Magic's alone.

## Decision

1. **Each marketplace has its own store.** `RecentSales` holds a second
   `RecentStore` with its own job, `Mana Pool sales`, on Magic's site alone.
   It loads as ADR-0009's does: everything once a day and on a new
   datastore, otherwise what the newspaper stamped since. ADR-0009's store
   holds what it held.
2. **The ordinal is part of an order's `ID`**, so equal sales all show and
   one read twice shows once.
3. **A sale is filed under the card in its language.** The uuid gives the
   card, `MatchIDLanguage` its copy, and a sale in a language the datastore
   has no copy in is dropped and counted in the job's report: the English
   card does not show it. A token is found by its product id on ADR-0009's
   marketplace, less a foil made in two treatments, which the sale does not
   tell apart. A sealed product is found as ADR-0009's is.
4. **The pane merges the two when it is drawn** (`Markets.For`), and a load of
   either works out the median of the same orders (`NewMarkets`): the newest
   20 of the two together per condition, under one median. A Mana Pool sale
   is dated the start of its day, so it follows ADR-0009's orders of that
   day.
5. **Each row has its own store's icon**: Mana Pool's logo, or a plain shop
   labelled "5% approximate", with no link, for ADR-0009's. A Mana Pool row
   opens the card's page there, in that finish and condition, with our
   `ref`. In the third column, which has room for the icon alone, its
   tooltip gives the label.
6. **A card with sales on either marketplace has a Sales column.** The gate
   is ADR-0009's `SearchSales`.
7. **A sale Mana Pool takes out of its feed is left out**, from the next full
   load on.
8. **A night's pull that stops halfway still shows**: each sale it stored is
   real.

## Options considered

- **One store for both**: rejected. One marketplace's failed load would hold
  back the other's.
- **A Median Sales section of Mana Pool's own**: rejected. From $3 up the two
  sell at the same level, and Mana Pool alone prices about half the cards the
  two do together. Median Sales reads both
  (`docs/search-sales-velocity.md`).
- **Merge when the second store loads**: rejected. It keeps a third set of
  orders in memory to save a sort of at most 40 orders per condition shown.
- **Show foreign sales on the English card**: rejected. A Japanese copy sells
  at another price, and the median would mix them.
- **Join the product to each sale in the query**: rejected. The page's address
  would cross the wire once per sale instead of once per product.

## Consequences

- **Two markets in one median.** Where one sells a card cheaper, the median
  leans to whichever sold it last.
- **Memory.** The Mana Pool store adds about as much again as ADR-0009's for
  Magic. `TestRecentSalesLive` measures both. A full load holds the old
  snapshot and the new: the two jobs run an hour apart so that their daily
  ones do not overlap, but a new datastore starts both at once.
- **History starts at Mana Pool's cap.** Its API answers the newest 200 sales
  of a product across every condition, so a busy card's rarer conditions fill
  in slowly.
