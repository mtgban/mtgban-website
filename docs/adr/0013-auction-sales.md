# ADR-0013: Auction-house sales beside pokemonpricetracker's

**Status:** Accepted
**Date:** 2026-11-29
**Deciders:** Vittorio Giovara

## Context

The Graded page's Last Sold shows pokemonpricetracker's eBay and Fanatics
Collect sales (ADR-0012). The newspaper now crawls auction houses itself,
Fanatics Collect first and Goldin, ALT and Heritage later, into
`auctionsalemodel`, and matches each sale to a TCGplayer product, printing
and grade in `auctionmatchmodel`. Those sales are ours: no third party's
terms limit where they go.

Some houses publish the hammer price, before the buyer's premium, rather
than what the buyer paid. A hammer price sits below a with-premium one by
the premium, 20% at Fanatics, so averaging the two together would mix two
different prices.

## Decision

1. Auction sales are a second origin beside pokemonpricetracker, loaded
   into the same snapshot and drawn by the same Sales pane. Each sale
   carries its source (eBay, Fanatics, Goldin, Alt, Heritage) and its
   origin: `Ours` is true for a sale from `auctionsalemodel`, false for
   pokemonpricetracker's.
2. A sale with `Ours` set is eligible for the price API and exports. One
   without stays display-only on the site's own pages, as ADR-0012 rules;
   anything that passes graded sales on has to check `Ours` on each one.
3. A hammer price is shown marked as one and left out of the grade's
   average, as a best offer is. So is a price whose basis the house does not
   state (`unknown`: every Alt sale, Fanatics' sales outside its auctions),
   marked `premium?`, since it may be either.
4. Where our crawl covers a house for a game, pokemonpricetracker's rows for
   that house are dropped for that game, by configuration, so a sale is not
   listed twice and the house's sales come from one origin.
5. A row whose source the site does not know is dropped, and the load's
   problem counts it, so a new house reaches the page only once the site
   names it. This holds for pokemonpricetracker's rows too, with nothing
   configured: a row whose source is neither `ebay` nor `fanatics` used to
   be shown as an eBay sale and is now dropped and counted. It is the one
   difference from before this change with `auction_sales_live` unset, and
   the live check looks for it in the graded sales job's problem.
6. If the auction read fails for any reason, every house is read from
   pokemonpricetracker for that load and the job's problem says so; a house
   still comes from one origin. After a fallback the auction side is tried
   again at the next six-hourly load, or at once when `auction_sales_live`
   changes. The job's result gives each live house's newest matched sale on
   every load, as a note rather than a problem: no one window fits every
   house and game, and a house that sells a game seldom would stay flagged.
   An `auction_sales_live` entry this build does not know is left
   out of the settings in effect when the shared infrastructure file loads,
   and reported, rather than stopping the site; the file keeps it as
   written, so an older build's editor does not erase what a newer build
   added, and a save refuses only such an entry it adds or changes.
7. Our auction sales go through ADR-0012's filters but the collector number
   (its item 6): the matcher already filed each under one card, and a title
   fraction need not be the card's number, a Magic serial ("045/500") for one.
8. The auction read looks a game up under the newspaper's name for it, the
   `cli_name` `auctionsalemodel.game` stores ("Magic", "One-Piece"), through
   `auctionGames` in `internal/salesvelocity/graded_load.go`; the site's own
   name, the TCGplayer product line, is what pokemonpricetracker's read and
   `auction_sales_live` use. A game added to `gameMap` needs an entry there,
   checked by hand against the newspaper's `games.py`. A game without one is
   refused under `auction_sales_live` at config load and on an admin save.

## Consequences

- `GradedSale.Fanatics` gives way to a source, `Ours` and `Hammer`, and the
  Sales Velocity drawer counts sales per source: eBay and Fanatics always,
  as today, and any other house only where it sold.
- Hammer prices are kept out of the average from the first change; the
  mark on a hammer line comes with the Sales pane's labels for the new
  houses, before any hammer price is loaded.
- ADR-0012's rule that pokemonpricetracker's sales never leave the page is
  unchanged; it now holds per sale rather than for the whole store.
- Which origin serves a house for a game is configuration, so switching a
  house to our crawl, or back, needs no code change.
