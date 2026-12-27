# Sales velocity on search

Search shows, in a row at the top of each result's Buyers, how many copies
of the card sell a day. The number comes from the newspaper's scrape of one
marketplace's sales, "the marketplace" below, and is shown to the tiers that
have the Newspaper page; the others get a line offering it. Issue #220. On
Magic, a second row shows the same for Mana Pool ([below](#mana-pools-rate)).

The row is labelled Sales Velocity, naming no marketplace: the Graded page
shows the same row in its sidebar, or atop its Last Sold column where the
sidebar is hidden, counted from the slabs' sales on eBay, auction houses
and, on Magic, Mana Pool (`docs/adr/0012-graded-sales.md`). There it is
shown for a signature carrying `SearchSales`, like the Sales pane, and has
no colour or rising arrow, which compare against the marketplace's price bands.

## The data

The daily totals table in the newspaper database holds one row per
marketplace product, day and printing (`variant`: `Normal`, `Foil`, and for
other games `1st Edition`, `Holofoil`, `Reverse Holofoil` and the like)
with `sales_count`, the copies sold, and `num_orders`, the orders they
came in. A row exists only for a day with a sale. There is no game
column: the marketplace's product ids are global. The queries in
`internal/salesvelocity` name each table.

The newspaper pulls the marketplace's `latestsales` for each product with a
signed-in cookie. Signed out, it returns only the newest five sales, and the
table's oldest rows were pulled that way, so they hold at most five orders a
day; the window is past them.

The last-sale table holds one row per product and printing: the newest
order through the end of the day before the pull, with its time, condition,
per-copy item price, shipping and quantity. The same pull writes it, from
pages it already fetches. Issue #1405.

## The metric

Per card uuid, a printing in one finish:

- copies and orders summed over the window (`Window` days) ending on the
  last complete
  sale day, the one before the newest `sale_date` of any game in the table;
- the price, each day's `median_price` over the window weighted by its
  orders (`total_revenue` is no price: it ignores each sale's quantity);
- the orders in the window's last `TrendDays` days and in the `TrendBase` days
  before those, for its trend, and the copies in the first of those;
- the days in that window with a sale;
- the first and last sale over the `lookback` days ending on the same day;
- the last sale's price and condition, from the newest order of the card's
  pairs. It is used when it is not older than the last sale date above, which
  it then replaces. That date can fall a day past the window's end, since the
  order is written while that day's counts are still partial.

The rate is the copies over the window's days, to one decimal.

**A new card's rate is over the last `TrendDays` days**, or the days since its
first sale when fewer: over the whole window, a card out for ten days would show
a third of its pace, and one out for four weeks still counts its release. The
details then say `first sold Dec 12, rate over the last 7 days`, below the counts
since that sale. A card is new when its first sale over the lookback falls in the
window and it has `newMinOrders` orders since, as one with fewer may be an old
card that seldom sells. A card whose sales are not known over the whole window
([Mana Pool's rate](#mana-pools-rate)) is never taken for new.

Tested on what new cards sold in the week after ten dates from October to
December 2026, every game. The first figure is that week's sales over the rate
shown, the second the typical miss, on a log scale:

| days since the first sale | over 30 days | since the first sale | the rate |
|---|---:|---:|---:|
| 1 to 6 | 10.10×, 2.05 | 2.36×, 0.98 | 1.68×, 0.83 |
| 7 to 14 | 2.54×, 1.00 | 0.91×, 0.63 | 0.80×, 0.61 |
| 15 to 22 | 1.46×, 0.64 | 0.91×, 0.63 | 0.84×, 0.56 |
| 23 to 29 | 0.79×, 0.58 | 0.69×, 0.64 | 0.73×, 0.57 |

On Mana Pool the rate and the days since the first sale miss by as much. Past the
first week both read a little high, since cards slow after their release.

## Its states

| State | When | Rate | Details |
|---|---|---|---|
| No data | no sale in the lookback | no row | none |
| Zero | sales in the year, none in the window | `0/day` | `no sale in 30 days`, then the last sale with its price and condition when known |
| Zero, new | a new card with none in the last `TrendDays` days | `0/day` | as for a rate |
| A rate | copies in the window | `2.3/day`, or `<0.1/day` under a tenth | copies, days with a sale, orders, the trend when there is one, then the last sale with its price, condition and date |

`text` (`internal/salesvelocity`) writes both. The counts sit in label and
value pairs, `copies 458 · days 30/30` over `orders 391 · 7-day trend
3.4×`, and a rule sets the last sale off below them:
`last sale | ~$12.34 LP · Nov 17`. The `~` marks a price as approximate, the
same one the Sales column shows for that order (ADR-0009). Mana Pool's is
exact and has none. The date carries its year only when that is not the year of the window's last day. The rule is a blank line in the
tooltip format, which ends a table (`tipBlocks`, templates.go). The row's
name says what the details count, so they have no heading; the other pages'
tooltip adds `Sold in the last 30 days` (`salesvelocity.Heading`).

The price is the item's, per copy, without shipping. Conditions print as NM,
LP, MP, HP and DMG, any other as the marketplace sends it, and a sealed product's
Unopened not at all. With no order on record the lines show the date alone.

The row is a `<details>` on both layouts, showing the rate and opening on a
click or tap to the details, so a phone reads what a desktop reads. A phone
card with sales and no buylist gets a Buyers panel to hold it, saying there
are no offers.

## Its colour

The rate is coloured by how fast the card sells against cards of a like
price, since copies a day hold level to about $30 and fall above it: a $500
card selling every other day is a fast one, a $1 card doing the same is not.
`grade` (`internal/salesvelocity`) splits the cards with a sale in the window
into bands at $1, 3, 10, 30, 100 and 300, a band of under 200 cards joining
the one below it, and ranks each card by the share of its band it outsells:

| Pace | Share outsold | Shown |
|---|---|---|
| fastest | 90% or more | green, bold |
| fast | 60% or more | green |
| steady | 25% or more | orange |
| slow | less, or no sale in the window | red |

Shares rather than set rates keep the colours right for every game, each
grading its own cards. The search row, on both layouts, and the other pages'
rate take the colour as a `velocity-<pace>` class, and a tooltip on the rate
names the band it was judged in: `Slow for a $10–30 card`, `Among the fastest
$10–30 cards`. A phone, with no pointer to hover, shows the colour alone.

The rate each pace starts from, by band, from `TestSalesVelocityLive`:

| band | cards | fastest from | fast from | steady from |
|---|---:|---:|---:|---:|
| under $1 | 57985 | 3.20 | 0.63 | 0.17 |
| at $1–3 | 43673 | 2.30 | 0.57 | 0.17 |
| at $3–10 | 22783 | 2.90 | 0.60 | 0.17 |
| at $10–30 | 10286 | 2.17 | 0.50 | 0.13 |
| at $30–100 | 4977 | 1.47 | 0.33 | 0.13 |
| at $100–300 | 1319 | 1.00 | 0.27 | 0.10 |
| at $300+ | 659 | 0.70 | 0.17 | 0.07 |

## Its trend

An arrow, `↑`, leads the rate of a card selling at least `trendFactor` times its
usual pace in the window's last `TrendDays` days, and the details end their
orders row with `7-day trend | 3.4×`. The usual pace is the `TrendBase` days
before those, or as many of them as the card was out and its sales are all
known. It counts orders rather than copies, so one buyer taking a stack does
not make a trend. A card needs `trendMinOrders` orders in the window, and one
under `trendBusyOrders` has to reach `trendQuietFactor` times its pace, since
chance moves a card with few orders further. A new card has no usual pace, so a
new set's cards, all selling more each day of their first weeks, are left out
rather than all marked. Past `trendCap`× the line reads `over 10×`: by then the
days before hold few orders, and a figure like 95× measures them rather than the
trend.

**In a week when every card sells more, it takes more.** Around Black Friday one
card in ten with a trend, over every game, sold that far above its usual pace. So a card's trend is
divided by its market's, the middle card's (`marketTrend`), when that is above 1,
and the details print it so divided. A quiet market lowers nothing. Each game is
its own market, as is Mana Pool, and one with under `minTrends` such cards is left
undivided.

Only a rise is marked. A card slowing to half its pace is mostly ordinary ups and
downs at these counts, and every set's cards slow as they age.

Tested on what cards sold in the week after nine dates from October 30 to December
9 2026, every game, against the pace of 68 to 90 days before each date, which the
rule does not read. The rule's numbers were chosen on some of the same weeks, so
expect a little less:

| | at 1.5× its pace or more | at its pace or under |
|---|---:|---:|
| any card with 30 orders | 19% | 49% |
| twice the 23 days before, 30 orders | 32% | 38% |
| the rule, undivided | 49% | 31% |
| the rule | 57% | 27% |
| Mana Pool, any card with 30 orders | 27% | 47% |
| Mana Pool, twice the 23 days before, 30 orders | 35% | 40% |
| Mana Pool, the rule | 50% | 35% |

So about one marked card in three is back to its pace a week later.

The cards with a trend and those marked, from `TestSalesVelocityLive`:

| orders in the window | cards | rising |
|---|---:|---:|
| 30 or more | 38224 | 422 (1.1%) |
| 10 to 29 | 41655 | 305 (0.7%) |

## Who sees it

`newspaperTier` (news.go) decides, by the rule the Newspaper page and the
screener use: a `NewsEnabled` of `0day`, `1day` or `3day`, or dev mode
with signing off. The search handler sets `SearchVars.CanVelocity` from
it, and both search templates render the row only under it. Every
result card carries the text whoever reads the page, since it costs a
map read and short strings; the oEmbed preview renders its own
markup and never shows it.
Nothing else is gated.

Any other reader sees `Increase your tier to unlock sales velocity` in the
row's place, linking to Patreon, on the cards that have data and so would
show a row. The `noUpsell` search setting hides it, as it does the other
upsell lines.

## Mana Pool's rate

On Magic, a second row, Mana Pool Velocity, shows how many copies sell there a
day, over the same window and in the same format. The two are never added up:
they sell at different paces, and a reader who sells on one wants that one's.

It comes from `manapoolsalemodel` (ADR-0018 has what a sale holds). The
newspaper reads it every night and writes a row in `manapoolrunmodel` when done;
the window ends on that pull's `through_date`, the last whole day.

**None sold and not known are told apart.** Every card the pull reads has an
entry, so one that sold nothing reads `0/day` and fails `v>1`; the
marketplace's table cannot tell the two, as it holds sales alone. A card with
no sale on record at all (`Sales.NeverSold`) has no row in search, but keeps its
0 for filters, sorts and the other pages. One that last sold before the lookback
still reads `0/day`: `ManaPoolOlderQuery` finds those.

**A rate is over the days known.** Mana Pool's API gives a card's newest 200
sales, so the first pull reached back less than 30 days for the fastest
sellers. The newspaper's `complete_from` is the first day from which it has
every sale. Where that is inside the window, or the product was last read a day
or two before the pull ended, the copies are divided by the days known, the
details say `only 12 days of sales on record`, and there is no trend. Under
`minSpan` days, or more than `maxBehind` days behind, the card has no data.

Its cards are coloured among themselves, by the same shares. The rate each pace
starts from, from `TestManaPoolVelocityLive`:

| band | cards | fastest from | fast from | steady from |
|---|---:|---:|---:|---:|
| under $1 | 72997 | 1.37 | 0.28 | 0.10 |
| at $1–3 | 13610 | 1.87 | 0.34 | 0.07 |
| at $3–10 | 13640 | 1.38 | 0.30 | 0.07 |
| at $10–30 | 6773 | 0.87 | 0.19 | 0.04 |
| at $30–100 | 2876 | 0.60 | 0.17 | 0.07 |
| at $100–300 | 601 | 0.37 | 0.10 | 0.07 |
| at $300+ | 201 | 0.27 | 0.10 | 0.07 |

Mana Pool lists some tokens once under each face. Those products are one card
here, so their sales are added up. If their sales are known over different days,
the card has no data: a sum over the one would be divided by the other.

A sale has a day and no time, so the last sale shown is the best graded of its
day, the cheapest of those.

**The Sales Velocity setting** (cookie `SalesVelocityMarket`, `default` or
`manapool`) picks the marketplace that comes first. Search shows its row on top,
and everything else goes by it alone: the filter, the sort, Sleepers, the
Screener, and the rate on Arbitrage, Reverse, Global and upload's optimizer
(`velocityFor`). A card with no data there is not given the other's rate, since
a list mixing the two would be in no order. The setting is offered to a reader
who sees the rates, once Mana Pool's are loaded; until then everyone gets the
default.

## On the other pages

Arbitrage, Reverse and Global show the rate as text beside the card's name, and
upload's optimizer in the INFO column beside Card Kingdom's signal where it shows,
each with the row's details as its tooltip. Upload's results table has no such column and shows
no rate. A rate that prints as `0.1/day` or less is left out, being noise on these
tables. Each page reads the loaded sales once and fills its rows' text from them
(`cardMetadata.fillSales`), so the line costs only its own HTML. These pages
check no tier: every tier with Arbitrage, Reverse or Global also has the
Newspaper, and on upload's optimizer, which Pioneer also reaches without it,
the rate is allowed through. These pages have no phone layout
of their own, so a phone gets the same line.

That rests on the ACL alone, and nothing in the code checks it: an
`acl.json` edit that gives a tier Arbitrage, Reverse, Global or Sleepers
has to give it the Newspaper too, or that tier reads the rates without it.

## On the Sleepers page

`?page=velocity` ranks cards by the same rate: the S tier holds the fastest,
the E tier the rest, and the F tier the slowest the page ranks. A single
copy in the window is left out. The log and the cap (`velocityTierCap`, one for
each marketplace, for tiers of about as many cards) set those bands; without the cap one card far ahead of the rest would have S to
itself. Like every Sleepers tier, each shows its `MaxSleepers`
priciest cards, so a tier is the most valuable of what sells that fast, and
says how many it found.

`?page=rising` ranks the cards the arrow marks by how many times faster they
sell, each with that figure and its rate under it. `RisingTiers` sets fixed
steps, even on a log scale from `trendFactor` in F to `trendCap` in S, rather
than stretching them over the cards found: a small game has two or three
rising cards in a week, and they may share a tier.

Every tier with Sleepers also has the Newspaper, so the pages check no tier. With no
sales loaded, their cards are not on the index.

## Searching by it

`v>1` or `velocity>1` finds the cards selling more than once a day, and `<`
those selling less, by the same rate the row shows, to the tenth; `>=` and
`<=` take a card at the rate given too. A card with no data matches neither,
and `-v>1` keeps it. Each printing is judged on its own finish.

The filter parses locked, and a locked one matches nothing, negated or not,
because the parser has readers that check no tier: Discord, oEmbed, the API,
the popular searches and the search suggestions. Search and the site's export
unlock it for a `newspaperTier` reader, sharing the row's rule; anyone else
searching with it finds nothing and is told `Increase your tier to filter by sales velocity`.

`sort:velocity`, or the pill beside the other sorts, ranks any search fastest
first, with reverse for slowest first. Cards with no data sort last either way.
An order says which cards sell fastest as surely as a filter, so `readSearchSort` falls back to the default unless a
handler set `SearchConfig.VelocitySort`, which Search and the export do for a
`newspaperTier` reader. Others get the default order and, once sales are loaded,
the pill greyed out with no link and the tooltip `Increase your tier to sort by
sales velocity`, even after typing `sort:velocity`, which otherwise hides the pills.

A search reads the loaded sales once, into `SearchConfig.Sales`, and
`unlockVelocity` hands the filters the same load, so a load published
mid-request cannot filter on one day and show or sort by another.

## The loader

`internal/salesvelocity`, modeled on the listings loader (`tcglistings.go`).
`salesvelocity.go` wires it to the site and holds the filters and their locks.
It runs right after the Newspaper pages refresh, on its cron and
after each datastore load, because the newspaper writes one sale day a day.
It reads whether this game has a sale in the window, then the newest sale day
of any game, and stops if the day before it is already loaded for the
current datastore, or if its last load failed less than `retryAfter` ago.
Queries then run in one read-only transaction, their date bounds computed in
Go from that day:
the window grouped by product and printing, and the last sale per pair
over the year. Another, `LastOrderQuery`, runs after the transaction ends:
the last-sale table is overwritten in place, and a failed statement
would abort the transaction. It reads the newest order per pair, whatever
its date, and finds that order's listing in the recent sales table, which its
approximate price depends on. A missing table or a denied read loads the
rates and dates without prices and says so on the job's dashboard row; that row also counts
the cards with a price. The count and the note are kept on the snapshot, so
the row keeps them on the loads that find the day already loaded.

With no game column, the game's day query and the window and lookback keep
to this deployment's game through the listings loader's semi-join on
the product info table's `game_name`. That keeps each deployment to
its own game and makes the unmatched count mean something. A product with
sales but no info row is left out. The other day query reads every game's
sales, since the day being written is the same for all of them.

Both day queries walk the date index down from the newest sale, the game's
stopping at this game's first and the other at the first row of any game. A
`max()` has to read every row it covers, which is a scan of the whole table.
They look back over the window only, so a game that stops selling costs a few
seconds rather than a walk of the whole index; such a game loads nothing and
keeps its last load.

Each pair resolves to a card through `b.Match` with the product id and
the printing, as the marketplace's own prices are filed. Two pairs on one card
add their copies and orders; their days with a sale keep the larger
count rather than the sum, since the window rows cannot say which days
overlap. A pair no card matches is counted and dropped: a finish the
printing lacks, or a product the datastore does not carry, such as a
sealed item. A load that matches no card fails and keeps the
previous one.

The newspaper writes a sale day as it pulls each product of every game, over
hours, so the newest `sale_date` of any game holds only part of its sales
while that runs. So the window ends on the day before it, and the rates run a
day behind the newest sales. A game with no sale on that day or the ones
before has empty days at the end of its window, which are complete all the
same. A pull keeps only sales dated the day before it runs, so that day takes
no more rows once the newest has its first. The loader reruns once a new sale
day appears in any game, which is also when the one before it is complete, so
every game loads once a day.

## What it costs

`TestSalesVelocityLive` (`internal/salesvelocity/live_test.go`) runs the queries
against the configured newspaper database, read-only, builds the snapshot
on the local datastore and prints the tables below and the ones under
"Its colour" and "Its trend". They were
measured on the Magic datastore when the feature was built, the window
ending on the last complete sale day; rerun the test to refresh them. It skips
unless `NEWSPAPER_LIVE` is set, and without the datastore:

    NEWSPAPER_LIVE=1 NEWSPAPER_LIVE_CONFIG=<absolute path> go test ./internal/salesvelocity -run TestSalesVelocityLive -v

The test runs in its package directory, so a relative path would resolve there;
with none set it reads the repo's `config.json`.

The queries, timed apart rather than in one transaction, and the match
and build in Go:

| query | ms | rows |
|---|---:|---:|
| newest sale day | 185 | 1 |
| 30-day window | 18488 | 144841 |
| last sale over 365 days | 47987 | 163985 |
| match and build (cards) | 701 | 157501 |

Entries are the cards with a sale in the year, and zero counts the cards with no sale in the window. Unmatched pairs
count the product and printing pairs no card matches. The last column
derives this game's pairs again from the product info table, apart
from the queries, and counts those unmatched; matching the column before
it shows the semi-join kept to the game.

| entries | zero | unmatched pairs | this game's pairs unmatched |
|---:|---:|---:|---:|
| 157501 | 16959 | 6479 | 6479 of 163985 |

The last-orders row of the first table and the count of priced cards appear
once the test is rerun against a filled table.

Mana Pool's load (`LoadManaPool`) reads the newest finished pull and stops if
its day is loaded. It then reads the products, the sales over the lookback and
which cards last sold before it in one transaction. A pull that finished over `manaPoolStaleAfter` ago is a problem on
the `Mana Pool velocity` job's row. From `TestManaPoolVelocityLive`, run the
same way:

| query | ms | rows |
|---|---:|---:|
| products | 4623 | 112010 |
| sales over 365 days | 21488 | 155517 |
| match and build (cards) | 420 | 167343 |

| entries | zero | on fewer days | unmatched pairs | products with too few days | heap |
|---:|---:|---:|---:|---:|---:|
| 167343 | 56645 | 807 | 5534 | 0 | 25.4 MB |

## Watching the pull

The rates are only as good as the newspaper's marketplace logins. `CheckPull`
checks on its cron, on the Magic site alone since every site reads the same
table,
and reports on the `Newspaper sales` job's row, so the admin dashboard shows it
and `checkJobHealth` announces it and its recovery on Discord. It looks across
every game, at the newest sale day once it holds `judgedRows` rows, which
takes about an hour of the pull, and otherwise at the day before.

- **Signed out:** under `signedInShare` of the day's rows have over five
  orders. Signed in it
  has stayed between 5% and 19% on finished days through the signed-in stretches
  of the last year, 3.5% at `judgedRows` rows into a day, and signed out it is
  exactly
  none. So it fires within a couple of hours of a signed-out pull starting.
- **Stopped:** the newest sale day is over `pullStaleAfter` old. Waiting on
  the next pull it reaches about 56 hours, which `StaleAfter` would fire on
  every day. The newspaper
  stops its pull when no login works, so this is the likely shape of a full expiry.

A pull that stops partway through a day leaves it short but not signed out, which
neither check catches.

## Recent orders

Each card's newest orders on the marketplace per grade, for search's Sales
column, load beside the velocity from the newspaper's recent-sales table.
The `Recent sales` job runs on its cron and reads only the orders stamped
since its last load, and every order of the game once a day. The pull writes
them once a day, over a few hours, so most runs find nothing new. ADR-0009
has the design. Mana Pool's sales load the same way, from
`manapoolrecentsalemodel` in the `Mana Pool sales` job, and the column
merges the two (ADR-0018). `TestRecentSalesLive` measures both loads,
their medians and their heap, the same way the velocity's live test does:

    NEWSPAPER_LIVE=1 NEWSPAPER_LIVE_CONFIG=<absolute path> go test ./internal/salesvelocity -run TestRecentSalesLive -v

### The median

A card's sales in one grade have one median (`medianOf`), over the up to 20
orders kept, both marketplaces' together on Magic. Search's Sales column, the
Graded page's Last Sold and Median Sales on Arbitrage and Global all show it:

- **Of the last `medianDays` days, 90**, and never of fewer than **the newest
  `medianMin`, 5**, however old. A card with fewer orders has the median of
  those.
- **Each order once**, so one bulk order does not set the price.
- **A slab's paid sales alone**: not a best offer's ask, a hammer price or a
  price of unknown basis (ADR-0012, ADR-0013).

The headers say `90d median` where the 90 days hold 5 orders or more, else
`median`, and their tooltips say how many orders it is of.

Both jobs work it out for every card at the end of each run
(`RecentSales.refresh`) and publish it with the orders it is of (`Markets`), so
no page reads the one without the other. The 90 days count back from that run,
one that failed to load included. A slab's is worked out as it is drawn, over at
most 20 sales, with the days counted back from the graded sales' load. On 2026-12-23 Magic's 151,369 cards took 0.3
seconds, and their medians held 19 MB.

The median can move with no new sale, when an order turns 91 days old and
leaves it. On Magic at $1 and up that moved 4,299 medians by more than 10% in
30 days, and 513 by more than 25%.

It is a median and not an average since one stray sale does not move it. How
often each was within 25% of the median of a card's next three to five sales,
for a card's grade with five orders or more kept, on Magic at three dates
between 2026-10-27 and 2026-11-24 and on Pokemon slabs from $10 up at seven
between 2026-03-01 and 2026-11-20. "Fewer" has under five in the 90 days:

| Median | Average, 5+ recent | Median, 5+ recent | Average, fewer | Median, fewer | Of all kept, fewer |
|---|---|---|---|---|---|
| Magic under $1 | 52.1% | 56.6% | 42.3% | 47.7% | 46.3% |
| Magic $1 to $3 | 78.2% | 78.8% | 70.6% | 74.8% | 73.9% |
| Magic $3 to $10 | 84.4% | 84.3% | 77.6% | 78.5% | 77.9% |
| Magic $10 and up | 91.0% | 91.0% | 87.4% | 87.0% | 84.7% |
| Slabs | 69.7% | 71.9% | 53.3% | 52.7% | 47.1% |

The last column is the median of every order kept, which old prices pull away
from the next sale, on slabs most. Never fewer than the newest three instead of
five is about as close on Magic from $1 up and closer on slabs, 55.3%, but as
orders age it moves by more than 25% twice as often on Magic and three times as
often on slabs.

### The median sale on Arbitrage and Global

Arbitrage and Global, not Reverse, have a section selling at the median
sale, `Median Sales`, for a reader with `SearchSales`. The page never
names the marketplace the sales come from. Each row compares the store's
price with the median of the card's order prices in the row's condition, per
copy, before shipping and fees. Those prices are approximate (ADR-0009), so
the median is within 5% or 5 cents of the real one and marked `~`. Global
compares it as Arbitrage does, grade against grade alone (`mtgban.Arbit`).
Its other sections regrade a price where the reference lists no copy in the
row's condition.

On Global the section's spread floor is below the page's: 50% where the
page's is 200%, or 25% with `AnySpread`, where the page's is 50%. A median
is harder to beat threefold than one listing, so at the page's floor the
section kept a handful of rows for most stores, and most rows the lower
floor adds still sell above the store's price after fees, by the newest
sale, nearly as often as those above the page's floor.

On Global sealed the section's spread starts from 25% rather than the
page's 10%, a default the reader can lower: under 25% the store's price is
mostly within selling fees of the newest unopened sale.

The choices below were backtested on the stores' Magic prices, pricing each
card without its newest order and checking the rows against that order:

- **The median** over the average, which one stray sale moves though the two
  do about as well. A lower percentile lists fewer cards and loses less, and a
  higher one lists far more: at the 90th the rows lose money as a whole.
- **No ceiling at the marketplace's cheapest listing.** Holding the price to it
  lists half as many cards and loses much less often, mostly by leaving out
  cards whose price has dropped since the sales. A row here can be one of
  those, so its newest sales are worth a look.
- **Only a median of the last 90 days**, and of `medianMin` orders, 5, or
  more. A busy card's 20 can span a few days. The median moves little with any
  of these.

On Magic the median is over the newest 20 orders of both marketplaces
together (ADR-0018). Predicting each English single's newest sale from the
earlier ones, on 2026-12-23:

- **One median over both**, not one each. From $3 up Mana Pool's median is
  within 2% of the other's, and the merged one predicts either marketplace's
  next sale as well as its own does or nearly so, while 9% more cards and
  grades have one. Against the stores' prices at a 50% spread it lists 5%
  fewer rows, and more of them cover a 15% fee: 90% against 89% at the
  default marketplace's newest sale, 84% against 80% at Mana Pool's.
- **None under `medianSalesFloor`**, in every game. Under $3 merging
  predicts the next sale a little worse, and under $1 much worse, as the two
  marketplaces' prices part.

## Why not the most-searched cards first

The ticket suggested filling in the most-searched cards first. One pass
builds every card in about a minute, the first table's total, once a day
when the newspaper adds a sale day, so there is nothing to put first.
