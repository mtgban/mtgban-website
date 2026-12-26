# Running Low on Arbitrage

The last section of a singles store's page on Magic's Arbitrage lists the cards
it sells under their market price that are getting scarce, for a reader with
`SearchSales`. No store buys at that price: it is what the card sells for now,
before fees and shipping. The page's filters apply as to any other section.

## The rule

A card runs low when all of these hold (`internal/salesvelocity/runninglow.go`):

- The copies listed would last under 30 days at the pace they sell. **Supply**
  shows how many. The pace is the sales velocity's, which must rest on at least
  8 orders.
- At least 15% fewer copies are listed than four weeks before. **Listed** shows
  the change. Where the newspaper has no prices of that day, one up to three days
  older stands in.
- The market price is at least $3, and has not fallen more than 3% since.
- It has fewer than 40 listings.

Nothing is listed once the copies listed or the sales are more than about three
days old.

`newRunningLowVendor` (arbit.go) then leaves out cards out for less than 120
days, promo packs, prereleases, oversized cards, 30th Anniversary Edition with
its tokens, and the World Championship Decks. Other promos stay in.

The copies counted are of every condition, and the section compares NM copies
alone, which is what the market price is of. The newspaper stores only the
cheapest listings of a cheap product, so a foil can look sold out because its
nonfoil is cheap. A printing with fewer copies than listings had some cut, and
is left out.

## What it was tested on

Weekly snapshots of every Magic single from $3 up, over most of a year. Eight
weeks after each of nine dates, the cards the rule picked were compared with
all the others by their market price:

- They beat the average on all nine dates.
- Over a third rose 20% or more in the slower half of the year and over four in
  ten in the faster one, where of all cards a twentieth and a tenth did.
- Under two in a hundred fell 15% or more, where of all cards 7 to 10 in a
  hundred did.
- The less supply left, the more of them rose. Cards with 30 to 60 days left
  still beat the average, but far fewer of them rose.

So most picks do not jump. The thresholds were chosen on the same dates, so new
ones may do a little worse. After selling fees, a copy bought at the market
price needs the rise to break even, which is why the section lists only copies
under it.

These add nothing on their own, and are not part of the rule: how fast a card
sells, sales speeding up while copies are plentiful, a price that dipped, and a
high Card Kingdom buy price. Cards new to the market mostly fall.
