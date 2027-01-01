# Loading a list into a store's cart

Neither ABU Games nor Cool Stuff Inc has a decklist or CSV import for its
buylist, and neither has a partner import like Card Kingdom's
`sellcart/partner_import`. Both have the cart call their own pages make,
and both calls take a list, as does the add Card Kingdom's deck builder
makes to its store cart. MTG Mint Card has the same kind of call, one card
at a time, and so does Manaleak, after a read of the card's page;
Hareruya has both: a form that takes a whole store
list, and one call per card for its buylist. Mana Pool's public optimizer
takes a whole list and answers with the listings to put in its cart, and
Card Trader's add takes every listing of a card a buyer could have and
fills the quantity from them. TCGplayer's add takes one seller's listing,
which its listings call names. Game Nerdz's and Vegas Singles' buylists run
on StorePass, whose page keeps the cart and prices it itself, so the loader
adds through the page's own code; Game Nerdz's store is a BigCommerce one,
filled one SKU at a time. Face to Face Games' store is a Shopify one, and its
sell cart an app of F2F's own; both take a product's variant, read off the
product's page.
Star City Games and Strike Zone have a CSV import, but no way to hand it a
list from another site. The upload page reaches all of them through one
bookmarklet, BAN-to-Cart, run on the store's page. ABU was measured
against a real account on 2026-10-07, CSI, Strike Zone and Hareruya
against a guest cart and SCG and Mint against a real account on
2026-10-09, Card Kingdom against a guest cart on 2026-10-10, and Mint's
store, Mana Pool, Manaleak and Card Trader against a guest cart on
2026-10-13, and Game Nerdz and Vegas Singles against a guest cart on
2026-10-14. Card Kingdom's builder add was measured against a guest cart
and a real account on 2026-10-25, TCGplayer against a real account and
a guest cart on 2026-10-28, and Face to Face Games against a guest cart on
2026-12-11.

## ABU: the calls

Both carts work the same way: a `POST` with the user's own token as
`Authorization: Bearer <token>` and a JSON array body.

```json
[{"item_id": "1110247", "quantity": 2}, {"item_id": "1110315", "quantity": 1}]
```

| | Buylist | Store |
|---|---|---|
| Add rows | `POST /buy-list-cart/item` | `POST /cart/item` |
| Read, empty | `GET`, `DELETE /buy-list-cart` | `GET`, `DELETE /cart` |
| Cart page | `/cartview/buylist` | `/cartview/shop` |
| Cap in ABU's browser code | 750 lines | 1,000 lines |

All paths are on `https://api.abugames.com`, and the cart pages on
`https://abugames.com`.

- `item_id` is ABU's per-condition row id, the `InstanceID` go-mtgban's
  `abugames` scraper stores on every buylist entry (`ABUGames`,
  `ABUCredit`) and every singles inventory entry (`ABUGames`, `ABUScans`,
  `ABUGraded`). Cash and credit share one buylist cart; the seller picks
  at checkout. Sealed entries carry no `InstanceID`, so sealed product
  cannot be loaded this way yet.
- ABU's site also sends prices, a title and a `ptype`. None of them are
  needed: ABU prices each row from its own catalog.
- Quantity 0 removes a row.
- Both carts answer 401 to a request with no token, an empty one or a
  made-up one, so nothing can be loaded without a token ABU issued.
- ABU gives every visitor who is not logged in a guest token, in the same
  `localStorage` key. With it the store cart loads normally, but the
  buylist cart answers 500 with a raw database error, since a buylist
  cart needs an account.
- A guest's store cart does not follow the user when they log in: rows
  loaded before logging in are gone afterwards. The user logs in first.
- CORS allows any origin for `POST` with `authorization` and
  `content-type`, but the token sits in `localStorage` on abugames.com,
  where no mtgban page can read it. It lasts a year.
- Both carts expire after 60 minutes of inactivity.

| Sent | Buylist | Store |
|---|---|---|
| many rows in one request | 500 rows in 5.4 s | 100 rows in about 100 s |
| more lines than ABU's browser cap | accepted (854) | not tested |
| a card already in the cart | quantity replaced | quantity replaced |
| the same id twice in one request | the first one kept | the first one kept |
| more than ABU has or wants | accepted as sent | trimmed to stock |
| a row ABU has none of | accepted, counted in the total | skipped, rest of the list kept |
| an id that does not exist | 422, stops part-way | 422, stops part-way |

A 422 keeps the rows before the bad id and drops the rows after it, and
does not say which id failed: its message is literally
`Item %d does not exist`.

The store side checks stock row by row, at about a second a row, so a
1,000-line list takes over a quarter of an hour.

## CSI: the call

CSI's sell list page adds a row with a form `POST` to
`https://www.coolstuffinc.com/ajax_buylist.php`, and the same call takes
many rows at once:

```
ajaxtype=addtocart
ajaxdata=uid_3813340qty_1||uid_3813344qty_2||
```

- `uid` is the sell list row's `PPQID`, one printing and finish. CSI buys
  NM only: its Magic sell list holds "Near Mint" and "Foil Near Mint"
  rows, plus sealed "New" rows. go-mtgban's `coolstuffinc` scraper stores
  the `PPQID` as `InstanceID` on every buylist entry (`CSI`,
  `CSISealed`), the graded entries it derives from a row included.
- The cart is the browser's, kept by CSI's cookies, guests included. No
  token is involved, but the cookies carry no SameSite attribute and the
  call sends no CORS headers, so only a page on coolstuffinc.com can
  reach the cart.
- The cart page is `/buylist_cart.php`, and keeps a `#` fragment even
  with an empty cart. Its form names one field per row, `bl_q[<PPQID>]`,
  which is how the bookmarklet reads the cart back, with its quantity, so
  that a card already in the cart gets only what the list adds to it.
  `/buylist_cart.php?pa=clean` empties it.
- Two tabs loading at once would each add the difference from the same
  read, so a load of either CSI cart holds `ban-to-cart-csi`, a
  `navigator.locks` lock CSI's tabs share, from its first read of the
  cart to its last. A browser without locks, or one that refuses the
  request, loads unlocked.
- A sell order needs $10 or more in the cart before CSI takes it.

| Sent | Result |
|---|---|
| many rows in one request | 300 rows in 11 s |
| a card already in the cart | quantity added to |
| an id CSI does not buy | skipped quietly, rest of the list kept |
| more than CSI wants | trimmed to CSI's own limit |

### CSI's store cart

CSI's store adds rows to its cart in one call, keyed by product and row:
each offer row of a product, one per condition and finish, carries its row
id on its Add to Cart button (`data-atc="atc[434190][10753983]"`).

```
POST /ajax_cart_qty_add.php   atc[434190][10753983]=1&atc[434190][10753986]=2&referrer=
GET  /main_view_cart.php      cartQty[<row id>] per row
GET  /main_view_cart.php?action=delete-<row id>
```

- go-mtgban's `coolstuffinc` scraper stores the product id as
  `OriginalID` and the row id as `InstanceID`, and `csiCartID` names a row
  `<product id>-<row id>`. The row id decides what lands; the product id
  only has to be non-zero.
- The add takes many rows at once, adds to a row already in the cart, trims
  to the stock and skips a row CSI does not sell. So the bookmarklet adds
  the difference for a row already there, and deletes and adds again a row
  the list wants fewer of.
- go-mtgban folds two offers of one card in the same grade and at the same
  price into one entry, keeping the first row's id, so such an entry's
  stock could span two rows and a large quantity come up short. No such
  entry was among 3,944 offers of five etched-heavy sets on 2026-10-10.

| Sent | Result |
|---|---|
| one add of 40 rows | 3.6 s, all 40 |
| a row already in the cart | added to |
| above the stock | trimmed to it |
| a delete | 0.34 s |

## Mint: the calls

Mint's buylist cart page sets a row's quantity with a `GET`, and the same
call adds a card not yet in the cart:

```
https://www.mtgmintcard.com/ajax_index.php?ajax_main_page=ajax_buylist_cart_detail
    &action=update_buy_list_product&buylist_cart_product_id=8137&buylist_cart_product_qty=2
```

- The id is Mint's `products_id`, one printing and finish, which its feed
  carries as `Id` and go-mtgban's `mintcard` scraper stores as
  `InstanceID`. Mint's feed prices no foil on the buylist, though its
  buylist page buys foils, so those cannot be loaded.
- The cart is kept by Mint's `zenid` session cookie, guests included, so
  only a page on mtgmintcard.com can reach it.
- The call takes one id: given two, Mint keeps the last. The Sell buttons'
  own call (`ajax_buylist_cart`, `action=sell_now`) takes one id as well,
  and adds to a row's quantity instead of setting it.
- The cart page is `/buylist-cart`, with one `multiple_quantity_<id>`
  picker per row, which is how the bookmarklet reads the cart back.
- A product id can name a row on both sides (8137 is a store product and
  a buylist id), so the loader stops before sending anything when the
  link's `side=retail` and the cart page disagree.

| Sent | Result |
|---|---|
| one row per call | 10 calls in 10.4 s |
| a card already in the cart | quantity replaced |
| more than Mint wants | trimmed to Mint's own limit |
| an id Mint does not buy, or a store-only id | skipped quietly, 200 |
| quantity 0 | row removed |

### Mint's store cart

The store's quantity picker, on every product page, makes the same call
to its own page, and it adds a card not yet in the cart too:

```
https://www.mtgmintcard.com/ajax_index.php?ajax_main_page=ajax_shopping_cart
    &action=update_product&shopping_cart_product_id=304456&shopping_cart_product_qty=2
```

- Each condition and finish of a card is its own `products_id`, which the
  feed lists apart and the scraper stores as each inventory entry's
  `InstanceID`, so a row goes in the condition it was priced at.
- The cart page is `/shopping-cart`, with the same `multiple_quantity_<id>`
  picker per row as the buylist cart's.
- The feed's quantity is not Mint's stock: it tops out at 8, which most
  rows report, and cards it listed at 8 took 10 and 24 when asked for 999.

| Sent | Result |
|---|---|
| one row per call | 3 calls in 1.3 s |
| a card already in the cart | quantity replaced |
| more than Mint has | trimmed to the most the cart's picker offers |
| an id out of stock, buylist-only or unknown | skipped quietly, 200 |
| quantity 0 | row removed |

## Mana Pool: the optimizer

Mana Pool's cart holds sellers' listings, not products, so a list goes
through its public optimizer first, the call its own Optimize button
makes (`/api/docs/v1` has it):

```
POST https://manapool.com/api/v1/buyer/optimizer
{"model": "lowest_price", "cart": [{"type": "product", "product_type": "mtg_single",
  "product_ids": ["088072ea-66c7-4ef2-86a2-fd90055698a8"], "quantity_requested": 2}]}
```

- The id is the `product_id` of Mana Pool's variants feed, one card,
  condition, finish and language, which go-mtgban's `manapool` scraper
  stores as `InstanceID` on each singles row. Sealed and the index split
  carry none: the optimizer needs to be told a product's type.
- A graded slab is one seller's copy, with a `product_id` of its own that the
  optimizer answers 409 `no_candidates` for (measured 2026-12-23), so the
  `MPGraded` split gets no button.
- It answers a guest too, with `{"cart": [{"inventory_id", "quantity_selected"}]}`,
  the cheapest listings that fill each line, in 0.34 s for two lines.
  A filled answer is `application/x-ndjson`: one better solution per line
  while the optimizer works, two over 2 s for 68 cards, 6 s for 200. The
  loader reads the stream as it comes, keeps the last solution, and shows
  its total in the banner; read as one JSON document, a list of more than
  a few dozen cards failed on its second line ("refused the list (200)").
  From outside the site, without its cookies, the call answers 401.
- A line it cannot fill fails the whole call with a 409 whose `details`
  name each such line by `item.index`, with `total_available`. The loader
  asks again with those lines cut to what Mana Pool has, or without them.
  The optimizer takes at most 2,000 lines a call.
- The cart is the browser's `manapool-cart` in `localStorage`, version 5:
  `cart.entries` of `{inventoryId, quantitySelected, source,
  optimizerTouched}` and a `changes` queue of `[inventoryId, delta,
  source, optimizerTouched]`, from which Mana Pool syncs a signed-in
  user's cart. The loader adds each listing to both, as Mana Pool's own
  add does, reading the cart again just before it writes, and reloads the
  page; a cart in another version is left alone. The optimizer is not told
  what the cart holds, so a load adds to it rather than setting it, and
  the report says so.
- The mass entry the "Mass entry at Mana Pool" button opens
  (`/add-deck?deck=<base64 list>`) matches names, set and number only: a
  line for the Oath of the Gatewatch promo in LP foil came back as a 15¢
  near mint nonfoil Foundations copy.

## Manaleak: the forms

Manaleak sells each condition of a card as an option of one product, and
buys it under the same product:

```
POST /index.php?route=checkout/cart/add   product_id=7090  quantity=2         option[7090]=35446
POST /index.php?route=buylist/cart/add    product_id=7090  buylist_quantity=2 option[7090]=35446
```

- The id is the `product_id` every listing row's link carries, which
  go-mtgban's `manaleak` scraper stores as `InstanceID` on both sides.
  The buylist prices Near Mint only, so a buylist row is the product id
  and goes in as Near Mint. The store prices each grade the page stocks,
  so a store row is `<product id>-<grade>` (`7090-SP`).
- The option's field and value differ per product (`option[165360]=824434`
  on 178453), so the loader reads each card's page once for its grade
  options, by name: "Mint/Near Mint", "Light Play", "Played", "Heavy
  Play" and "Damaged" for NM, SP, MP, HP and PO, and in the store for each
  one's "Qty:" too. That HTML breaks lines inside a tag. A row whose grade
  has no option is left out.
- Both adds refuse a line with no option ("Card Condition required!").
- The carts are kept by Manaleak's session cookie, guests included. Each
  cart page (`route=checkout/cart`, `route=buylist/cart`) lists a
  `quantity[<product id>:<base64 options>:]` field per line, the options
  PHP-serialized (`a:1:{i:7090;s:5:"35446";}`); posting those fields to
  the page sets the quantities, and `&remove=<key>` drops a line.
- A product id names a row on both sides, so the loader stops before
  sending anything when the link's `side=retail` and the cart page
  disagree.
- An add adds to a line, so a load holds `ban-to-cart-ml`, a lock
  Manaleak's tabs share, as CSI's does, and counts a card as loaded only
  when its line in the row's grade is in the cart.

| Sent | Result |
|---|---|
| an add | 0.17 to 0.46 s, the page read about as long |
| a card already in the cart | quantity added to, so the loader sets it through the cart form instead |
| more than the store has | kept, marked *** at checkout, so the loader trims to the page's "Qty:" |
| an out of stock card | left out by the loader |

## Game Nerdz and Vegas Singles: StorePass buylists

Both buylists run on StorePass (`store.storepass.co`). The buylist page,
`/retailer/buylist`, keeps the cart in its own state, prices each line from
the store's settings (a discount per condition, a quantity limit, native
offers), and saves the whole cart under the session its cookie names:

```
GET  /saas/buylist-session?session_id=<cookie>&store_id=<store>
POST /saas/buylist-session?store_id=<store>      {"sessionId", "cartProducts", "posSessionId"}
GET  /saas/search?mongo=true&store_id=<store>&product_id=152060&condition=NM
```

- The cookie is `bga-buylist-cart-<store id>`: `OvpVz0pNlL` for Game
  Nerdz, `d4lDsS3ZNf` for Vegas Singles. The session is read with
  `session_id`; asked as `sessionId` instead, the service answered with
  another visitor's cart, so the parameter is pinned by a test.
- A row names `<product id>-<variant id>` (`storePassCartID`), the
  `OriginalID` and `InstanceID` go-mtgban's `gamenerdz` and `vegassingles`
  scrapers store. Game Nerdz prices one variant per printing; Vegas Singles
  one per condition, named for it ("Near Mint", "Lightly Played").
- Copying the page's pricing would drift from it, so the loader finds the
  page's cart component through React's fiber on a node of the page and
  calls its own `didAddToCart(product, quantity, condition)` with the
  product as the page's own search answers it: the variant's title for a
  store pricing each condition (`condition_type` `per-product`), the
  product's own condition otherwise. A card already in the cart gets the
  difference, so the cart ends at the list's quantity, and the store's
  limit holds (8 a card at Game Nerdz, 100 at Vegas Singles).
- The loader reads the saved cart into the page first, so a load in
  another tab is kept, and holds `ban-to-cart-<store id>` while it loads,
  then saves the cart as the page does and reloads the page.
- A page whose cart component is not found loads nothing, and says the
  page has changed.

| Sent | Result |
|---|---|
| 3 of a card the cart held 1 of | 3, then 1 and 0 on later loads, each saved |
| 2 NM and 1 LP of one Vegas Singles card | two lines, $18.65 and $15.85 |
| 9 more of a card held at 2 at Game Nerdz | 8, its limit |
| a product id the store does not list | left out |

## Game Nerdz's store

Game Nerdz's store is BigCommerce, its cart kept by the store's cookies,
guests included:

```
GET    /cart.php?action=add&sku=MTG-3ED-155-KGVDX6L40M&qty=2
GET    /api/storefront/carts?include=lineItems.physicalItems.options
PUT    /api/storefront/carts/<cart>/items/<line>   {"lineItem": {"productId", "quantity"}}
```

- The SKU is each store row's `InstanceID`. 319 of 36,998 Magic SKUs hold
  a ★, /, comma, space, parenthesis, † or colon, so the loader takes any
  SKU, escaped in the add link; one of each of a ★ with `(LP)`, a / and a
  comma with a space was measured against a guest cart and added.
- The add refuses a quantity above the stock outright, answering with the
  product's page, whose `available_to_sell` the loader adds again at; a
  card already in the cart is set through the storefront API.

| Sent | Result |
|---|---|
| an add | 1.2 s |
| 3 or 50 of a card with 2 in stock | refused, then 2 added, 3.4 s in all |
| an unknown SKU | nothing added |
| a PUT / DELETE of a line | quantity set / line removed, the cart with its last |

## Card Trader: the listings at load time

A Card Trader listing sells between scrapes, so the listing BAN saw is
often gone when the list loads. The loader reads the card's live listings
instead, in the storefront BAN priced it in, and hands Card Trader's add
every one at or under BAN's price:

```
POST /<locale>/cards/16310/filter.json?currency=EUR
                                         q[terms][properties_hash.mtg_language.keyword][]=en
                                         q[terms][properties_hash.condition.keyword][]=Near Mint
                                         q[term][user.can_sell_via_hub]=true
POST /<locale>/cart/add.json?quantity=3&product_ids[]=387303611&product_ids[]=448276463&future_order=1
```

- A row names `<blueprint>-<grade>-<price cents><currency>-<split>-
  <properties>` (`ctCartID`), from what go-mtgban's `cardtrader` scraper
  keeps of the cheapest listing: the blueprint as `OriginalID`, and
  `PriceCents`, `PriceCurrency` and `Properties` in its `CustomFields`. The
  split is `m` for Card Trader, `z` for Zero and `d` for 1-Day Ready.
- `Properties` are the `properties_hash` keys that tell one game's
  listings of a blueprint apart beside the condition, as a query,
  base64url in the id so any value fits: `mtg_language=en&mtg_foil=` for
  Magic, `<game>_language` and `<game>_foil` for Lorcana, Riftbound and
  One Piece, `fab_foil_new` and `first_edition` for Flesh and Blood,
  `pokemon_reverse` and `first_edition` for Pokemon, `first_edition` for
  Yu-Gi-Oh, and the language alone for Gundam, whose
  blueprint is the printing. A flag off is empty, and a listing matches
  where each key reads the same, a flag missing or false as empty (One
  Piece leaves `onepiece_foil` out when off).
- The card page answers 100 listings at most, cheapest first: 100 of a
  Lorcana card's 1,705 English Zero ones, none of them foil. So what can
  be filtered goes along: each property set (a flag on as a term, a value
  as a keyword) and the grade's condition names, but for Poor, which
  go-mtgban also reads off a signed or stamped copy. Near Mint foil of
  that card then answers whole, 19 listings.
- `currency` on the card page's call sets the currency of each listing's
  `price`, without touching the one the visitor chose. Asked for the row's
  own, `price.cents` is the price the API quotes, whatever the seller's
  currency or the page's locale. The listing's other price fields are in
  the seller's currency (`price_currency`), and `price` without the
  parameter in the visitor's, so neither compares with a row's.
- `user.can_sell_via_hub` picks Zero's sellers or the others; the 1-Day
  Ready groups come apart, as `odr_product_groups`, each naming its
  listings in `all_ids`. The loader leaves out the listings go-mtgban does:
  altered, graded, on vacation, a description naming "ita" or "mix", and
  for the storefront without Zero, private sellers in GB, ES and CH; it
  reads a signed listing, or one whose description names signed, inked,
  stamp, poor or water, as Poor.
- The add answers with how many copies it added
  (`delta_changed_quantity`), spread over the listings it is given, and
  the whole cart. It is not told what the cart holds, so a load adds to it,
  and two tabs take turns on `ban-to-cart-ct`. `future_order=1` is what the
  card page's own buttons send.
- Card Trader limits both calls, with no `Retry-After` on either 429. Its
  own app refuses the listings read after 60 in about a minute
  (`{"error":"Too many requests"}`), and Cloudflare the add after about
  one a second for half a minute (a "Just a moment..." page). Both lift by
  themselves within two minutes. So the loader starts its reads 1.2 s
  apart, each add right after its read, and waits out a 429, doubling
  its wait each time.
- A call still refused after that, or for another reason, stops the load
  partway. The report says what was added before it, and the fragment
  keeps only the rows from the refused one on, so clicking the loader
  again on the same page adds the rest and nothing twice; BAN's button
  would open the whole list again.
- The cart is kept by Card Trader's session cookie, guests included; the
  page's `csrf-token` goes with each call as `X-CSRF-Token`, and
  `DELETE /<locale>/cart_items/<id>.json` removes a line.

| Sent | Result |
|---|---|
| a card's listings | 0.6 s, every Near Mint English listing of 16310 in one answer |
| 3 asked of five listings at or under 19¢ | 3 added, from two of them, in 0.75 s |
| reads back to back, two a second | 60 answered, the 61st refused with 429 |
| a read then an add per card, back to back | 34 cards added in 32 s, the 35th add refused with 429 |
| the same, reads 1.2 s apart | 338 cards in 430 s, none refused |
| `price.cents` with `currency=EUR`, of EUR, USD, CAD and GBP sellers | each the dump's `PriceCents`, to the cent |

## TCGplayer: the listings at load time

TCGplayer's cart holds sellers' listings, and its add names the seller,
which BAN's dumps do not carry. Like Card Trader's, a listing BAN saw may
be sold by load time, so the loader reads the sku's live listings, through
the call TCGplayer's product page makes, and adds them cheapest first, as
many as the row asks, every one at or under BAN's price:

```
POST https://mp-search-api.tcgplayer.com/v1/product/1828/listings
{"filters": {"term": {"sellerStatus": "Live", "channelId": 0, "productConditionId": [15955],
   "listingType": ["standard"]}, "range": {"quantity": {"gte": 1}, "price": {"lte": 0.25}},
   "exclude": {"channelExclusion": 0}}, "context": {"shippingCountry": "US", "cart": {}},
 "from": 0, "size": 50, "sort": {"field": "price", "order": "asc"}}
POST https://mpgateway.tcgplayer.com/v1/cart/<cart key>/item/add
{"sku": 15955, "sellerKey": "<the listing's>", "channelId": 0, "requestedQuantity": 1,
 "isDirect": false, "countryCode": "US"}
```

- A row names `<product>-<sku>-<price cents>-<split>` (`tcgCartID`): the
  product and sku go-mtgban's `tcgplayer` scraper stores as `OriginalID`
  and `InstanceID` on its `TCG Player` (`TCGplayer` in the other games)
  and `TCG Direct` rows, the price BAN shows, and `m` for every seller's
  listings or `d` for Direct's alone. The sku names one condition,
  printing and language. The market price, sealed and the index splits
  get no button: the first is no listing, the others name no sku.
- The listings call answers a guest too, 50 listings a page at most (100
  is a 400), filtered by the sku (`productConditionId`), the price and,
  for `d`, `direct-seller`, `directProduct` and `directInventory`.
  `listingType: standard` leaves out photo listings, whose add takes a
  key of their own. Shipping is not counted, as BAN's price leaves it out,
  and only sellers shipping to the US are asked for.
- The cart is the one named by `CK` in the `StoreCart_PRODUCTION` cookie,
  which a guest has too; with no key the loader asks for a login. An add
  adds to what the cart holds of that listing, at the listing's own price
  whatever is sent, and answers 422 `CartItemQuantityNotAvailable`,
  adding nothing, for more than the listing has left, with
  `sellerQuantityAvailable` and `itemQuantityInCart`; the loader asks
  once more for the difference, and passes over a listing with none. Direct's listings go into one TCGplayer Direct
  package, the others one package per seller, each with its shipping, so
  TCGplayer's own Optimize on the cart page may repack them cheaper.
- A load adds to the cart, so two tabs take turns on `ban-to-cart-tcg`,
  and a call refused partway leaves the rest on the page as Card Trader's
  does, the card it stopped in at what it still lacks.
- TCGplayer's partner redirector,
  `partner.tcgplayer.com/c/<code>/1830156/21018?u=<page>`, opens the
  cart with the list inside `u`, fragment and all, and the campaign tags
  added to the cart page's query. A link past about 8 KB gets a server
  error instead; a 1,000-row list after the link, outside `u`, arrives
  whole, credited the same way.

| Sent | Result |
|---|---|
| a card's listings at or under 30¢ | 10 of 154 Near Mint English listings |
| 1 copy of a seller's listing, sent at a price other than its own | added at the listing's price |
| 5 of a listing with 1 | 422, none added |
| a listing already in the cart, again | its quantity in the cart goes up by one |
| a Direct listing, `isDirect: false` | added to the Direct package anyway |
| the loader on a guest cart: 2 at or under 25¢, 2 Direct at or under 40¢, 1 at or under 1¢ | 4 copies added, $1.30, the cart at 3 packages with the copy it held; the 1¢ row left out |
| the same list through the partner redirector, the bookmark's code, an empty real account's cart | 4 copies added, $1.30, in 3 packages: Direct's, and one per seller of a single 25¢ copy; the 1¢ row left out |

## Strike Zone: the CSV import

Strike Zone buys and sells through one cart, whose Tools menu has a CSV
import that takes a whole list in one upload:

```
POST /TUser?MC=CUVC&MF=B   (multipart)
BUID=637  STORE_ID=637  CMD=Tools ...  TOOL_SELECT=CI  ACT=Do import  FILE=<csv>

#Usc Id,Inventory Name,Store Name,Buy #,Buy $,Sell #,Sell $
USCIDU-637-F-19290-285-OVN-RMS,x,Strike Zone Online,2,0,NC,0
```

- `Buy #` is the quantity sold to Strike Zone, `Sell #` the quantity bought
  from it; the other columns are ignored. The cart lists the first kind of
  row as `B-637-C-…` and the second as `S-637-C-…`.
- The import sets a card's quantity, trims it to the buylist's "Need" or to
  the stock, ignores a quantity of 0, and does nothing to a cart with no row
  yet, on either side. Uploads of 300, 1,000 and 3,000 rows took 2, 7 and
  44 s, and each loaded whole.
- The cart page lists only the first 800 rows, with no way to page on, so
  the bookmarklet reads the cart through "Export to CSV", which lists every
  row by its import id; a buylist row's name starts "Sell to us - ". An
  empty cart's export answers with the cart page instead.
- The cart is kept by Strike Zone's cookies, guests included, and the site
  is plain HTTP.

The `#Usc Id` is what the cart's "Export to CSV" writes, and no page
publishes it. go-mtgban's `strikezone` scraper computes it from the code
each row's "Sell to Us" or "Add to Cart" link carries,
`637-C-<item>-<variant>`, and stores it as `InstanceID`, one id for both
sides; its README has how. The bookmarklet only undoes the first step, a
shift of the item and variant digits by `8 9 7 2 9 1 8 9 7` (mod 10), to
find the row's plain code in the cart (`szCode`). A code of a shape
go-mtgban cannot compute the id for stays plain, and goes through its link.

The links add one copy of a card per `GET`, and the cart page's form sets
quantities, but cannot add a row:

```
http://shop.strikezoneonline.com/TUser?MC=CUVC&Buy=637-C-181059-106&MF=B&BUID=637
http://shop.strikezoneonline.com/TUser?MC=CUVC&Add=637-C-181059-106&MF=B&BUID=637

POST /TUser?MC=CUVC&MF=B
BUID=637&STORE_ID=637&0=B-637-C-181059-106&0Q=3&CMD=Update
```

The cart pages answer "Error: 8134 - too many requests", with a 200, once an
IP has made about 100 calls to them, at full speed and at one a second
alike, for 5 to 10 minutes. It applies only to the cart pages, not the
buylist pages the scraper reads.

| Sent | Result |
|---|---|
| the import, 40 buylist cards from an empty cart | 4 requests, 0.5 s, all 40 loaded |
| the import, 1,000 rows in one upload | 7 s, all 1,000 in the export, 800 on the page |
| the import, above what Strike Zone wants or has | trimmed to its "Need" or stock |
| the import, into a cart holding only the other side's rows | loaded |
| an id or code Strike Zone does not list | skipped quietly |
| one card per link | 100 calls in 11.7 s, until the limit |
| the form, quantity 0 | row removed |

## Hareruya: the forms

Hareruya keeps two carts on one site, a store cart and a buylist
("purchase") cart, both kept by its session cookie, guests included, and
both keyed by a `product_class_id`. A store lot sells each condition under
its own class (Lightning Bolt [4ED], product 3833: NM 27947, SP 27948, MP
27949, HP 27950), and the buylist buys a card under one class whatever its
grade. go-mtgban's `hareruya` scraper stores the class each row's cart
button adds as `InstanceID`.

| | Store | Buylist |
|---|---|---|
| Cart page | `/en/cart` | `/ja/purchase/cart` |
| Add one card | `POST /en/cart/add` | `POST /ja/purchase/add` |
| Set quantities | `POST /en/cart/update` | `POST /ja/purchase/update` |
| Most of one card | the stock | 20; more answers 400 `overlimit` |

```
POST /en/cart/add          product_class_id=27947&quantity=2
POST /en/cart/update       qty[27947]=1&qty[27948]=2&qty[436375]=1
```

- An add takes one class (two answer 500) and adds to the quantity
  already in the cart. A class the store does not sell or buy, or a
  quantity of 0, is skipped quietly. The store's add answers with the whole
  cart as JSON.
- The store's update form sets each quantity it names, trimmed to the
  stock, adds a class not yet in the cart, and removes one set to 0, so
  one request takes a whole list. The buylist's form sets and removes, but
  adds nothing, so new cards go through its add. Its page carries a CSRF
  token for the form, which the form does not need.

| Sent | Result |
|---|---|
| the store form, 600 classes from the published dump | 7.4 s, 596 loaded, 4 sold since |
| the store form, 200 classes | 2.9 s, 197 loaded, 3 sold since |
| the store form, above the stock | trimmed to the stock |
| the buylist add, 100 cards one after another | 30 s, all 100, no limit met |
| the buylist add, above 20 | 400 `overlimit` |

## Card Kingdom: the store cart

Card Kingdom's buylist already takes a whole list through
`sellcart/partner_import`. Its store has no such import: its deck builder
(`/builder`, where the upload page's other CK button posts the names) is a
search, and the user picks each printing there. The form the builder's
results then post, though, takes any number of cards by product id and
grade, and the store cart's own add takes one:

```
POST /api/builder/addMultiple   qty[10190][EX]=2&available[10190][EX]=2&dest=/cart
POST /api/cart/add              {"product_id": 10190, "style": "EX", "quantity": 2}
GET  /api/cart                  {"lineitems": [{"product_id": 10190, "style": "EX", "qty": 2}, ...]}
```

- The product id is the printing's CK id, which go-mtgban's `cardkingdom`
  scraper stores as `OriginalID`. The style is CK's name for the grade: NM,
  EX, VG or G for our NM, SP, MP and HP. `ckCartID` builds a row as
  `<product id>-<style>`, for the `CK` split alone: sealed rows carry no CK
  id, and a graded slab's add was never measured, so `CKSealed` and
  `CKGraded` splits get no button.
- The builder's add sets each quantity it is sent and answers with a
  redirect to the cart page. It skips, without a word, a card asked above
  the stock, one asked above the `available` count sent beside it, and a
  product CK does not have; a card sent with no `available` count is
  skipped too, and a quantity of 0 removes nothing. The bookmarklet sends
  the quantity as the count, reads the cart back, and sends each card left
  short through the cart's own add.
- The cart's own add sets the quantity, and 0 removes the row. Above the
  stock it answers 400 `MaxQuantityExceeded` with how many there are, and
  the bookmarklet sends the card again at that. A product it does not have
  answers 200 with a message.
- The cart is kept by CK's cookies, guests included. No token is needed.
- On 2026-10-10 a load through the cart's own add logged a signed-in user
  out. On a signed-in Chrome account on 2026-10-25 nothing did: opening the
  cart link with the partner query, from BAN or not, reading the cart, the
  builder's add, ten of the cart's own adds back to back, and the old
  loader's whole run and reload. Firefox was not tried, and the builder's
  add still falls back to the cart's own add, so a repeat report starts
  with a signed-in Firefox load, its network panel open, to find the
  response that ends the session.

| Sent | Result |
|---|---|
| 300 cards from the published dump in one builder add | 18 s, all 300 at the asked quantity |
| 4 cards in one builder add | 1 s |
| 30 cards from the published dump through the cart's own add, across the four grades | 38 s, all 30 at the asked quantity |
| a cart add | 0.4 to 2.5 s |
| two cards in one cart add body | 422 |

## Card Kingdom: the buylist import

`sellcart/partner_import` takes `{"contents": [{"id": ..., "qty": ...}, ...]}`,
each id the printing's product id, the same for every condition: Card Kingdom
grades what arrives.

- A product named twice keeps one line, the first, and drops the others. An
  arbitrage list loaded in November 2026 asked 20 and 8 copies of one card
  (limit 100) and got 20, 4 and 1 of another (limit 25) and got 4, and 1 and
  3 of a third (limit 3) and got 1. `js/load-lists.js` adds a product's rows
  up.
- The limit (`qty_buying`) is the product's, not a condition's. go-mtgban
  repeats it on each grade, under one `InstanceID`.

## Face to Face Games: the store and sell carts

F2F's store is Shopify, its cart kept by Shopify's cookies; its sell cart
is kept by F2F's own app under an id the sell pages store in
`localStorage` as `sell_cart_object_id`. Guests have both.

```
GET  /products/<handle>.js         {"variants": [{"id": 51731284033908, "title": "NM"}, ...]}
GET  /cart.js                      {"items": [{"variant_id", "key", "quantity", "handle", "variant_title"}]}
POST /cart/add.js                  {"items": [{"id": 51731284033908, "quantity": 2}]}
POST /cart/change.js               {"id": "<line key>", "quantity": 1}
POST /apps/f2f-omas/graphql        buyOrderCart(id), buyOrderCartCreate, buyOrderCartUpdateLineItem
```

- A product sells and buys each grade as a variant titled NM, PL or HP,
  the same variant ids on both sides. go-mtgban's `facetofacegames` scraper
  stores no variant, but its link is the product's,
  `/products/<handle>/<partner>`, so `f2fCartID` names a row
  `<handle>-<variant>`, PL for the SP or MP the scraper files Played at,
  and the loader reads the product's variants once per handle. Rows
  without a link (every game but Magic's singles today) and sealed stay
  out.
- The store's add trims to the stock, answering 422 with how many it
  added, or that the cart already holds them all; a sold-out variant
  answers 422 too. Shopify's `update.js` sets any quantity without looking
  at the stock, so the loader adds the difference for a held line and
  lowers one through `change.js`.
- The sell cart's update sets each line it is sent, adds one not in the
  cart, and takes many lines at once; a variant that does not exist fails
  the whole call. F2F's page stops a sell cart at 200 lines. With no id,
  the cart query answers the signed-in user's own cart, or none for a
  guest, as it does for an id it no longer knows; the loader then creates
  one and stores its id where the page looks.
- Its checkout asks a guest to sign in. Whether the guest cart follows the
  login was not measured.
- Any page opened with `?dt_id=<id>` sets the `dt_id` cookie that credits
  the visit, the cart page included, so `cartAffiliates` adds that query.
- Shopify answered 429 after seven calls in a few seconds from a script
  without the browser's cookies, then Cloudflare's challenge; the loader
  waits out a 429, doubling its wait each time.

| Sent | Result |
|---|---|
| 5 store rows, one trimmed, one sold out, one gone | 3.3 s, 2 lines |
| 3 sell rows, one gone, then one set again | 1.6 s, 2 lines |

## 401 Games: the store and sell carts

401's store, `store.401games.ca`, is Shopify, its cart kept by Shopify's
cookies. Its sell page, `buylist.401games.ca`, keeps the sell cart in
`localStorage` as `buylist.cart`, and its pricing call answers the lines
it buys. Guests have both.

```
POST /api/2025-01/graphql.json     nodes(ids: ["gid://shopify/Product/<id>"]) { ... on Product { id variants { nodes { id sku } } } }
GET  /cart.js                      {"items": [{"product_id", "sku", "variant_id", "key", "quantity"}]}
POST /cart/add.js                  {"items": [{"id": 40172962250939, "quantity": 2}]}
POST /cart/change.js               {"id": "<line key>", "quantity": 1}
POST buylist /api/cart             {"lines": [{"product_id": 6809245319355, "condition": "NM", "qty": 2}]}
                                   -> {"lines": [{..., "unit_cash", "unit_credit", "title", "sku"}], "dropped": [...]}
```

- go-mtgban's `games401` scraper stores a store row's product id and the
  sku of its grade's variant, but not the variant, so a store row goes by
  `<product id>-<sku>`, the pair `csiCartID` builds. The storefront's API
  answers the variants of every product in a chunk in one call, with no
  token, and `null` for a product 401 no longer lists. Rows of sealed and
  graded splits stay out.
- The store's add trims to the stock, answering 422 with how many it
  added; a sold-out variant answers 422 too. The loader adds the
  difference for a held line and lowers one through `change.js`, as on
  F2F, holding `ban-to-cart-401-shop` so that two tabs do not each add
  the same difference.
- A sell row goes by `<product id>-<grade>`, NM on every game. The page
  adds a card without calling 401; its checkout reprices the saved lines
  through `/api/cart`, which drops a card or grade 401 does not buy. The
  loader prices each chunk through the same call and saves the lines it
  answers the way the page saves a line it priced, a held line in place.
  The page stops a cart at 1,000 lines and a line at 1,000 cards, and
  submitting needs a Turnstile check the loader never reaches.
- The sell cart button opens the checkout page, which reprices and shows
  the cart once the loader reloads it.

| Sent | Result |
|---|---|
| 5 store rows, one trimmed, one sold out, one gone, then one set lower | 2 lines, then the line set |
| 4 sell rows, one in a grade not bought, one gone, then one set and one added | 2 lines, then 3 in order |

## SCG: the CSV import

SCG's sell site, `https://sellyourcards.starcitygames.com`, adds one card
per call (`POST /api/cartAddNamedItem`, keyed by `bc_variant_id`) and
answers 500 unless the call carries the card's prices. The CSV import its
uploads page offers takes the whole list and prices it itself:

- `POST /api/CSV2/upload`, multipart: the file, `fileFormatId=1` ("Star
  City Games Export"), and the defaults for rows it cannot read, the same
  fields the site's own form sends. The answer names a `fileId`.
- SCG matches a row on its SKU alone, so a file of `quantity,productid`
  is enough. The SKU names the condition, and is the `InstanceID`
  go-mtgban's `starcitygames` scraper stores on every buylist entry.
- `/mtg/uploads/<fileId>` is SCG's review of the file: the rows it matched,
  split into its sell list and bulk list, and the rows it could not match,
  for the user to fix. Its own "Add to Sell Cart" button fills the cart.
  An upload stays in the user's upload history for 5 days; nothing deletes
  it sooner.
- The site needs a login, and its calls carry the session cookie and the
  `XSRF-TOKEN` cookie back as an `X-XSRF-TOKEN` header. An upload without
  a login answers 401.

## What the site does

Each store split the upload optimizer lists gets a "Load at" button where
the store's cart can take it: ABU's, CSI's, Strike Zone's, Hareruya's,
Mint's, Manaleak's, Game Nerdz's, Face to Face Games' and 401 Games' buylist and store splits, Mana Pool's
store split, Card Trader's store splits, TCGplayer's listings and
Direct splits, Card Kingdom's store split,
and SCG's and Vegas Singles' buylist splits. CSI's and Card Kingdom's store
buttons sit beside their deck builder buttons, and Mana Pool's beside its
mass entry button, all of which post only names; TCGplayer's sits beside
its mass entry, which posts product ids with no condition or finish. SCG's store side and
CK's buylist already have their own imports. The arbit and reverse pages give
each section the same buttons: "Load at" for the store it buys from and
"Load buylist at" for the store it sells to, each row in the condition the
store sells it in (`cartLoadForArbit`). Mint's feed caps its stock at
8 and Card Trader's and TCGplayer Direct's are gone by load time
(`cartAsksMost`), so their store buttons ask for what the buylist takes,
or `cartMostQuantity` where the buylist names no amount, and the store trims
it to what it
has, Card Trader and Direct to the listings at or under BAN's price; the link carries those quantities
(`data-load-qtys`) for the rows left ticked. Mana Pool's feed gives no
stock either, but its button asks for the row's quantity, as other stores'
do: the optimizer fills a line from the cheapest listings up, at rising
prices, and the section's spread was worked out from the cheapest copy
alone. A Mana Pool row's quantity is 0, so in practice that is one copy a
row, the one the spread priced. TCGplayer's every-seller button asks the
same: its loader stays at or under BAN's price, but each seller ships its
own package, whose shipping a spread worked out on one copy does not
cover. An offer's limit holds for a card in
every condition together, where the conditions share an `InstanceID` and
state the same limit:
`js/load-lists.js` (`cappedRows`) fills it from the ticked rows in the order
they stand, in every list the section sends, and dims a row any of them left out,
as a `data-load-qtys` cart does sooner, its first condition asking for the
whole limit. The upload optimizer fills the limit itself (`buyLimit`,
`optimizeRow`), in the order the rows were loaded: a split lists the copies
the store takes, and the rest of the line goes to the next best store with
room, or to Not bought. A row the reader moved stays whole at its store, shows
the limit, and is held to it as on the arbit page.
The global page compares two
stores' listings and sells nowhere, so a section gets only "Load at", for
the store whose copies its rows are: the page's own store, or on sealed
the section's, as `scraperCompare` picks its seller.

- `cartLoadFor` (`cartload.go`, filled into each split's `CartLoads` by
  `UploadVars.fillCarts`) builds
  the button, and `cartRows` turns the split into `item_id:quantity`
  pairs. Each id names one condition and goes percent-encoded, so no id
  holds a separator. An id of anything but letters, digits, `_` and `-`
  is left out (`cartItemID`), as the loader would leave it, but on a
  store whose loader escapes ids where it sends them (`cartAnyIDs`, Game
  Nerdz's store alone), and the loader's report counts any pair it could
  not read.
  - A buylist row goes in as NM, and the store grades what arrives, so
    the cart quotes NM prices and reads higher than the split's total
    when the list has played cards; the panel says so. Strike Zone's
    buylist lists each grade as an offer of its own, with its own price,
    "Need" and cart id, so there a row goes in at its own grade
    (`cartGradedBuylists`). A grade with no offer stays out rather than
    taking NM's: neither the optimizer nor arbitrage prices a row there
    in a grade the store does not list.
    Sealed product carries no grade and goes in as listed. ABU lists an
    NM row for every card but prices a few at $0, which the scraper
    drops, so those cards are left out: on 2026-10-08, 24 of the 123,818
    cards ABU buys. 22 paid $0.01 to $0.03 played; the two Secret Lair
    1480 Swamps paid about $1, which looks like a pricing slip at ABU.
  - A store row uses the entry the optimizer priced it from: the one in
    the row's condition, or the store's first priced entry when the row
    names none.
  - A card the store has no entry for is left out, as `uuid2BuylistCSV`
    does for CK and SCG. Rows sharing an id are merged by adding their
    quantities, since ABU would keep only the first.
- The button opens the store's cart page, SCG's uploads page for SCG, with
  the pairs in the fragment,
  `https://abugames.com/cartview/buylist#ban=<id>:<qty>,...&v=<version>`,
  and `&side=retail` on a store split's link, since Strike Zone's two sides
  share one cart page. `&skip=<n>` counts the split's rows with no id the
  loader can take, which its report says were left out. The fragment
  survives every store's page and never reaches their servers or ours. Where
  an affiliate code is configured for the store, the page is opened the way
  the store's own links from us are (`cartAffiliates`), so the cart it fills
  is credited the same way: Card Kingdom's `partner` and `utm_*` query,
  Mint's `utm_*` query, CSI's `utm_referrer`, and SCG's and TCGplayer's
  partner redirectors, `goto.starcitygames.com/c/<code>/…?u=<page>` and
  `partner.tcgplayer.com/c/<code>/…?u=<page>`, with the fragment inside
  `u`: the redirector puts its own query before it, and a privacy tool
  that skips the redirect and opens `u` alone gets the list too. SCG's
  answers 400 past about 8,000 characters, and TCGplayer's a server error
  between 7,464 and 8,528, so a link that would run past `redirectorMax`
  (a couple of hundred rows) keeps the list after it
  instead (`throughRedirector`), where the browser carries it through the
  redirect and a tool that skips the redirect loses it.
  `js/load-lists.js` rewrites the list inside `u` as rows are unticked
  or the table is sorted, listing the ticked rows in the order shown.
- Pressing the button first shows a panel (`js/cart-prompt.js`, from the
  `cart-prompt` partial both pages share), named for the store and side
  pressed, holding the loader to drag to the bookmarks bar:
  `js/ban-to-cart.js` as a `javascript:` link (`cart_bookmarklet`),
  minified (`minifyLoader`), which keeps it under Firefox's limit of
  65,536 characters on a bookmark's URL. CI runs `tests/ban-to-cart.test.js`
  on the minified code
  as well as on the source, from the file `TestCartBookmarklet` writes to
  `BAN_TO_CART_JS`.
  `TestCartBookmarklet` fails short of that limit, so the store that takes it
  there is a decision about the loader's size rather than a surprise. It
  says to click the bookmark after the store's page loads, since nothing
  on that page can. Its Continue @ store button continues to the store, and
  "Don't show this again", kept in `localStorage`, lets later presses go
  straight there. The "?" beside the button always shows the panel, so
  the loader can be had again.

## The bookmarklet

Clicked on the page a button opened, `js/ban-to-cart.js` picks the store
from the page's host. It first checks it is the loader the site expects:
`cartLoader` stamps the start of the stripped code's hash into the
bookmarklet and onto every link (`&v=`), so a bookmark and a page from
different versions of the code touch no cart. A hash cannot tell which
side is older, so the loader asks for BAN to be reloaded and the bookmark
dragged again. An edit to a comment changes no version. A store's login
drops the fragment on its way back to the cart, so the panel says to log
in before pressing Continue, and a store page with no list, or a login the
loader finds missing, sends the user back to BAN to press the button
again.
On SCG it then uploads the list as one CSV, says what BAN left out of it,
if anything, and opens SCG's review of it.
On Card Trader it reads each card's live listings in the row's storefront,
grade, language and finish, hands every one at or under BAN's price to
Card Trader's add, says what it cut and left out, and reloads the cart;
stopped partway, it says what it added and leaves only the rest on the page.
On TCGplayer it reads each card's live listings of its sku, Direct's alone
for a Direct row, adds the cheapest at or under BAN's price one seller at a
time until it has the row's quantity, says what it cut and left out, and
reloads the cart; stopped partway, it leaves only the rest on the page.
On Mana Pool it asks the optimizer for the list, again with the cards it
has fewer of cut to that and the ones it has none of left out, adds the
listings it answers with to the cart, says what it cut and left out, and
reloads the cart.
On ABU, CSI, Mint, Manaleak, Game Nerdz, Vegas Singles, Strike Zone,
Hareruya, Card Kingdom, Face to Face Games and 401 Games it:

1. on ABU, stops unless ABU's own `isLoggedIn` flag is set, since a
   guest's buylist cart fails and a guest's store cart is lost at login;
   on Mint, stops while the page links to Mint's login page, which it
   does only for a guest, since a sell order needs an account, and
   whether a guest's store cart survives logging in was not measured;
2. reads the cart and stops at the caps ABU's, F2F's and 401's pages
   keep (each store's `maxLines`), counting
   what is already there, and says what was left out; the other stores
   have no cap;
3. sends the rows in chunks with a progress banner, each store's own
   `chunkSize`: ABU's store's small enough that each request finishes in
   under a minute, and one at a time for Mint, 0.4 to 1 s each,
   stopping before sending anything when the link's `side=retail` and
   Mint's cart page disagree; on Manaleak, each card a read of its page
   and an add, or for a card already in the cart one form setting it,
   with the same stop;
   on Strike Zone, a chunk per CSV import, under `Buy #` or, for a link that
   says `side=retail`, `Sell #`, after cards through their links until one
   stays when the cart is empty, since Strike Zone skips a card it no
   longer lists, with a plain code through its link and the cart form, and
   a "too many requests" answer waited out before the call
   is made again; on Hareruya, a chunk per store form, and on its buylist, one
   add per card the cart page does not list, at most Hareruya's limit of
   it, then one form per chunk setting every quantity, so a card the page left
   out
   still ends at the list's; it stops before sending anything when the
   link's `side=retail` and the cart page disagree; on Card Kingdom, one
   builder add per chunk, then the cart's own add for each card it
   left short, again at the stock where CK has fewer; on Face to Face
   Games, a chunk at a time, each card a read of its product's page, the
   store one add or change a card and the sell cart one update for the
   chunk, stopping at F2F's cap of sell lines; on 401 Games, a chunk of
   store rows per variant lookup, then one add or change a card, and a
   chunk of sell rows per pricing call;
4. on ABU's 422, reads the cart back and tries each row missing from it
   alone until ABU refuses one, the id it does not know, then resends the
   rest; ABU's store also leaves out rows it has none of, so the first
   missing row is not always the unknown one;
5. reads the cart once more and reports what loaded, what the store left
   out, and what did not fit, then clears the fragment and reloads the
   page.

From the banner until the report, and on SCG until the review opens, the
page asks before it is left (`beforeunload`), since leaving stops the load
with the cart half filled. Browsers ask only on a page the user has clicked
or typed in, so the banner also says to keep the tab open.

ABU's token, and the other stores' cookies, never leave the store's site.
Pasting an ABU token into mtgban would work too, since ABU's CORS is open,
but it would put a year-long credential in our page. Logging in to a
store through mtgban is not an option: we would be handling people's
passwords. Nor can mtgban post to SCG itself: SCG's session cookie is
`SameSite=Lax`, its CORS answers `*`, which a browser refuses to send
cookies to, and every call must echo SCG's `XSRF-TOKEN` cookie.

## Not tested

- Whether a 401 guest's store cart follows the user at login, a store
  cart past a few lines, and how many calls a minute 401 takes before it
  answers 429.
- Whether an F2F guest's carts follow the user at login, and how many
  calls a minute F2F takes from a browser before it answers 429.
- A signed-in StorePass buylist, whose session may follow the account, and
  a Game Nerdz store account.
- What an expired ABU token returns, presumably the same 401.
- What ABU's buylist checkout does with rows above its buy limit or rows
  it stopped buying.
- ABU store lists above 1,000 lines, and bundles, which ABU's site sends
  to `/cart/group` and `/cart/set` instead.
- Whether a CSI guest's sell cart follows the user when they log in, and
  the same for Strike Zone.
- Whether a Mint guest's store cart follows the user when they log in;
  the loader asks for the login first.
- Card Trader's cart for a signed-in user, and a card with more than 100
  listings at or under BAN's price in one grade and finish.
- Card Trader's other games live beyond a Lorcana card's listings and a
  Flesh and Blood card's `fab_foil_new` filter.
- Whether a TCGplayer guest's cart follows the user at login, and a
  shipping country other than the US.
- Mana Pool's cart for a signed-in user: whether the queued changes the
  loader adds reach the account's cart, as they do for Mana Pool's own
  adds, or the account's copy replaces them.
- Whether a Manaleak guest's carts follow the user at login, and what its
  buylist does above what it wants.
- How long Strike Zone's call limit lasts, and whether calls made while it
  holds lengthen it.
- Strike Zone codes with an item of other than five or six digits, which
  go through their links.
- Whether Hareruya's guest carts follow the user at login, and whether its
  cart pages list every row past the 597 measured; the loader sets every
  quantity through the forms, so a row a page leaves out is not doubled.
