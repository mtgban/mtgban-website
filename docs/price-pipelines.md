# Search and the price API: one pipeline, two outputs

`search.go`/`searchfilter.go` (the website's results) and `api_banprice.go`
(the price API) walk the same seller and vendor data. They share the
mechanics, so for the same card and store both report the same prices; each
keeps its own output shape.

## How a request flows

| Stage | Search (website) | Price API |
|---|---|---|
| Card set | query -> uuids (`searchAndFilter`) | edition or hash -> uuids through the same resolution; a full dump has no query |
| Store eligibility | `shouldSkipStoreNG` over the query's store filters, blocklists injected as negated filters | `apiEnabledStores`, sig-derived; both sides go through `storeEligible` |
| Card eligibility | `applyCardFilter` (edition, finish, ...) | the same, through `apiSearchConfig`; full dumps through `EntryRule` |
| Extraction | one `SearchEntry` per entry, bucketed by condition | entries aggregated straight into `BanPrice` (`processEntry`), a filtered request looking up its cards, a full dump walking every record |

Both assume records are sorted best-price-first per condition, so "search's
top row per condition" and "the API's `Conditions[cond]`" are the same
number. The parity tests in `api_banprice_test.go` pin that.

## The rules both sides follow

- **Finish.** One predicate (`cardFilterFinish`) everywhere: sealed counts as
  nonfoil, a foil-etched card matches both foil and etched, and an unknown
  finish value matches nothing (`TestFinishPredicateParity`).
- **Blocklists.** An explicit store list overrides the blocklists; otherwise
  the blocklists exclude. `storeEligible` encodes it: ALL_ACCESS builds a
  list per side at runtime, the sellers from the retail blocklist and the
  vendors from the buylist one, DEV_ACCESS sees everything, an explicit
  list bypasses them (`TestStoreEligible`, `TestApiEnabledStores`,
  `TestGetDefaultBlocklists`).
- **Zero prices.** A zero-priced listing is ignored: the base price is the
  first nonzero entry, and zero entries add no condition or quantity
  (`TestZeroPricedListings`).
- **Poor condition.** Both export every condition. Hiding PO when NM and SP
  are listed is a display rule of the desktop page (`search.css`,
  `.cond-PO` under `:has()`); mobile shows a PO pill instead.
- **Vendor quantities.** The API sums a vendor row's quantity unless the
  store is an index, where only a want-count (`PriceUnitCount`) is summed.
- **Search downloads.** `searchPrices`, behind `SearchAPI` and
  `SearchExport`, hands its parsed config to the same walks and converts the
  rows, so a query's store, entry and price filters shape the file
  (`TestSearchDownloadFilters`).

## The one place they differ

The API builds no `SearchEntry` rows: `getStorePrices` hands each store's
entries to `processEntry`, which reads only the price, condition and
quantity. A row also carries the links, icons, tooltips and listing counts
the page draws, and allocating those for every offer of a set is most of
what the request would cost. Only the search downloads, which already have
the rows, convert them, through `banPricesFromRows`.

Both sides allocate only their output because the card filters and the id
remapping are named-function switches (`applyCardFilter`, `getIDFromMode`)
rather than func values a copied `CardObject` would escape through.
