# MTGBAN Website — Architecture & Development Specification

> How the application is built, how data flows through it, and how it is
> developed and operated. It describes the code as it stands; what changed
> and why is in the commit history and `docs/adr/`. `AGENTS.md` is the
> short form, and each `docs/` file it or this one points at has the detail
> of one feature.

## 1. Overview

MTGBAN is a multi-game trading-card-game price-aggregation website written in
Go (module `github.com/mtgban/mtgban-website`). One codebase
deploys as a separate site per game, selected by `Config.Game` (`main.go`,
`DefaultGame = "magic"`): magic is the default, and lorcana, onepiece,
yugioh, riftbound, fleshandblood, pokemon, and gundam each have
their own `.github/workflows/<game>-deploy.yml` (AGENTS.md's "Deploying a
new game" has the deploy patterns). It is a
single server binary (most of it one flat root `package main`) plus
small support packages, server-rendered Go HTML templates, and vanilla
JS/CSS with no frontend build step.

Core capabilities:

- **Search** — query retail (sellers) and buylist (vendors) prices across many
  stores with a rich query language.
- **Upload** — bulk collection valuation/optimization from CSV/XLS/XLSX,
  Google Sheets, deck links (Moxfield, ManaBox, Archidekt, CubeCobra,
  Mythic Tools, Collectr), TCGplayer collections.
- **Arbitrage / Global / Reverse** — cross-store price-gap detection.
- **Sleepers** — tiered (S–F) scoring of undervalued cards.
- **Newspaper** — daily market-mover reports backed by SQL databases.
- **Screener** — price movers over a window, from the price archive.
- **Graded** — slabs' prices, live auction lots, last sales and eBay
  listings (`/graded`).
- **Alerts** — price alerts delivered by Discord DM or mail.
- **Charts** — price history per card, from the price archive.
- **Sealed EV** — expected-value analysis of sealed products.
- **BAN Price API** — signed JSON/CSV price API for external consumers,
  with history and the newspaper's reports as add-ons.
- **Offline** — a service-worker search over a downloaded catalog and
  prices.
- **User state** — favorites, recents, preferences and backpacks synced
  across a reader's devices.
- **Discord bot** — price lookups and affiliate-link rewriting in Discord.

Key dependency: `github.com/mtgban/go-mtgban` supplies the card database
(`matcher`: UUID canonicalization, fuzzy matching, sets, sealed contents)
and the scraper abstractions (`mtgban`: `Seller`/`Vendor` interfaces,
`InventoryRecord`/`BuylistRecord` maps of UUID → price entries, `Arbit()`
/`Mismatch()` comparison helpers) for every game the site deploys, not just
Magic.

## 2. Process lifecycle

### 2.1 Startup (`main.go`)

Flags (`main()`): `-cfg` (config path, default
`$BAN_CONFIG_PATH` or `config.json`), `-port` and `-ds` (override the
config's `port` and `datastore_path`, each with a default), `-acl`
(access-table path override),
`-grants` (Patreon grants path override), `-dumps` (a local directory to
read the scraper dumps from; see §2.3), `-dev` (hot-reload templates,
relaxed auth), `-sig` (force signature checks in dev), `-noload`,
`-stores` (comma-separated stores to load at startup; see §2.3), `-nonews`,
`-alerts-send` (deliver alert DMs and mail in dev mode), and `-log`
(default `logs/`). The server has no tcgcsv flags: the ingest lives in
`github.com/mtgban/tcgcsv`.

Boot sequence (`main()`):

1. `preloadConfig()` → resolves `ConfigBucket` to a local file or `b2://`
   bucket only (an `http(s)://` config path is rejected). `loadVars()`
   parses the config and defaults `Config.Game`/`Config.Port`/
   `Config.DatastorePath`; `BAN_SECRET` seeds HMAC signing, falling back to
   `DefaultSecret` when unset in any mode (outside dev a defaulted secret
   only logs a warning). `loadCommonConfig()` (common.go) loads the
   infrastructure file first, since its bucket keys may be what the others
   are read with, then the ACL/grants table, the affiliates and the chart
   datasets (§2.4). `loadRarityBadges()` (no-op for the default game).
   Outside `-dev` a config that cannot be read, or a
   `loadCommonConfig()` error, ends the process; in `-dev` both are logged.
   `acl_path`, `patreon_grants_path` and `affiliates_path` are required;
   `infrastructure_path` and `datasets_path` may be empty.
2. `s := newSite()` (site.go) — the site the routes and jobs are bound to,
   with its palette and offline services; pure, no I/O. Then
   `Sessions = sessionstore.New(sessionHooks(s))`, the stores an admin
   publishes from an upload, and `s.loadAlertMail()`, which loads the mail
   templates, checks `mail.from` and decodes `RESEND_WEBHOOK_SECRET`; a bad
   template or address is fatal outside `-dev`.
3. `loadKeyOverrides()`, create `LogDir` and open each page's log in it
   (`openPageLogs()`, pages.go), load Google credentials,
   `openDBs()` → `PricesArchiveDB` (PostgreSQL, `timeseries` package, price
   history for charts, which the tcgcsv workflow writes too),
   `NewNewspaperDB` (PostgreSQL),
   `UserStateDB` (cross-device sync, only if `user_state_config` is set), and
   `ObservabilityDB` (usage telemetry, only if `observability_config` + an
   instance name are set, and with it, when the feature tables are ready,
   the feature counter and the script error buffer,
   `docs/feature-metrics.md`), each one's settings read from
   `Infrastructure()` (§2.4). `openDBs()` also attaches the alerts store
   (`alerts.New` on the user-state pool). The site opens no login that can
   write the newspaper database. A failure to open the
   price, user-state or newspaper database is fatal; a failure to open the
   observability database is reported and leaves that
   feature off. Then `startAccessReloadListener()` (picks up
   saves of the ACL, grants, affiliates, datasets and infrastructure files
   made by peer deployments sharing the price DB, recovering a reload that
   panics so it keeps listening; it needs `sql_config`, listens only for the
   files this config names a path for, and re-reads every one once it is
   subscribed and after a reconnect; it subscribes on a goroutine of its
   own, so a database that refuses the connection does not hold up the
   start), a first `reloadEndedLogins`, `reloadCheckpoints()`,
   `s.offline.LoadImagesManifest()`, then the production template cache
   build (`buildTemplateCache()`) — see §7.
4. `s.reloads.Start("startup", Config.DatastorePath, ...)` runs
   `s.loadDatastore(Config.DatastorePath)` in the background through the
   same single-flight tracker an admin/API reload uses (`internal/dsreload`):
   a reload requested before this finishes is queued to run once it ends
   instead of racing it (one waits at most, the latest request), and a panic
   building a snapshot is recovered instead of killing the process. At
   startup an error from the load ends the process, and the load closes
   `datastoreLoaded`, which the scraper goroutine waits on. `loadDatastore`
   opens the site's game via `matcher.Open(datastoreGame(), reader)` and hands
   the backend to `s.installDatastore()`. That builds every snapshot
   (`s.newDatastore()`, site.go), publishes backend and snapshots together in
   one `s.ds.Store()`, and starts on goroutines of their own
   `s.refreshNewspaper()`, `s.loadTCGListings()`, `s.loadRecentSales()`,
   `s.loadManaPoolSales()` on Magic's site, `s.loadGradedSales()`, `s.loadGradedPop()`, the eBay listings and auction
   lots jobs where the site has them, and, where the observability database is configured,
   `s.refreshPopularSearches()`. The tracker's
   recover does not reach them: each runs under `tracked()` (recover.go),
   which recovers it.
5. Unless `-noload` (`SkipPrices`): `s.startScraperLoad()` (load.go) opens
   the dumps bucket (`openDumpsBucket()`, or with `-dumps <dir>` a
   `simplecloud.FileBucket{Root: dir}` in its place; either is kept as
   `DataBucket` for reloads), then on a goroutine runs `loadScrapersNG()`
   on it with the stores to load (`-stores` when it names any, else
   `scraper_config.stores`), then `s.runSealedAnalysis()`,
   `warmVariantCacheIfEnabled()`, `s.offline.RefreshManifest()`.
   `loadScrapersNG()` loads `scraperLoadConcurrency` dumps at a time,
   then drops the stores already past `DropAfter` (`s.dropStaleStores`) and
   posts the loaded and failed counts. Before the set analysis the
   goroutine starts `s.refreshCKSignals()` where CK's buylist loaded, waits
   for `datastoreLoaded`, sets `s.pricesLoaded` and requests an alert
   evaluation. With `-noload`, `s.pricesLoaded` is set at once. A `-dumps`
   directory that does not exist is fatal.
6. `s.offline.StartRefresher(...)`: one goroutine that every
   runtime manifest refresh funnels through, batched to at most one per
   `refreshWindow` from the first request, each run through
   `tracked(jobOffline, …)` (recover.go), so a refresh that panics is
   reported, recorded on the `Offline refresh` job, and the loop serves the
   next one. Then `go tracked(jobCurrencyRates, s.refreshRates)()`, in
   every mode: it fetches the display currency rates
   (`mtgban.GetExchangeRates`) and publishes them in `site.rates` when
   `currency.FromFeed` accepts them. A failed fetch keeps the last good
   rates; readers see dollars until the first good one.
7. Cron jobs (`gopkg.in/robfig/cron.v2`, non-dev only, `s.startCrons()`,
   which starts what `s.scheduleCrons()` registers, jobs.go). The
   library runs each on a bare goroutine, so most are registered through
   `addJob`, which runs the job under `tracked()` (recover.go): a panic is
   reported as a request's is (§2.2), the job runs again at its next time
   rather than taking the process down, and its runs and schedule go to
   the admin dashboard's Background Jobs ("Background jobs" in §5.9).
   `s.refreshNewspaper()` is scheduled directly and tracks its parts
   as the `Newspaper cache`, `Sales velocity` and, on Magic's site,
   `Mana Pool velocity` jobs; the CK cron tracks
   itself once the site has CK; `s.offline.RequestRefresh()` and
   `checkJobHealth()` run under `recovered()` and are not jobs. Each
   job's schedule is where `scheduleCrons()` registers it:
   - `s.stashInTimeseries()` (snapshot prices to Postgres)
   - `s.runSealedAnalysis()`
   - `s.refreshNewspaper()` (salesvelocity.go):
     `s.cacheNewspaper()`, then `s.loadSalesVelocity()`, which reloads
     the copies sold per card over its window, to the newspaper's
     last complete sale day, and each card's last sale in the year before, for
     search's sales velocity row, once the newspaper adds a sale day or a
     datastore reload brings new card ids;
     retries, after a wait, a day whose load failed. On Magic's site
     `s.loadManaPoolVelocity()` then does the same for Mana Pool's, once the
     newspaper finishes a pull, and reports one that has stopped
   - `s.refreshCKSignals()` (ckbuylist.go): reloads CK's
     stock history once the newspaper has a new day, rereads the odds its
     tooltips quote (`ck-odds-v2.json.xz` beside the datastore, ckodds.go)
     once the loaded ones have aged, and rebuilds every card's
     buylist signal. Only where the site serves CK's buylist
     (`ckAvailable()`), which the prices loading tells: the cron checks it
     each hour, its row appears with the first run that has CK, and the
     scraper goroutine `startScraperLoad()` starts also runs it once the
     prices are in, on a goroutine of its own under `tracked()`
   - `s.loadTCGListings()` (tcglistings.go): reloads
     TCGplayer's sellers and copies per grade, for search's TCGplayer rows
     and the v2 price API's `available`, and TCGplayer Direct's own stock
     per grade (`direct_inventory`, the same on every listing of a grade),
     which the arbitrage, Global and reverse pages (with a tooltip dating
     it) quote as TCGDirect's quantity and the v2 price API as its
     `available`, but not search, until the day after its scrape ends,
     once the newspaper finishes a scrape, and retries a scrape day whose
     load failed, after a wait; every datastore load also runs it, which
     queries only if no day is loaded yet
   - `s.loadRunningLow()` (salesvelocity.go), on Magic's site alone: from
     the same finished scrape, the cards whose copies listed are dwindling,
     for Arbitrage's Running Low (`docs/arbit-running-low.md`)
   - `s.loadRecentSales()` (salesvelocity.go): reads the
     orders the newspaper wrote since the last load, or all of
     them on a new day or datastore, and works out each card's median,
     for search's recent sales and the Median Sales of Arbitrage and Global
     (`docs/adr/0009-recent-sales.md`)
   - `s.loadManaPoolSales()` (salesvelocity.go), on Magic's site alone: the
     same for Mana Pool's sales, an hour after, for the same two (`docs/adr/0018-mana-pool-sales.md`)
   - `s.loadGradedSales()` (salesvelocity.go): reads the
     slabs' sales the newspaper pulls, on Magic's site Mana Pool's too,
     filtered, for the Graded page's Last
     Sold and nothing else (`docs/adr/0012-graded-sales.md`), once the last
     load has aged or was matched against another datastore; every
     datastore load also runs it. A game with no slab sales is found out by
     one existence check (`GradedAnyQuery`) instead of the full read
   - `s.loadGradedPop()` (salesvelocity.go): reads the graders' population
     counts, from pokemonpricetracker's table on the Pokemon site alone and
     the graders' own on every game they cover (merged, the count pulled
     last shown, however old), for the Graded page's headings and nothing
     else (`docs/adr/0019-graded-population.md`), once the newspaper has a
     newer pull of either source or the datastore was replaced; every
     datastore load also runs it. A table that does not exist yet is not a
     problem of the job's, and a source with no new counts of the site's
     game for 30 days is one, though its counts still show. A read that
     fails keeps the counts held for the same datastore. A grader's card
     counts only while its verdict is newer than the card's last change of
     wording
   - `ebayListingsJob.run()` (ebaylistings_job.go), and
     once after every datastore load, dev mode included (it only reads the
     newspaper, through `NewNewspaperDB`; outside `-nonews`, in a game with
     a newspaper name and a marketplace reading, which go-mtgban's
     `slabtitle.MarketplaceGames()` gives to Magic, Yu-Gi-Oh, One Piece and
     Pokemon): reads the game's live, dollar-priced eBay listings seen within
     `ebay_listing_max_age_hours` with their verdicts, only those one of whose
     verdicts is a match, and publishes them as the snapshot of
     `internal/ebaylistings`, whose one reader, `Store.For`, the Graded page's
     eBay block calls (ADR-0016).
     The verdicts are read from `ebaymatchmodel`, which the newspaper's runner
     writes; the site matches nothing and writes no verdict. A listing's own
     verdict and its eBay product's are combined on read, by go-mtgban's
     `ebaymatch.Effective`. A listing is held only for a card, printing and
     slab its verdicts agree on. A product verdict supplies a card only where
     its matcher version lets the product decide, which is Pokemon's alone,
     and only to a listing that is ambiguous with candidates, or unmatched or
     rejected with no candidates and a reason from the library's list of
     those that leave the card to the product (any other reason, one the
     library does not know included, leaves the listing unmatched); the slab
     is still read from the listing. A product verdict
     refuses the listing when it names another product than the one the
     listing matched, or, for a matched listing, is ambiguous with candidates
     that leave the listing's product out; an ambiguous listing is refused
     when the product is not among the listing's candidates or it states a
     printing other than the product's. A listing is also held only with a
     label the stores' wording has, a price above zero, an https link on
     ebay.com and an https image on ebayimg.com; the rest is counted
     by reason. A grader the Graded page does not
     list is held under Other slabs, each listing naming its own slab
     ("KSA 10").
     A read that fails keeps the snapshot until its newest listing passes the
     maximum age or the datastore is replaced, then drops it with a problem;
     a read that finds an eBay table missing (42P01), as before the
     newspaper first creates them, reads "the eBay tables are not there yet"
     and is no problem.
     A crawl with no recent listing of the game, or no full cycle within a
     multiple of the maximum age, is a problem. The admin editors refuse an
     age outside the package's bounds; a larger one read from a file is held
     to the largest.
     Result line ("eBay listings"): `read N, shown N in N
     slabs`, with the counts left out beside it, and `; no full cycle yet`
     after it while the crawl has finished no cycle of the game. One run at a
     time; a run stopped by the server stopping is noted, not a failure
   - `auctionLotsJob.run()` (auctionlots_job.go), and
     once after every datastore load, dev mode included (it only reads the
     newspaper, through `NewNewspaperDB`; outside `-nonews`, in a game with
     a newspaper name): for each house of
     `internal/auctionlots.Houses()` (Fanatics, Goldin and Alt) reads the game's live,
     freshly matched lots and installs them as an in-memory seller whose
     prices are bids (`AuctionMode`), through `installAuctionSeller`, each slab
     graded as the verdict says, the title's grade where the house's field
     differs, as Last Sold's auction sales are. The verdicts are read from
     `auctionmatchmodel`, which the newspaper's runner writes; the site
     matches nothing (ADR-0017).
     A house with no live lots has its seller removed, not emptied, and that
     is no problem; so is one whose lots come back with a newest sighting
     older than `auctionLotsStaleAfter`, with a problem. A read that fails
     keeps the seller only while its lots were read within that time. A run
     that ends on a replaced datastore goes round once more
     (`docs/adr/0015-auction-lots-seller.md`)
   - `s.offline.RequestRefresh()` (backstop; normal
     refreshes are event-driven; under `recovered()`, and the refresh it
     asks for runs as `Offline refresh`)
   - `s.refreshRates()` (currency_rates.go): the display
     currency rates, as at startup
   - `refreshCheckpoints()` (reads no datastore, so it stays
     a plain function rather than a site method)
   - `pruneUploadShares()` (api_upload_share.go), with a
     user-state database: deletes expired upload share rows, which reads
     already treat as misses
   - `checkNewspaperSales()` (salesvelocity.go), on the Magic
     site only, with a newspaper database and outside `-nonews`: alarms
     through the job's row when the newspaper's sales pull
     looks signed out or stopped (`docs/search-sales-velocity.md`)
   - `s.checkStaleness()` (staleness.go): stops serving
     every store whose data is older than `DropAfter` through
     `s.dropStaleStores()`, keeping the freshest one when a side would be
     left with none, then announces the stores that turned stale
     (`StaleAfter`), were dropped or came back
   - `checkJobHealth()` (jobs.go): the same alarm for the
     background jobs, below; under `recovered()`, not a job itself
   - `s.refreshPopularSearches()`, where the observability
     database is set
   - `s.syncRetries()` (retries.go), likewise, every minute and once before
     the crons start: saves the searches that failed the browser check and
     reads back the saved ones
   - `prunePatreonSessions()`, with a user-state database:
     deletes the rows of sessions past their cap
   - `pruneInvites()` (invite.go), with a user-state
     database: deletes the invites expired or revoked long enough ago,
     and their acceptances with them
   - on the instance `metrics_jobs` names: the fold of feature
     minutes into days, the stored-state counts (with a user-state
     database) and the `events` roll-up, each under an advisory lock
     (`docs/feature-metrics.md`)
8. `s.setupDiscord()`, then `s.startAlertEvaluator()` starts the debounced
   alert evaluation under `tracked()` where the alerts store is set, then
   `s.registerRoutes()` and `s.serve()`: `http.Server` `ListenAndServe`s on
   `Config.Port` (no TLS — assumes reverse proxy), with a
   `ReadHeaderTimeout`, an `IdleTimeout` and no write timeout,
   since a full dump runs for minutes. Graceful shutdown on SIGINT/SIGTERM:
   `stopServerContext()` cancels `ServerContext`, the context the
   background jobs run under, then gives the listener, Discord's cleanup,
   the script error buffer, and the feature counter and page-visit recorder
   each a few seconds.
   `/healthz` returns 200 only when the datastore has cards, at least one
   store seller is loaded (an auction house's seller does not count) and at
   least one vendor is; otherwise 503. `/healthz?stores=all`, which the
   droplets' deploy asks, also waits for `s.pricesLoaded`: every store was
   tried, so one that never loads delays it by its retries at most.

### 2.2 Global state & concurrency model

The dominant pattern is **immutable snapshots behind atomic pointers**:

- `site.pricesPtr` (`atomic.Pointer[prices]`, site.go; the type is in load.go):
  one value holding the sellers, the vendors, the by-shorthand `storeIndex`
  over them, the Cardmarket id map and TCGplayer SKU index over the retail
  side (`internal/mkmidparser`, `internal/tcgskuparser`), the dumps
  `scraperIndex` and the Sleepers and arbitrage caches, built whole by
  `newPrices`. It also holds the sellers apart as `stores` (asks,
  `storeSellers()`) and `auctions` (bids), the Graded landing's `showcase`
  and the prices each card is offered between (`offerRanges()`), built in
  the background when a search past `MaxSearchTotalResults` first asks.
  `s.prices()` answers
  `emptyPrices` before the first publish, never nil. An entry point reads it
  once with `s.prices()` and hands
  `p *prices` down; the site's `updateSellers`/`updateVendors` validate a
  store (timestamp must not regress; a new inventory/buylist under half the
  previous size is rejected once the previous one held enough entries to
  judge by) and
  `.Store()` a new value under `site.scrapersMu`. Zero-downtime reloads.
  An empty inventory or buylist is refused, and so is one with no
  timestamp. A dropped store's dump that is undated, past `DropAfter` or no
  newer than the data it was dropped with stays out (`errDroppedDump`), and
  a store's dump never replaces an auction seller of its shorthand. The
  other writers under `scrapersMu` are `publishScrapers`,
  `installAuctionSeller`/`removeAuctionSeller`, `takeStaleStores` and the
  session store's install and drop.
- Same pattern for newspaper page cache (`newspaperPagesPtr`), reprints
  (`reprintsPtr`), checkpoints (`checkpointsStore`, an
  `internal/bucketstore.Store[T]` — also an atomic-pointer swap, not a
  mutex), and last-update timestamps for the stash and newspaper crons
  (`lastStashUpdatePtr`/`lastNewspaperUpdatePtr`).
- The card datastore is the same pattern once more: backend plus its
  numbers/names/editions snapshots, the palette's sets/promos/finishes
  lists, each source product's counts for the search sidebar's odds
  (`product_odds.go`), the `sources` snapshot (`contents:` searches), the
  suggest names, the v2 API's `finishes`, the `bulk` rates
  (`internal/bulkrates`), the sealed `kinds` per category and its own load
  time are one `datastore` value
  (datastore.go), built by `s.newDatastore()` (site.go) and published in
  a single `s.ds.Store()` by `s.installDatastore()`, which
  `s.loadDatastore()` calls, itself started by
  `s.startDatastoreReload()` (an admin or `/api/load/datastore` reload) or
  once at startup. `site` owns the pointer (`ds atomic.Pointer[datastore]`,
  pre-stored empty by `newSite()`); page handlers, crons and Discord
  callbacks are methods on `*site` (site.go) and read it through
  `s.datastore()` (never nil, even before the first load) or `s.backend()`
  for the backend alone; entry points read either once and pass `b`/`ds`
  down to what they call.
- The config lives behind `liveConfig` (`atomic.Pointer[ConfigType]`,
  main.go) and is read through `Config()`, never nil. The admin page's
  `config` tool, a POST naming `tool=config` (`reloadConfig`), a config-editor
  save (`saveConfig`, admin.go)
  and a new API key (`generateAPIKey`) each build a new value whole and
  publish it; nothing writes into the live one, so readers take no lock.
  They hold `configMu` across their file I/O, so none lands inside
  another. That I/O gives up after `configFileTimeout`, so a
  bucket that stops answering holds the lock that long at most. The
  reload reads the running port and paths it keeps under `configMu` too,
  so they are the ones a save it waited on set. A config-editor save goes
  live as written: `saveConfig` does not re-apply the `-port`, `-ds`,
  `-acl` and `-grants` values a reload keeps.
- Affiliate data sits behind `affiliatesMu`/`affiliatesPtr`. The same
  pattern holds the chart datasets (`datasetsMu`/`datasetsPtr`), the
  infrastructure file as written and as in effect, published as one value
  (`infrastructureMu`/`infrastructurePtr`), the access table and grants
  (`internal/access`), the currency rates (`site.rates`), TCGplayer's
  listings (`tcgListingsPtr`), the sales stores (`salesVelocityStore`, `manaPoolVelocityStore`,
  `recentSales`, `gradedSalesStore`), the eBay listings
  (`ebayListingsStore`), the dropped stores (`droppedStoresPtr`) and CK's
  history, signals and odds (`ckHistoryPtr`, `ckSignalsPtr`, `ckOddsPtr`).
- The poke set (`Pokes`, an `internal/poke.Set`) is a plain map of email
  hashes behind an `RWMutex`, built once: the readers whose next request renews their
  signature whatever its age (§3.2). An entry lasts `after_days` and is
  swept by the next poke; no goroutine keeps it.

**Panics.** A panic in a handler behind `noSigning`, `enforceAPISigning`
or the `signing` that `enforceSigning` and `enforceDataSigning` share
is recovered by `recoverPanic` (auth.go): `reportPanic` (recover.go) logs
it with the panicking goroutine's whole stack and posts what `fmt.Sprint`
makes of the value, the start of that stack and a
`source request:` line to the server webhook, and the request is answered
500 if the handler has not started its response, with `errors/500.html` when
it accepts HTML (`writeInternalError`). For `panicQuietWindow` after a
report posts, later panics raised on the same line
(`panicSite`) are only logged, value, stack and source line alike, and
that line's next report says how many there were: a handler that panics
on every request pings the channel once a window, not once a request,
while a panic raised anywhere else still posts its own. net/http itself recovers a panic in any other handler,
logging it and dropping the connection. Off the serving goroutines, these
recover and report the same way under a `source job:` line. Through
`tracked()`, which also records the run: the cron jobs, each batched
offline refresh, the jobs a datastore load starts, the startup runs of the
set analysis and `s.refreshCKSignals()`, and the admin page's `snapshot`
stash. Through `recovered()`: the `RequestRefresh` and `checkJobHealth`
crons. Through `recoverJob()`: the Discord handlers, the `$$` lookup's
fetch, the `discordHandle` lookup, the scraper reloads a key-overrides save
starts, the access listener and each of its reloads, and the shutdown goroutines
(Discord cleanup, recorder close). `dsreload` recovers its own panics without
posting them, logging one and recording it as the reload's error;
`notify.Post` recovers and logs its own, so the goroutines utils.go starts
it on, the panic report's own posts among them, cannot end the process; and
`ObservabilityRecorder` recovers only a panic in its batch insert, which
it logs. A few goroutines are left bare, as none can realistically panic:
`listener.Ping` (access_notify.go), the event callback lib/pq runs for
that listener on a goroutine of its own, the ratelimit janitor, the
goroutine `loadScraper` closes its reader on (load.go), and the admin
`server` action's, which only sleeps, logs and calls `os.Exit(0)`, past
which no deferred call would run anyway. The startup
goroutines that stay fatal on purpose, as their errors are: the scraper
goroutine `startScraperLoad()` starts, including the
`warmVariantCacheIfEnabled()` and `RefreshManifest()` it runs after the
load, and the one running `ListenAndServe`. The `runSealedAnalysis()` it
runs between them goes through `tracked()`, so a panic there costs its
outputs (sealed pages, reprints, TCG catalog) until the next run, not the
process. The workers
`searchParallel`, `fetchRosterPrices` and `runningWorkflows` fan out to
each defer `recoverJob()` too, so a panic in one costs only its share of
the answer: its side of the search, its roster card, counted as a failed
read, or its workflow state's names. `postFilterKept` runs its shares,
one per core, the same way: a share whose walk panics drops nothing.

### 2.3 Data loading pipeline

- **Card datastore**: `Config.DatastorePath` (per-deployment; falls back to
  `AllPrintings.json.xz`) from local disk, B2, or HTTPS via
  `openBucketPath()`; opened through `matcher.Open(datastoreGame(), …)`
  and indexed per game (magic, lorcana, onepiece, yugioh, riftbound,
  fleshandblood, pokemon, gundam).
  Reloadable from the admin page's `datastore` tool (a POST naming
  `tool=datastore`) and from `/api/load/datastore`, which checks an
  `X-Signature` HMAC of a timestamped body and answers 202 with `started` or
  `queued` before the load ends. A reload (`s.startDatastoreReload`) that
  succeeds posts to the server channel, requests an offline refresh and
  queues an alert evaluation.
- **Scraper price data** (`loadScrapersNG()`, load.go): discovered, not
  configured. bantool publishes every game's dumps to the B2 bucket
  `mtgban-dumps` (`dumpsBucket`) as
  `<game>/<store>/<kind>/<shorthand>.json.xz` (kind `retail` or `buylist`),
  and `openDumpsBucket()` opens it through `newB2ClientFor` with the
  `bucket_keys["mtgban-dumps"]` key pair, like every other bucket. With
  `-dumps <dir>`, a `simplecloud.FileBucket{Root: dir}` stands in for it:
  a local directory laid out the same way, listed as the same keys,
  relative to dir, and read with no B2 credentials. `scraper_config` keeps
  `icons`, `name_override` and `stores`. At startup the bucket is listed
  under `<game>/` (`listDumps`, via `simplecloud.Lister`, with a timeout
  and retry per attempt); every key of that form becomes one load, and
  anything else is skipped with a log line. When `-stores`, else
  `scraper_config.stores`, names any store, `onlyStores` narrows the
  listing to those stores before the index is published, so only they
  load at startup and only they are indexed; the list is logged once, and
  a named store the listing lacks is logged and skipped. An empty list
  loads every store listed. Reloads aren't held to the list:
  `/api/load/<store>` loads and indexes whatever store it names, and the
  admin `reload` action loads whatever dump it names. Each load is fetched at that
  same key and
  deserialized via
  `mtgban.ReadSellerFromJSON`/`ReadVendorFromJSON`, a few attempts, each
  under `scraperLoadTimeout`; only a timeout is
  retried, after a growing wait. The listing also builds a
  `scraperIndex`: store → kind → shorthands, and the reverse shorthand →
  store, published on the prices snapshot (`publishScrapers`) before any
  dump loads; the admin dashboard,
  the API plans' store families and `isConfiguredScraper` all read it. A bucket that cannot
  be opened or listed is a startup error.

  **`/api/load/<store>`** (`LoadFromCloud`, api.go): store must match
  `^[a-z0-9_]+$` or this 404s before ever asking the bucket to list
  anything - a signature can carry other values in its API field (a stray
  `..`, an `ALL_ACCESS` minted for the price API), and none of them name a
  real store. The signature check itself is `GetParamFromSig(sig, "API") ==
  store`. It lists `<game>/<store>/` alone, 404s if that lists nothing,
  loads every dump found, and replaces that store's entries in the index: a
  shorthand another store also publishes moves to this one, and every other
  store's own entries are copied across untouched. The listing and the loads
  retry a timeout as startup does, each attempt on its own
  `context.Background()`, so a transient B2 timeout is not a 500 to the
  scraper that just published, and a reload finishes even if that caller
  hangs up. A dump that fails to load answers 500 and posts to the server
  channel with an @here; a store whose dumps were all left out as a dropped
  store's answers 409 and is only logged. Otherwise the handler queues an
  alert evaluation for the kinds loaded (`s.pokeAlerts`) and requests an
  offline refresh. The admin page's `reload` action names the store, kind
  and shorthand directly.
- **Offline** is the PWA offline experience, not a data-loading mode.
  `internal/offlineapi.Service`
  (wired as `s.offline`, built in `newSite()`, site.go) serves a manifest,
  catalog fragments, image metadata, and cached prices to the site's service
  worker for offline browsing: it reads the image mirror's manifest at
  boot (`LoadImagesManifest()`), refreshes after scraper loads
  (`RefreshManifest()`), and recomputes on a batched background goroutine
  (`RequestRefresh()`/`StartRefresher()`). Images are gated on the
  infrastructure file's `offline_bucket` (`ImagesPathConfigured()`):
  unset, the images manifest load and the image bucket authorization are
  no-ops. Each game's images sit in the folder named for it in that
  bucket (`OfflineDir`). §5.13 has the rest. A graded store's prices
  are filed under each
  slab's own tag, the condition it folds to, a bar and the slab's name
  (`NM|PSA 9`, `addSlabTags`), and the offline page lists them under that
  condition, as the search does; the per-set fingerprint hashes the slab, so
  a regraded copy is a change to its set.
- **Checkpoints** (`checkpoints.go`): curated chart annotations (bans,
  releases, reprints) that a game other than Magic loads from
  the document `checkpoints_path` names (B2 or file; with no path, nothing
  is read, no markers and no editor)
  into `checkpointsStore`, editable as JSON in the admin panel, rendered as
  markers on price charts. Magic draws its markers from the published ban
  list instead (`banlist.go`). The editor is offered, and a save accepted,
  only when the config itself is read from B2. `format_events` in the
  config lists the game-wide chart markers no ban list reports, such as a
  format launching. The Screener and the Newspaper tag their rows from the
  same markers (`cardEvents`): a card's legality changes, and its latest
  reprint where its price fell. Sleepers' Rising Sales names both under
  each card.

### 2.4 Configuration (`ConfigType`, main.go)

One JSON file per deployment, from a local path or `b2://` (§2.1), decoded
into `ConfigType` and published whole through `liveConfig` (§2.2). Beside
its own keys (`game`, `port`, `datastore_path`, `scraper_config`,
`stores`, `discord`, `api_user_secrets`, `api_gateway`; `mail.from`,
the alert mail sender;
`api`, third-party tokens by name; `buylist_market_credit`, per store the
market value of its credit; `popular_searches`, the curated landing-page
list; `search_hide_non_affiliates`; `search_buyers_default`;
`format_events` and `checkpoints_path`), it names by path the files
kept beside it, which deployments may share. `loadCommonConfig()` (common.go) reads each at
startup and again on the admin page's `config` tool or a config-editor
save, and each has an admin tab that edits it (§5.9):

- `infrastructure_path`: the infrastructure settings,
  `internal/infrastructure.Config` — `bucket_keys`, `google_credentials`
  (the credentials file's path), `patreon`, `patreon_renewal` (when a
  signature renews, `after_days` and `grace_days`; the session lifetime,
  `max_session_days`; `clear_on_negative`; `renew_timeout_seconds`),
  `patreon_webhook_secret` (the secret Patreon signs its webhook with;
  `/webhook/patreon` answers 404 while it is empty),
  `uploader` (the Moxfield, Collectr and TCGplayer collection endpoints;
  with no `tcgplayer` one, a collection is fetched from TCGplayer itself), `handoff_origins`
  (the sites `/upload/handoff` knows by name, each `{"name",
  "seller"}`: the name its results are headed with, and the path segment
  its URLs name a seller after; any site may hand a list over, and one not
  listed here is headed like any pasted list),
  `sql_config`, `user_state_config`, `observability_config`,
  `new_newspaper_sql_config` (the newspaper login, which only reads),
  `ebay_listing_max_age_hours` (how old an eBay listing may be shown),
  and `offline_bucket` (where the image mirror keeps every game's offline
  images, the file's alone: a config that sets it is not read).
  The database settings and `google_credentials` are read at startup
  only; bucket keys, Patreon, the uploader and `offline_bucket` apply as
  soon as the file is published. The config may set any of the others itself, and its
  value wins (`Over`); code reads the
  result through `Infrastructure()`. A path in the config's own bucket is
  read with the key pair the config was read with (`BAN_CONFIG_KEY`/
  `BAN_CONFIG_SECRET`), never a `bucket_keys` entry (buckets.go).
- `acl_path` and `patreon_grants_path`: the access table and the grant
  list (`internal/access`, §3.3).
- `affiliates_path`: the affiliate codes and lists, one file for every game.
- `datasets_path`: the chart datasets (`[]DatasetConfig`: the stores each
  is drawn from, its public name, provider id and colour, and
  `has_sealed`/`only_sealed`, whether it charts sealed product). With none,
  nothing charts.

Saving one sends a Postgres NOTIFY on that file's channel, and the peers
sharing the price database re-read it (access_notify.go). The same listener
hears `patreon_poke`, whose payload is the email hash of a reader to poke
(§3.2), a space and the sender's instance name. The sender skips its own,
as its delivery already poked its set; a reconnect pokes nothing. It also
hears `ended_logins`, on which it re-reads that table (§3.2).

`instance_name` labels this deployment's telemetry and turns the feature
counts on (none is recorded without it, and `shared` is reserved for the
stored-state counts); `metrics_jobs`, set on one instance only, schedules
the metrics jobs there (`docs/feature-metrics.md`).

The `stores` section
(`StoresConfig`) says which stores show where, by shorthand: `api_demo_stores`
(what an unsigned API request gets, §5.7), `search_block_list`,
`search_buylist_block_list`, `sleepers_block_list`,
`upload_sealed_block_list`, `global_allow_list` (the stores Global buys
from, a sealed index never among them), `global_probe_list` (the
references its sections compare against, sealed indexes included), and
`api_only_stores`, the stores only the price API serves.

## 3. Authentication & authorization

### 3.1 Patreon OAuth (`Auth`, auth.go)

A Log in link goes to `/auth?login=<page>` (`startSiteLogin`), which sets
the `BAN_LOGIN` nonce cookie (HttpOnly, path `/auth`, good for
`loginWindow`) and redirects to Patreon with a state of the page to return
to, `;` and the nonce. A browser's tabs share one nonce. A callback whose
nonce the browser does not hold goes to the home page, which asks the
reader to log in again, with the code unspent.

`/auth?code=…` exchanges the code via the `patreon` package, with the
OAuth client from `Infrastructure().Patreon` (§2.4), fetches user
identity, and resolves the tier through `internal/pledge`: it checks the
shared grant list (`PatreonGrants()`, loaded from the file at
`Config.PatreonGrantsPath`) for the reader's grant: one that names a tier
decides it without asking Patreon, and its `Overrides` go on top of the
tier's ACL values either way; failing that it fetches
`currently_entitled_tiers` and maps Patreon's tier labels onto the internal
tiers (`Pioneer`, `Modern`, `Legacy`, `Vintage` — Patreon's own "Standard"
tier folds into `Pioneer`). `Auth` then issues a **signature**.

### 3.2 Signature mechanism (`sign`, `GetParamFromSig`, auth.go)

A signature is a base64-encoded query string carrying the user's identity,
tier, per-feature flags from the ACL, an `Expires` unix timestamp, and an
HMAC-SHA1 `Signature` over
`METHOD + Expires + BaseURL + encoded-params` keyed by `BAN_SECRET`; API
signature checks (`enforceAPISigning`) look up a per-user secret in
`Config.APIUserSecrets` first, falling back to `BAN_SECRET` — page
signatures always use `BAN_SECRET` only. It is stored in the `BAN_SIG`
cookie (shared across the sites of its apex, `*.mtgban.com` or
`*.ban.cards`, HttpOnly, `SameSite=Lax`, always written by
`signatureCookieFor`) and/or passed as `?sig=`. A login also stores its
Patreon refresh token in a `patreon_sessions` row of the user-state
database (`user_state_config`), which the HttpOnly `BAN_SESSION` cookie names;
logout deletes the
row, and a cron job prunes those past `max_session_days` (ADR-0008).
With `patreon_renewal.after_days` set, `signing` renews a cookie-borne
signature that old, or one that ran out within `grace_days`, from the
session its `BAN_SESSION` cookie names: it leases every session of the
Patreon account under this client, asks Patreon through the refresh token,
stores the rotated one, and serves the request on the new signature
(`auth_renew.go`). A token Patreon refuses ends the sessions holding it,
and a session cookie naming no live row is cleared. A reader whose
email Patreon's webhook poked (`POST /webhook/patreon`, §4) renews on their next
request whatever the signature's age, but not past `grace_days`: the poke is
kept in memory on every site, a `patreon_poke` NOTIFY carries it to the peers,
a signature issued after it is left alone, so each of the reader's devices
renews once, and it lapses after `after_days`. An edit of the
access table or of a grant renews its readers the same way (§3.3). Each renewal
logs `cause=due|grace|poke|acl|grant|refresh` beside its verdict. The Account
page (`user.go`) POSTs its actions to itself, each ending in a redirect:
Refresh now runs the same renewal without the age check and says on the
page whether it renewed, and Log out everywhere, offered to a browser
holding a session, ends every login of the signature cookie's email when
that session is one of them, and clears this browser's cookies. Ending a
login deletes its sessions and files the moment in `ended_logins`
(`EndLoginsFrom`; `EndLogins` for the admin's `endlogins` tool, by email).
Every site keeps those moments in the poke set, read at start-up and on the
`ended_logins` NOTIFY, and refuses a signature of that email issued before
(`loginEnded`), its age read off `Expires`.
`GetParamFromSig()` extracts individual grants, read off
`verifiedSignature()` (cookie first) or `verifiedRequestSignature()` (`?sig=`
first); `enforceSigning` hands the handler the `?sig=` it checked as the
cookie. The API handoff (`/api-login`, `/api-trial`) reads no signature at
all: it asks Patreon who the reader is and mints the gateway token from the
answer, finishing in `Auth` only for the browser that started it (ADR-0006).

### 3.3 ACL / tiers

`ACL()` (common.go) returns `Access.Table()`, a `tier → page → {flag:
value}` map (`internal/access.Table`) loaded from the file at
`Config.ACLPath`; the ACL and the Patreon grant list (`internal/access`),
and the affiliate data, the chart datasets and the infrastructure settings
(common.go), each live in their own file outside `ConfigType` proper,
not inline in `Config`. Tier `"Any"` defines public access. Page flags gate
nav visibility and handler access; feature flags (e.g. `SearchDownloadCSV`,
`UploadCustom`, `ArbitEnabled`, store blocklists, chart-lookback tier) ride
inside the signature. Tiers follow Magic format names; the ones that exist
internally: Pioneer → Modern → Legacy → Vintage (longer chart lookback, more
stores, higher limits) — there is no separate `Standard` tier; Patreon's own
"Standard" membership is bucketed into `Pioneer` by `Resolve`
(`internal/pledge`).

The page flags of a signature are baked in from the table when it is minted,
so an edit reaches nobody until their signature is. A save (`saveACL`), or a
reload after a peer's (`reloadACL`), that leaves a table different from the one
it replaces stamps the poke set (`Pokes.StampACL`), and `renewDue` re-signs
every cookie-borne signature issued before the stamp on its next request
(`remintSignature`): the same reader and `Expires`, the tier the grant names
now or else the one it carried, the grant's overrides as they are now, and
the flags of the table now, with nothing asked of Patreon and no session
needed. A signature old enough to renew, or poked, goes to Patreon first and
is re-signed (`resignStale`) when that renewal does not come; one that ran
out is not, and renewal off (`after_days` 0) re-signs nothing. The poke set
remembers each re-signed signature, since its `Expires` reads as issued
before the stamp. A re-sign is skipped, and the session cookie cleared,
when the browser's `BAN_SESSION` names a session that is gone
(`sessionGone`), so a logout racing the request is not undone. A grant
edit (`saveGrants`, `reloadGrants`) pokes and stamps
(`Pokes.StampGrant`) each reader whose grant was added, removed, or changed
its tier or overrides (`access.GrantsChanged`); their name and category are
admin labels no
signature carries. The admin's config reload
(`loadAccess`) stamps and pokes the same way, since a file edited in the bucket
itself sends no NOTIFY. The startup load and a reload that finds the same table
stamp nothing: a deploy restarts every site, and the listener re-reads every
value after each reconnect.

### 3.4 Middleware tiers (auth.go)

| Wrapper | Used for | Behavior |
|---|---|---|
| `noSigning` | Home, Changelog, Account (`/user`), Guide, Privacy, API terms, Offline page, the Patreon login callback (`/auth`), `/healthz`, the redirects (`/go/`, `/card/`, `/sealed/`, `/http:/`, `/https:/`, the `/random*` ones, `/discord`, `/monroecards`) and the view toggle (`/toggle-mobile`), the shared favorites page (`/search/shared`), a shared upload list's public page (`/upload/shared`, where a refused `GET /upload?share=` is sent with a 303), the invite page (`/invite/<code>`), suggest/userstate/opensearch/palette APIs, `/api/load/datastore`, the upload handoff (`/upload/handoff`), `/search/oembed`, the settings modal (`/api/settings/modal`, `<page>/settings-values`), `/api/upload/share`, `/api/popular/vote`, `/api/metrics`, `/api/alerts/`, the mail links and webhooks whose token or signature is the credential (`/alerts/confirm`, `/alerts/unsubscribe`, `/alerts/mail-events`, `/webhook/patreon`), `/api-plans/stores.json`, `/api/offline/` | No access check; a `?sig=` that `signatureIsValid` accepts is kept as the cookie; the body is capped at `MaxUploadBodySize` |
| `enforceSigning` | All feature pages, and the downloads and raw record a search links to (`/search/decklist/`, `/search/export/`, `/search/raw/`) | Validates signature, expiry, per-page flag; rate-limited per user email, or per invite signature once checked; requests with no checked signature share one bucket, and `/admin` is never throttled; POST only when `NavElem.CanPOST` |
| `enforceDataSigning` | `/data/*`, what the site's own scripts fetch (`/data/chart/`, `/data/prices/`, `/data/sales/`) | The same checks as `enforceSigning`; a refusal is a JSON error with 429 or 401 the script can test, not the error page |
| `enforceAPISigning` | `/api/mtgban/*`, `/api/v2/*`, `/api/load/*` (except `/api/load/datastore`) | JSON content-type; a request with no `sig` passes unchecked, except under `/api/load/`, and the handler then reads a checked cookie, serves `api_demo_stores` within a daily limit, or refuses; rate-limited per IP, with a `RateLimit-Limit` header on every answer (`ratelimit` token-bucket per IP via `x/time/rate`), keyed on the peer nginx appended last to X-Forwarded-For (read only when the socket peer is loopback or private), on App Platform on the client in the header `$BAN_CLIENT_IP_HEADER` names (`DO-Connecting-IP`), or for a request the API gateway signed, on the client it put first; an IPv6 address counts as its /64; HMAC-SHA1 validation via `apisig.Verify`, per-user secret from `Config.APIUserSecrets` falling back to `BAN_SECRET`; refusals are JSON errors with 401 or 429; a price request behind it, and the stores list, answer 503 the same way until the stores load, while the sets and finishes lists come from the datastore and are served regardless |

Static assets (`/css/`, `/js/`, `/img/`, `/openapi/`) go through none of these —
they're registered directly on `ServeFile` with no wrapper. So are
`/favicon.ico`, `/robots.txt` and `/sw.js`.

Home, Changelog, Account, Guide, Privacy, the API terms and the Offline
page are mounted through `publicPage` (telemetry.go): `noSigning`, plus
a page-visit record for a GET of a known page. `signing` serves a page the ACL's `Any` tier
opens through `noSigning` too (`openPage`), and `mountNav` mounts a
sub-page marked `NoSigning` on its own `Handle` behind `noSigning`, never
the parent's.

Before it does, an open page runs three checks, in this order, against
the reader `openPageReader` finds: a checked signature in `?sig=` or the
cookie, or a cookie that ran out within `grace_days` and comes with its
`BAN_SESSION`, as `signing` would renew it. Each check counts the address
as `limitedAddress` reads it, an IPv6 one by its /64.

1. **Trap** (`honeypot.go`, `internal/honeypot`): an address that followed
   the hidden `trapPath` link with no reader is flagged for
   `honeypot.TTL`, unless `Sec-Fetch-Site` says another site's page made
   the request; while it is, a request from it with no reader gets
   `trapPage`, a 403 that offers the Patreon login.
2. **Browser check**: a request with no reader and no valid `BAN_JS`
   cookie gets `browserCheckPage`, a 403 whose script sets the cookie and
   reloads the page. The token is an HMAC over the address and its expiry,
   good for `browserTokenAge`. Declared bots (`observability.IsBot`) and
   the link previewers in `linkPreviewers` pass on their user agent. A
   search (`retries.go`, `internal/retries`) that another address failed
   the check on within `retries.TTL` gets `retryPage` instead, where neither
   sent a `Referer`: a scraper sends what it was refused again from an
   address of another kind. A search is its page and `q`; the link's other
   parameters do not make it another. The searches are held in memory, and
   `s.syncRetries()` keeps them in the observability database's
   `failed_searches`, so a deploy does not empty them.
3. **Limit**: a reader counts against `OpenUserRateLimiter`, by email (or
   invite signature), and a request with none against `AnonRateLimiter`,
   by address; a refusal is the page limiter's refusal page.

They count as `browser.trapped`, `browser.check`, `browser.retry` and
`ratelimit.reject` (`open`). Dev mode without `-sig` skips the first two.

`/api/load/datastore` instead uses its own HMAC-SHA256 scheme (`verify()` in
api.go): `X-Signature` signs the request body, whose `ts` is the time it was
signed at, and one too old is rejected. The `X-Timestamp` header the senders
also set is not read.

A fifth wrapper, `adminOnly`, composes behind `enforceSigning` on the
`/debug` pprof handler: it 404s (not 401s, so the endpoint's existence isn't
advertised) unless the signature carries the `Admin` grant. A dev build
without `-sig` passes it. It is wired in `serve()` (main.go), which steers
every `/debug` path to it and everything else to the mux.

## 4. Routing & page system

Routes are registered in `registerRoutes()` (routes.go) from the declarative
`NavElem` struct (pages.go) and the `ExtraNavs` map (declared and populated
by `init()` in pages.go): each entry declares its link, name, icon,
description, handler func, template, `CanPOST`, `AlwaysOnForDev`, optional
`ShouldHide` (a predicate that drops the entry - and, for a section like
Newspaper, its subpages with it - when e.g. no data is loaded yet for the
current game), `SubPages` (e.g. `/sets`, `/sealed`, `/graded` under Search) and
`SettingsTab` (the settings modal tab the page's gear opens on),
`DesktopOnly` (the page keeps its desktop layout on a phone: Global, Arbit
and Reverse) and `NoSigning` (a sub-page served unsigned through its own
`Handle`, which checks a credential of its own). `mountNav` (routes.go)
mounts each entry and its sub-pages, and `<link>/settings-values` for a
page with a `SettingsTab`. Page
handlers are methods on `*site` (site.go); `NavElem.Handle` is
`func(*site, http.ResponseWriter, *http.Request)`, filled with method
expressions (`Handle: (*site).Search`) so `ExtraNavs` stays static data built
in `init()`, before any `*site` exists (`DefaultNav`'s entries, Home,
Changelog and Account, carry no `Handle`; each is routed by hand in
`registerRoutes` behind `noSigning`). `ShouldHide` is
`func(*site) bool` for the same reason (it reads the site's current datastore
for visibility only, e.g. the Sealed sub-tab hides when the loaded backend has
no sealed product). `main()` builds `s := newSite()` and `s.registerRoutes()`
binds it at registration: `nav.Handle(s, w, r)` for declarative pages, plain
method values (`s.SearchAPI`, `s.palette.CardMeta`, `s.offline.Handle`, …) for
the rest.
`genPageNav(s, r, activeTab, sig)` builds the per-request navbar by filtering
`OrderNav` (Search, Newspaper, Screener, Sleepers, Upload, Global, Arbit,
Reverse, Alerts, API, Admin) against the signature/ACL; the list itself is
identical across
every game, but per-entry `ShouldHide` (Newspaper hides itself whenever the
active game has no cached newspaper UUIDs yet) and per-deployment ACL config
narrow what actually renders for a non-Magic site. `genPageNav` runs the
result of a phone's request through `filterNavForMobile()` (mobile.go),
which keeps only the pages `mobileEnabledPages` lists, unless the page is
`DesktopOnly`, which keeps the desktop layout and the whole nav. Every page
handler fills a `PageVars` (pages.go): the
nav, the messages and the fields several pages share, plus those of
each small page (changelog, screener, API plans, alerts, upload handoff). A
page with fields of its own keeps them in a struct beside its handler,
embedded in `PageVars` so templates read them unchanged: `UploadVars`,
`SearchVars`, `AdminVars`, `NewsVars`, `ArbitVars`, `SleepVars`,
`GuideVars`, `SharedVars`, `InviteVars` and `URLPreviewVars`; `MetricsVars`,
what `js/metrics.js` reads, is in pages.go.

The settings modal's body comes from `/api/settings/modal`
(`SettingsModal`, settings_modal.go, `private, no-store`): the tabs the
reader's nav earns (`settingsTabs`; `offline` only where offline mode is
allowed), each tab's lists built from the handlers' own key lists
(`settingsModalData`), rendered from `templates/settings/`
(`settingsBodyFiles`). `<page>/settings-values` (`SettingsValues`) returns
the named cookies set on that page's path.

Other routes: static `/css|/js|/img|/openapi` (plus `/favicon.ico`, `/robots.txt`)
served from disk via `ServeFile` (`staticCacheControl`: long-lived and
immutable at the
running build's `?hash=`, `no-cache` at another build's, short with none,
`no-store` in dev or a build without a commit, where `sw.js` also goes to the
network first), the hash (`assetHash`: the commit, plus the start time in dev)
baked into template asset URLs for cache-busting;
`POST /webhook/patreon` (`PatreonWebhook`, auth_webhook.go), Patreon's member
webhook behind `noSigning`: 404 until `patreon_webhook_secret` is set, 401
unless `X-Patreon-Signature` is the hex HMAC-MD5 of the raw body
(`patreon.WebhookSigned`, the one place MD5 is used, because it is what Patreon
computes), and otherwise 200 after
poking the delivery's `data.attributes.email` here and on the peers (§3.2),
the rest of the body unread;
`POST /api/metrics` (`MetricsAPI`, api_metrics.go), the page script's
feature counts behind `noSigning`, and `GET /api/metrics/settings.json`,
the preference settings its daily snapshot reads
(`docs/feature-metrics.md`);
`/go/{r|i|b}/{store}/{hash}` affiliate redirects, or the 2-segment
`/go/{store}/{hash}` short form defaulting to retail (redirect.go), resolved
via mtgjson UUID or an external id (scryfall/tcg product id); `/card/<set>/
<number>/<finish>` and `/sealed/<set>/<slug>` inbound-only redirects into
`/search`/`/sealed` (`CardRedirect`/`SealedRedirect`, redirect.go); `/random`,
`/randomsealed` and `/randomgraded`; `/discord`; `/toggle-mobile` (cookie-based mobile
override; phone UA detection via `mileusna/useragent`);
`/sw.js` (`ServeServiceWorker`, sw.go): `sw.js` with the build hash and the
game written in front, `no-cache`; `/http:/` and `/https:/`
(`UploadURLRedirect`), a pasted store or deck link sent to the uploader;
`/monroecards` (`partnerRedirect`), a partner link to the screener;
`/search/oembed` (`SearchOEmbed`, §5.1); `/api/popular/vote`
(`PopularVoteAPI`, §5.16); `/alerts/mail-events` (`AlertsMailEvents`),
Resend's bounce and complaint webhook (§5.10); `/api-plans/stores.json`
(`APIStores`, §5.7), the store families the gateway reads unsigned;
`/search/raw/<id>` (`RawCardAPI`, api_raw.go), the card's `CardObject` as
indented JSON, `no-store`, for a signature carrying `Admin` or a dev
build, 403 otherwise.

## 5. Major subsystems

### 5.1 Search (`search.go`, `searchfilter.go`)

- **Query language**: `parseSearchOptionsNG()` (searchfilter.go) tokenizes
  `option:value` pairs and the comparisons `=`, `>`, `>=`, `<` and `<=`,
  with `-` negation, against the `FilterOperations` table of operators: search-engine
  modifiers (`sm:` mode override incl. `sm:scryfall`, `skip:`
  retail/buylist/empty/index, `sort:` chrono/hybrid/alpha/number/retail/
  buylist/velocity), identity (`s:`/`set:`/`edition:`/`e:`, `cn:`/`number:` with
  ranges and `cns:` strict, `r:`, `f:`, `t:`, `c:`/`color:`, `ci:`/
  `identity:`, `name:`, regex variants `se:`/`ee:`/`cne:`/`namee:`), format
  legality (`format:`/`legal:`, with the aliases `edh` and `pdh`), tags
  (`is:`/`not:` promo, reserved,
  showcase, borderless…), lists a card is on (`on:` mtgstocks, tcgsyp,
  hotlist, newhigh, cksell, ckwait, newspaper, or one of the reader's
  backpacks by name), dates (`date:`,
  `year:`), sealed relations (`unpack:`, `contents:`, `container:`,
  `decklist:`, `variable:`), UUID lookup (`id:`), store/region
  (`store:`, `seller:`, `vendor:`, `region:`), entry filters (`cond:`/
  `condr:`/`condb:`, `qty>`/`quantity>`, `ratio>`, and a slab's `grader:`
  and `score:`), price comparisons
  (`price>`, `buy_price>`, `arb_price>`, `rev_price>`, against a number, a
  store's price or a multiple of it, `price<TCGLow*0.9`), and TCGplayer's
  copies sold a day (`v>`/`velocity>`, locked to the Newspaper tiers).
  Suffix sigils
  select finish (`*` foil, `~` etched, `&` nonfoil, `` ` `` alt-art foil).
  Bare hashes trigger UUID lookup mode; pipe syntax
  (`name|set|number|finish`) supports the Scryfall-bot format.
  `skip:` also takes `emptyretail`/`emptybuylist` and
  `indexretail`/`indexbuylist` for one side; `sm:scryfall` is dropped
  outside Magic; `cn:SET:number` and `cn:222/236` (number and set total)
  are accepted; a price filter's value may be a store's shorthand,
  comparing against that store's price. A bare query is also read for
  shorthands (`set_number`, `bare_number`, `name_number`, `set_total`).
  With no `sm:`, Magic tries exact, then prefix, then regexp, then
  `attemptMatch`; another game defaults to `any`, where a query that is a
  card's whole name keeps to names carrying it as whole words ("Mew" is not
  Mewtwo). `is:graded` and
  `not:graded` are not card filters: the handler redirects a query
  carrying one between `/search` and `/graded`. A `grader:` or `score:`
  that is not negated implies `is:graded`. `is:lastsold` keeps the
  cards with a graded sale on record and is locked to `SearchSales`.
- **Pools**: `in:(query)` narrows a search to the cards another query
  finds on its own, its store, price and quantity terms included
  (`poolOffered()`). `resolvePools()` runs each pool first and the outer
  query searches inside it. Pools nest `maxPoolDepth` deep, `maxPools` a query,
  and a pool that finds nothing ends the search with no results
  (`errEmptyPool`). The `scope` parameter pins a second query the page
  keeps across searches: `scopeConfig()` parses it and
  `applySearchScope()` adds its filters to the reader's query.
- **Execution**: parse → `runSearch()` resolves any `in:` pools, then
  `searchAndFilter()` resolves UUIDs through the
  backend's `Search*` methods (exact/any/prefix/regexp/sealed/hashing
  modes, plus `scryfall` and a sealed+card `mixed` mode) → the post
  filters are judged over every card found, and what they keep is cut at
  `MaxSearchTotalResults` → `orderSearchKeys()` sorts and `Paginate()`s →
  `collectOffers()`
  runs, for the cards of the page shown only,
  `searchParallel()` (seller and vendor scans in
  parallel goroutines, applying store/price/entry filter chains) and the
  custom-buylist injection (priced by the first of the reader's rules that
  applies; a tier keeps `UploadCustomMax` singles rules and as many
  sealed ones, one of each where it sets none, up to a cap; a sealed one
  may cover one product category or kind; the synced preferences
  `UploadCustomEditions` and `UploadCustomSealedEditions` replace the
  singles and the sealed rules' rate for the editions they name, 0 leaving them unpriced; it needs `UploadCustom`, and
  skips `customBuylistSkipSets` and printings younger than
  `customBuylistMinAge`). The sorts are chrono/hybrid/alpha/
  number/retail/buylist/velocity, backwards under `-sort:`, plus `odds` — a `variable:` search only, by each
  card's `dropOdds()` expected count, ascending. The sort comes from the
  `sort:` operator, else the `sort` parameter, else the `SearchDefaultSort`
  cookie; the retail and buylist sorts rank by the first store of
  `SearchSellersPriority`/`SearchVendorsPriority` that prices the card, and
  `sortOfferRows()` orders each card's rows. `Paginate()`
  (utils.go) works against the named constants `MaxSearchResults`
  (a page; `MaxSearchResultsMobile` on a phone, the size riding the
  page links as `ps`) and `MaxSearchTotalResults` (search.go).
  `MaxSearchQueryLen` caps the query text and `MaxUploadTransfer` the results
  posted to Upload.
- **Text-less searches**: a query with filters and no text starts from a
  seed and not the whole database: the pool, a product's contents, the
  editions named, a collector number, or a store's inventory
  (`poolSeedUUIDs`, `contentsSeedUUIDs`, `editionSeedCodes`,
  `numberSeedUUIDs`, `storeSeedUUIDs`), read from the datastore's
  `numbersSnapshot` (search_numbers.go: cards by lowercased collector
  number) and `sourcesSnapshot` (search_sources.go: the cards of each
  product). A filter with no seed, such as a rarity alone, scans every
  card.
- **Post filters** ask stores about cards through `postStores`
  (search_presence.go, built by `newPostStores` from the stores the
  search's store filters keep). Each store is asked only about the cards
  no store before it answered, so every card a search found is judged
  without building its offers.
- **No results**: `searchSuggestions` offers `suggest.Sets`,
  `suggest.Closest`, `suggest.Tags`, and `rekeyFilters` (search_rekey.go),
  which re-reads a filter whose key does not take its value under a key
  that does (`is:plst` as `s:plst`), for a query of at most
  `maxRekeyFilters` filters of `maxRekeyValues` values.
  `searchFallback()` retries the text as a promo type, then as a set name.
- **Store factors**: `applyStoreFactors()` (store_factors.go) rewrites the
  offers of the stores in the `SearchStoreFactors` cookie, a mirror of the
  synced preference: a retail discount and a credit value per store,
  each within its bounds, after the price filters judged the quoted price and
  before `sortOfferRows`; the quoted number stays beside the adjusted one.
- **CK buylist signals** (ckbuylist.go, ckodds.go, ADR-0004): a card CK
  buys at `ckMinBuyPrice` or more can carry a Wait or Sell now pill
  (`ckRuleFor`), a 90d high or New high pill, and a pause label when CK
  stopped buying; `rebuildCKSignals()` publishes them in `ckSignalsPtr`,
  with the chances `ckodds.go` reads from `ck-odds-v2.json.xz`.
- **TCGplayer listings**: `tcgListingsFor()` (tcglistings.go) gives a
  TCGplayer row its sellers and copies per grade, from the newspaper's
  nightly listings scrape (`tcgListingsPtr`); the same snapshot gives
  TCGplayer Direct's own stock (`tcgDirectStock`).
- **Link previews** (urlpreview.go): `/search/oembed` (`SearchOEmbed`)
  answers a link unfurler: JSON only (501 otherwise), for a `url` on a
  `siteorigin.Trusted` host (404 otherwise), and only where the ACL opens
  Search to `Any`. It runs that page's search with the default blocklists
  and fills the same `Embed` the search page's og tags use (`fillEmbed`).
  A page the signing middleware refuses carries `refusedPreview`, the
  title and description of the section asked for.
- **Backpack**: `js/backpack.js` collects cards with a count and a
  condition each across searches, synced as the `backpack` user-state
  section, and posts them to Upload as `hashes`, `hashesQtys`,
  `hashesCond` and `hashesPrice` from a navbar side panel. `paid`, what
  each copy cost where known, is the price it posts: adding Upload rows
  takes their loaded price (a file's market price aside), the Price line
  beside a row's grade and count sets it, and copies joining an entry average into it. The base templates load it, so
  the button and panel are on every page with a navbar, all but
  `/offline`. The service worker precaches that page without cookies, so
  sync never starts on it: an edit would stay on that device, and the
  next signed-in page could overwrite it with the server's copy. An entry is one card in one
  condition in one numbered backpack, keyed by `ListStorage.backpackKey`
  (the bare id for NM in backpack 1). The search buttons add and take NM
  copies in the active backpack (`mtgban_backpack_active`, per device);
  the panel moves an entry to another condition or adds the card in one
  more. Each backpack holds `SearchBackpackMax` products, and a tier keeps
  `SearchBackpackTabs` backpacks, clamped so that together they hold what
  a gzipped sync body carries under its cap. The panel's tabs pick
  the active backpack, named in the synced `mtgban_backpack_tabs`
  preference, which merges tab by tab (a deleted one kept as a
  tombstone) in the order reordered last; a row dragged onto another
  tab, or its dropdown's "Move to", moves every copy there. The
  optimizer's take button acts on the active backpack, its confirmation
  naming the backpack a send came from when that is another one, and
  matches rows by `data-opt-cond`, each row's condition; a blank one,
  from an upload that ignored conditions, takes the card's copies in any
  condition, best first.
- **Results**: `map[cardUUID]map[condition][]SearchEntry`; INDEX
  pseudo-conditions merge TCG Low/Market and MKM Low/Trend pairs into
  single rows with a `Secondary` price. A TCGplayer row's `Secondary` is
  the same sku's price in `TCGItemLow` (the lowest listing's item price,
  without shipping), paired by `InstanceID`, and its sellers and copies
  sit beside the store's name instead. Without a signature, non-affiliate
  entries are `Locked` (link disabled), or left out under
  `search_hide_non_affiliates`, against `Affiliates().List` /
  `Affiliates().BuylistList` (common.go), a split retail/buylist list.
  `SearchEntry.PriceUnit` (search.go)
  says what a row's number means: an offer (the default, ranked and shown
  as currency), a store's own want-count, or — under a `variable:` search
  only — a synthetic "Avg Copies (est.)" row per card, `dropOdds()`'
  expected count of copies opening the named product once
  yields, summed across every slot that can draw it. Deliberately not a
  percentage: summed across more than one slot the same card can average
  past 1 (a common land can exceed 1 per booster box, several times that
  per case), which is exactly what a chance cannot mean. `IsOffer()` is
  what ranking, "best price" highlighting and the embed's price columns
  ask instead of assuming every row is a dollar amount.
- **Suggest** (`SuggestAPI` in `api_suggest.go`, matching in
  `internal/suggest`): a `suggest.Names` is built once when
  the datastore (re)loads (`suggest.NewNames(singles, pairs, sealed)`, called
  from `s.newDatastore()`; `pairs` are the names only a pairing of token
  faces carries, offered last, as they are in the all-names list,
  `datastore.singles`, cached for a while), folding every name
  (diacritics/case/punctuation stripped) and also "squashing" spaces out of
  the folded form, into separate sorted singles/sealed views searched by
  binary search — so a typed space or hyphen reaches either spelling
  ("blue eyed" finds "Blue-Eyed…", "fireice" finds "Fire // Ice"). Prefix
  of a few characters or more, capped at `maxSuggestions` results, briefly
  cached,
  OpenSearch-compatible array response.
- **Sales velocity** (`internal/salesvelocity`, `salesvelocity.go`, `docs/search-sales-velocity.md`):
  a collapsible row atop each result's Buyers with the copies sold
  a day over its window, from the newspaper's daily totals:
  `0/day` for a card that sold in the year but not the window, nothing for one with
  no sale in the year. On Magic a second row has Mana Pool's, `0/day` for any
  card that sold none lately and no row for one that never sold, and the `SalesVelocityMarket` cookie picks the one that
  comes first, which filters, sorts and the other pages go by
  (`velocityFor()`). Shown only to the Newspaper tiers (`newspaperTier`,
  news.go, through `SearchVars.CanVelocity`); other readers get an upsell
  line in its place unless `noUpsell` is set. Never in the oEmbed preview.
  The rate is coloured by the share of like-priced cards it outsells
  (`velocity-<pace>`), and an `↑` leads a card selling markedly
  faster in the window's last days.
  Arbitrage, Reverse and Global show a rate of `notableFloor` or more as text
  beside
  the card's name, upload's optimizer in the INFO column, with the row's
  details as its tooltip, for whoever reaches those pages.
  For a signature carrying `SearchSales` (`canSeeSales`),
  `fillRecentSales` sets the Buyers column's mode, the reader's
  `SearchBuyersMode` cookie or else the game's `search_buyers_default`
  (`buylist` or `sales`), and marks which results have orders. The search
  draws no sales: `js/search-buyers.js` fetches the panes from
  `/data/sales/` (§5.7).
- The desktop results also come as a grid of images (`result-grid` in
  `search.html`): the page holds both views, the `SearchResultsView` cookie
  picks the one it opens on and `js/search-grid.js` switches them. A tile
  carries the reader's preferred stores' prices (`storeOffers`), else the
  phone Cards' edge ones (`edgeOffer`). One card, or a page with a chart,
  has rows only.
- An auction house's seller (`ScraperInfo.AuctionMode`, also `GradedMode`)
  holds bids, not asks. Every place that compares or serves store prices
  walks `prices.storeSellers()` (or `storeSeller`, `storeSellerFold`,
  `filterSellers`, `sellerInventory`), which leave it out:
  search, arbit, alerts, the APIs (a key's own store list too), the offline
  payload, Sleepers, uploads, the chart archive, the store lists and the
  readiness checks; `rawSingles` and `comparableSeller` are only asked of
  what those hand them. The walking test in `load_test.go` parses the module
  and fails on any selector named `sellers`, `auctions` (the snapshot's
  auction houses), `sellerExact` or `sellerLower` (the store index's
  seller maps, whose names no other
  field has), on any receiver, in a function not listed there with that
  many reads and a reason, so a new
  read, a further read in a listed function and a stale entry all fail. It
  cannot see a seller reached through a method or a value it does not
  name, such as a `[]mtgban.Seller` handed on by a function that did read
  them: that read is the one listed.
- `/graded` (`search_graded.go`) is the search over the sellers of slabs
  alone (`SearchConfig.GradedOnly`), shown only where a `GradedMode` seller
  is loaded. It finds only the cards one
  offers, for a signature carrying `SearchLiveAuctions` a house has a lot of
  open (`SearchConfig.GradedLots`) or, for one carrying
  `SearchSales`, a slab of which has a sale on record
  (`SearchConfig.GradedSales`), the lots in a Live Auctions column of
  their own between Sellers and Last Sold (on a phone held upright, a
  pane beside the picture, on the sellers' side), never among the offers
  (`liveLots`, `gradedGroups`, `js/search-auctions.js`; ADR-0015 decision 7),
  and, for a signature carrying `SearchEbayListings`, each slab's fixed-price
  eBay listings in a block of their own headed "eBay" (a frame after the
  columns on a desktop, a pane between the sellers and Live Auctions on a
  phone; `ebayBlocks`, `ebayBlock`, `result-ebay`; ADR-0016): a slab's first
  listings and the rest it holds under "N more", each with its price,
  shipping ("shipping unknown" where the listing names none), a Best
  Offer mark and how long ago it was seen, linking to eBay
  (`rel="sponsored nofollow noopener noreferrer"`, counted as
  `ui.graded.ebay`); a reader without the flag gets no block. They are
  display only: no figure is computed across them, one never orders slabs
  or is a slab's price, a card with only eBay listings is not brought onto the page, and
  nothing but `ebaylistings.Store.For` reads them, so they are in no
  seller, search result, price, API, export, feed, alert or upload.
  A row of pills over the results narrows them to one of the graders found
  (`foundGraders`, `graderPills`).
  It lists each card's offers
  under their slabs' grades (`gradedGroups`: "PSA 10", "CGC 10 Pristine",
  a grader's unscored labels, then the other slabs) in place of the
  conditions, each scored grade's heading a link to the same search with
  its `grader:` and `score:` added (`gradeSearch`). The Buyers column is Last Sold, which shows no buylist and
  none of the raw copies' sales: for a signature carrying `SearchSales`,
  each grade's newest sales on eBay, auction houses and Mana Pool, the grades a store
  lists or a house has a live lot of open and the others folded, drawn as the
  Sales pane draws the recent orders (`gradedSales`), under the slabs' Sales
  Velocity row (`gradedVelocity`, both from `gradedSalesStore`; ADR-0012).
  eBay's come from the newspaper's pokemonpricetracker pull; a house's come
  from that pull and our own auction crawl, a sale both have from the crawl
  alone (ADR-0013); if the crawl's read fails, the load has
  pokemonpricetracker's alone and the job's problem says so. Magic's also
  has the slabs Mana Pool sold (`manaPoolGradedQuery`, ADR-0018). Every
  grade heading of the page carries the grader's population count where the
  newspaper has one (`gradedPops`, from `gradedPopStore`; ADR-0019). A
  sale whose source the site does not know is dropped and counted in the
  graded sales job's problem: the known ones are `ebay`, `fanatics`,
  `goldin`, `alt`, `heritage` and `manapool` (`sourceKeys`). Each line is labelled with
  its source
  and links to its listing where the site can build one (eBay, Fanatics,
  Mana Pool); a
  hammer price, before the buyer's premium, is marked as one and left out of
  the grade's median, as a best offer is, and so is a price whose basis the
  house does not state, marked `premium?`. On desktop
  that row is in the sidebar in place of Available In, which no slab has,
  and follows the card on show; on a narrow window and on the phone it heads
  Last
  Sold. Charts,
  alerts, exports and the price, buylist and velocity sorts are all of raw
  copies, and left off. `/randomgraded` opens it on a card a graded store
  the reader sees there lists. The page hides the sellers of its own
  list, `SearchGradedSellersList` (Settings → Search → Graded Page Stores, and the
  phone drawer's Graded Page Sellers), in place of `SearchSellersList`, so a
  seller of slabs hidden from search still shows here, and one hidden here
  still shows in search.

### 5.2 Upload (`upload.go`)

Accepts CSV (delimiter auto-detect: comma → tab → `;`, plus a `sep=`
header-row override), XLS (`internal/xlsread`; a compound file is read as
one whatever its name), XLSX (`excelize`, behind unzip and column limits), Google
Sheets, Moxfield decks, binders and collections (`moxfield` package), ManaBox
and
Archidekt decks (`manabox`, `archidekt`), CubeCobra cubes
(`cubecobra`), Mythic Tools lists (`mythictools`), TCGplayer
collection scrapes (goquery), Collectr showcase pages (`collectr`
package, `app.getcollectr.com`, Magic/Lorcana only), and plain decklists.
Collectr and TCGplayer collections are fetched through the
`Infrastructure().Uploader` endpoints. Besides a file or URL, the handler
takes pasted text and `hashes` rows posted back from search, the backpack
or a share; `UploadURLRedirect` turns `/https://…` into an upload of that
URL. Header/row parsing is in the `internal/docparse`
package: a per-upload parser from `newUploadParser(b)` (a
`*docparse.Parser`) exposes `ParseHeader()`/`ParseRow()`.
Row resolution goes through `Match` on the parser's backend
(preserving alias candidates and mismatch errors). Prices come from the same
`getSellerPrices()`/`getVendorPrices()` machinery as the API. The
**optimizer** picks the best store per card (highest buylist / lowest
retail within a percentage margin), with spread/absolute-value floors and a
profitability score from go-mtgban's `mtgban.Profitability`, the one
arbitrage uses, called with the store's offer as the price paid and the
comparison price as the price sold at, and no constant. Output: sub-tabbed
tables (singles/sealed/not-found, via `docparse.PartitionEntries()`), CSV
export, CardConduit estimate hand-off, sharable result URLs. Limits are
named constants (upload.go): `MaxUploadEntries`,
`MaxUploadProEntries` (granted by the `UploadOptimizer` signature
flag), `MaxUploadTotalEntries` (granted by a
`UploadNoLimit` flag, or implied by dev mode without `-sig`, the
CardConduit estimate, or, for a reader with `UploadBuylistEnabled`, the
Deckbox, TCGplayer CSV or price CSV export; the estimate and the Deckbox
export exist on Magic only). `MaxUploadBodySize` caps a request's
body on every signed page and a fetched file; `MaxUploadFileSize`
is how much of a multipart form is held in memory and the size the pages
quote. A sheet named like `mtgban` is read first; XLSX is unzipped under
`xlsxUnzipSizeLimit` and `xlsxUnzipXMLSizeLimit`, a row
holds `maxUploadColumns` columns, and posted-back rows stop at
`maxPackedRows`.

**Optimizer options.** The buylist optimizer's floors default to
`MinLowValueSpread` and `MinLowValueAbs` (`lowval`, `lowvalabs`,
`highval`, `highvalabs`), its margin has a default too (`minmargin`), and it can
price by store credit or market credit (`credit`, `marketCredit`);
`nocond`, `noprice`, `multiplier` and `maxqty` change how rows are read.
A row the reader moved (`readOptMoves`) stays with the store it was moved
to, and rows no store takes go to Not bought or Filtered out. Copies past a
buylist's limit go on to the next best store with room (`fullStores`). A row the
reader excluded from stores (a `!store` line, `readOptExcluded`, by the
line's price or the card's) goes to the best store left; on buylist, one
excluded from every store goes to Not bought with its exclusions, while
retail, which has no Not bought, offers Exclude only while the row has
another store to go to. A move to an excluded store lifts that exclusion.
The backpack a list was sent from keeps both, per side, in its entries'
`retailStore`/`buylistStore` and `retailExcluded`/`buylistExcluded`, and
sends them with the list again. The custom
buylist joins as the stores `CUSTOM`/`CUSTOM_SEALED`. `serveUploadTag()`
sends the picked rows to a store's cart (CK, SCG, SCGRetail, TCG), and
each split gets a "Load at" button where the store has one (§5.14).
`unpackSealed()` opens sealed rows into their contents, and identical rows
merge (`MergeIdenticalEntries`).

**Sharing and handoff.** A share link (api_upload_share.go) lasts
`uploadShareTTL`, holds `uploadShareMaxBytes`, and a
reader keeps `uploadShareMaxLive` live ones, behind a rate limiter.
`/upload/handoff` (`UploadHandoff`, upload_handoff.go) is the page another
site opens to hand a card list over: it reads the `Upload` grant off the
verified signature and shows the locked message without it, names the
sender only when its origin is one of `handoff_origins`, and records the
visit. `js/upload-handoff.js` receives the rows from `window.opener` by
`postMessage`, or from the fragment, since a cross-origin post arrives
without the session.

**Published stores.** With `UploadPublish`, `publishUploadStore` hands an
uploaded list to `Sessions.Publish` (`sessionstore.Registry`, hooks in
session_store.go), which installs it as a seller or vendor through
`updateSellers` or `updateVendors` for the running process. The admin
`removestore` action drops it.

**Ordering.** The sorting setting (`sortResults()`: `highprice`,
`alphabetical`, `setalpha`, `setchrono`, `highspread`, `profitability`,
`storeorder`) orders the rows on the server and numbers
each row's tie group (`numberSortTies`, written as `data-k-lead`); each row
also carries its card-property keys from `internal/uploadsort` (name, the
set's release date, the printing's own, number, finish, color, rarity) and
its TCGplayer Low price as `data-k-*`. `js/upload-sort.js` sorts the
results and each optimizer store by any column (the results' Index column by
the index picked from its header's menu), breaks ties by the reader's chain
of those keys (saved in localStorage, synced), and falls back to the
server's order. With no
column sorted, the tie groups lead a page as it loads; once the reader
picks from the chain's menu, the chain leads and the groups break its
ties. Stores tied on a row's best offer are ordered by
`internal/uploadtie`, by the `UploadTiebreak` rule (store credit, market credit, the store with most of
the list, or the `UploadTiebreakOrder` custom order, shorthand last); on a
buylist with a multi-select margin (`minmargin`) the rule is not read,
since every tied store gets the row there. The `storeorder` sorting lays
each optimizer store's table out as that store's invoice lists it
(`sortStoreOrder`, `internal/storeorder`), on a buylist and for the stores
the package orders; the other tables keep the submitted order.

**Card view.** `js/upload-view.js` shows an optimizer store's rows as a
grid of card images, for one store or all of them from the toolbar, and
remembers the toolbar's choice in localStorage (`mtgban_upload_view`); a
store's own button lasts for the page. With no choice kept, a phone
starts on it.

**Buylist or retail.** A request's `mode` picks the side and sets the
`uploadMode` cookie (path `/upload`); a request without one takes the
cookie, and a reader without `UploadBuylistEnabled` gets retail whatever
either says. A share reopened with `/upload?share=` is priced in the
reader's side, not the sharer's; its public page (`/upload/shared`) is
always retail. Every results page but a share's writes its side to the
`uploadMode` localStorage copy (`js/upload-exports.js`), which the input
page's radio also reads and writes, and which the backpack sends from any
page, since the cookie is not readable outside `/upload`. So the side last
used, however it was reached (the radio, search's Retail/Buylist buttons,
the results' Switch, a backpack send, Newspaper, Screener), is the one the
backpack's next send and the uploader's input page start on. Switch to
Buylist/Retail re-posts the rows on the page in the other side and opens
on the tab that was open, Results or Optimizer. It keeps the column sorts
and drops the optimizer's unticked rows, since a store's shorthand names it
on both sides and not buying from a store is not not selling to it.

**Phone menus.** A narrow screen keeps an optimizer store's buttons
and the form's store grid, each from its own width down, in menus that open
from the foot of the screen. Each is a popover whose box the CSS lays out in
the page on a wider screen, or where the browser has no popovers. Upload has
no mobile template: the mobile view puts the same page in its own frame,
with a Settings link of its own and the settings modal, as Newspaper,
Sleepers and Account have on phones.

**Bulk shelf.** On a buylist, a row the reader did not place goes to
Filtered out at Cool Stuff Inc's bulk rate when the shelf takes the card and
pays more a copy than the best store, or no store buys it
(`internal/bulkrates`: each game's rates, and the cards the shelf's notes
refuse).

**TCGplayer export prices.** An uploaded TCGplayer export's price is its
My Store Price, then TCG Marketplace Price, then TCG Market Price, the
first that is not blank or zero (`internal/docparse`). The TCGplayer CSV
download fills its TCG price columns for the row's sku in its
condition, as TCGplayer's own export does: TCG Market Price from
`TCGTrends`, TCG Direct Low from `TCGDirect`, TCG Low Price With Shipping
from `TCGPlayer` (`TCGSealed` for sealed product), and TCG Low Price from
`TCGItemLow`. It writes a row's loaded price to both seller columns, and
the market price to TCG Marketplace Price alone where none was loaded (the
lowest listing with shipping where there is no market price, as for sealed
product). The optimizer's Remove from TCG CSV is the same file with negative
quantities, each row in the condition it was loaded in.

### 5.3 Arbitrage (`arbit.go`) and Sleepers (`sleep.go`)

- The modes share one template/handler (`scraperCompare()`): **Arbit** (buy
  retail → sell to buylist), **Reverse** (same `mtgban.Arbit()` call with
  source/scraper roles swapped: pick a vendor buylist to sell into, compare
  against every seller's retail), and **Global** (`mtgban.Mismatch()`,
  seller vs seller mismatches above a minimum spread, and `mtgban.Arbit()`
  for its Median Sales section). Global buys at the source, singles and
  sealed alike, and each section is a reference: on sealed the EV indexes
  are sections, never sources, and "only Stable" applies to them alone
  (`sectionMode`). A copy is compared with the section's price for its own
  grade; only where the section lists none are its other grades' prices
  scaled to the copy's (`sameGrade`).
  Each table is cut to `MaxArbitResults` after sorting; Global
  shuffles and keeps `MaxResultsGlobal`, or a
  `MaxResultsGlobalLimit` preview for a reader without `AnyEnabled`.
  `ArbitEnabled` names the stores a reader may compare (`ALL` or a list),
  `AnyEnabled`/`AnyExperimentsEnabled` and `Stores.GlobalAllowList` gate
  Global, and the cookies `ArbitVendorsList`, `ReverseVendorsList` and
  `GlobalVendorsList` hide stores. The comparisons are kept on the
  `prices` snapshot (arbit_cache.go, `p.arbitRows`), keyed by view, stores
  and Direct listings, up to `arbitHeldRows` rows with the least
  recently used evicted, and carried to the next snapshot for the stores
  it still publishes, so a filter or sort change does not recompute
  `mtgban.Arbit`. With `UploadCustom`, the reader's custom buylist is one
  more vendor on Arbit (`newCustomBuylistVendor`), and TCGDirect is
  compared with its own stock counts (`withDirectStock`). Each section
  gets the stores' cart buttons (§5.14).
  A filter bar (`arbit_filters.go`, `js/arbit-filters.js`) sets the
  reader's `arbitState`: condition, finish and rarity picks; min/max on the
  table's price columns and the spread; min difference, quantity and
  profitability; and the on/off options (`FilterOptKeys`/`FilterOptConfig`:
  RL, ABU4H, no CE/30A/WCD, no oversize, no tokens, decklists, SYP, stocks,
  legit, stable, tradable). Unset fields take the page's defaults
  (`arbitDefaults`), and
  the spread and difference are held to per-page floors
  (`arbitMode.floors`; Global's spread floor is the AnySpread tier gate,
  lower for the Median Sales section: 50%, or 25% with AnySpread; its
  sealed default is 25%).
  Price, max-spread and quantity limits are row checks on the shown
  columns (`arbitRowFilter`). Every generated link
  carries the state plus `f=1`. Applying, sorting or restoring the
  defaults saves the state client side in a cookie, `ArbitFilters` for
  arbit and reverse together and `GlobalFilters` for global
  (`arbitSavedCookie`); a request without `f=1` reads it
  (`requestArbitState`), its own `sort` still applying to that view.
  For a signed-in reader the same state rides the synced preferences
  (`mtgban_arbit_filters`, merged per page group by apply time), and
  `ArbitFilters.refresh` rewrites an older cookie on load and after a
  sync, reloading once where the page was drawn from older filters.
  Named presets of the bar (`js/arbit-presets.js`, localStorage
  `mtgban_arbit_presets`, synced and merged preset by preset like upload's)
  are listed per page group in a Preset select; a preset matches the page
  when the two queries agree once each drops the keys the page ignores and
  those at its defaults (`arbitMode.presetNorms`). With a preset selected,
  Restore defaults goes back to its filters, not the page's. The pin beside the
  select makes the preset a store shows the one it opens on, per page
  (arbit, reverse, global), without changing the saved filters; the store
  picker and a link with no `f=1` follow the pin, and a store picked from
  a pinned one opens on the saved filters (localStorage
  `mtgban_arbit_pins`, synced and merged store by store by when each was
  set).
  Sort orders (`arbitLess()`: available, sell price, buy price,
  profitability, diff, spread, edition, alpha).
  Arbit and Global, not Reverse, also compare against the median sale, of
  recent orders' prices on both marketplaces, as one more vendor
  (`Markets.MedianSalesVendor`), for a signature carrying `SearchSales`.
  For the same signature, Magic's Arbit ends with Running Low
  (`newRunningLowVendor`): the cards getting scarce, at their market price
  (`docs/arbit-running-low.md`).
- **Sleepers** scores cards by how often they appear as opportunities across
  all seller×vendor pairs (`getTiers()`), plus variants: long-unreprinted
  (`getReprints()` — the age and price floors are not in sleep.go: they live in
  product.go's `getReprintsGlobal()`
  (`YearsBeforeReprint`/`MinimumReprintPrice`), which builds the snapshot
  `getReprints()` reads via `GetReprints()`, see §5.5), CK hotlist growth
  (`getHotlist()`), market-gap (`getGap()`), copies sold a day
  (`getVelocity()`, on a log scale), sales speeding up this week
  (`risingSleepers()`, on fixed steps). Scores are normalized onto S–F
  tiers (`SleeperLetters`), the `MaxSleepers` priciest
  cards per tier and how many it found when more. A seller of
  slabs (`GradedMode`) is left out. Its pages are `reprint`, `mismatch`,
  `gap` (with `ref` and `target` stores, a preset pair unless the signature
  carries `SleepersCYOA`), `hotlist`, `velocity` and `rising` beside
  the index. Hidden stores come from `SleepersSellersList`/
  `SleepersVendorsList`, skipped sets from the synced
  `SleepersEditionList`, and the tiers are cached per pair of stores on the
  `prices` snapshot (`sleeperCache`), carried across publishes for the
  pairs whose stores did not change.

### 5.4 Newspaper (`news.go`)

The report pages (spike score combined/plain, vendor-listing
increase/decrease, CK buylist increase/decrease), defined declaratively
with their SQL (`newspaperPagesInitial`), all query one PostgreSQL
`NewNewspaperDB` populated by external scripts into `scripts__*_cards`
tables. Each page's query filters on `game_name`, substituted per
deployment from `gameMap` (full game names for every game `matcher`
registers — without an entry, every refresh
logs it, pages left empty — each TCGplayer's exact `productLineName`,
which is what the newspaper stores); the short form for the navbar wordmark
comes from the sibling `gameBadgeMap`. `cacheNewspaper()` refreshes on its
cron into an atomic pointer (`newspaperPagesPtr`), caching both a same-day
and a delayed variant of every page's query (`Results`/
`Results3Day`), toggled per request by the `NewsEnabled` sig flag/cookie:
`1day` shows the live edition, `3day` the delayed one, and `0day` either,
by the `BanNewspaperPref` cookie. The ones reading CK's buylist (combined
spike score,
buylist increase, buylist decrease) set `NeedsBuylist` and show on Magic
only. An edition whose query fails, comes back empty or with under half
the cached rows keeps its cached slice, and a page `newspaperStaleAfter` past
its last
refresh says so. The spike pages' card ids go to
`newspaperUUIDsPtr`, which `on:newspaper` reads. `?page=syp` lists
TCGplayer's Store-Your-Products buylist (`syp.html`), `MaxSYPResults` a page,
with a CSV download. The same reports are served by API
v2 (`NewspaperAPI`, §5.7). `DefaultPageSize` rows a page
(doubled by `NewsLarge`), filterable by
edition/rarity/price bucket/finish/%
change. `js/news-filters.js` saves each report's filters and sort when the
reader applies them, in the synced preferences (`mtgban_news_filters`,
merged report by report like the arbitrage filters), and a link naming
only the report replaces itself with the saved query (less the sort on
the mobile page, which has no sort control and saves the report's
filters beside the sort already saved).

A matched row keeps the card's rarity in `Rarity` and its `calc_date` in
`Date`; a row whose TCGplayer id matches no card is dropped at cache
time. The page and the API filter and sort a report through one pure
function, `newsFilter` (a `newsQuery`: set, rarity, finish, bucket, the
synced `NewspaperList` preference's skipped sets, and inclusive bounds on the
report's `Priced` and `PercChanged` columns), into a new slice, so the
cached one is never reordered; the page then pages it. The page's links
send 0 for an unset bound, which it reads as none.

### 5.5 Sealed EV (`product.go`)

`runSealedAnalysis()` computes per-set values (TCGLow, TCGDirect,
low-minus-bulk, CK buylist, Direct-net; foil variants) by summing card
prices (`runRawSetValue()` → `ProductKeys`/`ProductFoilKeys`): the
low-minus-bulk total leaves out cards at `bulkPrice` or under, and
the CK buylist total counts a card CK does not list at a per-rarity bulk
rate (`bulkBuylist`); foil totals are kept apart except for the set types
`combineFinish` names. It runs on its cron (§2.1) and once the prices
load, and publishes its results whole in `infosPtr` (`GetInfos()`). It
also rebuilds the reprints snapshot
(`getReprintsGlobal()`, feeding Sleepers' `getReprints()`, §5.3), computes
the CK buylist metrics over its window from `PricesArchiveDB`/`timeseries`
(`hotlist`, `newhigh`, `highest`, and `goodP90`, the P90 "good" price of a
card with enough buying days, via `buylistMetrics()`), then rebuilds
CK's buylist signals, and loads the
TCGplayer catalog (`tcgplayer-catalog.json.xz` beside the datastore,
published in `tcgCatalogPtr`) CSV exports rely on. The TCGplayer SKU index an
upload's SKU column resolves through is not part of it: it sits on the
`prices` snapshot beside the Cardmarket id map (`internal/tcgskuparser`,
§2.2), built with the TCGplayer sellers it describes. The editions snapshot (set lists,
categories, parent/child trees) published for the Sets/Sealed pages is
built separately, by `newEditionsSnapshot()` as part of a datastore load
(§2.1) — not by `runSealedAnalysis()`.

`product_odds.go` builds, with each datastore, every source product's
expected copies per card (`newProductOdds`, from `sealed.ProductCounts`);
`oddsLabel()` words it for the search sidebar as the copies every product
holds, `N+`, `~X each` from about one expected copy, or `1 in N`.

### 5.6 Charts (`chart.go`, `chart_resolve.go`, `api_chart.go`, `timeseries/`, `db_migration/`)

`timeseries` is a PostgreSQL client over the long tables (`db_migration/`): a
`providers` lookup, a `variants` table (one row per printing: Magic
filed under `mtgban_id`, the matcher's id, with the alias columns
`(mtgjson_uuid, is_foil, is_etched, is_alt, language)` kept for lookups, where
`is_alt` marks the Alternate Fourth Edition copies, and non-Magic by TCGplayer
product + sub-type, with no `mtgban_id`), and a
`prices(ban_id, date, provider, price)` table with one row per provider. It
is partitioned by `ban_id` range (`db_migration/retired/repartition/`): the sequence
block cut by a census, and one partition per non-Magic category, created by
the writer.
Charts, buylist metrics and the screener read only these. The tcgcsv ingest
writes only the long tables and takes its resume and freshness dates from
`price_dates`.
Datasets carry a `provider` id and no `index`.

`stashInTimeseries()` (a cron, §2.1) snapshots current prices,
normalizing non-NM conditions up via grade multipliers
(`defaultGradeMap`), into the long
tables: a Magic deployment through `stashMagicTimeseries`, which resolves each
card's `magicID` with `ResolveMagicBanID`, and any other through
`stashNonMagicTimeseries`. A non-Magic deployment's ban_ids are not drawn
from the identity sequence: a new non-Magic variant is filed under `timeseries.TCGBanID`,
`category<<40 | product<<8 | sub-type code`, by the snapshot and the tcgcsv
ingest alike (`EnsureTCGVariants`). Variants filed before that keep their
sequence ids, so existing `ban:<n>` links and price rows stand; Magic still
mints from the sequence, since an mtgjson uuid does not fit in a bigint.
Reads are already game-agnostic: `resolveChartTarget()` (chart_resolve.go)
accepts `ban:<n>`, `tcg:<n>`, `scryfall:<uuid>`, `mtgjson:<uuid>`, or a bare
id, and non-Magic cards chart correctly. Lookback
is per-request, not a fixed per-tier table: `chartLookback()` reads days from
the signed `SearchChartLoopback` ACL param, defaulting to a short window when
absent/invalid, and a long one in dev mode without `-sig`. `/data/chart/{id}`
(`ChartDataAPI`) returns Chart.js-ready datasets plus checkpoint annotations
for any id form above. A bare integer is tried as the game's own card id,
then as a `ban_id`, then as a TCGplayer product; `ban:` and `tcg:` force
one reading.

A request's `range` (days) is clamped to the tier's ceiling by
`chartWindow()`; the page first draws `defaultChartRange` or
the range kept in the `SearchChartRange`/`SearchChartMultiRange` cookies,
and the API answers with `maxLookbackDays` and `loadedDays`. `chart=` and
`/data/chart/` take a comma-separated roster of ids, up to a cap: one line per
card and reference price, read `chartRosterConcurrency` at a time,
with the cards' checkpoints merged (`multiCardCheckpoints`). A read that
fails answers 503 and not an empty chart. A chart draws one dataset per
provider with data, in the order of `providerRegistry`, built from the
datasets file (`buildProviderRegistry`); a dataset with no `provider` id
is logged and left out.

`walkSnapshotPrices()` takes the first entry of each card from the stores
a dataset names, dated by the scrape (`snapshotDate`), a non-NM retail
entry's `RetailPrice` field replacing the scaled price, and skips stores
published from an upload. A non-Magic snapshot leaves the TCGplayer series
(`timeseries.TCGCSVProviders`) to the tcgcsv ingest while that ingest
filed the category within `ingestQuietAfter`. Only one stash
runs at a time.

A chart's markers are the card's bans (Magic: the published ban list,
`banlist.go`, the last `banlistYears`; other games: the curated document)
plus set releases and the card's reprints from the editions snapshot
(`setCheckpointsFromEditions`), reloaded by a cron (§2.1). `timeseries`
also holds the screener's movers query (`GetMoversLong`, §5.15), the
`tcg_products` table, `Notify` (Postgres NOTIFY) and the `price_dates`
upkeep. `docs/chart-page-loading.md`, `docs/chart-hidden-stores.md` and
`docs/price-pipelines.md` have the page's loading order, the stores a
chart leaves out and who writes which series.

### 5.7 BAN Price API (`api_banprice.go`, `banprice/`)

`/api/mtgban/{retail|buylist|all|sealed}[/<set-code>|<uuid-or-hash>].json|
.csv`, plus flat `sets.json|.csv` and `stores.json|.csv` endpoints (version
"1"). Output: `{meta, retail: {id: {store: BanPrice}}, buylist: …}` where
`BanPrice` — in its own `banprice` package, importable by external
consumers — carries regular/foil/etched/sealed prices plus optional
per-condition (`Conditions`) and per-quantity (`Quantities`) breakdowns.
Query params: `id` mode (`tcg`, `scryfall`, `mtgjson`, `name`, `mkm`, `ck`;
unset or unrecognized falls back to the card's own internal uuid, not
scryfall), `language` (a code or a name: a copy of another set's card in
another language shares its original's `mtgjson` and `scryfall` ids, and
answers them in place of the original only when it names the copy's
language), `qty`, `conds` (on as true, 1, on or yes, off as false, 0, off or
no or unset, another value refused), `finish`, `vendor` filter (must be a subset of the
enabled stores), `tag=names` (full store names instead of shorthands), and
`filter=singles|sealed` on the `/sets`/`/stores` endpoints. Access scoped by
sig params `API` (an explicit store list, for both sides, or `ALL_ACCESS` —
expanded at request time from the live sellers minus the retail blocklist
and the live vendors minus the buylist one — or `BASE_ACCESS`, the main
region's singles stores with the indexes as metadata only, or
`DEV_ACCESS`) and
`APImode`; a request with neither `sig` nor `API` falls back to
`Config.Stores.APIDemoStores`, and a client address gets a few card and a few
set requests a UTC day (`keylessCardsPerDay`, `keylessSetsPerDay`, counted in
memory by `internal/dailycap`), then 429. It is refused, with 403, every full
dump, and `all` and `singles` whatever they name; the sets, stores and
finishes lists are not counted. An unknown dump name answers "Not found". A search answers
sealed products, on any path, only to the `sealed` mode, as the sealed dump
does.
A `.csv` answers only a retail, buylist or sealed request narrowed to a
set, a card or a finish; an unfiltered, `singles` or graded one answers
`Invalid request`. `conds` is forced on for a one-store request, and
otherwise honored only on a set or card request, or with `DEV_ACCESS`.
Other user APIs: `/search/decklist/tcgplayer/`,
`/search/decklist/cardmarket/` (`TCGHandler`, `MKMHandler`: a sealed product's
decklist as that marketplace's CSV, keyed to store SKUs), `/data/prices/{ids}`
(`BatchPricesAPI`, batch best-retail/best-buylist for a capped list of ids, or
one side read from the store `?seller=`/`?vendor=` names, the Preferred Stores
in the Search settings), `/data/sales/{ids}`
(`SalesPaneAPI`, search's Sales panes, a third column or the Buyers
column's switch where there is no room, for a capped list of ids, from the
recent
orders in memory, Mana Pool's among them, for a signature carrying
`SearchSales`, ADR-0009, ADR-0018),
`/api/palette/*` (public metadata for the command palette), and
`/api/mtgban/search/` (`SearchAPI`, which shares `searchPrices` with the
site's `/search/export/`, `SearchExport`). An API search with no signature,
in the URL or the cookie, is refused with 403; CSV needs `SearchDownloadCSV`;
results stop at
`MaxAPISearchResults`, and a cut CSV says so in `X-MTGBAN-Cut`.
`openapi/v1.yaml` and `openapi/v2.yaml` describe the versions and are
served under `/openapi/`; `docs/api-v2-performance.md` has the v2
builder's timings.

`/api/v2/` (version "2", `PriceAPIv2`, `api_banprice_v2.go`) serves the same
endpoints, options and access as v1, and v1's CSV, and names v1's `all`
`singles`, keeping `all` as its alias. Its JSON prices are
`{id: {finish: {store: [{condition, price, qty, available}]}}}`
(`banprice.V2`): the finish is the card's `FinishSlug` (`sealed` for sealed
product), and a store's list has one entry per condition, best first
(`banprice.ConditionOrder`), holding its best price in that condition
(lowest retail, highest buylist), across every uuid the id covers, rounded
to the cent; a price that rounds to nothing is left out. `qty` is
the copies the store's own listings in the condition hold, summed (on a
buylist, the copies it buys); `available` is every copy in the condition
on sale there at any price, from the entry's `Available` where the scraper
counts them (Mana Pool does, keeping no quantities of its own), TCGplayer
Direct's stock, or TCGplayer's listed copies, both of TCGplayer's from the
newspaper scrape while it is fresh and TCGplayer's none for a
printing the scrape capped. An absent `qty` or `available` is unknown,
never zero, and an absent `qty` on a buylist is no limit. `condition` is
absent for sealed, and for an index store unless `api_only_stores` names
it, so a client reads it per entry rather than from `index`. A printing's
whole stock is the sum of `available` over its conditions, where every
condition has one.
`currency` (USD, CAD, EUR, GBP or JPY) picks the currency of every JSON
price, search and slabs included, and `meta.currency` names it. A store that
quotes it gives its own price back, its dollars divided by the rate its run
used (`currency.Display.For`), and any other is converted at the site's rate;
both from the dollars the dump holds, then rounded to the cent or the yen
(`showIn`). An unknown currency, one with no rate, and any but USD on v2's
`.csv` are errors (`apiCurrency`): unlike a page, a response never falls back
to dollars.
v2's JSON reads neither `qty` nor `conds`: the list always carries both.
v2's `.csv` is v1's output and reads both as v1 does.
v2's `stores.json` lists the caller's stores as objects, sellers and
vendors apart (`banprice.Stores`): shorthand, name, country, the currency it
quotes where that is not US dollars, and whether a store is sealed, an index
(its prices quote a market, with or without a `condition`) or carries `qty`,
a vendor's credit multiplier, and when its prices were collected.
`finishes.json` (v2 only) lists the finish keys the game's prices use with
a label and a count, commonest first; `filter=singles|sealed` narrows both.
Slabs are v2's alone (`api_graded.go`), under `graded[/<set-code>|<id>].json`
and `search/retail/graded/`, JSON and retail only, for a key with the
`graded` mode: every other price endpoint and search, and v1's `stores.json`,
leaves a `GradedMode` seller out whatever the scope. Their `condition` is the
grade the Graded page lists them under (`slabGroup`), with the slab's
`grader`, `score` and `label`; a store's list has one entry per grade and
label, in the page's order (`compareSlabs`). v2's `stores.json` marks such a
store `graded`, and takes `filter=graded`.
v2's JSON takes no `tag`: its prices are keyed by store shorthand, which
`stores.json` maps to each store's display name. Its `.csv` prices are
v1's CSV and still honor `tag=names`. v2 spells MTGBAN ids `ban`, where
v1 spells them `mtgban`. An `id` outside `ban`, `tcg`, `scryfall`,
`mtgjson`, `mkm`, `ck` and `name` is refused with an error, `mtgban`
included, where v1 falls back to MTGBAN ids. With `id=mkm`, a card is
keyed by the product the Cardmarket shelves price it under, read off its
first entry (MKMLow, then MKMTrend, for singles, and MKMSealed for sealed
product), and by the datastore's `mcmId` only where they do not price it:
the datastore names a Cardmarket id for few non-Magic cards. A printing's
finishes can then sit under two ids, where the shelves price one finish
under a product the datastore's `mcmId` does not name and do not price
the other. A response takes the shelves once, so its cards all come from
one snapshot.
A v2 path can name the id system its card id is in,
`<endpoint>/<system>/<id>.json` (`v2IDSystems`: `ban`, `mtgjson`,
`scryfall`, `tcgp`, `cm`; `history/<system>/<ids>` too), and the id is then
looked up in that system alone (`v2SystemUUID`). Another system is refused
with an error. A Cardmarket id resolves through the shelves' index
(`prices.mkmIDs`), then the datastore's ids; one naming several cards names
none.

Price paths take several ids with commas between them, as history's do
(`retail/a,b.json`, `retail/cm/a,b.json`, `v2PathCards`): an id naming no card
is left out, and a list naming none is not found. Without a key, each id
counts toward the day's cards. v1 takes one id.

What a v2 id returns is decided by `v2SystemFinishes`, for prices and history
alike: a BAN id is one finish of a card, and any other id is every finish that
carries it. The etched Karmic Guide of MH2 is a TCGplayer and a Cardmarket
product of its own, beside one product for the nonfoil and the foil:

| Id | Example | Returns |
|---|---|---|
| BAN | `ban/42976d5f-cc7a-5a46-9501-139ea9059320` | nonfoil |
| BAN | `42976d5f-cc7a-5a46-9501-139ea9059320_e` | etched |
| MTGJSON | `mtgjson/42976d5f-cc7a-5a46-9501-139ea9059320` | nonfoil, foil, etched |
| Scryfall | `scryfall/915b4638-b1ec-4045-80e6-f05fb1e2a87c` | nonfoil, foil, etched |
| TCGplayer | `tcgp/240134` | nonfoil, foil |
| TCGplayer | `tcgp/240828` | etched |
| Cardmarket | `cm/566655` | nonfoil, foil |
| Cardmarket | `cm/567625` | etched |

- With no system named, an id is read as MTGJSON's, Scryfall's, TCGplayer's
  and then BAN's (`v2BareSystem`), never as Cardmarket's, whose product
  numbers TCGplayer gives to other cards. A BAN id can also be another
  system's: in Magic the nonfoil's is the card's MTGJSON id, and some
  One Piece, Pokemon and Flesh and Blood ones are TCGplayer's. It then returns
  what the other system's does, and `ban/` asks for the one finish.
- A foil filed as a card of its own, such as 7ED's `29★`, has MTGJSON and
  Scryfall ids of its own, which return it alone.
- A finish of the card with no id in the system stays in the answer, and an
  outdated id no finish carries returns them all.
- Only Magic has MTGJSON and Scryfall ids for singles.
- v1 has one rule: any id returns every finish (`finishUUIDs`).

`/api/v2/search/` is v1's search (`SearchAPI`) answered in v2's shape: the
same query, scope, key store scope and sort pick the cards, and each store's
entries for them that the query's store, condition and price filters keep
(`sellerEntryFound`, `vendorEntryFound`, shared with the search page) are
filed as the v2 price API files them (`sellerSearchV2`, `vendorSearchV2`).
Its JSON keys cards as v1's search does, by `scryfall` and by `mtgjson`
for sealed, but takes the `id` a request asks for, sealed included, and
refuses one v2 does not know. Stores are keyed by shorthand, as in all of
v2. Its `.csv` is v1's search CSV. On both API searches a key's store
scope replaces the search block lists, as on the price endpoints
(`apiEnabledStores`): an explicit list is the whole policy, and
`ALL_ACCESS`/`BASE_ACCESS` leave out what the config's
`search_block_list`/`search_buylist_block_list` name, whatever the
signature's own `SearchDisabled`/`SearchBuylistDisabled` say. Each side
has its list, so a store one side's block list names is still served on
the other where it trades there under the same shorthand, on the price
endpoints, `stores.json` and both API searches alike.

A store `stores.api_only_stores` names is the price API's alone: the price
endpoints, `stores.json` and both API searches serve it to a key whose
scope reaches it (`ALL_ACCESS`, or a list naming it), and the site hides it
from every reader, a key signed into the site included: the search page,
its export, every surface reading the search block lists, Arbitrage,
Reverse and Global as a source or a table whatever `ArbitEnabled` grants,
their settings grids, the search and upload store lists, the palette's,
and the guide's store reference. Nor can a search read a hidden store
(`refuseStores()`, searchfilter.go): a price filter comparing with one finds
no price, a pool of one is empty, and the sorts' preferred store skips it. A
custom buylist rule reads only the stores Settings offers for it. The same holds for a store outside an API key's scope;
a store the reader hid for themselves stays fair to compare against.
`TCGItemLow` alone reaches the search page,
as the second price on the TCGplayer row, never as a row of its own.

`/api/v2/newspaper/` (`NewspaperAPI`, `api_news.go`) serves the live
edition of the newspaper's reports: `newspaper/reports.json` lists the
reports a deployment carries (declared and shown, loaded or not), each
with its columns (field, title, a kind from the heading's flags,
sortable), the filters it takes and their values, and reads no options;
`newspaper/{report}.json` and `.csv` are one report filtered and sorted
by `newsFilter`, then paged at `newsPageSize` rows by `page=`,
with `rows` (matched, before paging), `page` and `pages` in meta or the
`X-MTGBAN-Rows`, `-Page` and `-Pages` headers. Rows are keyed `ranking`,
`id` (the mtgban uuid), `name`, `set`, `number`, `finish`, `rarity`, then
the report's column fields; a number that is not finite is `null` in
JSON and an empty CSV cell. An unknown report, an option the report
does not take, a value outside its lists, a bad bound, `dir`, `sort` or
`page` is a 400; a signature whose `APImode` lacks `newspaper` (or
`all`) a 403; a report whose query has never succeeded, or a cache with
none, a 503 with a `Retry-After`; a report whose query found no rows
(`NewspaperPage.Loaded`, set by `cacheNewspaper`) an empty 200. Responses
are public-cacheable to the next scheduled refresh (`newsCron`; briefly while
the cache predates the last scheduled run or
is stale) with an `ETag` over the body, compared weakly for a 304,
and `Last-Modified` from the refresh. The mode is sold as the
`newspaper` add-on in `apiproductlist` (`grants_mode`), which the plans
page shows only with `api_gateway.show_newspaper_addon`. It is a
checkbox on the À la carte and Base Access cards and included in All
Access. The site serves a `stores.json` of its own,
`/api-plans/stores.json` (`APIStores`: unsigned, GET only, 503 until the
stores load, `public, max-age=300`, `{game, stores, sealed}`, without the
`ev` family and the stores the search block lists hide): one family per
`ScraperInfo.Family`, keyed by it lowercased, counting only scrapers the
dumps bucket lists, so an uploaded session store never joins one. Every
singles family is under `stores`, the bundled one first; the gateway knows
it from the price list's `bundled_store`. It carries `base` per family
(true when Base Access covers at least one of its singles scrapers) and a
top-level `sealed` list of the families selling sealed, both ignored by
the gateway. It shows the Singles and Sealed store rows on every
package, the family À la carte's `bundled_store` names (TCGplayer) locked,
the chips lit by the package's scope and picked by hand on À la carte.
`docs/api-v2-newspaper.md` has the design and the read-cost table. A path
with no `.json` or `.csv`, with a `/` in it, or `reports.csv` answers 404;
the CSV carries `X-MTGBAN-Date`, `X-MTGBAN-Refreshed` and `X-MTGBAN-Stale`.

`/api-plans` is the `API` nav page (`APIPlans`, api_plans.go), rendered
from `apiproductlist` (`apiPlansVars`: the gateway URL, the trial length,
the store families, `Config().APIGateway.Games`). `/api-trial` and
`/api-login` are its sub-pages (api_handoff.go): `apiHandoff` sets the
`BAN_HANDOFF` nonce cookie (path `/auth`, short-lived) and redirects to
Patreon with a `handoff:` state, and `finishAPIHandoff` checks the
purpose, the nonce, a verified email and the tier, mints an `apihandoff`
token (email, name, purpose, game, nonce, a short expiry) with the
gateway user's secret, and redirects to the gateway's `/trial` or
`/session` with `?t=<token>`, and `return_to` when the origin is trusted
(ADR-0006).

`/api/v2/history/` (`HistoryAPI`, `api_history.go`), one route, serves
daily prices from the timeseries archive for one card (`history/{id}.json`,
in the finishes `v2SystemFinishes` reads the id as), a batch of
comma-separated ids in the path
(`history/{a},{b}.json`), or a set in pages (`history/{set}.json`,
`history/sealed/{set}.json`, `page=`); a single segment is tried as a set
first, a list with a comma never is. `.csv` in place of `.json` answers
the same points as rows of `id,finish,store,section,date,price`, `meta`
in `X-MTGBAN-*` headers. The range is the signature's `APIlookback`, or a
default without it (`range=` narrows it), within a budget of
card-months, a card being one printing in one finish
(`historyCardsAllowed`), counted on the finishes the ids resolve to; a
batch of one id is exempt, and one naming several times more ids than the cards
allowed (a printing has a few finishes at most) is refused before
it resolves. Cards map
to archive ids through the warm variant cache (`cachedBanIDForCard`);
one `HGetAllByBanIDs` read serves the request, a few at a time per host,
a request waiting briefly for a slot. Providers are keyed by
`historyDefaultKeys`, built from `timeseries/providers.json` (each
provider's seed row and `history_key`, which tests hold to the SQL seed,
the `Provider` constants and the doc's table); a dataset with a provider
id may re-key it to a key no other provider holds (`buildHistoryKeys`,
published with the chart registry). The JSON shape is card id, finish,
store key, then `{dates, prices}` oldest first; `meta.latest` is the
newest day. Responses are public-cacheable with an ETag to the next
archive write (the price stash's runs, and off Magic the runs of
the `mtgban/tcgcsv` workflow), briefly while
one of those writes may still be landing, and
`no-store` while this process writes; errors
are JSON with real statuses. The mode is `history`, a package of its own
in `apiproductlist` with `lookback_days` and no store scope, which the
plans page shows only with `api_gateway.show_history_package`.
`docs/api-v2-history.md` has the design and the read-cost tables. `id`
takes v2's id modes (400 otherwise), defaulting to `scryfall`, or
`mtgjson` for sealed. It answers 503 with a `Retry-After` until the
variant cache is warm and when its slots are busy.

### 5.8 Discord bot (`discord.go`, `embed.go`, `internal/embed/`)

`discordgo` session with the Guilds, GuildMessages and MessageContent
intents. Commands: `!card` /
`?card` (sealed) price embeds — an uncapped index section plus retail and
buylist sections capped at the `MaxCustomEntries` best prices each
(internal/embed/embed.go), with a 🔥 suffix on a high ratio and a 🚨 on a
buylist row priced above some listed retail price; `$$card`
last-sold lookups (with fetch and message-edit timeouts);
`[[card]]`, recognized only in the channels the config names
(`development_channel_id`, `recap_channel_id`, `chat_channel_id`), and
`{{card}}`, recognized in any channel. `messageCreate` ignores everything
until the stores load, bot authors, messages too short to name a card, the
changelog channel, and, in dev mode, every channel but the development one.
`!` and `?` lookups use
the site's block lists plus `ABUCredit`, `ABUCreditSealed` and `CKBLLast`,
keep US stores (indexes exempt), and quote NM buylist prices only.
`guildCreate` posts "New bot install" through `UserNotify` for a guild
joined within the last minute. The bot also reads the changelog channel
for `/changelog` and names a Discord id for the Account page (§5.16).
`discordgo` runs every handler on a bare goroutine, so `guildCreate` and
`messageCreate` each defer `recoverJob()` (recover.go), as does the
goroutine a `$$` lookup fetches on: a panic on one of them is reported
(§2.2) and costs that one event (a `$$` reply falls back to the timeout)
rather than the process. The scans the search of a
`!card`/`?card` lookup fans out to (`searchParallel`) recover their own
panics, so one that panics costs only its side of the reply's prices.
Automatic affiliate-link rewriting (`matchStoreLink`: Card Kingdom, Cool
Stuff Inc, TCGplayer, Star City Games, Manapool, CardTrader, Amazon, and
eBay only while the affiliates file holds an `EBAY` code) is
gated to the configured Discord server *and* the default game, so a non-Magic
deployment's bot never rewrites links. Webhooks — a separate channel from
the bot session, via `internal/notify`, configured per
`Config.Discord.UserWebhookURL` / `Config.Discord.ServerWebhookURL` /
`Config.Discord.APIWebhookURL` — deliver server notifications:
reload/refresh, panics (with stack trace), shutdown, checkpoint/datastore
reload failures. A post longer than Discord accepts is
cut to fit, and one Discord refuses is logged, as is one that fails before
Discord answers, without its URL.

### 5.9 Admin (`admin.go`)

One handler, `Admin`, which calls a function of its own for each action,
tool, editor and table, driving its tabs —
Dashboard, Usage, Searches, Metrics, Alerts, Invites, People, Files and
Tools; Files lists the editors (Config, Checkpoints, Access, Affiliates,
Datasets, Infrastructure, Key Overrides) — through
command dispatch: scraper refresh via
GitHub Actions dispatch (`refresh`) or direct reload (`reload`, `table`, `tag`),
log download or redirect to the CI log (`?logs=`), and the `tool`
family (`adminTools`), the Tools tab's server actions and admin tools:
`datastore` (`s.startDatastoreReload`), `config` (reload
config plus the files it names, §2.4), `checkpoints`
(chart checkpoints), `snapshot` (stash into timeseries), `metricsfold`
(the fold of feature minutes, now: `foldMetricsNow`), `server` (process exit
only), `newKey`/`demokey` (API-key
generation, `user` and `duration`, which has a default; `demokey` also
takes `package` and `store`, scoped by `demoKeyScope`) and `endlogins`
(ends every login of `email`, §3.2). Every
command but `logs` changes state, so it runs only from a POST
(below; the Tools tab's buttons and the scraper names are small forms).
`?download=variantmap` (`serveVariantMap`, admin_variantmap.go) downloads
`variant_map.tsv`: `mtgjson_uuid`, `is_foil`, `is_etched`, `is_alt`,
`language` and `mtgban_id`. The Searches tab (`?page=searches&window=`,
admin_searches.go) ranks the search votes over the window picked, up to a row
cap, with the carousel tiles. The Alerts tab (`?page=alerts`,
admin_alerts.go) shows the game's latest `adminAlertsLimit` alerts
and totals by status, side and delivery, cached like usage. The Metrics
section (`?page=metrics`, admin_metrics.go) has the views overview,
remove, invest, feature, health and explore, its rules in
`internal/metricsreport` (§5.11). The People tab also lists the API users.
The Invites tab (`admin_invites.go`) mints limited-use invite links for a
tier from a POST, lists them with their acceptances, and edits and
revokes them (ADR-0011). The Files tab holds the JSON editors, one at a
time from a column of the files (`?page=<file>` opens one): the config,
checkpoints, ACL/access table, affiliates, chart datasets, infrastructure
file and key overrides; the datasets and
infrastructure editors are read-only when the config names no path for
them, and the infrastructure one shows the file alone, without the keys
the deployment's own config sets. Key overrides are edited as JSON
there. `overrides.go` holds the store:
`key_overrides.json` beside the config in the config bucket, a
`KeyOverrides` map of shorthand → kind → wrong id → right id, where an
empty right id drops the row. Loads apply it to every seller and vendor
(`applyInventoryOverrides`, `applyBuylistOverrides`), a save validates it
(`validateKeyOverrides`, `detectOverrideChains`), and
`reloadOverriddenScrapers` reloads the stores it names. The checkpoints and
key overrides
editors are offered, and their saves taken, only with the config on B2.
A People tab adds/removes Patreon grants in place; a save is refused
when the shared grants file no longer holds, field for field, the list
the edit started from (`SaveGrants` re-reads it) or the form came from a
table drawn from an older list (the forms post a stamp of it), and the
table then shows the grants as they are.

Whatever saves or changes state — the editors (datasets and infrastructure
among them), the grant forms, the invite forms, `removestore`, `refresh`,
`reload` and every tool — acts only on a POST and
reads its fields from the body (`r.PostFormValue`), so a link carrying the
same fields in its query string saves nothing. A POST the browser marks
as sent from another site (`Sec-Fetch-Site`), or without that whose
`Origin` is not this site's own as `siteorigin.Of` reads it behind the
proxy (scheme and public host; the request's host on one it does not
know, a dev box), is refused with 403 before anything reads it
(`crossSitePost`). `logs` and every view answer a GET.

The Infrastructure editor's file is read by every peer, so
`saveInfrastructure` (common.go) refuses, through `validateInfrastructure`,
a file that drops a bucket key or a Patreon client or secret, by name and
a blank value included, or empties one of the database settings
(`sql_config`, `user_state_config`, `observability_config`,
`new_newspaper_sql_config`) where the file it replaces holds them; the
editor refuses `null`. Bucket keys, Patreon and the uploader apply as soon as the
save publishes. The database clients, the NOTIFY listener and the Google
client are built at startup (main.go), so a save that changes their keys
says they take effect on restart. `validateInfrastructure` also refuses
a `patreon_renewal.after_days` not under the signature's lifetime, a
`renew_timeout_seconds` over the maximum and a bad handoff origin. The
dashboard lists retail/buylist scraper freshness with
live 🔶 status from a `?workflows=` GitHub Actions poll, a 🔒 before each
store the public does not see, 🔐 for one only the price API serves (the
tooltip says why), registered pages,
uptime, memory via `go-osstat`, and disk via the platform-specific
`internal/diskusage.Stats` — a no-op returning zero on Windows. The Usage
tab aggregates the recent `ObservabilityDB` telemetry, briefly cached.

Each row's store name comes from the scraper index's reverse lookup
(the snapshot's `storeOf`). Every place the dashboard talks to GitHub (the
`refresh` dispatch and the busy check in front of it, and the `?logs=`
redirect) names the target workflow through `newBantoolWorkflow(game,
store)`, one helper with no Magic special case: `EventType`
(`<game>-<store>`, also the `repository_dispatch` payload), `File`
(`bantool-<game>-<store>.yml`), which the busy check and the `?logs=`
link read, and `RunName`
(`<game> / <store>`), which the `?workflows=` poll's running-indicator
script matches a row's `data-tag` against - the Actions API returns a run's
display name but not the `event_type` that started it.

**Staleness** (staleness.go): a row is stale when its
`InventoryTimestamp`/`BuylistTimestamp` is more than `StaleAfter` old,
or unset. The dashboard shows this as a "stale Nd" badge in the
Status cell (alongside, not instead of, the 🔶 running indicator), the
Last Update cell in red, and a per-table "N stale" next to "N providers",
plus a page-top banner listing every stale store, each linking to
`?logs=<store>`. The badge is a column of each scraper-table row in
`PageVars.Tables`, and the template derives the rest from it rather than
reading `PageVars` fields: `stale_count` counts a table's stale rows, and
`stale_stores` lists their stores, sorted and deduplicated,
leaving out `UNKNOWN` and `session`. Separately, a cron job
(`s.checkStaleness()`, registered in `scheduleCrons()`) compares every served
seller's/vendor's staleness against an in-memory map and announces only
a transition (`classifyStaleTransition`, a pure function): once going
stale, once recovering, never on repeat. One check's transitions go out
together through `notifyStale` (`notify.Send` to the server webhook), in
as few messages as fit, and a transition is recorded only once its message
went through, so one Discord refuses is announced again at the next check.
A session store (an admin's upload) is skipped, the same as the banner.
The map is in memory only, so a restart's first check may announce every
already-stale row once. A store past `DropAfter` leaves the
snapshots until a fresh load (`dropStaleStores`) and the alarm announces
it; the scraper tables list it with a "dropped <age>" badge. Auction
sellers are exempt.

**Background jobs** (jobs.go, `internal/jobs`): every cron job above, and
the goroutines that run the same jobs off schedule (the startup set
analysis and CK signals, the newspaper and TCG listings a datastore load
starts, the admin stash buttons, the offline refresher), goes through
`tracked()`, which records each run's start, length and panic under the
job's name in `backgroundJobs`; `addJob` also records its schedule. The
jobs whose output can be wrong while they succeed report what they found
and what is wrong with it: the set analysis (a run on the empty datastore,
and, where the site serves CK's buylist, no P90s), CK's signals (a missing or
old stock history,
missing or old odds, no sell now or wait), the price stash
(rows it failed to write), the newspaper cache and TCG listings (a failed
load). A row's problem is its latest run's panic, then a scheduled time it
missed or ran on well past, then its report. The
dashboard's first table lists every job with its last run, length, what it
found and its problem; mobile lists them in Status. On its cron,
`checkJobHealth()` announces a row turning bad or recovering through the
staleness alarm's map and messages, once startup has had time to finish.

### 5.10 Price alerts (`alerts_*.go`, `internal/alerts`)

A reader watches one card on the retail or the buylist side, in one
condition, against a price. The alert fires when the best offer among
the stores it watches crosses that price, the lowest ask on retail or
the highest offer on buylist, and reaches the reader as a Discord DM or
an email. `docs/adr/0005-price-alerts.md` and
`docs/adr/0007-alert-email-address.md` hold the decisions.

- **Access.** The signed `Alerts` and `AlertsMax` give the allowance
  (`allowanceFromValues`). `AlertChannels` lists the channels among
  `discord` and `email`: Discord alone when the key is absent, email
  only where mail is configured (`alertChannels`). Every verified login
  writes an `alert_contacts` row (`recordAlertContact`). The evaluator
  builds a reader's ACL values from that row's tier or a live grant
  (`aclValuesWith`, `indexGrants`), and a contact older than
  `contactMaxAge` has no allowance.
- **Routes.** `/alerts` is a `NavElem` page behind `enforceSigning`,
  hidden while the service has no store. `Alerts` lists the reader's
  alerts and serves the `?card=`, `?edit=` and `?remove=` forms.
  `/api/alerts/` (`noSigning`, `s.alerts.API()`) is the JSON API under
  the page and the search results' bell (`js/alerts.js`, which
  `js/alerts-bells.js` loads when a bell is pressed): alerts, store
  `options` and the reader's `channels`. It identifies the caller itself
  (`alertsIdentity`: 401 with no `UserEmail`, 403 while
  `UserEmailUnverified`) by `userstate.HashEmail`, limits each reader and
  refuses cross-site writes. `/alerts/confirm` and `/alerts/unsubscribe`
  (`NoSigning` sub-pages) take a token signed with `BAN_SECRET`: a GET
  checks it and shows a button, the POST acts. `/alerts/mail-events`
  (`noSigning`) is Resend's webhook.
- **Storage.** `alerts.New(UserStateDB.DB())` keeps `alert_contacts`,
  `alerts`, `alert_events`, `alert_channels`, `alert_mails` and
  `alert_confirm_sends` in the user-state database
  (`internal/alerts/schema.go`). With no store the evaluator does
  nothing and the API answers 503.
- **Evaluation.** Not a cron. `startAlertEvaluator` runs a
  `debounce.Loop` under `tracked(jobAlerts, …)`. `RequestEvaluate` asks
  for a run when the startup price load ends, after a datastore reload,
  and from `pokeAlerts` for the sides that `/api/load/`, an admin reload
  or `reloadOverriddenScrapers` reloaded. A run waits out
  `defaultDebounce`, has `defaultRunTimeout` and
  is skipped until prices and datastore are in (`alertsReady`).
  `runEvaluation` settles each reader's allowance and channels, prices
  each alert with `alertStorePrices` (`p.storeSellers()` or `p.vendors`,
  without the reader's blocklist) and calls `Evaluate`, which fires on a
  crossing while armed, re-arms once the price is back, and holds a
  repeat inside `minGap`.
- **Delivery.** `alerts.NewDiscordDeliverer` DMs through the bot; dev
  logs instead unless `-alerts-send`. `alertMailDeliverer` sends through
  Resend (`mailer.ResendFromEnv`, `RESEND_API_KEY`, `mail.from`,
  templates in `templates/mail`), at most `alertMailCeiling` mails a
  reader a day. The webhook (`alerts.Webhook`,
  `RESEND_WEBHOOK_SECRET`) disables an address on a bounce or complaint,
  soft bounces aside.

### 5.11 Feature metrics and telemetry (`metrics*.go`, `observability/`)

These streams go to the observability database, opened only where the
infrastructure file configures it and `instance_name` is valid.
`docs/feature-metrics.md` has what is counted, how to add a count and the
bounds.

- **Page visits.** `recordPageHit` (telemetry.go) writes one `events` row per
  page view
  through `ObservabilityRecorder`: path label, tier, device, a hashed
  visitor (`observability.HashVisitor`), bot flag and instance
  (`pageHitEvent`). `signing` (auth.go) records the nav pages,
  `publicPage` the public ones, `UploadHandoff` itself; `/api/`, `/data/`
  and `/search/` paths are never recorded (`recordablePath`).
- **Feature counts.** `count` (metrics.go) is the one door to
  `FeatureCounter`: it looks the name up in the registry
  (`observability/names.go`), checks scope and value, and counts a
  rejection otherwise. Handlers call `observe`, `observeScoped` and
  `observeStore` or build `fact`s; jobs and Discord call `observeJob`;
  other packages get `requestObserver` or `jobObserver` as a hook. A
  count's key is `observability.Dims` (instance, tier, device, signed,
  bot) with scope, name and value. The dims are worked out once a request
  (`metricDims`), filled by `withSignedDims` in `signing` and by
  `withAPIDims` (device `api`) in `enforceAPISigning`. The counter writes
  `feature_events` once a minute and exists only when `FeaturesReady()`.
- **Per-page facts.** Each `*_metrics.go` reads its page's run and turns
  it into facts (`searchFacts`, `uploadFacts`, `arbitFacts`, `newsFacts`,
  `sleepersFacts`, `screenerFacts`). `endpoint_metrics.go` wraps the chart
  data and palette endpoints; `api_call_metrics.go` has the price API's
  tier, format and refusal.
- **HTTP.** `statusWrapper` (metrics_http.go) wraps the mux and counts
  `http.status` and `http.duration` (`durationBucket`) under a bounded
  route label (`routeLabel`). `logVisit` also prints each request but
  `/healthz` to the app log (client, method, path, search text, status,
  time and browser), unless it came from loopback: there nginx handed it
  on, and its access log has it.
- **Browser.** Pages get `window.BAN_METRICS` from `MetricsVars`.
  `js/metrics.js` posts to `POST /api/metrics` (`MetricsAPI`,
  `noSigning`): same-site only, limited per address (`metricsLimiter`,
  then `metricsDailyCap` a day), capped in bytes and entries, script
  errors into `FeatureErrors` (`feature_errors`). Past the limits it
  always answers 204. `/api/metrics/settings.json` serves the settings
  registry (`observability/settings.go`).
- **The metrics jobs** (`metrics_jobs.go`, `metrics_stock.go`; crons in §2.1)
  run only where `metricsJobsEnabled()`, each under `runMetricsJob`'s
  advisory lock: `foldFeatureDays` folds minutes into `feature_days` and
  prunes the minutes and errors it no longer needs; `countStoredState`
  writes the stored-state counts from `UserStateDB.StockCounts` and the
  alerts store's; `rollUpOldEvents` rolls old `events` into
  `events_days`.
- **Admin.** `?page=metrics` (`admin_metrics.go`) renders Overview,
  Remove, Invest, Feature, Health, Explore and Stores (the clicks that
  left for a store, `admin_metrics_stores.go`) from
  `internal/metricsreport`; `feature_reviews` keeps a verdict per feature.
  Every view takes one site or `instance=all` (`observability.AllInstances`),
  every site's rows added up in the query; review marks made there are its
  own. A bare `/admin` reopens the last tab, and a bare Metrics tab its last
  view, from the `AdminTab` and `AdminMetricsView` cookies (`adminResume`);
  dates typed on the Stores view are not kept.

### 5.12 User state (`api_userstate.go`, `userstate/`)

A signed-in reader's favorites, recent searches, preferences and
backpacks follow them across devices. §7 has the browser side
(`js/user-state.js`); the server keeps one row per reader and game.

- **Route.** `/api/userstate/` is `noSigning` and checks the reader
  itself: `UserStateAPI` answers 401 JSON when the verified signature has
  no `UserEmail`, then calls `userstate.ServeAPI` with the identity, the
  game and the reader's backpack limits. The identity is the email for
  the default game and `email + "\x00" + game` for any other
  (`userStateIdentity`), stored as `userstate.HashEmail`, the hex SHA-256
  of the trimmed, lowercased text.
- **Protocol** (`userstate/api.go`). `GET` returns the whole `State` with
  its version as the ETag, and 304 on `If-None-Match`. `PUT` replaces
  every section; one whose version is stale gets 409 with the current
  state. `PATCH /<section>` writes one of `favorites`, `recents`,
  `preferences`, `backpack`. A body is capped, compressed and decoded; a
  per-reader limiter answers 429 and a nil database 503.
- **Backpack limits.** `SearchBackpackMax` (`defaultBackpackMax`,
  `maxBackpackMax`, `maxBackpackTotal`) and
  `SearchBackpackTabs` come from the signature and are checked on write
  (`backpackError`); a backpack stored over them may shrink but not grow.
  A write made on the stored version that leaves out a stored card,
  neither keeping it nor marking it removed, gets 409 with the stored
  state (`backpackDrops`). The browser never drops a live card to fit.
- **Reads on the server.** `syncedPreference` reads one stored preference
  for a handler (`NewspaperList` in news.go, `SleepersEditionList` in
  sleep.go, `UploadCustomEditions` and `UploadCustomSealedEditions` in search.go). `resolveBackpacks` (search_backpacks.go) reads the reader's
  backpacks for a search or a price search whose `on:` filter names one,
  and `applyBackpacks` turns a filter naming only backpacks into a card
  pool; `backpack` means every backpack unless one has that name.
- **Shared favorites.** `/api/userstate/share` (`serveShare`) returns the
  owner's share id on GET, creates or replaces it on POST and revokes it
  on DELETE; both writes need `X-Requested-With: fetch`. `/search/shared`
  (`FavoritesShared`, favorites_share.go, a `NoSigning` sub-page) renders
  the list read-only: at most `sharedListCap` rows, tombstones out
  and pinned first, each drawn from the datastore by id, limited per
  client address.
- **Tables** (`userstate/schema.go`): `user_state` (`email_hash`, the
  JSONB sections, `version`) and `favorites_shares`, beside the
  tables other features keep there: `upload_shares` (§5.2),
  `patreon_sessions` and `ended_logins` (§3.2), `invites` and `invite_redemptions` (§5.17).
  `backpack_history` holds the backpacks a write replaced, an account's
  newest five and the earliest of each hour in the last week, filed by
  a trigger on `user_state` that its owner installs where the site's
  role cannot.
  The alerts tables share the pool (§5.10).

### 5.13 Offline mode (`offline_page.go`, `internal/offlineapi`)

A reader with the feature downloads the card catalog and each set's
prices into the browser and searches them with no connection. §2.1 and
§2.3 have when the manifest is built and refreshed.

- **Access.** `offlineModeAllowed`: a signed-in email and
  `SearchOfflineMode` set to `true` in the signature, or dev mode.
  `genPageNav` renders the flag on `<html data-offline-mode>` for
  `js/offline/offline-mode.js`, which registers `/sw.js`.
- **Routes.** `/offline` (`publicPage`, `OfflinePage`) renders
  `offline.html` as a shell with no backpack and the settings modal's
  `offline` tab. `/sw.js` (`ServeServiceWorker`, sw.go) serves `sw.js` from disk
  with `self.__BUILD` (the asset hash) and `self.__GAME` prepended,
  `Cache-Control: no-cache`. `/api/offline/` (`noSigning`,
  `s.offline.Handle`) answers 403 JSON unless `Allow` passes, then
  serves:
  - `manifest.json`: a version per set, which is the set's price
    fingerprint, the catalog's version and the images manifest;
  - `catalog.json`: cards, sets, stores, finishes and rarities, gzipped,
    with an ETag;
  - `prices/<set>.bin`: one set's retail and buylist prices in the `OFP1`
    binary format (`offline.Encode`), gzipped and `private, no-store`,
    narrowed by `?stores=`, and watermarked per reader
    (`offline.Watermark`, keyed by `BAN_SECRET` and the email, moves a few
    prices by a cent);
  - `bucket-auth`: a short-lived download token for the card images bucket,
    404 where the deployment has no download auth for it.
- **Building it.** `site` wires `offlineapi.NewService(Deps{…})`
  (site.go): the datastore, `BuildSetPayload` (a set's seller and vendor
  prices through `banprice2offline`, slab tags from `addSlabTags`) and
  the store lists minus the site's blocklists. `refreshManifest` rebuilds
  the catalog and fingerprints every set's prices (`offline.Fingerprint`,
  an order-independent hash). The fingerprint is the set's version, so it
  moves exactly when the set's prices do and needs nothing stored: a
  restarted or second instance serves the same versions for the same
  prices. Stores on the site's block lists are left out of it, as they are
  of the payloads. A refresh that finds no priced set keeps the last manifest.
- **Browser.** `sw.js` keeps the page shell in `SHELL_CACHE`
  (`mtgban-shell-<build>`) and card images in `IMAGE_CACHE`;
  `js/offline/` keeps catalog and prices in IndexedDB (`mtgban-offline`).
  A page load syncs them only once they are older than `SYNC_INTERVAL_MS`
  (`offline-mode.js`), or sets are missing; Force Resync always does.

### 5.14 Store carts (`cartload.go`, `js/ban-to-cart.js`)

A split of an optimized upload, or an Arbitrage section, gets a "Load
at" button that opens the store's cart page with the rows to add, and a
bookmarklet the reader runs there fills the cart. `docs/store-carts.md`
has each store's cart calls and what was not tested.

- **Stores.** `cartStores` lists the stores by the prefix their splits'
  shorthands share (`ABU`, `CSI`, `SCG`, `MMC`, `SZ`, `HA`, `ML`, `MP`,
  `GN`, `VS`, `CT`, `CK`, `TCG`, `F2F`, `401`), each with the page its
  buylist button and its retail button open. A side with an empty page
  has no button.
- **The link.** `cartLoadFor(p, key, buylist, entries)` returns a
  `cartLoad`: the store, its prefix, the link, and each row's store item
  id and quantity in row order, from which `js/load-lists.js` rebuilds
  the link for the rows left ticked. The rows ride in the fragment,
  `#ban=<id>:<qty>,…&v=<version>`, with `&side=retail` and `&skip=<n>`
  where they apply. Where `cartAffiliates` has the store, the link goes
  through the partner's redirector (`throughRedirector`); one longer than
  `redirectorMax` carries the list as the redirector link's own fragment.
- **Arbitrage.** `cartLoadForArbit` builds the same from an arbit
  section's rows. For a store in `cartAsksMost`, whose feed does not give
  its stock, the store cart is asked for what the buylist takes, or
  `cartMostQuantity` where the buylist names no amount.
- **Callers.** `UploadVars.fillCarts` (upload.go) fills `CartLoads` per
  split; `Arbitrage.fillCarts` (arbit.go) fills `BuyCart` and `SellCart`.
  Templates use `cart_stores_in`, `cart_bookmarklet` and the
  `cart-prompt` partial; `js/cart-prompt.js` keeps the reader's choice to
  skip the prompt in localStorage.
- **The bookmarklet.** `cartLoader` reads `js/ban-to-cart.js` once,
  minifies it (`minifyLoader`), stamps the start of the
  minified code's SHA-256 over `__BAN_VERSION__` and returns it as a
  `javascript:` URL. Every cart link carries the same version
  (`cartVersion`), so a saved bookmark can tell it is out of date.

### 5.15 Screener (`screener.go`, `screener_metrics.go`)

`/screener` (behind `enforceSigning`) lists the cards whose price moved
most over a window, from the price archive. It renders "not enabled"
without `PricesArchiveDB` and refuses a reader `newspaperTier` does not
admit: a `NewsEnabled` of `0day`, `1day` or `3day`, or dev mode.

- **Query.** The form picks a provider (`ScreenerMetric`, built from
  `Datasets()`; default `timeseries.ProviderTCGLow`), a `window` from
  `screenerWindows`, `move` (up, down, either), `kind` (singles, sealed,
  both), `min_price`, `min_was`, `min_pct`, `max_pct`, `edition`, `sort`
  and `dir` (default `pct` descending) and a `size` from
  `screenerPageSizes`. A load with no filter uses
  `screenerLandingMinPrice` and `screenerLandingMinPct`.
- **Data.** `screenerFetch` calls `PricesArchiveDB.GetMoversLong`, the
  category from `gameTCGCategory`. `buildMovers` resolves each row to a
  card (`moverCardID`) into `ScreenerResult`s: current and prior price,
  percentage and absolute change. With sales loaded, each row also shows
  and sorts by its copies sold a day (`resolveScreenerRows`), the rows
  with no sales data last.
- **Cache.** `cachedMovers` keeps up to `screenerCacheMax` row sets
  for `screenerCacheTTL`, one fetch per key at a time. With the
  cache cold the handler renders the page with `Deferred` set, and the
  page asks again with `rows=1`, which is answered in full.

### 5.16 Public pages (`home.go`, `popular.go`, `changelog.go`, `user.go`)

The public pages are mounted through `publicPage` (telemetry.go), which is
`noSigning` plus a recorded visit. `/privacy` and `/api-terms`
(privacy.go) only render `privacy.html` and `api-terms.html`; `/offline` is §5.13.

- **Home (`/`).** `Home` renders the landing with `PopularSearches` and
  handles `?errmsg=`: the login failures, and `logout`, which deletes the
  reader's Patreon session, clears the login cookies and redirects to
  `/`.
- **Popular searches** (`popular.go`, `api_popular.go`). The list is the
  ranking in `popularOrganicPtr` padded with the config's curated
  `popular_searches` (`mergePopular`, `getPopularSearches`); the search
  landing shows it too. `js/recent-searches.js` beacons
  `POST /api/popular/vote` (`PopularVoteAPI`, `noSigning`): POST only,
  same-site, signed-in, limited per email, then always 204.
  `resolvePopularKey` turns a query into a `card:<Name>` or `set:<CODE>`
  key, and `RecordSearchVote` stores it in `search_votes` under a hashed
  visitor, at most `popularDailyBudget` distinct keys a reader a
  day. `refreshPopularSearches` (on its cron and after a datastore load)
  prunes votes older than `popularRetentionDays`, ranks the last
  `popularWindowDays` with `TopSearches`, keeping keys at least
  `popularMinUsers` readers voted, up to `popularLimit`, and
  publishes the result.
- **Changelog (`/changelog`).** `Changelog` shows a Discord channel's
  messages, `changelog_channel_id` or the channel named `ban-nouncement`,
  read through the bot (`fetchChangelogEntries`). Messages
  of one day posted close together make one entry
  (`groupChangelogEntries`); `renderDiscordMarkdownWithLabels` renders them.
  Entries are cached briefly and paged. The bot
  answers no command posted in that channel.
- **Guide (`/guide`).** `Guide` (guide.go) fills `GuideVars`: the promo list
  from
  the datastore's palette and `guideStoresJSON`, the store reference over
  the loaded sellers and vendors without the API-only stores.
- **Account (`/user`).** `User` shows the reader's tier, email and
  Discord link (`discordStatus`, from the alerts contact; the handle from
  `discordHandle`, a bot lookup that is cached, a miss more briefly), their
  feature links (`userFeatures`) and the tier table (`tierSummaries`,
  from `ACL()`: the `Any` entry as "Everyone", then `patreonTiers`). A
  POST is an account action (`writeAccountAction`, same-site only):
  `refresh` and `logout-everywhere` (§3.2).

### 5.17 Invite links (`invite.go`, `admin_invites.go`, `internal/invites`)

An admin mints a link that signs whoever accepts it in at a chosen tier
for a number of days. `docs/adr/0011-invite-links.md` has the decisions.

- **Minting.** The admin Invites tab (§5.9) posts `inviteAction` `mint`,
  `edit` or `revoke` (`adminInviteActions`), which needs an admin email on the
  signature. `mintInvite` builds an `invites.Spec` (tier, overrides,
  uses, how long the link stays open, access days, note) and checks it
  against `inviteRules()`: the tiers of the live `ACL()`, the pages of
  `OrderNav` without Admin, and `OptionalFields` without the identity
  fields. The code comes from `invites.NewCode`, drawn from an alphabet
  without look-alike symbols. `internal/invites` bounds the uses, how
  long a link stays open and the access days. A yes-or-no option
  (`Rules.OptionKind`) is a checkbox, posting false where the tier sets
  it and the box is left clear.
- **Editing.** A row's Edit loads its invite into the same form, which
  posts `inviteAction` `edit`: `editInvite` checks the spec with
  `Rules.CheckEdit` (an Open for of zero keeps the end; uses cannot drop
  below those spent) and `store.UpdateInvite` replaces the tier,
  overrides, uses, access days, end and note of an invite not revoked.
  Acceptances already made keep what they were given.
- **Accepting.** `/invite/<code>` is a `NoSigning` sub-page of Admin
  (`Invite`), 404 without `UserStateDB` and limited per client address
  (`inviteLimiter`). A GET spends nothing: it shows the tier, its
  features and the access days, with a fresh nonce in the form. The POST
  (same-site only) calls `store.RedeemInvite` with the code, nonce,
  allowed tiers, address, user agent and site; a closed invite answers
  410. A redemption signs the reader with no user, sets the signature
  cookies and redirects to `/` with 303. A repeat of one redemption is
  signed from its first acceptance. The page is sent `no-store` with
  `Referrer-Policy: no-referrer`.
- **Storage.** `invites` and `invite_redemptions` in the user-state
  database (`userstate/schema.go`); a cron runs `pruneInvites` (§2.1).
- **States.** `Life.State` reads an invite as open, used up, expired,
  revoked or broken; the tab lists at most `inviteRowLimit`.

## 6. Support packages

### 6.1 Imported by other repositories

The API gateway imports these, and `mtgban/tcgcsv` imports `timeseries`, so a
change to one is a change there too (`docs/api-gateway-dependency.md`).

- `apisig/`, `apihandoff/`: the API signature format and the signed Patreon
  handoff token. Golden tests freeze their bytes.
- `apiproductlist/`: the API price list (`products.json`, embedded), which the
  pricing page renders and the gateway seeds Stripe from.
- `observability/`: the Postgres page-visit recorder behind the admin Usage
  tab, the search-votes table behind the popular-searches ranking, and the
  feature metrics: the registry of names and settings, the minute counter, the
  script error buffer and the feature tables (§5.11,
  `docs/feature-metrics.md`).
- `ratelimit/`: a per-key token-bucket limiter wrapping `x/time/rate`, capped
  at `DefaultMaxVisitors` keys. `IPAddress()` reads X-Forwarded-For only from
  a loopback or private peer, and then the last entry that is not a private
  hop, the one the nearest proxy appended, never the client's own; any other
  peer is its own key.
- `timeseries/`: the PostgreSQL price-history client (§5.6).

### 6.2 Clients of other services

- `patreon/`: the OAuth2 token exchange and the identity and membership tier
  lookup.
- `moxfield/`: the deck and paginated collection importer, to an `Item` list.
- `manabox/`: a reader for public decks from ManaBox's cloud API.
- `archidekt/`: a reader for public decks from Archidekt's API.
- `cubecobra/`: a reader for public cubes from CubeCobra's JSON API.
- `mythictools/`: a reader for public collection lists from Mythic Tools, with
  the credentials its web client publishes on each page.
- `collectr/`: a client for Collectr showcase pages (product listings, Magic
  and Lorcana categories).
- `cardconduit/`: the CardConduit bulk-estimate POST client.
- `mailer/`: sends mail through one `Mailer` interface: SMTP (STARTTLS or
  implicit TLS), Resend over HTTP, and a logging mailer for dev and tests.
  Alert mail goes out through it (§5.10).

### 6.3 Stored state and wire formats

- `userstate/`: the Postgres store behind `/api/userstate/` (§5.12), keyed by
  a hash of the login email, and the tables other features keep in the same
  database: upload shares (§5.2), favorites shares, Patreon sessions (§3.2),
  invites and their acceptances (§5.17). Startup adds the `backpack` column
  only when it is missing, and adding it needs the table owner, so a
  deployment whose app role does not own `user_state` runs `addBackpackSQL`'s
  statement (`userstate/schema.go`) as the owner before deploying.
- `banprice/`: the price API's wire types: `Price` and `ConditionTags`, and
  v2's `Entry`, `V2`, `Store`, `Stores`, `Finish`, `Merge` and the streaming
  `Writer`, in the exact JSON shape `api_banprice.go` and the templates share.
- `openapi/`: the price API's OpenAPI documents, `v1.yaml` and `v2.yaml`,
  served under `/openapi/`.
- `fuzzy/`: edit-distance string similarity (adjacent swaps count once),
  behind the "did you mean" suggestions.

### 6.4 `internal/`

Packages only this module imports, by what they serve.

Access and sign-in:

- `access`: the tier ACL table and the Patreon grant list.
- `pledge`: a Patreon login's identity lookup and the site tier its pledge or
  grant entitles; `Auth` calls it.
- `poke`: the readers Patreon's webhook or a grant edit poked and the moment
  the access table last changed, each rounded up to the second, and the
  signatures re-signed since. A signature issued before either renews or is
  re-signed on its next request (§3.2).
- `invites`: an invite link's code, the bounds of what an admin may mint,
  which tiers, pages and options an invite may sign, and its state (§5.17).
- `honeypot`: the addresses, an IPv6 one by its /64, that followed the link
  hidden on every base page, each for a while; open pages refuse them to a
  client with no signature (`honeypot.go`).
- `retries`: the searches a client opened directly and failed the browser
  check on, each for a day, as hashes keyed by `BAN_SECRET`; open pages
  refuse one to the next address that opens it directly (`retries.go`).
  `Set.Sync` saves what changed and reads what the instance's other process
  saved; with no store, a set lasts as long as its process.
- `siteorigin`: the public origin a request reached the site at behind the
  proxy, and whether a host is the site's own.
- `infrastructure`: the shared infrastructure file's settings (§2.4).

Search and cards:

- `suggest`: the names the browser's suggestion bar offers through OpenSearch,
  and the "did you mean" hints for empty search results.
- `palette`: the command palette's data endpoints and nav-target lists.
- `embed`: oEmbed link-unfurl panels, Discord embed field lists and the shared
  upload list's preview.
- `currency`: converts the site's USD prices into the reader's display
  currency: the rates snapshot, its validation and the formatting;
  `js/currency.js` mirrors the table.
- `natcmp`: a string compare that reads digit runs by value; the
  collector-number sort and `storeorder` use it.
- `phyrexian`: respells a Phyrexian name from the fan encoding MTGJSON carries
  to the official orthography the Phyrexian font draws (§7).

Upload:

- `docparse`: a CSV, XLS or decklist row to a matched card entry.
- `xlsread`: the cell text of a legacy .xls upload, BIFF8 or BIFF5, with every
  allocation bounded by the file's size; `xlstest` writes small .xls files for
  the tests.
- `mkmidparser`: a Cardmarket product id to the card it names, for uploads
  that carry one and v2 API paths that name a card by one.
- `tcgskuparser`: a TCGplayer SKU to the card it names and the condition it
  encodes, for uploads that carry one.
- `uploadtie`: which store wins an upload row when several offer its best
  price, by the reader's tie rule.
- `uploadsort`: each printing's card-property sort keys, written on the
  upload's rows.
- `storeorder`: the order a buylist store's invoice lists cards in, for Card
  Kingdom, ABU Games, Cool Stuff Inc and MTG Mint Card, read from the store's
  own fields on an offer; an optimizer table sorts by it.
- `bulkrates`: the rates of Cool Stuff Inc's bulk shelf and the cards it
  refuses, per game.
- `sessionstore`: an admin's upload published as a store for the running
  process.

Prices from the newspaper and the catalog:

- `salesvelocity`: the copies sold a day per card and the recent orders per
  grade, Mana Pool's among them, the last loads, the median sale Arbitrage compares with,
  and the check on the pull behind them; and the slabs' sales on eBay and
  auction houses for the Graded page, from the newspaper's pokemonpricetracker
  pull and our own auction crawl, and on Mana Pool
  (ADR-0009, ADR-0012, ADR-0013, ADR-0018).
- `auctionlots`: the auction houses' live, freshly matched lots of a game,
  read from the newspaper into the in-memory seller the lots job installs, and
  the houses' table (ADR-0015).
- `ebaylistings`: the matched fixed-price eBay listings of a game, held per
  card and slab in a snapshot with one reader, `Store.For`, the loader's
  checks and counts, and the `ebay_listing_max_age_hours` age (ADR-0016).
- `gradedpop`: the graders' population counts of a game, from
  pokemonpricetracker's table (Pokemon alone) and the graders' own merged (a
  slab shows the count pulled last, however old), held per card and slab in a
  snapshot with one reader, `Store.For` (ADR-0019).
- `tcgcatalog`: parses `tcgdumper`/go-tcgplayer catalog dumps.

Alerts, metrics and jobs:

- `alerts`: price alerts: the model, its Postgres store on the userstate pool,
  the debounced evaluator, the Discord DM, mail delivery and its templates,
  the parked notice, the confirm and unsubscribe tokens, the Resend webhook
  and the `/api/alerts/` JSON API (§5.10).
- `metricsreport`: the admin Metrics section's rules, its digest and the cache
  of its queries.
- `dailycap`: the fixed-size sketches capping what one client address adds to
  the feature metrics a UTC day.
- `addresscount`: how many client addresses each login and API key is used
  from, and how many browsers each login is used in, in a 12-hour window,
  held as hashes in memory.
- `jobs`: what each background job last did, for the admin dashboard and the
  staleness alarm.
- `notify`: Discord webhook one-liners.
- `debounce`: the shared burst-coalescing run loop for background refreshers.
- `dsreload`: the single-flight datastore reload, which queues one request
  behind a running one and remembers the outcome for late askers.

Offline mode (§5.13):

- `offline`: the binary payload format, per-user watermarking and per-set
  fingerprints.
- `offlineapi`: serves the offline data endpoints.

Plumbing:

- `bucketstore`: an atomic in-memory snapshot of a bucket JSON document (key
  overrides, chart checkpoints, the offline images manifest). A document that
  does not exist is never stood in for by an empty one: its owner goes
  without the remaps, the curated markers or the offline images. One that
  cannot be read is an error, and a loaded copy stays.
- `tmplparse`: the indentation-stripping template parser all template loading
  uses (§7).
- `diskusage`: platform-specific disk stats, which keeps the build tags in one
  place.

## 7. Frontend

- **Templates** (`templates/`): Go `html/template`, parsed via
  `internal/tmplparse.ParseFiles` (strips the authoring indentation before
  parsing — see §6). Desktop `base.html` / `base-landing.html` and
  `mobile/base-mobile.html`, with `templates/mobile/<page>.html` overrides for
  some page templates (admin, alerts, favorites-shared, home, news, offline,
  search, sets, sleep — the rest fall back to the desktop template on mobile).
  The phone search page, offline's too, shows its results as Cards, one card a
  slide (`docs/adr/0010-mobile-card-view.md`). Partials
  (`templates/partials/`, included per-page by `renderTemplateFiles()`, not
  blanket-loaded): navbar, settings-modal + settings-stores-grouped,
  editions-picker, set-symbol, admin-usage, admin-searches, admin-alerts,
  admin-invites, admin-metrics and its views, cart-prompt,
  meta-description, guide-overview/-palette/-syntax/-api (the guide's section
  descriptions) and guide-faq, search-landing, search-columns, card-panes,
  sales-pane, offline-sort, sussy-price, patreon-login, alert-modal,
  alerts-body. Custom template funcs live in `templates.go`'s `funcMap` (price
  formatting, affiliate links, game/rarity-badge dispatch for the multi-game
  skin, palette-target JSON). None reads the card datastore: a page's set
  symbols, promo labels, TCG ids, Card Kingdom buylist ids and TCG Market
  prices are in its data, filled by the handler from the one snapshot it read,
  and so are the admin page's reload status and which listed stores trade
  sealed product. None reads the prices snapshot either: the store names, the
  store-factor options, the guide's store list and the cart buttons ride in
  page data (`StoreNames`, `StoreFactorOptions`, `GuideStores`, `CartLoads`,
  each `Arbitrage`'s carts). Still read as they render: the affiliate codes
  (`load_partner`) and `Config`. Production pre-parses every
  page×(mobile|desktop) combination at startup (`buildTemplateCache()`); dev
  mode re-parses per request. `base.html` sets `__BAN_PALETTE`, `__BAN_NAV`
  and `__BAN_PALETTE_TARGETS`; `base-landing.html` sets the palette ones;
  the mobile base sets none. `templates/mail/` holds the alert mail templates,
  parsed by `alerts.LoadMailTemplates`.
- **Base templates** (`renderTemplateFiles`, pages.go): `render` executes one
  base with the page, the navbar partial, `set-symbol`, `meta-description`,
  `base-shared` (the blocks the bases have in common: the font, favicons,
  currency, metrics, backpack, theme guard, palette globals, Lucide and the
  closing scripts) and the partials that
  page names. The base is `templates/base.html`; desktop
  `home.html` gets `base-landing.html`, which draws no navbar; a mobile
  request gets `mobile/base-mobile.html`, `mobile/partials/navbar.html` and
  `templates/mobile/<page>.html` where one exists, the desktop page otherwise.
  `isMobileRequest` (mobile.go) reads the `MobileView` cookie that
  `/toggle-mobile` sets, else the User-Agent: phones are mobile, tablets
  desktop.
- **Template values**: a page's script lives in `js/` and loads by `src`; an
  inline script hands it template values in a `window.BAN_*` object
  (`BAN_SEARCH_RESULT`, `BAN_SEARCH_CHART` in `search.html`). `base.html` and
  `base-mobile.html` set `BAN_METRICS`, `BAN_CURRENCY`, `BAN_BACKPACK`,
  `BAN_BACKPACK_MAX` and `BAN_BACKPACK_TABS`; `base.html` adds `BAN_SETTINGS`.
- **Shared modules**: `base.html` loads `cookies.js`, `utils.js` and
  `card-art-fallback.js` undeferred, then defers `currency.js`, `metrics.js`,
  Lucide with `icons.js`, `fetchnames.js`, `autocomplete.js`, `navbar.js`,
  `scope.js`, `palette-providers.js`, `palette-loader.js`, `store-factors.js`,
  `custom-rules.js`, `custom-editions.js`, `settings-loader.js`, `tooltips.js`,
  `search-type-focus.js` and the `js/offline/` scripts every page needs.
  Unless the page sets `NoBackpack` (`/offline`, `/upload/shared`) it adds
  `list-storage.js`, `user-state.js`, `confirm-dialog.js` and `backpack.js`.
  The mobile and landing bases load shorter lists of the same files.
- **On-demand loaders**: `palette-loader.js` holds Ctrl/Cmd+K and "/" on a
  window wide enough for it; the first press loads `command-palette.css`,
  `palette-chips.js`, `guide-data.js` and `command-palette.js`, then replays
  the key. `settings-loader.js` holds `window.openSettings`; the first open
  loads the modal's sheets, `editions-picker.js`, the offline image picker's
  two scripts, `settings-shell.js`, `settings-changes.js` and `settings.js`,
  which fetches the body from `/api/settings/modal` (§4). `alerts-bells.js`
  holds `window.openAlertModal` on search and upload; the first bell pressed
  loads `settings-modal.css`, `alerts.css` and `alerts.js`. The three fetch
  files with the helpers in `utils.js`.
- **Metrics marks**: `metrics.js` counts a click or submit on the nearest
  element marked `data-track`, and scripts call `BAN.track`; counts post to
  `/api/metrics`. Names are registered in `observability/names.go`, stored
  keys in `observability/settings.go`, and `metrics_drift_test.go` fails on
  one that is not (§5.11).
- **Display currency** (`currency_rates.go`, `internal/currency`): the
  `DisplayCurrency` cookie picks one of `currency.Codes`. `genPageNav` puts
  `currency.Resolve(cookie, rates)` in `PageVars.Currency` for the templates
  and the table in `window.BAN_CURRENCY` for `js/currency.js`, which mirrors
  the package; §2.1 has the rates job.
- **JS** (`js/`): all vanilla, no framework, no bundler, with the vendored
  files under `js/vendor/`: `fflate.min.js` (gzip, used by the offline sync
  worker) and `chart.umd.min.js` (the admin Metrics charts). Notable modules:
  `command-palette.js` (Cmd+K nav/search) plus its `palette-chips.js`
  (chip-based input) and `palette-providers.js` (prefix-driven candidate
  providers) helpers; `settings.js` (cookie-backed settings registry with
  dirty-state confirmation); `settings-shell.js` (the modal's tab rail and
  cross-tab search); `confirm-dialog.js` (in-page replacement for
  `window.confirm`); `autocomplete.js`, `favorites.js` and
  `recent-searches.js` (localStorage; also sends the popular-searches vote
  beacon for a typed search that found results); `user-state.js` (best-effort
  cross-device sync of favorites/recents/prefs/backpack for signed-in users,
  against `/api/userstate/`, gzipping a large body through
  `CompressionStream`); `chartopts.js` (Chart.js v4 plugins: crosshair,
  gradients, HTML tooltips, checkpoint markers); `nightmode.js` theme toggle.
  `js/offline/` plus a root `sw.js` service worker implement an
  installable offline mode (IndexedDB price cache, background sync,
  offline-first `/offline` shell). CDN libs: Chart.js v4 with the date-fns
  adapter and annotation plugin (search page, jsDelivr), Lucide (pinned,
  unpkg), Keyrune (`@latest`, jsDelivr), CodeMirror (admin editors, cdnjs),
  Google Fonts. `docs/lighthouse.md` has the page-weight audit and how to
  rerun it.
- **CSS** (`css/`): custom design system in `main.css` (+ a generic
  `mobile.css` override pass) via CSS variables (light/dark themes by body
  class, layered surfaces, type scale, tier colors); one stylesheet per
  feature page plus the `*-mobile.css` overrides, plus `command-palette.css`,
  `settings-modal.css`, `offline.css`, and the embedded webfonts
  (`phyrexian.woff2`, `quenya.woff2`). `phyrexian.woff2` is Phi normal,
  Scryfall variant, taken unmodified from the latest release of
  https://github.com/NilsEnevoldsen/phi-normal (its `Phi_normal_sf_*.woff2`;
  OFL, the notice is in the font's name table);
  update it by dropping in the `.woff2` of each new release. It draws Wizards'
  official orthography, while MTGJSON's Phyrexian `flavorName`s are still in
  the fan ELAJC ("gibberish") encoding, so `uuid2card` respells them letter by
  letter (`internal/phyrexian`); a name already in the new spelling, which
  opens with `^` rather than `|`, passes through.
- **State**: user preferences live in cookies (read server-side by handlers
  too, e.g. store blocklists, optimizer settings) and localStorage
  (favorites/recents/backpack/layout); signed-in users additionally get a
  best-effort Postgres sync of favorites/recents/prefs/backpack via
  `userstate/` + `js/user-state.js`, which runs on every page but `/offline`
  and `/upload/shared`, and which a tab with nothing to send skips for a while
  after the server's last answer. Per-store adjustments (a retail discount and
  a credit value) live in the synced preference `mtgban_store_factors`;
  `js/store-factors.js` mirrors them into the `SearchStoreFactors` cookie,
  which `store_factors.go` applies to the search offers before ranking.

## 8. Development & operations

- **Config variants**: one config file per deployment, selected via `Config.Game`
  (magic is the default; lorcana, onepiece, yugioh, riftbound, fleshandblood,
  pokemon and gundam are the others; AGENTS.md's "Deploying a new
  game" has what a new one needs), each with its own
  `.github/workflows/<game>-deploy.yml`. All `*.json` files, including every
  `config*.json`, are gitignored — the copies in a local checkout are stripped
  dev config, not production; real per-deployment config is pulled from the
  config bucket, so don't infer live behavior from a local file. Settings
  kept in files of their own are named in it by path (§2.4).
- **Commit convention**: lowercase area prefix — `search:`, `upload:`,
  `api/banprice:`, `fix(mobile):` — small focused commits, no `Co-Authored-By`
  trailer.
- **Testing**: one test file per source file, `foo.go`'s tests in
  `foo_test.go`, its benchmarks included, with a fix's case added as a row
  in the table test of the function it fixed (AGENTS.md). The exceptions:
  `*_render_test.go` beside a page's tests for its template (search, the
  Graded page, upload, admin, the admin metrics page, the chart page), and
  the files of checks that scan the repo: `metrics_drift_test.go`
  against the metrics and settings registries, and `ebay_guard_test.go`
  for the readers of the eBay listings. `tests/` holds the Bun/JS tests:
  the page scripts at the top level, the offline and service-worker mode
  under `tests/offline/`. Go tests that need card data skip
  without the local `allprintings5.json` datastore, and
  `MTGBAN_TEST_DATASTORE=off` skips loading it (AGENTS.md). CI (`.github/workflows/ci.yml`)
  runs on every PR and push to master: a `style` job (`gofmt -s -l .`,
  `go vet ./...`, `revive` (its config also rejects any import of
  `reflect`, per `docs/adr/0002-no-reflect.md`) and `staticcheck`, both
  pinned in the workflow) and a `build-and-test` job (`bun test tests/`, `go build ./...`,
  `go test ./...` against a downloaded `allprintings5.json`, every other game's
  datastore and a Postgres service). A run with no secrets, as a fork's pull
  request is, tests Magic alone. The `style` job ends with `govulncheck`,
  unpinned, and `revive` runs through `scripts/lint.sh`. After
  `go test ./...`, `build-and-test` runs the minified cart loader's test
  (`TestCartBookmarklet`, then `bun test tests/ban-to-cart.test.js`) and
  `go test -race` on `observability/`, `internal/metricsreport/`,
  `internal/dailycap/` and `internal/ebaylistings/`. Dependabot groups
  `gomod` and `github-actions` updates and ignores
  `github.com/mtgban/*`.
- **Deployment**: pushing a `v*` or `<game>-*` tag runs that game's
  `.github/workflows/<game>-deploy.yml`. App Platform games deploy with
  `doctl apps create-deployment`; `magic`, `pokemon` and `yugioh` run
  `deploy/deploy.sh <ref>` on their droplet, a blue-green swap between
  systemd instances behind nginx, gated on `/healthz` (`deploy/README.md`).
  Every deploy workflow first calls `ci-passed.yml`, which fails unless
  `ci.yml` passed on the deployed commit; a manual run can set `skip_ci`.
  On a droplet each instance's port has its own checkout: the script
  builds the idle one, waits for `/healthz`, copies `errors/*.html` to
  nginx's directory, flips the upstream, watches the new instance, then
  drains and stops the old one; any failure before the old one is retired
  leaves the previous release serving. `deploy/` also holds `cloud-init.sh` (droplet
  user-data), `host-packages.sh`, `bootstrap.sh` (one-time setup, `GAME=`
  picks the site), `mtgban.service.in`, `flip-upstream.sh`, whose root-owned
  copy `deploy.sh` switches nginx with, and `self-cycle.sh`, which a
  timer runs to cycle the live instance through `deploy.sh` when
  `needrestart` flags it. `scripts/` holds `lint.sh`, `gen-ofp1-fixture`
  (the OFP1 fixtures the Go encoder and JS decoder share) and
  `lighthouse/`.
  `update-mtgban.sh` is unrelated to this path: it's a local-dev
  helper that repoints the `go-mtgban` module dependency at a local checkout,
  the latest commit, or back to `go.mod`'s pinned version (`local`/`latest`/
  `remote` args; with none, the latest release tag) — not part of deploying
  the site. Logs rotate per page under
  `logs/` (via `leemcloughlin/logfile`), downloadable from admin
  via `?logs=`. Discord webhooks act as the alerting channel. `/healthz` for
  liveness.
- **Patch-based workflow**: work still being sequenced is sometimes staged as
  untracked `git format-patch` files in the repo root; `ls *.patch` lists them.

## 9. Architectural principles observed

1. **Immutable snapshot swapping** over locking for all hot data
   (scrapers, newspaper cache, editions) — readers never block.
2. **Stateless authorisation**: a request is authorised from the signed
   cookie, less the logins ended since, held in memory. What the server stores per reader (the synced state, the
   alerts, the `patreon_sessions` row only the renewal reads, ADR-0008)
   never decides access.
3. **Capability-based auth**: the HMAC signature *is* the permission set;
   handlers read flags from it rather than consulting a user database.
4. **Storage abstraction** via `simplecloud` URL schemes (file/B2/HTTP)
   for every external artifact (config, datastore, scraper dumps,
   checkpoints).
5. **Server-rendered, progressively enhanced UI** — no SPA, no build step;
   JS only enhances.
6. **Declarative page registry** (`NavElem`) ties routing, auth, nav,
   logging, and templates together in one place.
7. **An explicit card datastore**: the site owns the loaded datastore and
   publishes each load whole; an entry point reads it once and hands the
   backend (or the datastore) down, and templates read none of it
   (`docs/adr/0003-explicit-backend.md`).
