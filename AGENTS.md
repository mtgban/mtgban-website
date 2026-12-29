# AGENTS.md

Guidance for AI coding agents working in this repository. Humans may also find
it a useful quickstart. A fuller architecture doc, `SPECIFICATION.md`, sits
beside this file: read it for detail this file only summarizes.

## What this is

MTGBAN is a card price-aggregation website — Magic first, and also
Lorcana, One Piece, Yu-Gi-Oh, Riftbound, Flesh and Blood, Pokemon, Gundam and
Palworld, each its own deployment of the same binary switched by `Config.Game`
— a single Go server binary (most of it one flat root `package main`) plus
small support packages, server-rendered Go HTML templates, and
vanilla JS/CSS (no frontend build step). It loads card data and per-store
price dumps into memory and serves search, bulk-upload valuation, arbitrage,
newspaper reports, price charts, a signed price API, and a Discord bot.

The card database and scraper abstractions come from the sibling module
`github.com/mtgban/go-mtgban` (`matcher` = card identity/lookup; `mtgban` =
`Seller`/`Vendor` interfaces and `InventoryRecord`/`BuylistRecord` price maps).

## Build, run, test

```bash
go build ./...                 # compile everything
go vet ./...                   # vet before sending changes
go test ./...                  # run tests (needs allprintings5.json present)
go build -o mtgban-website .   # build the server binary (gitignored)

# Run locally in dev mode (hot-reload templates, relaxed auth):
./mtgban-website -dev -cfg config.json

# The same, loading one store's dumps from the bucket rather than every one:
./mtgban-website -dev -cfg config.json -stores cardkingdom

# Or from a local copy laid out like the bucket, with no B2 key; -stores
# narrows it the same way. A symlink os.Root won't follow (absolute, or
# leaving the directory) fails the listing at startup.
b2 sync b2://mtgban-dumps/magic/cardkingdom/ ~/mtgban-dumps/magic/cardkingdom/
./mtgban-website -dev -cfg config.json -dumps ~/mtgban-dumps

# Useful flags (defined in main(), main.go): -port, -ds <datastore.json.xz>,
# -acl / -grants (override those table paths), -dumps <dir> (read the dumps
# from a local directory), -noload (skip price load), -stores a,b (load
# only those stores' dumps at startup), -nonews, -sig (force signature
# checks in dev), -alerts-send (deliver alert DMs and mail in dev),
# -log <dir>.
# The tcgcsv ingest is not the server's: it lives in github.com/mtgban/tcgcsv.
```

Switching the `go-mtgban` dependency during local work:

```bash
./update-mtgban.sh local    # go mod replace -> ../go-mtgban (local checkout)
./update-mtgban.sh remote   # drop the replace directive
./update-mtgban.sh latest   # bump to latest go-mtgban commit
./update-mtgban.sh          # bump to the latest go-mtgban release tag
```

There is no Makefile, but `.github/workflows/ci.yml` runs on every PR and on
push to `master`: a `style` job (`gofmt -s -l .`, `go vet ./...`, `revive`,
`staticcheck`), and alongside it `build-and-test` (`bun test tests/`, `go build ./...`,
`go test ./...` against a real downloaded `allprintings5.json` and every other
game's datastore, each named by its `<GAME>_PATH`). Match those
same gates locally before pushing — `gofmt -s -l .` and the pinned `revive`/
`staticcheck` versions in particular are easy to miss running only `go vet`.

The `style` job also runs `govulncheck`, and `revive` runs through
`scripts/lint.sh`. `build-and-test` runs beside a `postgres:17` service with
`USERSTATE_TEST` and `OBSERVABILITY_TEST` set, so the store tests run against
it. It downloads the other games' datastores only where the B2 secrets
exist, so a fork's run tests Magic alone. After `go test ./...` it runs the
minified cart loader's tests (`TestCartBookmarklet`, then
`bun test tests/ban-to-cart.test.js`) and `go test -race` on
`observability`, `internal/metricsreport`, `internal/dailycap` and
`internal/ebaylistings`.

This file does not track current pass/fail status — that goes stale the
moment it's wrong. Run the build and test commands yourself and trust their
output, not a claim written here.

## Configuration & secrets

- Config files (`config.json`, `config-lite.json`, `config-lorcana.json`)
  and all `*.json` are **gitignored** except the exemptions listed in
  `.gitignore` — do not commit them, and do not commit `client_secret.json` /
  `google_client_secret.json`. Verify with `git status` before any commit.
- `BAN_SECRET` (env var) keys the HMAC signing; `BAN_CONFIG_PATH` sets the
  default config path.
  `BAN_CLIENT_IP_HEADER`, set to `DO-Connecting-IP` on the App Platform
  apps only, names the header the API rate limit reads the client from.
  `BAN_CONFIG_KEY` and `BAN_CONFIG_SECRET` are the B2 key pair a `b2://`
  config path, and everything filed beside the config, is read with.
  `RESEND_API_KEY` turns alert mail on, and `RESEND_WEBHOOK_SECRET` checks
  Resend's mail events; without it they are refused. `MAIL_SMTP_HOST`,
  `MAIL_SMTP_PORT`, `MAIL_SMTP_USER` and `MAIL_SMTP_PASS` are the SMTP
  mailer's (`mailer/`).
- `metrics_jobs`, set on one instance only, turns on the metrics
  jobs. The crons read it once, when they are scheduled at start-up; the
  admin fold reads it live. Neither runs without `instance_name` set and
  the feature tables ready.
- Config schema is `ConfigType` in `main.go` (`grep -n "type ConfigType" main.go`
  for the current line, it moves): scraper config (`icons`, `name_override`
  and `stores`), the `stores` section (which stores show where, by
  shorthand, `api_only_stores` among them: stores only the price API
  serves), Discord, API secrets,
  `mail.from`, `api_gateway`, `popular_searches` and `format_events`.
  Settings kept in
  files of their own, which deployments may share, are named by path:
  `infrastructure_path`
  (bucket keys, Google and Patreon credentials, the Patreon session
  lifetime, uploader endpoints, the upload handoff's origins, the SQL
  databases, the Patreon webhook secret,
  `ebay_listing_max_age_hours`, and `offline_bucket`, every game's offline
  images in a folder per game; `internal/infrastructure`, and a key the
  config sets itself wins, except `offline_bucket`), `acl_path` (tier →
  page → flags), `patreon_grants_path`,
  `affiliates_path` and `datasets_path` (the chart datasets). The admin
  page edits each of them. `checkpoints_path` names a game's curated chart
  markers; with none, nothing is read. The store list comes from listing
  bantool's dumps at startup (`load.go`'s `loadScrapersNG`/`listDumps`),
  which live in bucket `mtgban-dumps` (or a local copy, with `-dumps`) as
  `<game>/<store>/<kind>/<shorthand>.json.xz` and are read with the
  `bucket_keys["mtgban-dumps"]` key pair. `scraper_config.stores`, or
  `-stores` for one run, narrows what loads at startup to the stores
  named; empty loads every store listed. See SPECIFICATION.md §2.3
  and §2.4.

## Repository conventions

- **Commit messages**: lowercase area prefix + imperative summary, e.g.
  `upload: scope CSV exports to the active result tab`, `search: add the
  custom buylist to search results`, `api/banprice: simplify function
  signature`, `fix(mobile): switch to full-screen edition picker`. Keep commits
  small and focused.
- **Keep the subject short, case by case, and the body to a few lines**,
  wrapped at 72: the why and the number that proves it. Longer write-ups
  go in `docs/`, committed with the change, and the body points at them.
  Comments stay two or three lines the same way.
- **A doc names a measurement's window relative to the run** ("the last 12
  months of CK snapshots"), not as calendar dates, and its tables of
  measured numbers come from the script that measured them rather than
  being copied into the prose. Written-in dates drift apart between
  sections, and they read as choices when nobody chose them.
- **Do NOT add a `Co-Authored-By` trailer** to commits.
- **A field only one page fills and reads goes in that page's struct**
  (`UploadVars` in upload.go and the like), not in `PageVars` itself.
  Templates and `pageVars.X` reach it either way, but a struct literal
  names the struct: `PageVars{UploadVars: UploadVars{IsBuylist: true}}`.
- Match the surrounding code's style; this is plain idiomatic Go with a flat
  root package — most features live in one top-level file each.
- **A function is split for what comes out, not for its length.** A block
  leaves a handler when it becomes a function that returns a value a test
  pins, replaces a duplicate, or removes state the handler carried
  (`readNewsQuery`, `writeAPICodes`, `serveUploadTag`); the handler keeps
  its renders, redirects and early returns. A block that only sets page
  fields stays inline however long the handler grows, and so does
  `parseSearchOptionsDepth`, one flat switch with a case per option.
- **A feature with a package of its own keeps its logic there.** Where
  `internal/` already holds the feature (`internal/suggest` for the
  did-you-mean, `internal/palette` and the like), new logic goes in that
  package, and the root file only fills its params and calls it:
  `searchSuggestions` builds a `suggest.Params`, `suggest.Sets` and
  `suggest.Tags` do the work. Shape the design around what the package can
  reach, the backend rather than the parser or a full search, before adding
  a `SearchConfig` field or a parser hook to feed it from the root.
- Don't commit binaries, datastores (`*.json.xz`, `allprintings5.json`),
  `dump.rdb`, `.orig`/`.rej` artifacts, or `logs/`.
- **No `reflect`**, tests included; CI's revive rejects the import. Compare
  with `slices`/`maps`, or a comparison written for the type:
  `docs/adr/0002-no-reflect.md` has why and how.
- **Page scripts go in `js/`, not inline in templates.** Load a page's
  script with a `src` tag where its code runs, and hand it template values
  through a small `window.BAN_*` object set by an inline script just
  before the tag (`BAN_SEARCH_RESULT`, `BAN_SEARCH_CHART` in
  `search.html`). A file in `js/` is cached between pages, bun can test it
  without regexing it out of a template, and CodeQL scans it, which it
  does not do for templates. Keep inline only what has to run before
  anything loads (the theme guard in `partials/base-shared.html`) or a few lines of glue.
- **A new control gets a `data-track` mark or a `BAN.track` call** with a
  name registered in `observability/names.go`, and a new cookie or
  localStorage key goes in the settings registry
  (`observability/settings.go`). The drift tests fail on a mark or call
  whose name is not registered and on a stored key the registry lacks;
  `docs/feature-metrics.md` lists them.
- **A test goes in its source file's test file**: `foo.go`'s tests in
  `foo_test.go`, and a fix's case as a row in the table test of the
  function it fixed, not a new file or a new `Test` func. The exceptions:
  `*_render_test.go` beside a page's tests for its template, and the
  files of checks that scan the repo: `metrics_drift_test.go` against the
  metrics registry, and `ebay_guard_test.go` for the readers of the eBay
  listings. A test's comment says what the case pins; the bug
  behind it goes in the commit message.
- **No fixed waits in tests.** A test doesn't sleep or wait out a window to
  prove something happened: on a slow machine the wait ends early and the
  check passes without testing anything. Wait on the event itself:
  `waitForGoroutines`/`waitForStack` for a blocked goroutine,
  `pg_blocking_pids` for a Postgres lock (`waitForBlocked` in
  `internal/alerts`), `testing/synctest` for timers with no socket, a stub's
  hook for a slow answer. A deadline that only fires on a failure and a short
  polling loop are fine, and a real socket keeps a real deadline, at about
  20 ms.
- **A slow test that only reads the datastore calls `t.Parallel()`**, which
  runs it after every sequential test, with the other parallel ones. It
  touches no globals, so no `t.Setenv` or `withSigMode`. A per-game test gets
  its datastore from `gameDatastore`, which opens each game once a run.

## Where things live (root package)

| File | Responsibility |
|---|---|
| `main.go` | Startup, flags, config |
| `routes.go` | `registerRoutes`: static files, redirects, the `NavElem` pages and the APIs, each behind its signing middleware |
| `pages.go` | The `NavElem` page registry (`ExtraNavs`, filled in `init()`, and `OrderNav`), `PageVars` (what pages share; each page's own struct is embedded in it: `UploadVars`, `SearchVars`, `AdminVars`, `NewsVars`, `ArbitVars`, `SleepVars`, `GuideVars`, `SharedVars`, `InviteVars` and `URLPreviewVars`, each beside its handler, and `MetricsVars` here), the per-request nav (`genPageNav`), the template cache and `render` |
| `site.go` | The `site` value page handlers, crons and Discord callbacks hang off, as methods; owns the live datastore (`ds`), the price snapshot (`pricesPtr`), the display currency rates (`rates`), the alerts service, the palette and offline services, the datastore loader (`loadDatastore`, `newDatastore`) and the reload tracker (`reloads`, `startDatastoreReload`) |
| `datastore.go` | The `datastore` value: one load's backend and the snapshots built from it (numbers in `search_numbers.go`, editions in `product.go`, names in `internal/suggest`, palette lists in `internal/palette`, sources in `search_sources.go`, product odds in `product_odds.go`, the v2 finishes list in `api_banprice_v2.go`, bulk rates in `internal/bulkrates`, sealed kinds in `search.go`), published together |
| `templates.go` | The template `FuncMap` — the helper funcs templates call by name |
| `load.go` | Scraper loading from B2; atomic seller/vendor snapshot swapping |
| `auth.go` | Patreon OAuth, HMAC signature sign/verify, the signing middleware (`noSigning`, `enforceSigning`, `enforceDataSigning`, `enforceAPISigning`) and `adminOnly` |
| `auth_renew.go` | Renewing a signature from its Patreon session inside the signing middleware: `decideRenewal`, the lease-refresh-commit sequence, `renewalEnabled`, and `Pokes`, the `internal/poke` set of what lifts the age check: the readers the `patreon_poke` NOTIFY (`access_notify.go`) and grant edits poked, and the moment the access table last changed (`docs/adr/0008-patreon-session-renewal.md`) |
| `auth_webhook.go` | Patreon's member webhook (`POST /webhook/patreon`): reads the raw body under its cap, checks its signature and takes the member's email through the `patreon` package, and pokes it here and, through `patreon_poke`, on every other site (`docs/adr/0008-patreon-session-renewal.md`) |
| `search.go`, `searchfilter.go` | Search execution and the query-language parser/filters |
| `urlpreview.go` | Link previews: the oEmbed endpoint (`/search/oembed`) and the search page's og tags, and the section a refused reader asked for, named on the refusal page |
| `search_cards.go`, `search_graded.go` | The offer at each edge of a card in the phone Cards view (`docs/adr/0010-mobile-card-view.md`); the Graded page (`/graded`), its slab groups and their order, its Live Auctions column of the auction houses' open lots (`docs/adr/0015-auction-lots-seller.md`), and its Last Sold column's sales on eBay and auction houses, from the newspaper's pokemonpricetracker pull and our own auction crawl, Magic's on Mana Pool too, and the Sales Velocity its sidebar shows (`docs/adr/0012-graded-sales.md`, `docs/adr/0013-auction-sales.md`) |
| `favorites_share.go` | The shared favorites page (`/search/shared`), a list read by its share id; the owner's link lives in `userstate` under `/api/userstate/share` |
| `upload_shared.go` | A shared upload list's public page (`/upload/shared`): the Results, read-only and on the retail side, priced as a reader with no signature sees them, with its CSV; `signing` sends a refused `/upload?share=` there |
| `invite.go`, `admin_invites.go` | Invite links: the page that accepts one (`/invite/<code>`, a GET that spends nothing and a POST that spends a use), and the admin's Invites tab that mints, lists and revokes them; rules in `internal/invites`, rows in `userstate` (`docs/adr/0011-invite-links.md`) |
| `upload.go` | Bulk-upload parsing (CSV/XLS/XLSX, and links to Google Sheets, TCGplayer, Moxfield, ManaBox, Archidekt, CubeCobra, Mythic Tools and Collectr) + optimizer |
| `cartload.go` | The "Load at" buttons on upload and arbitrage results and the BAN-to-Cart bookmarklet: each store's cart page, the item ids its cart takes, the affiliate form of the link, and `js/ban-to-cart.js` minified into the bookmark (`docs/store-carts.md`) |
| `arbit.go`, `sleep.go` | Arbitrage (arbit/global/reverse) and sleeper scoring |
| `arbit_filters.go`, `arbit_cache.go` | The arbitrage pages' filter bar: the reader's `arbitState` from the query or the saved `ArbitFilters`/`GlobalFilters` cookie, each page's defaults and floors; the comparison rows a `prices` snapshot keeps (`arbitCache`), carried to the next snapshot for the stores it still publishes |
| `news.go` | Newspaper reports (SQL-backed), plus `gameMap`/`gameBadgeMap` — every deployable game has to be named there, or its newspaper stays empty and each refresh logs an error |
| `product.go`, `product_odds.go`, `chart.go`, `chart_resolve.go`, `checkpoints.go`, `banlist.go` | Sealed EV; the odds of opening a card in each product it comes in, shown in the search sidebar; price charts and the ids they accept; chart annotations, ban-list markers among them |
| `ckbuylist.go`, `ckodds.go` | Card Kingdom buylist signals on search and the odds their tooltips quote (`docs/adr/0004-ck-buylist-signals.md`) |
| `store_factors.go` | A user's per-store retail discount and credit value from the `SearchStoreFactors` cookie (a mirror of the synced preference), applied to the search offers after the price filters judged the quoted price and before they are ranked |
| `tcglistings.go` | TCGplayer seller and copy counts per grade, from the newspaper's nightly listings scrape |
| `salesvelocity.go` | The site's side of `internal/salesvelocity`: copies sold a day, and Mana Pool's on Magic's site, in rows atop search's Buyers, for the Newspaper tiers, from the newspaper's sales tables, which of the two a reader puts first, and the alarm on the default's pull signing out or stopping (`docs/search-sales-velocity.md`); and the loads of each card's recent orders per grade (`docs/adr/0009-recent-sales.md`) and, on Magic's site, Mana Pool's (`docs/adr/0018-mana-pool-sales.md`), and the cards getting scarce, for Arbitrage's Running Low (`docs/arbit-running-low.md`); and the load of the slabs' sales on eBay and auction houses for the Graded page alone, from pokemonpricetracker and our own auction crawl, a sale both have listed once (`docs/adr/0012-graded-sales.md`, `docs/adr/0013-auction-sales.md`), and, on Magic's site, on Mana Pool |
| `auctionlots_job.go`, `internal/auctionlots` | The auction lots job: each house of `auctionlots.Houses()` has its live, freshly matched lots built into an in-memory seller whose prices are bids, and installed, replaced or removed by `installAuctionSeller` and `removeAuctionSeller` (`load.go`); the Graded page shows the lots to a signature carrying `SearchLiveAuctions` (`docs/adr/0015-auction-lots-seller.md`) |
| `ebaylistings_job.go`, `ebaylistings_setting.go`, `internal/ebaylistings` | The eBay listings job: on its cron and after every datastore load, in a game with a marketplace reading (Magic, Yu-Gi-Oh, One Piece and Pokemon: `slabtitle.MarketplaceGames()`), it reads the matched fixed-price eBay listings the crawl saw within `ebay_listing_max_age_hours` into a snapshot (capped per card and slab) that the Graded page's eBay block reads through `ebaylistings.Store.For`, the only reader, for a signature carrying `SearchEbayListings`; display only, no figure across listings, never a seller (`docs/adr/0016-ebay-listings-own-block.md`) |
| `internal/gradedpop` | The graders' population counts, for the Graded page's grade headings: loaded from two newspaper sources (`pptpopulationmodel` and the graders' own `gradercountmodel`, merged, the first keeping a slab it holds) by `loadGradedPop` (`salesvelocity.go`) once a pull is new, read only through `Store.For`; display only, never in an API, export or slab name (`docs/adr/0019-graded-population.md`) |
| `alerts_*.go` | Price alerts: the Alerts page, the ACL values and login contact it reads, the site's wiring of `internal/alerts`, and alert mail delivery and the webhook (`docs/adr/0005-price-alerts.md`, `docs/adr/0007-alert-email-address.md`) |
| `settings_modal.go` | The settings modal's body: the tabs a reader's nav earns, each tab's lists from the handlers' shared functions, served by `/api/settings/modal` and rendered from `templates/settings/` |
| `screener.go`, `popular.go`, `guide.go`, `changelog.go` | The price-movers screener; the landing page's popular searches, ranked from signed-in users' typed searches in the observability database and padded with the config's curated list; the guide; release notes read from Discord |
| `user.go`, `discord_users.go` | The Account page (`/user`): the reader's tier, email and Discord link, their personal feature links, and the tier table built from the ACL, and its POST actions, Refresh now and Log out everywhere; the bot lookup that names a Discord id, cached |
| `api*.go` | Price API, batch prices, chart/suggest/userstate APIs, the upload share link (api_upload_share.go), CSV exports; the TCGplayer and Cardmarket decklist handlers and the `/api/load/` reloads (api.go), the raw card record (api_raw.go), the Sales pane (api_sales.go), the search vote (api_popular.go), the v2 graded sections (api_graded.go) and the Deckbox export (api_deckbox.go) |
| `api_news.go` | The newspaper's reports on API v2 under `/api/v2/newspaper/`: `reports.json` and each report's live edition in JSON or CSV, filtered and sorted through `news.go`'s `newsFilter` and paged, sold as the `newspaper` add-on (`docs/api-v2-newspaper.md`) |
| `api_history.go` | The v2 history endpoint under `/api/v2/history/`: one card, a comma-separated batch or a set page in the path, in JSON or CSV, its budget in card-months, a card being one printing in one finish, and its store keys from `timeseries/providers.json` (`docs/api-v2-history.md`) |
| `admin.go`, `admin_searches.go`, `admin_alerts.go`, `admin_variantmap.go`, `discord.go` | Admin panel + commands, with the Searches tab's vote ranking, the Alerts tab's view of the alerts table and the variant map download (a TSV joining the price archive's alias of each card to its matcher id) each in its own file; Discord bot |
| `common.go`, `access_notify.go`, `buckets.go` | The access table, grants, affiliates, chart datasets and infrastructure settings, each a file deployments may share, and the Postgres NOTIFY that reloads them (a changed table or grant list, saved or reloaded, stamps or pokes the readers it makes stale); per-bucket B2 keys |
| `overrides.go`, `session_store.go` | Admin fixes: per-store uuid remaps, and stores published from an upload |
| `jobs.go`, `staleness.go`, `recover.go`, `telemetry.go` | Background-job registry and health, the cron schedule (`scheduleCrons`, which `startCrons` starts), the stale-data alarm, panic recovery and reporting, page-visit recording |
| `metrics.go`, `metrics_http.go`, `api_metrics.go` | Anonymous feature counts: a request's dimensions and `count`, the one door to the counter; route labels and the status and duration wrapper, which also prints each visit nginx did not hand on (`logVisit`); the `js/metrics.js` beacon (`POST /api/metrics`) and the settings list its snapshot reads (`docs/feature-metrics.md`) |
| `*_metrics.go` (`search_`, `upload_`, `arbit_`, `news_`, `sleep_`, `screener_`, `endpoint_`, `api_call_`) | Each page's or endpoint's own facts, built beside it and counted through `metrics.go` |
| `address_metrics.go`, `internal/addresscount` | How many client addresses each login and API key is used from, and how many browsers each login is used in, in a 12-hour window, counted as `signed.addresses` and `signed.browsers` and held hashed in memory; it refuses nobody (`docs/feature-metrics.md`) |
| `metrics_jobs.go`, `metrics_stock.go` | The metrics jobs: the fold of feature minutes into days, the stored-state counts, the `events` roll-up, each behind `metrics_jobs` and an advisory lock |
| `admin_metrics.go`, `admin_metrics_stores.go`, `store_clicks.go` | The admin Metrics section (`?page=metrics`): Overview, Remove, Invest, Feature, Health, Explore and Stores, its rules in `internal/metricsreport`; and the price each store click is filed with |
| `upload_handoff.go` | The page other sites hand a card list to |
| `honeypot.go`, `internal/honeypot` | The link hidden on every base page, which robots.txt disallows: a client with no signature that follows it has its address flagged for a while, and open pages refuse that address to anyone unsigned |
| `retries.go`, `internal/retries` | The searches (page and `q`) a client opened with no Referer and failed the browser check on, remembered for a day and kept across restarts in the observability database: the next address with no signature that opens one with no Referer is refused, as a scraper retrying it |
| `api_plans.go`, `api_handoff.go` | The public API pricing page and configurator (`/api-plans`, renders `apiproductlist`), and the Patreon handoff redirects to the gateway (`/api-trial`, `/api-login`) |
| `utils.go`, `redirect.go`, `mobile.go` | Helpers (including the non-Magic rarity-badge `colorRarityMap` — see `img/setsymbol/README.md`); affiliate redirects, the inbound `/card/` and `/sealed/` links, `/random*`, `/discord` and `/monroecards`; the mobile toggle and `mobileEnabledPages` |
| `home.go`, `privacy.go` | The landing page (`/`): the login errors, the logout that deletes this browser's Patreon session and clears its cookies, the popular searches, and the chart's "add a card" modal; the privacy policy (`/privacy`) |
| `currency_rates.go` | The display currency: the rates job (`refreshRates`), the reader's `DisplayCurrency` cookie, and the `BAN_CURRENCY` rates `js/currency.js` reads; the rules are in `internal/currency` |
| `search_backpacks.go`, `search_presence.go`, `search_rekey.go` | The `on:` filter over the reader's synced backpacks (`resolveBackpacks`); the stores a search's post filters ask about every card found, without building the offers (`postStores`); the did-you-mean that reads a filter under the key that takes its value, `is:plst` as `s:plst` (`rekeyFilters`) |
| `offline_page.go`, `offline_prices.go`, `sw.go` | The offline search shell (`/offline`) and the `SearchOfflineMode` check `internal/offlineapi` calls (`offlineModeAllowed`); a set's prices in the offline payload's shape, with the graded stores' slab tags; `/sw.js`, served with the build hash and the game written in front |
| `errors/` | The 413, 500 and 502 pages: deploy.sh copies them for the droplets' nginx `error_page`s (deploy/README.md), and a recovered panic serves 500.html to a browser (`writeInternalError`, auth.go) |
| `timeseries/` | PostgreSQL price-history client (charts) |
| `userstate/`, `observability/` | Postgres stores for per-user favorites, recents, preferences and the search backpack, and for shared upload links (upload_shares, which expire), the Patreon renewal sessions (`patreon_sessions`), when a reader's logins were ended (`ended_logins`) and the invite links, and for page visits (the admin usage tab) and search votes (the popular-searches ranking); `observability/` also holds the metrics registry (`names.go`, `settings.go`), the minute counter, the script error buffer and the feature tables (`docs/feature-metrics.md`) |
| `banprice/` | The price API's wire types |
| `apisig/` | Holds the API signature format (`Sign`, `Payload`, `Mint`, `Decode`, `Verify`); the API gateway repo imports it, so its payload bytes are frozen by golden tests |
| `apihandoff/` | The signed Patreon handoff token (`Mint`, `Verify`) the game sites hand to the API gateway for trials and sign-in; the gateway imports it, so the golden test freezes its bytes |
| `apiproductlist/` | The API price list (`products.json`, embedded; amounts in cents): packages, add-ons, intervals, store families. The API gateway repo pins this module by commit and seeds Stripe from it, so a price edit needs a gateway dependency bump; the pricing page renders from it |
| `mailer/` | Sends mail through one `Mailer` interface: SMTP, Resend over HTTP, and a logging mailer for dev and tests; alert mail goes out through it (`alerts_mail.go`) |
| `ratelimit/`, `patreon/`, `moxfield/`, `manabox/`, `archidekt/`, `cubecobra/`, `mythictools/`, `collectr/`, `cardconduit/`, `fuzzy/` | Support packages |
| `internal/` | Packages only this module imports: the palette and offline APIs, suggest, upload row parsing, the reload tracker and more; SPECIFICATION.md §6 lists them |

## Non-Magic games

One binary, switched by `Config.Game` in the config file: each of `lorcana`,
`onepiece`, `yugioh`, `riftbound`, `fleshandblood`, `pokemon`, `gundam` and
`palworld` (alongside the default, `magic`) is its own deployment — its own
`Seller`/`Vendor` set, its own card database, its own set of pages the ACL
allows. `gameMap`/`gameBadgeMap` (`news.go`) name every game a deployment can
be; a game the matcher registers that `gameMap` lacks still builds, but its
newspaper stays empty and each refresh logs an error. `gameMap`'s names
are TCGplayer's `productLineName`s, spelled exactly (Palworld's is `Palworld
OFFICIAL CARD GAME`), because the newspaper stores `game_name` that way and
the pages match it with `=`: keep them in step with MTGBan_Newspaper's
`games.py`.

Rarity badges (the colour and, for a few games, a drawn shape standing in for
Magic's keyrune glyph) are a separate system with its own recipe and its own
per-game history: `img/setsymbol/README.md`. Read it before touching
`colorRarityMap` or adding another game.

### Deploying a new game

The deploy patterns, chosen by how big the card pool is:

- **DigitalOcean App Platform** (`lorcana`, `onepiece`, `fleshandblood`,
  `riftbound`, `gundam`, `palworld`) — a `.github/workflows/
  <game>-deploy.yml` that does nothing but `doctl apps create-deployment
  ${{ secrets.DO_<GAME>_APP_ID }} --wait` on a `v*`/`<game>-*` tag push,
  or `workflow_dispatch`. All the actual build/deploy config lives in that
  DigitalOcean App's own spec, not in this repo. This is the one to copy for
  a small non-Magic game's card pool.
- **Droplet over SSH** (`magic`, `pokemon`, `yugioh`) — the workflow SSHes
  into that game's own droplet and runs `deploy/deploy.sh <ref>`, a
  blue-green swap between instances behind nginx, which does its own
  checkout and build. Reserved for the largest card pools; a new non-Magic
  game almost certainly wants the App Platform pattern instead.

Every deploy workflow first calls `.github/workflows/ci-passed.yml`, which
fails unless `ci.yml` passed on the commit being deployed (waiting for a run
still in progress), so a new game's workflow starts with the same `ci` job
and the same `skip_ci` input, which lets a manual run deploy regardless.

Either way, code alone doesn't finish the job: the App Platform app (or the
droplet slot) and its secret(s) have to be provisioned by someone with
DigitalOcean/infra access before the workflow's first real run — a step no
commit to this repo can complete on its own.

## Critical invariants — do not break these

1. **Atomic-pointer snapshots.** The loaded sellers and vendors, the indexes
   over them and the caches built from them are one `prices` value (load.go)
   that `site` owns in `pricesPtr`. An entry point reads it once with
   `s.prices()` where it starts and hands `p *prices` down (ADR-0003 rule 3);
   nothing below reads the site. Never mutate a returned slice/map in place.
   To change data, build a new value and publish it through the site's
   `updateSellers`/`updateVendors` (which also validate that the dataset
   hasn't regressed) — keep that validation. The card datastore follows the
   same pattern: `site` (site.go)
   owns it in `ds atomic.Pointer[datastore]`, pre-stored empty by `newSite()`
   so `s.datastore()`/`s.backend()` are never nil; code below an entry point
   reads the datastore only through the `b`/`ds` it was handed, never from
   the site (the nav's `ShouldHide` visibility check aside). The rules and
   why: `docs/adr/0003-explicit-backend.md`. The config is the same again:
   `Config()` returns the live one from `liveConfig`, read-only; a load, an
   editor save or a new API key builds a new value and publishes it whole
   (`finishConfig`, `generateAPIKey`). Never write into `Config()` outside
   tests. The sales velocity snapshot follows the rule too: a search reads
   its snapshot once (`velocityFor`) into `SearchConfig.Sales` and the
   filters, sort and row take it from there.

2. **Authorisation lives in the signed cookie.** Permissions live entirely
   in the signed `BAN_SIG` cookie / `?sig=` (an HMAC-signed query string),
   read with no database work. Read grants via `GetParamFromSig()` off
   `verifiedSignature()` (or `verifiedRequestSignature()` where `?sig=`
   comes first), never off the raw cookie: a page the ACL opens to everyone
   is reached with no check in front of it. The server keeps one thing, a
   `patreon_sessions` row per login holding only the refresh token that
   mints the next cookie, bound to the browser by the HttpOnly
   `BAN_SESSION` cookie (`docs/adr/0008-patreon-session-renewal.md`); a
   request is never authorised from it. The one thing that ends a signature
   early is Log out everywhere, whose moments every site holds in memory
   (`loginEnded`). The signature is never an identity
   outside the site: the API handoff asks Patreon who the reader is
   (`docs/adr/0006-api-handoff-asks-patreon.md`), and why a new signed
   field must not ride on every login is in
   `docs/adr/0001-api-handoff-email-check.md`.

3. **Card identity goes through `matcher`.** Resolve cards through the
   `*matcher.Backend` a function was handed (`b.Match`, `b.GetUUID`,
   `b.MatchID`) — don't hand-roll UUID or set/number/finish parsing.

4. **Page registration is declarative.** Add a page by adding a `NavElem` (its
   route, handler, template, `CanPOST`, access flags) — this wires routing,
   auth, navbar, and logging together. Don't register routes ad hoc. A
   page's key also goes in `OrderNav`, which the navbar, the per-page flag
   check and `applyACL` walk; a page with a mobile template is named in
   `mobileEnabledPages` (mobile.go), and one without sets `DesktopOnly`. A
   sub-page that checks a credential of its own sets `NoSigning` and its
   own `Handle`. Handlers
   are methods on `*site` (site.go); `Handle` takes a method expression
   (`Handle: (*site).NewPage`) and `ShouldHide func(*site) bool` reads the
   site's current datastore for visibility only — both are built once in
   `init()`, before any `*site` exists, and bound to one at registration.

5. **Templates**: production pre-parses every page in `buildTemplateCache()`;
   a new template/partial must be wired into the cache. Use `-dev` for
   per-request hot reload while iterating. The settings modal body is its
   own set, parsed by `settingsBodyFiles()` into the same cache.

6. **Concurrency**: handlers run concurrently and read shared globals
   (`Config()`, DB handles, atomic snapshots). Don't add unsynchronized mutable
   package state.

7. **New background work recovers its own panics.** net/http recovers a
   panic only on the goroutine serving the request (`recoverPanic` reports
   it there, in `noSigning`, `enforceAPISigning` and the `signing` that
   `enforceSigning` and `enforceDataSigning` share; a route mounted with
   no wrapper has only net/http's own recovery); on any other goroutine an
   unrecovered panic ends the process. So register a new cron job through
   `addJob`, or `addQueued` for one that loads or builds a lot (both in
   `scheduleCrons`), and start a new background job's goroutine
   with `tracked(name, fn)`, both of which also list it on the admin dashboard
   (`jobs.go`); a cron function that is not a listed job goes through
   `recovered(job, fn)`, as `checkJobHealth` does; start any other goroutine
   or Discord handler with
   `defer recoverJob("<name>")` (recover.go), and have a loop that must
   keep serving recover each run in a function of its own, as
   `runAccessReload` does, not the loop around it. A request's fan-out
   workers defer it too, so a panic costs only that worker's share of the
   answer. Among the goroutines that do not recover: the startup ones
   that are fatal on purpose (the scraper goroutine `startScraperLoad` starts,
   with
   the `warmVariantCacheIfEnabled()` and `RefreshManifest()` it runs, and
   the one running `ListenAndServe`). The `runSealedAnalysis()` that
   goroutine runs is the exception: it goes through `tracked`, so a panic
   costs its outputs (sealed pages, reprints, TCG catalog) until the next
   run, not the process.

8. **The site does not match, and holds no login that can write the
   newspaper database.** It reads the auction and eBay verdict tables
   (`auctionmatchmodel`, `ebaymatchmodel`) with `NewNewspaperDB`, through
   which the site only issues reads, and combines an eBay listing's two
   verdicts on read. The verdicts are written by the newspaper's runner
   (`docs/adr/0017-matching-on-the-newspaper-runner.md`). Don't add a match
   job, a second database login or a write to a newspaper table here.

## Known issues / refactors pending

`todo/refactor.md` holds the measured, prioritized tech-debt list and the
plan for it. Read it there; this file does not copy it, since a copy goes
stale the moment an item lands.

## Task-specific guides

- **Checking the site on phones and tablets, or at every width**: read
  `docs/agents/device-check/README.md` before starting. It covers:
  - the layout probe and the sweep that runs it over every page and width;
  - iPhone and iPad Safari in the iOS Simulator;
  - Chrome on an Android emulator, with JS over DevTools;
  - the false positives each tool produces;
  - proving a CSS fix on the live page before it deploys.

## Gotchas

- `TestMain` loads `allprintings5.json` from the repo root; without it the
  tests that need card data skip (most through `skipWithoutDatastore`), so
  a green run proves less. `MTGBAN_TEST_DATASTORE=off` skips the load, slow and
  heavy, on purpose, for quick fixture runs, `-race` included.
- Static assets are served from disk (not embedded) with `?hash=<git commit>`
  cache-busting; bumping assets relies on a rebuild changing the hash.
- Mobile has separate templates under `templates/mobile/` and `*-mobile.css`;
  a UI change often needs both desktop and mobile variants.
- The search page's two columns (fixed sidebar + sticky result headers) have
  a set of offsets and degradation rules that read as arbitrary and are not:
  `docs/search-column-layout.md` has the reasoning, and
  `tests/offline/search-sticky-offsets.test.js` pins the parts a browserless
  test can reach.
- `main.css` gives every span `line-height: 1`, a box shorter than its
  glyphs, so a span (or a child of one) ending in an ellipsis clips with
  `overflow: hidden; overflow: clip visible;` and
  `min-width: 0`, not `overflow: hidden` alone, which cuts its descenders
  off. The `hidden` is for Safari before 16, which has no `clip`.
- The API gateway (`mtgban/api-gatewahy`) imports packages from this
  module: `apisig`, `apihandoff`, `apiproductlist`, `observability`,
  `ratelimit` and `timeseries`. A change to any of them is a
  change to the gateway too, and `mtgban/tcgcsv` imports `timeseries` the
  same way; `docs/api-gateway-dependency.md` has why the dependency points
  this way and which side deploys first.
- `embed.go` is Discord **embed** formatting, not Go `//go:embed` asset
  embedding — don't be misled by the name.
- **Template FuncMap risks:** `templates.go` adds its template helpers
  via `template.FuncMap`. `templates_test.go` checks that every template
  parses and every reference resolves, and holds the few helpers' own
  tests (`csvWithout`, `storeLabel`, `game_badge`); the rest (`firstCSV`,
  `slug`, ...) are pure functions that could be tested the same way.
- **CodeQL alerts on lines that moved:** the request-forgery alert on
  `loadCollection`'s TCGplayer fetch (upload.go) and the path-injection one
  on `ServeFile` (routes.go) are dismissed false positives (the host and
  path checks sit right above each request). CodeQL fingerprints a line by
  its text and what follows, so editing near one reopens it as a new alert
  and the PR's CodeQL check fails. The fix is dismissing the new alert
  with the old one's reason, not a code change.
- **Comparing benchmarks:** `TestMain` picks a random card per run, so the
  `Search*` micro-benchmarks only compare across runs with that card
  pinned. `BenchmarkSearchPage` loads every dump of the game through a
  B2 key pair in `B2_KEY_ID`/`B2_APP_KEY`; run it with no `GOMEMLIMIT`
  (under a tight one the collector never stops, and timings double and
  scatter).
  Build each tree's test binary and run it from its own checkout, since
  templates are read from the working directory.
