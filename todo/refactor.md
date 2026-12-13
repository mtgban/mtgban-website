# Tech debt: the measured list and the plan

Measured 2026-09-30 against master `9876f6e61`; re-measured 2026-11-30
against `c72db9d16` and 2026-12-13 against `48967f060`. Each item scores
(Impact + Risk) × (6 − Effort), all three on 1-5; effort S is under half
a day, M half a day to two, L longer. The counts behind an item are not
written here, since they drift with every merge: re-measure (commands at
the end) before acting on one.

Where it stands, when last measured: master's CI green, no reachable
vulnerabilities, direct modules near current, no TODOs. The root package
grows fast, and its tests' time in CI with it.

## Done

| PR | What landed |
|---|---|
| #732 | The admin actions that deployed in-process (`git reset --hard origin/master`, build, exit) are gone |
| #733 | The Go version and toolchain moved up, which cleared the reachable vulnerabilities. Direct modules, simplecloud and staticcheck bumped, Dependabot added; actions stay on version tags |
| #734 | autocomplete/fetchnames load once per page; the hover image moves on events, not a timer |
| #735 | CK/SCG exporters share one loop, MKM CSV rows key on id and condition, the store-list loops collapse, the batch API names stores through `scraperName` |
| #737 | One `escapeHtml`, shared favorites/recents storage, one `getPatreonURL`, the offline renderers' common helpers |
| #739 | search.html's and upload.html's inline scripts moved into `js/` |
| #742 | `utils.js` loads in `<head>`, which fixed the add-to-chart modal's `sameSiteURL` error |
| #740, #745 | This file, the AGENTS.md and SPECIFICATION.md corrections, and the page-scripts-in-`js/` convention |
| #747 | `Config()` reads one atomic snapshot that a reload replaces whole, and `DataBucket` is set before serving starts: `-race` reports nothing |
| #748 | A deploy waits for CI on the deployed commit (a manual run can skip it), queues behind a running one, and shares a lock with the self-cycle timer; a rollback can start the old instance |
| #754 | `main()` is short: routes, crons, the scraper load, the tcgcsv mode and serving are functions of their own, and the page registry, `PageVars`, nav and render live in pages.go |
| #756 | The `PageVars` fields a single page owns sit in a struct beside its handler (`UploadVars`, `SearchVars`, `AdminVars`, `NewsVars`, `ArbitVars`, `SleepVars`), embedded in `PageVars`, which keeps those that pages share or a small page has a couple of |
| #762, #763, #764 | `Admin` is a short handler: its actions, tools, editors, dashboard tables and grant forms are each a function below it |
| #767, #770-#774, #777, #778 | `Upload` likewise: its settings, store selection, exports, input, loading, price lookups, row pricing and results page are each a function below it |
| #779, #782, #784-#787, #795, #815, #816 | `Search` likewise: its chart page, result shaping, chart roster, preferences, landing, search run and request prelude are each a function below it; #782 dropped the legacy chart reads first, #795 gave oEmbed its own handler, and #815 and #816 put its helpers in Upload's shape |
| #1269 | CI tests the other games too, where a run has the secrets for their datastores |
| #1229, #1231, #1232, #1245 | The command palette and settings modal load on first use; search builds offers for the page shown only; arbit keeps each comparison's rows across views |
| several | `priceAPI`, `BatchPricesAPI` and news.go went from barely covered to mostly covered; `userstate` and alert store tests run on CI's Postgres |
| #1682, #1700 | The boot run of the set analysis recovers a panic: it costs the sealed pages, reprints and TCG catalog until the next run, not the process. product.go's set values, reprints and the run are tested, all but `buylistMetrics`, which reads the price archive |
| #1683, #1685, #1688-#1693, #1695, #1696 | Root tests are one test file per source file, fix cases folded into table rows. The files matching no source file and those holding a test or two are nearly gone; root coverage was the same before and after each PR |
| #1702, #1703, #1707, #1708, #1710 | The handlers split again: `Search`, `Upload`, `scraperCompare`, `priceAPI` and `Newspaper` each shed functions. Most of those only moved lines that set page fields, and AGENTS.md now splits a block for what comes out of it, not for length |
| #1712, #1713, #1714, #1716 | The duplicates in the big functions left: `signing` checks the HMAC with `signatureMatches`, `checkV2ID` is the one `id` check of the v2 APIs, the search export reads the hidden stores as the page does, and `uuid2card`'s chips are `printingChips`, tested. None of them is split for its length |
| #1717 | The access NOTIFY listener's dispatch and subscriptions are functions of their own, tested with no database: a reconnect reloads every value, a peer's save its own, a poke and this instance's save none. Only the connection itself still needs Postgres |
| #1718 | The Sleepers hotlist, reprints and gap rankings tested on fixture stores with no datastore: `getHotlist`, `getReprints` and `getGap` are covered |
| #1724, #1726, #1727 | Favorites' buttons answer one listener, not a global each, and admin's and the phone search page's inline scripts moved into `js/`, which cut the inline script and the `window.X =` assignments in `js/`. What stays inline is the navbar's pre-paint layout restore and the glue that hands template values to a page's script |

## Open: the plan

Measured 2026-12-13. An item names what was found, what comes out of
doing it and how to prove the change; tick it in the PR that lands it and
move it to "Done". The numbers after a title are Impact/Risk/Effort, the
score and the size. Within a group the order is the score, and the groups
run from what can hurt a reader or a deploy to what only costs upkeep; one
item is one PR, off master. Nothing here is a threshold: a count says
where to look, not what to enforce.

### 1. Hazards in the code

Each was read at the line named; none was reproduced.

- [ ] **Newspaper queries have no deadline and skip `rows.Err()`**
  (3/4/1, 35, S). `getResults` (news.go) calls `db.Query` and its loop is
  the one SQL row loop in the module that ends without `rows.Err()`,
  while `cacheNewspaper` holds its single-flight flag for the run. A
  dropped connection can publish a cut edition; a hung query stops every
  later refresh. Comes out: `QueryContext` under a timeout and the error
  returned; a row in the `getResults` test with a driver that fails
  after N rows.
- [ ] **Access reloads share a goroutine with no deadline** (2/4/1, 30,
  S). `runAccessReload` calls `reload(context.Background())` and the
  bucket readers have no timeout, so one stalled read stops ACL, grants
  and infrastructure reloads and every poke on that instance. Comes out:
  a `configFileTimeout` context.
- [ ] **Some routes have no wrapper** (2/3/1, 25, S). `/go/`,
  `/card/`, `/sealed/`, the `/random*` ones, `/http:/`, `/https:/`,
  `/discord`, `/toggle-mobile`, `/monroecards`, `/auth` and `/healthz`
  are bare `http.HandleFunc`s: a panic in one is not reported and serves
  no 500 page, and those reading a form have no body limit. Comes out:
  each behind `noSigning`; check a login end to end after `/auth` moves.
- [ ] **The "Load at SCG" call can hang an upload** (2/3/1, 25, S).
  api.go posts to SCG with the request's context, no timeout, no status
  check and an unbounded decode. Comes out: a timeout, a refused non-2xx
  and a `LimitReader`, tested against a server that never answers.
- [ ] **`qty` and `ratio` take a non-number silently** (2/2/1, 20, S).
  The parser keeps the raw string and the filters parse it per
  entry with the error dropped, so `ratio>5O` reads as 0. Comes out: one
  parse in the option's case, a bad value dropped as other bad options
  are; a row in the parser's table test.
- [ ] **The notification goroutines do not recover** (1/3/1, 20, S).
  `ServerNotify`, `UserNotify` and `APINotify` each `go notify.Post(...)`
  bare, against invariant 7, and `reportPanic` posts through the first.
  Comes out: the recover inside `notify.Post`.
- [ ] **The infrastructure file publishes its pointers unserialised**
  (2/3/2, 20, S-M). `publishInfrastructure` stores the file and the part
  in effect one after the other, and nothing orders a save against a
  NOTIFY reload; affiliates and datasets have a mutex. Infrastructure,
  affiliates and datasets are also the documents still loaded and
  saved by hand in common.go, each encoding straight into the bucket
  writer. Comes out: all of them on `bucketstore.Store[T]`, as checkpoints
  and key overrides are, which buffers before it writes.
- [ ] **Page logs open after background work starts** (1/3/1, 20, S).
  `registerRoutes` fills `LogPages` after the datastore load, the
  scraper load, the crons and Discord have started, and the newspaper
  job reads `LogPages["Newspaper"]`. Not seen to fail. Comes out: the
  logs opened before the loads.
- [ ] **A NULL or unparsable number reads as 0** (2/2/2, 16, S-M).
  chart.go's snapshot overwrites a price with 0 when the `RetailPrice`
  field does not parse, and that day's point is skipped; news.go's
  column setters turn a NULL into a 0 that is shown and sorted. Of the
  dropped `strconv` errors these and the `qty`/`ratio` filters are
  the ones where 0 changes what a reader sees.
- [ ] **`UploadShared` reads the prices more than once** (1/2/1, 15, S).
  A publish between them prices a shared list on one snapshot and
  renders it on the next (ADR-0003 rule 2). Comes out: one `p :=
  s.prices()`. The palette's and offline API's `Sellers`/`Vendors`
  closures split one snapshot the same way; one closure returning both
  rides along with the next change there.

Ride along: a deadline on the background reads that have none (the
price stash, the set analysis, the datastore load, the odds, checkpoints
and overrides loads, each from `ServerContext`); a `LimitReader` on the
ban list, GitHub and Patreon decodes.

### 2. Deploy and CI

- [ ] **Remove the bootstrap sudo rule** (1/4/1, 25, S). `cloud-init.sh`
  writes `NOPASSWD:ALL` to `/etc/sudoers.d/99-<user>-bootstrap` and says
  bootstrap's scoped rule replaces it; `bootstrap.sh` never deletes it, so
  on a droplet built that way the deploy key is root. Comes out:
  bootstrap's last privileged step removes the file. Check the
  droplets for it first.
- [ ] **Let the self-cycle redeploy any ref** (2/3/1, 25, S).
  `deploy.sh --live` redeploys `git describe --tags --always`, which
  `git fetch origin` cannot resolve after a deploy of a branch or a SHA,
  so the self-cycle timer fails until the next tag. Comes out: `--live` reads
  `git rev-parse HEAD`, and describe stays for the log line.
- [ ] **Bound the health polls** (2/3/1, 25, S). Both `curl -fs
  .../healthz` loops in `deploy.sh` have no `--max-time`, and the
  workflows' `command_timeout` equals `LOCK_WAIT`, so a deploy
  queued behind a self-cycle can be cut off mid-swap. Comes out:
  a `--max-time` on each and a step timeout longer than the lock wait.
- [ ] **Skip the review wake on Dependabot PRs** (2/1/1, 15, S). Their
  runs get no secrets and the job fails (run 48539757498); the job's `if`
  only leaves forks out.
- [ ] **Pass the deploy ref through `envs:`** (1/2/1, 15, S). The
  droplet workflows interpolate the dispatch input into the remote script.
- [ ] **Pin the b2 CLI and bun, and print what was tested** (1/2/1, 15,
  S). `pipx install b2` runs in the step holding the datastore key, the
  reason the workflow gives for pinning staticcheck. A run prints the
  sha256 of the other games' datastores and not Magic's, and not bun's version.
  The datastores stay fresh on purpose; this only names them.
- [ ] **`.gitignore` matches the tree** (1/2/1, 15, S). The unanchored
  `vendor/` ignores `js/vendor/`, so a new vendored script is skipped
  silently; `testdata/banlist_history.json` is tracked with no exemption;
  one exemption names a directory that is gone; CI's `datastore/` and
  `game-datastores/` and AGENTS.md's do-not-commit list have no lines.
- [ ] **Say what ran in `db_migration/`** (2/1/1, 15, S). The README says
  everything that ran is in `retired/`, while `token_sheets/` says its
  script ran and still sits live, and it points at a plan outside the
  repo. Comes out: a status table (directory, state, retire when).
- [ ] **`update-mtgban.sh` arguments** (1/1/1, 10, S). It tests `-e` (a
  file exists) where it means a non-empty argument, does its network
  lookup before `local` and `remote`, which need none, and `go get -u`
  moves go-mtgban's own dependencies too.
- [ ] **Deploy workflows are copies** (1/1/1, 10, S). The App Platform
  ones differ in a few lines, the droplet ones likewise, and a `v*` tag
  starts a `ci-passed` job per game, all watching one run.
  Fold into one reusable workflow when a game is added.

Check before deciding: whether an App Platform app builds the tag or the
branch its spec tracks (`doctl apps spec get`); the droplets install the
Go of go.mod's `go` line, not its `toolchain` line; CI's Postgres is a
major version behind the archive's.

### 3. Request cost

Read from the code, not profiled; each names the benchmark to run first.

- [ ] **Arbitrage filters its held rows by value** (3/1/1, 20, S).
  `arbitRowFilter.keep` takes each `ArbitEntry` by value and rounds
  fields through `FormatFloat` and `ParseFloat` a row, for every row a
  view holds. Comes out: the rounded values kept with the cached rows.
  `BenchmarkArbitPages`.
- [ ] **Read the signature once a request** (4/2/3, 18, M).
  `GetParamFromSig(` and `verifiedSignature(` have dozens of call sites: a
  signed search view parses the signature, runs the HMAC and parses the
  User-Agent many times over. Comes out: the signing wrapper
  leaves the checked values on the request context, and handlers have
  less to re-derive. It touches auth, so the handler-level probe of
  "Splitting functions" applies. `BenchmarkGetParamFromSig`,
  `BenchmarkGenPageNav`.
- [ ] **The screener sorts on formatted strings** (2/1/1, 15, S).
  `sortScreenerRows` formats and parses floats on every comparison through
  `FieldValue`. Comes out: a typed key per row. Needs a benchmark first.
- [ ] **v1's price API encodes after building everything** (3/2/3, 15,
  M). Full retail takes several times longer to its first byte than v2's
  (`docs/api-v2-performance.md`). Comes out: v1 on v2's streaming writer.
- [ ] **Search has no rarity or finish seed** (3/1/3, 12, M). A query
  naming only a rarity or a finish walks the whole pool through
  `shouldSkipCard`; an edition, a number, sealed contents and a store
  filter each seed it. Measure with the `Search*` benchmarks, card pinned,
  before starting.

Ride along with the next change to the file: the `map[Condition]string`
literal built per row (api_deckbox.go, upload.go), `curatedPopularSearches`
holding its mutex across searches, `FilterPriceElem`'s lock per entry,
`cartLoadForArbit` building rows before it checks `cartTakes`. Measure
before believing: the eBay listings job reading every row to keep a few a
slab, the alerts evaluator's statements per reader, the match
jobs each holding a catalog matcher.

### 4. Duplicates

- [ ] **`getSellerPrices` and `getVendorPrices`** (2/2/1, 20, S). Nearly
  all their lines are the same, in the file with the most churn after
  search.go. Comes out: one function. The
  other seller/vendor pairs were read and stay (below).
- [ ] **The deck-link loaders** (2/2/2, 16, S-M). They are in upload.go;
  the ManaBox, Archidekt and CubeCobra ones share nearly every line, and
  their packages each declare the same `maxBody`. Comes out: one
  conversion from a reader's item to an upload row, tested once.
- [ ] **One `newspaperGame()`** (1/2/1, 15, S). The guard (`gameMap`
  lookup, `SkipNewspaper`, a nil `NewNewspaperDB`) is written out in each
  loader (salesvelocity.go, tcglistings.go, the lots and
  eBay listings jobs). Comes out: one helper returning the game's name
  and whether to run.

Ride along: the pair in timeseries/prices_long.go; the v2
plan-refusal prologue shared by `NewspaperAPI` and `HistoryAPI`;
`sellerSearchV2`/`vendorSearchV2`. When another matcher arrives: the
auction and eBay match jobs, mostly alike.

### 5. Tests

- [ ] **Cover the files tests reach least** (2/3/2, 20, M).
  checkpoints.go, changelog.go, overrides.go, search_rekey.go and
  api_banprice_v2.go have the largest share of functions no test names.
  That is a proxy: read the coverage profile (below) first, then add
  rows.
- [ ] **Fixed waits** (1/2/1, 15, S).
  internal/alerts/store_test.go sleeps so `created_at`
  differs. Comes out: the rows set `created_at` themselves.
- [ ] **The last inline script a test regexes out** (2/1/1, 15, S).
  upload.html's submit block, read by bun tests. Comes
  out: `js/upload-submit.js` behind a `window.BAN_*` hand-off.
- [ ] **Fold `search_graded_ebay_test.go`** (1/1/1, 10, S). Its tests
  have no source file; they are the eBay block's render
  tests and belong in `search_graded_render_test.go`.
- [ ] **Test-only code out of production files** (1/1/1, 10, S). Root
  functions only tests call (`changelogEntryFromMessage`,
  `renderDiscordMarkdown`, `checkForLinks`, `resetDiscordHandles`,
  `buildScraperIndex`, `dimsSignature`, `groupBySlab`) and unused
  constants (`ErrMsgRestart`, `MaxBeforeShrink`).

Ride along: the `database/sql/driver` fake written in several test files,
as are the `pg_blocking_pids` wait and the user-state test env
(a small test-support package, as `xlstest` is); `-update-golden` and
`-update` naming one thing; a line naming `scripts/gen-ofp1-fixture`
where its fixtures live.

### 6. Frontend

Bytes are files on disk, counted from each base's and page's script and
link tags. The palette and settings loaders took weight off the desktop
base, and backpack.js, metrics.js and custom-rules.js put it back; the
phone base grew the most.

- [ ] **The bases repeat their head and boot blocks** (2/2/1, 20,
  S). The same lines sit in each, and base.html and the mobile
  base keep changing together. Comes out: `define`d
  partials for the shared head, the palette globals and the icons block,
  wired into `renderTemplateFiles`. Prove with the byte-diff render probe.
- [ ] **Upload's part of backpack.js loads on every page** (3/1/2, 16,
  M). The file's "Upload results and optimizer" section is used by
  `/upload` alone. Comes out: a file upload.html loads. The panel and
  its sorting could load on first open as the palette does, but
  the file is changing fast: leave that for a quiet spell.
- [ ] **Alerts load whole on search and upload** (3/1/2, 16, M).
  alerts.js, settings-modal.css and alerts.css all load for a reader
  with alerts, and at load the page only marks bells and exposes
  `openAlertModal`. Comes out: a small bells file and one more loader,
  with what palette-loader.js and settings-loader.js share
  written once.
- [ ] **The preset modules carry their own list storage** (2/2/2, 16,
  S-M). arbit-presets.js and upload-presets.js share functions byte for
  byte that `js/list-storage.js` already holds. The
  stored format must not change: user-state sync merges by tombstone.
- [ ] **Unused CSS** (2/1/1, 15, S). Classes in upload.css, main.css,
  arbit.css and search.css name nothing in templates, scripts or Go.
  Each was searched for as a whole word; those that look assembled from
  parts are left out. Delete, then run the device-check sweep.
- [ ] **Offline image scripts load for the settings modal alone** (2/1/1,
  15, S). They load in the desktop base, and one of them returns
  unless the modal's picker exists. Comes out: settings-loader.js loads
  them.
- [ ] **Per-card inline handlers** (3/2/3, 15, M). The phone search page
  writes its `on*=` handlers out on every card, upload on every row,
  arbit too. Comes out: one delegated listener per
  page on the classes the buttons carry. The card's own click and the
  `stopPropagation` order move with it, so it needs a device check.
- [ ] **Toast functions and their rule sets repeat** (1/1/2, 8, S-M). Comes
  out: one `showToast` in utils.js and one rule in main.css.

To decide, not to do unasked: the phone search page's settings drawer
(a template block and mobile-search.js) is a second UI for the modal's
Search tab and lacks some of its settings; phone upload, news and
sleepers open the modal. Measure before committing: one `define` for
the store load forms arbit.html and upload.html both write (much
alike, but ids and field paths differ). Ride along: the identical rule
bodies within the desktop sheets and within the phone ones (the active
pill most of all), the locked-row block repeated in
search-columns.html, what chartopts.js and mobile-chart.js
share, the extra `escapeHtml` copies, `migrateUploadPrefs`.

### 7. Where code lives

AGENTS.md keeps a feature's logic in its package, with the root file
filling params and calling it. Counted with a type-resolved pass over the
root package (which root names each function reaches):

- [ ] **admin_metrics.go's rules in `internal/metricsreport`** (3/1/3,
  12, M). One large root file; most of its functions use only
  `observability`, `metricsreport` and the
  file's own types. Comes out: those in the package with their tests,
  and a root file of the ones that read the site.
- [ ] **Plain-text errors on routes scripts read** (1/1/2, 8, S).
  `http.Error` on api_raw.go, settings_modal.go, user.go, userstate/api.go
  and `internal/offlineapi`, beside the JSON error writers. Comes out:
  JSON there too; no shared writer is needed for it.

Ride along, when the file is next changed: the functions that need only
their package's types and sit in the root. For alerts: the tokens and
URLs in alerts_mail.go, `fetchAlertsDashboard`, `allowanceFromValues`,
`channelsFromValues`. For the jobs: `run` and `pass` of the auction lots,
eBay listings and the match jobs. For sales velocity: the card
filters and `buyersMode`. Most of tcglistings.go and screener.go, and
changelog.go's Discord markdown, have no package yet and reach nothing
in the root.

To decide: many files name a store by a quoted shorthand (`CK` most,
then `TCGMarket` and `TCGLow`), most of them as behaviour. A non-Magic
site has no `CK`, and its readers treat
that as empty with no message (the Sleepers hotlist, the buylist sort,
the sealed "by CK Buylist" metrics, the embed's buylist reference, a
card's buylist id). A config key naming each game's reference stores
would say it once; it is a design change, not a tidy-up.

## Lower down

Measured but not scored: the `strconv` results with the error
discarded. Those straight off a request fall back to what a page wants (the
first page, the default size, a flag off), some are ACL flags where false
is denied, and the price API refuses a `qty` or `conds` it cannot read
(#1750); the ones where 0 changes meaning are in group 1. Inline `style=`,
a good part of it in mail templates, and inline `on*=` handlers, which
keep growing. Comparisons against the default game, growing too. The
mutex-and-TTL caches in the root, each a few lines, and one of its
own shape in `metricsreport`: no shared one is proposed. The package-level
vars, most of them immutable tables, one written unguarded
(`rarityBadges`, at startup only).

The price archive's `variants.mtgban_id` is `BanUUID` in Go, the matcher's
`CardObject.UUID` (not always a uuid), while `ban_id` is `BanID`. Renaming
the column to `ban_uuid` would make the schema read the same; Magic chart
reads and variant filing name the column, so older binaries fail from the
rename until the new tag is out, and it needs a deploy window. The
screener's movers queries and the admin variant-map export name it too,
and `mtgban/tcgcsv` and the API gateway import `timeseries`, so both need
a pin bump. The `db_migration/` scripts and
`timeseries/schema_variants_mtgban_id.sql` move with it.

## Splitting functions

A block leaves a function when what comes out is worth having on its own: a
function that returns a value a test pins, one copy in place of two, or a
handler with less state to carry. A block that only moves page fields into
a `fill*` function called once shortens the handler and nothing else, and
reading it then takes a jump; it stays inline. Most of the functions the
handler splits above made were such moves. The parser stays whole for
the same reason (see "Not worth doing").

A split that is a move keeps the block's lines as they were, one extraction
per commit, and names a move that writes cookies, files or shared state,
ends the request or changes a slice others hold. The author proves each PR
inert before opening it and says how: a handler-level probe of the
responses compared between master and the branch, the effect of each save
asserted, and a test for each function that comes out returning a value.

Sizes are reported in each PR (lines and statements before and after), not
enforced. The largest functions are listed by the command under
"Re-measuring".

## Test files

A fix tends to bring a file of its own that tests the one case it fixed,
spreading a function's behaviour over several files. The root package
keeps one test file per source file instead, with these exceptions:
`*_render_test.go` beside a page's handler tests for its template,
`metrics_drift_test.go` for the checks that scan the repo against the
metrics registry, and `ebay_guard_test.go` for the scan of who reads the
eBay listings (ADR-0016). New work follows these rules in review:

- One test file per source file. A fix's case becomes a row in the table
  test of the function it fixed, not a new file or a new `Test` func.
- A template's markup checks fold into one test per page that renders
  its shapes once and checks each.
- A case another test already covers goes: drop it only if the
  package's coverage profile is unchanged without it.
- The bug's story leaves the comment; the commit message keeps it. The
  comment says what the case pins.

A PR that moves or folds tests reports coverage and the test count,
before and after; neither is enforced.

## Not worth doing

- Consolidating `*-mobile.css` into the desktop sheets: `search-mobile.css`
  shares almost no selectors with `search.css`; it is a separate class
  set, not a copy.
- An asset build step, until load measurements ask for one.
- Renaming the `*NG` functions: all are live and none has an old twin.
- Replacing `gopkg.in/robfig/cron.v2`: its successor (v3) is itself
  unreleased since 2020, and the five-field specs parse the same in both.
- Pinning keyrune so its CSS can take SRI: it stays on `@latest` so a new
  set's glyphs arrive without a bump.
- Splitting `parseSearchOptionsDepth`, at any length: it is one flat
  switch of short, independent cases, one per option, each read in place.
  Moving a family into a function of its own (#1705, closed) listed its
  options twice and put each case a jump away, for a smaller line count
  and nothing clearer. A new option is a new case in the switch.
- A database check in `/healthz` or a database alarm: `/healthz` gates
  the droplet deploys and the offline banner, which a database outage
  should not stop while search still serves.
- Remembering the stale-store alarm across restarts: a deploy posting the
  stale stores once more is accepted.
- Covering `timeseries`' SQL in CI: its database-free code (query
  builders, dedupe, batching, partition math, ids) is fully tested, and
  the rest needs Postgres. The live tests run by hand against the archive
  with `TCGLIVE_*`; no scratch or fake database is built for CI.
- Splitting `search.go` or `upload.go` for their size:
  their handlers are split for what comes out, and a file's length alone is
  no reason to move code (see "Splitting functions").
- Pinning GitHub Actions to commit SHAs: a changed action should fail the
  workflow where it can be seen, so actions stay on version tags.
- Merging the other seller/vendor pairs: `updateSellers`/`updateVendors`
  and `buildNextSellers`/`buildNextVendors` are much alike but differ in
  the validation invariant 1 protects, and
  `searchSellers`/`searchVendors` share about half their lines. Only
  `getSellerPrices`/`getVendorPrices` is a twin.
- Moving search.go or utils.go into packages: many of search.go's
  top-level names are used by other files, and most of utils.go's.
- Pinning CI's datastores to a version: a run tests the files published
  that day on purpose, and states which bytes it had.
- A `concurrency` group on ci.yml: cancelling a master run would leave a
  deployed commit with no finished run for `ci-passed` to find.
- A shared `fetchJSON` or storage wrapper in `js/`: a few lines
  saved a call site, and a good share of the fetches are the cart loader
  talking to stores.
- Delegating the listeners attached in loops: the sites attach to a
  handful of elements rebuilt per render.
- Self-hosting or inlining Lucide for its own sake: many icon names reach
  it, half of them through data in lazily loaded files. It comes up again
  only if a load measurement shows its fetch.

## Re-measuring

Coverage reads low unless it runs as CI does: `allprintings5.json` in the
working directory (symlink it into a worktree), and `USERSTATE_TEST=1` and
`OBSERVABILITY_TEST=1` against a private Postgres named by
`USERSTATE_TEST_HOST`/`_PORT` and `OBS_HOST`/`OBS_PORT`. Without them the
root package reads lower and every session-renewal test skips.

```bash
go test -count=1 -coverprofile=c.out ./... && go tool cover -func=c.out
govulncheck ./...                  # under the Go that go.mod names
go list -m -u -f '{{if and .Update (not .Indirect)}}{{.Path}} {{.Version}} -> {{.Update.Version}}{{end}}' all
git log --since=2026-09-30 --name-only --pretty=format: -- '*.go' ':!*_test.go' | sort | uniq -c | sort -rn | head
gh run list --workflow ci.yml --branch master --limit 40 --json conclusion --jq 'map(.conclusion) | group_by(.) | map({(.[0]): length}) | add'
go run golang.org/x/tools/cmd/deadcode@latest ./...   # functions only tests reach
git ls-files -ci --exclude-standard                   # tracked files .gitignore would skip

# counts behind the items above
grep -hE '^func Test' *_test.go | wc -l
grep -nE '_ *:?= *strconv\.' $(ls *.go | grep -v _test.go) | wc -l
grep -c 'GetParamFromSig(' $(ls *.go | grep -v _test.go) | awk -F: '{s+=$2} END {print s}'
grep -rnE 'time\.Sleep\(' --include='*_test.go' . | wc -l
grep -roE 'style="' templates | wc -l
cat .github/workflows/*-deploy.yml | wc -l

# the largest top-level functions of the root package, in lines
awk '/^func /{if ($0 ~ /}$/) next; name=$0; start=FNR; next}
     /^}/{if (name != "") {print FNR-start+1, FILENAME ":" start,
          substr(name,1,48); name=""}}' \
    $(ls *.go | grep -v _test.go) | sort -rn | head -15
```
