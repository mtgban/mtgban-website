# Feature usage metrics

The site counts how often its features and settings are used, so the admin
Metrics section can say what to keep, what to remove and where to invest.
Every count is a registered name with a bounded scope and value, summed by
minute and folded into days. Nothing in the feature tables names a reader.

## What is counted

A count is `(name, scope, value, n)` with these dimensions:
`observability.Dims` holds the instance, the tier read off the checked
signature (`Any` when there is none, `other` when the ACL does not name
it), the device class (`desktop`, `mobile`, or `job`, `discord` and `api`
for work with no browser), whether the request was signed in, and whether
its user agent is a bot. That is the whole key of `feature_events` and
`feature_days`.

The counts come from:

- **The server** counts what a request did: `page.view`, every route's
  `http.status` and `http.duration`, refusals, and each page's own facts
  (a search's mode and operators, an upload's source, an arbitrage view's
  options).
- **The page script**, `js/metrics.js`, counts marked controls, `ui.load`
  once per page shown, and the settings snapshot: once a UTC day per path
  scope, `state.reader` and a `state.set` for each registered setting off
  its default, its value only `on`, `off`, `set` or one of the setting's
  own enum words.
- **Script errors**: `ui.js.error` and `ui.js.rejection`, scoped by a
  script basename from a closed list (`inline` or `other` otherwise), with
  an error class from a closed list, a line and the build. No message,
  stack or URL is read into them. Each also adds a `feature_errors` row.
- **Page timings**: `ui.perf.ttfb`, `ui.perf.dom_ready` and `ui.perf.lcp`
  as buckets, scoped by page, on a sample of loads (`PERF_SAMPLE`), never on a
  prerendered
  page or one loaded in a hidden tab.
- **Addresses per login and API key, and browsers per login**:
  `signed.addresses` and `signed.browsers`, described
  [below](#addresses-per-login-and-key).

The stock job adds `stock.` rows under the instance `shared`:
how much stored state readers keep (favorites, backpacks, presets,
alerts and the like), as counts and size buckets.

What is never counted: an email or its hash, a user or account id, an IP
address (the beacon's rate limit and daily caps and the count of addresses
per login key on it in memory only), query text, a card, a URL or any text
a reader typed. A string the registry does not name for that slot is
refused or folded to `other`, never stored as sent.

The script sends nothing, and removes its localStorage keys, when
the page has counting off or the browser sends Do Not Track or Global
Privacy Control. The server's own counts do not depend on either signal.
The privacy page (`templates/privacy.html`) says all of this to readers but
the count of addresses, and `privacy_test.go` ties its retention and key
names to the code.

## Where things live

| Where | What |
|---|---|
| `observability/names.go` | The registry: every name, its family, the values and scopes it takes, its area and how the reports treat it |
| `observability/settings.go` | The settings registry: every cookie and localStorage key a reader can set, its kind, default and class, and `notSettings`, the keys that hold data rather than a choice |
| `observability/counter.go`, `errors.go` | The minute counter and the script error buffer, each written to the database off the request path once a minute |
| `metrics.go`, `metrics_http.go` | The site's side: a request's dimensions, `count` (the one door to the counter), the `observe*` helpers, the route labels and the status and duration wrapper |
| `api_metrics.go` | `POST /api/metrics`, the beacon, and `GET /api/metrics/settings.json`, the preference settings the snapshot reads |
| `address_metrics.go`, `internal/addresscount` | How many client addresses each login and API key is used from, and how many browsers each login is used in, in a 12-hour window |
| `internal/dailycap` | The count-min sketches behind the beacon's caps on one client address a UTC day |
| `js/metrics.js` | The page script: marks, `BAN.track`, the offline queue, the snapshot, errors and timings |
| `metrics_jobs.go`, `metrics_stock.go` | The jobs `metrics_jobs` turns on: the fold, the stored-state counts and the page-visit roll-up |
| `admin_metrics.go` | The admin Metrics section (`/admin?page=metrics`): Overview, Remove, Invest, Feature, Health, Explore and Stores |
| `admin_metrics_stores.go` | The Stores view: every click that left for a store over a range of dates, on one site or all of them, by side, kind, store and place, with the prices behind them |
| `internal/metricsreport` | The rules behind those views, the digest and the cache of their queries |

## Addresses per login and key

`signed.addresses` says how widely logins and API keys are shared. It only
counts: no request is refused or challenged by it.

A window is 12 hours, from 00:00 or 12:00 UTC. When a login or a key
reaches one of `addresscount.Steps` addresses in a window, the step is
counted once, so `11+` is how many got past 10, and `2+` less `6+` is how
many ended between 2 and 5. An address is the one the rate limits use, an
IPv6 one by its /64. A home with both IPv4 and IPv6 can count as two.

| Scope | Counted by | Where |
|---|---|---|
| `api` | the key | calls that pass `enforceAPISigning`, but not the gateway's, which signs for all its accounts alike, nor bantool's `/api/load/` calls, which name no account and are each signed anew |
| `member_phone`, `member_desktop` | the login's email, over all the reader's devices | pages and `/data/` behind `signing` |
| `invite` | the signature, as it names no email | as for a member |

A member has one count. The two member scopes say which kind of device
brought the address that reached the step, so add them for the total.

The addresses and identities are kept as hashes in memory, under a random
seed made for each window and dropped with it. Only the steps are stored.
That has three effects on the numbers:

- **A restart or a deploy starts the window over.** Whoever is active
  counts again from `1+`, so the low steps run high, and a login with 8
  addresses before it and 5 more after never reaches `11+`. A query on the
  minute rows can leave out the windows a deploy falls in.
- **During a blue-green swap** the old and the new instance each count
  what they serve, for as long as the old one drains.
- **Each site counts alone.** A login used on two sites counts once on
  each, with the addresses that site saw.

`signed.browsers` counts a login's browsers over the same windows and
steps, under the two member scopes, with the same three effects. It tells a
phone changing networks, which is many addresses and one browser, from a
login several people use. A browser is told by its `BAN_SESSION` cookie, so:

- One that logs in again, or a private window, counts as another.
- A login copied with its session cookie counts as the browser it was
  copied from, and one copied without it is not counted. Its addresses
  still are.
- The cookie is not checked against the database, so a client can make
  the count of its own login run high.

## Configuration

- **`instance_name`** in the config turns counting on, with
  `observability_config` in the infrastructure file. With no name, nothing
  is recorded; `shared` is refused, since the stock rows use it.
- **The observability database role must be able to create the feature
  tables** (`featureStatements` in `observability/schema.go`). They are
  created behind a savepoint at start-up: where that fails, page visits
  and search votes still work, but the counter, the error buffer and the
  jobs stay off, and the server channel is told.
- **`metrics_jobs: true` on exactly one instance.** The jobs work on tables
  every site shares. Each runs under an advisory lock, so a second flagged
  instance stands aside rather than doubling a run, but the jobs are meant
  to have one home. The crons read the flag once, when they are scheduled;
  the admin's fold-now tool reads it live. A flagged instance that cannot
  run them says why on the server channel.
- **Script errors need a version-stamped build.** `BuildCommit` comes from
  the binary's `vcs.revision`, which `go build` stamps in a git checkout.
  An unstamped binary renders no build, the script installs no error
  listeners, and the server keeps no error rows; Health says so. The
  server keeps a row only when its build is this binary's own, so pages
  served by the previous build during a deploy lose theirs.

## Adding a count

**A server count.** Add a `Name` to `names` in `observability/names.go`
(the zero `Family` is the server's), then emit it with `observe`,
`observeScoped`, `observeStore`, `observeJob` or `newFact`, its name a
string literal. `TestEveryObservedNameIsRegistered` fails on an emitter
the registry lacks, `TestEveryServerNameIsObserved` on an entry nothing
emits, and `TestFeatureCounterIsReachedThroughCount` on a call that skips
the registry's check. `TestRegistryIsWellFormed` holds the entry's shape,
and a new Signal name has to be classed in `internal/metricsreport`'s
`TestAreaNotUseMatchesTheRegistry`. A count the server makes on every
view of a page, which Health should call broken when it stops, also goes
in `everyViewCounts` (`internal/metricsreport/health.go`) by hand.

**A click.** Register a `ui.` name with `Family: FamilyUI` and a `Page`
naming the page labels where the control renders. Then mark the element
`data-track="ui.name"`, with `data-track-value` and `data-track-scope`
when it needs them, or call `BAN.track(name, value, scope)` where there is
no element to mark. Values and scopes are literals in the markup: a
templated one fails `TestTrackValuesAreLiterals` unless it is on that
test's allowlist with a reason it is bounded. `TestEveryTrackedNameIsRegistered`
and `TestEveryClientNameIsTracked` check both directions, and bun tests can
read the registry through `tests/track-registry.js`.

A link to a store can carry its offer's price in US cents, as
`data-track-price` or `BAN.track`'s fourth argument. The server adds it to
`click.cents`, and the click to `click.priced`, under the store and the place
clicked (`store_clicks.go`); it is never kept by card. One address adds at
most `maxClickCents` a day, past which its clicks count without a price. Which counts open a
store, and which of those take a price, is the table in
`internal/metricsreport/clicks.go`, and a new link to a store goes there.
eBay listings take none (`docs/adr/0016-ebay-listings-own-block.md`).

**A setting.** A new cookie, localStorage key or synced preference goes in
`observability/settings.go`, or in `notSettings` when it holds data rather
than a choice. `TestEveryServerCookieIsARegisteredSetting`,
`TestSettingPathsMatchTheCookiePaths`, `TestSettingDefaultsMatchTheCode` and
`tests/settings-registry.test.js` fail until it is there. A setting the
settings modal changes is also held by `TestSettingsCoverTheModal` and
`TestSettingsChangesTablesAreTheRegistry`. A cookie the server writes on
every run must not be preference class, or every reader who ran the page
would read as having changed it.

**A script file.** A new file under `js/` goes in `scripts`
(`observability/errors.go`) and `SCRIPTS` (`js/metrics.js`), or its
errors are placed as `other`. `TestScriptListMatchesTheJSDirectory` and
`TestMetricsScriptMatchesTheRegistry` fail until both have it.

## Bounds

- **The beacon** reads at most `metricsMaxBody` bytes and
  `metricsMaxEntries` entries a post, takes a
  count of at least 1 an entry, adds at most `metricsMaxCount` to a key a
  post, and takes strings of up to `metricsMaxString`
  printable ASCII characters. Only `ui.` names and the snapshot's
  `state.` names are taken from a browser. One client address adds at
  most `metricsDailyCap` to a name a UTC day, kept in a fixed-size count-min
  sketch (`internal/dailycap`, no lock) that can only cap early on a
  collision; an entry past
  it is cut to what is left. Posts at once can pass the cap by up to
  `metricsMaxCount` each, as many as `metricsLimiter`'s burst lets in. Past
  its method, origin and
  rate checks it always answers 204, and each refused entry is counted
  by reason under `metrics.client` (`daily` for the address cap).
- **The script** holds up to `MAX_KEYS` keys, sends a key as soon as it
  holds `MAX_COUNT`, posts `POST_ENTRIES` entries at a time with a key at
  most once a post, and
  parks what it cannot send in one localStorage queue of up to `QUEUE_MAX`
  entries, dropped once its oldest day is more than `QUEUE_DAYS` old. A post
  answered 429, or 502 to 504 by a proxy with no server behind it, is
  parked too, and the queue is sent again after the response's
  Retry-After (`RETRY_MS` without one, kept between `RETRY_MIN_MS` and
  `RETRY_MAX_MS`); other error statuses are dropped.
- **Script errors**: `MAX_ERRORS` a page load, `metricsMaxErrorEntries`
  error entries a post, `errorRowsDailyCap` new rows
  a UTC day for each client address, `maxPendingErrors` distinct rows in
  the buffer between writes, and `errorRowsPerDay` rows an instance a day.
  The address budget is
  kept in a second sketch beside the daily cap's; a row the address
  already started still adds to it, so filling a day takes many addresses
  and no one address can take a script's rows. An error past its
  address's budget or a full day keeps its count, is counted under
  `metrics.rejected`, and adds no row; a full day is a Health problem,
  and the counts by script and class are still kept.
- **The counter** holds up to `defaultMaxKeys` keys across its pending
  minutes and drops a minute it could not write within `staleAfter`; both
  show on
  Health as `metrics.dropped` and `metrics.flush_fail`.
- **Retention**: minute rows go after `minuteRetentionDays`, folded days
  are kept, error rows go after `errorRetentionDays`, and page visits older
  than `eventsRetentionDays` are
  rolled up into `events_days`, daily hits and uniques with no visitor
  hash. Gateway rows under `/api/` are deleted at that age, not rolled.
  Search votes are pruned after `popularRetentionDays` by each site's
  popular-searches job, and the fold prunes every instance's, so a renamed or
  retired site's votes go too.
