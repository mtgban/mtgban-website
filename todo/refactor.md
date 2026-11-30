# Tech debt: the measured list and the plan

Measured 2026-09-30 against master `9876f6e61`; re-measured 2026-11-30
against `c72db9d16`. Each item scores (Impact + Risk) × (6 − Effort), all
three on 1-5; effort S is under half a day, M half a day to two, L longer.
Numbers drift with every merge: re-measure (commands at the end) before
acting on one.

Where it stands: 2,101 root `Test` functions, 82.9% statement coverage in
the root package (55% on 2026-09-30), CI green on the last 40 master runs,
no reachable vulnerabilities, no outdated direct modules, no TODOs. The
root package grows fast: 18.0k lines on May 17, 30.8k on Sep 30, 42.1k on
Nov 1, 54.1k on Nov 30.

## Done

| PR | What landed |
|---|---|
| #732 | The admin actions that deployed in-process (`git reset --hard origin/master`, build, exit) are gone |
| #733 | `go 1.26.0` + `toolchain go1.26.8`: 0 reachable vulnerabilities, from 34 under 1.25.0. Direct modules and simplecloud v0.1.1 bumped, staticcheck 2026.2.1, weekly Dependabot; actions stay on version tags |
| #734 | autocomplete/fetchnames load once per page; the hover image moves on events, not a 10 ms timer |
| #735 | CK/SCG exporters share one loop, MKM CSV rows key on id and condition, the store-list loops collapse, the batch API names stores through `scraperName` |
| #737 | One `escapeHtml`, shared favorites/recents storage, one `getPatreonURL`, the offline renderers' common helpers |
| #739 | search.html's and upload.html's inline scripts moved into `js/` |
| #742 | `utils.js` loads in `<head>`, which fixed the add-to-chart modal's `sameSiteURL` error |
| #740, #745 | This file, the AGENTS.md and SPECIFICATION.md corrections, and the page-scripts-in-`js/` convention |
| #747 | `Config()` reads one atomic snapshot that a reload replaces whole, and `DataBucket` is set before serving starts: `-race` went from 118 reports to 0 |
| #748 | A deploy waits for CI on the deployed commit (a manual run can skip it), queues behind a running one, and shares a lock with the self-cycle timer; a rollback can start the old instance |
| #754 | `main()` from 499 lines to 174: routes, crons, the scraper load, the tcgcsv mode and serving are functions of their own, and the page registry, `PageVars`, nav and render live in pages.go |
| #756 | The 148 `PageVars` fields one of six pages owns sit in a struct beside its handler (`UploadVars`, `SearchVars`, `AdminVars`, `NewsVars`, `ArbitVars`, `SleepVars`), embedded in `PageVars`, which keeps the 49 that pages share or a small page has one or two of |
| #762, #763, #764 | `Admin` from 719 lines and 410 statements to 104 and 55: its actions, tools, five editors, dashboard tables and grant forms are each a function below it |
| #767, #770-#774, #777, #778 | `Upload` from 1,269 lines and 701 statements to 292 and 171: its settings, store selection, exports, input, loading, price lookups, row pricing and results page are each a function below it |
| #779, #782, #784-#787, #795, #815, #816 | `Search` from 1,046 lines and 550 statements to 157 and 82: its chart page, result shaping, chart roster, preferences, landing, search run and request prelude are each a function below it; #782 dropped the legacy chart reads first, #795 gave oEmbed its own handler, and #815 and #816 put its helpers in Upload's shape |
| #1269 | CI tests the eight other games too, where a run has the secrets for their datastores |
| #1229, #1231, #1232, #1245 | The command palette and settings modal load on first use; search builds offers for the page shown only; arbit keeps each comparison's rows across views |
| several | `priceAPI` 25% -> 85% covered, `BatchPricesAPI` 0% -> 91%, news.go 5% -> 78%, `userstate` and alert store tests on CI's Postgres |
| #1682 | The boot run of the set analysis recovers a panic: it costs the sealed pages, reprints and TCG catalog until the next run, not the process |
| #1683 | Search's tests in 9 files, from 46, and 9.2k lines, from 10.5k: one file per source file, fix cases folded into table rows; coverage unchanged |

## Open

| Item | Type | I/R/E | Score | Effort | Evidence |
|---|---|---|---|---|---|
| CDN scripts loaded without SRI | Dep/Sec | 2/4/1 | 30 | S | lucide (`unpkg.com/lucide@1.47.0`) in base.html, base-landing.html and mobile/base-mobile.html, on every page; chart.js, its date adapter and the annotation plugin in search.html, the last with no file in its URL. admin.html's CodeMirror tags already carry `integrity` |
| Monitoring gaps | Infra | 2/3/2 | 20 | S-M | `/healthz` checks no database; `staleAlarmState` is in memory, so a restart re-announces every stale store |
| Access NOTIFY reconnect untested | Test | 2/2/2 | 16 | S | `startAccessReloadListener` 0%, everything it dispatches to 100%; if its reconnect branch stops re-listening, an ACL or grant edit reaches one site only |
| Sealed analysis untested | Test | 2/2/2 | 16 | M | product.go 40%: `runSealedAnalysis`, `getReprintsGlobal`, `buylistMetrics`, `runRawSetValue` 0%. A panic in it costs the sealed pages, not the process (#1682) |
| `parseSearchOptionsDepth` | Code | 3/2/3 | 15 | M | The function this file called `parseSearchOptionsNG`: 816 lines on Sep 30, 956 now, 22 commits to searchfilter.go in November. Past the point the plan below set for splitting it |
| Tests written one fix at a time | Test | 3/2/3 | 15 | M per area | 249 test files for 112 source files (285 before #1683), 80.2k test lines for 54.2k; 160 files match no source file, 81 hold one or two tests. November added 71 files and 35k test lines. Most files by area: api 23, upload 20, admin 19, auth 16 |
| Second-tier giant handlers | Code | 3/2/3 | 15 | M each | `scraperCompare` 419 lines, `priceAPI` 374, `Newspaper` 287, `searchPrices` 267, `uuid2card` 239, `HistoryAPI` 211, `signing` 205 |
| `search.go` and `upload.go` regrowing | Arch | 4/3/4 | 14 | L | ~4k lines each, +700-800 in November; `Upload` 292 -> 363 lines since its split, `Search` 157 -> 287 |
| `timeseries` thinly tested | Test | 2/4/4 | 12 | M-L | 27% even with Postgres: its DB tests need a live archive, and the package holds no base schema (db_migration/01_schema.sql does). The gateway and tcgcsv import it |
| Frontend globals doubled | Code | 2/2/3 | 12 | M | `window.X =` 80 -> 166, inline `on*=` handlers 228 -> 256; 1,390 lines of inline script, 173 of them in partials/navbar.html on every page |
| Sleepers hotlist and reprints untested | Test | 1/2/2 | 12 | S | `getHotlist`, `getReprints` 0%, `getGap` 33% |
| Deploy workflows are nine copies | Infra | 1/1/1 | 10 | S | 433 lines; the six App Platform ones differ by an app id. Fold into one reusable workflow when a game is added |

Lower down, measured but not scored: 104 `strconv` results with the error
discarded, 15 of them straight off request values; 150 inline `style=`;
20 scripts on every desktop page; `admin_metrics.go` arrived in November
at 2,723 lines in one root file.

The price archive's `variants.mtgban_id` is `BanUUID` in Go, the matcher's
`CardObject.UUID` (not always a uuid), while `ban_id` is `BanID`. Renaming
the column to `ban_uuid` would make the schema read the same; Magic chart
reads and variant filing name the column, so older binaries fail from the
rename until the new tag is out, and it needs a deploy window. The
`db_migration/` scripts and `timeseries/schema_variants_mtgban_id.sql` move
with it.

## Plan for the giant functions

`Upload`, `Search` and `Admin` are split by moving each phase into a
function below its handler, in three streams. Every PR branches from master,
and a stream's next PR is cut once the one before it has merged.

- **Admin:** the tools switch (`?tool=`) and the `refresh`, `reload`,
  `removestore` and `logs` actions; the config, checkpoints, access-table,
  affiliates and key-override editors; the dashboard tables and the grant
  forms.
- **Search:** the chart page; INDEX rows, ordering, per-card offer sorts,
  the embed and the notify line; the chart roster and the cookie
  preferences; the empty-query landing and the search execution.
- **Upload:** the settings struct and store selection; the exports; input
  and loading; the fetches and the CSV download; the row loop; the results
  and page scaffolding.

A split is a move: the phase's lines go unchanged into a function below its
handler, one extraction per commit, using the handler's own names so the
moved lines are byte-identical. A move that writes cookies, files or shared
state, ends the request or changes a slice other phases hold is named as
such in its commit and keeps its order. The author proves each PR inert
before opening it, and says how: every template render in the package and a
handler-level probe compared between master and the branch, the effect of
each admin save asserted, and a focused case for each boundary that is not a
plain move.

Sizes are reported in each PR (lines and statements before and after), not
enforced, and nothing stops a handler from growing again. The largest
functions are listed by the command under "Re-measuring".

`parseSearchOptionsDepth` (then `parseSearchOptionsNG`) was left whole: a
flat switch of independent cases is long, not complex, and it was to be
split by filter family once it grew unmanageable. At 956 lines it has: one
PR per family (store, price, card property, set and date), each a
byte-identical move proven by the parser's tests and a query-corpus diff.

## Plan for the test files

Each fix tends to bring a file of its own that tests the one case it
fixed, so a function's behaviour is spread over several files and no
test reads as its whole contract. Consolidate one area per PR. Search is
done (#1683); api, upload and admin hold the most files next:

- One test file per source file. A fix's case becomes a row in the table
  test of the function it fixed, not a new file or a new `Test` func.
- A template's markup checks (113 `renderPage` calls in 33 files) fold
  into one test per page that renders its shapes once and checks each.
- A case another test already covers goes: drop it only if the
  package's coverage profile is unchanged without it.
- The bug's story leaves the comment; the commit message keeps it. The
  comment says what the case pins.

Coverage and the test count are reported in each PR, before and after,
not enforced. New work follows the first rule in review.

## Not worth doing

- Consolidating `*-mobile.css` into the desktop sheets: `search-mobile.css`
  shares 4 of its 391 selectors with `search.css`; it is a separate class
  set, not a copy.
- An asset build step, until load measurements ask for one.
- Renaming the `*NG` functions: all 20 are live and none has an old twin.
- Replacing `gopkg.in/robfig/cron.v2`: its successor (v3) is itself
  unreleased since 2020, and the five-field specs parse the same in both.
- Pinning keyrune so its CSS can take SRI: it stays on `@latest` so a new
  set's glyphs arrive without a bump.
- Pinning GitHub Actions to commit SHAs: a changed action should fail the
  workflow where it can be seen, so actions stay on version tags.

## Re-measuring

Coverage reads low unless it runs as CI does: `allprintings5.json` in the
working directory (symlink it into a worktree), and `USERSTATE_TEST=1` and
`OBSERVABILITY_TEST=1` against a private Postgres named by
`USERSTATE_TEST_HOST`/`_PORT` and `OBS_HOST`/`OBS_PORT`. Without them the
root package reads ~73% and every session-renewal test skips.

```bash
go test -count=1 -coverprofile=c.out ./... && go tool cover -func=c.out
govulncheck ./...                  # under the Go that go.mod names
go list -m -u -f '{{if and .Update (not .Indirect)}}{{.Path}} {{.Version}} -> {{.Update.Version}}{{end}}' all
git log --since=2026-09-30 --name-only --pretty=format: -- '*.go' ':!*_test.go' | sort | uniq -c | sort -rn | head

# the largest top-level functions of the root package, in lines
awk '/^func /{if ($0 ~ /}$/) next; name=$0; start=FNR; next}
     /^}/{if (name != "") {print FNR-start+1, FILENAME ":" start,
          substr(name,1,48); name=""}}' \
    $(ls *.go | grep -v _test.go) | sort -rn | head -15
```
