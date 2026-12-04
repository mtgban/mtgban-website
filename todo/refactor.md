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
| #1682, #1700 | The boot run of the set analysis recovers a panic: it costs the sealed pages, reprints and TCG catalog until the next run, not the process. product.go 40% -> 86% covered: set values, reprints and the run are tested, all but `buylistMetrics`, which reads the price archive |
| #1683, #1685, #1688-#1693, #1695, #1696 | Root tests in 109 files, from 285: one test file per source file, fix cases folded into table rows. Files matching no source file 197 -> 6, files holding one or two tests 100 -> 9; root coverage 81.8% before and after each PR |
| #1702, #1703, #1707, #1708, #1710 | The handlers split again: `Search` 287 -> 211 lines, `Upload` 363 -> 270, `scraperCompare` 419 -> 209, `priceAPI` 374 -> 269, `Newspaper` 287 -> 156, as 30 functions. Of those, 18 only moved lines that set page fields, and AGENTS.md now splits a block for what comes out of it, not for length |
| #1712, #1713, #1714, #1716 | The duplicates in the four big functions left: `signing` checks the HMAC with `signatureMatches`, `checkV2ID` is the one `id` check of the three APIs, the search export reads the hidden stores as the page does, and `uuid2card`'s chips are `printingChips`, tested. None of the four is split for its length |
| #1717 | The access NOTIFY listener's dispatch and subscriptions are functions of their own, tested with no database: a reconnect reloads every value, a peer's save its own, a poke and this instance's save none. Only the connection itself still needs Postgres |
| #1718 | The Sleepers hotlist, reprints and gap rankings tested on fixture stores with no datastore: `getHotlist` and `getReprints` 0% -> 100%, `getGap` 33% -> 98.5% |
| #1724, #1726, #1727 | Favorites' buttons answer one listener, not thirteen globals, and admin's and the phone search page's inline scripts moved into `js/`: inline script 1,336 -> 718 lines and `window.X =` in `js/` 94 -> 82, counted the same way before and after. What stays inline is the navbar's pre-paint layout restore and the glue that hands template values to a page's script |

## Open

| Item | Type | I/R/E | Score | Effort | Evidence |
|---|---|---|---|---|---|
| Deploy workflows are nine copies | Infra | 1/1/1 | 10 | S | 433 lines; the six App Platform ones differ by an app id. Fold into one reusable workflow when a game is added |

Lower down, measured but not scored: 104 `strconv` results with the error
discarded. Those straight off a request fall back to what a page wants (page
1, the default size, a flag off); the price API refuses a `qty` or `conds`
it cannot read (#1750). 150 inline `style=`;
20 scripts on every desktop page; `admin_metrics.go` arrived in November
at 2,723 lines in one root file.

The price archive's `variants.mtgban_id` is `BanUUID` in Go, the matcher's
`CardObject.UUID` (not always a uuid), while `ban_id` is `BanID`. Renaming
the column to `ban_uuid` would make the schema read the same; Magic chart
reads and variant filing name the column, so older binaries fail from the
rename until the new tag is out, and it needs a deploy window. The
`db_migration/` scripts and `timeseries/schema_variants_mtgban_id.sql` move
with it.

## Splitting functions

A block leaves a function when what comes out is worth having on its own: a
function that returns a value a test pins, one copy in place of two, or a
handler with less state to carry. A block that only moves page fields into
a `fill*` function called once shortens the handler and nothing else, and
reading it then takes a jump; it stays inline. Of the 30 functions the
handler splits above made, 18 were such moves. The parser stays whole for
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
keeps one test file per source file instead, with two kinds of exception:
`*_render_test.go` beside a page's handler tests for its template, and
`metrics_drift_test.go` for the checks that scan the repo against the
metrics registry. New work follows these rules in review:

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
  shares 4 of its 391 selectors with `search.css`; it is a separate class
  set, not a copy.
- An asset build step, until load measurements ask for one.
- Renaming the `*NG` functions: all 20 are live and none has an old twin.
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
- Splitting `search.go` or `upload.go` for their size (~4k lines each):
  their handlers are split for what comes out, and a file's length alone is
  no reason to move code (see "Splitting functions").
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
