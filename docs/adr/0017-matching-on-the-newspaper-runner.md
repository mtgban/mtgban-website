# ADR-0017: The newspaper's runner matches; the site only reads verdicts

**Status:** Accepted
**Date:** 2026-12-11
**Deciders:** Koda, Robert Pratt
**Supersedes:** ADR-0014

## Context

The crawls store auction sales and lots and eBay listings in the newspaper
database, and each row has to be matched to a card, a printing and a grade
before a page can show it. go-mtgban's `auctionmatch` and `ebaymatch`
packages do the matching on top of a game's datastore. When ADR-0014 was
written the datastores and a scheduler lived in the site and nowhere that
could write the newspaper, so the site matched: it opened a second login
that could write every newspaper table (`new_auction_match_sql_config`) and
ran a job for each of the two (`auctionmatch_job.go`, `ebaymatch_job.go`).

That put write access to the newspaper, and the rules that decide a match,
inside the web process that serves readers. A matcher change shipped with a
site deploy, a re-match ran beside searches, and one game could have two
writers whose matcher versions differed. The newspaper's runner now has the
datastores and a cron.

## Decision

1. The site matches nothing. It has no match job, no second database login
   and no code that writes a newspaper table. `NewNewspaperDB` only reads.
2. The newspaper's runner runs go-mtgban's `auctionmatch` and `ebaymatch`
   commands from cron, hourly, and is the only writer of `auctionmatchmodel`
   and `ebaymatchmodel`. It rebuilds those commands from go-mtgban each night.
3. The site reads the two tables as before. It still combines an eBay
   listing's own verdict and its eBay product's on read
   (`ebaymatch.Effective`), and reads each verdict's stored columns through
   go-mtgban, so the site and the runner share one definition of a verdict.
4. `new_auction_match_sql_config` is gone. An infrastructure file that still
   names it loads and the key is ignored; a save drops it; text pasted into
   the admin editor that still names it is refused as an unknown field
   (`TestInfrastructureFileWithTheOldMatchKeyStillLoads`). The two jobs'
   names, schedules and rows on the jobs page go with them.

## Consequences

- A matcher change ships the night after it merges in go-mtgban, when the
  runner rebuilds, not by a site deploy.
- The site's go-mtgban is bumped by hand while the runner rebuilds nightly,
  and nothing enforces keeping the two in step. A go-mtgban change to how a
  verdict is read needs a site bump alongside it.
- Verdicts reach the site's pages at its next load after the runner's hourly
  run, not at once.
- If the runner stops, verdicts stop arriving. Rows without a verdict are
  not shown, and pages go stale by the rules they already have. Nothing on
  the site tells that matching has stopped: the crawl alarms watch the
  crawl, not the verdicts, so that alarm is the runner's.
- An infrastructure file or an instance's own config that still carries
  `new_auction_match_sql_config` keeps that login's credentials on disk. The
  site ignores the key and never shows it, and an editor save rewrites the
  stored file without it, but an instance's own config file is never
  rewritten. Operators remove the key by hand and retire that login.
- The writer role is no longer in the site's configuration, so the follow-up
  ADR-0014 named (a role limited to the match table) has no site side left.
- The notes ADR-0014 gave for running the job in the web process (the
  datastore day on a verdict, one writer per game, the first-run watch on
  memory) no longer apply here.
