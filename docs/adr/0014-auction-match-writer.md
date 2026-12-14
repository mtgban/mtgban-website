# ADR-0014: The site writes auction verdicts to the newspaper

**Status:** Superseded by ADR-0017
**Date:** 2026-12-01
**Deciders:** Robert Pratt

## Context

The newspaper crawls auction houses into `auctionsalemodel` and
`auctionlotmodel`. Each row has to be matched to a card, a printing and a
grade before the site can show it, and the matching is done by go-mtgban's
`auctionmatch` package on top of a game's datastore. The datastores and a
scheduler already live in the site; the droplet that runs the crawls has
neither. The site's newspaper login only reads (ADR-0009, ADR-0012).

## Decision

1. A second, optional login, `new_auction_match_sql_config` in the
   infrastructure file (opened at startup as `AuctionMatchDB`), is used by the
   matching job and by nothing else. It never stands in for the read
   connection, and the read connection never stands in for it.
2. In production the login carries the newspaper writer's credentials (the
   owner's decision, 2026-12-01). That role can write every newspaper table,
   not only `auctionmatchmodel`. The code uses it only for `auctionmatch.Run`,
   which reads the crawl tables and writes `auctionmatchmodel`. The named
   follow-up is a role limited to SELECT on `auctionsalemodel` and
   `auctionlotmodel` and SELECT, INSERT, UPDATE and DELETE on
   `auctionmatchmodel`; swapping it in is a configuration change, with no code
   change.
3. The matching job (`auctionmatch_job.go`, "Auction match") runs on its
   cron, and once after every datastore load, through the same tracked
   wrapper as the other loads, so the matcher is built on the new backend at
   once and the old backend is let go. It is built once per process, on
   first use, after the connections are opened, and exists only on an
   instance that has the login, does not skip the newspaper (`-nonews`), and
   serves a game with a title matcher. With no login there is no job and no
   log line. Dev mode never matches: a developer's instance reads the shared
   infrastructure file, which carries the login, so the login is not even
   opened there (`openAuctionMatchDB`), and without it there is no job.
4. Opening the connection does not connect. A login that fails to open (a bad
   configuration) is logged once and leaves the job out. A wrong host or
   password, a role without the right to write, or a table the newspaper has
   not created yet (a first deploy before its first run) shows as the job's
   problem on every run, once per run, and `checkJobHealth` alerts once on the
   transition. The site serves as before. A run that the server's shutdown
   cuts short is not a problem.
5. A pass holds the backend, the matcher built from it and the datastore's day
   for its whole length, and lets go of them when it ends on a datastore that
   has been replaced. The day stamped on the
   verdicts is the UTC day of the datastore object's modification time, the
   same as the command's, where the site can know it: a local file's mtime, or
   a b2 object's listing time (`bucketPathModTime`, bounded by
   `bucketModTimeTimeout` so a
   hung bucket cannot stall the load). For an s3, gs or https datastore, or
   when the lookup fails or times out (logged once), it is the UTC day of the
   load. A datastore replaced while a run is going is matched by one more
   pass of that run, on the new backend, and never when the server is
   stopping. A restart or a reload of the same object keeps the day; a later
   day makes every row pending again, matched or not, once: a full re-match.
   go-mtgban counts a verdict stamped one day ahead of a run's as the run's
   own, so a day that ran ahead does not hold its rows for good.
6. One writer per game. Two writers whose matcher versions differ overwrite
   each other's verdicts on every run. The key sits in the shared
   infrastructure file that every instance reads, and an instance's own config
   cannot unset it, so where several instances serve one game, put the key in
   the one instance's own config, not in the shared file; the others run with
   `-nonews` (the opt-out) or stay out of the shared file's reach. There is no
   switch beyond that.
7. A rolling deploy: an older build's admin infrastructure editor rejects or
   drops the unknown key when it saves the file, so save the file from a build
   that knows it.

## Consequences

- A matcher version bump is re-matched by the first run after the deploy,
  inside the web process. One run at a time, in the library's default batch.
- A full Pokemon re-match of 36,244 rows took 51 seconds through the job,
  building the matcher included, against a copy of the local database; a run
  with nothing pending took 76 ms. The p95 of `/search` under a re-match was
  not measured. On the first production run watch search latency and memory
  during the first full run and across the first Magic reload, when the old
  and the new backend (about 690 MB each) overlap until the old one is let go.
- The job never talks to an auction house; it reads and writes the newspaper
  database only.
- Removing `new_auction_match_sql_config` and restarting turns matching off.
  The infrastructure editor refuses a save that empties it, like the other
  database settings.
