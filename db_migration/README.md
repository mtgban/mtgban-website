# card_prices long tables

One identity space (`variants`) and a long
`prices(ban_id, date, provider, price)` table partitioned by `ban_id` range,
with a `providers` lookup, in place of the two wide price tables (`product_prices`,
`tcgplayer_nonmagic_product_prices`), which production no longer has.

Magic rows are filed under `variants.mtgban_id`, the matcher's id, with the
five alias columns kept for lookups; non-Magic rows have none (`mtgban_id/`
adds the column and backfills it).

The site and the tcgcsv ingest read and write only the long tables, and the
ingest takes its dates from `price_dates`.

## What has run

Everything here has run on production. What has nothing left to do is in
`retired/`, as text that stops on its first line; its README lists it. Two
directories stay:

- `mtgban_id/`: a database with rows from before the column needs it.
- `price_dates/`: a test runs its script.

## A fresh database

These need Postgres 18, which production runs: step 3 adds the `ban_id` FK
`NOT VALID` on the partitioned `prices`, and Postgres 17 and earlier refuse
that ("cannot add NOT VALID foreign key on partitioned table").

| # | Command | What it does | Cost |
|---|---------|--------------|------|
| 1 | `psql -f 01_schema.sql` | providers, variants (+partial UKs, identity CHECK), prices (partitioned by `ban_id`: the `prices_seq` block, no default; no indexes yet) | instant |
| 2 | `psql -f 02_seed_providers.sql` | 15-provider seed | instant |
| 3 | `psql -f 05_indexes.sql` | `prices_uk` unique index + `(provider,date)` index + FKs (ban_id FK NOT VALID) | long on a loaded table |
| 4 | `psql -f 06_validate_fk.sql` | VALIDATE ban_id FK (off-peak) | medium |

`prices_uk UNIQUE (ban_id, date, provider) INCLUDE (price)`, range partitions on
`ban_id` bigint: `prices_seq` covers the sequence ids and the writers create
`prices_cat_<n>` for each non-Magic category on its first write. Production's
`prices_seq` bounds are cut by the census in `retired/repartition/`.

For psql, set `PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE/PGSSLMODE` from the
`sql_config` block of `../config.json` (the deployed configs keep it in
`infrastructure.json`).
