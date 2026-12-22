# Database host backups

`pg-backup.sh` runs nightly on the Postgres host that holds `userstate`
(`mtgban-card-prices-db-sfo3`), from `pg-backup.cron`. It dumps the small
databases nothing can rebuild, `userstate` and `apiaccess`, checks that each
dump reads back, keeps recent ones in `/var/backups/postgres` (the
`find -mtime` at its end prunes the rest), and uploads each one to B2 as
`<B2_DEST>/<db>/<db>-<UTC stamp>.dump`. One database failing does not stop
the other, and the failures go to Discord in one post through the webhook in
`/etc/disk-alert.env`. `card_prices` is too big for a nightly dump and is
not covered.

## Install

```bash
apt-get install -y rclone
install -m 755 deploy/db/pg-backup.sh /usr/local/bin/pg-backup.sh
install -m 644 deploy/db/pg-backup.cron /etc/cron.d/pg-backup
```

`/etc/pg-backup.env`, mode 600, owned by root, holds the B2 key and where the
dumps go; rclone reads the key from its environment, so no rclone config file
is needed:

```bash
export RCLONE_CONFIG_B2_TYPE=b2
export RCLONE_CONFIG_B2_ACCOUNT='<B2_APPLICATION_KEY_ID_BACKUP>'
export RCLONE_CONFIG_B2_KEY='<B2_APPLICATION_KEY_BACKUP>'
B2_DEST=mtgban-backup
```

Run `/usr/local/bin/pg-backup.sh` once by hand; it prints `pg-backup: ok
<stamp>`, and the run log is `/var/log/pg-backup.log`.

## Restore

```bash
set -a; . /etc/pg-backup.env; set +a
rclone lsl b2:mtgban-backup/userstate
rclone copyto b2:mtgban-backup/userstate/<file> /var/backups/postgres/restore.dump
pg_restore -l /var/backups/postgres/restore.dump          # what it holds
```

A dump holds readers' Patreon refresh tokens, so it stays in that directory,
which only root can open. Restore into a scratch database and copy the rows
needed back, rather than over the live one, as the `postgres` user the dump
was taken as, which root's shell hands the file:

```bash
runuser -u postgres -- createdb userstate_restore
runuser -u postgres -- pg_restore -d userstate_restore --no-owner < /var/backups/postgres/restore.dump
rm /var/backups/postgres/restore.dump
```
