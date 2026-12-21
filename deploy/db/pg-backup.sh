#!/bin/sh
# Dump the small databases nothing can rebuild, check each dump reads back,
# and upload it to B2 under $B2_DEST. Fourteen days stay here. A failure
# posts to Discord through disk-alert's webhook.
set -u
# cron's PATH has no sbin, where runuser lives
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
. /etc/pg-backup.env
. /etc/disk-alert.env
DIR=/var/backups/postgres
DBS="userstate apiaccess"

fail() {
    rm -f "$DIR"/*.tmp
    echo "pg-backup: $1" >&2
    curl -fsS -H 'Content-Type: application/json' \
        -d "{\"content\":\"@here $(hostname): nightly database backup failed: $1\"}" "$DISCORD_WEBHOOK"
    exit 1
}

mkdir -p "$DIR" && chmod 700 "$DIR" || fail "cannot create $DIR"
stamp=$(date -u +%Y%m%dT%H%MZ)
for db in $DBS; do
    f="$DIR/$db-$stamp.dump"
    runuser -u postgres -- pg_dump -Fc "$db" > "$f.tmp" || fail "pg_dump $db"
    pg_restore -l "$f.tmp" > /dev/null || fail "$db dump does not read back"
    mv "$f.tmp" "$f"
    rclone copyto "$f" "b2:$B2_DEST/$db/$db-$stamp.dump" || fail "upload $db"
done
find "$DIR" -name '*.dump' -mtime +14 -delete
echo "pg-backup: ok $stamp"
