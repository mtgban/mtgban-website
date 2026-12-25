#!/bin/sh
# Dump the small databases nothing can rebuild, check each dump reads back,
# and upload it to B2 under $B2_DEST. Fourteen days stay here. One database
# failing does not stop the next; the failures go to Discord in one post,
# through disk-alert's webhook.
set -u
# cron's PATH has no sbin, where runuser lives
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# dash ends the script on a . of a missing file, before fail could post it
[ -r /etc/disk-alert.env ] && . /etc/disk-alert.env
[ -r /etc/pg-backup.env ] && . /etc/pg-backup.env
DIR=/var/backups/postgres
DBS="userstate apiaccess"

fail() {
    rm -f "$DIR"/*.tmp
    echo "pg-backup: $1" >&2
    curl -fsS -H 'Content-Type: application/json' \
        -d "{\"content\":\"@here $(hostname): nightly database backup failed: $1\"}" "$DISCORD_WEBHOOK"
    exit 1
}

[ -n "${B2_DEST:-}" ] || fail "no B2_DEST in /etc/pg-backup.env"
mkdir -p "$DIR" && chmod 700 "$DIR" || fail "cannot create $DIR"
stamp=$(date -u +%Y%m%dT%H%MZ)
failed=
for db in $DBS; do
    f="$DIR/$db-$stamp.dump"
    if ! runuser -u postgres -- pg_dump -Fc "$db" > "$f.tmp"; then
        step="pg_dump $db"
    elif ! pg_restore -f /dev/null "$f.tmp"; then
        step="$db dump does not read back"
    elif ! mv "$f.tmp" "$f"; then
        step="keep $db"
    elif ! rclone copyto "$f" "b2:$B2_DEST/$db/$db-$stamp.dump"; then
        step="upload $db"
    else
        continue
    fi
    failed="${failed:+$failed, }$step"
done
[ -z "$failed" ] || fail "$failed"
find "$DIR" -name '*.dump' -mtime +14 -delete
echo "pg-backup: ok $stamp"
