#!/usr/bin/env bash
#
# Zero-downtime blue-green deploy for mtgban-website on the droplet.
#
# Each port runs from its OWN checkout (mtgban-website-8081 / -8082) so that
# building new code and assets never mutates files under the live instance
# (templates are cached at boot, but /css /js /img are served from disk at
# request time — a shared checkout would 404 hashed assets mid-deploy).
#
# Invoked over SSH by the GitHub Actions workflow (which has already checked
# out <ref> in the control repo so this is the right script version):
#     deploy.sh <git-ref>
#
# The same on every host, whichever game it serves: one game per droplet, so
# the ports, the checkouts, the unit and the upstream are the same names
# everywhere. Which game a host serves is settled once, by bootstrap.sh, in the
# -cfg the unit starts the binary with; nothing at deploy time needs to know.
#
# git checkout --force only resets TRACKED files, so each checkout's untracked
# datastore + logs survive across deploys.

set -euo pipefail

# --- config ----------------------------------------------------------------
# Every name below is overridable, so the script can be exercised off the
# droplet and a host set up by hand stays deployable.
DRAIN_SECONDS=${DRAIN_SECONDS:-5}        # let nginx finish routing to the new port before stopping old
# Max seconds to wait for the new instance's datastore and stores. Past one
# store's three tries of 2 minutes and the pauses between them (load.go), 375 s.
READY_TIMEOUT=${READY_TIMEOUT:-600}
HEALTH_TIMEOUT=${HEALTH_TIMEOUT:-5}      # max seconds one /healthz request may take
SETTLE_SECONDS=${SETTLE_SECONDS:-20}     # watch the new instance after the flip, while the old one can still take over
PORT_BLUE=${PORT_BLUE:-8081}
PORT_GREEN=${PORT_GREEN:-8082}
UNIT=${UNIT:-mtgban}                     # systemd template: ${UNIT}@<port>
UPSTREAM_NAME=${UPSTREAM_NAME:-mtgban}   # the nginx server block proxy_passes to this
UPSTREAM_CONF=${UPSTREAM_CONF:-/etc/nginx/conf.d/mtgban_upstream.conf}
FLIP=${FLIP:-/usr/local/sbin/${UNIT}-flip}   # root's copy of flip-upstream.sh, see README
ERRORS_DIR=${ERRORS_DIR:-/var/www/mtgban/errors}   # nginx's own error pages, chown'd to the deploy user, see README

# The per-port checkouts sit beside this control repo, so the deploy user's
# home is read off this script's own location rather than assumed.
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SRC_DIR=$(dirname "$(dirname "$SCRIPT_DIR")")
CO_PREFIX=${CO_PREFIX:-${SRC_DIR}/mtgban-website-}   # per-port checkouts: ${CO_PREFIX}8081 / ...8082
LOCK_FILE=${LOCK_FILE:-${SRC_DIR}/.mtgban-deploy.lock}
LOCK_WAIT=${LOCK_WAIT:-1200}             # seconds to wait for a deploy already running

# Go isn't on the non-interactive SSH PATH by default; adjust to `which go`.
export PATH="/usr/local/go/bin:${HOME}/go/bin:${PATH}"
# ---------------------------------------------------------------------------

REF="${1:-}"
[ -n "$REF" ] || { echo "usage: deploy.sh <git-ref>|--live"; exit 2; }

# One deploy at a time on this host: a workflow run and self-cycle.sh both
# land here, and two at once would each flip nginx to the other's port.
exec 9>"$LOCK_FILE"
if ! flock -w "$LOCK_WAIT" 9; then
    echo "!! another deploy still holds $LOCK_FILE after ${LOCK_WAIT}s"
    exit 1
fi

# 1. Determine the current live port, flip to the idle one.
CUR=$(grep -oE '127\.0\.0\.1:[0-9]+' "$UPSTREAM_CONF" | cut -d: -f2)
if [ "$CUR" = "$PORT_BLUE" ]; then NEW=$PORT_GREEN; else NEW=$PORT_BLUE; fi
NEW_CO="${CO_PREFIX}${NEW}"
CUR_CO="${CO_PREFIX}${CUR}"
# What is serving right now, which is what a failure falls back to. Printed on
# every path, so the log always names the release the site is left running.
LIVE_REF=$(git -C "$CUR_CO" describe --tags --always 2>/dev/null || echo unknown)
# --live (self-cycle.sh) redeploys what is serving, read only now that the
# lock is held: a ref read before it could be one a deploy just replaced. Its
# full SHA, which origin resolves whatever was deployed; describe is for logs.
if [ "$REF" = "--live" ]; then REF=$(git -C "$CUR_CO" rev-parse HEAD); fi
echo "==> deploying ref: $REF"
echo "==> current=$CUR ($LIVE_REF)  new=$NEW  checkout=$NEW_CO"
[ -d "$NEW_CO/.git" ] || { echo "!! $NEW_CO is not a git checkout — run the one-time setup"; exit 1; }

# Point nginx at port $1 (graceful reload - no dropped connections). A host set
# up before flip-upstream.sh has an include the deploy user writes itself.
flip() {
    if [ -w "$UPSTREAM_CONF" ]; then
        echo "!! $(id -un) can write $UPSTREAM_CONF: run the one-time step in deploy/README.md"
        printf 'upstream %s { server 127.0.0.1:%s; }\n' "$UPSTREAM_NAME" "$1" > "$UPSTREAM_CONF"
        sudo nginx -t && sudo systemctl reload nginx
    else
        sudo "$FLIP" "$1"
    fi
}

# Undo whatever this run changed and leave the previous release serving. Safe to
# call at any point: each line states what should be true, not what to undo, so
# it does not matter how far the deploy got before it failed.
FLIPPED=0
rollback() {
    # Every step runs whatever the one before it did, a message that no longer
    # has a reader included: an SSH session that dropped takes the output away.
    set +e
    echo "!! rolling back to :$CUR ($LIVE_REF)" || exec >/dev/null 2>&1
    if [ "$FLIPPED" = 1 ]; then
        flip "$CUR" || true
    fi
    # The old instance is normally still running — it is only stopped once the
    # new one has proven itself — but start it anyway, in case the failure came
    # after that point.
    sudo systemctl start   "${UNIT}@${CUR}" || true
    sudo systemctl enable  "${UNIT}@${CUR}" || true
    sudo systemctl disable "${UNIT}@${NEW}" || true
    sudo systemctl stop    "${UNIT}@${NEW}" || true
    echo "!! serving :$CUR ($LIVE_REF); $NEW_CO left at the failed ref for inspection"
}

# Any failure — a build error, a systemctl that refuses, a health check this
# script gives up on — lands here rather than leaving the deploy half applied.
# On EXIT rather than ERR: ERR does not fire for an explicit `exit`, which is
# how every check below reports itself, so an ERR trap would quietly skip them.
# A signal exits nonzero through the same trap, which then lets no other one
# interrupt the rollback. PIPE is ignored instead, so a write to a session that
# is gone fails like any other command: bash 5.3 skips the EXIT trap when a
# PIPE trap exits.
trap '' PIPE
trap 'exit 1' HUP INT TERM
trap 'rc=$?; trap "" HUP INT TERM; trap - EXIT; [ "$rc" -eq 0 ] || rollback; exit $rc' EXIT

# 2. Update the idle checkout to the requested ref and build it there.
#    Fetch the specific ref and check out FETCH_HEAD so this is correct for both
#    tags and branches — a plain `git checkout <branch>` after fetch would use
#    the stale local branch, since fetch doesn't move local branch refs.
git -C "$NEW_CO" fetch --force --prune --tags origin "$REF"
git -C "$NEW_CO" checkout --force FETCH_HEAD
echo "==> $NEW_CO at $(git -C "$NEW_CO" rev-parse --short HEAD)"
mkdir -p "$NEW_CO/logs"
echo "==> building -> $NEW_CO/mtgban-website"
( cd "$NEW_CO" && go build -o mtgban-website . )

# 3. (Re)start the new instance on the idle port. Use restart, not start, so a
#    lingering instance from a prior partial deploy is replaced with the freshly
#    built binary rather than left running as a no-op serving stale code.
echo "==> restarting ${UNIT}@$NEW"
sudo systemctl restart "${UNIT}@${NEW}"

# 4. Wait for its datastore + every store to load (/healthz?stores=all returns 200); a
#    store that fails all its tries is left out, not waited for.
#    Distinct ports, so curling :$NEW hits the new instance directly.
echo "==> waiting for :$NEW/healthz (up to ${READY_TIMEOUT}s)"
ready=0
start=$SECONDS
next=15
while (( SECONDS-start < READY_TIMEOUT )); do
    if curl -fs --max-time "$HEALTH_TIMEOUT" "http://127.0.0.1:${NEW}/healthz?stores=all" >/dev/null 2>&1; then ready=1; break; fi
    if ! systemctl is-active --quiet "${UNIT}@${NEW}"; then
        echo "!! ${UNIT}@${NEW} died on startup — last 60 log lines:"
        journalctl -q -u "${UNIT}@${NEW}" -n 60 --no-pager
        exit 1   # the EXIT trap rolls back
    fi
    # Heartbeat: surface the instance's own progress (datastore/scraper load,
    # "healthz: not ready (uuids=… sellers=… vendors=… loading=…)") in the
    # Action log every 15s so a slow boot is diagnosable without SSHing into
    # the box.
    if (( SECONDS-start >= next )); then
        echo "==> still waiting ($((SECONDS-start))/${READY_TIMEOUT}s) — latest instance logs:"
        journalctl -q -u "${UNIT}@${NEW}" -n 4 --no-pager | sed 's/^/     /'
        next=$((next+15))
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "!! timeout waiting for :$NEW/healthz after ${READY_TIMEOUT}s — last 60 log lines:"
    journalctl -q -u "${UNIT}@${NEW}" -n 60 --no-pager
    exit 1
fi
echo "==> new instance ready"

# 4a. Publish the error pages nginx serves from disk, so they show while no
#     instance answers. A host without the directory keeps deploying.
if [ -w "$ERRORS_DIR" ]; then
    install -m 644 "$NEW_CO"/errors/*.html "$ERRORS_DIR"/
else
    echo "!! $ERRORS_DIR is missing or not writable, error pages not updated (see deploy/README.md)"
fi

# 5. Flip nginx to the new port.
echo "==> flipping nginx to :$NEW"
FLIPPED=1
flip "$NEW"

# 6. Watch the new instance while the old one is still there to take over.
#    Passing /healthz once only says it started; a release that dies on its
#    first real traffic — a database it cannot reach, a panic on a live
#    request — fails here instead, where the old instance is a reload away.
echo "==> settling ${SETTLE_SECONDS}s on :$NEW before retiring :$CUR"
start=$SECONDS
while (( SECONDS-start < SETTLE_SECONDS )); do
    if ! systemctl is-active --quiet "${UNIT}@${NEW}" || \
       ! curl -fs --max-time "$HEALTH_TIMEOUT" "http://127.0.0.1:${NEW}/healthz" >/dev/null 2>&1; then
        echo "!! :$NEW stopped answering $((SECONDS-start))s after the flip — last 60 log lines:"
        journalctl -q -u "${UNIT}@${NEW}" -n 60 --no-pager
        exit 1
    fi
    sleep 1
done

# 7. Keep boot autostart in sync with the live instance. Only now, so a reboot
#    during a failed deploy comes back on the release that was working.
echo "==> boot autostart: enable $NEW, disable $CUR"
sudo systemctl enable  "${UNIT}@${NEW}"
sudo systemctl disable "${UNIT}@${CUR}" || true

# 8. Drain, then stop the old instance (SIGTERM -> srv.Shutdown()). Past here a
#    rollback means deploying the previous tag, so the trap comes off, and the
#    old instance is stopped whether or not anyone still reads the output.
trap - EXIT
trap '' HUP INT TERM
set +e
echo "==> draining ${DRAIN_SECONDS}s, then stopping ${UNIT}@$CUR"
sleep "$DRAIN_SECONDS"
sudo systemctl stop "${UNIT}@${CUR}" || true

echo "==> deploy complete ($CUR $LIVE_REF -> $NEW $REF)"
