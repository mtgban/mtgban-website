#!/bin/bash
#
# Points nginx at one of the site's two ports and reloads it. deploy.sh runs
# bootstrap.sh's root-owned copy of this through sudo, so the deploy user
# picks between two ports and nothing else: nginx opens the log files its
# config names as root, so whoever writes the config can write as root. A
# deploy does not update that copy; after a change here, install it again
# (README.md).
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

NAME=mtgban
CONF=/etc/nginx/conf.d/mtgban_upstream.conf

case "${1:-}" in
    8081|8082) ;;
    *) echo "usage: $0 8081|8082" >&2; exit 2 ;;
esac

printf 'upstream %s { server 127.0.0.1:%s; }\n' "$NAME" "$1" > "$CONF"
nginx -t
systemctl reload nginx
