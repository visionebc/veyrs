#!/bin/sh
# console-tls-watch.sh -- the web certificate on a DOCKER install (0.57.0).
#
# Installed in the console image as /docker-entrypoint.d/40-veyrs-tls-watch.sh:
# the nginx image runs it (as uid 101) before nginx starts. It starts ONE
# background loop and returns at once.
#
# The `tls` compose service (api image, `veyrs tls-sync --container`) renders
# the active certificate from the database into the shared volume:
#
#   /etc/veyrs/tls/server.crt  server.key  nginx/listen.conf  nginx/redirect.conf
#
# This loop makes nginx serve it, without ever letting a bad set be loaded:
#
#   1. the volume changed and has been stable for 2 s (the writer replaces the
#      files one by one, so a set read mid-write is never tested);
#   2. it is COPIED into /tmp/veyrs-tls (this container's tmpfs) -- nginx
#      includes only that directory (docker/console.conf), never the volume;
#   3. `nginx -t`; refused -> the previous copy is put back and nothing is
#      reloaded: nginx keeps serving what it served;
#   4. accepted -> `nginx -s reload`.
#
# Every cycle it writes /etc/veyrs/tls/console-status (key=value), which the
# tls service reads and reports as the node `docker-console` on Settings ->
# Web certificate. A restart starts with an empty /tmp, i.e. plain HTTP, and
# the first cycle installs the set again through the same test.
set -u

SRC="${VEYRS_TLS_DIR:-/etc/veyrs/tls}"
LIVE="${VEYRS_TLS_LIVE:-/tmp/veyrs-tls}"
INTERVAL="${VEYRS_TLS_WATCH_INTERVAL:-5}"
# Overridable for tests/test_docker_web_tls.py (a real nginx on a test prefix).
NGINX="${VEYRS_TLS_NGINX:-nginx}"
PIDFILE="${VEYRS_TLS_PIDFILE:-/tmp/nginx.pid}"
STATUS="$SRC/console-status"

log() { echo "veyrs-tls: $*"; }

if [ ! -d "$SRC" ]; then
    log "$SRC does not exist (no veyrs-tls volume): HTTPS stays off"
    exit 0
fi
mkdir -p "$LIVE" && chmod 700 "$LIVE"

signature() {
    for f in server.crt server.key nginx/listen.conf nginx/redirect.conf; do
        if [ -f "$SRC/$f" ]; then printf "%s\n" "$f"; cat "$SRC/$f" 2>/dev/null; fi
    done | sha256sum | cut -d" " -f1
}

nginx_running() { [ -s "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

write_status() {  # write_status STATE DETAIL
    tmp="$SRC/.console-status.$$"
    {
        echo "at=$(date +%s)"
        echo "state=$1"
        echo "version=$VERSION"
        echo "loaded=$LOADED"
        printf "detail=%s\n" "$(printf "%s" "$2" | tr "\n\r" "  " | cut -c1-1500)"
    } >"$tmp" 2>/dev/null && mv -f "$tmp" "$STATUS" 2>/dev/null || rm -f "$tmp" 2>/dev/null
}

# install_set: copy the volume into $LIVE, test, reload. 0 = loaded.
install_set() {
    rm -rf "$LIVE.new" "$LIVE.old"
    mkdir -m 700 "$LIVE.new" || return 1
    for f in server.crt server.key; do
        [ -f "$SRC/$f" ] && cp "$SRC/$f" "$LIVE.new/$f"
    done
    for f in listen.conf redirect.conf; do
        [ -f "$SRC/nginx/$f" ] && cp "$SRC/nginx/$f" "$LIVE.new/$f"
    done
    chmod 600 "$LIVE.new"/* 2>/dev/null
    mv "$LIVE" "$LIVE.old" && mv "$LIVE.new" "$LIVE"
    if ! out="$($NGINX -t 2>&1)"; then
        rm -rf "$LIVE"; mv "$LIVE.old" "$LIVE"
        DETAIL="$out"; return 1
    fi
    if nginx_running && ! out="$($NGINX -s reload 2>&1)"; then
        rm -rf "$LIVE"; mv "$LIVE.old" "$LIVE"
        DETAIL="nginx -s reload failed: $out"; return 1
    fi
    rm -rf "$LIVE.old"
    return 0
}

VERSION="$($NGINX -v 2>&1 | sed "s,.*/,,")"
LOADED=""

(
    state="started"; detail="watching $SRC"; last=""; seen=""
    while :; do
        sig="$(signature)"
        if [ "$sig" != "$last" ]; then
            if [ "$sig" != "$seen" ]; then
                seen="$sig"                       # changed: wait one stable cycle
            elif install_set; then
                last="$sig"; LOADED="$sig"; state="ok"
                detail="loaded at $(date -u +%H:%M:%S) UTC"
                [ -f "$LIVE/listen.conf" ] && log "certificate loaded (HTTPS on 8443)" || log "no certificate: HTTP only"
            else
                last="$sig"; state="error"; detail="$DETAIL"   # not retried until it changes
                log "nginx refused the certificate files; nothing was reloaded: $DETAIL" >&2
            fi
        fi
        write_status "$state" "$detail"
        sleep "$INTERVAL"
    done
) </dev/null &

log "watching $SRC (every ${INTERVAL}s)"
exit 0
