#!/usr/bin/env bash
# veyrs-docker-updater.sh — the PRIVILEGED half of the console update on a DOCKER install (0.56.0).
#
# The API runs inside its container with no Docker socket and no root: it can
# only drop a request file into the spool and the release files into the
# upload directory, both bind-mounted from the host (docker/compose.updates.yaml):
#
#   /opt/veyrs-docker/updates/requests/   request-*.json   (API writes, root reads)
#   /opt/veyrs-docker/updates/uploads/    v<X.Y.Z>/...     (API writes, root reads)
#   /opt/veyrs-docker/updates/status/     <id>.json/.log   (root writes, API reads)
#
# veyrs-docker-updater.path starts veyrs-docker-updater.service (this script, as
# root) when a request appears. Nothing the API wrote is trusted:
#
#   request   ONE request: the target version, source=upload, who asked. Moved
#             out of the spool first, so a failure never loops.
#   preflight the installed version (the INSTALLED tree, not the request) must
#             be older than the target; one run at a time (flock).
#   copy      regular files with release names only, copied into a root-only
#             work directory. A symlink or any other name refuses the run.
#   verify    SHA256SUMS.sig with the INSTALLED scripts/verify-release.sh and
#             release/allowed_signers. The image bundle is not in SHA256SUMS,
#             so its .sha256 must carry its own signature by the same key
#             (veyrs-images-<v>-amd64.tar.gz.sha256.sig), then match.
#   update    the INSTALLED scripts/veyrs-offline-update.sh, run beside the
#             verified files: backup first (database dump + veyrs.env),
#             veyrs-setup.sh --images, then /healthz must report the target.
#
# Every step lands in status/<id>.json (`steps[]`: name, ok, detail, at), which
# the console's Recent updates shows; the full output goes to status/<id>.log.
set -uo pipefail
umask 077

DOCKER_HOME="${VEYRS_DOCKER_HOME:-/opt/veyrs-docker}"
UPDATES="${VEYRS_DOCKER_UPDATES:-$DOCKER_HOME/updates}"
SPOOL="$UPDATES/requests"
STATUS_DIR="$UPDATES/status"
UPLOADS="$UPDATES/uploads"
TREE="$DOCKER_HOME/current"
WORK_ROOT="${VEYRS_DOCKER_UPDATER_WORK:-/var/lib/veyrs-docker-updater}"
NAMESPACE="veyrs-release"
PRINCIPAL="release@veyrs"
VER_RE='^[0-9]+\.[0-9]+\.[0-9]+$'

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
js() {  # a JSON string: backslash, quote and every control character handled
    local s="$1"
    s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
    s="$(printf '%s' "$s" | tr '\000-\037' ' ')"
    printf '"%s"' "$s"
}
jn() { if [[ -n "$1" ]]; then js "$1"; else printf 'null'; fi; }

ID=""; STATE="running"; STEPS=""; TARGET=""; FROM=""; WHO=""; REQ=""; WORK=""; FINISHED=0; STARTED="$(now)"; LOG=""
KIND="update"; PUB_BIND=""; PUB_URL=""

write_status() {
    local ok=false fin="null" tmp
    [[ "$STATE" == succeeded ]] && ok=true
    [[ "$STATE" != running ]] && fin="$(js "$(now)")"
    tmp="$STATUS_DIR/.${ID}.json.part"
    printf '{"id":%s,"kind":%s,"https_bind":%s,"public_url":%s,"state":%s,"ok":%s,"mode":"docker","target_version":%s,"from_version":%s,"requested_by":%s,"request_file":%s,"started_at":%s,"finished_at":%s,"log":%s,"steps":[%s]}\n' \
        "$(js "$ID")" "$(js "$KIND")" "$(jn "$PUB_BIND")" "$(jn "$PUB_URL")" "$(js "$STATE")" "$ok" "$(jn "$TARGET")" "$(jn "$FROM")" "$(jn "$WHO")" \
        "$(js "$(basename "$REQ")")" "$(js "$STARTED")" "$fin" "$(js "$LOG")" "$STEPS" >"$tmp" \
        && chmod 644 "$tmp" && mv -f "$tmp" "$STATUS_DIR/$ID.json"
}

step() {  # step NAME OK(1|0) DETAIL
    local ok=false; [[ "$2" == 1 ]] && ok=true
    STEPS+="${STEPS:+,}{\"name\":$(js "$1"),\"ok\":$ok,\"detail\":$(js "${3:0:1500}"),\"at\":$(js "$(now)")}"
    printf '[%s] %s %s: %s\n' "$(now)" "$([[ $ok == true ]] && echo OK || echo FAIL)" "$1" "$3" >>"$LOG"
    write_status
}

finish() {  # finish succeeded|failed|refused
    STATE="$1"; FINISHED=1
    write_status
    [[ -n "$WORK" && -d "$WORK" ]] && rm -rf "$WORK"
    local old
    for old in $(ls -1t "$STATUS_DIR"/*.json 2>/dev/null | tail -n +21); do rm -f "$old" "${old%.json}.log"; done
    echo "veyrs-docker-updater: ${STATE} (${STATUS_DIR}/${ID}.json)"
    [[ "$STATE" == succeeded ]] && exit 0
    exit 1
}
refuse() { step "$1" 0 "$2"; finish refused; }   # stopped before anything changed
fail()   { step "$1" 0 "$2"; finish failed; }

on_exit() {
    local rc=$?
    if [[ "$FINISHED" -eq 0 && -n "$ID" ]]; then
        STEPS+="${STEPS:+,}{\"name\":\"updater\",\"ok\":false,\"detail\":\"terminated unexpectedly (exit ${rc})\",\"at\":$(js "$(now)")}"
        STATE=failed; write_status
        [[ -n "$WORK" && -d "$WORK" ]] && rm -rf "$WORK"
    fi
}
trap on_exit EXIT

tree_version() { sed -n 's/^version *= *"\([^"]*\)".*/\1/p' "$1/pyproject.toml" 2>/dev/null | head -1; }
newer() { [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" == "$1" ]]; }  # $1 newer than $2
field() {  # field KEY FILE — a top-level string value of the request (written by the API, indent=2)
    sed -n "s/^ *\"$1\": *\"\([^\"]*\)\".*/\1/p" "$2" | head -1
}

# ------------------------------------------------------------ publish_https ---
# 0.57.0: Settings -> Web certificate -> Publish HTTPS. The request carries
# https_bind (ADDRESS:PORT, or "" to stop publishing) and optionally an https://
# public URL. Nothing in it is trusted: both are re-validated here, a port
# already in use on this host is refused BEFORE anything changes, and if the
# stack does not come back on its HTTP port the previous veyrs.env is restored
# and the stack recreated again.
ENVF=""
env_get_h() { sed -n "s/^$1=//p" "$ENVF" | tail -1 | sed "s/^['\"]\(.*\)['\"]\$/\1/"; }
env_set_h() {  # written THROUGH the file: docker/.env is a symlink to it
    local k="$1" v="$2" tmp; tmp="$(mktemp)"
    V="$v" awk -v k="$k" 'BEGIN { d = 0 } $0 ~ "^" k "=" { if (!d) { print k "=" ENVIRON["V"]; d = 1 }; next }
        { print } END { if (!d) print k "=" ENVIRON["V"] }' "$ENVF" >"$tmp"
    cat "$tmp" >"$ENVF"; rm -f "$tmp"
}
port_in_use() { ss -Hltn "sport = :$1" 2>/dev/null | grep -q .; }
stack_compose() {  # the file set veyrs-docker.sh uses, plus the profiles that are running now
    local d="$TREE/docker" ov svc
    COMPOSE=(docker compose --project-directory "$d" -f "$d/compose.yaml")
    for ov in $(env_get_h VEYRS_COMPOSE_OVERLAYS | tr -d "'\","); do
        [[ "$ov" != */* && -f "$d/$ov" && "$ov" != compose.https.yaml ]] && COMPOSE+=(-f "$d/$ov")
    done
    [[ -n "$(env_get_h VEYRS_HTTPS_BIND)" ]] && COMPOSE+=(-f "$d/compose.https.yaml")
    for svc in $(docker ps --filter label=com.docker.compose.project=veyrs --format "{{.Label \"com.docker.compose.service\"}}"); do
        case "$svc" in
            intel|digest|jobs|ingest-worker|soar-worker) [[ " ${COMPOSE[*]} " == *" workers "* ]] || COMPOSE+=(--profile workers) ;;
            agent) COMPOSE+=(--profile agent) ;;
        esac
    done
}
stack_up() {  # recreate what changed; never pull, never build; wait for /readyz on HTTP
    stack_compose
    "${COMPOSE[@]}" up -d --no-build --pull never >>"$LOG" 2>&1 || return 1
    local bind; bind="$(env_get_h VEYRS_HTTP_BIND)"
    timeout "${VEYRS_DOCKER_READY_TIMEOUT:-180}" bash -c "until curl -sfo /dev/null 'http://${bind}/readyz'; do sleep 2; done"
}

publish_https() {
    KIND="publish_https"
    PUB_BIND="$(field https_bind "$REQ")"; PUB_URL="$(field public_url "$REQ")"
    rm -f "$REQ"
    local port=""
    if [[ -n "$PUB_BIND" ]]; then
        [[ "$PUB_BIND" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}$ ]] \
            || { PUB_BIND=""; refuse request "the HTTPS address is not ADDRESS:PORT"; }
        port="${PUB_BIND##*:}"
        (( port >= 1 && port <= 65535 )) || refuse request "port ${port} is out of range"
    fi
    if [[ -n "$PUB_URL" && ! "$PUB_URL" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]]; then
        PUB_URL=""; refuse request "the public URL is not an https:// address"
    fi
    step request 1 "publish HTTPS on ${PUB_BIND:-nothing (stop publishing)}${PUB_URL:+, public URL ${PUB_URL}}, requested by ${WHO:-unknown}"

    ENVF="$DOCKER_HOME/veyrs.env"
    [[ -f "$DOCKER_HOME/.installed" && -d "$TREE" && -f "$ENVF" ]] || refuse preflight "no Docker installation of VEYRS in ${DOCKER_HOME}"
    [[ -f "$TREE/docker/compose.https.yaml" ]] || refuse preflight "the installed release has no docker/compose.https.yaml (older than 0.57.0)"
    local cur http; cur="$(env_get_h VEYRS_HTTPS_BIND)"; http="$(env_get_h VEYRS_HTTP_BIND)"
    [[ "$PUB_BIND" != "$cur" || ( -n "$PUB_URL" && "$PUB_URL" != "$(env_get_h VEYRS_PUBLIC_BASE_URL)" ) ]] \
        || refuse preflight "nothing to change: HTTPS is already ${cur:-not published}"
    if [[ -n "$port" ]]; then
        [[ "$port" != "${http##*:}" ]] || refuse preflight "port ${port} is the console's HTTP port"
        if [[ "$port" != "${cur##*:}" ]]; then
            if command -v ss >/dev/null; then
                port_in_use "$port" && refuse preflight "port ${port} is already in use on this host: $(ss -Hltnp "sport = :${port}" 2>/dev/null | head -2 | tr -s ' ')"
            else
                step preflight 1 "ss is not installed: whether port ${port} is free cannot be checked first"
            fi
        fi
    fi
    step preflight 1 "HTTPS ${cur:-not published} -> ${PUB_BIND:-not published}"

    WORK="$(mktemp -d "$WORK_ROOT/work.XXXXXX")"
    cp -p "$ENVF" "$WORK/veyrs.env.before"
    env_set_h VEYRS_HTTPS_BIND "$PUB_BIND"
    if [[ -n "$PUB_URL" ]]; then
        env_set_h VEYRS_PUBLIC_BASE_URL "$PUB_URL"
        env_set_h VEYRS_CORS_ORIGINS "$PUB_URL"
    fi
    if ! stack_up; then
        cat "$WORK/veyrs.env.before" >"$ENVF"
        stack_up || true
        fail apply "the stack did not come back with the new setting; veyrs.env was restored and the stack recreated as before (details in the log)"
    fi
    step apply 1 "veyrs.env updated, stack recreated, console answers on http://${http}"

    if [[ -n "$port" ]]; then
        local ports; ports="$(docker ps --filter label=com.docker.compose.project=veyrs --filter label=com.docker.compose.service=console --format "{{.Ports}}")"
        if [[ "$ports" != *":${port}->8443/tcp"* ]]; then
            cat "$WORK/veyrs.env.before" >"$ENVF"; stack_up || true
            fail verify "the console container does not publish ${PUB_BIND} (ports: ${ports:-none}); previous setting restored"
        fi
        local host="${PUB_BIND%:*}" tls="published; it answers TLS once a web certificate is installed"
        [[ "$host" == 0.0.0.0 ]] && host=127.0.0.1
        curl -sk --max-time 5 -o /dev/null "https://${host}:${port}/healthz" && tls="answering TLS"
        if [[ "${PUB_BIND%:*}" != 127.0.0.1 ]]; then
            if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
                firewall-cmd --permanent --add-port="${port}/tcp" >>"$LOG" 2>&1 && firewall-cmd --reload >>"$LOG" 2>&1 && tls+="; firewalld: ${port}/tcp opened"
            elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
                ufw allow "${port}/tcp" >>"$LOG" 2>&1 && tls+="; ufw: ${port}/tcp opened"
            fi
        fi
        step verify 1 "${PUB_BIND} -> console:8443 ${tls}"
    else
        step verify 1 "HTTPS is no longer published"
    fi
    finish succeeded
}

main() {
    [[ -d "$SPOOL" && -d "$STATUS_DIR" ]] || { echo "veyrs-docker-updater: no spool in $UPDATES" >&2; exit 1; }
    install -d -m 700 "$WORK_ROOT"
    exec 9>"$WORK_ROOT/.lock"
    flock -n 9 || { echo "veyrs-docker-updater: another update is running" >&2; exit 0; }

    local pending
    pending="$(ls -1 "$SPOOL"/request-*.json 2>/dev/null | sort | head -1)"
    [[ -n "$pending" ]] || exit 0
    ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
    LOG="$STATUS_DIR/$ID.log"; : >"$LOG"; chmod 644 "$LOG"
    # Claimed: moved out of the spool before it is read, so the path unit
    # never restarts on the same file whatever happens next.
    REQ="$WORK_ROOT/$(basename "$pending")"
    if [[ -L "$pending" ]] || ! mv -f "$pending" "$REQ"; then
        rm -f "$pending"; refuse request "the request file could not be claimed (symlink or unreadable)"
    fi

    # ------------------------------------------------------------ request ---
    WHO="$(field requested_by "$REQ" | tr -cd 'A-Za-z0-9@._+ -' | cut -c1-200)"
    [[ "$(field kind "$REQ")" == publish_https ]] && publish_https
    TARGET="$(field target_version "$REQ")"
    local source; source="$(field source "$REQ")"
    rm -f "$REQ"
    [[ "$TARGET" =~ $VER_RE ]] || { TARGET=""; refuse request "the request names no release version"; }
    [[ "$source" == upload ]] || refuse request "source '${source}' is not served on Docker: upload the veyrs-${TARGET}-update.tar package in the console"
    step request 1 "${TARGET} from the console upload, requested by ${WHO:-unknown}"

    # ---------------------------------------------------------- preflight ---
    [[ -f "$DOCKER_HOME/.installed" && -d "$TREE" ]] || refuse preflight "no Docker installation of VEYRS in ${DOCKER_HOME}"
    FROM="$(tree_version "$TREE")"
    [[ "$FROM" =~ $VER_RE ]] || refuse preflight "cannot read the installed version from ${TREE}/pyproject.toml"
    newer "$TARGET" "$FROM" || refuse preflight "${TARGET} is not newer than the installed ${FROM}"
    local verifier="$TREE/scripts/verify-release.sh" trust="$TREE/release/allowed_signers" updater="$TREE/scripts/veyrs-offline-update.sh"
    for f in "$verifier" "$trust" "$updater"; do
        [[ -f "$f" ]] || refuse preflight "the installed tree has no ${f#$TREE/}"
    done
    command -v ssh-keygen >/dev/null || refuse preflight "ssh-keygen is not installed: signatures cannot be verified"
    step preflight 1 "installed ${FROM} -> ${TARGET}"

    # --------------------------------------------------------------- copy ---
    local src="$UPLOADS/v$TARGET" t="$TARGET" f name
    [[ -d "$src" && ! -L "$src" ]] || refuse copy "no uploaded copy of ${TARGET} (${src})"
    local allowed="^(SHA256SUMS|SHA256SUMS\.sig|PATCH_FROM|veyrs-setup\.sh(\.sha256)?|veyrs-${t//./\\.}-(src|wheels-x86_64)\.tar\.gz(\.sha256)?|veyrs-images-${t//./\\.}-amd64\.tar\.gz(\.sha256(\.sig)?)?)$"
    WORK="$(mktemp -d "$WORK_ROOT/work.XXXXXX")"
    for f in "$src"/* "$src"/.[!.]*; do
        [[ -e "$f" || -L "$f" ]] || continue
        name="$(basename "$f")"
        [[ -L "$f" ]] && refuse copy "${name} is a symlink"
        [[ -f "$f" ]] || refuse copy "${name} is not a regular file"
        [[ "$name" =~ $allowed ]] || refuse copy "${name} is not a file of release ${TARGET}"
        cp --no-preserve=all "$f" "$WORK/$name" || fail copy "could not copy ${name}"
    done
    local images="veyrs-images-${TARGET}-amd64.tar.gz" small=0
    for f in SHA256SUMS SHA256SUMS.sig veyrs-setup.sh "veyrs-${TARGET}-src.tar.gz"; do
        [[ -f "$WORK/$f" ]] || refuse copy "missing ${f}: upload the whole veyrs-${TARGET}-update.tar package"
    done
    if [[ ! -f "$WORK/$images" && -f "$WORK/PATCH_FROM" ]]; then
        # 0.65.1 small package: code only. The INSTALLED update.sh builds the images from the
        # installed ones and refuses if they predate PATCH_FROM or the Python packages changed.
        [[ "$(head -1 "$WORK/PATCH_FROM" | tr -d '[:space:]')" =~ $VER_RE ]] \
            || refuse copy "PATCH_FROM does not name a release version"
        small=1
    else
        for f in "$images" "$images.sha256" "$images.sha256.sig"; do
            [[ -f "$WORK/$f" ]] || refuse copy "missing ${f}: upload the whole veyrs-${TARGET}-update.tar package"
        done
    fi
    step copy 1 "$(ls -1 "$WORK" | wc -l) files copied into a root-only work directory$([[ $small -eq 1 ]] && echo " (small package: no images)")"

    # ------------------------------------------------------------- verify ---
    local args=(-q --ignore-missing --require veyrs-setup.sh --require "veyrs-${TARGET}-src.tar.gz")
    [[ -f "$WORK/veyrs-${TARGET}-wheels-x86_64.tar.gz" ]] && args+=(--require "veyrs-${TARGET}-wheels-x86_64.tar.gz")
    local out rc=0
    out="$(bash "$verifier" "${args[@]}" --allowed-signers "$trust" "$WORK" 2>&1)" || rc=$?
    [[ "$rc" -eq 0 ]] || refuse verify "release signature or checksums rejected by the installed key (verify-release.sh exit ${rc}): ${out}"
    if [[ $small -eq 0 ]]; then
        grep -Eqx "[0-9a-f]{64}  ${images//./\\.}" "$WORK/$images.sha256" && [[ "$(wc -l <"$WORK/$images.sha256")" -eq 1 ]] \
            || refuse verify "${images}.sha256 must hold exactly one line for ${images}"
        ssh-keygen -Y verify -f "$trust" -I "$PRINCIPAL" -n "$NAMESPACE" -s "$WORK/$images.sha256.sig" \
            <"$WORK/$images.sha256" >>"$LOG" 2>&1 \
            || refuse verify "${images}.sha256 is not signed by the release key this installation trusts"
        (cd "$WORK" && sha256sum -c --quiet "$images.sha256") >>"$LOG" 2>&1 \
            || refuse verify "${images} does not match its signed checksum"
        step verify 1 "release signature good; image bundle checksum signed and matching"
    else
        step verify 1 "release signature good (small package: the images are built here from the installed ones)"
    fi

    # ------------------------------------------------------------- update ---
    # The INSTALLED offline updater (trusted), placed beside the verified files
    # it reads: it backs up first, runs veyrs-setup.sh --images, checks /healthz.
    install -m 700 "$updater" "$WORK/update.sh"
    rc=0
    VEYRS_UPDATE_LOG="$LOG" VEYRS_DOCKER_HOME="$DOCKER_HOME" bash "$WORK/update.sh" --docker >/dev/null 2>&1 || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        fail update "update.sh stopped (exit ${rc}): $(grep -E 'FAILED|ERROR' "$LOG" | tail -2 | tr '\n' ' ')"
    fi
    step update 1 "backup taken, images $([[ $small -eq 1 ]] && echo built || echo loaded), stack recreated; /healthz reports ${TARGET}"
    finish succeeded
}

main "$@"
