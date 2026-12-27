#!/usr/bin/env bash
# docker/module-worker.sh <module-key> <command...>
#
# The container equivalent of a module unit plus `veyrs modules sync-units`.
#
# On a host, a module's long-running worker is a systemd unit that the root
# reconciler (veyrs-modules-sync.timer) starts while the module is switched on
# and stops while it is off. A container cannot start or stop its siblings
# without the Docker socket, and handing the Docker socket to an application
# container is handing it root on the host. So the switch is honoured from
# INSIDE the worker's own container instead:
#
#   * every POLL seconds (default 30) it asks `veyrs modules is-enabled <key>`;
#   * module ON and no child running  -> start <command> as the child;
#   * module OFF and a child running  -> SIGTERM the child (SIGKILL after GRACE);
#   * the state cannot be read (exit 255, database down) -> change nothing.
#
# While the module is off the container holds only this loop: one tiny query
# per POLL seconds, no worker process, no connections. Declare such a worker in
# compose.yaml in the `workers` profile (up --with-workers), e.g.
#
#   zz-worker:
#     <<: *hardening
#     profiles: ["workers"]
#     image: ${VEYRS_IMAGE:-veyrs:local}
#     command: ["/opt/veyrs/docker/module-worker.sh", "<key>",
#               "python", "-m", "veyrs.features.<key>.worker"]
#     environment: { <<: *veyrs-env }
#
# A child that exits on its own while the module is on is restarted on the next
# poll, like Restart=on-failure with RestartSec=POLL.
set -uo pipefail

KEY="${1:?module-worker.sh needs a module key}"; shift
[ "$#" -gt 0 ] || { echo "module-worker.sh: no command given" >&2; exit 64; }
POLL="${VEYRS_MODULE_POLL:-30}"
GRACE="${VEYRS_MODULE_GRACE:-30}"

running=1
child=""
napper=""

stop_child() {
    [ -n "$child" ] || return 0
    if kill -0 "$child" 2>/dev/null; then
        echo "module-worker[${KEY}]: stopping the worker (pid ${child})"
        kill -TERM "$child" 2>/dev/null
        for _ in $(seq "$GRACE"); do
            kill -0 "$child" 2>/dev/null || break
            sleep 1
        done
        kill -0 "$child" 2>/dev/null && kill -KILL "$child" 2>/dev/null
    fi
    wait "$child" 2>/dev/null
    child=""
}

on_term() {
    running=0
    [ -n "$napper" ] && kill "$napper" 2>/dev/null
}
trap on_term TERM INT

echo "module-worker[${KEY}]: polling the module switch every ${POLL}s: $*"
while [ "$running" = "1" ]; do
    python -m veyrs modules is-enabled "$KEY" >/dev/null 2>&1
    state=$?
    if [ -n "$child" ] && ! kill -0 "$child" 2>/dev/null; then
        wait "$child" 2>/dev/null
        echo "module-worker[${KEY}]: the worker exited (status $?)"
        child=""
    fi
    if [ "$state" = "0" ] && [ -z "$child" ]; then
        echo "module-worker[${KEY}]: module is on -- starting the worker"
        "$@" &
        child=$!
    elif [ "$state" = "1" ] && [ -n "$child" ]; then
        echo "module-worker[${KEY}]: module is off"
        stop_child
    elif [ "$state" != "0" ] && [ "$state" != "1" ]; then
        echo "module-worker[${KEY}]: module state unreadable (exit ${state}) -- nothing changed" >&2
    fi
    sleep "$POLL" &
    napper=$!
    wait "$napper" 2>/dev/null
    napper=""
done
stop_child
echo "module-worker[${KEY}]: stopped"
