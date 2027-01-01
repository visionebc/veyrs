#!/usr/bin/env bash
# Refresh every intelligence feed, then let the tenants know.
#
# Order is deliberate and not cosmetic:
#   0. CWE   - the dictionary that NAMES what the other three find. Cheap (one
#              2 MB file), and it runs first so the placeholder rows NVD creates
#              tonight are named by tomorrow morning's dashboard rather than
#              waiting a day.
#   1. NVD   - creates/updates the CVE records everything else attaches to, and
#              correlates them against inventory (this is what raises findings).
#   2. EPSS  - skips CVEs it has never seen, so it must run after NVD or a day's
#              new records carry no exploit probability until tomorrow.
#   3. KEV   - last because it is the strongest urgency signal and should be the
#              final word on the day's priority order.
#
# Each feed is independent: one failing must not stop the others, because a
# stale EPSS is a degraded signal while a stale KEV is a missed emergency. The
# exit code is the worst of them so the timer records a real failure.
#
# WHAT RUNS IS NO LONGER DECIDED HERE. The timer ticks hourly and
# `veyrs intel-due` answers which feeds have actually reached their configured
# interval (Threat Intel -> Schedule in the console, stored per tenant in
# `organizations.settings.intel_schedule`). Before this, changing the cadence
# meant editing a systemd unit over SSH, which is a deployment detail rather
# than a product setting.
#
# `--full-run` forces every feed regardless of schedule -- the hand-run escape
# hatch for "I do not care what the interval says, refresh now".
set -uo pipefail

# ---------------------------------------------------------------------------
# The root and the interpreter are RESOLVED, not hard-coded.
#
# The container stack runs THIS script -- not a re-implementation of it -- and
# in a container there is no /opt/veyrs/venv and no .env: the environment is
# injected by compose. A second copy of the feed order living in a compose
# command would be a ladder written twice, and the one that drifts is always
# the copy nobody runs by hand. The order below (CWE names what NVD creates;
# EPSS skips CVEs it has never seen; KEV is the last word) has to have exactly
# one home.
#
# The `.env` load is for a run BY HAND (as root) only. The unit (EnvironmentFile=)
# and the container are handed their environment, and sourcing the file on top
# would replace the API's database role with the table owner (SEC-08).
# ---------------------------------------------------------------------------
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/.." && pwd)"

cd "${ROOT}/backend" || exit 1
if [ -z "${VEYRS_DATABASE_URL:-}" ] && [ -f "${ROOT}/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    . "${ROOT}/.env"
    set +a
fi
export PYTHONPATH="${ROOT}/backend"
PY="${ROOT}/venv/bin/python"
[ -x "${PY}" ] || PY="$(command -v python3)"
[ -n "${PY}" ] || { echo "!!! no python interpreter found"; exit 1; }

FORCE=0
[ "${1:-}" = "--full-run" ] && FORCE=1

status=0

# ---------------------------------------------------------------------------
# 0.59.0: THE TICK WAKES EVERY MINUTE; THE HOURLY WORK STILL RUNS HOURLY.
#
# A refresh asked for in the console (Settings -> Network access -> Threat
# intelligence feeds -> Refresh all feeds now) runs first, whatever the
# schedule, and prints nothing when none is queued. It runs HERE, in the
# worker built for runs of hours, not in the API or the 15-minute jobs runner:
# EPSS alone takes over an hour on a production database.
#
# Everything below -- the due feeds, intel sources, SLA sweep, maintenance --
# runs only when the last tick started 55+ minutes ago (`intel-refresh
# hourly-due`), which is the cadence the hourly timer had. --full-run skips
# the gate: typed by hand it means "everything, now".
# ---------------------------------------------------------------------------
if [ "${FORCE}" != "1" ]; then
    "${PY}" -m veyrs intel-refresh run-requested || { echo "!!! intel refresh failed"; status=1; }
    if ! "${PY}" -m veyrs intel-refresh hourly-due; then
        exit "${status}"
    fi
fi

# Record that a tick began (and print how long since the last good one): a
# stopped timer used to leave feeds and SLA stale with nothing to say so. The
# console reads this through GET /intel/health (`tick`).
"${PY}" -m veyrs tick start || echo "!!! could not record the tick start"

# Asset sources whose own interval elapsed (Settings -> Asset sources -> Sync
# automatically). Before the feeds, which can take hours: a daily NetBox sync
# must not wait for the first NVD download, and what it brings is then matched
# by the feeds below. A source that cannot be read is recorded on the source
# and does not fail the tick.
echo "=== asset-sources $(date -Is) ==="
"${PY}" -m veyrs asset-sources sync-due || { echo "!!! asset-sources failed"; status=1; }

# The reasons are printed for EVERY feed, due or not: a tick that skips
# everything and prints nothing is indistinguishable from a tick that crashed
# before it started, which is precisely how three nights of `veyrs-intel-sync`
# failures went unseen in August 2026.
echo "=== schedule $(date -Is) ==="
"${PY}" -m veyrs intel-due || echo "!!! could not read the schedule"

if [ "${FORCE}" = "1" ]; then
    echo "=== --full-run: schedule ignored ==="
    due="cwe nvd epss kev"
else
    # Not a pipeline into `while read`: a subshell there would lose `status`.
    due="$("${PY}" -m veyrs intel-due --quiet)" || due=""
    # `intel-due --quiet` prints one feed per LINE; the `case` below matches
    # space-delimited names. Without this, two or more due feeds never match:
    # from v0.21.0 to 0.32.4 every tick printed four DUE lines, ran nothing and
    # exited 0, and production's feeds stood still for 45 days. A single due
    # feed happened to match, which is why it looked fine in testing.
    # tests/test_sync_intel_script.py runs this script against a stub.
    due="${due//$'\n'/ }"
fi

# The loop keeps the fixed order (CWE names what NVD creates; EPSS skips CVEs
# it has never seen; KEV is the last word) rather than the order `intel-due`
# happens to print, so a partial night still runs its feeds in a sane sequence.
for feed in cwe nvd epss kev; do
    case " ${due} " in
        *" ${feed} "*) ;;
        *) continue ;;
    esac
    echo "=== sync-${feed} $(date -Is) ==="
    if ! "${PY}" -m veyrs "sync-${feed}"; then
        echo "!!! sync-${feed} failed"
        status=1
    fi
done

# Additional intelligence sources (module intel_plus: GitHub advisories, OSV,
# Exploit-DB, Metasploit, VulnCheck KEV, vendor advisories). The command asks
# the module which sources are due, exits 0 without doing anything while the
# module is off, and isolates every source: one failing never stops the rest.
echo "=== intel-sources $(date -Is) ==="
if [ "${FORCE}" = "1" ]; then
    "${PY}" -m veyrs intel-sources sync --all || { echo "!!! intel-sources failed"; status=1; }
else
    "${PY}" -m veyrs intel-sources sync --due || { echo "!!! intel-sources failed"; status=1; }
fi

# Scanner and ITSM connectors whose own interval elapsed. After the feeds, so an
# export is matched against today's intelligence, and before the SLA sweep, so
# its new findings already carry a deadline.
echo "=== connectors $(date -Is) ==="
"${PY}" -m veyrs connectors sync-due || { echo "!!! connectors failed"; status=1; }

# The SLA sweep runs after the feeds so tonight's KEV additions already carry
# their urgency when deadlines are (re)computed. A clock that only advances
# when somebody opens a dashboard is not a clock.
#
# It runs on EVERY tick, including one where no feed was due: SLA deadlines
# elapse with the wall clock, not with the arrival of new intelligence, and a
# breach that waits for the next NVD pull is a breach reported late.
echo "=== run-sla $(date -Is) ==="
if ! "${PY}" -m veyrs run-sla; then
    echo "!!! run-sla failed"
    status=1
fi

# Housekeeping, last because it must not delay the feeds or the SLA clock:
# dispatch queued notifications (e-mail included; the digest timer no longer has
# to be the only thing that sends), reap expired agent leases, expire risk
# acceptances, prune by the retention settings. Each step is isolated inside the
# command; any failure makes it exit non-zero.
echo "=== maintenance $(date -Is) ==="
if ! "${PY}" -m veyrs maintenance; then
    echo "!!! maintenance failed"
    status=1
fi
"${PY}" -m veyrs tick finish --status "${status}" || echo "!!! could not record the tick result"
echo "=== done $(date -Is), status ${status} ==="
exit "${status}"
