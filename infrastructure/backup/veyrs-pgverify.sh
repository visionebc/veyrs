#!/usr/bin/env bash
# Prove the latest logical dump actually restores.
#
# `pg_restore --list` (which the nightly dump already runs) proves the archive
# parses. It does NOT prove the data comes back: a dump taken under RLS is a
# well-formed archive whose tables are empty, and it lists perfectly. The only
# honest test is to restore it and count rows.
#
# Restores into a scratch database on this node, compares the tenant-scoped
# tables against production, and drops the scratch database again. Reads
# nothing from production except counts.
set -euo pipefail

SRC_DB="${VEYRS_DB:-veyrs}"
SCRATCH="veyrs_restore_check"
LOCAL_DIR="${LOCAL_DIR:-/var/backups/veyrs}"
STATE="${STATE:-/var/lib/veyrs-backup/verify-status}"
# Tenant-scoped: exactly the tables an RLS-filtered dump would silently empty.
CHECK_TABLES=(assets findings organizations users asset_products import_runs)

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
mkdir -p "$(dirname "$STATE")"

ERR="$(mktemp)"
cleanup() {
    (cd /tmp && su postgres -c "dropdb --if-exists --force '${SCRATCH}'") >/dev/null 2>&1 || true
}
trap 'cleanup; rm -f "$ERR"' EXIT

fail() {
    log "FAILED: $*"
    printf 'status=failed\nat=%s\nreason=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" > "$STATE"
    exit 1
}

# veyrs-pgdump.sh's dumps only: the updater keeps veyrs-pre-<version>-*.dump here.
DUMP="$(find "$LOCAL_DIR" -maxdepth 1 -type f -name 'veyrs-[0-9]*T[0-9]*Z.dump' -printf '%T@ %p\n' 2>/dev/null \
        | sort -rn | head -1 | cut -d' ' -f2-)"
[ -n "$DUMP" ] || fail "no dump found in ${LOCAL_DIR}"
log "verifying $(basename "$DUMP")"

# Checksum first: a corrupt file should be named as corrupt, not as a failed restore.
if [ -r "${DUMP}.sha256" ]; then
    [ "$(sha256sum "$DUMP" | awk '{print $1}')" = "$(cat "${DUMP}.sha256")" ] \
        || fail "checksum mismatch: $(basename "$DUMP") is corrupt on disk"
fi

cleanup
# UTF8 from template0, explicitly. Inheriting SQL_ASCII from template1 is the
# documented trap in docs/DEPLOYMENT.md: pg_restore reports zero errors and the
# application then gets bytes instead of str.
(cd /tmp && su postgres -c "createdb -E UTF8 -T template0 --lc-collate=C --lc-ctype=C '${SCRATCH}'") \
    || fail "cannot create the scratch database"

# As postgres, without --no-owner: the dump carries its own OWNER TO, foreign
# keys validate without tripping RLS, and the tables end up owned by veyrs.
# --role=veyrs would submit the restore to the very policies being tested.
if ! (cd /tmp && su postgres -c "pg_restore -d '${SCRATCH}' --exit-on-error" < "$DUMP") 2>"$ERR"; then
    fail "pg_restore failed: $(tail -3 "$ERR" | tr '\n' ' ')"
fi

# Rows: production keeps changing after the 02:15 dump (imports, scans), so live
# totals are not what the dump held. Every row live that was created before the
# dump started (5 min margin for transactions in flight) must be in the restore;
# rows added later are ignored, rows deleted later only lower the bar. An empty or
# truncated dump (the RLS trap above) still fails: it restores far fewer rows.
STAMP="$(basename "$DUMP" | sed -nE 's/^veyrs-([0-9]{8})T([0-9]{2})([0-9]{2})([0-9]{2})Z\.dump$/\1 \2:\3:\4/p')"
[ -n "$STAMP" ] || fail "cannot read the dump time from $(basename "$DUMP")"
CUTOFF="$(date -u -d "${STAMP} UTC - 5 minutes" '+%Y-%m-%d %H:%M:%S+00')" || fail "bad dump time ${STAMP}"
MISMATCH=()
SUMMARY=""
for table in "${CHECK_TABLES[@]}"; do
    live="$(cd /tmp && su postgres -c "psql -tAc \"select count(*) from ${table} where created_at < '${CUTOFF}'\" ${SRC_DB}" 2>/dev/null || echo missing)"
    back="$(cd /tmp && su postgres -c "psql -tAc 'select count(*) from ${table}' ${SCRATCH}" 2>/dev/null || echo missing)"
    SUMMARY+="${table}=${back}/${live} "
    if [ "$live" = missing ] || [ "$back" = missing ] || [ "$back" -lt "$live" ]; then
        MISMATCH+=("${table}: created before the dump live=${live} restored=${back}")
    fi
done

# Structure too: a restore that loses the RLS policies is a restore that would
# silently serve one tenant's data to another. Compared like with like, twice:
#  1. restored against the dump itself: every POLICY entry the archive carries
#     must come back from it;
#  2. restored against live, partitions left out: every day partition of
#     security_events carries its own copy of the tenant policy, and partitions
#     are created (ingest, the events job) and dropped (retention) between the
#     nightly dump and this check, so the live total drifts on its own. The
#     policies on ordinary tables only change with a schema change.
POL_DUMP="$(pg_restore --list "$DUMP" | awk '$4 == "POLICY"' | wc -l)" \
    || fail "cannot list $(basename "$DUMP")"
POL_BACK="$(cd /tmp && su postgres -c "psql -tAc 'select count(*) from pg_policies' ${SCRATCH}")"
[ "$POL_DUMP" = "$POL_BACK" ] || MISMATCH+=("rls policies: in the dump=${POL_DUMP} restored=${POL_BACK}")
BASE_SQL="select count(*) from pg_policy p join pg_class c on c.oid = p.polrelid where not c.relispartition"
BASE_LIVE="$(cd /tmp && su postgres -c "psql -tAc '${BASE_SQL}' ${SRC_DB}")"
BASE_BACK="$(cd /tmp && su postgres -c "psql -tAc '${BASE_SQL}' ${SCRATCH}")"
[ "$BASE_LIVE" = "$BASE_BACK" ] || MISMATCH+=("rls policies outside partitions: live=${BASE_LIVE} restored=${BASE_BACK}")

TBL_BACK="$(cd /tmp && su postgres -c "psql -tAc \"select count(*) from information_schema.tables where table_schema='public'\" ${SCRATCH}")"

if [ ${#MISMATCH[@]} -gt 0 ]; then
    fail "restored data does not match production — ${MISMATCH[*]}"
fi

log "restore verified: ${SUMMARY}tables=${TBL_BACK} policies=${POL_BACK}"
printf 'status=ok\nat=%s\ndump=%s\ntables=%s\npolicies=%s\ncounts=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(basename "$DUMP")" "$TBL_BACK" "$POL_BACK" "$SUMMARY" > "$STATE"
