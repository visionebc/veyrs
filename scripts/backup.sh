#!/bin/bash
# VEYRS backup: database + secrets (+ var/documents when that directory exists).
#
# Restore is documented and TESTED in scripts/restore.sh -- a backup that has
# never been restored is a hypothesis, not a backup.
#
# The encryption key is included because without it every stored third-party
# credential (ITSM, AI providers, threat feeds) is unrecoverable ciphertext.
# That makes this archive as sensitive as the database itself: 0600, and it must
# be shipped to storage that is not the same host.
set -euo pipefail

APP_DIR=${APP_DIR:-/opt/veyrs}
# Outside $APP_DIR/var: that directory is owned by the unprivileged `veyrs`
# user, who could swap this folder for a symlink and make this root-run script
# clobber a root file (audit C-H1). /var/backups has a root-owned parent.
BACKUP_DIR=${BACKUP_DIR:-/var/backups/veyrs}
RETAIN_DAYS=${RETAIN_DAYS:-30}
STAMP=$(date -u +%Y%m%d-%H%M%S)
TARGET="$BACKUP_DIR/veyrs-$STAMP"

# shellcheck disable=SC1091
set -a; . "$APP_DIR/.env"; set +a
# A root-only file for what the API must not hold: BACKUP_DSN names a superuser
# or BYPASSRLS role, and every setting in .env ends up in the environment of the
# API's process. veyrs-updater.service loads the same file.
BACKUP_ENV="${BACKUP_ENV:-/etc/veyrs/backup.env}"
if [ -r "$BACKUP_ENV" ]; then set -a; . "$BACKUP_ENV"; set +a; fi

mkdir -p "$BACKUP_DIR"
# veyrs-pgdump.sh used to give this shared folder to the postgres account.
chown "$(id -u):$(id -g)" "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
mkdir "$TARGET"            # no -p: a pre-existing path (planted symlink) is an error
chmod 700 "$TARGET"

echo "==> database"
# The dump MUST run as a role that bypasses RLS.
#
# Every tenant table is FORCE ROW LEVEL SECURITY, which applies to the table
# OWNER too -- so an ordinary `pg_dump` as the veyrs role fails with
# "query would be affected by row-level security policy" partway through, after
# having already written a partial file. That is the worst possible failure mode
# for a backup: it looks like it ran.
#
# Superusers bypass RLS implicitly, so we dump as the postgres OS user over peer
# authentication. If that is unavailable (managed Postgres, remote host), create
# a dedicated role instead:
#     CREATE ROLE veyrs_backup LOGIN BYPASSRLS PASSWORD '...';
#     GRANT pg_read_all_data TO veyrs_backup;
# and set BACKUP_DSN to its connection string.
DSN=$(sed 's|postgresql+psycopg|postgresql|' <<<"$VEYRS_DATABASE_URL")
DB_NAME=${DSN##*/}
DB_NAME=${DB_NAME%%\?*}
DB_HOST=${DSN#*://}
DB_HOST=${DB_HOST#*@}
DB_HOST=${DB_HOST%%/*}
DB_HOST=${DB_HOST%:*}
# Peer authentication reaches the Postgres on THIS host. An app node whose
# database lives elsewhere can still carry a local Postgres (test databases),
# and dumping that one would be a well-formed backup of the wrong server.
DB_IS_LOCAL=0
case "$DB_HOST" in ""|localhost|127.0.0.1|::1|"[::1]") DB_IS_LOCAL=1 ;; esac

if [ -n "${BACKUP_DSN:-}" ]; then
  pg_dump --format=custom --clean --if-exists \
    --dbname="$BACKUP_DSN" --file="$TARGET/veyrs.dump"
elif [ "$DB_IS_LOCAL" = 0 ]; then
  echo "the database is on '${DB_HOST}', not this host: set BACKUP_DSN to a" >&2
  echo "superuser or BYPASSRLS role there, or back up on the database host" >&2
  exit 1
elif id postgres >/dev/null 2>&1; then
  su -s /bin/bash postgres -c \
    "pg_dump --format=custom --clean --if-exists --dbname='$DB_NAME'" \
    > "$TARGET/veyrs.dump"
else
  echo "no superuser route to the database: set BACKUP_DSN to a BYPASSRLS role" >&2
  exit 1
fi

# A dump that failed mid-write is worse than no dump. Prove it is readable.
if ! pg_restore --list "$TARGET/veyrs.dump" > "$TARGET/veyrs.toc" 2>/dev/null; then
  echo "the dump is not a readable pg_restore archive -- aborting" >&2
  exit 1
fi
echo "    $(wc -l < "$TARGET/veyrs.toc") objects captured"

# A readable archive is not a complete one. A dump cut short, or one taken by a
# role that cannot see the tables, still lists cleanly. Every table in the schema
# must have a TABLE DATA entry (pg_dump writes one per table, empty or not), so
# fewer data sections than tables means the data is missing (TD-34).
# TOC lines: "<id>; <oid> <oid> TABLE <schema> <name> <owner>" and "... TABLE DATA <schema> ...".
# Two exceptions: a partitioned parent (relkind 'p', e.g. security_events) holds
# no rows itself -- its partitions carry the data and are counted -- and
# "TABLE ATTACH" lines bind a partition to its parent; neither is a table with data.
PARENTS_SQL="SELECT n.nspname || ' ' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'p'"
if [ -n "${BACKUP_DSN:-}" ]; then
  PARENTS=$(psql -XtA --dbname="$BACKUP_DSN" <<<"$PARENTS_SQL")
else
  PARENTS=$(su -s /bin/bash postgres -c "psql -XtA --dbname='$DB_NAME'" <<<"$PARENTS_SQL")
fi
N_TABLES=$(awk -v parents="$PARENTS" 'BEGIN { n = split(parents, a, "\n"); for (i = 1; i <= n; i++) p[a[i]] }
  $4=="TABLE" && $5!="DATA" && $5!="ATTACH" && !(($5 " " $6) in p)' "$TARGET/veyrs.toc" | wc -l)
N_DATA=$(awk '$4=="TABLE" && $5=="DATA"' "$TARGET/veyrs.toc" | wc -l)
if [ "$N_TABLES" -eq 0 ]; then
  echo "the dump declares no tables -- aborting" >&2
  exit 1
fi
if [ "$N_DATA" -lt "$N_TABLES" ]; then
  echo "the dump has $N_DATA TABLE DATA entries for $N_TABLES tables -- truncated or RLS-filtered, aborting" >&2
  exit 1
fi
echo "    $N_DATA/$N_TABLES tables carry a data section"

echo "==> configuration and key material"
install -m 600 "$APP_DIR/.env" "$TARGET/env"
# SEC-08 (0.96.0): the API role's URL, when the install has one.
[ -f "$APP_DIR/.env.api" ] && install -m 600 "$APP_DIR/.env.api" "$TARGET/env.api"

echo "==> var/documents (only if present)"
# Nothing in VEYRS writes this directory today: documents are database rows
# (models/knowledge.py, storage_key is never set), so they are inside veyrs.dump.
# The step stays so an installation that does populate it is still captured,
# and scripts/restore.sh restores it symmetrically. It is normally a no-op.
if [ -d "$APP_DIR/var/documents" ]; then
  tar czf "$TARGET/documents.tar.gz" -C "$APP_DIR/var" documents
fi

echo "==> manifest"
cat > "$TARGET/MANIFEST" <<MANIFEST
veyrs_backup_version: 1
created_utc: $(date -u +%FT%TZ)
host: $(hostname)
database: $(sed 's|://[^@]*@|://***@|' <<<"$VEYRS_DATABASE_URL")
app_version: $(cd "$APP_DIR" && PYTHONPATH=backend venv/bin/python -c \
  'from veyrs.config import settings; print(settings.version)' 2>/dev/null || echo unknown)
git_commit: $(cd "$APP_DIR" && git rev-parse --short HEAD 2>/dev/null || echo unknown)
contents: veyrs.dump env$([ -f "$TARGET/documents.tar.gz" ] && echo ' documents.tar.gz')
restore: scripts/restore.sh $TARGET
MANIFEST

sha256sum "$TARGET"/* > "$TARGET/SHA256SUMS"
chmod -R go-rwx "$TARGET"

echo "==> pruning backups older than $RETAIN_DAYS days"
find "$BACKUP_DIR" -maxdepth 1 -type d -name 'veyrs-*' -mtime "+$RETAIN_DAYS" \
  -exec rm -rf {} + 2>/dev/null || true

echo "backup complete: $TARGET"
du -sh "$TARGET"
