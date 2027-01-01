#!/bin/bash
# One-shot initialiser. Runs to completion before the API starts, every `up`.
#
# It must be safe to run on an empty cluster AND on a cluster that has been
# serving for a year. Those are the same command; the difference is entirely in
# the guards below.
set -euo pipefail

say() { printf '[init] %s\n' "$*"; }

# ---------------------------------------------------------------------------
# 1. The data volume.
#
# Named volumes are created EMPTY AND ROOT-OWNED on first `up`, whatever the
# image did to the directory at build time -- Docker populates a volume from
# the image only for the contents, not the ownership of the mount point. The
# API runs as uid 10001, so without this it starts normally and then fails the
# first time it writes an evidence file or a report, which is not at startup.
#
# This service starts as root purely for this step, and gives root up before
# anything else runs. It used to keep it: the schema migration and the
# bootstrap -- the two steps holding the database SUPERUSER password -- ran as
# uid 0 for no reason. `setpriv` (util-linux, already in the base image)
# re-executes this script as 10001; on the second pass uid is not 0, the chown
# is skipped and the script carries on from section 2. compose grants this
# service only CHOWN/DAC_OVERRIDE/FOWNER for the chown and SETUID/SETGID for
# the switch, and a non-root process keeps none of them.
# ---------------------------------------------------------------------------
VAR_DIR=/opt/veyrs/var
# The web certificate volume (0.57.0), shared by the `tls` service (uid 10001,
# writes) and the console (uid 101, reads and writes its status). 10001:101
# with the setgid bit, so every file the tls service creates belongs to group
# 101 and the private key can be 0640 -- readable by the console, by nobody
# else. Not recursive: the files inside are the tls service's, with its modes.
TLS_DIR=/etc/veyrs/tls
if [[ "$(id -u)" == "0" ]]; then
    mkdir -p "$VAR_DIR"
    chown -R 10001:10001 "$VAR_DIR"
    if [[ -d "$TLS_DIR" ]]; then
        chown 10001:101 "$TLS_DIR"
        chmod 2770 "$TLS_DIR"
        say "certificate volume $TLS_DIR owned by 10001:101 (setgid)"
    fi
    say "data directory $VAR_DIR owned by uid 10001; dropping root"
    exec setpriv --reuid=10001 --regid=10001 --clear-groups -- "$0" "$@"
fi
say "running as uid $(id -u)"

# ---------------------------------------------------------------------------
# 2. Schema.
#
# `init-db` and NOT `sync-schema`: sync-schema reconciles COLUMNS on tables
# that already exist. Pointed at an empty database it prints
# "0 columns, 0 indexes, 0 constraints added" and exits 0 -- a success message
# from a run that created nothing. init-db creates the tables, reconciles
# columns, then binds row level security and seeds the role and compliance
# catalogues.
#
# Idempotent: create_all() skips existing tables, the policy statements are
# DROP-then-CREATE, and both seeders upsert.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# 2a. The API's database role (SEC-08, 0.96.0).
#
# The API and the request-facing workers connect as a role that owns no table
# (entrypoint.sh, VEYRS_DB_CONNECT_AS=api), so an SQL injection cannot disable
# the audit trigger or read another tenant's audit trail. Creating a role needs
# SUPERUSER or CREATEROLE: the bundled stack hands this service `postgres`; an
# external database (compose.external-db.yaml) hands it the application role,
# which has neither, and is skipped. The password is VEYRS_DB_API_PASSWORD from
# .env (veyrs-docker.sh adds it to a file that predates 0.96.0) and is
# re-applied on every `up`, so the file stays the single source of truth.
# init-db, run next with VEYRS_API_DB_ROLE set, grants the privileges.
# ---------------------------------------------------------------------------
API_USER="${VEYRS_DB_API_USER:-veyrs_api}"
if [[ -n "${VEYRS_DB_API_PASSWORD:-}" ]]; then
    if python - <<'PY'
import os, sys
import psycopg
from psycopg import sql

user, pw = os.environ.get("VEYRS_DB_API_USER", "veyrs_api"), os.environ["VEYRS_DB_API_PASSWORD"]
conninfo = dict(
    host=os.environ["VEYRS_DB_HOST"], port=os.environ.get("VEYRS_DB_PORT", "5432"),
    dbname=os.environ["VEYRS_DB_NAME"], user=os.environ["VEYRS_DB_SUPERUSER"],
    password=os.environ["VEYRS_DB_SUPERUSER_PASSWORD"], connect_timeout=10,
)
with psycopg.connect(**conninfo, autocommit=True) as conn:
    su, cr = conn.execute("SELECT rolsuper, rolcreaterole FROM pg_roles "
                          "WHERE rolname = current_user").fetchone()
    if not (su or cr):
        print("[init] the database login cannot create roles (external database?): "
              "the API keeps the owner role; see docs/security/hardening.md (SEC-08)")
        sys.exit(1)
    role = sql.Identifier(user)
    if conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (user,)).fetchone():
        conn.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(role, sql.Literal(pw)))
    else:
        conn.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                             "NOBYPASSRLS PASSWORD {}").format(role, sql.Literal(pw)))
    conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
        sql.Identifier(os.environ["VEYRS_DB_NAME"]), role))
PY
    then
        export VEYRS_API_DB_ROLE="$API_USER"
        say "API database role ${API_USER} ready (the grants follow in init-db)"
    fi
else
    say "VEYRS_DB_API_PASSWORD is empty: the API connects as the table owner (SEC-08)"
fi

say "applying schema (create tables, reconcile columns, bind RLS, seed)"
python -m veyrs.cli init-db

# ---------------------------------------------------------------------------
# 3. The first administrator -- and the guard that stops this from being a
#    password reset on every restart.
#
# `cli bootstrap` is deliberately idempotent in the wrong direction for us: on
# an existing user it REWRITES the password hash and prints "user exists,
# password reset". Called unconditionally from a service that runs on every
# `up`, that means any operator who changed the admin password has it silently
# reverted to whatever is in .env the next time the stack is restarted --
# including after an unattended reboot.
#
# So the existence check happens FIRST, and it happens as the POSTGRES
# SUPERUSER. `users` is RLS-forced (credential-keyed: permissive only while no
# tenant is bound), and a wrong answer here is not symmetric -- a false "no
# admin" performs exactly the reset this guard exists to prevent, while a false
# "admin exists" only skips a step an operator can run by hand.
# ---------------------------------------------------------------------------
ADMIN_ORG="${VEYRS_ADMIN_ORG:-veyrs}"
ADMIN_EMAIL="${VEYRS_ADMIN_EMAIL:-admin@veyrs.local}"

if [[ "${VEYRS_FORCE_BOOTSTRAP:-0}" == "1" ]]; then
    say "VEYRS_FORCE_BOOTSTRAP=1 -- the admin password WILL be reset"
    exists=0
else
    exists=$(python - <<'PY'
import os, sys
import psycopg

# Keyword arguments, not a "key=value" DSN string: an external database's
# password may contain spaces or quotes, which a DSN string would split.
conninfo = dict(
    host=os.environ["VEYRS_DB_HOST"], port=os.environ.get("VEYRS_DB_PORT", "5432"),
    dbname=os.environ["VEYRS_DB_NAME"], user=os.environ["VEYRS_DB_SUPERUSER"],
    password=os.environ["VEYRS_DB_SUPERUSER_PASSWORD"], connect_timeout=10,
)
org = os.environ.get("VEYRS_ADMIN_ORG", "veyrs")
email = os.environ.get("VEYRS_ADMIN_EMAIL", "admin@veyrs.local").lower()
try:
    with psycopg.connect(**conninfo) as conn, conn.cursor() as cur:
        # ANY account, not "this slug + this e-mail" (0.52.0). The console can
        # rename the organization slug and change the administrator's e-mail;
        # matching the .env values then answered "no admin" on the next `up`
        # and bootstrap created a SECOND organization with a superuser holding
        # the .env password. Bootstrap is for an empty database, nothing else.
        cur.execute("SELECT 1 FROM users LIMIT 1")
        print(1 if cur.fetchone() else 0)
except Exception as exc:  # noqa: BLE001
    # Fail CLOSED. An unreadable answer must not be treated as "no admin" --
    # that is the branch that rewrites a password.
    print(f"init: could not determine whether the admin exists: {exc}", file=sys.stderr)
    raise SystemExit(3)
PY
    )
fi

if [[ "$exists" == "1" ]]; then
    say "bootstrap not run: the database already has accounts (it only runs on an empty one)"
    say "  (set VEYRS_FORCE_BOOTSTRAP=1 to reset that password on purpose)"
else
    if [[ -z "${VEYRS_ADMIN_PASSWORD:-}" ]]; then
        # Refused HERE rather than by the prompt: `cli bootstrap` asks via
        # getpass(), and a service container has no terminal. Left to fail on
        # its own it would block or read EOF after the schema is already built,
        # which reads as a broken initialiser rather than a missing setting.
        echo "[init] VEYRS_ADMIN_PASSWORD is not set and no administrator exists." >&2
        echo "[init] Set it in .env (not on the command line -- an argument is" >&2
        echo "[init] visible in ps(1)) and bring the stack up again." >&2
        exit 78   # EX_CONFIG
    fi
    say "creating organization '${ADMIN_ORG}' and administrator ${ADMIN_EMAIL}"
    # By ENVIRONMENT, never --password. A container has its own PID namespace
    # but its processes are still in the HOST's process table: an argument
    # here is readable by every account on the Docker host in ps(1) for as
    # long as the argon2 hash takes. A prefix assignment is not an argument.
    # --superuser, like install.sh: the first administrator is the one person
    # who can open Software update, Installed software and Network access.
    # Without it (0.32.0-0.34.0) a fresh Docker install had nobody who could.
    VEYRS_BOOTSTRAP_PASSWORD="$VEYRS_ADMIN_PASSWORD" python -m veyrs.cli bootstrap \
        --org "$ADMIN_ORG" \
        --email "$ADMIN_EMAIL" \
        --superuser \
        ${VEYRS_ADMIN_NAME:+--name "$VEYRS_ADMIN_NAME"} \
        ${VEYRS_ADMIN_FULL_NAME:+--full-name "$VEYRS_ADMIN_FULL_NAME"}
fi

say "done"
