"""The API's database role, separate from the table owner (SEC-08, 0.94.0).

Until 0.94.0 the API connected as the role that owns every table. After any SQL
injection that role could disable the append-only trigger, drop a policy or set
`veyrs.audit_prune` and read or delete every tenant's audit trail. The split:

* the **owner** (`VEYRS_DATABASE_URL` in `.env`) runs init-db, sync-schema,
  `veyrs maintenance` (the retention prune), backups and the updater;
* the **API role** (`VEYRS_API_DB_ROLE`, its URL in `.env.api`, which the API and
  worker units read after `.env`) owns nothing. `grant()` gives it DML on every
  table, sequence usage, and on the three audit trails SELECT and INSERT only;
  default privileges cover tables the owner creates later (day partitions).

The prune policies and the trigger's retention exit apply to the owner only
(`schema_steps/step_auth.py`); partition DDL goes through SECURITY DEFINER
functions (`features/events/schema.py`). Creating the role itself needs
CREATEROLE, which the owner does not hold: docs/security/hardening.md.
"""
from __future__ import annotations

import os
import re
import sys

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine

ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
APPEND_ONLY = ("audit_log", "ai_audit_log", "auth_events")


def grant_statements(role: str) -> list[str]:
    if not ROLE_NAME.match(role or ""):
        raise ValueError(f"not a plain lower-case role name: {role!r}")
    r = f'"{role}"'
    trails = ", ".join(f'"{t}"' for t in APPEND_ONLY)
    return [
        f"GRANT USAGE ON SCHEMA public TO {r}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {r}",
        f"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON {trails} FROM {r}",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {r}",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA public "
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {r}",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {r}",
    ]


def apply_grants(conn: Connection, role: str) -> int:
    """Run the grants on an open connection (caller owns the transaction)."""
    if conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).first() is None:
        raise ValueError(f"role {role!r} does not exist; create it first "
                         "(docs/security/hardening.md, SEC-08)")
    stmts = grant_statements(role)
    for sql in stmts:
        conn.execute(text(sql))
    return len(stmts)


def grant(engine: Engine, role: str) -> int:
    with engine.begin() as conn:
        return apply_grants(conn, role)


def status(conn: Connection) -> dict:
    """Who this connection is and whether it owns the audit trail."""
    row = conn.execute(text(
        "SELECT current_user AS me, pg_get_userbyid(c.relowner) AS owner "
        "FROM pg_class c WHERE c.oid = to_regclass('audit_log')")).first()
    if row is None:
        return {"role": None, "owner": None, "owns_tables": None}
    return {"role": row.me, "owner": row.owner, "owns_tables": row.me == row.owner}


def api_url(owner_url: str, user: str, password: str) -> str:
    """The owner's database URL with the API role's credentials in it."""
    from sqlalchemy.engine import make_url

    return make_url(owner_url).set(username=user, password=password).render_as_string(
        hide_password=False)


def can_connect(url: str, timeout: int = 5) -> bool:
    import psycopg

    try:
        with psycopg.connect(url.replace("+psycopg", "", 1), connect_timeout=timeout) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:  # noqa: BLE001 - any failure means "do not switch"
        return False


def main() -> int:
    """Container entrypoint helper: print the API role's URL when it works.

    Reads VEYRS_DATABASE_URL (the owner), VEYRS_DB_API_USER and
    VEYRS_DB_API_PASSWORD. Prints nothing (and says why on stderr) when the
    role is not configured or cannot connect, so the caller keeps the owner.
    """
    owner = os.environ.get("VEYRS_DATABASE_URL", "")
    user = os.environ.get("VEYRS_DB_API_USER", "")
    password = os.environ.get("VEYRS_DB_API_PASSWORD", "")
    if not (owner and user and password):
        print("veyrs: no API database role configured; connecting as the owner (SEC-08)",
              file=sys.stderr)
        return 0
    url = api_url(owner, user, password)
    if not can_connect(url):
        print(f"veyrs: role {user} cannot connect yet; connecting as the owner (SEC-08)",
              file=sys.stderr)
        return 0
    print(url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
