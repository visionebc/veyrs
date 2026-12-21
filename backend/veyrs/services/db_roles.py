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

import re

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
