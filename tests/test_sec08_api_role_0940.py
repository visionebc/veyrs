"""SEC-08 (0.94.0): the API's non-owner role cannot touch the audit trail.

The live test needs a role `veyrs_api_test` that the test owner may SET ROLE to
(as postgres: `CREATE ROLE veyrs_api_test NOLOGIN; GRANT veyrs_api_test TO veyrs;`).
Grants run inside one transaction that is rolled back, so nothing persists.
"""
from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from veyrs.db import engine
from veyrs.services import db_roles

ROLE = "veyrs_api_test"


def test_grant_statements_refuse_odd_names_and_keep_the_trails_append_only():
    with pytest.raises(ValueError):
        db_roles.grant_statements('api"; DROP TABLE users; --')
    revoke = [s for s in db_roles.grant_statements("api") if s.startswith("REVOKE")]
    assert len(revoke) == 1
    for word in ("UPDATE", "DELETE", "TRUNCATE"):
        assert word in revoke[0]
    for table in db_roles.APPEND_ONLY:
        assert f'"{table}"' in revoke[0]


def _role_ready(conn) -> bool:
    if conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": ROLE}).first() is None:
        return False
    return bool(conn.execute(text("SELECT pg_has_role(current_user, :r, 'MEMBER')"),
                             {"r": ROLE}).scalar_one())


def _refused(conn, sql: str, params: dict | None = None) -> bool:
    sp = conn.begin_nested()
    try:
        conn.execute(text(sql), params or {})
    except DBAPIError:
        sp.rollback()
        return True
    sp.rollback()
    return False


def _count(conn) -> int:
    return conn.execute(text("SELECT count(*) FROM audit_log")).scalar_one()


def test_the_api_role_cannot_disable_prune_or_read_across_tenants(org_a):
    org_id = org_a[0]
    with engine.connect() as conn:
        ready = _role_ready(conn)
        conn.rollback()
        if not ready:
            pytest.skip(f"role {ROLE} missing or not grantable to the test owner")
        trans = conn.begin()
        try:
            db_roles.apply_grants(conn, ROLE)
            conn.execute(text("SELECT set_config('veyrs.current_org', :o, true)"),
                         {"o": str(org_id)})
            conn.execute(text(
                "INSERT INTO audit_log (id, organization_id, created_at, actor_label, action, "
                "object_type, changes) VALUES (:i, :o, now(), 'test', 'sec08.probe', 'test', '{}')"),
                {"i": uuid.uuid4(), "o": org_id})
            # The owner, with the prune setting and no tenant bound, still sees the row.
            conn.execute(text("SELECT set_config('veyrs.current_org', '', true)"))
            conn.execute(text("SELECT set_config('veyrs.audit_prune', 'on', true)"))
            assert _count(conn) >= 1

            conn.execute(text(f'SET LOCAL ROLE "{ROLE}"'))
            # Same setting, as the API role: the prune policies do not apply to it.
            assert _count(conn) == 0
            assert _refused(conn, "DELETE FROM audit_log")
            assert _refused(conn, "TRUNCATE audit_log")
            assert _refused(conn, "ALTER TABLE audit_log DISABLE TRIGGER veyrs_append_only")
            assert _refused(conn, "DROP POLICY veyrs_tenant_isolation ON audit_log")
            # Its own tenant stays readable and writable.
            conn.execute(text("SELECT set_config('veyrs.current_org', :o, true)"),
                         {"o": str(org_id)})
            assert _count(conn) >= 1
            assert not _refused(conn, (
                "INSERT INTO audit_log (id, organization_id, created_at, actor_label, action, "
                "object_type, changes) VALUES (:i, :o, now(), 'test', 'sec08.probe', 'test', '{}')"),
                {"i": uuid.uuid4(), "o": org_id})
            # Day partitions: owner-only DDL, reachable through the definer functions.
            day = dt.date(2099, 1, 1)
            name = conn.execute(text("SELECT veyrs_security_events_partition(:d)"),
                                {"d": day}).scalar_one()
            assert name == "security_events_p20990101"
            assert _refused(conn, f'DROP TABLE "{name}"')
            assert conn.execute(text("SELECT veyrs_security_events_drop_partition(:p)"),
                                {"p": name}).scalar_one() is True
            assert _refused(conn, "SELECT veyrs_security_events_drop_partition('users')")
        finally:
            trans.rollback()
