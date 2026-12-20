"""Shared helpers for the grc / dashboards / xdr module tests (tests/test_mod_*)."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import select

from conftest import ADMIN_PASSWORD, auth_headers
from veyrs import modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, ComplianceControl, ComplianceFramework, Finding, Vulnerability

UTC = dt.timezone.utc
GRC = "/api/v1/grc"


def switch(**state: bool) -> None:
    with SessionLocal() as session:
        modules.set_state(session, state)


def seed_library() -> None:
    from veyrs.features.grc import service

    with SessionLocal() as session:
        service.seed_library(session)
        session.commit()


def user_headers(client, admin_headers: dict, slug: str, roles: list[str]) -> dict:  # noqa: ANN001
    email = f"grc-{uuid.uuid4().hex[:8]}@example.net"
    r = client.post("/api/v1/users", headers=admin_headers,
                    json={"email": email, "full_name": "GRC Person", "password": ADMIN_PASSWORD,
                          "role_slugs": roles})
    assert r.status_code in (200, 201), r.text
    return auth_headers(client, email, slug)


def control_id(slug: str, ref: str) -> str:
    with SessionLocal() as session:
        fw = session.execute(select(ComplianceFramework).where(
            ComplianceFramework.slug == slug,
            ComplianceFramework.organization_id.is_(None))).scalars().first()
        c = session.execute(select(ComplianceControl).where(
            ComplianceControl.framework_id == fw.id, ComplianceControl.ref == ref)).scalar_one()
        return str(c.id)


def framework_id(slug: str) -> str:
    with SessionLocal() as session:
        return str(session.execute(select(ComplianceFramework.id).where(
            ComplianceFramework.slug == slug,
            ComplianceFramework.organization_id.is_(None))).scalars().first())


def make_assets(org_id: uuid.UUID, n: int, **values) -> list[uuid.UUID]:  # noqa: ANN003
    ids = []
    with SessionLocal() as session:
        set_tenant(session, org_id)
        for i in range(n):
            a = Asset(organization_id=org_id, name=f"host-{uuid.uuid4().hex[:8]}",
                      hostname=f"h{i}.example.net", **values)
            session.add(a)
            session.flush()
            ids.append(a.id)
        session.commit()
    return ids


def make_finding(org_id: uuid.UUID, asset_id: uuid.UUID, **values) -> uuid.UUID:  # noqa: ANN003
    with SessionLocal() as session:
        set_tenant(session, org_id)
        vuln = Vulnerability(organization_id=org_id, title="fixture vulnerability",
                             internal_ref=f"fixture-{uuid.uuid4().hex[:12]}")
        session.add(vuln)
        session.flush()
        values.setdefault("state", "new")
        values.setdefault("title", "fixture finding")
        f = Finding(organization_id=org_id, asset_id=asset_id, vulnerability_id=vuln.id,
                    dedupe_key=uuid.uuid4().hex, **values)
        session.add(f)
        session.commit()
        return f.id


def scan_job(org_id: uuid.UUID, asset_id: uuid.UUID, *, days_ago: int = 1,
             state: str = "succeeded") -> None:
    from veyrs.models.agent import AgentJob

    with SessionLocal() as session:
        set_tenant(session, org_id)
        session.add(AgentJob(organization_id=org_id, tool="nmap", target="192.0.2.10",
                             asset_id=asset_id, state=state,
                             finished_at=dt.datetime.now(UTC) - dt.timedelta(days=days_ago)))
        session.commit()


def audit_actions(org_id: uuid.UUID, prefix: str) -> list[str]:
    from veyrs.models.audit import AuditLog

    with SessionLocal() as session:
        set_tenant(session, org_id)
        return list(session.execute(select(AuditLog.action).where(
            AuditLog.organization_id == org_id, AuditLog.action.like(prefix + "%"))
            .order_by(AuditLog.created_at)).scalars())
