"""Shared helpers for the extended-coverage module tests (ADR 0018):
tests/test_mod_{sbom,cloud,identity,secrets_exposure}_*.py and tests/test_appsec_*.py."""
from __future__ import annotations

import pathlib
import uuid

from sqlalchemy import select

from conftest import ADMIN_PASSWORD, auth_headers
from veyrs import modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset

API = "/api/v1"
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "appsec"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def enable(key: str, on: bool = True) -> None:
    with SessionLocal() as session:
        modules.set_state(session, {key: on})


def user_headers(client, admin_headers: dict, slug: str, roles: list[str]) -> dict:  # noqa: ANN001
    email = f"ext-{uuid.uuid4().hex[:8]}@example.net"
    r = client.post(f"{API}/users", headers=admin_headers,
                    json={"email": email, "full_name": "Extended Operator", "password": ADMIN_PASSWORD,
                          "role_slugs": roles})
    assert r.status_code in (200, 201), r.text
    return auth_headers(client, email, slug)


def audit_actions(org_id: uuid.UUID, prefix: str = "") -> list[str]:
    from veyrs.models.audit import AuditLog

    with SessionLocal() as session:
        set_tenant(session, org_id)
        stmt = select(AuditLog.action).where(AuditLog.organization_id == org_id)
        if prefix:
            stmt = stmt.where(AuditLog.action.like(prefix + "%"))
        return list(session.execute(stmt).scalars())


def make_asset(org_id: uuid.UUID, name: str, **extra) -> uuid.UUID:  # noqa: ANN003
    with SessionLocal() as session:
        set_tenant(session, org_id)
        asset = Asset(organization_id=org_id, name=name, hostname=extra.pop("hostname", name),
                      asset_type=extra.pop("asset_type", "application"), **extra)
        session.add(asset)
        session.commit()
        return asset.id
