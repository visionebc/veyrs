"""Shared helpers for the SOAR, remediation intelligence and change management tests."""
from __future__ import annotations

import uuid

from sqlalchemy import select

from conftest import ADMIN_PASSWORD, auth_headers
from veyrs import modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import (Asset, AssetProduct, Cve, CveCpeMatch, CveReference, Finding, Product,
                          Role, User, UserRole, Vendor, Vulnerability)
from veyrs.services.versions import normalize_name, version_key


def switch(**state: bool) -> None:
    with SessionLocal() as session:
        modules.set_state(session, state)


def user(org_id: uuid.UUID, roles: list[str], email: str | None = None) -> tuple[uuid.UUID, str]:
    """A user holding built-in roles (by slug). Returns (user_id, email)."""
    from veyrs.security.auth import hash_password  # noqa: PLC0415

    email = email or f"u-{uuid.uuid4().hex[:8]}@example.net"
    with SessionLocal() as session:
        set_tenant(session, org_id)
        u = User(organization_id=org_id, email=email, full_name="Test User",
                 password_hash=hash_password(ADMIN_PASSWORD))
        session.add(u)
        session.flush()
        for slug in roles:
            role = session.execute(select(Role).where(Role.slug == slug, Role.organization_id.is_(None))).scalar_one()
            session.add(UserRole(organization_id=org_id, user_id=u.id, role_id=role.id))
        session.commit()
        return u.id, email


def headers_for(client, org_slug: str, roles: list[str]) -> tuple[dict, uuid.UUID]:  # noqa: ANN001
    with SessionLocal() as session:
        from veyrs.models import Organization

        org = session.execute(select(Organization).where(Organization.slug == org_slug)).scalar_one()
        org_id = org.id
    uid, email = user(org_id, roles)
    return auth_headers(client, email, org_slug), uid


def asset(session, org_id, **kw) -> Asset:  # noqa: ANN001
    set_tenant(session, org_id)
    kw.setdefault("name", f"host-{uuid.uuid4().hex[:8]}")
    kw.setdefault("hostname", kw["name"])
    a = Asset(organization_id=org_id, **kw)
    session.add(a)
    session.flush()
    return a


def product(session, vendor_name: str | None = None, product_name: str = "Widget"):  # noqa: ANN001
    vendor_name = vendor_name or f"Acme{uuid.uuid4().hex[:8]}"
    vendor = Vendor(name=vendor_name, normalized_name=normalize_name(vendor_name))
    session.add(vendor)
    session.flush()
    prod = Product(vendor_id=vendor.id, name=product_name, normalized_name=normalize_name(product_name))
    session.add(prod)
    session.flush()
    return vendor, prod


def cve(session, prod=None, *, ranges=(), fixed_versions=None, kev=False, references=()) -> str:  # noqa: ANN001
    cve_id = f"CVE-2049-{uuid.uuid4().int % 9_000_000 + 1_000_000}"
    session.add(Cve(id=cve_id, source="test", title=f"{cve_id} test vulnerability",
                    description="A test vulnerability.", fixed_versions=list(fixed_versions or []), kev=kev,
                    cvss3_base_score=9.8, cvss3_severity="CRITICAL"))
    session.flush()
    if prod is not None:
        vendor = session.get(Vendor, prod.vendor_id)
        for bounds in ranges:
            session.add(CveCpeMatch(
                cve_id=cve_id, product_id=prod.id, vulnerable=True,
                cpe23=f"cpe:2.3:a:{vendor.normalized_name}:{prod.normalized_name}:*:*:*:*:*:*:*:*",
                **bounds))
    for url, tags in references:
        session.add(CveReference(cve_id=cve_id, url=url, source="test", tags=list(tags)))
    session.flush()
    return cve_id


def install(session, org_id, prod, version, *, a=None):  # noqa: ANN001
    a = a or asset(session, org_id)
    set_tenant(session, org_id)
    inst = AssetProduct(organization_id=org_id, asset_id=a.id, product_id=prod.id, version=version,
                        version_key=version_key(version))
    session.add(inst)
    session.flush()
    return a, inst


def finding(session, org_id, a, *, cve_id=None, installation=None, state="new", kev=False,  # noqa: ANN001
            severity="high", risk=80.0) -> Finding:
    set_tenant(session, org_id)
    v = Vulnerability(organization_id=org_id, cve_id=cve_id, title=f"{cve_id or 'internal'} vulnerability",
                      internal_ref=None if cve_id else uuid.uuid4().hex[:12])
    session.add(v)
    session.flush()
    f = Finding(organization_id=org_id, asset_id=a.id, asset_product_id=installation.id if installation else None,
                vulnerability_id=v.id, state=state, dedupe_key=uuid.uuid4().hex,
                title=f"{cve_id or 'internal'} on {a.name}", severity=severity, risk_score=risk, kev=kev)
    session.add(f)
    session.flush()
    return f


def audit_actions(org_id: uuid.UUID, prefix: str) -> list[str]:
    from veyrs.models.audit import AuditLog

    with SessionLocal() as session:
        set_tenant(session, org_id)
        return list(session.execute(select(AuditLog.action).where(
            AuditLog.organization_id == org_id, AuditLog.action.like(prefix + "%"))
            .order_by(AuditLog.created_at)).scalars())
