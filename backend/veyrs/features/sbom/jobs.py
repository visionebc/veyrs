"""Periodic job of the SBOM module (run by `veyrs jobs run-due` while the module is on)."""
from __future__ import annotations

import logging

from sqlalchemy import select

from ...db import SessionLocal, set_tenant
from ...models import Organization
from .models import SbomSubject, SbomVersion
from .service import match_version

log = logging.getLogger("veyrs.sbom.jobs")


def rematch() -> str:
    """Re-match the latest version of every subject of every tenant."""
    tenants = versions = failures = 0
    with SessionLocal() as session:
        org_ids = list(session.execute(select(Organization.id).where(
            Organization.is_active.is_(True)).order_by(Organization.id)).scalars())
    for org_id in org_ids:
        with SessionLocal() as session:
            set_tenant(session, org_id)
            latest = list(session.execute(select(SbomSubject.latest_version_id).where(
                SbomSubject.organization_id == org_id,
                SbomSubject.latest_version_id.is_not(None))).scalars())
            if not latest:
                continue
            tenants += 1
            for version_id in latest:
                version = session.get(SbomVersion, version_id)
                if version is None:
                    continue
                try:
                    with session.begin_nested():
                        match_version(session, org_id, version)
                    versions += 1
                except Exception:  # noqa: BLE001 - one bad SBOM must not stop the sweep
                    failures += 1
                    log.exception("SBOM re-match failed for version %s", version_id)
            session.commit()
    return f"{versions} SBOM versions re-matched in {tenants} tenants, {failures} failed"
