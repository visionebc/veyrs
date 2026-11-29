"""Periodic jobs of the GRC module (run by `veyrs jobs run-due` while grc is on)."""
from __future__ import annotations

import logging

from sqlalchemy import select

from ...db import SessionLocal, set_tenant
from ...models.tenancy import Organization
from . import evidence, governance, package, service

log = logging.getLogger("veyrs.grc.jobs")


def _orgs(session) -> list:  # noqa: ANN001
    return list(session.execute(select(Organization.id).where(
        Organization.is_active.is_(True)).order_by(Organization.id)).scalars())


def seed_library() -> str:
    with SessionLocal() as session:
        stats = service.seed_library(session)
        session.commit()
    if stats.get("skipped"):
        return f"library {stats['library_version']} already installed"
    return (f"library {stats['library_version']}: {stats['frameworks']} frameworks added, "
            f"{stats['controls']} controls added, {stats['updated']} updated")


def collect_evidence() -> str:
    written = tenants = 0
    with SessionLocal() as session:
        service.seed_library(session)       # no-op unless the library version changed
        session.commit()
        for org_id in _orgs(session):
            set_tenant(session, org_id)
            try:
                written += evidence.collect(session, org_id)["evidence_written"]
                session.commit()
                tenants += 1
            except Exception:  # noqa: BLE001 - one tenant must not stop the others
                session.rollback()
                log.exception("grc evidence collection failed for %s", org_id)
    return f"{written} evidence item(s) recorded for {tenants} tenant(s)"


def lifecycle() -> str:
    expired = pruned = 0
    with SessionLocal() as session:
        for org_id in _orgs(session):
            set_tenant(session, org_id)
            expired += governance.expire_exceptions(session, org_id)
            pruned += package.prune(session, org_id)
            session.commit()
    return f"{expired} exception(s) expired, {pruned} old audit package(s) pruned"
