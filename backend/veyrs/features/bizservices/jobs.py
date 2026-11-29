"""Periodic jobs of the business-services module."""
from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import delete, select

from ...db import SessionLocal, set_tenant
from ...models import Organization
from . import service
from .models import BizHealth, BizKpiSample

log = logging.getLogger("veyrs.bizservices.jobs")
UTC = dt.timezone.utc


def _orgs(session) -> list:  # noqa: ANN001
    return list(session.execute(select(Organization.id).where(
        Organization.is_active.is_(True)).order_by(Organization.id)).scalars())


def evaluate() -> str:
    services = 0
    with SessionLocal() as session:
        for org_id in _orgs(session):
            try:
                services += service.evaluate_all(session, org_id)
                session.commit()
            except Exception:  # noqa: BLE001 - one tenant must not stop the others
                session.rollback()
                log.exception("business service evaluation failed for %s", org_id)
    return f"{services} service(s) evaluated"


def retention() -> str:
    removed = 0
    now = dt.datetime.now(UTC)
    with SessionLocal() as session:
        for org_id in _orgs(session):
            days = int(service.get_settings(session, org_id)["retention_days"])
            cutoff = now - dt.timedelta(days=days)
            set_tenant(session, org_id)
            removed += session.execute(delete(BizKpiSample).where(
                BizKpiSample.organization_id == org_id, BizKpiSample.ts < cutoff)).rowcount or 0
            removed += session.execute(delete(BizHealth).where(
                BizHealth.organization_id == org_id, BizHealth.ts < cutoff)).rowcount or 0
            session.commit()
    return f"{removed} sample/health row(s) past retention removed"
