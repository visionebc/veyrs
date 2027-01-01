"""Periodic jobs of the EASM module (run by `veyrs jobs run-due` while the module is on)."""
from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import delete, select

from ...db import SessionLocal, set_tenant
from ...models import Organization
from . import service
from .models import EasmChange, EasmObservation

log = logging.getLogger("veyrs.easm.jobs")
UTC = dt.timezone.utc


def _orgs(session) -> list:  # noqa: ANN001
    return list(session.execute(select(Organization.id).where(
        Organization.is_active.is_(True)).order_by(Organization.id)).scalars())


def schedule() -> str:
    queued = lapsed = 0
    skipped: list[str] = []
    with SessionLocal() as session:
        for org_id in _orgs(session):
            set_tenant(session, org_id)
            lapsed += service.lapse_expired(session, org_id)
            service.sync_run_states(session, org_id)
            result = service.plan_due(session, org_id)
            queued += result["queued"]
            skipped += result["skipped"]
            session.commit()
    tail = f"; skipped: {'; '.join(skipped)[:400]}" if skipped else ""
    return f"{queued} run(s) queued, {lapsed} attestation(s) lapsed{tail}"


def cert_expiry() -> str:
    alerts = 0
    with SessionLocal() as session:
        for org_id in _orgs(session):
            alerts += service.cert_expiry_check(session, org_id)
            session.commit()
    return f"{alerts} certificate expiry event(s)"


def retention() -> str:
    removed = 0
    now = dt.datetime.now(UTC)
    with SessionLocal() as session:
        for org_id in _orgs(session):
            days = int(service.get_settings(session, org_id)["retention_days"])
            cutoff = now - dt.timedelta(days=days)
            set_tenant(session, org_id)
            removed += session.execute(delete(EasmObservation).where(
                EasmObservation.organization_id == org_id,
                EasmObservation.ts < cutoff)).rowcount or 0
            removed += session.execute(delete(EasmChange).where(
                EasmChange.organization_id == org_id, EasmChange.ts < cutoff)).rowcount or 0
            session.commit()
    return f"{removed} observation/change row(s) past retention removed"
