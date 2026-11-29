"""UEBA jobs (ModuleSpec.jobs; run by `veyrs jobs run-due` while the module is on)."""
from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import select

from ...db import SessionLocal
from ...models.tenancy import Organization
from . import service

log = logging.getLogger("veyrs.ueba.jobs")
UTC = dt.timezone.utc


def _orgs(session) -> list:  # noqa: ANN001
    return list(session.execute(select(Organization.id).where(Organization.is_active.is_(True))
                                .order_by(Organization.id)).scalars())


def hourly(now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(UTC)
    totals = {"tenants": 0, "entities": 0, "anomalies": 0, "failed": 0}
    with SessionLocal() as session:
        orgs = _orgs(session)
        session.commit()
    for org in orgs:
        with SessionLocal() as session:
            try:
                out = service.process_tenant(session, org, now)
                session.commit()
            except Exception:  # noqa: BLE001 - one tenant's failure never stops the others
                session.rollback()
                log.exception("UEBA hourly failed for %s", org)
                totals["failed"] += 1
                continue
        if out["hours"]:
            totals["tenants"] += 1
        totals["entities"] += out["entities"]
        totals["anomalies"] += out["anomalies"]
    return (f"{totals['tenants']} tenant(s) processed, {totals['entities']} entities, "
            f"{totals['anomalies']} anomalies, {totals['failed']} failed")


def nightly(now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(UTC)
    n = base = failed = 0
    with SessionLocal() as session:
        orgs = _orgs(session)
        session.commit()
    for org in orgs:
        with SessionLocal() as session:
            try:
                out = service.nightly_tenant(session, org, now)
                session.commit()
            except Exception:  # noqa: BLE001
                session.rollback()
                log.exception("UEBA nightly failed for %s", org)
                failed += 1
                continue
        n += out["entities"]
        base += out["baselines"]
    return f"{n} entities, {base} baselines rebuilt, {failed} tenant(s) failed"
