"""Periodic jobs of the XDR module (run only while xdr is on)."""
from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import select

from ...db import SessionLocal, set_tenant
from ...models.tenancy import Organization
from . import connectors, correlate, service
from .models import XdrConnector

log = logging.getLogger("veyrs.xdr.jobs")
UTC = dt.timezone.utc


def _orgs(session) -> list:  # noqa: ANN001
    return list(session.execute(select(Organization.id).where(
        Organization.is_active.is_(True)).order_by(Organization.id)).scalars())


def pull_connectors() -> str:
    now = dt.datetime.now(UTC)
    summary: dict[str, int] = {}
    pulled = 0
    with SessionLocal() as session:
        for org_id in _orgs(session):
            set_tenant(session, org_id)
            for conn in session.execute(select(XdrConnector).where(
                    XdrConnector.organization_id == org_id, XdrConnector.enabled.is_(True))).scalars().all():
                if conn.last_pull_at and now - conn.last_pull_at < dt.timedelta(
                        minutes=conn.poll_interval_minutes):
                    continue
                result = connectors.pull(session, conn, now=now)
                summary[result["status"]] = summary.get(result["status"], 0) + 1
                pulled += int(result.get("pulled") or 0)
                session.commit()
                set_tenant(session, org_id)
    return f"{pulled} vendor alert(s) pulled; " + (", ".join(
        f"{n} {s}" for s, n in sorted(summary.items())) or "no connector due")


def correlate_all() -> str:
    totals = {"signals": 0, "detections": 0, "chains": 0}
    with SessionLocal() as session:
        for org_id in _orgs(session):
            try:
                out = correlate.run(session, org_id, settings=service.get_settings(session, org_id))
                session.commit()
            except Exception:  # noqa: BLE001
                session.rollback()
                log.exception("xdr correlation failed for %s", org_id)
                continue
            for k in totals:
                totals[k] += out[k]
    return (f"{totals['signals']} signal(s) correlated: {totals['detections']} detection(s), "
            f"{totals['chains']} chain(s)")


def retention() -> str:
    n = 0
    with SessionLocal() as session:
        for org_id in _orgs(session):
            set_tenant(session, org_id)
            n += service.prune_signals(session, org_id)
            session.commit()
    return f"{n} signal(s) older than 14 days deleted"
