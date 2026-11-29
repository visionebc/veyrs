"""Periodic jobs of the dashboards module."""
from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import delete, select

from ... import modules
from ...db import SessionLocal, set_tenant
from ...models.tenancy import Organization
from . import reports
from .models import ReportSchedule, ReportSnapshot

log = logging.getLogger("veyrs.dashboards.jobs")
UTC = dt.timezone.utc
HISTORY_DAYS = 400


def report_schedules() -> str:
    """Run every enabled schedule whose next run is due (once per due time)."""
    if not modules.is_enabled("reports"):
        return "reports section off: no schedule run"
    now = dt.datetime.now(UTC)
    ran = failed = 0
    with SessionLocal() as session:
        orgs = list(session.execute(select(Organization.id).where(
            Organization.is_active.is_(True))).scalars())
        for org_id in orgs:
            set_tenant(session, org_id)
            due = list(session.execute(select(ReportSchedule.id).where(
                ReportSchedule.organization_id == org_id, ReportSchedule.enabled.is_(True),
                ReportSchedule.next_run_at <= now)).scalars())
            for sid in due:
                schedule = session.get(ReportSchedule, sid)
                snap = reports.run_schedule(session, schedule, now=now)
                ran += 1
                failed += int(snap.status == "failed")
                session.commit()
    return f"{ran} scheduled report(s) generated, {failed} failed"


def history_retention() -> str:
    cutoff = dt.datetime.now(UTC) - dt.timedelta(days=HISTORY_DAYS)
    total = 0
    with SessionLocal() as session:
        for org_id in session.execute(select(Organization.id)).scalars().all():
            set_tenant(session, org_id)
            total += session.execute(delete(ReportSnapshot).where(
                ReportSnapshot.organization_id == org_id,
                ReportSnapshot.generated_at < cutoff)).rowcount or 0
            session.commit()
    return f"{total} report snapshot(s) older than {HISTORY_DAYS} days deleted"
