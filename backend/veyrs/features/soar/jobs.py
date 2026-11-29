"""SOAR jobs (ModuleSpec.jobs; `veyrs jobs run-due`, every 60 s).

* `soar.executor` -- the SAFETY NET for the worker unit: advances due runs of
  every tenant. The unit (`veyrs-soar-worker.service`, every 15 s) is what
  gives triage its latency; this job keeps runs moving on an installation where
  the unit is not installed (Docker without a module worker, an installer that
  predates it). Claims use FOR UPDATE SKIP LOCKED, so both together never run a
  step twice.
* `soar.housekeeping` -- scheduled triggers, approval escalation/timeout, and
  retention of finished runs and webhook delivery digests.
"""
from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import delete

from ...db import SessionLocal, set_tenant
from . import engine, service
from .engine import organization_ids
from .models import FINAL_RUN_STATES, SoarRun, SoarWebhookDelivery

log = logging.getLogger("veyrs.soar.jobs")
UTC = dt.timezone.utc


def executor() -> str:
    totals = {"advanced": 0, "killed": 0, "reaped": 0}
    with SessionLocal() as session:
        for org_id in organization_ids(session):
            for k, v in engine.execute_due(session, org_id).items():
                totals[k] += v
    return ", ".join(f"{v} {k}" for k, v in totals.items())


def housekeeping(now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(UTC)
    fired = escalated = timed_out = pruned = 0
    with SessionLocal() as session:
        for org_id in organization_ids(session):
            try:
                fired += service.fire_schedules(session, org_id, now)
                res = engine.expire_approvals(session, org_id, now)
                escalated += res["escalated"]
                timed_out += res["timed_out"]
                settings = engine.settings_for(session, org_id)
                set_tenant(session, org_id)
                pruned += session.execute(delete(SoarRun).where(
                    SoarRun.organization_id == org_id, SoarRun.state.in_(FINAL_RUN_STATES),
                    SoarRun.finished_at < now - dt.timedelta(days=max(7, settings.retention_days)),
                )).rowcount or 0
                session.execute(delete(SoarWebhookDelivery).where(
                    SoarWebhookDelivery.organization_id == org_id,
                    SoarWebhookDelivery.received_at < now - dt.timedelta(days=1)))
                session.commit()
            except Exception:  # noqa: BLE001 - one tenant's failure must not stop the others
                log.exception("soar housekeeping failed for %s", org_id)
                session.rollback()
    return (f"{fired} scheduled runs, {escalated} approvals escalated, {timed_out} timed out, "
            f"{pruned} old runs pruned")
