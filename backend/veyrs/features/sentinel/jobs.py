"""Job bodies of the Sentinel module (``veyrs jobs run-due``; module on only)."""
from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import delete

from ...db import SessionLocal, set_tenant
from . import config as cfgmod
from . import peer, pipeline
from .models import SentinelCoordination, SentinelIncident

log = logging.getLogger("veyrs.sentinel.jobs")
RETENTION_DAYS = 400


def sweep() -> str:
    return pipeline.sweep_all()


def baselines() -> str:
    return pipeline.recompute_all()


def peer_sync() -> str:
    n = 0
    for org_id in pipeline.organization_ids():
        try:
            with SessionLocal() as s:
                set_tenant(s, org_id)
                p = peer.get_peer(s, org_id)
                if p is None or not p.enabled:
                    continue
                armed = bool(cfgmod.values(s, org_id)["response_enabled"])
                peer.sync(s, org_id, armed=armed)
                s.commit()
                n += 1
        except Exception:  # noqa: BLE001
            log.exception("peer sync failed for %s", org_id)
    return f"{n} peer(s) read"


def retention() -> str:
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=RETENTION_DAYS)
    removed = 0
    for org_id in pipeline.organization_ids():
        with SessionLocal() as s:
            set_tenant(s, org_id)
            r = s.execute(delete(SentinelIncident).where(
                SentinelIncident.organization_id == org_id,
                SentinelIncident.status.in_(["closed", "false_positive", "mitigated"]),
                SentinelIncident.closed_at.is_not(None), SentinelIncident.closed_at < cutoff))
            s.execute(delete(SentinelCoordination).where(
                SentinelCoordination.organization_id == org_id, SentinelCoordination.ts < cutoff))
            removed += r.rowcount or 0
            s.commit()
    return f"{removed} closed incident(s) past {RETENTION_DAYS} days removed"
