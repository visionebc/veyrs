"""Periodic jobs of the events module (ModuleSpec.jobs; run by `veyrs jobs run-due`).

Each function takes no argument, does its work for every active tenant (each
under its own RLS binding) and returns a one-line summary. The runner holds a
PostgreSQL advisory lock per job, so two nodes never run the same job at once.
"""
from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import delete

from ...db import SessionLocal, set_tenant
from . import health, partitions, rba
from .config import events_settings
from .models import RiskObservation
from .service import get_settings, invalidate_settings, organization_ids
from .store import get_store

log = logging.getLogger("veyrs.events.jobs")
UTC = dt.timezone.utc


def partition_maintenance() -> str:
    store = get_store()
    if store.name != "postgres":
        return f"{store.name}: partitions and expiry are managed by the table TTL"
    cfg = events_settings()
    with SessionLocal() as session:
        created = partitions.ensure(session, cfg.events_partitions_ahead)
        dropped = partitions.drop_expired(session, cfg.events_retention_days)
        session.commit()
    if dropped and hasattr(store, "forget_days"):
        store.forget_days()
    return f"{len(created)} partitions ensured, {len(dropped)} dropped ({', '.join(dropped) or 'none'})"


def retention() -> str:
    cfg = events_settings()
    store = get_store()
    now = dt.datetime.now(UTC)
    deleted = tenants = pruned = 0
    with SessionLocal() as session:
        invalidate_settings()
        for org_id in organization_ids(session):
            days = int(get_settings(session, org_id, fresh=True)["retention_days"])
            if days < cfg.events_retention_days:
                deleted += store.delete_before(session, org_id, now - dt.timedelta(days=days))
                tenants += 1
            pruned += health.prune_stats(session, org_id, now)
            set_tenant(session, org_id)
            session.execute(delete(RiskObservation).where(
                RiskObservation.organization_id == org_id,
                RiskObservation.ts < now - dt.timedelta(days=cfg.events_retention_days)))
            session.commit()
    return (f"{deleted} events deleted for {tenants} tenant(s) with a shorter retention; "
            f"{pruned} statistics rows pruned")


def rba_decay() -> str:
    now = dt.datetime.now(UTC)
    total = 0
    with SessionLocal() as session:
        for org_id in organization_ids(session):
            total += rba.recompute_all(session, org_id, now)
            session.commit()
    return f"{total} entities recomputed"


def source_health() -> str:
    now = dt.datetime.now(UTC)
    summary: dict[str, int] = {}
    with SessionLocal() as session:
        for org_id in organization_ids(session):
            for status, n in health.evaluate(session, org_id, now).items():
                summary[status] = summary.get(status, 0) + n
            session.commit()
    return ", ".join(f"{n} {s}" for s, n in sorted(summary.items())) or "no sources"
