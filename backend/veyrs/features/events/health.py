"""Source health: events/min, parse error rate, drops, silence.

Status of an enabled source (recomputed by the ``events.source_health`` job):

* ``never``    - no event has ever arrived;
* ``silent``   - nothing for longer than ``expected_interval_minutes`` (or the
  tenant's ``silent_after_minutes``); ``silent_since`` records when;
* ``degraded`` - events arrive, but over the last hour more than 20 % failed to
  parse, or the receiver dropped some (buffer full);
* ``healthy``  - otherwise. A disabled source reports ``disabled``.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid

from sqlalchemy import case, delete, func, select
from sqlalchemy.orm import Session

from ...db import set_tenant
from . import buffer
from .models import EventSource, EventSourceStat
from .service import get_settings

log = logging.getLogger("veyrs.events.health")
UTC = dt.timezone.utc
RATE_MINUTES = 15
ERROR_WINDOW_MINUTES = 60
DEGRADED_ERROR_RATE = 0.2
STATS_KEEP_DAYS = 7


def rates(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> dict[uuid.UUID, dict]:
    """source id -> {events_per_min (last 15 min), parse_error_rate (last hour), dropped_1h}."""
    now = now or dt.datetime.now(UTC)
    set_tenant(session, org_id)
    since = now - dt.timedelta(minutes=ERROR_WINDOW_MINUTES)
    recent = now - dt.timedelta(minutes=RATE_MINUTES)
    rows = session.execute(
        select(EventSourceStat.source_id,
               func.sum(EventSourceStat.received),
               func.sum(EventSourceStat.parse_errors),
               func.sum(EventSourceStat.dropped),
               func.sum(case((EventSourceStat.minute >= recent, EventSourceStat.received), else_=0)))
        .where(EventSourceStat.organization_id == org_id, EventSourceStat.minute >= since)
        .group_by(EventSourceStat.source_id)).all()
    out = {}
    for source_id, received, errors, dropped, recent_received in rows:
        received = int(received or 0)
        out[source_id] = {
            "events_per_min": round(float(recent_received or 0) / RATE_MINUTES, 2),
            "parse_error_rate": round((int(errors or 0) / received) if received else 0.0, 4),
            "dropped_1h": int(dropped or 0),
        }
    return out


def fold_receiver_counters(session: Session, org_id: uuid.UUID, now: dt.datetime) -> int:
    """Move the receiver's Redis drop counters into the source rows and stats."""
    set_tenant(session, org_id)
    folded = 0
    minute = now.replace(second=0, microsecond=0)
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    for src in session.execute(select(EventSource).where(EventSource.organization_id == org_id)).scalars():
        counters = buffer.take_counters(src.id)
        dropped = int(counters.get("dropped", 0))
        if not dropped:
            continue
        src.dropped_total = int(src.dropped_total or 0) + dropped
        stmt = pg_insert(EventSourceStat).values(
            id=uuid.uuid4(), organization_id=org_id, source_id=src.id, minute=minute,
            received=dropped, stored=0, parse_errors=0, duplicates=0, dropped=dropped)
        stmt = stmt.on_conflict_do_update(
            constraint="uq_event_source_stats_source_minute",
            set_={"dropped": EventSourceStat.__table__.c.dropped + stmt.excluded.dropped,
                  "received": EventSourceStat.__table__.c.received + stmt.excluded.received})
        session.execute(stmt)
        folded += dropped
    session.flush()
    return folded


def evaluate(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> dict[str, int]:
    """Recompute every source's status; return counts per status."""
    now = now or dt.datetime.now(UTC)
    tenant = get_settings(session, org_id)
    fold_receiver_counters(session, org_id, now)
    source_rates = rates(session, org_id, now)
    counts: dict[str, int] = {}
    set_tenant(session, org_id)
    for src in session.execute(select(EventSource).where(EventSource.organization_id == org_id)).scalars():
        r = source_rates.get(src.id, {"parse_error_rate": 0.0, "dropped_1h": 0})
        limit = dt.timedelta(minutes=int(src.expected_interval_minutes or tenant["silent_after_minutes"]))
        if not src.enabled:
            status = "disabled"
        elif src.last_event_at is None:
            status = "never"
        elif now - src.last_event_at > limit:
            status = "silent"
        elif r["parse_error_rate"] > DEGRADED_ERROR_RATE or r["dropped_1h"] > 0:
            status = "degraded"
        else:
            status = "healthy"
        if status == "silent" and src.health_status != "silent":
            src.silent_since = src.last_event_at
            log.warning("event source %s (%s) of %s is silent since %s", src.slug, src.id, org_id,
                        src.last_event_at)
        elif status != "silent":
            src.silent_since = None
        src.health_status = status
        src.health_checked_at = now
        counts[status] = counts.get(status, 0) + 1
    session.flush()
    return counts


def prune_stats(session: Session, org_id: uuid.UUID, now: dt.datetime) -> int:
    set_tenant(session, org_id)
    result = session.execute(delete(EventSourceStat).where(
        EventSourceStat.organization_id == org_id,
        EventSourceStat.minute < now - dt.timedelta(days=STATS_KEEP_DAYS)))
    return result.rowcount or 0
