"""TIP periodic jobs (ModuleSpec.jobs; run by `veyrs jobs run-due` while the module is on)."""
from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import delete, select, text

from ...db import SessionLocal, set_tenant
from ...models.tenancy import Organization
from . import feeds
from .models import TipFeedRun, TipSighting
from .settings import get_settings, invalidate

log = logging.getLogger("veyrs.tip.jobs")
UTC = dt.timezone.utc
RUN_RETENTION_DAYS = 90


def organization_ids(session) -> list:  # noqa: ANN001
    return list(session.execute(select(Organization.id).where(Organization.is_active.is_(True))
                                .order_by(Organization.id)).scalars())


def sync_feeds() -> str:
    now = dt.datetime.now(UTC)
    ok = failed = 0
    with SessionLocal() as session:
        work = [(org, fid) for org in organization_ids(session) for fid in feeds.due_feeds(session, org, now)]
        session.commit()
    for org, fid in work:
        try:
            run = feeds.sync_feed(org, fid, trigger="schedule")
        except Exception:  # noqa: BLE001 - one tenant's feed never stops the others
            log.exception("feed %s of %s failed", fid, org)
            failed += 1
            continue
        if run["status"] == "failed":
            failed += 1
        else:
            ok += 1
    return f"{len(work)} feed(s) due: {ok} synchronised, {failed} failed"


_EXPIRE = text("""
UPDATE tip_indicators SET expired_at = :now, updated_at = :now
 WHERE organization_id = :org AND NOT revoked AND expired_at IS NULL
   AND valid_until IS NOT NULL AND valid_until <= :now
""")
_DECAY = text("""
UPDATE tip_indicators
   SET confidence = new.c, decayed_at = :now, updated_at = :now
  FROM (SELECT id, CAST(round(base_confidence * power(0.5,
               GREATEST(0, EXTRACT(EPOCH FROM (CAST(:now AS timestamptz)
                      - COALESCE(last_seen_at, valid_from))) / 86400.0) / :half)) AS smallint) AS c
          FROM tip_indicators
         WHERE organization_id = :org AND type = :type AND NOT revoked
           AND (valid_until IS NULL OR valid_until > :now)) AS new
 WHERE tip_indicators.id = new.id AND tip_indicators.organization_id = :org
   AND tip_indicators.confidence <> new.c
""")


def lifecycle_for(session, org_id, now: dt.datetime) -> dict:  # noqa: ANN001
    invalidate(org_id)
    cfg = get_settings(session, org_id, fresh=True)
    set_tenant(session, org_id)
    expired = session.execute(_EXPIRE, {"now": now, "org": org_id}).rowcount or 0
    decayed = 0
    for type_, half in cfg["decay_half_life_days"].items():
        if half and float(half) > 0:
            decayed += session.execute(_DECAY, {"now": now, "org": org_id, "type": type_,
                                                "half": float(half)}).rowcount or 0
    pruned = session.execute(delete(TipSighting).where(
        TipSighting.organization_id == org_id,
        TipSighting.last_seen < now - dt.timedelta(days=int(cfg["sighting_retention_days"])))).rowcount or 0
    session.execute(delete(TipFeedRun).where(
        TipFeedRun.organization_id == org_id,
        TipFeedRun.started_at < now - dt.timedelta(days=RUN_RETENTION_DAYS)))
    return {"expired": expired, "decayed": decayed, "sightings_pruned": pruned}


def lifecycle(now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(UTC)
    total = {"expired": 0, "decayed": 0, "sightings_pruned": 0}
    with SessionLocal() as session:
        for org in organization_ids(session):
            for k, v in lifecycle_for(session, org, now).items():
                total[k] += v
            session.commit()
    return (f"{total['expired']} indicator(s) expired, {total['decayed']} confidence(s) decayed, "
            f"{total['sightings_pruned']} old sighting(s) pruned")
