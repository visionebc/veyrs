"""Risk-based alerting core: risk observations and the decaying entity risk.

Instead of alerting on every rule hit, detection sources attribute *risk* to
an entity (a user, host, address, asset, application, service, indicator or
ATT&CK technique). The entity's risk is the sum of its recent contributions,
each decayed exponentially; crossing the tenant's threshold for that entity
type is what deserves an analyst (the cases module registers for it).

Public API (other modules code against this):

    from veyrs.features.events import rba
    rba.add_observation(session, org_id, entity_type="user", entity_value="alice",
                        score=40, reason="Impossible travel", source_kind="ueba",
                        source_id="model:travel", technique_ids=["T1078"],
                        evidence=[{"id": event_id, "ts": event_ts}])
    @rba.on_threshold
    def open_case(session, org_id, entity, previous_score): ...
    rba.recompute_entity(session, org_id, "user", "alice")
    rba.ranking(session, org_id, entity_type=None, q=None, limit=50)
    rba.entity_detail(session, org_id, "user", "alice")

The caller commits. Scoring (all per tenant, ``event_settings``):

* ``contribution = score * 0.5 ** (age_hours / rba_half_life_hours)``
  (default half-life 24 h); observations older than 10 half-lives no longer
  count.
* **Each contributing source counts once per window**: observations of the
  same ``(source_kind, source_id)`` falling into the same
  ``rba_window_hours`` bucket (default 24 h) count once, with their highest
  score - a rule that fires 500 times in an hour is one contribution, not 500.
* ``threshold`` per entity type (``rba_thresholds``). Crossing it upward sets
  ``above_threshold`` / ``crossed_at`` and calls every ``on_threshold``
  callback once; dropping back below re-arms it.

Entity values are canonicalised: IPs to their compressed form, techniques to
upper case, everything else trimmed and lower-cased (user names, host names
and indicators are case-insensitive in practice; ``ALICE`` and ``alice`` must
not split one user's risk in two).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import math
import uuid
from typing import Callable, Iterable

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ...db import set_tenant
from .models import EntityRisk, RiskObservation
from .service import ENTITY_TYPES, get_settings

log = logging.getLogger("veyrs.events.rba")
UTC = dt.timezone.utc
SOURCE_KINDS = ("rule", "detection", "ueba", "sentinel", "tip", "hunt", "xdr", "analyst",
                "external", "events")
MAX_SCORE = 1000.0
HALF_LIVES_KEPT = 10
MAX_CONTRIBUTIONS_STORED = 50

ThresholdCallback = Callable[[Session, uuid.UUID, EntityRisk, float], None]
_callbacks: list[ThresholdCallback] = []


class RbaError(ValueError):
    pass


def on_threshold(fn: ThresholdCallback) -> ThresholdCallback:
    """Register ``fn(session, org_id, entity_risk, previous_score)`` (decorator-friendly)."""
    if fn not in _callbacks:
        _callbacks.append(fn)
    return fn


def remove_threshold_callback(fn: ThresholdCallback) -> None:
    while fn in _callbacks:
        _callbacks.remove(fn)


def canonical(entity_type: str, value: str) -> str:
    if entity_type not in ENTITY_TYPES:
        raise RbaError(f"entity_type must be one of {', '.join(ENTITY_TYPES)}")
    v = str(value or "").strip()
    if not v:
        raise RbaError("entity_value is empty")
    if len(v) > 400:
        raise RbaError("entity_value is longer than 400 characters")
    if entity_type == "ip":
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            raise RbaError(f"{v!r} is not an IP address") from None
    if entity_type == "technique":
        return v.upper()
    return v.lower()


def _aware(ts: dt.datetime | None) -> dt.datetime:
    if ts is None:
        return dt.datetime.now(UTC)
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def add_observation(session: Session, org_id: uuid.UUID, *, entity_type: str, entity_value: str,
                    score: float, reason: str, source_kind: str, source_id: str,
                    technique_ids: Iterable[str] = (), evidence: Iterable[dict] = (),
                    ts: dt.datetime | None = None, recompute: bool = True) -> RiskObservation:
    """Record one observation (and, by default, recompute that entity). Caller commits."""
    if source_kind not in SOURCE_KINDS:
        raise RbaError(f"source_kind must be one of {', '.join(SOURCE_KINDS)}")
    if not source_id or len(str(source_id)) > 200:
        raise RbaError("source_id is required (max 200 characters)")
    try:
        score = float(score)
    except (TypeError, ValueError):
        raise RbaError("score must be a number") from None
    if not (0 < score <= MAX_SCORE) or math.isnan(score):
        raise RbaError(f"score must be in (0, {MAX_SCORE:g}]")
    if not reason or not str(reason).strip():
        raise RbaError("reason is required")
    value = canonical(entity_type, entity_value)
    techniques = sorted({str(t).strip().upper() for t in technique_ids if str(t).strip()})[:32]
    refs = []
    for e in list(evidence)[:100]:
        if not isinstance(e, dict) or not e.get("id"):
            continue
        ets = e.get("ts")
        refs.append({"id": str(e["id"]),
                     "ts": ets.isoformat() if isinstance(ets, dt.datetime) else (str(ets) if ets else None)})
    set_tenant(session, org_id)
    obs = RiskObservation(organization_id=org_id, ts=_aware(ts), entity_type=entity_type,
                          entity_value=value, score=score, reason=str(reason).strip()[:2000],
                          source_kind=source_kind, source_id=str(source_id), technique_ids=techniques,
                          evidence=refs)
    session.add(obs)
    session.flush()
    if recompute:
        recompute_entity(session, org_id, entity_type, value)
    return obs


def contributions(observations: list[RiskObservation], now: dt.datetime, half_life_hours: float,
                  window_hours: float) -> tuple[float, list[dict]]:
    """(score, explanation) for one entity's observations. Pure."""
    best: dict[tuple, RiskObservation] = {}
    window_s = max(1.0, window_hours * 3600.0)
    for o in observations:
        ts = _aware(o.ts)
        if ts > now:
            ts = now
        bucket = math.floor(ts.timestamp() / window_s)
        key = (o.source_kind, o.source_id, bucket)
        cur = best.get(key)
        if cur is None or o.score > cur.score or (o.score == cur.score and _aware(o.ts) > _aware(cur.ts)):
            best[key] = o
    out = []
    total = 0.0
    for (kind, sid, bucket), o in best.items():
        age_h = max(0.0, (now - _aware(o.ts)).total_seconds() / 3600.0)
        decayed = o.score * (0.5 ** (age_h / half_life_hours))
        total += decayed
        out.append({
            "source_kind": kind, "source_id": sid, "score": round(o.score, 3),
            "contribution": round(decayed, 3), "ts": _aware(o.ts).isoformat(),
            "window_start": dt.datetime.fromtimestamp(bucket * window_s, UTC).isoformat(),
            "reason": o.reason, "technique_ids": list(o.technique_ids or []),
            "observation_id": str(o.id),
        })
    out.sort(key=lambda c: -c["contribution"])
    return round(total, 3), out


def _lookback(half_life_hours: float, window_hours: float) -> dt.timedelta:
    return dt.timedelta(hours=max(window_hours, half_life_hours * HALF_LIVES_KEPT))


def recompute_entity(session: Session, org_id: uuid.UUID, entity_type: str, entity_value: str,
                     now: dt.datetime | None = None) -> EntityRisk | None:
    now = _aware(now)
    value = canonical(entity_type, entity_value)
    cfg = get_settings(session, org_id)
    half_life = float(cfg["rba_half_life_hours"])
    window = float(cfg["rba_window_hours"])
    threshold = float(cfg["rba_thresholds"].get(entity_type, 100.0))
    set_tenant(session, org_id)
    obs = list(session.execute(select(RiskObservation).where(
        RiskObservation.organization_id == org_id, RiskObservation.entity_type == entity_type,
        RiskObservation.entity_value == value,
        RiskObservation.ts >= now - _lookback(half_life, window))).scalars())
    score, contrib = contributions(obs, now, half_life, window)
    current = session.execute(select(EntityRisk).where(
        EntityRisk.organization_id == org_id, EntityRisk.entity_type == entity_type,
        EntityRisk.entity_value == value)).scalar_one_or_none()
    if not obs and current is None:
        return None
    previous = current.score if current else 0.0
    was_above = bool(current.above_threshold) if current else False
    is_above = score >= threshold
    techniques = sorted({t for o in obs for t in (o.technique_ids or [])})[:64]
    values = dict(
        score=score, threshold=threshold, above_threshold=is_above,
        observation_count=len(obs), source_count=len({(c["source_kind"], c["source_id"]) for c in contrib}),
        last_observation_at=max((_aware(o.ts) for o in obs), default=None),
        technique_ids=techniques, contributions=contrib[:MAX_CONTRIBUTIONS_STORED], computed_at=now)
    if is_above and not was_above:
        values["crossed_at"] = now
    stmt = pg_insert(EntityRisk).values(id=uuid.uuid4(), organization_id=org_id,
                                        entity_type=entity_type, entity_value=value, **values)
    stmt = stmt.on_conflict_do_update(constraint="uq_entity_risk_entity", set_=values)
    session.execute(stmt)
    session.flush()
    entity = session.execute(select(EntityRisk).where(
        EntityRisk.organization_id == org_id, EntityRisk.entity_type == entity_type,
        EntityRisk.entity_value == value).execution_options(populate_existing=True)).scalar_one()
    if is_above and not was_above:
        for fn in list(_callbacks):
            try:
                with session.begin_nested():
                    fn(session, org_id, entity, previous)
            except Exception:  # noqa: BLE001 - a consumer's bug must not lose the observation
                log.exception("RBA threshold callback %s failed", getattr(fn, "__qualname__", fn))
    return entity


def recompute_all(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> int:
    """Decay job body for one tenant: recompute every entity with live risk."""
    now = _aware(now)
    cfg = get_settings(session, org_id, fresh=True)
    since = now - _lookback(float(cfg["rba_half_life_hours"]), float(cfg["rba_window_hours"]))
    set_tenant(session, org_id)
    keys = set(session.execute(select(RiskObservation.entity_type, RiskObservation.entity_value)
                               .where(RiskObservation.organization_id == org_id,
                                      RiskObservation.ts >= since).distinct()).all())
    keys |= set(session.execute(select(EntityRisk.entity_type, EntityRisk.entity_value)
                                .where(EntityRisk.organization_id == org_id)).all())
    n = 0
    for entity_type, value in sorted(keys):
        recompute_entity(session, org_id, entity_type, value, now)
        n += 1
    # Entities with nothing left to explain are removed; their observations stay
    # (they are the audit of why an entity was ever risky) until their retention.
    session.execute(delete(EntityRisk).where(
        EntityRisk.organization_id == org_id, EntityRisk.observation_count == 0))
    session.flush()
    return n


def entity_as_dict(e: EntityRisk) -> dict:
    return {"entity_type": e.entity_type, "entity_value": e.entity_value,
            "score": round(e.score, 3), "threshold": e.threshold, "above_threshold": e.above_threshold,
            "crossed_at": e.crossed_at.isoformat() if e.crossed_at else None,
            "observation_count": e.observation_count, "source_count": e.source_count,
            "last_observation_at": e.last_observation_at.isoformat() if e.last_observation_at else None,
            "technique_ids": list(e.technique_ids or []),
            "computed_at": e.computed_at.isoformat() if e.computed_at else None}


def observation_as_dict(o: RiskObservation) -> dict:
    return {"id": str(o.id), "ts": _aware(o.ts).isoformat(), "entity_type": o.entity_type,
            "entity_value": o.entity_value, "score": o.score, "reason": o.reason,
            "source_kind": o.source_kind, "source_id": o.source_id,
            "technique_ids": list(o.technique_ids or []), "evidence": list(o.evidence or [])}


def ranking(session: Session, org_id: uuid.UUID, *, entity_type: str | None = None,
            q: str | None = None, limit: int = 50, above_only: bool = False) -> list[EntityRisk]:
    set_tenant(session, org_id)
    stmt = select(EntityRisk).where(EntityRisk.organization_id == org_id)
    if entity_type:
        stmt = stmt.where(EntityRisk.entity_type == entity_type)
    if q:
        stmt = stmt.where(EntityRisk.entity_value.ilike(
            "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"))
    if above_only:
        stmt = stmt.where(EntityRisk.above_threshold.is_(True))
    return list(session.execute(stmt.order_by(EntityRisk.score.desc(), EntityRisk.entity_value)
                                .limit(max(1, min(limit, 500)))).scalars())


def observations(session: Session, org_id: uuid.UUID, *, entity_type: str | None = None,
                 entity_value: str | None = None, source_kind: str | None = None,
                 limit: int = 100) -> list[RiskObservation]:
    set_tenant(session, org_id)
    stmt = select(RiskObservation).where(RiskObservation.organization_id == org_id)
    if entity_type:
        stmt = stmt.where(RiskObservation.entity_type == entity_type)
        if entity_value:
            stmt = stmt.where(RiskObservation.entity_value == canonical(entity_type, entity_value))
    if source_kind:
        stmt = stmt.where(RiskObservation.source_kind == source_kind)
    return list(session.execute(stmt.order_by(RiskObservation.ts.desc())
                                .limit(max(1, min(limit, 1000)))).scalars())


def entity_detail(session: Session, org_id: uuid.UUID, entity_type: str, entity_value: str,
                  now: dt.datetime | None = None) -> dict | None:
    """The entity, its full (not truncated) contribution list and recent observations."""
    now = _aware(now)
    value = canonical(entity_type, entity_value)
    set_tenant(session, org_id)
    entity = session.execute(select(EntityRisk).where(
        EntityRisk.organization_id == org_id, EntityRisk.entity_type == entity_type,
        EntityRisk.entity_value == value)).scalar_one_or_none()
    cfg = get_settings(session, org_id)
    half_life, window = float(cfg["rba_half_life_hours"]), float(cfg["rba_window_hours"])
    obs = list(session.execute(select(RiskObservation).where(
        RiskObservation.organization_id == org_id, RiskObservation.entity_type == entity_type,
        RiskObservation.entity_value == value,
        RiskObservation.ts >= now - _lookback(half_life, window))
        .order_by(RiskObservation.ts.desc())).scalars())
    if entity is None and not obs:
        return None
    score, contrib = contributions(obs, now, half_life, window)
    out_entity = entity_as_dict(entity) if entity else {
        "entity_type": entity_type, "entity_value": value, "score": score,
        "threshold": float(cfg["rba_thresholds"].get(entity_type, 100.0)),
        "above_threshold": False, "crossed_at": None, "observation_count": len(obs),
        "source_count": len({(c["source_kind"], c["source_id"]) for c in contrib}),
        "last_observation_at": None, "technique_ids": [], "computed_at": None}
    out_entity["score_now"] = score
    return {"entity": out_entity, "contributions": contrib,
            "observations": [observation_as_dict(o) for o in obs[:200]],
            "half_life_hours": half_life, "window_hours": window}


__all__ = ["add_observation", "on_threshold", "remove_threshold_callback", "recompute_entity",
           "recompute_all", "ranking", "observations", "entity_detail", "contributions",
           "canonical", "entity_as_dict", "observation_as_dict", "SOURCE_KINDS", "ENTITY_TYPES",
           "RbaError"]
