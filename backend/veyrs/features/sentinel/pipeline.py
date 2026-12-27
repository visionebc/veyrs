"""The fast path, end to end - one sweep per tenant (SATOM port).

    read new WAF events -> normalize -> enrich -> route to incident (absorb) ->
    correlate 5 layers -> baseline -> score -> evidence -> proposal

then, separately and optionally, the AI explanation (slow path).

Contracts kept from SATOM: a sweep that RAN is ok even when a read failed
(failures ride in the result); the AI stage cannot fail the sweep; a flood
cannot turn one sweep into an unbounded job (bounded reads and re-scores).
"""
from __future__ import annotations

import datetime as dt
import logging
import time
import uuid

from sqlalchemy import select

from ...db import SessionLocal, set_tenant
from . import actions, ai, baseline, correlate, incident, metrics, sources
from . import config as cfgmod
from .models import (
    SentinelAction, SentinelDevice, SentinelEvidence, SentinelIncident, SentinelMetricQuery,
)

log = logging.getLogger("veyrs.sentinel.pipeline")
UTC = dt.timezone.utc


def _devices(session, org_id: uuid.UUID) -> dict:  # noqa: ANN001
    return {d.observer_name: d for d in session.execute(select(SentinelDevice).where(
        SentinelDevice.organization_id == org_id)).scalars()}


def ingest_new(session, org_id: uuid.UUID, cfg: dict) -> dict:  # noqa: ANN001
    row = cfgmod.ensure_row(session, org_id)
    ok, events, cursor, ids, err = sources.new_waf_events(
        org_id, row.sweep_cursor, list(row.sweep_cursor_ids or []), int(cfg["ingest_limit"]))
    out = {"read_ok": ok, "read": len(events), "absorbed": 0, "below_floor": 0, "error": err}
    if not ok:
        return out
    devices = _devices(session, org_id)
    for ev in events:
        inc = incident.ingest_event(session, org_id, ev, cfg, devices.get(ev.equipment))
        if inc is None:
            out["below_floor"] += 1
        else:
            out["absorbed"] += 1
    row.sweep_cursor, row.sweep_cursor_ids = cursor, ids
    session.commit()
    return out


def score_open(session, org_id: uuid.UUID, cfg: dict, max_incidents: int = 50) -> list:  # noqa: ANN001
    rows = list(session.execute(select(SentinelIncident).where(
        SentinelIncident.organization_id == org_id,
        SentinelIncident.status.in_(SentinelIncident.LIVE))
        .order_by(SentinelIncident.last_seen.desc()).limit(max_incidents)).scalars())
    client = metrics.client_for(session, org_id, cfg)
    out = []
    from . import service

    for inc in rows:
        try:
            incident.rescore(session, org_id, inc, cfg, client=client)
            inc.similar = incident.similar(session, org_id, inc)
            choice = actions.recommend(inc)
            inc.recommendation = choice
            service._audit(session, org_id, "sentinel.incident.scored", "sentinel_incident",
                           inc.id, inc.ref, {"score": inc.score, "band": inc.band,
                                             "factors": inc.score_factors,
                                             "layers_unknown": inc.layers_unknown,
                                             "recommendation": choice},
                           correlation_id=inc.ref)
            if choice in actions.CATALOG:
                target = actions.target_for(inc, choice)
                if target:
                    service.propose(session, org_id, action_type=choice, incident=inc,
                                    target=target, by="policy_engine", autoqueue=True,
                                    reason=f"score {inc.score} -> band {inc.band}")
            session.commit()
            out.append({"ref": inc.ref, "score": inc.score, "band": inc.band,
                        "recommend": choice, "status": "ok"})
        except Exception as exc:  # noqa: BLE001 - one incident never stops the sweep
            session.rollback()
            log.exception("sentinel rescore failed for %s", inc.ref)
            out.append({"ref": inc.ref, "status": "error", "detail": f"{type(exc).__name__}"})
    return out


def reason_open(session, org_id: uuid.UUID, cfg: dict, max_incidents: int = 10) -> list:  # noqa: ANN001
    if not cfg.get("ai_enabled"):
        return []
    rows = list(session.execute(select(SentinelIncident).where(
        SentinelIncident.organization_id == org_id,
        SentinelIncident.status.in_(SentinelIncident.LIVE),
        SentinelIncident.score >= int(cfg["ai_min_score"]))
        .order_by(SentinelIncident.score.desc()).limit(max_incidents)).scalars())
    out = []
    for inc in rows:
        existing = inc.ai or {}
        if existing.get("ok") and existing.get("scored_at") == inc.score:
            continue
        try:
            evidence = list(session.execute(select(SentinelEvidence).where(
                SentinelEvidence.organization_id == org_id,
                SentinelEvidence.incident_id == inc.id)).scalars())
            opinion = ai.explain(session, org_id, inc, evidence)
            opinion["scored_at"] = inc.score
            inc.ai = opinion
            incident.timeline_add(session, inc, "decision", "AI explanation: "
                                  + (opinion.get("assessment") or opinion.get("error") or "none"))
            session.commit()
            out.append({"ref": inc.ref, "ok": opinion.get("ok")})
        except Exception as exc:  # noqa: BLE001 - the slow path never fails the sweep
            session.rollback()
            out.append({"ref": inc.ref, "ok": False, "error": f"{type(exc).__name__}"})
    return out


def expire_proposals(session, org_id: uuid.UUID) -> int:  # noqa: ANN001
    """Proposals nobody acted on before their TTL. APPLIED actions are NOT touched
    here: their expiry is a device rollback, done by the responder only."""
    now = dt.datetime.now(UTC)
    rows = list(session.execute(select(SentinelAction).where(
        SentinelAction.organization_id == org_id, SentinelAction.expires_at.is_not(None),
        SentinelAction.expires_at <= now,
        SentinelAction.status.in_([SentinelAction.STATUS_PROPOSED,
                                   SentinelAction.STATUS_APPROVED]))).scalars())
    for a in rows:
        a.status = SentinelAction.STATUS_EXPIRED
        a.detail = (a.detail or "") + " | proposal TTL expired before execution"
    session.commit()
    return len(rows)


def sweep_tenant(org_id: uuid.UUID) -> dict:
    started = time.monotonic()
    with SessionLocal() as session:
        set_tenant(session, org_id)
        cfg = cfgmod.values(session, org_id)
        if not cfg["enabled"]:
            return {"ok": True, "skipped": True}
        actions.ensure_policies(session, org_id)
        session.commit()
        ingest = ingest_new(session, org_id, cfg)
        scored = score_open(session, org_id, cfg)
        reasoned = reason_open(session, org_id, cfg)
        expired = expire_proposals(session, org_id)
        result = {"ok": True, "skipped": False, "ingest": ingest, "scored": len(scored),
                  "errors": sum(1 for s in scored if s["status"] == "error"),
                  "reasoned": len(reasoned), "expired_proposals": expired,
                  "ms": int((time.monotonic() - started) * 1000)}
        row = cfgmod.ensure_row(session, org_id)
        row.last_sweep_at = dt.datetime.now(UTC)
        row.last_sweep = result
        session.commit()
        return result


def organization_ids() -> list[uuid.UUID]:
    from ..events.service import organization_ids as orgs

    with SessionLocal() as session:
        return orgs(session)


def sweep_all() -> str:
    done = errors = incidents = 0
    for org_id in organization_ids():
        try:
            r = sweep_tenant(org_id)
            done += 0 if r.get("skipped") else 1
            incidents += int(r.get("scored") or 0)
        except Exception:  # noqa: BLE001 - one tenant never stops the others
            errors += 1
            log.exception("sentinel sweep failed for tenant %s", org_id)
    return f"{done} tenant(s) swept, {incidents} incident(s) scored, {errors} error(s)"


# ---------------------------------------------------------------------------
# baseline recompute (nightly; reads the metrics endpoint and the event store)
# ---------------------------------------------------------------------------
def _frozen(session, org_id: uuid.UUID, when: dt.datetime, *, asset_id=None,  # noqa: ANN001
            host=None, windows=None) -> bool:  # noqa: ANN001
    from ..events import maintenance

    return maintenance.in_maintenance(session, org_id, at=when, asset_id=asset_id, host=host,
                                      cached=windows)


def recompute_tenant(org_id: uuid.UUID) -> dict:
    from ..events import maintenance

    out = {"series": 0, "buckets": 0, "dropped_in_maintenance": 0, "errors": []}
    with SessionLocal() as session:
        set_tenant(session, org_id)
        cfg = cfgmod.values(session, org_id)
        if not cfg["enabled"]:
            return out
        end = dt.datetime.now(UTC)
        start = end - dt.timedelta(days=int(cfg["baseline_days"]))
        min_n = int(cfg["baseline_min_samples"])
        windows = maintenance.windows(session, org_id)
        client = metrics.client_for(session, org_id, cfg)
        queries = list(session.execute(select(SentinelMetricQuery).where(
            SentinelMetricQuery.organization_id == org_id,
            SentinelMetricQuery.enabled.is_(True))).scalars())
        for q in queries:
            if not client.configured:
                break
            payload = client.query_range(q.query, start, end, step="5m")
            if (payload or {}).get("status") != "success":
                out["errors"].append(f"{q.label}: {(payload or {}).get('error') or 'no data'}"[:200])
                continue
            samples = []
            for ts, val in metrics.points(payload):
                when = dt.datetime.fromtimestamp(ts, tz=UTC)
                if _frozen(session, org_id, when, asset_id=str(q.asset_id), windows=windows):
                    out["dropped_in_maintenance"] += 1
                    continue
                samples.append((when, val))
            if samples:
                out["buckets"] += baseline.recompute(session, org_id, f"q:{q.id}", samples,
                                                     min_samples=min_n)
                out["series"] += 1
        for dev in _devices(session, org_id).values():
            ok, pts, err = sources.request_series(org_id, dev.observer_name, start, end)
            if not ok:
                out["errors"].append(f"{dev.name}: {err}"[:200])
                continue
            samples = []
            for ts, val in pts:
                when = dt.datetime.fromtimestamp(ts, tz=UTC)
                if _frozen(session, org_id, when, host=dev.observer_name,
                           asset_id=str(dev.asset_id) if dev.asset_id else None, windows=windows):
                    out["dropped_in_maintenance"] += 1
                    continue
                samples.append((when, val))
            if samples:
                out["buckets"] += baseline.recompute(
                    session, org_id, correlate.events_series_key(dev.observer_name), samples,
                    min_samples=min_n)
                out["series"] += 1
        session.commit()
    return out


def recompute_all() -> str:
    series = buckets = 0
    for org_id in organization_ids():
        try:
            r = recompute_tenant(org_id)
            series += r["series"]
            buckets += r["buckets"]
        except Exception:  # noqa: BLE001
            log.exception("sentinel baseline recompute failed for %s", org_id)
    return f"{series} series, {buckets} bucket(s) recomputed"
