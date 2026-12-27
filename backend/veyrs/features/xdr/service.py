"""XDR service: chains, detections, unified timelines, settings, connectors."""
from __future__ import annotations

import datetime as dt
import re
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...models.tenancy import Organization
from . import correlate, signals
from .models import XdrChain, XdrDetection, XdrSignal

UTC = dt.timezone.utc
ENTITY_FIELDS = {"user": ("user.name", "user_name"), "host": ("host.name", "host_name"),
                 "ip": ("source.ip", "source_ip")}
SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.@:\-\\$ ]{1,255}$")
SETTINGS_LIMITS = {"window_hours": (1, 72), "min_domains": (2, 4), "lateral_hosts": (2, 50),
                   "lateral_minutes": (5, 720), "auth_failures": (3, 1000), "auth_minutes": (1, 240)}


def get_settings(session: Session, org_id: uuid.UUID) -> dict[str, int]:
    org = session.get(Organization, org_id)
    stored = ((org.settings or {}).get("xdr") or {}) if org else {}
    return {**correlate.DEFAULTS, **{k: int(v) for k, v in stored.items() if k in SETTINGS_LIMITS}}


def put_settings(session: Session, org_id: uuid.UUID, values: dict[str, Any]) -> dict[str, int]:
    for k, v in values.items():
        if k not in SETTINGS_LIMITS:
            raise ValueError(f"unknown setting {k!r}; known: {sorted(SETTINGS_LIMITS)}")
        lo, hi = SETTINGS_LIMITS[k]
        if not isinstance(v, int) or not lo <= v <= hi:
            raise ValueError(f"{k} must be an integer between {lo} and {hi}")
    org = session.get(Organization, org_id)
    merged = {**((org.settings or {}).get("xdr") or {}), **values}
    org.settings = {**(org.settings or {}), "xdr": merged}
    session.flush()
    return get_settings(session, org_id)


def chain_dict(c: XdrChain, *, full: bool = False) -> dict[str, Any]:
    out = {"id": str(c.id), "entity_type": c.entity_type, "entity_value": c.entity_value,
           "entities": list(c.entities or []), "domains": list(c.domains or []), "steps": c.steps,
           "score": c.score, "technique_ids": list(c.technique_ids or []),
           "first_seen": c.first_seen.isoformat(), "last_seen": c.last_seen.isoformat(),
           "status": c.status, "alert_id": c.alert_id,
           "vulnerable_hosts": len({v["asset_id"] for v in c.vulnerabilities or []})}
    if full:
        out["timeline"] = list(c.timeline or [])
        out["vulnerabilities"] = list(c.vulnerabilities or [])
    return out


def list_chains(session: Session, org_id: uuid.UUID, *, since: dt.datetime | None = None,
                status: str | None = None, limit: int = 50) -> list[dict]:
    stmt = select(XdrChain).where(XdrChain.organization_id == org_id)
    if since:
        stmt = stmt.where(XdrChain.last_seen >= since)
    if status:
        stmt = stmt.where(XdrChain.status == status)
    rows = session.execute(stmt.order_by(XdrChain.score.desc(), XdrChain.last_seen.desc())
                           .limit(limit)).scalars()
    return [chain_dict(c) for c in rows]


def detection_dict(d: XdrDetection, *, full: bool = False) -> dict[str, Any]:
    out = {"id": str(d.id), "rule": d.rule, "title": d.title, "severity": d.severity,
           "entity_type": d.entity_type, "entity_value": d.entity_value,
           "domains": list(d.domains or []), "technique_ids": list(d.technique_ids or []),
           "first_seen": d.first_seen.isoformat(), "last_seen": d.last_seen.isoformat(),
           "hits": d.hits, "alert_id": d.alert_id}
    if full:
        out["evidence"] = d.evidence
    return out


def signal_dict(s: XdrSignal) -> dict[str, Any]:
    return {"id": str(s.id), "ts": s.ts.isoformat(), "domain": s.domain, "kind": s.kind,
            "severity": s.severity, "dataset": s.dataset, "user_name": s.user_name,
            "host_name": s.host_name, "source_ip": s.source_ip, "destination_ip": s.destination_ip,
            "technique_ids": list(s.technique_ids or []), "count": s.count, "summary": s.summary,
            "event_id": str(s.event_id) if s.event_id else None,
            "event_ts": s.event_ts.isoformat() if s.event_ts else None}


def timeline(session: Session, org_id: uuid.UUID, entity_type: str, value: str, *,
             hours: int = 24, include_events: bool = True, now: dt.datetime | None = None) -> dict:
    """Every domain's view of one entity, merged into one ordered timeline.

    XDR signals (the notable events) plus the raw events for the entity from
    the event store (VQL), each tagged with its domain. Chains and detections
    that involve the entity are listed alongside.
    """
    if entity_type not in ENTITY_FIELDS:
        raise ValueError(f"entity type must be one of {sorted(ENTITY_FIELDS)}")
    if not SAFE_VALUE.match(value or ""):
        raise ValueError("entity value contains characters that are not allowed")
    now = now or dt.datetime.now(UTC)
    since = now - dt.timedelta(hours=hours)
    vql_field, column = ENTITY_FIELDS[entity_type]
    sig_rows = session.execute(select(XdrSignal).where(
        XdrSignal.organization_id == org_id, XdrSignal.ts >= since,
        getattr(XdrSignal, column) == value).order_by(XdrSignal.ts.desc()).limit(1000)).scalars().all()
    # Newest 1000: a busy host must not lose this week's signals; items are re-sorted below.
    items = [{"ts": s.ts.isoformat(), "source": "signal", "domain": s.domain, "kind": s.kind,
              "severity": s.severity, "summary": s.summary, "dataset": s.dataset,
              "event_id": str(s.event_id) if s.event_id else None} for s in sig_rows]
    seen = {i["event_id"] for i in items if i["event_id"]}
    event_error = None
    if include_events:
        from ..events import vql

        text = (f'{vql_field}="{value}" | fields event.dataset, event.category, event.action, '
                'event.severity, user.name, host.name, source.ip, destination.ip, message | head 500')
        try:
            r = vql.run(session, org_id, text, earliest=since, latest=now, limit=500)
            for row in r.rows:
                rec = dict(zip(r.columns, row))
                if str(rec.get("id")) in seen:
                    continue
                ts = rec.get("ts")
                items.append({"ts": ts.isoformat() if hasattr(ts, "isoformat") else str(ts),
                              "source": "event",
                              "domain": signals.classify(rec.get("event.dataset"), rec.get("event.category")),
                              "kind": rec.get("event.action") or "event",
                              "severity": rec.get("event.severity") or 0,
                              "summary": str(rec.get("message") or rec.get("event.action") or "")[:300],
                              "dataset": rec.get("event.dataset"), "event_id": str(rec.get("id"))})
        except vql.VQLError as exc:
            event_error = exc.as_dict()
    items.sort(key=lambda i: i["ts"])
    key = f"{entity_type}:{value.lower() if entity_type != 'ip' else value}"
    related = [chain_dict(c) for c in session.execute(select(XdrChain).where(
        XdrChain.organization_id == org_id, XdrChain.last_seen >= since)
        .order_by(XdrChain.last_seen.desc()).limit(200)).scalars() if key in (c.entities or [])]
    dets = [detection_dict(d) for d in session.execute(select(XdrDetection).where(
        XdrDetection.organization_id == org_id, XdrDetection.entity_type == entity_type,
        XdrDetection.entity_value == (value.lower() if entity_type == "user" else value),
        XdrDetection.last_seen >= since)).scalars()]
    domains = []
    for i in items:
        if i["domain"] not in domains:
            domains.append(i["domain"])
    return {"entity": {"type": entity_type, "value": value}, "window_hours": hours,
            "domains": domains, "items": items, "chains": related, "detections": dets,
            "event_query_error": event_error}


def prune_signals(session: Session, org_id: uuid.UUID, days: int = 14) -> int:
    from sqlalchemy import delete

    cutoff = dt.datetime.now(UTC) - dt.timedelta(days=days)
    return session.execute(delete(XdrSignal).where(XdrSignal.organization_id == org_id,
                                                   XdrSignal.ts < cutoff)).rowcount or 0
