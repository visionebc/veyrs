"""From engine hits to stored hits, risk observations and alerts.

Per hit, in order:

1. **Exception** (rule-scoped or global, not expired) -> the hit is stored as
   excepted; no risk, no alert. An exception says "this is not a detection".
2. **Continuation** -- an aggregating rule re-matching the same group while
   its previous hit is still inside the window updates that hit (count, last
   time, events) instead of counting it twice; its alert is refreshed, not
   re-raised.
3. **Risk** -- every mapped entity of an RBA type gets a risk observation
   (``events.rba.add_observation``; the RBA layer counts one source once per
   window, so repeated hits do not inflate risk).
4. **Suppression** -> the hit keeps its risk but raises no alert.
5. **Alert** unless the rule is RBA-only, deduplicated by rule + group.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import logging
import re
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import alerts as alerts_mod
from .engine import RBA_ENTITY_TYPES, Hit, Result
from .models import DetectionHit, DetectionRule

log = logging.getLogger("veyrs.detection.runner")
UTC = dt.timezone.utc
_PLACEHOLDER = re.compile(r"\{([A-Za-z0-9_.@\-]+)\}")


@dataclasses.dataclass
class Outcome:
    hits: int = 0
    alerts: int = 0
    suppressed: int = 0
    excepted: int = 0
    continued: int = 0
    observations: int = 0


def render_title(template: str | None, rule_name: str, hit: Hit) -> str:
    values: dict[str, Any] = {**{k: v for k, v in hit.group_values.items()}}
    for e in hit.entities:
        values.setdefault(f"entity.{e['type']}", e["value"])
        if e.get("field"):
            values.setdefault(e["field"], e["value"])
    values.setdefault("value", int(hit.value) if float(hit.value).is_integer() else round(hit.value, 2))
    values.setdefault("count", hit.event_count)
    if template:
        return _PLACEHOLDER.sub(lambda m: str(values.get(m.group(1), "?")), template)[:500]
    who = ", ".join(f"{e['value']}" for e in hit.entities[:3])
    return f"{rule_name}: {who}"[:500] if who else rule_name[:500]


def _open_hit(session: Session, rule: DetectionRule, hit: Hit, since: dt.datetime) -> DetectionHit | None:
    return session.execute(select(DetectionHit).where(
        DetectionHit.organization_id == rule.organization_id, DetectionHit.rule_id == rule.id,
        DetectionHit.group_key == hit.group_key, DetectionHit.last_ts >= since)
        .order_by(DetectionHit.last_ts.desc()).limit(1)).scalar_one_or_none()


def _rba(session: Session, rule: DetectionRule, snap: dict, hit: Hit, now: dt.datetime) -> int:
    from ..events import rba

    n = 0
    evidence = [{"id": e["id"], "ts": e.get("ts")} for e in hit.events[:20] if e.get("id")]
    for e in hit.entities:
        if e.get("type") not in RBA_ENTITY_TYPES:
            continue
        try:
            with session.begin_nested():
                rba.add_observation(
                    session, rule.organization_id, entity_type=e["type"], entity_value=e["value"],
                    score=float(snap.get("risk_score") or rule.risk_score),
                    reason=snap.get("name") or rule.name, source_kind="rule",
                    source_id=f"detection:{rule.key}"[:200],
                    technique_ids=snap.get("technique_ids") or [], evidence=evidence,
                    ts=min(hit.last_ts or now, now))
            n += 1
        except rba.RbaError as exc:
            log.info("rule %s: entity %s=%r not recorded as risk: %s", rule.key, e["type"],
                     e["value"], exc)
    return n


def process(session: Session, rule: DetectionRule, snap: dict, result: Result, *,
            version: int | None, window_end: dt.datetime, now: dt.datetime | None = None) -> Outcome:
    now = now or dt.datetime.now(UTC)
    out = Outcome()
    org_id = rule.organization_id
    aggregating = rule.rule_type in ("vql", "sigma", "statistical") and _aggregating(snap)
    lookback = dt.timedelta(seconds=int(snap.get("lookback_seconds") or rule.lookback_seconds))
    for hit in result.hits:
        out.hits += 1
        facts = alerts_mod.facts_of(hit.entities, hit.group_values, rule__key=rule.key,
                                    severity=snap.get("severity"))
        exc = alerts_mod.find_exception(session, org_id, rule.id, facts, now)
        if exc is not None:
            out.excepted += 1
            session.add(_row(rule, snap, version, hit, now, suppressed_by=f"exception:{exc.id}"))
            continue
        if aggregating:
            prev = _open_hit(session, rule, hit, window_end - lookback)
            if prev is not None and prev.suppressed_by is None:
                prev.value = max(prev.value, hit.value)
                prev.event_count = max(prev.event_count or 0, hit.event_count)
                if hit.last_ts and (prev.last_ts is None or hit.last_ts > prev.last_ts):
                    prev.last_ts = hit.last_ts
                ids = {e["id"] for e in prev.events or []}
                prev.events = (list(prev.events or []) + [e for e in hit.events if e["id"] not in ids])[:50]
                prev.updates = (prev.updates or 0) + 1
                prev.updated_at = now
                out.continued += 1
                if prev.alert_id:
                    alerts_mod.touch(session, prev.alert_id, event_count=hit.event_count, now=now)
                continue
        row = _row(rule, snap, version, hit, now)
        out.observations += _rba(session, rule, snap, hit, now)
        sup = alerts_mod.find_suppression(session, org_id, rule.id, facts, now)
        if sup is not None:
            row.suppressed_by = f"suppression:{sup.id}"
            out.suppressed += 1
        elif not snap.get("rba_only"):
            alert_id, created = alerts_mod.raise_alert(
                session, org_id, source_kind="rule", source_id=str(rule.id),
                title=render_title(snap.get("title_template"), snap.get("name") or rule.name, hit),
                severity=snap.get("severity") or rule.severity, entities=hit.entities,
                evidence={"rule": {"id": str(rule.id), "key": rule.key, "name": snap.get("name"),
                                   "version": version, "type": rule.rule_type},
                          "group": hit.group_values, "value": hit.value,
                          "event_count": hit.event_count, "events": hit.events[:20],
                          "first_ts": _iso(hit.first_ts), "last_ts": _iso(hit.last_ts),
                          "context": hit.context},
                technique_ids=snap.get("technique_ids") or [],
                dedupe_key=f"rule:{rule.id}:{hit.group_key}",
                description=snap.get("description") or "", rule_id=rule.id, rule_version=version,
                dedupe_window_seconds=int(snap.get("dedupe_window_seconds") or 3600),
                event_count=hit.event_count, now=now, check_suppressions=False)
            row.alert_id = alert_id
            if created:
                out.alerts += 1
        session.add(row)
    session.flush()
    return out


def _aggregating(snap: dict) -> bool:
    d = snap.get("definition") or {}
    if snap.get("rule_type") == "statistical":
        return False
    if snap.get("rule_type") == "sigma":
        return bool((d.get("compiled") or {}).get("threshold"))
    return bool(d.get("threshold")) or d.get("result_kind") == "table"


def _row(rule: DetectionRule, snap: dict, version: int | None, hit: Hit, now: dt.datetime,
         suppressed_by: str | None = None) -> DetectionHit:
    return DetectionHit(
        organization_id=rule.organization_id, rule_id=rule.id, rule_key=rule.key,
        rule_type=rule.rule_type, version=version, group_key=hit.group_key,
        group_values={k: (str(v) if v is not None else None) for k, v in hit.group_values.items()},
        entities=hit.entities, value=float(hit.value), event_count=int(hit.event_count),
        first_ts=hit.first_ts, last_ts=hit.last_ts or hit.first_ts, events=hit.events[:50],
        context=_jsonable(hit.context), suppressed_by=suppressed_by, created_at=now, updated_at=now)


def _jsonable(v: Any) -> Any:
    import json

    return json.loads(json.dumps(v, default=str))


def _iso(t: dt.datetime | None) -> str | None:
    return t.isoformat() if t else None


def hit_dict(h: DetectionHit) -> dict:
    return {"id": str(h.id), "rule_id": str(h.rule_id), "rule_key": h.rule_key,
            "rule_type": h.rule_type, "version": h.version, "group_values": h.group_values,
            "entities": h.entities, "value": h.value, "event_count": h.event_count,
            "first_ts": _iso(h.first_ts), "last_ts": _iso(h.last_ts), "events": h.events,
            "context": h.context, "suppressed_by": h.suppressed_by,
            "alert_id": str(h.alert_id) if h.alert_id else None, "updates": h.updates,
            "created_at": _iso(h.created_at)}


__all__ = ["process", "Outcome", "render_title", "hit_dict", "uuid"]
