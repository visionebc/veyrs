"""Alerts: raising (with deduplication and storm aggregation), suppressions,
exceptions, triage.

``raise_alert`` is the contract other modules use (through ``service``). A
raise with a ``dedupe_key`` that matches an open alert last seen inside the
dedupe window does not create a second alert: the existing one is updated
(``occurrence_count``, ``event_count``, ``last_seen_at``, merged entities,
highest severity, the latest occurrences). That is the storm aggregation: a
rule firing every minute for an hour is one alert with a count, not sixty.

Listeners (``on_alert``) are called after an alert is created; the cases
module registers the automatic alert -> case grouping there.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import re
import uuid
from typing import Any, Callable, Iterable

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from ...db import set_tenant
from .models import ALERT_STATUSES, RESOLUTIONS, SEVERITIES, Alert, AlertEvent, RuleException, Suppression

log = logging.getLogger("veyrs.detection.alerts")
UTC = dt.timezone.utc
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
OPEN_STATUSES = ("new", "acknowledged", "investigating", "escalated")
TRANSITIONS: dict[str, set[str]] = {
    "new": {"acknowledged", "investigating", "escalated", "resolved", "closed"},
    "acknowledged": {"investigating", "escalated", "resolved", "closed"},
    "investigating": {"acknowledged", "escalated", "resolved", "closed"},
    "escalated": {"investigating", "resolved", "closed"},
    "resolved": {"closed", "investigating"},
    "closed": {"investigating"},
}
MAX_ENTITIES = 50
MAX_OCCURRENCES = 20
_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")
COND_OPS = ("equals", "not_equals", "contains", "prefix", "suffix", "cidr", "in")

AlertListener = Callable[[Session, uuid.UUID, Alert], None]
_listeners: list[AlertListener] = []


class AlertError(ValueError):
    pass


def on_alert(fn: AlertListener) -> AlertListener:
    """Register ``fn(session, org_id, alert)``, called once per created alert."""
    if fn not in _listeners:
        _listeners.append(fn)
    return fn


def remove_listener(fn: AlertListener) -> None:
    while fn in _listeners:
        _listeners.remove(fn)


# --------------------------------------------------------------------------
# matching conditions (suppressions and exceptions)
# --------------------------------------------------------------------------
def facts_of(entities: Iterable[dict], group: dict | None = None, **extra: Any) -> dict[str, list[str]]:
    facts: dict[str, list[str]] = {}

    def add(k: str, v: Any) -> None:
        if v is None or v == "":
            return
        for x in (v if isinstance(v, list) else [v]):
            if x not in (None, ""):
                facts.setdefault(k, []).append(str(x))

    for e in entities or []:
        add(f"entity.{e.get('type')}", e.get("value"))
        if e.get("field"):
            add(str(e["field"]), e.get("value"))
    for k, v in (group or {}).items():
        add(k, v)
    for k, v in extra.items():
        add(k.replace("__", "."), v)
    return facts


def validate_conditions(conds: Any) -> list[dict]:
    if not isinstance(conds, list) or not conds:
        raise AlertError("at least one condition is needed (field, op, value)")
    out = []
    for c in conds[:20]:
        if not isinstance(c, dict):
            raise AlertError("a condition is {field, op, value}")
        field = str(c.get("field") or "").strip()
        op = str(c.get("op") or "equals").strip()
        value = c.get("value")
        if not field or len(field) > 120 or not re.match(r"^[A-Za-z0-9_.@\-]+$", field):
            raise AlertError("condition field must be a field name such as host.name or entity.user")
        if op not in COND_OPS:
            raise AlertError(f"condition op must be one of {', '.join(COND_OPS)}")
        if op == "in":
            if not isinstance(value, list) or not value:
                raise AlertError("'in' needs a list of values")
            value = [str(v) for v in value][:500]
        else:
            if value is None or str(value) == "":
                raise AlertError("a condition needs a value")
            value = str(value)[:500]
            if op == "cidr":
                try:
                    value = str(ipaddress.ip_network(value, strict=False))
                except ValueError:
                    raise AlertError(f"{value!r} is not a CIDR") from None
        out.append({"field": field, "op": op, "value": value})
    return out


def _one(op: str, want: Any, have: str) -> bool:
    h = have.lower()
    if op == "equals":
        return h == str(want).lower()
    if op == "not_equals":
        return h != str(want).lower()
    if op == "contains":
        return str(want).lower() in h
    if op == "prefix":
        return h.startswith(str(want).lower())
    if op == "suffix":
        return h.endswith(str(want).lower())
    if op == "in":
        return h in {str(w).lower() for w in want}
    if op == "cidr":
        try:
            return ipaddress.ip_address(have.strip()) in ipaddress.ip_network(want, strict=False)
        except ValueError:
            return False
    return False


def conditions_match(conds: list[dict], facts: dict[str, list[str]]) -> bool:
    for c in conds or []:
        values = facts.get(c["field"]) or []
        if c["op"] == "not_equals":
            if any(not _one("not_equals", c["value"], v) for v in values):
                return False
            continue
        if not any(_one(c["op"], c["value"], v) for v in values):
            return False
    return bool(conds)


def find_suppression(session: Session, org_id: uuid.UUID, rule_id: uuid.UUID | None,
                     facts: dict, now: dt.datetime) -> Suppression | None:
    rows = session.execute(select(Suppression).where(
        Suppression.organization_id == org_id, Suppression.enabled.is_(True),
        (Suppression.rule_id.is_(None)) | (Suppression.rule_id == rule_id) if rule_id
        else Suppression.rule_id.is_(None))).scalars().all()
    for s in rows:
        if s.starts_at and now < s.starts_at:
            continue
        if s.ends_at and now >= s.ends_at:
            continue
        if conditions_match(s.conditions, facts):
            s.hit_count = (s.hit_count or 0) + 1
            s.last_hit_at = now
            return s
    return None


def find_exception(session: Session, org_id: uuid.UUID, rule_id: uuid.UUID, facts: dict,
                   now: dt.datetime) -> RuleException | None:
    rows = session.execute(select(RuleException).where(
        RuleException.organization_id == org_id, RuleException.expires_at > now,
        (RuleException.rule_id.is_(None)) | (RuleException.rule_id == rule_id))).scalars().all()
    for x in rows:
        if conditions_match(x.conditions, facts):
            x.hit_count = (x.hit_count or 0) + 1
            x.last_hit_at = now
            return x
    return None


# --------------------------------------------------------------------------
# raising
# --------------------------------------------------------------------------
def _clean_entities(entities: Iterable[dict]) -> list[dict]:
    out, seen = [], set()
    for e in entities or []:
        if not isinstance(e, dict):
            continue
        t, v = str(e.get("type") or "").strip().lower(), str(e.get("value") or "").strip()
        if not t or not v or len(t) > 30:
            continue
        key = (t, v.lower())
        if key in seen:
            continue
        seen.add(key)
        item = {"type": t, "value": v[:400]}
        if e.get("field"):
            item["field"] = str(e["field"])[:120]
        out.append(item)
    return out[:MAX_ENTITIES]


def _next_number(session: Session, org_id: uuid.UUID) -> int:
    session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"),
                    {"k": f"veyrs-alert-number:{org_id}"})
    current = session.execute(select(func.max(Alert.number)).where(
        Alert.organization_id == org_id)).scalar()
    return int(current or 0) + 1


def raise_alert(session: Session, org_id: uuid.UUID, *, source_kind: str, source_id: str,
                title: str, severity: str, entities: list[dict], evidence: dict,
                technique_ids: Iterable[str] = (), dedupe_key: str | None = None,
                description: str = "", rule_id: uuid.UUID | None = None,
                rule_version: int | None = None, dedupe_window_seconds: int | None = None,
                event_count: int = 0, now: dt.datetime | None = None,
                check_suppressions: bool = True) -> tuple[uuid.UUID | None, bool]:
    """(alert id, created). ``(None, False)`` when a suppression silenced it."""
    from .config import get_settings

    now = now or dt.datetime.now(UTC)
    if severity not in SEV_RANK:
        raise AlertError(f"severity must be one of {', '.join(SEVERITIES)}")
    if not source_kind or not source_id:
        raise AlertError("source_kind and source_id are required")
    set_tenant(session, org_id)
    ents = _clean_entities(entities)
    techniques = sorted({str(t).strip().upper() for t in technique_ids or ()
                         if _TECH.match(str(t).strip().upper())})[:32]
    if check_suppressions:
        facts = facts_of(ents, (evidence or {}).get("group") if isinstance(evidence, dict) else None,
                         source_kind=source_kind, severity=severity)
        if find_suppression(session, org_id, rule_id, facts, now) is not None:
            return None, False
    window = dedupe_window_seconds
    if window is None:
        window = int(get_settings(session, org_id)["dedupe_window_seconds"])
    if dedupe_key and window > 0:
        existing = session.execute(select(Alert).where(
            Alert.organization_id == org_id, Alert.dedupe_key == dedupe_key[:300],
            Alert.status.in_(OPEN_STATUSES),
            Alert.last_seen_at >= now - dt.timedelta(seconds=window))
            .order_by(Alert.last_seen_at.desc()).limit(1).with_for_update()).scalar_one_or_none()
        if existing is not None:
            _aggregate(existing, ents, evidence, severity, techniques, event_count, now)
            return existing.id, False
    alert = Alert(
        organization_id=org_id, number=_next_number(session, org_id), title=str(title)[:500],
        description=str(description or "")[:20000], severity=severity, status="new",
        source_kind=str(source_kind)[:40], source_id=str(source_id)[:200], rule_id=rule_id,
        rule_version=rule_version, entities=ents, evidence=dict(evidence or {}),
        technique_ids=techniques, dedupe_key=dedupe_key[:300] if dedupe_key else None,
        occurrence_count=1, event_count=int(event_count or 0), first_seen_at=now, last_seen_at=now)
    session.add(alert)
    session.flush()
    session.add(AlertEvent(organization_id=org_id, alert_id=alert.id, kind="created",
                           to_status="new", actor_label="system",
                           details={"source_kind": source_kind, "source_id": str(source_id)}))
    session.flush()
    for fn in list(_listeners):
        try:
            with session.begin_nested():
                fn(session, org_id, alert)
        except Exception:  # noqa: BLE001 - a listener bug must not lose the alert
            log.exception("alert listener %s failed", getattr(fn, "__name__", fn))
    _soar(session, org_id, "alert.created", alert)
    return alert.id, True


def _aggregate(alert: Alert, ents: list[dict], evidence: dict, severity: str,
               techniques: list[str], event_count: int, now: dt.datetime) -> None:
    alert.occurrence_count = (alert.occurrence_count or 1) + 1
    alert.event_count = (alert.event_count or 0) + int(event_count or 0)
    alert.last_seen_at = max(alert.last_seen_at, now)
    if SEV_RANK[severity] > SEV_RANK.get(alert.severity, 0):
        alert.severity = severity
    alert.entities = _clean_entities(list(alert.entities or []) + ents)
    alert.technique_ids = sorted(set(alert.technique_ids or []) | set(techniques))[:32]
    ev = dict(alert.evidence or {})
    occ = list(ev.get("occurrences") or [])
    occ.append({"at": now.isoformat(), "event_count": int(event_count or 0),
                "events": list((evidence or {}).get("events") or [])[:5],
                "value": (evidence or {}).get("value")})
    ev["occurrences"] = occ[-MAX_OCCURRENCES:]
    ev["latest"] = {k: v for k, v in (evidence or {}).items() if k != "occurrences"}
    alert.evidence = ev


def touch(session: Session, alert_id: uuid.UUID, *, event_count: int, now: dt.datetime) -> None:
    """A continuing rule hit: refresh the alert without counting a new occurrence."""
    alert = session.get(Alert, alert_id)
    if alert is None or alert.status not in OPEN_STATUSES:
        return
    alert.event_count = max(alert.event_count or 0, int(event_count or 0))
    alert.last_seen_at = max(alert.last_seen_at, now)


def _soar(session: Session, org_id: uuid.UUID, event: str, alert: Alert) -> None:
    from ... import modules

    try:
        if not modules.is_enabled("soar"):
            return
    except KeyError:
        return
    try:
        from ..soar import service as soar  # type: ignore[attr-defined]

        with session.begin_nested():
            soar.trigger(session, org_id, event, {"alert_id": str(alert.id), "title": alert.title,
                                                  "severity": alert.severity,
                                                  "entities": alert.entities,
                                                  "source_kind": alert.source_kind})
    except (ImportError, AttributeError):
        return
    except Exception:  # noqa: BLE001
        log.exception("soar trigger %s failed", event)


# --------------------------------------------------------------------------
# triage
# --------------------------------------------------------------------------
def transition(session: Session, alert: Alert, status: str, *, actor_id: uuid.UUID | None,
               actor_label: str, note: str = "", resolution: str | None = None,
               now: dt.datetime | None = None) -> None:
    now = now or dt.datetime.now(UTC)
    if status not in ALERT_STATUSES:
        raise AlertError(f"status must be one of {', '.join(ALERT_STATUSES)}")
    if status == alert.status:
        return
    if status not in TRANSITIONS.get(alert.status, set()):
        raise AlertError(f"an alert cannot go from {alert.status} to {status}")
    if status in ("resolved", "closed"):
        resolution = resolution or alert.resolution
        if resolution not in RESOLUTIONS:
            raise AlertError(f"resolving needs a resolution: {', '.join(RESOLUTIONS)}")
        alert.resolution = resolution
        alert.resolved_at = alert.resolved_at or now
    elif alert.status in ("resolved", "closed"):
        alert.resolution = None
        alert.resolved_at = None
    if status in ("acknowledged", "investigating", "escalated") and alert.acknowledged_at is None:
        alert.acknowledged_at = now
    previous = alert.status
    alert.status = status
    session.add(AlertEvent(organization_id=alert.organization_id, alert_id=alert.id, kind="status",
                           from_status=previous, to_status=status, note=note[:5000],
                           details={"resolution": alert.resolution} if alert.resolution else {},
                           actor_id=actor_id, actor_label=actor_label))


def assign(session: Session, alert: Alert, *, user_id: uuid.UUID | None, user_label: str | None,
           actor_id: uuid.UUID | None, actor_label: str) -> None:
    alert.assignee_id = user_id
    alert.assignee_label = user_label
    session.add(AlertEvent(organization_id=alert.organization_id, alert_id=alert.id, kind="assign",
                           details={"assignee": user_label}, actor_id=actor_id,
                           actor_label=actor_label))


def comment(session: Session, alert: Alert, note: str, *, actor_id: uuid.UUID | None,
            actor_label: str) -> AlertEvent:
    if not note or not note.strip():
        raise AlertError("a comment cannot be empty")
    ev = AlertEvent(organization_id=alert.organization_id, alert_id=alert.id, kind="comment",
                    note=note.strip()[:20000], actor_id=actor_id, actor_label=actor_label)
    session.add(ev)
    return ev


def link_case(session: Session, org_id: uuid.UUID, alert_id: uuid.UUID, case_id: uuid.UUID,
              actor_label: str = "system") -> bool:
    """Record that an alert belongs to a case (called by the cases module)."""
    set_tenant(session, org_id)
    alert = session.get(Alert, alert_id)
    if alert is None or alert.organization_id != org_id:
        return False
    if alert.case_id == case_id:
        return True
    alert.case_id = case_id
    if alert.status in ("new", "acknowledged", "investigating"):
        previous = alert.status
        alert.status = "escalated"
        alert.acknowledged_at = alert.acknowledged_at or dt.datetime.now(UTC)
        session.add(AlertEvent(organization_id=org_id, alert_id=alert.id, kind="status",
                               from_status=previous, to_status="escalated",
                               note="linked to a case", actor_label=actor_label))
    session.add(AlertEvent(organization_id=org_id, alert_id=alert.id, kind="case",
                           details={"case_id": str(case_id)}, actor_label=actor_label))
    return True


def serialize(alert: Alert, *, full: bool = False) -> dict:
    out = {
        "id": str(alert.id), "number": alert.number, "title": alert.title,
        "severity": alert.severity, "status": alert.status, "resolution": alert.resolution,
        "source_kind": alert.source_kind, "source_id": alert.source_id,
        "rule_id": str(alert.rule_id) if alert.rule_id else None, "rule_version": alert.rule_version,
        "entities": alert.entities, "technique_ids": alert.technique_ids,
        "occurrence_count": alert.occurrence_count, "event_count": alert.event_count,
        "first_seen_at": alert.first_seen_at.isoformat(), "last_seen_at": alert.last_seen_at.isoformat(),
        "assignee_id": str(alert.assignee_id) if alert.assignee_id else None,
        "assignee_label": alert.assignee_label,
        "case_id": str(alert.case_id) if alert.case_id else None,
        "dedupe_key": alert.dedupe_key,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
    }
    if full:
        out["description"] = alert.description
        out["evidence"] = alert.evidence
        out["acknowledged_at"] = alert.acknowledged_at.isoformat() if alert.acknowledged_at else None
        out["resolved_at"] = alert.resolved_at.isoformat() if alert.resolved_at else None
    return out
