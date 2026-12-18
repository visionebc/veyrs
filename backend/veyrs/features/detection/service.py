"""Public functions of the detection module (cross-module contract).

    from veyrs.features.detection import service as detection
    alert_id = detection.raise_alert(session, org_id, source_kind="sentinel",
                                     source_id=str(incident.id), title="...",
                                     severity="high", entities=[{"type": "ip", "value": ip}],
                                     evidence={...}, technique_ids=["T1190"],
                                     dedupe_key=f"sentinel:{incident.id}")

``raise_alert`` creates an alert, or updates the open one with the same
``dedupe_key`` seen inside the tenant's dedupe window (storm aggregation),
and returns its id. It returns ``None`` while the module is off, and when a
suppression silenced the alert. The caller commits. Alert -> case grouping
happens here (the cases module listens), not in the caller.

Other helpers: ``get_alert``, ``alerts_for_entities`` (open alerts naming any
of the given entities), ``on_alert`` (register a listener), ``link_case``,
``technique_coverage`` (live rules per ATT&CK technique, read by hunting) and
``alert_summary`` (alert counts for posture dashboards).
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Iterable

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ... import modules
from ...db import set_tenant
from . import alerts as _alerts
from .models import Alert

on_alert = _alerts.on_alert
remove_listener = _alerts.remove_listener
link_case = _alerts.link_case
serialize_alert = _alerts.serialize


def raise_alert(session: Session, org_id: uuid.UUID, *, source_kind: str, source_id: str,
                title: str, severity: str, entities: list[dict], evidence: dict,
                technique_ids: Iterable[str] = (), dedupe_key: str | None = None,
                description: str = "") -> uuid.UUID | None:
    if not modules.is_enabled("detection"):
        return None
    alert_id, _created = _alerts.raise_alert(
        session, org_id, source_kind=source_kind, source_id=str(source_id), title=title,
        severity=severity, entities=list(entities or []), evidence=dict(evidence or {}),
        technique_ids=technique_ids, dedupe_key=dedupe_key, description=description)
    return alert_id


def get_alert(session: Session, org_id: uuid.UUID, alert_id: uuid.UUID) -> Alert | None:
    set_tenant(session, org_id)
    alert = session.get(Alert, alert_id)
    return alert if alert is not None and alert.organization_id == org_id else None


def alerts_for_entities(session: Session, org_id: uuid.UUID, entities: list[dict], *,
                        open_only: bool = True, limit: int = 50) -> list[Alert]:
    set_tenant(session, org_id)
    conds = [Alert.entities.contains([{"type": e["type"], "value": e["value"]}])
             for e in entities if e.get("type") and e.get("value")]
    if not conds:
        return []
    stmt = select(Alert).where(Alert.organization_id == org_id, or_(*conds))
    if open_only:
        stmt = stmt.where(Alert.status.in_(_alerts.OPEN_STATUSES))
    return list(session.execute(stmt.order_by(Alert.last_seen_at.desc()).limit(limit)).scalars())


def technique_coverage(session: Session, org_id: uuid.UUID) -> dict[str, int]:
    """{technique_id: number of live rules covering it} (contract read by hunting).

    Live = deployed, enabled, not retired, not auto-disabled -- the same rule
    set the ATT&CK coverage matrix counts. A rule naming a sub-technique also
    covers its parent (T1110.003 counts for T1110). Ids are upper-case; ids the
    shared catalogue (veyrs.data.attack) does not know are kept as named.
    ``{}`` while the module is off.
    """
    from ...data.attack import technique
    from .models import DetectionRule

    if not modules.is_enabled("detection"):
        return {}
    set_tenant(session, org_id)
    rows = session.execute(select(DetectionRule.id, DetectionRule.technique_ids).where(
        DetectionRule.organization_id == org_id, DetectionRule.enabled.is_(True),
        DetectionRule.deployed_version.is_not(None), DetectionRule.status != "retired",
        DetectionRule.auto_disabled_at.is_(None))).all()
    rules: dict[str, set] = {}
    for rule_id, techs in rows:
        for raw in techs or []:
            tid = str(raw).strip().upper()
            if not tid:
                continue
            rules.setdefault(tid, set()).add(rule_id)
            known = technique(tid)
            parent = (known or {}).get("parent") or (tid.split(".")[0] if "." in tid else None)
            if parent:
                rules.setdefault(parent, set()).add(rule_id)
    return {tid: len(ids) for tid, ids in sorted(rules.items())}


def alert_summary(session: Session, org_id: uuid.UUID, *, since: dt.datetime | None = None) -> dict:
    """Alert counts for dashboards: alerts created since `since` (default 30 days).

    ``{"total", "by_severity": {sev: n}, "by_status": {status: n}, "open",
    "open_by_severity": {sev: n}, "since"}``; the open counts are current, not
    windowed. ``{}`` while the module is off.
    """
    if not modules.is_enabled("detection"):
        return {}
    set_tenant(session, org_id)
    since = since or (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30))
    base = (Alert.organization_id == org_id,)
    by_sev = dict(session.execute(select(Alert.severity, func.count()).where(
        *base, Alert.created_at >= since).group_by(Alert.severity)).all())
    by_status = dict(session.execute(select(Alert.status, func.count()).where(
        *base, Alert.created_at >= since).group_by(Alert.status)).all())
    open_sev = dict(session.execute(select(Alert.severity, func.count()).where(
        *base, Alert.status.in_(_alerts.OPEN_STATUSES)).group_by(Alert.severity)).all())
    return {"total": int(sum(by_sev.values())), "by_severity": {k: int(v) for k, v in by_sev.items()},
            "by_status": {k: int(v) for k, v in by_status.items()},
            "open": int(sum(open_sev.values())),
            "open_by_severity": {k: int(v) for k, v in open_sev.items()},
            "since": since.isoformat()}
