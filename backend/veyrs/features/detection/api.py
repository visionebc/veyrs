"""Detection API (`/detection`). Mounted behind the module guard (404 while off).

Permissions: ``detection:read`` (alerts, rules, versions, tests, performance,
coverage, Sigma compile preview), ``detection:write`` (rules: create, edit,
lifecycle, test, enable; suppressions and exceptions), ``detection:delete``
(delete a never-deployed draft), ``detection:admin`` (settings, starter
content). Alert triage (status, assignment, comments) accepts
``detection:write`` OR ``case:write``: the SOC analyst triages alerts but
does not engineer rules. Every write is audited.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, create_model
from sqlalchemy import Text, cast, func, or_, select
from sqlalchemy.orm import Session

from ...security.deps import CurrentPrincipal, Principal, TenantSession, audit_actor, refuse_api_key, require
from ...services import audit
from . import alerts as alerts_mod, attack, engine, fieldmap, rules as rules_mod, runner, sigma, starter
from .config import DEFAULTS as SETTINGS_DEFAULTS, SettingsError, get_settings, put_settings
from .models import (
    ALERT_STATUSES, RESOLUTIONS, RULE_STATUSES, RULE_TYPES, SEVERITIES, Alert, AlertEvent,
    DetectionHit, DetectionRule, DetectionRuleEvent, DetectionRuleRun, DetectionRuleTest,
    DetectionRuleVersion, RuleException, Suppression,
)

router = APIRouter(prefix="/detection", tags=["detection"])
UTC = dt.timezone.utc

Read = Annotated[Principal, Depends(require("detection:read"))]
Write = Annotated[Principal, Depends(require("detection:write"))]
Delete = Annotated[Principal, Depends(require("detection:delete"))]
Admin = Annotated[Principal, Depends(require("detection:admin"))]


def _triage_dep(principal: CurrentPrincipal) -> Principal:
    if not (principal.can("detection:write") or principal.can("case:write")):
        raise HTTPException(403, "missing permission: detection:write or case:write")
    return principal


Triage = Annotated[Principal, Depends(_triage_dep)]


def _alert_reader(principal: CurrentPrincipal) -> Principal:
    if not (principal.can("detection:read") or principal.can("case:read")):
        raise HTTPException(403, "missing permission: detection:read")
    return principal


AlertRead = Annotated[Principal, Depends(_alert_reader)]


def _audit(session: Session, request: Request, principal: Principal, action: str, object_type: str,
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _uuid(value: str, what: str = "id") -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        raise HTTPException(404, f"no such {what}") from None


def _rule(session: Session, principal: Principal, rule_id: str) -> DetectionRule:
    rule = session.get(DetectionRule, _uuid(rule_id, "rule"))
    if rule is None or rule.organization_id != principal.organization_id:
        raise HTTPException(404, "no such rule")
    return rule


def _alert(session: Session, principal: Principal, alert_id: str) -> Alert:
    alert = session.get(Alert, _uuid(alert_id, "alert"))
    if alert is None or alert.organization_id != principal.organization_id:
        raise HTTPException(404, "no such alert")
    return alert


def _rule_err(exc: rules_mod.RuleError) -> HTTPException:
    return HTTPException(exc.status, str(exc))


def _time(value: str | None, now: dt.datetime, what: str) -> dt.datetime | None:
    from ..events.vql.errors import VQLError
    from ..events.vql.timeparse import parse_time

    if value is None or value == "":
        return None
    try:
        return parse_time(value, now)
    except VQLError:
        raise HTTPException(422, f"{what}: cannot read the time {value!r}") from None


def _iso(t: dt.datetime | None) -> str | None:
    return t.isoformat() if t else None


# ==========================================================================
# alerts
# ==========================================================================
class DetAlertPatch(BaseModel):
    status: Literal[ALERT_STATUSES] | None = None  # type: ignore[valid-type]
    resolution: Literal[RESOLUTIONS] | None = None  # type: ignore[valid-type]
    note: str | None = Field(default=None, max_length=20000)
    assignee_id: uuid.UUID | None = None
    unassign: bool = False
    assign_to_me: bool = False


class DetAlertComment(BaseModel):
    note: str = Field(..., min_length=1, max_length=20000)


class DetAlertBulk(BaseModel):
    ids: list[uuid.UUID] = Field(..., min_length=1, max_length=500)
    status: Literal[ALERT_STATUSES]  # type: ignore[valid-type]
    resolution: Literal[RESOLUTIONS] | None = None  # type: ignore[valid-type]
    note: str = Field(default="", max_length=5000)


@router.get("/alerts", summary="The alert queue")
def list_alerts(session: TenantSession, principal: AlertRead,
                status: str | None = Query(None, description="comma-separated; 'open' = all open"),
                severity: str | None = Query(None, description="comma-separated"),
                rule_id: uuid.UUID | None = None, source_kind: str | None = None,
                q: str | None = Query(None, max_length=200),
                entity: str | None = Query(None, max_length=400, description="entity value"),
                assignee: str | None = Query(None, description="me | none | <user id>"),
                case: Literal["linked", "unlinked"] | None = None,
                limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    org = principal.organization_id
    stmt = select(Alert).where(Alert.organization_id == org)
    if status:
        wanted = set()
        for s in status.split(","):
            s = s.strip()
            wanted |= set(alerts_mod.OPEN_STATUSES) if s == "open" else {s}
        stmt = stmt.where(Alert.status.in_(sorted(wanted)))
    if severity:
        stmt = stmt.where(Alert.severity.in_([s.strip() for s in severity.split(",")]))
    if rule_id:
        stmt = stmt.where(Alert.rule_id == rule_id)
    if source_kind:
        stmt = stmt.where(Alert.source_kind == source_kind)
    if q:
        stmt = stmt.where(Alert.title.ilike(f"%{q.replace('%', '').replace('_', '')}%"))
    if entity:
        stmt = stmt.where(func.lower(cast(Alert.entities, Text)).contains(
            entity.lower().replace('"', "")))
    if assignee == "me":
        stmt = stmt.where(Alert.assignee_id == principal.user_id)
    elif assignee == "none":
        stmt = stmt.where(Alert.assignee_id.is_(None))
    elif assignee:
        stmt = stmt.where(Alert.assignee_id == _uuid(assignee, "user"))
    if case == "linked":
        stmt = stmt.where(Alert.case_id.is_not(None))
    elif case == "unlinked":
        stmt = stmt.where(Alert.case_id.is_(None))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    sev_order = func.array_position(list(SEVERITIES), Alert.severity)
    rows = session.execute(stmt.order_by(Alert.last_seen_at.desc(), sev_order.desc())
                           .limit(limit).offset(offset)).scalars().all()
    return {"items": [alerts_mod.serialize(a) for a in rows], "total": total}


@router.get("/alerts/summary", summary="Alert counts for the queue header")
def alerts_summary(session: TenantSession, principal: AlertRead) -> dict:
    org = principal.organization_id
    by_status = dict(session.execute(select(Alert.status, func.count()).where(
        Alert.organization_id == org).group_by(Alert.status)).all())
    open_sev = dict(session.execute(select(Alert.severity, func.count()).where(
        Alert.organization_id == org, Alert.status.in_(alerts_mod.OPEN_STATUSES))
        .group_by(Alert.severity)).all())
    since = dt.datetime.now(UTC) - dt.timedelta(hours=24)
    new_24h = session.execute(select(func.count()).where(
        Alert.organization_id == org, Alert.created_at >= since)).scalar_one()
    unassigned = session.execute(select(func.count()).where(
        Alert.organization_id == org, Alert.status.in_(alerts_mod.OPEN_STATUSES),
        Alert.assignee_id.is_(None))).scalar_one()
    return {"by_status": by_status, "open_by_severity": open_sev, "new_24h": new_24h,
            "open": sum(by_status.get(s, 0) for s in alerts_mod.OPEN_STATUSES),
            "unassigned_open": unassigned}


@router.get("/alerts/{alert_id}", summary="One alert with its history and context")
def get_alert(alert_id: str, session: TenantSession, principal: AlertRead) -> dict:
    alert = _alert(session, principal, alert_id)
    out = alerts_mod.serialize(alert, full=True)
    out["history"] = [{"kind": e.kind, "from_status": e.from_status, "to_status": e.to_status,
                       "note": e.note, "details": e.details, "actor_label": e.actor_label,
                       "created_at": _iso(e.created_at)}
                      for e in session.execute(select(AlertEvent).where(
                          AlertEvent.alert_id == alert.id).order_by(AlertEvent.created_at)).scalars()]
    rule = session.get(DetectionRule, alert.rule_id) if alert.rule_id else None
    out["rule"] = ({"id": str(rule.id), "key": rule.key, "name": rule.name, "rule_type": rule.rule_type,
                    "status": rule.status, "false_positive_notes": rule.false_positive_notes}
                   if rule else None)
    hit = engine.Hit({}, alert.entities, 0, 0, None, None, [],
                     context={"asset_ids": ((alert.evidence or {}).get("context") or {}).get("asset_ids") or []})
    try:
        out["assets"] = engine.asset_findings(session, principal.organization_id,
                                              engine._resolve_assets(session, principal.organization_id, hit))
    except Exception:  # noqa: BLE001 - context is best effort
        out["assets"] = []
    out["techniques"] = [attack.technique(t) or {"id": t, "name": t} for t in alert.technique_ids or []]
    return out


@router.get("/alerts/{alert_id}/events", summary="The evidence events of an alert")
def alert_events(alert_id: str, session: TenantSession, principal: AlertRead,
                 limit: int = Query(20, ge=1, le=50)) -> dict:
    from ..events.store import jsonable

    alert = _alert(session, principal, alert_id)
    refs = list((alert.evidence or {}).get("events") or [])
    for occ in (alert.evidence or {}).get("occurrences") or []:
        refs.extend(occ.get("events") or [])
    src = engine.LiveSource(session, principal.organization_id)
    seen, items = set(), []
    for ref in refs:
        if len(items) >= limit or not isinstance(ref, dict) or ref.get("id") in seen:
            continue
        seen.add(ref.get("id"))
        row = src.get(ref.get("id"), ref.get("ts"))
        if row:
            items.append({k: jsonable(v) for k, v in row.items() if k not in ("organization_id", "raw")})
    return {"items": items, "referenced": len(seen)}


def _assignee(session: Session, principal: Principal, user_id: uuid.UUID) -> tuple[uuid.UUID, str]:
    from ...models.tenancy import User

    user = session.get(User, user_id)
    if user is None or user.organization_id != principal.organization_id or not user.is_active:
        raise HTTPException(422, "unknown user")
    return user.id, user.full_name or user.email


@router.patch("/alerts/{alert_id}", summary="Triage an alert (status, resolution, assignee)")
def patch_alert(alert_id: str, payload: DetAlertPatch, request: Request, session: TenantSession,
                principal: Triage) -> dict:
    alert = _alert(session, principal, alert_id)
    before = {"status": alert.status, "assignee": alert.assignee_label, "resolution": alert.resolution}
    try:
        if payload.assign_to_me or payload.assignee_id or payload.unassign:
            if payload.unassign:
                uid, label = None, None
            elif payload.assign_to_me:
                if principal.user_id is None:
                    raise HTTPException(422, "an API key cannot take an alert")
                uid, label = _assignee(session, principal, principal.user_id)
            else:
                uid, label = _assignee(session, principal, payload.assignee_id)
            alerts_mod.assign(session, alert, user_id=uid, user_label=label,
                              actor_id=principal.user_id, actor_label=principal.label)
        if payload.status:
            alerts_mod.transition(session, alert, payload.status, actor_id=principal.user_id,
                                  actor_label=principal.label, note=payload.note or "",
                                  resolution=payload.resolution)
        elif payload.note:
            alerts_mod.comment(session, alert, payload.note, actor_id=principal.user_id,
                               actor_label=principal.label)
    except alerts_mod.AlertError as exc:
        raise HTTPException(409 if "cannot go" in str(exc) else 422, str(exc)) from None
    after = {"status": alert.status, "assignee": alert.assignee_label, "resolution": alert.resolution}
    _audit(session, request, principal, "detection.alert.triage", "detection_alert", alert.id,
           f"#{alert.number}", audit.diff(before, after))
    session.commit()
    return alerts_mod.serialize(alert, full=True)


@router.post("/alerts/{alert_id}/comments", status_code=201, summary="Comment on an alert")
def comment_alert(alert_id: str, payload: DetAlertComment, request: Request,
                  session: TenantSession, principal: Triage) -> dict:
    alert = _alert(session, principal, alert_id)
    ev = alerts_mod.comment(session, alert, payload.note, actor_id=principal.user_id,
                            actor_label=principal.label)
    _audit(session, request, principal, "detection.alert.comment", "detection_alert", alert.id,
           f"#{alert.number}", {"length": len(payload.note)})
    session.commit()
    return {"id": str(ev.id), "created_at": _iso(ev.created_at)}


@router.post("/alerts/bulk", summary="Change the status of many alerts")
def bulk_alerts(payload: DetAlertBulk, request: Request, session: TenantSession,
                principal: Triage) -> dict:
    done, refused = [], []
    for aid in payload.ids:
        alert = session.get(Alert, aid)
        if alert is None or alert.organization_id != principal.organization_id:
            refused.append({"id": str(aid), "reason": "not found"})
            continue
        try:
            alerts_mod.transition(session, alert, payload.status, actor_id=principal.user_id,
                                  actor_label=principal.label, note=payload.note,
                                  resolution=payload.resolution)
            done.append(str(aid))
        except alerts_mod.AlertError as exc:
            refused.append({"id": str(aid), "reason": str(exc)})
    _audit(session, request, principal, "detection.alert.bulk", "detection_alert", None, None,
           {"status": payload.status, "changed": len(done), "refused": len(refused)})
    session.commit()
    return {"changed": done, "refused": refused}


# ==========================================================================
# rules
# ==========================================================================
class DetRuleWrite(BaseModel):
    key: str | None = Field(default=None, max_length=119)
    name: str | None = Field(default=None, max_length=300)
    description: str | None = Field(default=None, max_length=20000)
    rule_type: Literal[RULE_TYPES] | None = None  # type: ignore[valid-type]
    severity: Literal[SEVERITIES] | None = None  # type: ignore[valid-type]
    risk_score: float | None = Field(default=None, ge=1, le=1000)
    rba_only: bool | None = None
    technique_ids: list[str] | None = Field(default=None, max_length=32)
    tactics: list[str] | None = None
    tags: list[str] | None = None
    logic_notes: str | None = Field(default=None, max_length=20000)
    data_dependencies: list[str] | None = None
    false_positive_notes: str | None = Field(default=None, max_length=20000)
    references: list[str] | None = None
    definition: dict | None = None
    entity_mapping: list[dict] | None = None
    interval_seconds: int | None = None
    lookback_seconds: int | None = None
    lag_seconds: int | None = None
    dedupe_window_seconds: int | None = None
    title_template: str | None = Field(default=None, max_length=300)
    change_note: str = Field(default="", max_length=5000)


class DetRuleTransition(BaseModel):
    action: Literal[tuple(rules_mod.ACTIONS)]  # type: ignore[valid-type]
    note: str = Field(default="", max_length=5000)
    enable: bool = True


class DetRuleTest(BaseModel):
    mode: Literal["historical", "samples"]
    earliest: str | None = Field(default=None, max_length=64)
    latest: str | None = Field(default=None, max_length=64)
    samples: list[Any] | None = Field(default=None, max_length=5000)
    kind: str = Field(default="auto", max_length=30)
    version: int | None = None


class DetAdhocTest(DetRuleTest):
    rule: DetRuleWrite


class DetSigmaText(BaseModel):
    yaml: str = Field(..., min_length=1, max_length=256 * 1024)


class DetSigmaImport(DetSigmaText):
    entity_mapping: list[dict] | None = None
    interval_seconds: int | None = None


class DetStarterInstall(BaseModel):
    force: bool = False


def _payload(p: DetRuleWrite) -> dict:
    return {k: v for k, v in p.model_dump(exclude={"key", "change_note"}).items() if v is not None}


@router.get("/rules", summary="Detection rules")
def list_rules(session: TenantSession, principal: Read,
               status: str | None = Query(None, description="comma-separated statuses"),
               rule_type: str | None = None, enabled: bool | None = None,
               technique: str | None = Query(None, max_length=20),
               q: str | None = Query(None, max_length=200),
               limit: int = Query(200, ge=1, le=1000), offset: int = Query(0, ge=0)) -> dict:
    org = principal.organization_id
    stmt = select(DetectionRule).where(DetectionRule.organization_id == org)
    if status:
        stmt = stmt.where(DetectionRule.status.in_([s.strip() for s in status.split(",")]))
    if rule_type:
        stmt = stmt.where(DetectionRule.rule_type == rule_type)
    if enabled is not None:
        stmt = stmt.where(DetectionRule.enabled.is_(enabled))
    if technique:
        stmt = stmt.where(DetectionRule.technique_ids.contains([technique.upper()]))
    if q:
        like = f"%{q.replace('%', '').replace('_', '')}%"
        stmt = stmt.where(or_(DetectionRule.name.ilike(like), DetectionRule.key.ilike(like)))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(stmt.order_by(DetectionRule.name).limit(limit).offset(offset)).scalars().all()
    return {"items": [rules_mod.serialize(r) for r in rows], "total": total,
            "by_status": rules_mod.count_by_status(session, org)}


@router.post("/rules", status_code=201, summary="Create a rule (draft, version 1)")
def create_rule(payload: DetRuleWrite, request: Request, session: TenantSession,
                principal: Write) -> dict:
    data = _payload(payload)
    if "rule_type" not in data:
        raise HTTPException(422, "rule_type is required")
    try:
        rule = rules_mod.create(session, principal.organization_id, data, actor_id=principal.user_id,
                                actor_label=principal.label, key=payload.key)
    except rules_mod.RuleError as exc:
        raise _rule_err(exc) from None
    _audit(session, request, principal, "detection.rule.create", "detection_rule", rule.id, rule.name,
           {"key": rule.key, "type": rule.rule_type})
    session.commit()
    return rules_mod.serialize(rule, full=True)


@router.get("/rules/{rule_id}", summary="One rule")
def get_rule(rule_id: str, session: TenantSession, principal: Read) -> dict:
    return rules_mod.serialize(_rule(session, principal, rule_id), full=True)


@router.patch("/rules/{rule_id}", summary="Edit a rule (a new immutable version)")
def patch_rule(rule_id: str, payload: DetRuleWrite, request: Request, session: TenantSession,
               principal: Write) -> dict:
    rule = _rule(session, principal, rule_id)
    data = _payload(payload)
    if data.get("rule_type") == rule.rule_type:
        data.pop("rule_type")
    if "rule_type" in data:
        raise HTTPException(422, "the rule type cannot change; create a new rule")
    try:
        changed = rules_mod.update(session, rule, data, actor_id=principal.user_id,
                                   actor_label=principal.label, note=payload.change_note)
    except rules_mod.RuleError as exc:
        raise _rule_err(exc) from None
    if changed:
        _audit(session, request, principal, "detection.rule.edit", "detection_rule", rule.id, rule.name,
               {"version": rule.current_version, "fields": sorted(data)})
    session.commit()
    return rules_mod.serialize(rule, full=True)


@router.delete("/rules/{rule_id}", status_code=204, response_model=None,
               summary="Delete a rule that was never deployed")
def delete_rule(rule_id: str, request: Request, session: TenantSession, principal: Delete) -> None:
    rule = _rule(session, principal, rule_id)
    if rule.builtin or rule.deployed_version is not None or rule.status not in ("draft", "testing", "retired") \
            or rule.deployed_at is not None:
        raise HTTPException(409, "only a rule that was never deployed can be deleted; retire it instead")
    _audit(session, request, principal, "detection.rule.delete", "detection_rule", rule.id, rule.name,
           {"key": rule.key})
    session.delete(rule)
    session.commit()


@router.post("/rules/{rule_id}/transition", summary="Lifecycle action")
def transition_rule(rule_id: str, payload: DetRuleTransition, request: Request,
                    session: TenantSession, principal: Write) -> dict:
    if payload.action == "approve":
        refuse_api_key(principal, "approving a rule")
    rule = _rule(session, principal, rule_id)
    before = rule.status
    try:
        rules_mod.transition(session, rule, payload.action, actor_id=principal.user_id,
                             actor_label=principal.label, note=payload.note, enable=payload.enable)
    except rules_mod.RuleError as exc:
        raise _rule_err(exc) from None
    _audit(session, request, principal, f"detection.rule.{payload.action}", "detection_rule", rule.id,
           rule.name, {"from": before, "to": rule.status, "version": rule.current_version,
                       "note": payload.note[:200]})
    session.commit()
    return rules_mod.serialize(rule, full=True)


@router.post("/rules/{rule_id}/enable", summary="Switch a deployed rule on")
def enable_rule(rule_id: str, request: Request, session: TenantSession, principal: Write) -> dict:
    return _set_enabled(rule_id, True, request, session, principal)


@router.post("/rules/{rule_id}/disable", summary="Switch a deployed rule off")
def disable_rule(rule_id: str, request: Request, session: TenantSession, principal: Write) -> dict:
    return _set_enabled(rule_id, False, request, session, principal)


def _set_enabled(rule_id: str, on: bool, request: Request, session: Session, principal: Principal) -> dict:
    rule = _rule(session, principal, rule_id)
    try:
        rules_mod.set_enabled(session, rule, on, actor_id=principal.user_id, actor_label=principal.label)
    except rules_mod.RuleError as exc:
        raise _rule_err(exc) from None
    _audit(session, request, principal, "detection.rule.enable" if on else "detection.rule.disable",
           "detection_rule", rule.id, rule.name, {"enabled": on})
    session.commit()
    return rules_mod.serialize(rule, full=True)


@router.get("/rules/{rule_id}/versions", summary="Versions of a rule")
def rule_versions(rule_id: str, session: TenantSession, principal: Read) -> dict:
    rule = _rule(session, principal, rule_id)
    rows = session.execute(select(DetectionRuleVersion).where(
        DetectionRuleVersion.rule_id == rule.id).order_by(DetectionRuleVersion.version.desc())).scalars()
    return {"items": [{"version": v.version, "change_note": v.change_note,
                       "created_by_label": v.created_by_label, "created_at": _iso(v.created_at),
                       "deployed": v.version == rule.deployed_version,
                       "current": v.version == rule.current_version} for v in rows]}


@router.get("/rules/{rule_id}/versions/{vnum}", summary="One immutable version")
def rule_version(rule_id: str, vnum: int, session: TenantSession, principal: Read) -> dict:
    rule = _rule(session, principal, rule_id)
    v = rules_mod.get_version(session, rule, vnum)
    if v is None:
        raise HTTPException(404, "no such version")
    return {"version": v.version, "snapshot": v.snapshot, "change_note": v.change_note,
            "created_by_label": v.created_by_label, "created_at": _iso(v.created_at)}


@router.get("/rules/{rule_id}/diff", summary="Diff two versions")
def rule_diff(rule_id: str, session: TenantSession, principal: Read,
              a: int = Query(..., ge=1), b: int = Query(..., ge=1)) -> dict:
    rule = _rule(session, principal, rule_id)
    try:
        return rules_mod.diff(session, rule, a, b)
    except rules_mod.RuleError as exc:
        raise _rule_err(exc) from None


@router.get("/rules/{rule_id}/history", summary="Lifecycle history")
def rule_history(rule_id: str, session: TenantSession, principal: Read) -> dict:
    rule = _rule(session, principal, rule_id)
    rows = session.execute(select(DetectionRuleEvent).where(
        DetectionRuleEvent.rule_id == rule.id).order_by(DetectionRuleEvent.created_at.desc()).limit(200)).scalars()
    return {"items": [{"action": e.action, "from_status": e.from_status, "to_status": e.to_status,
                       "version": e.version, "note": e.note, "actor_label": e.actor_label,
                       "created_at": _iso(e.created_at)} for e in rows]}


def _test_out(t: DetectionRuleTest) -> dict:
    return {"id": str(t.id), "version": t.version, "mode": t.mode, "earliest": _iso(t.earliest),
            "latest": _iso(t.latest), "sample_count": t.sample_count, "hit_count": t.hit_count,
            "rows_scanned": t.rows_scanned, "runtime_ms": t.runtime_ms, "ok": t.ok, "error": t.error,
            "result": t.result, "created_by_label": t.created_by_label, "created_at": _iso(t.created_at)}


def _do_test(session: Session, principal: Principal, snap: dict, payload: DetRuleTest, *,
             rule: DetectionRule | None, version: int | None) -> DetectionRuleTest:
    now = dt.datetime.now(UTC)
    earliest = _time(payload.earliest, now, "earliest")
    latest = _time(payload.latest, now, "latest") or (now if payload.mode == "historical" else None)
    if payload.mode == "historical" and earliest is None:
        earliest = now - dt.timedelta(hours=24)
    if payload.mode == "samples" and not payload.samples:
        raise HTTPException(422, "paste at least one sample event")
    return rules_mod.run_test(session, principal.organization_id, snap, mode=payload.mode,
                              earliest=earliest, latest=latest, samples=payload.samples,
                              kind=payload.kind, rule=rule, version=version,
                              actor_label=principal.label, now=now)


@router.post("/rules/{rule_id}/test", summary="Test a rule version (historical range or samples)")
def test_rule(rule_id: str, payload: DetRuleTest, request: Request, session: TenantSession,
              principal: Write) -> dict:
    rule = _rule(session, principal, rule_id)
    version = payload.version or rule.current_version
    v = rules_mod.get_version(session, rule, version)
    if v is None:
        raise HTTPException(404, "no such version")
    rec = _do_test(session, principal, v.snapshot, payload, rule=rule, version=version)
    _audit(session, request, principal, "detection.rule.test", "detection_rule", rule.id, rule.name,
           {"version": version, "mode": payload.mode, "hits": rec.hit_count, "ok": rec.ok})
    session.commit()
    return _test_out(rec)


@router.post("/test", summary="Test an unsaved rule definition")
def test_adhoc(payload: DetAdhocTest, request: Request, session: TenantSession, principal: Write) -> dict:
    data = _payload(payload.rule)
    if "rule_type" not in data:
        raise HTTPException(422, "rule.rule_type is required")
    data.setdefault("name", "unsaved rule")
    try:
        snap = rules_mod.dry_compile(session, principal.organization_id, rules_mod.validate(data))
    except rules_mod.RuleError as exc:
        raise _rule_err(exc) from None
    rec = _do_test(session, principal, snap, payload, rule=None, version=None)
    _audit(session, request, principal, "detection.rule.test", "detection_rule", None, snap["name"],
           {"mode": payload.mode, "hits": rec.hit_count, "ok": rec.ok, "unsaved": True})
    session.commit()
    return _test_out(rec)


@router.get("/rules/{rule_id}/tests", summary="Test runs of a rule")
def rule_tests(rule_id: str, session: TenantSession, principal: Read,
               limit: int = Query(20, ge=1, le=100)) -> dict:
    rule = _rule(session, principal, rule_id)
    rows = session.execute(select(DetectionRuleTest).where(DetectionRuleTest.rule_id == rule.id)
                           .order_by(DetectionRuleTest.created_at.desc()).limit(limit)).scalars()
    return {"items": [_test_out(t) for t in rows]}


def _run_out(r: DetectionRuleRun) -> dict:
    return {"id": str(r.id), "version": r.version, "started_at": _iso(r.started_at),
            "window_start": _iso(r.window_start), "window_end": _iso(r.window_end),
            "status": r.status, "runtime_ms": r.runtime_ms, "rows_scanned": r.rows_scanned,
            "hits": r.hits, "alerts": r.alerts, "suppressed": r.suppressed, "truncated": r.truncated,
            "error": r.error}


@router.get("/rules/{rule_id}/runs", summary="Scheduled runs (performance) of a rule")
def rule_runs(rule_id: str, session: TenantSession, principal: Read,
              limit: int = Query(100, ge=1, le=1000)) -> dict:
    rule = _rule(session, principal, rule_id)
    rows = session.execute(select(DetectionRuleRun).where(DetectionRuleRun.rule_id == rule.id)
                           .order_by(DetectionRuleRun.started_at.desc()).limit(limit)).scalars()
    return {"items": [_run_out(r) for r in rows]}


@router.get("/rules/{rule_id}/hits", summary="Recent hits of a rule")
def rule_hits(rule_id: str, session: TenantSession, principal: Read,
              limit: int = Query(50, ge=1, le=500)) -> dict:
    rule = _rule(session, principal, rule_id)
    rows = session.execute(select(DetectionHit).where(DetectionHit.rule_id == rule.id)
                           .order_by(DetectionHit.created_at.desc()).limit(limit)).scalars()
    return {"items": [runner.hit_dict(h) for h in rows]}


@router.post("/rules/starter", summary="Install the missing starter rules (deployed, disabled)")
def install_starter(payload: DetStarterInstall, request: Request, session: TenantSession,
                    principal: Admin) -> dict:
    n = starter.install(session, principal.organization_id, force=payload.force)
    _audit(session, request, principal, "detection.rule.starter", "detection_rule", None, None,
           {"installed": n})
    session.commit()
    return {"installed": n, "available": len(starter.STARTER)}


# ==========================================================================
# Sigma
# ==========================================================================
@router.post("/sigma/compile", summary="Compile Sigma YAML (preview, nothing saved)")
def sigma_compile(payload: DetSigmaText, principal: Read) -> dict:
    try:
        compiled = sigma.compile_text(payload.yaml)
    except sigma.SigmaError as exc:
        raise HTTPException(422, {"error": "sigma", "message": str(exc)}) from None
    return {"rules": [r.summary() for r in compiled]}


@router.post("/sigma/import", status_code=201, summary="Import Sigma rules as drafts")
def sigma_import(payload: DetSigmaImport, request: Request, session: TenantSession,
                 principal: Write) -> dict:
    from . import yamlsafe

    try:
        compiled = sigma.compile_text(payload.yaml)
        docs = yamlsafe.load_all(payload.yaml)
    except (sigma.SigmaError, yamlsafe.YamlError) as exc:
        raise HTTPException(422, {"error": "sigma", "message": str(exc)}) from None
    created = []
    for srule, text in zip(compiled, _split_docs(payload.yaml, len(docs))):
        data: dict[str, Any] = {"rule_type": "sigma", "definition": {"yaml": text}}
        if payload.entity_mapping is not None:
            data["entity_mapping"] = payload.entity_mapping
        else:
            data["entity_mapping"] = _default_mapping(srule)
        if payload.interval_seconds:
            data["interval_seconds"] = payload.interval_seconds
        try:
            rule = rules_mod.create(session, principal.organization_id, data,
                                    actor_id=principal.user_id, actor_label=principal.label,
                                    source_meta={"sigma_id": srule.sigma_id, "sigma_status": srule.status,
                                                 "author": srule.author, "logsource": srule.logsource})
        except rules_mod.RuleError as exc:
            session.rollback()
            raise HTTPException(exc.status, {"error": "sigma", "message": f"{srule.title}: {exc}"}) from None
        created.append(rule)
    for rule in created:
        _audit(session, request, principal, "detection.rule.import", "detection_rule", rule.id,
               rule.name, {"key": rule.key, "sigma_id": rule.source_meta.get("sigma_id")})
    session.commit()
    return {"items": [rules_mod.serialize(r) for r in created]}


def _split_docs(text: str, n: int) -> list[str]:
    if n <= 1:
        return [text]
    parts, cur = [], []
    for line in text.replace("\r\n", "\n").split("\n"):
        if line.rstrip() == "---" or line.startswith("--- "):
            if any(x.strip() and not x.strip().startswith("#") for x in cur):
                parts.append("\n".join(cur) + "\n")
            cur = []
            continue
        cur.append(line)
    if any(x.strip() and not x.strip().startswith("#") for x in cur):
        parts.append("\n".join(cur) + "\n")
    return parts if len(parts) == n else [text] * n


def _default_mapping(srule: sigma.SigmaRule) -> list[dict]:
    fields = set(srule.group_by)
    out = []
    for f in ("user.name", "host.name", "source.ip", "destination.ip"):
        if not fields or f in fields:
            t = engine.DEFAULT_ENTITY_FIELDS[f]
            if srule.group_by and f not in fields:
                continue
            out.append({"type": t, "field": f})
    return out[:4]


@router.get("/sigma/logsources", summary="Supported Sigma logsources and field mappings")
def sigma_logsources(principal: Read) -> dict:
    return {"items": fieldmap.supported(),
            "modifiers": list(sigma.SUPPORTED_MODS),
            "unsupported": sigma.UNSUPPORTED}


# ==========================================================================
# performance and hits
# ==========================================================================
@router.get("/performance", summary="Rule performance overview")
def performance(session: TenantSession, principal: Read,
                hours: int = Query(24, ge=1, le=24 * 14)) -> dict:
    org = principal.organization_id
    since = dt.datetime.now(UTC) - dt.timedelta(hours=hours)
    agg = session.execute(select(
        DetectionRuleRun.rule_id, func.count(), func.avg(DetectionRuleRun.runtime_ms),
        func.max(DetectionRuleRun.runtime_ms), func.sum(DetectionRuleRun.rows_scanned),
        func.sum(DetectionRuleRun.hits), func.sum(DetectionRuleRun.alerts),
        func.count().filter(DetectionRuleRun.status.in_(("error", "timeout"))),
        func.count().filter(DetectionRuleRun.status == "timeout"),
        func.count().filter(DetectionRuleRun.truncated.is_(True)))
        .where(DetectionRuleRun.organization_id == org, DetectionRuleRun.started_at >= since)
        .group_by(DetectionRuleRun.rule_id)).all()
    stats = {r[0]: r for r in agg}
    rules = session.execute(select(DetectionRule).where(
        DetectionRule.organization_id == org,
        or_(DetectionRule.enabled.is_(True), DetectionRule.auto_disabled_at.is_not(None)))).scalars().all()
    items = []
    for rule in rules:
        s = stats.get(rule.id)
        items.append({**rules_mod.serialize(rule),
                      "window_runs": int(s[1]) if s else 0,
                      "window_avg_ms": round(float(s[2] or 0), 1) if s else 0.0,
                      "window_max_ms": round(float(s[3] or 0), 1) if s else 0.0,
                      "window_rows": int(s[4] or 0) if s else 0,
                      "window_hits": int(s[5] or 0) if s else 0,
                      "window_alerts": int(s[6] or 0) if s else 0,
                      "window_errors": int(s[7] or 0) if s else 0,
                      "window_timeouts": int(s[8] or 0) if s else 0,
                      "window_truncated": int(s[9] or 0) if s else 0,
                      "consecutive_timeouts": rule.consecutive_timeouts})
    items.sort(key=lambda x: -x["window_avg_ms"])
    return {"hours": hours, "items": items,
            "totals": {"rules_live": sum(1 for r in rules if r.enabled),
                       "auto_disabled": sum(1 for r in rules if r.auto_disabled_at),
                       "runs": sum(i["window_runs"] for i in items),
                       "errors": sum(i["window_errors"] for i in items),
                       "hits": sum(i["window_hits"] for i in items)}}


@router.get("/hits", summary="Recent rule hits")
def list_hits(session: TenantSession, principal: Read, rule_id: uuid.UUID | None = None,
              suppressed: bool | None = None, limit: int = Query(100, ge=1, le=500)) -> dict:
    stmt = select(DetectionHit).where(DetectionHit.organization_id == principal.organization_id)
    if rule_id:
        stmt = stmt.where(DetectionHit.rule_id == rule_id)
    if suppressed is True:
        stmt = stmt.where(DetectionHit.suppressed_by.is_not(None))
    elif suppressed is False:
        stmt = stmt.where(DetectionHit.suppressed_by.is_(None))
    rows = session.execute(stmt.order_by(DetectionHit.created_at.desc()).limit(limit)).scalars()
    return {"items": [runner.hit_dict(h) for h in rows]}


# ==========================================================================
# suppressions and exceptions
# ==========================================================================
class DetSuppressionWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    rule_id: uuid.UUID | None = None
    conditions: list[dict] = Field(..., min_length=1, max_length=20)
    starts_at: dt.datetime | None = None
    ends_at: dt.datetime | None = None
    reason: str = Field(..., min_length=3, max_length=5000)
    enabled: bool = True


class DetSuppressionPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    conditions: list[dict] | None = Field(default=None, min_length=1, max_length=20)
    starts_at: dt.datetime | None = None
    ends_at: dt.datetime | None = None
    reason: str | None = Field(default=None, min_length=3, max_length=5000)
    enabled: bool | None = None


class DetExceptionWrite(BaseModel):
    rule_id: uuid.UUID | None = None
    conditions: list[dict] = Field(..., min_length=1, max_length=20)
    reason: str = Field(..., min_length=3, max_length=5000)
    expires_at: dt.datetime


class DetExceptionPatch(BaseModel):
    conditions: list[dict] | None = Field(default=None, min_length=1, max_length=20)
    reason: str | None = Field(default=None, min_length=3, max_length=5000)
    expires_at: dt.datetime | None = None


def _check_rule_ref(session: Session, principal: Principal, rule_id: uuid.UUID | None) -> None:
    if rule_id is not None:
        rule = session.get(DetectionRule, rule_id)
        if rule is None or rule.organization_id != principal.organization_id:
            raise HTTPException(422, "unknown rule")


def _aware(t: dt.datetime | None) -> dt.datetime | None:
    return None if t is None else (t if t.tzinfo else t.replace(tzinfo=UTC))


def _sup_out(s: Suppression) -> dict:
    now = dt.datetime.now(UTC)
    active = s.enabled and (s.starts_at is None or s.starts_at <= now) and (s.ends_at is None or now < s.ends_at)
    return {"id": str(s.id), "name": s.name, "rule_id": str(s.rule_id) if s.rule_id else None,
            "conditions": s.conditions, "starts_at": _iso(s.starts_at), "ends_at": _iso(s.ends_at),
            "reason": s.reason, "enabled": s.enabled, "active": active, "hit_count": s.hit_count,
            "last_hit_at": _iso(s.last_hit_at), "created_by_label": s.created_by_label,
            "created_at": _iso(s.created_at)}


def _exc_out(x: RuleException) -> dict:
    return {"id": str(x.id), "rule_id": str(x.rule_id) if x.rule_id else None,
            "conditions": x.conditions, "reason": x.reason, "expires_at": _iso(x.expires_at),
            "expired": x.expires_at <= dt.datetime.now(UTC), "hit_count": x.hit_count,
            "last_hit_at": _iso(x.last_hit_at), "created_by_label": x.created_by_label,
            "created_at": _iso(x.created_at)}


@router.get("/suppressions", summary="Alert suppressions")
def list_suppressions(session: TenantSession, principal: Read) -> dict:
    rows = session.execute(select(Suppression).where(
        Suppression.organization_id == principal.organization_id).order_by(Suppression.created_at.desc())).scalars()
    return {"items": [_sup_out(s) for s in rows]}


@router.post("/suppressions", status_code=201, summary="Create a suppression")
def create_suppression(payload: DetSuppressionWrite, request: Request, session: TenantSession,
                       principal: Write) -> dict:
    _check_rule_ref(session, principal, payload.rule_id)
    try:
        conds = alerts_mod.validate_conditions(payload.conditions)
    except alerts_mod.AlertError as exc:
        raise HTTPException(422, str(exc)) from None
    starts, ends = _aware(payload.starts_at), _aware(payload.ends_at)
    if starts and ends and ends <= starts:
        raise HTTPException(422, "ends_at must be after starts_at")
    s = Suppression(organization_id=principal.organization_id, name=payload.name, rule_id=payload.rule_id,
                    conditions=conds, starts_at=starts, ends_at=ends, reason=payload.reason,
                    enabled=payload.enabled, created_by_label=principal.label)
    session.add(s)
    session.flush()
    _audit(session, request, principal, "detection.suppression.create", "detection_suppression", s.id,
           s.name, {"conditions": conds, "ends_at": _iso(ends)})
    session.commit()
    return _sup_out(s)


@router.patch("/suppressions/{sid}", summary="Edit a suppression")
def patch_suppression(sid: str, payload: DetSuppressionPatch, request: Request,
                      session: TenantSession, principal: Write) -> dict:
    s = session.get(Suppression, _uuid(sid, "suppression"))
    if s is None or s.organization_id != principal.organization_id:
        raise HTTPException(404, "no such suppression")
    changes = payload.model_dump(exclude_unset=True)
    try:
        if "conditions" in changes and changes["conditions"] is not None:
            changes["conditions"] = alerts_mod.validate_conditions(changes["conditions"])
    except alerts_mod.AlertError as exc:
        raise HTTPException(422, str(exc)) from None
    before = _sup_out(s)
    for k, v in changes.items():
        if k in ("starts_at", "ends_at"):
            v = _aware(v)
        if v is not None or k in ("starts_at", "ends_at"):
            setattr(s, k, v)
    if s.starts_at and s.ends_at and s.ends_at <= s.starts_at:
        raise HTTPException(422, "ends_at must be after starts_at")
    _audit(session, request, principal, "detection.suppression.edit", "detection_suppression", s.id,
           s.name, audit.diff(before, _sup_out(s)))
    session.commit()
    return _sup_out(s)


@router.delete("/suppressions/{sid}", status_code=204, response_model=None, summary="Delete a suppression")
def delete_suppression(sid: str, request: Request, session: TenantSession, principal: Write) -> None:
    s = session.get(Suppression, _uuid(sid, "suppression"))
    if s is None or s.organization_id != principal.organization_id:
        raise HTTPException(404, "no such suppression")
    _audit(session, request, principal, "detection.suppression.delete", "detection_suppression", s.id,
           s.name, {"conditions": s.conditions})
    session.delete(s)
    session.commit()


@router.get("/exceptions", summary="Rule exceptions")
def list_exceptions(session: TenantSession, principal: Read, rule_id: uuid.UUID | None = None,
                    include_expired: bool = False) -> dict:
    stmt = select(RuleException).where(RuleException.organization_id == principal.organization_id)
    if rule_id:
        stmt = stmt.where(RuleException.rule_id == rule_id)
    if not include_expired:
        stmt = stmt.where(RuleException.expires_at > dt.datetime.now(UTC))
    rows = session.execute(stmt.order_by(RuleException.expires_at)).scalars()
    return {"items": [_exc_out(x) for x in rows]}


@router.post("/exceptions", status_code=201, summary="Create an exception (with expiry and reason)")
def create_exception(payload: DetExceptionWrite, request: Request, session: TenantSession,
                     principal: Write) -> dict:
    _check_rule_ref(session, principal, payload.rule_id)
    expires = _aware(payload.expires_at)
    now = dt.datetime.now(UTC)
    if expires <= now:
        raise HTTPException(422, "expires_at must be in the future")
    if expires > now + dt.timedelta(days=366):
        raise HTTPException(422, "an exception expires within a year; renew it when it is still needed")
    try:
        conds = alerts_mod.validate_conditions(payload.conditions)
    except alerts_mod.AlertError as exc:
        raise HTTPException(422, str(exc)) from None
    x = RuleException(organization_id=principal.organization_id, rule_id=payload.rule_id,
                      conditions=conds, reason=payload.reason, expires_at=expires,
                      created_by_label=principal.label)
    session.add(x)
    session.flush()
    _audit(session, request, principal, "detection.exception.create", "detection_exception", x.id, None,
           {"rule_id": str(payload.rule_id) if payload.rule_id else None, "conditions": conds,
            "expires_at": _iso(expires), "reason": payload.reason[:200]})
    session.commit()
    return _exc_out(x)


@router.patch("/exceptions/{xid}", summary="Edit or renew an exception")
def patch_exception(xid: str, payload: DetExceptionPatch, request: Request, session: TenantSession,
                    principal: Write) -> dict:
    x = session.get(RuleException, _uuid(xid, "exception"))
    if x is None or x.organization_id != principal.organization_id:
        raise HTTPException(404, "no such exception")
    before = _exc_out(x)
    now = dt.datetime.now(UTC)
    if payload.conditions is not None:
        try:
            x.conditions = alerts_mod.validate_conditions(payload.conditions)
        except alerts_mod.AlertError as exc:
            raise HTTPException(422, str(exc)) from None
    if payload.reason is not None:
        x.reason = payload.reason
    if payload.expires_at is not None:
        expires = _aware(payload.expires_at)
        if expires > now + dt.timedelta(days=366):
            raise HTTPException(422, "an exception expires within a year")
        x.expires_at = expires
    _audit(session, request, principal, "detection.exception.edit", "detection_exception", x.id, None,
           audit.diff(before, _exc_out(x)))
    session.commit()
    return _exc_out(x)


@router.delete("/exceptions/{xid}", status_code=204, response_model=None, summary="Delete an exception")
def delete_exception(xid: str, request: Request, session: TenantSession, principal: Write) -> None:
    x = session.get(RuleException, _uuid(xid, "exception"))
    if x is None or x.organization_id != principal.organization_id:
        raise HTTPException(404, "no such exception")
    _audit(session, request, principal, "detection.exception.delete", "detection_exception", x.id, None,
           {"conditions": x.conditions, "reason": x.reason[:200]})
    session.delete(x)
    session.commit()


# ==========================================================================
# ATT&CK
# ==========================================================================
@router.get("/attack/techniques", summary="ATT&CK techniques (search)")
def attack_techniques(principal: Read, q: str | None = Query(None, max_length=100),
                      limit: int = Query(50, ge=1, le=1000)) -> dict:
    cat = attack.catalogue()
    return {"items": attack.search(q, limit), "tactics": cat["tactics"], "version": cat.get("version"),
            "attribution": attack.ATTRIBUTION}


@router.get("/attack/coverage", summary="ATT&CK coverage matrix (techniques x live rules)")
def attack_coverage(session: TenantSession, principal: Read, include_disabled: bool = False) -> dict:
    return attack.coverage(session, principal.organization_id, include_disabled=include_disabled)


# ==========================================================================
# settings
# ==========================================================================
@router.get("/settings", summary="Detection settings of this organization")
def get_detection_settings(session: TenantSession, principal: Read) -> dict:
    return get_settings(session, principal.organization_id)


#: Body of PUT /settings: exactly the setting names the service knows (types are checked there).
DetectionSettingsIn = create_model("DetectionSettingsIn", __config__=ConfigDict(extra="forbid"),
                                   **{k: (Any, None) for k in SETTINGS_DEFAULTS})


@router.put("/settings", summary="Change detection settings")
def put_detection_settings(payload: DetectionSettingsIn, request: Request, session: TenantSession,
                           principal: Admin) -> dict:
    before = get_settings(session, principal.organization_id)
    try:
        after = put_settings(session, principal.organization_id, payload.model_dump(exclude_unset=True))
    except SettingsError as exc:
        raise HTTPException(422, str(exc)) from None
    _audit(session, request, principal, "detection.settings", "detection_settings", None, None,
           audit.diff(before, after))
    session.commit()
    return after


@router.get("/meta", summary="Enumerations for the console")
def meta(principal: Read) -> dict:
    return {"rule_types": list(RULE_TYPES), "statuses": list(RULE_STATUSES),
            "severities": list(SEVERITIES), "alert_statuses": list(ALERT_STATUSES),
            "resolutions": list(RESOLUTIONS), "actions": list(rules_mod.ACTIONS),
            "entity_types": list(engine.ENTITY_TYPES), "condition_ops": list(alerts_mod.COND_OPS),
            "context_types": list(rules_mod.CONTEXT_TYPES)}
