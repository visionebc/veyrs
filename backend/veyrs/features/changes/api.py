"""Change management API (`/changes`). Mounted behind the module guard.

Permissions: `change:read` (requests, calendar, windows, policies),
`change:write` (create, edit, submit, approve/reject -- the approver must be a
listed approver and not the requester --, schedule, implement, verify),
`change:delete` (cancel), `change:admin` (change windows and policies). Every
write is audited. Windows are the shared maintenance windows (one table for
the platform); routes here work whether or not the events module is on.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from ...security.deps import Principal, TenantSession, audit_actor, refuse_api_key, require
from ...services import audit
from ..events import maintenance
from ..events.models import MaintenanceWindow
from . import service
from .models import CHANGE_TYPES, STATES, ChangePolicy, ChangeRequest

router = APIRouter(prefix="/changes", tags=["Change management"])

Read = Annotated[Principal, Depends(require("change:read"))]
Write = Annotated[Principal, Depends(require("change:write"))]
Delete = Annotated[Principal, Depends(require("change:delete"))]
Admin = Annotated[Principal, Depends(require("change:admin"))]
UTC = dt.timezone.utc


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _change(session, org_id: uuid.UUID, cid: uuid.UUID) -> ChangeRequest:  # noqa: ANN001
    c = session.get(ChangeRequest, cid)
    if c is None or c.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such change")
    return c


def _err(exc: Exception) -> HTTPException:
    text = str(exc)
    code = status.HTTP_403_FORBIDDEN if ("cannot approve" in text or "not one of the approvers" in text
                                          or "implementer cannot" in text) else status.HTTP_409_CONFLICT
    return HTTPException(code, text)


# ==========================================================================
# change requests
# ==========================================================================
class ChangeVerificationPlan(BaseModel):
    method: Literal["rescan", "version_check", "manual"] = "rescan"
    tool: str | None = Field(default=None, max_length=40, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    notes: str | None = Field(default=None, max_length=2000)


class ChangeCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=20000)
    change_type: Literal["standard", "normal", "emergency"] = "normal"
    implementation_plan: str | None = Field(default=None, max_length=20000)
    backout_plan: str | None = Field(default=None, max_length=20000)
    verification_plan: ChangeVerificationPlan = Field(default_factory=ChangeVerificationPlan)
    emergency_justification: str | None = Field(default=None, max_length=4000)
    asset_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)
    finding_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)
    ticket_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)
    script_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)
    risk_override: Literal["low", "medium", "high", "critical"] | None = None
    impact_summary: str | None = Field(default=None, max_length=4000)
    users_affected: str | None = Field(default=None, max_length=1000)


class ChangePatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=20000)
    change_type: Literal["standard", "normal", "emergency"] | None = None
    implementation_plan: str | None = Field(default=None, max_length=20000)
    backout_plan: str | None = Field(default=None, max_length=20000)
    verification_plan: ChangeVerificationPlan | None = None
    emergency_justification: str | None = Field(default=None, max_length=4000)
    asset_ids: list[uuid.UUID] | None = Field(default=None, max_length=500)
    finding_ids: list[uuid.UUID] | None = Field(default=None, max_length=500)
    ticket_ids: list[uuid.UUID] | None = Field(default=None, max_length=100)
    script_ids: list[uuid.UUID] | None = Field(default=None, max_length=100)
    risk_override: Literal["low", "medium", "high", "critical"] | None = None
    review_notes: str | None = Field(default=None, max_length=20000)


class ChangeDecision(BaseModel):
    decision: Literal["approved", "rejected"]
    comment: str | None = Field(default=None, max_length=2000)


class ChangeSchedule(BaseModel):
    start: dt.datetime
    end: dt.datetime
    outside_window_reason: str | None = Field(default=None, max_length=2000)


class ChangeOutcome(BaseModel):
    note: str | None = Field(default=None, max_length=4000)


class ChangeVerificationResult(BaseModel):
    passed: bool
    evidence: dict = Field(default_factory=dict)


def _values(payload: BaseModel, *, exclude_unset: bool) -> dict:
    data = payload.model_dump(exclude_unset=exclude_unset)
    for key in ("asset_ids", "finding_ids", "ticket_ids", "script_ids"):
        if data.get(key) is not None:
            data[key] = sorted({str(x) for x in data[key]})
    if "verification_plan" in data and data["verification_plan"] is not None:
        data["verification_plan"] = {k: v for k, v in data["verification_plan"].items() if v is not None}
    summary, users = data.pop("impact_summary", None), data.pop("users_affected", None)
    if summary is not None or users is not None:
        data["impact"] = {"summary": summary, "users_affected": users}
    return {k: v for k, v in data.items() if not (exclude_unset and v is None and k != "risk_override")}


@router.get("/requests", summary="Change requests")
def list_changes(session: TenantSession, principal: Read, state: str | None = Query(None, max_length=20),
                 change_type: str | None = Query(None, max_length=20), q: str | None = Query(None, max_length=100),
                 limit: int = Query(100, ge=1, le=500)) -> dict:
    stmt = select(ChangeRequest).where(ChangeRequest.organization_id == principal.organization_id)
    if state:
        stmt = stmt.where(ChangeRequest.state == state)
    if change_type:
        stmt = stmt.where(ChangeRequest.change_type == change_type)
    if q:
        stmt = stmt.where(ChangeRequest.title.ilike(f"%{q}%") | ChangeRequest.reference.ilike(f"%{q}%"))
    rows = session.execute(stmt.order_by(ChangeRequest.created_at.desc()).limit(limit)).scalars().all()
    counts = dict(session.execute(select(ChangeRequest.state, func.count(ChangeRequest.id)).where(
        ChangeRequest.organization_id == principal.organization_id).group_by(ChangeRequest.state)).all())
    return {"items": [service.change_dict(session, c) for c in rows], "states": counts,
            "types": list(CHANGE_TYPES), "all_states": list(STATES)}


@router.post("/requests", status_code=status.HTTP_201_CREATED, summary="Draft a change request")
def create_change(payload: ChangeCreate, request: Request, session: TenantSession, principal: Write) -> dict:
    try:
        c = service.create(session, principal.organization_id, actor_id=principal.user_id,
                           actor_label=principal.label, values=_values(payload, exclude_unset=False))
    except service.ChangeError as exc:
        raise HTTPException(422, str(exc)) from None
    _audit(session, request, principal, "change.create", "change_request", c.id, c.reference,
           {"title": c.title, "type": c.change_type, "risk": c.risk_level})
    session.commit()
    return service.change_dict(session, c, full=True)


@router.get("/requests/{change_id}", summary="One change request with approvals and history")
def get_change(change_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    return service.change_dict(session, _change(session, principal.organization_id, change_id), full=True)


@router.patch("/requests/{change_id}", summary="Edit a change (scope only while draft)")
def patch_change(change_id: uuid.UUID, payload: ChangePatch, request: Request, session: TenantSession,
                 principal: Write) -> dict:
    c = _change(session, principal.organization_id, change_id)
    values = _values(payload, exclude_unset=True)
    before = {k: getattr(c, k) for k in values}
    try:
        service.update(session, c, values, principal.label)
    except service.ChangeError as exc:
        raise HTTPException(409, str(exc)) from None
    _audit(session, request, principal, "change.update", "change_request", c.id, c.reference,
           audit.diff(before, {k: getattr(c, k) for k in values}))
    session.commit()
    return service.change_dict(session, c, full=True)


def _action(name: str, fn):  # noqa: ANN001, ANN202
    def handler(change_id: uuid.UUID, request: Request, session: TenantSession, principal: Write,
                payload: ChangeOutcome | None = None) -> dict:
        c = _change(session, principal.organization_id, change_id)
        before = c.state
        try:
            extra = fn(session, c, principal, payload)
        except service.ChangeError as exc:
            raise _err(exc) from None
        _audit(session, request, principal, f"change.{name}", "change_request", c.id, c.reference,
               {"from": before, "to": c.state, **(extra or {})})
        session.commit()
        return service.change_dict(session, c, full=True)

    handler.__name__ = f"change_{name}"
    return handler


def _submit(session, c, principal, payload):  # noqa: ANN001, ANN202
    service.submit(session, c, actor_id=principal.user_id, actor_label=principal.label)


def _start(session, c, principal, payload):  # noqa: ANN001, ANN202
    service.start_implementation(session, c, actor_id=principal.user_id, actor_label=principal.label)


def _complete(session, c, principal, payload):  # noqa: ANN001, ANN202
    if c.state != "implementing":
        raise service.ChangeError("only a change being implemented can be completed")
    service.move(session, c, "implemented", principal.label, actor_id=principal.user_id,
                 details={"note": payload.note if payload else None})


def _backout(session, c, principal, payload):  # noqa: ANN001, ANN202
    if c.state not in ("implementing", "implemented"):
        raise service.ChangeError("only a change being or just implemented can be backed out")
    c.verification_result = {"status": "backed_out", "note": payload.note if payload else None}
    c.post_review_required = True
    service.move(session, c, "failed", principal.label, actor_id=principal.user_id, details={"backed_out": True})


def _verify_request(session, c, principal, payload):  # noqa: ANN001, ANN202
    return service.request_verification(session, c, actor_id=principal.user_id, actor_label=principal.label)


def _close(session, c, principal, payload):  # noqa: ANN001, ANN202
    if c.post_review_required and not ((payload.note if payload else None) or c.review_notes):
        raise service.ChangeError("this change needs a post-implementation review note before closing")
    if payload and payload.note:
        c.review_notes = payload.note
    service.move(session, c, "closed", principal.label, actor_id=principal.user_id)


router.post("/requests/{change_id}/submit", summary="Submit for approval (CAB)")(_action("submit", _submit))
router.post("/requests/{change_id}/start", summary="Start the implementation")(_action("start", _start))
router.post("/requests/{change_id}/complete", summary="Mark implemented")(_action("complete", _complete))
router.post("/requests/{change_id}/backout", summary="Record a backout (failed change)")(_action("backout", _backout))
router.post("/requests/{change_id}/verify-request",
            summary="Request the post-implementation verification (rescan per asset)")(_action("verify_request",
                                                                                              _verify_request))
router.post("/requests/{change_id}/close", summary="Close the change")(_action("close", _close))


@router.post("/requests/{change_id}/decide", summary="Approve or reject (listed approvers only)")
def decide_change(change_id: uuid.UUID, payload: ChangeDecision, request: Request, session: TenantSession,
                  principal: Read) -> dict:
    # change:read, not change:write: the authority to decide is being LISTED as an
    # approver by the change policy (a CAB member need not author changes).
    refuse_api_key(principal, "deciding a change")
    c = _change(session, principal.organization_id, change_id)
    try:
        result = service.decide(session, c, actor_id=principal.user_id, actor_label=principal.label,
                                decision=payload.decision, comment=payload.comment)
    except service.ChangeError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, f"change.{payload.decision}", "change_request", c.id, c.reference,
           {**result, "comment": payload.comment})
    session.commit()
    return service.change_dict(session, c, full=True)


@router.post("/requests/{change_id}/schedule", summary="Schedule inside an approved change window")
def schedule_change(change_id: uuid.UUID, payload: ChangeSchedule, request: Request, session: TenantSession,
                    principal: Write) -> dict:
    c = _change(session, principal.organization_id, change_id)
    try:
        service.schedule(session, c, start=payload.start, end=payload.end, actor_id=principal.user_id,
                         actor_label=principal.label, outside_window_reason=payload.outside_window_reason)
    except service.ChangeError as exc:
        raise HTTPException(409, str(exc)) from None
    _audit(session, request, principal, "change.schedule", "change_request", c.id, c.reference,
           {"start": payload.start.isoformat(), "end": payload.end.isoformat(),
            "window_id": str(c.window_id) if c.window_id else None, "outside_window": c.outside_window})
    session.commit()
    return service.change_dict(session, c, full=True)


@router.post("/requests/{change_id}/verification", summary="Record the verification result")
def record_verification(change_id: uuid.UUID, payload: ChangeVerificationResult, request: Request,
                        session: TenantSession, principal: Write) -> dict:
    c = _change(session, principal.organization_id, change_id)
    try:
        result = service.record_verification(session, c, passed=payload.passed, actor_id=principal.user_id,
                                             actor_label=principal.label, evidence=payload.evidence)
    except service.ChangeError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "change.verification", "change_request", c.id, c.reference,
           {"status": result["status"], "findings": result.get("findings")})
    session.commit()
    return service.change_dict(session, c, full=True)


@router.post("/requests/{change_id}/cancel", summary="Cancel a change")
def cancel_change(change_id: uuid.UUID, request: Request, session: TenantSession, principal: Delete) -> dict:
    c = _change(session, principal.organization_id, change_id)
    before = c.state
    try:
        service.move(session, c, "cancelled", principal.label, actor_id=principal.user_id)
    except service.ChangeError as exc:
        raise HTTPException(409, str(exc)) from None
    _audit(session, request, principal, "change.cancel", "change_request", c.id, c.reference, {"from": before})
    session.commit()
    return service.change_dict(session, c)


# ==========================================================================
# calendar and the next window
# ==========================================================================
@router.get("/calendar", summary="Scheduled changes and window occurrences in a period")
def calendar(session: TenantSession, principal: Read, start: dt.datetime | None = None,
             end: dt.datetime | None = None) -> dict:
    now = dt.datetime.now(UTC)
    start = (start or now - dt.timedelta(days=7))
    end = (end or now + dt.timedelta(days=35))
    start = start if start.tzinfo else start.replace(tzinfo=UTC)
    end = end if end.tzinfo else end.replace(tzinfo=UTC)
    if end <= start or end - start > dt.timedelta(days=120):
        raise HTTPException(422, "the period must be positive and at most 120 days")
    changes = session.execute(select(ChangeRequest).where(
        ChangeRequest.organization_id == principal.organization_id,
        ChangeRequest.scheduled_start.is_not(None), ChangeRequest.scheduled_start < end,
        ChangeRequest.scheduled_end > start)).scalars().all()
    windows = []
    for w in maintenance.windows(session, principal.organization_id, enabled_only=True):
        for ws, we in service.occurrences(w, start, end):
            windows.append({"window_id": str(w.id), "name": w.name, "starts_at": ws.isoformat(),
                            "ends_at": we.isoformat(), "scope": {"assets": len(w.asset_ids or []),
                                                                 "hosts": len(w.hostnames or []),
                                                                 "cidrs": len(w.cidrs or [])}})
    return {"start": start.isoformat(), "end": end.isoformat(),
            "changes": [service.change_dict(session, c) for c in changes],
            "windows": sorted(windows, key=lambda x: x["starts_at"])}


@router.get("/next-window", summary="The next approved change window covering these assets")
def next_window(session: TenantSession, principal: Read, asset_id: list[uuid.UUID] = Query(default_factory=list),
                after: dt.datetime | None = None) -> dict:
    return {"window": service.window_for(session, principal.organization_id, [str(a) for a in asset_id],
                                         after or dt.datetime.now(UTC))}


# ==========================================================================
# windows (shared maintenance windows) and policies
# ==========================================================================
class ChangeWindowWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    kind: Literal["one_off", "weekly"] = "weekly"
    starts_at: dt.datetime | None = None
    ends_at: dt.datetime | None = None
    weekdays: list[int] = Field(default_factory=list, max_length=7)
    start_time: str | None = Field(default=None, max_length=5)
    duration_minutes: int | None = None
    timezone: str = Field(default="UTC", max_length=64)
    asset_ids: list[str] = Field(default_factory=list, max_length=1000)
    hostnames: list[str] = Field(default_factory=list, max_length=1000)
    cidrs: list[str] = Field(default_factory=list, max_length=256)
    enabled: bool = True


class ChangeWindowPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    kind: Literal["one_off", "weekly"] | None = None
    starts_at: dt.datetime | None = None
    ends_at: dt.datetime | None = None
    weekdays: list[int] | None = Field(default=None, max_length=7)
    start_time: str | None = Field(default=None, max_length=5)
    duration_minutes: int | None = None
    timezone: str | None = Field(default=None, max_length=64)
    asset_ids: list[str] | None = Field(default=None, max_length=1000)
    hostnames: list[str] | None = Field(default=None, max_length=1000)
    cidrs: list[str] | None = Field(default=None, max_length=256)
    enabled: bool | None = None


_W_FIELDS = ("name", "description", "kind", "starts_at", "ends_at", "weekdays", "start_time",
             "duration_minutes", "timezone", "asset_ids", "hostnames", "cidrs", "enabled")


def _window(session, org_id: uuid.UUID, wid: uuid.UUID) -> MaintenanceWindow:  # noqa: ANN001
    w = session.get(MaintenanceWindow, wid)
    if w is None or w.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such window")
    return w


@router.get("/windows", summary="Change windows (the shared maintenance windows)")
def list_windows(session: TenantSession, principal: Read) -> dict:
    now = dt.datetime.now(UTC)
    return {"items": [maintenance.as_dict(w, now) for w in
                      maintenance.windows(session, principal.organization_id, enabled_only=False)]}


@router.post("/windows", status_code=status.HTTP_201_CREATED, summary="Add a change window")
def create_window(payload: ChangeWindowWrite, request: Request, session: TenantSession, principal: Admin) -> dict:
    try:
        values = maintenance.validate(payload.model_dump())
    except maintenance.WindowError as exc:
        raise HTTPException(422, str(exc)) from None
    w = MaintenanceWindow(organization_id=principal.organization_id, created_by_label=principal.label, **values)
    session.add(w)
    session.flush()
    _audit(session, request, principal, "change.window.create", "maintenance_window", w.id, w.name,
           {k: getattr(w, k) for k in _W_FIELDS})
    session.commit()
    return maintenance.as_dict(w)


@router.patch("/windows/{window_id}", summary="Change a change window")
def patch_window(window_id: uuid.UUID, payload: ChangeWindowPatch, request: Request, session: TenantSession,
                 principal: Admin) -> dict:
    w = _window(session, principal.organization_id, window_id)
    before = {k: getattr(w, k) for k in _W_FIELDS}
    try:
        values = maintenance.validate({**before, **payload.model_dump(exclude_unset=True)})
    except maintenance.WindowError as exc:
        raise HTTPException(422, str(exc)) from None
    for k, v in values.items():
        setattr(w, k, v)
    session.flush()
    _audit(session, request, principal, "change.window.update", "maintenance_window", w.id, w.name,
           audit.diff(before, {k: getattr(w, k) for k in _W_FIELDS}))
    session.commit()
    return maintenance.as_dict(w)


@router.delete("/windows/{window_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a change window")
def delete_window(window_id: uuid.UUID, request: Request, session: TenantSession, principal: Admin) -> Response:
    w = _window(session, principal.organization_id, window_id)
    used = session.execute(select(func.count(ChangeRequest.id)).where(
        ChangeRequest.window_id == w.id, ChangeRequest.state == "scheduled")).scalar_one()
    if used:
        raise HTTPException(409, f"{used} scheduled change(s) use this window; reschedule them first")
    _audit(session, request, principal, "change.window.delete", "maintenance_window", w.id, w.name,
           {k: getattr(w, k) for k in _W_FIELDS})
    session.delete(w)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def _role_reads_changes(session, org_id: uuid.UUID, slug: str) -> bool:  # noqa: ANN001
    from sqlalchemy import or_

    from ...models import Role
    from ...security import permissions as perms

    for role in session.execute(select(Role).where(
            Role.slug == slug, or_(Role.organization_id.is_(None), Role.organization_id == org_id))).scalars():
        if "change:read" in perms.expand(list(role.permissions or [])):
            return True
    return False


class ChangePolicyWrite(BaseModel):
    approvers: list[dict] = Field(default_factory=list, max_length=20)
    min_approvals: int = Field(1, ge=0, le=10)
    auto_approve: bool = False
    require_window: bool = True
    require_approved_scripts: bool = True


@router.get("/policies", summary="Approval policy per change type")
def list_policies(session: TenantSession, principal: Read) -> dict:
    return {"items": [service.policy_for(session, principal.organization_id, t) for t in CHANGE_TYPES]}


@router.put("/policies/{change_type}", summary="Set the approval policy of a change type")
def put_policy(change_type: Literal["standard", "normal", "emergency"], payload: ChangePolicyWrite, request: Request,
               session: TenantSession, principal: Admin) -> dict:
    from ...models import User
    from ..soar.steps import role_exists

    approvers = []
    for entry in payload.approvers:
        kind, value = str(entry.get("kind") or ""), str(entry.get("value") or "")
        if kind == "role" and role_exists(session, principal.organization_id, value):
            if not _role_reads_changes(session, principal.organization_id, value):
                raise HTTPException(422, f"role {value!r} cannot read changes (change:read); an approver must "
                                         "be able to see what it approves")
            approvers.append({"kind": "role", "value": value})
        elif kind == "user":
            try:
                u = session.get(User, uuid.UUID(value))
            except ValueError:
                u = None
            if u is None or u.organization_id != principal.organization_id:
                raise HTTPException(422, f"no user {value!r}")
            approvers.append({"kind": "user", "value": value})
        else:
            raise HTTPException(422, f"approver {entry!r}: kind is role (an existing role slug) or user")
    if payload.auto_approve and change_type != "standard":
        raise HTTPException(422, "only standard changes may be pre-approved")
    if change_type != "standard" and not approvers:
        raise HTTPException(422, "normal and emergency changes need at least one approver")
    if payload.min_approvals > max(1, len(approvers)) and change_type != "standard":
        raise HTTPException(422, "min_approvals is more than the number of approvers")
    row = session.execute(select(ChangePolicy).where(ChangePolicy.organization_id == principal.organization_id,
                                                     ChangePolicy.change_type == change_type)).scalars().first()
    before = service.policy_for(session, principal.organization_id, change_type)
    if row is None:
        row = ChangePolicy(organization_id=principal.organization_id, change_type=change_type)
        session.add(row)
    row.approvers, row.min_approvals, row.auto_approve = approvers, payload.min_approvals, payload.auto_approve
    row.require_window, row.require_approved_scripts = payload.require_window, payload.require_approved_scripts
    row.updated_by_label = principal.label
    session.flush()
    after = service.policy_for(session, principal.organization_id, change_type)
    _audit(session, request, principal, "change.policy.update", "change_policy", row.id, change_type,
           audit.diff({k: before.get(k) for k in after if k != "id"}, {k: after[k] for k in after if k != "id"}))
    session.commit()
    return after
