"""Cases API (`/cases`). Mounted behind the module guard (404 while off).

Permissions: ``case:read`` (lists, case detail, timeline, related records,
evidence download), ``case:write`` (create, edit, status, assign, escalate,
tasks, notes, observables, evidence upload, links, merge, review, ticket),
``case:delete`` (unlink, withdraw evidence), ``case:admin`` (settings).
Every write is audited; so is every evidence download.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile
from pydantic import BaseModel, ConfigDict, Field, create_model
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, undefer
from starlette.concurrency import run_in_threadpool

from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit
from . import service as svc
from .config import DEFAULTS as SETTINGS_DEFAULTS, CaseSettingsError, get_settings, put_settings
from .models import (
    CASE_STATUSES, LINK_KINDS, OBSERVABLE_TYPES, OPEN_STATUSES, PAP, PRIORITIES, RESOLUTIONS,
    SEVERITIES, TASK_STATUSES, TLP, Case, CaseEvidence, CaseNote, CaseObservable, CaseReview, CaseTask,
)

router = APIRouter(prefix="/cases", tags=["cases"])
UTC = dt.timezone.utc

Read = Annotated[Principal, Depends(require("case:read"))]
Write = Annotated[Principal, Depends(require("case:write"))]
Delete = Annotated[Principal, Depends(require("case:delete"))]
Admin = Annotated[Principal, Depends(require("case:admin"))]


def _audit(session: Session, request: Request, principal: Principal, action: str, object_id: Any,
           label: str | None, changes: dict | None = None, object_type: str = "case") -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _case(session: Session, principal: Principal, case_id: str) -> Case:
    try:
        cid = uuid.UUID(str(case_id))
    except ValueError:
        raise HTTPException(404, "no such case") from None
    case = svc.get_case(session, principal.organization_id, cid)
    if case is None:
        raise HTTPException(404, "no such case")
    return case


def _err(exc: svc.CaseError) -> HTTPException:
    return HTTPException(exc.status, str(exc))


def _iso(t: dt.datetime | None) -> str | None:
    return t.isoformat() if t else None


def _label(case: Case) -> str:
    return f"#{case.number} {case.title}"[:200]


# ==========================================================================
# cases
# ==========================================================================
class CaseCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    description: str = Field(default="", max_length=50000)
    severity: Literal[SEVERITIES] = "medium"  # type: ignore[valid-type]
    priority: Literal[PRIORITIES] | None = None  # type: ignore[valid-type]
    tlp: Literal[TLP] | None = None  # type: ignore[valid-type]
    pap: Literal[PAP] | None = None  # type: ignore[valid-type]
    tags: list[str] = Field(default_factory=list, max_length=30)
    team_id: uuid.UUID | None = None
    assignee_id: uuid.UUID | None = None
    entities: list[dict] = Field(default_factory=list, max_length=100)
    alert_ids: list[uuid.UUID] = Field(default_factory=list, max_length=200)


class CasePatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=500)
    description: str | None = Field(default=None, max_length=50000)
    severity: Literal[SEVERITIES] | None = None  # type: ignore[valid-type]
    priority: Literal[PRIORITIES] | None = None  # type: ignore[valid-type]
    tlp: Literal[TLP] | None = None  # type: ignore[valid-type]
    pap: Literal[PAP] | None = None  # type: ignore[valid-type]
    tags: list[str] | None = Field(default=None, max_length=30)
    team_id: uuid.UUID | None = None
    owner_id: uuid.UUID | None = None


class CaseStatusChange(BaseModel):
    status: Literal[CASE_STATUSES]  # type: ignore[valid-type]
    resolution: Literal[RESOLUTIONS] | None = None  # type: ignore[valid-type]
    note: str = Field(default="", max_length=5000)


class CaseAssign(BaseModel):
    assignee_id: uuid.UUID | None = None
    to_me: bool = False


class CaseEscalate(BaseModel):
    reason: str = Field(..., min_length=3, max_length=2000)
    team_id: uuid.UUID | None = None


class CaseMerge(BaseModel):
    case_ids: list[uuid.UUID] = Field(..., min_length=1, max_length=50)


@router.get("", summary="Cases")
def list_cases(session: TenantSession, principal: Read,
               status: str | None = Query(None, description="comma-separated; 'open' = all open"),
               severity: str | None = None, assignee: str | None = Query(None, description="me | none | id"),
               team_id: uuid.UUID | None = None, tag: str | None = None,
               q: str | None = Query(None, max_length=200), overdue: bool = False,
               include_merged: bool = False,
               limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    org = principal.organization_id
    stmt = select(Case).where(Case.organization_id == org)
    if not include_merged:
        stmt = stmt.where(Case.merged_into_id.is_(None))
    if status:
        wanted: set[str] = set()
        for s in status.split(","):
            wanted |= set(OPEN_STATUSES) if s.strip() == "open" else {s.strip()}
        stmt = stmt.where(Case.status.in_(sorted(wanted)))
    if severity:
        stmt = stmt.where(Case.severity.in_([s.strip() for s in severity.split(",")]))
    if assignee == "me":
        stmt = stmt.where(Case.assignee_id == principal.user_id)
    elif assignee == "none":
        stmt = stmt.where(Case.assignee_id.is_(None))
    elif assignee:
        try:
            stmt = stmt.where(Case.assignee_id == uuid.UUID(assignee))
        except ValueError:
            raise HTTPException(422, "assignee must be me, none or a user id") from None
    if team_id:
        stmt = stmt.where(Case.team_id == team_id)
    if tag:
        stmt = stmt.where(Case.tags.contains([tag]))
    if q:
        like = f"%{q.replace('%', '').replace('_', '')}%"
        conds = [Case.title.ilike(like)]
        if q.lstrip("#").isdigit():
            conds.append(Case.number == int(q.lstrip("#")))
        stmt = stmt.where(or_(*conds))
    if overdue:
        stmt = stmt.where(Case.status.in_(OPEN_STATUSES), Case.resolve_due_at < dt.datetime.now(UTC))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(stmt.order_by(Case.last_activity_at.desc()).limit(limit).offset(offset)).scalars()
    return {"items": [svc.serialize(c) for c in rows], "total": total}


@router.get("/summary", summary="Case counts for the queue header")
def cases_summary(session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    now = dt.datetime.now(UTC)
    base = [Case.organization_id == org, Case.merged_into_id.is_(None)]
    by_status = dict(session.execute(select(Case.status, func.count()).where(*base).group_by(Case.status)).all())
    open_sev = dict(session.execute(select(Case.severity, func.count()).where(
        *base, Case.status.in_(OPEN_STATUSES)).group_by(Case.severity)).all())
    overdue = session.execute(select(func.count()).where(
        *base, Case.status.in_(OPEN_STATUSES), Case.resolve_due_at < now)).scalar_one()
    since = now - dt.timedelta(days=30)
    mtta = session.execute(select(func.avg(func.extract("epoch", Case.acknowledged_at - Case.created_at))).where(
        *base, Case.created_at >= since, Case.acknowledged_at.is_not(None))).scalar()
    mttr = session.execute(select(func.avg(func.extract("epoch", Case.resolved_at - Case.created_at))).where(
        *base, Case.created_at >= since, Case.resolved_at.is_not(None))).scalar()
    return {"by_status": by_status, "open_by_severity": open_sev, "overdue": overdue,
            "open": sum(by_status.get(s, 0) for s in OPEN_STATUSES),
            "mtta_seconds": round(float(mtta), 1) if mtta is not None else None,
            "mttr_seconds": round(float(mttr), 1) if mttr is not None else None}


@router.post("", status_code=201, summary="Open a case")
def create_case(payload: CaseCreate, request: Request, session: TenantSession, principal: Write) -> dict:
    try:
        case = svc.create_case(session, principal.organization_id, title=payload.title,
                               severity=payload.severity, description=payload.description,
                               priority=payload.priority, tlp=payload.tlp, pap=payload.pap,
                               tags=payload.tags, team_id=payload.team_id, assignee_id=payload.assignee_id,
                               entities=payload.entities, actor_id=principal.user_id,
                               actor_label=principal.label)
        for aid in payload.alert_ids:
            svc.add_link(session, case, "alert", str(aid), actor_label=principal.label,
                         actor_id=principal.user_id)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.create", case.id, _label(case),
           {"severity": case.severity, "alerts": len(payload.alert_ids)})
    session.commit()
    return svc.serialize(case, full=True)


@router.get("/settings", summary="Case settings of this organization")
def get_case_settings(session: TenantSession, principal: Read) -> dict:
    return get_settings(session, principal.organization_id)


#: Body of PUT /settings: exactly the setting names the service knows (types are checked there).
CaseSettingsIn = create_model("CaseSettingsIn", __config__=ConfigDict(extra="forbid"),
                              **{k: (Any, None) for k in SETTINGS_DEFAULTS})


@router.put("/settings", summary="Change case settings (grouping, SLA, review policy)")
def put_case_settings(payload: CaseSettingsIn, request: Request, session: TenantSession,
                      principal: Admin) -> dict:
    before = get_settings(session, principal.organization_id)
    try:
        after = put_settings(session, principal.organization_id, payload.model_dump(exclude_unset=True))
    except CaseSettingsError as exc:
        raise HTTPException(422, str(exc)) from None
    audit.record(session, action="case.settings", object_type="case_settings", object_id=None,
                 changes=audit.diff(before, after), **audit_actor(request, principal))
    session.commit()
    return after


@router.get("/meta", summary="Enumerations for the console")
def cases_meta(principal: Read) -> dict:
    return {"statuses": list(CASE_STATUSES), "severities": list(SEVERITIES), "priorities": list(PRIORITIES),
            "tlp": list(TLP), "pap": list(PAP), "resolutions": list(RESOLUTIONS),
            "task_statuses": list(TASK_STATUSES), "link_kinds": list(LINK_KINDS),
            "observable_types": list(OBSERVABLE_TYPES)}


@router.get("/{case_id}", summary="One case")
def get_case(case_id: str, session: TenantSession, principal: Read) -> dict:
    case = _case(session, principal, case_id)
    out = svc.serialize(case, full=True)
    out["counts"] = {
        "tasks": session.execute(select(func.count()).where(CaseTask.case_id == case.id)).scalar_one(),
        "open_tasks": session.execute(select(func.count()).where(
            CaseTask.case_id == case.id, CaseTask.status.in_(("todo", "in_progress")))).scalar_one(),
        "notes": session.execute(select(func.count()).where(CaseNote.case_id == case.id)).scalar_one(),
        "observables": session.execute(select(func.count()).where(CaseObservable.case_id == case.id)).scalar_one(),
        "evidence": session.execute(select(func.count()).where(CaseEvidence.case_id == case.id)).scalar_one(),
    }
    try:
        out["vulnerabilities"] = svc.vulnerabilities(session, case)
    except Exception:  # noqa: BLE001 - context is best effort
        out["vulnerabilities"] = {"assets": [], "open_findings": 0, "kev_findings": 0, "summary": []}
    review = session.execute(select(CaseReview).where(CaseReview.case_id == case.id)).scalar_one_or_none()
    out["review_completed"] = bool(review and review.completed_at)
    out["review_required"] = case.severity in (get_settings(session, case.organization_id)
                                               .get("require_review_for") or [])
    return out


@router.patch("/{case_id}", summary="Edit a case")
def patch_case(case_id: str, payload: CasePatch, request: Request, session: TenantSession,
               principal: Write) -> dict:
    case = _case(session, principal, case_id)
    try:
        before = svc.update_fields(session, case, payload.model_dump(exclude_unset=True),
                                   actor_id=principal.user_id, actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    if before:
        _audit(session, request, principal, "case.edit", case.id, _label(case),
               {"fields": sorted(before)})
    session.commit()
    return svc.serialize(case, full=True)


@router.post("/{case_id}/status", summary="Change the status")
def case_status(case_id: str, payload: CaseStatusChange, request: Request, session: TenantSession,
                principal: Write) -> dict:
    case = _case(session, principal, case_id)
    before = case.status
    try:
        svc.set_status(session, case, payload.status, actor_id=principal.user_id,
                       actor_label=principal.label, resolution=payload.resolution, note=payload.note)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.status", case.id, _label(case),
           {"from": before, "to": case.status, "resolution": case.resolution})
    session.commit()
    return svc.serialize(case, full=True)


@router.post("/{case_id}/assign", summary="Assign the case")
def case_assign(case_id: str, payload: CaseAssign, request: Request, session: TenantSession,
                principal: Write) -> dict:
    case = _case(session, principal, case_id)
    uid = principal.user_id if payload.to_me else payload.assignee_id
    if payload.to_me and uid is None:
        raise HTTPException(422, "an API key cannot take a case")
    try:
        svc.assign(session, case, uid, actor_id=principal.user_id, actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.assign", case.id, _label(case), {"assignee": case.assignee_label})
    session.commit()
    return svc.serialize(case, full=True)


@router.post("/{case_id}/escalate", summary="Escalate the case")
def case_escalate(case_id: str, payload: CaseEscalate, request: Request, session: TenantSession,
                  principal: Write) -> dict:
    case = _case(session, principal, case_id)
    try:
        svc.escalate(session, case, reason=payload.reason, team_id=payload.team_id,
                     actor_id=principal.user_id, actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.escalate", case.id, _label(case),
           {"level": case.escalation_level, "reason": payload.reason[:200]})
    session.commit()
    return svc.serialize(case, full=True)


@router.post("/{case_id}/merge", summary="Merge other cases into this one")
def case_merge(case_id: str, payload: CaseMerge, request: Request, session: TenantSession,
               principal: Write) -> dict:
    target = _case(session, principal, case_id)
    sources = [_case(session, principal, str(cid)) for cid in payload.case_ids]
    try:
        n = svc.merge(session, target, sources, actor_id=principal.user_id, actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.merge", target.id, _label(target),
           {"merged": [s.number for s in sources]})
    session.commit()
    return {"merged": n, "case": svc.serialize(target, full=True)}


@router.get("/{case_id}/timeline", summary="Reconstructed timeline")
def case_timeline(case_id: str, session: TenantSession, principal: Read) -> dict:
    case = _case(session, principal, case_id)
    return {"items": svc.timeline(session, case)}


@router.get("/{case_id}/related", summary="Linked records")
def case_related(case_id: str, session: TenantSession, principal: Read) -> dict:
    return svc.related(session, _case(session, principal, case_id))


@router.get("/{case_id}/vulnerabilities", summary="Open findings on the involved assets")
def case_vulnerabilities(case_id: str, session: TenantSession, principal: Read) -> dict:
    return svc.vulnerabilities(session, _case(session, principal, case_id))


# ==========================================================================
# links and tickets
# ==========================================================================
class CaseLinkCreate(BaseModel):
    kind: Literal[LINK_KINDS]  # type: ignore[valid-type]
    ref_id: str = Field(..., min_length=1, max_length=200)
    note: str = Field(default="", max_length=5000)
    label: str | None = Field(default=None, max_length=500)


class CaseTicketCreate(BaseModel):
    title: str | None = Field(default=None, max_length=500)
    priority: Literal["critical", "high", "medium", "low"] | None = None


@router.post("/{case_id}/links", status_code=201, summary="Link a record to the case")
def case_link(case_id: str, payload: CaseLinkCreate, request: Request, session: TenantSession,
              principal: Write) -> dict:
    case = _case(session, principal, case_id)
    try:
        lk = svc.add_link(session, case, payload.kind, payload.ref_id, note=payload.note,
                          label=payload.label, actor_label=principal.label, actor_id=principal.user_id)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.link", case.id, _label(case),
           {"kind": payload.kind, "ref_id": lk.ref_id})
    session.commit()
    return {"id": str(lk.id), "kind": lk.kind, "ref_id": lk.ref_id, "label": lk.label}


@router.delete("/{case_id}/links/{link_id}", status_code=204, response_model=None, summary="Remove a link")
def case_unlink(case_id: str, link_id: uuid.UUID, request: Request, session: TenantSession,
                principal: Delete) -> None:
    case = _case(session, principal, case_id)
    try:
        svc.remove_link(session, case, link_id, actor_id=principal.user_id, actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.unlink", case.id, _label(case), {"link_id": str(link_id)})
    session.commit()


@router.post("/{case_id}/ticket", status_code=201, summary="Open an incident ticket for the case")
def case_ticket(case_id: str, payload: CaseTicketCreate, request: Request, session: TenantSession,
                principal: Write) -> dict:
    if not principal.can("ticket:write"):
        raise HTTPException(403, "missing permission: ticket:write")
    case = _case(session, principal, case_id)
    try:
        ticket = svc.create_ticket(session, case, title=payload.title, priority=payload.priority,
                                   actor_id=principal.user_id, actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.ticket", case.id, _label(case),
           {"ticket": ticket.reference})
    session.commit()
    return {"id": str(ticket.id), "reference": ticket.reference, "title": ticket.title}


# ==========================================================================
# tasks
# ==========================================================================
class CaseTaskCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(default="", max_length=20000)
    assignee_id: uuid.UUID | None = None
    due_at: dt.datetime | None = None


class CaseTaskPatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=20000)
    status: Literal[TASK_STATUSES] | None = None  # type: ignore[valid-type]
    assignee_id: uuid.UUID | None = None
    due_at: dt.datetime | None = None


def _task_out(t: CaseTask) -> dict:
    return {"id": str(t.id), "title": t.title, "description": t.description, "status": t.status,
            "assignee_id": str(t.assignee_id) if t.assignee_id else None, "assignee_label": t.assignee_label,
            "due_at": _iso(t.due_at), "completed_at": _iso(t.completed_at), "position": t.position,
            "overdue": bool(t.due_at and t.status in ("todo", "in_progress") and t.due_at < dt.datetime.now(UTC)),
            "created_at": _iso(t.created_at)}


@router.get("/{case_id}/tasks", summary="Tasks")
def case_tasks(case_id: str, session: TenantSession, principal: Read) -> dict:
    case = _case(session, principal, case_id)
    rows = session.execute(select(CaseTask).where(CaseTask.case_id == case.id).order_by(CaseTask.position)).scalars()
    return {"items": [_task_out(t) for t in rows]}


@router.post("/{case_id}/tasks", status_code=201, summary="Add a task")
def case_task_add(case_id: str, payload: CaseTaskCreate, request: Request, session: TenantSession,
                  principal: Write) -> dict:
    case = _case(session, principal, case_id)
    due = payload.due_at.replace(tzinfo=UTC) if payload.due_at and payload.due_at.tzinfo is None else payload.due_at
    try:
        task = svc.add_case_task(session, case, title=payload.title, description=payload.description,
                            assignee_id=payload.assignee_id, due_at=due, actor_id=principal.user_id,
                            actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.task.add", case.id, _label(case), {"task": task.title})
    session.commit()
    return _task_out(task)


@router.patch("/{case_id}/tasks/{task_id}", summary="Update a task")
def case_task_patch(case_id: str, task_id: uuid.UUID, payload: CaseTaskPatch, request: Request,
                    session: TenantSession, principal: Write) -> dict:
    case = _case(session, principal, case_id)
    task = session.get(CaseTask, task_id)
    if task is None or task.case_id != case.id:
        raise HTTPException(404, "no such task")
    try:
        svc.update_task(session, case, task, payload.model_dump(exclude_unset=True),
                        actor_id=principal.user_id, actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.task.edit", case.id, _label(case),
           {"task": task.title, "status": task.status})
    session.commit()
    return _task_out(task)


# ==========================================================================
# notes
# ==========================================================================
class CaseNoteCreate(BaseModel):
    body: str = Field(..., min_length=1, max_length=100000)
    supersedes_id: uuid.UUID | None = None


@router.get("/{case_id}/notes", summary="Notes (with their edit history)")
def case_notes(case_id: str, session: TenantSession, principal: Read) -> dict:
    case = _case(session, principal, case_id)
    rows = list(session.execute(select(CaseNote).where(CaseNote.case_id == case.id)
                                .order_by(CaseNote.created_at)).scalars())
    superseded = {n.supersedes_id: n.id for n in rows if n.supersedes_id}
    return {"items": [{"id": str(n.id), "body": n.body, "author_label": n.author_label,
                       "created_at": _iso(n.created_at),
                       "supersedes_id": str(n.supersedes_id) if n.supersedes_id else None,
                       "superseded_by": str(superseded[n.id]) if n.id in superseded else None}
                      for n in rows]}


@router.post("/{case_id}/notes", status_code=201, summary="Add a note (or a new version of one)")
def case_note_add(case_id: str, payload: CaseNoteCreate, request: Request, session: TenantSession,
                  principal: Write) -> dict:
    case = _case(session, principal, case_id)
    try:
        note = svc.add_note(session, case, payload.body, supersedes_id=payload.supersedes_id,
                            actor_id=principal.user_id, actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.note", case.id, _label(case),
           {"note_id": str(note.id), "supersedes": str(payload.supersedes_id) if payload.supersedes_id else None})
    session.commit()
    return {"id": str(note.id), "created_at": _iso(note.created_at)}


# ==========================================================================
# observables
# ==========================================================================
class CaseObservableCreate(BaseModel):
    type: Literal[OBSERVABLE_TYPES]  # type: ignore[valid-type]
    value: str = Field(..., min_length=1, max_length=2000)
    description: str = Field(default="", max_length=5000)
    ioc: bool = False
    sighted: bool = False
    tlp: Literal[TLP] | None = None  # type: ignore[valid-type]
    tags: list[str] = Field(default_factory=list, max_length=20)


class CaseObservablePatch(BaseModel):
    description: str | None = Field(default=None, max_length=5000)
    ioc: bool | None = None
    sighted: bool | None = None
    tlp: Literal[TLP] | None = None  # type: ignore[valid-type]
    tags: list[str] | None = Field(default=None, max_length=20)


def _obs_out(o: CaseObservable) -> dict:
    return {"id": str(o.id), "type": o.type, "value": o.value, "description": o.description, "ioc": o.ioc,
            "sighted": o.sighted, "tlp": o.tlp, "tags": o.tags, "source": o.source,
            "tip_matches": o.tip_matches, "tip_checked_at": _iso(o.tip_checked_at),
            "created_by_label": o.created_by_label, "created_at": _iso(o.created_at)}


@router.get("/{case_id}/observables", summary="Observables")
def case_observables(case_id: str, session: TenantSession, principal: Read) -> dict:
    case = _case(session, principal, case_id)
    rows = session.execute(select(CaseObservable).where(CaseObservable.case_id == case.id)
                           .order_by(CaseObservable.created_at)).scalars()
    return {"items": [_obs_out(o) for o in rows]}


@router.post("/{case_id}/observables", status_code=201, summary="Add an observable (looked up in the TIP)")
def case_observable_add(case_id: str, payload: CaseObservableCreate, request: Request,
                        session: TenantSession, principal: Write) -> dict:
    case = _case(session, principal, case_id)
    try:
        obs = svc.add_observable(session, case, type_=payload.type, value=payload.value,
                                 description=payload.description, ioc=payload.ioc, sighted=payload.sighted,
                                 tlp=payload.tlp, tags=payload.tags, actor_label=principal.label,
                                 actor_id=principal.user_id)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.observable.add", case.id, _label(case),
           {"type": obs.type, "ioc": obs.ioc})
    session.commit()
    return _obs_out(obs)


@router.patch("/{case_id}/observables/{obs_id}", summary="Edit an observable")
def case_observable_patch(case_id: str, obs_id: uuid.UUID, payload: CaseObservablePatch, request: Request,
                          session: TenantSession, principal: Write) -> dict:
    case = _case(session, principal, case_id)
    obs = session.get(CaseObservable, obs_id)
    if obs is None or obs.case_id != case.id:
        raise HTTPException(404, "no such observable")
    for k, v in payload.model_dump(exclude_unset=True).items():
        if v is not None:
            setattr(obs, k, v)
    _audit(session, request, principal, "case.observable.edit", case.id, _label(case),
           {"observable": str(obs.id), "ioc": obs.ioc, "sighted": obs.sighted})
    session.commit()
    return _obs_out(obs)


@router.delete("/{case_id}/observables/{obs_id}", status_code=204, response_model=None,
               summary="Remove an observable")
def case_observable_delete(case_id: str, obs_id: uuid.UUID, request: Request, session: TenantSession,
                           principal: Delete) -> None:
    case = _case(session, principal, case_id)
    obs = session.get(CaseObservable, obs_id)
    if obs is None or obs.case_id != case.id:
        raise HTTPException(404, "no such observable")
    _audit(session, request, principal, "case.observable.delete", case.id, _label(case),
           {"type": obs.type, "value": obs.value[:200]})
    session.delete(obs)
    session.commit()


@router.post("/{case_id}/observables/lookup", summary="Look every observable up in the TIP again")
def case_observables_lookup(case_id: str, request: Request, session: TenantSession, principal: Write) -> dict:
    case = _case(session, principal, case_id)
    out = svc.refresh_tip(session, case)
    _audit(session, request, principal, "case.observable.lookup", case.id, _label(case), out)
    session.commit()
    return out


# ==========================================================================
# evidence
# ==========================================================================
class CaseEvidenceWithdraw(BaseModel):
    reason: str = Field(..., min_length=3, max_length=5000)


def _ev_out(e: CaseEvidence) -> dict:
    return {"id": str(e.id), "filename": e.filename, "content_type": e.content_type,
            "size_bytes": e.size_bytes, "sha256": e.sha256, "description": e.description,
            "uploaded_by_label": e.uploaded_by_label, "created_at": _iso(e.created_at),
            "withdrawn_at": _iso(e.withdrawn_at), "withdrawn_reason": e.withdrawn_reason}


@router.get("/{case_id}/evidence", summary="Evidence files (metadata)")
def case_evidence(case_id: str, session: TenantSession, principal: Read) -> dict:
    case = _case(session, principal, case_id)
    rows = session.execute(select(CaseEvidence).where(CaseEvidence.case_id == case.id)
                           .order_by(CaseEvidence.created_at)).scalars()
    return {"items": [_ev_out(e) for e in rows]}


@router.post("/{case_id}/evidence", status_code=201, summary="Upload an evidence file")
async def case_evidence_upload(case_id: str, request: Request, session: TenantSession, principal: Write,
                               file: UploadFile = File(...), description: str = Form(default="")) -> dict:
    data = await file.read(svc.MAX_EVIDENCE_BYTES + 1)

    def _work() -> dict:
        case = _case(session, principal, case_id)
        try:
            ev = svc.add_evidence(session, case, filename=file.filename or "evidence",
                                  content_type=file.content_type or "application/octet-stream", data=data,
                                  description=description[:5000], actor_id=principal.user_id,
                                  actor_label=principal.label)
        except svc.CaseError as exc:
            raise _err(exc) from None
        _audit(session, request, principal, "case.evidence.upload", case.id, _label(case),
               {"filename": ev.filename, "sha256": ev.sha256, "size": ev.size_bytes})
        session.commit()
        return _ev_out(ev)

    return await run_in_threadpool(_work)


@router.get("/{case_id}/evidence/{ev_id}", summary="Evidence metadata and text preview")
def case_evidence_detail(case_id: str, ev_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    case = _case(session, principal, case_id)
    ev = session.execute(select(CaseEvidence).options(undefer(CaseEvidence.text_preview)).where(
        CaseEvidence.id == ev_id, CaseEvidence.case_id == case.id)).scalar_one_or_none()
    if ev is None:
        raise HTTPException(404, "no such evidence")
    return {**_ev_out(ev), "text_preview": ev.text_preview}


@router.get("/{case_id}/evidence/{ev_id}/download", summary="Download an evidence file (audited)",
            response_class=Response)
def case_evidence_download(case_id: str, ev_id: uuid.UUID, request: Request, session: TenantSession,
                           principal: Read,
                           format: Literal["raw", "base64"] = Query("raw")) -> Response:  # noqa: A002
    """``raw``: the bytes as an attachment. ``base64``: JSON for the console,
    which builds the file in the browser (an API call carries the bearer
    token; a plain link could not)."""
    case = _case(session, principal, case_id)
    ev = session.execute(select(CaseEvidence).options(undefer(CaseEvidence.data)).where(
        CaseEvidence.id == ev_id, CaseEvidence.case_id == case.id)).scalar_one_or_none()
    if ev is None:
        raise HTTPException(404, "no such evidence")
    _audit(session, request, principal, "case.evidence.download", case.id, _label(case),
           {"evidence": str(ev.id), "filename": ev.filename, "sha256": ev.sha256})
    session.commit()
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in ev.filename)[:150] or "evidence"
    if format == "base64":
        import base64
        import json as _json

        return Response(content=_json.dumps({"filename": safe, "sha256": ev.sha256, "size_bytes": ev.size_bytes,
                                             "content_base64": base64.b64encode(bytes(ev.data)).decode("ascii")}),
                        media_type="application/json", headers={"Cache-Control": "no-store"})
    return Response(content=bytes(ev.data), media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{safe}"',
                             "X-Content-Type-Options": "nosniff", "X-Evidence-SHA256": ev.sha256,
                             "Cache-Control": "no-store"})


@router.post("/{case_id}/evidence/{ev_id}/withdraw", summary="Withdraw an evidence file (kept, marked)")
def case_evidence_withdraw(case_id: str, ev_id: uuid.UUID, payload: CaseEvidenceWithdraw, request: Request,
                           session: TenantSession, principal: Delete) -> dict:
    case = _case(session, principal, case_id)
    ev = session.get(CaseEvidence, ev_id)
    if ev is None or ev.case_id != case.id:
        raise HTTPException(404, "no such evidence")
    try:
        svc.withdraw_evidence(session, case, ev, payload.reason, actor_id=principal.user_id,
                              actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.evidence.withdraw", case.id, _label(case),
           {"evidence": str(ev.id), "reason": payload.reason[:200]})
    session.commit()
    return _ev_out(ev)


# ==========================================================================
# post-incident review
# ==========================================================================
class CaseReviewWrite(BaseModel):
    summary: str | None = Field(default=None, max_length=50000)
    root_cause: str | None = Field(default=None, max_length=50000)
    lessons_learned: str | None = Field(default=None, max_length=50000)
    went_well: str | None = Field(default=None, max_length=50000)
    went_wrong: str | None = Field(default=None, max_length=50000)
    actions: list[dict] | None = Field(default=None, max_length=50)
    complete: bool = False


def _review_out(r: CaseReview | None) -> dict:
    if r is None:
        return {"exists": False}
    return {"exists": True, "summary": r.summary, "root_cause": r.root_cause,
            "lessons_learned": r.lessons_learned, "went_well": r.went_well, "went_wrong": r.went_wrong,
            "actions": r.actions, "completed_at": _iso(r.completed_at),
            "completed_by_label": r.completed_by_label, "updated_by_label": r.updated_by_label,
            "updated_at": _iso(r.updated_at)}


@router.get("/{case_id}/review", summary="Post-incident review")
def case_review(case_id: str, session: TenantSession, principal: Read) -> dict:
    case = _case(session, principal, case_id)
    return _review_out(session.execute(select(CaseReview).where(CaseReview.case_id == case.id)).scalar_one_or_none())


@router.put("/{case_id}/review", summary="Write (or complete) the post-incident review")
def case_review_put(case_id: str, payload: CaseReviewWrite, request: Request, session: TenantSession,
                    principal: Write) -> dict:
    case = _case(session, principal, case_id)
    try:
        review = svc.save_review(session, case, payload.model_dump(exclude={"complete"}), complete=payload.complete,
                                 actor_id=principal.user_id, actor_label=principal.label)
    except svc.CaseError as exc:
        raise _err(exc) from None
    _audit(session, request, principal, "case.review", case.id, _label(case), {"complete": payload.complete})
    session.commit()
    return _review_out(review)
