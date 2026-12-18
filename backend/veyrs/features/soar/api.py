"""SOAR API (`/soar`). Mounted behind the module guard (404 while off).

Permissions: `soar:read` (catalogue, playbooks, versions, diff, runs, approvals,
settings), `soar:write` (drafts, publish, run, cancel, decide an approval -- the
decision additionally needs the approver ROLE the step names), `soar:delete`
(delete a playbook), `soar:admin` (settings, kill switch, webhooks, starters,
compensation). Every write is audited. The signed inbound webhook
(`POST /soar/inbound/{organization}/{webhook}`) carries no user credential: the
per-webhook HMAC proves the sender and the tenant comes from the path.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import time
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from ... import i18n_catalogs
from ...db import get_session, set_tenant
from ...i18n import request_locale
from ...models import Organization
from ...security.deps import CurrentPrincipal, Principal, TenantSession, audit_actor, require
from ...security.secrets import decrypt, encrypt
from ...services import audit
from ...services.itsm_inbound import MAX_INBOUND_BYTES, REPLAY_WINDOW_SECONDS, sign
from . import dag, engine, expr, service
from .models import (ACTIVE_RUN_STATES, SoarApproval, SoarCompensation, SoarEvidence, SoarPlaybook,
                     SoarPlaybookVersion, SoarRun, SoarSettings, SoarStepRun, SoarWebhook,
                     SoarWebhookDelivery)
from .steps import READ_OPERATIONS, catalogue

router = APIRouter(prefix="/soar", tags=["Security orchestration"])

Read = Annotated[Principal, Depends(require("soar:read"))]
Write = Annotated[Principal, Depends(require("soar:write"))]
Delete = Annotated[Principal, Depends(require("soar:delete"))]
Admin = Annotated[Principal, Depends(require("soar:admin"))]
UTC = dt.timezone.utc
_VALIDATED = (require("soar:read"), require("sentinel:write"))   # typos fail at import, like require()


def _approver(principal: CurrentPrincipal) -> Principal:
    """`soar:read` OR `sentinel:write`: a Sentinel approver (who holds no SOAR
    permission) must be able to see and decide the approvals addressed to their
    role. The decision itself is authorized by holding the step's approver role."""
    if not (principal.can("soar:read") or principal.can("sentinel:write")):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "missing permission: soar:read or sentinel:write")
    return principal


Approver = Annotated[Principal, Depends(_approver)]


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _playbook(session, org_id: uuid.UUID, pid: uuid.UUID) -> SoarPlaybook:  # noqa: ANN001
    pb = session.get(SoarPlaybook, pid)
    if pb is None or pb.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such playbook")
    return pb


def _run(session, org_id: uuid.UUID, rid: uuid.UUID) -> SoarRun:  # noqa: ANN001
    run = session.get(SoarRun, rid)
    if run is None or run.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such run")
    return run


# ==========================================================================
# catalogue
# ==========================================================================
@router.get("/catalogue", summary="Step types, classes, events and expression functions")
def get_catalogue(request: Request, session: TenantSession, principal: Read) -> dict:
    # Step labels, summaries, field labels and hints in the caller's language;
    # step types, classes, field names and options are identifiers.
    out = i18n_catalogs.localize("soar", catalogue(), request_locale(request, session, principal))
    return {**out, "events": list(dag.TRIGGER_EVENTS), "input_types": list(dag.INPUT_TYPES)}


class SoarExpressionTest(BaseModel):
    expression: str = Field(..., max_length=2000)
    data: dict = Field(default_factory=dict)


@router.post("/expression/test", summary="Evaluate an expression against sample data (no side effects)")
def test_expression(payload: SoarExpressionTest, principal: Read) -> dict:
    try:
        return {"ok": True, "value": expr.evaluate(payload.expression, payload.data)}
    except expr.ExprError as exc:
        return {"ok": False, "error": str(exc), "position": exc.position}


# ==========================================================================
# playbooks
# ==========================================================================
class SoarPlaybookCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    slug: str | None = Field(default=None, max_length=80)
    description: str | None = Field(default=None, max_length=4000)
    definition: dict | None = None
    tags: list[str] = Field(default_factory=list, max_length=20)


class SoarPlaybookPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    tags: list[str] | None = Field(default=None, max_length=20)
    enabled: bool | None = None


class SoarDraft(BaseModel):
    definition: dict


class SoarPublish(BaseModel):
    notes: str | None = Field(default=None, max_length=2000)


class SoarRevert(BaseModel):
    version: int = Field(..., ge=1)


class SoarManualRun(BaseModel):
    inputs: dict = Field(default_factory=dict)
    payload: dict = Field(default_factory=dict)
    idempotency_key: str | None = Field(default=None, max_length=200)


@router.get("/playbooks", summary="Playbooks")
def list_playbooks(session: TenantSession, principal: Read,
                   q: str | None = Query(None, max_length=100)) -> dict:
    stmt = select(SoarPlaybook).where(SoarPlaybook.organization_id == principal.organization_id)
    if q:
        stmt = stmt.where(SoarPlaybook.name.ilike(f"%{q}%") | SoarPlaybook.slug.ilike(f"%{q}%"))
    rows = session.execute(stmt.order_by(SoarPlaybook.name)).scalars().all()
    return {"items": [service.playbook_dict(session, p) for p in rows]}


@router.post("/playbooks", status_code=status.HTTP_201_CREATED, summary="Create a playbook (draft)")
def create_playbook(payload: SoarPlaybookCreate, request: Request, session: TenantSession,
                    principal: Write) -> dict:
    try:
        pb = service.create_playbook(session, principal.organization_id, name=payload.name,
                                     slug=payload.slug, description=payload.description,
                                     definition=payload.definition, tags=payload.tags,
                                     actor_label=principal.label)
    except service.SoarError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT if "exists" in str(exc) else 422, str(exc)) from None
    _audit(session, request, principal, "soar.playbook.create", "soar_playbook", pb.id, pb.slug,
           {"name": pb.name})
    session.commit()
    return service.playbook_dict(session, pb, full=True)


@router.get("/playbooks/{playbook_id}", summary="A playbook with its draft and versions")
def get_playbook(playbook_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    pb = _playbook(session, principal.organization_id, playbook_id)
    out = service.playbook_dict(session, pb, full=True)
    out["versions"] = [service.version_dict(v) for v in service.versions(session, pb)]
    out["validation"] = service.validate_definition(session, principal.organization_id, pb.draft or {}).as_dict()
    return out


@router.patch("/playbooks/{playbook_id}", summary="Rename, describe, tag, switch on or off")
def patch_playbook(playbook_id: uuid.UUID, payload: SoarPlaybookPatch, request: Request,
                   session: TenantSession, principal: Write) -> dict:
    pb = _playbook(session, principal.organization_id, playbook_id)
    changes = payload.model_dump(exclude_unset=True)
    if changes.get("enabled") and not pb.current_version_id:
        raise HTTPException(status.HTTP_409_CONFLICT, "publish a version before switching the playbook on")
    before = {k: getattr(pb, k) for k in changes}
    for k, v in changes.items():
        setattr(pb, k, v if k != "tags" else [str(t)[:40] for t in v][:20])
    session.flush()
    _audit(session, request, principal, "soar.playbook.update", "soar_playbook", pb.id, pb.slug,
           audit.diff(before, {k: getattr(pb, k) for k in changes}))
    session.commit()
    return service.playbook_dict(session, pb)


@router.delete("/playbooks/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Delete a playbook, its versions and its run history")
def delete_playbook(playbook_id: uuid.UUID, request: Request, session: TenantSession,
                    principal: Delete) -> Response:
    pb = _playbook(session, principal.organization_id, playbook_id)
    active = session.execute(select(func.count(SoarRun.id)).where(
        SoarRun.playbook_id == pb.id, SoarRun.state.in_(ACTIVE_RUN_STATES))).scalar_one()
    if active:
        raise HTTPException(status.HTTP_409_CONFLICT, f"{active} run(s) still active; cancel them first")
    _audit(session, request, principal, "soar.playbook.delete", "soar_playbook", pb.id, pb.slug,
           {"versions": pb.current_version, "runs": pb.run_count})
    # Versions are immutable (UPDATE refused); deleting the playbook removes them by cascade.
    session.delete(pb)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put("/playbooks/{playbook_id}/draft", summary="Save the draft definition (validated, not published)")
def save_draft(playbook_id: uuid.UUID, payload: SoarDraft, request: Request, session: TenantSession,
               principal: Write) -> dict:
    pb = _playbook(session, principal.organization_id, playbook_id)
    if len(json.dumps(payload.definition, default=str)) > 512_000:
        raise HTTPException(413, "a definition is at most 512 kB")
    before = pb.draft
    pb.draft = payload.definition
    pb.draft_updated_at, pb.draft_updated_by_label = dt.datetime.now(UTC), principal.label
    session.flush()
    report = service.validate_definition(session, principal.organization_id, pb.draft)
    _audit(session, request, principal, "soar.playbook.draft", "soar_playbook", pb.id, pb.slug,
           {"diff": dag.diff(before, pb.draft), "valid": report.ok})
    session.commit()
    return {"playbook": service.playbook_dict(session, pb, full=True), "validation": report.as_dict()}


@router.post("/playbooks/{playbook_id}/validate", summary="Validate the draft (or a supplied definition)")
def validate_playbook(playbook_id: uuid.UUID, session: TenantSession, principal: Read,
                      payload: SoarDraft | None = None) -> dict:
    pb = _playbook(session, principal.organization_id, playbook_id)
    definition = payload.definition if payload is not None else pb.draft
    return service.validate_definition(session, principal.organization_id, definition or {}).as_dict()


@router.post("/playbooks/{playbook_id}/publish", status_code=status.HTTP_201_CREATED,
             summary="Publish the draft as a new immutable version")
def publish_playbook(playbook_id: uuid.UUID, request: Request, session: TenantSession, principal: Write,
                     payload: SoarPublish | None = None) -> dict:
    pb = _playbook(session, principal.organization_id, playbook_id)
    previous = pb.current_version_id
    version, report = service.publish(session, pb, actor_label=principal.label,
                                      notes=payload.notes if payload else None)
    if version is None:
        _audit(session, request, principal, "soar.playbook.publish_refused", "soar_playbook", pb.id, pb.slug,
               {"errors": report.errors[:20]})
        session.commit()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            {"message": "the playbook does not validate", **report.as_dict()})
    if version.id != previous:
        _audit(session, request, principal, "soar.playbook.publish", "soar_playbook", pb.id, pb.slug,
               {"version": version.version, "digest": version.digest, "classes": version.step_classes})
    session.commit()
    return {"version": service.version_dict(version), "validation": report.as_dict(),
            "playbook": service.playbook_dict(session, pb)}


@router.get("/playbooks/{playbook_id}/versions", summary="Published versions")
def list_versions(playbook_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    pb = _playbook(session, principal.organization_id, playbook_id)
    return {"items": [service.version_dict(v) for v in service.versions(session, pb)]}


def _version(session, pb: SoarPlaybook, number: int) -> SoarPlaybookVersion:  # noqa: ANN001
    v = session.execute(select(SoarPlaybookVersion).where(
        SoarPlaybookVersion.playbook_id == pb.id, SoarPlaybookVersion.version == number)).scalars().first()
    if v is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such version")
    return v


@router.get("/playbooks/{playbook_id}/versions/{number}", summary="One published version")
def get_version(playbook_id: uuid.UUID, number: int, session: TenantSession, principal: Read) -> dict:
    pb = _playbook(session, principal.organization_id, playbook_id)
    return service.version_dict(_version(session, pb, number), full=True)


@router.get("/playbooks/{playbook_id}/diff", summary="Diff two versions, or a version and the draft")
def diff_versions(playbook_id: uuid.UUID, session: TenantSession, principal: Read,
                  from_: str = Query(..., alias="from", max_length=10),
                  to: str = Query("draft", max_length=10)) -> dict:
    pb = _playbook(session, principal.organization_id, playbook_id)

    def side(ref: str) -> dict:
        if ref == "draft":
            return pb.draft or {}
        if not ref.isdigit():
            raise HTTPException(422, "from/to are a version number or 'draft'")
        return _version(session, pb, int(ref)).definition

    return {"from": from_, "to": to, "diff": dag.diff(side(from_), side(to))}


@router.post("/playbooks/{playbook_id}/revert", summary="Copy a published version into the draft")
def revert_draft(playbook_id: uuid.UUID, payload: SoarRevert, request: Request, session: TenantSession,
                 principal: Write) -> dict:
    pb = _playbook(session, principal.organization_id, playbook_id)
    v = _version(session, pb, payload.version)
    pb.draft = json.loads(json.dumps(v.definition))
    pb.draft_updated_at, pb.draft_updated_by_label = dt.datetime.now(UTC), principal.label
    _audit(session, request, principal, "soar.playbook.revert", "soar_playbook", pb.id, pb.slug,
           {"version": v.version})
    session.commit()
    return service.playbook_dict(session, pb, full=True)


@router.post("/playbooks/{playbook_id}/run", status_code=status.HTTP_202_ACCEPTED,
             summary="Start a run by hand (queued; the worker executes it)")
def run_playbook(playbook_id: uuid.UUID, payload: SoarManualRun, request: Request, session: TenantSession,
                 principal: Write) -> dict:
    pb = _playbook(session, principal.organization_id, playbook_id)
    if not pb.current_version_id:
        raise HTTPException(status.HTTP_409_CONFLICT, "publish a version first")
    if engine.settings_for(session, principal.organization_id).kill_switch:
        raise HTTPException(status.HTTP_409_CONFLICT, "the SOAR kill switch is on for this organization")
    body = dict(payload.payload)
    if payload.idempotency_key:
        body["idempotency_key"] = payload.idempotency_key
    runs = service.trigger_runs(session, principal.organization_id, "manual", body, playbook_id=pb.id,
                                inputs=payload.inputs, actor_label=principal.label,
                                actor_id=principal.user_id)
    if not runs:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "run limit reached; nothing was started")
    run, created = runs[0]
    if created:
        _audit(session, request, principal, "soar.run.start", "soar_run", run.id, pb.slug,
               {"playbook": pb.slug, "version": run.version, "inputs": run.inputs})
    session.commit()
    return {"run": service.run_dict(run, pb), "created": created}


@router.post("/starters", status_code=status.HTTP_201_CREATED,
             summary="Create the starter playbooks this organization does not have (published, off)")
def seed_starters(request: Request, session: TenantSession, principal: Admin) -> dict:
    created = service.seed_starters(session, principal.organization_id, actor_label=principal.label)
    for pb in created:
        _audit(session, request, principal, "soar.playbook.create", "soar_playbook", pb.id, pb.slug,
               {"starter": pb.starter, "version": pb.current_version})
    session.commit()
    return {"created": [service.playbook_dict(session, p) for p in created]}


# ==========================================================================
# runs
# ==========================================================================
@router.get("/runs", summary="Run history")
def list_runs(session: TenantSession, principal: Read, playbook_id: uuid.UUID | None = None,
              state: str | None = Query(None, max_length=20), limit: int = Query(50, ge=1, le=500),
              offset: int = Query(0, ge=0)) -> dict:
    stmt = select(SoarRun).where(SoarRun.organization_id == principal.organization_id)
    if playbook_id:
        stmt = stmt.where(SoarRun.playbook_id == playbook_id)
    if state:
        stmt = stmt.where(SoarRun.state == state)
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(stmt.order_by(SoarRun.created_at.desc()).limit(limit).offset(offset)).scalars().all()
    names = {p.id: p for p in session.execute(select(SoarPlaybook).where(
        SoarPlaybook.id.in_({r.playbook_id for r in rows}))).scalars()} if rows else {}
    counts = dict(session.execute(select(SoarRun.state, func.count(SoarRun.id)).where(
        SoarRun.organization_id == principal.organization_id).group_by(SoarRun.state)).all())
    return {"items": [service.run_dict(r, names.get(r.playbook_id)) for r in rows], "total": total,
            "limit": limit, "offset": offset, "states": counts}


@router.get("/runs/{run_id}", summary="One run with its step runs, approvals, compensations and evidence")
def get_run(run_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    run = _run(session, principal.organization_id, run_id)
    pb = session.get(SoarPlaybook, run.playbook_id)
    version = session.get(SoarPlaybookVersion, run.version_id)
    steps = session.execute(select(SoarStepRun).where(SoarStepRun.run_id == run.id)
                            .order_by(SoarStepRun.started_at, SoarStepRun.iteration, SoarStepRun.attempt)).scalars()
    approvals = session.execute(select(SoarApproval).where(SoarApproval.run_id == run.id)).scalars()
    comps = session.execute(select(SoarCompensation).where(SoarCompensation.run_id == run.id)
                            .order_by(SoarCompensation.created_at)).scalars()
    evidence = session.execute(select(SoarEvidence).where(SoarEvidence.run_id == run.id)).scalars()
    return {
        **service.run_dict(run, pb, full=True),
        "definition": version.definition if version else None,
        "step_classes": version.step_classes if version else {},
        "steps": [{"id": str(s.id), "step_id": s.step_id, "type": s.step_type, "class": s.step_class,
                   "iteration": s.iteration, "attempt": s.attempt, "status": s.status, "input": s.input,
                   "output": s.output, "error": s.error, "next": s.next_step,
                   "started_at": s.started_at.isoformat() if s.started_at else None,
                   "finished_at": s.finished_at.isoformat() if s.finished_at else None,
                   "resume_at": s.resume_at.isoformat() if s.resume_at else None} for s in steps],
        "approvals": [_approval_dict(a) for a in approvals],
        "compensations": [{"id": str(c.id), "step_id": c.step_id, "kind": c.kind, "target_type": c.target_type,
                           "target_id": c.target_id, "field": c.field, "before": c.before, "after": c.after,
                           "state": c.state, "detail": c.detail} for c in comps],
        "evidence": [{"id": str(e.id), "step_id": e.step_id, "case_id": e.case_id, "label": e.label,
                      "digest": e.digest, "collected_at": e.collected_at.isoformat()} for e in evidence],
    }


@router.post("/runs/{run_id}/cancel", summary="Cancel an active run")
def cancel_run(run_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> dict:
    run = _run(session, principal.organization_id, run_id)
    if run.state not in ACTIVE_RUN_STATES:
        raise HTTPException(status.HTTP_409_CONFLICT, f"the run is already {run.state}")
    before = run.state
    run.state, run.finished_at, run.cursor = "cancelled", dt.datetime.now(UTC), None
    run.error = f"cancelled by {principal.label}"
    for a in session.execute(select(SoarApproval).where(SoarApproval.run_id == run.id,
                                                        SoarApproval.state == "pending")).scalars():
        a.state, a.decided_at, a.comment = "cancelled", dt.datetime.now(UTC), "run cancelled"
    _audit(session, request, principal, "soar.run.cancel", "soar_run", run.id, None, {"from": before})
    session.commit()
    return service.run_dict(run)


@router.post("/runs/{run_id}/compensate", summary="Undo the internal changes a finished run made")
def compensate_run(run_id: uuid.UUID, request: Request, session: TenantSession, principal: Admin) -> dict:
    run = _run(session, principal.organization_id, run_id)
    if run.state in ACTIVE_RUN_STATES:
        raise HTTPException(status.HTTP_409_CONFLICT, "cancel the run before compensating it")
    result = engine.compensate(session, run, actor_label=principal.label)
    _audit(session, request, principal, "soar.run.compensate", "soar_run", run.id, None, result)
    session.commit()
    return result


# ==========================================================================
# approvals
# ==========================================================================
def _approval_dict(a: SoarApproval) -> dict:
    return {"id": str(a.id), "run_id": str(a.run_id), "playbook_id": str(a.playbook_id), "step_id": a.step_id,
            "state": a.state, "approver_role": a.approver_role, "escalate_to_role": a.escalate_to_role,
            "prompt": a.prompt, "summary": a.summary,
            "requested_at": a.requested_at.isoformat() if a.requested_at else None,
            "due_at": a.due_at.isoformat() if a.due_at else None,
            "escalated_at": a.escalated_at.isoformat() if a.escalated_at else None,
            "decided_at": a.decided_at.isoformat() if a.decided_at else None,
            "decided_by": a.decided_by_label, "comment": a.comment}


class SoarDecision(BaseModel):
    decision: Literal["approved", "rejected"]
    comment: str | None = Field(default=None, max_length=2000)


@router.get("/approvals", summary="Approvals (pending first)")
def list_approvals(session: TenantSession, principal: Approver,
                   state: str | None = Query("pending", max_length=20),
                   limit: int = Query(100, ge=1, le=500)) -> dict:
    stmt = select(SoarApproval).where(SoarApproval.organization_id == principal.organization_id)
    if state and state != "all":
        stmt = stmt.where(SoarApproval.state == state)
    rows = session.execute(stmt.order_by(SoarApproval.due_at).limit(limit)).scalars().all()
    names = {p.id: p.name for p in session.execute(select(SoarPlaybook).where(
        SoarPlaybook.id.in_({a.playbook_id for a in rows}))).scalars()} if rows else {}
    mine = engine.principal_roles(session, principal.organization_id, principal.user_id)
    return {"items": [{**_approval_dict(a), "playbook": names.get(a.playbook_id),
                       "can_decide": a.state == "pending" and bool(
                           {a.approver_role, *( [a.escalate_to_role] if a.escalated_at else [])} & mine)}
                      for a in rows]}


@router.post("/approvals/{approval_id}/decide", summary="Approve or reject (approver role required)")
def decide_approval(approval_id: uuid.UUID, payload: SoarDecision, request: Request, session: TenantSession,
                    principal: Approver) -> dict:
    a = session.get(SoarApproval, approval_id)
    if a is None or a.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such approval")
    try:
        engine.decide(session, a, user_id=principal.user_id, label=principal.label,
                      decision=payload.decision, comment=payload.comment)
    except engine.ApprovalError as exc:
        code = status.HTTP_409_CONFLICT if "already" in str(exc) else status.HTTP_403_FORBIDDEN
        raise HTTPException(code, str(exc)) from None
    _audit(session, request, principal, f"soar.approval.{payload.decision}", "soar_approval", a.id,
           a.step_id, {"run_id": str(a.run_id), "comment": payload.comment})
    session.commit()
    return _approval_dict(a)


# ==========================================================================
# settings and kill switch
# ==========================================================================
def _settings_dict(s: SoarSettings) -> dict:
    return {"kill_switch": s.kill_switch, "kill_reason": s.kill_reason, "killed_by": s.killed_by_label,
            "killed_at": s.killed_at.isoformat() if s.killed_at else None,
            "max_concurrent_runs": s.max_concurrent_runs, "max_runs_per_hour": s.max_runs_per_hour,
            "allowed_integration_ops": list(s.allowed_integration_ops or []) or sorted(READ_OPERATIONS),
            "available_integration_ops": sorted(READ_OPERATIONS),
            "approval_for_automated": s.approval_for_automated, "retention_days": s.retention_days,
            "suppressed_total": s.suppressed_total}


class SoarSettingsWrite(BaseModel):
    max_concurrent_runs: int | None = Field(default=None, ge=1, le=200)
    max_runs_per_hour: int | None = Field(default=None, ge=1, le=100000)
    allowed_integration_ops: list[str] | None = Field(default=None, max_length=20)
    approval_for_automated: bool | None = None
    retention_days: int | None = Field(default=None, ge=7, le=3650)


class SoarKillSwitch(BaseModel):
    on: bool
    reason: str | None = Field(default=None, max_length=1000)


@router.get("/settings", summary="SOAR settings of this organization")
def get_settings(session: TenantSession, principal: Read) -> dict:
    return _settings_dict(engine.settings_for(session, principal.organization_id))


@router.put("/settings", summary="Change limits and allow-lists")
def put_settings(payload: SoarSettingsWrite, request: Request, session: TenantSession, principal: Admin) -> dict:
    s = engine.settings_for(session, principal.organization_id, create=True)
    changes = payload.model_dump(exclude_unset=True, exclude_none=True)
    unknown = set(changes.get("allowed_integration_ops") or []) - set(READ_OPERATIONS)
    if unknown:
        raise HTTPException(422, f"not read-only integration operations: {', '.join(sorted(unknown))}")
    before = _settings_dict(s)
    for k, v in changes.items():
        setattr(s, k, v)
    session.flush()
    _audit(session, request, principal, "soar.settings.update", "soar_settings", s.id, None,
           audit.diff(before, _settings_dict(s)))
    session.commit()
    return _settings_dict(s)


@router.post("/kill-switch", summary="Stop (or allow again) every playbook run of this organization")
def kill_switch(payload: SoarKillSwitch, request: Request, session: TenantSession, principal: Admin) -> dict:
    s = engine.settings_for(session, principal.organization_id, create=True)
    now = dt.datetime.now(UTC)
    killed = 0
    s.kill_switch = payload.on
    if payload.on:
        s.kill_reason, s.killed_by_label, s.killed_at = payload.reason or "kill switch", principal.label, now
        killed = engine.kill_active(session, principal.organization_id, s.kill_reason, now)
    session.flush()
    _audit(session, request, principal, "soar.kill_switch." + ("on" if payload.on else "off"),
           "soar_settings", s.id, None, {"reason": payload.reason, "runs_killed": killed})
    session.commit()
    return {**_settings_dict(s), "runs_killed": killed}


# ==========================================================================
# webhooks
# ==========================================================================
class SoarWebhookCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    slug: str = Field(..., min_length=1, max_length=80, pattern=r"^[a-z0-9][a-z0-9-]*$")


def _org_slug(session, org_id: uuid.UUID) -> str:  # noqa: ANN001
    org = session.get(Organization, org_id)
    return org.slug if org else ""


@router.get("/webhooks", summary="Signed inbound webhooks")
def list_webhooks(request: Request, session: TenantSession, principal: Read) -> dict:
    slug = _org_slug(session, principal.organization_id)
    base = str(request.base_url).rstrip("/")
    rows = session.execute(select(SoarWebhook).where(
        SoarWebhook.organization_id == principal.organization_id).order_by(SoarWebhook.slug)).scalars()
    return {"items": [service.webhook_dict(w, slug, base) for w in rows]}


@router.post("/webhooks", status_code=status.HTTP_201_CREATED,
             summary="Create a webhook (the secret is shown once)")
def create_webhook(payload: SoarWebhookCreate, request: Request, session: TenantSession, principal: Admin) -> dict:
    secret = service.new_webhook_secret()
    w = SoarWebhook(organization_id=principal.organization_id, slug=payload.slug, name=payload.name,
                    enabled=True, secret_enc=encrypt(secret), created_by_label=principal.label, received_count=0)
    session.add(w)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a webhook with this slug exists") from None
    _audit(session, request, principal, "soar.webhook.create", "soar_webhook", w.id, w.slug, {"name": w.name})
    session.commit()
    return {**service.webhook_dict(w, _org_slug(session, principal.organization_id),
                                   str(request.base_url).rstrip("/")), "secret": secret}


@router.post("/webhooks/{webhook_id}/rotate", summary="Replace the webhook secret (shown once)")
def rotate_webhook(webhook_id: uuid.UUID, request: Request, session: TenantSession, principal: Admin) -> dict:
    w = session.get(SoarWebhook, webhook_id)
    if w is None or w.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such webhook")
    secret = service.new_webhook_secret()
    w.secret_enc = encrypt(secret)
    _audit(session, request, principal, "soar.webhook.rotate", "soar_webhook", w.id, w.slug, None)
    session.commit()
    return {**service.webhook_dict(w, _org_slug(session, principal.organization_id),
                                   str(request.base_url).rstrip("/")), "secret": secret}


@router.delete("/webhooks/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a webhook")
def delete_webhook(webhook_id: uuid.UUID, request: Request, session: TenantSession, principal: Admin) -> Response:
    w = session.get(SoarWebhook, webhook_id)
    if w is None or w.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such webhook")
    _audit(session, request, principal, "soar.webhook.delete", "soar_webhook", w.id, w.slug, None)
    session.delete(w)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/inbound/{organization_slug}/{webhook_slug}", status_code=status.HTTP_202_ACCEPTED,
             summary="Signed inbound webhook: triggers playbooks listening to it")
async def inbound_webhook(
    organization_slug: str, webhook_slug: str, request: Request,
    session: Annotated[Any, Depends(get_session)],
    x_veyrs_signature: Annotated[str | None, Header(alias="X-VEYRS-Signature")] = None,
    x_veyrs_timestamp: Annotated[str | None, Header(alias="X-VEYRS-Timestamp")] = None,
) -> dict:
    """The tenant comes from the path, never from the body. Unknown org, unknown
    webhook and a disabled one answer the same 404 (no enumeration oracle);
    a missing, wrong, stale or replayed signature answers 401."""
    # A previous slug keeps resolving: the sender keeps the URL it was given (0.52.0).
    from ...services import org_slug as org_slug_service
    org = org_slug_service.find(session, organization_slug)
    if org is None or not org.is_active:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown webhook endpoint")
    set_tenant(session, org.id)
    hook = session.execute(select(SoarWebhook).where(
        SoarWebhook.organization_id == org.id, SoarWebhook.slug == webhook_slug)).scalars().first()
    if hook is None or not hook.enabled or not hook.secret_enc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown webhook endpoint")
    body = await request.body()
    if len(body) > MAX_INBOUND_BYTES:
        raise HTTPException(413, "payload too large")
    if not x_veyrs_signature or not x_veyrs_timestamp:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing signature or timestamp header")
    try:
        sent_at = float(x_veyrs_timestamp)
    except ValueError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "timestamp header is not a unix timestamp") from None
    if abs(time.time() - sent_at) > REPLAY_WINDOW_SECONDS:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "timestamp outside the replay window")
    expected = sign(decrypt(hook.secret_enc) or "", x_veyrs_timestamp, body)
    if not hmac.compare_digest(expected, x_veyrs_signature):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "signature mismatch")
    digest = hashlib.sha256(x_veyrs_signature.encode()).hexdigest()
    try:
        with session.begin_nested():
            session.add(SoarWebhookDelivery(organization_id=org.id, webhook_id=hook.id, signature_digest=digest))
            session.flush()
    except IntegrityError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "this delivery was already received (replay)") from None
    try:
        payload = json.loads(body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, ValueError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "the body is not JSON") from None
    if not isinstance(payload, dict):
        payload = {"items": payload}
    payload.setdefault("idempotency_key", digest)
    ids = service.trigger(session, org.id, "webhook", payload, webhook=hook.slug,
                          actor_label=f"webhook:{hook.slug}")
    hook.received_count = (hook.received_count or 0) + 1
    hook.last_received_at = dt.datetime.now(UTC)
    audit.record(session, action="soar.webhook.inbound", object_type="soar_webhook", object_id=hook.id,
                 object_label=hook.slug, organization_id=org.id, actor_label=f"webhook:{hook.slug}",
                 changes={"runs": ids, "bytes": len(body)})
    session.commit()
    return {"accepted": True, "runs": ids}
