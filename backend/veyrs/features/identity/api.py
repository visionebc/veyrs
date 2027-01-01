"""Identity exposure API (`/identity`). Mounted behind the module guard (404 while off).

Permissions: ``identity:read`` (summary, principals, privileged, detections,
policies, directories list), ``identity:write`` (collect now, change a
detection's status), ``identity:admin`` (directories: create, change, delete,
test). Every write is audited. The directory credential is write-only: it is
accepted on create/update and never returned (``secret_set`` says whether one
is stored).
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_, select
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit, net_guard
from . import service as svc
from .models import IdentityDetection, IdentityDirectory, IdentityPolicy, IdentityPrincipal

router = APIRouter(prefix="/identity", tags=["identity exposure"])

Read = Annotated[Principal, Depends(require("identity:read"))]
Write = Annotated[Principal, Depends(require("identity:write"))]
Admin = Annotated[Principal, Depends(require("identity:admin"))]
UTC = dt.timezone.utc


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _directory(session, org_id: uuid.UUID, directory_id: uuid.UUID) -> IdentityDirectory:  # noqa: ANN001
    row = session.get(IdentityDirectory, directory_id)
    if row is None or row.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such directory")
    return row


class IdentityDirectoryIn(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    kind: Literal["ad", "ldap", "entra"]
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    #: Bind password (ad/ldap) or client secret (entra). Write-only.
    secret: str | None = Field(default=None, max_length=4096)
    collect_interval_hours: int = Field(default=24, ge=0, le=24 * 30)


class IdentityDirectoryPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    enabled: bool | None = None
    config: dict[str, Any] | None = None
    secret: str | None = Field(default=None, max_length=4096)
    clear_secret: bool = False
    collect_interval_hours: int | None = Field(default=None, ge=0, le=24 * 30)


class IdentityDetectionPatch(BaseModel):
    status: Literal["open", "resolved", "accepted"]
    note: str | None = Field(default=None, max_length=4000)


# ==========================================================================
# overview
# ==========================================================================
@router.get("/summary", summary="Identity exposure overview")
def get_summary(session: TenantSession, principal: Read) -> dict:
    return svc.summary(session, principal.organization_id)


# ==========================================================================
# directories
# ==========================================================================
@router.get("/directories", summary="Configured directories")
def list_directories(session: TenantSession, principal: Read) -> dict:
    rows = session.execute(select(IdentityDirectory).where(
        IdentityDirectory.organization_id == principal.organization_id)
        .order_by(IdentityDirectory.name)).scalars()
    return {"items": [svc.directory_out(d) for d in rows]}


@router.post("/directories", status_code=status.HTTP_201_CREATED, summary="Add a directory")
def create_directory(payload: IdentityDirectoryIn, request: Request, session: TenantSession,
                     principal: Admin) -> dict:
    try:
        config = svc.validate_config(payload.kind, payload.config)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    row = IdentityDirectory(organization_id=principal.organization_id, name=payload.name.strip(),
                            kind=payload.kind, enabled=payload.enabled, config=config,
                            secret_enc=svc.seal(payload.secret),
                            collect_interval_hours=payload.collect_interval_hours)
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a directory with this name exists") from None
    _audit(session, request, principal, "identity.directory.create", "identity_directory", row.id, row.name,
           {"kind": row.kind, "config": config, "secret_set": bool(payload.secret)})
    session.commit()
    return svc.directory_out(row)


@router.patch("/directories/{directory_id}", summary="Change a directory")
def update_directory(directory_id: uuid.UUID, payload: IdentityDirectoryPatch, request: Request,
                     session: TenantSession, principal: Admin) -> dict:
    row = _directory(session, principal.organization_id, directory_id)
    changes: dict[str, Any] = {}
    if payload.config is not None:
        before = row.config or {}
        try:
            row.config = svc.validate_config(row.kind, payload.config)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
        (old, old_tls), (new, new_tls) = svc.address(row.kind, before), svc.address(row.kind, row.config)
        net_guard.keep_credential(row.secret_enc, payload.secret or payload.clear_secret, [old], [new],
                                  verify=(old_tls, new_tls))
        changes["config"] = row.config
    for field in ("name", "enabled", "collect_interval_hours"):
        value = getattr(payload, field)
        if value is not None:
            setattr(row, field, value.strip() if isinstance(value, str) else value)
            changes[field] = value
    if payload.secret:
        row.secret_enc = svc.seal(payload.secret)
        changes["secret"] = "replaced"
    elif payload.clear_secret:
        row.secret_enc = None
        changes["secret"] = "cleared"
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a directory with this name exists") from None
    _audit(session, request, principal, "identity.directory.update", "identity_directory", row.id, row.name,
           changes)
    session.commit()
    return svc.directory_out(row)


@router.delete("/directories/{directory_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Delete a directory and everything collected from it")
def delete_directory(directory_id: uuid.UUID, request: Request, session: TenantSession,
                     principal: Admin) -> Response:
    row = _directory(session, principal.organization_id, directory_id)
    _audit(session, request, principal, "identity.directory.delete", "identity_directory", row.id, row.name)
    session.delete(row)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/directories/{directory_id}/test", summary="Test the connection (bind / token) without collecting")
async def test_directory(directory_id: uuid.UUID, request: Request, session: TenantSession,
                         principal: Admin) -> dict:
    row = _directory(session, principal.organization_id, directory_id)
    result = await run_in_threadpool(svc.test_directory, row)
    _audit(session, request, principal, "identity.directory.test", "identity_directory", row.id, row.name,
           {"ok": bool(result.get("ok"))})
    session.commit()
    return result


@router.post("/directories/{directory_id}/collect", summary="Collect this directory now")
async def collect_directory(directory_id: uuid.UUID, request: Request, session: TenantSession,
                            principal: Write) -> dict:
    row = _directory(session, principal.organization_id, directory_id)
    org_id = principal.organization_id
    result = await run_in_threadpool(svc.collect_directory, session, org_id, row)
    _audit(session, request, principal, "identity.directory.collect", "identity_directory", row.id, row.name,
           {"status": result.get("status"), "counts": result.get("counts"), "new": result.get("new"),
            "auto_resolved": result.get("auto_resolved")})
    session.commit()
    return result


# ==========================================================================
# principals
# ==========================================================================
@router.get("/principals", summary="Principals (users, groups, computers, service principals...)")
def list_principals(session: TenantSession, principal: Read,
                    directory_id: uuid.UUID | None = None,
                    kind: str | None = Query(None, max_length=20),
                    privileged: bool | None = None, service_account: bool | None = None,
                    enabled: bool | None = None,
                    q: str | None = Query(None, max_length=200),
                    min_score: float | None = Query(None, ge=0, le=100),
                    sort: Literal["score", "name", "last_logon"] = "score",
                    limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    P = IdentityPrincipal
    stmt = select(P).where(P.organization_id == principal.organization_id)
    if directory_id:
        stmt = stmt.where(P.directory_id == directory_id)
    if kind:
        stmt = stmt.where(P.kind == kind)
    if privileged is not None:
        stmt = stmt.where(P.privileged.is_(privileged))
    if service_account is not None:
        stmt = stmt.where(P.is_service_account.is_(service_account))
    if enabled is not None:
        stmt = stmt.where(P.enabled.is_(enabled))
    if min_score is not None:
        stmt = stmt.where(P.exposure_score >= min_score)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(P.name).like(like), func.lower(func.coalesce(P.upn, "")).like(like),
                              func.lower(func.coalesce(P.display_name, "")).like(like)))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    order = {"score": (P.exposure_score.desc(), P.name), "name": (P.name,),
             "last_logon": (P.last_logon_at.asc().nulls_first(), P.name)}[sort]
    rows = session.execute(stmt.order_by(*order).limit(limit).offset(offset)).scalars()
    return {"total": int(total), "items": [svc.principal_out(p) for p in rows]}


@router.get("/principals/{principal_id}", summary="One principal with its groups, members, detections and score")
def get_principal(principal_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    detail = svc.principal_detail(session, principal.organization_id, principal_id)
    if detail is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such principal")
    return detail


@router.get("/privileged", summary="Privileged principals inventory")
def list_privileged(session: TenantSession, principal: Read) -> dict:
    P = IdentityPrincipal
    rows = session.execute(select(P).where(
        P.organization_id == principal.organization_id, P.privileged.is_(True),
        P.kind.notin_(("group", "role"))).order_by(P.tier0.desc(), P.exposure_score.desc(), P.name)
        .limit(5000)).scalars()
    return {"items": [svc.principal_out(p) for p in rows]}


# ==========================================================================
# detections
# ==========================================================================
@router.get("/detections", summary="Identity detections")
def list_detections(session: TenantSession, principal: Read,
                    status_: Literal["open", "resolved", "accepted", "auto_resolved", "all"] = Query("open", alias="status"),
                    severity: str | None = Query(None, max_length=20),
                    kind: str | None = Query(None, max_length=60),
                    directory_id: uuid.UUID | None = None,
                    limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)) -> dict:
    D = IdentityDetection
    stmt = select(D, IdentityPrincipal.name).outerjoin(
        IdentityPrincipal, IdentityPrincipal.id == D.principal_id).where(
        D.organization_id == principal.organization_id)
    if status_ != "all":
        stmt = stmt.where(D.status == status_)
    if severity:
        stmt = stmt.where(D.severity == severity)
    if kind:
        stmt = stmt.where(D.kind == kind)
    if directory_id:
        stmt = stmt.where(D.directory_id == directory_id)
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rank = case({"critical": 0, "high": 1, "medium": 2, "low": 3}, value=D.severity, else_=4)
    rows = session.execute(stmt.order_by(rank, D.last_seen_at.desc()).limit(limit).offset(offset)).all()
    return {"total": int(total), "items": [svc.detection_out(d, name) for d, name in rows]}


@router.patch("/detections/{detection_id}", summary="Resolve, accept or reopen a detection")
def update_detection(detection_id: uuid.UUID, payload: IdentityDetectionPatch, request: Request,
                     session: TenantSession, principal: Write) -> dict:
    row = session.get(IdentityDetection, detection_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such detection")
    if payload.status == "accepted" and not (payload.note or "").strip():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "accepting a detection needs a note")
    before = row.status
    row.status = payload.status
    row.status_by_label = principal.label
    row.resolved_at = dt.datetime.now(UTC) if payload.status in ("resolved", "accepted") else None
    if payload.note is not None:
        row.note = payload.note
    _audit(session, request, principal, f"identity.detection.{payload.status}", "identity_detection",
           row.id, row.title, {"from": before, "to": payload.status, "note": payload.note})
    session.commit()
    return svc.detection_out(row)


# ==========================================================================
# policies and trusts
# ==========================================================================
@router.get("/policies", summary="Password policies, PSOs, conditional-access policies and trusts")
def list_policies(session: TenantSession, principal: Read, directory_id: uuid.UUID | None = None,
                  kind: str | None = Query(None, max_length=30)) -> dict:
    stmt = select(IdentityPolicy).where(IdentityPolicy.organization_id == principal.organization_id)
    if directory_id:
        stmt = stmt.where(IdentityPolicy.directory_id == directory_id)
    if kind:
        stmt = stmt.where(IdentityPolicy.kind == kind)
    rows = session.execute(stmt.order_by(IdentityPolicy.kind, IdentityPolicy.name)).scalars()
    return {"items": [{"id": str(p.id), "directory_id": str(p.directory_id), "kind": p.kind,
                       "name": p.name, "data": p.data or {}} for p in rows]}
