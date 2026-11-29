"""EASM API (`/easm`). Mounted behind the module guard (404 while off).

Permissions: ``easm:read`` (everything readable), ``easm:write`` (run an
authorized scope now, promote/link a host, acknowledge a change),
``easm:admin`` (scopes, verification, attestation, revocation, settings),
``easm:delete`` (remove a scope). Every write is audited.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from ...models import Asset
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit
from . import service as svc
from .models import (
    EasmCertificate, EasmChange, EasmHost, EasmObservation, EasmRun, EasmScope, EasmService,
)

router = APIRouter(prefix="/easm", tags=["EASM"])

Read = Annotated[Principal, Depends(require("easm:read"))]
Write = Annotated[Principal, Depends(require("easm:write"))]
Admin = Annotated[Principal, Depends(require("easm:admin"))]
Delete = Annotated[Principal, Depends(require("easm:delete"))]
UTC = dt.timezone.utc


def _422(exc: Exception) -> HTTPException:
    return HTTPException(422, str(exc))


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    actor = audit_actor(request, principal)
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **actor)


def _scope(session, org_id: uuid.UUID, scope_id: uuid.UUID) -> EasmScope:  # noqa: ANN001
    row = session.get(EasmScope, scope_id)
    if row is None or row.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such scope")
    return row


def _host(session, org_id: uuid.UUID, host_id: uuid.UUID) -> EasmHost:  # noqa: ANN001
    row = session.get(EasmHost, host_id)
    if row is None or row.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such host")
    return row


# ==========================================================================
# schemas (names unique across routers)
# ==========================================================================
class EasmScopeOptions(BaseModel):
    description: str | None = Field(None, max_length=2000)
    enabled: bool | None = None
    exclusions: list[str] | None = Field(None, max_length=200)
    cloud_patterns: list[str] | None = Field(None, max_length=50)
    allow_resolved_addresses: bool | None = None
    schedule_seconds: int | None = Field(None, ge=0, le=90 * 86400)
    profile: Literal["discover", "services", "cloud", "full"] | None = None
    qps: float | None = Field(None, gt=0, le=50)
    concurrency: int | None = Field(None, ge=1, le=32)
    max_hosts: int | None = Field(None, ge=1, le=2000)
    ports_profile: Literal["top", "web", "minimal"] | None = None
    ports: list[int] | None = Field(None, max_length=64)
    http_paths: Literal["light", "admin"] | None = None
    ct: bool | None = None
    brute: bool | None = None
    cloud: bool | None = None
    agent_id: uuid.UUID | None = None


class EasmScopeCreate(EasmScopeOptions):
    kind: Literal["domain", "cidr", "asn"]
    value: str = Field(..., min_length=1, max_length=253)
    cidrs: list[str] = Field(default_factory=list, max_length=50)


class EasmAttestation(BaseModel):
    justification: str = Field(..., min_length=20, max_length=4000)
    expires_at: dt.datetime


class EasmRunRequest(BaseModel):
    profile: Literal["discover", "services", "cloud", "full"] | None = None


class EasmPromote(BaseModel):
    name: str | None = Field(None, max_length=255)
    criticality: Literal["critical", "high", "medium", "low"] = "medium"


class EasmLink(BaseModel):
    asset_id: uuid.UUID | None = None


class EasmSettingsWrite(BaseModel):
    retention_days: int | None = Field(None, ge=7, le=3650)
    expiry_thresholds: list[int] | None = Field(None, max_length=6)
    max_attestation_days: int | None = Field(None, ge=1, le=730)
    alert_min_severity: Literal["low", "medium", "high", "critical"] | None = None
    reachable_window_days: int | None = Field(None, ge=1, le=365)
    exposure_points_confirmed: float | None = Field(None, ge=0, le=50)
    exposure_points_observed: float | None = Field(None, ge=0, le=50)


def _scope_out(session, scope: EasmScope) -> dict:  # noqa: ANN001
    out = svc.scope_dict(scope)
    coverage = []
    for agent in svc.candidate_agents(session, scope.organization_id):
        why = svc.agent_covers(agent, scope)
        coverage.append({"agent_id": str(agent.id), "slug": agent.slug, "status": agent.status,
                         "covers": why is None, "reason": why})
    out["agents"] = coverage
    last = session.execute(select(EasmRun).where(
        EasmRun.organization_id == scope.organization_id, EasmRun.scope_id == scope.id)
        .order_by(EasmRun.created_at.desc()).limit(1)).scalar_one_or_none()
    out["last_run"] = svc.run_dict(last) if last else None
    return out


# ==========================================================================
# overview and scopes
# ==========================================================================
@router.get("/overview", summary="External attack surface summary")
def overview(session: TenantSession, principal: Read) -> dict:
    return svc.overview(session, principal.organization_id)


@router.get("/scopes", summary="Authorized scopes")
def list_scopes(session: TenantSession, principal: Read) -> dict:
    rows = session.execute(select(EasmScope).where(
        EasmScope.organization_id == principal.organization_id)
        .order_by(EasmScope.kind, EasmScope.value)).scalars().all()
    return {"items": [_scope_out(session, s) for s in rows]}


@router.post("/scopes", status_code=status.HTTP_201_CREATED,
             summary="Add a scope (pending until verified or attested)")
def create_scope(payload: EasmScopeCreate, request: Request, session: TenantSession,
                 principal: Admin) -> dict:
    fields = payload.model_dump(exclude={"kind", "value", "cidrs"}, exclude_none=True)
    try:
        scope = svc.create_scope(session, principal.organization_id, kind=payload.kind,
                                 value=payload.value, cidrs=payload.cidrs,
                                 actor_label=principal.label, **fields)
    except svc.EasmError as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "easm.scope.create", "easm_scope", scope.id, scope.value,
           {"kind": scope.kind, "value": scope.value, "cidrs": scope.cidrs,
            "exclusions": scope.exclusions})
    session.commit()
    return _scope_out(session, scope)


@router.get("/scopes/{scope_id}", summary="One scope with agent coverage and its last run")
def get_scope(scope_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    return _scope_out(session, _scope(session, principal.organization_id, scope_id))


@router.patch("/scopes/{scope_id}", summary="Change a scope's options")
def patch_scope(scope_id: uuid.UUID, payload: EasmScopeOptions, request: Request,
                session: TenantSession, principal: Admin) -> dict:
    scope = _scope(session, principal.organization_id, scope_id)
    values = payload.model_dump(exclude_unset=True)
    before = {k: getattr(scope, k) for k in values}
    try:
        svc.apply_scope_fields(scope, values)
    except (svc.EasmError, ValueError) as exc:
        raise _422(exc) from None
    session.flush()
    after = {k: getattr(scope, k) for k in values}
    _audit(session, request, principal, "easm.scope.update", "easm_scope", scope.id, scope.value,
           audit.diff({k: str(v) for k, v in before.items()}, {k: str(v) for k, v in after.items()}))
    session.commit()
    return _scope_out(session, scope)


@router.delete("/scopes/{scope_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Remove a scope (its discovered inventory stays, unlinked)")
def delete_scope(scope_id: uuid.UUID, request: Request, session: TenantSession,
                 principal: Delete) -> Response:
    scope = _scope(session, principal.organization_id, scope_id)
    _audit(session, request, principal, "easm.scope.delete", "easm_scope", scope.id, scope.value,
           {"kind": scope.kind, "value": scope.value, "status": scope.status})
    session.delete(scope)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/scopes/{scope_id}/verify",
             summary="Queue a DNS TXT verification lookup on an agent (domain scopes)")
def verify_scope(scope_id: uuid.UUID, request: Request, session: TenantSession,
                 principal: Admin) -> dict:
    scope = _scope(session, principal.organization_id, scope_id)
    try:
        run = svc.queue_run(session, principal.organization_id, scope, profile="verify",
                            trigger="verify", actor_label=principal.label,
                            actor_id=principal.user_id)
    except svc.EasmError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    _audit(session, request, principal, "easm.scope.verify_requested", "easm_scope", scope.id,
           scope.value, {"record": svc.verification_record(scope), "job_id": str(run.job_id)})
    session.commit()
    return {"run": svc.run_dict(run), "record": svc.verification_record(scope)}


@router.post("/scopes/{scope_id}/attest",
             summary="Attest ownership (administrator), with justification and expiry")
def attest_scope(scope_id: uuid.UUID, payload: EasmAttestation, request: Request,
                 session: TenantSession, principal: Admin) -> dict:
    scope = _scope(session, principal.organization_id, scope_id)
    if scope.status == "revoked":
        raise HTTPException(status.HTTP_409_CONFLICT, "the scope is revoked; add it again")
    try:
        svc.attest(session, scope, justification=payload.justification,
                   expires_at=payload.expires_at, actor_label=principal.label)
    except svc.EasmError as exc:
        raise _422(exc) from None
    scope.enabled = True
    _audit(session, request, principal, "easm.scope.attest", "easm_scope", scope.id, scope.value,
           {"justification": scope.attestation_justification,
            "expires_at": scope.expires_at.isoformat()})
    session.commit()
    return _scope_out(session, scope)


@router.post("/scopes/{scope_id}/revoke", summary="Revoke a scope: nothing is probed again")
def revoke_scope(scope_id: uuid.UUID, request: Request, session: TenantSession,
                 principal: Admin) -> dict:
    scope = _scope(session, principal.organization_id, scope_id)
    before = scope.status
    svc.revoke(scope)
    _audit(session, request, principal, "easm.scope.revoke", "easm_scope", scope.id, scope.value,
           {"status": [before, "revoked"]})
    session.commit()
    return _scope_out(session, scope)


@router.post("/scopes/{scope_id}/run", status_code=status.HTTP_202_ACCEPTED,
             summary="Run discovery of an authorized scope now")
def run_scope(scope_id: uuid.UUID, payload: EasmRunRequest, request: Request,
              session: TenantSession, principal: Write) -> dict:
    scope = _scope(session, principal.organization_id, scope_id)
    try:
        run = svc.queue_run(session, principal.organization_id, scope, profile=payload.profile,
                            trigger="manual", actor_label=principal.label,
                            actor_id=principal.user_id)
    except svc.EasmError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    _audit(session, request, principal, "easm.run.queue", "easm_run", run.id, scope.value,
           {"profile": run.profile, "job_id": str(run.job_id)})
    session.commit()
    return svc.run_dict(run)


@router.get("/runs", summary="Discovery runs")
def list_runs(session: TenantSession, principal: Read, scope_id: uuid.UUID | None = None,
              limit: int = Query(50, ge=1, le=500)) -> dict:
    svc.sync_run_states(session, principal.organization_id)
    stmt = select(EasmRun).where(EasmRun.organization_id == principal.organization_id)
    if scope_id:
        stmt = stmt.where(EasmRun.scope_id == scope_id)
    rows = session.execute(stmt.order_by(EasmRun.created_at.desc()).limit(limit)).scalars()
    return {"items": [svc.run_dict(r) for r in rows]}


# ==========================================================================
# inventory
# ==========================================================================
@router.get("/hosts", summary="Discovered hosts (names, addresses, cloud storage)")
def list_hosts(session: TenantSession, principal: Read,
               classification: Literal["known", "unknown", "forgotten"] | None = None,
               kind: Literal["domain", "ip", "bucket"] | None = None,
               state: Literal["active", "gone"] | None = Query(None, alias="status"),
               scope_id: uuid.UUID | None = None, reachable: bool | None = None,
               q: str | None = Query(None, max_length=200),
               limit: int = Query(200, ge=1, le=2000), offset: int = Query(0, ge=0)) -> dict:
    org = principal.organization_id
    stmt = select(EasmHost).where(EasmHost.organization_id == org)
    if classification:
        stmt = stmt.where(EasmHost.classification == classification)
    if kind:
        stmt = stmt.where(EasmHost.kind == kind)
    if state:
        stmt = stmt.where(EasmHost.status == state)
    if scope_id:
        stmt = stmt.where(EasmHost.scope_id == scope_id)
    if reachable is not None:
        stmt = stmt.where(EasmHost.internet_reachable.is_(reachable))
    if q:
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(EasmHost.name).like(like),
                              EasmHost.ips.contains([q.strip()])))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(stmt.order_by(EasmHost.name).offset(offset).limit(limit)).scalars()
    return {"total": total, "items": [svc.host_dict(h) for h in rows]}


@router.get("/hosts/{host_id}", summary="A host with services, certificates, history and changes")
def get_host(host_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    host = _host(session, org, host_id)
    services = session.execute(select(EasmService).where(
        EasmService.organization_id == org,
        or_(EasmService.host_id == host.id, EasmService.ip.in_(host.ips or ["-"])))
        .order_by(EasmService.port)).scalars().all()
    shas = {s.certificate_sha256 for s in services if s.certificate_sha256}
    certs = session.execute(select(EasmCertificate).where(
        EasmCertificate.organization_id == org, EasmCertificate.sha256.in_(shas or {"-"}))).scalars()
    history = session.execute(select(EasmObservation).where(
        EasmObservation.organization_id == org, EasmObservation.host_id == host.id)
        .order_by(EasmObservation.ts.desc()).limit(50)).scalars()
    changes = session.execute(select(EasmChange).where(
        EasmChange.organization_id == org, EasmChange.host_id == host.id)
        .order_by(EasmChange.ts.desc()).limit(100)).scalars()
    asset = session.get(Asset, host.asset_id) if host.asset_id else None
    return {**svc.host_dict(host),
            "asset": {"id": str(asset.id), "name": asset.name, "is_active": asset.is_active,
                      "deleted": asset.deleted_at is not None} if asset else None,
            "services": [svc.service_dict(s) for s in services],
            "certificates": [svc.cert_dict(c) for c in certs],
            "history": [{"ts": o.ts, "ips": o.ips, "ports": o.ports, "services": o.services,
                         "certificates": o.certificates, "technologies": o.technologies}
                        for o in history],
            "changes": [svc.change_dict(c) for c in changes]}


@router.post("/hosts/{host_id}/promote", status_code=status.HTTP_201_CREATED,
             summary="Create an asset from a discovered host")
def promote_host(host_id: uuid.UUID, payload: EasmPromote, request: Request,
                 session: TenantSession, principal: Write) -> dict:
    principal.require("asset:write")
    host = _host(session, principal.organization_id, host_id)
    try:
        asset = svc.promote(session, principal.organization_id, host, name=payload.name,
                            criticality=payload.criticality)
    except svc.EasmError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    _audit(session, request, principal, "easm.host.promote", "asset", asset.id, asset.name,
           {"easm_host": host.name, "asset_type": asset.asset_type, "exposure": "internet"})
    session.commit()
    return {"host": svc.host_dict(host), "asset_id": str(asset.id)}


@router.post("/hosts/{host_id}/link", summary="Link a host to an existing asset (or unlink)")
def link_host(host_id: uuid.UUID, payload: EasmLink, request: Request, session: TenantSession,
              principal: Write) -> dict:
    host = _host(session, principal.organization_id, host_id)
    before = str(host.asset_id) if host.asset_id else None
    if payload.asset_id is not None:
        asset = session.get(Asset, payload.asset_id)
        if asset is None or asset.organization_id != principal.organization_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such asset")
        host.asset_id, host.match_reason = asset.id, "linked"
    else:
        host.asset_id, host.match_reason = None, None
    svc.correlate(session, principal.organization_id, host)
    _audit(session, request, principal, "easm.host.link", "easm_host", host.id, host.name,
           {"asset_id": [before, str(host.asset_id) if host.asset_id else None]})
    session.commit()
    return svc.host_dict(host)


@router.get("/services", summary="Exposed services")
def list_services(session: TenantSession, principal: Read,
                  state: Literal["open", "closed"] | None = Query("open", alias="status"),
                  admin: bool | None = None, exposed: bool | None = None,
                  limit: int = Query(500, ge=1, le=5000)) -> dict:
    stmt = select(EasmService).where(EasmService.organization_id == principal.organization_id)
    if state:
        stmt = stmt.where(EasmService.status == state)
    if admin:
        stmt = stmt.where(func.jsonb_array_length(EasmService.admin_interfaces) > 0)
    if exposed:
        stmt = stmt.where(EasmService.exposure.has_key("kind"))
    rows = session.execute(stmt.order_by(EasmService.ip, EasmService.port).limit(limit)).scalars()
    return {"items": [svc.service_dict(s) for s in rows]}


@router.get("/certificates", summary="Observed TLS certificates (soonest expiry first)")
def list_certificates(session: TenantSession, principal: Read,
                      expiring_days: int | None = Query(None, ge=0, le=3650),
                      limit: int = Query(500, ge=1, le=5000)) -> dict:
    now = dt.datetime.now(UTC)
    stmt = select(EasmCertificate).where(
        EasmCertificate.organization_id == principal.organization_id)
    if expiring_days is not None:
        stmt = stmt.where(EasmCertificate.not_after <= now + dt.timedelta(days=expiring_days))
    rows = session.execute(stmt.order_by(EasmCertificate.not_after.asc().nulls_last())
                           .limit(limit)).scalars()
    return {"items": [svc.cert_dict(c, now) for c in rows]}


@router.get("/changes", summary="Exposure change events")
def list_changes(session: TenantSession, principal: Read, kind: str | None = Query(None, max_length=40),
                 severity: str | None = Query(None, max_length=16),
                 days: int = Query(30, ge=1, le=3650), limit: int = Query(200, ge=1, le=2000)) -> dict:
    since = dt.datetime.now(UTC) - dt.timedelta(days=days)
    stmt = select(EasmChange).where(EasmChange.organization_id == principal.organization_id,
                                    EasmChange.ts >= since)
    if kind:
        stmt = stmt.where(EasmChange.kind == kind)
    if severity:
        stmt = stmt.where(EasmChange.severity == severity)
    rows = session.execute(stmt.order_by(EasmChange.ts.desc()).limit(limit)).scalars()
    return {"items": [svc.change_dict(c) for c in rows]}


@router.post("/changes/{change_id}/acknowledge", summary="Acknowledge a change event")
def acknowledge_change(change_id: uuid.UUID, request: Request, session: TenantSession,
                       principal: Write) -> dict:
    row = session.get(EasmChange, change_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such change")
    row.acknowledged = True
    _audit(session, request, principal, "easm.change.acknowledge", "easm_change", row.id,
           row.target, {"kind": row.kind})
    session.commit()
    return svc.change_dict(row)


@router.get("/settings", summary="EASM settings of this organization")
def get_settings(session: TenantSession, principal: Read) -> dict:
    return svc.get_settings(session, principal.organization_id)


@router.put("/settings", summary="Change EASM settings")
def put_settings(payload: EasmSettingsWrite, request: Request, session: TenantSession,
                 principal: Admin) -> dict:
    before = svc.get_settings(session, principal.organization_id)
    try:
        after = svc.put_settings(session, principal.organization_id,
                                 payload.model_dump(exclude_none=True))
    except (svc.EasmError, ValueError) as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "easm.settings.update", "easm_settings", None, None,
           audit.diff(before, after))
    session.commit()
    return after
