"""Secrets exposure API (`/secrets-exposure`). Mounted behind the module guard.

Permissions: ``secretexposure:read`` (lists, details, export, rules, guidance),
``secretexposure:write`` (upload scans, report imports, sync, status changes,
queue a repository scan), ``secretexposure:admin`` (repositories: URL and
access token). Every write is audited; no response, audit row or log line
carries the value of a secret or a repository token.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from ...api.v1.uploads import read_capped
from ...db import set_tenant
from ...models import Asset
from ...security import secrets
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit, net_guard
from . import guidance, rules, service
from .models import STATUSES, SecretRepository, SecretScanJob
from .scanner import Limits, scan_bytes

router = APIRouter(prefix="/secrets-exposure", tags=["secrets exposure"])

Read = Annotated[Principal, Depends(require("secretexposure:read"))]
Write = Annotated[Principal, Depends(require("secretexposure:write"))]
Admin = Annotated[Principal, Depends(require("secretexposure:admin"))]
MAX_UPLOAD_BYTES = 64 * 1024 * 1024
UTC = dt.timezone.utc


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _asset(session, org_id: uuid.UUID, asset_id: uuid.UUID | None) -> Asset | None:  # noqa: ANN001
    if asset_id is None:
        return None
    asset = session.get(Asset, asset_id)
    if asset is None or asset.organization_id != org_id or asset.deleted_at is not None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "no such asset")
    return asset


# ==========================================================================
# secrets
# ==========================================================================
class SecretExposureStatusIn(BaseModel):
    status: Literal["open", "rotated", "revoked", "false_positive", "accepted"]
    reason: str | None = Field(default=None, max_length=2000)


@router.get("/summary", summary="Exposed secrets by status, severity, type and source")
def get_summary(session: TenantSession, principal: Read) -> dict:
    return service.summary(session, principal.organization_id)


@router.get("/secrets", summary="List exposed secrets (masked)")
def list_secrets(session: TenantSession, principal: Read,
                 status_: Annotated[str | None, Query(alias="status")] = None,
                 type_: Annotated[str | None, Query(alias="type")] = None,
                 severity: str | None = None, q: str | None = Query(None, max_length=200),
                 limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    rows, total = service.list_secrets(session, principal.organization_id, status=status_,
                                       secret_type=type_, severity=severity, q=q, limit=limit, offset=offset)
    return {"items": [service.secret_out(r) for r in rows], "total": total, "limit": limit, "offset": offset}


def _secret_or_404(session, principal: Principal, secret_id: uuid.UUID):  # noqa: ANN001, ANN202
    row = service.get_secret(session, principal.organization_id, secret_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such secret")
    return row


@router.get("/secrets/{secret_id}", summary="One exposed secret with its sightings and guidance")
def get_secret(secret_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    row = _secret_or_404(session, principal, secret_id)
    return {**service.secret_out(row),
            "sightings": [service.sighting_out(s) for s in service.sightings(
                session, principal.organization_id, row.id)],
            "guidance": guidance.for_type(row.secret_type)}


@router.patch("/secrets/{secret_id}", summary="Change the status of an exposed secret")
def patch_secret(secret_id: uuid.UUID, payload: SecretExposureStatusIn, request: Request,
                 session: TenantSession, principal: Write) -> dict:
    row = _secret_or_404(session, principal, secret_id)
    try:
        changes = service.set_status(row, payload.status, payload.reason, principal.label)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    _audit(session, request, principal, "secrets_exposure.secret.status", "exposed_secret", row.id,
           f"{row.secret_type} {row.preview}", {**changes, "reason": row.status_reason})
    session.commit()
    return service.secret_out(row)


@router.get("/secrets/{secret_id}/explain",
            summary="The context an explanation may use (masked metadata and places only)")
def explain_secret(secret_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    ctx = service.ai_context(session, principal.organization_id, secret_id)
    if ctx is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such secret")
    return ctx


@router.get("/sightings", summary="Places where secrets were seen")
def list_sightings(session: TenantSession, principal: Read, secret_id: uuid.UUID | None = None,
                   limit: int = Query(200, ge=1, le=1000)) -> dict:
    rows = service.sightings(session, principal.organization_id, secret_id, limit=limit)
    return {"items": [service.sighting_out(s) for s in rows]}


# ==========================================================================
# scanning and unification
# ==========================================================================
def _job_out(job: SecretScanJob) -> dict:
    return {"id": str(job.id), "kind": job.kind, "status": job.status, "label": job.label,
            "repository_id": str(job.repository_id) if job.repository_id else None,
            "requested_by": job.requested_by_label, "created_at": job.created_at.isoformat(),
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "finished_at": job.finished_at.isoformat() if job.finished_at else None,
            "files_scanned": job.files_scanned, "bytes_scanned": job.bytes_scanned, "hits": job.hits,
            "secrets_new": job.secrets_new, "sightings_new": job.sightings_new, "findings": job.findings,
            "skipped": job.skipped or {}, "error": job.error}


@router.post("/scan", status_code=status.HTTP_201_CREATED,
             summary="Scan an uploaded file or archive (zip, tar, tar.gz) for secrets")
async def scan_upload(request: Request, session: TenantSession, principal: Write,
                      file: UploadFile = File(...),
                      asset_id: uuid.UUID | None = Form(default=None),
                      repository: str | None = Form(default=None, max_length=400)) -> dict:
    payload = await read_capped(file, MAX_UPLOAD_BYTES)
    if not payload:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "file is empty")
    org_id = principal.organization_id
    name = (file.filename or "upload")[:400]

    def _work() -> dict:
        set_tenant(session, org_id)
        asset = _asset(session, org_id, asset_id)
        outcome = scan_bytes(name, payload, Limits())
        job = SecretScanJob(organization_id=org_id, kind="upload", status="running", label=name,
                            requested_by_label=principal.label, created_at=service.now(),
                            started_at=service.now())
        session.add(job)
        session.flush()
        service.record_outcome(session, org_id, outcome, source="upload", repository=repository,
                               asset=asset, job=job)
        job.status, job.finished_at = "done", service.now()
        _audit(session, request, principal, "secrets_exposure.scan.upload", "secret_scan_job", job.id, name,
               {"files": job.files_scanned, "hits": job.hits, "secrets_new": job.secrets_new,
                "asset_id": str(asset_id) if asset_id else None})
        session.commit()
        return _job_out(job)

    return await run_in_threadpool(_work)


@router.post("/import", status_code=status.HTTP_201_CREATED,
             summary="Import a Gitleaks, TruffleHog or Trivy report (findings + masked sightings)")
async def import_report(request: Request, session: TenantSession, principal: Write,
                        file: UploadFile = File(...),
                        source: str | None = Form(default=None, max_length=40),
                        target_asset: str | None = Form(default=None, max_length=255),
                        repository: str | None = Form(default=None, max_length=400)) -> dict:
    from ...services import importers

    payload = await read_capped(file, MAX_UPLOAD_BYTES)
    if not payload:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "file is empty")
    if source and source not in importers.PARSERS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            f"unknown source; known: {sorted(importers.PARSERS)}")
    org_id = principal.organization_id

    def _work() -> dict:
        out = service.import_report(session, org_id, payload, source=source, filename=file.filename or "",
                                    target_asset=target_asset, repository=repository,
                                    actor_id=principal.user_id)
        _audit(session, request, principal, "secrets_exposure.import", "import_run", out["import_run_id"],
               (file.filename or "")[:200],
               {k: out[k] for k in ("source", "status", "findings_created", "hits", "secrets_new",
                                    "sightings_new")})
        session.commit()
        return out

    return await run_in_threadpool(_work)


class SecretExposureSyncIn(BaseModel):
    full: bool = False


@router.post("/sync", summary="Fold secret findings of ordinary scanner imports into exposed secrets")
def sync(payload: SecretExposureSyncIn, request: Request, session: TenantSession, principal: Write) -> dict:
    out = service.sync_findings(session, principal.organization_id, full=payload.full)
    _audit(session, request, principal, "secrets_exposure.sync", "exposed_secret", None, None, out)
    session.commit()
    return out


@router.get("/scans", summary="Scan jobs (counts only)")
def list_scans(session: TenantSession, principal: Read, limit: int = Query(50, ge=1, le=500),
               repository_id: uuid.UUID | None = None) -> dict:
    stmt = select(SecretScanJob).where(SecretScanJob.organization_id == principal.organization_id)
    if repository_id is not None:
        stmt = stmt.where(SecretScanJob.repository_id == repository_id)
    rows = session.execute(stmt.order_by(SecretScanJob.created_at.desc()).limit(limit)).scalars().all()
    return {"items": [_job_out(j) for j in rows]}


@router.get("/scans/{job_id}", summary="One scan job")
def get_scan(job_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    job = session.get(SecretScanJob, job_id)
    if job is None or job.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such scan")
    return _job_out(job)


# ==========================================================================
# repositories
# ==========================================================================
def _check_url(url: str) -> str:
    url = (url or "").strip()
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "the repository URL must be https with a host")
    if parts.username or parts.password:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "put the access token in the token field, not in the URL")
    return url


class SecretExposureRepoIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    url: str = Field(min_length=8, max_length=2000)
    branch: str | None = Field(default=None, max_length=200)
    mode: Literal["archive", "git"] = "archive"
    token: str | None = Field(default=None, max_length=4000)
    asset_id: uuid.UUID | None = None
    enabled: bool = True
    max_bytes: int = Field(default=100 * 1024 * 1024, ge=1024 * 1024, le=1024 * 1024 * 1024)


class SecretExposureRepoPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    url: str | None = Field(default=None, min_length=8, max_length=2000)
    branch: str | None = Field(default=None, max_length=200)
    mode: Literal["archive", "git"] | None = None
    token: str | None = Field(default=None, max_length=4000)
    clear_token: bool = False
    asset_id: uuid.UUID | None = None
    clear_asset: bool = False
    enabled: bool | None = None
    max_bytes: int | None = Field(default=None, ge=1024 * 1024, le=1024 * 1024 * 1024)


def _repo_out(r: SecretRepository) -> dict:
    return {"id": str(r.id), "name": r.name, "url": r.url, "branch": r.branch, "mode": r.mode,
            "has_token": bool(r.token_enc), "asset_id": str(r.asset_id) if r.asset_id else None,
            "enabled": r.enabled, "max_bytes": r.max_bytes,
            "last_scan_at": r.last_scan_at.isoformat() if r.last_scan_at else None,
            "last_status": r.last_status, "last_error": r.last_error}


def _repo_or_404(session, principal: Principal, repo_id: uuid.UUID) -> SecretRepository:  # noqa: ANN001
    row = session.get(SecretRepository, repo_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such repository")
    return row


@router.get("/repositories", summary="Configured repositories (tokens never returned)")
def list_repositories(session: TenantSession, principal: Read) -> dict:
    rows = session.execute(select(SecretRepository).where(
        SecretRepository.organization_id == principal.organization_id).order_by(SecretRepository.name)
    ).scalars().all()
    return {"items": [_repo_out(r) for r in rows]}


@router.post("/repositories", status_code=status.HTTP_201_CREATED, summary="Add a repository")
def create_repository(payload: SecretExposureRepoIn, request: Request, session: TenantSession,
                      principal: Admin) -> dict:
    org_id = principal.organization_id
    _asset(session, org_id, payload.asset_id)
    row = SecretRepository(
        organization_id=org_id, name=payload.name.strip(), url=_check_url(payload.url),
        branch=(payload.branch or "").strip() or None, mode=payload.mode,
        token_enc=secrets.encrypt(payload.token) if payload.token else None,
        asset_id=payload.asset_id, enabled=payload.enabled, max_bytes=payload.max_bytes,
        created_by_label=principal.label)
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a repository with this name exists") from None
    _audit(session, request, principal, "secrets_exposure.repository.create", "secret_repository", row.id,
           row.name, {"url": row.url, "mode": row.mode, "token_set": bool(payload.token)})
    session.commit()
    return _repo_out(row)


@router.patch("/repositories/{repo_id}", summary="Change a repository")
def update_repository(repo_id: uuid.UUID, payload: SecretExposureRepoPatch, request: Request,
                      session: TenantSession, principal: Admin) -> dict:
    row = _repo_or_404(session, principal, repo_id)
    changes: dict[str, Any] = {}
    data = payload.model_dump(exclude_unset=True)
    for field in ("name", "branch", "mode", "enabled", "max_bytes"):
        if field in data and data[field] is not None:
            value = data[field].strip() if isinstance(data[field], str) else data[field]
            if getattr(row, field) != value:
                changes[field] = [getattr(row, field), value]
                setattr(row, field, value or (None if field == "branch" else value))
    if data.get("url"):
        url = _check_url(data["url"])
        if url != row.url:
            net_guard.keep_credential(row.token_enc, data.get("token") or data.get("clear_token"),
                                      [row.url], [url])
            changes["url"] = [row.url, url]
            row.url = url
    if data.get("clear_asset"):
        row.asset_id, changes["asset_id"] = None, "cleared"
    elif data.get("asset_id"):
        _asset(session, principal.organization_id, data["asset_id"])
        row.asset_id, changes["asset_id"] = data["asset_id"], str(data["asset_id"])
    if data.get("clear_token"):
        row.token_enc, changes["token"] = None, "cleared"
    elif data.get("token"):
        row.token_enc, changes["token"] = secrets.encrypt(data["token"]), "replaced"
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a repository with this name exists") from None
    _audit(session, request, principal, "secrets_exposure.repository.update", "secret_repository", row.id,
           row.name, changes)
    session.commit()
    return _repo_out(row)


@router.delete("/repositories/{repo_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Remove a repository (its sightings stay)")
def delete_repository(repo_id: uuid.UUID, request: Request, session: TenantSession, principal: Admin) -> Response:
    row = _repo_or_404(session, principal, repo_id)
    _audit(session, request, principal, "secrets_exposure.repository.delete", "secret_repository", row.id,
           row.name, None)
    session.delete(row)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/repositories/{repo_id}/scan", status_code=status.HTTP_202_ACCEPTED,
             summary="Queue a scan of the repository (run by the secrets_exposure.scan job)")
def queue_scan(repo_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> dict:
    row = _repo_or_404(session, principal, repo_id)
    if not row.enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "the repository is disabled")
    pending = session.execute(select(func.count()).select_from(SecretScanJob).where(
        SecretScanJob.repository_id == row.id, SecretScanJob.status.in_(("queued", "running")))).scalar_one()
    if pending:
        raise HTTPException(status.HTTP_409_CONFLICT, "a scan of this repository is already queued")
    job = SecretScanJob(organization_id=principal.organization_id, kind="repo", status="queued",
                        repository_id=row.id, label=row.name, requested_by_label=principal.label,
                        created_at=service.now())
    session.add(job)
    session.flush()
    _audit(session, request, principal, "secrets_exposure.repository.scan", "secret_scan_job", job.id,
           row.name, {"repository_id": str(row.id)})
    session.commit()
    return _job_out(job)


# ==========================================================================
# export, rules, guidance
# ==========================================================================
@router.get("/export", summary="Export exposed secrets (masked) as CSV or JSON")
def export(request: Request, session: TenantSession, principal: Read,
           format: Literal["csv", "json"] = Query("csv"),  # noqa: A002
           status_: Annotated[str | None, Query(alias="status")] = None) -> Response:
    if status_ and status_ not in STATUSES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "unknown status")
    rows = service.export_rows(session, principal.organization_id, status=status_)
    _audit(session, request, principal, "secrets_exposure.export", "exposed_secret", None, None,
           {"format": format, "rows": len(rows)})
    session.commit()
    body = service.export_text(rows, format)
    media = "application/json" if format == "json" else "text/csv; charset=utf-8"
    return Response(content=body, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="exposed-secrets.{format}"'})


@router.get("/rules", summary="The built-in detection rules of the native scanner")
def list_rules(principal: Read) -> dict:
    return {"items": [r.public() for r in rules.RULES], "entropy_threshold": rules.ENTROPY_THRESHOLD,
            "limits": Limits().__dict__, "max_upload_bytes": MAX_UPLOAD_BYTES}


@router.get("/guidance", summary="Remediation guidance per secret type")
def list_guidance(principal: Read, type: str | None = None) -> dict:  # noqa: A002
    if type:
        return guidance.for_type(type)
    return {"items": [{"type": k, **guidance.for_type(k)} for k in sorted(guidance.GUIDANCE)]}
