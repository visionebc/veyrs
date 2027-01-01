"""Cloud security API (`/cloud`). Mounted behind the module guard (404 while off).

Permissions: ``cloud:read`` (overview, runs, clusters list, analyses,
discovery preview), ``cloud:write`` (posture imports, analyzer uploads,
collect now, discovery apply), ``cloud:admin`` (cluster records: they hold a
credential), ``cloud:delete`` (delete an analysis). Every write is audited.
Read-only toward every cloud and cluster: there is no route here that changes
anything outside VEYRS.
"""
from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from ...api.v1.uploads import read_capped
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit, net_guard
from . import service as svc
from .models import CloudAnalysis, CloudCluster, CloudPostureRun

router = APIRouter(prefix="/cloud", tags=["cloud security"])

Read = Annotated[Principal, Depends(require("cloud:read"))]
Write = Annotated[Principal, Depends(require("cloud:write"))]
Admin = Annotated[Principal, Depends(require("cloud:admin"))]
Delete = Annotated[Principal, Depends(require("cloud:delete"))]
MAX_UPLOAD = 50 * 1024 * 1024


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _422(exc: Exception) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))


async def _upload(file: UploadFile | None) -> bytes | None:
    if file is None:
        return None
    payload = await read_capped(file, MAX_UPLOAD, detail=f"file larger than {MAX_UPLOAD} bytes")
    return payload or None


# ==========================================================================
# overview + posture
# ==========================================================================
@router.get("/overview", summary="Cloud posture overview")
def overview(session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    data = svc.posture_overview(session, org)
    data["clusters"] = session.execute(select(func.count()).select_from(CloudCluster).where(
        CloudCluster.organization_id == org)).scalar_one()
    data["analyses"] = session.execute(select(func.count()).select_from(CloudAnalysis).where(
        CloudAnalysis.organization_id == org)).scalar_one()
    last = session.execute(select(CloudPostureRun).where(CloudPostureRun.organization_id == org)
                           .order_by(CloudPostureRun.created_at.desc()).limit(5)).scalars().all()
    data["recent_runs"] = [svc.posture_run_out(r) for r in last]
    return data


@router.post("/posture/imports", status_code=status.HTTP_201_CREATED,
             summary="Import a Prowler, kube-bench, Trivy k8s or Checkov report")
async def import_posture(request: Request, session: TenantSession, principal: Write,
                         file: UploadFile = File(...), source: str | None = Form(default=None),
                         target_asset: str | None = Form(default=None)) -> dict:
    payload = await _upload(file)

    def _work() -> dict:
        if not payload:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "file is empty")
        try:
            row = svc.import_posture(session, principal.organization_id, payload, source=source or None,
                                     filename=file.filename or "", target_asset=target_asset,
                                     actor_id=principal.user_id, actor_label=principal.label)
        except svc.CloudError as exc:
            raise _422(exc) from None
        _audit(session, request, principal, "cloud.posture.import", "cloud_posture_run", row.id,
               row.filename, {"source": row.source, "status": row.status, "created": row.findings_created,
                              "rejected": row.records_rejected, "import_run_id": str(row.import_run_id)})
        session.commit()
        return svc.posture_run_out(row)

    return await run_in_threadpool(_work)


@router.get("/posture/runs", summary="Posture imports")
def posture_runs(session: TenantSession, principal: Read, limit: int = Query(50, ge=1, le=500)) -> dict:
    rows = session.execute(select(CloudPostureRun).where(
        CloudPostureRun.organization_id == principal.organization_id)
        .order_by(CloudPostureRun.created_at.desc()).limit(limit)).scalars().all()
    return {"items": [svc.posture_run_out(r) for r in rows]}


@router.get("/posture/runs/{run_id}", summary="One posture import")
def posture_run(run_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    row = session.get(CloudPostureRun, run_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "posture run not found")
    return svc.posture_run_out(row)


@router.get("/posture/overview", summary="Open posture findings by scanner, severity, account, region, service")
def posture_overview(session: TenantSession, principal: Read) -> dict:
    return svc.posture_overview(session, principal.organization_id)


# ==========================================================================
# clusters
# ==========================================================================
def _check_https(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if not value.startswith("https://"):
        raise ValueError("the API server URL must be https://")
    return value


def _check_pem(value: str | None) -> str | None:
    if value and "-----BEGIN CERTIFICATE-----" not in value:
        raise ValueError("ca_pem must be a PEM certificate")
    return value or None


class CloudClusterIn(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    server_url: str = Field(min_length=8, max_length=500)
    #: Write-only. Never returned; `has_token` says whether one is stored.
    token: str | None = Field(default=None, max_length=8192)
    ca_pem: str | None = Field(default=None, max_length=65536)
    verify_tls: bool = True
    asset_id: uuid.UUID | None = None
    collect_interval_hours: int = Field(default=0, ge=0, le=24 * 30)
    include_system_namespaces: bool = False
    enabled: bool = True

    @field_validator("server_url")
    @classmethod
    def _https(cls, value: str) -> str:
        return _check_https(value)

    @field_validator("ca_pem")
    @classmethod
    def _pem(cls, value: str | None) -> str | None:
        return _check_pem(value)


class CloudClusterPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    server_url: str | None = Field(default=None, min_length=8, max_length=500)
    token: str | None = Field(default=None, max_length=8192)
    clear_token: bool = False
    ca_pem: str | None = Field(default=None, max_length=65536)
    verify_tls: bool | None = None
    asset_id: uuid.UUID | None = None
    clear_asset: bool = False
    collect_interval_hours: int | None = Field(default=None, ge=0, le=24 * 30)
    include_system_namespaces: bool | None = None
    enabled: bool | None = None

    @field_validator("server_url")
    @classmethod
    def _https(cls, value: str | None) -> str | None:
        return _check_https(value)

    @field_validator("ca_pem")
    @classmethod
    def _pem(cls, value: str | None) -> str | None:
        return _check_pem(value)


def _cluster(session, org_id: uuid.UUID, cluster_id: uuid.UUID) -> CloudCluster:  # noqa: ANN001
    row = session.get(CloudCluster, cluster_id)
    if row is None or row.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "cluster not found")
    return row


@router.get("/clusters", summary="Clusters VEYRS may read")
def list_clusters(session: TenantSession, principal: Read) -> dict:
    rows = session.execute(select(CloudCluster).where(
        CloudCluster.organization_id == principal.organization_id).order_by(CloudCluster.name)).scalars().all()
    return {"items": [svc.cluster_out(r) for r in rows]}


@router.post("/clusters", status_code=status.HTTP_201_CREATED, summary="Register a cluster (read-only token)")
def create_cluster(payload: CloudClusterIn, request: Request, session: TenantSession, principal: Admin) -> dict:
    org = principal.organization_id
    try:
        svc.tenant_asset(session, org, payload.asset_id)
    except svc.CloudError as exc:
        raise _422(exc) from None
    row = CloudCluster(organization_id=org, name=payload.name.strip(), server_url=payload.server_url,
                       ca_pem=payload.ca_pem, verify_tls=payload.verify_tls, asset_id=payload.asset_id,
                       collect_interval_hours=payload.collect_interval_hours,
                       include_system_namespaces=payload.include_system_namespaces, enabled=payload.enabled)
    svc.set_token(row, payload.token)
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a cluster with this name exists") from None
    _audit(session, request, principal, "cloud.cluster.create", "cloud_cluster", row.id, row.name,
           {"server_url": row.server_url, "token_set": bool(payload.token)})
    session.commit()
    return svc.cluster_out(row)


@router.get("/clusters/{cluster_id}", summary="One cluster")
def get_cluster(cluster_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    return svc.cluster_out(_cluster(session, principal.organization_id, cluster_id))


@router.patch("/clusters/{cluster_id}", summary="Update a cluster")
def update_cluster(cluster_id: uuid.UUID, payload: CloudClusterPatch, request: Request,
                   session: TenantSession, principal: Admin) -> dict:
    row = _cluster(session, principal.organization_id, cluster_id)
    changes: dict[str, Any] = {}
    data = payload.model_dump(exclude_unset=True)
    if payload.asset_id is not None:
        try:
            svc.tenant_asset(session, principal.organization_id, payload.asset_id)
        except svc.CloudError as exc:
            raise _422(exc) from None
    net_guard.keep_credential(
        row.token_enc, payload.token or payload.clear_token,
        [row.server_url], [payload.server_url or row.server_url],
        verify=(row.verify_tls, row.verify_tls if payload.verify_tls is None else payload.verify_tls))
    for field in ("name", "server_url", "ca_pem", "verify_tls", "asset_id", "collect_interval_hours",
                  "include_system_namespaces", "enabled"):
        if field in data and data[field] is not None:
            setattr(row, field, data[field])
            changes[field] = "set" if field == "ca_pem" else str(data[field])
    if payload.clear_asset:
        row.asset_id, changes["asset_id"] = None, None
    if payload.token:
        svc.set_token(row, payload.token)
        changes["token"] = "replaced"
    elif payload.clear_token:
        svc.set_token(row, None)
        changes["token"] = "cleared"
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a cluster with this name exists") from None
    _audit(session, request, principal, "cloud.cluster.update", "cloud_cluster", row.id, row.name, changes)
    session.commit()
    return svc.cluster_out(row)


@router.delete("/clusters/{cluster_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Remove a cluster")
def delete_cluster(cluster_id: uuid.UUID, request: Request, session: TenantSession, principal: Admin) -> None:
    row = _cluster(session, principal.organization_id, cluster_id)
    _audit(session, request, principal, "cloud.cluster.delete", "cloud_cluster", row.id, row.name)
    session.delete(row)
    session.commit()


@router.post("/clusters/{cluster_id}/collect", summary="Collect RBAC and workloads now (GET-only)")
def collect_now(cluster_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> dict:
    row = _cluster(session, principal.organization_id, cluster_id)
    analysis = svc.collect_cluster(session, principal.organization_id, row, actor_label=principal.label)
    _audit(session, request, principal, "cloud.cluster.collect", "cloud_cluster", row.id, row.name,
           {"status": row.last_status, "analysis_id": str(analysis.id) if analysis else None})
    session.commit()
    return {"cluster": svc.cluster_out(row),
            "analysis": svc.analysis_out(analysis) if analysis is not None else None}


# ==========================================================================
# native analyzers
# ==========================================================================
@router.post("/rbac/analyze", status_code=status.HTTP_201_CREATED,
             summary="Analyse a `kubectl get roles,clusterroles,rolebindings,clusterrolebindings,pods -A -o json` dump")
async def rbac_upload(request: Request, session: TenantSession, principal: Write,
                      file: UploadFile = File(...), label: str | None = Form(default=None),
                      asset_id: uuid.UUID | None = Form(default=None),
                      include_system_namespaces: bool = Form(default=False)) -> dict:
    payload = await _upload(file)

    def _work() -> dict:
        if not payload:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "file is empty")
        try:
            row = svc.analyze_rbac_upload(session, principal.organization_id, payload,
                                          label=label or file.filename or "kubectl dump", asset_id=asset_id,
                                          include_system=include_system_namespaces, actor_label=principal.label)
        except svc.CloudError as exc:
            raise _422(exc) from None
        _audit(session, request, principal, "cloud.analysis.create", "cloud_analysis", row.id, row.label,
               {"kind": row.kind, "detections": row.summary.get("detections"),
                "findings_created": row.findings_created})
        session.commit()
        return svc.analysis_out(row, detail=True)

    return await run_in_threadpool(_work)


@router.post("/docker/analyze", status_code=status.HTTP_201_CREATED,
             summary="Analyse `docker inspect` output and/or a daemon.json")
async def docker_upload(request: Request, session: TenantSession, principal: Write,
                        inspect: UploadFile | None = File(default=None),
                        daemon: UploadFile | None = File(default=None),
                        label: str | None = Form(default=None),
                        asset_id: uuid.UUID | None = Form(default=None)) -> dict:
    inspect_bytes, daemon_bytes = await _upload(inspect), await _upload(daemon)

    def _work() -> dict:
        try:
            row = svc.analyze_docker_upload(
                session, principal.organization_id, inspect=inspect_bytes, daemon=daemon_bytes,
                label=label or (inspect.filename if inspect else None) or "docker host",
                asset_id=asset_id, actor_label=principal.label)
        except svc.CloudError as exc:
            raise _422(exc) from None
        _audit(session, request, principal, "cloud.analysis.create", "cloud_analysis", row.id, row.label,
               {"kind": row.kind, "detections": row.summary.get("detections"),
                "findings_created": row.findings_created})
        session.commit()
        return svc.analysis_out(row, detail=True)

    return await run_in_threadpool(_work)


@router.get("/analyses", summary="Analyzer runs")
def list_analyses(session: TenantSession, principal: Read, kind: str | None = Query(None),
                  cluster_id: uuid.UUID | None = Query(None), limit: int = Query(50, ge=1, le=500)) -> dict:
    stmt = select(CloudAnalysis).where(CloudAnalysis.organization_id == principal.organization_id)
    if kind:
        stmt = stmt.where(CloudAnalysis.kind == kind)
    if cluster_id:
        stmt = stmt.where(CloudAnalysis.cluster_id == cluster_id)
    rows = session.execute(stmt.order_by(CloudAnalysis.created_at.desc()).limit(limit)).scalars().all()
    return {"items": [svc.analysis_out(r) for r in rows]}


@router.get("/analyses/{analysis_id}", summary="One analysis with its detections")
def get_analysis(analysis_id: uuid.UUID, session: TenantSession, principal: Read,
                 severity: str | None = Query(None), rule: str | None = Query(None)) -> dict:
    row = session.get(CloudAnalysis, analysis_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "analysis not found")
    out = svc.analysis_out(row, detail=True)
    if severity:
        out["detections"] = [d for d in out["detections"] if d.get("severity") == severity]
    if rule:
        out["detections"] = [d for d in out["detections"] if d.get("rule") == rule]
    return out


@router.delete("/analyses/{analysis_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Delete an analysis (its findings stay)")
def delete_analysis(analysis_id: uuid.UUID, request: Request, session: TenantSession, principal: Delete) -> None:
    row = session.get(CloudAnalysis, analysis_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "analysis not found")
    _audit(session, request, principal, "cloud.analysis.delete", "cloud_analysis", row.id, row.label)
    session.delete(row)
    session.commit()


# ==========================================================================
# discovery
# ==========================================================================
@router.post("/discovery/preview", summary="Which cloud resources a Prowler report would register")
async def discovery_preview(session: TenantSession, principal: Read, file: UploadFile = File(...)) -> dict:
    payload = await _upload(file)

    def _work() -> dict:
        if not payload:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "file is empty")
        try:
            result = svc.discover(session, principal.organization_id, payload, apply=False)
        except svc.CloudError as exc:
            raise _422(exc) from None
        session.rollback()
        return result

    return await run_in_threadpool(_work)


@router.post("/discovery/apply", summary="Register the cloud resources of a Prowler report as assets")
async def discovery_apply(request: Request, session: TenantSession, principal: Write,
                          file: UploadFile = File(...)) -> dict:
    payload = await _upload(file)

    def _work() -> dict:
        if not payload:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "file is empty")
        try:
            result = svc.discover(session, principal.organization_id, payload, apply=True)
        except svc.CloudError as exc:
            raise _422(exc) from None
        _audit(session, request, principal, "cloud.discovery.apply", "asset", None, file.filename,
               {"counts": result["counts"]})
        session.commit()
        return result

    return await run_in_threadpool(_work)
