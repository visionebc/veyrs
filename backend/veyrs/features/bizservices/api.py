"""Business services API (`/business-services`). Mounted behind the module guard.

Permissions: ``bizservice:read`` (services, health, map, exposure),
``bizservice:write`` (create/edit services, components, dependencies, KPIs,
evaluate now), ``bizservice:delete`` (remove), ``bizservice:admin`` (metrics
source settings; the bearer token is write-only). Every write is audited.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ...models import Asset, BusinessService
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit
from . import service as svc
from .models import BizHealth, BizKpi, BizKpiSample, BizServiceComponent, BizServiceDependency

router = APIRouter(prefix="/business-services", tags=["Business services"])

Read = Annotated[Principal, Depends(require("bizservice:read"))]
Write = Annotated[Principal, Depends(require("bizservice:write"))]
Delete = Annotated[Principal, Depends(require("bizservice:delete"))]
Admin = Annotated[Principal, Depends(require("bizservice:admin"))]
UTC = dt.timezone.utc
Criticality = Literal["critical", "high", "medium", "low"]
Sensitivity = Literal["restricted", "confidential", "internal", "public"]


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _service(session, org_id: uuid.UUID, service_id: uuid.UUID) -> BusinessService:  # noqa: ANN001
    try:
        return svc.get_service(session, org_id, service_id)
    except LookupError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such business service") from None


def _kpi(session, org_id: uuid.UUID, kpi_id: uuid.UUID) -> BizKpi:  # noqa: ANN001
    row = session.get(BizKpi, kpi_id)
    if row is None or row.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such KPI")
    return row


class BizServiceWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: str | None = Field(None, max_length=4000)
    criticality: Criticality = "medium"
    owner_id: uuid.UUID | None = None
    team_id: uuid.UUID | None = None
    revenue_per_hour: int | None = Field(None, ge=0)
    currency: str = Field("CHF", min_length=3, max_length=3)
    sla_tier: str | None = Field(None, max_length=40)
    data_sensitivity: Sensitivity = "internal"
    owner_label: str | None = Field(None, max_length=200)
    availability_target: float | None = Field(None, ge=0, le=100)
    tags: list[str] = Field(default_factory=list, max_length=30)


class BizServicePatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=200)
    description: str | None = Field(None, max_length=4000)
    criticality: Criticality | None = None
    owner_id: uuid.UUID | None = None
    team_id: uuid.UUID | None = None
    revenue_per_hour: int | None = Field(None, ge=0)
    currency: str | None = Field(None, min_length=3, max_length=3)
    sla_tier: str | None = Field(None, max_length=40)
    data_sensitivity: Sensitivity | None = None
    owner_label: str | None = Field(None, max_length=200)
    availability_target: float | None = Field(None, ge=0, le=100)
    tags: list[str] | None = Field(None, max_length=30)


class BizComponentWrite(BaseModel):
    asset_id: uuid.UUID
    role: Literal["critical", "supporting"] = "supporting"
    note: str | None = Field(None, max_length=1000)


class BizDependencyWrite(BaseModel):
    depends_on_id: uuid.UUID
    kind: Literal["hard", "soft"] = "hard"
    note: str | None = Field(None, max_length=1000)


class BizKpiWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    source: Literal["prometheus", "vql"]
    query: str = Field(..., min_length=1, max_length=4000)
    unit: str | None = Field(None, max_length=20)
    category: Literal["infrastructure", "security", "availability"] = "infrastructure"
    direction: Literal["above", "below"] = "above"
    warning: float
    critical: float
    weight: float = Field(1.0, ge=0, le=100)
    window_minutes: int = Field(15, ge=1, le=1440)
    interval_seconds: int = Field(300, ge=60, le=86400)
    enabled: bool = True


class BizKpiPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=120)
    query: str | None = Field(None, min_length=1, max_length=4000)
    unit: str | None = Field(None, max_length=20)
    category: Literal["infrastructure", "security", "availability"] | None = None
    direction: Literal["above", "below"] | None = None
    warning: float | None = None
    critical: float | None = None
    weight: float | None = Field(None, ge=0, le=100)
    window_minutes: int | None = Field(None, ge=1, le=1440)
    interval_seconds: int | None = Field(None, ge=60, le=86400)
    enabled: bool | None = None


class BizSettingsWrite(BaseModel):
    metrics_url: str | None = Field(None, max_length=600)
    metrics_token: str | None = Field(None, max_length=4000, description="write-only")
    clear_metrics_token: bool = False
    metrics_verify_tls: bool | None = None
    metrics_timeout: float | None = Field(None, ge=1, le=60)
    warning_below: float | None = Field(None, ge=0, le=100)
    critical_below: float | None = Field(None, ge=0, le=100)
    signal_window_minutes: int | None = Field(None, ge=5, le=1440)
    retention_days: int | None = Field(None, ge=7, le=3650)


PROFILE_FIELDS = ("data_sensitivity", "owner_label", "availability_target", "tags")
SERVICE_FIELDS = ("name", "description", "criticality", "owner_id", "team_id", "revenue_per_hour",
                  "currency", "sla_tier")


# ==========================================================================
# services
# ==========================================================================
@router.get("", summary="Business services with their latest health")
def list_services(session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    rows = session.execute(select(BusinessService).where(BusinessService.organization_id == org)
                           .order_by(BusinessService.name)).scalars()
    return {"items": [svc.service_dict(session, org, s) for s in rows]}


@router.post("", status_code=status.HTTP_201_CREATED, summary="Add a business service")
def create_service(payload: BizServiceWrite, request: Request, session: TenantSession,
                   principal: Write) -> dict:
    org = principal.organization_id
    s = BusinessService(organization_id=org, **{k: getattr(payload, k) for k in SERVICE_FIELDS})
    s.name = s.name.strip()
    session.add(s)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a business service with this name exists") from None
    prof = svc.profile(session, org, s.id)
    for k in PROFILE_FIELDS:
        setattr(prof, k, getattr(payload, k))
    _audit(session, request, principal, "bizservices.service.create", "business_service", s.id, s.name,
           payload.model_dump(mode="json"))
    session.commit()
    return svc.service_dict(session, org, s, prof)


@router.get("/map", summary="Service map: services, health and dependencies")
def service_map(session: TenantSession, principal: Read) -> dict:
    return svc.service_map(session, principal.organization_id)


@router.get("/for-assets", summary="Business services that use these assets")
def for_assets(session: TenantSession, principal: Read,
               asset_id: list[uuid.UUID] = Query(..., max_length=500)) -> dict:
    found = svc.services_for_assets(session, principal.organization_id, asset_id)
    return {"items": {str(k): v for k, v in found.items()}}


@router.get("/settings", summary="Metrics source and health thresholds (token never returned)")
def get_settings(session: TenantSession, principal: Read) -> dict:
    return svc.get_settings(session, principal.organization_id)


@router.put("/settings", summary="Change the metrics source and health thresholds")
def put_settings(payload: BizSettingsWrite, request: Request, session: TenantSession,
                 principal: Admin) -> dict:
    org = principal.organization_id
    before = svc.get_settings(session, org)
    values = payload.model_dump(exclude_none=True, exclude={"metrics_token", "clear_metrics_token"})
    if "metrics_url" in payload.model_fields_set and payload.metrics_url is None:
        values["metrics_url"] = None
    try:
        after = svc.put_settings(session, org, values, token=payload.metrics_token,
                                 clear_token=payload.clear_metrics_token)
    except (svc.BizError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from None
    changes = audit.diff(before, after)
    if payload.metrics_token:
        changes["metrics_token"] = "replaced"       # the value itself is never written anywhere
    _audit(session, request, principal, "bizservices.settings.update", "bizservice_settings",
           None, None, changes)
    session.commit()
    return after


@router.get("/{service_id}", summary="One service: composition, KPIs, health, exposure, incidents")
def get_service(service_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    s = _service(session, org, service_id)
    comps = svc.components(session, org, s.id)
    asset_ids = [uuid.UUID(c["asset_id"]) for c in comps]
    deps = session.execute(select(BizServiceDependency).where(
        BizServiceDependency.organization_id == org,
        (BizServiceDependency.service_id == s.id) | (BizServiceDependency.depends_on_id == s.id))).scalars().all()
    names = {x.id: x.name for x in session.execute(select(BusinessService).where(
        BusinessService.organization_id == org)).scalars()}
    kpis = session.execute(select(BizKpi).where(BizKpi.organization_id == org,
                                                BizKpi.service_id == s.id).order_by(BizKpi.name)).scalars()
    detail = svc.service_dict(session, org, s)
    exposure = svc.exposure_summary(session, org, asset_ids)
    from .models import BizServiceProfile

    prof = session.execute(select(BizServiceProfile).where(
        BizServiceProfile.organization_id == org,
        BizServiceProfile.service_id == s.id)).scalar_one_or_none()
    return {**detail,
            "components": comps,
            "depends_on": [{"id": str(d.depends_on_id), "name": names.get(d.depends_on_id), "kind": d.kind,
                            "note": d.note} for d in deps if d.service_id == s.id],
            "dependents": [{"id": str(d.service_id), "name": names.get(d.service_id), "kind": d.kind}
                           for d in deps if d.depends_on_id == s.id],
            "kpis": [svc.kpi_dict(k) for k in kpis],
            "availability": svc.availability(session, org, s.id),
            "exposure": exposure,
            "incidents": svc.incident_signals(session, org, asset_ids),
            "entity_risk": svc.rba_signals(session, org, comps),
            "business_impact": svc.business_impact(s, prof, detail["health"], exposure)}


@router.patch("/{service_id}", summary="Change a business service")
def patch_service(service_id: uuid.UUID, payload: BizServicePatch, request: Request,
                  session: TenantSession, principal: Write) -> dict:
    org = principal.organization_id
    s = _service(session, org, service_id)
    prof = svc.profile(session, org, s.id)
    before = svc.service_dict(session, org, s, prof)
    for k in payload.model_fields_set:
        value = getattr(payload, k)
        if k in SERVICE_FIELDS:
            if value is None and k in ("name", "criticality", "currency"):
                continue
            setattr(s, k, value.strip() if k == "name" else value)
        elif k in PROFILE_FIELDS:
            setattr(prof, k, value if value is not None or k != "tags" else [])
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a business service with this name exists") from None
    after = svc.service_dict(session, org, s, prof)
    before.pop("health", None)
    after_cmp = {k: v for k, v in after.items() if k != "health"}
    _audit(session, request, principal, "bizservices.service.update", "business_service", s.id,
           s.name, audit.diff({k: str(v) for k, v in before.items()},
                              {k: str(v) for k, v in after_cmp.items()}))
    session.commit()
    return after


@router.delete("/{service_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Remove a business service (assets keep existing, unlinked)")
def delete_service(service_id: uuid.UUID, request: Request, session: TenantSession,
                   principal: Delete) -> Response:
    s = _service(session, principal.organization_id, service_id)
    _audit(session, request, principal, "bizservices.service.delete", "business_service", s.id,
           s.name, {"criticality": s.criticality})
    session.delete(s)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{service_id}/components", status_code=status.HTTP_201_CREATED,
             summary="Add an asset to a service (critical component or supporting)")
def add_component(service_id: uuid.UUID, payload: BizComponentWrite, request: Request,
                  session: TenantSession, principal: Write) -> dict:
    org = principal.organization_id
    s = _service(session, org, service_id)
    asset = session.get(Asset, payload.asset_id)
    if asset is None or asset.organization_id != org:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such asset")
    row = session.execute(select(BizServiceComponent).where(
        BizServiceComponent.organization_id == org, BizServiceComponent.service_id == s.id,
        BizServiceComponent.asset_id == asset.id)).scalar_one_or_none()
    created = row is None
    if row is None:
        row = BizServiceComponent(organization_id=org, service_id=s.id, asset_id=asset.id)
        session.add(row)
    row.role, row.note = payload.role, payload.note
    session.flush()
    _audit(session, request, principal, "bizservices.component.set", "business_service", s.id, s.name,
           {"asset_id": str(asset.id), "asset": asset.name, "role": row.role, "created": created})
    session.commit()
    return {"service_id": str(s.id), "asset_id": str(asset.id), "role": row.role, "note": row.note}


@router.delete("/{service_id}/components/{asset_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Remove an asset from a service")
def remove_component(service_id: uuid.UUID, asset_id: uuid.UUID, request: Request,
                     session: TenantSession, principal: Write) -> Response:
    org = principal.organization_id
    s = _service(session, org, service_id)
    row = session.execute(select(BizServiceComponent).where(
        BizServiceComponent.organization_id == org, BizServiceComponent.service_id == s.id,
        BizServiceComponent.asset_id == asset_id)).scalar_one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "this asset is not a component")
    _audit(session, request, principal, "bizservices.component.remove", "business_service", s.id,
           s.name, {"asset_id": str(asset_id)})
    session.delete(row)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{service_id}/dependencies", status_code=status.HTTP_201_CREATED,
             summary="This service depends on another")
def add_dependency(service_id: uuid.UUID, payload: BizDependencyWrite, request: Request,
                   session: TenantSession, principal: Write) -> dict:
    org = principal.organization_id
    s = _service(session, org, service_id)
    other = _service(session, org, payload.depends_on_id)
    if other.id == s.id or svc.dependency_cycle(session, org, s.id, other.id):
        raise HTTPException(422, "this dependency would create a cycle")
    row = BizServiceDependency(organization_id=org, service_id=s.id, depends_on_id=other.id,
                               kind=payload.kind, note=payload.note)
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "this dependency exists") from None
    _audit(session, request, principal, "bizservices.dependency.create", "business_service", s.id,
           s.name, {"depends_on": other.name, "kind": row.kind})
    session.commit()
    return {"service_id": str(s.id), "depends_on_id": str(other.id), "kind": row.kind}


@router.delete("/{service_id}/dependencies/{depends_on_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Remove a dependency")
def remove_dependency(service_id: uuid.UUID, depends_on_id: uuid.UUID, request: Request,
                      session: TenantSession, principal: Write) -> Response:
    org = principal.organization_id
    s = _service(session, org, service_id)
    row = session.execute(select(BizServiceDependency).where(
        BizServiceDependency.organization_id == org, BizServiceDependency.service_id == s.id,
        BizServiceDependency.depends_on_id == depends_on_id)).scalar_one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such dependency")
    _audit(session, request, principal, "bizservices.dependency.delete", "business_service", s.id,
           s.name, {"depends_on_id": str(depends_on_id)})
    session.delete(row)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# KPIs and health
# ==========================================================================
@router.post("/{service_id}/kpis", status_code=status.HTTP_201_CREATED, summary="Add a KPI")
def add_kpi(service_id: uuid.UUID, payload: BizKpiWrite, request: Request, session: TenantSession,
            principal: Write) -> dict:
    org = principal.organization_id
    s = _service(session, org, service_id)
    try:
        svc.validate_thresholds(payload.direction, payload.warning, payload.critical)
    except svc.BizError as exc:
        raise HTTPException(422, str(exc)) from None
    k = BizKpi(organization_id=org, service_id=s.id, **payload.model_dump())
    session.add(k)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a KPI with this name exists") from None
    _audit(session, request, principal, "bizservices.kpi.create", "bizservice_kpi", k.id, k.name,
           {"service": s.name, **payload.model_dump()})
    session.commit()
    return svc.kpi_dict(k)


@router.patch("/kpis/{kpi_id}", summary="Change a KPI")
def patch_kpi(kpi_id: uuid.UUID, payload: BizKpiPatch, request: Request, session: TenantSession,
              principal: Write) -> dict:
    k = _kpi(session, principal.organization_id, kpi_id)
    before = svc.kpi_dict(k)
    for field in payload.model_fields_set:
        value = getattr(payload, field)
        if value is not None or field == "unit":
            setattr(k, field, value)
    try:
        svc.validate_thresholds(k.direction, k.warning, k.critical)
        session.flush()
    except svc.BizError as exc:
        session.rollback()
        raise HTTPException(422, str(exc)) from None
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a KPI with this name exists") from None
    _audit(session, request, principal, "bizservices.kpi.update", "bizservice_kpi", k.id, k.name,
           audit.diff({a: str(b) for a, b in before.items()},
                      {a: str(b) for a, b in svc.kpi_dict(k).items()}))
    session.commit()
    return svc.kpi_dict(k)


@router.delete("/kpis/{kpi_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Remove a KPI")
def delete_kpi(kpi_id: uuid.UUID, request: Request, session: TenantSession,
               principal: Delete) -> Response:
    k = _kpi(session, principal.organization_id, kpi_id)
    _audit(session, request, principal, "bizservices.kpi.delete", "bizservice_kpi", k.id, k.name,
           {"query": k.query})
    session.delete(k)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/kpis/{kpi_id}/test", summary="Run a KPI query once without recording it")
def test_kpi(kpi_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> dict:
    k = _kpi(session, principal.organization_id, kpi_id)
    result = svc.evaluate_kpi(session, principal.organization_id, k, store=False)
    _audit(session, request, principal, "bizservices.kpi.test", "bizservice_kpi", k.id, k.name,
           {"state": result["state"]})
    session.commit()
    return result


@router.get("/kpis/{kpi_id}/samples", summary="KPI history")
def kpi_samples(kpi_id: uuid.UUID, session: TenantSession, principal: Read,
                hours: int = Query(24, ge=1, le=24 * 90)) -> dict:
    k = _kpi(session, principal.organization_id, kpi_id)
    since = dt.datetime.now(UTC) - dt.timedelta(hours=hours)
    rows = session.execute(select(BizKpiSample).where(
        BizKpiSample.organization_id == principal.organization_id, BizKpiSample.kpi_id == k.id,
        BizKpiSample.ts >= since).order_by(BizKpiSample.ts)).scalars()
    return {"kpi": svc.kpi_dict(k),
            "items": [{"ts": r.ts, "value": r.value, "state": r.state, "error": r.error} for r in rows]}


@router.post("/{service_id}/evaluate", summary="Evaluate the KPIs and record health now")
def evaluate(service_id: uuid.UUID, request: Request, session: TenantSession,
             principal: Write) -> dict:
    org = principal.organization_id
    s = _service(session, org, service_id)
    for k in session.execute(select(BizKpi).where(BizKpi.organization_id == org,
                                                  BizKpi.service_id == s.id)).scalars():
        k.last_evaluated_at = None        # force every KPI due
    result = svc.compute_health(session, org, s)
    _audit(session, request, principal, "bizservices.service.evaluate", "business_service", s.id,
           s.name, {"state": result["state"], "classification": result["classification"]})
    session.commit()
    return result


@router.get("/{service_id}/health", summary="Health history")
def health_history(service_id: uuid.UUID, session: TenantSession, principal: Read,
                   days: int = Query(7, ge=1, le=365)) -> dict:
    org = principal.organization_id
    s = _service(session, org, service_id)
    since = dt.datetime.now(UTC) - dt.timedelta(days=days)
    rows = session.execute(select(BizHealth).where(
        BizHealth.organization_id == org, BizHealth.service_id == s.id, BizHealth.ts >= since)
        .order_by(BizHealth.ts)).scalars()
    return {"service_id": str(s.id), "availability": svc.availability(session, org, s.id),
            "items": [svc.health_dict(h) for h in rows]}
