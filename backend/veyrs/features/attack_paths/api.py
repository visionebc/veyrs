"""Attack-paths API (`/attack-paths`). Mounted behind the module guard (404 while off).

Permissions: ``attackpath:read`` (graph, paths, analyses, configuration),
``attackpath:write`` (recompute, relationships), ``attackpath:admin`` (zones,
flows, crown-jewel rules and settings), ``attackpath:delete`` (remove zones,
flows, relationships). Every write is audited. Every path in every answer is
labelled `assessment: potential` with the statement that it is not an
observed compromise.
"""
from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit
from . import service as svc
from .models import ApPath, ApRelationship, ApZone, ApZoneFlow

router = APIRouter(prefix="/attack-paths", tags=["Attack paths"])

Read = Annotated[Principal, Depends(require("attackpath:read"))]
Write = Annotated[Principal, Depends(require("attackpath:write"))]
Admin = Annotated[Principal, Depends(require("attackpath:admin"))]
Delete = Annotated[Principal, Depends(require("attackpath:delete"))]


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _422(exc: Exception) -> HTTPException:
    return HTTPException(422, str(exc))


def _get(session, model, org_id: uuid.UUID, row_id: uuid.UUID, what: str):  # noqa: ANN001, ANN202
    row = session.get(model, row_id)
    if row is None or row.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no such {what}")
    return row


class AttackPathZoneWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    kind: Literal["internet", "dmz", "internal", "restricted", "management", "cloud", "ot"] = "internal"
    cidrs: list[str] = Field(default_factory=list, max_length=200)
    description: str | None = Field(None, max_length=2000)


class AttackPathZonePatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=120)
    kind: Literal["internet", "dmz", "internal", "restricted", "management", "cloud", "ot"] | None = None
    cidrs: list[str] | None = Field(None, max_length=200)
    description: str | None = Field(None, max_length=2000)


class AttackPathFlowWrite(BaseModel):
    src_zone_id: uuid.UUID
    dst_zone_id: uuid.UUID
    ports: list[int] = Field(default_factory=list, max_length=200)
    note: str | None = Field(None, max_length=2000)
    source: str | None = Field(None, max_length=200)


class AttackPathRelationshipWrite(BaseModel):
    src: str = Field(..., max_length=300, description="asset:<uuid> or identity:<name>")
    dst: str = Field(..., max_length=300)
    kind: Literal["admin_to", "credential_access", "trusts", "hosts", "depends_on", "reachable"]
    confidence: Literal["confirmed", "observed", "inferred", "unknown"] = "observed"
    evidence: str | None = Field(None, max_length=4000)
    source: str = Field("analyst", max_length=40)


class AttackPathCrownJewels(BaseModel):
    criticality: list[Literal["critical", "high", "medium", "low"]] | None = None
    tags: list[str] | None = Field(None, max_length=50)
    classifications: list[Literal["restricted", "confidential", "internal", "public"]] | None = None
    asset_ids: list[uuid.UUID] | None = Field(None, max_length=500)
    critical_service_components: bool | None = None


class AttackPathSettingsWrite(BaseModel):
    crown_jewels: AttackPathCrownJewels | None = None
    k: int | None = Field(None, ge=1, le=10)
    max_hops: int | None = Field(None, ge=2, le=16)
    max_paths: int | None = Field(None, ge=10, le=5000)
    epss_threshold: float | None = Field(None, ge=0, le=1)
    flat_network: bool | None = None
    assume_breach_zones: list[uuid.UUID] | None = Field(None, max_length=20)
    admin_threshold: int | None = Field(None, ge=2, le=10000)
    keep_snapshots: int | None = Field(None, ge=1, le=50)


# ==========================================================================
# graph, paths, analyses
# ==========================================================================
@router.post("/recompute", summary="Rebuild the attack graph and its analyses now")
def recompute(request: Request, session: TenantSession, principal: Write) -> dict:
    snap = svc.recompute(session, principal.organization_id, trigger="manual")
    _audit(session, request, principal, "attack_paths.recompute", "ap_snapshot", snap.id, None,
           {"paths": snap.stats.get("paths"), "duration_ms": snap.duration_ms})
    session.commit()
    return {"snapshot_id": str(snap.id), "computed_at": snap.computed_at, "stats": snap.stats}


def _latest_or_404(session, org_id):  # noqa: ANN001, ANN202
    snap = svc.latest(session, org_id)
    if snap is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND,
                            "no attack graph computed yet; run a recompute")
    return snap


@router.get("/graph", summary="The latest attack graph (nodes, edges with evidence and confidence)")
def graph(session: TenantSession, principal: Read,
          min_confidence: Literal["confirmed", "observed", "inferred", "unknown"] | None = None,
          only_paths: bool = False) -> dict:
    snap = _latest_or_404(session, principal.organization_id)
    return svc.filter_graph(snap, min_confidence, only_paths)


@router.get("/analyses", summary="Entry points, crown jewels, chokepoints, segmentation, permissions")
def analyses(session: TenantSession, principal: Read) -> dict:
    snap = _latest_or_404(session, principal.organization_id)
    return {"snapshot_id": str(snap.id), "computed_at": snap.computed_at, "stats": snap.stats,
            **snap.analyses}


def _labels(snap) -> dict[str, str]:  # noqa: ANN001
    return {n["id"]: n.get("label") or n["id"] for n in snap.nodes}


@router.get("/paths", summary="Potential attack paths, highest business impact x likelihood first")
def list_paths(session: TenantSession, principal: Read,
               min_confidence: Literal["confirmed", "observed", "inferred", "unknown"] | None = None,
               kind: Literal["direct", "lateral", "privilege_escalation"] | None = None,
               asset_id: uuid.UUID | None = None, target: str | None = Query(None, max_length=300),
               limit: int = Query(100, ge=1, le=1000)) -> dict:
    snap = _latest_or_404(session, principal.organization_id)
    rows = session.execute(select(ApPath).where(
        ApPath.organization_id == principal.organization_id, ApPath.snapshot_id == snap.id)
        .order_by(ApPath.rank)).scalars().all()
    floor = svc.CONFIDENCE_RANK.get(min_confidence or "unknown", 0)
    out = []
    for p in rows:
        if svc.CONFIDENCE_RANK.get(p.confidence, 0) < floor:
            continue
        if kind and kind not in (p.kinds or []):
            continue
        if asset_id and str(asset_id) not in (p.asset_ids or []):
            continue
        if target and p.target != target:
            continue
        out.append(p)
        if len(out) >= limit:
            break
    labels = _labels(snap)
    return {"snapshot_id": str(snap.id), "statement": svc.STATEMENT,
            "items": [svc.path_dict(p, labels) for p in out]}


@router.get("/paths/{path_id}", summary="One potential path with every edge's evidence")
def get_path(path_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    p = _get(session, ApPath, principal.organization_id, path_id, "path")
    snap = _latest_or_404(session, principal.organization_id)
    edges = {e["id"]: e for e in snap.edges} if p.snapshot_id == snap.id else {}
    nodes = {n["id"]: n for n in snap.nodes} if p.snapshot_id == snap.id else {}
    return {**svc.path_dict(p, _labels(snap)),
            "edge_details": [edges.get(e) for e in p.edges if e in edges],
            "node_details": [nodes.get(n) for n in p.nodes if n in nodes],
            "stale": p.snapshot_id != snap.id}


@router.get("/assets/{asset_id}", summary="How one asset participates in potential paths")
def asset_participation(asset_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    part = svc.participation(session, principal.organization_id, [asset_id])
    return {"asset_id": str(asset_id), "statement": svc.STATEMENT,
            **(part.get(asset_id) or {"paths": 0, "to_crown_jewel": False, "max_score": 0.0})}


# ==========================================================================
# zones and flows
# ==========================================================================
@router.get("/zones", summary="Network zones and the allowed-flows matrix")
def list_zones(session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    zones = session.execute(select(ApZone).where(ApZone.organization_id == org)
                            .order_by(ApZone.name)).scalars()
    flows = session.execute(select(ApZoneFlow).where(ApZoneFlow.organization_id == org)).scalars()
    return {"zones": [svc.zone_dict(z) for z in zones], "flows": [svc.flow_dict(f) for f in flows]}


@router.post("/zones", status_code=status.HTTP_201_CREATED, summary="Add a zone")
def create_zone(payload: AttackPathZoneWrite, request: Request, session: TenantSession,
                principal: Admin) -> dict:
    try:
        cidrs = svc.clean_cidrs(payload.cidrs)
    except svc.AttackPathError as exc:
        raise _422(exc) from None
    zone = ApZone(organization_id=principal.organization_id, name=payload.name.strip(),
                  kind=payload.kind, cidrs=cidrs, description=payload.description)
    session.add(zone)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a zone with this name exists") from None
    _audit(session, request, principal, "attack_paths.zone.create", "ap_zone", zone.id, zone.name,
           {"kind": zone.kind, "cidrs": cidrs})
    session.commit()
    return svc.zone_dict(zone)


@router.patch("/zones/{zone_id}", summary="Change a zone")
def patch_zone(zone_id: uuid.UUID, payload: AttackPathZonePatch, request: Request,
               session: TenantSession, principal: Admin) -> dict:
    zone = _get(session, ApZone, principal.organization_id, zone_id, "zone")
    before = svc.zone_dict(zone)
    try:
        if payload.cidrs is not None:
            zone.cidrs = svc.clean_cidrs(payload.cidrs)
    except svc.AttackPathError as exc:
        raise _422(exc) from None
    for key in ("name", "kind", "description"):
        value = getattr(payload, key)
        if value is not None:
            setattr(zone, key, value.strip() if isinstance(value, str) and key == "name" else value)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a zone with this name exists") from None
    _audit(session, request, principal, "attack_paths.zone.update", "ap_zone", zone.id, zone.name,
           audit.diff(before, svc.zone_dict(zone)))
    session.commit()
    return svc.zone_dict(zone)


@router.delete("/zones/{zone_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Remove a zone")
def delete_zone(zone_id: uuid.UUID, request: Request, session: TenantSession,
                principal: Delete) -> Response:
    zone = _get(session, ApZone, principal.organization_id, zone_id, "zone")
    _audit(session, request, principal, "attack_paths.zone.delete", "ap_zone", zone.id, zone.name,
           svc.zone_dict(zone))
    session.delete(zone)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/flows", status_code=status.HTTP_201_CREATED, summary="Allow a flow between two zones")
def create_flow(payload: AttackPathFlowWrite, request: Request, session: TenantSession,
                principal: Admin) -> dict:
    org = principal.organization_id
    src = _get(session, ApZone, org, payload.src_zone_id, "zone")
    dst = _get(session, ApZone, org, payload.dst_zone_id, "zone")
    if src.id == dst.id:
        raise HTTPException(422, "a flow connects two different zones")
    try:
        ports = svc.clean_ports(payload.ports)
    except (svc.AttackPathError, ValueError) as exc:
        raise _422(exc) from None
    flow = ApZoneFlow(organization_id=org, src_zone_id=src.id, dst_zone_id=dst.id, ports=ports,
                      note=payload.note, source=payload.source)
    session.add(flow)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "this flow already exists") from None
    _audit(session, request, principal, "attack_paths.flow.create", "ap_zone_flow", flow.id,
           f"{src.name} -> {dst.name}", {"ports": ports, "note": payload.note})
    session.commit()
    return svc.flow_dict(flow)


@router.delete("/flows/{flow_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Remove a flow")
def delete_flow(flow_id: uuid.UUID, request: Request, session: TenantSession,
                principal: Delete) -> Response:
    flow = _get(session, ApZoneFlow, principal.organization_id, flow_id, "flow")
    _audit(session, request, principal, "attack_paths.flow.delete", "ap_zone_flow", flow.id, None,
           svc.flow_dict(flow))
    session.delete(flow)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# relationships
# ==========================================================================
@router.get("/relationships", summary="Asset and identity relationships (attack direction)")
def list_relationships(session: TenantSession, principal: Read) -> dict:
    rows = session.execute(select(ApRelationship).where(
        ApRelationship.organization_id == principal.organization_id)
        .order_by(ApRelationship.created_at)).scalars()
    return {"items": [svc.rel_dict(r) for r in rows]}


@router.post("/relationships", status_code=status.HTTP_201_CREATED,
             summary="Record that control of src gives `kind` access to dst")
def create_relationship(payload: AttackPathRelationshipWrite, request: Request,
                        session: TenantSession, principal: Write) -> dict:
    try:
        src, dst = svc.clean_ref(payload.src), svc.clean_ref(payload.dst)
    except svc.AttackPathError as exc:
        raise _422(exc) from None
    if src == dst:
        raise HTTPException(422, "a relationship connects two different ends")
    from ...models import Asset

    for ref in (src, dst):
        if ref.startswith("asset:"):
            asset = session.get(Asset, uuid.UUID(ref.split(":", 1)[1]))
            if asset is None or asset.organization_id != principal.organization_id:
                raise HTTPException(status.HTTP_404_NOT_FOUND, f"no such asset {ref}")
    rel = ApRelationship(organization_id=principal.organization_id, src=src, dst=dst,
                         kind=payload.kind, confidence=payload.confidence,
                         evidence=payload.evidence, source=payload.source.strip() or "analyst",
                         created_by_label=principal.label)
    session.add(rel)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "this relationship already exists") from None
    _audit(session, request, principal, "attack_paths.relationship.create", "ap_relationship",
           rel.id, f"{src} {rel.kind} {dst}", svc.rel_dict(rel))
    session.commit()
    return svc.rel_dict(rel)


@router.delete("/relationships/{rel_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Remove a relationship")
def delete_relationship(rel_id: uuid.UUID, request: Request, session: TenantSession,
                        principal: Delete) -> Response:
    rel = _get(session, ApRelationship, principal.organization_id, rel_id, "relationship")
    _audit(session, request, principal, "attack_paths.relationship.delete", "ap_relationship",
           rel.id, f"{rel.src} {rel.kind} {rel.dst}", svc.rel_dict(rel))
    session.delete(rel)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# settings
# ==========================================================================
@router.get("/settings", summary="Crown-jewel rules and search bounds")
def get_settings(session: TenantSession, principal: Read) -> dict:
    return svc.get_settings(session, principal.organization_id)


@router.put("/settings", summary="Change crown-jewel rules and search bounds")
def put_settings(payload: AttackPathSettingsWrite, request: Request, session: TenantSession,
                 principal: Admin) -> dict:
    before = svc.get_settings(session, principal.organization_id)
    values = payload.model_dump(exclude_none=True, mode="json")
    if payload.crown_jewels is not None:
        values["crown_jewels"] = payload.crown_jewels.model_dump(exclude_none=True, mode="json")
    try:
        after = svc.put_settings(session, principal.organization_id, values)
    except (svc.AttackPathError, ValueError) as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "attack_paths.settings.update", "ap_settings", None, None,
           audit.diff(before, after))
    session.commit()
    return after
