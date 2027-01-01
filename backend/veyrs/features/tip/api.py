"""Threat intelligence platform API (`/tip`). Mounted behind the module guard (404 while off).

Permissions: ``tip:read`` (explore, lookup, graph, export, feeds health),
``tip:write`` (indicators, objects, relationships, manual sightings, STIX
import), ``tip:delete`` (delete indicators / objects / relationships),
``tip:admin`` (feeds -- they hold credentials -- and settings). Every write is
audited. Feed credentials are write-only: no response ever contains them.
"""
from __future__ import annotations

import datetime as dt
import json
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, create_model
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from ...api.v1.uploads import read_body_capped
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit, net_guard
from . import feeds as feedsvc
from . import normalize as nz
from . import service as svc
from . import stix
from .http import FeedHttpError
from .models import TipFeed, TipFeedRun, TipRelationship
from .settings import DEFAULTS as SETTINGS_DEFAULTS, SettingsError, get_settings, put_settings

router = APIRouter(prefix="/tip", tags=["Threat intelligence platform"])

Read = Annotated[Principal, Depends(require("tip:read"))]
Write = Annotated[Principal, Depends(require("tip:write"))]
Delete = Annotated[Principal, Depends(require("tip:delete"))]
Admin = Annotated[Principal, Depends(require("tip:admin"))]


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=(label or "")[:200] or None, changes=changes,
                 **audit_actor(request, principal))


def _min_conf(session, org_id) -> int:  # noqa: ANN001
    return int(get_settings(session, org_id)["min_active_confidence"])


# ==========================================================================
# indicators
# ==========================================================================
class TipIndicatorCreate(BaseModel):
    type: str = Field("auto", description="indicator type, or auto to detect it")
    value: str = Field(..., min_length=1, max_length=4000)
    confidence: int = Field(50, ge=0, le=100)
    valid_from: dt.datetime | None = None
    valid_until: dt.datetime | None = None
    tlp: str = "green"
    labels: list[str] = Field(default_factory=list, max_length=64)
    name: str | None = Field(default=None, max_length=400)
    description: str | None = Field(default=None, max_length=20000)
    technique_ids: list[str] = Field(default_factory=list, max_length=64)
    kill_chain_phases: list[dict] = Field(default_factory=list, max_length=20)
    source: str | None = Field(default=None, max_length=200)


class TipIndicatorPatch(BaseModel):
    confidence: int | None = Field(default=None, ge=0, le=100)
    valid_until: dt.datetime | None = None
    clear_valid_until: bool = False
    tlp: str | None = None
    labels: list[str] | None = Field(default=None, max_length=64)
    name: str | None = Field(default=None, max_length=400)
    description: str | None = Field(default=None, max_length=20000)
    technique_ids: list[str] | None = Field(default=None, max_length=64)
    revoked: bool | None = None


def _ind_or_404(session, org_id, indicator_id):  # noqa: ANN001, ANN202
    ind = svc.get_indicator(session, org_id, indicator_id)
    if ind is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such indicator")
    return ind


@router.get("/indicators", summary="Indicator explorer")
def list_indicators(session: TenantSession, principal: Read, q: str | None = Query(None, max_length=400),
                    type: str | None = Query(None), state: str | None = Query(None),  # noqa: A002
                    tlp: str | None = None, label: str | None = None, feed_id: uuid.UUID | None = None,
                    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    org = principal.organization_id
    total, rows = svc.list_indicators(session, org, q=q, type_=type, state=state, tlp=tlp, label=label,
                                      feed_id=feed_id, limit=limit, offset=offset)
    now, mc = svc.now_utc(), _min_conf(session, org)
    return {"total": total, "items": [svc.indicator_as_dict(r, now, mc) for r in rows],
            "types": list(nz.TYPES), "min_active_confidence": mc}


@router.post("/indicators", status_code=status.HTTP_201_CREATED, summary="Create (or merge) an indicator")
def create_indicator(payload: TipIndicatorCreate, request: Request, session: TenantSession,
                     principal: Write) -> dict:
    org = principal.organization_id
    item = svc.IndicatorInput(type=payload.type, value=payload.value, confidence=payload.confidence,
                              valid_from=payload.valid_from, valid_until=payload.valid_until,
                              tlp=payload.tlp, labels=payload.labels, name=payload.name,
                              description=payload.description, technique_ids=payload.technique_ids,
                              kill_chain_phases=payload.kill_chain_phases)
    res = svc.upsert_many(session, org, [item], source_label=payload.source or principal.label,
                          actor_label=principal.label)
    if res["counts"]["invalid"]:
        raise HTTPException(422, res["errors"][0] if res["errors"] else "invalid indicator")
    from .models import TipIndicator

    type_, norm = res["keys"][0]
    ind = session.execute(select(TipIndicator).where(
        TipIndicator.organization_id == org, TipIndicator.type == type_,
        TipIndicator.value_norm == norm)).scalar_one()
    _audit(session, request, principal, "tip.indicator.create" if res["counts"]["created"] else "tip.indicator.merge",
           "tip_indicator", ind.id, f"{ind.type}:{ind.value_norm}",
           {"type": ind.type, "value": ind.value_norm, "confidence": payload.confidence, "tlp": ind.tlp})
    session.commit()
    return svc.indicator_as_dict(ind, svc.now_utc(), _min_conf(session, org), full=True) | {
        "created": bool(res["counts"]["created"])}


@router.get("/indicators/{indicator_id}", summary="One indicator with relationships and sightings")
def get_indicator(indicator_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    ind = _ind_or_404(session, org, indicator_id)
    rels = svc.relationships_of(session, org, ind.stix_id)
    nodes = svc.resolve_refs(session, org, [r.source_ref for r in rels] + [r.target_ref for r in rels])
    sightings = svc.list_sightings(session, org, indicator_id=ind.id, limit=50)
    return {**svc.indicator_as_dict(ind, svc.now_utc(), _min_conf(session, org), full=True),
            "relationships": [svc.relationship_as_dict(r) for r in rels], "nodes": nodes,
            "sightings": [svc.sighting_as_dict(s) for s, _ in sightings]}


@router.patch("/indicators/{indicator_id}", summary="Change an indicator")
def patch_indicator(indicator_id: uuid.UUID, payload: TipIndicatorPatch, request: Request,
                    session: TenantSession, principal: Write) -> dict:
    org = principal.organization_id
    ind = _ind_or_404(session, org, indicator_id)
    changes: dict[str, Any] = {}
    data = payload.model_dump(exclude_unset=True)
    if "confidence" in data and data["confidence"] is not None:
        ind.base_confidence = data["confidence"]
        cfg = get_settings(session, org)
        ind.confidence = svc.decayed(ind.base_confidence, ind.type, svc.aware(ind.last_seen_at), svc.now_utc(), cfg)
        changes["confidence"] = data["confidence"]
    if data.get("clear_valid_until"):
        ind.valid_until = None
        ind.expired_at = None
        changes["valid_until"] = None
    elif data.get("valid_until") is not None:
        ind.valid_until = svc.aware(data["valid_until"])
        if ind.valid_until > svc.now_utc():
            ind.expired_at = None
        changes["valid_until"] = ind.valid_until.isoformat()
    if data.get("tlp") is not None:
        ind.tlp = nz.normalize_tlp(data["tlp"], ind.tlp)
        changes["tlp"] = ind.tlp
    if data.get("labels") is not None:
        ind.labels = svc._norm_list(data["labels"])
        changes["labels"] = ind.labels
    if data.get("technique_ids") is not None:
        ind.technique_ids = svc._norm_list(data["technique_ids"], upper=True)
        changes["technique_ids"] = ind.technique_ids
    for k in ("name", "description"):
        if k in data:
            setattr(ind, k, data[k] or None)
            changes[k] = "changed"
    if data.get("revoked") is not None:
        ind.revoked = bool(data["revoked"])
        changes["revoked"] = ind.revoked
    ind.updated_at = svc.now_utc()
    session.flush()
    _audit(session, request, principal, "tip.indicator.update", "tip_indicator", ind.id,
           f"{ind.type}:{ind.value_norm}", changes)
    session.commit()
    return svc.indicator_as_dict(ind, svc.now_utc(), _min_conf(session, org), full=True)


@router.post("/indicators/{indicator_id}/revoke", summary="Revoke an indicator (never an active threat again)")
def revoke_indicator(indicator_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> dict:
    org = principal.organization_id
    ind = _ind_or_404(session, org, indicator_id)
    svc.revoke(session, org, ind)
    _audit(session, request, principal, "tip.indicator.revoke", "tip_indicator", ind.id,
           f"{ind.type}:{ind.value_norm}", {"revoked": True})
    session.commit()
    return svc.indicator_as_dict(ind, svc.now_utc(), _min_conf(session, org))


@router.delete("/indicators/{indicator_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Delete an indicator (and its relationships and sightings)")
def delete_indicator(indicator_id: uuid.UUID, request: Request, session: TenantSession,
                     principal: Delete) -> Response:
    org = principal.organization_id
    ind = _ind_or_404(session, org, indicator_id)
    label = f"{ind.type}:{ind.value_norm}"
    svc.delete_indicator(session, org, ind)
    _audit(session, request, principal, "tip.indicator.delete", "tip_indicator", indicator_id, label, None)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


class TipLookupRequest(BaseModel):
    values: list[str] = Field(..., min_length=1, max_length=svc.MAX_LOOKUP_VALUES)


@router.post("/lookup", summary="Active indicators for a list of values")
def lookup(payload: TipLookupRequest, session: TenantSession, principal: Read) -> dict:
    return {"results": svc.lookup(session, principal.organization_id, payload.values)}


# ==========================================================================
# objects + relationships + graph
# ==========================================================================
class TipObjectWrite(BaseModel):
    type: str
    name: str = Field(..., min_length=1, max_length=400)
    description: str | None = Field(default=None, max_length=50000)
    aliases: list[str] = Field(default_factory=list, max_length=64)
    labels: list[str] = Field(default_factory=list, max_length=64)
    confidence: int = Field(50, ge=0, le=100)
    tlp: str = "green"
    first_seen: dt.datetime | None = None
    last_seen: dt.datetime | None = None
    technique_ids: list[str] = Field(default_factory=list, max_length=64)
    external_references: list[dict] = Field(default_factory=list, max_length=30)
    kill_chain_phases: list[dict] = Field(default_factory=list, max_length=20)
    properties: dict[str, Any] = Field(default_factory=dict)
    article_id: uuid.UUID | None = None


class TipObjectPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=400)
    description: str | None = Field(default=None, max_length=50000)
    aliases: list[str] | None = Field(default=None, max_length=64)
    labels: list[str] | None = Field(default=None, max_length=64)
    confidence: int | None = Field(default=None, ge=0, le=100)
    tlp: str | None = None
    revoked: bool | None = None
    first_seen: dt.datetime | None = None
    last_seen: dt.datetime | None = None
    technique_ids: list[str] | None = Field(default=None, max_length=64)


@router.get("/objects", summary="Threat actors, campaigns, malware, reports, ...")
def list_objects(session: TenantSession, principal: Read, type: str | None = None,  # noqa: A002
                 q: str | None = Query(None, max_length=400), limit: int = Query(100, ge=1, le=500),
                 offset: int = Query(0, ge=0)) -> dict:
    total, rows = svc.list_objects(session, principal.organization_id, type_=type, q=q, limit=limit,
                                   offset=offset)
    return {"total": total, "items": [svc.object_as_dict(o) for o in rows], "types": list(svc.OBJECT_TYPES)}


@router.post("/objects", status_code=status.HTTP_201_CREATED, summary="Create a STIX object")
def create_object(payload: TipObjectWrite, request: Request, session: TenantSession, principal: Write) -> dict:
    org = principal.organization_id
    data = payload.model_dump()
    if payload.article_id is not None:
        from ...models import ThreatArticle

        if session.execute(select(ThreatArticle.id).where(ThreatArticle.organization_id == org,
                                                          ThreatArticle.id == payload.article_id)).first() is None:
            raise HTTPException(422, "article_id is not a threat-news article of this tenant")
    try:
        obj, created = svc.upsert_object(session, org, data, actor_label=principal.label,
                                         source_label=principal.label)
    except svc.TipError as exc:
        raise HTTPException(422, str(exc)) from None
    _audit(session, request, principal, "tip.object.create" if created else "tip.object.merge", "tip_object",
           obj.id, f"{obj.type}:{obj.name}", {"type": obj.type, "name": obj.name, "tlp": obj.tlp})
    session.commit()
    return svc.object_as_dict(obj, full=True) | {"created": created}


def _obj_or_404(session, org, object_id):  # noqa: ANN001, ANN202
    o = svc.get_object(session, org, object_id)
    if o is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such object")
    return o


@router.get("/objects/{object_id}", summary="One STIX object with its relationships")
def get_object(object_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    o = _obj_or_404(session, org, object_id)
    rels = svc.relationships_of(session, org, o.stix_id)
    refs = [r.source_ref for r in rels] + [r.target_ref for r in rels] + \
        list((o.properties or {}).get("object_refs") or [])[:500]
    return {**svc.object_as_dict(o, full=True), "relationships": [svc.relationship_as_dict(r) for r in rels],
            "nodes": svc.resolve_refs(session, org, refs)}


@router.patch("/objects/{object_id}", summary="Change a STIX object")
def patch_object(object_id: uuid.UUID, payload: TipObjectPatch, request: Request, session: TenantSession,
                 principal: Write) -> dict:
    org = principal.organization_id
    o = _obj_or_404(session, org, object_id)
    data = payload.model_dump(exclude_unset=True)
    for k in ("name", "description"):
        if k in data and (data[k] or k == "description"):
            setattr(o, k, data[k] or None if k == "description" else data[k])
    for k in ("aliases", "labels"):
        if data.get(k) is not None:
            setattr(o, k, svc._norm_list(data[k]))
    if data.get("technique_ids") is not None:
        o.technique_ids = svc._norm_list(data["technique_ids"], upper=True)
    if data.get("confidence") is not None:
        o.confidence = data["confidence"]
    if data.get("tlp") is not None:
        o.tlp = nz.normalize_tlp(data["tlp"], o.tlp)
    if data.get("revoked") is not None:
        o.revoked = data["revoked"]
    for k in ("first_seen", "last_seen"):
        if k in data:
            setattr(o, k, svc.aware(data[k]))
    session.flush()
    _audit(session, request, principal, "tip.object.update", "tip_object", o.id, f"{o.type}:{o.name}",
           {k: (v.isoformat() if isinstance(v, dt.datetime) else v) for k, v in data.items()
            if k != "description"})
    session.commit()
    return svc.object_as_dict(o, full=True)


@router.delete("/objects/{object_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a STIX object")
def delete_object(object_id: uuid.UUID, request: Request, session: TenantSession, principal: Delete) -> Response:
    org = principal.organization_id
    o = _obj_or_404(session, org, object_id)
    label = f"{o.type}:{o.name}"
    svc.delete_object(session, org, o)
    _audit(session, request, principal, "tip.object.delete", "tip_object", object_id, label, None)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


class TipRelationshipWrite(BaseModel):
    source_ref: str = Field(..., max_length=120)
    relationship_type: str = Field(..., max_length=40)
    target_ref: str = Field(..., max_length=120)
    description: str | None = Field(default=None, max_length=5000)
    confidence: int = Field(50, ge=0, le=100)
    start_time: dt.datetime | None = None
    stop_time: dt.datetime | None = None
    tlp: str = "green"


@router.get("/relationships", summary="Relationships of one STIX id")
def list_relationships(session: TenantSession, principal: Read, ref: str = Query(..., max_length=120)) -> dict:
    org = principal.organization_id
    rels = svc.relationships_of(session, org, ref)
    return {"items": [svc.relationship_as_dict(r) for r in rels],
            "nodes": svc.resolve_refs(session, org, [r.source_ref for r in rels] + [r.target_ref for r in rels])}


@router.post("/relationships", status_code=status.HTTP_201_CREATED, summary="Relate two STIX objects")
def create_relationship(payload: TipRelationshipWrite, request: Request, session: TenantSession,
                        principal: Write) -> dict:
    org = principal.organization_id
    try:
        rel, created = svc.add_relationship(session, org, **payload.model_dump(), actor_label=principal.label)
    except svc.TipError as exc:
        raise HTTPException(422, str(exc)) from None
    _audit(session, request, principal, "tip.relationship.create", "tip_relationship", rel.id,
           f"{rel.source_ref} {rel.relationship_type} {rel.target_ref}",
           {"source_ref": rel.source_ref, "relationship_type": rel.relationship_type,
            "target_ref": rel.target_ref})
    session.commit()
    return svc.relationship_as_dict(rel) | {"created": created}


@router.delete("/relationships/{relationship_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Delete a relationship")
def delete_relationship(relationship_id: uuid.UUID, request: Request, session: TenantSession,
                        principal: Delete) -> Response:
    org = principal.organization_id
    rel = session.execute(select(TipRelationship).where(TipRelationship.organization_id == org,
                                                        TipRelationship.id == relationship_id)).scalar_one_or_none()
    if rel is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such relationship")
    label = f"{rel.source_ref} {rel.relationship_type} {rel.target_ref}"
    session.delete(rel)
    _audit(session, request, principal, "tip.relationship.delete", "tip_relationship", relationship_id, label)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/graph", summary="Object graph around one STIX id")
def graph(session: TenantSession, principal: Read, ref: str = Query(..., max_length=120),
          depth: int = Query(1, ge=1, le=3)) -> dict:
    return svc.graph(session, principal.organization_id, ref, depth)


# ==========================================================================
# sightings
# ==========================================================================
class TipSightingCreate(BaseModel):
    indicator_id: uuid.UUID
    where_kind: Literal["host", "ip", "source", "other"] = "other"
    where_value: str = Field(..., min_length=1, max_length=400)
    count: int = Field(1, ge=1, le=1_000_000)
    first_seen: dt.datetime | None = None
    last_seen: dt.datetime | None = None
    note: str | None = Field(default=None, max_length=5000)


@router.get("/sightings", summary="Sightings (automatic and manual)")
def list_sightings(session: TenantSession, principal: Read, indicator_id: uuid.UUID | None = None,
                   origin: Literal["auto", "manual"] | None = None, q: str | None = Query(None, max_length=200),
                   limit: int = Query(100, ge=1, le=500)) -> dict:
    rows = svc.list_sightings(session, principal.organization_id, indicator_id=indicator_id, origin=origin,
                              q=q, limit=limit)
    return {"items": [svc.sighting_as_dict(s, i) for s, i in rows]}


@router.post("/sightings", status_code=status.HTTP_201_CREATED, summary="Record a manual sighting")
def create_sighting(payload: TipSightingCreate, request: Request, session: TenantSession,
                    principal: Write) -> dict:
    org = principal.organization_id
    ind = _ind_or_404(session, org, payload.indicator_id)
    first = svc.aware(payload.first_seen) or svc.now_utc()
    last = svc.aware(payload.last_seen) or first
    if last < first:
        raise HTTPException(422, "last_seen is before first_seen")
    where = payload.where_value.strip()
    if payload.where_kind == "ip":
        try:
            import ipaddress

            where = str(ipaddress.ip_address(where))
        except ValueError:
            raise HTTPException(422, "where_value is not an IP address") from None
    elif payload.where_kind == "host":
        where = where.lower()
    s, _ = svc.upsert_sighting(session, org, ind, origin="manual", where_kind=payload.where_kind,
                               where_value=where, count=payload.count, first_seen=first, last_seen=last,
                               note=payload.note, actor_label=principal.label)
    svc.report_sighting(session, org, ind, s, payload.count, get_settings(session, org))
    _audit(session, request, principal, "tip.sighting.create", "tip_sighting", s.id,
           f"{ind.type}:{ind.value_norm} @ {s.where_value}", {"count": payload.count, "where": s.where_value})
    session.commit()
    return svc.sighting_as_dict(s, ind)


# ==========================================================================
# STIX import / export
# ==========================================================================
@router.post("/import/stix", summary="Import a STIX 2.1 bundle")
async def import_stix(request: Request, session: TenantSession, principal: Write,
                      dry_run: bool = False, default_tlp: str = "green",
                      default_confidence: int = Query(50, ge=0, le=100)) -> dict:
    body = await read_body_capped(request, 64 * 1024 * 1024, detail="bundle larger than 64 MiB")

    def work() -> dict:
        try:
            bundle = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "the body is not JSON") from None
        try:
            res = stix.import_bundle(session, principal.organization_id, bundle, actor_label=principal.label,
                                     default_tlp=default_tlp, default_confidence=default_confidence,
                                     dry_run=dry_run)
        except stix.StixError as exc:
            raise HTTPException(422, str(exc)) from None
        if not dry_run:
            _audit(session, request, principal, "tip.import.stix", "tip_bundle", None,
                   str(bundle.get("id"))[:120], res["counts"])
            session.commit()
        else:
            session.rollback()
        return res

    return await run_in_threadpool(work)


class TipExportRequest(BaseModel):
    ids: list[str] = Field(default_factory=list, max_length=10000)
    types: list[str] = Field(default_factory=list, max_length=20)
    max_tlp: str = "green"
    active_only: bool = True
    include_relationships: bool = True
    include_sightings: bool = False


@router.post("/export/stix", summary="Export a STIX 2.1 bundle, filtered by the TLP sharing rule")
def export_stix(payload: TipExportRequest, request: Request, session: TenantSession, principal: Read) -> Response:
    try:
        bundle, withheld = stix.export_bundle(session, principal.organization_id, ids=payload.ids,
                                              types=payload.types, max_tlp=payload.max_tlp,
                                              active_only=payload.active_only,
                                              include_relationships=payload.include_relationships,
                                              include_sightings=payload.include_sightings)
    except stix.StixError as exc:
        raise HTTPException(422, str(exc)) from None
    _audit(session, request, principal, "tip.export.stix", "tip_bundle", None, bundle["id"],
           {"objects": len(bundle["objects"]), "withheld_by_tlp": withheld, "max_tlp": payload.max_tlp})
    session.commit()
    return Response(json.dumps(bundle), media_type="application/stix+json;version=2.1",
                    headers={"X-VEYRS-Withheld": str(withheld),
                             "Content-Disposition": f'attachment; filename="{bundle["id"]}.json"'})


# ==========================================================================
# feeds
# ==========================================================================
class TipFeedWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    kind: Literal["taxii", "misp", "csv", "plain", "stix"]
    url: str = Field(..., min_length=8, max_length=1000)
    enabled: bool = True
    interval_minutes: int = Field(60, ge=5, le=10080)
    auth_kind: Literal["none", "basic", "token", "misp_key", "header"] = "none"
    credentials: dict[str, str] | None = Field(default=None, description="write-only")
    verify_tls: bool = True
    options: dict[str, Any] = Field(default_factory=dict)
    default_type: str = "auto"
    default_confidence: int = Field(50, ge=0, le=100)
    default_tlp: str = "green"
    default_labels: list[str] = Field(default_factory=list, max_length=20)
    valid_days: int = Field(0, ge=0, le=3650)
    reliability: str = Field("C", min_length=1, max_length=1)
    credibility: int = Field(3, ge=1, le=6)
    max_retries: int = Field(3, ge=0, le=10)


class TipFeedPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    url: str | None = Field(default=None, min_length=8, max_length=1000)
    enabled: bool | None = None
    interval_minutes: int | None = Field(default=None, ge=5, le=10080)
    auth_kind: Literal["none", "basic", "token", "misp_key", "header"] | None = None
    credentials: dict[str, str] | None = Field(default=None, description="write-only; {} clears")
    verify_tls: bool | None = None
    options: dict[str, Any] | None = None
    default_type: str | None = None
    default_confidence: int | None = Field(default=None, ge=0, le=100)
    default_tlp: str | None = None
    default_labels: list[str] | None = Field(default=None, max_length=20)
    valid_days: int | None = Field(default=None, ge=0, le=3650)
    reliability: str | None = Field(default=None, min_length=1, max_length=1)
    credibility: int | None = Field(default=None, ge=1, le=6)
    max_retries: int | None = Field(default=None, ge=0, le=10)
    reset_cursor: bool = False


def _feed_or_404(session, org, feed_id) -> TipFeed:  # noqa: ANN001
    f = session.execute(select(TipFeed).where(TipFeed.organization_id == org, TipFeed.id == feed_id)) \
        .scalar_one_or_none()
    if f is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such feed")
    return f


def _safe_changes(data: dict) -> dict:
    out = {k: v for k, v in data.items() if k != "credentials"}
    if "credentials" in data:
        out["credentials"] = "changed" if data["credentials"] else "cleared"
    return out


@router.get("/feeds", summary="Feeds and their health")
def list_feeds(session: TenantSession, principal: Read) -> dict:
    rows = session.execute(select(TipFeed).where(TipFeed.organization_id == principal.organization_id)
                           .order_by(TipFeed.name)).scalars().all()
    now = svc.now_utc()
    return {"items": [feedsvc.feed_as_dict(f, now) for f in rows], "kinds": list(feedsvc.FEED_KINDS)}


@router.post("/feeds", status_code=status.HTTP_201_CREATED, summary="Add a feed")
def create_feed(payload: TipFeedWrite, request: Request, session: TenantSession, principal: Admin) -> dict:
    data = payload.model_dump()
    data["reliability"] = data["reliability"].upper()
    try:
        feedsvc.validate_feed(data)
    except (feedsvc.FeedError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from None
    creds = data.pop("credentials")
    feed = TipFeed(organization_id=principal.organization_id, created_by_label=principal.label,
                   default_tlp=nz.normalize_tlp(data.pop("default_tlp")), **data)
    feedsvc.set_credentials(feed, creds)
    session.add(feed)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a feed with this name exists") from None
    _audit(session, request, principal, "tip.feed.create", "tip_feed", feed.id, feed.name,
           _safe_changes(payload.model_dump()))
    session.commit()
    return feedsvc.feed_as_dict(feed)


@router.patch("/feeds/{feed_id}", summary="Change a feed")
def patch_feed(feed_id: uuid.UUID, payload: TipFeedPatch, request: Request, session: TenantSession,
               principal: Admin) -> dict:
    feed = _feed_or_404(session, principal.organization_id, feed_id)
    data = payload.model_dump(exclude_unset=True)
    if data.get("reliability"):
        data["reliability"] = data["reliability"].upper()
    try:
        feedsvc.validate_feed({k: v for k, v in data.items() if v is not None})
    except (feedsvc.FeedError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from None
    url, options = data.get("url") or feed.url, data.get("options")
    net_guard.keep_credential(
        feed.credentials_enc, "credentials" in data, feedsvc.addresses(feed.url, feed.options),
        feedsvc.addresses(url, feed.options if options is None else options),
        verify=(feed.verify_tls, feed.verify_tls if data.get("verify_tls") is None else data["verify_tls"]))
    if "credentials" in data:
        feedsvc.set_credentials(feed, data.pop("credentials"))
    if data.pop("reset_cursor", False):
        feed.cursor = None
    for k, v in data.items():
        if v is None:
            continue
        setattr(feed, k, nz.normalize_tlp(v) if k == "default_tlp" else v)
    if "interval_minutes" in data or "enabled" in data:
        feed.next_run_at = None if feed.enabled else feed.next_run_at
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a feed with this name exists") from None
    _audit(session, request, principal, "tip.feed.update", "tip_feed", feed.id, feed.name,
           _safe_changes(payload.model_dump(exclude_unset=True)))
    session.commit()
    return feedsvc.feed_as_dict(feed)


@router.delete("/feeds/{feed_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Delete a feed (its indicators stay)")
def delete_feed(feed_id: uuid.UUID, request: Request, session: TenantSession, principal: Admin) -> Response:
    feed = _feed_or_404(session, principal.organization_id, feed_id)
    name = feed.name
    session.delete(feed)
    _audit(session, request, principal, "tip.feed.delete", "tip_feed", feed_id, name)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/feeds/{feed_id}/sync", summary="Synchronise a feed now")
async def sync_feed(feed_id: uuid.UUID, request: Request, session: TenantSession, principal: Admin) -> dict:
    org = principal.organization_id
    feed = _feed_or_404(session, org, feed_id)
    name = feed.name
    session.commit()
    run = await run_in_threadpool(feedsvc.sync_feed, org, feed_id, trigger="manual")
    _audit(session, request, principal, "tip.feed.sync", "tip_feed", feed_id, name,
           {"status": run["status"], "counts": {k: v for k, v in run["counts"].items() if k != "errors"}})
    session.commit()
    return run


@router.post("/feeds/{feed_id}/discover", summary="TAXII: discovery, API root and collections")
async def discover_feed(feed_id: uuid.UUID, session: TenantSession, principal: Admin) -> dict:
    feed = _feed_or_404(session, principal.organization_id, feed_id)
    try:
        spec = feedsvc.spec_of(feed)
    except FeedHttpError as exc:
        raise HTTPException(422, str(exc)) from None
    session.commit()
    try:
        return await run_in_threadpool(feedsvc.discover, spec)
    except feedsvc.FeedError as exc:
        raise HTTPException(422, str(exc)) from None
    except FeedHttpError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from None


@router.get("/feeds/{feed_id}/runs", summary="Recent runs of a feed")
def feed_runs(feed_id: uuid.UUID, session: TenantSession, principal: Read,
              limit: int = Query(50, ge=1, le=500)) -> dict:
    org = principal.organization_id
    _feed_or_404(session, org, feed_id)
    runs = session.execute(select(TipFeedRun).where(TipFeedRun.organization_id == org,
                                                    TipFeedRun.feed_id == feed_id)
                           .order_by(TipFeedRun.started_at.desc()).limit(limit)).scalars().all()
    return {"items": [feedsvc.run_as_dict(r) for r in runs]}


# ==========================================================================
# settings + overview
# ==========================================================================
@router.get("/settings", summary="TIP settings of this tenant")
def read_settings(session: TenantSession, principal: Read) -> dict:
    return {"values": get_settings(session, principal.organization_id, fresh=True)}


#: Body of PUT /settings: exactly the setting names the service knows (types are checked there).
TipSettingsIn = create_model("TipSettingsIn", __config__=ConfigDict(extra="forbid"),
                             **{k: (Any, None) for k in SETTINGS_DEFAULTS})


@router.put("/settings", summary="Change TIP settings")
def write_settings(body: TipSettingsIn, request: Request, session: TenantSession, principal: Admin) -> dict:
    payload = body.model_dump(exclude_unset=True)
    try:
        values = put_settings(session, principal.organization_id, payload, principal.label)
    except SettingsError as exc:
        raise HTTPException(422, str(exc)) from None
    _audit(session, request, principal, "tip.settings.update", "tip_settings", None, "TIP settings", payload)
    session.commit()
    return {"values": values}


@router.get("/stats", summary="Counts for the TIP overview")
def overview(session: TenantSession, principal: Read) -> dict:
    return svc.stats(session, principal.organization_id)
