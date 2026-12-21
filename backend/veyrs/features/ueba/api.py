"""UEBA API (`/ueba`). Mounted behind the module guard (404 while off).

Permissions: ``ueba:read`` (entities, anomalies, baselines, suppressions,
settings), ``ueba:write`` (review an anomaly, set an entity's peer group /
sensitivity, add or remove a suppression), ``ueba:admin`` (settings, run the
pipeline now). Every write is audited.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, create_model
from sqlalchemy import func, or_, select

from ...db import set_tenant
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit
from . import service as svc
from .models import UebaAnomaly, UebaBaseline, UebaEntity, UebaSuppression

router = APIRouter(prefix="/ueba", tags=["UEBA"])

Read = Annotated[Principal, Depends(require("ueba:read"))]
Write = Annotated[Principal, Depends(require("ueba:write"))]
Admin = Annotated[Principal, Depends(require("ueba:admin"))]


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=(label or "")[:200] or None, changes=changes, **audit_actor(request, principal))


def _entity(session, org, entity_id) -> UebaEntity:  # noqa: ANN001
    set_tenant(session, org)
    e = session.execute(select(UebaEntity).where(UebaEntity.organization_id == org,
                                                 UebaEntity.id == entity_id)).scalar_one_or_none()
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such entity")
    return e


@router.get("/entities", summary="Entities by risk")
def list_entities(session: TenantSession, principal: Read, entity_type: str | None = Query(None, alias="type"),
                  q: str | None = Query(None, max_length=200), state: str | None = None,
                  sort: Literal["risk", "name", "last_seen"] = "risk",
                  limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    org = principal.organization_id
    set_tenant(session, org)
    stmt = select(UebaEntity).where(UebaEntity.organization_id == org)
    if entity_type:
        stmt = stmt.where(UebaEntity.entity_type == entity_type)
    if state:
        stmt = stmt.where(UebaEntity.baseline_state == state)
    if q:
        stmt = stmt.where(UebaEntity.name.ilike("%" + q.lower().replace("\\", "\\\\").replace("%", "\\%")
                                               .replace("_", "\\_") + "%"))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    order = {"risk": (UebaEntity.risk_score.desc(), UebaEntity.name), "name": (UebaEntity.name,),
             "last_seen": (UebaEntity.last_seen.desc(), UebaEntity.name)}[sort]
    rows = session.execute(stmt.order_by(*order).limit(limit).offset(offset)).scalars().all()
    cfg = svc.get_settings(session, org)
    return {"total": total, "items": [svc.entity_as_dict(e, cfg) for e in rows], "types": list(svc.ENTITY_TYPES)}


@router.get("/entities/{entity_id}", summary="One entity: profile, features, baselines and anomalies")
def get_entity(entity_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    e = _entity(session, org, entity_id)
    anomalies = session.execute(select(UebaAnomaly).where(UebaAnomaly.organization_id == org,
                                                          UebaAnomaly.entity_id == e.id)
                                .order_by(UebaAnomaly.hour.desc()).limit(200)).scalars().all()
    baselines = session.execute(select(UebaBaseline.feature, UebaBaseline.computed_at).where(
        UebaBaseline.organization_id == org, UebaBaseline.entity_id == e.id)).all()
    features = sorted(f for f, (_d, types) in svc.FEATURES.items() if e.entity_type in types)
    return {**svc.entity_as_dict(e), "features": features,
            "baselines": [{"feature": f, "computed_at": svc._iso(t)} for f, t in baselines],
            "anomalies": [svc.anomaly_as_dict(a) for a in anomalies],
            "profile": {k: dict(sorted(v.items(), key=lambda kv: -kv[1])[:20]) if isinstance(v, dict) else v
                        for k, v in (e.profile or {}).items()}}


@router.get("/entities/{entity_id}/series", summary="Observed values with the baseline band (chart)")
def entity_series(entity_id: uuid.UUID, session: TenantSession, principal: Read,
                  feature: str = Query(..., max_length=40), days: int = Query(14, ge=1, le=56)) -> dict:
    e = _entity(session, principal.organization_id, entity_id)
    if feature not in svc.FEATURES or e.entity_type not in svc.FEATURES[feature][1]:
        raise HTTPException(422, "this feature does not apply to this entity type")
    return svc.series(session, principal.organization_id, e, feature, days)


class UebaEntityPatch(BaseModel):
    peer_group: str | None = Field(default=None, max_length=120)
    sensitive: bool | None = None
    display_name: str | None = Field(default=None, max_length=400)


@router.patch("/entities/{entity_id}", summary="Set an entity's peer group / sensitivity / display name")
def patch_entity(entity_id: uuid.UUID, payload: UebaEntityPatch, request: Request, session: TenantSession,
                 principal: Write) -> dict:
    e = _entity(session, principal.organization_id, entity_id)
    data = payload.model_dump(exclude_unset=True)
    attrs = dict(e.attributes or {})
    for k in ("peer_group", "sensitive"):
        if k in data:
            if data[k] in (None, ""):
                attrs.pop(k, None)
            else:
                attrs[k] = data[k]
    e.attributes = attrs
    if "display_name" in data:
        e.display_name = data["display_name"] or None
    session.flush()
    _audit(session, request, principal, "ueba.entity.update", "ueba_entity", e.id, e.name, data)
    session.commit()
    return svc.entity_as_dict(e)


@router.get("/anomalies", summary="Anomalies (newest first)")
def list_anomalies(session: TenantSession, principal: Read, entity_id: uuid.UUID | None = None,
                   detector: str | None = None, classification: str | None = None,
                   status_: str | None = Query(None, alias="status"), days: int = Query(30, ge=1, le=365),
                   limit: int = Query(200, ge=1, le=1000)) -> dict:
    org = principal.organization_id
    set_tenant(session, org)
    stmt = select(UebaAnomaly, UebaEntity).join(UebaEntity, UebaEntity.id == UebaAnomaly.entity_id).where(
        UebaAnomaly.organization_id == org, UebaAnomaly.hour >= svc.now_utc() - dt.timedelta(days=days))
    if entity_id:
        stmt = stmt.where(UebaAnomaly.entity_id == entity_id)
    if detector:
        stmt = stmt.where(UebaAnomaly.detector == detector)
    if classification:
        stmt = stmt.where(UebaAnomaly.classification == classification)
    if status_:
        stmt = stmt.where(UebaAnomaly.status == status_)
    rows = session.execute(stmt.order_by(UebaAnomaly.hour.desc(), UebaAnomaly.score.desc()).limit(limit)).all()
    return {"items": [svc.anomaly_as_dict(a, e) for a, e in rows], "detectors": list(svc.DETECTORS),
            "classifications": list(svc.CLASSIFICATIONS)}


class UebaAnomalyReview(BaseModel):
    status: Literal["open", "dismissed"] | None = None
    classification: Literal["statistical_anomaly", "suspicious", "confirmed_malicious"] | None = None
    note: str | None = Field(default=None, max_length=5000)


@router.patch("/anomalies/{anomaly_id}", summary="Review an anomaly (dismiss / reclassify)")
def review_anomaly(anomaly_id: uuid.UUID, payload: UebaAnomalyReview, request: Request, session: TenantSession,
                   principal: Write) -> dict:
    org = principal.organization_id
    set_tenant(session, org)
    a = session.execute(select(UebaAnomaly).where(UebaAnomaly.organization_id == org,
                                                  UebaAnomaly.id == anomaly_id)).scalar_one_or_none()
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such anomaly")
    data = payload.model_dump(exclude_unset=True)
    if data.get("classification") == "confirmed_malicious" and a.classification != "confirmed_malicious":
        corr = (a.details or {}).get("corroboration") or {}
        if not (corr.get("tip") or corr.get("detection")):
            raise HTTPException(422, "confirmed_malicious needs a corroborating TIP or detection signal; "
                                     "this anomaly has none (open a case to investigate instead)")
    if data.get("status"):
        a.status = data["status"]
    if data.get("classification"):
        a.classification = data["classification"]
    if data.get("note"):
        a.details = {**(a.details or {}), "review_note": data["note"]}
    a.reviewed_by_label = principal.label
    session.flush()
    svc.refresh_risk(session, org, [a.entity_id], svc.now_utc())
    _audit(session, request, principal, "ueba.anomaly.review", "ueba_anomaly", a.id, a.detector, data)
    session.commit()
    return svc.anomaly_as_dict(a)


class UebaSuppressionWrite(BaseModel):
    entity_type: str | None = None
    entity_pattern: str | None = Field(default=None, max_length=400)
    detector: str | None = None
    value: str | None = Field(default=None, max_length=400)
    reason: str = Field(..., min_length=3, max_length=5000)
    expires_at: dt.datetime | None = None


@router.get("/suppressions", summary="Known-good suppressions")
def list_suppressions(session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    set_tenant(session, org)
    rows = session.execute(select(UebaSuppression).where(UebaSuppression.organization_id == org)
                           .order_by(UebaSuppression.created_at.desc())).scalars().all()
    return {"items": [{"id": str(s.id), "entity_type": s.entity_type, "entity_pattern": s.entity_pattern,
                       "detector": s.detector, "value": s.value, "reason": s.reason,
                       "expires_at": svc._iso(s.expires_at), "hits": s.hits,
                       "created_by_label": s.created_by_label, "created_at": svc._iso(s.created_at)} for s in rows]}


@router.post("/suppressions", status_code=status.HTTP_201_CREATED, summary="Mark a behaviour as known-good")
def create_suppression(payload: UebaSuppressionWrite, request: Request, session: TenantSession,
                       principal: Write) -> dict:
    if payload.entity_type and payload.entity_type not in svc.ENTITY_TYPES:
        raise HTTPException(422, f"entity_type must be one of {', '.join(svc.ENTITY_TYPES)}")
    if payload.detector and payload.detector not in svc.DETECTORS:
        raise HTTPException(422, f"detector must be one of {', '.join(svc.DETECTORS)}")
    if not (payload.entity_pattern or payload.detector or payload.value):
        raise HTTPException(422, "a suppression needs an entity, a detector or a value (it would hide everything)")
    s = UebaSuppression(organization_id=principal.organization_id, entity_type=payload.entity_type,
                        entity_pattern=(payload.entity_pattern or "").lower() or None, detector=payload.detector,
                        value=payload.value, reason=payload.reason.strip(), expires_at=payload.expires_at,
                        created_by_label=principal.label)
    session.add(s)
    session.flush()
    _audit(session, request, principal, "ueba.suppression.create", "ueba_suppression", s.id, s.reason[:80],
           payload.model_dump(mode="json"))
    session.commit()
    return {"id": str(s.id)}


@router.delete("/suppressions/{suppression_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Remove a suppression")
def delete_suppression(suppression_id: uuid.UUID, request: Request, session: TenantSession,
                       principal: Write) -> Response:
    org = principal.organization_id
    set_tenant(session, org)
    s = session.execute(select(UebaSuppression).where(UebaSuppression.organization_id == org,
                                                      UebaSuppression.id == suppression_id)).scalar_one_or_none()
    if s is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such suppression")
    session.delete(s)
    _audit(session, request, principal, "ueba.suppression.delete", "ueba_suppression", suppression_id, s.reason[:80])
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/settings", summary="UEBA settings and the last pipeline run")
def read_settings(session: TenantSession, principal: Read) -> dict:
    row = svc.state_row(session, principal.organization_id)
    out = {"values": svc.settings_of(row), "last_run": dict(row.last_run or {}),
           "last_hour": svc._iso(row.last_hour), "peer_groups": sorted((row.peers or {}).keys())}
    session.commit()
    return out


#: Body of PUT /settings: exactly the setting names the service knows (types are checked there).
UebaSettingsIn = create_model("UebaSettingsIn", __config__=ConfigDict(extra="forbid"),
                              **{k: (Any, None) for k in svc.DEFAULTS})


@router.put("/settings", summary="Change UEBA settings")
def write_settings(body: UebaSettingsIn, request: Request, session: TenantSession, principal: Admin) -> dict:
    payload = body.model_dump(exclude_unset=True)
    try:
        values = svc.put_settings(session, principal.organization_id, payload, principal.label)
    except svc.UebaError as exc:
        raise HTTPException(422, str(exc)) from None
    _audit(session, request, principal, "ueba.settings.update", "ueba_settings", None, "UEBA settings", payload)
    session.commit()
    return {"values": values}


@router.post("/run", summary="Run the UEBA pipeline for this tenant now")
def run_now(request: Request, session: TenantSession, principal: Admin, nightly: bool = False) -> dict:
    org = principal.organization_id
    out = svc.nightly_tenant(session, org) if nightly else svc.process_tenant(session, org)
    _audit(session, request, principal, "ueba.run", "ueba_settings", None, "nightly" if nightly else "hourly", out)
    session.commit()
    return out


@router.get("/overview", summary="Counts for the UEBA overview")
def overview(session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    set_tenant(session, org)
    by_type = dict(session.execute(select(UebaEntity.entity_type, func.count()).where(
        UebaEntity.organization_id == org).group_by(UebaEntity.entity_type)).all())
    by_state = dict(session.execute(select(UebaEntity.baseline_state, func.count()).where(
        UebaEntity.organization_id == org).group_by(UebaEntity.baseline_state)).all())
    since = svc.now_utc() - dt.timedelta(days=7)
    by_cls = dict(session.execute(select(UebaAnomaly.classification, func.count()).where(
        UebaAnomaly.organization_id == org, UebaAnomaly.hour >= since,
        or_(UebaAnomaly.status == "open", UebaAnomaly.status == "dismissed")).group_by(
        UebaAnomaly.classification)).all())
    return {"entities_by_type": by_type, "entities_by_state": by_state, "anomalies_7d_by_classification": by_cls}
