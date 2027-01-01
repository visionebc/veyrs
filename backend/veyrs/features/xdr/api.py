"""XDR API (`/xdr`). Mounted behind the module guard (404 while off).

Permissions: ``xdr:read`` (chains, detections, signals, timelines, connector
health), ``xdr:write`` (run correlation, close a chain, pull now),
``xdr:admin`` (connectors and their credentials, correlation settings),
``xdr:delete`` (delete a connector). Credentials are write-only: no response
ever contains them. Tag "XDR" is refused for team-scoped principals.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select

from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit, net_guard
from . import connectors, correlate, service
from .models import CONNECTOR_KINDS, XdrChain, XdrConnector, XdrDetection, XdrSignal

router = APIRouter(prefix="/xdr", tags=["XDR"])

Read = Annotated[Principal, Depends(require("xdr:read"))]
Write = Annotated[Principal, Depends(require("xdr:write"))]
Admin = Annotated[Principal, Depends(require("xdr:admin"))]
Delete = Annotated[Principal, Depends(require("xdr:delete"))]
UTC = dt.timezone.utc


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


# ==========================================================================
# Overview, chains, detections, signals, timeline
# ==========================================================================
@router.get("/overview")
def overview(session: TenantSession, principal: Read,
             hours: int = Query(default=24, ge=1, le=720)) -> dict[str, Any]:
    org = principal.organization_id
    since = dt.datetime.now(UTC) - dt.timedelta(hours=hours)
    sigs = session.execute(select(XdrSignal.domain, XdrSignal.kind).where(
        XdrSignal.organization_id == org, XdrSignal.ts >= since)).all()
    by_domain: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for d, k in sigs:
        by_domain[d] = by_domain.get(d, 0) + 1
        by_kind[k] = by_kind.get(k, 0) + 1
    dets = session.execute(select(XdrDetection.rule).where(
        XdrDetection.organization_id == org, XdrDetection.last_seen >= since)).scalars().all()
    by_rule: dict[str, int] = {}
    for r in dets:
        by_rule[r] = by_rule.get(r, 0) + 1
    conns = session.execute(select(XdrConnector).where(XdrConnector.organization_id == org)).scalars()
    return {"window_hours": hours, "signals": len(sigs), "signals_by_domain": by_domain,
            "signals_by_kind": by_kind, "detections_by_rule": by_rule,
            "chains": service.list_chains(session, org, since=since, limit=10),
            "connectors": [{"id": str(c.id), "name": c.name, "kind": c.kind,
                            **connectors.connector_dict(c)["health"]} for c in conns],
            "settings": service.get_settings(session, org)}


@router.get("/chains")
def chains(session: TenantSession, principal: Read,
           hours: int = Query(default=168, ge=1, le=2160),
           status: str | None = Query(default=None, pattern="^(open|closed)$"),
           limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    since = dt.datetime.now(UTC) - dt.timedelta(hours=hours)
    items = service.list_chains(session, principal.organization_id, since=since, status=status,
                                limit=limit)
    return {"items": items, "total": len(items)}


def _chain(session, principal: Principal, chain_id: uuid.UUID) -> XdrChain:  # noqa: ANN001
    c = session.get(XdrChain, chain_id)
    if c is None or c.organization_id != principal.organization_id:
        raise HTTPException(404, "chain not found")
    return c


@router.get("/chains/{chain_id}")
def chain(chain_id: uuid.UUID, session: TenantSession, principal: Read) -> dict[str, Any]:
    return service.chain_dict(_chain(session, principal, chain_id), full=True)


class XdrChainStatus(BaseModel):
    status: str = Field(pattern="^(open|closed)$")
    note: str | None = Field(default=None, max_length=2000)


@router.post("/chains/{chain_id}/status")
def chain_status(chain_id: uuid.UUID, payload: XdrChainStatus, request: Request,
                 session: TenantSession, principal: Write) -> dict[str, Any]:
    c = _chain(session, principal, chain_id)
    before = c.status
    c.status = payload.status
    _audit(session, request, principal, "xdr.chain.status", "xdr_chain", c.id, c.entity_value,
           {"status": {"from": before, "to": c.status}, "note": payload.note})
    session.commit()
    return service.chain_dict(c)


@router.get("/detections")
def detections(session: TenantSession, principal: Read,
               hours: int = Query(default=168, ge=1, le=2160),
               rule: str | None = Query(default=None, max_length=60),
               limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    since = dt.datetime.now(UTC) - dt.timedelta(hours=hours)
    stmt = select(XdrDetection).where(XdrDetection.organization_id == principal.organization_id,
                                      XdrDetection.last_seen >= since)
    if rule:
        stmt = stmt.where(XdrDetection.rule == rule)
    rows = session.execute(stmt.order_by(XdrDetection.last_seen.desc()).limit(limit)).scalars()
    return {"rules": {k: {"title": t, "severity": s} for k, (t, s) in correlate.RULES.items()},
            "items": [service.detection_dict(d) for d in rows]}


@router.get("/detections/{detection_id}")
def detection(detection_id: uuid.UUID, session: TenantSession, principal: Read) -> dict[str, Any]:
    d = session.get(XdrDetection, detection_id)
    if d is None or d.organization_id != principal.organization_id:
        raise HTTPException(404, "detection not found")
    return service.detection_dict(d, full=True)


@router.get("/signals")
def list_signals(session: TenantSession, principal: Read,
                 hours: int = Query(default=24, ge=1, le=336),
                 domain: str | None = Query(default=None, max_length=20),
                 kind: str | None = Query(default=None, max_length=40),
                 limit: int = Query(default=200, ge=1, le=1000)) -> dict[str, Any]:
    since = dt.datetime.now(UTC) - dt.timedelta(hours=hours)
    stmt = select(XdrSignal).where(XdrSignal.organization_id == principal.organization_id,
                                   XdrSignal.ts >= since)
    if domain:
        stmt = stmt.where(XdrSignal.domain == domain)
    if kind:
        stmt = stmt.where(XdrSignal.kind == kind)
    rows = session.execute(stmt.order_by(XdrSignal.ts.desc()).limit(limit)).scalars()
    return {"items": [service.signal_dict(s) for s in rows]}


@router.get("/timeline/{entity_type}/{value}")
def timeline(entity_type: str, value: str, session: TenantSession, principal: Read,
             hours: int = Query(default=24, ge=1, le=336),
             events: bool = Query(default=True)) -> dict[str, Any]:
    try:
        return service.timeline(session, principal.organization_id, entity_type, value,
                                hours=hours, include_events=events and principal.can("event:read"))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/correlate")
def run_correlation(request: Request, session: TenantSession, principal: Write) -> dict[str, Any]:
    out = correlate.run(session, principal.organization_id,
                        settings=service.get_settings(session, principal.organization_id))
    _audit(session, request, principal, "xdr.correlation.run", "xdr", None, None, out)
    session.commit()
    return out


class XdrSettingsIn(BaseModel):
    window_hours: int | None = None
    min_domains: int | None = None
    lateral_hosts: int | None = None
    lateral_minutes: int | None = None
    auth_failures: int | None = None
    auth_minutes: int | None = None


@router.get("/settings")
def get_settings(session: TenantSession, principal: Read) -> dict[str, Any]:
    return {"settings": service.get_settings(session, principal.organization_id),
            "limits": {k: list(v) for k, v in service.SETTINGS_LIMITS.items()}}


@router.put("/settings")
def put_settings(payload: XdrSettingsIn, request: Request, session: TenantSession,
                 principal: Admin) -> dict[str, Any]:
    values = payload.model_dump(exclude_none=True)
    try:
        out = service.put_settings(session, principal.organization_id, values)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    _audit(session, request, principal, "xdr.settings.updated", "xdr", None, None, values)
    session.commit()
    return {"settings": out}


# ==========================================================================
# Connectors
# ==========================================================================
class XdrConnectorIn(BaseModel):
    kind: str
    name: str = Field(min_length=1, max_length=120)
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    secret: str | None = Field(default=None, max_length=4000)
    poll_interval_minutes: int = Field(default=5, ge=1, le=1440)


class XdrConnectorPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    enabled: bool | None = None
    config: dict[str, Any] | None = None
    secret: str | None = Field(default=None, max_length=4000)
    poll_interval_minutes: int | None = Field(default=None, ge=1, le=1440)
    reset_cursor: bool = False


def _connector(session, principal: Principal, cid: uuid.UUID) -> XdrConnector:  # noqa: ANN001
    c = session.get(XdrConnector, cid)
    if c is None or c.organization_id != principal.organization_id:
        raise HTTPException(404, "connector not found")
    return c


@router.get("/connectors")
def list_connectors(session: TenantSession, principal: Read) -> dict[str, Any]:
    rows = session.execute(select(XdrConnector).where(
        XdrConnector.organization_id == principal.organization_id).order_by(XdrConnector.name)).scalars()
    return {"kinds": {k: {"required": sorted(connectors.CONFIG[k][0]),
                          "optional": connectors.CONFIG[k][1],
                          "secret_field": connectors.SECRET_FIELD[k]} for k in CONNECTOR_KINDS},
            "items": [connectors.connector_dict(c) for c in rows]}


@router.post("/connectors", status_code=201)
def create_connector(payload: XdrConnectorIn, request: Request, session: TenantSession,
                     principal: Admin) -> dict[str, Any]:
    try:
        config = connectors.validate_config(payload.kind, payload.config)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if session.execute(select(XdrConnector.id).where(
            XdrConnector.organization_id == principal.organization_id,
            XdrConnector.name == payload.name)).first():
        raise HTTPException(409, "a connector with that name exists")
    c = XdrConnector(organization_id=principal.organization_id, kind=payload.kind, name=payload.name,
                     enabled=payload.enabled, config=config,
                     credentials_enc=connectors.seal(payload.kind, payload.secret),
                     poll_interval_minutes=payload.poll_interval_minutes)
    c.status = "never" if connectors.configured(c) else "not_configured"
    session.add(c)
    session.flush()
    _audit(session, request, principal, "xdr.connector.created", "xdr_connector", c.id, c.name,
           {"kind": c.kind, "has_credentials": bool(payload.secret)})
    session.commit()
    return connectors.connector_dict(c)


@router.patch("/connectors/{connector_id}")
def patch_connector(connector_id: uuid.UUID, payload: XdrConnectorPatch, request: Request,
                    session: TenantSession, principal: Admin) -> dict[str, Any]:
    c = _connector(session, principal, connector_id)
    changes: dict[str, Any] = {}
    if payload.config is not None:
        before = c.config or {}
        try:
            c.config = connectors.validate_config(c.kind, {**before, **payload.config})
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        urls = ("login_url", "graph_url", "base_url")
        net_guard.keep_credential(c.credentials_enc, payload.secret is not None,
                                  [before.get(k) for k in urls], [c.config.get(k) for k in urls],
                                  verify=(before.get("verify_tls", True), c.config.get("verify_tls", True)))
        changes["config"] = sorted(payload.config)
    if payload.secret is not None:
        c.credentials_enc = connectors.seal(c.kind, payload.secret)
        changes["credentials"] = "replaced" if payload.secret else "removed"
    for key in ("name", "enabled", "poll_interval_minutes"):
        value = getattr(payload, key)
        if value is not None:
            changes[key] = {"from": getattr(c, key), "to": value}
            setattr(c, key, value)
    if payload.reset_cursor:
        c.cursor, changes["cursor"] = {}, "reset"
    if not connectors.configured(c):
        c.status = "not_configured"
    elif c.status == "not_configured":
        c.status = "never"
    session.flush()
    _audit(session, request, principal, "xdr.connector.updated", "xdr_connector", c.id, c.name, changes)
    session.commit()
    return connectors.connector_dict(c)


@router.delete("/connectors/{connector_id}", status_code=204)
def delete_connector(connector_id: uuid.UUID, request: Request, session: TenantSession,
                     principal: Delete) -> Response:
    c = _connector(session, principal, connector_id)
    _audit(session, request, principal, "xdr.connector.deleted", "xdr_connector", c.id, c.name)
    session.delete(c)
    session.commit()
    return Response(status_code=204)


@router.post("/connectors/{connector_id}/pull")
def pull_now(connector_id: uuid.UUID, request: Request, session: TenantSession,
             principal: Write) -> dict[str, Any]:
    c = _connector(session, principal, connector_id)
    result = connectors.pull(session, c)
    _audit(session, request, principal, "xdr.connector.pulled", "xdr_connector", c.id, c.name,
           {k: v for k, v in result.items() if k != "error"})
    session.commit()
    return {"result": result, "connector": connectors.connector_dict(c)}
