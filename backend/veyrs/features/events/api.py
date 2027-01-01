"""Security events API (`/events`). Mounted behind the module guard (404 while off).

Permissions: ``event:read`` (search, catalogue, sources/health, risk, settings
read), ``event:write`` (ingest, add a risk observation), ``event:admin``
(sources, trusted networks, maintenance windows, settings). Every write is
audited; ingestion is audited once per principal, source and hour (a log
shipper posting every second must not turn the audit trail into a second
event store).
"""
from __future__ import annotations

import datetime as dt
import gzip
import json
import uuid
import zlib
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from ... import i18n_catalogs
from ...i18n import request_locale
from ...security import platform
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit
from . import buffer, health, maintenance, rba
from . import service as svc
from .config import events_settings
from .fields import catalogue
from .models import EventSource, MaintenanceWindow, TrustedNetwork
from .parsers import KINDS
from .pipeline import FORMAT_KIND, SourceConfig, build_rows
from .store import get_store, jsonable
from .vql import VQLError, run as vql_run

router = APIRouter(prefix="/events", tags=["Security events"])

Read = Annotated[Principal, Depends(require("event:read"))]
Write = Annotated[Principal, Depends(require("event:write"))]
Admin = Annotated[Principal, Depends(require("event:admin"))]
UTC = dt.timezone.utc


def _422(exc: Exception) -> HTTPException:
    return HTTPException(422, str(exc))


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    actor = audit_actor(request, principal)
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **actor)


# ==========================================================================
# ingestion
# ==========================================================================
async def _read_body(request: Request, limit: int) -> bytes:
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise HTTPException(413,
                                f"body larger than {limit} bytes")
        chunks.append(chunk)
    body = b"".join(chunks)
    encoding = (request.headers.get("content-encoding") or "").lower()
    if encoding in ("gzip", "deflate"):
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS if encoding == "gzip" else zlib.MAX_WBITS)
            body = d.decompress(body, limit + 1)
            if len(body) > limit or d.unconsumed_tail:
                raise HTTPException(413,
                                    f"decompressed body larger than {limit} bytes")
        except (zlib.error, gzip.BadGzipFile):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "body is not valid " + encoding) from None
    elif encoding not in ("", "identity"):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, f"unsupported encoding {encoding}")
    return body


def split_body(body: bytes, fmt: str) -> tuple[list[Any], str]:
    """(records, encoding) for one request body."""
    text = body.decode("utf-8", "replace")
    if fmt == "json":
        try:
            value = json.loads(text) if text.strip() else []
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, f"invalid JSON: {exc}") from None
        if isinstance(value, dict):
            value = [value]
        if not isinstance(value, list):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "expected a JSON array or object")
        return [v for v in value if v is not None], "json"
    lines = [ln for ln in text.replace("\r\n", "\n").split("\n") if ln.strip()]
    if fmt == "ndjson":
        records: list[Any] = []
        for ln in lines:
            try:
                v = json.loads(ln)
            except ValueError:
                v = ln          # stored as `unparsed`, counted as a parse error
            records.append(v if isinstance(v, (dict, str)) else ln)
        return records, "json"
    return lines, "lines"


def _audit_ingest_due(principal: Principal, source_id: uuid.UUID | None) -> bool:
    key = f"{buffer.PREFIX}audit:{principal.organization_id}:{principal.api_key_id or principal.user_id}:{source_id}"
    try:
        return bool(buffer.redis_client().set(key, "1", nx=True, ex=3600))
    except Exception:  # noqa: BLE001 - no Redis: audit every request rather than none
        return True


@router.post("/ingest", status_code=status.HTTP_202_ACCEPTED,
             summary="Ingest events (JSON array, NDJSON, CEF lines or syslog lines)")
async def ingest(request: Request, session: TenantSession, principal: Write,
                 format: Literal["json", "ndjson", "cef", "syslog"] = Query("json"),  # noqa: A002
                 source: str | None = Query(None, description="event source id or slug")) -> dict:
    cfg = events_settings()
    body = await _read_body(request, cfg.events_ingest_max_bytes)
    records, encoding = split_body(body, format)
    if len(records) > cfg.events_ingest_max_records:
        raise HTTPException(413,
                            f"more than {cfg.events_ingest_max_records} records in one request")
    org_id = principal.organization_id

    def _work() -> dict:
        src = svc.resolve_source(session, org_id, source) if source else None
        if source and src is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such event source")
        if src is not None and not src.enabled:
            raise HTTPException(status.HTTP_409_CONFLICT, "the event source is disabled")
        source_id = src.id if src else None
        try:
            entries = buffer.enqueue(org_id, records, source_id=source_id,
                                     kind=FORMAT_KIND.get(format, "auto"), encoding=encoding,
                                     sender=request.client.host if request.client else None)
        except buffer.StreamFull as exc:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                                "the event buffer is full; retry later",
                                headers={"Retry-After": str(exc.retry_after)}) from None
        except buffer.BufferUnavailable:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                                "the event buffer is unavailable; retry later",
                                headers={"Retry-After": str(cfg.events_retry_after_seconds)}) from None
        if _audit_ingest_due(principal, source_id):
            _audit(session, request, principal, "events.ingest", "event_source", source_id,
                   src.slug if src else None,
                   {"format": format, "records": len(records), "note": "first batch this hour"})
            session.commit()
        return {"accepted": len(records), "entries": entries, "format": format,
                "source_id": str(source_id) if source_id else None}

    return await run_in_threadpool(_work)


# ==========================================================================
# search
# ==========================================================================
class EventSearchRequest(BaseModel):
    query: str = Field(..., max_length=20000)
    earliest: str | None = Field(default=None, max_length=64)
    latest: str | None = Field(default=None, max_length=64)
    limit: int | None = Field(default=None, ge=1, le=50000)


@router.post("/search", summary="Run a VQL query")
def search(payload: EventSearchRequest, session: TenantSession, principal: Read) -> dict:
    admin = principal.can("event:admin")
    try:
        result = vql_run(session, principal.organization_id, payload.query,
                         earliest=payload.earliest, latest=payload.latest, limit=payload.limit,
                         is_admin=admin, include_sql=admin)
    except VQLError as exc:
        raise HTTPException(422, exc.as_dict()) from None
    return result.as_dict()


@router.get("/fields", summary="The normalized field catalogue")
def fields_catalogue(request: Request, session: TenantSession, principal: Read) -> dict:
    # Descriptions in the caller's language; field names and types never.
    return {"items": i18n_catalogs.localize("events.fields", catalogue(),
                                            request_locale(request, session, principal))}


# ==========================================================================
# sources
# ==========================================================================
class EventSourceWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    slug: str | None = Field(default=None, max_length=80)
    kind: str = "auto"
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool = True
    sender_ips: list[str] = Field(default_factory=list, max_length=256)
    field_map: dict[str, str] = Field(default_factory=dict)
    dataset: str | None = Field(default=None, max_length=120)
    timezone: str = Field(default="UTC", max_length=64)
    expected_interval_minutes: int | None = Field(default=None, ge=1, le=10080)
    options: dict[str, Any] = Field(default_factory=dict)


class EventSourcePatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    slug: str | None = Field(default=None, max_length=80)
    kind: str | None = None
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool | None = None
    sender_ips: list[str] | None = Field(default=None, max_length=256)
    field_map: dict[str, str] | None = None
    dataset: str | None = Field(default=None, max_length=120)
    timezone: str | None = Field(default=None, max_length=64)
    expected_interval_minutes: int | None = Field(default=None, ge=1, le=10080)
    options: dict[str, Any] | None = None


class EventsTestParseRequest(BaseModel):
    sample: str = Field(..., max_length=262144)
    kind: str | None = None
    source_id: str | None = None
    field_map: dict[str, str] | None = None
    timezone: str | None = Field(default=None, max_length=64)
    dataset: str | None = Field(default=None, max_length=120)


_SOURCE_FIELDS = ("name", "slug", "kind", "description", "enabled", "sender_ips", "field_map",
                  "dataset", "timezone", "expected_interval_minutes", "options")


def _source_snapshot(src: EventSource) -> dict:
    return {k: getattr(src, k) for k in _SOURCE_FIELDS}


def _get_source(session, org_id: uuid.UUID, source_id: uuid.UUID) -> EventSource:  # noqa: ANN001
    src = session.get(EventSource, source_id)
    if src is None or src.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such event source")
    return src


@router.get("/sources", summary="Event sources with their health")
def list_sources(session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    r = health.rates(session, org)
    rows = session.execute(select(EventSource).where(EventSource.organization_id == org)
                           .order_by(EventSource.name)).scalars().all()
    return {"items": [svc.source_as_dict(s, _rate(r, s.id)) for s in rows]}


def _rate(rates: dict, source_id: uuid.UUID) -> dict:
    x = rates.get(source_id) or {}
    return {"events_per_min": x.get("events_per_min", 0.0),
            "parse_error_rate": x.get("parse_error_rate", 0.0)}


@router.get("/sources/kinds", summary="Parser kinds a source may use")
def source_kinds(principal: Read) -> dict:
    return {"kinds": list(KINDS)}


@router.get("/sources/health", summary="Source health overview")
def sources_health(session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    r = health.rates(session, org)
    items = []
    for s in session.execute(select(EventSource).where(EventSource.organization_id == org)
                             .order_by(EventSource.name)).scalars():
        h = svc.source_health(s)
        items.append({"source_id": str(s.id), "name": s.name, "kind": s.kind, **h, **_rate(r, s.id)})
    out: dict[str, Any] = {"items": items, "backlog": buffer.backlog(org),
                           "dead_letters": buffer.dead_letters(org)}
    # Senders nobody claims are installation-wide information (they may be
    # another tenant's misconfigured device): platform administrators only.
    if platform.is_platform_admin(principal):
        out["unknown_senders"] = buffer.unknown_senders()
    return out


@router.post("/sources", status_code=status.HTTP_201_CREATED, summary="Add an event source")
def create_source(payload: EventSourceWrite, request: Request, session: TenantSession,
                  principal: Admin) -> dict:
    org = principal.organization_id
    values = payload.model_dump()
    values["slug"] = values.get("slug") or svc.slugify(values["name"])
    try:
        values = svc.validate_source(values)
        svc.check_sender_conflicts(org, values["sender_ips"])
    except svc.EventsError as exc:
        raise _422(exc) from None
    src = EventSource(organization_id=org, **values)
    session.add(src)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a source with this slug already exists") from None
    _audit(session, request, principal, "events.source.create", "event_source", src.id, src.slug,
           _source_snapshot(src))
    session.commit()
    return svc.source_as_dict(src)


@router.post("/sources/test-parse", summary="Parse sample lines without storing them")
def test_parse(payload: EventsTestParseRequest, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    src_cfg = SourceConfig()
    if payload.source_id:
        src = svc.resolve_source(session, org, payload.source_id)
        if src is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such event source")
        src_cfg = SourceConfig.of(src)
    try:
        overrides = svc.validate_source({k: v for k, v in {
            "kind": payload.kind, "field_map": payload.field_map, "timezone": payload.timezone,
            "dataset": payload.dataset}.items() if v is not None})
    except svc.EventsError as exc:
        raise _422(exc) from None
    src_cfg = SourceConfig(id=src_cfg.id, kind=overrides.get("kind", src_cfg.kind),
                           field_map=overrides.get("field_map", src_cfg.field_map),
                           timezone=overrides.get("timezone", src_cfg.timezone),
                           dataset=overrides.get("dataset", src_cfg.dataset), options=src_cfg.options)
    text = payload.sample.strip()
    records: list[Any]
    if text.startswith("["):
        try:
            records = [r for r in json.loads(text) if r is not None][:200]
        except ValueError:
            records = [ln for ln in text.splitlines() if ln.strip()][:200]
    else:
        records = [ln for ln in text.splitlines() if ln.strip()][:200]
    from .pipeline import parse_one

    results = []
    rows, _ = build_rows(org, src_cfg, records)
    for record, row in zip(records, rows):
        parsed, kind, error = parse_one(record, src_cfg)
        out = {"ok": error is None, "kind": kind, "dataset": row["dataset"], "doc": row["doc"]}
        if error:
            out["error"] = error
        results.append(out)
    return {"results": results}


@router.patch("/sources/{source_id}", summary="Change an event source")
def patch_source(source_id: uuid.UUID, payload: EventSourcePatch, request: Request,
                 session: TenantSession, principal: Admin) -> dict:
    org = principal.organization_id
    src = _get_source(session, org, source_id)
    before = _source_snapshot(src)
    changes = payload.model_dump(exclude_unset=True)
    try:
        changes = svc.validate_source(changes)
        if "sender_ips" in changes or changes.get("enabled"):
            svc.check_sender_conflicts(org, changes.get("sender_ips", src.sender_ips or []), src.id)
    except svc.EventsError as exc:
        raise _422(exc) from None
    for k, v in changes.items():
        setattr(src, k, v)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "a source with this slug already exists") from None
    _audit(session, request, principal, "events.source.update", "event_source", src.id, src.slug,
           audit.diff(before, _source_snapshot(src)))
    session.commit()
    return svc.source_as_dict(src, _rate(health.rates(session, org), src.id))


@router.delete("/sources/{source_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Delete an event source (its stored events stay)")
def delete_source(source_id: uuid.UUID, request: Request, session: TenantSession,
                  principal: Admin) -> Response:
    src = _get_source(session, principal.organization_id, source_id)
    _audit(session, request, principal, "events.source.delete", "event_source", src.id, src.slug,
           _source_snapshot(src))
    session.delete(src)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# trusted networks
# ==========================================================================
class EventsTrustedNetworkWrite(BaseModel):
    cidr: str = Field(..., max_length=64)
    reason: str = Field(..., min_length=3, max_length=2000)


class EventsTrustedNetworkPatch(BaseModel):
    cidr: str | None = Field(default=None, max_length=64)
    reason: str | None = Field(default=None, min_length=3, max_length=2000)


def _get_trusted(session, org_id: uuid.UUID, tid: uuid.UUID) -> TrustedNetwork:  # noqa: ANN001
    row = session.get(TrustedNetwork, tid)
    if row is None or row.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such trusted network")
    return row


@router.get("/trusted-networks", summary="Trusted networks")
def list_trusted(session: TenantSession, principal: Read) -> dict:
    return {"items": [svc.trusted_as_dict(r)
                      for r in svc.trusted_networks(session, principal.organization_id)]}


@router.post("/trusted-networks", status_code=status.HTTP_201_CREATED, summary="Add a trusted network")
def create_trusted(payload: EventsTrustedNetworkWrite, request: Request, session: TenantSession,
                   principal: Admin) -> dict:
    try:
        cidr = svc.normalize_cidr(payload.cidr)
    except svc.EventsError as exc:
        raise _422(exc) from None
    row = TrustedNetwork(organization_id=principal.organization_id, cidr=cidr,
                         reason=payload.reason.strip(), created_by_label=principal.label)
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "this network is already trusted") from None
    _audit(session, request, principal, "events.trusted_network.create", "trusted_network", row.id,
           row.cidr, {"cidr": row.cidr, "reason": row.reason})
    session.commit()
    return svc.trusted_as_dict(row)


@router.patch("/trusted-networks/{network_id}", summary="Change a trusted network")
def patch_trusted(network_id: uuid.UUID, payload: EventsTrustedNetworkPatch, request: Request,
                  session: TenantSession, principal: Admin) -> dict:
    row = _get_trusted(session, principal.organization_id, network_id)
    before = {"cidr": row.cidr, "reason": row.reason}
    try:
        if payload.cidr is not None:
            row.cidr = svc.normalize_cidr(payload.cidr)
    except svc.EventsError as exc:
        raise _422(exc) from None
    if payload.reason is not None:
        row.reason = payload.reason.strip()
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "this network is already trusted") from None
    _audit(session, request, principal, "events.trusted_network.update", "trusted_network", row.id,
           row.cidr, audit.diff(before, {"cidr": row.cidr, "reason": row.reason}))
    session.commit()
    return svc.trusted_as_dict(row)


@router.delete("/trusted-networks/{network_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Remove a trusted network")
def delete_trusted(network_id: uuid.UUID, request: Request, session: TenantSession,
                   principal: Admin) -> Response:
    row = _get_trusted(session, principal.organization_id, network_id)
    _audit(session, request, principal, "events.trusted_network.delete", "trusted_network", row.id,
           row.cidr, {"cidr": row.cidr, "reason": row.reason})
    session.delete(row)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# maintenance windows
# ==========================================================================
class EventsMaintenanceWindowWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    kind: Literal["one_off", "weekly"] = "one_off"
    starts_at: dt.datetime | None = None
    ends_at: dt.datetime | None = None
    weekdays: list[int] = Field(default_factory=list, max_length=7)
    start_time: str | None = Field(default=None, max_length=5)
    duration_minutes: int | None = None
    timezone: str = Field(default="UTC", max_length=64)
    asset_ids: list[str] = Field(default_factory=list, max_length=1000)
    hostnames: list[str] = Field(default_factory=list, max_length=1000)
    cidrs: list[str] = Field(default_factory=list, max_length=256)
    enabled: bool = True


class EventsMaintenanceWindowPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    kind: Literal["one_off", "weekly"] | None = None
    starts_at: dt.datetime | None = None
    ends_at: dt.datetime | None = None
    weekdays: list[int] | None = Field(default=None, max_length=7)
    start_time: str | None = Field(default=None, max_length=5)
    duration_minutes: int | None = None
    timezone: str | None = Field(default=None, max_length=64)
    asset_ids: list[str] | None = Field(default=None, max_length=1000)
    hostnames: list[str] | None = Field(default=None, max_length=1000)
    cidrs: list[str] | None = Field(default=None, max_length=256)
    enabled: bool | None = None


_MW_FIELDS = ("name", "description", "kind", "starts_at", "ends_at", "weekdays", "start_time",
              "duration_minutes", "timezone", "asset_ids", "hostnames", "cidrs", "enabled")


def _mw_snapshot(w: MaintenanceWindow) -> dict:
    return {k: getattr(w, k) for k in _MW_FIELDS}


def _get_window(session, org_id: uuid.UUID, wid: uuid.UUID) -> MaintenanceWindow:  # noqa: ANN001
    w = session.get(MaintenanceWindow, wid)
    if w is None or w.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such maintenance window")
    return w


@router.get("/maintenance-windows", summary="Maintenance windows")
def list_windows(session: TenantSession, principal: Read,
                 active: bool = Query(False, description="only those active now")) -> dict:
    now = dt.datetime.now(UTC)
    rows = maintenance.windows(session, principal.organization_id, enabled_only=False)
    if active:
        rows = [w for w in rows if maintenance.is_active(w, now)]
    return {"items": [maintenance.as_dict(w, now) for w in rows]}


@router.post("/maintenance-windows", status_code=status.HTTP_201_CREATED,
             summary="Add a maintenance window")
def create_window(payload: EventsMaintenanceWindowWrite, request: Request, session: TenantSession,
                  principal: Admin) -> dict:
    try:
        values = maintenance.validate(payload.model_dump())
    except maintenance.WindowError as exc:
        raise _422(exc) from None
    w = MaintenanceWindow(organization_id=principal.organization_id,
                          created_by_label=principal.label, **values)
    session.add(w)
    session.flush()
    _audit(session, request, principal, "events.maintenance_window.create", "maintenance_window",
           w.id, w.name, _mw_snapshot(w))
    session.commit()
    return maintenance.as_dict(w)


@router.patch("/maintenance-windows/{window_id}", summary="Change a maintenance window")
def patch_window(window_id: uuid.UUID, payload: EventsMaintenanceWindowPatch, request: Request,
                 session: TenantSession, principal: Admin) -> dict:
    w = _get_window(session, principal.organization_id, window_id)
    before = _mw_snapshot(w)
    merged = {**before, **payload.model_dump(exclude_unset=True)}
    try:
        values = maintenance.validate(merged)
    except maintenance.WindowError as exc:
        raise _422(exc) from None
    for k, v in values.items():
        setattr(w, k, v)
    session.flush()
    _audit(session, request, principal, "events.maintenance_window.update", "maintenance_window",
           w.id, w.name, audit.diff(before, _mw_snapshot(w)))
    session.commit()
    return maintenance.as_dict(w)


@router.delete("/maintenance-windows/{window_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Delete a maintenance window")
def delete_window(window_id: uuid.UUID, request: Request, session: TenantSession,
                  principal: Admin) -> Response:
    w = _get_window(session, principal.organization_id, window_id)
    _audit(session, request, principal, "events.maintenance_window.delete", "maintenance_window",
           w.id, w.name, _mw_snapshot(w))
    session.delete(w)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# settings
# ==========================================================================
class EventsSettingsPut(BaseModel):
    values: dict[str, Any]


def _settings_out(session, org_id: uuid.UUID) -> dict:  # noqa: ANN001
    return {"values": svc.get_settings(session, org_id, fresh=True),
            "limits": {"max_retention_days": events_settings().events_retention_days,
                       "store": get_store().name}}


@router.get("/settings", summary="Retention, RBA and query limits of this organization")
def get_event_settings(session: TenantSession, principal: Read) -> dict:
    return _settings_out(session, principal.organization_id)


@router.put("/settings", summary="Change retention, RBA and query limits")
def put_event_settings(payload: EventsSettingsPut, request: Request, session: TenantSession,
                       principal: Admin) -> dict:
    try:
        before, after = svc.put_settings(session, principal.organization_id, payload.values)
    except svc.EventsError as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "events.settings.update", "event_settings",
           principal.organization_id, None, audit.diff(before, after))
    session.commit()
    return _settings_out(session, principal.organization_id)


# ==========================================================================
# risk-based alerting
# ==========================================================================
class EventsRiskObservationWrite(BaseModel):
    entity_type: Literal["user", "host", "ip", "asset", "application", "service", "indicator",
                         "technique"]
    entity_value: str = Field(..., min_length=1, max_length=400)
    score: float = Field(..., gt=0, le=1000)
    reason: str = Field(..., min_length=1, max_length=2000)
    source_kind: str = "external"
    source_id: str = Field(..., min_length=1, max_length=200)
    technique_ids: list[str] = Field(default_factory=list, max_length=32)
    evidence: list[dict[str, Any]] = Field(default_factory=list, max_length=100)
    ts: dt.datetime | None = None


@router.get("/risk/entities", summary="Entity risk ranking")
def risk_entities(session: TenantSession, principal: Read,
                  entity_type: str | None = Query(None), q: str | None = Query(None, max_length=200),
                  above_threshold: bool = Query(False), limit: int = Query(50, ge=1, le=500)) -> dict:
    if entity_type and entity_type not in svc.ENTITY_TYPES:
        raise HTTPException(422, "unknown entity type")
    rows = rba.ranking(session, principal.organization_id, entity_type=entity_type, q=q,
                       limit=limit, above_only=above_threshold)
    return {"items": [rba.entity_as_dict(e) for e in rows]}


@router.get("/risk/entities/{entity_type}/{entity_value:path}",
            summary="One entity's risk with its contributions")
def risk_entity(entity_type: str, entity_value: str, session: TenantSession, principal: Read) -> dict:
    try:
        detail = rba.entity_detail(session, principal.organization_id, entity_type, entity_value)
    except rba.RbaError as exc:
        raise _422(exc) from None
    if detail is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no risk recorded for this entity")
    return detail


@router.get("/risk/observations", summary="Risk observations")
def risk_observations(session: TenantSession, principal: Read,
                      entity_type: str | None = Query(None), entity_value: str | None = Query(None),
                      source_kind: str | None = Query(None), limit: int = Query(100, ge=1, le=1000)
                      ) -> dict:
    try:
        rows = rba.observations(session, principal.organization_id, entity_type=entity_type,
                                entity_value=entity_value, source_kind=source_kind, limit=limit)
    except rba.RbaError as exc:
        raise _422(exc) from None
    return {"items": [rba.observation_as_dict(o) for o in rows]}


@router.post("/risk/observations", status_code=status.HTTP_201_CREATED,
             summary="Attribute risk to an entity")
def add_risk_observation(payload: EventsRiskObservationWrite, request: Request, session: TenantSession,
                         principal: Write) -> dict:
    try:
        obs = rba.add_observation(session, principal.organization_id, **payload.model_dump())
    except rba.RbaError as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "events.risk_observation.create", "risk_observation", obs.id,
           f"{obs.entity_type}:{obs.entity_value}",
           {"score": obs.score, "source_kind": obs.source_kind, "source_id": obs.source_id})
    session.commit()
    return rba.observation_as_dict(obs)


# ==========================================================================
# one event (last: the path parameter would shadow the fixed routes above)
# ==========================================================================
@router.get("/{event_id}", summary="One stored event with its normalized document")
def get_event(event_id: uuid.UUID, session: TenantSession, principal: Read,
              ts: dt.datetime | None = Query(None, description="the event's ts (prunes the scan)")
              ) -> dict:
    org = principal.organization_id
    row = get_store().get(session, org, event_id, ts)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such event")
    src_name = None
    if row.get("source_id"):
        src = session.get(EventSource, row["source_id"])
        src_name = src.name if src is not None and src.organization_id == org else None
    keys = ("id", "ts", "ingested_at", "dataset", "severity", "message", "source_id", "asset_id",
            "in_maintenance", "trusted_source", "event_count", "fingerprint", "doc", "raw")
    out = {k: jsonable(row.get(k)) for k in keys}
    out["source_name"] = src_name
    return out
