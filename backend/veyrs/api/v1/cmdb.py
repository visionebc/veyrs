"""Asset sources: importing an external inventory and comparing two of them.

The router is deliberately thin. Every rule that matters -- what is inert, what
a sync may write, what a comparative means -- lives in `services/cmdb.py`, so
there is one answer rather than one per entry point.

The `asset sources` tag is in `security.scope.REFUSED_TAGS`, next to
`integrations` and `engagements`: configuring where the estate's inventory
comes from, and comparing two whole inventories, are estate-wide acts. A
team-scoped identity is a triage identity, and a comparative narrowed to one
team's slice would look like a complete answer while covering a third of the
estate.
"""
from __future__ import annotations

import json
import re
import uuid
from typing import Annotated, Any

from fastapi import (
    APIRouter, Depends, File, HTTPException, Query, Response, UploadFile, status,
)
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import String, cast, func, or_, select
from starlette.concurrency import run_in_threadpool

from ...models import User
from ...models.cmdb import (
    AssetSource, AssetSourceRecord, AssetSourceRun, COMPARABLE_FIELDS, MatchStatus,
)
from ...security.deps import Principal, TenantSession, require
from ...security.secrets import encrypt
from ...services import audit, cmdb, net_guard, netbox_template
from .uploads import read_capped

router = APIRouter(prefix="/asset-sources", tags=["asset sources"])

#: How a field VEYRS has no column for is kept anyway: `extra.vmid`. This is
#: the only way to hold a NetBox custom field -- `vmid`, `pve_node`, `pve_tags`
#: exist in this NetBox and in nobody's published schema, and they are half the
#: reason to connect a CMDB at all.
#:
#: The `extra.` prefix is REQUIRED and that is the whole point. Accepting any
#: unknown target would mean a typo (`hostnmae` for `hostname`) is silently
#: filed under `extra` and the operator sees an import that runs cleanly and
#: reports no hostnames. Namespacing makes "I know VEYRS has no such field" an
#: explicit statement instead of the default outcome of getting it wrong.
EXTRA_TARGET_RE = re.compile(r"^extra\.[a-z][a-z0-9_]{0,49}$")

DEFAULT_MATCH_ORDER = ("external_id", "serial", "fqdn", "hostname", "ip", "name")

#: Which normalised field each match rung actually reads. Used to refuse an
#: `include_fields` that would make the ladder unreachable.
MATCH_RUNG_FIELDS = {
    "external_id": "external_id", "serial": "serial", "fqdn": "fqdn",
    "hostname": "hostname", "ip": "ip_addresses", "name": "name",
}

MAX_UPLOAD_BYTES = cmdb.MAX_UPLOAD_BYTES


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------
class AssetSourceWrite(BaseModel):
    slug: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=200)
    driver: str
    description: str | None = None
    base_url: str = ""
    is_enabled: bool = False
    verify_tls: bool = True
    collections: list[str] = Field(default_factory=list)
    record_path: str | None = None
    field_map: dict[str, str] = Field(default_factory=dict)
    value_maps: dict[str, dict[str, str]] = Field(default_factory=dict)
    #: Empty = every field, which is what a source that says nothing gets.
    include_fields: list[str] = Field(default_factory=list)
    match_order: list[str] = Field(
        default_factory=lambda: ["external_id", "serial", "fqdn", "hostname", "ip", "name"]
    )
    auto_promote: bool = False
    promote_creates_assets: bool = False
    priority: int = 100
    #: Hours between automatic syncs; 0 = only by hand. Ignored by `file`.
    sync_interval_hours: int = Field(default=24, ge=0, le=8760)
    #: Never echoed back by any response: there is no field for it in `Out`.
    credentials: dict[str, Any] | None = None


class AssetSourcePatch(BaseModel):
    name: str | None = None
    description: str | None = None
    base_url: str | None = None
    is_enabled: bool | None = None
    verify_tls: bool | None = None
    collections: list[str] | None = None
    record_path: str | None = None
    field_map: dict[str, str] | None = None
    value_maps: dict[str, dict[str, str]] | None = None
    include_fields: list[str] | None = None
    match_order: list[str] | None = None
    auto_promote: bool | None = None
    promote_creates_assets: bool | None = None
    priority: int | None = None
    sync_interval_hours: int = Field(default=24, ge=0, le=8760)
    credentials: dict[str, Any] | None = None


class AssetSourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    slug: str
    name: str
    driver: str
    description: str | None
    base_url: str | None
    is_enabled: bool
    verify_tls: bool
    collections: list
    record_path: str | None
    field_map: dict
    value_maps: dict
    include_fields: list
    match_order: list
    auto_promote: bool
    promote_creates_assets: bool
    priority: int
    sync_interval_hours: int
    #: When the schedule syncs it next; None = never (by hand only, disabled,
    #: inert, or an upload source). In the past = the tick has not run it yet.
    next_sync_at: Any = None
    last_sync_at: Any = None
    last_error: str | None = None
    credentials_set: bool = False
    #: NetBox only (0.66.0): the applied template, or None. With assets it is
    #: the whole field map: `field_map` and `include_fields` are then empty.
    netbox_template: dict | None = None
    #: (0.75.0) the saved team-matching rule, or None.
    team_match: dict | None = None
    #: True when nothing would happen if it ran (`services.cmdb.is_inert`).
    is_inert: bool = False
    #: SATOM only (0.131.0): the devices it reported last, to choose from.
    catalog: list[dict[str, Any]] | None = None
    catalog_at: str | None = None


class AssetSourcePreviewRequest(BaseModel):
    #: Narrowing to compute the record states with; omitted = the source own.
    include_fields: list[str] | None = None
    #: Only these sections (e.g. `dcim.devices`); omitted = the source own.
    collections: list[str] | None = None


class AssetSourceSyncRequest(BaseModel):
    #: Only these records (keys from a preview). Omitted = everything fetched.
    #: A partial run never marks anything absent.
    external_keys: list[str] | None = Field(default=None, max_length=cmdb.MAX_RECORDS)
    #: Fields to keep for THIS run; omitted = the source allowlist.
    include_fields: list[str] | None = None
    #: Also store `include_fields` as the source allowlist (importer:admin).
    save_include_fields: bool = False


class AssetSourceClearRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    #: Also soft-delete the assets this source created (asset:delete).
    delete_assets: bool = False
    #: The source slug, typed by the operator.
    confirm: str = Field(min_length=1, max_length=200)


class AssetSourceRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_id: uuid.UUID
    status: str
    trigger: str
    dry_run: bool
    filename: str | None
    size_bytes: int
    started_at: Any
    finished_at: Any = None
    records_seen: int
    records_created: int
    records_updated: int
    records_unchanged: int
    records_rejected: int
    assets_matched: int
    assets_unmatched: int
    assets_promoted: int
    assets_created: int
    records_absent: int
    reject_reasons: dict
    reject_samples: list
    error: str | None = None
    #: Who started it; None for the schedule.
    started_by: str | None = None


class RecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_id: uuid.UUID
    external_key: str
    identity_key: str | None
    asset_id: uuid.UUID | None
    match_status: str
    matched_by: str | None
    name: str | None
    hostname: str | None
    fqdn: str | None
    serial: str | None
    asset_type: str | None
    operating_system: str | None
    os_version: str | None
    environment: str | None
    criticality: str | None
    exposure: str | None
    data_classification: str | None
    location: str | None
    owner_label: str | None
    team_label: str | None
    status_label: str | None
    ip_addresses: list
    mac_addresses: list
    tags: list
    extra: dict
    is_absent: bool
    promoted_at: Any = None
    last_seen_at: Any = None


class RecordPatch(BaseModel):
    #: `ignored` takes a row out of every comparative and out of promotion --
    #: for the rack, the spare part, the decommissioned entry nobody cleaned
    #: up. It does not delete it: the next sync would recreate it, and the
    #: operator's judgement would be lost every night.
    match_status: str | None = None
    #: Link this record to an asset by hand when the ladder could not.
    asset_id: uuid.UUID | None = None


class PromoteRequest(BaseModel):
    record_ids: list[uuid.UUID] = Field(min_length=1)
    #: Create assets for records that matched nothing. Off by default: see
    #: `services.cmdb.promote_record`.
    create_assets: bool = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _out(source: AssetSource) -> AssetSourceOut:
    out = AssetSourceOut.model_validate(source)
    out.credentials_set = bool(source.credentials_enc)
    out.is_inert = cmdb.is_inert(source)
    out.next_sync_at = cmdb.next_sync_at(source)
    if source.driver == "satom":
        state = source.sync_state or {}
        out.catalog, out.catalog_at = state.get("catalog") or [], state.get("catalog_at")
    return out


def _source(session, principal: Principal, source_id: uuid.UUID) -> AssetSource:
    source = session.get(AssetSource, source_id)
    if source is None or source.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset source not found")
    return source


def _validate(payload: dict[str, Any], driver: str) -> None:
    if driver not in cmdb.ASSET_DRIVERS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            f"driver must be one of {sorted(cmdb.ASSET_DRIVERS)}")
    for key in payload.get("field_map") or {}:
        if key not in cmdb.KNOWN_FIELDS and not EXTRA_TARGET_RE.match(key):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"field_map targets {key!r}, which is not a VEYRS asset field. "
                f"To keep a field VEYRS has no column for (a NetBox custom "
                f"field, say), name it {'extra.' + key.lower()!r}. Known "
                f"fields: {list(cmdb.KNOWN_FIELDS)}",
            )
    # An enum field mapped to a value VEYRS does not have is refused HERE,
    # while somebody is looking at the form. The same mistake discovered at
    # sync time is a complaint on every row of a run that already happened.
    for target, mapping in (payload.get("value_maps") or {}).items():
        allowed = cmdb.ENUM_FIELDS.get(target)
        if not allowed:
            continue
        bad = sorted({v for v in mapping.values() if v not in allowed})
        if bad:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"value_maps[{target!r}] maps to {bad}, which {'are' if len(bad) > 1 else 'is'} "
                f"not {'values' if len(bad) > 1 else 'a value'} VEYRS accepts for {target}. "
                f"Allowed: {sorted(allowed)}",
            )
    include = payload.get("include_fields")
    if include:
        unknown = [f for f in include if f not in cmdb.KNOWN_FIELDS]
        if unknown:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"include_fields names {unknown}, which are not VEYRS asset "
                f"fields. Known fields: {list(cmdb.KNOWN_FIELDS)}")
        # A source that collects nothing the match ladder can read still
        # produces rows -- staged rows matching no asset, on every host, for
        # ever. That reads as "the CMDB disagrees with the estate" rather than
        # as a filter set too tight, so it is refused at the point of writing.
        rungs = payload.get("match_order") or list(DEFAULT_MATCH_ORDER)
        reachable = {MATCH_RUNG_FIELDS[r] for r in rungs if r in MATCH_RUNG_FIELDS}
        if not (reachable & set(include)):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"include_fields keeps none of the fields this source matches "
                f"on ({sorted(reachable)}), so every record would stage as "
                f"unmatched. Keep at least one, or shorten match_order.")
    for rung in payload.get("match_order") or []:
        if rung not in ("external_id", "serial", "fqdn", "hostname", "ip", "name"):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                f"unknown match_order rung {rung!r}")
    if driver == "netbox":
        unknown = [c for c in (payload.get("collections") or [])
                   if c not in cmdb.NETBOX_COLLECTIONS]
        if unknown:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"unknown NetBox collections {unknown}; expected any of "
                f"{sorted(cmdb.NETBOX_COLLECTIONS)}")
    if driver == "satom":
        bad = [c for c in (payload.get("collections") or [])
               if not cmdb.SATOM_SELECTION_RE.match(c)]
        if bad:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                f"not a SATOM device or ADOM: {bad[:5]}")


# ---------------------------------------------------------------------------
# Drivers and sources
# ---------------------------------------------------------------------------
@router.get("/drivers", summary="What kinds of asset source exist")
def list_drivers(
    principal: Annotated[Principal, Depends(require("importer:read"))],
) -> dict[str, Any]:
    return {
        "drivers": cmdb.describe_drivers(),
        "fields": list(cmdb.KNOWN_FIELDS),
        "comparable_fields": list(COMPARABLE_FIELDS),
        "notes": (
            "A sync writes staging rows and never writes to the asset "
            "register: promotion is a separate act, which is what makes two "
            "sources comparable at all. A source with no collections is "
            "inert, and a record a source stops reporting is marked absent -- "
            "an import never deletes an asset."
        ),
    }


@router.get("", response_model=list[AssetSourceOut], summary="List asset sources")
def list_sources(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:read"))],
) -> list[AssetSourceOut]:
    rows = session.execute(
        select(AssetSource)
        .where(AssetSource.organization_id == principal.organization_id)
        .order_by(AssetSource.priority, AssetSource.slug)
    ).scalars().all()
    return [_out(row) for row in rows]


@router.post("", response_model=AssetSourceOut, status_code=201,
             summary="Register an asset source")
def create_source(
    payload: AssetSourceWrite,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> AssetSourceOut:
    fields = payload.model_dump(exclude={"credentials"})
    if payload.driver == "satom":
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "the SATOM source appears by itself when SATOM reports its devices: "
                            "connect SATOM in Settings > Data intake > SATOM")
    if payload.driver == "netbox":
        # 0.68.0: no promotion step and no value translation for NetBox.
        fields.update(auto_promote=True, promote_creates_assets=True, value_maps={})
    _validate(fields, payload.driver)
    if payload.driver != "file" and not payload.base_url.strip():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "base_url is required for a source VEYRS fetches from")
    exists = session.execute(
        select(AssetSource).where(
            AssetSource.organization_id == principal.organization_id,
            AssetSource.slug == payload.slug)
    ).scalar_one_or_none()
    if exists is not None:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            f"asset source {payload.slug!r} already exists")

    source = AssetSource(
        organization_id=principal.organization_id,
        credentials_enc=encrypt(json.dumps(payload.credentials))
                        if payload.credentials else None,
        **fields,
    )
    session.add(source)
    session.flush()
    audit.record(session, action="cmdb.source.created", object_type="asset_source",
                 object_id=source.id, object_label=source.slug,
                 organization_id=principal.organization_id,
                 actor_id=principal.user_id, actor_label=principal.label,
                 changes={"driver": source.driver, "base_url": source.base_url,
                          "is_enabled": source.is_enabled,
                          "collections": source.collections,
                          "sync_interval_hours": source.sync_interval_hours,
                          "auto_promote": source.auto_promote})
    session.commit()
    return _out(source)


# --- static paths come before /{source_id} ---------------------------------
@router.get("/summary", summary="What each source holds")
def sources_summary(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
) -> dict[str, Any]:
    return cmdb.summary(session, principal.organization_id)


@router.get("/compare", summary="What two sources say about the same thing")
def compare_sources(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
    source_id: Annotated[list[uuid.UUID] | None, Query()] = None,
    mode: str = Query("conflicts", pattern="^(conflicts|gaps|all)$"),
    include_absent: bool = False,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    return cmdb.compare(
        session, principal.organization_id, source_ids=source_id, mode=mode,
        include_absent=include_absent, limit=limit, offset=offset,
    )


#: Columns the record search reads (0.64.0). The first five are identity; the
#: rest are what an operator narrowing a NetBox import actually types: a site,
#: a tenant, a platform, a status. The IP list is searched as its JSON text.
RECORD_SEARCH_COLUMNS = (
    "name", "hostname", "fqdn", "serial", "external_key", "location",
    "owner_label", "team_label", "operating_system", "status_label", "asset_type",
)
#: Facets of the staging area: the closest thing to the tree of the source that
#: survives normalisation (NetBox site, tenant, role-derived type, lifecycle).
RECORD_FACETS = ("location", "owner_label", "asset_type", "status_label")
FACET_LIMIT = 100
PROMOTE_BATCH_MAX = 500


def _record_conditions(
    principal: Principal,
    *,
    source_id: uuid.UUID | None = None,
    match_status: str | None = None,
    is_absent: bool | None = None,
    promoted: bool | None = None,
    q: str | None = None,
    location: str | None = None,
    owner_label: str | None = None,
    asset_type: str | None = None,
    status_label: str | None = None,
) -> list:
    conds = [AssetSourceRecord.organization_id == principal.organization_id]
    if source_id:
        conds.append(AssetSourceRecord.source_id == source_id)
    if match_status:
        conds.append(AssetSourceRecord.match_status == match_status)
    if is_absent is not None:
        conds.append(AssetSourceRecord.is_absent.is_(is_absent))
    if promoted is not None:
        conds.append(AssetSourceRecord.promoted_at.isnot(None) if promoted
                     else AssetSourceRecord.promoted_at.is_(None))
    for column, value in (("location", location), ("owner_label", owner_label),
                          ("asset_type", asset_type), ("status_label", status_label)):
        if value:
            conds.append(getattr(AssetSourceRecord, column) == value)
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        clauses = [getattr(AssetSourceRecord, c).ilike(like) for c in RECORD_SEARCH_COLUMNS]
        clauses.append(cast(AssetSourceRecord.ip_addresses, String).ilike(like))
        conds.append(or_(*clauses))
    return conds


@router.get("/records", response_model=list[RecordOut], summary="Staged records")
def list_records(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
    source_id: uuid.UUID | None = None,
    match_status: str | None = None,
    is_absent: bool | None = None,
    promoted: bool | None = None,
    q: str | None = None,
    location: str | None = None,
    owner_label: str | None = None,
    asset_type: str | None = None,
    status_label: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> list[AssetSourceRecord]:
    conds = _record_conditions(
        principal, source_id=source_id, match_status=match_status, is_absent=is_absent,
        promoted=promoted, q=q, location=location, owner_label=owner_label,
        asset_type=asset_type, status_label=status_label)
    query = (select(AssetSourceRecord).where(*conds)
             .order_by(AssetSourceRecord.name, AssetSourceRecord.id)
             .limit(limit).offset(offset))
    return list(session.execute(query).scalars().all())


@router.get("/records/facets",
            summary="How many staged records match, by site, tenant, type and status")
def record_facets(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
    source_id: uuid.UUID | None = None,
    match_status: str | None = None,
    is_absent: bool | None = None,
    promoted: bool | None = None,
    q: str | None = None,
    location: str | None = None,
    owner_label: str | None = None,
    asset_type: str | None = None,
    status_label: str | None = None,
) -> dict[str, Any]:
    # The records list returns a plain array with no total; this is the total,
    # and the drill-down the console builds its filter from. Every number is
    # computed on the filtered set, so picking a site narrows the tenants.
    conds = _record_conditions(
        principal, source_id=source_id, match_status=match_status, is_absent=is_absent,
        promoted=promoted, q=q, location=location, owner_label=owner_label,
        asset_type=asset_type, status_label=status_label)
    R = AssetSourceRecord
    eligible = ((R.promoted_at.is_(None)) & (R.match_status != MatchStatus.IGNORED.value)
                & R.is_absent.is_(False))
    totals = session.execute(
        select(
            func.count(),
            func.count().filter(R.promoted_at.isnot(None)),
            func.count().filter(eligible),
            func.count().filter(R.match_status == MatchStatus.MATCHED.value),
            func.count().filter(R.match_status == MatchStatus.UNMATCHED.value),
            func.count().filter(R.match_status == MatchStatus.IGNORED.value),
            func.count().filter(R.is_absent.is_(True)),
        ).select_from(R).where(*conds)
    ).one()
    facets: dict[str, Any] = {}
    for column in RECORD_FACETS:
        col = getattr(R, column)
        present = [*conds, col.isnot(None), col != ""]
        rows = session.execute(
            select(col, func.count()).where(*present)
            .group_by(col).order_by(func.count().desc(), col).limit(FACET_LIMIT)
        ).all()
        distinct = session.execute(
            select(func.count(func.distinct(col))).where(*present)).scalar_one()
        facets[column] = {
            "values": [{"value": v, "count": n} for v, n in rows],
            "distinct": distinct,
        }
    return {
        "total": totals[0], "promoted": totals[1], "promotable": totals[2],
        "matched": totals[3], "unmatched": totals[4], "ignored": totals[5],
        "absent": totals[6], "facets": facets, "facet_limit": FACET_LIMIT,
    }


@router.patch("/records/{record_id}", response_model=RecordOut,
              summary="Ignore a record, or link it to an asset by hand")
def patch_record(
    record_id: uuid.UUID,
    payload: RecordPatch,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> AssetSourceRecord:
    row = session.get(AssetSourceRecord, record_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "record not found")
    fields = payload.model_dump(exclude_unset=True)
    if "match_status" in fields:
        allowed = {m.value for m in MatchStatus}
        if fields["match_status"] not in allowed:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                f"match_status must be one of {sorted(allowed)}")
        row.match_status = fields["match_status"]
    if "asset_id" in fields:
        from ...models import Asset

        if fields["asset_id"] is None:
            row.asset_id = None
            row.matched_by = None
            if row.match_status != MatchStatus.IGNORED.value:
                row.match_status = MatchStatus.UNMATCHED.value
        else:
            asset = session.get(Asset, fields["asset_id"])
            if asset is None or asset.organization_id != principal.organization_id:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "asset not found")
            row.asset_id = asset.id
            row.matched_by = "manual"
            row.match_status = MatchStatus.MATCHED.value
    audit.record(session, action="cmdb.record.updated",
                 object_type="asset_source_record", object_id=row.id,
                 object_label=row.external_key,
                 organization_id=principal.organization_id,
                 actor_id=principal.user_id, actor_label=principal.label,
                 changes={k: str(v) for k, v in fields.items()})
    session.commit()
    return row


@router.post("/promote", summary="Copy staged records into the asset register")
def promote_records(
    payload: PromoteRequest,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> dict[str, Any]:
    result = cmdb.promote(
        session, principal.organization_id, payload.record_ids,
        actor_id=principal.user_id, create_assets=payload.create_assets,
    )
    session.commit()
    return result


# --- one source ------------------------------------------------------------
class NetBoxBrowseRequest(BaseModel):
    """What the console's NetBox explorer asks for (0.68.0). Works BEFORE the
    source exists: the connection typed in the form is used, and what was not
    typed is taken from the saved source (`source_id`)."""

    source_id: uuid.UUID | None = None
    base_url: str | None = None
    verify_tls: bool | None = None
    #: `{"token": ...}` or `{"username": ..., "password": ...}`; never stored.
    credentials: dict[str, Any] | None = None
    path: str = ""
    filter: str = ""
    limit: int = Field(10, ge=1, le=200)


@router.post("/netbox-browse",
             summary="Browse the NetBox API with a connection: apps, lists, sample records, fields")
def netbox_browse(
    payload: NetBoxBrowseRequest,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> dict[str, Any]:
    source = None
    if payload.source_id is not None:
        source = _source(session, principal, payload.source_id)
        if source.driver != "netbox":
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "not a NetBox source")
    typed = {k: v for k, v in (payload.credentials or {}).items()
             if k in ("token", "username", "password") and isinstance(v, str) and v.strip()}
    try:
        stored = cmdb.credentials_of(source) if source is not None and not typed else {}
    except cmdb.CmdbError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    base_url = (payload.base_url or "").strip() or (source.base_url if source else "") or ""
    if not base_url:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "type the NetBox base URL first")
    verify_tls = (payload.verify_tls if payload.verify_tls is not None
                  else (source.verify_tls if source else True))
    if source is not None:
        net_guard.keep_credential(stored, None, [source.base_url], [base_url],
                                  verify=(source.verify_tls, verify_tls))
    spec = cmdb.SourceSpec(
        driver="netbox", base_url=base_url, credentials=typed or stored, collections=[],
        field_map={}, value_maps={}, verify_tls=verify_tls)
    try:
        return cmdb.netbox_browse(spec, payload.path, payload.filter, payload.limit)
    except cmdb.CmdbError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc


@router.get("/{source_id}", response_model=AssetSourceOut, summary="One asset source")
def read_source(
    source_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:read"))],
) -> AssetSourceOut:
    return _out(_source(session, principal, source_id))


@router.patch("/{source_id}", response_model=AssetSourceOut, summary="Update a source")
def update_source(
    source_id: uuid.UUID,
    payload: AssetSourcePatch,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> AssetSourceOut:
    source = _source(session, principal, source_id)
    fields = payload.model_dump(exclude_unset=True)
    credentials = fields.pop("credentials", None)
    if source.driver in ("netbox", "satom"):
        fields.update(auto_promote=True, promote_creates_assets=True, value_maps={})
    _validate({**{"field_map": source.field_map, "match_order": source.match_order,
                  "collections": source.collections}, **fields}, source.driver)
    net_guard.keep_credential(source.credentials_enc, credentials is not None,
                              [source.base_url], [fields.get("base_url", source.base_url)],
                              verify=(source.verify_tls, fields.get("verify_tls", source.verify_tls)))
    for field, value in fields.items():
        setattr(source, field, value)
    # Validated against the RESULTING row, as the scanner connectors are:
    # enabling in one request and clearing the base URL in the next would
    # otherwise slip past a check that only reads what changed.
    if source.driver not in ("file", "satom") and source.is_enabled and not (source.base_url or "").strip():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "an enabled fetching source needs a base URL")
    if credentials is not None:
        source.credentials_enc = (encrypt(json.dumps(credentials))
                                  if credentials else None)
    session.flush()
    audit.record(session, action="cmdb.source.updated", object_type="asset_source",
                 object_id=source.id, object_label=source.slug,
                 organization_id=principal.organization_id,
                 actor_id=principal.user_id, actor_label=principal.label,
                 changes={**{k: str(v) for k, v in fields.items()},
                          "credentials": "rotated" if credentials is not None else None})
    session.commit()
    return _out(source)


@router.delete("/{source_id}", status_code=204, response_model=None,
               response_class=Response, summary="Delete a source and its staging rows")
def delete_source(
    source_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> Response:
    source = _source(session, principal, source_id)
    audit.record(session, action="cmdb.source.deleted", object_type="asset_source",
                 object_id=source.id, object_label=source.slug,
                 organization_id=principal.organization_id,
                 actor_id=principal.user_id, actor_label=principal.label,
                 changes={"driver": source.driver})
    # Assets that were promoted from it are NOT touched. Removing a source is a
    # statement about a feed, not about the estate it described.
    session.delete(source)
    session.commit()
    return Response(status_code=204)


@router.get("/{source_id}/clear", summary="What clearing a source would remove")
def clear_preview(
    source_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> dict[str, int]:
    return cmdb.clear_summary(session, _source(session, principal, source_id))


@router.post("/{source_id}/clear", summary="Empty a source and keep its configuration")
def clear_source(
    source_id: uuid.UUID,
    payload: AssetSourceClearRequest,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> dict[str, int]:
    """Remove its staged records and run history; optionally soft-delete the
    assets it created that no other source describes (0.62.0)."""
    source = _source(session, principal, source_id)
    if payload.confirm.strip() != source.slug:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            f"type the source slug ({source.slug}) to confirm")
    if payload.delete_assets and not principal.can("asset:delete"):
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "deleting the assets a source created needs asset:delete")
    out = cmdb.clear(session, source, delete_assets=payload.delete_assets,
                     actor_id=principal.user_id, actor_label=principal.label)
    session.commit()
    return out


class PromoteBatchRequest(BaseModel):
    #: Create assets for records that matched nothing (see `promote_record`).
    create_assets: bool = False
    #: Cursor: promote records whose id sorts after this one. The console
    #: passes back `next_after`; declined records are stepped over, not retried.
    after_id: uuid.UUID | None = None
    limit: int = Field(PROMOTE_BATCH_MAX, ge=1, le=PROMOTE_BATCH_MAX)
    match_status: str | None = None
    q: str | None = None
    location: str | None = None
    owner_label: str | None = None
    asset_type: str | None = None
    status_label: str | None = None


@router.post("/{source_id}/promote-batch",
             summary="Promote the next batch of staged records that match a filter")
def promote_batch(
    source_id: uuid.UUID,
    payload: PromoteBatchRequest,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> dict[str, Any]:
    # 0.64.0: a NetBox stages tens of thousands of records and `/promote` takes
    # explicit ids. This promotes at most `limit` per call, ordered by id, so
    # the console can walk a whole filter in small requests with a progress
    # bar, and an interrupted walk resumes where it stopped (promoted rows
    # leave the set; the cursor steps over declined ones).
    source = _source(session, principal, source_id)
    conds = _record_conditions(
        principal, source_id=source.id, match_status=payload.match_status,
        promoted=False, q=payload.q, location=payload.location,
        owner_label=payload.owner_label, asset_type=payload.asset_type,
        status_label=payload.status_label)
    conds += [AssetSourceRecord.match_status != MatchStatus.IGNORED.value,
              AssetSourceRecord.is_absent.is_(False)]
    page = list(conds)
    if payload.after_id is not None:
        page.append(AssetSourceRecord.id > payload.after_id)
    ids = list(session.execute(
        select(AssetSourceRecord.id).where(*page)
        .order_by(AssetSourceRecord.id).limit(payload.limit)).scalars())
    result = (cmdb.promote(session, principal.organization_id, ids,
                           actor_id=principal.user_id, create_assets=payload.create_assets)
              if ids else {"promoted": 0, "created": 0, "declined": 0, "requested": 0})
    session.commit()
    last = ids[-1] if ids else None
    remaining = 0
    if last is not None:
        remaining = session.execute(
            select(func.count()).select_from(AssetSourceRecord)
            .where(*conds, AssetSourceRecord.id > last)).scalar_one()
    return {**result, "next_after": str(last) if last else None,
            "remaining": remaining, "done": last is None or remaining == 0}


@router.post("/{source_id}/test", summary="Reach the source, write nothing")
def test_source(
    source_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> dict[str, Any]:
    source = _source(session, principal, source_id)
    try:
        return cmdb.test_connection(source)
    except cmdb.CmdbError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc


class NetBoxTemplateRequest(BaseModel):
    #: The template document, `kind` = veyrs.netbox-template/1.
    template: dict[str, Any]


def _netbox_source(session, principal: Principal, source_id: uuid.UUID) -> AssetSource:
    source = _source(session, principal, source_id)
    if source.driver != "netbox":
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "a NetBox template applies to a NetBox source only")
    return source


@router.get("/{source_id}/netbox-template", summary="The NetBox template of a source, as a file")
def get_netbox_template(
    source_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> dict[str, Any]:
    source = _netbox_source(session, principal, source_id)
    return {"applied": source.netbox_template is not None,
            "template": netbox_template.export(source)}


@router.post("/{source_id}/netbox-template/plan",
             summary="What applying a NetBox template would change; writes nothing")
def plan_netbox_template(
    source_id: uuid.UUID,
    payload: NetBoxTemplateRequest,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> dict[str, Any]:
    source = _netbox_source(session, principal, source_id)
    try:
        return netbox_template.plan(session, source, payload.template)
    except netbox_template.TemplateInvalid as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc


@router.put("/{source_id}/netbox-template", summary="Apply a NetBox template to a source")
def apply_netbox_template(
    source_id: uuid.UUID,
    payload: NetBoxTemplateRequest,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> dict[str, Any]:
    source = _netbox_source(session, principal, source_id)
    try:
        outcome = netbox_template.apply(session, source, payload.template,
                                        actor_id=principal.user_id,
                                        actor_label=principal.label or "unknown")
    except netbox_template.TemplateInvalid as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    session.commit()
    return {**outcome, "source": _out(source).model_dump(mode="json")}


@router.delete("/{source_id}/netbox-template", status_code=204, response_model=None,
               response_class=Response, summary="Remove the NetBox template of a source")
def remove_netbox_template(
    source_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:admin"))],
) -> Response:
    source = _netbox_source(session, principal, source_id)
    netbox_template.remove(session, source, actor_id=principal.user_id,
                           actor_label=principal.label or "unknown")
    session.commit()
    return Response(status_code=204)


@router.post("/{source_id}/preview", summary="What a sync would stage, record by record")
def preview_source(
    source_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:write"))],
    payload: AssetSourcePreviewRequest | None = None,
) -> dict[str, Any]:
    source = _source(session, principal, source_id)
    include = payload.include_fields if payload else None
    if include:
        _validate({"include_fields": include, "match_order": source.match_order},
                  source.driver)
    try:
        return cmdb.preview(session, source, include_fields=include,
                            collections=payload.collections if payload else None)
    except cmdb.CmdbError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc


@router.post("/{source_id}/sync", response_model=AssetSourceRunOut,
             summary="Read the source into staging")
def sync_source(
    source_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:write"))],
    dry_run: bool = False,
    payload: AssetSourceSyncRequest | None = None,
) -> AssetSourceRun:
    source = _source(session, principal, source_id)
    if source.driver == "file":
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "this source is fed by upload; POST the export to "
            f"/asset-sources/{source_id}/upload",
        )
    payload = payload or AssetSourceSyncRequest()
    if payload.external_keys is not None and not payload.external_keys:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "no record selected: there is nothing to import")
    if payload.include_fields:
        _validate({"include_fields": payload.include_fields,
                   "match_order": source.match_order}, source.driver)
    if payload.save_include_fields:
        if payload.include_fields is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                "save_include_fields needs include_fields")
        if not principal.can("importer:admin"):
            raise HTTPException(status.HTTP_403_FORBIDDEN,
                                "saving the fields a source collects needs importer:admin")
        if list(source.include_fields or []) != payload.include_fields:
            source.include_fields = list(payload.include_fields)
            audit.record(session, action="cmdb.source.updated", object_type="asset_source",
                         object_id=source.id, object_label=source.slug,
                         organization_id=principal.organization_id,
                         actor_id=principal.user_id, actor_label=principal.label,
                         changes={"include_fields": str(payload.include_fields)})
    try:
        run = cmdb.sync(session, source, actor_id=principal.user_id, dry_run=dry_run,
                        only_keys=payload.external_keys,
                        include_fields=payload.include_fields)
    except cmdb.CmdbError as exc:
        session.commit()   # keep the failure recorded on the source
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    session.commit()
    return run


@router.post("/{source_id}/upload", response_model=AssetSourceRunOut,
             summary="Upload a CMDB export into staging")
async def upload_export(
    source_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:write"))],
    file: Annotated[UploadFile, File()],
    dry_run: bool = False,
    mark_absent: bool = False,
) -> AssetSourceRunOut:
    blob = await read_capped(
        file, MAX_UPLOAD_BYTES,
        detail=f"export exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB")

    def _work() -> AssetSourceRunOut:
        source = _source(session, principal, source_id)
        if not blob:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "the export is empty")
        try:
            run = cmdb.sync(session, source, blob=blob, filename=file.filename,
                            actor_id=principal.user_id, dry_run=dry_run,
                            mark_absent=mark_absent, trigger="upload")
        except cmdb.CmdbError as exc:
            session.commit()
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
        session.commit()
        return AssetSourceRunOut.model_validate(run)

    return await run_in_threadpool(_work)


@router.get("/{source_id}/runs", response_model=list[AssetSourceRunOut],
            summary="This source's import history")
def list_runs(
    source_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("importer:read"))],
    limit: int = Query(25, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> list[AssetSourceRunOut]:
    _source(session, principal, source_id)
    rows = session.execute(
        select(AssetSourceRun, User.full_name, User.email)
        .outerjoin(User, User.id == AssetSourceRun.started_by_id)
        .where(AssetSourceRun.organization_id == principal.organization_id,
               AssetSourceRun.source_id == source_id)
        .order_by(AssetSourceRun.started_at.desc(), AssetSourceRun.id)
        .limit(limit).offset(offset)
    ).all()
    return [AssetSourceRunOut.model_validate(run).model_copy(update={"started_by": name or email})
            for run, name, email in rows]
