"""Asset inventory API (spec sections 7 and 8).

Assets are where business context enters the risk equation: criticality, data
classification, internet exposure, environment and owning team. Everything the
risk engine multiplies CVSS by comes from these rows, which is why creating an
asset without them is allowed but visibly defaulted rather than silently null.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import Response, APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import case, func, select

from ...engines.risk import control_catalogue
from ...models.assets import (
    CLASSIFICATION_WEIGHT, CRITICALITY_WEIGHT, EXPOSURE_WEIGHT, AssetGroup, AssetType, Criticality, DataClassification,
    Environment, Exposure,
)
from ...models import (
    Asset, AssetProduct, BusinessService, Finding, OPEN_STATES, Organization, Product, Vendor,
)
from ...models.cmdb import AssetSource, AssetSourceRecord
from ...security import scope as team_scope
from ...security.deps import CurrentPrincipal, Principal, TenantSession, audit_actor as _actor, require
from ...services import (
    audit, correlation, intelligence, inventory, search, synced_fields, teams as teams_service,
)
from ...services.versions import version_key
from .schemas import Page
from .vuln_schemas import (
    AssetBulkAssign, AssetCreate, AssetDetail, AssetOut, AssetProductIn, AssetProductOut,
    AssetUpdate, BusinessServiceCreate, BusinessServiceOut, InventoryBulkIn, InventoryImportIn,
)

router = APIRouter(prefix="/assets", tags=["assets"])


def _get_asset(session, organization_id: uuid.UUID, asset_id: uuid.UUID,
               scope: team_scope.TeamScope = team_scope.UNRESTRICTED) -> Asset:
    """Fetch one asset, or 404.

    Out of scope answers 404 rather than 403: a 403 confirms the row exists,
    which is exactly the fact a segregated tenant is not supposed to learn.
    Every single-asset path (read, update, delete, products, inventory) funnels
    through here, so the check cannot be forgotten on one of them.
    """
    asset = session.get(Asset, asset_id)
    if asset is None or asset.organization_id != organization_id or asset.deleted_at is not None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset not found")
    if not team_scope.asset_visible(asset, scope):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset not found")
    return asset


def _label(session, rows: list[AssetOut]) -> list[AssetOut]:
    """Fill team/owner/department names with one batched lookup per page.

    Done after serialisation rather than as a join so the ownership filters and
    the ordering keep the query plan they had; a page is at most 200 rows, so
    this is three `IN` lookups over a handful of ids.
    """
    names = teams_service.resolve_names(
        session,
        team_ids=[r.team_id for r in rows],
        user_ids=[r.owner_id for r in rows],
        department_ids=[r.department_id for r in rows],
    )
    for row in rows:
        row.team_name = names["teams"].get(row.team_id)
        row.owner_name = names["users"].get(row.owner_id)
        row.department_name = names["departments"].get(row.department_id)
    return rows


def _install_products(session, asset: Asset, products: list[AssetProductIn]) -> int:
    added = 0
    for spec in products:
        product = intelligence.upsert_product(session, spec.vendor, spec.product)
        existing = session.execute(
            select(AssetProduct).where(
                AssetProduct.organization_id == asset.organization_id,
                AssetProduct.asset_id == asset.id,
                AssetProduct.product_id == product.id,
            )
        ).scalars().first()
        now = dt.datetime.now(dt.timezone.utc)
        if existing is None:
            session.add(AssetProduct(
                organization_id=asset.organization_id, asset_id=asset.id,
                product_id=product.id, version=spec.version,
                version_key=version_key(spec.version), install_path=spec.install_path,
                detected_by=spec.detected_by, last_seen_at=now,
            ))
            added += 1
        else:
            if existing.version != spec.version:
                from ...services import attribution

                attribution.note_inventory_change(
                    session, existing, old_version=existing.version,
                    new_version=spec.version, detected_by=spec.detected_by,
                    source={"kind": "asset_api"},
                )
            existing.version = spec.version
            existing.version_key = version_key(spec.version)
            existing.install_path = spec.install_path or existing.install_path
            existing.detected_by = spec.detected_by
            existing.last_seen_at = now
        if spec.version:
            intelligence.upsert_product_version(session, product, spec.version)
    session.flush()
    return added


# --------------------------------------------------------------------------
# Business services
# --------------------------------------------------------------------------


@router.post("/services", response_model=BusinessServiceOut,
             status_code=status.HTTP_201_CREATED, summary="Create a business service")
def create_service(
    payload: BusinessServiceCreate,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> BusinessServiceOut:
    row = BusinessService(organization_id=principal.organization_id, **payload.model_dump())
    session.add(row)
    session.commit()
    session.refresh(row)
    return BusinessServiceOut.model_validate(row)


@router.get("/services", response_model=Page[BusinessServiceOut],
            summary="List business services")
def list_services(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
) -> Page[BusinessServiceOut]:
    stmt = select(BusinessService).where(
        BusinessService.organization_id == principal.organization_id
    )
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(
        stmt.order_by(BusinessService.name).offset((page - 1) * size).limit(size)
    ).scalars().all()
    return Page.of([BusinessServiceOut.model_validate(r) for r in rows], total, page, size)


# --------------------------------------------------------------------------
# Asset groups (0.93.0): the table existed with no writer, so an engagement's
# `asset_group_id` could only ever name a missing row. A group is a saved
# selection (criteria), like a saved view: nothing is copied into it.
# --------------------------------------------------------------------------

#: criteria key -> the enum its values must belong to (None: free strings).
GROUP_CRITERIA = {"asset_type": AssetType, "criticality": Criticality,
                  "data_classification": DataClassification, "exposure": Exposure,
                  "environment": Environment, "tags": None}


class AssetGroupWrite(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    #: {"exposure": ["internet"], "tags": ["pci"]}: each key a list of values.
    criteria: dict[str, list[str]] = Field(default_factory=dict)

    @field_validator("criteria")
    @classmethod
    def _criteria(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        unknown = sorted(set(value) - set(GROUP_CRITERIA))
        if unknown:
            raise ValueError(f"unknown criteria {unknown}; known: {sorted(GROUP_CRITERIA)}")
        for key, values in value.items():
            enum_cls = GROUP_CRITERIA[key]
            if enum_cls is not None:
                bad = sorted(set(values) - {m.value for m in enum_cls})
                if bad:
                    raise ValueError(f"criteria.{key}: unknown values {bad}")
        return value


class AssetGroupOut(AssetGroupWrite):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    criteria: dict[str, Any]
    created_at: dt.datetime


def _group(session, principal: Principal, group_id: uuid.UUID) -> AssetGroup:
    row = session.get(AssetGroup, group_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset group not found")
    return row


@router.get("/groups", response_model=list[AssetGroupOut], summary="Asset groups")
def list_groups(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
) -> list[AssetGroupOut]:
    rows = session.execute(select(AssetGroup).where(
        AssetGroup.organization_id == principal.organization_id).order_by(AssetGroup.name)
    ).scalars().all()
    return [AssetGroupOut.model_validate(r) for r in rows]


@router.post("/groups", response_model=AssetGroupOut, status_code=status.HTTP_201_CREATED,
             summary="Create an asset group")
def create_group(
    payload: AssetGroupWrite,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:admin"))],
) -> AssetGroupOut:
    team_scope.refuse_if_restricted(principal.scope, "asset groups are organization-wide")
    if session.execute(select(AssetGroup.id).where(
            AssetGroup.organization_id == principal.organization_id,
            AssetGroup.name == payload.name)).first() is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "an asset group with this name exists")
    row = AssetGroup(organization_id=principal.organization_id, **payload.model_dump())
    session.add(row)
    session.flush()
    audit.record(session, action="asset_group.create", object_type="asset_group",
                 object_id=str(row.id), object_label=row.name,
                 changes={"criteria": row.criteria}, **_actor(request, principal))
    session.commit()
    session.refresh(row)
    return AssetGroupOut.model_validate(row)


@router.put("/groups/{group_id}", response_model=AssetGroupOut, summary="Replace an asset group")
def update_group(
    group_id: uuid.UUID,
    payload: AssetGroupWrite,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:admin"))],
) -> AssetGroupOut:
    team_scope.refuse_if_restricted(principal.scope, "asset groups are organization-wide")
    row = _group(session, principal, group_id)
    if payload.name != row.name and session.execute(select(AssetGroup.id).where(
            AssetGroup.organization_id == principal.organization_id,
            AssetGroup.name == payload.name)).first() is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "an asset group with this name exists")
    before = {"name": row.name, "criteria": row.criteria}
    for key, value in payload.model_dump().items():
        setattr(row, key, value)
    audit.record(session, action="asset_group.update", object_type="asset_group",
                 object_id=str(row.id), object_label=row.name,
                 changes=audit.diff(before, {"name": row.name, "criteria": row.criteria}),
                 **_actor(request, principal))
    session.commit()
    session.refresh(row)
    return AssetGroupOut.model_validate(row)


@router.delete("/groups/{group_id}", status_code=204, response_model=None,
               response_class=Response, summary="Delete an asset group")
def delete_group(
    group_id: uuid.UUID,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:admin"))],
) -> Response:
    """Engagements that named the group keep running; their `asset_group_id`
    is cleared by the foreign key (ON DELETE SET NULL)."""
    team_scope.refuse_if_restricted(principal.scope, "asset groups are organization-wide")
    row = _group(session, principal, group_id)
    audit.record(session, action="asset_group.delete", object_type="asset_group",
                 object_id=str(row.id), object_label=row.name, **_actor(request, principal))
    session.delete(row)
    session.commit()
    return Response(status_code=204)


# --------------------------------------------------------------------------
# Asset catalog (0.97.0, owner request): the vocabulary the asset editor
# offers. Classification and exposure stay the four built-in tiers: each one
# is a weight in the risk engine and `exposure == "internet"` drives the KEV
# floor and every internet-facing count, so a free-form value would score
# silently at a fallback. What the tenant writes is what each tier MEANS here,
# plus the tags people may pick from. Stored in organizations.settings.
# --------------------------------------------------------------------------

CATALOG_KEY = "asset_catalog"


class CatalogTag(BaseModel):
    value: str = Field(min_length=1, max_length=60)
    description: str | None = Field(default=None, max_length=300)


class AssetCatalogWrite(BaseModel):
    #: tier -> what it means in this organization
    data_classification: dict[str, str] = Field(default_factory=dict)
    exposure: dict[str, str] = Field(default_factory=dict)
    tags: list[CatalogTag] = Field(default_factory=list)

    @field_validator("data_classification", "exposure")
    @classmethod
    def _tiers(cls, value: dict[str, str], info) -> dict[str, str]:
        enum_cls = DataClassification if info.field_name == "data_classification" else Exposure
        bad = sorted(set(value) - {m.value for m in enum_cls})
        if bad:
            raise ValueError(f"unknown {info.field_name} values {bad}; the tiers are fixed risk weights")
        if any(len(v) > 300 for v in value.values()):
            raise ValueError("a description is at most 300 characters")
        return {k: v.strip() for k, v in value.items() if v.strip()}

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: list[CatalogTag]) -> list[CatalogTag]:
        seen: set[str] = set()
        out = []
        for tag in value:
            tag.value = tag.value.strip()
            if tag.value and tag.value.lower() not in seen:
                seen.add(tag.value.lower())
                out.append(tag)
        return out


#: (0.97.3, owner request) What each tier means when the tenant has not
#: written its own: a definition and an example, shown next to the choice.
DEFAULT_TIER_NOTES: dict[str, dict[str, tuple[str, str]]] = {
    # tier: (definition, examples) -- 0.98.1: the examples are their own field,
    # shown behind an (i) in the console.
    "data_classification": {
        "restricted": ("Disclosure causes severe legal, financial or safety harm; named people only.",
                       "Cardholder data, health records, passwords, private keys."),
        "confidential": ("For specific teams; disclosure harms the business or its customers.",
                         "Customer contracts, payroll, unreleased financials, source code."),
        "internal": ("For staff only; disclosure causes limited harm.",
                     "Intranet pages, internal procedures, ticket history."),
        "public": ("Approved for anyone; disclosure causes no harm.",
                   "Public website, product brochures, published documentation."),
    },
    "exposure": {
        "internet": ("Reachable from the Internet without a VPN.",
                     "Public web server, VPN gateway, mail server, published API."),
        "partner": ("Reachable by named third parties over a dedicated link, not the open Internet.",
                    "B2B VPN endpoint, supplier EDI server, host managed by an MSP."),
        "internal": ("Reachable only from the corporate network.",
                     "File server, internal ERP, domain controller."),
        "isolated": ("No routine network path from users or the Internet.",
                     "Air-gapped backup, OT cell behind a data diode, lab host on its own VLAN."),
    },
}


def _catalog(org: Organization | None) -> dict[str, Any]:
    stored = ((org.settings or {}) if org is not None else {}).get(CATALOG_KEY) or {}
    cls_notes = stored.get("data_classification") or {}
    exp_notes = stored.get("exposure") or {}
    return {
        "data_classification": [
            {"value": m.value, "weight": CLASSIFICATION_WEIGHT[m.value],
             "description": cls_notes.get(m.value) or DEFAULT_TIER_NOTES["data_classification"][m.value][0],
             "example": DEFAULT_TIER_NOTES["data_classification"][m.value][1]}
            for m in DataClassification],
        "exposure": [
            {"value": m.value, "weight": EXPOSURE_WEIGHT[m.value],
             "internet_facing": m is Exposure.INTERNET,
             "description": exp_notes.get(m.value) or DEFAULT_TIER_NOTES["exposure"][m.value][0],
             "example": DEFAULT_TIER_NOTES["exposure"][m.value][1]}
            for m in Exposure],
        "compensating_controls": control_catalogue(),
        "tags": list(stored.get("tags") or []),
    }


@router.get("/catalog", summary="What the asset editor offers: tiers, controls, tags")
def get_catalog(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
) -> dict[str, Any]:
    return _catalog(session.get(Organization, principal.organization_id))


@router.put("/catalog", summary="Describe the tiers and set the tag list")
def put_catalog(
    payload: AssetCatalogWrite,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("settings:write"))],
) -> dict[str, Any]:
    org = session.get(Organization, principal.organization_id)
    before = ((org.settings or {}).get(CATALOG_KEY)) or {}
    block = payload.model_dump()
    # Reassign: SQLAlchemy does not track in-place JSONB edits.
    org.settings = {**(org.settings or {}), CATALOG_KEY: block}
    audit.record(session, action="asset.catalog.update", object_type="organization",
                 object_id=str(org.id), **_actor(request, principal),
                 changes=audit.diff({"catalog": before}, {"catalog": block}))
    session.commit()
    return _catalog(org)


# --------------------------------------------------------------------------
# Assets
# --------------------------------------------------------------------------


@router.post("", response_model=AssetDetail, status_code=status.HTTP_201_CREATED,
             summary="Create an asset")
def create_asset(
    payload: AssetCreate,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> AssetDetail:
    data = payload.model_dump(exclude={"products"})
    _check_refs(session, principal, data)
    now = dt.datetime.now(dt.timezone.utc)
    asset = Asset(
        organization_id=principal.organization_id,
        first_seen_at=now, last_seen_at=now, **data,
    )
    session.add(asset)
    session.flush()
    _install_products(session, asset, payload.products)

    # A newly-inventoried asset is correlated immediately: waiting for the next
    # feed cycle would leave a known-vulnerable host invisible for up to a day.
    correlation.correlate_asset(session, principal.organization_id, asset)

    audit.record(session, action="asset.create", object_type="asset",
                 object_id=str(asset.id), **_actor(request, principal), changes=audit.diff(None, {"name": asset.name}))
    session.commit()
    session.refresh(asset)
    return _detail(session, asset)


def _check_refs(session, principal: Principal, data: dict[str, Any]) -> None:
    """Every owner / team / department / business service id must be this
    tenant's: a foreign-key check ignores RLS, so without this a write could
    point an asset at another tenant's row."""
    from ...models.assets import BusinessService

    org = principal.organization_id
    try:
        teams_service.validate_team(session, org, data.get("team_id"))
        teams_service.validate_user(session, org, data.get("owner_id"))
        teams_service.validate_department(session, org, data.get("department_id"))
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    service_id = data.get("business_service_id")
    if service_id is not None:
        row = session.get(BusinessService, service_id)
        if row is None or row.organization_id != org:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                f"unknown business service {service_id}")


def _csv(value: str | None) -> list[str]:
    """Split a comma-separated filter into its members, dropping blanks.

    A single value is just a one-member list, so `exposure=internet` and
    `exposure=internet,partner` go through the same code path. Blanks are
    dropped rather than matched: `exposure=internet,` asking for assets whose
    exposure is the empty string would return nothing and look like a bug in
    the estate rather than a stray comma.
    """
    if value is None:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


# Criticality and exposure sort by weight (models.assets), not alphabetically.
_ASSET_ORDER = {
    "name": lambda: (),
    "type": lambda: (Asset.asset_type.asc(),),
    "environment": lambda: (Asset.environment.asc(),),
    "criticality": lambda: (case(CRITICALITY_WEIGHT, value=Asset.criticality, else_=0).desc(),),
    "exposure": lambda: (case(EXPOSURE_WEIGHT, value=Asset.exposure, else_=0).desc(),),
    "classification": lambda: (Asset.data_classification.asc(),),
}


@router.get("", response_model=Page[AssetOut], summary="List/search assets")
def list_assets(
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
    q: str | None = None,
    asset_type: str | None = None,
    criticality: str | None = None,
    data_classification: str | None = None,
    fields: str | None = Query(
        default=None,
        description="0.75.0: comma-separated synced fields (`extra.vmid`, `serial`) "
                    "returned per row under `synced`. `sf.<field>=text` filters by "
                    "one (contains, case-insensitive). See GET /assets/synced-fields.",
    ),
    exposure: str | None = Query(
        default=None,
        description="Comma-separated; `internet,partner` means either.",
    ),
    environment: str | None = Query(
        default=None,
        description="Comma-separated; `staging,test` means either.",
    ),
    exclude_exposure: str | None = Query(
        default=None,
        description="Comma-separated exposures to EXCLUDE. `internet` is how "
                    "you ask for the estate that is not reachable from the "
                    "internet without having to enumerate the other three.",
    ),
    exclude_environment: str | None = Query(
        default=None,
        description="Comma-separated environments to EXCLUDE. `production` is "
                    "how you ask for the non-production estate.",
    ),
    tag: str | None = None,
    business_service_id: uuid.UUID | None = None,
    team_id: uuid.UUID | None = None,
    owner_id: uuid.UUID | None = None,
    department_id: uuid.UUID | None = None,
    unowned: bool = Query(
        default=False,
        description="Only assets with no owning team. These are invisible to "
                    "team-scoped users, so they need a way to be found.",
    ),
    is_active: bool | None = None,
    order: str = Query(default="name",
                       pattern="^(name|type|environment|criticality|exposure|classification)$",
                       description="0.50.5: the console's sortable columns. Default name."),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
) -> Page[AssetOut]:
    """List the estate.

    Negation exists as its own parameter rather than as a magic prefix on the
    positive one because the two are not opposites in practice: "not
    production" has to keep meaning "not production" when a sixth environment
    is added to the enum, and a client that spells out the five it knows about
    would silently stop covering the estate the day a sixth appears. The
    columns are NOT NULL with defaults, so a `!=` predicate cannot drop rows
    through the usual SQL NULL hole -- if that ever changes, these two filters
    are the first things to revisit.
    """
    stmt = select(Asset).where(
        Asset.organization_id == principal.organization_id, Asset.deleted_at.is_(None)
    )
    if q:
        stmt = stmt.where(search.asset_text(q))
    for column, value in (
        (Asset.asset_type, asset_type), (Asset.criticality, criticality),
        (Asset.data_classification, data_classification),
        (Asset.business_service_id, business_service_id),
        (Asset.team_id, team_id), (Asset.owner_id, owner_id),
        (Asset.department_id, department_id),
    ):
        if value is not None:
            stmt = stmt.where(column == value)
    for column, raw in ((Asset.exposure, exposure), (Asset.environment, environment)):
        members = _csv(raw)
        if members:
            stmt = stmt.where(column.in_(members))
    for column, raw in (
        (Asset.exposure, exclude_exposure), (Asset.environment, exclude_environment),
    ):
        members = _csv(raw)
        if members:
            stmt = stmt.where(column.notin_(members))
    if unowned:
        stmt = stmt.where(Asset.team_id.is_(None))
    stmt = team_scope.assets(stmt, principal.scope)
    if tag:
        stmt = stmt.where(Asset.tags.contains([tag]))
    if is_active is not None:
        stmt = stmt.where(Asset.is_active.is_(is_active))
    keys = _csv(fields)
    try:
        for name, needle in request.query_params.items():
            if name.startswith("sf.") and needle.strip():
                stmt = stmt.where(synced_fields.asset_filter(
                    principal.organization_id, name[3:], needle))
        for key in keys:
            synced_fields.check_key(key)
    except synced_fields.SyncedFieldError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc

    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(
        stmt.order_by(*_ASSET_ORDER[order](), Asset.name, Asset.id).offset((page - 1) * size).limit(size)
    ).scalars().all()
    items = _label(session, [AssetOut.model_validate(r) for r in rows])
    if keys:
        found = synced_fields.values_for(session, principal.organization_id,
                                         [r.id for r in items], keys)
        for item in items:
            item.synced = found.get(item.id, {})
    return Page.of(items, total, page, size)


@router.get("/synced-fields", summary="Fields the asset sources synced, usable as columns")
def synced_field_list(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
    source_id: uuid.UUID | None = None,
) -> list[dict[str, Any]]:
    return synced_fields.available(session, principal.organization_id, source_id)


#: Business context the risk engine reads: a change re-scores the open findings.
RISK_INPUTS = frozenset({"criticality", "data_classification", "exposure", "environment",
                         "business_service_id", "compensating_controls"})


def _rescore_open_findings(session, organization_id: uuid.UUID, asset_ids: list[uuid.UUID]) -> None:
    """Changing a risk input without re-scoring would leave the queue ordered by
    stale assumptions."""
    from ...services import risk as risk_service

    findings = session.execute(
        select(Finding).where(
            Finding.asset_id.in_(asset_ids), Finding.state.in_(tuple(OPEN_STATES))
        )
    ).scalars().all()
    risk_service.rescore_findings(
        session, organization_id, findings, reason="asset context changed"
    )


def _merged(current: list[str] | None, add: list[str], remove: list[str]) -> list[str]:
    """`current` minus `remove` plus what it lacks of `add`. Spelling variants match:
    the risk engine reads "Network-Segmentation" and "network_segmentation" as one control."""
    def key(value: str) -> str:
        return str(value).strip().lower().replace("-", "_").replace(" ", "_")

    gone = {key(v) for v in remove}
    out = [v for v in current or [] if key(v) not in gone]
    for value in add:
        if key(value) not in {key(v) for v in out}:
            out.append(value)
    return out


@router.post("/bulk-assign", summary="Edit ownership and business context of many assets at once")
def bulk_assign_assets(
    payload: AssetBulkAssign,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> dict:
    """Set ownership and business context on up to 500 assets.

    Every asset that really changes gets its own `asset.update` audit entry with
    the old and new values, like a single edit; `asset.bulk_assign` records the
    request as a whole under the same correlation id.

    Ownership is validated ONCE, before the loop: an unknown team is an operator
    error about the whole request, not a per-row outcome, and half-applying it
    would leave the estate in a state nobody asked for. Unknown *assets*, by
    contrast, are reported per id -- same rationale as `findings/bulk-transition`.
    """
    try:
        changes: dict[str, Any] = payload.assignments(
            ("team_id", "owner_id", "department_id", "business_service_id", "location"))
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    _check_refs(session, principal, changes)
    for field in ("criticality", "data_classification", "exposure", "environment"):
        if getattr(payload, field) is not None:
            changes[field] = getattr(payload, field)
    lists = {"tags": (payload.add_tags, payload.remove_tags),
             "compensating_controls": (payload.add_controls, payload.remove_controls)}
    lists = {field: edit for field, edit in lists.items() if any(edit)}
    if not changes and not lists:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "nothing to assign: set a field or list it in `clear`")

    target = changes.get("team_id")
    if (principal.scope.restricted and "team_id" in changes
            and (target is None or target not in principal.scope.team_ids)):
        # Handing an asset to a team you cannot see is a one-way door: you lose
        # the asset and cannot undo it. Refused rather than silently allowed.
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "cannot assign ownership outside your own team scope")

    results: dict[str, list[str]] = {"changed": [], "unchanged": [], "rejected": []}
    rescore: list[uuid.UUID] = []
    for asset_id in dict.fromkeys(payload.asset_ids):
        asset = session.get(Asset, asset_id)
        if (asset is None or asset.organization_id != principal.organization_id
                or asset.deleted_at is not None
                or not team_scope.asset_visible(asset, principal.scope)):
            results["rejected"].append(str(asset_id))
            continue
        wanted = {**changes, **{field: _merged(getattr(asset, field), *edit)
                                for field, edit in lists.items()}}
        before = {k: getattr(asset, k) for k, v in wanted.items() if getattr(asset, k) != v}
        if not before:
            results["unchanged"].append(str(asset_id))
            continue
        for field in before:
            setattr(asset, field, wanted[field])
        if RISK_INPUTS & set(before):
            rescore.append(asset.id)
        audit.record(session, action="asset.update", object_type="asset",
                     object_id=str(asset.id), object_label=asset.name,
                     **_actor(request, principal),
                     changes=audit.diff(before, {k: wanted[k] for k in before}))
        results["changed"].append(str(asset_id))
    session.flush()
    if rescore:
        _rescore_open_findings(session, principal.organization_id, rescore)

    audit.record(session, action="asset.bulk_assign", object_type="asset", object_id=None,
                 **_actor(request, principal),
                 changes=audit.diff(None, {
                     **{k: str(v) for k, v in changes.items()},
                     **{f"{verb}_{field}": values for field, edit in lists.items()
                        for verb, values in zip(("add", "remove"), edit) if values},
                     "changed": len(results["changed"])}))
    session.commit()
    return {**results, "changed_count": len(results["changed"]),
            "unchanged_count": len(results["unchanged"]),
            "rejected_count": len(results["rejected"])}


def _detail(session, asset: Asset) -> AssetDetail:
    installs = session.execute(
        select(AssetProduct, Product, Vendor)
        .join(Product, Product.id == AssetProduct.product_id)
        .join(Vendor, Vendor.id == Product.vendor_id)
        .where(AssetProduct.asset_id == asset.id)
    ).all()
    open_count, max_risk = session.execute(
        select(func.count(Finding.id), func.max(Finding.risk_score))
        .where(Finding.asset_id == asset.id, Finding.state.in_(tuple(OPEN_STATES)))
    ).one()
    detail = AssetDetail.model_validate(asset)
    detail.products = [
        AssetProductOut(
            id=ap.id, product_id=ap.product_id, vendor=vendor.name, product=product.name,
            version=ap.version, detected_by=ap.detected_by, last_seen_at=ap.last_seen_at,
        )
        for ap, product, vendor in installs
    ]
    detail.open_findings = open_count or 0
    detail.max_risk_score = max_risk
    service = session.get(BusinessService, asset.business_service_id) if asset.business_service_id else None
    detail.business_service_name = service.name if service is not None else None
    _label(session, [detail])
    return detail


# --------------------------------------------------------------------------
# Inventory
#
# Declared above `/{asset_id}` on purpose: FastAPI matches in declaration order,
# so a later `/inventory/coverage` would be swallowed by `/{asset_id}` and fail
# as a malformed UUID.
# --------------------------------------------------------------------------


@router.get("/inventory/coverage", summary="Which inventory can never match a CVE")
def inventory_coverage(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
) -> dict:
    """Separate "nothing is vulnerable" from "nothing is matchable".

    Both render as an empty findings list everywhere else in the product, and
    only one of them is good news.
    """
    return inventory.coverage(session, principal.organization_id)


@router.get("/inventory/aliases", summary="Verify the curated CPE aliases")
def inventory_aliases(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
) -> dict:
    """A hardcoded alias is a claim about NVD's dictionary; this checks it."""
    return inventory.verify_aliases(session)


@router.post("/inventory/resolve", summary="Dry-run identity resolution")
def inventory_resolve(
    payload: InventoryBulkIn,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
) -> dict:
    """Resolve identities and roll the transaction back.

    Lets an operator see how a CMDB export will be interpreted -- which vendor
    strings get rewritten, which rows will never match -- before committing the
    estate to it.
    """
    out = []
    for item in payload.items:
        try:
            resolution = inventory.resolve_identity(
                session, cpe=item.cpe, vendor=item.vendor,
                product=item.product, version=item.version,
            )
        except ValueError as exc:
            out.append({"input": item.cpe or item.product, "error": str(exc),
                        "matched": False})
        else:
            out.append({"input": item.cpe or item.product, **resolution.as_dict()})
    session.rollback()
    return {"items": len(out), "matched": sum(1 for r in out if r.get("matched")),
            "results": out}


@router.post("/inventory/import", summary="Bulk-onboard hosts with their software")
def inventory_import(
    payload: InventoryImportIn,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> dict:
    """Create/update many assets and their installed software in one call.

    Built for the initial load from an existing CMDB. Correlation runs per asset
    after its software is recorded, so findings appear in the same request
    rather than at some later unrelated edit.
    """
    summary = {"hosts": 0, "assets_created": 0, "added": 0, "updated": 0,
               "removed": 0, "anchored": 0, "matched": 0, "unmatched": 0,
               "findings_created": 0, "hosts_detail": []}
    for host in payload.hosts:
        asset, created = inventory.upsert_asset(
            session, principal.organization_id, host.model_dump(exclude={"items"})
        )
        result = inventory.install(
            session, asset, host.items,
            detected_by=payload.detected_by, replace=payload.replace,
        )
        correlated = {}
        if payload.correlate and host.items:
            correlated = correlation.correlate_asset(
                session, principal.organization_id, asset
            )
        summary["hosts"] += 1
        summary["assets_created"] += int(created)
        for key in ("added", "updated", "removed", "anchored", "matched",
                    "unmatched"):
            summary[key] += result[key]
        summary["findings_created"] += correlated.get("created", 0)
        summary["hosts_detail"].append({
            "asset": asset.name, "created": created,
            "added": result["added"], "unmatched": result["unmatched"],
            "findings": correlated.get("created", 0),
        })
        audit.record(session, action="asset.inventory.import", object_type="asset",
                     object_id=str(asset.id), **_actor(request, principal),
                     changes={"items": len(host.items), "source": payload.detected_by})
    session.commit()
    return summary


@router.get("/{asset_id}", response_model=AssetDetail, summary="Asset detail")
def get_asset(
    asset_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
) -> AssetDetail:
    return _detail(session, _get_asset(session, principal.organization_id, asset_id, principal.scope))


@router.get("/{asset_id}/synced", summary="Everything each source synced about this asset")
def asset_synced(
    asset_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:read"))],
) -> list[dict[str, Any]]:
    asset = _get_asset(session, principal.organization_id, asset_id, principal.scope)
    rows = session.execute(
        select(AssetSourceRecord, AssetSource.name, AssetSource.driver, AssetSource.is_enabled)
        .join(AssetSource, AssetSource.id == AssetSourceRecord.source_id)
        .where(AssetSourceRecord.organization_id == principal.organization_id,
               AssetSourceRecord.asset_id == asset.id)
        .order_by(AssetSource.name, AssetSourceRecord.external_key)
    ).all()
    out = []
    for record, source_name, driver, enabled in rows:
        values = {c: getattr(record, c) for c in
                  synced_fields.TEXT_COLUMNS + synced_fields.LIST_COLUMNS}
        values["extra"] = record.extra or {}
        fields = {k: synced_fields.value_of(values, k)
                  for k in synced_fields.TEXT_COLUMNS + synced_fields.LIST_COLUMNS}
        fields.update({f"extra.{k}": synced_fields.value_of(values, f"extra.{k}")
                       for k in (record.extra or {}) if k not in synced_fields.HIDDEN_EXTRA})
        out.append({"source_id": str(record.source_id), "source": source_name,
                    "external_key": record.external_key, "match_status": record.match_status,
                    "is_absent": record.is_absent, "last_seen_at": record.last_seen_at,
                    # 0.109.0: can be read again on its own (an upload cannot).
                    "can_sync": enabled and driver != "file",
                    "fields": {k: v for k, v in fields.items() if v},
                    "raw": record.raw or {}})
    return out


@router.patch("/{asset_id}", response_model=AssetDetail, summary="Update an asset")
def update_asset(
    asset_id: uuid.UUID,
    payload: AssetUpdate,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> AssetDetail:
    asset = _get_asset(session, principal.organization_id, asset_id, principal.scope)
    changes = payload.model_dump(exclude_unset=True)
    _check_refs(session, principal, changes)
    if (principal.scope.restricted and "team_id" in changes
            and changes["team_id"] not in principal.scope.team_ids):
        # Same one-way door as bulk-assign: handing the asset to a team you cannot see.
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "cannot assign ownership outside your own team scope")
    before = {k: getattr(asset, k) for k in changes}
    for key, value in changes.items():
        setattr(asset, key, value)
    session.flush()

    if RISK_INPUTS & set(changes):
        _rescore_open_findings(session, principal.organization_id, [asset.id])

    audit.record(session, action="asset.update", object_type="asset",
                 object_id=str(asset.id),
                 **_actor(request, principal), changes=audit.diff(before, changes))
    session.commit()
    session.refresh(asset)
    return _detail(session, asset)


@router.delete("/{asset_id}", status_code=204, response_model=None, response_class=Response,
               summary="Soft-delete an asset")
def delete_asset(
    asset_id: uuid.UUID,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:delete"))],
) -> None:
    asset = _get_asset(session, principal.organization_id, asset_id, principal.scope)
    asset.deleted_at = dt.datetime.now(dt.timezone.utc)
    asset.is_active = False
    closed = correlation.retire_asset(session, asset, actor_id=principal.user_id,
                                      actor_label=principal.label)
    audit.record(session, action="asset.delete", object_type="asset",
                 object_id=str(asset.id),
                 **_actor(request, principal), changes={**audit.diff({"name": asset.name}, None),
                          "findings_closed": closed})
    session.commit()


@router.post("/{asset_id}/products", response_model=AssetDetail,
             summary="Record installed software on an asset")
def add_products(
    asset_id: uuid.UUID,
    payload: list[AssetProductIn],
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> AssetDetail:
    asset = _get_asset(session, principal.organization_id, asset_id, principal.scope)
    _install_products(session, asset, payload)
    correlation.correlate_asset(session, principal.organization_id, asset)
    session.commit()
    session.refresh(asset)
    return _detail(session, asset)


@router.delete("/{asset_id}/products/{install_id}", status_code=204, response_model=None, response_class=Response,
               summary="Remove installed software")
def remove_product(
    asset_id: uuid.UUID,
    install_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> None:
    asset = _get_asset(session, principal.organization_id, asset_id, principal.scope)
    row = session.get(AssetProduct, install_id)
    if row is None or row.asset_id != asset_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "installation not found")
    session.delete(row)
    session.flush()
    correlation.correlate_asset(session, principal.organization_id, asset)
    session.commit()


@router.post("/{asset_id}/products/bulk", summary="Record installed software in bulk")
def add_products_bulk(
    asset_id: uuid.UUID,
    payload: InventoryBulkIn,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> dict:
    """Like POST /products, but CPE-aware and honest about what it could not match.

    The older endpoint takes the operator's vendor string at face value, which
    is how an inventory ends up pointing at product rows no CVE will ever
    reference. This one resolves every row against the CPE dictionary and
    returns the per-row verdict.
    """
    asset = _get_asset(session, principal.organization_id, asset_id, principal.scope)
    result = inventory.install(
        session, asset, payload.items,
        detected_by=payload.detected_by, replace=payload.replace,
    )
    if payload.correlate:
        result["correlation"] = correlation.correlate_asset(
            session, principal.organization_id, asset
        )
    audit.record(session, action="asset.products.bulk", object_type="asset",
                 object_id=str(asset.id), **_actor(request, principal),
                 changes={"items": len(payload.items), "source": payload.detected_by,
                          "replace": payload.replace})
    session.commit()
    return result


@router.post("/{asset_id}/rescan", summary="Re-correlate this asset against known CVEs")
def rescan_asset(
    asset_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("asset:write"))],
) -> dict:
    asset = _get_asset(session, principal.organization_id, asset_id, principal.scope)
    stats = correlation.correlate_asset(session, principal.organization_id, asset)
    session.commit()
    return stats
