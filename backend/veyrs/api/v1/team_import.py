"""Bringing teams in from NetBox or from the directory.

Separate router rather than more routes on `admin`: the import is the only
place in the product where a WRITE to `teams` is decided by something outside
VEYRS, and keeping it addressable on its own is what makes it auditable and,
if it ever misbehaves, switchable off at the router.

`TenantSession` throughout. `teams` and `team_members` are RLS-FORCED with no
unbound escape, so on a plain session every one of these routes would report
an empty directory-import plan with no error -- a preview that says "0 teams
already exist, all 40 will be created" and then collides on every insert.
"""
from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from ...models.cmdb import AssetSource
from ...security.deps import Principal, TenantSession, require
from ...services import netbox_template, team_import

router = APIRouter(prefix="/teams/import", tags=["asset sources"])


class ImportRequest(BaseModel):
    provider: str
    #: netbox only: which source to read through, and which collection of it.
    source_id: uuid.UUID | None = None
    #: A NetBox list key: one of the common four, or any list
    #: `GET /teams/import/netbox-lists` found (`tenancy.contacts`, ...).
    collection: str | None = Field(default=None, max_length=120)
    #: netbox only (0.66.0): NetBox's own filter, and which path holds each
    #: team attribute (name, slug, description, email). Omitted = as before.
    filter: str = Field(default="", max_length=1000)
    fields: dict[str, str] | None = None
    #: ldap only. Off by default: enumerating every group's membership is one
    #: extra directory search per group, and most imports only want the teams.
    import_members: bool = False
    #: Off by default. An import that renames teams on every run is how a
    #: directory rename nobody announced arrives as "somebody edited our teams".
    update_existing: bool = False


class AssignRequest(BaseModel):
    source_id: uuid.UUID
    dry_run: bool = False
    #: Off by default: an asset a person assigned by hand outranks a label.
    overwrite: bool = False


def _source(session, principal: Principal, source_id: uuid.UUID | None) -> AssetSource | None:
    if source_id is None:
        return None
    source = session.get(AssetSource, source_id)
    if source is None or source.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset source not found")
    return source


def _collect(session, principal: Principal, payload: ImportRequest):
    if payload.provider not in team_import.PROVIDERS:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"unknown provider {payload.provider!r}; expected one of "
            f"{list(team_import.PROVIDERS)}")
    source = _source(session, principal, payload.source_id)
    if payload.provider == "netbox" and (payload.filter or payload.fields):
        problems = netbox_template._filter_problems("filter", payload.filter)
        if payload.fields is not None:
            problems += netbox_template._field_problems(
                "fields", payload.fields, lambda t: t in netbox_template.TEAM_TARGETS)
            if "name" not in payload.fields:
                problems.append("fields: map the team \"name\"")
        if problems:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "; ".join(problems))
    try:
        return team_import.collect(
            session, principal.organization_id, provider=payload.provider,
            source=source, collection=payload.collection,
            with_members=payload.import_members and payload.provider == "ldap",
            query=payload.filter, fields=payload.fields or None,
        )
    except team_import.TeamImportInvalid as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    except team_import.TeamImportError as exc:
        # 502 and not 500: the fault is in a system VEYRS is talking to, and
        # the operator's next move is to check that system, not this one.
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc


@router.get("/providers", summary="Where teams can be imported from")
def list_providers(
    principal: Annotated[Principal, Depends(require("team:write"))],
    session: TenantSession,
) -> list[dict[str, Any]]:
    return team_import.available(session, principal.organization_id)


@router.get("/netbox-lists", summary="Search the lists a NetBox publishes")
def netbox_lists(
    principal: Annotated[Principal, Depends(require("team:write"))],
    session: TenantSession,
    source_id: uuid.UUID,
    q: Annotated[str, Query(max_length=80)] = "",
) -> dict[str, Any]:
    """Any NetBox list may stand for a team (contacts, contact roles, regions,
    a plugin's list); this finds them in NetBox's own API root."""
    source = _source(session, principal, source_id)
    try:
        return team_import.netbox_lists(source, q)
    except team_import.TeamImportError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc


@router.post("/preview", summary="What an import would do; writes nothing")
def preview(
    payload: ImportRequest,
    principal: Annotated[Principal, Depends(require("team:write"))],
    session: TenantSession,
) -> dict[str, Any]:
    candidates = _collect(session, principal, payload)
    outcome = team_import.plan(session, principal.organization_id, candidates)
    return {**outcome, "provider": payload.provider,
            "candidates": len(candidates)}


@router.post("", summary="Create the teams this source reports")
def run_import(
    payload: ImportRequest,
    principal: Annotated[Principal, Depends(require("team:write"))],
    session: TenantSession,
) -> dict[str, Any]:
    candidates = _collect(session, principal, payload)
    return team_import.apply(
        session, principal.organization_id, candidates,
        provider=payload.provider, update_existing=payload.update_existing,
        import_members=payload.import_members and payload.provider == "ldap",
        actor_id=principal.user_id, actor_label=principal.label or "unknown",
    )


@router.post("/assign-assets", summary="Point staged assets at their imported team")
def assign_assets(
    payload: AssignRequest,
    principal: Annotated[Principal, Depends(require("team:write"))],
    session: TenantSession,
) -> dict[str, Any]:
    source = _source(session, principal, payload.source_id)
    if source is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset source not found")
    return team_import.assign_from_records(
        session, principal.organization_id, source, dry_run=payload.dry_run,
        overwrite=payload.overwrite, actor_id=principal.user_id,
        actor_label=principal.label or "unknown",
    )
