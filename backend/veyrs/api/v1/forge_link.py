"""Administration -> FORGE: the address and key of FORGE, the protection FORGE proved with its
ARES tests, and the findings the IPS of a FortiGate stops. Logic in services/forge_client and
services/ips_coverage."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from ...models import OPEN_STATES, Asset, Finding, Organization, Vulnerability
from ...security import scope as team_scope
from ...security.deps import Principal, TenantSession, audit_actor as _actor, require
from ...services import audit, forge_client, ips_coverage

router = APIRouter(prefix="/forge-link", tags=["forge"])


class ForgeLinkUpdate(BaseModel):
    base_url: str = Field(pattern=r"^https://[A-Za-z0-9.\-\[\]:]+/?$", max_length=200)
    #: Left out: the key already stored, for the same address only.
    api_key: str | None = Field(default=None, max_length=200)
    verify_tls: bool = True


def _state(org: Organization) -> dict:
    link = forge_client.connection_for(org)
    return {"connected": link is not None, "base_url": link["base_url"] if link else "",
            "verify_tls": link["verify_tls"] if link else True}


@router.get("", summary="FORGE connection")
def get_link(
    principal: Annotated[Principal, Depends(require("agent:read"))],
    session: TenantSession,
) -> dict:
    return _state(session.get(Organization, principal.organization_id))


@router.put("", summary="Connect FORGE")
def put_link(
    payload: ForgeLinkUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("agent:admin"))],
    session: TenantSession,
) -> dict:
    team_scope.refuse_if_restricted(principal.scope, "the FORGE connection serves the whole organization")
    org = session.get(Organization, principal.organization_id)
    url = payload.base_url.rstrip("/")
    stored = forge_client.connection_for(org)
    key = (payload.api_key or "").strip() or (stored["api_key"] if stored and stored["base_url"] == url else "")
    if not key:
        raise HTTPException(status_code=422, detail="Enter the FORGE API key: a stored key is only used with its own address.")
    try:
        found = len(forge_client.proven_protection({"base_url": url, "api_key": key, "verify_tls": payload.verify_tls}))
    except forge_client.ForgeError as exc:
        raise HTTPException(status_code=422, detail="Not saved. {}".format(exc)) from None
    forge_client.set_connection(org, url, key, verify_tls=payload.verify_tls)
    audit.record(session, action="forge_link.saved", object_type="organization",
                 object_id=principal.organization_id, object_label="FORGE connection",
                 changes={"base_url": url, "verify_tls": payload.verify_tls, "key_replaced": bool(payload.api_key)},
                 **_actor(request, principal))
    ips_coverage.refresh(session, org, force=True)
    session.commit()
    return {**_state(org), "proofs": found}


@router.delete("", summary="Disconnect FORGE")
def delete_link(
    request: Request,
    principal: Annotated[Principal, Depends(require("agent:admin"))],
    session: TenantSession,
) -> dict:
    team_scope.refuse_if_restricted(principal.scope, "the FORGE connection serves the whole organization")
    org = session.get(Organization, principal.organization_id)
    org.settings = {k: v for k, v in (org.settings or {}).items() if k != forge_client.SETTINGS_KEY}
    audit.record(session, action="forge_link.removed", object_type="organization",
                 object_id=principal.organization_id, object_label="FORGE connection",
                 **_actor(request, principal))
    ips_coverage.refresh(session, org)      # nothing is proven without FORGE
    session.commit()
    return _state(org)


@router.get("/protection", summary="Protection FORGE proved with its ARES tests")
def get_protection(
    principal: Annotated[Principal, Depends(require("risk:read"))],
    session: TenantSession,
) -> dict:
    """Read from FORGE when asked, never stored. A FORGE that does not answer is `error`, not an empty list."""
    link = forge_client.connection_for(session.get(Organization, principal.organization_id))
    if link is None:
        return {"connected": False, "base_url": "", "items": [], "error": ""}
    try:
        return {"connected": True, "base_url": link["base_url"], "items": forge_client.proven_protection(link), "error": ""}
    except forge_client.ForgeError as exc:
        return {"connected": True, "base_url": link["base_url"], "items": [], "error": str(exc)}


@router.get("/ips", summary="Open findings the IPS of a FortiGate stops")
def get_ips(
    principal: Annotated[Principal, Depends(require("finding:read"))],
    session: TenantSession,
) -> dict:
    """From the last reading (every 15 minutes, services/ips_coverage), worst risk first."""
    org = session.get(Organization, principal.organization_id)
    block = (org.settings or {}).get(ips_coverage.SETTINGS_KEY) or {}
    stmt = (select(Finding, Vulnerability.cve_id, Asset.name)
            .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
            .join(Asset, Asset.id == Finding.asset_id)
            .where(Finding.organization_id == org.id, Finding.ips_coverage.is_not(None),
                   Finding.state.in_(OPEN_STATES))
            .order_by(Finding.risk_score.desc().nulls_last(), Finding.id).limit(2000))
    stmt = team_scope.findings(stmt, principal.scope)
    return {"connected": forge_client.connection_for(org) is not None, "read_at": block.get("read_at"),
            "devices": block.get("devices", 0), "error": block.get("error") or "",
            "items": [{"finding_id": str(f.id), "cve": cve, "asset": asset, "risk_score": f.risk_score,
                       **f.ips_coverage} for f, cve, asset in session.execute(stmt).all()]}
