"""Administration -> SATOM: switch the SATOM connection on, list SATOM's
addresses, hand out the pairing code (0.79.0). Logic in services/satom_link."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from ...security import scope as team_scope
from ...security.deps import Principal, TenantSession, audit_actor as _actor, require
from ...services import audit, satom_link

router = APIRouter(prefix="/satom-link", tags=["satom"])


class SatomLinkUpdate(BaseModel):
    enabled: bool
    addresses: list[str] = Field(default_factory=list, max_length=satom_link.MAX_ADDRESSES)
    #: SATOM may install the client on its Linux servers and ask for their scans.
    servers: bool | None = None


@router.get("", summary="SATOM connection state")
def get_link(
    principal: Annotated[Principal, Depends(require("agent:read"))],
    session: TenantSession,
) -> dict:
    return satom_link.state(session, principal.organization_id)


@router.put("", summary="Turn the SATOM connection on or off")
def put_link(
    payload: SatomLinkUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("agent:admin"))],
    session: TenantSession,
) -> dict:
    team_scope.refuse_if_restricted(
        principal.scope, "the SATOM connection mints an estate-wide credential")
    try:
        state, code = satom_link.save(session, principal.organization_id,
                                      enabled=payload.enabled, addresses=payload.addresses,
                                      servers=payload.servers, actor_id=principal.user_id)
    except satom_link.LinkError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    audit.record(session, action="satom_link.saved", object_type="organization",
                 object_id=principal.organization_id, object_label="SATOM connection",
                 changes={"enabled": payload.enabled, "addresses": state["addresses"],
                          "servers": state["servers"],
                          "code_issued": code is not None},
                 **_actor(request, principal))
    session.commit()
    # The code is the agent token: returned this once, never stored in clear.
    return {**state, "pairing_code": code}


@router.post("/code", summary="Replace the pairing code")
def post_code(
    request: Request,
    principal: Annotated[Principal, Depends(require("agent:admin"))],
    session: TenantSession,
) -> dict:
    team_scope.refuse_if_restricted(
        principal.scope, "the SATOM connection mints an estate-wide credential")
    try:
        code = satom_link.new_code(session, principal.organization_id,
                                   actor_id=principal.user_id)
    except satom_link.LinkError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    audit.record(session, action="satom_link.code_replaced", object_type="organization",
                 object_id=principal.organization_id, object_label="SATOM connection",
                 **_actor(request, principal))
    session.commit()
    return {**satom_link.state(session, principal.organization_id), "pairing_code": code}


class NucleiUpdate(BaseModel):
    enabled: bool
    agent_id: str | None = Field(default=None, max_length=64)
    profile: str = Field(default="quick", max_length=20)
    schedule: str = Field(default="off", max_length=20)


@router.put("/nuclei", summary="Nuclei scans of SATOM: switch, scanner, profile, schedule")
def put_nuclei(
    payload: NucleiUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("agent:admin"))],
    session: TenantSession,
) -> dict:
    team_scope.refuse_if_restricted(
        principal.scope, "nuclei scans of SATOM change an agent's estate-wide allowlist")
    try:
        state = satom_link.save_nuclei(
            session, principal.organization_id, enabled=payload.enabled,
            agent_id=payload.agent_id, profile=payload.profile, schedule=payload.schedule,
            actor_id=principal.user_id)
    except satom_link.LinkError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    audit.record(session, action="satom_link.nuclei_saved", object_type="organization",
                 object_id=principal.organization_id, object_label="SATOM connection",
                 changes={"enabled": payload.enabled, "agent_id": payload.agent_id,
                          "profile": payload.profile, "schedule": payload.schedule},
                 **_actor(request, principal))
    session.commit()
    return state


@router.post("/nuclei/scan", summary="Scan every SATOM node with nuclei now")
def post_nuclei_scan(
    request: Request,
    principal: Annotated[Principal, Depends(require("agent:write"))],
    session: TenantSession,
) -> dict:
    from ...services import agents as agent_service
    try:
        jobs = satom_link.scan_now(session, principal.organization_id,
                                   actor_id=principal.user_id)
    except agent_service.ScanningRefused as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except (satom_link.LinkError, agent_service.AgentError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    audit.record(session, action="satom_link.nuclei_scan", object_type="organization",
                 object_id=principal.organization_id, object_label="SATOM connection",
                 changes={"jobs": [str(j.id) for j in jobs], "targets": [j.target for j in jobs]},
                 **_actor(request, principal))
    session.commit()
    return {"queued": [{"id": str(j.id), "target": j.target} for j in jobs],
            **satom_link.state(session, principal.organization_id)}
