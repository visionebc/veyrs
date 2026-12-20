"""Outbound proxy: the HTTP(S) proxy VEYRS uses to reach the Internet (0.58.0).

Platform administrators only: the setting is installation-wide -- every
organization, every node and every worker container connects out through it.
Every change and every test is audited; the password is never returned.
See services/outbound_proxy.py for the routing rules.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from ...security.deps import Principal, TenantSession, audit_actor
from ...services import audit
from ...services import outbound_proxy as op
from .updates import platform_admin

router = APIRouter(prefix="/admin/outbound-proxy", tags=["administration"])

Admin = Annotated[Principal, Depends(platform_admin)]


class OutboundProxySettings(BaseModel):
    enabled: bool = False
    #: http://host:port or https://host:port. No credentials in the address.
    url: str | None = Field(default=None, max_length=300)
    username: str | None = Field(default=None, max_length=255)
    #: Omitted = keep the stored password; "" = remove it.
    password: str | None = Field(default=None, max_length=500)
    #: Host names, domains (and their subdomains), IP addresses or CIDR ranges reached directly.
    bypass: list[str] = Field(default_factory=list, max_length=400)
    #: Reach loopback, private and link-local addresses and single-label names directly.
    bypass_private: bool = True


class OutboundProxyTest(BaseModel):
    #: Address to fetch; empty = a feed address (EPSS).
    url: str | None = Field(default=None, max_length=2000)
    #: The unsaved form to test; omitted = the setting as stored.
    settings: OutboundProxySettings | None = None


@router.get("", summary="The outbound proxy setting (the password is never returned)")
def get_outbound_proxy(_: Admin, session: TenantSession) -> dict:
    return op.overview(session)


@router.put("", summary="Set, change or switch off the outbound proxy")
def put_outbound_proxy(request: Request, principal: Admin, session: TenantSession,
                       payload: OutboundProxySettings) -> dict:
    try:
        changes = op.save(session, payload.model_dump(), actor_label=principal.label)
    except op.ProxyConfigError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    if changes:
        audit.record(session, action="outbound_proxy.update", object_type="installation",
                     object_label="outbound proxy", changes=changes,
                     **audit_actor(request, principal))
    session.commit()
    op.invalidate()
    return op.overview(session)


@router.post("/test", summary="Fetch an address from this node through the proxy")
def test_outbound_proxy(request: Request, principal: Admin, session: TenantSession,
                        payload: OutboundProxyTest) -> dict:
    try:
        if payload.settings is not None:
            cfg = op.build(op.candidate(session, payload.settings.model_dump()))
        else:
            cfg = op.current_from(session)
        result = op.test(payload.url or "", cfg)
    except op.ProxyConfigError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    # A test opens a connection from the API node to an address the caller chose.
    audit.record(session, action="outbound_proxy.test", object_type="installation",
                 object_label=result["url"][:255],
                 changes={"route": result["route"], "reachable": result["reachable"],
                          "status": result["status"]},
                 **audit_actor(request, principal))
    session.commit()
    return result
