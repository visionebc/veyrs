"""Refresh every intelligence feed now (0.59.0).

Settings -> Network access -> Threat intelligence feeds. Platform
administrators only: the CVE, EPSS, KEV and CWE corpus is installation-wide,
and a refresh loads NVD and the database for a long time. Every request and
cancellation is audited. The work itself is done by the intelligence worker
within a minute; see services/intel_refresh.py.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from ...security.deps import Principal, TenantSession, audit_actor
from ...services import audit
from ...services import intel_refresh as refresh
from .updates import platform_admin

router = APIRouter(prefix="/admin/intel-refresh", tags=["administration"])

Admin = Annotated[Principal, Depends(platform_admin)]


class RefreshRequest(BaseModel):
    #: Load the whole NVD history again from 2002 (hours without an NVD API key).
    full_nvd: bool = False


@router.get("", summary="State of the feed refresh, the NVD history load and each feed")
def get_intel_refresh(_: Admin, session: TenantSession) -> dict:
    return refresh.overview(session)


@router.post("", status_code=status.HTTP_202_ACCEPTED,
             summary="Refresh CWE, NVD, EPSS and KEV now (the intelligence worker starts within a minute)")
def post_intel_refresh(request: Request, principal: Admin, session: TenantSession,
                       payload: RefreshRequest | None = None) -> dict:
    payload = payload or RefreshRequest()
    try:
        refresh.request(session, full_nvd=payload.full_nvd, actor_label=principal.label)
    except refresh.RefreshError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    audit.record(session, action="intel.refresh_requested", object_type="installation",
                 object_label="intelligence feeds", changes={"full_nvd": payload.full_nvd},
                 **audit_actor(request, principal))
    session.commit()
    return refresh.overview(session)


@router.delete("", summary="Cancel a queued refresh, or stop a running one before its next feed")
def delete_intel_refresh(request: Request, principal: Admin, session: TenantSession) -> dict:
    try:
        value = refresh.cancel(session, actor_label=principal.label)
    except refresh.RefreshError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    audit.record(session, action="intel.refresh_cancelled", object_type="installation",
                 object_label="intelligence feeds", changes={"status": value.get("status")},
                 **audit_actor(request, principal))
    session.commit()
    return refresh.overview(session)
