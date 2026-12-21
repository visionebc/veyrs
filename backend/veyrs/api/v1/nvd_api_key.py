"""NVD API key: set, replace or remove it from the console (0.93.6).

Platform administrators only: the key is installation-wide (every organization
shares the CVE corpus). Every change is audited; the key is never returned.
See services/nvd_api_key.py.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from ...security.deps import Principal, TenantSession, audit_actor
from ...services import audit
from ...services import nvd_api_key as nk
from .updates import platform_admin

router = APIRouter(prefix="/admin/nvd-api-key", tags=["administration"])

Admin = Annotated[Principal, Depends(platform_admin)]


class NvdApiKey(BaseModel):
    #: The key from the NVD activation e-mail; "" removes the stored one.
    key: str = Field(default="", max_length=100)


@router.get("", summary="Whether an NVD API key is in use and where it comes from (never the key)")
def get_nvd_api_key(_: Admin, session: TenantSession) -> dict:
    return nk.overview(session)


@router.put("", summary="Set, replace or remove the NVD API key")
def put_nvd_api_key(request: Request, principal: Admin, session: TenantSession,
                    payload: NvdApiKey) -> dict:
    try:
        change = nk.save(session, payload.key, actor_label=principal.label)
    except nk.NvdKeyError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    if change:
        audit.record(session, action="nvd_api_key.update", object_type="installation",
                     object_label="NVD API key", changes={"key": change},
                     **audit_actor(request, principal))
    session.commit()
    return nk.overview(session)
