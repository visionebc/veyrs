"""Administration > Diagnostics: what runs, what should run, what to do.

* ``GET /system/diagnostics`` -- every check `services.diagnostics.evaluate`
  makes: the units of every app node against its role, host facts, the
  database, module jobs, the hourly tick and feeds, the notification queue,
  scan agents and the default AI provider. Deterministic; no model is asked.
* ``DELETE /system/diagnostics/nodes/{node_name}`` -- forget a retired node's last
  report (audited). A live node writes its row again within a minute.

Platform administrators only (`updates.platform_admin`), like Installed
software: the unit list and host facts of every node are reconnaissance data.
Nothing here starts, stops or reconfigures a unit: the actions are commands
for an operator.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from ... import i18n
from ...security.deps import Principal, TenantSession, audit_actor
from ...services import audit
from ...services import diagnostics as diag
from .updates import platform_admin

router = APIRouter(prefix="/system/diagnostics", tags=["administration"])


@router.get("", summary="Diagnostics: services that run and should run, and what to do")
def get_diagnostics(
    request: Request,
    principal: Annotated[Principal, Depends(platform_admin)],
    session: TenantSession,
) -> dict:
    locale = i18n.request_locale(request, session, principal)
    return diag.evaluate(session, principal.organization_id, locale=locale)


@router.delete("/nodes/{node_name}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Forget a retired node's last report (audited)")
def forget_node(
    node_name: str,
    request: Request,
    principal: Annotated[Principal, Depends(platform_admin)],
    session: TenantSession,
) -> Response:
    if not diag.forget(session, node_name):
        raise HTTPException(status_code=404, detail="no report from that node")
    audit.record(session, action="diagnostics.forget_node", object_type="node",
                 object_label=node_name[:255], **audit_actor(request, principal))
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
