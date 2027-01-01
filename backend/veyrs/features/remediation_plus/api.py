"""Remediation intelligence API (`/remediation`). Mounted behind the module guard.

Permissions: `remediation:read` (intelligence, platforms, guidance, scripts),
`remediation:write` (guidance, generate, edit, polish, submit, approve,
reject -- an approver must be a different person from the author and the last
editor), `remediation:delete` (guidance, archive a script). Downloading an
APPROVED script checks the approval still matches the text (digest); every
download is audited. Every write is audited.
"""
from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ... import i18n_catalogs
from ...i18n import request_locale
from ...models import Finding
from ...security.deps import Principal, TenantSession, audit_actor, refuse_api_key, require
from ...services import audit
from . import service, templates
from .models import RemediationGuidance, RemediationScript, RemediationScriptEvent

router = APIRouter(prefix="/remediation", tags=["Remediation intelligence"])

Read = Annotated[Principal, Depends(require("remediation:read"))]
Write = Annotated[Principal, Depends(require("remediation:write"))]
Delete = Annotated[Principal, Depends(require("remediation:delete"))]


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _422(exc: Exception) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))


def _script(session, org_id: uuid.UUID, sid: uuid.UUID) -> RemediationScript:  # noqa: ANN001
    s = session.get(RemediationScript, sid)
    if s is None or s.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such script")
    return s


# ==========================================================================
# intelligence
# ==========================================================================
@router.get("/platforms", summary="Platforms a procedure/script can be generated for")
def platforms(request: Request, session: TenantSession, principal: Read) -> dict:
    # Platform and parameter labels and hints in the caller's language; keys,
    # parameter names, restart and downtime codes are identifiers.
    items = [p.as_public() for p in templates.PLATFORMS.values()]
    return {"items": i18n_catalogs.localize("remediation", items, request_locale(request, session, principal)),
            "template_version": templates.TEMPLATE_VERSION}


@router.get("/cves/{cve_id}", summary="Remediation intelligence for a CVE (optionally one product)")
def cve_intelligence(cve_id: str, session: TenantSession, principal: Read,
                     product_id: uuid.UUID | None = None,
                     platform: str | None = Query(None, max_length=40)) -> dict:
    try:
        return service.intelligence(session, principal.organization_id, cve_id, product_id=product_id,
                                    platform=platform)
    except service.RemediationError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None


@router.get("/findings/{finding_id}", summary="Remediation intelligence, fix plan and scripts for a finding")
def finding_intelligence(finding_id: uuid.UUID, session: TenantSession, principal: Read,
                         platform: str | None = Query(None, max_length=40)) -> dict:
    finding = session.get(Finding, finding_id)
    if finding is None or finding.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such finding")
    from ...models import Vulnerability

    vuln = session.get(Vulnerability, finding.vulnerability_id)
    out: dict = {"finding_id": str(finding.id), "title": finding.title, "state": finding.state}
    if vuln is not None and vuln.cve_id:
        try:
            out["intelligence"] = service.intelligence(session, principal.organization_id, vuln.cve_id,
                                                       finding=finding, platform=platform)
        except service.RemediationError as exc:
            out["intelligence"] = None
            out["reason"] = str(exc)
    else:
        out["intelligence"] = None
        out["reason"] = "this finding is not linked to a CVE"
    out["scripts"] = [service.script_dict(s) for s in service.find_scripts(
        session, principal.organization_id, finding_id=finding.id)]
    return out


# ==========================================================================
# curated guidance (tenant overrides)
# ==========================================================================
class RemediationGuidanceWrite(BaseModel):
    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,}$")
    vendor_key: str = Field(default="", max_length=200)
    product_key: str = Field(default="", max_length=200)
    recommended_patch: str | None = Field(default=None, max_length=8000)
    mitigation: str | None = Field(default=None, max_length=8000)
    workaround: str | None = Field(default=None, max_length=8000)
    dependencies: list[str] = Field(default_factory=list, max_length=50)
    effort: Literal["low", "medium", "high"] | None = None
    effort_hours: float | None = Field(default=None, ge=0, le=10000)
    downtime: Literal["none", "brief", "maintenance_window", "extended"] | None = None
    downtime_minutes: int | None = Field(default=None, ge=0, le=100000)
    restart: Literal["none", "service", "container", "rolling", "host", "device"] | None = None
    rollback: str | None = Field(default=None, max_length=8000)
    verification: str | None = Field(default=None, max_length=8000)
    references: list[dict] = Field(default_factory=list, max_length=50)
    notes: str | None = Field(default=None, max_length=8000)


class RemediationGuidancePatch(BaseModel):
    recommended_patch: str | None = Field(default=None, max_length=8000)
    mitigation: str | None = Field(default=None, max_length=8000)
    workaround: str | None = Field(default=None, max_length=8000)
    dependencies: list[str] | None = Field(default=None, max_length=50)
    effort: Literal["low", "medium", "high"] | None = None
    effort_hours: float | None = Field(default=None, ge=0, le=10000)
    downtime: Literal["none", "brief", "maintenance_window", "extended"] | None = None
    downtime_minutes: int | None = Field(default=None, ge=0, le=100000)
    restart: Literal["none", "service", "container", "rolling", "host", "device"] | None = None
    rollback: str | None = Field(default=None, max_length=8000)
    verification: str | None = Field(default=None, max_length=8000)
    references: list[dict] | None = Field(default=None, max_length=50)
    notes: str | None = Field(default=None, max_length=8000)


def _clean_refs(refs: list[dict]) -> list[dict]:
    out = []
    for r in refs or []:
        url = str((r or {}).get("url") or "")
        if not url.startswith(("https://", "http://")):
            raise HTTPException(422, "a reference needs an http(s) url")
        out.append({"url": url[:1000], "label": str(r.get("label") or "")[:200], "source": "tenant"})
    return out


@router.get("/guidance", summary="Curated guidance of this organization")
def list_guidance(session: TenantSession, principal: Read, cve_id: str | None = Query(None, max_length=30)) -> dict:
    stmt = select(RemediationGuidance).where(RemediationGuidance.organization_id == principal.organization_id)
    if cve_id:
        stmt = stmt.where(RemediationGuidance.cve_id == cve_id.upper())
    return {"items": [service.guidance_dict(g) for g in session.execute(
        stmt.order_by(RemediationGuidance.cve_id)).scalars()]}


@router.post("/guidance", status_code=status.HTTP_201_CREATED, summary="Add curated guidance for a CVE")
def create_guidance(payload: RemediationGuidanceWrite, request: Request, session: TenantSession,
                    principal: Write) -> dict:
    values = payload.model_dump()
    values["references"] = _clean_refs(values["references"])
    g = RemediationGuidance(organization_id=principal.organization_id, updated_by_label=principal.label, **values)
    session.add(g)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "guidance for this CVE and product exists; edit it") from None
    _audit(session, request, principal, "remediation.guidance.create", "remediation_guidance", g.id, g.cve_id,
           {k: v for k, v in values.items() if v not in (None, "", [])})
    session.commit()
    return service.guidance_dict(g)


def _guidance(session, org_id: uuid.UUID, gid: uuid.UUID) -> RemediationGuidance:  # noqa: ANN001
    g = session.get(RemediationGuidance, gid)
    if g is None or g.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such guidance")
    return g


@router.patch("/guidance/{guidance_id}", summary="Change curated guidance")
def patch_guidance(guidance_id: uuid.UUID, payload: RemediationGuidancePatch, request: Request,
                   session: TenantSession, principal: Write) -> dict:
    g = _guidance(session, principal.organization_id, guidance_id)
    changes = payload.model_dump(exclude_unset=True)
    if "references" in changes:
        changes["references"] = _clean_refs(changes["references"] or [])
    before = {k: getattr(g, k) for k in changes}
    for k, v in changes.items():
        setattr(g, k, v if v is not None or k not in ("dependencies", "references") else [])
    g.updated_by_label = principal.label
    session.flush()
    _audit(session, request, principal, "remediation.guidance.update", "remediation_guidance", g.id, g.cve_id,
           audit.diff(before, {k: getattr(g, k) for k in changes}))
    session.commit()
    return service.guidance_dict(g)


@router.delete("/guidance/{guidance_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete curated guidance")
def delete_guidance(guidance_id: uuid.UUID, request: Request, session: TenantSession, principal: Delete) -> Response:
    g = _guidance(session, principal.organization_id, guidance_id)
    _audit(session, request, principal, "remediation.guidance.delete", "remediation_guidance", g.id, g.cve_id,
           service.guidance_dict(g))
    session.delete(g)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# scripts
# ==========================================================================
class RemediationGenerate(BaseModel):
    finding_id: uuid.UUID | None = None
    cve_id: str | None = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,}$")
    asset_id: uuid.UUID | None = None
    platform: str | None = Field(default=None, max_length=40)
    params: dict[str, str] = Field(default_factory=dict)
    title: str | None = Field(default=None, max_length=300)


class RemediationScriptPatch(BaseModel):
    title: str | None = Field(default=None, max_length=300)
    body: str | None = Field(default=None, max_length=200_000)
    procedure: list[str] | None = Field(default=None, max_length=100)
    verification: list[str] | None = Field(default=None, max_length=50)
    rollback: list[str] | None = Field(default=None, max_length=50)


class RemediationReview(BaseModel):
    note: str | None = Field(default=None, max_length=2000)


@router.get("/scripts", summary="Generated procedures and scripts")
def list_scripts(session: TenantSession, principal: Read, finding_id: uuid.UUID | None = None,
                 status_: str | None = Query(None, alias="status", max_length=20),
                 q: str | None = Query(None, max_length=100)) -> dict:
    return {"items": [service.script_dict(s) for s in service.find_scripts(
        session, principal.organization_id, finding_id=finding_id, status=status_, q=q)]}


@router.post("/scripts", status_code=status.HTTP_201_CREATED, summary="Generate a draft procedure and script")
def generate_script(payload: RemediationGenerate, request: Request, session: TenantSession,
                    principal: Write) -> dict:
    if payload.platform and payload.platform not in templates.PLATFORMS:
        raise HTTPException(422, f"unknown platform {payload.platform!r}")
    if not (payload.finding_id or payload.cve_id or payload.asset_id):
        raise HTTPException(422, "give a finding, a CVE or an asset")
    try:
        s = service.generate(session, principal.organization_id, actor_id=principal.user_id,
                             actor_label=principal.label, finding_id=payload.finding_id, cve_id=payload.cve_id,
                             asset_id=payload.asset_id, platform=payload.platform, params=payload.params,
                             title=payload.title)
    except service.RemediationError as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "remediation.script.generate", "remediation_script", s.id, s.title,
           {"platform": s.platform, "cve_id": s.cve_id, "finding_id": str(s.finding_id) if s.finding_id else None,
            "digest": s.digest})
    session.commit()
    return service.script_dict(s, full=True)


@router.get("/scripts/{script_id}", summary="One script with its history")
def get_script(script_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    s = _script(session, principal.organization_id, script_id)
    events = session.execute(select(RemediationScriptEvent).where(RemediationScriptEvent.script_id == s.id)
                             .order_by(RemediationScriptEvent.created_at)).scalars()
    return {**service.script_dict(s, full=True),
            "events": [{"event": e.event, "actor": e.actor_label, "note": e.note, "digest": e.digest,
                        "at": e.created_at.isoformat()} for e in events]}


@router.patch("/scripts/{script_id}", summary="Edit a script (an approved script returns to draft)")
def patch_script(script_id: uuid.UUID, payload: RemediationScriptPatch, request: Request, session: TenantSession,
                 principal: Write) -> dict:
    s = _script(session, principal.organization_id, script_id)
    before = {"status": s.status, "digest": s.digest}
    service.edit(session, s, actor_id=principal.user_id, actor_label=principal.label,
                 changes=payload.model_dump(exclude_unset=True))
    _audit(session, request, principal, "remediation.script.edit", "remediation_script", s.id, s.title,
           {"from": before, "to": {"status": s.status, "digest": s.digest}})
    session.commit()
    return service.script_dict(s, full=True)


@router.post("/scripts/{script_id}/polish", summary="Polish the procedure wording with a LOCAL AI provider")
def polish_script(script_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> dict:
    s = _script(session, principal.organization_id, script_id)
    result = service.polish(session, s, permissions=principal.permissions, is_superuser=principal.is_superuser,
                            user_id=principal.user_id, actor_label=principal.label)
    _audit(session, request, principal, "remediation.script.polish", "remediation_script", s.id, s.title,
           {"decision": result["decision"], "note": result["note"][:500]})
    session.commit()
    return {**result, "script": service.script_dict(s, full=True)}


def _review(action: str):  # noqa: ANN202
    def handler(script_id: uuid.UUID, request: Request, session: TenantSession, principal: Write,
                payload: RemediationReview | None = None) -> dict:
        if action == "approve":
            refuse_api_key(principal, "approving a script")
        s = _script(session, principal.organization_id, script_id)
        note = payload.note if payload else None
        try:
            if action == "submit":
                service.submit(session, s, actor_id=principal.user_id, actor_label=principal.label)
            elif action == "approve":
                service.approve(session, s, actor_id=principal.user_id, actor_label=principal.label, note=note)
            else:
                if not (note or "").strip():
                    raise service.RemediationError("say why the script is rejected")
                service.reject(session, s, actor_id=principal.user_id, actor_label=principal.label, note=note)
        except service.RemediationError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT if "must be someone" not in str(exc)
                                else status.HTTP_403_FORBIDDEN, str(exc)) from None
        _audit(session, request, principal, f"remediation.script.{action}", "remediation_script", s.id, s.title,
               {"digest": s.digest, "note": note})
        session.commit()
        return service.script_dict(s, full=True)

    handler.__name__ = f"{action}_script"
    return handler


router.post("/scripts/{script_id}/submit", summary="Submit for review")(_review("submit"))
router.post("/scripts/{script_id}/approve", summary="Approve (a different person from the author)")(_review("approve"))
router.post("/scripts/{script_id}/reject", summary="Reject with a reason")(_review("reject"))


@router.get("/scripts/{script_id}/download", summary="Download the script (approved, or clearly marked draft)")
def download_script(script_id: uuid.UUID, request: Request, session: TenantSession, principal: Read,
                    approved: bool = Query(True, description="refuse unless approved and unchanged since")) -> Response:
    s = _script(session, principal.organization_id, script_id)
    try:
        text = service.download_text(s, approved=approved)
    except service.RemediationError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    s.downloads = (s.downloads or 0) + 1
    service._event(session, s, "downloaded", principal.user_id, principal.label,
                   "approved" if approved else "draft")
    _audit(session, request, principal, "remediation.script.download", "remediation_script", s.id, s.title,
           {"approved": approved, "digest": s.digest})
    session.commit()
    ext = {"powershell": "ps1", "bash": "sh", "kubectl": "sh", "esxcli": "sh", "fortios": "txt"}.get(s.language, "txt")
    name = f"veyrs-{'approved' if approved else 'DRAFT'}-{s.platform}-{str(s.id)[:8]}.{ext}"
    return Response(content=text, media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"',
                             "X-VEYRS-Script-Digest": s.digest})


@router.delete("/scripts/{script_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Archive a script")
def archive_script(script_id: uuid.UUID, request: Request, session: TenantSession, principal: Delete) -> Response:
    s = _script(session, principal.organization_id, script_id)
    s.is_archived = True
    _audit(session, request, principal, "remediation.script.archive", "remediation_script", s.id, s.title, None)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
