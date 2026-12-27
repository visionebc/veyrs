"""Environmental CVSS re-score of a finding, and the compensating-controls report.

`risk:read` opens the calculator, previews and asks the AI; `risk:write` (the
permission of the plain Re-score button) stores or clears the re-score and,
with it, a dated exception to the KEV floor. Whoever holds `risk:write` approves
their own exception: the record names them and the date it ends.
"""
from __future__ import annotations

import csv
import io
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from ...engines import cvss
from ...security.deps import Principal, TenantSession, audit_actor as _actor, require
from ...services import audit
from ...services import cvss_environmental as envsvc
from ...services import risk as risk_service
from .findings import _get_finding

router = APIRouter(tags=["vulnerability management"])
Read = Annotated[Principal, Depends(require("risk:read"))]
Write = Annotated[Principal, Depends(require("risk:write"))]


class EnvPreview(BaseModel):
    base_vector: str = Field(max_length=400)
    metrics: dict[str, str] = Field(default_factory=dict)


class EnvPropose(BaseModel):
    base_vector: str = Field(max_length=400)
    controls: list[str] = Field(default_factory=list, max_length=20)


class EnvException(BaseModel):
    reason: str = Field(max_length=4000)
    until: str = Field(max_length=10)


class EnvApply(BaseModel):
    base_vector: str = Field(max_length=400)
    metrics: dict[str, str] = Field(default_factory=dict)
    controls: list[str] = Field(default_factory=list, max_length=20)
    reason: str = Field(max_length=4000)
    #: The proposal the analyst saw (metrics, rationale, summary, provider), kept
    #: so the report can show where they overrode it.
    ai: dict[str, Any] | None = None
    floor_exception: EnvException | None = None


def _label(principal: Principal) -> str:
    return getattr(principal, "label", None) or str(principal.user_id)


@router.get("/findings/{finding_id}/environmental",
            summary="What the environmental CVSS calculator of a finding needs")
def get_environmental(finding_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    finding = _get_finding(session, principal.organization_id, finding_id, principal.scope)
    return envsvc.context(session, finding)


@router.post("/findings/{finding_id}/environmental/preview",
             summary="Score base + environmental metrics without storing")
def preview_environmental(finding_id: uuid.UUID, payload: EnvPreview,
                          session: TenantSession, principal: Read) -> dict:
    _get_finding(session, principal.organization_id, finding_id, principal.scope)
    try:
        return envsvc.preview(payload.base_vector, payload.metrics)
    except (cvss.CVSSError, ValueError, KeyError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/findings/{finding_id}/environmental/propose",
             summary="Propose environmental metrics (inventory first, then the AI)")
def propose_environmental(finding_id: uuid.UUID, payload: EnvPropose,
                          session: TenantSession, principal: Read) -> dict:
    finding = _get_finding(session, principal.organization_id, finding_id, principal.scope)
    try:
        out = envsvc.propose(
            session, finding, base_vector=payload.base_vector, controls=payload.controls,
            permissions=frozenset(principal.permissions),
            is_superuser=getattr(principal, "is_superuser", False),
            user_id=principal.user_id, locale=getattr(principal, "locale", "en") or "en")
    except (cvss.CVSSError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    session.commit()  # the gateway's AI audit row
    return out


@router.put("/findings/{finding_id}/environmental",
            summary="Store the environmental re-score and re-score the finding")
def put_environmental(finding_id: uuid.UUID, payload: EnvApply, request: Request,
                      session: TenantSession, principal: Write) -> dict:
    finding = _get_finding(session, principal.organization_id, finding_id, principal.scope)
    before = {"risk_score": finding.risk_score, "environmental": finding.environmental}
    try:
        record = envsvc.apply(
            session, finding, base_vector=payload.base_vector, metrics=payload.metrics,
            controls=payload.controls, reason=payload.reason, user_id=principal.user_id,
            user_label=_label(principal), ai=payload.ai,
            exception=payload.floor_exception.model_dump() if payload.floor_exception else None)
    except (cvss.CVSSError, KeyError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    profile = risk_service.resolve_profile(session, principal.organization_id)
    risk_service.score_finding(session, finding, profile=profile,
                               reason="environmental CVSS re-score")
    audit.record(session, action="finding.environmental_rescore", object_type="finding",
                 object_id=str(finding.id), object_label=finding.title,
                 **_actor(request, principal),
                 changes=audit.diff(before, {"risk_score": finding.risk_score,
                                             "environmental": record}))
    session.commit()
    return {"environmental": record, "risk_score": finding.risk_score,
            "risk_level": finding.risk_level}


@router.delete("/findings/{finding_id}/environmental",
               summary="Drop the environmental re-score (back to the base CVSS)")
def delete_environmental(finding_id: uuid.UUID, request: Request,
                         session: TenantSession, principal: Write) -> dict:
    finding = _get_finding(session, principal.organization_id, finding_id, principal.scope)
    if finding.environmental is None:
        raise HTTPException(status_code=404, detail="this finding has no environmental re-score")
    before = finding.environmental
    finding.environmental = None
    profile = risk_service.resolve_profile(session, principal.organization_id)
    risk_service.score_finding(session, finding, profile=profile,
                               reason="environmental re-score removed")
    audit.record(session, action="finding.environmental_cleared", object_type="finding",
                 object_id=str(finding.id), object_label=finding.title,
                 **_actor(request, principal),
                 changes=audit.diff({"environmental": before}, {"environmental": None}))
    session.commit()
    return {"risk_score": finding.risk_score, "risk_level": finding.risk_level}


CSV_COLUMNS = (
    "finding_id", "title", "state", "cve", "asset", "exposure", "kev", "cvss_version",
    "base_vector", "base_score", "environmental_vector", "environmental_score",
    "risk_score", "risk_level", "asset_controls", "finding_controls", "reason", "set_by",
    "set_at", "ai_summary", "ai_overridden", "exception_reason", "exception_until",
    "exception_approved_by", "exception_lapsed",
)


@router.get("/findings-environmental/report",
            summary="Compensating-controls report: every environmental re-score")
def environmental_report(session: TenantSession, principal: Read, format: str = "json"):
    rows = envsvc.report_rows(session, principal.organization_id, principal.scope)
    if format != "csv":
        return {"items": rows, "count": len(rows)}
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for row in rows:
        flat = dict(row)
        for key in ("asset_controls", "finding_controls"):
            flat[key] = ", ".join(row[key])
        flat["ai_overridden"] = "; ".join(f"{k}: AI {v['ai']} -> {v['analyst']}"
                                          for k, v in row["ai_overridden"].items())
        # a cell that starts with = + - @ is a formula in a spreadsheet
        writer.writerow({k: ("'" + str(v) if isinstance(v, str) and v[:1] in "=+-@" else v)
                         for k, v in flat.items()})
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             'attachment; filename="veyrs-compensating-controls.csv"'})
