"""Vendor advisories entered by hand or pasted from an e-mail (0.63.0).

parse -> preview -> create, then recheck: with `integrate: false` (what the
console sends) create only records the advisory, and recheck integrates it.
See services/advisories.py for the matching rules. Integrating raises findings
across the whole estate, so a team-scoped user can read advisories but not
create or recheck them.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from ...models import Cve, Finding, OPEN_STATES, VendorAdvisory, Vulnerability
from ...security import scope as team_scope
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import advisories as svc
from ...services import audit
from .schemas import Page

router = APIRouter(prefix="/advisories", tags=["vulnerability management"])

Reader = Annotated[Principal, Depends(require("vulnerability:read"))]
Checker = Annotated[Principal, Depends(require("finding:read", "asset:read"))]
Writer = Annotated[Principal, Depends(require("finding:write", "asset:read"))]

_ESTATE_WIDE = ("an advisory is checked against the whole estate; "
                "a team-scoped account cannot run it")


class AffectedRow(BaseModel):
    product: str | None = Field(default=None, max_length=300)
    #: Lowest affected version (inclusive).
    affected_from: str | None = Field(default=None, max_length=120)
    #: Highest affected version (inclusive).
    affected_to: str | None = Field(default=None, max_length=120)
    #: First version NOT affected (exclusive bound).
    fixed_below: str | None = Field(default=None, max_length=120)
    #: Exactly this version.
    exact: str | None = Field(default=None, max_length=120)
    #: Every version of the product (needs no bound).
    all_versions: bool = False
    fixed_in: str | None = Field(default=None, max_length=120)
    solution: str | None = Field(default=None, max_length=2000)


class AdvisoryDraft(BaseModel):
    title: str = Field(min_length=1, max_length=500)
    reference: str | None = Field(default=None, max_length=120)
    vendor: str | None = Field(default=None, max_length=200)
    product: str | None = Field(default=None, max_length=300)
    cve_ids: list[str] = Field(default_factory=list, max_length=50)
    cwe_ids: list[str] = Field(default_factory=list, max_length=50)
    severity: Literal["critical", "high", "medium", "low", "info"] | None = None
    cvss_vector: str | None = Field(default=None, max_length=400)
    tlp: Literal["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"] | None = None
    known_exploited: bool | None = None
    summary: str | None = Field(default=None, max_length=20000)
    solution: str | None = Field(default=None, max_length=20000)
    affected: list[AffectedRow] = Field(default_factory=list, max_length=200)


class AdvisoryCreate(AdvisoryDraft):
    #: The pasted text, stored with the advisory as evidence. Omit to keep nothing.
    source_text: str | None = Field(default=None, max_length=svc.MAX_TEXT)
    #: false: record it and check the inventory, but raise no CVE, finding or
    #: ticket until `POST /advisories/{id}/recheck`.
    integrate: bool = True
    #: The same `reference` is already recorded: write over it instead of answering 409.
    replace: bool = False


class ParseRequest(BaseModel):
    text: str = Field(min_length=1, max_length=svc.MAX_TEXT)


class AdvisoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    reference: str | None
    title: str
    vendor: str | None
    product: str | None
    cve_ids: list[str]
    severity: str | None
    cvss_base_score: float | None
    tlp: str | None
    #: Its CVEs, findings and tickets are in VEYRS.
    integrated: bool
    last_check: dict
    last_checked_at: dt.datetime | None
    created_by_label: str | None
    created_at: dt.datetime


def _draft(payload: AdvisoryDraft) -> dict:
    data = payload.model_dump(exclude={"source_text", "integrate", "replace"})
    data["affected"] = [r.model_dump() for r in payload.affected]
    return data


def _clean(payload: AdvisoryDraft) -> dict:
    try:
        return svc.clean_draft(_draft(payload))
    except svc.AdvisoryError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None


@router.post("/parse", summary="Read a pasted advisory into an editable draft (writes nothing)")
def parse(payload: ParseRequest, _: Reader) -> dict:
    return svc.parse_text(payload.text)


@router.post("/preview", summary="Which assets would this advisory affect? (writes nothing)")
def preview(payload: AdvisoryDraft, principal: Checker, session: TenantSession) -> dict:
    team_scope.refuse_if_restricted(principal.scope, _ESTATE_WIDE)
    clean = _clean(payload)
    check = svc.check_inventory(session, principal.organization_id, clean)
    return {**svc.with_known(session, principal.organization_id, check, clean["cve_ids"]),
            "cvss": clean.get("cvss")}


@router.post("", status_code=status.HTTP_201_CREATED,
             summary="Record an advisory and raise a finding on every affected asset")
def create(request: Request, payload: AdvisoryCreate, principal: Writer,
           session: TenantSession) -> dict:
    team_scope.refuse_if_restricted(principal.scope, _ESTATE_WIDE)
    _clean(payload)
    known = svc.recorded(session, principal.organization_id, payload.reference)
    if known is not None and not payload.replace:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            f"the advisory {known.reference} is already recorded")
    try:
        advisory, result = svc.create(
            session, principal.organization_id, _draft(payload),
            actor_id=principal.user_id, actor_label=principal.label,
            source_text=payload.source_text, integrate=payload.integrate, into=known)
    except svc.AdvisoryError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    audit.record(session, action="advisory.update" if known else "advisory.create", object_type="vendor_advisory",
                 object_id=advisory.id, object_label=advisory.reference or advisory.title,
                 changes={"cve_ids": advisory.cve_ids, "tlp": advisory.tlp,
                          "integrated": payload.integrate,
                          "findings": result["findings"], "counts": result["counts"],
                          "tickets": result["tickets"]},
                 **audit_actor(request, principal))
    session.commit()
    return {"id": str(advisory.id), **result}


@router.get("", response_model=Page[AdvisoryOut], summary="List advisories")
def list_advisories(
    principal: Reader, session: TenantSession,
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
) -> Page[AdvisoryOut]:
    stmt = select(VendorAdvisory).where(VendorAdvisory.organization_id == principal.organization_id)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(VendorAdvisory.title.ilike(like) | VendorAdvisory.reference.ilike(like)
                          | func.cast(VendorAdvisory.cve_ids, VendorAdvisory.title.type).ilike(like))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(stmt.order_by(VendorAdvisory.created_at.desc(), VendorAdvisory.id)
                           .offset((page - 1) * size).limit(size)).scalars().all()
    return Page.of([AdvisoryOut.model_validate(r) for r in rows], total, page, size)


def _get(session, principal: Principal, advisory_id: uuid.UUID) -> VendorAdvisory:
    row = session.get(VendorAdvisory, advisory_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "advisory not found")
    return row


@router.get("/{advisory_id}", summary="Advisory detail with its vulnerabilities and findings")
def detail(advisory_id: uuid.UUID, principal: Reader, session: TenantSession) -> dict:
    row = _get(session, principal, advisory_id)
    vuln_ids = [uuid.UUID(v) for v in row.vulnerability_ids or []]
    vulns = session.execute(select(Vulnerability).where(Vulnerability.id.in_(vuln_ids))
                            ).scalars().all() if vuln_ids else []
    # Every finding of its CVEs, whoever raised it: one a scanner had already is not raised twice.
    stmt = select(Finding.state, func.count()).where(
        Finding.organization_id == principal.organization_id,
        Finding.vulnerability_id.in_(vuln_ids))
    counts = dict(session.execute(team_scope.findings(stmt, principal.scope)
                                  .group_by(Finding.state)).all())
    return {
        **AdvisoryOut.model_validate(row).model_dump(mode="json"),
        **svc.draft_of(row),
        "cvss_version": row.cvss_version, "source_text": row.source_text,
        "vulnerabilities": [{"id": str(v.id), "cve_id": v.cve_id, "title": v.title,
                             # registered by an advisory, not published by NVD yet
                             "pending_cve": bool(v.cve_id) and getattr(
                                 session.get(Cve, v.cve_id), "source", None) == svc.CVE_SOURCE}
                            for v in vulns],
        "findings": {"open": sum(n for s, n in counts.items() if s in OPEN_STATES),
                     "total": sum(counts.values())},
    }


@router.get("/{advisory_id}/impact", summary="Which assets does it affect, and what VEYRS already has (writes nothing)")
def impact(advisory_id: uuid.UUID, principal: Checker, session: TenantSession) -> dict:
    team_scope.refuse_if_restricted(principal.scope, _ESTATE_WIDE)
    row = _get(session, principal, advisory_id)
    check = svc.check_inventory(session, principal.organization_id, svc.draft_of(row))
    return svc.with_known(session, principal.organization_id, check, list(row.cve_ids or []),
                          row.vulnerability_ids)


@router.post("/{advisory_id}/recheck",
             summary="Integrate the advisory (CVEs, findings, tickets), or bring it up to date")
def recheck(request: Request, advisory_id: uuid.UUID, principal: Writer,
            session: TenantSession) -> dict:
    team_scope.refuse_if_restricted(principal.scope, _ESTATE_WIDE)
    row = _get(session, principal, advisory_id)
    try:
        result = svc.recheck(session, principal.organization_id, row, actor_label=principal.label)
    except svc.AdvisoryError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    audit.record(session, action="advisory.recheck", object_type="vendor_advisory",
                 object_id=row.id, object_label=row.reference or row.title,
                 changes={"findings": result["findings"], "counts": result["counts"],
                          "tickets": result["tickets"], "linked": result["linked"]},
                 **audit_actor(request, principal))
    session.commit()
    return {"id": str(row.id), **result}
