"""GRC API (`/grc`). Mounted behind the module guard (404 `module_disabled` while off).

Permissions: ``grc:read`` (library, posture, evidence, assessments, SoA,
packages), ``grc:write`` (policies drafts, results, scope, snapshots, plans,
exception requests, finding links, collector runs, packages), ``grc:admin``
(approve a policy version, decide an exception, re-seed the library -- the
latter also platform-admin, because the library is installation-wide),
``grc:delete`` (delete a treatment plan). Every write is audited.

Team-scoped principals are refused (tag "GRC" is in scope.REFUSED_TAGS):
compliance answers for the whole estate.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from ...api.v1.updates import platform_admin
from ...models import (
    AssessmentStatus, ComplianceAssessment, ComplianceControl, ComplianceFramework,
    ControlImplementation, Finding,
)
from ... import modules
from ...i18n import N_, gettext, request_locale
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit, reporting
from . import assessments, catalog, evidence, governance, package, service
from .catalog import mapping
from .models import GrcAuditPackage, GrcException, GrcPolicy, GrcTreatmentPlan

router = APIRouter(prefix="/grc", tags=["GRC"])
#: The heading of the crosswalk block. The concepts and control titles under it
#: are reference data and stay English (docs/functional/i18n.md).
MAPPING_LABEL = N_("VEYRS mapping (editorial, not publisher-endorsed)")

Read = Annotated[Principal, Depends(require("grc:read"))]
Write = Annotated[Principal, Depends(require("grc:write"))]
Admin = Annotated[Principal, Depends(require("grc:admin"))]
Delete = Annotated[Principal, Depends(require("grc:delete"))]


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _422(exc: Exception) -> HTTPException:
    return HTTPException(422, str(exc))


def _404(what: str) -> HTTPException:
    return HTTPException(404, f"{what} not found")


def _framework(session, principal: Principal, framework_id: uuid.UUID) -> ComplianceFramework:  # noqa: ANN001
    fw = service.visible_framework(session, principal.organization_id, framework_id)
    if fw is None:
        raise _404("framework")
    return fw


def _control(session, principal: Principal, control_id: uuid.UUID) -> ComplianceControl:  # noqa: ANN001
    c = service.visible_control(session, principal.organization_id, control_id)
    if c is None:
        raise _404("control")
    return c


def _assessment(session, principal: Principal, assessment_id: uuid.UUID) -> ComplianceAssessment:  # noqa: ANN001
    a = assessments.get_assessment(session, principal.organization_id, assessment_id)
    if a is None:
        raise _404("assessment")
    return a


def _export(data: dict, tables: list, fmt: str, slug: str, title: str, session, principal,  # noqa: ANN001
            params: dict) -> Response:
    report = {"provenance": reporting.provenance_for(session, principal.organization_id, slug,
                                                     title, params), "data": data}
    try:
        payload, ctype, filename = reporting.render_document(report, tables, fmt, slug=slug,
                                                             title=title)
    except reporting.ReportError as exc:
        raise _422(exc) from exc
    return Response(content=payload, media_type=ctype,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


# ==========================================================================
# Library, controls, mapping
# ==========================================================================
@router.get("/library")
def library(session: TenantSession, principal: Read) -> dict[str, Any]:
    state = service.library_state(session)
    installed = {(f.slug, f.version): f for f in session.execute(select(ComplianceFramework).where(
        ComplianceFramework.organization_id.is_(None))).scalars()}
    counts = dict(session.execute(select(ComplianceControl.framework_id,
                                         func.count(ComplianceControl.id))
                                  .group_by(ComplianceControl.framework_id)).all())
    out = []
    for cat in catalog.catalogues():
        fw = installed.get((cat["slug"], cat["version"]))
        out.append({"slug": cat["slug"], "name": cat["name"], "version": cat["version"],
                    "publisher": cat["publisher"], "licence_note": cat["licence_note"],
                    "source_url": cat["source_url"], "is_partial": cat["is_partial"],
                    "entries": len(cat["controls"]),
                    "leaf_controls": sum(1 for r in cat["controls"]
                                         if service.is_leaf(cat["slug"], r["ref"])),
                    "stats": cat.get("stats"), "generated_from": cat.get("generated_from"),
                    "installed": fw is not None, "framework_id": str(fw.id) if fw else None,
                    "installed_entries": counts.get(fw.id, 0) if fw else 0})
    return {"library_version": catalog.LIBRARY_VERSION,
            "installed_version": state.get("library_version"),
            "seeded_at": state.get("seeded_at"), "adopted": state.get("adopted", []),
            "attack": {"note": "MITRE ATT&CK techniques are referenced by ID from the mapping "
                               "table; the technique catalogue belongs to the detection module.",
                       "techniques": sorted({t for c in mapping.CONCEPTS for t in c["attack"]})},
            "catalogues": out}


@router.post("/library/seed")
def seed(request: Request, session: TenantSession, principal: Admin) -> dict[str, Any]:
    platform_admin(principal)
    stats = service.seed_library(session, force=True)
    _audit(session, request, principal, "grc.library.seeded", "grc_library",
           catalog.LIBRARY_VERSION, catalog.LIBRARY_VERSION,
           {k: v for k, v in stats.items() if k != "adopted"})
    session.commit()
    return stats


def _control_out(fw: ComplianceFramework, c: ComplianceControl, impl: ControlImplementation | None
                 ) -> dict[str, Any]:
    return {"id": str(c.id), "framework": fw.slug, "ref": c.ref, "title": c.title,
            "theme": c.theme, "parent_ref": c.parent_ref,
            "has_text": bool(c.normative_text), "leaf": service.is_leaf(fw.slug, c.ref),
            "meta": catalog.control_meta().get((fw.slug, c.ref), {}),
            "status": impl.status if impl else "not_assessed",
            "mapped": sum(len(v) for v in (c.crosswalk or {}).values())}


@router.get("/frameworks/{framework_id}/controls")
def framework_controls(framework_id: uuid.UUID, session: TenantSession, principal: Read,
                       q: str | None = Query(default=None, max_length=200),
                       leaf: bool | None = Query(default=None),
                       theme: str | None = Query(default=None, max_length=200),
                       ig: int | None = Query(default=None, ge=1, le=3),
                       baseline: str | None = Query(default=None, pattern="^(low|moderate|high)$"),
                       level: str | None = Query(default=None, pattern="^L[123]$"),
                       offset: int = Query(default=0, ge=0),
                       limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    fw = _framework(session, principal, framework_id)
    impls = {i.control_id: i for i in session.execute(select(ControlImplementation).where(
        ControlImplementation.organization_id == principal.organization_id)).scalars()}
    rows = []
    for c in session.execute(select(ComplianceControl).where(
            ComplianceControl.framework_id == fw.id).order_by(ComplianceControl.sort_order)).scalars():
        item = _control_out(fw, c, impls.get(c.id))
        meta = item["meta"]
        if leaf is not None and item["leaf"] != leaf:
            continue
        if theme and c.theme != theme:
            continue
        if q and q.lower() not in f"{c.ref} {c.title}".lower():
            continue
        if ig and not (meta.get("ig") and meta["ig"] <= ig):
            continue
        if baseline and baseline not in (meta.get("baselines") or []):
            continue
        if level and level not in (meta.get("levels") or []):
            continue
        rows.append(item)
    themes = sorted({c for (c,) in session.execute(select(ComplianceControl.theme).where(
        ComplianceControl.framework_id == fw.id).distinct()) if c})
    return {"framework": {"id": str(fw.id), "slug": fw.slug, "name": fw.name, "version": fw.version,
                          "is_partial": fw.is_partial, "disclaimer": fw.coverage_disclaimer,
                          "licence_note": fw.licence_note, "source_url": fw.source_url},
            "themes": themes, "total": len(rows), "items": rows[offset:offset + limit]}


@router.get("/controls/{control_id}")
def control_detail(control_id: uuid.UUID, request: Request, session: TenantSession,
                   principal: Read) -> dict[str, Any]:
    c = _control(session, principal, control_id)
    org = principal.organization_id
    fw = session.get(ComplianceFramework, c.framework_id)
    impl = session.execute(select(ControlImplementation).where(
        ControlImplementation.organization_id == org,
        ControlImplementation.control_id == c.id)).scalar_one_or_none()
    ev = service.evidence_for_control(session, org, c)
    ref = f"{fw.slug}:{c.ref}"
    concepts = [{"key": k["key"], "title": k["title"], "basis": k["basis"],
                 "attack": k["attack"], "collectors": k["collectors"],
                 "members": k["members"]} for k in mapping.concepts_for(fw.slug, c.ref)]
    equivalents = []
    for slug, refs in mapping.equivalents(fw.slug, c.ref).items():
        for r in refs:
            other = service.resolve_control(session, org, f"{slug}:{r}")
            equivalents.append({"framework": slug, "ref": r,
                                "control_id": str(other.id) if other else None,
                                "title": other.title if other else None})
    plans = [governance.plan_dict(p) for p in session.execute(select(GrcTreatmentPlan).where(
        GrcTreatmentPlan.organization_id == org)).scalars() if str(c.id) in (p.control_ids or [])]
    return {
        "control": {**_control_out(fw, c, impl), "normative_text": c.normative_text,
                    "veyrs_guidance": c.veyrs_guidance, "automation_signal": c.automation_signal},
        "framework": {"id": str(fw.id), "slug": fw.slug, "name": fw.name, "version": fw.version,
                      "licence_note": fw.licence_note, "source_url": fw.source_url,
                      "is_partial": fw.is_partial},
        "implementation": {"status": impl.status if impl else "not_assessed",
                           "statement": impl.statement if impl else None,
                           "justification": impl.justification if impl else None,
                           "next_review_at": impl.next_review_at.isoformat()
                           if impl and impl.next_review_at else None},
        "mapping": {"label": gettext(MAPPING_LABEL, request_locale(request, session, principal)),
                    "concepts": concepts, "equivalents": equivalents},
        "evidence": ev, "evidence_status": service.evidence_status(ev),
        "policies": [governance.policy_dict(session, p)
                     for p in governance.policies_for_control(session, org, ref)],
        "exceptions": [governance.exception_dict(e) for e in session.execute(
            select(GrcException).where(GrcException.organization_id == org,
                                       GrcException.control_id == c.id)).scalars()],
        "findings": service.findings_for_control(session, org, c.id),
        "treatment_plans": plans,
    }


@router.get("/mappings")
def mappings(request: Request, session: TenantSession, principal: Read,
             framework: str | None = Query(default=None, max_length=60),
             ref: str | None = Query(default=None, max_length=40)) -> dict[str, Any]:
    rows = mapping.CONCEPTS if not (framework and ref) else mapping.concepts_for(framework, ref)
    return {"label": gettext(MAPPING_LABEL, request_locale(request, session, principal)),
            "concepts": [dict(c) for c in rows]}


@router.get("/attack/{technique_id}/controls")
def attack_controls(technique_id: str, session: TenantSession, principal: Read) -> dict[str, Any]:
    if not technique_id.upper().startswith("T") or len(technique_id) > 12:
        raise HTTPException(422, "technique ids look like T1190 or T1059.001")
    out = []
    for slug, ref in mapping.controls_for_technique(technique_id):
        c = service.resolve_control(session, principal.organization_id, f"{slug}:{ref}")
        if c is not None:
            out.append({"control_id": str(c.id), "framework": slug, "ref": ref, "title": c.title})
    return {"technique_id": technique_id.upper(), "controls": out}


@router.get("/posture")
def posture(request: Request, session: TenantSession, principal: Read) -> dict[str, Any]:
    locale = request_locale(request, session, principal)
    off: dict[str, list[str]] = {}
    for collector, keys in evidence.blocked_collectors().items():
        for key in keys:
            off.setdefault(key, []).append(collector)
    return {"frameworks": service.posture(session, principal.organization_id),
            "modules_off": [{"module": k, "name": modules.display_name(k, locale)
                             if k in modules.registry() else k, "collectors": v}
                            for k, v in sorted(off.items())],
            "note": ("implemented_ratio is the organization's own assessed claims over "
                     "applicable controls; it is not a conformance grade. measurable_controls "
                     "counts only collectors whose modules are switched on.")}


# ==========================================================================
# Evidence collectors
# ==========================================================================
class GrcCollectorRun(BaseModel):
    collectors: list[str] = Field(default_factory=list, max_length=20)


@router.get("/collectors")
def collectors(session: TenantSession, principal: Read) -> dict[str, Any]:
    results = evidence.evaluate(session, principal.organization_id)
    session.rollback()                  # evaluation is read-only
    return {"outcomes": list(service.OUTCOMES), "coverage_target": evidence.COVERAGE_TARGET,
            "minimum_sample": evidence.MIN_SAMPLE,
            "collectors": [r.as_dict() for r in results]}


@router.post("/collectors/run")
def run_collectors(payload: GrcCollectorRun, request: Request, session: TenantSession,
                   principal: Write) -> dict[str, Any]:
    unknown = set(payload.collectors) - set(evidence.COLLECTORS)
    if unknown:
        raise HTTPException(422, f"unknown collector(s) {sorted(unknown)}")
    result = evidence.collect(session, principal.organization_id, payload.collectors or None)
    _audit(session, request, principal, "grc.evidence.collected", "grc_collector", None,
           ",".join(payload.collectors) or "all", {"evidence_written": result["evidence_written"]})
    session.commit()
    return result


# ==========================================================================
# Finding <-> control links
# ==========================================================================
class GrcFindingLink(BaseModel):
    control_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)
    rationale: str | None = Field(default=None, max_length=2000)


def _finding(session, principal: Principal, finding_id: uuid.UUID) -> Finding:  # noqa: ANN001
    f = session.get(Finding, finding_id)
    if f is None or f.organization_id != principal.organization_id:
        raise _404("finding")
    return f


@router.get("/findings/{finding_id}/controls")
def finding_controls(finding_id: uuid.UUID, session: TenantSession, principal: Read,
                     technique: list[str] = Query(default_factory=list)) -> dict[str, Any]:
    f = _finding(session, principal, finding_id)
    linked = service.controls_for_finding(session, principal.organization_id, finding_id)
    have = {x["control_id"] for x in linked}
    suggested = [s for s in service.suggest_controls(session, principal.organization_id, f,
                                                     technique[:10]) if s["control_id"] not in have]
    return {"finding_id": str(finding_id), "controls": linked, "suggestions": suggested}


@router.post("/findings/{finding_id}/controls", status_code=201)
def link_finding(finding_id: uuid.UUID, payload: GrcFindingLink, request: Request,
                 session: TenantSession, principal: Write) -> dict[str, Any]:
    _finding(session, principal, finding_id)
    try:
        linked = service.link_finding(session, principal.organization_id, finding_id,
                                      payload.control_ids, rationale=payload.rationale,
                                      actor_id=principal.user_id)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    _audit(session, request, principal, "grc.finding.linked", "finding", finding_id, None,
           {"control_ids": linked})
    session.commit()
    return {"finding_id": str(finding_id), "linked": linked}


@router.delete("/findings/{finding_id}/controls/{control_id}", status_code=204)
def unlink_finding(finding_id: uuid.UUID, control_id: uuid.UUID, request: Request,
                   session: TenantSession, principal: Write) -> Response:
    _finding(session, principal, finding_id)
    if not service.unlink_finding(session, principal.organization_id, finding_id, control_id):
        raise _404("link")
    _audit(session, request, principal, "grc.finding.unlinked", "finding", finding_id, None,
           {"control_id": str(control_id)})
    session.commit()
    return Response(status_code=204)


# ==========================================================================
# Policies
# ==========================================================================
class GrcPolicyCreate(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    body: str = Field(min_length=1, max_length=200_000)
    category: str | None = Field(default=None, max_length=80)
    owner_id: uuid.UUID | None = None
    owner_label: str | None = Field(default=None, max_length=200)
    review_period_days: int = Field(default=365, ge=0, le=3650)
    control_refs: list[str] = Field(default_factory=list, max_length=200)
    tags: list[str] = Field(default_factory=list, max_length=30)


class GrcPolicyPatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    category: str | None = Field(default=None, max_length=80)
    owner_id: uuid.UUID | None = None
    owner_label: str | None = Field(default=None, max_length=200)
    review_period_days: int | None = Field(default=None, ge=0, le=3650)
    control_refs: list[str] | None = Field(default=None, max_length=200)
    tags: list[str] | None = Field(default=None, max_length=30)


class GrcPolicyVersionIn(BaseModel):
    body: str = Field(min_length=1, max_length=200_000)
    change_note: str | None = Field(default=None, max_length=2000)


def _policy(session, principal: Principal, policy_id: uuid.UUID) -> GrcPolicy:  # noqa: ANN001
    p = session.get(GrcPolicy, policy_id)
    if p is None or p.organization_id != principal.organization_id:
        raise _404("policy")
    return p


@router.get("/policies")
def list_policies(session: TenantSession, principal: Read,
                  status: str | None = Query(default=None, max_length=20),
                  overdue: bool | None = Query(default=None)) -> dict[str, Any]:
    stmt = select(GrcPolicy).where(GrcPolicy.organization_id == principal.organization_id)
    if status:
        stmt = stmt.where(GrcPolicy.status == status)
    rows = [governance.policy_dict(session, p) for p in
            session.execute(stmt.order_by(GrcPolicy.code)).scalars()]
    if overdue is not None:
        rows = [r for r in rows if r["review_overdue"] == overdue]
    return {"items": rows, "total": len(rows)}


@router.post("/policies", status_code=201)
def create_policy(payload: GrcPolicyCreate, request: Request, session: TenantSession,
                  principal: Write) -> dict[str, Any]:
    try:
        p = governance.create_policy(session, principal.organization_id,
                                     actor_label=principal.label, **payload.model_dump())
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, "grc.policy.created", "grc_policy", p.id, p.code)
    session.commit()
    return governance.policy_dict(session, p, with_versions=True)


@router.get("/policies/{policy_id}")
def get_policy(policy_id: uuid.UUID, session: TenantSession, principal: Read) -> dict[str, Any]:
    return governance.policy_dict(session, _policy(session, principal, policy_id), with_versions=True)


@router.patch("/policies/{policy_id}")
def patch_policy(policy_id: uuid.UUID, payload: GrcPolicyPatch, request: Request,
                 session: TenantSession, principal: Write) -> dict[str, Any]:
    p = _policy(session, principal, policy_id)
    changes = payload.model_dump(exclude_unset=True)
    if "control_refs" in changes:
        try:
            changes["control_refs"] = governance._check_refs(session, principal.organization_id,
                                                             changes["control_refs"] or [])
        except service.GrcError as exc:
            raise _422(exc) from exc
    before = {k: getattr(p, k) for k in changes}
    for k, v in changes.items():
        setattr(p, k, v)
    session.flush()
    _audit(session, request, principal, "grc.policy.updated", "grc_policy", p.id, p.code,
           audit.diff({k: str(v) for k, v in before.items()},
                      {k: str(getattr(p, k)) for k in changes}))
    session.commit()
    return governance.policy_dict(session, p)


@router.post("/policies/{policy_id}/versions", status_code=201)
def add_policy_version(policy_id: uuid.UUID, payload: GrcPolicyVersionIn, request: Request,
                       session: TenantSession, principal: Write) -> dict[str, Any]:
    p = _policy(session, principal, policy_id)
    try:
        v = governance.add_version(session, p, body=payload.body, change_note=payload.change_note,
                                   actor_label=principal.label)
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, "grc.policy.version_added", "grc_policy", p.id, p.code,
           {"version": v.version, "sha256": v.content_hash})
    session.commit()
    return governance.policy_dict(session, p, with_versions=True)


@router.post("/policies/{policy_id}/submit")
def submit_policy(policy_id: uuid.UUID, request: Request, session: TenantSession,
                  principal: Write) -> dict[str, Any]:
    p = _policy(session, principal, policy_id)
    try:
        governance.submit_policy(session, p)
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, "grc.policy.submitted", "grc_policy", p.id, p.code)
    session.commit()
    return governance.policy_dict(session, p)


@router.post("/policies/{policy_id}/versions/{number}/approve")
def approve_policy(policy_id: uuid.UUID, number: int, request: Request, session: TenantSession,
                   principal: Admin) -> dict[str, Any]:
    p = _policy(session, principal, policy_id)
    try:
        v = governance.approve_version(session, p, number, approver_id=principal.user_id,
                                       approver_label=principal.label)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, "grc.policy.approved", "grc_policy", p.id, p.code,
           {"version": v.version, "sha256": v.content_hash})
    session.commit()
    return governance.policy_dict(session, p, with_versions=True)


@router.post("/policies/{policy_id}/retire")
def retire_policy(policy_id: uuid.UUID, request: Request, session: TenantSession,
                  principal: Admin) -> dict[str, Any]:
    p = _policy(session, principal, policy_id)
    governance.retire_policy(session, p)
    _audit(session, request, principal, "grc.policy.retired", "grc_policy", p.id, p.code)
    session.commit()
    return governance.policy_dict(session, p)


# ==========================================================================
# Assessments
# ==========================================================================
class GrcAssessmentCreate(BaseModel):
    framework_id: uuid.UUID
    name: str = Field(min_length=1, max_length=240)
    assessor: str | None = Field(default=None, max_length=200)
    started_on: dt.date | None = None
    scope: dict[str, Any] = Field(default_factory=dict)


class GrcScopeIn(BaseModel):
    scope: dict[str, Any]


class GrcResultIn(BaseModel):
    status: str
    justification: str | None = Field(default=None, max_length=10_000)
    evidence_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)
    finding_ids: list[uuid.UUID] = Field(default_factory=list, max_length=200)


class GrcSnapshotIn(BaseModel):
    label: str = Field(min_length=1, max_length=200)


class GrcCompleteIn(BaseModel):
    summary: str | None = Field(default=None, max_length=10_000)


def _assessment_out(session, principal: Principal, a: ComplianceAssessment) -> dict[str, Any]:  # noqa: ANN001
    view = assessments.results_view(session, principal.organization_id, a, limit=0)
    fw = session.get(ComplianceFramework, a.framework_id)
    return {"id": str(a.id), "name": a.name, "status": a.status, "assessor": a.assessor,
            "framework_id": str(a.framework_id), "framework": fw.slug if fw else None,
            "framework_name": f"{fw.name} {fw.version}" if fw else None,
            "started_on": a.started_on.isoformat() if a.started_on else None,
            "completed_on": a.completed_on.isoformat() if a.completed_on else None,
            "scope": assessments.get_scope(session, principal.organization_id, a.id),
            "counts": view["counts"], "controls": view["controls"], "summary": a.summary}


@router.get("/assessments")
def list_assessments(session: TenantSession, principal: Read) -> dict[str, Any]:
    rows = session.execute(select(ComplianceAssessment).where(
        ComplianceAssessment.organization_id == principal.organization_id)
        .order_by(ComplianceAssessment.created_at.desc()).limit(200)).scalars().all()
    return {"items": [_assessment_out(session, principal, a) for a in rows], "total": len(rows)}


@router.post("/assessments", status_code=201)
def create_assessment(payload: GrcAssessmentCreate, request: Request, session: TenantSession,
                      principal: Write) -> dict[str, Any]:
    _framework(session, principal, payload.framework_id)
    a = ComplianceAssessment(organization_id=principal.organization_id,
                             framework_id=payload.framework_id, name=payload.name,
                             assessor=payload.assessor or principal.label,
                             status=AssessmentStatus.IN_PROGRESS.value,
                             started_on=payload.started_on or dt.date.today())
    session.add(a)
    session.flush()
    try:
        assessments.set_scope(session, principal.organization_id, a, payload.scope)
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, "grc.assessment.created", "compliance_assessment",
           a.id, a.name)
    session.commit()
    return _assessment_out(session, principal, a)


@router.get("/assessments/{assessment_id}")
def get_assessment(assessment_id: uuid.UUID, session: TenantSession, principal: Read) -> dict[str, Any]:
    a = _assessment(session, principal, assessment_id)
    out = _assessment_out(session, principal, a)
    out["snapshots"] = assessments.snapshots(session, principal.organization_id, a.id)
    return out


@router.put("/assessments/{assessment_id}/scope")
def put_scope(assessment_id: uuid.UUID, payload: GrcScopeIn, request: Request,
              session: TenantSession, principal: Write) -> dict[str, Any]:
    a = _assessment(session, principal, assessment_id)
    if a.status == AssessmentStatus.COMPLETE.value:
        raise HTTPException(409, "the assessment is complete")
    try:
        scope = assessments.set_scope(session, principal.organization_id, a, payload.scope)
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, "grc.assessment.scoped", "compliance_assessment",
           a.id, a.name, {"scope": scope})
    session.commit()
    return {"scope": scope}


@router.get("/assessments/{assessment_id}/results")
def results(assessment_id: uuid.UUID, session: TenantSession, principal: Read,
            status: str | None = Query(default=None, max_length=20),
            q: str | None = Query(default=None, max_length=200),
            offset: int = Query(default=0, ge=0),
            limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    a = _assessment(session, principal, assessment_id)
    return assessments.results_view(session, principal.organization_id, a, offset=offset,
                                    limit=limit, status=status, q=q)


@router.put("/assessments/{assessment_id}/results/{control_id}")
def put_result(assessment_id: uuid.UUID, control_id: uuid.UUID, payload: GrcResultIn,
               request: Request, session: TenantSession, principal: Write) -> dict[str, Any]:
    a = _assessment(session, principal, assessment_id)
    c = _control(session, principal, control_id)
    try:
        r = assessments.record_result(session, principal.organization_id, a, c,
                                      status=payload.status, justification=payload.justification,
                                      assessor_id=principal.user_id, assessor_label=principal.label,
                                      evidence_ids=payload.evidence_ids,
                                      finding_ids=payload.finding_ids)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, "grc.assessment.result", "compliance_assessment",
           a.id, f"{a.name}: {c.ref}", {"control": c.ref, "status": r.status})
    session.commit()
    return assessments._result_dict(r)


@router.get("/assessments/{assessment_id}/results/{control_id}/history")
def result_history(assessment_id: uuid.UUID, control_id: uuid.UUID, session: TenantSession,
                   principal: Read) -> dict[str, Any]:
    a = _assessment(session, principal, assessment_id)
    return {"items": assessments.history(session, principal.organization_id, a.id, control_id)}


@router.post("/assessments/{assessment_id}/snapshots", status_code=201)
def snapshot(assessment_id: uuid.UUID, payload: GrcSnapshotIn, request: Request,
             session: TenantSession, principal: Write) -> dict[str, Any]:
    a = _assessment(session, principal, assessment_id)
    s = assessments.take_snapshot(session, principal.organization_id, a, label=payload.label,
                                  actor_label=principal.label)
    _audit(session, request, principal, "grc.assessment.snapshot", "compliance_assessment",
           a.id, a.name, {"snapshot": str(s.id), "sha256": s.content_hash})
    session.commit()
    return {"id": str(s.id), "content_hash": s.content_hash, "taken_at": s.taken_at.isoformat()}


@router.get("/assessments/{assessment_id}/snapshots/{snapshot_id}")
def get_snapshot(assessment_id: uuid.UUID, snapshot_id: uuid.UUID, session: TenantSession,
                 principal: Read) -> dict[str, Any]:
    from .models import GrcAssessmentSnapshot

    s = session.get(GrcAssessmentSnapshot, snapshot_id)
    if s is None or s.organization_id != principal.organization_id or s.assessment_id != assessment_id:
        raise _404("snapshot")
    return {"id": str(s.id), "label": s.label, "taken_at": s.taken_at.isoformat(),
            "content_hash": s.content_hash, "data": s.data}


@router.post("/assessments/{assessment_id}/complete")
def complete_assessment(assessment_id: uuid.UUID, payload: GrcCompleteIn, request: Request,
                        session: TenantSession, principal: Write) -> dict[str, Any]:
    a = _assessment(session, principal, assessment_id)
    try:
        out = assessments.complete(session, principal.organization_id, a,
                                   actor_label=principal.label, summary=payload.summary)
    except service.GrcError as exc:
        raise HTTPException(409, str(exc)) from exc
    _audit(session, request, principal, "grc.assessment.completed", "compliance_assessment",
           a.id, a.name, out)
    session.commit()
    return out


# ==========================================================================
# Statement of applicability
# ==========================================================================
@router.get("/frameworks/{framework_id}/soa", response_model=None)
def soa(framework_id: uuid.UUID, request: Request, session: TenantSession, principal: Read,
        assessment_id: uuid.UUID | None = Query(default=None),
        format: str = Query(default="json", pattern="^(json|csv|xlsx|pdf)$")) -> Any:
    fw = _framework(session, principal, framework_id)
    a = _assessment(session, principal, assessment_id) if assessment_id else None
    if a is not None and a.framework_id != fw.id:
        raise HTTPException(422, "the assessment is for another framework")
    data = assessments.statement_of_applicability(session, principal.organization_id, fw, a)
    if format == "json":
        return data
    title = f"Statement of Applicability - {fw.name} {fw.version}"
    _audit(session, request, principal, "grc.soa.exported", "compliance_framework", fw.id,
           fw.slug, {"format": format, "assessment": str(a.id) if a else None})
    session.commit()
    return _export(data, assessments.soa_tables(data), format, "grc-soa", title, session,
                   principal, {"framework": fw.slug, "assessment": a.name if a else None})


# ==========================================================================
# Treatment plans
# ==========================================================================
class GrcPlanAction(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    done: bool = False
    due_on: dt.date | None = None


class GrcPlanCreate(BaseModel):
    risk_id: uuid.UUID
    title: str = Field(min_length=1, max_length=300)
    strategy: str
    owner_id: uuid.UUID | None = None
    owner_label: str | None = Field(default=None, max_length=200)
    due_on: dt.date | None = None
    control_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)
    actions: list[GrcPlanAction] = Field(default_factory=list, max_length=100)
    target_residual_score: int | None = Field(default=None, ge=1, le=25)
    notes: str | None = Field(default=None, max_length=10_000)


class GrcPlanPatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    strategy: str | None = None
    status: str | None = None
    owner_label: str | None = Field(default=None, max_length=200)
    due_on: dt.date | None = None
    control_ids: list[uuid.UUID] | None = Field(default=None, max_length=100)
    actions: list[GrcPlanAction] | None = Field(default=None, max_length=100)
    target_residual_score: int | None = Field(default=None, ge=1, le=25)
    notes: str | None = Field(default=None, max_length=10_000)


def _plan(session, principal: Principal, plan_id: uuid.UUID) -> GrcTreatmentPlan:  # noqa: ANN001
    p = session.get(GrcTreatmentPlan, plan_id)
    if p is None or p.organization_id != principal.organization_id:
        raise _404("treatment plan")
    return p


@router.get("/treatment-plans")
def list_plans(session: TenantSession, principal: Read,
               risk_id: uuid.UUID | None = Query(default=None),
               status: str | None = Query(default=None, max_length=20)) -> dict[str, Any]:
    stmt = select(GrcTreatmentPlan).where(GrcTreatmentPlan.organization_id == principal.organization_id)
    if risk_id:
        stmt = stmt.where(GrcTreatmentPlan.risk_id == risk_id)
    if status:
        stmt = stmt.where(GrcTreatmentPlan.status == status)
    rows = [governance.plan_dict(p) for p in session.execute(
        stmt.order_by(GrcTreatmentPlan.due_on.asc().nullslast())).scalars()]
    return {"items": rows, "total": len(rows)}


@router.post("/treatment-plans", status_code=201)
def create_plan(payload: GrcPlanCreate, request: Request, session: TenantSession,
                principal: Write) -> dict[str, Any]:
    data = payload.model_dump()
    data["actions"] = [{**a, "due_on": a["due_on"].isoformat() if a.get("due_on") else None}
                       for a in data["actions"]]
    try:
        p = governance.create_plan(session, principal.organization_id, **data)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, "grc.treatment.created", "grc_treatment_plan", p.id,
           p.title, {"risk_id": str(p.risk_id), "strategy": p.strategy})
    session.commit()
    return governance.plan_dict(p)


@router.patch("/treatment-plans/{plan_id}")
def patch_plan(plan_id: uuid.UUID, payload: GrcPlanPatch, request: Request,
               session: TenantSession, principal: Write) -> dict[str, Any]:
    p = _plan(session, principal, plan_id)
    changes = payload.model_dump(exclude_unset=True)
    if "actions" in changes and changes["actions"] is not None:
        changes["actions"] = [{**a, "due_on": a["due_on"].isoformat() if a.get("due_on") else None}
                              for a in changes["actions"]]
    try:
        diff = governance.update_plan(session, principal.organization_id, p, changes)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, "grc.treatment.updated", "grc_treatment_plan", p.id,
           p.title, diff)
    session.commit()
    return governance.plan_dict(p)


@router.delete("/treatment-plans/{plan_id}", status_code=204)
def delete_plan(plan_id: uuid.UUID, request: Request, session: TenantSession,
                principal: Delete) -> Response:
    p = _plan(session, principal, plan_id)
    _audit(session, request, principal, "grc.treatment.deleted", "grc_treatment_plan", p.id, p.title)
    session.delete(p)
    session.commit()
    return Response(status_code=204)


# ==========================================================================
# Exceptions
# ==========================================================================
class GrcExceptionCreate(BaseModel):
    control_id: uuid.UUID
    title: str = Field(min_length=1, max_length=300)
    justification: str = Field(min_length=1, max_length=10_000)
    compensating_controls: str | None = Field(default=None, max_length=10_000)
    risk_acceptance_id: uuid.UUID | None = None
    risk_id: uuid.UUID | None = None
    finding_ids: list[uuid.UUID] = Field(default_factory=list, max_length=200)
    expires_on: dt.date | None = None


class GrcExceptionDecision(BaseModel):
    decision: str = Field(pattern="^(approve|reject|revoke)$")
    note: str | None = Field(default=None, max_length=4000)
    risk_acceptance_id: uuid.UUID | None = None


@router.get("/exceptions")
def list_exceptions(session: TenantSession, principal: Read,
                    status: str | None = Query(default=None, max_length=20),
                    offset: int = Query(default=0, ge=0),
                    limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    stmt = select(GrcException).where(GrcException.organization_id == principal.organization_id)
    if status:
        stmt = stmt.where(GrcException.status == status)
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    page = session.execute(
        stmt.add_columns(ComplianceFramework.slug, ComplianceControl.ref)
        .outerjoin(ComplianceControl, ComplianceControl.id == GrcException.control_id)
        .outerjoin(ComplianceFramework, ComplianceFramework.id == ComplianceControl.framework_id)
        .order_by(GrcException.created_at.desc(), GrcException.id)
        .offset(offset).limit(limit)
    ).all()
    rows = [{**governance.exception_dict(e), "control": f"{slug}:{ref}" if slug and ref else None}
            for e, slug, ref in page]
    return {"items": rows, "total": total}


@router.post("/exceptions", status_code=201)
def create_exception(payload: GrcExceptionCreate, request: Request, session: TenantSession,
                     principal: Write) -> dict[str, Any]:
    try:
        e = governance.create_exception(session, principal.organization_id,
                                        actor_label=principal.label, **payload.model_dump())
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, "grc.exception.requested", "grc_exception", e.id, e.title)
    session.commit()
    return governance.exception_dict(e)


@router.post("/exceptions/{exception_id}/decision")
def decide_exception(exception_id: uuid.UUID, payload: GrcExceptionDecision, request: Request,
                     session: TenantSession, principal: Admin) -> dict[str, Any]:
    e = session.get(GrcException, exception_id)
    if e is None or e.organization_id != principal.organization_id:
        raise _404("exception")
    try:
        governance.decide_exception(session, principal.organization_id, e, payload.decision,
                                    actor_label=principal.label, note=payload.note,
                                    risk_acceptance_id=payload.risk_acceptance_id)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except service.GrcError as exc:
        raise _422(exc) from exc
    _audit(session, request, principal, f"grc.exception.{payload.decision}", "grc_exception",
           e.id, e.title, {"status": e.status, "expires_on": str(e.expires_on)})
    session.commit()
    return governance.exception_dict(e)


# ==========================================================================
# Audit preparation packages
# ==========================================================================
class GrcPackageCreate(BaseModel):
    framework_id: uuid.UUID
    assessment_id: uuid.UUID | None = None
    format: str = Field(default="zip", pattern="^(zip|pdf)$")


@router.get("/audit-packages")
def list_packages(session: TenantSession, principal: Read) -> dict[str, Any]:
    rows = session.execute(select(GrcAuditPackage).where(
        GrcAuditPackage.organization_id == principal.organization_id)
        .order_by(GrcAuditPackage.created_at.desc()).limit(100)).scalars().all()
    return {"items": [package.package_dict(p) for p in rows]}


@router.post("/audit-packages", status_code=201, response_model=None)
def create_package(payload: GrcPackageCreate, request: Request, session: TenantSession,
                   principal: Write) -> Any:
    fw = _framework(session, principal, payload.framework_id)
    a = _assessment(session, principal, payload.assessment_id) if payload.assessment_id else None
    if a is not None and a.framework_id != fw.id:
        raise HTTPException(422, "the assessment is for another framework")
    result = package.build(session, principal.organization_id, fw, a,
                           actor_label=principal.label, fmt=payload.format)
    if payload.format == "pdf":
        pdf, _title = result
        _audit(session, request, principal, "grc.audit_package.exported", "compliance_framework",
               fw.id, fw.slug, {"format": "pdf", "bytes": len(pdf)})
        session.commit()
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        return Response(content=pdf, media_type="application/pdf", status_code=201, headers={
            "Content-Disposition": f'attachment; filename="veyrs-audit-{fw.slug}-{stamp}.pdf"'})
    _audit(session, request, principal, "grc.audit_package.created", "grc_audit_package",
           result.id, fw.slug, {"sha256": result.sha256, "bytes": result.size_bytes})
    session.commit()
    return package.package_dict(result)


@router.get("/audit-packages/{package_id}/download")
def download_package(package_id: uuid.UUID, request: Request, session: TenantSession,
                     principal: Read) -> Response:
    p = session.get(GrcAuditPackage, package_id)
    if p is None or p.organization_id != principal.organization_id:
        raise _404("package")
    _audit(session, request, principal, "grc.audit_package.downloaded", "grc_audit_package",
           p.id, None, {"sha256": p.sha256})
    session.commit()
    return Response(content=p.content, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="veyrs-audit-package-{p.id}.zip"',
        "X-Content-SHA256": p.sha256})
