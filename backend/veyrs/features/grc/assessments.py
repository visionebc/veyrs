"""Assessments: scope, per-control results (with history), snapshots, SoA.

Builds on the core `compliance_assessments` row (name, framework, assessor,
dates, status). An assessor's per-control verdict is one of
implemented / partial / not_implemented / not_applicable, always with the
assessor's name and time, and a justification where the rules demand one.
Recording a result also updates the tenant's control implementation (the
core `control_implementations` row) so the compliance pages agree with the
latest assessment -- `not_implemented` maps to the core `planned` state,
which is the honest reading of "known gap".
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...models import (
    AssessmentStatus, ComplianceAssessment, ComplianceControl, ComplianceFramework,
    ControlImplementation, Evidence, ImplementationStatus,
)
from ...services import compliance as core
from . import governance
from .catalog import control_meta
from .models import RESULT_STATUSES, GrcAssessmentScope, GrcAssessmentSnapshot, GrcControlResult, GrcException
from .service import GrcError, evidence_for_control, evidence_status, is_leaf, now

CORE_STATUS = {
    "implemented": ImplementationStatus.IMPLEMENTED.value,
    "partial": ImplementationStatus.PARTIAL.value,
    "not_implemented": ImplementationStatus.PLANNED.value,
    "not_applicable": ImplementationStatus.NOT_APPLICABLE.value,
}
SCOPE_KEYS = ("asset_tags", "asset_ids", "team_ids", "environments", "business_units",
              "locations", "description", "exclusions")


def get_assessment(session: Session, org_id: uuid.UUID,
                   assessment_id: uuid.UUID) -> ComplianceAssessment | None:
    a = session.get(ComplianceAssessment, assessment_id)
    return a if a is not None and a.organization_id == org_id else None


def set_scope(session: Session, org_id: uuid.UUID, assessment: ComplianceAssessment,
              scope: dict[str, Any]) -> dict[str, Any]:
    unknown = set(scope) - set(SCOPE_KEYS)
    if unknown:
        raise GrcError(f"unknown scope field(s) {sorted(unknown)}; known: {list(SCOPE_KEYS)}")
    clean = {k: v for k, v in scope.items() if v not in (None, "", [])}
    row = session.execute(select(GrcAssessmentScope).where(
        GrcAssessmentScope.organization_id == org_id,
        GrcAssessmentScope.assessment_id == assessment.id)).scalar_one_or_none()
    if row is None:
        row = GrcAssessmentScope(organization_id=org_id, assessment_id=assessment.id, scope=clean)
        session.add(row)
    else:
        row.scope = clean
    if clean.get("description"):
        assessment.scope = str(clean["description"])[:4000]
    session.flush()
    return clean


def get_scope(session: Session, org_id: uuid.UUID, assessment_id: uuid.UUID) -> dict[str, Any]:
    row = session.execute(select(GrcAssessmentScope).where(
        GrcAssessmentScope.organization_id == org_id,
        GrcAssessmentScope.assessment_id == assessment_id)).scalar_one_or_none()
    return dict(row.scope) if row else {}


def record_result(session: Session, org_id: uuid.UUID, assessment: ComplianceAssessment,
                  control: ComplianceControl, *, status: str, justification: str | None,
                  assessor_id: uuid.UUID | None, assessor_label: str,
                  evidence_ids: list[uuid.UUID], finding_ids: list[uuid.UUID]) -> GrcControlResult:
    if assessment.status in (AssessmentStatus.COMPLETE.value, AssessmentStatus.ARCHIVED.value):
        raise GrcError("the assessment is complete; its results are frozen")
    if control.framework_id != assessment.framework_id:
        raise GrcError("the control belongs to another framework than the assessment")
    if status not in RESULT_STATUSES:
        raise GrcError(f"status must be one of {list(RESULT_STATUSES)}")
    if status == "not_applicable" and not (justification or "").strip():
        raise GrcError("not_applicable requires a justification")
    if status in ("implemented", "partial") and not evidence_ids and not (justification or "").strip():
        # A claim of implementation must point at something: evidence, or at
        # least the assessor's written reasoning.
        raise GrcError(f"{status} requires evidence or a justification")
    for eid in evidence_ids:
        ev = session.get(Evidence, eid)
        if ev is None or ev.organization_id != org_id:
            raise LookupError(f"evidence {eid} not found")
    result = GrcControlResult(
        organization_id=org_id, assessment_id=assessment.id, control_id=control.id,
        status=status, justification=justification, assessor_id=assessor_id,
        assessor_label=assessor_label, evidence_ids=[str(e) for e in evidence_ids],
        finding_ids=[str(f) for f in finding_ids], assessed_at=now())
    session.add(result)
    implementation = core.get_or_create_implementation(session, org_id, control)
    core.set_status(session, implementation, CORE_STATUS[status],
                    justification=justification if status == "not_applicable" else None,
                    statement=f"Assessment '{assessment.name}': {status} by {assessor_label}")
    session.flush()
    return result


def _result_dict(r: GrcControlResult) -> dict[str, Any]:
    return {"id": str(r.id), "control_id": str(r.control_id), "status": r.status,
            "justification": r.justification, "assessor_label": r.assessor_label,
            "assessed_at": r.assessed_at.isoformat(), "evidence_ids": list(r.evidence_ids or []),
            "finding_ids": list(r.finding_ids or [])}


def current_results(session: Session, org_id: uuid.UUID,
                    assessment_id: uuid.UUID) -> dict[uuid.UUID, GrcControlResult]:
    latest: dict[uuid.UUID, GrcControlResult] = {}
    for r in session.execute(select(GrcControlResult).where(
            GrcControlResult.organization_id == org_id,
            GrcControlResult.assessment_id == assessment_id)
            .order_by(GrcControlResult.assessed_at)).scalars():
        latest[r.control_id] = r
    return latest


def history(session: Session, org_id: uuid.UUID, assessment_id: uuid.UUID,
            control_id: uuid.UUID) -> list[dict]:
    return [_result_dict(r) for r in session.execute(select(GrcControlResult).where(
        GrcControlResult.organization_id == org_id,
        GrcControlResult.assessment_id == assessment_id,
        GrcControlResult.control_id == control_id)
        .order_by(GrcControlResult.assessed_at.desc())).scalars()]


def results_view(session: Session, org_id: uuid.UUID, assessment: ComplianceAssessment,
                 *, offset: int = 0, limit: int = 200, status: str | None = None,
                 q: str | None = None) -> dict[str, Any]:
    framework = session.get(ComplianceFramework, assessment.framework_id)
    controls = [c for c in session.execute(select(ComplianceControl).where(
        ComplianceControl.framework_id == framework.id)
        .order_by(ComplianceControl.sort_order)).scalars() if is_leaf(framework.slug, c.ref)]
    latest = current_results(session, org_id, assessment.id)
    counts = {s: 0 for s in RESULT_STATUSES}
    counts["unassessed"] = 0
    rows = []
    for c in controls:
        r = latest.get(c.id)
        key = r.status if r else "unassessed"
        counts[key] += 1
        if status and key != status:
            continue
        if q and q.lower() not in f"{c.ref} {c.title}".lower():
            continue
        rows.append({"control_id": str(c.id), "ref": c.ref, "title": c.title, "theme": c.theme,
                     "meta": control_meta().get((framework.slug, c.ref), {}),
                     "result": _result_dict(r) if r else None})
    return {"assessment_id": str(assessment.id), "framework": framework.slug,
            "total": len(rows), "counts": counts, "controls": len(controls),
            "items": rows[offset:offset + limit]}


def take_snapshot(session: Session, org_id: uuid.UUID, assessment: ComplianceAssessment, *,
                  label: str, actor_label: str) -> GrcAssessmentSnapshot:
    view = results_view(session, org_id, assessment, limit=100000)
    data = {"assessment": {"id": str(assessment.id), "name": assessment.name,
                           "status": assessment.status, "assessor": assessment.assessor,
                           "started_on": assessment.started_on.isoformat()
                           if assessment.started_on else None},
            "scope": get_scope(session, org_id, assessment.id),
            "framework": view["framework"], "counts": view["counts"],
            "results": [{"ref": r["ref"], "status": r["result"]["status"] if r["result"] else "unassessed",
                         "justification": r["result"]["justification"] if r["result"] else None,
                         "assessor": r["result"]["assessor_label"] if r["result"] else None,
                         "assessed_at": r["result"]["assessed_at"] if r["result"] else None,
                         "evidence_ids": r["result"]["evidence_ids"] if r["result"] else []}
                        for r in view["items"]],
            "taken_at": now().isoformat()}
    digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    snap = GrcAssessmentSnapshot(organization_id=org_id, assessment_id=assessment.id,
                                 label=label, taken_by_label=actor_label, data=data,
                                 content_hash=digest)
    session.add(snap)
    session.flush()
    return snap


def snapshots(session: Session, org_id: uuid.UUID, assessment_id: uuid.UUID) -> list[dict]:
    return [{"id": str(s.id), "label": s.label, "taken_at": s.taken_at.isoformat(),
             "taken_by_label": s.taken_by_label, "content_hash": s.content_hash,
             "counts": (s.data or {}).get("counts")}
            for s in session.execute(select(GrcAssessmentSnapshot).where(
                GrcAssessmentSnapshot.organization_id == org_id,
                GrcAssessmentSnapshot.assessment_id == assessment_id)
                .order_by(GrcAssessmentSnapshot.taken_at.desc())).scalars()]


# ---------------------------------------------------------------------------
# Statement of applicability
# ---------------------------------------------------------------------------
def statement_of_applicability(session: Session, org_id: uuid.UUID, framework: ComplianceFramework,
                               assessment: ComplianceAssessment | None = None,
                               *, with_evidence: bool = True) -> dict[str, Any]:
    """One row per control: applicable?, why, status, evidence, policies, exceptions.

    Applicability and status come from the assessment when one is given (its
    latest result per control), else from the organization's implementation
    records. `not_assessed` stays visible -- an SoA that hides unassessed
    controls is the classic audit finding.
    """
    controls = [c for c in session.execute(select(ComplianceControl).where(
        ComplianceControl.framework_id == framework.id)
        .order_by(ComplianceControl.sort_order)).scalars() if is_leaf(framework.slug, c.ref)]
    latest = current_results(session, org_id, assessment.id) if assessment else {}
    impls = {i.control_id: i for i in session.execute(select(ControlImplementation).where(
        ControlImplementation.organization_id == org_id)).scalars()}
    exceptions: dict[uuid.UUID, list[str]] = {}
    for exc in session.execute(select(GrcException).where(
            GrcException.organization_id == org_id, GrcException.status == "active")).scalars():
        exceptions.setdefault(exc.control_id, []).append(exc.title)
    policies = governance.policies_for_control
    rows = []
    for c in controls:
        r = latest.get(c.id)
        impl = impls.get(c.id)
        if r is not None:
            status, justification, source = r.status, r.justification, "assessment"
        elif impl is not None:
            status, justification, source = impl.status, impl.justification or impl.statement, "implementation"
        else:
            status, justification, source = "not_assessed", None, "none"
        ev = evidence_status(evidence_for_control(session, org_id, c, include_mapped=False)) \
            if with_evidence else None
        ref = f"{framework.slug}:{c.ref}"
        rows.append({
            "ref": c.ref, "title": c.title, "theme": c.theme,
            "applicable": "no" if status == "not_applicable" else
                          ("unknown" if status in ("not_assessed",) else "yes"),
            "status": status, "justification": justification, "status_source": source,
            "assessor": r.assessor_label if r else None,
            "assessed_at": r.assessed_at.isoformat() if r else None,
            "evidence_fresh": ev["fresh"] if ev else None,
            "evidence_total": ev["evidence"] if ev else None,
            "policies": ", ".join(p.code for p in policies(session, org_id, ref)),
            "active_exceptions": "; ".join(exceptions.get(c.id, [])),
        })
    applicable = sum(1 for r in rows if r["applicable"] == "yes")
    return {"framework": {"id": str(framework.id), "slug": framework.slug, "name": framework.name,
                          "version": framework.version, "is_partial": framework.is_partial,
                          "disclaimer": framework.coverage_disclaimer,
                          "licence_note": framework.licence_note},
            "assessment": {"id": str(assessment.id), "name": assessment.name,
                           "assessor": assessment.assessor} if assessment else None,
            "scope": get_scope(session, org_id, assessment.id) if assessment else {},
            "summary": {"controls": len(rows), "applicable": applicable,
                        "not_applicable": sum(1 for r in rows if r["applicable"] == "no"),
                        "undetermined": sum(1 for r in rows if r["applicable"] == "unknown")},
            "controls": rows,
            "generated_at": now().isoformat()}


def soa_tables(data: dict) -> list[tuple[str, list[dict]]]:
    return [("summary", [{**data["summary"], "framework": data["framework"]["name"],
                          "version": data["framework"]["version"],
                          "assessment": (data["assessment"] or {}).get("name")}]),
            ("statement_of_applicability", data["controls"])]


def complete(session: Session, org_id: uuid.UUID, assessment: ComplianceAssessment, *,
             actor_label: str, summary: str | None) -> dict[str, Any]:
    """Freeze: a final snapshot, then the core completion (gaps, frozen coverage)."""
    if assessment.status == AssessmentStatus.COMPLETE.value:
        raise GrcError("the assessment is already complete")
    snap = take_snapshot(session, org_id, assessment, label="Final (on completion)",
                         actor_label=actor_label)
    core.complete_assessment(session, assessment, summary=summary)
    return {"snapshot_id": str(snap.id), "content_hash": snap.content_hash,
            "completed_on": assessment.completed_on.isoformat() if assessment.completed_on else None}


__all__ = ["complete", "current_results", "get_assessment", "get_scope", "history",
           "record_result", "results_view", "set_scope", "snapshots", "soa_tables",
           "statement_of_applicability", "take_snapshot", "dt"]
