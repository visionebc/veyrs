"""Audit preparation package: control -> evidence -> findings, as one bundle.

A ZIP an organization hands its auditor:

    manifest.json                     what is inside, sha256 of every file
    summary.pdf                       statement of applicability (PDF)
    statement-of-applicability.csv    the same, complete
    controls/<ref>.json               per control with any record: result and
                                      history, evidence (direct and mapped),
                                      linked findings, exceptions, policies
    evidence-index.csv                every evidence item referenced
    findings.csv                      every linked finding
    policies/<code>-v<n>.md           approved text of the policies mapped to
                                      this framework's controls

The bytes are stored (`grc_audit_packages`), so the package given to an
auditor can be downloaded again unchanged, and its sha256 is in the audit log.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
import zipfile
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...config import settings
from ...models import ComplianceAssessment, ComplianceControl, ComplianceFramework, Organization
from ...services import reporting
from . import assessments, governance
from .models import GrcAuditPackage, GrcException, GrcPolicy, GrcPolicyVersion
from .service import evidence_for_control, findings_for_control, is_leaf, now

MAX_CONTROL_FILES = 2000


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._()-]+", "_", name)[:80] or "item"


def _csv(rows: list[dict]) -> bytes:
    buf = io.StringIO()
    if rows:
        cols = list(dict.fromkeys(k for r in rows for k in r))
        w = csv.writer(buf)
        w.writerow(cols)
        for r in rows:
            w.writerow([reporting._cell(r.get(c)) for c in cols])
    return buf.getvalue().encode("utf-8-sig")


def build(session: Session, org_id: uuid.UUID, framework: ComplianceFramework,
          assessment: ComplianceAssessment | None, *, actor_label: str,
          fmt: str = "zip") -> GrcAuditPackage | tuple[bytes, str]:
    soa = assessments.statement_of_applicability(session, org_id, framework, assessment)
    org = session.get(Organization, org_id)
    title = f"Audit preparation - {framework.name} {framework.version}"
    report = {"provenance": reporting.provenance_for(
        session, org_id, "grc-audit-package", title,
        {"framework": framework.slug, "assessment": assessment.name if assessment else None}),
        "data": soa}
    pdf, _, _ = reporting.render_document(report, assessments.soa_tables(soa), "pdf",
                                          slug="grc-audit-package", title=title)
    if fmt == "pdf":
        return pdf, title

    files: dict[str, bytes] = {"summary.pdf": pdf,
                               "statement-of-applicability.csv": _csv(soa["controls"])}
    latest = assessments.current_results(session, org_id, assessment.id) if assessment else {}
    exceptions: dict[uuid.UUID, list[dict]] = {}
    for exc in session.execute(select(GrcException).where(
            GrcException.organization_id == org_id)).scalars():
        exceptions.setdefault(exc.control_id, []).append(governance.exception_dict(exc))
    evidence_index: dict[str, dict] = {}
    finding_index: dict[str, dict] = {}
    control_files = 0
    for control in session.execute(select(ComplianceControl).where(
            ComplianceControl.framework_id == framework.id)
            .order_by(ComplianceControl.sort_order)).scalars():
        if not is_leaf(framework.slug, control.ref) or control_files >= MAX_CONTROL_FILES:
            continue
        evidence = evidence_for_control(session, org_id, control)
        findings = findings_for_control(session, org_id, control.id)
        result = latest.get(control.id)
        excs = exceptions.get(control.id, [])
        ref = f"{framework.slug}:{control.ref}"
        policies = [p.code for p in governance.policies_for_control(session, org_id, ref)]
        if not (evidence or findings or result or excs or policies):
            continue
        control_files += 1
        for e in evidence:
            evidence_index[e["id"]] = {**{k: e[k] for k in ("id", "kind", "title", "collected_at",
                                                            "valid_until", "fresh", "source",
                                                            "assessment", "content_hash",
                                                            "inherited_from")},
                                       "module_off": ",".join(e.get("module_off") or []),
                                       "control": ref}
        for f in findings:
            finding_index[f["id"]] = {**f, "control": ref}
        doc = {"control": {"framework": framework.slug, "ref": control.ref, "title": control.title,
                           "theme": control.theme, "crosswalk_veyrs_mapping": control.crosswalk},
               "result": assessments._result_dict(result) if result else None,
               "history": assessments.history(session, org_id, assessment.id, control.id)
               if assessment else [],
               "evidence": evidence, "findings": findings, "exceptions": excs,
               "policies": policies}
        files[f"controls/{_safe(control.ref)}.json"] = json.dumps(doc, indent=2, default=str).encode()
    files["evidence-index.csv"] = _csv(list(evidence_index.values()))
    files["findings.csv"] = _csv(list(finding_index.values()))
    prefix = f"{framework.slug}:"
    for policy in session.execute(select(GrcPolicy).where(
            GrcPolicy.organization_id == org_id, GrcPolicy.current_version.isnot(None))).scalars():
        if not any(r.startswith(prefix) for r in policy.control_refs or []):
            continue
        version = session.execute(select(GrcPolicyVersion).where(
            GrcPolicyVersion.policy_id == policy.id,
            GrcPolicyVersion.version == policy.current_version)).scalar_one_or_none()
        if version is not None:
            header = (f"# {policy.code} {policy.title}\n\nVersion {version.version}, approved by "
                      f"{version.approved_by_label} on {version.approved_at}; sha256 "
                      f"{version.content_hash}\n\n")
            files[f"policies/{_safe(policy.code)}-v{version.version}.md"] = \
                (header + version.body).encode("utf-8")
    manifest = {
        "title": title, "organization": org.name if org else str(org_id),
        "framework": {"slug": framework.slug, "name": framework.name, "version": framework.version,
                      "is_partial": framework.is_partial, "disclaimer": framework.coverage_disclaimer,
                      "licence_note": framework.licence_note},
        "assessment": {"id": str(assessment.id), "name": assessment.name,
                       "status": assessment.status} if assessment else None,
        "generated_at": now().isoformat(), "generated_by": f"{settings.app_name} {settings.version}",
        "prepared_by": actor_label, "summary": soa["summary"],
        "note": ("Evidence items are measurements and artefacts for the auditor to weigh. "
                 "VEYRS does not state conformance. Cross-framework entries are VEYRS' own "
                 "mapping, not publisher-endorsed."),
        "files": {name: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
                  for name, data in sorted(files.items())},
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2, default=str))
        for name, data in sorted(files.items()):
            zf.writestr(name, data)
    content = buf.getvalue()
    package = GrcAuditPackage(
        organization_id=org_id, framework_id=framework.id,
        assessment_id=assessment.id if assessment else None, created_by_label=actor_label,
        manifest={k: v for k, v in manifest.items() if k != "files"} | {"file_count": len(files) + 1},
        sha256=hashlib.sha256(content).hexdigest(), size_bytes=len(content), content=content)
    session.add(package)
    session.flush()
    return package


def package_dict(p: GrcAuditPackage) -> dict[str, Any]:
    return {"id": str(p.id), "framework_id": str(p.framework_id),
            "assessment_id": str(p.assessment_id) if p.assessment_id else None,
            "created_at": p.created_at.isoformat(), "created_by_label": p.created_by_label,
            "sha256": p.sha256, "size_bytes": p.size_bytes,
            "file_count": (p.manifest or {}).get("file_count"),
            "summary": (p.manifest or {}).get("summary")}


def prune(session: Session, org_id: uuid.UUID, keep: int = 50) -> int:
    rows = session.execute(select(GrcAuditPackage.id).where(
        GrcAuditPackage.organization_id == org_id)
        .order_by(GrcAuditPackage.created_at.desc()).offset(keep)).scalars().all()
    for pid in rows:
        session.delete(session.get(GrcAuditPackage, pid))
    session.flush()
    return len(rows)
