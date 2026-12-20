"""GRC service: the framework library, evidence, control links and posture.

Public cross-module API (CONTRACTS.md):

    record_evidence(session, org_id, control_ref, *, source, summary, payload,
                    collected_at) -> evidence id (str) | None

Other modules call it, lazily imported and guarded by
``modules.is_enabled("grc")``, to leave AUTOMATIC evidence against a control
("iso-27001:A.8.8"). It never changes a control's status: a measurement is
evidence for an assessor to weigh, not a verdict. And it refuses the word
"compliant": `payload["assessment"]` must be one of `OUTCOMES`.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ... import modules
from ...db import set_tenant
from ...models import (
    ComplianceControl, ComplianceFramework, ControlImplementation, ControlRiskLink, Evidence,
    EvidenceKind, Finding, ImplementationStatus,
)
from ...models.web_tls import InstallationSetting
from ...services import compliance as core
from . import catalog
from .catalog import mapping

UTC = dt.timezone.utc
MODULE_KEY = "grc"

#: What an automatic measurement may say about a control. There is no
#: "compliant" and no "pass": a collector reports whether its data SUPPORTS
#: the control, CONTRADICTS it, is INSUFFICIENT to say (no positive coverage),
#: or is merely INFORMATIONAL.
OUTCOMES = ("supporting", "contradicting", "insufficient_coverage", "informational")
#: Words a payload must never use as a verdict. Checked, because a caller
#: module writing {"assessment": "compliant"} is exactly the failure mode.
FORBIDDEN_VERDICTS = frozenset({"compliant", "pass", "passed", "certified", "conformant"})

#: Catalogue rows that are headings, not controls an organization implements.
GROUP_KINDS = frozenset({"theme", "family", "function", "category", "chapter", "section",
                         "principal", "group"})

DEFAULT_FRESHNESS_DAYS = 30


class GrcError(ValueError):
    """A request the GRC rules refuse; the message says why."""


def now() -> dt.datetime:
    return dt.datetime.now(UTC)


def is_leaf(slug: str, ref: str) -> bool:
    """True for a row an assessor gives a status to (a control, safeguard,
    requirement, subcategory, article or paragraph), False for a heading."""
    meta = catalog.control_meta().get((slug, ref))
    return meta is None or meta.get("kind") not in GROUP_KINDS


# ---------------------------------------------------------------------------
# Library seeding
# ---------------------------------------------------------------------------
def library_state(session: Session) -> dict[str, Any]:
    row = session.get(InstallationSetting, core.CATALOG_SETTINGS_KEY)
    return dict((row.value or {}) if row else {})


def seed_library(session: Session, *, force: bool = False) -> dict[str, Any]:
    """Install/refresh the GRC framework library (global reference data).

    Idempotent. Frameworks that already exist as built-ins are EXTENDED in
    place (same rows, so tenant implementations and evidence keep their
    control ids) and recorded as adopted, which stops the core seed from
    reverting them to its smaller subset.
    """
    state = library_state(session)
    if not force and state.get("library_version") == catalog.LIBRARY_VERSION:
        return {"skipped": True, "library_version": catalog.LIBRARY_VERSION}
    stats = {"frameworks": 0, "frameworks_updated": 0, "controls": 0, "updated": 0}
    adopted: set[str] = set(state.get("adopted") or [])
    builtin_keys = {f"{s['slug']}@{s['version']}" for s in core.BUILTIN_FRAMEWORKS}
    for cat in catalog.catalogues():
        framework = session.execute(
            select(ComplianceFramework).where(
                ComplianceFramework.slug == cat["slug"],
                ComplianceFramework.version == cat["version"],
                ComplianceFramework.organization_id.is_(None))
        ).scalar_one_or_none()
        fields = {k: cat.get(k) for k in ("name", "publisher", "description", "source_url",
                                          "licence_note", "is_partial", "official_control_count")}
        if framework is None:
            framework = ComplianceFramework(slug=cat["slug"], version=cat["version"],
                                            is_builtin=True, **fields)
            session.add(framework)
            session.flush()
            stats["frameworks"] += 1
        else:
            changed = False
            for key, value in fields.items():
                if getattr(framework, key) != value:
                    setattr(framework, key, value)
                    changed = True
            stats["frameworks_updated"] += int(changed)
        existing = {c.ref: c for c in session.execute(
            select(ComplianceControl).where(ComplianceControl.framework_id == framework.id)
        ).scalars()}
        for order, row in enumerate(cat["controls"]):
            crosswalk = mapping.equivalents(cat["slug"], row["ref"])
            control = existing.get(row["ref"])
            if control is None:
                session.add(ComplianceControl(
                    framework_id=framework.id, ref=row["ref"], title=row["title"],
                    theme=row.get("theme"), parent_ref=row.get("parent"), sort_order=order,
                    normative_text=row.get("text"), crosswalk=crosswalk))
                stats["controls"] += 1
                continue
            # A licensed import (normative text on a catalogue that ships none)
            # owns the title: never overwrite what the organization paid for.
            licensed = control.normative_text and not row.get("text")
            values = {"theme": row.get("theme"), "parent_ref": row.get("parent"),
                      "sort_order": order, "crosswalk": crosswalk or control.crosswalk}
            if not licensed:
                values["title"] = row["title"]
                if row.get("text"):
                    values["normative_text"] = row["text"]
            changed = False
            for key, value in values.items():
                if getattr(control, key) != value:
                    setattr(control, key, value)
                    changed = True
            stats["updated"] += int(changed)
        key = f"{cat['slug']}@{cat['version']}"
        if key in builtin_keys:
            adopted.add(key)
    session.flush()
    row = session.get(InstallationSetting, core.CATALOG_SETTINGS_KEY)
    if row is None:
        row = InstallationSetting(key=core.CATALOG_SETTINGS_KEY, value={})
        session.add(row)
    row.value = {**(row.value or {}), "adopted": sorted(adopted),
                 "library_version": catalog.LIBRARY_VERSION,
                 "seeded_at": now().isoformat()}
    row.updated_at = now()
    row.updated_by_label = "grc library"
    session.flush()
    return {**stats, "adopted": sorted(adopted), "library_version": catalog.LIBRARY_VERSION}


def framework_by_slug(session: Session, org_id: uuid.UUID | None, slug: str,
                      version: str | None = None) -> ComplianceFramework | None:
    stmt = select(ComplianceFramework).where(ComplianceFramework.slug == slug)
    if version:
        stmt = stmt.where(ComplianceFramework.version == version)
    stmt = stmt.where((ComplianceFramework.organization_id.is_(None))
                      | (ComplianceFramework.organization_id == org_id))
    rows = session.execute(stmt.order_by(ComplianceFramework.version.desc())).scalars().all()
    return rows[0] if rows else None


def visible_framework(session: Session, org_id: uuid.UUID,
                      framework_id: uuid.UUID) -> ComplianceFramework | None:
    fw = session.get(ComplianceFramework, framework_id)
    if fw is None or fw.organization_id not in (None, org_id):
        return None
    return fw


def resolve_control(session: Session, org_id: uuid.UUID | None,
                    control_ref: str) -> ComplianceControl | None:
    """'iso-27001:A.8.8' or 'iso-27001@2022:A.8.8' -> the control row."""
    head, sep, ref = (control_ref or "").partition(":")
    if not sep or not head or not ref:
        return None
    slug, _, version = head.partition("@")
    fw = framework_by_slug(session, org_id, slug, version or None)
    if fw is None:
        return None
    return session.execute(select(ComplianceControl).where(
        ComplianceControl.framework_id == fw.id, ComplianceControl.ref == ref)
    ).scalar_one_or_none()


def control_label(session: Session, control: ComplianceControl) -> str:
    fw = session.get(ComplianceFramework, control.framework_id)
    return f"{fw.slug if fw else '?'}:{control.ref}"


def visible_control(session: Session, org_id: uuid.UUID,
                    control_id: uuid.UUID) -> ComplianceControl | None:
    control = session.get(ComplianceControl, control_id)
    if control is None:
        return None
    if visible_framework(session, org_id, control.framework_id) is None:
        return None
    return control


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------
def _canonical_hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def record_evidence(session: Session, org_id: uuid.UUID, control_ref: str, *, source: str,
                    summary: str, payload: dict, collected_at: dt.datetime | None = None
                    ) -> str | None:
    """Leave automatic evidence on a control. The CONTRACTS.md entry point.

    ``payload`` should carry ``query`` (how to re-derive the number),
    ``assessment`` (one of OUTCOMES; default "informational"), optionally
    ``coverage`` ({"measured", "total", "ratio"}) and ``freshness_days``.
    Returns the evidence id, or None when grc is off or the control unknown.
    Deduplicated: identical content still fresh on the same control is not
    written twice. The caller commits.
    """
    if not modules.is_enabled(MODULE_KEY):
        return None
    control = resolve_control(session, org_id, control_ref)
    if control is None:
        return None
    set_tenant(session, org_id)
    body = dict(payload or {})
    verdict = str(body.get("assessment") or "informational").lower()
    if verdict in FORBIDDEN_VERDICTS or verdict not in OUTCOMES:
        raise GrcError(f"assessment must be one of {list(OUTCOMES)}; evidence never states "
                       "compliance")
    collected = collected_at or now()
    if collected.tzinfo is None:
        collected = collected.replace(tzinfo=UTC)
    freshness = int(body.get("freshness_days") or DEFAULT_FRESHNESS_DAYS)
    body.update({"source": source, "assessment": verdict, "freshness_days": freshness,
                 "collected_at": collected.isoformat(), "control_ref": control_ref})
    digest = _canonical_hash({k: v for k, v in body.items() if k != "collected_at"})
    implementation = core.get_or_create_implementation(session, org_id, control)
    latest = session.execute(
        select(Evidence).where(Evidence.organization_id == org_id,
                               Evidence.implementation_id == implementation.id,
                               Evidence.is_automated.is_(True),
                               Evidence.content_hash == digest)
        .order_by(Evidence.collected_at.desc()).limit(1)
    ).scalar_one_or_none()
    if latest is not None and (latest.valid_until is None or latest.valid_until >= collected.date()):
        return str(latest.id)
    evidence = Evidence(
        organization_id=org_id, implementation_id=implementation.id,
        kind=EvidenceKind.AUTOMATED.value, title=f"{source}: {summary}"[:300],
        summary=summary, payload=body, is_automated=True, collected_at=collected,
        valid_until=(collected + dt.timedelta(days=freshness)).date(), content_hash=digest)
    session.add(evidence)
    session.flush()
    return str(evidence.id)


def evidence_row(e: Evidence, *, inherited_from: str | None = None) -> dict[str, Any]:
    payload = e.payload or {}
    today = dt.date.today()
    return {
        "id": str(e.id), "kind": e.kind, "title": e.title, "summary": e.summary,
        "is_automated": e.is_automated, "collected_at": e.collected_at.isoformat(),
        "valid_until": e.valid_until.isoformat() if e.valid_until else None,
        "fresh": e.valid_until is None or e.valid_until >= today,
        "source": payload.get("source"), "query": payload.get("query"),
        "assessment": payload.get("assessment") if e.is_automated else None,
        "coverage": payload.get("coverage"), "measurement": payload.get("measurement"),
        "content_hash": e.content_hash, "external_url": e.external_url,
        "finding_id": str(e.finding_id) if e.finding_id else None,
        "inherited_from": inherited_from,
        "collector": payload.get("collector") if e.is_automated else None,
    }


def evidence_for_control(session: Session, org_id: uuid.UUID, control: ComplianceControl,
                         *, include_mapped: bool = True, limit: int = 200) -> list[dict]:
    """Direct evidence, then evidence recorded on mapped controls (labelled)."""
    fw = session.get(ComplianceFramework, control.framework_id)
    targets: list[tuple[uuid.UUID, str | None]] = [(control.id, None)]
    if include_mapped and fw is not None:
        for slug, refs in mapping.equivalents(fw.slug, control.ref).items():
            other_fw = framework_by_slug(session, org_id, slug)
            if other_fw is None:
                continue
            for other in session.execute(select(ComplianceControl).where(
                    ComplianceControl.framework_id == other_fw.id,
                    ComplianceControl.ref.in_(refs))).scalars():
                targets.append((other.id, f"{slug}:{other.ref}"))
    out: list[dict] = []
    by_hash: dict[str, dict] = {}
    for control_id, label in targets:
        rows = session.execute(
            select(Evidence).join(ControlImplementation,
                                  Evidence.implementation_id == ControlImplementation.id)
            .where(Evidence.organization_id == org_id,
                   ControlImplementation.control_id == control_id)
            .order_by(Evidence.collected_at.desc()).limit(limit)
        ).scalars().all()
        for e in rows:
            # One automatic measurement is recorded on every mapped control;
            # show it once (direct first) and say where else it sits.
            key = f"{e.content_hash}|{e.collected_at.isoformat()}" if e.is_automated and e.content_hash else None
            if key and key in by_hash:
                if label:
                    by_hash[key]["also_on"].append(label)
                continue
            row = evidence_row(e, inherited_from=label)
            row["also_on"] = []
            if key:
                by_hash[key] = row
            out.append(row)
    out.sort(key=lambda r: r["collected_at"], reverse=True)
    return mark_module_off(out[:limit])


def mark_module_off(rows: list[dict]) -> list[dict]:
    """Flag automatic evidence whose collector reads a module switched off now:
    it is kept for history but no longer counts (0.90.0)."""
    from .evidence import blocked_collectors

    blocked = blocked_collectors()
    for r in rows:
        r["module_off"] = blocked.get(r.get("collector") or "", [])
    return rows


def evidence_status(rows: list[dict]) -> dict[str, Any]:
    """Summarise evidence for a control WITHOUT a compliance verdict. Automatic
    evidence from a collector whose module is off is counted apart, never as fresh."""
    off = [r for r in rows if r.get("module_off")]
    rows = [r for r in rows if not r.get("module_off")]
    fresh = [r for r in rows if r["fresh"]]
    auto = [r for r in fresh if r["is_automated"]]
    by = {o: sum(1 for r in auto if r["assessment"] == o) for o in OUTCOMES}
    return {"evidence": len(rows), "fresh": len(fresh), "manual_fresh": len(fresh) - len(auto),
            "automatic": by, "stale": len(rows) - len(fresh), "module_off": len(off),
            "note": ("Automatic evidence is a measurement for an assessor to weigh. VEYRS "
                     "does not grade conformance.")}


# ---------------------------------------------------------------------------
# Finding <-> control links (one finding, many controls)
# ---------------------------------------------------------------------------
def link_finding(session: Session, org_id: uuid.UUID, finding_id: uuid.UUID,
                 control_ids: list[uuid.UUID], *, rationale: str | None,
                 actor_id: uuid.UUID | None) -> list[str]:
    finding = session.get(Finding, finding_id)
    if finding is None or finding.organization_id != org_id:
        raise LookupError("finding not found")
    linked = []
    for cid in dict.fromkeys(control_ids):
        control = visible_control(session, org_id, cid)
        if control is None:
            raise LookupError(f"control {cid} not found")
        core.link_object(session, org_id, control, "finding", str(finding_id),
                         rationale=rationale, actor_id=actor_id)
        linked.append(str(cid))
    return linked


def unlink_finding(session: Session, org_id: uuid.UUID, finding_id: uuid.UUID,
                   control_id: uuid.UUID) -> bool:
    link = session.execute(select(ControlRiskLink).where(
        ControlRiskLink.organization_id == org_id, ControlRiskLink.control_id == control_id,
        ControlRiskLink.object_type == "finding",
        ControlRiskLink.object_id == str(finding_id))).scalar_one_or_none()
    if link is None:
        return False
    session.delete(link)
    session.flush()
    return True


def controls_for_finding(session: Session, org_id: uuid.UUID, finding_id: uuid.UUID) -> list[dict]:
    rows = session.execute(
        select(ControlRiskLink, ComplianceControl, ComplianceFramework)
        .join(ComplianceControl, ControlRiskLink.control_id == ComplianceControl.id)
        .join(ComplianceFramework, ComplianceControl.framework_id == ComplianceFramework.id)
        .where(ControlRiskLink.organization_id == org_id,
               ControlRiskLink.object_type == "finding",
               ControlRiskLink.object_id == str(finding_id))
        .order_by(ComplianceFramework.slug, ComplianceControl.sort_order)
    ).all()
    return [{"control_id": str(c.id), "framework": f.slug, "ref": c.ref, "title": c.title,
             "rationale": link.rationale, "automatic": link.is_automatic,
             "linked_at": link.created_at.isoformat() if link.created_at else None}
            for link, c, f in rows]


def findings_for_control(session: Session, org_id: uuid.UUID, control_id: uuid.UUID,
                         limit: int = 500) -> list[dict]:
    ids = [uuid.UUID(x) for x in session.execute(select(ControlRiskLink.object_id).where(
        ControlRiskLink.organization_id == org_id, ControlRiskLink.control_id == control_id,
        ControlRiskLink.object_type == "finding")).scalars()][:limit]
    if not ids:
        return []
    rows = session.execute(select(Finding).where(Finding.organization_id == org_id,
                                                 Finding.id.in_(ids))).scalars().all()
    return [{"id": str(f.id), "title": f.title, "state": f.state, "severity": f.severity,
             "risk_score": f.risk_score, "kev": f.kev, "sla_breached": f.sla_breached,
             "detected_at": f.detected_at.isoformat() if f.detected_at else None}
            for f in rows]


def suggest_controls(session: Session, org_id: uuid.UUID, finding: Finding,
                     technique_ids: list[str] | None = None) -> list[dict]:
    """Controls the curated mapping associates with a vulnerability finding
    (and with ATT&CK techniques, when given). Suggestions only: linking is a
    human decision recorded with a rationale."""
    pairs = list(mapping.controls_for_collector("vulnerability_scan_coverage"))
    if finding.kev or (finding.sla_breached):
        pairs += [p for p in mapping.controls_for_collector("patch_latency") if p not in pairs]
    for tid in technique_ids or []:
        pairs += [p for p in mapping.controls_for_technique(tid) if p not in pairs]
    out = []
    for slug, ref in pairs:
        control = resolve_control(session, org_id, f"{slug}:{ref}")
        if control is not None:
            out.append({"control_id": str(control.id), "framework": slug, "ref": ref,
                        "title": control.title})
    return out


# ---------------------------------------------------------------------------
# Posture (aggregated; no per-control queries)
# ---------------------------------------------------------------------------
def posture(session: Session, org_id: uuid.UUID,
            framework_ids: list[uuid.UUID] | None = None) -> list[dict]:
    """Per framework: leaf controls, status counts, evidence freshness.

    `implemented_ratio` is the organization's OWN claims over applicable
    controls; it is labelled as such and accompanied by the framework's
    partial-catalogue disclaimer. Not a conformance grade.
    """
    stmt = select(ComplianceFramework).where(
        (ComplianceFramework.organization_id.is_(None))
        | (ComplianceFramework.organization_id == org_id))
    if framework_ids:
        stmt = stmt.where(ComplianceFramework.id.in_(framework_ids))
    frameworks = session.execute(stmt.order_by(ComplianceFramework.slug)).scalars().all()
    if not frameworks:
        return []
    fw_ids = [f.id for f in frameworks]
    controls = session.execute(
        select(ComplianceControl.id, ComplianceControl.framework_id, ComplianceControl.ref)
        .where(ComplianceControl.framework_id.in_(fw_ids))).all()
    slug_of = {f.id: f.slug for f in frameworks}
    leaf_ids: dict[uuid.UUID, set[uuid.UUID]] = {f.id: set() for f in frameworks}
    for cid, fid, ref in controls:
        if is_leaf(slug_of[fid], ref):
            leaf_ids[fid].add(cid)
    impl = {cid: (status, nra) for cid, status, nra in session.execute(
        select(ControlImplementation.control_id, ControlImplementation.status,
               ControlImplementation.next_review_at)
        .where(ControlImplementation.organization_id == org_id)).all()}
    today = dt.date.today()
    measurable, needs = automation_reach()
    fresh_q = (select(ControlImplementation.control_id, func.count(Evidence.id))
               .join(Evidence, Evidence.implementation_id == ControlImplementation.id)
               .where(ControlImplementation.organization_id == org_id,
                      (Evidence.valid_until.is_(None)) | (Evidence.valid_until >= today)))
    blocked = list(_blocked_collectors())
    if blocked:     # evidence from a collector whose module is off no longer counts
        fresh_q = fresh_q.where(~(Evidence.is_automated.is_(True) & func.coalesce(
            Evidence.payload["collector"].astext, "").in_(blocked)))
    fresh_by_control: dict[uuid.UUID, int] = dict(session.execute(
        fresh_q.group_by(ControlImplementation.control_id)).all())
    ref_of = {cid: ref for cid, _fid, ref in controls}
    current = now()
    out = []
    for fw in frameworks:
        ids = leaf_ids[fw.id]
        counts = {s.value: 0 for s in ImplementationStatus}
        evidenced = 0
        for cid in ids:
            status, nra = impl.get(cid, (ImplementationStatus.NOT_ASSESSED.value, None))
            if status == ImplementationStatus.IMPLEMENTED.value and nra and nra < current:
                status = ImplementationStatus.STALE.value
            counts[status] = counts.get(status, 0) + 1
            evidenced += int(fresh_by_control.get(cid, 0) > 0)
        applicable = len(ids) - counts.get(ImplementationStatus.NOT_APPLICABLE.value, 0)
        implemented = counts.get(ImplementationStatus.IMPLEMENTED.value, 0)
        refs = {ref_of[cid] for cid in ids}
        now_refs = refs & measurable.get(fw.slug, set())
        needs_modules: dict[str, int] = {}
        for ref in refs - now_refs:
            for m in needs.get(fw.slug, {}).get(ref, ()):
                needs_modules[m] = needs_modules.get(m, 0) + 1
        gated = sum(1 for ref in refs - now_refs if ref in needs.get(fw.slug, {}))
        out.append({
            "framework_id": str(fw.id), "slug": fw.slug, "name": fw.name,
            "version": fw.version, "is_partial": fw.is_partial,
            "disclaimer": fw.coverage_disclaimer, "controls": len(ids), "counts": counts,
            "applicable": applicable, "claimed_implemented": implemented,
            "implemented_ratio": round(implemented / applicable, 4) if applicable else None,
            "controls_with_fresh_evidence": evidenced,
            "assessed": len(ids) - counts.get(ImplementationStatus.NOT_ASSESSED.value, 0),
            # What VEYRS can measure for this framework with the modules on NOW.
            "measurable_controls": len(now_refs),
            "needs_modules": needs_modules,
            "manual_only_controls": len(ids) - len(now_refs) - gated,
        })
    return out


def _blocked_collectors() -> dict[str, list[str]]:
    from .evidence import blocked_collectors

    return blocked_collectors()


def automation_reach() -> tuple[dict[str, set[str]], dict[str, dict[str, set[str]]]]:
    """(slug -> refs a collector measures now, slug -> ref -> modules that would
    let a collector measure it). A ref measurable now is never in the second."""
    from .evidence import COLLECTORS, MANUAL_ONLY, modules_off

    now_: dict[str, set[str]] = {}
    gated: dict[str, dict[str, set[str]]] = {}
    for name in COLLECTORS:
        if name in MANUAL_ONLY:
            continue
        off = modules_off(name)
        for slug, ref in mapping.controls_for_collector(name):
            if off:
                gated.setdefault(slug, {}).setdefault(ref, set()).update(off)
            else:
                now_.setdefault(slug, set()).add(ref)
    for slug, refs in now_.items():
        for ref in refs:
            gated.get(slug, {}).pop(ref, None)
    return now_, gated
