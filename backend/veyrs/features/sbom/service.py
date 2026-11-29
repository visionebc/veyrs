"""SBOM import, graph, matching, findings, diff and export.

All functions take the tenant explicitly; the caller binds it (TenantSession
or ``set_tenant``) and commits.
"""
from __future__ import annotations

import collections
import datetime as dt
import fnmatch
import hashlib
import logging
import re
import uuid
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ...models import Asset
from ...models.intelligence import Cve, CveCpeMatch
from ...services.versions import compare, parse_cpe23
from . import licenses, osv, purl as purls
from .models import (
    SbomComponent, SbomDependency, SbomSettings, SbomSubject, SbomVersion, SbomVulnerability,
)
from .parsers import ParsedSbom, SbomError, parse

log = logging.getLogger("veyrs.sbom")
UTC = dt.timezone.utc
SCANNER = "sbom"

DEFAULT_SETTINGS: dict[str, Any] = {
    "license_policy": dict(licenses.DEFAULT_POLICY),
    #: [{"ecosystem": "npm" | "*", "pattern": "@acme/*"}]
    "internal_namespaces": [],
    "osv_online": False,
    "registry_check": False,
    "generate_findings": True,
    #: A major version at or above this on an internal-named package is an indicator.
    "high_version_threshold": 99,
}


class SbomConflict(ValueError):
    pass


# --------------------------------------------------------------------------
# settings
# --------------------------------------------------------------------------
def get_settings(session: Session, org_id: uuid.UUID) -> dict[str, Any]:
    row = session.execute(select(SbomSettings).where(SbomSettings.organization_id == org_id)).scalar_one_or_none()
    stored = (row.values or {}) if row else {}
    out = {**DEFAULT_SETTINGS, **{k: v for k, v in stored.items() if k in DEFAULT_SETTINGS}}
    out["license_policy"] = {**licenses.DEFAULT_POLICY, **(stored.get("license_policy") or {})}
    return out


def validate_settings(values: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for cls, decision in (values.get("license_policy") or {}).items():
        if cls not in licenses.CLASSES:
            errors.append(f"unknown license class {cls!r}")
        elif decision not in licenses.DECISIONS:
            errors.append(f"license decision for {cls} must be one of {', '.join(licenses.DECISIONS)}")
    for item in values.get("internal_namespaces") or []:
        if not isinstance(item, dict) or not str(item.get("pattern") or "").strip():
            errors.append("every internal namespace needs a pattern")
    threshold = values.get("high_version_threshold")
    if threshold is not None and (not isinstance(threshold, int) or threshold < 1):
        errors.append("high_version_threshold must be a positive integer")
    return errors


def put_settings(session: Session, org_id: uuid.UUID, values: dict[str, Any]) -> dict[str, Any]:
    row = session.execute(select(SbomSettings).where(SbomSettings.organization_id == org_id)).scalar_one_or_none()
    if row is None:
        row = SbomSettings(organization_id=org_id, values={})
        session.add(row)
    merged = {**(row.values or {}), **{k: v for k, v in values.items() if k in DEFAULT_SETTINGS}}
    row.values = merged
    session.flush()
    return get_settings(session, org_id)


# --------------------------------------------------------------------------
# subjects + import
# --------------------------------------------------------------------------
def _owned_asset(session: Session, org_id: uuid.UUID, asset_id: uuid.UUID | None) -> Asset | None:
    if asset_id is None:
        return None
    asset = session.get(Asset, asset_id)
    if asset is None or asset.organization_id != org_id or asset.deleted_at is not None:
        raise LookupError("asset not found")
    return asset


def subject_for(session: Session, org_id: uuid.UUID, *, subject_id: uuid.UUID | None,
                name: str | None, actor_label: str | None) -> tuple[SbomSubject, bool]:
    if subject_id is not None:
        subject = session.get(SbomSubject, subject_id)
        if subject is None or subject.organization_id != org_id:
            raise LookupError("SBOM subject not found")
        return subject, False
    clean = (name or "").strip()[:300] or "unnamed"
    subject = session.execute(select(SbomSubject).where(
        SbomSubject.organization_id == org_id, SbomSubject.name == clean)).scalar_one_or_none()
    if subject is not None:
        return subject, False
    subject = SbomSubject(organization_id=org_id, name=clean, created_by_label=actor_label)
    session.add(subject)
    session.flush()
    return subject, True


def _graph(parsed: ParsedSbom) -> tuple[dict[str, int | None], set[str]]:
    """(depth per ref, direct refs). Depth 0 = root."""
    children: dict[str, list[str]] = collections.defaultdict(list)
    has_parent: set[str] = set()
    for parent, child in parsed.dependencies:
        children[parent].append(child)
        has_parent.add(child)
    refs = [c["bom_ref"] for c in parsed.components]
    root = parsed.root_ref
    if root and children.get(root):
        starts = list(dict.fromkeys(children[root]))
    else:
        # No usable root: whatever nothing depends on is top-level (direct).
        starts = [r for r in refs if r not in has_parent and r != root]
    depth: dict[str, int | None] = {r: None for r in refs}
    if root:
        depth[root] = 0
    queue = collections.deque()
    for s in starts:
        if depth.get(s) is None:
            depth[s] = 1
            queue.append(s)
    while queue:
        cur = queue.popleft()
        for nxt in children.get(cur, ()):
            if depth.get(nxt) is None:
                depth[nxt] = (depth[cur] or 0) + 1
                queue.append(nxt)
    return depth, set(starts)


def import_document(session: Session, org_id: uuid.UUID, payload: bytes, *, filename: str = "",
                    fmt: str | None = None, subject_id: uuid.UUID | None = None,
                    subject_name: str | None = None, asset_id: uuid.UUID | None = None,
                    actor_label: str | None = None, match_now: bool = True) -> dict[str, Any]:
    parsed = parse(payload, fmt)
    asset = _owned_asset(session, org_id, asset_id)
    root_name = next((c["name"] for c in parsed.components if c.get("is_root")), None)
    subject, created = subject_for(session, org_id, subject_id=subject_id,
                                   name=subject_name or root_name or parsed.document_name or filename,
                                   actor_label=actor_label)
    if asset is not None:
        subject.asset_id = asset.id
    digest = hashlib.sha256(payload).hexdigest()
    duplicate = session.execute(select(SbomVersion).where(
        SbomVersion.subject_id == subject.id, SbomVersion.document_hash == digest)).scalars().first()
    if duplicate is not None:
        raise SbomConflict(f"this document is already version {duplicate.version_no} of {subject.name!r}")
    number = (session.execute(select(func.max(SbomVersion.version_no)).where(
        SbomVersion.subject_id == subject.id)).scalar() or 0) + 1
    depth, direct = _graph(parsed)
    version = SbomVersion(
        organization_id=org_id, subject_id=subject.id, version_no=number, format=parsed.format,
        spec_version=parsed.spec_version, serial_number=parsed.serial_number,
        document_name=parsed.document_name, document_hash=digest, filename=(filename or None) and filename[:400],
        root_ref=parsed.root_ref, doc_metadata=parsed.metadata, warnings=parsed.warnings[:200],
        component_count=len([c for c in parsed.components if not c.get("is_root")]),
        dependency_count=len(parsed.dependencies), imported_by_label=actor_label,
    )
    session.add(version)
    session.flush()
    for comp in parsed.components:
        p = purls.parse(comp.get("purl"))
        session.add(SbomComponent(
            organization_id=org_id, version_id=version.id, bom_ref=comp["bom_ref"], type=comp["type"],
            name=comp["name"], group_name=comp.get("group") or (p.namespace if p and p.type == "maven" else None),
            version=comp.get("version") or (p.version if p else None), purl=comp.get("purl"),
            cpe=comp.get("cpe"), ecosystem=purls.ecosystem(p), package_name=purls.package_name(p),
            supplier=comp.get("supplier"), scope=comp.get("scope"), hashes=comp.get("hashes") or [],
            license_expression=comp.get("license"), license_class=licenses.classify(comp.get("license")),
            is_root=bool(comp.get("is_root")), direct=comp["bom_ref"] in direct,
            depth=depth.get(comp["bom_ref"]),
        ))
    for parent, child in parsed.dependencies:
        session.add(SbomDependency(organization_id=org_id, version_id=version.id,
                                   parent_ref=parent, child_ref=child))
    subject.latest_version_id = version.id
    session.flush()
    outcome: dict[str, Any] = {"subject": subject, "subject_created": created, "version": version,
                               "warnings": parsed.warnings}
    if match_now:
        outcome["match"] = match_version(session, org_id, version)
    return outcome


# --------------------------------------------------------------------------
# dependency chains
# --------------------------------------------------------------------------
def _edges(session: Session, version_id: uuid.UUID) -> list[tuple[str, str]]:
    return list(session.execute(select(SbomDependency.parent_ref, SbomDependency.child_ref)
                                .where(SbomDependency.version_id == version_id)).all())


def chains(components: dict[str, SbomComponent], edges: list[tuple[str, str]], root_ref: str | None,
           target: str, limit: int = 3) -> list[list[str]]:
    """Up to `limit` shortest dependency chains root -> ... -> target (labels)."""
    children: dict[str, list[str]] = collections.defaultdict(list)
    has_parent: set[str] = set()
    for p, c in edges:
        children[p].append(c)
        has_parent.add(c)
    if root_ref and children.get(root_ref):
        starts = [root_ref]
    else:
        starts = [r for r in components if r not in has_parent and r != root_ref]
    dist: dict[str, int] = {}
    preds: dict[str, list[str]] = collections.defaultdict(list)
    queue = collections.deque()
    for s in starts:
        dist[s] = 0
        queue.append(s)
    while queue:
        cur = queue.popleft()
        if cur == target:
            continue
        for nxt in children.get(cur, ()):
            if nxt not in dist:
                dist[nxt] = dist[cur] + 1
                preds[nxt].append(cur)
                queue.append(nxt)
            elif dist[nxt] == dist[cur] + 1:
                preds[nxt].append(cur)
    if target not in dist:
        return []

    def label(ref: str) -> str:
        c = components.get(ref)
        if c is None:
            return ref
        return f"{c.name}@{c.version}" if c.version else c.name

    out: list[list[str]] = []

    def walk(ref: str, tail: list[str]) -> None:
        if len(out) >= limit:
            return
        if dist[ref] == 0:
            out.append([label(x) for x in [ref, *tail]])
            return
        for p in preds[ref]:
            walk(p, [ref, *tail])

    walk(target, [])
    return out


# --------------------------------------------------------------------------
# matching
# --------------------------------------------------------------------------
def _internal_match(settings: dict, comp: SbomComponent) -> bool:
    names = {comp.package_name or "", comp.name or "",
             f"{comp.group_name}/{comp.name}" if comp.group_name else ""}
    for item in settings.get("internal_namespaces") or []:
        eco = str(item.get("ecosystem") or "*")
        pattern = str(item.get("pattern") or "").strip().lower()
        if not pattern or (eco != "*" and comp.ecosystem and eco.lower() != comp.ecosystem.lower()):
            continue
        if any(n and fnmatch.fnmatchcase(n.lower(), pattern) for n in names):
            return True
    return False


_MAJOR = re.compile(r"^\D*(\d+)")


def _confusion(settings: dict, comps: list[SbomComponent], *, transport=None) -> dict[uuid.UUID, list[str]]:  # noqa: ANN001
    flagged: dict[uuid.UUID, list[str]] = {}
    internal = [c for c in comps if not c.is_root and _internal_match(settings, c)]
    public: dict[tuple[str, str], bool | None] = {}
    if internal and settings.get("registry_check"):
        from . import registry

        pkgs = list({(c.ecosystem, c.package_name) for c in internal if c.ecosystem and c.package_name})
        try:
            public = registry.exists_publicly(pkgs, transport=transport)
        except Exception:  # noqa: BLE001 - the check is advisory; never fail the match on it
            log.exception("public registry check failed")
    threshold = int(settings.get("high_version_threshold") or 99)
    for c in internal:
        indicators = ["internal_name"]
        p = purls.parse(c.purl)
        if p is not None and p.type in ("npm", "pypi", "maven", "nuget", "gem", "cargo") \
                and "repository_url" not in p.qualifiers:
            indicators.append("no_private_repository")
        m = _MAJOR.match(c.version or "")
        if m and int(m.group(1)) >= threshold:
            indicators.append("high_version")
        if public.get((c.ecosystem, c.package_name)):
            indicators.append("public_registry")
        flagged[c.id] = indicators
    return flagged


def _nvd_hits(session: Session, comp: SbomComponent) -> list[tuple[Cve | None, str]]:
    parsed = parse_cpe23(comp.cpe or "")
    if not parsed:
        return []
    version = comp.version or (parsed.get("version") if parsed.get("version") not in ("*", "-") else None)
    if not version:
        return []
    from ...services.correlation import match_covers

    prefix = f"cpe:2.3:{parsed['part']}:{parsed['vendor']}:{parsed['product']}:"
    rows = session.execute(select(CveCpeMatch).where(
        CveCpeMatch.cpe23.like(prefix.replace("%", r"\%").replace("_", r"\_") + "%", escape="\\"),
        CveCpeMatch.vulnerable.is_(True))).scalars().all()
    hits: dict[str, Cve | None] = {}
    for m in rows:
        if m.cve_id not in hits and match_covers(version, m):
            hits[m.cve_id] = session.get(Cve, m.cve_id)
    return [(cve, cve_id) for cve_id, cve in hits.items()]


def match_version(session: Session, org_id: uuid.UUID, version: SbomVersion, *,
                  settings: dict | None = None, transport=None) -> dict[str, Any]:  # noqa: ANN001
    """(Re)compute vulnerabilities, malicious packages, license decisions and
    confusion indicators of one version; refresh findings when linked."""
    settings = settings or get_settings(session, org_id)
    comps = session.execute(select(SbomComponent).where(SbomComponent.version_id == version.id)).scalars().all()
    by_ref = {c.bom_ref: c for c in comps}
    edges = _edges(session, version.id)
    packages = [{"ecosystem": c.ecosystem, "name": c.package_name, "version": c.version, "purl": c.purl}
                for c in comps if c.ecosystem and c.package_name and c.version and not c.is_root]
    online: dict[str, Any] | None = None
    if settings.get("osv_online") and packages:
        try:
            online = osv.query_online(session, packages, transport=transport)
        except Exception as exc:  # noqa: BLE001 - offline matching still runs
            log.warning("OSV online query failed: %s", exc.__class__.__name__)
            online = {"error": f"{exc.__class__.__name__}"}
    advisories = osv.local_advisories(session, packages)

    session.execute(delete(SbomVulnerability).where(SbomVulnerability.version_id == version.id))
    confusion = _confusion(settings, comps, transport=transport)
    found = 0
    vulnerable_components: set[uuid.UUID] = set()
    for comp in comps:
        if comp.is_root:
            continue
        hits: dict[str, dict[str, Any]] = {}
        if comp.ecosystem and comp.package_name and comp.version:
            for adv in advisories.get(osv.key(comp.ecosystem, comp.package_name), []):
                if adv.get("withdrawn") or not adv.get("id"):
                    continue
                entries = osv.entries_for(adv, comp.ecosystem, comp.package_name)
                if not any(osv.affects(e, comp.version) for e in entries):
                    continue
                fixed = sorted({f for e in entries for f in osv.fixed_versions(e)})
                hits[str(adv["id"])] = {
                    "source": adv.get("source") or "osv", "aliases": adv.get("aliases") or [],
                    "summary": adv.get("summary"), "severity": adv.get("severity"),
                    "cvss_score": adv.get("cvss_score"), "cvss_vector": adv.get("cvss_vector"),
                    "fixed": fixed, "malicious": str(adv["id"]).startswith("MAL-"),
                }
        known_aliases = {a for h in hits.values() for a in h["aliases"]} | set(hits)
        for cve, cve_id in _nvd_hits(session, comp):
            if cve_id in known_aliases:
                continue
            hits[cve_id] = {
                "source": "nvd", "aliases": [], "summary": (cve.description if cve else None),
                "severity": ((cve.cvss3_severity or "").lower() or None) if cve else None,
                "cvss_score": cve.cvss3_base_score if cve else None,
                "cvss_vector": cve.cvss3_vector if cve else None,
                "fixed": list(cve.fixed_versions or []) if cve else [], "malicious": False,
            }
        decision = licenses.decide(comp.license_class, settings.get("license_policy"))
        flags = {"malicious": any(h["malicious"] for h in hits.values()),
                 "license_decision": decision}
        if comp.id in confusion:
            flags["confusion"] = confusion[comp.id]
        comp.flags = flags
        if not hits:
            continue
        vulnerable_components.add(comp.id)
        chain = chains(by_ref, edges, version.root_ref, comp.bom_ref)
        for adv_id, h in hits.items():
            found += 1
            session.add(SbomVulnerability(
                organization_id=org_id, version_id=version.id, component_id=comp.id,
                advisory_id=adv_id[:120], source=h["source"], aliases=h["aliases"][:50],
                summary=(h["summary"] or None) and str(h["summary"])[:4000], severity=h["severity"],
                cvss_score=h["cvss_score"], cvss_vector=h["cvss_vector"], fixed_versions=h["fixed"][:50],
                malicious=h["malicious"], chains=chain, direct=comp.direct,
            ))
    version.vulnerable_count = len(vulnerable_components)
    version.matched_at = dt.datetime.now(UTC)
    session.flush()
    result: dict[str, Any] = {"vulnerabilities": found, "vulnerable_components": len(vulnerable_components),
                              "confusion": len(confusion), "online": online, "findings": None}
    subject = session.get(SbomSubject, version.subject_id)
    if (subject is not None and subject.asset_id and subject.latest_version_id == version.id
            and settings.get("generate_findings", True)):
        result["findings"] = sync_findings_for_asset(session, org_id, subject.asset_id)
    return result


# --------------------------------------------------------------------------
# findings (unified ingest)
# --------------------------------------------------------------------------
def _records_for(session: Session, subject: SbomSubject, version: SbomVersion, settings: dict) -> list:
    from ...services.importers.base import ScanRecord

    records: list[ScanRecord] = []
    comps = {c.id: c for c in session.execute(
        select(SbomComponent).where(SbomComponent.version_id == version.id)).scalars()}
    context = {"subject": subject.name, "subject_id": str(subject.id), "version_no": version.version_no}
    for v in session.execute(select(SbomVulnerability).where(SbomVulnerability.version_id == version.id)).scalars():
        c = comps.get(v.component_id)
        if c is None:
            continue
        ref = c.purl or c.bom_ref
        chain = v.chains[0] if v.chains else []
        how = "direct dependency" if v.direct else (
            "inherited through " + " -> ".join(chain) if chain else "transitive dependency")
        cves = [a for a in [v.advisory_id, *v.aliases] if a.upper().startswith("CVE-")]
        title = (f"Malicious package: {c.name}" if v.malicious else f"{v.advisory_id} in {c.name} {c.version or ''}".strip())
        records.append(ScanRecord(
            title=title[:500], plugin_id=v.advisory_id, unique_id=f"{v.advisory_id}:{ref}"[:250],
            severity="critical" if v.malicious else (v.severity or None), cvss_score=v.cvss_score,
            cvss_vector=v.cvss_vector, cve_ids=cves,
            description=f"{v.summary or v.advisory_id} ({how}).",
            solution=(f"Upgrade {c.name} to {', '.join(v.fixed_versions)}" if v.fixed_versions and not v.malicious
                      else ("Remove the package, rotate every credential the build or runtime "
                            "environment exposed to it, and rebuild from a clean state."
                            if v.malicious else None)),
            component_name=c.name, component_version=c.version, file_path=ref[:500],
            evidence={"sbom": {**context, "source": v.source, "aliases": v.aliases, "chains": v.chains,
                               "direct": v.direct, "purl": c.purl, "malicious": v.malicious}},
        ))
    for c in comps.values():
        if c.is_root:
            continue
        ref = c.purl or c.bom_ref
        flags = c.flags or {}
        if flags.get("license_decision") == "deny":
            records.append(ScanRecord(
                title=f"License policy violation: {c.name} ({c.license_expression or 'no license'})"[:500],
                plugin_id=f"license:{c.license_class}", unique_id=f"license:{ref}"[:250], severity="medium",
                description=(f"{c.name} {c.version or ''} is licensed {c.license_expression or 'without a stated license'}"
                             f" ({c.license_class.replace('_', ' ')}), which the license policy denies."),
                solution="Replace the component, obtain a different license, or record a policy exception.",
                component_name=c.name, component_version=c.version, file_path=ref[:500],
                evidence={"sbom": {**context, "license": c.license_expression, "license_class": c.license_class}},
            ))
        indicators = flags.get("confusion") or []
        if "public_registry" in indicators or "high_version" in indicators:
            records.append(ScanRecord(
                title=f"Dependency confusion risk: {c.package_name or c.name}"[:500],
                plugin_id="dependency-confusion", unique_id=f"confusion:{ref}"[:250],
                severity="high" if "public_registry" in indicators else "medium",
                description=("An internal-named package shows dependency-confusion indicators: "
                             + ", ".join(i.replace("_", " ") for i in indicators) + "."),
                solution=("Pin the package to the private registry (scoped registry / index-url / "
                          "repository_url), reserve the name on the public registry, and verify the "
                          "installed artifact's hash."),
                component_name=c.name, component_version=c.version, file_path=ref[:500],
                evidence={"sbom": {**context, "indicators": indicators}},
            ))
    return records


def sync_findings_for_asset(session: Session, org_id: uuid.UUID, asset_id: uuid.UUID) -> dict[str, Any]:
    """Findings for every subject deployed on this asset, in ONE ingest, so one
    subject's re-match never reads as the other subjects' findings going absent."""
    from ...services.importers.base import ImportOptions, ingest

    asset = session.get(Asset, asset_id)
    if asset is None or asset.organization_id != org_id or asset.deleted_at is not None:
        return {"skipped": "asset not found"}
    settings = get_settings(session, org_id)
    records: list = []
    subjects = session.execute(select(SbomSubject).where(
        SbomSubject.organization_id == org_id, SbomSubject.asset_id == asset_id)).scalars().all()
    for subject in subjects:
        if subject.latest_version_id is None:
            continue
        version = session.get(SbomVersion, subject.latest_version_id)
        if version is not None:
            records.extend(_records_for(session, subject, version, settings))
    target = asset.fqdn or asset.hostname or asset.name
    result = ingest(session, org_id, records, scanner=SCANNER, options=ImportOptions(target_asset=target))
    return {"records": len(records), "created": result.created, "updated": result.updated,
            "rejected": result.rejected, "marked_absent": result.findings_marked_absent}


# --------------------------------------------------------------------------
# diff
# --------------------------------------------------------------------------
def component_key(c: SbomComponent) -> str:
    p = purls.parse(c.purl)
    if p is not None:
        return p.without_version()
    return f"{c.ecosystem or c.type}:{c.group_name or ''}:{c.name}".lower()


def diff(session: Session, old: SbomVersion, new: SbomVersion) -> dict[str, Any]:
    def load(v: SbomVersion) -> dict[str, dict[str, SbomComponent]]:
        out: dict[str, dict[str, SbomComponent]] = collections.defaultdict(dict)
        for c in session.execute(select(SbomComponent).where(
                SbomComponent.version_id == v.id, SbomComponent.is_root.is_(False))).scalars():
            out[component_key(c)][c.version or ""] = c
        return out

    def brief(c: SbomComponent) -> dict:
        return {"name": c.name, "group": c.group_name, "version": c.version, "purl": c.purl,
                "license_class": c.license_class}

    a, b = load(old), load(new)
    added, removed, upgraded, downgraded = [], [], [], []
    unchanged = 0
    for k in sorted(set(a) | set(b)):
        before, after = a.get(k, {}), b.get(k, {})
        if not before:
            added += [brief(c) for c in after.values()]
            continue
        if not after:
            removed += [brief(c) for c in before.values()]
            continue
        same = set(before) & set(after)
        unchanged += len(same)
        gone = [before[v] for v in before if v not in same]
        new_ = [after[v] for v in after if v not in same]
        if len(gone) == 1 and len(new_) == 1:
            entry = {"name": new_[0].name, "group": new_[0].group_name, "purl": new_[0].purl,
                     "from": gone[0].version, "to": new_[0].version}
            (upgraded if compare(new_[0].version, gone[0].version) >= 0 else downgraded).append(entry)
        else:
            removed += [brief(c) for c in gone]
            added += [brief(c) for c in new_]
    return {"from": {"id": str(old.id), "version_no": old.version_no},
            "to": {"id": str(new.id), "version_no": new.version_no},
            "added": added, "removed": removed, "upgraded": upgraded, "downgraded": downgraded,
            "unchanged": unchanged}


# --------------------------------------------------------------------------
# export (CycloneDX 1.5 JSON)
# --------------------------------------------------------------------------
def _cdx_component(c: SbomComponent) -> dict[str, Any]:
    out: dict[str, Any] = {"type": c.type or "library", "bom-ref": c.bom_ref, "name": c.name}
    if c.group_name:
        out["group"] = c.group_name
    if c.version:
        out["version"] = c.version
    if c.supplier:
        out["supplier"] = {"name": c.supplier}
    if c.scope in ("required", "optional", "excluded"):
        out["scope"] = c.scope
    if c.hashes:
        out["hashes"] = [{"alg": h["alg"], "content": h["content"]} for h in c.hashes]
    if c.license_expression:
        expr = c.license_expression
        if re.fullmatch(r"[A-Za-z0-9.+\-]+", expr) and licenses.known_id(expr):
            out["licenses"] = [{"license": {"id": licenses.known_id(expr)}}]
        else:
            out["licenses"] = [{"expression": expr}]
    if c.purl:
        out["purl"] = c.purl
    if c.cpe:
        out["cpe"] = c.cpe
    return out


def export_cyclonedx(session: Session, version: SbomVersion) -> dict[str, Any]:
    from ...config import settings as app_settings

    subject = session.get(SbomSubject, version.subject_id)
    comps = session.execute(select(SbomComponent).where(SbomComponent.version_id == version.id)
                            .order_by(SbomComponent.bom_ref)).scalars().all()
    root = next((c for c in comps if c.is_root), None)
    deps: dict[str, list[str]] = collections.defaultdict(list)
    for parent, child in _edges(session, version.id):
        deps[parent].append(child)
    serial = version.serial_number if (version.serial_number or "").startswith("urn:uuid:") \
        else f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'veyrs-sbom:{version.id}')}"
    metadata: dict[str, Any] = {
        "timestamp": dt.datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "tools": {"components": [{"type": "application", "name": "VEYRS", "version": app_settings.version}]},
    }
    if root is not None:
        metadata["component"] = _cdx_component(root)
    elif subject is not None:
        metadata["component"] = {"type": "application", "bom-ref": f"subject:{subject.id}", "name": subject.name}
    refs = {c.bom_ref for c in comps}
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": serial,
        "version": version.version_no, "metadata": metadata,
        "components": [_cdx_component(c) for c in comps if not c.is_root],
        "dependencies": [{"ref": r, "dependsOn": sorted(set(deps.get(r, [])))}
                         for r in sorted(refs) if r in deps],
    }


# --------------------------------------------------------------------------
# read helpers
# --------------------------------------------------------------------------
def license_summary(session: Session, org_id: uuid.UUID, version: SbomVersion) -> dict[str, Any]:
    settings = get_settings(session, org_id)
    counts: dict[str, int] = {c: 0 for c in licenses.CLASSES}
    items = []
    for c in session.execute(select(SbomComponent).where(
            SbomComponent.version_id == version.id, SbomComponent.is_root.is_(False))
            .order_by(SbomComponent.name)).scalars():
        counts[c.license_class] = counts.get(c.license_class, 0) + 1
        decision = licenses.decide(c.license_class, settings["license_policy"])
        if decision != "allow":
            items.append({"component_id": str(c.id), "name": c.name, "version": c.version,
                          "license": c.license_expression, "license_class": c.license_class,
                          "decision": decision})
    return {"classes": counts, "policy": settings["license_policy"], "attention": items}


def summary(session: Session, org_id: uuid.UUID) -> dict[str, Any]:
    subjects = session.execute(select(func.count()).select_from(SbomSubject).where(
        SbomSubject.organization_id == org_id)).scalar() or 0
    latest = select(SbomSubject.latest_version_id).where(
        SbomSubject.organization_id == org_id, SbomSubject.latest_version_id.is_not(None))
    comps = session.execute(select(func.count()).select_from(SbomComponent).where(
        SbomComponent.version_id.in_(latest), SbomComponent.is_root.is_(False))).scalar() or 0
    vulns = session.execute(select(SbomVulnerability.severity, func.count()).where(
        SbomVulnerability.version_id.in_(latest)).group_by(SbomVulnerability.severity)).all()
    malicious = session.execute(select(func.count()).select_from(SbomVulnerability).where(
        SbomVulnerability.version_id.in_(latest), SbomVulnerability.malicious.is_(True))).scalar() or 0
    classes = session.execute(select(SbomComponent.license_class, func.count()).where(
        SbomComponent.version_id.in_(latest), SbomComponent.is_root.is_(False))
        .group_by(SbomComponent.license_class)).all()
    return {"subjects": subjects, "components": comps,
            "vulnerabilities": {(s or "unknown"): n for s, n in vulns}, "malicious": malicious,
            "license_classes": {c: n for c, n in classes}}


__all__ = ["SbomError", "SbomConflict", "DEFAULT_SETTINGS", "get_settings", "put_settings",
           "import_document", "match_version", "sync_findings_for_asset", "diff", "export_cyclonedx",
           "chains", "license_summary", "summary"]
