"""Remediation intelligence: what fixes a vulnerability, how, and how to prove it.

`intelligence()` answers, for one CVE (optionally on one product/installation):
affected and fixed versions, vendor advisories, the recommended patch, a
temporary mitigation, a workaround, dependencies, estimated effort, potential
downtime, restart requirement, rollback considerations and the verification
procedure. Every field carries its SOURCE and the BASIS of the answer:

* derived on read from what VEYRS already holds -- NVD configurations (CPE
  ranges), advisory fixed versions, NVD references, CISA KEV, and the fix plan
  (`services.fix_plan`, reused, not duplicated: the recommended patch IS the
  plan's best single target);
* optional advisory providers (OSV / GHSA) registered by an intel module via
  `register_advisory_source()` -- absent providers are simply not listed;
* the tenant's curated layer (`remediation_guidance`), which overrides a field
  and says who wrote it.

Scripts are generated from deterministic templates (`templates.py`), may be
polished by the AI gateway (local providers only, the procedure wording only,
refused if it adds any command), and are DRAFTS until a different person
approves the exact text. VEYRS never executes them.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
import uuid
from typing import Any, Callable

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ...db import set_tenant
from ...models import (Asset, AssetProduct, Cve, CveCpeMatch, CveReference, Finding, KevEntry,
                       KnowledgeArticle, Product, Vendor, Vulnerability)
from ...services import fix_plan
from . import templates
from .models import RemediationGuidance, RemediationScript, RemediationScriptEvent

log = logging.getLogger("veyrs.remediation_plus")
UTC = dt.timezone.utc
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
EFFORT = {"patch": ("low", 1.0), "minor": ("medium", 3.0), "major": ("high", 12.0), "unknown": ("medium", 4.0)}
DOWNTIME_MINUTES = {"none": 0, "brief": 5, "maintenance_window": 60}
RESTART_TEXT = {
    "none": "No restart.", "service": "The affected service restarts (seconds to minutes).",
    "container": "The container is recreated.", "rolling": "Pods are replaced one by one (rolling update).",
    "host": "The host reboots: plan a maintenance window and move or stop its workloads.",
    "device": "The device reboots: traffic through it stops unless an HA peer takes over.",
}


class RemediationError(ValueError):
    pass


# --------------------------------------------------------------------------
# optional advisory sources (OSV, GHSA ...): guarded registry
# --------------------------------------------------------------------------
ADVISORY_SOURCES: dict[str, Callable[[Session, list[str]], dict]] = {}


def register_advisory_source(name: str, provider: Callable[[Session, list[str]], dict]) -> None:
    """`provider(session, cve_ids) -> {cve_id: [{"url", "summary", "fixed": [...], "affected": [...]}]}`"""
    ADVISORY_SOURCES[name] = provider


def _external_advisories(session: Session, cve_id: str) -> list[dict]:
    from ... import modules

    out: list[dict] = []
    providers = dict(ADVISORY_SOURCES)
    try:
        if modules.is_enabled("intel_plus"):
            from ..intel_plus import service as intel  # type: ignore[import-not-found]

            fn = getattr(intel, "advisories", None)
            if callable(fn):
                providers.setdefault("intel_plus", fn)
    except (KeyError, ImportError):
        pass
    for name, provider in providers.items():
        try:
            for item in (provider(session, [cve_id]) or {}).get(cve_id) or []:
                if isinstance(item, dict):
                    out.append({**{k: item.get(k) for k in ("url", "summary", "fixed", "affected", "id")},
                                "source": item.get("source") or name})
        except Exception as exc:  # noqa: BLE001 - one provider failing is a note, not an error
            log.warning("advisory source %s failed: %s", name, exc)
    return out


# --------------------------------------------------------------------------
# intelligence
# --------------------------------------------------------------------------
def _field(value: Any, source: str, basis: str = "") -> dict:
    return {"value": value, "source": source, "basis": basis}


def _keys(session: Session, product_id: uuid.UUID | None) -> tuple[Any, Any, set[str], set[str]]:
    if product_id is None:
        return None, None, set(), set()
    return fix_plan._identity_keys(session, product_id)


def _guidance(session: Session, org_id: uuid.UUID, cve_id: str, vendor_keys: set[str],
              product_keys: set[str]) -> list[RemediationGuidance]:
    rows = list(session.execute(select(RemediationGuidance).where(
        RemediationGuidance.organization_id == org_id, RemediationGuidance.cve_id == cve_id)).scalars())
    wide = [r for r in rows if not r.product_key]
    narrow = [r for r in rows if r.product_key and r.product_key in product_keys
              and (not r.vendor_key or r.vendor_key in vendor_keys)]
    return wide + narrow       # product-specific last: it wins


def _references(session: Session, cve_id: str) -> list[dict]:
    rows = session.execute(select(CveReference).where(CveReference.cve_id == cve_id)
                           .order_by(CveReference.url)).scalars()
    out = []
    for r in rows:
        tags = [str(t) for t in (r.tags or [])]
        kind = ("vendor_advisory" if "Vendor Advisory" in tags else "patch" if "Patch" in tags
                else "mitigation" if "Mitigation" in tags else "third_party" if "Third Party Advisory" in tags
                else "exploit" if "Exploit" in tags else "reference")
        out.append({"url": r.url, "tags": tags, "kind": kind, "source": r.source or "nvd"})
    return out


def platform_for(session: Session, asset: Asset | None, product: Product | None) -> str | None:
    vendor = session.get(Vendor, product.vendor_id) if product is not None else None
    return templates.detect(operating_system=asset.operating_system if asset else None,
                            asset_type=asset.asset_type if asset else None,
                            vendor=vendor.name if vendor else None, product=product.name if product else None)


def intelligence(session: Session, org_id: uuid.UUID, cve_id: str, *, product_id: uuid.UUID | None = None,
                 finding: Finding | None = None, platform: str | None = None) -> dict:
    set_tenant(session, org_id)
    cve_id = (cve_id or "").upper()
    if not _CVE.match(cve_id):
        raise RemediationError("not a CVE identifier")
    cve = session.get(Cve, cve_id)
    if cve is None:
        raise RemediationError(f"{cve_id} is not in the intelligence catalogue")
    asset = installation = None
    plan = None
    if finding is not None:
        asset = session.get(Asset, finding.asset_id)
        if finding.asset_product_id:
            installation = session.get(AssetProduct, finding.asset_product_id)
            product_id = product_id or (installation.product_id if installation else None)
        plan = fix_plan.plan_for_finding(session, finding)
    product, vendor, vendor_keys, product_keys = _keys(session, product_id)
    platform = platform or platform_for(session, asset, product)
    spec = templates.PLATFORMS.get(platform) if platform else None

    # -- affected and fixed versions ---------------------------------------
    ranges_q = select(CveCpeMatch).where(CveCpeMatch.cve_id == cve_id, CveCpeMatch.vulnerable.is_(True))
    if product_id is not None:
        ranges_q = ranges_q.where(CveCpeMatch.product_id == product_id)
    ranges = list(session.execute(ranges_q.order_by(CveCpeMatch.cpe23)).scalars())
    affected = [{"cpe23": m.cpe23, "start_including": m.version_start_including,
                 "start_excluding": m.version_start_excluding, "end_including": m.version_end_including,
                 "end_excluding": m.version_end_excluding} for m in ranges]
    if product_id is not None:
        facts = fix_plan.cve_facts(session, cve_id, product_id, vendor_keys, product_keys)
        fixed = {"exact": facts.exact_fixes, "after": facts.after, "advisory": facts.advisory_fixed,
                 "unattributed": facts.unattributed, "status": facts.status}
    else:
        exact = sorted({m.version_end_excluding for m in ranges if m.version_end_excluding})
        after = sorted({m.version_end_including for m in ranges if m.version_end_including})
        fixed = {"exact": exact, "after": after, "advisory": [], "status": "known" if exact else
                 ("after" if after else "unknown"),
                 "unattributed": [e for e in (cve.fixed_versions or []) if isinstance(e, str)]}
    refs = _references(session, cve_id)
    external = _external_advisories(session, cve_id)
    kev = session.execute(select(KevEntry).where(KevEntry.cve_id == cve_id)).scalars().first()

    # -- recommended patch (the fix plan's answer when there is an installation)
    if plan and plan.get("available") and (plan.get("best_single_target") or plan.get("nearest_on_branch")):
        target = plan.get("best_single_target") or plan.get("nearest_on_branch")
        recommended = _field(
            {"version": target["version"], "step": target["step"], "path": target["path"]["hops"],
             "fixes_all_open_findings": target.get("fixes_all", False)},
            "VEYRS fix plan", plan["coverage"]["statement"])
    elif fixed["exact"]:
        recommended = _field({"version": fixed["exact"][0], "step": "unknown", "path": []},
                             "NVD configurations" if not fixed.get("advisory") else "NVD configurations + advisories",
                             "lowest published fixed version; no installed version to plan from")
    elif fixed["after"]:
        recommended = _field(None, "NVD configurations",
                             f"no exact fixed version: the vulnerable range ends at {', '.join(fixed['after'])} "
                             "inclusive, so the fix is a later version")
    else:
        recommended = _field(None, "-", "no fixed version is recorded for this CVE")
    target_version = (recommended["value"] or {}).get("version") if isinstance(recommended["value"], dict) else None
    step = (recommended["value"] or {}).get("step") if isinstance(recommended["value"], dict) else "unknown"

    mitigation_refs = [r["url"] for r in refs if r["kind"] == "mitigation"]
    if kev and kev.required_action:
        mitigation = _field(kev.required_action, "CISA KEV",
                            f"required action; due {kev.due_date.isoformat() if kev.due_date else 'n/a'}")
    elif mitigation_refs:
        mitigation = _field({"references": mitigation_refs}, "NVD references", "references tagged Mitigation")
    else:
        mitigation = _field(None, "-", "no published mitigation is recorded")
    deps = []
    if plan and plan.get("available"):
        target = plan.get("best_single_target") or plan.get("nearest_on_branch") or {}
        for hop in (target.get("path") or {}).get("hops") or []:
            deps += [p["note"] for p in hop.get("prerequisites") or []]
            if hop.get("to") != target.get("version"):
                deps.append(f"intermediate version {hop['to']} first (upgrade-path rule)")
    effort_level, hours = EFFORT.get(step or "unknown", EFFORT["unknown"])
    if spec and spec.restart in ("host", "device"):
        hours += 1.0
    downtime = spec.downtime if spec else "maintenance_window"
    restart = spec.restart if spec else None
    verification = {
        "rescan": "Request a rescan of the asset (scanning agent or the next scanner import); VEYRS marks the "
                  "finding remediated when the scan no longer reports it, then verified.",
        "version_check": None, "config_check": None,
    }
    rollback = None
    if spec is not None and target_version:
        try:
            sample = templates.render(platform, {"cve_id": cve_id, "target_version": target_version,
                                                 "package": (product.normalized_name if product else None) or "package",
                                                 "asset_name": asset.name if asset else ""})
            verification["version_check"] = sample["verification"][0] if sample["verification"] else None
            rollback = sample["rollback"]
        except templates.GenerationError:
            pass
    if kev and kev.required_action:
        verification["config_check"] = "Confirm the KEV required action is applied: " + kev.required_action[:300]
    runbooks = [{"id": str(a.id), "slug": a.slug, "title": a.title} for a in session.execute(
        select(KnowledgeArticle).where(KnowledgeArticle.organization_id == org_id,
                                       KnowledgeArticle.is_published.is_(True),
                                       KnowledgeArticle.cve_ids.contains([cve_id]))).scalars()]

    out = {
        "cve_id": cve_id, "title": cve.title, "description": cve.description,
        "cvss": cve.cvss3_base_score, "severity": cve.cvss3_severity, "epss": cve.epss_score, "kev": bool(cve.kev),
        "product": {"id": str(product.id), "name": product.name, "vendor": vendor.name if vendor else None}
        if product else None,
        "installed_version": installation.version if installation else None,
        "asset": {"id": str(asset.id), "name": asset.name, "os": asset.operating_system} if asset else None,
        "platform": platform,
        "affected_versions": _field(affected, "NVD configurations (CPE match ranges)",
                                    f"{len(affected)} vulnerable range(s)"),
        "fixed_versions": _field(fixed, "NVD configurations + advisory fixed versions",
                                 "an exact fix is a range's version_end_excluding or an advisory naming this product"),
        "vendor_advisories": _field([r for r in refs if r["kind"] in ("vendor_advisory", "patch")],
                                    "NVD references", "references tagged Vendor Advisory or Patch"),
        "other_references": _field([r for r in refs if r["kind"] not in ("vendor_advisory", "patch")],
                                   "NVD references", ""),
        "external_advisories": _field(external, ", ".join(sorted({e["source"] for e in external})) or "-",
                                      "OSV / GHSA when an intel module provides them" if not external else ""),
        "kev_entry": _field({"required_action": kev.required_action, "due_date": kev.due_date.isoformat() if kev.due_date else None,
                       "known_ransomware": kev.known_ransomware} if kev else None, "CISA KEV", ""),
        "recommended_patch": recommended,
        "temporary_mitigation": mitigation,
        "workaround": _field(None, "-", "no workaround is recorded"),
        "dependencies": _field(deps, "VEYRS fix plan (upgrade-path rules)" if deps else "-", ""),
        "estimated_effort": _field({"level": effort_level, "hours": hours}, "VEYRS estimate",
                                   f"{step or 'unknown'} version step on {spec.label if spec else 'an unknown platform'}"),
        "potential_downtime": _field({"kind": downtime, "minutes": DOWNTIME_MINUTES.get(downtime, 60)},
                                     "VEYRS estimate", f"typical for {spec.label}" if spec else "platform unknown"),
        "restart_required": _field({"kind": restart, "text": RESTART_TEXT.get(restart or "", "Unknown.")},
                                   "platform template" if spec else "-", ""),
        "rollback": _field(rollback, "platform template" if rollback else "-",
                           "" if rollback else "choose a platform to see its rollback"),
        "verification": _field(verification, "VEYRS", ""),
        "runbooks": _field(runbooks, "knowledge base", "published articles linked to this CVE"),
    }
    for g in _guidance(session, org_id, cve_id, vendor_keys, product_keys):
        who = f"tenant guidance ({g.updated_by_label or 'unknown'})"
        for key, field, value in (("recommended_patch", "recommended_patch", g.recommended_patch),
                                  ("temporary_mitigation", "mitigation", g.mitigation),
                                  ("workaround", "workaround", g.workaround),
                                  ("rollback", "rollback", g.rollback)):
            if value:
                out[key] = _field(value, who, "curated override")
        if g.dependencies:
            out["dependencies"] = _field(list(g.dependencies), who, "curated override")
        if g.effort or g.effort_hours is not None:
            out["estimated_effort"] = _field({"level": g.effort or effort_level,
                                              "hours": g.effort_hours if g.effort_hours is not None else hours},
                                             who, "curated override")
        if g.downtime or g.downtime_minutes is not None:
            out["potential_downtime"] = _field({"kind": g.downtime or downtime, "minutes": g.downtime_minutes},
                                               who, "curated override")
        if g.restart:
            out["restart_required"] = _field({"kind": g.restart, "text": RESTART_TEXT.get(g.restart, g.restart)},
                                             who, "curated override")
        if g.verification:
            out["verification"] = _field({**verification, "procedure": g.verification}, who, "curated override")
        if g.references:
            out["vendor_advisories"] = _field(out["vendor_advisories"]["value"] + list(g.references),
                                              out["vendor_advisories"]["source"] + " + " + who, "")
    out["fix_plan"] = plan
    return out


# --------------------------------------------------------------------------
# scripts
# --------------------------------------------------------------------------
def script_digest(s: RemediationScript) -> str:
    payload = {"body": s.body, "procedure": s.procedure, "polished": s.procedure_polished,
               "rollback": s.rollback, "verification": s.verification}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def _event(session: Session, s: RemediationScript, event: str, actor_id, actor_label: str,  # noqa: ANN001
           note: str | None = None) -> None:
    session.add(RemediationScriptEvent(organization_id=s.organization_id, script_id=s.id, event=event,
                                       actor_id=actor_id, actor_label=actor_label, digest=s.digest,
                                       note=(note or "")[:2000] or None))


def generate(session: Session, org_id: uuid.UUID, *, actor_id: uuid.UUID | None, actor_label: str,
             finding_id: uuid.UUID | None = None, cve_id: str | None = None, asset_id: uuid.UUID | None = None,
             platform: str | None = None, params: dict | None = None, title: str | None = None
             ) -> RemediationScript:
    set_tenant(session, org_id)
    finding = asset = product = None
    if finding_id is not None:
        finding = session.get(Finding, finding_id)
        if finding is None or finding.organization_id != org_id:
            raise RemediationError("no such finding")
        vuln = session.get(Vulnerability, finding.vulnerability_id)
        cve_id = cve_id or (vuln.cve_id if vuln else None)
        asset = session.get(Asset, finding.asset_id)
    elif asset_id is not None:
        asset = session.get(Asset, asset_id)
        if asset is None or asset.organization_id != org_id:
            raise RemediationError("no such asset")
    installation = session.get(AssetProduct, finding.asset_product_id) if finding and finding.asset_product_id else None
    if installation is not None:
        product = session.get(Product, installation.product_id)
    intel = intelligence(session, org_id, cve_id, finding=finding, platform=platform) if cve_id else None
    platform = platform or (intel or {}).get("platform") or platform_for(session, asset, product)
    if not platform:
        raise RemediationError("the platform could not be detected; choose one")
    rec = (intel or {}).get("recommended_patch", {}).get("value")
    ctx = {"cve_id": cve_id, "asset_name": asset.name if asset else "",
           "target_version": rec.get("version") if isinstance(rec, dict) else None,
           "package": product.normalized_name if product else None}
    ctx.update({k: v for k, v in (params or {}).items() if v not in (None, "")})
    try:
        out = templates.render(platform, ctx)
    except templates.GenerationError as exc:
        raise RemediationError(str(exc)) from None
    spec = templates.PLATFORMS[platform]
    sources = [{"kind": "template", "key": platform, "version": templates.TEMPLATE_VERSION}]
    if intel:
        sources += [{"kind": "recommended_patch", "source": intel["recommended_patch"]["source"],
                     "basis": intel["recommended_patch"]["basis"]},
                    {"kind": "fixed_versions", "source": intel["fixed_versions"]["source"]}]
    script = RemediationScript(
        organization_id=org_id, title=(title or f"{cve_id or 'Remediation'} on {asset.name if asset else spec.label}")[:300],
        cve_id=cve_id, finding_id=finding.id if finding else None, asset_id=asset.id if asset else None,
        product=product.name if product else None, platform=platform, language=out["language"],
        template_version=out["template_version"],
        params={k: v for k, v in ctx.items() if k not in ("asset_name",)}, body=out["script"],
        procedure=out["procedure"], verification=out["verification"], rollback=out["rollback"],
        notes=out["notes"], restart=out["restart"], downtime=out["downtime"], sources=sources,
        digest="", status="draft", author_id=actor_id, author_label=actor_label, last_editor_id=actor_id,
        downloads=0, is_archived=False)
    script.digest = script_digest(script)
    session.add(script)
    session.flush()
    _event(session, script, "generated", actor_id, actor_label, f"template {platform} v{templates.TEMPLATE_VERSION}")
    session.flush()
    return script


def edit(session: Session, s: RemediationScript, *, actor_id, actor_label: str, changes: dict) -> RemediationScript:  # noqa: ANN001
    for key in ("title", "body", "procedure", "verification", "rollback"):
        if key in changes and changes[key] is not None:
            setattr(s, key, changes[key])
    if "body" in changes or "procedure" in changes:
        s.procedure_polished = None if "procedure" in changes else s.procedure_polished
    previous = s.status
    s.digest = script_digest(s)
    s.last_editor_id = actor_id
    if previous in ("approved", "in_review"):
        # An edited text is not the text that was approved.
        s.status, s.approver_id, s.approver_label, s.approved_at, s.approved_digest = "draft", None, None, None, None
    _event(session, s, "edited", actor_id, actor_label, f"from {previous}")
    session.flush()
    return s


def submit(session: Session, s: RemediationScript, *, actor_id, actor_label: str) -> RemediationScript:  # noqa: ANN001
    if s.status not in ("draft", "rejected"):
        raise RemediationError(f"a {s.status} script cannot be submitted")
    s.status, s.review_note = "in_review", None
    _event(session, s, "submitted", actor_id, actor_label)
    session.flush()
    return s


def approve(session: Session, s: RemediationScript, *, actor_id, actor_label: str,  # noqa: ANN001
            note: str | None = None) -> RemediationScript:
    if s.status != "in_review":
        raise RemediationError("only a script in review can be approved")
    if actor_id is None:
        raise RemediationError("an approval needs a person (API keys cannot approve)")
    if actor_id in (s.author_id, s.last_editor_id):
        raise RemediationError("the approver must be someone other than the author and the last editor")
    if script_digest(s) != s.digest:
        raise RemediationError("the script changed since it was submitted")
    now = dt.datetime.now(UTC)
    s.status, s.approver_id, s.approver_label, s.approved_at = "approved", actor_id, actor_label, now
    s.approved_digest, s.review_note = s.digest, (note or "")[:2000] or None
    _event(session, s, "approved", actor_id, actor_label, note)
    session.flush()
    return s


def reject(session: Session, s: RemediationScript, *, actor_id, actor_label: str, note: str) -> RemediationScript:  # noqa: ANN001
    if s.status != "in_review":
        raise RemediationError("only a script in review can be rejected")
    s.status, s.review_note = "rejected", (note or "")[:2000]
    _event(session, s, "rejected", actor_id, actor_label, note)
    session.flush()
    return s


def is_approved(s: RemediationScript) -> bool:
    return s.status == "approved" and bool(s.approved_digest) and s.approved_digest == script_digest(s)


def download_text(s: RemediationScript, *, approved: bool) -> str:
    if approved and not is_approved(s):
        raise RemediationError("this script is not approved (or changed since it was approved)")
    if approved:
        banner = [f"# APPROVED by {s.approver_label} at {s.approved_at.isoformat() if s.approved_at else '?'}",
                  f"# sha256 {s.approved_digest}"]
    else:
        banner = ["# DRAFT -- NOT APPROVED. Do not run this before a second person has approved it in VEYRS."]
    steps = [f"#   {i}. {line}" for i, line in enumerate(s.procedure_polished or s.procedure or [], 1)]
    tail = ["", "# Verification:"] + [f"#   - {v}" for v in s.verification or []] + \
           ["# Rollback:"] + [f"#   - {r}" for r in s.rollback or []]
    return "\n".join(banner + ["# Procedure:"] + steps + [""]) + s.body + "\n".join(tail) + "\n"


# --------------------------------------------------------------------------
# AI polish: local only, wording only, never a new command
# --------------------------------------------------------------------------
POLISH_PROMPT = (
    "Rewrite the numbered remediation procedure below so an operator can follow it: clear, short, "
    "imperative sentences, one step per line, same order, same number of steps or fewer. "
    "Use ONLY the facts given. Do NOT add, remove or change any command, file name, package, "
    "version or option, and do not add new steps. Answer with the numbered steps only."
)


def polish(session: Session, s: RemediationScript, *, permissions, is_superuser: bool,  # noqa: ANN001
           user_id: uuid.UUID | None, actor_label: str) -> dict:
    from ...services.ai import gateway
    from ...services.ai.providers import INHERENTLY_EXTERNAL

    original = "\n".join(f"{i}. {line}" for i, line in enumerate(s.procedure or [], 1))

    def decide(decision: str, note: str) -> dict:
        s.ai_decision, s.ai_note = decision, note[:2000]
        _event(session, s, f"ai_{decision}", user_id, actor_label, note)
        session.flush()
        return {"decision": decision, "note": note, "procedure_polished": s.procedure_polished}

    policy = gateway.get_policy(session, s.organization_id)
    provider, reason = gateway.select_provider(session, s.organization_id, policy, "remediation_advice",
                                               "confidential")
    if provider is None:
        return decide("unavailable", f"no local AI provider may receive this ({reason})")
    if provider.is_external or provider.kind in INHERENTLY_EXTERNAL:
        return decide("refused", "only a local AI provider may polish a remediation procedure")
    facts = (f"CVE: {s.cve_id or 'n/a'}\nPlatform: {s.platform}\nProduct: {s.product or 'n/a'}\n"
             f"Procedure:\n{original}")
    result = gateway.invoke(session, organization_id=s.organization_id, permissions=permissions,
                            is_superuser=is_superuser, user_id=user_id,
                            request=gateway.AiRequest(capability="remediation_advice", prompt=POLISH_PROMPT,
                                                      facts=facts, classification="confidential"))
    if result.blocked:
        return decide("blocked", result.block_reason or "the AI gateway refused the request")
    if result.external:
        return decide("refused", "the answer came from an external provider; discarded")
    lines = [re.sub(r"^\s*(\d+[.)]|[-*])\s*", "", ln).strip() for ln in (result.text or "").splitlines()]
    lines = [ln for ln in lines if ln][: max(1, len(s.procedure or []))]
    if not lines:
        return decide("rejected", "the AI returned nothing usable")
    known = templates.commands_in(original) | templates.commands_in(s.body) | \
        templates.commands_in("\n".join(s.verification or []) + "\n" + "\n".join(s.rollback or []))
    added = sorted(templates.commands_in(result.text or "") - known)
    if added:
        return decide("rejected", "the AI text introduced command(s) that are not in the template: "
                      + "; ".join(added[:5]))
    previous = s.status
    s.procedure_polished = lines
    s.digest = script_digest(s)
    if previous in ("approved", "in_review"):
        s.status, s.approver_id, s.approver_label, s.approved_at, s.approved_digest = "draft", None, None, None, None
    return decide("accepted", f"{result.provider}/{result.model}; wording only, no command added")


# --------------------------------------------------------------------------
# public (for the changes module)
# --------------------------------------------------------------------------
def script_status(session: Session, organization_id: uuid.UUID, script_ids: list) -> dict[str, str]:
    """`{script_id: "approved" | "draft" | "in_review" | "rejected" | "missing"}` (approved = digest-checked)."""
    set_tenant(session, organization_id)
    ids = [uuid.UUID(str(i)) for i in script_ids]
    rows = {r.id: r for r in session.execute(select(RemediationScript).where(
        RemediationScript.organization_id == organization_id, RemediationScript.id.in_(ids))).scalars()} if ids else {}
    out = {}
    for i in ids:
        r = rows.get(i)
        out[str(i)] = "missing" if r is None else ("approved" if is_approved(r) else
                                                   ("draft" if r.status == "approved" else r.status))
    return out


def script_dict(s: RemediationScript, *, full: bool = False) -> dict:
    out = {"id": str(s.id), "title": s.title, "cve_id": s.cve_id, "finding_id": str(s.finding_id) if s.finding_id else None,
           "asset_id": str(s.asset_id) if s.asset_id else None, "product": s.product, "platform": s.platform,
           "language": s.language, "status": s.status, "approved": is_approved(s), "author": s.author_label,
           "approver": s.approver_label, "approved_at": s.approved_at.isoformat() if s.approved_at else None,
           "digest": s.digest, "restart": s.restart, "downtime": s.downtime, "ai_decision": s.ai_decision,
           "downloads": s.downloads, "created_at": s.created_at.isoformat() if s.created_at else None,
           "updated_at": s.updated_at.isoformat() if s.updated_at else None}
    if full:
        out.update({"body": s.body, "procedure": s.procedure, "procedure_polished": s.procedure_polished,
                    "verification": s.verification, "rollback": s.rollback, "notes": s.notes,
                    "params": s.params, "sources": s.sources, "review_note": s.review_note, "ai_note": s.ai_note,
                    "template_version": s.template_version})
    return out


def guidance_dict(g: RemediationGuidance) -> dict:
    return {k: (str(v) if isinstance(v, uuid.UUID) else v.isoformat() if isinstance(v, dt.datetime) else v)
            for k, v in g.as_dict(exclude={"organization_id"}).items()}


def find_scripts(session: Session, org_id: uuid.UUID, *, finding_id: uuid.UUID | None = None,
                 status: str | None = None, q: str | None = None, limit: int = 100) -> list[RemediationScript]:
    stmt = select(RemediationScript).where(RemediationScript.organization_id == org_id,
                                           RemediationScript.is_archived.is_(False))
    if finding_id:
        stmt = stmt.where(RemediationScript.finding_id == finding_id)
    if status:
        stmt = stmt.where(RemediationScript.status == status)
    if q:
        stmt = stmt.where(or_(RemediationScript.title.ilike(f"%{q}%"), RemediationScript.cve_id.ilike(f"%{q}%")))
    return list(session.execute(stmt.order_by(RemediationScript.updated_at.desc()).limit(limit)).scalars())
