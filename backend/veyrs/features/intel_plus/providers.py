"""Priority-factor providers registered by intel_plus (services.priority_factors).

Names are engine slot members (engines/risk.SLOTS), so each competes with the
built-in factor describing the same fact and is counted once:

* `weaponized_exploit` -- a Metasploit exploit module references the CVE (12)
* `public_exploit`     -- Exploit-DB (or another exploit source) references it (10)
* `exploited_in_the_wild` -- VulnCheck KEV or Microsoft "Exploited: Yes"
  (30; CISA KEV keeps its own built-in factor)

Threat-intelligence (TIP) references to a CVE are scored by the tip module's
own factor `active_exploitation_tip`, and open Sentinel incidents by the
sentinel module's `active_incident`: one fact, one factor (the owner of the
data owns it), so neither is looked up here.

Every evidence value is JSON-safe: the breakdown is stored on the finding.
"""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select

from ...models import Finding, Vulnerability
from ...services.priority_factors import Contribution
from . import service

POINTS = {"weaponized_exploit": 12.0, "public_exploit": 10.0, "exploited_in_the_wild": 30.0}


def _cve_by_finding(session, findings: list[Finding]) -> dict[Any, str]:  # noqa: ANN001
    vuln_ids = {f.vulnerability_id for f in findings}
    cves = dict(session.execute(
        select(Vulnerability.id, Vulnerability.cve_id).where(Vulnerability.id.in_(vuln_ids))
    ).all()) if vuln_ids else {}
    return {f.id: cves.get(f.vulnerability_id) for f in findings if cves.get(f.vulnerability_id)}


def _status(session, findings: list[Finding]) -> tuple[dict, dict]:  # noqa: ANN001
    """Exploit status for the batch, memoized on the session for the three providers."""
    by_finding = _cve_by_finding(session, findings)
    key = tuple(sorted(str(f.id) for f in findings))
    memo = session.info.get("intel_plus.status")
    if memo is not None and memo[0] == key:
        return by_finding, memo[1]
    status = service.exploit_status(session, set(by_finding.values()))
    session.info["intel_plus.status"] = (key, status)
    return by_finding, status


def weaponized_exploit(session, organization_id: uuid.UUID, findings: list) -> dict:  # noqa: ANN001
    if not service.enabled():
        return {}
    by_finding, status = _status(session, findings)
    out = {}
    for finding_id, cve in by_finding.items():
        refs = [r for r in status.get(cve, {}).get("exploit_refs", [])
                if r["kind"] == "module" and (r.get("type") or "exploit") == "exploit"]
        if refs:
            out[finding_id] = Contribution(
                POINTS["weaponized_exploit"], "a framework exploit module targets this CVE",
                {"cve": cve, "modules": [{k: r[k] for k in ("source", "ref_id", "rank", "url",
                                                            "published")} for r in refs[:5]],
                 "count": len(refs)}, "confirmed")
    return out


def public_exploit(session, organization_id: uuid.UUID, findings: list) -> dict:  # noqa: ANN001
    if not service.enabled():
        return {}
    by_finding, status = _status(session, findings)
    out = {}
    for finding_id, cve in by_finding.items():
        refs = [r for r in status.get(cve, {}).get("exploit_refs", []) if r["kind"] == "exploit"]
        if refs:
            verified = any(r["verified"] for r in refs)
            out[finding_id] = Contribution(
                POINTS["public_exploit"],
                "public exploit code is referenced" + (" (verified)" if verified else ""),
                {"cve": cve, "exploits": [{k: r[k] for k in ("source", "ref_id", "verified",
                                                             "url", "published")}
                                          for r in refs[:5]], "count": len(refs)},
                "confirmed" if verified else "observed")
    return out


def exploited_in_the_wild(session, organization_id: uuid.UUID, findings: list) -> dict:  # noqa: ANN001
    if not service.enabled():
        return {}
    by_finding, status = _status(session, findings)
    out = {}
    for finding_id, cve in by_finding.items():
        entry = status.get(cve, {})
        sources = [s for s in entry.get("exploitation_sources", []) if s != "cisa_kev"]
        if not sources:
            continue
        evidence = {"cve": cve, "sources": sources,
                    "reports": [{k: r[k] for k in ("source", "ref_id", "url", "published")}
                                for r in entry.get("exploit_refs", [])
                                if r["kind"] == "exploitation"][:5]}
        out[finding_id] = Contribution(
            POINTS["exploited_in_the_wild"],
            "exploitation in the wild reported by " + ", ".join(sources),
            evidence, "observed")
    return out


#: (factor name, owner module key, provider)
PROVIDERS = (
    ("weaponized_exploit", "intel_plus", weaponized_exploit),
    ("public_exploit", "intel_plus", public_exploit),
    ("exploited_in_the_wild", "intel_plus", exploited_in_the_wild),
)
