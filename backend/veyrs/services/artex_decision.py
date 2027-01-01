"""Turn an ARTEX finding into the two things a customer actually needs: a
WAF-signature request for FORGE, and a plain "fix your backend" message.

`decide()` is pure -- it reads a ScanRecord or a Finding and returns an
`ArtexDecision`, with no database and no network -- so the one rule that matters
("can a WAF signature even help here, or must the code be fixed?") is tested in
isolation. `apply_decisions()` is the single impure caller: it writes the
message onto each finding, records the decision in its evidence, and hands any
signature request to FORGE best-effort (a FORGE outage never fails the import).
"""
from __future__ import annotations

import dataclasses
import logging
import re
import uuid
from typing import Any

from sqlalchemy.orm import Session

from ..models.tenancy import Organization
from ..models.vulnerability import Finding

log = logging.getLogger("veyrs.artex")

#: CWE numbers a WAF signature can plausibly block at the request layer.
WAF_CWES = {
    22,       # path / directory traversal
    77, 78,   # command injection / OS command injection
    79,       # cross-site scripting
    89,       # SQL injection
    90,       # LDAP injection
    91,       # XML injection
    98,       # remote file inclusion
    113,      # HTTP response splitting / header injection
    601,      # open redirect
    611,      # XML external entity (XXE)
    918,      # server-side request forgery (SSRF)
}

#: Substrings in the ARTEX `vulnclass` that name a request-layer flaw. Matched
#: case-insensitively, so detection works even when no CWE was assigned.
WAF_VULNCLASS = (
    "sql", "sqli", "xss", "cross-site scripting", "cross site scripting",
    "path traversal", "directory traversal", "command injection", "os command",
    "rce", "remote code", "ssrf", "server-side request forgery",
    "server side request forgery", "lfi", "rfi", "file inclusion",
    "xxe", "xml external entity", "open redirect", "header injection",
    "response splitting", "crlf",
)


@dataclasses.dataclass(slots=True)
class ArtexDecision:
    #: Ready for FORGE `POST /api/v1/findings`, or None when a WAF cannot help.
    signature_request: dict | None
    #: Plain-language text for the customer, written onto Finding.recommendation.
    customer_message: str
    waf_addressable: bool


def _cwe_number(cwe: Any) -> int | None:
    match = re.search(r"(\d{1,5})", str(cwe or ""))
    return int(match.group(1)) if match else None


def _read(obj: Any) -> dict:
    """The fields decide() needs, from either a ScanRecord or a Finding.

    A ScanRecord carries cwe/description/solution/unique_id directly; a Finding
    carries the CWE in evidence["appsec"] (put there by services.appsec) and
    names its text columns differently, so both shapes are read here once.
    """
    evidence = getattr(obj, "evidence", None) or {}
    artex = evidence.get("artex", {}) if isinstance(evidence, dict) else {}
    appsec = evidence.get("appsec", {}) if isinstance(evidence, dict) else {}
    cwe = getattr(obj, "cwe", None) or (appsec.get("cwe") if isinstance(appsec, dict) else None)
    summary = getattr(obj, "description", None) or getattr(obj, "detail", None)
    solution = (getattr(obj, "solution", None) or getattr(obj, "recommendation", None)
                or (artex.get("report") if isinstance(artex, dict) else None))
    source_ref = getattr(obj, "unique_id", None) or getattr(obj, "unique_id_from_tool", None)
    if not source_ref and getattr(obj, "id", None) is not None:
        source_ref = str(obj.id)
    asset = getattr(obj, "asset_key", None)
    if not asset:
        asset_obj = getattr(obj, "asset", None)
        asset = getattr(asset_obj, "name", None) if asset_obj is not None else None
    return {
        "title": (getattr(obj, "title", None) or "").strip(),
        "vulnclass": (artex.get("vulnclass") if isinstance(artex, dict) else None),
        "cwe": cwe,
        "summary": summary,
        "solution": (solution or "").strip(),
        "raw_evidence": (artex.get("raw_evidence") if isinstance(artex, dict) else None),
        "source_ref": source_ref,
        "cves": list(getattr(obj, "cve_ids", None) or []),
        "asset": asset,
        "path": getattr(obj, "path", None),
    }


def _is_waf_addressable(vulnclass: str | None, cwe: Any) -> bool:
    if _cwe_number(cwe) in WAF_CWES:
        return True
    low = (vulnclass or "").lower()
    return any(token in low for token in WAF_VULNCLASS)


def decide(record_or_finding: Any) -> ArtexDecision:
    """Decide, for one ARTEX finding, whether a WAF signature can block it and
    what to tell the customer. Pure: no session, no network."""
    f = _read(record_or_finding)
    waf = _is_waf_addressable(f["vulnclass"], f["cwe"])

    where = f["asset"] or "the affected asset"
    if f["path"]:
        where = "{} ({})".format(where, f["path"])
    label = f["vulnclass"] or f["title"] or "vulnerability"

    fix = f["solution"]
    fix_sentence = (" Fix the backend: {}".format(fix) if fix
                    else " This must be fixed in the backend / application code.")
    message = "{} on {}.{}".format(label, where, fix_sentence)
    if waf:
        message += (" A WAF signature can block exploitation of this while you "
                    "remediate, but it is a stop-gap, not the fix.")

    signature_request = None
    if waf:
        title = (f["title"] or label)[:300]
        if len(title) < 4:   # FORGE requires 4-300 chars
            title = (title + " finding")[:300]
        signature_request = {
            "title": title,
            "summary": f["summary"] or f["title"] or label,
            "cves": f["cves"],
            "evidence": f["raw_evidence"] or f["summary"] or "",
            "source_ref": f["source_ref"] or title,
        }
    return ArtexDecision(signature_request=signature_request,
                         customer_message=message, waf_addressable=waf)


def apply_decisions(session: Session, organization_id: uuid.UUID,
                    finding_ids: list[str]) -> int:
    """Run decide() over the findings an ARTEX import just touched, write the
    customer message and decision onto each, and hand any signature request to
    FORGE. Returns the number of signature requests pushed.

    The FORGE push is best-effort: a handoff that fails is logged and recorded
    on the finding (evidence["artex_decision"]["forge_error"]), never raised, so
    a FORGE outage cannot fail the import.
    """
    from . import forge_client

    org = session.get(Organization, organization_id)
    connection = forge_client.connection_for(org)
    pushed = 0
    for fid in finding_ids:
        finding = session.get(Finding, uuid.UUID(fid) if isinstance(fid, str) else fid)
        if finding is None:
            continue
        decision = decide(finding)
        finding.recommendation = decision.customer_message
        block: dict[str, Any] = {
            "signature_request": decision.signature_request,
            "waf_addressable": decision.waf_addressable,
        }
        if decision.signature_request is not None and connection is not None:
            try:
                answer = forge_client.push_finding(
                    connection["base_url"], connection["api_key"],
                    decision.signature_request, idempotency_key=str(finding.id),
                    verify_tls=connection.get("verify_tls", True),
                )
                block["forge_ref"] = answer.get("research_case_id")
                block["forge_idempotent_replay"] = bool(answer.get("idempotent_replay", False))
                pushed += 1
            except Exception as exc:  # noqa: BLE001 - best-effort handoff
                log.warning("ARTEX -> FORGE push failed for finding %s: %s", finding.id, exc)
                block["forge_error"] = str(exc)[:300]
        # evidence is a JSONB dict; replace only our key, keep appsec/artex.
        finding.evidence = {**(finding.evidence or {}), "artex_decision": block}
    session.flush()
    return pushed
