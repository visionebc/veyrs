"""Vendor advisories entered by hand or pasted from an e-mail (0.63.0).

Three steps, each usable alone:

* `parse_text` reads a pasted advisory (PSIRT e-mail, PDF text, web page) into
  a draft. Deterministic: regular expressions, no model -- the text may be
  under TLP and must not leave the installation to be understood.
* `check_inventory` answers "which of our assets does this hit?" from the
  ranges in the draft, without writing anything.
* `create` / `recheck` write: one tenant vulnerability per CVE, one finding
  per affected installation and its remediation ticket (0.88.0). A CVE that is
  not in the VEYRS CVE database yet is REGISTERED (a stub `Cve` row, like the
  KEV feed's) instead of hanging off a provisional vulnerability: when NVD
  publishes it, `upsert_cve` fills that same row and correlation keys on the
  same CVE, so it adopts the advisory's finding and ticket instead of raising
  a second pair.

Matching never guesses. An asset counts as affected only when its installed
version is known and falls inside a range the advisory states. An asset that
runs the product with no known version is listed for review, never given a
finding -- the same rule as CVE correlation (services/versions.in_range).
"""
from __future__ import annotations

import datetime as dt
import re
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..engines import cvss as cvss_engine
from ..models import OPEN_STATES, Asset, AssetProduct, Cve, Finding, Product, Vulnerability
from ..models.advisory import TLP_LABELS, TLP_RESTRICTED, VendorAdvisory
from ..models.vulnerability import OBSERVED_FIX_FROM
from . import correlation, dedupe, ingest_admin, remediation, ticketing_mode
from . import risk as risk_service
from . import sla as sla_service
from .versions import in_range

SCANNER = "veyrs-advisory"
#: `Cve.source` of a CVE registered by an advisory; NVD overwrites it on arrival.
CVE_SOURCE = "vendor-advisory"
SEVERITIES = ("critical", "high", "medium", "low", "info")
MAX_TEXT = 200_000

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_CWE = re.compile(r"\bCWE-\d+\b", re.I)
_VERSION = re.compile(r"\d+(?:\.\d+)+")
#: The OS version field may hold a bare major (Debian 12): one number is a version there.
_FIELD_VERSION = re.compile(r"\d+(?:\.\d+)*")
_TLP = re.compile(r"TLP\s*:\s*(CLEAR|WHITE|GREEN|AMBER\s*\+\s*STRICT|AMBER|RED)\b", re.I)
_VECTOR = re.compile(
    r"(?:CVSS:(?P<ver>[234]\.\d)/)?(?P<body>AV:[A-Z](?:/[A-Za-z]{1,3}:[A-Z])+)")
_SCORE = re.compile(r"CVSS(?:v?[234](?:\.\d)?)?\s*(?:base\s*)?(?:score)?\s*[:=]?\s*(\d{1,2}\.\d)\b",
                    re.I)

#: Advisory identifiers whose prefix names the vendor.
_REFERENCES = (
    (re.compile(r"\bFG-IR-\d{2}-\d+\b", re.I), "Fortinet"),
    (re.compile(r"\bVMSA-\d{4}-\d+\b", re.I), "VMware"),
    (re.compile(r"\bcisco-sa-[\w-]+\b", re.I), "Cisco"),
    (re.compile(r"\bPAN-SA-\d{4}-\d+\b", re.I), "Palo Alto Networks"),
    (re.compile(r"\bJSA\d{5,}\b"), "Juniper Networks"),
    (re.compile(r"\bCHKP-\d{4}-\d+\b", re.I), "Check Point"),
)

#: Section headings of PSIRT notices. A heading line ends the section above it.
_HEADINGS = (
    "summary", "description", "fg-ir", "severity", "cvss", "cve", "cwe", "impact",
    "attack type", "type of disclosure", "known exploited", "impact detail",
    "affected products", "affected versions", "version", "solution", "solutions",
    "workaround", "workarounds", "mitigation", "references", "acknowledgement",
    "acknowledgements", "revision history", "timeline", "disclaimer", "products affected",
)
_SOLUTION_START = re.compile(
    r"\b(upgrade|update|migrate|install|apply|patch|no action|not affected|contact)\b", re.I)


class AdvisoryError(ValueError):
    """A draft that cannot be written as it stands (422)."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def compact(value: str | None) -> str:
    """Name identity: case, spaces and punctuation ignored (FortiMail == Forti-Mail)."""
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def _unique(values) -> list[str]:
    return list(dict.fromkeys(v for v in values if v))


def _next_branch(branch: str) -> str | None:
    parts = branch.split(".")
    if not all(p.isdigit() for p in parts):
        return None
    parts[-1] = str(int(parts[-1]) + 1)
    return ".".join(parts)


def normalise_severity(value: str | None) -> str | None:
    word = (value or "").strip().lower().split(" ")[0] if value else ""
    word = {"important": "high", "moderate": "medium", "informational": "info",
            "none": "info"}.get(word, word)
    return word if word in SEVERITIES else None


def normalise_tlp(value: str | None) -> str | None:
    if not value:
        return None
    label = re.sub(r"\s+", "", value.upper()).replace("TLP:", "")
    label = "CLEAR" if label == "WHITE" else label
    return label if label in TLP_LABELS else None


def cvss_details(vector: str | None) -> dict[str, Any] | None:
    """Version, base vector and base score of a published vector.

    Vendors often publish the TEMPORAL score next to a vector carrying E/RL/RC
    (FortiGuard does). The vulnerability gets the base vector and base score,
    so it ranks like every NVD record; the published figure is kept as
    `published_score` to show the difference.
    """
    if not vector:
        return None
    found = _VECTOR.search(vector.strip())
    if not found:
        return None
    body, version = found.group("body"), found.group("ver")
    if not version:
        version = "4.0" if "/AT:" in body else ("2.0" if "/Au:" in body else "3.1")
    full = body if version == "2.0" else f"CVSS:{version}/{body}"
    try:
        result = cvss_engine.score(full, version).as_dict()
    except cvss_engine.CVSSError:
        return None
    base = [m for m in result.get("metrics") or []
            if m.get("group") == "Base" and not m.get("defaulted")]
    base_body = "/".join(f"{m['abbrev']}:{m['value']}" for m in base) if base else body
    base_vector = base_body if version == "2.0" else f"CVSS:{version}/{base_body}"
    base_score = result.get("base_score")
    if base_score is None:
        base_score = result.get("score")
    return {"version": version, "vector": full, "base_vector": base_vector,
            "base_score": base_score, "score": result.get("score"),
            "severity": normalise_severity(result.get("base_severity") or result.get("severity"))}


# ---------------------------------------------------------------------------
# Parsing a pasted advisory
# ---------------------------------------------------------------------------
def _lines(text: str) -> list[str]:
    return [re.sub(r"[  ]+", " ", ln).strip() for ln in text.replace("\r", "").split("\n")]


def _is_heading(line: str) -> bool:
    return line.rstrip(":").strip().lower() in _HEADINGS


def _field(lines: list[str], *names: str) -> str | None:
    """`Name: value` on one line, or `Name` then the value on the next non-empty one."""
    wanted = {n.lower() for n in names}
    for i, line in enumerate(lines):
        head, sep, rest = line.partition(":")
        if sep and head.strip().lower() in wanted and rest.strip():
            return rest.strip()
        if line.rstrip(":").strip().lower() in wanted:
            for nxt in lines[i + 1:]:
                if nxt:
                    return None if _is_heading(nxt) else nxt
    return None


def _section(lines: list[str], *names: str) -> str | None:
    """The paragraph(s) under a heading, up to the next heading or rule."""
    wanted = {n.lower() for n in names}
    for i, line in enumerate(lines):
        if line.rstrip(":").strip().lower() not in wanted:
            continue
        body: list[str] = []
        for nxt in lines[i + 1:]:
            if _is_heading(nxt) or set(nxt) <= {"_", "-", "="} and len(nxt) > 3:
                break
            body.append(nxt)
        text = "\n".join(body).strip()
        return re.sub(r"\n{3,}", "\n\n", text) or None
    return None


def parse_affected_cell(cell: str, branch: str | None) -> dict[str, Any] | None:
    """`7.6.0 through 7.6.5`, `7.2 all versions`, `8.0.0`, `7.4.1 and above`,
    `before 7.4.8` -> range fields. None = not affected / not understood."""
    text = cell.strip()
    low = text.lower()
    if not text or "not affected" in low:
        return None
    span = re.search(r"(\d[\w.\-]*)\s*(?:through|thru|to|-|–|—)\s*(\d[\w.\-]*)", text, re.I)
    if span:
        return {"affected_from": span.group(1), "affected_to": span.group(2)}
    if "all versions" in low or low in ("all", "all releases"):
        start = branch or (_VERSION.search(text).group(0) if _VERSION.search(text) else None)
        if start:
            nxt = _next_branch(start)
            return {"affected_from": start, "fixed_below": nxt} if nxt else {"affected_from": start}
        return {"all_versions": True}
    above = re.search(r"(\d[\w.]*)\s*(?:and|or)\s*(?:above|later|newer|higher)", text, re.I)
    if above:
        return {"affected_from": above.group(1)}
    below = re.search(r"(?:before|prior to|earlier than|below|<)\s*(\d[\w.]*)", text, re.I)
    if below:
        return {"fixed_below": below.group(1)}
    upto = re.search(r"(\d[\w.]*)\s*(?:and|or)\s*(?:below|earlier|lower|prior)", text, re.I)
    if upto:
        return {"affected_to": upto.group(1)}
    exact = re.fullmatch(r"v?(\d+(?:\.\d+)+)", text)
    if exact:
        return {"exact": exact.group(1)}
    return None


def _affected_rows(lines: list[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for raw in lines:
        if not raw or not _VERSION.search(raw) and "all versions" not in raw.lower():
            continue
        cells = [c.strip() for c in re.split(r"\t+|\s{2,}|\s*\|\s*", raw) if c.strip()]
        if len(cells) < 3:
            # e-mail clients collapse tabs: cut "<product> <branch> <affected> <solution>"
            m = re.match(r"^([A-Za-z][\w\- ]*?)\s+(\d+(?:\.\d+)*)\s+(.+?)\s+(?=%s)(.+)$"
                         % _SOLUTION_START.pattern, raw, re.I)
            if not m:
                continue
            cells = [f"{m.group(1)} {m.group(2)}", m.group(3), m.group(4)]
        head = re.match(r"^([A-Za-z][\w\-. ]*?)\s+v?(\d+(?:\.\d+)*)$", cells[0])
        if not head or not _SOLUTION_START.search(" ".join(cells[2:])) \
                and "not affected" not in cells[1].lower():
            continue
        product, branch = head.group(1).strip(), head.group(2)
        bounds = parse_affected_cell(cells[1], branch)
        if bounds is None:
            continue
        solution = " ".join(cells[2:]).strip()
        fixed = re.search(r"(?:upgrade|update|migrate)\s+to\s+v?(\d+(?:\.\d+)+)", solution, re.I)
        rows.append({"product": product, "affected_from": None, "affected_to": None,
                     "fixed_below": None, "exact": None, "all_versions": False, **bounds,
                     "fixed_in": fixed.group(1) if fixed else None,
                     "solution": solution or None})
    return rows


def parse_text(text: str) -> dict[str, Any]:
    """A pasted advisory -> {draft, notes}. Writes nothing; every field stays editable."""
    text = (text or "")[:MAX_TEXT]
    lines = _lines(text)
    notes: list[str] = []

    reference = vendor = None
    for pattern, name in _REFERENCES:
        hit = pattern.search(text)
        if hit:
            reference, vendor = hit.group(0), name
            break
    if reference is None:
        named = _field(lines, "Advisory ID", "Reference", "Advisory")
        reference = named[:120] if named and len(named) <= 120 else None

    affected = _affected_rows(lines)
    products = _unique(r["product"] for r in affected)
    title = next((ln for ln in lines if ln and not _TLP.match(ln)
                  and not ln.lower().startswith(("revision", "from:", "to:", "subject:", "date:"))), "")
    subject = _field(lines, "Subject")
    title = (subject or title)[:500]
    product = products[0] if products else (title.split(" - ")[0].strip() if " - " in title else None)

    vector_hit = _VECTOR.search(text)
    cvss = cvss_details(vector_hit.group(0)) if vector_hit else None
    published = _SCORE.search(text)
    published_score = float(published.group(1)) if published else None
    if cvss and published_score is not None and cvss["base_score"] is not None \
            and abs(published_score - cvss["base_score"]) >= 0.05:
        notes.append(
            f"The advisory shows CVSS {published_score}, but the base score of its vector is "
            f"{cvss['base_score']}: the published figure includes temporal metrics. VEYRS ranks "
            "on the base score, like every NVD record.")

    severity = normalise_severity(_field(lines, "Severity")) or (cvss or {}).get("severity")
    tlp_hit = _TLP.search(text)
    known = (_field(lines, "Known Exploited") or "").strip().lower()
    summary = _section(lines, "Summary", "Description", "Overview")
    detail = _section(lines, "Impact detail", "Details")
    if detail and detail != summary:
        summary = f"{summary}\n\n{detail}" if summary else detail
    solution_text = _section(lines, "Solution", "Solutions", "Workaround", "Workarounds",
                             "Mitigation")
    if not solution_text and affected:
        solution_text = "\n".join(
            f"{r['product']}: {r['solution']}" for r in affected if r.get("solution"))

    attack = (_field(lines, "Attack Type") or "").lower()
    lower = text.lower()
    if "unauthenticated" in attack and re.search(r"(?<!un)authenticated\s+(?:administrator|user|attacker|admin)", lower):
        notes.append(
            "The advisory contradicts itself: the attack type says unauthenticated, but the "
            "impact detail describes an authenticated user. Until the vendor clarifies, treat "
            "it as unauthenticated (the worse case).")
    if not affected:
        notes.append("No affected-version table was recognised. Enter the affected versions "
                     "by hand: without them no asset can be matched.")
    cves = _unique(c.upper() for c in _CVE.findall(text))
    if not cves:
        notes.append("No CVE identifier found. The advisory is tracked under its own reference.")

    draft = {
        "title": title or (reference or "Vendor advisory"),
        "reference": reference,
        "vendor": vendor,
        "product": product,
        "cve_ids": cves,
        "cwe_ids": _unique(c.upper() for c in _CWE.findall(text)),
        "severity": severity,
        "cvss_vector": cvss["vector"] if cvss else None,
        "tlp": normalise_tlp(tlp_hit.group(1)) if tlp_hit else None,
        "known_exploited": True if known.startswith("yes") else (False if known.startswith("no") else None),
        "summary": summary,
        "solution": solution_text,
        "affected": affected,
    }
    return {"draft": draft, "notes": notes,
            "cvss": ({**cvss, "published_score": published_score} if cvss else None)}


# ---------------------------------------------------------------------------
# Validation and matching
# ---------------------------------------------------------------------------
_RANGE_KEYS = ("affected_from", "affected_to", "fixed_below", "exact")


def clean_draft(draft: dict[str, Any]) -> dict[str, Any]:
    """Normalise a draft from the form; raises AdvisoryError on what cannot match."""
    out = dict(draft)
    out["cve_ids"] = _unique(c.strip().upper() for c in draft.get("cve_ids") or [])
    bad = [c for c in out["cve_ids"] if not _CVE.fullmatch(c)]
    if bad:
        raise AdvisoryError(f"not a CVE identifier: {', '.join(bad)}")
    out["cwe_ids"] = _unique(c.strip().upper() for c in draft.get("cwe_ids") or [])
    out["severity"] = normalise_severity(draft.get("severity"))
    out["tlp"] = normalise_tlp(draft.get("tlp"))
    if draft.get("tlp") and out["tlp"] is None:
        raise AdvisoryError("unknown TLP label")
    if draft.get("cvss_vector"):
        details = cvss_details(draft["cvss_vector"])
        if details is None:
            raise AdvisoryError("the CVSS vector is not valid")
        out["cvss"] = details
        out["severity"] = out["severity"] or details["severity"]
    else:
        out["cvss"] = None
    rows = []
    for i, row in enumerate(draft.get("affected") or [], start=1):
        product = (row.get("product") or draft.get("product") or "").strip()
        if not compact(product):
            raise AdvisoryError(f"affected row {i}: name the product")
        clean = {k: (str(row.get(k)).strip() or None) if row.get(k) is not None else None
                 for k in _RANGE_KEYS + ("fixed_in", "solution")}
        clean["product"] = product
        clean["all_versions"] = bool(row.get("all_versions"))
        if not clean["all_versions"] and not any(clean[k] for k in _RANGE_KEYS):
            raise AdvisoryError(
                f"affected row {i}: give a version range, or mark it as every version")
        rows.append(clean)
    out["affected"] = rows
    return out


def covers(version: str | None, row: dict[str, Any]) -> bool:
    if row.get("all_versions"):
        return bool(version)
    return in_range(version, start_including=row.get("affected_from"),
                    end_including=row.get("affected_to"),
                    end_excluding=row.get("fixed_below"), exact=row.get("exact"))


def describe(row: dict[str, Any]) -> str:
    if row.get("all_versions"):
        return "every version"
    if row.get("exact"):
        return row["exact"]
    parts = []
    if row.get("affected_from"):
        parts.append(f"from {row['affected_from']}")
    if row.get("affected_to"):
        parts.append(f"through {row['affected_to']}")
    if row.get("fixed_below"):
        parts.append(f"below {row['fixed_below']}")
    return " ".join(parts)


def _split_os(value: str | None) -> tuple[str, str | None]:
    """`FortiMail 7.4.3,build0123` -> (`FortiMail`, `7.4.3`)."""
    text = (value or "").strip()
    hit = _VERSION.search(text)
    name = text[: hit.start()] if hit else text
    return re.sub(r"[\s_\-/,v]+$", "", name, flags=re.I), (hit.group(0) if hit else None)


def _name_matches(candidate: str | None, key: str, vendor_key: str) -> bool:
    c = compact(candidate)
    return bool(c) and (c == key or bool(vendor_key) and c == vendor_key + key)


def _compact_sql(column):
    return func.lower(func.regexp_replace(func.coalesce(column, ""), "[^A-Za-z0-9]", "", "g"))


def check_inventory(session: Session, organization_id: uuid.UUID,
                    draft: dict[str, Any]) -> dict[str, Any]:
    """Every asset that runs a product the advisory names, with its verdict.

    `affected` = known version inside a stated range; `not_affected` = known
    version outside every range; `unknown_version` = the product is there but
    VEYRS does not know which version (review by hand, no finding).
    """
    vendor_key = compact(draft.get("vendor"))
    by_product: dict[str, list[dict[str, Any]]] = {}
    for row in draft.get("affected") or []:
        by_product.setdefault(compact(row["product"]), []).append(row)

    results: list[dict[str, Any]] = []
    live = (Asset.organization_id == organization_id, Asset.is_active.is_(True),
            Asset.deleted_at.is_(None))
    for key, rows in by_product.items():
        seen_assets: set[uuid.UUID] = set()
        candidates: list[tuple[Asset, AssetProduct | None, str, str | None, str]] = []
        installs = session.execute(
            select(AssetProduct, Asset, Product)
            .join(Asset, Asset.id == AssetProduct.asset_id)
            .join(Product, Product.id == AssetProduct.product_id)
            .where(AssetProduct.organization_id == organization_id, *live,
                   _compact_sql(Product.name).in_([key, vendor_key + key] if vendor_key else [key]))
        ).all()
        for installation, asset, product in installs:
            candidates.append((asset, installation, "installed product", installation.version,
                               product.name))
            seen_assets.add(asset.id)
        others = session.execute(
            select(Asset).where(*live, (_compact_sql(Asset.operating_system).contains(key))
                                | (_compact_sql(Asset.attributes["hardware_model"].astext)
                                   .contains(key)))
        ).scalars().all()
        for asset in others:
            if asset.id in seen_assets:
                continue
            os_name, os_embedded = _split_os(asset.operating_system)
            if _name_matches(os_name, key, vendor_key):
                version_hit = _FIELD_VERSION.search(asset.os_version or "")
                version = version_hit.group(0) if version_hit else os_embedded
                candidates.append((asset, None, "operating system", version,
                                   asset.operating_system or ""))
            elif key in compact((asset.attributes or {}).get("hardware_model")):
                # The hardware model names the product but says nothing about
                # the firmware it runs: a review item, never a finding.
                candidates.append((asset, None, "hardware model", None,
                                   (asset.attributes or {}).get("hardware_model") or ""))
        for asset, installation, matched_on, version, seen_as in candidates:
            hit = next((r for r in rows if covers(version, r)), None) if version else None
            state = "unknown_version" if not version else ("affected" if hit else "not_affected")
            results.append({
                "asset_id": str(asset.id), "asset_name": asset.name,
                "hostname": asset.hostname, "team_id": str(asset.team_id) if asset.team_id else None,
                "matched_on": matched_on, "seen_as": seen_as, "product": rows[0]["product"],
                "installed_version": version, "state": state,
                "installation_id": str(installation.id) if installation else None,
                "range": describe(hit) if hit else None,
                "fixed_in": (hit or {}).get("fixed_in"),
                "solution": (hit or {}).get("solution"),
            })
    order = {"affected": 0, "unknown_version": 1, "not_affected": 2}
    results.sort(key=lambda r: (order[r["state"]], (r["asset_name"] or "").lower()))
    counts = {state: sum(1 for r in results if r["state"] == state) for state in order}
    return {"assets": results, "counts": counts}


def _best(rows: list[Finding]) -> Finding | None:
    """Of several findings of one CVE on one asset, the one that is work now."""
    return min(rows, default=None, key=lambda f: (f.state not in OPEN_STATES,
                                                  f.state in correlation.REOPENABLE_STATES))


def with_known(session: Session, organization_id: uuid.UUID, check: dict[str, Any],
               cve_ids: list[str], vulnerability_ids: list[str] | None = None) -> dict[str, Any]:
    """*check* plus what VEYRS already has: its CVEs, and the finding of each asset."""
    rows = session.execute(select(Vulnerability).where(
        Vulnerability.organization_id == organization_id,
        Vulnerability.cve_id.in_(cve_ids)
        | Vulnerability.id.in_([uuid.UUID(v) for v in vulnerability_ids or []]))).scalars().all()
    findings = session.execute(select(Finding).where(
        Finding.organization_id == organization_id,
        Finding.vulnerability_id.in_([v.id for v in rows]))).scalars().all() if rows else []
    by_asset: dict[str, list[Finding]] = {}
    for f in findings:
        by_asset.setdefault(str(f.asset_id), []).append(f)
    for item in check["assets"]:
        found = _best(by_asset.get(item["asset_id"], []))
        item["finding_id"] = str(found.id) if found else None
        item["finding_state"] = found.state if found else None
    known = {v.cve_id: v for v in rows if v.cve_id}
    check["cves"] = [{
        "cve_id": c, "vulnerability_id": str(known[c].id) if c in known else None,
        "open_findings": sum(1 for f in findings if c in known and f.vulnerability_id == known[c].id
                             and f.state in OPEN_STATES)} for c in cve_ids]
    return check


def naming(session: Session, organization_id: uuid.UUID, *, cve_id: str | None = None,
           vulnerability_id: uuid.UUID | None = None) -> list[dict[str, Any]]:
    """The advisories that name a CVE (or raised a vulnerability that has none)."""
    which = (VendorAdvisory.cve_ids.contains([cve_id]) if cve_id
             else VendorAdvisory.vulnerability_ids.contains([str(vulnerability_id)]))
    return [{"id": str(a.id), "reference": a.reference, "title": a.title, "vendor": a.vendor,
             "tlp": a.tlp, "integrated": a.integrated, "created_at": a.created_at.isoformat()}
            for a in session.execute(select(VendorAdvisory).where(
                VendorAdvisory.organization_id == organization_id, which)
                .order_by(VendorAdvisory.created_at.desc())).scalars()]


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------
def _vulnerabilities(session: Session, organization_id: uuid.UUID,
                     advisory: VendorAdvisory, draft: dict[str, Any]) -> list[Vulnerability]:
    cvss = draft.get("cvss") or {}

    def advisory_word(row: Vulnerability) -> None:
        row.severity = advisory.severity
        row.cvss_vector = cvss.get("base_vector")
        row.cvss_version = cvss.get("version")
        row.cvss_score = cvss.get("base_score")

    # The stub carries only the identifier: the catalogue is shared by every
    # tenant, and the advisory's text may be under TLP.
    registered = [c for c in advisory.cve_ids if session.get(Cve, c) is None]
    for cve_id in registered:
        session.add(Cve(id=cve_id, source=CVE_SOURCE, state="RESERVED", title=cve_id,
                        first_seen_at=dt.datetime.now(dt.timezone.utc)))
    if registered:
        session.flush()
        # Findings a pre-0.88.0 advisory hung off `advisory:<CVE>` follow the
        # CVE now, before ensure_finding below looks for them by its key.
        ingest_admin.relink_pending_cves(session, organization_id, apply=True)

    out: list[Vulnerability] = []
    for cve_id in advisory.cve_ids:
        cve = session.get(Cve, cve_id)
        row = correlation.ensure_vulnerability(session, organization_id, cve)
        if cve.best_cvss_score is None:
            advisory_word(row)  # until NVD scores it
        if row.title == cve_id:
            row.title = f"{cve_id}: {advisory.title}"[:500]
        row.description = row.description or advisory.summary
        session.flush()
        out.append(row)
    if out:
        return out

    internal_ref = f"advisory:{advisory.reference or advisory.id.hex}"[:80]
    row = session.execute(select(Vulnerability).where(
        Vulnerability.organization_id == organization_id,
        Vulnerability.cve_id.is_(None), Vulnerability.internal_ref == internal_ref,
    )).scalars().first()
    if row is None:
        row = correlation.insert_vulnerability(session, Vulnerability(
            organization_id=organization_id, cve_id=None, internal_ref=internal_ref,
            title=advisory.title[:500], description=advisory.summary,
            source="advisory", state="new"))
    row.title = advisory.title[:500]
    row.description = advisory.summary or row.description
    advisory_word(row)
    session.flush()
    return [row]


def _ticket(session: Session, finding: Finding, actor_label: str, stats: dict[str, Any]) -> None:
    """Raise (or find) the finding's remediation ticket, whatever the auto-ticket
    policy says: a person entered the advisory, so this is a person asking."""
    if finding.state not in OPEN_STATES or stats["ticket_error"]:
        return
    external = ticketing_mode.is_external(session, finding.organization_id)
    if external and is_restricted(finding):
        stats["ticket_error"] = ("the advisory's TLP keeps its findings inside VEYRS; "
                                 "no issue was raised in the external ticketing system")
        return
    try:
        remediation.open_for_finding(session, finding, actor_label=actor_label)
    except ticketing_mode.TicketingModeError as exc:
        stats["ticket_error"] = str(exc)
        return
    stats["tickets"] += 1


def _apply(session: Session, organization_id: uuid.UUID, advisory: VendorAdvisory,
           draft: dict[str, Any], actor_label: str) -> dict[str, Any]:
    check = check_inventory(session, organization_id, draft)
    vulns = _vulnerabilities(session, organization_id, advisory, draft)
    advisory.vulnerability_ids = [str(v.id) for v in vulns]
    profile = risk_service.resolve_profile(session, organization_id)
    stats = {"created": 0, "updated": 0, "closed": 0}
    tickets: dict[str, Any] = {"tickets": 0, "ticket_error": None, "linked": 0}
    seen: set[uuid.UUID] = set()
    for item in check["assets"]:
        if item["state"] != "affected":
            continue
        asset = session.get(Asset, uuid.UUID(item["asset_id"]))
        installation = (session.get(AssetProduct, uuid.UUID(item["installation_id"]))
                        if item["installation_id"] else None)
        for vuln in vulns:
            # (0.120.0) A scanner, the inventory or another advisory already
            # raised this CVE on this asset: that finding IS the work. It keeps
            # its source and its text, and gets the ticket if it had none.
            known = list(session.execute(select(Finding).where(
                Finding.organization_id == organization_id, Finding.asset_id == asset.id,
                Finding.vulnerability_id == vuln.id)).scalars())
            if known and not any((f.evidence or {}).get("advisory_id") == str(advisory.id) for f in known):
                held = _best(known)
                finding, _ = correlation.ensure_finding(
                    session, organization_id=organization_id, vulnerability=vuln, asset=asset,
                    port=held.port, protocol=held.protocol, path=held.path, scanner=held.scanner,
                    identity=dedupe.Identity(
                        algorithm=held.dedupe_algorithm, dedupe_key=held.dedupe_key,
                        revision=held.dedupe_revision, unique_id=held.unique_id_from_tool))
                correlation.process_finding(session, finding, profile=profile)
                _ticket(session, finding, actor_label, tickets)
                seen.add(finding.id)
                stats["updated"] += 1
                tickets["linked"] += 1
                continue
            name = vuln.cve_id or (advisory.cve_ids[0] if advisory.cve_ids else None) \
                or advisory.reference or advisory.title
            recommendation = item["solution"] or advisory.solution
            if item["fixed_in"]:
                recommendation = f"{recommendation or 'Upgrade'} (fixed in {item['fixed_in']})"
            finding, created = correlation.ensure_finding(
                session, organization_id=organization_id, vulnerability=vuln, asset=asset,
                installation=installation, title=f"{name} affects {asset.name}"[:500],
                detail=advisory.summary, recommendation=recommendation, scanner=SCANNER,
                evidence={"advisory_id": str(advisory.id), "advisory_reference": advisory.reference,
                          "installed_version": item["installed_version"],
                          "matched_on": item["matched_on"], "affected_range": item["range"],
                          "fixed_in": item["fixed_in"], "tlp": advisory.tlp},
            )
            correlation.process_finding(session, finding, profile=profile, is_new=created)
            _ticket(session, finding, actor_label, tickets)
            seen.add(finding.id)
            stats["created" if created else "updated"] += 1
    # An asset now checked with a known version outside every range was
    # upgraded: its open advisory finding is closed as an observed fix. An
    # asset whose version became unknown keeps its finding (no evidence).
    outside = {r["asset_id"] for r in check["assets"] if r["state"] == "not_affected"}
    stale = session.execute(select(Finding).where(
        Finding.organization_id == organization_id, Finding.scanner == SCANNER,
        Finding.vulnerability_id.in_([v.id for v in vulns]),
        Finding.state.in_(tuple(OBSERVED_FIX_FROM)),
    )).scalars().all()
    for finding in stale:
        if finding.id in seen or str(finding.asset_id) not in outside:
            continue
        if (finding.evidence or {}).get("advisory_id") != str(advisory.id):
            continue
        if correlation.observe_fix(session, finding, "no_longer_applicable", details={
                "origin": "advisory", "advisory_id": str(advisory.id),
                "reason": "the installed version is outside every range the advisory states"}):
            sla_service.close_sla(session, finding, met=not finding.sla_breached)
            stats["closed"] += 1
    for vuln in vulns:
        risk_service.rollup_vulnerability(session, vuln)
    advisory.last_checked_at = dt.datetime.now(dt.timezone.utc)
    advisory.last_check = {**check["counts"], **stats}
    session.flush()
    return {**check, "findings": stats, **tickets}


def recorded(session: Session, organization_id: uuid.UUID, reference: str | None) -> VendorAdvisory | None:
    """The advisory already recorded under the vendor's own identifier."""
    return session.execute(select(VendorAdvisory).where(
        VendorAdvisory.organization_id == organization_id,
        func.lower(VendorAdvisory.reference) == reference.strip().lower())
        .order_by(VendorAdvisory.created_at.desc())).scalars().first() if (reference or "").strip() else None


def create(session: Session, organization_id: uuid.UUID, draft: dict[str, Any], *,
           actor_id: uuid.UUID | None, actor_label: str, source_text: str | None = None,
           integrate: bool = True, into: VendorAdvisory | None = None,
           ) -> tuple[VendorAdvisory, dict[str, Any]]:
    """Record an advisory (or write it over *into*, a new revision of the same one).

    Without *integrate* only the record and its inventory check are stored: no
    CVE, finding or ticket until `recheck` is asked for.
    """
    clean = clean_draft(draft)
    cvss = clean.get("cvss") or {}
    values: dict[str, Any] = dict(
        reference=clean.get("reference"),
        title=clean["title"], vendor=clean.get("vendor"), product=clean.get("product"),
        cve_ids=clean["cve_ids"], cwe_ids=clean["cwe_ids"], severity=clean["severity"],
        cvss_vector=cvss.get("vector"), cvss_version=cvss.get("version"),
        cvss_base_score=cvss.get("base_score"), tlp=clean["tlp"],
        known_exploited=clean.get("known_exploited"), summary=clean.get("summary"),
        solution=clean.get("solution"), affected=clean["affected"],
        source_text=(source_text or None) and source_text[:MAX_TEXT],
    )
    advisory = into or VendorAdvisory(organization_id=organization_id, created_by_id=actor_id,
                                      created_by_label=actor_label)
    for name, value in values.items():
        setattr(advisory, name, value)
    session.add(advisory)
    session.flush()
    if integrate:
        return advisory, _apply(session, organization_id, advisory, clean, actor_label)
    check = check_inventory(session, organization_id, clean)
    advisory.last_checked_at = dt.datetime.now(dt.timezone.utc)
    advisory.last_check = dict(check["counts"])
    session.flush()
    return advisory, {**check, "findings": {"created": 0, "updated": 0, "closed": 0},
                      "tickets": 0, "ticket_error": None, "linked": 0}


def draft_of(advisory: VendorAdvisory) -> dict[str, Any]:
    return {"title": advisory.title, "reference": advisory.reference, "vendor": advisory.vendor,
            "product": advisory.product, "cve_ids": list(advisory.cve_ids or []),
            "cwe_ids": list(advisory.cwe_ids or []), "severity": advisory.severity,
            "cvss_vector": advisory.cvss_vector, "tlp": advisory.tlp,
            "known_exploited": advisory.known_exploited, "summary": advisory.summary,
            "solution": advisory.solution, "affected": list(advisory.affected or [])}


def recheck(session: Session, organization_id: uuid.UUID,
            advisory: VendorAdvisory, *, actor_label: str = "system") -> dict[str, Any]:
    """Integrate the advisory: run it against the inventory as it is now, with
    its CVEs, findings and tickets. Again on an integrated one: bring it up to date."""
    return _apply(session, organization_id, advisory, clean_draft(draft_of(advisory)), actor_label)


def is_restricted(finding: Finding | None) -> bool:
    """Does this finding carry an advisory TLP that keeps it inside the installation?"""
    label = ((finding.evidence or {}) if finding is not None else {}).get("tlp")
    return bool(label) and str(label).upper() in TLP_RESTRICTED


__all__ = ["AdvisoryError", "SCANNER", "parse_text", "parse_affected_cell", "clean_draft",
           "check_inventory", "with_known", "naming", "recorded", "covers", "create", "recheck", "draft_of", "cvss_details",
           "is_restricted", "compact"]
