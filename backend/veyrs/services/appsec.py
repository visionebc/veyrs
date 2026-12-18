"""Application-security context for findings (ADR 0018): taxonomy and ownership.

Three things a code, dependency or DAST finding needs that a network finding
does not, applied once in the unified ingest (`importers.base.ingest`) so every
tool behaves identically:

* **Classification** -- the CWE the tool states, the OWASP Top 10 2021
  categories (tool-stated where the tool says, else derived from the CWE using
  the official per-category CWE lists) and the ASVS 4.0.3 chapter(s) the CWE
  falls under. The ASVS map is deliberately coarse (chapter, not requirement):
  ASVS requirements are design statements, and pretending a CWE pins one
  requirement would be false precision.
* **Repository context** -- repository, branch, commit, path, line, component.
  The record's own values win; the import's `repository` / `branch_tag` /
  `commit_hash` fill the gaps.
* **Remediation ownership** -- `CodeOwnershipRule` rows map repository path
  patterns to teams with CODEOWNERS semantics; the assignment engine consults
  them after the declarative assignment rules and before the asset owner.

All of it lands in `finding.evidence["appsec"]`. None of it is part of any
deduplication config, so annotating changed no stored key. Network-scanner
records (no CWE, OWASP, file, component or repository) are left untouched.
"""
from __future__ import annotations

import re
import uuid
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

# ---------------------------------------------------------------------------
# OWASP Top 10 2021: the CWEs mapped to each category (owasp.org/Top10).
# ---------------------------------------------------------------------------
OWASP_2021_NAMES = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
}

OWASP_2021_CWES: dict[str, tuple[int, ...]] = {
    "A01:2021": (22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377,
                 402, 425, 441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706,
                 862, 863, 913, 922, 1275),
    "A02:2021": (261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330,
                 331, 335, 336, 337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916),
    "A03:2021": (20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97,
                 98, 99, 100, 113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917),
    "A04:2021": (73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419,
                 430, 434, 444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646,
                 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173),
    "A05:2021": (2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756,
                 776, 942, 1004, 1032, 1174),
    "A06:2021": (937, 1035, 1104),
    "A07:2021": (255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346,
                 384, 521, 613, 620, 640, 798, 940, 1216),
    "A08:2021": (345, 353, 426, 494, 502, 565, 784, 829, 830, 915),
    "A09:2021": (117, 223, 532, 778),
    "A10:2021": (918,),
}

CWE_TO_OWASP: dict[int, str] = {cwe: cat for cat, cwes in OWASP_2021_CWES.items() for cwe in cwes}

# ---------------------------------------------------------------------------
# ASVS 4.0.3 chapters, coarse CWE map (from the CWE references of each
# chapter's requirements).
# ---------------------------------------------------------------------------
ASVS_CHAPTERS = {
    "V1": "Architecture, Design and Threat Modeling",
    "V2": "Authentication",
    "V3": "Session Management",
    "V4": "Access Control",
    "V5": "Validation, Sanitization and Encoding",
    "V6": "Stored Cryptography",
    "V7": "Error Handling and Logging",
    "V8": "Data Protection",
    "V9": "Communication",
    "V10": "Malicious Code",
    "V11": "Business Logic",
    "V12": "Files and Resources",
    "V13": "API and Web Service",
    "V14": "Configuration",
}

_ASVS_CWES: dict[str, tuple[int, ...]] = {
    "V1": (1059, 657, 653),
    "V2": (256, 259, 262, 263, 287, 288, 290, 294, 304, 306, 307, 308, 521, 522, 620,
           640, 798, 916),
    "V3": (384, 539, 598, 613, 614, 1004, 1275),
    "V4": (276, 284, 285, 352, 419, 425, 548, 639, 732, 862, 863),
    "V5": (20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99,
           113, 116, 120, 134, 138, 190, 235, 502, 601, 611, 643, 652, 776, 915, 917, 918,
           1321),
    "V6": (310, 320, 321, 326, 327, 328, 329, 330, 331, 335, 338, 340, 759, 760, 780),
    "V7": (117, 209, 223, 532, 778),
    "V8": (200, 201, 312, 313, 315, 359, 524, 525, 538, 922),
    "V9": (295, 296, 297, 319, 523, 757),
    "V10": (353, 494, 506, 829, 830),
    "V11": (799, 840, 841),
    "V12": (22, 23, 35, 59, 73, 434, 552),
    "V13": (1269,),
    "V14": (2, 11, 13, 15, 16, 260, 444, 526, 537, 541, 547, 693, 937, 942, 1021, 1032,
            1035, 1104, 1174),
}

CWE_TO_ASVS: dict[int, list[str]] = {}
for _chapter, _cwes in _ASVS_CWES.items():
    for _cwe in _cwes:
        CWE_TO_ASVS.setdefault(_cwe, []).append(_chapter)

_OWASP_2021 = re.compile(r"\bA\s*0?(\d{1,2})\s*:\s*2021\b", re.I)
_OWASP_SONAR = re.compile(r"owasptop10-2021\s*:\s*a0?(\d{1,2})\b", re.I)


def cwe_number(cwe: Any) -> int | None:
    match = re.search(r"(\d{1,5})", str(cwe or ""))
    return int(match.group(1)) if match else None


def normalize_owasp(values: Iterable[Any]) -> list[str]:
    """Tool-stated OWASP strings -> `A03:2021`. Only 2021 values survive: the
    2017 list numbers different things (A1:2017 is Injection) and a silent
    renumbering would mislabel findings."""
    out: set[str] = set()
    for value in values or ():
        text = str(value or "")
        for pattern in (_OWASP_2021, _OWASP_SONAR):
            for number in pattern.findall(text):
                n = int(number)
                if 1 <= n <= 10:
                    out.add(f"A{n:02d}:2021")
    return sorted(out)


def classify(cwe: Any = None, owasp: Iterable[Any] = (), *,
             vulnerable_component: bool = False) -> dict[str, Any]:
    number = cwe_number(cwe)
    categories = set(normalize_owasp(owasp))
    if number is not None and number in CWE_TO_OWASP:
        categories.add(CWE_TO_OWASP[number])
    if vulnerable_component:
        categories.add("A06:2021")
    return {
        "cwe": f"CWE-{number}" if number is not None else None,
        "owasp_top10_2021": sorted(categories),
        "asvs": sorted(CWE_TO_ASVS.get(number, []) if number is not None else [],
                       key=lambda c: int(c[1:])),
    }


def is_appsec_record(record: Any, options: Any = None) -> bool:
    return bool(record.cwe or record.owasp or record.file_path or record.component_name
                or record.repository or getattr(options, "repository", None))


def annotate(record: Any, options: Any = None) -> dict[str, Any] | None:
    """Write `record.evidence["appsec"]` for an application-security record."""
    if not is_appsec_record(record, options):
        return None
    # A package at a version with an advisory against it IS the A06 category,
    # whatever CWE the advisory names for the flaw inside the package.
    vulnerable_component = bool(record.component_name and (record.cve_ids or record.plugin_id))
    block = classify(record.cwe, record.owasp, vulnerable_component=vulnerable_component)
    block.update({
        "repository": record.repository or getattr(options, "repository", None),
        "branch": record.branch or getattr(options, "branch_tag", None),
        "commit": record.commit_sha or getattr(options, "commit_hash", None),
        "path": record.file_path,
        "line": record.line,
        "component": record.component_name,
        "version": record.component_version,
    })
    record.evidence = {**(record.evidence or {}), "appsec": block}
    return block


# ---------------------------------------------------------------------------
# Code ownership (CODEOWNERS semantics)
# ---------------------------------------------------------------------------
def normalize_repository(value: str | None) -> str:
    """`https://git.example/acme/web.git` and `acme/web` name one repository."""
    text = (value or "").strip().lower()
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)
    text = re.sub(r"^[^@/]+@([^:/]+)[:/]", r"\1/", text)       # git@host:acme/web
    if "/" in text and "." in text.split("/", 1)[0]:
        text = text.split("/", 1)[1]                          # drop the host
    text = text.strip("/")
    if text.endswith(".git"):
        text = text[:-4]
    return text


def _pattern_regex(pattern: str) -> re.Pattern[str]:
    """gitignore-style pattern -> regex, as CODEOWNERS uses it.

    A leading or inner `/` anchors to the repository root; otherwise the
    pattern matches at any depth. `*` and `?` never cross `/`; `**` does. A
    trailing `/` matches the directory's contents only; any other pattern also
    matches everything under a directory of that name.
    """
    p = pattern.strip()
    directory_only = p.endswith("/")
    p = p.rstrip("/")
    anchored = p.startswith("/") or "/" in p
    p = p.lstrip("/")
    out, i = [], 0
    while i < len(p):
        if p.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif p.startswith("/**", i) and i + 3 == len(p):
            out.append("/.*")
            i += 3
        elif p.startswith("**", i):
            out.append(".*")
            i += 2
        elif p[i] == "*":
            out.append("[^/]*")
            i += 1
        elif p[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(p[i]))
            i += 1
    body = "".join(out)
    prefix = "^" if anchored else "^(?:.*/)?"
    suffix = "/.*$" if directory_only else "(?:/.*)?$"
    return re.compile(prefix + body + suffix)


def path_matches(pattern: str, path: str | None) -> bool:
    candidate = (path or "").strip().replace("\\", "/")
    while candidate.startswith("./"):
        candidate = candidate[2:]
    candidate = candidate.lstrip("/")
    try:
        return bool(_pattern_regex(pattern).match(candidate))
    except re.error:
        return False


def repository_matches(pattern: str, repository: str | None) -> bool:
    if (pattern or "*").strip() == "*":
        return True
    from fnmatch import fnmatchcase

    return fnmatchcase(normalize_repository(repository), normalize_repository(pattern))


def resolve_owner(rules: list[Any], repository: str | None, path: str | None
                  ) -> tuple[uuid.UUID | None, Any] | None:
    """(team_id, rule) for a location, or None when no rule matches.

    Rules naming the repository outrank `*` rules; within a tier the LAST
    matching rule wins (CODEOWNERS). A matching rule with no team states
    "no owner" and returns (None, rule).
    """
    ordered = sorted(rules, key=lambda r: (r.position, str(r.id)))
    specific = [r for r in ordered if (r.repository or "*").strip() != "*"
                and repository_matches(r.repository, repository)]
    generic = [r for r in ordered if (r.repository or "*").strip() == "*"]
    for tier in (specific, generic):
        hit = None
        for rule in tier:
            if path_matches(rule.path_pattern, path):
                hit = rule
        if hit is not None:
            return hit.team_id, hit
    return None


def load_rules(session: Session, organization_id: uuid.UUID) -> list[Any]:
    from ..models.appsec import CodeOwnershipRule

    return list(session.execute(
        select(CodeOwnershipRule).where(CodeOwnershipRule.organization_id == organization_id)
        .order_by(CodeOwnershipRule.position, CodeOwnershipRule.id)
    ).scalars())


def owner_for(session: Session, organization_id: uuid.UUID, repository: str | None,
              path: str | None) -> tuple[uuid.UUID | None, str] | None:
    """(team_id, pattern) of the code owner of a location, or None."""
    rules = load_rules(session, organization_id)
    if not rules:
        return None
    hit = resolve_owner(rules, repository, path)
    if hit is None:
        return None
    team_id, rule = hit
    return team_id, rule.path_pattern


def owner_for_finding(session: Session, finding: Any) -> tuple[uuid.UUID | None, str] | None:
    block = (finding.evidence or {}).get("appsec") if isinstance(finding.evidence, dict) else None
    if not isinstance(block, dict):
        return None
    if not (block.get("repository") or block.get("path")):
        return None
    return owner_for(session, finding.organization_id, block.get("repository"), block.get("path"))


def parse_codeowners(text: str) -> list[tuple[str, list[str]]]:
    """(pattern, owners) per line of a CODEOWNERS file; comments and blank
    lines skipped, `\\#` and `\\ ` escapes honoured, inline `#` comments cut."""
    entries: list[tuple[str, list[str]]] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and "]" in line:       # GitLab section headers
            continue
        tokens, current, escaped = [], "", False
        for ch in line:
            if escaped:
                current += ch
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "#":
                break
            elif ch.isspace():
                if current:
                    tokens.append(current)
                    current = ""
            else:
                current += ch
        if current:
            tokens.append(current)
        if tokens:
            entries.append((tokens[0], tokens[1:]))
    return entries
