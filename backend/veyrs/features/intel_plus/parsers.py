"""Pure parsers: one documented public format in, normalized dicts out.

No HTTP and no database here, so every format is tested offline against a
recorded fixture and an air-gapped installation could feed the same functions
from a file drop. Written from the publishers' documented formats; nothing is
copied from other projects.

Normalized shapes
-----------------
advisory: {advisory_id, kind, title, severity, url, published_at, updated_at,
           withdrawn_at, cve_ids, aliases, packages, patch_available,
           patched_at, exploited, cvss_vector, cvss_score, details}
exploit ref: {ref_id, cve_id, kind, title, url, published_on, verified, rank,
              platform, exploit_type, details}
"""
from __future__ import annotations

import csv
import datetime as dt
import email.utils
import io
import json
import re
import zipfile
from typing import IO, Any, Iterator
from xml.etree import ElementTree

from ...services import xmlsafe

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
UTC = dt.timezone.utc


class ParseError(ValueError):
    """The payload is not in the documented format."""


def cves_in(*texts: Any) -> list[str]:
    seen: list[str] = []
    for text in texts:
        for match in CVE_RE.findall(str(text or "")):
            value = match.upper()
            if value not in seen:
                seen.append(value)
    return seen


def parse_time(value: Any) -> dt.datetime | None:
    """ISO 8601 (with Z / offset / date only) or RFC 822 -> aware UTC datetime."""
    if value in (None, ""):
        return None
    text = str(value).strip()
    try:
        if len(text) == 10:
            moment = dt.datetime.fromisoformat(text)
        else:
            moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            moment = email.utils.parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def parse_date(value: Any) -> dt.date | None:
    moment = parse_time(value)
    return moment.date() if moment else None


def _clip(value: Any, size: int) -> str | None:
    if value in (None, ""):
        return None
    text = re.sub(r"\s+", " ", str(value)).strip()
    return text[:size] or None


def _float(value: Any) -> float | None:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def advisory(**fields: Any) -> dict[str, Any]:
    base = {"kind": "advisory", "title": None, "severity": None, "url": None,
            "published_at": None, "updated_at": None, "withdrawn_at": None, "cve_ids": [],
            "aliases": [], "packages": [], "patch_available": False, "patched_at": None,
            "exploited": False, "cvss_vector": None, "cvss_score": None, "details": {}}
    base.update(fields)
    base["title"] = _clip(base["title"], 500)
    return base


# --------------------------------------------------------------------------
# GitHub Security Advisories (REST: GET /advisories)
# --------------------------------------------------------------------------


def parse_ghsa(items: list[dict]) -> list[dict]:
    """One page of `GET https://api.github.com/advisories`."""
    if not isinstance(items, list):
        raise ParseError("GitHub advisories: expected a JSON array")
    out = []
    for item in items:
        ghsa = item.get("ghsa_id")
        if not ghsa:
            continue
        ids = [i.get("value") for i in item.get("identifiers") or [] if isinstance(i, dict)]
        cves = cves_in(item.get("cve_id"), *ids)
        packages = []
        for vuln in item.get("vulnerabilities") or []:
            pkg = vuln.get("package") or {}
            fixed = vuln.get("first_patched_version")
            if isinstance(fixed, dict):  # older payloads: {"identifier": "1.2.3"}
                fixed = fixed.get("identifier")
            packages.append({"ecosystem": pkg.get("ecosystem"), "name": pkg.get("name"),
                             "vulnerable_range": vuln.get("vulnerable_version_range"),
                             "fixed": [fixed] if fixed else []})
        severities = item.get("cvss_severities") or {}
        cvss = (severities.get("cvss_v4") or {}) if (severities.get("cvss_v4") or {}).get(
            "vector_string") else (severities.get("cvss_v3") or item.get("cvss") or {})
        patched = any(p["fixed"] for p in packages)
        published = parse_time(item.get("published_at"))
        out.append(advisory(
            advisory_id=ghsa,
            kind="malicious" if item.get("type") == "malware" else "advisory",
            title=item.get("summary"),
            severity=(item.get("severity") or None),
            url=item.get("html_url"),
            published_at=published,
            updated_at=parse_time(item.get("updated_at")),
            withdrawn_at=parse_time(item.get("withdrawn_at")),
            cve_ids=cves, aliases=[i for i in ids if i and i != ghsa],
            packages=packages, patch_available=patched,
            patched_at=published if patched else None,
            cvss_vector=cvss.get("vector_string"), cvss_score=_float(cvss.get("score")),
            details={"type": item.get("type"),
                     "cwes": [c.get("cwe_id") for c in item.get("cwes") or []
                              if isinstance(c, dict)],
                     "source_code_location": item.get("source_code_location")},
        ))
    return out


def next_link(link_header: str | None) -> str | None:
    """The `rel="next"` URL of an RFC 8288 Link header (GitHub cursor pagination)."""
    for part in (link_header or "").split(","):
        section = part.split(";")
        if len(section) < 2:
            continue
        if any(s.strip() == 'rel="next"' for s in section[1:]):
            return section[0].strip().lstrip("<").rstrip(">")
    return None


# --------------------------------------------------------------------------
# OSV (per-ecosystem all.zip from the public OSV bucket; OSV schema 1.x)
# --------------------------------------------------------------------------

#: One record is a few KB; anything larger is not an OSV record.
MAX_OSV_MEMBER = 4 * 1024 * 1024


_PEP503 = re.compile(r"[-_.]+")
#: OSV ranges / versions kept per affected package (the SBOM matcher evaluates
#: them; a record listing more is clipped, never dropped).
MAX_OSV_RANGES, MAX_OSV_EVENTS, MAX_OSV_VERSIONS = 20, 60, 500


def package_key(ecosystem: str | None, name: str | None) -> str | None:
    """Case/separator-insensitive lookup key of a package name (PEP 503 for PyPI,
    lower case elsewhere): `IntelAdvisory.packages[].key`, matched by osv_lookup."""
    if not name:
        return None
    return _PEP503.sub("-", name).lower() if ecosystem == "PyPI" else name.lower()


def _osv_ranges(affected: dict) -> list[dict]:
    out = []
    for rng in (affected.get("ranges") or [])[:MAX_OSV_RANGES]:
        if not isinstance(rng, dict):
            continue
        events = [{k: str(v) for k, v in e.items() if k in ("introduced", "fixed", "last_affected", "limit")}
                  for e in (rng.get("events") or [])[:MAX_OSV_EVENTS] if isinstance(e, dict)]
        out.append({"type": str(rng.get("type") or "ECOSYSTEM"), "events": [e for e in events if e]})
    return out


def parse_osv(record: dict, ecosystem: str | None = None) -> dict | None:
    vuln_id = record.get("id")
    if not vuln_id:
        return None
    aliases = [a for a in record.get("aliases") or [] if isinstance(a, str)]
    packages = []
    for affected in record.get("affected") or []:
        pkg = affected.get("package") or {}
        fixed, introduced = [], []
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    fixed.append(str(event["fixed"]))
                if "introduced" in event:
                    introduced.append(str(event["introduced"]))
        eco = pkg.get("ecosystem") or ecosystem
        # `ranges` / `versions` are the OSV affected data as published, so the
        # SBOM module can evaluate them (service.osv_lookup); `vulnerable_range`
        # and `fixed` are the summary the console shows.
        packages.append({"ecosystem": eco, "name": pkg.get("name"),
                         "key": package_key(eco, pkg.get("name")),
                         "vulnerable_range": ",".join(f">={v}" for v in introduced if v != "0")
                         or None, "fixed": fixed[:20], "ranges": _osv_ranges(affected),
                         "versions": [str(v) for v in (affected.get("versions") or [])[:MAX_OSV_VERSIONS]]})
    vector = None
    for sev in record.get("severity") or []:
        if str(sev.get("type", "")).startswith("CVSS_V4"):
            vector = sev.get("score")
            break
        if str(sev.get("type", "")).startswith("CVSS_V3") and vector is None:
            vector = sev.get("score")
    malicious = str(vuln_id).startswith("MAL-")
    published = parse_time(record.get("published"))
    patched = any(p["fixed"] for p in packages)
    db = record.get("database_specific") or {}
    return advisory(
        advisory_id=str(vuln_id)[:160],
        kind="malicious" if malicious else "advisory",
        title=record.get("summary") or (record.get("details") or "")[:200],
        severity=(db.get("severity") or None) if isinstance(db, dict) else None,
        url=f"https://osv.dev/vulnerability/{vuln_id}",
        published_at=published, updated_at=parse_time(record.get("modified")),
        withdrawn_at=parse_time(record.get("withdrawn")),
        cve_ids=cves_in(*([vuln_id] + aliases)), aliases=aliases[:50],
        packages=packages[:50], patch_available=patched,
        patched_at=published if patched else None,
        cvss_vector=vector if isinstance(vector, str) else None,
        details={"ecosystem": ecosystem},
    )


def iter_osv_zip(fileobj: IO[bytes], ecosystem: str | None = None) -> Iterator[dict]:
    """Records of one `<ecosystem>/all.zip`, one member at a time."""
    try:
        archive = zipfile.ZipFile(fileobj)
    except zipfile.BadZipFile as exc:
        raise ParseError(f"OSV archive is not a zip: {exc}") from exc
    with archive:
        for member in archive.infolist():
            if not member.filename.endswith(".json") or member.file_size > MAX_OSV_MEMBER:
                continue
            try:
                record = json.loads(archive.read(member))
            except ValueError:
                continue
            parsed = parse_osv(record, ecosystem) if isinstance(record, dict) else None
            if parsed is not None:
                yield parsed


# --------------------------------------------------------------------------
# Exploit-DB (files_exploits.csv; references only)
# --------------------------------------------------------------------------


def parse_exploitdb_csv(text: str) -> list[dict]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or "id" not in reader.fieldnames or "codes" not in reader.fieldnames:
        raise ParseError("Exploit-DB: files_exploits.csv header lacks id/codes")
    refs = []
    for row in reader:
        edb = (row.get("id") or "").strip()
        if not edb.isdigit():
            continue
        for cve in cves_in(row.get("codes"), row.get("aliases")):
            refs.append({
                "ref_id": f"EDB-{edb}", "cve_id": cve, "kind": "exploit",
                "title": _clip(row.get("description"), 500),
                "url": f"https://www.exploit-db.com/exploits/{edb}",
                "published_on": parse_date(row.get("date_published")),
                "verified": str(row.get("verified") or "").strip() == "1",
                "rank": None, "platform": _clip(row.get("platform"), 80),
                "exploit_type": _clip(row.get("type"), 40),
                "details": {"author": _clip(row.get("author"), 120)},
            })
    return refs


# --------------------------------------------------------------------------
# Metasploit (db/modules_metadata_base.json; references only)
# --------------------------------------------------------------------------

#: Metasploit's documented module ranks.
MSF_RANKS = {600: "excellent", 500: "great", 400: "good", 300: "normal", 200: "average",
             100: "low", 0: "manual"}


def iter_json_object_items(text: str) -> Iterator[tuple[str, Any]]:
    """(key, value) of a top-level JSON object without building the whole tree.

    The Metasploit metadata file is ~40 MB; `json.loads` on it costs several
    hundred MB of objects on a node that has already been OOM-killed by an
    intelligence job. Decoding one module at a time keeps the peak at the text.
    """
    decoder = json.JSONDecoder()
    length = len(text)
    i = 0

    def skip(pos: int) -> int:
        while pos < length and text[pos] in " \t\r\n":
            pos += 1
        return pos

    i = skip(i)
    if i >= length or text[i] != "{":
        raise ParseError("expected a JSON object")
    i = skip(i + 1)
    if i < length and text[i] == "}":
        return
    while i < length:
        try:
            key, i = decoder.raw_decode(text, i)
            i = skip(i)
            if text[i] != ":":
                raise ParseError("malformed JSON object (missing ':')")
            value, i = decoder.raw_decode(text, skip(i + 1))
        except (ValueError, IndexError) as exc:
            raise ParseError(f"malformed JSON object near offset {i}") from exc
        yield key, value
        i = skip(i)
        if i < length and text[i] == ",":
            i = skip(i + 1)
            continue
        if i < length and text[i] == "}":
            return
        raise ParseError(f"malformed JSON object near offset {i}")


def parse_metasploit(text: str) -> list[dict]:
    refs = []
    for key, module in iter_json_object_items(text):
        if not isinstance(module, dict):
            continue
        fullname = module.get("fullname") or key
        rank = module.get("rank")
        try:
            rank_name = MSF_RANKS.get(int(rank)) if rank is not None else None
        except (TypeError, ValueError):
            rank_name = str(rank)[:20]
        cves = [c for c in cves_in(*(module.get("references") or []))]
        platform = module.get("platform")
        for cve in cves:
            refs.append({
                "ref_id": str(fullname)[:200], "cve_id": cve, "kind": "module",
                "title": _clip(module.get("name"), 500),
                "url": f"https://github.com/rapid7/metasploit-framework/blob/master"
                       f"{module.get('path') or ''}" if module.get("path") else None,
                "published_on": parse_date(module.get("disclosure_date")),
                "verified": False, "rank": rank_name,
                "platform": _clip(platform if isinstance(platform, str)
                                  else ",".join(platform or []), 80),
                "exploit_type": _clip(module.get("type"), 40),
                "details": {"check": bool(module.get("check"))},
            })
    return refs


# --------------------------------------------------------------------------
# VulnCheck KEV (GET /v3/index/vulncheck-kev)
# --------------------------------------------------------------------------


def parse_vulncheck_kev(payload: dict) -> tuple[list[dict], int]:
    """(exploitation refs, total pages) of one page."""
    if not isinstance(payload, dict) or "data" not in payload:
        raise ParseError("VulnCheck KEV: expected {_meta, data}")
    meta = payload.get("_meta") or {}
    refs = []
    for entry in payload.get("data") or []:
        reports = entry.get("vulncheck_reported_exploitation") or []
        first_report = min((parse_date(r.get("date_added")) for r in reports
                            if parse_date(r.get("date_added"))), default=None)
        for cve in cves_in(*(entry.get("cve") or [])):
            refs.append({
                "ref_id": f"vulncheck-kev:{cve}", "cve_id": cve, "kind": "exploitation",
                "title": _clip(entry.get("vulnerabilityName"), 500),
                "url": f"https://vulncheck.com/browse/cve/{cve}",
                "published_on": parse_date(entry.get("date_added")) or first_report,
                "verified": True, "rank": None, "platform": None, "exploit_type": None,
                "details": {
                    "vendor": _clip(entry.get("vendorProject"), 120),
                    "product": _clip(entry.get("product"), 120),
                    "ransomware": entry.get("knownRansomwareCampaignUse"),
                    "reports": len(reports),
                    "exploit_refs": len(entry.get("vulncheck_xdb") or []),
                    "in_cisa_kev": bool(entry.get("cisa_date_added")),
                },
            })
    try:
        pages = int(meta.get("total_pages") or 1)
    except (TypeError, ValueError):
        pages = 1
    return refs, pages


# --------------------------------------------------------------------------
# RSS 2.0 (Fortinet PSIRT, CISA ICS advisories)
# --------------------------------------------------------------------------


def parse_rss(body: bytes) -> list[dict]:
    xmlsafe.reject_entity_declarations(body)
    try:
        root = ElementTree.fromstring(body)
    except ElementTree.ParseError as exc:
        raise ParseError(f"not valid RSS: {exc}") from exc
    items = []
    for item in root.iter("item"):
        def text(tag: str) -> str:
            node = item.find(tag)
            return "".join(node.itertext()).strip() if node is not None else ""
        items.append({"title": text("title"), "link": text("link"),
                      "description": re.sub(r"<[^>]+>", " ", text("description")),
                      "published": parse_time(text("pubDate")), "guid": text("guid")})
    return items


FORTINET_ID = re.compile(r"FG-IR-\d{2}-\d+", re.IGNORECASE)
ICS_ID = re.compile(r"ICSM?A-\d{2}-\d{3}-\d{2}[A-Z]?", re.IGNORECASE)


def parse_vendor_rss(body: bytes, id_pattern: re.Pattern, *, vendor: str) -> list[dict]:
    out = []
    for item in parse_rss(body):
        found = id_pattern.search(f"{item['link']} {item['title']} {item['guid']}")
        if not found:
            continue
        out.append(advisory(
            advisory_id=found.group(0).upper(), title=item["title"], url=item["link"] or None,
            published_at=item["published"], updated_at=item["published"],
            cve_ids=cves_in(item["title"], item["description"]),
            details={"vendor": vendor},
        ))
    return out


# --------------------------------------------------------------------------
# Microsoft MSRC (CVRF API v3.0, JSON)
# --------------------------------------------------------------------------


def parse_msrc_updates(payload: dict) -> list[dict]:
    if not isinstance(payload, dict) or not isinstance(payload.get("value"), list):
        raise ParseError("MSRC updates: expected {value: [...]}")
    docs = []
    for doc in payload["value"]:
        if doc.get("ID"):
            docs.append({"id": doc["ID"], "title": doc.get("DocumentTitle"),
                         "initial": parse_time(doc.get("InitialReleaseDate")),
                         "current": parse_time(doc.get("CurrentReleaseDate")),
                         "url": doc.get("CvrfUrl")})
    return docs


def _value(node: Any) -> str:
    return str(node.get("Value") or "") if isinstance(node, dict) else str(node or "")


def parse_msrc_cvrf(doc: dict, doc_id: str) -> list[dict]:
    """One monthly CVRF document -> one advisory per CVE it fixes."""
    if not isinstance(doc, dict):
        raise ParseError("MSRC CVRF: expected a JSON object")
    tracking = doc.get("DocumentTracking") or {}
    doc_initial = parse_time(tracking.get("InitialReleaseDate"))
    doc_current = parse_time(tracking.get("CurrentReleaseDate"))
    out = []
    for vuln in doc.get("Vulnerability") or []:
        cve = (vuln.get("CVE") or "").upper()
        if not CVE_RE.fullmatch(cve):
            continue
        exploited = disclosed = False
        for threat in vuln.get("Threats") or []:
            if threat.get("Type") == 1:  # "Exploit Status"
                desc = _value(threat.get("Description")).replace(" ", "").lower()
                exploited = exploited or "exploited:yes" in desc
                disclosed = disclosed or "publiclydisclosed:yes" in desc
        fixes = [r for r in vuln.get("Remediations") or [] if r.get("Type") == 2]
        kbs = sorted({_value(r.get("Description")) for r in fixes if _value(r.get("Description"))})
        revisions = [parse_time(r.get("Date")) for r in vuln.get("RevisionHistory") or []]
        revisions = [r for r in revisions if r]
        published = min(revisions) if revisions else doc_initial
        scores = vuln.get("CVSSScoreSets") or []
        best = max(scores, key=lambda s: _float(s.get("BaseScore")) or 0.0) if scores else {}
        out.append(advisory(
            advisory_id=f"{doc_id}:{cve}", title=_value(vuln.get("Title")) or cve,
            url=f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
            published_at=published, updated_at=max(revisions) if revisions else doc_current,
            cve_ids=[cve], patch_available=bool(fixes),
            patched_at=published if fixes else None, exploited=exploited,
            cvss_vector=best.get("Vector"), cvss_score=_float(best.get("BaseScore")),
            details={"document": doc_id, "kb": kbs[:20], "publicly_disclosed": disclosed},
        ))
    return out


# --------------------------------------------------------------------------
# Red Hat Security Data API (GET /hydra/rest/securitydata/cve.json)
# --------------------------------------------------------------------------


def parse_redhat(items: list) -> list[dict]:
    if not isinstance(items, list):
        raise ParseError("Red Hat Security Data: expected a JSON array")
    out = []
    for item in items:
        cve = (item.get("CVE") or "").upper()
        if not CVE_RE.fullmatch(cve):
            continue
        advisories = [a for a in item.get("advisories") or [] if isinstance(a, str)]
        published = parse_time(item.get("public_date"))
        out.append(advisory(
            advisory_id=cve, title=item.get("bugzilla_description") or cve,
            severity=item.get("severity"),
            url=f"https://access.redhat.com/security/cve/{cve}",
            published_at=published, updated_at=published, cve_ids=[cve],
            patch_available=bool(advisories), patched_at=None,
            cvss_score=_float(item.get("cvss3_score")),
            cvss_vector=item.get("cvss3_scoring_vector"),
            details={"advisories": advisories[:30], "cwe": item.get("CWE"),
                     "packages": len(item.get("affected_packages") or [])},
        ))
    return out
