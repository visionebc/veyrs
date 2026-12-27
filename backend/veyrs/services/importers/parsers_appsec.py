"""Application-security, IaC and Kubernetes formats added with the application-security coverage.

The SAST/SCA/DAST/IaC/cloud parsers in `parsers_modern` covered SARIF, Trivy,
Grype, Semgrep, Bandit, Gitleaks, Checkov, Nuclei, ZAP (JSON), npm audit,
pip-audit, Dependabot and Prowler. This module adds the rest of the toolchain
an application-security programme actually runs:

* **SonarQube** -- the issues API (`/api/issues/search`) and the security
  hotspots API (`/api/hotspots/search`); quality-only issues (bugs and code
  smells with no security impact) are not vulnerabilities and are skipped;
* **TruffleHog** v3 JSON Lines -- the secret is MASKED here (services/
  secret_mask): the plaintext `Raw`/`RawV2`/`Redacted` values never leave
  this function;
* **ZAP** traditional XML report (the JSON report stays in `parsers_modern`;
  both produce identical records, so the `zap` deduplication is shared);
* **Dependency-Track** -- the Finding Packaging Format (FPF) export and the
  findings API array; suppressed findings are an analyst's decision and are
  skipped;
* **OWASP Dependency-Check** JSON report;
* **tfsec** JSON (Trivy's own IaC output is a Trivy report: `parse_trivy`);
* **kube-bench** JSON (CIS Kubernetes Benchmark);
* **Trivy Kubernetes** (`trivy k8s --format json`): the cluster is the asset
  and the workload is the location.

Written against each tool's documented output; no code copied from any other
project. Same contract as every parser: pure `bytes -> Iterator[ScanRecord]`,
`ParserError` on a file that is not the format.
"""
from __future__ import annotations

from typing import Any, Iterator
from xml.etree import ElementTree

from .. import secret_mask, xmlsafe
from .base import ParserError, ScanRecord
from .parsers_modern import (
    _cves, _cwe, _load_json, _load_jsonl, _strings, severity_from_score, severity_from_word,
    trivy_result_records, zap_document_records,
)


def _int(value: Any) -> int | None:
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_purl(purl: str | None) -> dict[str, str | None]:
    """`pkg:type/namespace/name@version?qualifiers#subpath` -> its parts
    (package-url specification). Percent-escapes are decoded; a value that is
    not a purl yields an empty dict."""
    from urllib.parse import unquote

    if not purl or not str(purl).startswith("pkg:"):
        return {}
    rest = str(purl)[4:]
    rest = rest.split("#", 1)[0]
    rest, _, qualifiers = rest.partition("?")
    path, _, version = rest.partition("@")
    parts = [unquote(p) for p in path.strip("/").split("/") if p]
    if len(parts) < 2:
        return {}
    ptype, name = parts[0].lower(), parts[-1]
    namespace = "/".join(parts[1:-1]) or None
    return {"type": ptype, "namespace": namespace, "name": name,
            "version": unquote(version) or None, "qualifiers": qualifiers or None}


# ---------------------------------------------------------------------------
# SonarQube (issues API + security hotspots API)
# ---------------------------------------------------------------------------
SONAR_LEGACY_SEVERITY = {"BLOCKER": "critical", "CRITICAL": "high", "MAJOR": "medium",
                         "MINOR": "low", "INFO": "informational"}
SONAR_IMPACT_SEVERITY = {"BLOCKER": "critical", "HIGH": "high", "MEDIUM": "medium",
                         "LOW": "low", "INFO": "informational"}
#: Issues closed on the SonarQube side are decisions somebody made there.
SONAR_CLOSED_RESOLUTIONS = {"FIXED", "FALSE-POSITIVE", "WONTFIX", "REMOVED"}


def _sonar_path(component: str | None, paths: dict[str, str]) -> str | None:
    if not component:
        return None
    if component in paths:
        return paths[component]
    return component.split(":", 1)[1] if ":" in component else None


def _sonar_standards(standards: list[str]) -> tuple[str | None, list[str]]:
    cwe = next((_cwe(s) for s in standards if str(s).lower().startswith("cwe:")), None)
    owasp = [s for s in standards if str(s).lower().startswith("owasptop10-2021:")]
    return cwe, owasp


def parse_sonarqube(payload: bytes) -> Iterator[ScanRecord]:
    data = _load_json(payload)
    if not isinstance(data, dict) or not ("issues" in data or "hotspots" in data):
        raise ParserError("not a SonarQube issues or hotspots export (no 'issues'/'hotspots')")
    paths = {c.get("key"): c.get("path") for c in (data.get("components") or [])
             if isinstance(c, dict) and c.get("key") and c.get("path")}
    rules = {r.get("key"): r for r in (data.get("rules") or [])
             if isinstance(r, dict) and r.get("key")}

    for issue in (data.get("issues") or []):
        if not isinstance(issue, dict):
            continue
        impacts = [i for i in (issue.get("impacts") or []) if isinstance(i, dict)]
        security_impact = next((i for i in impacts
                                if str(i.get("softwareQuality")).upper() == "SECURITY"), None)
        kind = str(issue.get("type") or "").upper()
        if kind not in ("VULNERABILITY", "SECURITY_HOTSPOT") and security_impact is None:
            continue                       # quality, not security
        if str(issue.get("resolution") or "").upper() in SONAR_CLOSED_RESOLUTIONS:
            continue
        rule = rules.get(issue.get("rule")) or {}
        cwe, owasp = _sonar_standards(_strings(rule.get("securityStandards")))
        tags = _strings(issue.get("tags"))
        severity = (SONAR_IMPACT_SEVERITY.get(str((security_impact or {}).get("severity")).upper())
                    or SONAR_LEGACY_SEVERITY.get(str(issue.get("severity") or "").upper())
                    or "medium")
        line = issue.get("line") or (issue.get("textRange") or {}).get("startLine")
        yield ScanRecord(
            title=(rule.get("name") or issue.get("message") or issue.get("rule") or "")[:500],
            plugin_id=issue.get("rule"),
            unique_id=issue.get("key"),
            severity=severity,
            description=issue.get("message"),
            cwe=cwe,
            owasp=owasp,
            file_path=_sonar_path(issue.get("component"), paths),
            line=_int(line),
            repository=issue.get("project"),
            branch=issue.get("branch") or issue.get("pullRequest"),
            evidence={"type": kind or None, "status": issue.get("status"), "tags": tags,
                      "effort": issue.get("effort"),
                      "clean_code_attribute": issue.get("cleanCodeAttribute")},
            raw={k: v for k, v in issue.items() if k != "flows"},
        )

    for hotspot in (data.get("hotspots") or []):
        if not isinstance(hotspot, dict):
            continue
        if str(hotspot.get("resolution") or "").upper() in ("SAFE", "FIXED"):
            continue
        line = hotspot.get("line") or (hotspot.get("textRange") or {}).get("startLine")
        rule_ref = hotspot.get("rule")
        rule_key = hotspot.get("ruleKey") or (
            rule_ref.get("key") if isinstance(rule_ref, dict) else rule_ref)
        rule = rules.get(rule_key) or {}
        cwe, owasp = _sonar_standards(_strings(rule.get("securityStandards")))
        yield ScanRecord(
            title=(hotspot.get("message") or rule_key or "Security hotspot")[:500],
            plugin_id=rule_key,
            unique_id=hotspot.get("key"),
            severity=severity_from_word(hotspot.get("vulnerabilityProbability")) or "medium",
            description=hotspot.get("message"),
            cwe=cwe,
            owasp=owasp,
            file_path=_sonar_path(hotspot.get("component"), paths),
            line=_int(line),
            repository=hotspot.get("project"),
            evidence={"type": "SECURITY_HOTSPOT", "status": hotspot.get("status"),
                      "security_category": hotspot.get("securityCategory"),
                      "probability": hotspot.get("vulnerabilityProbability")},
            raw=hotspot,
        )


# ---------------------------------------------------------------------------
# TruffleHog v3 (JSON Lines)
# ---------------------------------------------------------------------------
#: Keys of a TruffleHog result that carry the secret or a fragment of it.
TRUFFLEHOG_SECRET_KEYS = frozenset({"Raw", "RawV2", "Redacted", "ExtraData", "StructuredData"})
#: ExtraData keys that describe the credential without containing it.
TRUFFLEHOG_EXTRA_ALLOW = ("account", "arn", "resource_type", "rotation_guide", "user_id",
                          "is_canary", "name", "type")


def _trufflehog_location(meta: Any) -> dict[str, Any]:
    data = (meta or {}).get("Data") if isinstance(meta, dict) else None
    if not isinstance(data, dict) or not data:
        return {}
    kind, source = next(iter(data.items()))
    source = source if isinstance(source, dict) else {}
    return {
        "source": str(kind).lower(),
        "repository": source.get("repository"),
        "commit": source.get("commit"),
        "file": source.get("file") or source.get("path"),
        "line": source.get("line"),
        "email": source.get("email"),
        "link": source.get("link"),
        "timestamp": source.get("timestamp"),
    }


def parse_trufflehog(payload: bytes) -> Iterator[ScanRecord]:
    rows = _load_jsonl(payload)
    # TruffleHog also writes progress/log objects to the same stream when
    # --json is combined with verbose logging; a results file has detectors.
    results = [r for r in rows if "DetectorName" in r or "DetectorType" in r]
    if rows and not results:
        raise ParserError("not a TruffleHog report (no DetectorName in any record)")

    for row in results:
        detector = str(row.get("DetectorName") or row.get("DetectorType") or "generic")
        location = _trufflehog_location(row.get("SourceMetadata"))
        # `Raw` is the credential itself; `RawV2` is, for some detectors, the
        # credential joined with its context (key id + secret). Raw is what
        # another tool would report, so it is what fingerprints across sources.
        raw_value = row.get("Raw") or row.get("RawV2")
        masked = (secret_mask.describe(raw_value, detector.lower()) if raw_value else
                  secret_mask.describe_redacted(detector.lower(), location.get("repository"),
                                                location.get("file"), location.get("line"),
                                                location.get("commit")))
        verified = bool(row.get("Verified"))
        extra = row.get("ExtraData") if isinstance(row.get("ExtraData"), dict) else {}
        yield ScanRecord(
            title=f"Exposed secret: {detector}{' (verified live)' if verified else ''}"[:500],
            plugin_id=f"trufflehog:{detector}",
            unique_id=masked["fingerprint"],
            # A credential the detector proved live is an open door.
            severity="critical" if verified else "high",
            description=(
                "A credential was found in the scanned source. Treat it as disclosed: "
                "revoke or rotate it, then remove it from the history."
            ),
            file_path=location.get("file"),
            line=_int(location.get("line")),
            repository=location.get("repository"),
            commit_sha=location.get("commit"),
            evidence={
                "secret": masked, "detector": detector, "verified": verified,
                "decoder": row.get("DecoderName"), "source_name": row.get("SourceName"),
                "commit": location.get("commit"), "author": location.get("email"),
                "source": location.get("source"),
                "detail": {k: extra[k] for k in TRUFFLEHOG_EXTRA_ALLOW if k in extra},
            },
            raw={k: v for k, v in row.items() if k not in TRUFFLEHOG_SECRET_KEYS},
        )


# ---------------------------------------------------------------------------
# ZAP traditional XML report
# ---------------------------------------------------------------------------
def _xml_root(payload: bytes) -> ElementTree.Element:
    try:
        xmlsafe.reject_entity_declarations(payload)
    except xmlsafe.UnsafeXmlError as exc:
        raise ParserError(str(exc)) from exc
    try:
        return ElementTree.fromstring(payload)
    except ElementTree.ParseError as exc:
        raise ParserError(f"invalid XML: {exc}") from exc


def _child(element: ElementTree.Element, tag: str) -> str | None:
    found = element.find(tag)
    if found is None or found.text is None:
        return None
    return found.text.strip() or None


def parse_zap_xml(payload: bytes) -> Iterator[ScanRecord]:
    root = _xml_root(payload)
    if root.tag != "OWASPZAPReport":
        raise ParserError(f"not a ZAP XML report (root element is {root.tag!r})")
    sites = []
    for site in root.findall("site"):
        alerts = []
        for item in site.findall("./alerts/alertitem"):
            instances = [
                {key: _child(instance, key) for key in
                 ("uri", "method", "param", "attack", "evidence", "otherinfo")}
                for instance in item.findall("./instances/instance")
            ]
            alerts.append({
                "pluginid": _child(item, "pluginid"),
                "alert": _child(item, "alert") or _child(item, "name"),
                "riskcode": _child(item, "riskcode"),
                "riskdesc": _child(item, "riskdesc"),
                "confidence": _child(item, "confidence"),
                "desc": _child(item, "desc"),
                "solution": _child(item, "solution"),
                "cweid": _child(item, "cweid"),
                "wascid": _child(item, "wascid"),
                "instances": [{k: v for k, v in i.items() if v is not None} for i in instances],
            })
        sites.append({"@host": site.get("host"), "@port": site.get("port"),
                      "@ssl": site.get("ssl"), "alerts": alerts})
    yield from zap_document_records({"site": sites})


# ---------------------------------------------------------------------------
# Dependency-Track (FPF export and the findings API)
# ---------------------------------------------------------------------------
def parse_dependency_track(payload: bytes) -> Iterator[ScanRecord]:
    data = _load_json(payload)
    project: dict = {}
    if isinstance(data, dict):
        if "findings" not in data:
            raise ParserError("not a Dependency-Track FPF export (no 'findings')")
        project = data.get("project") or {}
        findings = data.get("findings") or []
    elif isinstance(data, list):
        findings = data
    else:
        raise ParserError("not a Dependency-Track findings document")
    if findings and not any(isinstance(f, dict) and "vulnerability" in f and "component" in f
                            for f in findings):
        raise ParserError("not a Dependency-Track findings document (no component/vulnerability)")

    for item in findings:
        if not isinstance(item, dict):
            continue
        analysis = item.get("analysis") or {}
        if analysis.get("isSuppressed") or str(analysis.get("state") or "").upper() in (
                "FALSE_POSITIVE", "NOT_AFFECTED", "RESOLVED"):
            continue
        component = item.get("component") or {}
        vuln = item.get("vulnerability") or {}
        group, name = component.get("group"), component.get("name")
        aliases = vuln.get("aliases") or []
        score = _float(vuln.get("cvssV3BaseScore")) or _float(vuln.get("cvssV2BaseScore"))
        cwes = vuln.get("cwes") or ([{"cweId": vuln.get("cweId")}] if vuln.get("cweId") else [])
        yield ScanRecord(
            title=(vuln.get("title") or f"{vuln.get('vulnId')} in {name}")[:500],
            cve_ids=_cves(vuln.get("vulnId"), aliases),
            plugin_id=vuln.get("vulnId"),
            unique_id=(f"{component.get('uuid')}:{vuln.get('uuid')}"
                       if component.get("uuid") and vuln.get("uuid") else None),
            severity=severity_from_word(vuln.get("severity")) or severity_from_score(score),
            cvss_score=score,
            cvss_vector=vuln.get("cvssV3Vector") or vuln.get("cvssV2Vector"),
            description=vuln.get("description"),
            solution=vuln.get("recommendation"),
            cwe=_cwe(cwes),
            component_name=f"{group}/{name}" if group else name,
            component_version=component.get("version"),
            file_path=component.get("purl"),
            evidence={"source": vuln.get("source"), "purl": component.get("purl"),
                      "cpe": component.get("cpe"),
                      "project": (project.get("name") or (component.get("project") or None)),
                      "project_version": project.get("version"),
                      "analysis_state": analysis.get("state")},
            raw=item,
        )


# ---------------------------------------------------------------------------
# OWASP Dependency-Check (JSON report)
# ---------------------------------------------------------------------------
def parse_dependency_check(payload: bytes) -> Iterator[ScanRecord]:
    data = _load_json(payload)
    if not isinstance(data, dict) or "dependencies" not in data or not (
            "reportSchema" in data or "scanInfo" in data):
        raise ParserError("not an OWASP Dependency-Check JSON report")
    project = (data.get("projectInfo") or {}).get("name")

    for dependency in (data.get("dependencies") or []):
        if not isinstance(dependency, dict):
            continue
        packages = [p for p in (dependency.get("packages") or []) if isinstance(p, dict)]
        purl = next((p.get("id") for p in packages if str(p.get("id", "")).startswith("pkg:")), None)
        parsed = parse_purl(purl)
        name = (f"{parsed['namespace']}/{parsed['name']}" if parsed.get("namespace")
                else parsed.get("name")) or dependency.get("fileName")
        version = parsed.get("version")
        for vuln in (dependency.get("vulnerabilities") or []):
            if not isinstance(vuln, dict):
                continue
            v3 = vuln.get("cvssv3") or {}
            v2 = vuln.get("cvssv2") or {}
            score = _float(v3.get("baseScore")) or _float(v2.get("score"))
            yield ScanRecord(
                title=f"{vuln.get('name')} in {name}"[:500],
                cve_ids=_cves(vuln.get("name"), vuln.get("references")),
                plugin_id=vuln.get("name"),
                severity=severity_from_word(vuln.get("severity")) or severity_from_score(score),
                cvss_score=score,
                description=vuln.get("description"),
                cwe=_cwe(vuln.get("cwes")),
                component_name=name,
                component_version=version,
                file_path=purl or dependency.get("filePath") or dependency.get("fileName"),
                evidence={"source": vuln.get("source"), "file": dependency.get("fileName"),
                          "sha256": dependency.get("sha256"), "project": project},
                raw={k: v for k, v in vuln.items() if k != "vulnerableSoftware"},
            )


# ---------------------------------------------------------------------------
# tfsec
# ---------------------------------------------------------------------------
#: tfsec/defsec result status: 0 failed, 1 passed, 2 ignored.
TFSEC_FAILED = 0


def parse_tfsec(payload: bytes) -> Iterator[ScanRecord]:
    data = _load_json(payload)
    if not isinstance(data, dict) or "results" not in data:
        raise ParserError("not a tfsec report (no 'results')")
    results = data.get("results") or []
    if results and not any(isinstance(r, dict) and ("long_id" in r or "rule_id" in r)
                           for r in results):
        raise ParserError("not a tfsec report (no rule_id/long_id)")
    for result in results:
        if not isinstance(result, dict):
            continue
        status = result.get("status")
        if (isinstance(status, int) and status != TFSEC_FAILED) or result.get("passed") is True:
            continue
        location = result.get("location") or {}
        links = _strings(result.get("links"))
        yield ScanRecord(
            title=(result.get("rule_description") or result.get("long_id") or "")[:500],
            plugin_id=result.get("long_id") or result.get("rule_id"),
            severity=severity_from_word(result.get("severity")) or "medium",
            description=result.get("description") or result.get("impact"),
            solution=(f"{result['resolution']}" + (f" ({links[0]})" if links else "")
                      if result.get("resolution") else None),
            file_path=location.get("filename"),
            line=_int(location.get("start_line")),
            evidence={"rule_id": result.get("rule_id"), "provider": result.get("rule_provider"),
                      "service": result.get("rule_service"), "resource": result.get("resource"),
                      "impact": result.get("impact"), "links": links,
                      "end_line": location.get("end_line")},
            raw=result,
        )


# ---------------------------------------------------------------------------
# kube-bench (CIS Kubernetes Benchmark)
# ---------------------------------------------------------------------------
KUBE_BENCH_SEVERITY = {"FAIL": "medium", "WARN": "low"}


def parse_kube_bench(payload: bytes) -> Iterator[ScanRecord]:
    data = _load_json(payload)
    controls = data.get("Controls") if isinstance(data, dict) else data
    if not isinstance(controls, list) or (controls and not any(
            isinstance(c, dict) and "tests" in c for c in controls)):
        raise ParserError("not a kube-bench report (no Controls with tests)")
    for control in controls:
        if not isinstance(control, dict):
            continue
        node_type = control.get("node_type") or "unknown"
        for test in (control.get("tests") or []):
            if not isinstance(test, dict):
                continue
            for result in (test.get("results") or []):
                if not isinstance(result, dict):
                    continue
                status = str(result.get("status") or "").upper()
                if status not in KUBE_BENCH_SEVERITY:
                    continue
                number = result.get("test_number")
                yield ScanRecord(
                    title=f"CIS {number} {result.get('test_desc') or ''}".strip()[:500],
                    plugin_id=f"kube-bench:{number}",
                    unique_id=f"{node_type}:{number}",
                    severity=KUBE_BENCH_SEVERITY[status],
                    description=result.get("reason") or result.get("test_desc"),
                    solution=result.get("remediation"),
                    evidence={"benchmark": control.get("version"),
                              "detected_version": control.get("detected_version"),
                              "node_type": node_type, "section": test.get("section"),
                              "status": status, "scored": result.get("scored"),
                              "audit": result.get("audit"),
                              "expected": result.get("expected_result"),
                              "actual": result.get("actual_value")},
                    raw=result,
                )


# ---------------------------------------------------------------------------
# Trivy Kubernetes (`trivy k8s --format json`)
# ---------------------------------------------------------------------------
def parse_trivy_k8s(payload: bytes) -> Iterator[ScanRecord]:
    data = _load_json(payload)
    if not isinstance(data, dict) or "ClusterName" not in data:
        raise ParserError("not a Trivy Kubernetes report (no ClusterName)")
    cluster = data.get("ClusterName") or None
    # 0.50+: one `Resources` list; earlier releases split resources into
    # `Vulnerabilities` and `Misconfigurations` lists of the same shape.
    resources = list(data.get("Resources") or [])
    for key in ("Vulnerabilities", "Misconfigurations"):
        value = data.get(key)
        if isinstance(value, list) and value and isinstance(value[0], dict) and "Kind" in value[0]:
            resources.extend(value)
    for resource in resources:
        if not isinstance(resource, dict):
            continue
        namespace, kind, name = resource.get("Namespace"), resource.get("Kind"), resource.get("Name")
        location = "/".join(str(p) for p in (namespace, kind, name) if p)
        for result in (resource.get("Results") or []):
            if not isinstance(result, dict):
                continue
            yield from trivy_result_records(
                result, cluster, location=location,
                extra_evidence={"namespace": namespace, "kind": kind, "name": name,
                                "cluster": cluster})


# ---------------------------------------------------------------------------
# Registry + detection
# ---------------------------------------------------------------------------
APPSEC_PARSERS = {
    "sonarqube": parse_sonarqube,
    "trufflehog": parse_trufflehog,
    "dependency_track": parse_dependency_track,
    "dependency_check": parse_dependency_check,
    "tfsec": parse_tfsec,
    "kube_bench": parse_kube_bench,
    "trivy_k8s": parse_trivy_k8s,
}

#: Same alternative/conjunction semantics as `parsers_modern._JSON_MARKERS`.
#: Consulted BEFORE the modern table: `trivy_k8s` reports also carry Trivy's
#: Results/Vulnerabilities markers and must not be read as a plain image.
_APPSEC_MARKERS: tuple[tuple[str, tuple[tuple[str, ...], ...]], ...] = (
    ("trivy_k8s", (("\"ClusterName\":",),)),
    ("trufflehog", (("\"DetectorName\":", "\"SourceMetadata\":"),)),
    ("sonarqube", (("\"issues\":", "\"rule\":", "\"component\":"),
                   ("\"hotspots\":", "\"vulnerabilityProbability\":"))),
    ("dependency_track", (("\"vulnId\":", "\"component\":", "\"analysis\":"),)),
    ("dependency_check", (("\"reportSchema\":", "\"dependencies\":"),)),
    ("tfsec", (("\"rule_id\":", "\"long_id\":"),)),
    ("kube_bench", (("\"node_type\":", "\"test_number\":"),)),
)


def detect_appsec_format(payload: bytes, filename: str = "") -> str | None:
    name = (filename or "").lower()
    for key in sorted(APPSEC_PARSERS, key=len, reverse=True):
        if name.startswith(key) or f"-{key}" in name or f"_{key}" in name:
            return key
    window = payload[:200_000].decode("utf-8", errors="replace")
    for parser_name, signatures in _APPSEC_MARKERS:
        for signature in signatures:
            if all(marker in window for marker in signature):
                return parser_name
    return None
