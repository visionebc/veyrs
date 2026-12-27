"""Parsers for the application-security toolchain, and the promise
that adding them moved no existing scanner's identity.

Pure parser tests (no database): each format against a fixture written from
the tool's documented output, format detection, and the refusal of a file
that is some other tool's report.
"""
from __future__ import annotations

import json
import uuid

import pytest

from extended_support import fixture
from veyrs.services import appsec, dedupe, secret_mask
from veyrs.services.importers import ParserError, detect_format, get_parser
from veyrs.services.importers.parsers_appsec import parse_purl


def parse(name: str, payload: bytes) -> list:
    return [r.normalise() for r in get_parser(name)(payload)]


# ---------------------------------------------------------------------------
# SonarQube
# ---------------------------------------------------------------------------
def test_sonarqube_issues_keep_security_and_skip_quality_and_resolved():
    records = parse("sonarqube", fixture("sonarqube_issues.json"))
    assert [r.unique_id for r in records] == ["AYx-issue-0001", "AYx-issue-0002"]
    sqli, creds = records
    assert sqli.title.startswith("Database queries should not be vulnerable")
    assert sqli.severity == "high"            # the SECURITY impact, not BLOCKER
    assert sqli.cwe == "CWE-89" and sqli.owasp == ["owaspTop10-2021:a3"]
    assert sqli.file_path == "src/main/java/com/acme/UserDao.java" and sqli.line == 42
    assert sqli.repository == "acme-web" and sqli.branch == "main"
    assert creds.severity == "high"           # legacy CRITICAL
    assert creds.file_path == "src/main/resources/application.properties"
    assert creds.cwe == "CWE-798"


def test_sonarqube_hotspots():
    records = parse("sonarqube", fixture("sonarqube_hotspots.json"))
    assert len(records) == 1                  # the SAFE one is a decision already made
    hotspot = records[0]
    assert hotspot.unique_id == "AYx-hotspot-0001" and hotspot.severity == "medium"
    assert hotspot.evidence["security_category"] == "weak-cryptography"
    assert hotspot.file_path == "src/main/java/com/acme/Crypto.java" and hotspot.line == 18


# ---------------------------------------------------------------------------
# TruffleHog
# ---------------------------------------------------------------------------
def test_trufflehog_masks_the_secret_at_parse_time():
    payload = fixture("trufflehog.jsonl")
    records = parse("trufflehog", payload)
    assert len(records) == 2                  # the log line is not a result
    git, fs = records
    assert git.title == "Exposed secret: URI" and git.severity == "high"
    assert fs.severity == "critical" and "verified" in fs.title
    assert git.file_path == "config/settings.py" and git.line == 12
    assert git.repository == "https://git.example.com/acme/web.git"
    assert git.commit_sha.startswith("0a1b2c3d")
    secret = git.evidence["secret"]
    assert secret["fingerprint"] == secret_mask.fingerprint("synthetic-fixture-credential-0001")
    assert git.unique_id == secret["fingerprint"]
    assert secret["preview"] == "synt…01"
    blob = json.dumps([{"evidence": r.evidence, "raw": r.raw, "title": r.title,
                        "description": r.description} for r in records])
    for leaked in ("synthetic-fixture-credential", "synthetic-fixture-****", "secret_hint"):
        assert leaked not in blob
    assert "rotation_guide" in blob           # allowlisted descriptive extra data


def test_trufflehog_refuses_a_non_trufflehog_stream():
    with pytest.raises(ParserError):
        parse("trufflehog", b'{"level":"info","msg":"nothing"}\n')


# ---------------------------------------------------------------------------
# ZAP: XML and JSON read into identical records
# ---------------------------------------------------------------------------
def _shape(records):
    return [(r.title, r.plugin_id, r.severity, r.cwe, r.url, r.hostname, r.fqdn, r.port,
             r.protocol, r.method, r.params, r.description, r.solution,
             [e.get("url") for e in r.endpoints]) for r in records]


def test_zap_xml_matches_the_json_report():
    xml = parse("zap", fixture("zap_report.xml"))
    js = parse("zap", fixture("zap_report.json"))
    assert len(xml) == 2
    assert _shape(xml) == _shape(js)
    csp, sqli = xml
    assert csp.cwe == "CWE-693" and csp.severity == "medium"
    assert csp.description == "Content Security Policy (CSP) is an added layer of security."
    assert [e["url"] for e in csp.endpoints] == ["https://app.example.com/account"]
    assert sqli.severity == "high" and sqli.params == "q"
    assert detect_format(fixture("zap_report.xml"), "report.xml") == "zap"


def test_zap_xml_refuses_entities_and_other_roots():
    with pytest.raises(ParserError):
        parse("zap", b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "x">]><OWASPZAPReport/>')
    with pytest.raises(ParserError):
        parse("zap", b"<nmaprun></nmaprun>")


# ---------------------------------------------------------------------------
# Dependency-Track, Dependency-Check
# ---------------------------------------------------------------------------
def test_dependency_track_fpf_skips_suppressed():
    records = parse("dependency_track", fixture("dependency_track_fpf.json"))
    assert len(records) == 2
    jackson, lodash = records
    assert jackson.cve_ids == ["CVE-2019-12384"] and jackson.cwe == "CWE-502"
    assert jackson.component_name == "com.fasterxml.jackson.core/jackson-databind"
    assert jackson.component_version == "2.9.8" and jackson.cvss_score == 5.9
    assert jackson.file_path == "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8"
    assert jackson.evidence["project"] == "acme-web"
    assert lodash.plugin_id == "GHSA-p6mc-m468-83gw" and lodash.cve_ids == ["CVE-2020-8203"]
    assert lodash.severity == "high"


def test_dependency_track_findings_api_array():
    records = parse("dependency_track", fixture("dependency_track_findings.json"))
    assert [r.component_name for r in records] == ["lodash"]


def test_dependency_check():
    records = parse("dependency_check", fixture("dependency_check.json"))
    assert len(records) == 1
    log4j = records[0]
    assert log4j.cve_ids == ["CVE-2021-44228"] and log4j.severity == "critical"
    assert log4j.cvss_score == 10.0 and log4j.cwe == "CWE-20"
    assert log4j.component_name == "org.apache.logging.log4j/log4j-core"
    assert log4j.component_version == "2.14.1"


def test_purl_parsing():
    assert parse_purl("pkg:npm/%40acme/ui@1.2.3?repository_url=x") == {
        "type": "npm", "namespace": "@acme", "name": "ui", "version": "1.2.3",
        "qualifiers": "repository_url=x"}
    assert parse_purl("not-a-purl") == {}


# ---------------------------------------------------------------------------
# tfsec, kube-bench
# ---------------------------------------------------------------------------
def test_tfsec_reports_failures_only():
    records = parse("tfsec", fixture("tfsec.json"))
    assert len(records) == 1
    rec = records[0]
    assert rec.plugin_id == "aws-s3-block-public-acls" and rec.severity == "high"
    assert rec.file_path == "infra/s3.tf" and rec.line == 1
    assert rec.evidence["resource"] == "aws_s3_bucket.assets"


def test_kube_bench_fail_and_warn_only():
    records = parse("kube_bench", fixture("kube_bench.json"))
    assert [r.unique_id for r in records] == ["master:1.2.1", "master:1.2.6", "node:4.2.1"]
    assert {r.severity for r in records} == {"low", "medium"}
    assert all(r.asset_key is None for r in records)   # needs target_asset
    bare = parse("kube_bench", json.dumps(json.loads(fixture("kube_bench.json"))["Controls"]).encode())
    assert len(bare) == 3


# ---------------------------------------------------------------------------
# Trivy Kubernetes
# ---------------------------------------------------------------------------
def test_trivy_k8s_cluster_is_the_asset_workload_is_the_location():
    records = parse("trivy_k8s", fixture("trivy_k8s.json"))
    assert {r.hostname for r in records} == {"prod-cluster"}
    assert all(r.host_is_artifact for r in records)
    vulns = [r for r in records if r.plugin_id == "CVE-2023-4911"]
    assert sorted(r.file_path for r in vulns) == ["billing/Deployment/api", "shop/Deployment/web"]
    misconfig = next(r for r in records if r.plugin_id == "KSV017")
    assert misconfig.file_path == "shop/Deployment/web" and misconfig.line == 30
    secret = next(r for r in records if r.plugin_id == "generic-api-key")
    assert secret.evidence["secret"]["fingerprint"].startswith("loc:")
    assert "****" not in json.dumps(secret.raw)
    legacy = parse("trivy_k8s", fixture("trivy_k8s_legacy.json"))
    assert {r.file_path for r in legacy} == {"default/Pod/nginx"} and len(legacy) == 2


def test_trivy_k8s_detected_before_plain_trivy():
    assert detect_format(fixture("trivy_k8s.json"), "") == "trivy_k8s"
    assert detect_format(fixture("trivy_k8s.json"), "trivy_k8s-report.json") == "trivy_k8s"
    plain = json.dumps({"ArtifactName": "img:1", "Results": [{"Target": "img",
                        "Vulnerabilities": []}]}).encode()
    assert detect_format(plain, "trivy-report.json") == "trivy"


# ---------------------------------------------------------------------------
# Prowler: cloud context added to evidence, identity unchanged
# ---------------------------------------------------------------------------
def test_prowler_ocsf_and_native_carry_cloud_context():
    ocsf = parse("prowler", fixture("prowler_ocsf.json"))
    assert len(ocsf) == 1                     # PASS rows are not findings
    rec = ocsf[0]
    assert rec.hostname == "arn:aws:s3:::acme-assets" and rec.plugin_id == "s3_bucket_public_access"
    assert rec.unique_id == "s3_bucket_public_access:arn:aws:s3:::acme-assets"
    ev = rec.evidence
    assert (ev["provider"], ev["resource_type"], ev["resource_name"], ev["account"],
            ev["resource_region"], ev["account_name"]) == (
        "aws", "AwsS3Bucket", "acme-assets", "111122223333", "eu-west-1", "acme-prod")
    native = parse("prowler", fixture("prowler_native.json"))[0]
    assert native.evidence["provider"] == "azure"
    assert native.evidence["resource_type"] == "Microsoft.Storage/storageAccounts"
    assert native.evidence["resource_name"] == "acmestore"
    assert native.evidence["resource_tags"] == {"env": "prod"}


# ---------------------------------------------------------------------------
# detection + wrong formats
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name,expected", [
    ("sonarqube_issues.json", "sonarqube"), ("sonarqube_hotspots.json", "sonarqube"),
    ("trufflehog.jsonl", "trufflehog"), ("dependency_track_fpf.json", "dependency_track"),
    ("dependency_check.json", "dependency_check"), ("tfsec.json", "tfsec"),
    ("kube_bench.json", "kube_bench"), ("trivy_k8s_legacy.json", "trivy_k8s"),
    ("zap_report.json", "zap"), ("prowler_ocsf.json", "prowler"),
])
def test_detection_by_content(name, expected):
    assert detect_format(fixture(name), "upload.dat") == expected


@pytest.mark.parametrize("parser", ["sonarqube", "trufflehog", "dependency_track",
                                    "dependency_check", "tfsec", "kube_bench", "trivy_k8s"])
def test_wrong_format_is_refused(parser):
    other = fixture("zap_report.json") if parser != "trufflehog" else b'{"site": []}'
    with pytest.raises(ParserError):
        parse(parser, other)


# ---------------------------------------------------------------------------
# taxonomy
# ---------------------------------------------------------------------------
def test_owasp_and_asvs_classification():
    assert appsec.classify("CWE-89") == {"cwe": "CWE-89", "owasp_top10_2021": ["A03:2021"],
                                         "asvs": ["V5"]}
    assert appsec.classify("cwe-918")["owasp_top10_2021"] == ["A10:2021"]
    assert appsec.classify("CWE-798")["asvs"] == ["V2"]
    assert appsec.normalize_owasp(["A03:2021 - Injection", "A1:2017 - Injection",
                                   "owaspTop10-2021:a7", "A10:2021"]) == [
        "A03:2021", "A07:2021", "A10:2021"]
    assert appsec.classify(None, vulnerable_component=True)["owasp_top10_2021"] == ["A06:2021"]
    every = [c for cwes in appsec.OWASP_2021_CWES.values() for c in cwes]
    assert len(every) == len(set(every))      # each CWE in exactly one category
    assert sum(map(len, appsec.OWASP_2021_CWES.values())) == 196


def test_codeowners_semantics():
    rules = []

    def rule(repo, pattern, team, pos):  # noqa: ANN001, ANN202
        obj = type("R", (), {})()
        obj.id, obj.repository, obj.path_pattern, obj.team_id, obj.position = (
            uuid.uuid4(), repo, pattern, team, pos)
        rules.append(obj)
        return obj

    web, api, docs = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    rule("*", "*", web, 0)
    rule("*", "/docs/", docs, 1)
    rule("acme/api", "*", api, 2)
    rule("acme/api", "src/legacy/**", None, 3)
    rule("acme/api", "*.md", docs, 4)
    assert appsec.resolve_owner(rules, "acme/web", "src/app.py")[0] == web
    assert appsec.resolve_owner(rules, "acme/web", "docs/guide/intro.md")[0] == docs
    assert appsec.resolve_owner(rules, "acme/web", "src/docs/x.py")[0] == web   # anchored
    assert appsec.resolve_owner(rules, "https://git.example.com/acme/api.git", "a/b.py")[0] == api
    assert appsec.resolve_owner(rules, "acme/api", "src/legacy/old.py")[0] is None
    assert appsec.resolve_owner(rules, "acme/api", "README.md")[0] == docs       # last wins
    assert appsec.path_matches("*.js", "web/static/app.js")
    assert not appsec.path_matches("/build/", "build")
    assert appsec.parse_codeowners("# c\n*.js @acme/web  # inline\n/docs/ @acme/docs @x\n"
                                   "path\\ with\\ space @a\n[Section]\n") == [
        ("*.js", ["@acme/web"]), ("/docs/", ["@acme/docs", "@x"]), ("path with space", ["@a"])]


# ---------------------------------------------------------------------------
# no existing identity moved
# ---------------------------------------------------------------------------
#: The registry as it stood before the application-security coverage. Changing any of these re-keys
#: every stored finding of that scanner; it needs a migration, not an edit.
PRE_0018_REGISTRY = {
    "nessus": ("legacy", ()), "qualys": ("legacy", ()), "greenbone": ("legacy", ()),
    "csv": ("legacy", ()), "json": ("legacy", ()),
    "zap": ("hash_code", ("title", "cwe", "asset")),
    "burp": ("unique_id_or_hash_code", ("title", "cwe", "asset")),
    "nuclei": ("unique_id_or_hash_code", ("plugin_id", "endpoint", "severity")),
    "nikto": ("hash_code", ("title", "endpoint")),
    "semgrep": ("unique_id_or_hash_code", ("plugin_id", "file_path", "line", "asset")),
    "bandit": ("hash_code", ("plugin_id", "file_path", "line", "asset")),
    "gitleaks": ("hash_code", ("title", "file_path", "line", "asset")),
    "checkov": ("hash_code", ("plugin_id", "file_path", "asset")),
    "sarif": ("unique_id_or_hash_code", ("plugin_id", "file_path", "line", "asset")),
    "codeql": ("unique_id_or_hash_code", ("plugin_id", "file_path", "line", "asset")),
    "trivy": ("hash_code", ("cve", "component_name", "component_version", "asset")),
    "grype": ("hash_code", ("cve", "component_name", "component_version", "asset")),
    "snyk": ("unique_id_or_hash_code", ("cve", "component_name", "component_version", "asset")),
    "dependabot": ("hash_code", ("cve", "component_name", "asset")),
    "npm_audit": ("hash_code", ("cve", "component_name", "asset")),
    "pip_audit": ("hash_code", ("cve", "component_name", "asset")),
    "prowler": ("hash_code", ("plugin_id", "asset", "title")),
    "aws_security_hub": ("unique_id_or_hash_code", ("plugin_id", "asset")),
}


def test_pre_existing_dedupe_registry_is_unchanged():
    for scanner, (algorithm, fields) in PRE_0018_REGISTRY.items():
        config = dedupe.SCANNER_REGISTRY[scanner]
        assert (config.algorithm, config.fields, config.scope) == (algorithm, fields,
                                                                   "organization"), scanner
    for scanner in ("sonarqube", "trufflehog", "dependency_track", "dependency_check",
                    "tfsec", "kube_bench", "trivy_k8s"):
        assert scanner in dedupe.SCANNER_REGISTRY, scanner


def _keys(scanner: str, records) -> list[str]:  # noqa: ANN001
    org, asset = uuid.UUID(int=1), uuid.UUID(int=2)
    config = dedupe.config_for(scanner)
    return [dedupe.resolve_identity(r, config=config, organization_id=org, asset_id=asset,
                                    vuln_ref=r.plugin_id or "x", scanner=scanner,
                                    cve=(r.cve_ids or [""])[0]).dedupe_key for r in records]


#: The identity fields the pre-0018 parsers produced for these inputs, pinned
#: literally (evidence and the new context fields may change; these may not).
def test_existing_parsers_produce_the_same_identity_fields():
    trivy = json.dumps({"ArtifactName": "img:1", "Results": [
        {"Target": "img (debian)", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2023-0001", "PkgName": "libx", "InstalledVersion": "1.0",
             "PkgPath": "usr/lib/libx"}],
         "Misconfigurations": [{"ID": "DS002", "Title": "root", "CauseMetadata": {"StartLine": 3}}],
         "Secrets": [{"RuleID": "aws-key", "StartLine": 7, "Match": "****"}]}]}).encode()
    recs = parse("trivy", trivy)
    assert [(r.hostname, r.plugin_id, r.unique_id, r.file_path, r.line, r.component_name,
             r.component_version, r.title) for r in recs] == [
        ("img:1", "CVE-2023-0001", None, "usr/lib/libx", None, "libx", "1.0", "CVE-2023-0001"),
        ("img:1", "DS002", "DS002:img (debian):3", "img (debian)", 3, None, None, "root"),
        ("img:1", "aws-key", None, "img (debian)", 7, None, None, "Exposed secret: aws-key")]
    gitleaks = json.dumps([{"RuleID": "generic", "Description": "Generic", "File": "a.env",
                            "StartLine": 2, "Secret": "s" * 20, "Fingerprint": "a.env:generic:2"}]
                          ).encode()
    gl = parse("gitleaks", gitleaks)[0]
    assert (gl.title, gl.file_path, gl.line, gl.unique_id) == (
        "Exposed secret: Generic", "a.env", 2, "a.env:generic:2")
    assert "s" * 20 not in json.dumps({"e": gl.evidence, "r": gl.raw})
    zap_json = parse("zap", fixture("zap_report.json"))
    assert _keys("zap", zap_json) == _keys("zap", parse("zap", fixture("zap_report.xml")))
