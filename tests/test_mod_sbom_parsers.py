"""SBOM module: document readers, validation, licenses, purls and OSV range evaluation (no API)."""
from __future__ import annotations

import json

import pytest

from extended_support import fixture
from veyrs.features.sbom import licenses, osv, parsers, purl
from veyrs.features.sbom.parsers import SbomError
from veyrs.features.sbom.service import _graph

FORMATS = {
    "cyclonedx-1.4.json": ("cyclonedx-json", "1.4"),
    "cyclonedx-1.5.json": ("cyclonedx-json", "1.5"),
    "cyclonedx-1.6.json": ("cyclonedx-json", "1.6"),
    "cyclonedx-1.5.xml": ("cyclonedx-xml", "1.5"),
    "spdx-2.2.json": ("spdx-json", "SPDX-2.2"),
    "spdx-2.3.json": ("spdx-json", "SPDX-2.3"),
    "spdx-2.3.spdx": ("spdx-tag", "SPDX-2.3"),
}


def _by_name(parsed):  # noqa: ANN001, ANN202
    return {c["name"]: c for c in parsed.components}


@pytest.mark.parametrize("name", sorted(FORMATS))
def test_every_format_reads_the_same_inventory(name):
    payload = fixture(f"sbom/{name}")
    fmt, spec = FORMATS[name]
    assert parsers.detect(payload) == fmt
    parsed = parsers.parse(payload)
    assert (parsed.format, parsed.spec_version) == (fmt, spec)
    comps = _by_name(parsed)
    assert set(comps) == {"shop-web", "express", "qs", "lodash", "internal-utils", "netlib", "requests",
                          "log4j-core"}
    assert comps["shop-web"]["is_root"] and parsed.root_ref == comps["shop-web"]["bom_ref"]
    assert comps["express"]["purl"] == "pkg:npm/express@4.17.1"
    assert comps["log4j-core"]["cpe"].startswith("cpe:2.3:a:apache:log4j:2.14.1")
    assert comps["lodash"]["license"] == "MIT OR GPL-3.0-only"
    assert comps["express"]["supplier"] == "Example Supplier"
    assert comps["express"]["hashes"] == [{"alg": "SHA-256", "content": "aa" * 32}]
    assert comps["internal-utils"]["license"] == "LicenseRef-Proprietary"
    # Dependency graph: 6 direct from the root + express -> qs (SPDX states it in reverse form).
    refs = {c["bom_ref"]: c["name"] for c in parsed.components}
    edges = {(refs[p], refs[c]) for p, c in parsed.dependencies}
    assert ("express", "qs") in edges and ("shop-web", "express") in edges and len(edges) == 7
    depth, direct = _graph(parsed)
    by = {refs[r]: d for r, d in depth.items()}
    assert by["shop-web"] == 0 and by["express"] == 1 and by["qs"] == 2
    assert {refs[r] for r in direct} == {"express", "lodash", "internal-utils", "netlib", "requests", "log4j-core"}
    assert parsed.metadata["tools"] and parsed.metadata["timestamp"]


def test_validation_collects_every_error():
    doc = json.loads(fixture("sbom/cyclonedx-1.5.json"))
    doc["specVersion"] = "1.2"
    doc["components"].append({"type": "library", "bom-ref": "pkg:npm/qs@6.5.2", "name": "qs"})
    doc["components"].append({"type": "library", "bom-ref": "x"})
    with pytest.raises(SbomError) as exc:
        parsers.parse(json.dumps(doc).encode())
    text = " | ".join(exc.value.errors)
    assert "unsupported CycloneDX specVersion '1.2'" in text
    assert "duplicate component reference 'pkg:npm/qs@6.5.2'" in text
    assert "has no name" in text


def test_dangling_dependencies_are_warnings_not_errors():
    doc = json.loads(fixture("sbom/cyclonedx-1.5.json"))
    doc["dependencies"].append({"ref": "app", "dependsOn": ["pkg:npm/ghost@1.0.0"]})
    parsed = parsers.parse(json.dumps(doc).encode())
    assert any("ghost" in w for w in parsed.warnings)
    assert all("ghost" not in c for _, c in parsed.dependencies)


def test_spdx_validation_and_wrong_formats():
    doc = json.loads(fixture("sbom/spdx-2.3.json"))
    doc["spdxVersion"] = "SPDX-2.1"
    doc["SPDXID"] = "SPDXRef-X"
    doc["packages"].append({"name": "nameless-id"})
    with pytest.raises(SbomError) as exc:
        parsers.parse(json.dumps(doc).encode())
    assert len(exc.value.errors) == 3
    for bad in (b'{"hello": 1}', b"<html></html>", b"not an sbom", b'{"bomFormat": "CycloneDX", "specVersion": "1.5", '):
        with pytest.raises(SbomError):
            parsers.parse(bad)


def test_xml_entity_declarations_are_refused():
    payload = (b'<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
               b'<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components/></bom>')
    with pytest.raises(SbomError) as exc:
        parsers.parse(payload)
    assert "entity" in str(exc.value).lower()


def test_component_limit(monkeypatch):
    monkeypatch.setattr(parsers, "MAX_COMPONENTS", 3)
    with pytest.raises(SbomError) as exc:
        parsers.parse(fixture("sbom/cyclonedx-1.5.json"))
    assert "more than 3 components" in str(exc.value)


@pytest.mark.parametrize("expr,expected", [
    ("MIT", "permissive"), ("Apache-2.0 AND BSD-3-Clause", "permissive"),
    ("MIT OR GPL-3.0-only", "permissive"), ("MIT AND GPL-3.0-only", "strong_copyleft"),
    ("LGPL-2.1-or-later", "weak_copyleft"), ("GPL-2.0-only WITH Classpath-exception-2.0", "weak_copyleft"),
    ("AGPL-3.0-only", "network_copyleft"), ("(MIT OR AGPL-3.0-only) AND MPL-2.0", "weak_copyleft"),
    ("SSPL-1.0 OR LicenseRef-Custom", "network_copyleft"), ("LicenseRef-Custom", "unknown"),
    ("MIT AND LicenseRef-Custom", "unknown"), ("GPL-2.0+", "strong_copyleft"), (None, "unknown"),
    ("NOASSERTION", "unknown"), ("((MIT", "permissive"),
])
def test_license_classes(expr, expected):
    assert licenses.classify(expr) == expected


def test_license_policy_defaults_and_override():
    assert licenses.decide("network_copyleft", None) == "deny"
    assert licenses.decide("strong_copyleft", None) == "warn"
    assert licenses.decide("strong_copyleft", {"strong_copyleft": "deny"}) == "deny"
    assert licenses.known_id("The MIT License") == "MIT"


def test_purl_parsing_and_osv_names():
    p = purl.parse("pkg:npm/%40acme/internal-utils@99.0.0?repository_url=https://npm.example.com")
    assert (p.type, p.namespace, p.name, p.version) == ("npm", "@acme", "internal-utils", "99.0.0")
    assert p.qualifiers["repository_url"] == "https://npm.example.com"
    assert purl.package_name(p) == "@acme/internal-utils" and purl.ecosystem(p) == "npm"
    m = purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
    assert purl.package_name(m) == "org.apache.logging.log4j:log4j-core" and purl.ecosystem(m) == "Maven"
    assert purl.package_name(purl.parse("pkg:pypi/Django_REST.framework@3.0")) == "django-rest-framework"
    assert purl.package_name(purl.parse("pkg:golang/github.com/gin-gonic/gin@v1.9.0")) == "github.com/gin-gonic/gin"
    assert m.without_version() == "pkg:maven/org.apache.logging.log4j/log4j-core"
    assert purl.parse("not-a-purl") is None and purl.parse("pkg:npm") is None


def test_osv_range_evaluation():
    semver = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "6.5.0"}, {"fixed": "6.5.3"},
                                                       {"introduced": "6.7.0"}, {"fixed": "6.7.3"}]}]}
    assert osv.affects(semver, "6.5.2") and osv.affects(semver, "6.7.0")
    assert not osv.affects(semver, "6.5.3") and not osv.affects(semver, "6.6.0")
    assert not osv.affects(semver, "6.4.9") and not osv.affects(semver, None)
    assert osv.fixed_versions(semver) == ["6.5.3", "6.7.3"]
    zero = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}]}
    assert osv.affects(zero, "2.19.0") and not osv.affects(zero, "2.20.0")
    last = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"last_affected": "4.17.0"}]}]}
    assert osv.affects(last, "4.17.0") and not osv.affects(last, "4.17.1")
    assert osv.affects({"versions": ["1.0.0"]}, "1.0.0")
    git = {"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}
    assert not osv.affects(git, "1.0.0")


def test_osv_severity_derivation():
    assert osv.severity_of({"id": "MAL-1"})[0] == "critical"
    word, score, vector = osv.severity_of({"id": "X", "severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]})
    assert word == "critical" and score == 9.8 and vector.startswith("CVSS:3.1")
    assert osv.severity_of({"id": "X", "database_specific": {"severity": "MODERATE"}})[0] == "medium"
