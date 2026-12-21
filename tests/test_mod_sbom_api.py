"""SBOM module through the API: import, graph, matching, findings, diff, export, RBAC, isolation."""
from __future__ import annotations

import io
import json
import sys
import types
import uuid

import httpx
import pytest
from sqlalchemy import select

from extended_support import API, audit_actions, enable, fixture, make_asset, user_headers
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.sbom import osv, service as svc
from veyrs.features.sbom.models import SbomOsvAdvisory, SbomVersion
from veyrs.models import Finding
from veyrs.models.intelligence import Cve, CveCpeMatch

SB = f"{API}/sbom"


@pytest.fixture(autouse=True)
def _sbom():
    enable("sbom", True)
    with SessionLocal() as session:
        osv.import_osv(session, fixture("sbom/osv-advisories.jsonl"))
        if session.get(Cve, "CVE-2021-44228") is None:
            session.add(Cve(id="CVE-2021-44228", description="Log4Shell remote code execution",
                            cvss3_base_score=10.0, cvss3_severity="CRITICAL",
                            cvss3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"))
            session.flush()
            session.add(CveCpeMatch(cve_id="CVE-2021-44228", cpe23="cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                                    vulnerable=True, version_start_including="2.0.1",
                                    version_end_excluding="2.15.0"))
        session.commit()
    yield
    enable("sbom", False)


def _import(client, headers, name="cyclonedx-1.5.json", **form):  # noqa: ANN001, ANN003, ANN202
    data = {k: str(v) for k, v in form.items() if v is not None}
    return client.post(f"{SB}/import", headers=headers, data=data,
                       files={"file": (name, io.BytesIO(fixture(f"sbom/{name}")), "application/octet-stream")})


def _vulns(client, headers, version_id):  # noqa: ANN001, ANN202
    r = client.get(f"{SB}/versions/{version_id}/vulnerabilities", headers=headers)
    assert r.status_code == 200, r.text
    return {(v["component"]["name"], v["advisory_id"]): v for v in r.json()["items"]}


def _findings(org_id, asset_id):  # noqa: ANN001, ANN202
    with SessionLocal() as session:
        set_tenant(session, org_id)
        return session.execute(select(Finding).where(Finding.asset_id == asset_id,
                                                     Finding.scanner == "sbom")).scalars().all()


def test_import_every_format_through_the_api(client, admin_a):
    for name in ("cyclonedx-1.4.json", "cyclonedx-1.6.json", "cyclonedx-1.5.xml", "spdx-2.2.json",
                 "spdx-2.3.json", "spdx-2.3.spdx"):
        r = _import(client, admin_a, name, subject_name=f"app-{name}")
        assert r.status_code == 201, (name, r.text)
        v = r.json()["version"]
        assert v["component_count"] == 7 and v["dependency_count"] == 7 and v["version_no"] == 1
    again = _import(client, admin_a, "spdx-2.3.spdx", subject_name="app-spdx-2.3.spdx")
    assert again.status_code == 409


def test_invalid_document_answers_422_with_every_error(client, admin_a):
    doc = json.loads(fixture("sbom/cyclonedx-1.5.json"))
    doc["specVersion"] = "9.9"
    doc["components"][0].pop("name")
    r = client.post(f"{SB}/import", headers=admin_a,
                    files={"file": ("bad.json", io.BytesIO(json.dumps(doc).encode()), "application/json")})
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert detail["error"] == "sbom_invalid" and len(detail["errors"]) == 2


def test_graph_transitive_vulnerabilities_chains_malicious_and_nvd(client, admin_a):
    r = _import(client, admin_a, subject_name="shop-web")
    assert r.status_code == 201, r.text
    vid = r.json()["version"]["id"]
    comps = {c["name"]: c for c in client.get(f"{SB}/versions/{vid}/components", headers=admin_a).json()["items"]}
    assert comps["express"]["direct"] and not comps["qs"]["direct"] and comps["qs"]["depth"] == 2
    graph = client.get(f"{SB}/versions/{vid}/graph", headers=admin_a).json()
    assert len(graph["nodes"]) == 8 and len(graph["edges"]) == 7 and graph["root"] == "app"

    found = _vulns(client, admin_a, vid)
    assert set(found) == {("qs", "GHSA-hrpp-h998-j3pp"), ("lodash", "GHSA-35jh-r3h4-6jhm"),
                          ("netlib", "MAL-2026-0001"), ("requests", "PYSEC-2018-28"),
                          ("log4j-core", "CVE-2021-44228")}
    qs = found[("qs", "GHSA-hrpp-h998-j3pp")]
    assert qs["inherited"] and qs["chains"] == [["shop-web@1.0.0", "express@4.17.1", "qs@6.5.2"]]
    assert qs["fixed_versions"] == ["6.5.3"] and qs["severity"] == "high"
    mal = found[("netlib", "MAL-2026-0001")]
    assert mal["malicious"] and mal["severity"] == "critical"
    log4j = found[("log4j-core", "CVE-2021-44228")]
    assert log4j["source"] == "nvd" and log4j["cvss_score"] == 10.0
    # The withdrawn advisory and the last_affected one (4.17.0 < 4.17.1) do not match express.
    assert not any(k[0] == "express" for k in found)
    only_inherited = client.get(f"{SB}/versions/{vid}/vulnerabilities?inherited=true", headers=admin_a).json()
    assert {v["component"]["name"] for v in only_inherited["items"]} == {"qs"}
    vuln_comps = client.get(f"{SB}/versions/{vid}/components?vulnerable=true", headers=admin_a).json()
    assert vuln_comps["total"] == 5
    lic = client.get(f"{SB}/versions/{vid}/licenses", headers=admin_a).json()
    assert lic["classes"]["network_copyleft"] == 1 and lic["classes"]["unknown"] == 1
    assert {i["name"]: i["decision"] for i in lic["attention"]} == {"netlib": "deny", "internal-utils": "warn"}


def test_vulnerabilities_are_ordered_and_paged_by_the_database(client, admin_a):
    """AUD-04: worst first (malicious, severity, CVSS, name), with total/limit/offset."""
    r = _import(client, admin_a, subject_name="shop-paged")
    assert r.status_code == 201, r.text
    url = f"{SB}/versions/{r.json()['version']['id']}/vulnerabilities"
    full = client.get(url, headers=admin_a).json()
    assert full["total"] == len(full["items"]) == 5
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    keys = [(not x["malicious"], rank.get(x["severity"] or "", 4), -(x["cvss_score"] or 0),
             x["component"]["name"]) for x in full["items"]]
    assert keys == sorted(keys) and full["items"][0]["advisory_id"] == "MAL-2026-0001"
    page = client.get(f"{url}?limit=2&offset=1", headers=admin_a).json()
    assert page["total"] == 5
    assert [x["id"] for x in page["items"]] == [x["id"] for x in full["items"][1:3]]
    assert client.get(f"{url}?limit=0", headers=admin_a).status_code == 422
    # AUD-20: one version per upload, so the version list is paged too.
    versions = f"{SB}/subjects/{r.json()['version']['subject_id']}/versions"
    assert client.get(versions, headers=admin_a).json()["total"] == 1
    assert client.get(f"{versions}?offset=1", headers=admin_a).json() == {"total": 1, "items": []}


def test_findings_only_for_a_subject_deployed_on_an_asset(client, org_a, admin_a):
    unlinked = _import(client, admin_a, subject_name="no-asset")
    assert unlinked.status_code == 201
    assert unlinked.json()["match"]["findings"] is None
    asset_id = make_asset(org_a[0], f"web-{uuid.uuid4().hex[:6]}")
    r = _import(client, admin_a, "spdx-2.3.json", subject_name="deployed", asset_id=asset_id)
    assert r.status_code == 201, r.text
    assert r.json()["subject"]["asset"]["id"] == str(asset_id)
    rows = _findings(org_a[0], asset_id)
    by_plugin = {f.scanner_plugin_id: f for f in rows}
    assert {"GHSA-hrpp-h998-j3pp", "GHSA-35jh-r3h4-6jhm", "MAL-2026-0001", "PYSEC-2018-28",
            "license:network_copyleft"} <= set(by_plugin)
    assert by_plugin["MAL-2026-0001"].severity == "critical"
    assert "express@4.17.1" in by_plugin["GHSA-hrpp-h998-j3pp"].evidence["sbom"]["chains"][0]
    # Re-matching is idempotent: same findings updated, none created.
    vid = r.json()["version"]["id"]
    again = client.post(f"{SB}/versions/{vid}/rescan", headers=admin_a).json()
    assert again["match"]["findings"]["created"] == 0 and again["match"]["findings"]["updated"] >= 5
    assert len(_findings(org_a[0], asset_id)) == len(rows)


def test_dependency_confusion_and_registry_check(client, org_a, admin_a, monkeypatch):
    put = client.put(f"{SB}/settings", headers=admin_a, json={
        "internal_namespaces": [{"ecosystem": "npm", "pattern": "@acme/*"}], "registry_check": True})
    assert put.status_code == 200, put.text
    asset_id = make_asset(org_a[0], f"api-{uuid.uuid4().hex[:6]}")
    r = _import(client, admin_a, subject_name="confused", asset_id=asset_id)
    vid = r.json()["version"]["id"]
    monkeypatch.setattr("veyrs.services.net_guard.check_url", lambda *a, **k: None)
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={"name": "@acme/internal-utils"})

    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        version = session.get(SbomVersion, uuid.UUID(vid))
        svc.match_version(session, org_a[0], version, transport=httpx.MockTransport(handler))
        session.commit()
    assert seen == ["https://registry.npmjs.org/@acme%2Finternal-utils"]
    items = client.get(f"{SB}/versions/{vid}/confusion", headers=admin_a).json()["items"]
    assert len(items) == 1 and items[0]["package_name"] == "@acme/internal-utils"
    assert set(items[0]["indicators"]) == {"internal_name", "no_private_repository", "high_version",
                                           "public_registry"}
    conf = [f for f in _findings(org_a[0], asset_id) if f.scanner_plugin_id == "dependency-confusion"]
    assert len(conf) == 1 and conf[0].severity == "high"


def test_registry_check_is_off_by_default(client, admin_a, monkeypatch):
    client.put(f"{SB}/settings", headers=admin_a, json={"internal_namespaces": [{"pattern": "@acme/*"}]})

    def boom(*a, **k):  # noqa: ANN002, ANN003, ANN202
        raise AssertionError("no outbound call may happen while registry_check is off")

    monkeypatch.setattr("veyrs.features.sbom.registry.exists_publicly", boom)
    monkeypatch.setattr("veyrs.features.sbom.osv.query_online", boom)
    r = _import(client, admin_a, subject_name="offline")
    items = client.get(f"{SB}/versions/{r.json()['version']['id']}/confusion", headers=admin_a).json()["items"]
    assert "public_registry" not in items[0]["indicators"] and "high_version" in items[0]["indicators"]


def _drop_online_advisories() -> None:
    with SessionLocal() as session:
        for row in session.execute(select(SbomOsvAdvisory).where(
                SbomOsvAdvisory.id.like("GHSA-online-%"))).scalars():
            session.delete(row)
        session.commit()


@pytest.fixture()
def _online_cleanup():
    _drop_online_advisories()     # the OSV store is installation-wide: leave nothing behind
    yield
    _drop_online_advisories()


def test_osv_online_querybatch_fills_the_local_store(client, org_a, admin_a, monkeypatch, _online_cleanup):
    monkeypatch.setattr("veyrs.services.net_guard.check_url", lambda *a, **k: None)
    adv_id = f"GHSA-online-{uuid.uuid4().hex[:6]}"
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/v1/querybatch":
            body = json.loads(request.content)
            assert {"package": {"purl": "pkg:npm/axios@1.6.0"}} in body["queries"]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": adv_id, "modified": "2026-03-01T00:00:00Z"}]} if q["package"].get("purl") ==
                "pkg:npm/axios@1.6.0" else {} for q in body["queries"]]})
        assert request.url.path == f"/v1/vulns/{adv_id}"
        return httpx.Response(200, json={"id": adv_id, "modified": "2026-03-01T00:00:00Z", "summary": "axios SSRF",
                                         "database_specific": {"severity": "MODERATE"},
                                         "affected": [{"package": {"ecosystem": "npm", "name": "axios"},
                                                       "ranges": [{"type": "SEMVER", "events": [
                                                           {"introduced": "1.0.0"}, {"fixed": "1.6.1"}]}]}]})

    r = _import(client, admin_a, "cyclonedx-1.5-v2.json", subject_name="online")
    vid = r.json()["version"]["id"]
    assert not any(v[0] == "axios" for v in _vulns(client, admin_a, vid))
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        settings = {**svc.get_settings(session, org_a[0]), "osv_online": True}
        result = svc.match_version(session, org_a[0], session.get(SbomVersion, uuid.UUID(vid)),
                                   settings=settings, transport=httpx.MockTransport(handler))
        session.commit()
        assert result["online"]["fetched"] == 1
        assert session.get(SbomOsvAdvisory, adv_id).origin == "online"
    assert ("POST", "/v1/querybatch") in calls
    assert _vulns(client, admin_a, vid)[("axios", adv_id)]["severity"] == "medium"


def test_intel_seam_answers_when_present(client, admin_a, monkeypatch):
    fake = types.ModuleType("veyrs.features.intel_plus.service")
    asked = []

    covered = {"npm:qs": []}

    def osv_lookup(session, packages):  # noqa: ANN001, ANN202
        asked.extend(packages)
        return {"npm:axios": [{"id": "INTEL-1", "summary": "from intel", "aliases": ["CVE-2099-0001"],
                               "affected": [{"package": {"ecosystem": "npm", "name": "axios"},
                                             "versions": ["1.6.0"]}]}], **covered}

    fake.osv_lookup = osv_lookup
    pkg = types.ModuleType("veyrs.features.intel_plus")
    pkg.service = fake
    monkeypatch.setitem(sys.modules, "veyrs.features.intel_plus", pkg)
    monkeypatch.setitem(sys.modules, "veyrs.features.intel_plus.service", fake)
    monkeypatch.setattr(osv, "modules", types.SimpleNamespace(is_enabled=lambda key: key == "intel_plus"))
    r = _import(client, admin_a, "cyclonedx-1.5-v2.json", subject_name="via-intel")
    found = _vulns(client, admin_a, r.json()["version"]["id"])
    assert ("axios", "INTEL-1") in found and found[("axios", "INTEL-1")]["source"] == "intel"
    assert {"ecosystem": "npm", "name": "axios"} in asked
    # A key in intel's answer is intel's verdict (here: qs covered, no advisory), so
    # the local qs advisory is not consulted for it (0.46 integration: per package).
    assert ("qs", "GHSA-hrpp-h998-j3pp") not in found
    # A package intel does not answer for (its OSV source does not cover the
    # ecosystem) falls through to the local store.
    covered.clear()
    r = _import(client, admin_a, "cyclonedx-1.5-v2.json", subject_name="via-intel-partial")
    found = _vulns(client, admin_a, r.json()["version"]["id"])
    assert ("axios", "INTEL-1") in found and ("qs", "GHSA-hrpp-h998-j3pp") in found


def test_intel_seam_absent_falls_back_to_local(client, admin_a):
    r = _import(client, admin_a, subject_name="local-only")
    assert ("qs", "GHSA-hrpp-h998-j3pp") in _vulns(client, admin_a, r.json()["version"]["id"])


def test_versions_history_and_diff(client, admin_a):
    v1 = _import(client, admin_a, subject_name="history").json()
    sid = v1["subject"]["id"]
    v2 = _import(client, admin_a, "cyclonedx-1.5-v2.json", subject_id=sid).json()
    assert v2["version"]["version_no"] == 2 and v2["subject"]["latest"]["id"] == v2["version"]["id"]
    hist = client.get(f"{SB}/subjects/{sid}/versions", headers=admin_a).json()["items"]
    assert [h["version_no"] for h in hist] == [2, 1]
    d = client.get(f"{SB}/diff?from={v1['version']['id']}&to={v2['version']['id']}", headers=admin_a).json()
    assert [a["name"] for a in d["added"]] == ["axios"]
    assert [r["name"] for r in d["removed"]] == ["lodash"]
    assert d["upgraded"] == [{"name": "express", "group": None, "purl": "pkg:npm/express@4.18.2",
                              "from": "4.17.1", "to": "4.18.2"}]
    assert d["downgraded"] == [] and d["unchanged"] == 5
    back = client.get(f"{SB}/diff?from={v2['version']['id']}&to={v1['version']['id']}", headers=admin_a).json()
    assert back["downgraded"][0]["to"] == "4.17.1"
    other = _import(client, admin_a, subject_name="other-subject").json()
    assert client.get(f"{SB}/diff?from={v1['version']['id']}&to={other['version']['id']}",
                      headers=admin_a).status_code == 422


def test_export_round_trip(client, admin_a):
    v = _import(client, admin_a, "spdx-2.3.spdx", subject_name="exported").json()["version"]
    r = client.get(f"{SB}/versions/{v['id']}/export", headers=admin_a)
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    doc = r.json()
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5"
    assert doc["metadata"]["component"]["name"] == "shop-web"
    back = client.post(f"{SB}/import", headers=admin_a, data={"subject_name": "re-imported"},
                       files={"file": ("x.cdx.json", io.BytesIO(r.content), "application/json")})
    assert back.status_code == 201, back.text
    b = back.json()["version"]

    def inventory(version_id):  # noqa: ANN001, ANN202
        items = client.get(f"{SB}/versions/{version_id}/components", headers=admin_a).json()["items"]
        return sorted((c["name"], c["version"], c["purl"], c["license"], c["direct"], json.dumps(c["hashes"]))
                      for c in items)

    assert inventory(v["id"]) == inventory(b["id"])
    assert b["dependency_count"] == v["dependency_count"]


def test_subject_crud_link_and_audit(client, org_a, admin_a):
    asset_id = make_asset(org_a[0], f"svc-{uuid.uuid4().hex[:6]}")
    r = client.post(f"{SB}/subjects", headers=admin_a, json={"name": "billing", "application": "Billing"})
    assert r.status_code == 201
    sid = r.json()["id"]
    assert client.post(f"{SB}/subjects", headers=admin_a, json={"name": "billing"}).status_code == 409
    p = client.patch(f"{SB}/subjects/{sid}", headers=admin_a, json={"asset_id": str(asset_id)})
    assert p.status_code == 200 and p.json()["asset"]["id"] == str(asset_id)
    bad = client.patch(f"{SB}/subjects/{sid}", headers=admin_a, json={"asset_id": str(uuid.uuid4())})
    assert bad.status_code == 422
    v = _import(client, admin_a, subject_id=sid).json()["version"]
    assert _findings(org_a[0], asset_id)
    assert client.delete(f"{SB}/versions/{v['id']}", headers=admin_a).status_code == 204
    assert client.delete(f"{SB}/subjects/{sid}", headers=admin_a).status_code == 204
    assert client.get(f"{SB}/subjects/{sid}", headers=admin_a).status_code == 404
    acts = set(audit_actions(org_a[0], "sbom."))
    assert {"sbom.subject.create", "sbom.subject.update", "sbom.import", "sbom.version.delete",
            "sbom.subject.delete"} <= acts


def test_settings_validation_and_audit(client, org_a, admin_a):
    assert client.get(f"{SB}/settings", headers=admin_a).json()["values"]["osv_online"] is False
    assert client.put(f"{SB}/settings", headers=admin_a,
                      json={"license_policy": {"strong_copyleft": "maybe"}}).status_code == 422
    assert client.put(f"{SB}/settings", headers=admin_a,
                      json={"license_policy": {"bogus": "deny"}}).status_code == 422
    ok = client.put(f"{SB}/settings", headers=admin_a, json={"license_policy": {"strong_copyleft": "deny"}})
    assert ok.status_code == 200 and ok.json()["values"]["license_policy"]["strong_copyleft"] == "deny"
    assert ok.json()["values"]["license_policy"]["network_copyleft"] == "deny"
    assert "sbom.settings.update" in audit_actions(org_a[0], "sbom.")


def test_permissions(client, org_a, admin_a):
    slug = org_a[1]
    engineer = user_headers(client, admin_a, slug, ["security-engineer"])
    readonly = user_headers(client, admin_a, slug, ["read-only"])
    assert client.get(f"{SB}/subjects", headers=readonly).status_code == 403
    assert _import(client, readonly, subject_name="nope").status_code == 403
    r = _import(client, engineer, subject_name="eng")
    assert r.status_code == 201
    sid = r.json()["subject"]["id"]
    assert client.get(f"{SB}/subjects", headers=engineer).status_code == 200
    assert client.put(f"{SB}/settings", headers=engineer, json={"osv_online": True}).status_code == 403
    assert client.delete(f"{SB}/subjects/{sid}", headers=engineer).status_code == 403


def test_tenant_isolation(client, org_a, org_b, admin_a, admin_b):
    a = _import(client, admin_a, subject_name="tenant-a-app").json()
    sid, vid = a["subject"]["id"], a["version"]["id"]
    assert client.get(f"{SB}/subjects", headers=admin_b).json()["total"] == 0
    for path in (f"/subjects/{sid}", f"/subjects/{sid}/versions", f"/versions/{vid}",
                 f"/versions/{vid}/components", f"/versions/{vid}/vulnerabilities", f"/versions/{vid}/export",
                 f"/versions/{vid}/graph"):
        assert client.get(SB + path, headers=admin_b).status_code == 404, path
    assert client.patch(f"{SB}/subjects/{sid}", headers=admin_b, json={"name": "x"}).status_code == 404
    assert client.delete(f"{SB}/subjects/{sid}", headers=admin_b).status_code == 404
    assert client.post(f"{SB}/versions/{vid}/rescan", headers=admin_b).status_code == 404
    # org_b cannot link its subject to org_a's asset.
    asset_a = make_asset(org_a[0], f"a-only-{uuid.uuid4().hex[:6]}")
    assert _import(client, admin_b, subject_name="b", asset_id=asset_a).status_code == 422
    # Same document in org_b is a new subject, version 1 (no cross-tenant duplicate check).
    b = _import(client, admin_b, subject_name="tenant-a-app")
    assert b.status_code == 201 and b.json()["version"]["version_no"] == 1


def test_module_off_answers_404(client, admin_a):
    enable("sbom", False)
    assert client.get(f"{SB}/subjects", headers=admin_a).status_code == 404
    assert client.get(f"{SB}/subjects", headers=admin_a).json()["detail"] == "module_disabled"
    enable("sbom", True)
    assert client.get(f"{SB}/subjects", headers=admin_a).status_code == 200


def test_rematch_job_runs_every_tenant(client, admin_a, admin_b):
    from veyrs.features.sbom import jobs

    _import(client, admin_a, subject_name="job-a")
    _import(client, admin_b, subject_name="job-b")
    out = jobs.rematch()
    assert "re-matched" in out and "0 failed" in out
