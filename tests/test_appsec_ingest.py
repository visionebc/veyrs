"""Application-security coverage through the unified ingest: OWASP/ASVS/CWE annotation, repository
context, code-ownership routing, the code-owner API, and secret masking."""
from __future__ import annotations

import io
import json
import logging
import uuid

from sqlalchemy import select, text

from extended_support import API, audit_actions, fixture, make_asset, user_headers
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Finding, ImportRun, Team

IMPORTS = f"{API}/integrations/imports"
OWNERS = f"{API}/policies/code-owners"


def _semgrep(*paths: str) -> bytes:
    return json.dumps({"results": [{
        "check_id": "python.lang.security.audit.formatted-sql-query",
        "path": path, "start": {"line": 10 + i}, "end": {"line": 10 + i},
        "extra": {"message": "Possible SQL injection.", "severity": "ERROR",
                  "metadata": {"cwe": ["CWE-89: Improper Neutralization of Special Elements"],
                               "owasp": ["A03:2021 - Injection", "A1:2017 - Injection"],
                               "confidence": "HIGH"}},
    } for i, path in enumerate(paths)], "errors": []}).encode()


def _import(client, headers, payload: bytes, filename: str, **data):  # noqa: ANN001, ANN003
    r = client.post(IMPORTS, headers=headers,
                    files={"file": (filename, io.BytesIO(payload), "application/json")},
                    data={k: str(v) for k, v in data.items()})
    assert r.status_code == 201, r.text
    return r.json()


def _findings(org_id) -> list[Finding]:  # noqa: ANN001
    with SessionLocal() as session:
        set_tenant(session, org_id)
        rows = session.execute(select(Finding).where(Finding.organization_id == org_id)
                               .order_by(Finding.created_at)).scalars().all()
        session.expunge_all()
        return rows


def _team(org_id, slug: str) -> uuid.UUID:  # noqa: ANN001
    with SessionLocal() as session:
        set_tenant(session, org_id)
        team = Team(organization_id=org_id, name=slug.title(), slug=slug)
        session.add(team)
        session.commit()
        return team.id


# ---------------------------------------------------------------------------
# annotation
# ---------------------------------------------------------------------------
def test_sast_import_is_annotated_with_taxonomy_and_repository_context(client, org_a, admin_a):
    org_id = org_a[0]
    make_asset(org_id, "acme-web")
    run = _import(client, admin_a, _semgrep("app/db.py"), "semgrep.json",
                  target_asset="acme-web", repository="https://git.example.com/acme/web.git",
                  branch_tag="main", commit_hash="0123abcd")
    assert run["source"] == "semgrep" and run["findings_created"] == 1
    finding = _findings(org_id)[0]
    block = finding.evidence["appsec"]
    assert block["cwe"] == "CWE-89"
    assert block["owasp_top10_2021"] == ["A03:2021"]   # the 2017 label is not renumbered
    assert block["asvs"] == ["V5"]
    assert (block["repository"], block["branch"], block["commit"], block["path"], block["line"]) == (
        "https://git.example.com/acme/web.git", "main", "0123abcd", "app/db.py", 10)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        stored = session.get(ImportRun, uuid.UUID(run["id"]))
        assert stored.options["repository"] == "https://git.example.com/acme/web.git"


def test_dependency_findings_map_to_a06(client, org_a, admin_a):
    org_id = org_a[0]
    make_asset(org_id, "acme-api")
    _import(client, admin_a, fixture("dependency_check.json"), "dependency-check-report.json",
            target_asset="acme-api")
    block = _findings(org_id)[0].evidence["appsec"]
    assert "A06:2021" in block["owasp_top10_2021"] and "A03:2021" in block["owasp_top10_2021"]
    assert block["component"] == "org.apache.logging.log4j/log4j-core"
    assert block["version"] == "2.14.1"


def test_network_scanner_records_are_not_annotated(client, org_a, admin_a):
    org_id = org_a[0]
    make_asset(org_id, "fw-edge-01", fqdn="fw-edge-01.example.com",
               ip_addresses=["192.0.2.10"], asset_type="firewall")
    nessus = (
        '<?xml version="1.0" ?><NessusClientData_v2><Report name="scan">'
        '<ReportHost name="192.0.2.10"><HostProperties>'
        '<tag name="host-ip">192.0.2.10</tag><tag name="host-fqdn">fw-edge-01.example.com</tag>'
        '</HostProperties><ReportItem port="443" protocol="tcp" severity="2" pluginID="51192"'
        ' pluginName="SSL certificate cannot be trusted"></ReportItem>'
        "</ReportHost></Report></NessusClientData_v2>").encode()
    first = _import(client, admin_a, nessus, "scan.nessus")
    again = _import(client, admin_a, nessus, "scan.nessus")
    findings = _findings(org_id)
    assert len(findings) == 1 and "appsec" not in findings[0].evidence
    # legacy identity unchanged: the re-import updates, never duplicates
    assert first["dedupe_algorithm"] == "legacy" and again["findings_updated"] == 1
    assert findings[0].dedupe_algorithm == "legacy"


def test_zap_xml_imports_with_the_zap_identity(client, org_a, admin_a):
    org_id = org_a[0]
    make_asset(org_id, "app", fqdn="app.example.com", asset_type="website")
    xml_run = _import(client, admin_a, fixture("zap_report.xml"), "zap.xml")
    json_run = _import(client, admin_a, fixture("zap_report.json"), "zap.json")
    assert xml_run["source"] == json_run["source"] == "zap"
    assert xml_run["findings_created"] == 2
    assert json_run["findings_created"] == 0 and json_run["findings_updated"] == 2
    owasp = {f.title: f.evidence["appsec"]["owasp_top10_2021"] for f in _findings(org_id)}
    assert owasp["SQL Injection"] == ["A03:2021"]


# ---------------------------------------------------------------------------
# code ownership
# ---------------------------------------------------------------------------
def test_code_owners_route_findings(client, org_a, admin_a):
    org_id = org_a[0]
    make_asset(org_id, "acme-web")
    web, docs = _team(org_id, "web-team"), _team(org_id, "docs-team")
    r = client.put(OWNERS, headers=admin_a, json={"rules": [
        {"repository": "*", "path_pattern": "*", "team_id": str(web)},
        {"repository": "acme/web", "path_pattern": "/docs/", "team_id": str(docs)},
        {"repository": "acme/web", "path_pattern": "/vendor/", "team_id": None}]})
    assert r.status_code == 200, r.text
    assert [x["position"] for x in r.json()] == [0, 1, 2]
    _import(client, admin_a, _semgrep("src/app.py", "docs/build.py", "vendor/lib.py"),
            "semgrep.json", target_asset="acme-web",
            repository="git@git.example.com:acme/web.git")
    by_path = {f.evidence["appsec"]["path"]: f for f in _findings(org_id)}
    assert by_path["docs/build.py"].assigned_team_id == docs
    assert by_path["docs/build.py"].assignment_reason == "codeowners:/docs/"
    # the repository-specific tier matched nothing for src/app.py: `*` applies
    assert by_path["src/app.py"].assigned_team_id == web
    # an explicit "no owner" line falls back to the asset owner (none here)
    assert by_path["vendor/lib.py"].assigned_team_id is None

    resolved = client.post(f"{OWNERS}/resolve", headers=admin_a,
                           json={"repository": "acme/web", "path": "docs/a/b.md"}).json()
    assert resolved["matched"] and resolved["team_id"] == str(docs)
    assert "appsec.code_owners.replace" in audit_actions(org_id, "appsec.")


def test_codeowners_file_import(client, org_a, admin_a):
    org_id = org_a[0]
    web, platform = _team(org_id, "web"), _team(org_id, "platform")
    content = ("# owners\n*.js @acme/web\n/infra/ @acme/sre @someone\n"
               "/unknown/ @acme/ghost\n/generated/\n")
    r = client.post(f"{OWNERS}/import", headers=admin_a, json={
        "content": content, "repository": "acme/shop", "owners": {"@acme/sre": "platform"}})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["lines"] == 4 and body["rules_created"] == 3
    assert body["unmatched_owners"] == ["@acme/ghost", "@someone"]
    rules = client.get(OWNERS, headers=admin_a).json()
    assert [(x["path_pattern"], x["team_id"], x["source"]) for x in rules] == [
        ("*.js", str(web), "codeowners"), ("/infra/", str(platform), "codeowners"),
        ("/generated/", None, "codeowners")]
    bad = client.post(f"{OWNERS}/import", headers=admin_a, json={
        "content": "* @x", "owners": {"@x": "no-such-team"}})
    assert bad.status_code == 422
    assert "appsec.code_owners.import" in audit_actions(org_id, "appsec.")


def test_code_owner_api_permissions_and_tenant_isolation(client, org_a, org_b, admin_a, admin_b):
    team_a = _team(org_a[0], "web")
    assert client.put(OWNERS, headers=admin_a, json={"rules": [
        {"path_pattern": "*", "team_id": str(team_a)}]}).status_code == 200
    analyst = user_headers(client, admin_a, org_a[1], ["soc-analyst"])
    assert client.get(OWNERS, headers=analyst).status_code == 200
    assert client.put(OWNERS, headers=analyst, json={"rules": []}).status_code == 403
    assert client.post(f"{OWNERS}/import", headers=analyst,
                       json={"content": "* @x"}).status_code == 403
    # tenant B sees none of A's rules and cannot point a rule at A's team
    assert client.get(OWNERS, headers=admin_b).json() == []
    r = client.put(OWNERS, headers=admin_b, json={"rules": [
        {"path_pattern": "*", "team_id": str(team_a)}]})
    assert r.status_code == 422
    assert len(client.get(OWNERS, headers=admin_a).json()) == 1


# ---------------------------------------------------------------------------
# masking: a TruffleHog secret never reaches storage, the API or the logs
# ---------------------------------------------------------------------------
def test_trufflehog_plaintext_never_persisted_returned_or_logged(client, org_a, admin_a, caplog):
    org_id = org_a[0]
    make_asset(org_id, "acme-mono")
    secret = "rt" + uuid.uuid4().hex + uuid.uuid4().hex[:10]      # built at runtime
    secret_v2 = secret + ":ctx-" + uuid.uuid4().hex[:8]
    row = {"SourceMetadata": {"Data": {"Git": {"commit": "f" * 40, "file": "app/settings.py",
                                               "repository": "acme/mono", "line": 4}}},
           "SourceName": "trufflehog - git", "DetectorType": 17, "DetectorName": "Generic",
           "DecoderName": "PLAIN", "Verified": False, "Raw": secret, "RawV2": secret_v2,
           "Redacted": secret[:6] + "****", "ExtraData": {"note": secret}}
    payload = (json.dumps(row) + "\n").encode()
    caplog.set_level(logging.DEBUG)
    run = _import(client, admin_a, payload, "trufflehog.json", target_asset="acme-mono")
    assert run["source"] == "trufflehog" and run["findings_created"] == 1
    listing = client.get(f"{API}/findings", headers=admin_a)
    assert listing.status_code == 200
    finding_id = listing.json()["items"][0]["id"]
    detail = client.get(f"{API}/findings/{finding_id}", headers=admin_a)
    assert detail.status_code == 200
    runs = client.get(IMPORTS, headers=admin_a)

    needles = (secret, secret_v2, secret[:6] + "****", secret[4:-2])
    for body in (json.dumps(run), listing.text, detail.text, runs.text):
        assert not any(n in body for n in needles)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        dump = ""
        for table in ("findings", "vulnerabilities", "import_runs", "audit_log",
                      "finding_events", "test_findings", "scan_tests"):
            dump += "\n".join(session.execute(
                text(f"SELECT row_to_json(t)::text FROM {table} t WHERE organization_id = :org"),
                {"org": org_id}).scalars())
    assert dump and "acme/mono" in dump               # the dump is real
    assert not any(n in dump for n in needles)
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert not any(n in logged for n in needles)
    stored = detail.json()
    evidence = stored.get("evidence") or {}
    assert evidence["secret"]["preview"] == f"{secret[:4]}…{secret[-2:]}"
    assert evidence["appsec"]["repository"] == "acme/mono"
