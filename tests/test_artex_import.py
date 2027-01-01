"""The ARTEX import pipeline end to end: parse the bundle, and on import decide
a WAF-signature request + a customer message per finding and hand the signature
to FORGE (stubbed; no live FORGE is contacted).
"""
from __future__ import annotations

import json
import uuid

from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models.tenancy import Organization
from veyrs.models.vulnerability import Finding
from veyrs.services import forge_client, importers
from veyrs.services.importers import ImportOptions, ParserError, detect_format, get_parser


def _bundle(findings):
    return json.dumps({
        "schema": "artimport.bundle/1",
        "generated_at": "2026-12-28T00:00:00Z",
        "source": {"tool": "ARTEX"},
        "findings": findings,
    }).encode()


SQLI = {
    "artex_id": "AX-1", "task_id": "t-1", "task_description": "probe login",
    "vulnclass": "SQL Injection", "cwe": "CWE-89", "name": "SQLi in /login",
    "severity": "high", "status": "confirmed", "verification_status": "verified",
    "poe_level": "exploited",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "cvss_score": 9.8, "summary": "Union-based SQL injection in the login form.",
    "evidence": "' OR 1=1-- -> authentication bypassed",
    "report": "Use parameterised queries / prepared statements.",
    "assets": ["https://app.example.com/login"], "source_ts": "2026-12-27T00:00:00Z",
}
LOGIC = {
    "artex_id": "AX-2", "vulnclass": "Business Logic - IDOR", "cwe": "CWE-639",
    "name": "IDOR on /api/orders", "severity": "medium", "status": "confirmed",
    "summary": "Horizontal access to other tenants' orders.",
    "report": "Enforce object-level authorization server-side.",
    "assets": ["https://app.example.com/api/orders"],
}


# -- pure parser -------------------------------------------------------------
def test_parse_artex_maps_fields_and_one_record_per_asset():
    records = [r.normalise() for r in get_parser("art-import")(_bundle([SQLI]))]
    assert len(records) == 1
    r = records[0]
    assert r.title == "SQLi in /login"
    assert r.severity == "high"
    assert r.cwe == "CWE-89"
    assert r.cvss_score == 9.8
    assert r.description.startswith("Union-based")
    assert r.solution.startswith("Use parameterised")
    assert r.unique_id == "AX-1:https://app.example.com/login"
    assert r.evidence["artex"]["vulnclass"] == "SQL Injection"
    assert r.evidence["artex"]["verification_status"] == "verified"
    assert r.evidence["artex"]["raw_evidence"].startswith("' OR 1=1")
    # The URL asset was unpacked into an identity resolve_asset can match.
    assert r.fqdn == "app.example.com" or r.hostname == "app.example.com"


def test_parse_artex_multiple_assets_yield_multiple_records():
    f = {**SQLI, "assets": ["https://a.example.com/x", "https://b.example.com/y"]}
    records = list(get_parser("art-import")(_bundle([f])))
    assert len(records) == 2
    assert {r.unique_id for r in records} == {
        "AX-1:https://a.example.com/x", "AX-1:https://b.example.com/y"}


def test_parse_artex_accepts_a_bare_list():
    assert len(list(get_parser("art-import")(json.dumps([SQLI]).encode()))) == 1


def test_parse_artex_rejects_a_foreign_file():
    try:
        list(get_parser("art-import")(json.dumps({"findings": [{"foo": 1}]}).encode()))
    except ParserError:
        pass
    else:
        raise AssertionError("expected ParserError")


def test_detect_format_sniffs_artex():
    assert detect_format(_bundle([SQLI]), "report.json") == "art-import"


# -- decision wired into the import ------------------------------------------
def _import(org_id, payload):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        run = importers.run_import(s, org_id, payload, source="art-import",
                                   options=ImportOptions(create_assets=True))
        s.commit()
        assert run.status == "complete", run.error
        return run


def _findings_by_title(org_id):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        rows = {f.title: f for f in s.execute(
            select(Finding).where(Finding.organization_id == org_id,
                                  Finding.scanner == "art-import")).scalars()}
        s.expunge_all()
        return rows


def test_import_writes_decision_onto_each_finding(org_a):
    org_id = org_a[0]
    _import(org_id, _bundle([SQLI, LOGIC]))
    rows = _findings_by_title(org_id)
    sqli = rows["SQLi in /login"]
    logic = rows["IDOR on /api/orders"]

    assert sqli.evidence["artex_decision"]["waf_addressable"] is True
    assert sqli.evidence["artex_decision"]["signature_request"] is not None
    assert "WAF" in sqli.recommendation
    assert "forge_ref" not in sqli.evidence["artex_decision"]   # no FORGE configured

    assert logic.evidence["artex_decision"]["waf_addressable"] is False
    assert logic.evidence["artex_decision"]["signature_request"] is None
    # The CWE the parser set reached evidence["appsec"] via services.appsec.
    assert sqli.evidence["appsec"]["cwe"] == "CWE-89"


# -- FORGE client against a mock transport (no live FORGE) --------------------
def test_push_finding_posts_the_forge_contract():
    import httpx
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["headers"] = request.headers
        seen["body"] = json.loads(request.content)
        return httpx.Response(201, json={"research_case_id": "rc-123"})

    answer = forge_client.push_finding(
        "https://forge.example.com", "KEY-xyz",
        {"title": "SQLi in /login", "summary": "union-based", "cves": [],
         "evidence": "payload", "source_ref": "AX-1"},
        idempotency_key="fid-1", transport=httpx.MockTransport(handler))

    assert answer == {"research_case_id": "rc-123"}
    assert seen["url"] == "https://forge.example.com/api/v1/findings"
    assert seen["headers"]["authorization"] == "Bearer KEY-xyz"
    assert seen["headers"]["idempotency-key"] == "fid-1"
    assert set(seen["body"]) == {"title", "summary", "source_ref", "evidence", "cves"}


def test_push_finding_raises_on_error_status():
    import httpx
    transport = httpx.MockTransport(lambda req: httpx.Response(403, json={"detail": "no"}))
    try:
        forge_client.push_finding("https://forge.example.com", "bad", {"title": "abcd"},
                                  idempotency_key="x", transport=transport)
    except forge_client.ForgeError:
        pass
    else:
        raise AssertionError("expected ForgeError")


def test_import_pushes_to_forge_when_configured(org_a, monkeypatch):
    org_id = org_a[0]
    with SessionLocal() as s:
        set_tenant(s, org_id)
        org = s.get(Organization, org_id)
        forge_client.set_connection(org, "https://forge.example.com", "KEY")
        s.commit()

    calls = []

    def fake_push(base_url, api_key, sig, idempotency_key, *, verify_tls=True, transport=None):
        calls.append((base_url, api_key, sig["source_ref"], idempotency_key))
        return {"research_case_id": "rc-999", "idempotent_replay": False}

    monkeypatch.setattr(forge_client, "push_finding", fake_push)
    _import(org_id, _bundle([SQLI]))

    assert len(calls) == 1
    assert calls[0][0] == "https://forge.example.com"
    assert calls[0][1] == "KEY"
    assert uuid.UUID(calls[0][3])   # Idempotency-Key is the finding id
    f = _findings_by_title(org_id)["SQLi in /login"]
    assert f.evidence["artex_decision"]["forge_ref"] == "rc-999"
    assert f.evidence["artex_decision"]["forge_idempotent_replay"] is False
