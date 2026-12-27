"""Policies, assessments, SoA exports, audit packages, treatment, exceptions, links, RBAC."""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import uuid
import zipfile

import pytest

from _module_helpers import restore_module_state
from grc_support import (
    GRC, audit_actions, control_id, framework_id, make_assets, make_finding, seed_library, switch,
    user_headers,
)
from veyrs.db import SessionLocal, set_tenant
from veyrs.models.engagement import RiskAcceptance
from veyrs.models.risk_register import RiskEntry


@pytest.fixture(autouse=True)
def _grc():
    with restore_module_state():
        switch(grc=True)
        seed_library()
        yield


def _risk(org_id) -> str:  # noqa: ANN001
    with SessionLocal() as session:
        set_tenant(session, org_id)
        r = RiskEntry(organization_id=org_id, code=f"RISK-{uuid.uuid4().hex[:6]}",
                      title="Ransomware on file servers", likelihood=4, impact=5, score=20)
        session.add(r)
        session.commit()
        return str(r.id)


def _acceptance(org_id, state="active", days=60) -> str:  # noqa: ANN001
    with SessionLocal() as session:
        set_tenant(session, org_id)
        a = RiskAcceptance(organization_id=org_id, name="Legacy SCADA", reason="vendor EOL",
                           state=state, expires_on=dt.date.today() + dt.timedelta(days=days))
        session.add(a)
        session.commit()
        return str(a.id)


# ---------------------------------------------------------------------------
def test_policy_versioning_and_four_eyes_approval(client, admin_a, org_a):
    _, slug, _ = org_a
    r = client.post(f"{GRC}/policies", headers=admin_a, json={
        "title": "Vulnerability management policy", "body": "# Scope\nAll assets.",
        "control_refs": ["iso-27001:A.8.8", "nist-800-53:RA-5"], "review_period_days": 365})
    assert r.status_code == 201, r.text
    p = r.json()
    assert p["code"].startswith("POL-") and p["status"] == "draft" and p["versions"][0]["version"] == 1
    assert client.post(f"{GRC}/policies", headers=admin_a, json={
        "title": "x", "body": "y", "control_refs": ["iso-27001:NOPE"]}).status_code == 422
    pid = p["id"]
    # Not submitted yet -> cannot approve; the author cannot approve own text.
    assert client.post(f"{GRC}/policies/{pid}/versions/1/approve", headers=admin_a).status_code == 422
    assert client.post(f"{GRC}/policies/{pid}/submit", headers=admin_a).status_code == 200
    assert client.post(f"{GRC}/policies/{pid}/versions/1/approve", headers=admin_a).status_code == 422
    approver = user_headers(client, admin_a, slug, ["org-admin"])
    r = client.post(f"{GRC}/policies/{pid}/versions/1/approve", headers=approver)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "approved" and body["current_version"] == 1 and body["next_review_on"]
    v2 = client.post(f"{GRC}/policies/{pid}/versions", headers=admin_a,
                     json={"body": "# Scope\nAll assets incl. cloud.", "change_note": "cloud"}).json()
    assert v2["status"] == "in_review" and v2["current_version"] == 1   # v1 still in force
    assert v2["versions"][0]["content_hash"] == hashlib.sha256(
        "# Scope\nAll assets incl. cloud.".encode()).hexdigest()
    done = client.post(f"{GRC}/policies/{pid}/versions/2/approve", headers=approver).json()
    assert done["current_version"] == 2
    assert [v["status"] for v in done["versions"]] == ["approved", "superseded"]
    assert {"grc.policy.created", "grc.policy.submitted", "grc.policy.approved",
            "grc.policy.version_added"} <= set(audit_actions(org_a[0], "grc.policy"))


def test_assessment_results_history_snapshots_and_completion(client, admin_a, org_a):
    fw = framework_id("iso-27001")
    r = client.post(f"{GRC}/assessments", headers=admin_a, json={
        "framework_id": fw, "name": "ISO readiness 2026",
        "scope": {"asset_tags": ["pci"], "environments": ["production"],
                  "description": "Card data environment"}})
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["controls"] == 93 and a["counts"]["unassessed"] == 93
    assert client.post(f"{GRC}/assessments", headers=admin_a, json={
        "framework_id": fw, "name": "x", "scope": {"planet": "mars"}}).status_code == 422
    aid = a["id"]
    c88, c71 = control_id("iso-27001", "A.8.8"), control_id("iso-27001", "A.7.1")
    url = f"{GRC}/assessments/{aid}/results"
    assert client.put(f"{url}/{c71}", headers=admin_a,
                      json={"status": "not_applicable"}).status_code == 422
    assert client.put(f"{url}/{c88}", headers=admin_a,
                      json={"status": "implemented"}).status_code == 422
    assert client.put(f"{url}/{c88}", headers=admin_a, json={"status": "compliant"}).status_code == 422
    assert client.put(f"{url}/{c71}", headers=admin_a, json={
        "status": "not_applicable", "justification": "Fully cloud-hosted; no premises"}).status_code == 200
    assert client.put(f"{url}/{c88}", headers=admin_a, json={
        "status": "partial", "justification": "Scanning in place, SLA not yet met"}).status_code == 200
    assert client.put(f"{url}/{c88}", headers=admin_a, json={
        "status": "implemented", "justification": "SLA met for two quarters"}).status_code == 200
    hist = client.get(f"{url}/{c88}/history", headers=admin_a).json()["items"]
    assert [h["status"] for h in hist] == ["implemented", "partial"]
    # Another framework's control is refused.
    other = control_id("nist-800-53", "RA-5")
    assert client.put(f"{url}/{other}", headers=admin_a,
                      json={"status": "partial", "justification": "x"}).status_code == 422
    view = client.get(url, headers=admin_a, params={"status": "implemented"}).json()
    assert view["counts"]["implemented"] == 1 and view["items"][0]["ref"] == "A.8.8"
    snap = client.post(f"{GRC}/assessments/{aid}/snapshots", headers=admin_a,
                       json={"label": "Mid-point"}).json()
    s = client.get(f"{GRC}/assessments/{aid}/snapshots/{snap['id']}", headers=admin_a).json()
    assert s["content_hash"] == snap["content_hash"] and s["data"]["counts"]["implemented"] == 1
    # The core implementation follows the latest assessed result.
    detail = client.get(f"{GRC}/controls/{c88}", headers=admin_a).json()
    assert detail["implementation"]["status"] == "implemented"
    done = client.post(f"{GRC}/assessments/{aid}/complete", headers=admin_a, json={"summary": "ok"})
    assert done.status_code == 200, done.text
    assert client.put(f"{url}/{c88}", headers=admin_a, json={
        "status": "partial", "justification": "late"}).status_code == 422
    assert client.post(f"{GRC}/assessments/{aid}/complete", headers=admin_a, json={}).status_code == 409
    got = client.get(f"{GRC}/assessments/{aid}", headers=admin_a).json()
    assert got["status"] == "complete" and len(got["snapshots"]) == 2


@pytest.mark.parametrize("fmt,magic", [("csv", b"\xef\xbb\xbf"), ("xlsx", b"PK"), ("pdf", b"%PDF")])
def test_statement_of_applicability_exports(client, admin_a, fmt, magic):
    fw = framework_id("iso-27001")
    data = client.get(f"{GRC}/frameworks/{fw}/soa", headers=admin_a).json()
    assert data["summary"]["controls"] == 93 and data["framework"]["is_partial"] is True
    assert data["summary"]["undetermined"] == 93          # nothing assessed: visible, not hidden
    r = client.get(f"{GRC}/frameworks/{fw}/soa", headers=admin_a, params={"format": fmt})
    assert r.status_code == 200, r.text
    assert r.content.startswith(magic)
    assert "attachment" in r.headers["content-disposition"]


def test_audit_package_zip_and_pdf(client, admin_a, org_a):
    org_id = org_a[0]
    fw = framework_id("iso-27001")
    asset = make_assets(org_id, 1)[0]
    finding = make_finding(org_id, asset, severity="high")
    c88 = control_id("iso-27001", "A.8.8")
    assert client.post(f"{GRC}/findings/{finding}/controls", headers=admin_a,
                       json={"control_ids": [c88], "rationale": "unpatched"}).status_code == 201
    client.post(f"{GRC}/collectors/run", headers=admin_a, json={"collectors": ["kev_exposure"]})
    a = client.post(f"{GRC}/assessments", headers=admin_a,
                    json={"framework_id": fw, "name": "Audit prep"}).json()
    client.put(f"{GRC}/assessments/{a['id']}/results/{c88}", headers=admin_a,
               json={"status": "partial", "justification": "open high finding",
                     "finding_ids": [str(finding)]})
    r = client.post(f"{GRC}/audit-packages", headers=admin_a,
                    json={"framework_id": fw, "assessment_id": a["id"]})
    assert r.status_code == 201, r.text
    meta = r.json()
    dl = client.get(f"{GRC}/audit-packages/{meta['id']}/download", headers=admin_a)
    assert dl.status_code == 200 and hashlib.sha256(dl.content).hexdigest() == meta["sha256"]
    z = zipfile.ZipFile(io.BytesIO(dl.content))
    names = set(z.namelist())
    assert {"manifest.json", "summary.pdf", "statement-of-applicability.csv",
            "evidence-index.csv", "findings.csv", "controls/A.8.8.json"} <= names
    manifest = json.loads(z.read("manifest.json"))
    for name, info in manifest["files"].items():
        assert hashlib.sha256(z.read(name)).hexdigest() == info["sha256"]
    ctl = json.loads(z.read("controls/A.8.8.json"))
    assert ctl["result"]["status"] == "partial" and ctl["findings"][0]["id"] == str(finding)
    assert any(e["inherited_from"] or e["also_on"] for e in ctl["evidence"])   # mapped evidence is labelled
    pdf = client.post(f"{GRC}/audit-packages", headers=admin_a,
                      json={"framework_id": fw, "format": "pdf"})
    assert pdf.status_code == 201 and pdf.content.startswith(b"%PDF")
    assert len(client.get(f"{GRC}/audit-packages", headers=admin_a).json()["items"]) == 1


def test_treatment_plans_link_risks_and_controls(client, admin_a, admin_b, org_a, org_b):
    risk = _risk(org_a[0])
    c = control_id("iso-27001", "A.8.13")
    r = client.post(f"{GRC}/treatment-plans", headers=admin_a, json={
        "risk_id": risk, "title": "Immutable backups", "strategy": "mitigate",
        "control_ids": [c], "due_on": "2027-03-31",
        "actions": [{"title": "Enable object lock"}, {"title": "Quarterly restore test"}]})
    assert r.status_code == 201, r.text
    plan = r.json()
    assert plan["progress"] == 0.0
    assert client.post(f"{GRC}/treatment-plans", headers=admin_a, json={
        "risk_id": risk, "title": "x", "strategy": "pray"}).status_code == 422
    assert client.post(f"{GRC}/treatment-plans", headers=admin_b, json={
        "risk_id": risk, "title": "x", "strategy": "mitigate"}).status_code == 404
    p = client.patch(f"{GRC}/treatment-plans/{plan['id']}", headers=admin_a, json={
        "status": "done", "actions": [{"title": "Enable object lock", "done": True},
                                      {"title": "Quarterly restore test", "done": True}]}).json()
    assert p["progress"] == 1.0 and p["completed_at"]
    assert client.get(f"{GRC}/treatment-plans", headers=admin_b).json()["items"] == []
    detail = client.get(f"{GRC}/controls/{c}", headers=admin_a).json()
    assert detail["treatment_plans"][0]["id"] == plan["id"]
    assert client.delete(f"{GRC}/treatment-plans/{plan['id']}", headers=admin_b).status_code == 404
    assert client.delete(f"{GRC}/treatment-plans/{plan['id']}", headers=admin_a).status_code == 204


def test_exceptions_need_an_active_risk_acceptance(client, admin_a, org_a):
    _, slug, _ = org_a
    c = control_id("iso-27001", "A.8.8")
    pending = _acceptance(org_a[0], state="pending")
    e = client.post(f"{GRC}/exceptions", headers=admin_a, json={
        "control_id": c, "title": "SCADA cannot be patched", "justification": "vendor EOL",
        "compensating_controls": "network isolation", "risk_acceptance_id": pending}).json()
    assert e["status"] == "requested"
    approver = user_headers(client, admin_a, slug, ["org-admin"])
    url = f"{GRC}/exceptions/{e['id']}/decision"
    assert client.post(url, headers=admin_a, json={"decision": "approve"}).status_code == 422
    r = client.post(url, headers=approver, json={"decision": "approve"})
    assert r.status_code == 422 and "pending" in r.json()["detail"]
    active = _acceptance(org_a[0], days=30)
    r = client.post(url, headers=approver, json={"decision": "approve", "risk_acceptance_id": active})
    assert r.status_code == 200, r.text
    ok = r.json()
    assert ok["status"] == "active"
    assert ok["expires_on"] == (dt.date.today() + dt.timedelta(days=30)).isoformat()
    soa = client.get(f"{GRC}/frameworks/{framework_id('iso-27001')}/soa", headers=admin_a).json()
    row = next(x for x in soa["controls"] if x["ref"] == "A.8.8")
    assert row["active_exceptions"] == "SCADA cannot be patched"
    # The acceptance is revoked -> the lifecycle job expires the exception.
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        session.get(RiskAcceptance, uuid.UUID(active)).state = "revoked"
        session.commit()
    from veyrs.features.grc import jobs

    assert "exception" in jobs.lifecycle()
    assert client.get(f"{GRC}/exceptions", headers=admin_a,
                      params={"status": "expired"}).json()["total"] == 1


def test_exceptions_list_is_paged_and_joins_its_controls(client, admin_a, org_a):
    """AUD-03: total/limit/offset, newest first, control labels from one joined query."""
    from sqlalchemy import event

    from veyrs.db import engine

    refs = ("A.8.8", "A.5.7", "A.8.9")
    for ref in refs:
        r = client.post(f"{GRC}/exceptions", headers=admin_a, json={
            "control_id": control_id("iso-27001", ref), "title": f"exc {ref}", "justification": "j"})
        assert r.status_code == 201, r.text
    seen: list[str] = []

    def count(conn, cursor, statement, *args):  # noqa: ANN001, ANN002
        if "compliance_controls" in statement:
            seen.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        full = client.get(f"{GRC}/exceptions", headers=admin_a).json()
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert len(seen) == 1, len(seen)
    assert full["total"] == 3
    assert [x["control"] for x in full["items"]] == [f"iso-27001:{r}" for r in reversed(refs)]
    page = client.get(f"{GRC}/exceptions", headers=admin_a, params={"limit": 2, "offset": 2}).json()
    assert page["total"] == 3 and [x["id"] for x in page["items"]] == [full["items"][2]["id"]]


def test_one_finding_links_to_many_controls(client, admin_a, admin_b, org_a):
    org_id = org_a[0]
    finding = make_finding(org_id, make_assets(org_id, 1)[0], kev=True)
    ids = [control_id("iso-27001", "A.8.8"), control_id("nist-800-53", "RA-5"),
           control_id("cis-controls", "7.7"), control_id("pci-dss", "6.3.3")]
    r = client.post(f"{GRC}/findings/{finding}/controls", headers=admin_a,
                    json={"control_ids": ids, "rationale": "KEV on edge"})
    assert r.status_code == 201 and len(r.json()["linked"]) == 4
    got = client.get(f"{GRC}/findings/{finding}/controls", headers=admin_a,
                     params={"technique": "T1190"}).json()
    assert {c["control_id"] for c in got["controls"]} == set(ids)
    assert got["suggestions"] and not {s["control_id"] for s in got["suggestions"]} & set(ids)
    assert client.get(f"{GRC}/findings/{finding}/controls", headers=admin_b).status_code == 404
    assert client.post(f"{GRC}/findings/{finding}/controls", headers=admin_b,
                       json={"control_ids": ids[:1]}).status_code == 404
    assert client.delete(f"{GRC}/findings/{finding}/controls/{ids[0]}",
                         headers=admin_a).status_code == 204
    assert len(client.get(f"{GRC}/findings/{finding}/controls", headers=admin_a).json()["controls"]) == 3


def test_rbac_auditor_reads_only_and_tenants_are_isolated(client, admin_a, admin_b, org_a):
    _, slug, _ = org_a
    p = client.post(f"{GRC}/policies", headers=admin_a, json={"title": "Access", "body": "b"}).json()
    auditor = user_headers(client, admin_a, slug, ["auditor"])
    assert client.get(f"{GRC}/policies", headers=auditor).status_code == 200
    assert client.post(f"{GRC}/policies", headers=auditor,
                       json={"title": "x", "body": "y"}).status_code == 403
    officer = user_headers(client, admin_a, slug, ["compliance-officer"])
    assert client.post(f"{GRC}/policies", headers=officer,
                       json={"title": "x", "body": "y"}).status_code == 201
    # grc:write but not grc:admin: cannot approve.
    client.post(f"{GRC}/policies/{p['id']}/submit", headers=officer)
    assert client.post(f"{GRC}/policies/{p['id']}/versions/1/approve",
                       headers=officer).status_code == 403
    engineer = user_headers(client, admin_a, slug, ["security-engineer"])
    assert client.get(f"{GRC}/policies", headers=engineer).status_code == 403
    assert client.get(f"{GRC}/policies/{p['id']}", headers=admin_b).status_code == 404
    assert client.get(f"{GRC}/policies", headers=admin_b).json()["items"] == []
    assert client.get(f"{GRC}/posture", headers=admin_a).status_code == 200
