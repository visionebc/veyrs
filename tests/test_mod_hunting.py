"""Threat hunting: templates, hunt lifecycle, evidence integrity, pivots, saved queries,
export, coverage with (fake) detection, cases contract, permissions, isolation."""
from __future__ import annotations

import datetime as dt
import json
import uuid

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from conftest import ADMIN_PASSWORD, auth_headers
from events_support import audit_actions, ingest, reset, user_headers
from tip_support import enable, fake_owner_module, reset_tip
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events.vql import compile_query
from veyrs.features.hunting import attack, templates

API = "/api/v1/hunting"
UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _mods():
    with restore_module_state():
        # detection and cases are real modules since the 0.46 integration: switch
        # them off explicitly (a previous test may have left them on); tests
        # that need them turn them on themselves.
        enable(events=True, hunting=True, tip=True, cases=False, detection=False)
        reset()
        reset_tip()
        yield
        reset()


def _events(org, n=12):  # noqa: ANN001
    now = dt.datetime.now(UTC).replace(microsecond=0)
    recs = []
    for i in range(n):
        recs.append(json.dumps({
            "timestamp": (now - dt.timedelta(minutes=i)).isoformat(), "message": f"hunt event {i}",
            "event.category": "authentication", "event.outcome": "failure" if i % 2 else "success",
            "source.ip": "203.0.113.7" if i < 8 else "192.0.2.20", "user.name": "alice" if i % 3 else "bob",
            "host.name": "dc01", "url.domain": "login.evil.example" if i == 0 else "intranet.example",
            "file.hash.sha256": "ab" * 32 if i == 1 else None,
            "process.command_line": "=cmd|' /C calc'!A0" if i == 2 else "ok"}))
    res = ingest(org, recs, kind="json")
    assert res.stored == n
    return res


def test_every_builtin_template_compiles_and_every_tactic_has_one():
    org = uuid.uuid4()
    for t in templates.BUILTIN:
        compile_query(org, t["query"], max_rows=10)
        assert t["tactic"] in attack.TACTIC_SHORT
        assert all(x in attack.TECHNIQUES for x in t["technique_ids"]), t["id"]
    covered = {t["tactic"] for t in templates.BUILTIN}
    missing = attack.TACTIC_SHORT - covered - {"resource-development"}   # nothing observable in events
    assert not missing


def test_hunt_lifecycle_evidence_and_case(client, admin_a, org_a, monkeypatch):
    a = org_a[0]
    res = _events(a)
    r = client.post(f"{API}/hunts", headers=admin_a, json={
        "title": "Password spraying against the DC", "hypothesis": "A source sprays passwords.",
        "template_id": "builtin:cred-brute-force"})
    assert r.status_code == 201, r.text
    h = r.json()
    assert h["technique_ids"] == ["T1110", "T1110.003"] and h["status"] == "draft"
    assert "credential-access" in h["tactics"] and h["owner_label"]
    hid = h["id"]
    detail = client.get(f"{API}/hunts/{hid}", headers=admin_a).json()
    assert len(detail["queries"]) == 1 and detail["queries"][0]["title"] == "Failed sign-in bursts and password spraying"
    assert client.patch(f"{API}/hunts/{hid}", headers=admin_a, json={"status": "active"}).json()["started_at"]
    assert client.patch(f"{API}/hunts/{hid}", headers=admin_a, json={"technique_ids": ["nope"]}).status_code == 422
    q = client.post(f"{API}/hunts/{hid}/queries", headers=admin_a, json={
        "title": "Failures by source", "query": "event.outcome=failure | stats count() as n by source.ip",
        "earliest": "-1d"})
    assert q.status_code == 201
    assert client.post(f"{API}/hunts/{hid}/queries", headers=admin_a,
                       json={"query": "| bogus"}).status_code == 422
    run = client.post(f"{API}/hunts/{hid}/queries/{q.json()['id']}/run", headers=admin_a).json()
    assert sorted(run["rows"]) == [["192.0.2.20", 2], ["203.0.113.7", 4]]
    note = client.post(f"{API}/hunts/{hid}/notes", headers=admin_a, json={"body": "203.0.113.7 is not ours",
                                                                          "kind": "finding"})
    assert note.status_code == 201
    ev = client.post(f"{API}/hunts/{hid}/evidence", headers=admin_a, json={
        "title": "Failures", "query": "event.outcome=failure | stats count() as n by source.ip, user.name",
        "earliest": "-1d"}).json()
    assert ev["kind"] == "query_result" and ev["row_count"] >= 1 and len(ev["sha256"]) == 64
    ids = [{"id": str(r["id"]), "ts": r["ts"].isoformat()} for r in res.rows[:2]] + [{"id": str(uuid.uuid4())}]
    ev2 = client.post(f"{API}/hunts/{hid}/evidence", headers=admin_a, json={"title": "Two events", "events": ids})
    assert ev2.status_code == 201, ev2.text
    assert ev2.json()["row_count"] == 2 and ev2.json()["truncated"] is True
    full = client.get(f"{API}/hunts/{hid}/evidence/{ev['id']}", headers=admin_a).json()
    assert full["intact"] is True and full["rows"]
    full2 = client.get(f"{API}/hunts/{hid}/evidence/{ev2.json()['id']}", headers=admin_a).json()
    assert full2["intact"] is True and {str(r[0]) for r in full2["rows"]} == {i["id"] for i in ids[:2]}
    # Tampering with a snapshot is visible.
    from veyrs.features.hunting.models import HuntEvidence

    with SessionLocal() as s:
        set_tenant(s, a)
        row = s.get(HuntEvidence, uuid.UUID(ev["id"]))
        row.rows = [["198.51.100.1", "mallory", 1]]
        s.commit()
    assert client.get(f"{API}/hunts/{hid}/evidence/{ev['id']}", headers=admin_a).json()["intact"] is False
    # Conclusion with the cases module (fake) on.
    opened, links = [], []
    with fake_owner_module(monkeypatch, "cases", "cases",
                           open_case=lambda session, org_id, **kw: opened.append(kw) or "case-42",
                           link=lambda session, org_id, case_id, kind, ref_id, note="": links.append(
                               (case_id, kind, ref_id))):
        enable(cases=True)
        c = client.post(f"{API}/hunts/{hid}/conclude", headers=admin_a, json={
            "outcome": "true_positive", "summary": "Spraying confirmed.", "open_case": True, "severity": "high",
            "entities": [{"type": "ip", "value": "203.0.113.7"}]})
    assert c.status_code == 200, c.text
    body = c.json()
    assert body["status"] == "concluded" and body["case"]["opened"] and body["case_id"] == "case-42"
    assert opened[0]["source_kind"] == "hunt" and opened[0]["source_id"] == hid and opened[0]["severity"] == "high"
    assert len(opened[0]["evidence"]["evidence"]) == 2
    assert links == [("case-42", "hunt", hid)]
    timeline = [t["kind"] for t in client.get(f"{API}/hunts/{hid}", headers=admin_a).json()["timeline"]]
    assert timeline[0] == "created" and "status" in timeline and "finding" in timeline
    assert timeline.count("evidence") == 2 and timeline[-1] == "conclusion"
    assert {"hunting.hunt.create", "hunting.evidence.pin", "hunting.hunt.conclude", "hunting.finding.create"} <= \
        set(audit_actions(a, "hunting."))


def test_conclusion_without_cases_module(client, admin_a):
    h = client.post(f"{API}/hunts", headers=admin_a, json={"title": "t", "hypothesis": "h"}).json()
    c = client.post(f"{API}/hunts/{h['id']}/conclude", headers=admin_a, json={
        "outcome": "true_positive", "summary": "yes", "open_case": True}).json()
    assert c["case"]["requested"] is True and c["case"]["opened"] is False and "off" in c["case"]["reason"]
    reopened = client.patch(f"{API}/hunts/{h['id']}", headers=admin_a, json={"status": "active"}).json()
    assert reopened["status"] == "active" and reopened["outcome"] is None


def test_pivots_are_injection_safe_and_bring_intel(client, admin_a, org_a):
    a = org_a[0]
    _events(a)
    client.post("/api/v1/tip/indicators", headers=admin_a, json={"value": "203.0.113.7", "confidence": 90})
    r = client.post(f"{API}/pivot", headers=admin_a, json={"value": "203.0.113.7"}).json()
    assert r["kind"] == "ip" and len(r["events"]["rows"]) == 8 and r["intel"][0]["value"] == "203.0.113.7"
    assert r["summary"]["rows"][0][1] == 8
    d = client.post(f"{API}/pivot", headers=admin_a, json={"value": "login.evil.example"}).json()
    assert d["kind"] == "domain" and len(d["events"]["rows"]) == 1
    hsh = client.post(f"{API}/pivot", headers=admin_a, json={"value": "AB" * 32, "kind": "hash"}).json()
    assert len(hsh["events"]["rows"]) == 1
    u = client.post(f"{API}/pivot", headers=admin_a, json={"value": "bob", "kind": "user"}).json()
    assert len(u["events"]["rows"]) == 4
    evil = client.post(f"{API}/pivot", headers=admin_a, json={"value": 'bob" OR user.name="alice', "kind": "user"})
    assert evil.status_code == 200 and evil.json()["events"]["rows"] == []
    assert client.post(f"{API}/pivot", headers=admin_a, json={"value": "x\ny"}).status_code == 422
    assert client.post(f"{API}/pivot", headers=admin_a, json={"value": "zz", "kind": "hash"}).status_code == 422


def test_export_formats_and_formula_escaping(client, admin_a, org_a):
    _events(org_a[0])
    vql = client.post(f"{API}/export", headers=admin_a, json={"query": "* | stats count() as n", "format": "vql"})
    assert vql.status_code == 200 and vql.text.strip().endswith("* | stats count() as n")
    csv = client.post(f"{API}/export", headers=admin_a, json={
        "query": "* | where like(process.command_line, \"=%\") | fields process.command_line", "format": "csv",
        "earliest": "-1d"})
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv")
    assert "'=cmd" in csv.text
    js = client.post(f"{API}/export", headers=admin_a, json={"query": "* | stats count() as n", "format": "json",
                                                              "earliest": "-1d"}).json()
    assert js["rows"] == [[12]]
    assert "hunting.export" in audit_actions(org_a[0], "hunting.")


def test_saved_queries_private_shared_and_ownership(client, admin_a, org_a):
    slug = org_a[1]
    analyst = user_headers(client, admin_a, slug, ["soc-analyst"])
    other = user_headers(client, admin_a, slug, ["soc-analyst"])
    p = client.post(f"{API}/saved-queries", headers=analyst, json={"name": "mine", "query": "user.name=alice"}).json()
    s = client.post(f"{API}/saved-queries", headers=analyst, json={"name": "team", "query": "user.name=bob",
                                                                   "visibility": "shared"}).json()
    assert client.post(f"{API}/saved-queries", headers=analyst, json={"name": "x", "query": "| nope"}).status_code == 422
    names_other = {x["name"] for x in client.get(f"{API}/saved-queries", headers=other).json()["items"]}
    assert names_other == {"team"}
    assert client.patch(f"{API}/saved-queries/{s['id']}", headers=other, json={"name": "hijack"}).status_code == 403
    assert client.delete(f"{API}/saved-queries/{p['id']}", headers=other).status_code == 404
    assert client.patch(f"{API}/saved-queries/{s['id']}", headers=admin_a, json={"name": "team v2"}).status_code == 200
    h = client.post(f"{API}/hunts", headers=other, json={"title": "t", "hypothesis": "h"}).json()
    assert client.post(f"{API}/hunts/{h['id']}/queries", headers=other,
                       json={"saved_query_id": p["id"]}).status_code == 404
    linked = client.post(f"{API}/hunts/{h['id']}/queries", headers=other, json={"saved_query_id": s["id"]}).json()
    assert linked["query"] == "user.name=bob" and linked["title"] == "team v2"


def test_custom_templates_and_coverage_with_detection(client, admin_a, monkeypatch):
    t = client.post(f"{API}/templates", headers=admin_a, json={
        "name": "Kerberoasting", "tactic": "credential-access", "technique_ids": ["T1558.003"],
        "hypothesis": "Service tickets requested in bulk.", "query": "winlog.event_id=4769 | stats count() by user.name"})
    assert t.status_code == 201
    assert client.post(f"{API}/templates", headers=admin_a, json={
        "name": "x", "tactic": "nap-time", "hypothesis": "h", "query": "*"}).status_code == 422
    items = client.get(f"{API}/templates", headers=admin_a, params={"tactic": "credential-access"}).json()["items"]
    assert any(i["name"] == "Kerberoasting" and not i["builtin"] for i in items)
    h = client.post(f"{API}/hunts", headers=admin_a, json={"title": "LSASS", "hypothesis": "dump",
                                                            "technique_ids": ["T1003.001", "T9999"]}).json()
    client.post(f"{API}/hunts/{h['id']}/conclude", headers=admin_a, json={"outcome": "no_finding", "summary": "clean"})
    cov = client.get(f"{API}/coverage", headers=admin_a).json()
    assert cov["detection_module"] is False
    cred = next(x for x in cov["tactics"] if x["short"] == "credential-access")
    states = {x["id"]: x["state"] for x in cred["techniques"]}
    assert states["T1003.001"] == "hunted" and states["T1555"] == "gap"
    assert any(u["id"] == "T9999" for u in cov["unmapped_techniques"])
    with fake_owner_module(monkeypatch, "detection", "detection",
                           technique_coverage=lambda session, org_id: {"T1555": 2, "t1110": 1}):
        enable(detection=True)
        cov2 = client.get(f"{API}/coverage", headers=admin_a).json()
    assert cov2["detection_module"] is True
    cred2 = {x["id"]: x for x in next(t for t in cov2["tactics"] if t["short"] == "credential-access")["techniques"]}
    assert cred2["T1555"]["state"] == "detected" and cred2["T1555"]["rules"] == 2 and cred2["T1110"]["rules"] == 1
    assert client.delete(f"{API}/templates/{t.json()['id']}", headers=admin_a).status_code == 204


def test_event_read_is_needed_to_query(client, admin_a, org_a):
    from veyrs.models import Role, User, UserRole
    from veyrs.security.auth import hash_password

    a, slug, _ = org_a
    email = f"hunter-{uuid.uuid4().hex[:6]}@example.net"
    with SessionLocal() as s:
        set_tenant(s, a)
        role = Role(organization_id=a, slug=f"hunt-only-{uuid.uuid4().hex[:6]}", name="Hunt only",
                    permissions=["hunt:read", "hunt:write"])
        user = User(organization_id=a, email=email, full_name="Hunter", password_hash=hash_password(ADMIN_PASSWORD))
        s.add_all([role, user])
        s.flush()
        s.add(UserRole(organization_id=a, user_id=user.id, role_id=role.id))
        s.commit()
    hh = auth_headers(client, email, slug)
    assert client.get(f"{API}/hunts", headers=hh).status_code == 200
    assert client.post(f"{API}/pivot", headers=hh, json={"value": "203.0.113.7"}).status_code == 403
    assert client.post(f"{API}/export", headers=hh, json={"query": "*", "format": "csv"}).status_code == 403
    h = client.post(f"{API}/hunts", headers=hh, json={"title": "t", "hypothesis": "h"}).json()
    assert client.post(f"{API}/hunts/{h['id']}/evidence", headers=hh, json={"query": "*"}).status_code == 403
    assert client.delete(f"{API}/hunts/{h['id']}", headers=hh).status_code == 403


def test_isolation_and_module_switch(client, admin_a, admin_b, org_a, org_b):
    _events(org_a[0])
    h = client.post(f"{API}/hunts", headers=admin_a, json={"title": "A only", "hypothesis": "h"}).json()
    client.post(f"{API}/saved-queries", headers=admin_a, json={"name": "shared A", "query": "*",
                                                               "visibility": "shared"})
    assert client.get(f"{API}/hunts/{h['id']}", headers=admin_b).status_code == 404
    assert client.get(f"{API}/hunts", headers=admin_b).json()["total"] == 0
    assert client.get(f"{API}/saved-queries", headers=admin_b).json()["items"] == []
    assert client.post(f"{API}/pivot", headers=admin_b, json={"value": "203.0.113.7"}).json()["events"]["rows"] == []
    assert client.post(f"{API}/hunts/{h['id']}/notes", headers=admin_b, json={"body": "x"}).status_code == 404
    enable(events=False)          # hunting depends on events: effectively off
    assert client.get(f"{API}/hunts", headers=admin_a).status_code == 404
    enable(events=True, hunting=False)
    assert client.get(f"{API}/hunts", headers=admin_a).json()["detail"] == "module_disabled"
