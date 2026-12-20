"""Cases: CRUD, status and SLA, review policy, links (alerts, findings, assets,
tickets), automatic alert grouping, timeline, notes history, observables + TIP,
evidence chain of custody, merge, vulnerability correlation, notifications,
tenant isolation and the module switch."""
from __future__ import annotations

import datetime as dt
import io
import sys
import types
import uuid

import pytest
from sqlalchemy import select, text

from _module_helpers import restore_module_state
from detection_support import CASES, alerts, audit_actions, enable, reset, switch, user_headers
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.cases import service as svc
from veyrs.features.cases.models import Case
from veyrs.features.detection import alerts as alerts_mod

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():  # do not leak the switches into later files
        enable(True, cases=True)
        reset()
        yield
        reset()


def _alert(org, *, title="Brute force", sev="high", entities=None, key=None):  # noqa: ANN001
    with SessionLocal() as s:
        aid, created = alerts_mod.raise_alert(
            s, org, source_kind="rule", source_id="r1", title=title, severity=sev,
            entities=entities or [{"type": "user", "value": "alice"}],
            evidence={"events": []}, dedupe_key=key or uuid.uuid4().hex)
        s.commit()
        return aid


def _kev_asset(org, name="db-kev", ip="203.0.113.70"):  # noqa: ANN001
    from veyrs.models.assets import Asset
    from veyrs.models.vulnerability import Finding, Vulnerability

    with SessionLocal() as s:
        set_tenant(s, org)
        asset = Asset(organization_id=org, name=name, hostname=name, ip_addresses=[ip], asset_type="server")
        s.add(asset)
        s.flush()
        for i in range(3):
            v = Vulnerability(organization_id=org, internal_ref=f"KEV-{name}-{i}", title=f"KEV {i}",
                              severity="critical", kev=True)
            s.add(v)
            s.flush()
            s.add(Finding(organization_id=org, vulnerability_id=v.id, asset_id=asset.id, dedupe_key=f"{name}{i}",
                          title=f"KEV finding {i}", severity="critical", kev=True, state="new"))
        s.commit()
        return asset.id


def test_case_lifecycle_sla_and_review_policy(client, org_a, admin_a):
    org, slug, _ = org_a
    r = client.post(CASES, headers=admin_a, json={"title": "Ransomware on db01", "severity": "critical",
                                                  "tags": ["ransomware"],
                                                  "entities": [{"type": "host", "value": "db01"}]})
    assert r.status_code == 201, r.text
    case = r.json()
    assert case["number"] == 1 and case["priority"] == "P1" and case["tlp"] == "TLP:AMBER"
    created = dt.datetime.fromisoformat(case["created_at"])
    assert dt.datetime.fromisoformat(case["ack_due_at"]) - created == dt.timedelta(minutes=15)
    cid = case["id"]
    # status machine
    assert client.post(f"{CASES}/{cid}/status", headers=admin_a, json={"status": "resolved"}).status_code == 422
    r = client.post(f"{CASES}/{cid}/status", headers=admin_a, json={"status": "in_progress"})
    assert r.status_code == 200 and r.json()["acknowledged_at"]
    r = client.post(f"{CASES}/{cid}/status", headers=admin_a,
                    json={"status": "closed", "resolution": "true_positive"})
    assert r.status_code == 409 and "review" in r.json()["detail"]
    r = client.put(f"{CASES}/{cid}/review", headers=admin_a, json={"summary": "s", "complete": True})
    assert r.status_code == 422                                           # root cause + lessons required
    r = client.put(f"{CASES}/{cid}/review", headers=admin_a, json={
        "summary": "Encrypted shares", "root_cause": "Phished VPN credentials",
        "lessons_learned": "MFA on VPN", "actions": [{"title": "Enforce MFA", "owner": "IT"}], "complete": True})
    assert r.status_code == 200 and r.json()["completed_at"]
    r = client.post(f"{CASES}/{cid}/status", headers=admin_a, json={"status": "closed", "resolution": "true_positive"})
    assert r.status_code == 200 and r.json()["status"] == "closed"
    # severity change recomputes the SLA from creation
    r = client.post(CASES, headers=admin_a, json={"title": "Phishing", "severity": "low"})
    c2 = r.json()
    r = client.patch(f"{CASES}/{c2['id']}", headers=admin_a, json={"severity": "high", "tlp": "TLP:RED"})
    assert r.status_code == 200
    assert dt.datetime.fromisoformat(r.json()["resolve_due_at"]) - dt.datetime.fromisoformat(c2["created_at"]) \
        == dt.timedelta(minutes=1440)
    assert {"case.create", "case.status", "case.review", "case.edit"} <= set(audit_actions(org, "case."))


def test_links_ticket_and_vulnerability_context(client, org_a, admin_a):
    org = org_a[0]
    asset_id = _kev_asset(org)
    aid = _alert(org, entities=[{"type": "ip", "value": "203.0.113.70"}], sev="medium")
    r = client.post(CASES, headers=admin_a, json={"title": "Exploit attempt", "severity": "high",
                                                  "alert_ids": [str(aid)]})
    cid = r.json()["id"]
    # the alert knows its case and moved to escalated
    [a] = alerts(org)
    assert str(a.case_id) == cid and a.status == "escalated"
    detail = client.get(f"{CASES}/{cid}", headers=admin_a).json()
    vuln = detail["vulnerabilities"]
    assert vuln["kev_findings"] == 3 and vuln["summary"] == ["db-kev also has 3 KEV findings"]
    assert client.post(f"{CASES}/{cid}/links", headers=admin_a,
                       json={"kind": "asset", "ref_id": str(uuid.uuid4())}).status_code == 422
    assert client.post(f"{CASES}/{cid}/links", headers=admin_a,
                       json={"kind": "asset", "ref_id": str(asset_id)}).status_code == 201
    assert client.post(f"{CASES}/{cid}/links", headers=admin_a,
                       json={"kind": "sentinel_incident", "ref_id": "inc-42", "note": "blocked"}).status_code == 201
    r = client.post(f"{CASES}/{cid}/ticket", headers=admin_a, json={})
    assert r.status_code == 201, r.text
    assert r.json()["reference"].startswith("VEYRS-INC-")
    rel = client.get(f"{CASES}/{cid}/related", headers=admin_a).json()
    assert [x["kind"] for x in rel["alert"]] == ["alert"] and rel["alert"][0]["status"] == "escalated"
    assert rel["ticket"][0]["reference"].startswith("VEYRS-INC-") and rel["asset"][0]["label"] == "db-kev"
    assert rel["sentinel_incident"][0]["ref_id"] == "inc-42"
    link_id = rel["sentinel_incident"][0]["id"]
    assert client.delete(f"{CASES}/{cid}/links/{link_id}", headers=admin_a).status_code == 204


def test_automatic_grouping_by_entity(org_a):
    org = org_a[0]
    a1 = _alert(org, title="Brute force on alice")
    a2 = _alert(org, title="alice logged on after failures", sev="critical")
    a3 = _alert(org, title="Spray from 198.51.100.4", entities=[{"type": "ip", "value": "198.51.100.4"}])
    a4 = _alert(org, title="Low noise", sev="low", entities=[{"type": "user", "value": "alice"}])
    with SessionLocal() as s:
        set_tenant(s, org)
        cases = list(s.execute(select(Case).where(Case.organization_id == org).order_by(Case.number)).scalars())
        assert len(cases) == 2
        first = cases[0]
        assert first.auto_grouped and first.severity == "critical"          # raised by the second alert
        linked = {x["ref_id"] for x in svc.related(s, first)["alert"]}
    assert linked == {str(a1), str(a2)}
    by_id = {a.id: a for a in alerts(org)}
    assert by_id[a3].case_id is not None and by_id[a3].case_id != by_id[a1].case_id
    assert by_id[a4].case_id is None                                         # below min severity
    # grouping can be switched off
    from veyrs.features.cases.config import put_settings
    with SessionLocal() as s:
        put_settings(s, org, {"grouping": {"enabled": False}})
        s.commit()
    a5 = _alert(org, title="Another on alice")
    assert {a.id: a for a in alerts(org)}[a5].case_id is None


def test_timeline_is_chronological_and_includes_events(client, org_a, admin_a):
    from detection_support import ingest, make_rule, no_starter, run, win

    org = org_a[0]
    no_starter(org)
    t = (dt.datetime.now(UTC) - dt.timedelta(hours=1)).replace(second=0, microsecond=0)
    rid = make_rule(org, {"name": "Special logon", "rule_type": "vql", "severity": "high",
                          "definition": {"query": "event.dataset=windows.security winlog.event_id=4672"},
                          "entity_mapping": [{"type": "user", "field": "user.name"}],
                          "interval_seconds": 60}, deploy_at=t)
    ingest(org, [win(4672, t + dt.timedelta(seconds=5), SubjectUserName="nina",
                     Message="Special privileges assigned to new logon")],
           received_at=t + dt.timedelta(seconds=10))
    assert run(org, rid, t + dt.timedelta(minutes=2))["alerts"] == 1
    [alert] = [a for a in alerts(org) if a.source_kind == "rule"]
    assert alert.case_id is not None                                         # grouped automatically
    cid = str(alert.case_id)
    client.post(f"{CASES}/{cid}/notes", headers=admin_a, json={"body": "Looking at **nina**"})
    client.post(f"{CASES}/{cid}/status", headers=admin_a, json={"status": "in_progress"})
    items = client.get(f"{CASES}/{cid}/timeline", headers=admin_a).json()["items"]
    kinds = [i["kind"] for i in items]
    assert "event" in kinds and "alert" in kinds and "note" in kinds and "status" in kinds
    assert [i["ts"] for i in items] == sorted(i["ts"] for i in items)
    ev = next(i for i in items if i["kind"] == "event")
    assert ev["user"] == "nina" and ev["dataset"] == "windows.security"
    assert kinds.index("event") < kinds.index("note")                        # the event happened first


def test_notes_are_immutable_with_history(client, org_a, admin_a):
    org = org_a[0]
    cid = client.post(CASES, headers=admin_a, json={"title": "Notes"}).json()["id"]
    n1 = client.post(f"{CASES}/{cid}/notes", headers=admin_a, json={"body": "first version"}).json()["id"]
    r = client.post(f"{CASES}/{cid}/notes", headers=admin_a, json={"body": "second version", "supersedes_id": n1})
    assert r.status_code == 201
    assert client.post(f"{CASES}/{cid}/notes", headers=admin_a,
                       json={"body": "fork", "supersedes_id": n1}).status_code == 409
    notes = client.get(f"{CASES}/{cid}/notes", headers=admin_a).json()["items"]
    assert [n["body"] for n in notes] == ["first version", "second version"]
    assert notes[0]["superseded_by"] == notes[1]["id"]
    with SessionLocal() as s:
        set_tenant(s, org)
        with pytest.raises(Exception, match="immutable"):
            s.execute(text("UPDATE case_notes SET body = 'rewritten' WHERE id = :id"), {"id": n1})
        s.rollback()


def test_observables_with_tip_lookup(client, org_a, admin_a, monkeypatch):
    cid = client.post(CASES, headers=admin_a, json={"title": "IOC hunt"}).json()["id"]
    r = client.post(f"{CASES}/{cid}/observables", headers=admin_a, json={"type": "ip", "value": "203.0.113.5"})
    assert r.status_code == 201 and r.json()["tip_matches"] is None        # no TIP module: no lookup
    assert client.post(f"{CASES}/{cid}/observables", headers=admin_a,
                       json={"type": "ip", "value": "not-an-ip"}).status_code == 422
    fake = types.ModuleType("veyrs.features.tip.service")
    fake.lookup = lambda session, org_id, values: {v: [{"id": "ind-1", "type": "ipv4", "confidence": 80}]
                                                   for v in values if v.startswith("203.0.113.")}
    pkg = types.ModuleType("veyrs.features.tip")
    pkg.service = fake
    monkeypatch.setitem(sys.modules, "veyrs.features.tip", pkg)
    monkeypatch.setitem(sys.modules, "veyrs.features.tip.service", fake)
    monkeypatch.setattr(svc, "_other_enabled", lambda key: key == "tip" or key == "events")
    r = client.post(f"{CASES}/{cid}/observables", headers=admin_a,
                    json={"type": "domain", "value": "EVIL.example", "ioc": True})
    assert r.json()["value"] == "evil.example" and r.json()["tip_matches"] == []
    r = client.post(f"{CASES}/{cid}/observables/lookup", headers=admin_a)
    assert r.json() == {"available": True, "checked": 2, "matched": 1}
    obs = {o["value"]: o for o in client.get(f"{CASES}/{cid}/observables", headers=admin_a).json()["items"]}
    assert obs["203.0.113.5"]["tip_matches"][0]["id"] == "ind-1"


def test_evidence_custody(client, org_a, admin_a):
    org = org_a[0]
    cid = client.post(CASES, headers=admin_a, json={"title": "Evidence"}).json()["id"]
    payload = b"2026-11-29 10:00:01 sshd failed password for root from 198.51.100.4\n"
    r = client.post(f"{CASES}/{cid}/evidence", headers=admin_a,
                    files={"file": ("auth.log", io.BytesIO(payload), "text/plain")},
                    data={"description": "exported auth log"})
    assert r.status_code == 201, r.text
    ev = r.json()
    import hashlib
    assert ev["sha256"] == hashlib.sha256(payload).hexdigest() and ev["size_bytes"] == len(payload)
    detail = client.get(f"{CASES}/{cid}/evidence/{ev['id']}", headers=admin_a).json()
    assert "failed password" in detail["text_preview"]
    d = client.get(f"{CASES}/{cid}/evidence/{ev['id']}/download", headers=admin_a)
    assert d.status_code == 200 and d.content == payload
    assert d.headers["content-disposition"].startswith("attachment;") and d.headers["x-content-type-options"] == "nosniff"
    w = client.post(f"{CASES}/{cid}/evidence/{ev['id']}/withdraw", headers=admin_a, json={"reason": "wrong host"})
    assert w.status_code == 200 and w.json()["withdrawn_at"]
    assert len(client.get(f"{CASES}/{cid}/evidence", headers=admin_a).json()["items"]) == 1   # kept
    actions = audit_actions(org, "case.evidence.")
    assert actions == ["case.evidence.upload", "case.evidence.download", "case.evidence.withdraw"]


def test_merge_moves_links_and_closes_the_source(client, org_a, admin_a):
    org = org_a[0]
    a1, a2 = _alert(org, entities=[{"type": "host", "value": "h1"}]), _alert(org, entities=[{"type": "host", "value": "h2"}])
    with SessionLocal() as s:
        set_tenant(s, org)
        c1, c2 = (s.get(alerts_mod.Alert, a).case_id for a in (a1, a2))
    assert c1 and c2 and c1 != c2
    client.post(f"{CASES}/{c2}/observables", headers=admin_a, json={"type": "host", "value": "h2"})
    client.post(f"{CASES}/{c2}/tasks", headers=admin_a, json={"title": "Image h2"})
    client.post(f"{CASES}/{c2}/notes", headers=admin_a, json={"body": "h2 note"})
    r = client.post(f"{CASES}/{c1}/merge", headers=admin_a, json={"case_ids": [str(c2)]})
    assert r.status_code == 200 and r.json()["merged"] == 1
    src = client.get(f"{CASES}/{c2}", headers=admin_a).json()
    assert src["status"] == "closed" and src["resolution"] == "duplicate" and src["merged_into_id"] == str(c1)
    rel = client.get(f"{CASES}/{c1}/related", headers=admin_a).json()
    assert {x["ref_id"] for x in rel["alert"]} == {str(a1), str(a2)}
    assert rel["merged_cases"][0]["id"] == str(c2)
    assert [t["title"] for t in client.get(f"{CASES}/{c1}/tasks", headers=admin_a).json()["items"]] == ["Image h2"]
    assert any(i.get("body") == "h2 note" for i in client.get(f"{CASES}/{c1}/timeline", headers=admin_a).json()["items"])
    assert {a.case_id for a in alerts(org)} == {c1}
    assert client.post(f"{CASES}/{c2}/status", headers=admin_a, json={"status": "in_progress"}).status_code == 409


def test_assignment_notifies_and_sla_breach_escalates(client, org_a, admin_a):
    from veyrs.models.workflow import Notification

    org, slug, _ = org_a
    analyst_h, analyst_id = user_headers(client, admin_a, slug, ["soc-analyst"])
    cid = client.post(CASES, headers=admin_a, json={"title": "Assign me", "severity": "high"}).json()["id"]
    r = client.post(f"{CASES}/{cid}/assign", headers=admin_a, json={"assignee_id": str(analyst_id)})
    assert r.status_code == 200 and r.json()["assignee_id"] == str(analyst_id)
    with SessionLocal() as s:
        set_tenant(s, org)
        sent = list(s.execute(select(Notification).where(Notification.recipient_user_id == analyst_id)).scalars())
    assert {n.event for n in sent} == {"case.assigned"} and "#" in sent[0].subject
    # the analyst (case:write) can work it, but not change settings
    assert client.post(f"{CASES}/{cid}/tasks", headers=analyst_h, json={"title": "Contain"}).status_code == 201
    assert client.put(f"{CASES}/settings", headers=analyst_h, json={}).status_code == 403
    # an unacknowledged case past its deadline is escalated by the SLA scan
    cid2 = client.post(CASES, headers=admin_a, json={"title": "Ignored", "severity": "critical"}).json()["id"]
    with SessionLocal() as s:
        set_tenant(s, org)
        assert svc.sla_scan(s, org, now=dt.datetime.now(UTC) + dt.timedelta(minutes=20)) == 1
        s.commit()
    c = client.get(f"{CASES}/{cid2}", headers=admin_a).json()
    assert c["sla_ack_breached"] and c["escalation_level"] == 1 and c["priority"] == "P1"
    with SessionLocal() as s:
        set_tenant(s, org)
        assert svc.sla_scan(s, org, now=dt.datetime.now(UTC) + dt.timedelta(minutes=21)) == 0   # once


def test_tenant_isolation_and_module_switch(client, org_a, org_b, admin_a, admin_b):
    cid = client.post(CASES, headers=admin_a, json={"title": "Private"}).json()["id"]
    assert client.get(f"{CASES}/{cid}", headers=admin_b).status_code == 404
    assert client.get(CASES, headers=admin_b).json()["total"] == 0
    assert client.post(f"{CASES}/{cid}/notes", headers=admin_b, json={"body": "x"}).status_code == 404
    aid = _alert(org_a[0], sev="low")
    assert client.post(CASES, headers=admin_b, json={"title": "steal", "alert_ids": [str(aid)]}).status_code == 422
    switch(cases=False)
    try:
        assert client.get(CASES, headers=admin_a).status_code == 404
        with SessionLocal() as s:
            assert svc.open_case(s, org_a[0], title="x", severity="high", source_kind="xdr", source_id="1",
                                 entities=[], evidence={}) is None
    finally:
        switch(cases=True)
    # cases depends on detection: detection off takes cases down too
    switch(detection=False)
    try:
        assert client.get(CASES, headers=admin_a).status_code == 404
    finally:
        switch(detection=True)
