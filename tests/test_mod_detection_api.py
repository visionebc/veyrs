"""Detection API: lifecycle with role separation (author != approver), versions
and diff, Sigma import, starter content, coverage, triage permissions,
suppressions/exceptions validation, audit, tenant isolation, the module switch."""
from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import text

from _module_helpers import restore_module_state
from detection_support import API, alerts, audit_actions, enable, reset, switch, user_headers, win
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.detection import alerts as alerts_mod, starter

UTC = dt.timezone.utc
FAILED = "event.dataset=windows.security winlog.event_id=4625"
RULE = {"name": "Brute force (API)", "rule_type": "vql", "severity": "medium",
        "definition": {"query": FAILED, "group_by": ["user.name"],
                       "threshold": {"func": "count", "op": ">=", "value": 3}},
        "entity_mapping": [{"type": "user", "field": "user.name"}], "lookback_seconds": 300,
        "technique_ids": ["T1110.001"], "false_positive_notes": "service accounts",
        "data_dependencies": ["windows.security"], "logic_notes": "count failures per user"}


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():  # do not leak the switches into later files
        enable(True)
        reset()
        yield
        reset()


def test_lifecycle_requires_a_second_person(client, org_a, admin_a):
    org, slug, _ = org_a
    alice, _ = user_headers(client, admin_a, slug, ["detection-engineer"])
    bob, _ = user_headers(client, admin_a, slug, ["detection-engineer"])
    analyst, _ = user_headers(client, admin_a, slug, ["soc-analyst"])
    assert client.post(f"{API}/rules", headers=analyst, json=RULE).status_code == 403
    r = client.post(f"{API}/rules", headers=alice, json=RULE)
    assert r.status_code == 201, r.text
    rule = r.json()
    rid = rule["id"]
    assert rule["status"] == "draft" and rule["current_version"] == 1 and rule["key"] == "brute-force-api"
    assert rule["definition"]["result_kind"] == "events"

    def act(h, action, **kw):  # noqa: ANN001, ANN003
        return client.post(f"{API}/rules/{rid}/transition", headers=h, json={"action": action, **kw})

    assert act(alice, "submit_review").status_code == 409                    # draft -> review: no
    assert act(alice, "submit_test").json()["status"] == "testing"
    assert act(alice, "submit_review").status_code == 409                    # not tested yet
    t0 = dt.datetime.now(UTC) - dt.timedelta(minutes=30)
    samples = [win(4625, t0 + dt.timedelta(seconds=i), user="zoe") for i in range(4)]
    r = client.post(f"{API}/rules/{rid}/test", headers=alice, json={"mode": "samples", "samples": samples,
                                                                     "kind": "windows"})
    assert r.status_code == 200 and r.json()["ok"] and r.json()["hit_count"] == 1, r.text
    assert act(alice, "submit_review").json()["status"] == "review"
    r = act(alice, "approve")
    assert r.status_code == 403 and "four eyes" in r.json()["detail"]
    assert act(bob, "reject").status_code == 422                             # a reason is required
    r = act(bob, "approve")
    assert r.status_code == 200 and r.json()["approved_by_label"] and r.json()["status"] == "approved"
    r = act(alice, "deploy")
    assert r.status_code == 200
    live = r.json()
    assert live["status"] == "deployed" and live["deployed_version"] == 1 and live["enabled"]
    # a live rule is edited through tuning; the deployed version keeps running
    assert client.patch(f"{API}/rules/{rid}", headers=alice, json={"severity": "high"}).status_code == 409
    act(alice, "tune")
    r = client.patch(f"{API}/rules/{rid}", headers=alice, json={"severity": "high", "change_note": "raise"})
    assert r.json()["current_version"] == 2 and r.json()["deployed_version"] == 1
    diff = client.get(f"{API}/rules/{rid}/diff", headers=alice, params={"a": 1, "b": 2}).json()
    assert diff["changed_fields"] == ["severity"] and any('"high"' in line for line in diff["diff"])
    versions = client.get(f"{API}/rules/{rid}/versions", headers=analyst).json()["items"]
    assert [(v["version"], v["deployed"]) for v in versions] == [(2, False), (1, True)]
    history = [h["action"] for h in client.get(f"{API}/rules/{rid}/history", headers=alice).json()["items"]]
    assert history[:3] == ["edited", "tune", "deploy"]
    acts = audit_actions(org, "detection.rule.")
    for a in ("detection.rule.create", "detection.rule.test", "detection.rule.approve",
              "detection.rule.deploy", "detection.rule.edit"):
        assert a in acts
    # versions are immutable in the database itself
    with SessionLocal() as s:
        set_tenant(s, org)
        with pytest.raises(Exception, match="immutable"):
            s.execute(text("UPDATE detection_rule_versions SET change_note = 'x' WHERE rule_id = :r"), {"r": rid})
        s.rollback()
    # deletion: only never-deployed rules
    assert client.delete(f"{API}/rules/{rid}", headers=admin_a).status_code == 409
    draft = client.post(f"{API}/rules", headers=alice, json={**RULE, "name": "throwaway"}).json()
    assert client.delete(f"{API}/rules/{draft['id']}", headers=alice).status_code == 403   # no delete perm
    assert client.delete(f"{API}/rules/{draft['id']}", headers=admin_a).status_code == 204


def test_rule_validation_errors_are_clear(client, admin_a):
    bad = [
        ({**RULE, "definition": {"query": "event.dataset=x |"}}, "query"),
        ({**RULE, "definition": {"query": "earliest=-1h event.dataset=x"}}, "earliest"),
        ({**RULE, "definition": {"query": FAILED, "threshold": {"func": "sum", "op": ">"}}}, "needs a field"),
        ({**RULE, "definition": {"query": FAILED + " | stats count() by user.name",
                                 "threshold": {"func": "count", "value": 2}}}, "already aggregates"),
        ({**RULE, "definition": {"query": FAILED, "group_by": ["not a field"]}}, "group_by"),
        ({**RULE, "entity_mapping": [{"type": "planet", "field": "user.name"}]}, "entity type"),
        ({**RULE, "technique_ids": ["X1"]}, "ATT&CK"),
        ({"rule_type": "sigma", "definition": {"yaml": "title: t\nlogsource: {product: amiga}\n"
                                                        "detection: {a: {x: 1}, condition: a}"}}, "Sigma"),
        ({"name": "s", "rule_type": "sequence", "definition": {"by": ["user.name"], "steps": [{"query": FAILED}]}},
         "2 to 6"),
        ({"name": "c", "rule_type": "correlation", "definition": {"min_distinct_rules": 1}}, "min_distinct_rules"),
    ]
    for payload, message in bad:
        r = client.post(f"{API}/rules", headers=admin_a, json=payload)
        assert r.status_code == 422, (payload, r.text)
        assert message.lower() in str(r.json()["detail"]).lower(), (message, r.text)


def test_sigma_import_and_compile_preview(client, admin_a):
    two = starter.ADMIN_GROUP_SIGMA + "---\n" + starter.SERVICE_INSTALL_SIGMA
    prev = client.post(f"{API}/sigma/compile", headers=admin_a, json={"yaml": two})
    assert prev.status_code == 200
    titles = [r["title"] for r in prev.json()["rules"]]
    assert titles == ["Member added to a privileged group", "New service installed"]
    assert prev.json()["rules"][0]["compiled"]["vql"].startswith("event.dataset=windows.security | where")
    r = client.post(f"{API}/sigma/import", headers=admin_a, json={"yaml": two})
    assert r.status_code == 201, r.text
    items = r.json()["items"]
    assert [i["status"] for i in items] == ["draft", "draft"] and items[0]["severity"] == "high"
    full = client.get(f"{API}/rules/{items[1]['id']}", headers=admin_a).json()
    assert "7045" in full["definition"]["yaml"] and "4728" not in full["definition"]["yaml"]
    assert full["technique_ids"] == ["T1543.003"] and full["source_meta"]["sigma_id"] == "veyrs-starter-service-install"
    bad = client.post(f"{API}/sigma/import", headers=admin_a, json={"yaml": "title: x\nlogsource: {product: windows}\n"
                                                                           "detection: {a: {x|expand: '%p%'}, condition: a}"})
    assert bad.status_code == 422 and "placeholders" in bad.json()["detail"]["message"]
    ls = client.get(f"{API}/sigma/logsources", headers=admin_a).json()
    assert {"product": "windows", "service": "security"}.items() <= ls["items"][0].items()


def test_starter_content_and_attack_coverage(client, org_a, admin_a):
    r = client.post(f"{API}/rules/starter", headers=admin_a, json={})
    assert r.status_code == 200 and r.json()["installed"] == len(starter.STARTER)
    assert client.post(f"{API}/rules/starter", headers=admin_a, json={}).json()["installed"] == 0
    rules = client.get(f"{API}/rules", headers=admin_a, params={"q": "starter"}).json()["items"]
    assert len(rules) == len(starter.STARTER)
    assert all(r["status"] == "deployed" and not r["enabled"] and r["builtin"] for r in rules)
    cov = client.get(f"{API}/attack/coverage", headers=admin_a).json()
    assert cov["summary"]["covered"] == 0 and "MITRE" in cov["attribution"]
    brute = next(r for r in rules if r["key"] == "starter.win-brute-force")
    assert client.post(f"{API}/rules/{brute['id']}/enable", headers=admin_a).json()["enabled"]
    cov = client.get(f"{API}/attack/coverage", headers=admin_a).json()
    cred = next(t for t in cov["tactics"] if t["shortname"] == "credential-access")
    t1110 = next(t for t in cred["techniques"] if t["id"] == "T1110")
    assert t1110["rules"] == 1 and t1110["direct"] == 0
    assert next(s for s in t1110["subtechniques"] if s["id"] == "T1110.001")["rules"] == 1
    assert cov["summary"]["covered"] == 1
    every = client.get(f"{API}/attack/coverage", headers=admin_a, params={"include_disabled": True}).json()
    assert every["summary"]["covered"] == 5      # T1110, T1098, T1543, T1190, T1499
    found = client.get(f"{API}/attack/techniques", headers=admin_a, params={"q": "brute"}).json()["items"]
    assert any(t["id"] == "T1110" for t in found)


def test_triage_permissions_and_isolation(client, org_a, org_b, admin_a, admin_b):
    org, slug, _ = org_a
    analyst, analyst_id = user_headers(client, admin_a, slug, ["soc-analyst"])
    auditor, _ = user_headers(client, admin_a, slug, ["auditor"])
    with SessionLocal() as s:
        aid, _ = alerts_mod.raise_alert(s, org, source_kind="rule", source_id="x", title="Test alert",
                                        severity="high", entities=[{"type": "host", "value": "ws9"}],
                                        evidence={"events": []}, dedupe_key="api-test")
        s.commit()
    q = client.get(f"{API}/alerts", headers=analyst, params={"status": "open"}).json()
    assert q["total"] == 1 and q["items"][0]["title"] == "Test alert"
    assert client.patch(f"{API}/alerts/{aid}", headers=auditor, json={"status": "acknowledged"}).status_code == 403
    r = client.patch(f"{API}/alerts/{aid}", headers=analyst, json={"assign_to_me": True, "status": "investigating",
                                                                     "note": "on it"})
    assert r.status_code == 200 and r.json()["assignee_id"] == str(analyst_id)
    assert client.patch(f"{API}/alerts/{aid}", headers=analyst, json={"status": "closed"}).status_code == 422
    assert client.patch(f"{API}/alerts/{aid}", headers=analyst,
                        json={"status": "closed", "resolution": "benign_positive"}).status_code == 200
    assert client.patch(f"{API}/alerts/{aid}", headers=analyst, json={"status": "new"}).status_code == 409
    detail = client.get(f"{API}/alerts/{aid}", headers=auditor).json()
    assert [h["kind"] for h in detail["history"]][:3] == ["created", "assign", "status"]
    assert "detection.alert.triage" in audit_actions(org, "detection.alert.")
    # the other tenant sees nothing
    assert client.get(f"{API}/alerts/{aid}", headers=admin_b).status_code == 404
    assert client.get(f"{API}/alerts", headers=admin_b).json()["total"] == 0
    assert client.patch(f"{API}/alerts/{aid}", headers=admin_b, json={"status": "acknowledged"}).status_code == 404
    rule = client.post(f"{API}/rules", headers=admin_a, json=RULE).json()
    assert client.get(f"{API}/rules/{rule['id']}", headers=admin_b).status_code == 404
    assert client.post(f"{API}/exceptions", headers=admin_b, json={
        "rule_id": rule["id"], "conditions": [{"field": "user.name", "value": "x"}], "reason": "steal",
        "expires_at": (dt.datetime.now(UTC) + dt.timedelta(days=1)).isoformat()}).status_code == 422


def test_suppression_and_exception_validation(client, org_a, admin_a):
    now = dt.datetime.now(UTC)
    good = {"conditions": [{"field": "host.name", "op": "equals", "value": "scanner01"}], "reason": "vuln scanner"}
    assert client.post(f"{API}/exceptions", headers=admin_a,
                       json={**good, "expires_at": (now - dt.timedelta(hours=1)).isoformat()}).status_code == 422
    assert client.post(f"{API}/exceptions", headers=admin_a,
                       json={**good, "expires_at": (now + dt.timedelta(days=400)).isoformat()}).status_code == 422
    r = client.post(f"{API}/exceptions", headers=admin_a, json={**good, "expires_at": (now + dt.timedelta(days=30)).isoformat()})
    assert r.status_code == 201 and not r.json()["expired"]
    assert client.post(f"{API}/exceptions", headers=admin_a, json={
        **good, "conditions": [{"field": "host.name", "op": "regex", "value": "x"}],
        "expires_at": (now + dt.timedelta(days=1)).isoformat()}).status_code == 422
    r = client.post(f"{API}/suppressions", headers=admin_a, json={
        "name": "maintenance", **good, "starts_at": now.isoformat(),
        "ends_at": (now - dt.timedelta(minutes=1)).isoformat()})
    assert r.status_code == 422
    r = client.post(f"{API}/suppressions", headers=admin_a, json={
        "name": "maintenance", "reason": "patching", "ends_at": (now + dt.timedelta(hours=2)).isoformat(),
        "conditions": [{"field": "entity.ip", "op": "cidr", "value": "198.51.100.0/24"}]})
    assert r.status_code == 201 and r.json()["active"]
    sid = r.json()["id"]
    assert client.patch(f"{API}/suppressions/{sid}", headers=admin_a, json={"enabled": False}).json()["active"] is False
    assert client.delete(f"{API}/suppressions/{sid}", headers=admin_a).status_code == 204
    acts = audit_actions(org_a[0], "detection.")
    assert {"detection.exception.create", "detection.suppression.create", "detection.suppression.edit",
            "detection.suppression.delete"} <= set(acts)


def test_settings_and_module_off(client, org_a, admin_a):
    org, slug, _ = org_a
    engineer, _ = user_headers(client, admin_a, slug, ["detection-engineer"])
    assert client.put(f"{API}/settings", headers=engineer, json={"max_scan_rows": 500}).status_code == 403
    assert client.put(f"{API}/settings", headers=admin_a, json={"max_scan_rows": 5}).status_code == 422
    r = client.put(f"{API}/settings", headers=admin_a, json={"max_scan_rows": 500, "notable_severity": "critical"})
    assert r.status_code == 200 and r.json()["max_scan_rows"] == 500
    switch(detection=False)
    try:
        assert client.get(f"{API}/rules", headers=admin_a).status_code == 404
        assert client.get(f"{API}/alerts", headers=admin_a).status_code == 404
        from veyrs.features.detection import scheduler
        assert scheduler.run_due() == "detection is off"
    finally:
        switch(detection=True)
    # detection depends on events: events off takes detection down
    switch(events=False)
    try:
        assert client.get(f"{API}/rules", headers=admin_a).status_code == 404
    finally:
        switch(events=True)
    assert alerts(org) == []
    assert uuid.UUID(org.hex)
