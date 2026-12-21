"""SOAR API: playbook lifecycle (draft, validate, publish, versions, diff, revert), refusal at
publish, permissions, audit, approvals, kill switch, signed webhook with replay refusal,
tenant isolation and the module switch."""
from __future__ import annotations

import copy
import json
import time
import uuid

import pytest

from _module_helpers import restore_module_state
from conftest import auth_headers
from soar_support import audit_actions, switch, user
from veyrs.db import SessionLocal
from veyrs.features.soar import engine
from veyrs.services.itsm_inbound import sign

API = "/api/v1/soar"


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():
        switch(soar=True)
        yield


def _definition(*steps, triggers=None):
    steps = copy.deepcopy(steps)              # tests edit the result; REC must stay pristine
    return {"schema": 1, "start": steps[0]["id"], "triggers": triggers or [{"event": "manual"}], "inputs": [],
            "outputs": {"title": "{{ steps.r.title }}"}, "settings": {}, "steps": list(steps)}


REC = {"id": "r", "type": "recommend", "params": {"title": "hello {{ trigger.payload.who }}"}}


def test_module_off_answers_404(client, admin_a):
    switch(soar=False)
    r = client.get(f"{API}/playbooks", headers=admin_a)
    assert r.status_code == 404 and r.json()["detail"] == "module_disabled"


def test_playbook_lifecycle_and_audit(client, org_a, admin_a):
    r = client.post(f"{API}/playbooks", headers=admin_a, json={"name": "Hello world", "definition": _definition(REC)})
    assert r.status_code == 201 and r.json()["slug"] == "hello-world" and r.json()["current_version"] == 0
    pid = r.json()["id"]
    assert client.post(f"{API}/playbooks", headers=admin_a, json={"name": "Hello world"}).status_code == 409
    assert client.patch(f"{API}/playbooks/{pid}", headers=admin_a, json={"enabled": True}).status_code == 409
    v1 = client.post(f"{API}/playbooks/{pid}/publish", headers=admin_a, json={"notes": "first"})
    assert v1.status_code == 201 and v1.json()["version"]["version"] == 1
    assert v1.json()["version"]["step_classes"] == {"r": "recommendation"}
    again = client.post(f"{API}/playbooks/{pid}/publish", headers=admin_a)
    assert again.json()["version"]["version"] == 1                                 # unchanged draft: no new version
    evil = _definition(REC, {"id": "x", "type": "http_request", "params": {"url": "https://198.51.100.20/hook"}})
    evil["steps"][0]["next"] = "x"
    saved = client.put(f"{API}/playbooks/{pid}/draft", headers=admin_a, json={"definition": evil})
    assert saved.status_code == 200 and not saved.json()["validation"]["ok"]
    refused = client.post(f"{API}/playbooks/{pid}/publish", headers=admin_a)
    assert refused.status_code == 422
    assert any("arbitrary HTTP" in e["message"] for e in refused.json()["detail"]["errors"])
    good = _definition(dict(REC, params={"title": "v2 {{ trigger.payload.who }}"}))
    client.put(f"{API}/playbooks/{pid}/draft", headers=admin_a, json={"definition": good})
    v2 = client.post(f"{API}/playbooks/{pid}/publish", headers=admin_a)
    assert v2.json()["version"]["version"] == 2 and v2.json()["version"]["digest"] != v1.json()["version"]["digest"]
    versions = client.get(f"{API}/playbooks/{pid}/versions", headers=admin_a).json()["items"]
    assert [v["version"] for v in versions] == [2, 1]
    d = client.get(f"{API}/playbooks/{pid}/diff", headers=admin_a, params={"from": "1", "to": "2"}).json()["diff"]
    assert list(d["changed"]) == ["r"] and d["changed"]["r"]["params"]["to"]["title"].startswith("v2")
    back = client.post(f"{API}/playbooks/{pid}/revert", headers=admin_a, json={"version": 1})
    assert back.json()["draft"]["steps"][0]["params"]["title"].startswith("hello")
    assert client.get(f"{API}/playbooks/{pid}/versions/1", headers=admin_a).json()["definition"]["steps"][0]["id"] == "r"
    assert client.patch(f"{API}/playbooks/{pid}", headers=admin_a, json={"enabled": True}).json()["enabled"] is True
    run = client.post(f"{API}/playbooks/{pid}/run", headers=admin_a, json={"payload": {"who": "world"}})
    assert run.status_code == 202 and run.json()["run"]["state"] == "queued" and run.json()["run"]["version"] == 2
    rid = run.json()["run"]["id"]
    with SessionLocal() as s:
        engine.execute_due(s, org_a[0])
    detail = client.get(f"{API}/runs/{rid}", headers=admin_a).json()
    assert detail["state"] == "succeeded" and detail["outputs"]["title"] == "v2 world"
    assert detail["steps"][0]["class"] == "recommendation" and detail["steps"][0]["status"] == "succeeded"
    listing = client.get(f"{API}/runs", headers=admin_a, params={"playbook_id": pid}).json()
    assert listing["total"] == 1 and listing["states"]["succeeded"] == 1
    assert client.delete(f"{API}/playbooks/{pid}", headers=admin_a).status_code == 204
    actions = set(audit_actions(org_a[0], "soar."))
    assert {"soar.playbook.create", "soar.playbook.draft", "soar.playbook.publish", "soar.playbook.publish_refused",
            "soar.playbook.revert", "soar.playbook.update", "soar.run.start", "soar.playbook.delete"} <= actions


def test_permissions_by_role(client, org_a, admin_a):
    org_id, slug, _ = org_a
    _, analyst = user(org_id, ["soc-analyst"])                 # soar:read
    _, engineer = user(org_id, ["detection-engineer"])         # soar:read + write
    _, approver = user(org_id, ["sentinel-approver"])          # no soar permission at all
    _, nobody = user(org_id, ["read-only"])
    ah, eh, ph, nh = (auth_headers(client, e, slug) for e in (analyst, engineer, approver, nobody))
    assert client.get(f"{API}/playbooks", headers=ah).status_code == 200
    assert client.post(f"{API}/playbooks", headers=ah, json={"name": "x"}).status_code == 403
    assert client.get(f"{API}/playbooks", headers=nh).status_code == 403
    r = client.post(f"{API}/playbooks", headers=eh, json={"name": "Eng", "definition": _definition(REC)})
    assert r.status_code == 201
    assert client.post(f"{API}/playbooks/{r.json()['id']}/publish", headers=eh).status_code == 201
    assert client.post(f"{API}/kill-switch", headers=eh, json={"on": True}).status_code == 403   # soar:admin
    assert client.post(f"{API}/starters", headers=eh).status_code == 403
    assert client.delete(f"{API}/playbooks/{r.json()['id']}", headers=eh).status_code == 403  # soar:delete
    assert client.get(f"{API}/approvals", headers=ph).status_code == 200      # a Sentinel approver sees them
    assert client.get(f"{API}/playbooks", headers=ph).status_code == 403
    assert client.get(f"{API}/approvals", headers=nh).status_code == 403
    cat = client.get(f"{API}/catalogue", headers=ah).json()
    by_type = {s["type"]: s for s in cat["steps"]}
    assert by_type["propose_sentinel_action"]["class"] == "requires-approval"
    assert by_type["propose_sentinel_action"]["effect"] == "infrastructure_via_sentinel"
    assert all(s["effect"] != "infrastructure" for s in cat["steps"])
    assert not {"http_request", "shell", "script"} & set(by_type)
    t = client.post(f"{API}/expression/test", headers=ah, json={"expression": "__import__('os')", "data": {}}).json()
    assert t["ok"] is False and "unknown function" in t["error"]


def test_starters_approvals_and_kill_switch_over_the_api(client, org_a, admin_a, monkeypatch):
    from veyrs.features.soar import steps

    org_id, slug, _ = org_a
    monkeypatch.setattr(steps, "owner", lambda key, dotted, attr: (
        (lambda *a, **k: {"proposal_id": "P-9", "status": "pending_approval"}) if attr == "propose_action" else None))
    _, approver = user(org_id, ["sentinel-approver"])
    _, analyst = user(org_id, ["soc-analyst"])
    ph, ah = auth_headers(client, approver, slug), auth_headers(client, analyst, slug)
    created = client.post(f"{API}/starters", headers=admin_a).json()["created"]
    assert sorted(p["slug"] for p in created) == ["brute-force-block", "kev-internet-facing", "phishing-triage",
                                                  "sentinel-ineffective"]
    assert all(not p["enabled"] and p["current_version"] == 1 for p in created)
    assert client.post(f"{API}/starters", headers=admin_a).json()["created"] == []     # idempotent
    bf = next(p for p in created if p["slug"] == "brute-force-block")
    run = client.post(f"{API}/playbooks/{bf['id']}/run", headers=admin_a,
                      json={"payload": {"source_ip": "203.0.113.66", "category": "brute_force"}}).json()["run"]
    with SessionLocal() as s:
        engine.execute_due(s, org_id)
    pending = client.get(f"{API}/approvals", headers=ph).json()["items"]
    mine = [a for a in pending if a["run_id"] == run["id"]]
    assert mine and mine[0]["can_decide"] is True
    assert client.get(f"{API}/approvals", headers=ah).json()["items"][0]["can_decide"] is False
    assert client.post(f"{API}/approvals/{mine[0]['id']}/decide", headers=ah,
                       json={"decision": "approved"}).status_code == 403           # not the approver role
    ok = client.post(f"{API}/approvals/{mine[0]['id']}/decide", headers=ph,
                     json={"decision": "approved", "comment": "known attacker"})
    assert ok.status_code == 200 and ok.json()["state"] == "approved"
    with SessionLocal() as s:
        engine.execute_due(s, org_id)
    done = client.get(f"{API}/runs/{run['id']}", headers=admin_a).json()
    assert done["state"] == "succeeded" and done["outputs"]["proposal"] == "P-9" and done["approved_by"] == [approver]
    # Kill switch: active runs die, new ones are refused.
    second = client.post(f"{API}/playbooks/{bf['id']}/run", headers=admin_a,
                         json={"payload": {"source_ip": "203.0.113.67"}}).json()["run"]
    k = client.post(f"{API}/kill-switch", headers=admin_a, json={"on": True, "reason": "drill"})
    assert k.status_code == 200 and k.json()["kill_switch"] and k.json()["runs_killed"] == 1
    assert client.get(f"{API}/runs/{second['id']}", headers=admin_a).json()["state"] == "killed"
    assert client.post(f"{API}/playbooks/{bf['id']}/run", headers=admin_a, json={}).status_code == 409
    assert client.post(f"{API}/kill-switch", headers=admin_a, json={"on": False}).json()["kill_switch"] is False
    s = client.put(f"{API}/settings", headers=admin_a, json={"allowed_integration_ops": ["itsm.create_issue"]})
    assert s.status_code == 422
    assert client.put(f"{API}/settings", headers=admin_a, json={"max_concurrent_runs": 3}).json()[
        "max_concurrent_runs"] == 3
    assert {"soar.approval.approved", "soar.kill_switch.on", "soar.kill_switch.off",
            "soar.settings.update"} <= set(audit_actions(org_id, "soar."))


def _signed(client, url, body: dict, secret: str, *, ts: str | None = None, sig: str | None = None):
    raw = json.dumps(body).encode()
    ts = ts or str(int(time.time()))
    return client.post(url, content=raw, headers={"Content-Type": "application/json", "X-VEYRS-Timestamp": ts,
                                                  "X-VEYRS-Signature": sig or sign(secret, ts, raw)})


def test_signed_webhook_triggers_and_refuses_replays(client, org_a, admin_a):
    org_id, slug, _ = org_a
    hook = client.post(f"{API}/webhooks", headers=admin_a, json={"name": "Mail gateway", "slug": "mail-gw"})
    assert hook.status_code == 201
    secret, url = hook.json()["secret"], f"{API}/inbound/{slug}/mail-gw"
    assert "secret" not in client.get(f"{API}/webhooks", headers=admin_a).json()["items"][0]
    pb = client.post(f"{API}/playbooks", headers=admin_a, json={
        "name": "From the mail gateway", "definition": _definition(REC, triggers=[{"event": "webhook",
                                                                                   "webhook": "mail-gw"}])}).json()
    client.post(f"{API}/playbooks/{pb['id']}/publish", headers=admin_a)
    client.patch(f"{API}/playbooks/{pb['id']}", headers=admin_a, json={"enabled": True})
    body = {"who": "mail-gw", "message_id": "m-1"}
    ts = str(int(time.time()))
    raw = json.dumps(body).encode()
    first = _signed(client, url, body, secret, ts=ts)
    assert first.status_code == 202 and len(first.json()["runs"]) == 1
    replay = client.post(url, content=raw, headers={"Content-Type": "application/json", "X-VEYRS-Timestamp": ts,
                                                    "X-VEYRS-Signature": sign(secret, ts, raw)})
    assert replay.status_code == 401 and "replay" in replay.json()["detail"]
    assert _signed(client, url, body, secret, sig="sha256=" + "0" * 64).status_code == 401
    assert _signed(client, url, body, secret, ts=str(int(time.time()) - 3600)).status_code == 401
    assert client.post(url, json=body).status_code == 401
    assert _signed(client, f"{API}/inbound/{slug}/nope", body, secret).status_code == 404
    assert _signed(client, f"{API}/inbound/no-such-org/mail-gw", body, secret).status_code == 404
    rotated = client.post(f"{API}/webhooks/{hook.json()['id']}/rotate", headers=admin_a).json()["secret"]
    assert _signed(client, url, {"who": "old"}, secret).status_code == 401
    assert _signed(client, url, {"who": "new"}, rotated).status_code == 202
    assert "soar.webhook.inbound" in audit_actions(org_id, "soar.webhook")


def test_tenant_isolation(client, org_a, admin_a, admin_b):
    pb = client.post(f"{API}/playbooks", headers=admin_a, json={"name": "Only A", "definition": _definition(REC)}).json()
    client.post(f"{API}/playbooks/{pb['id']}/publish", headers=admin_a)
    run = client.post(f"{API}/playbooks/{pb['id']}/run", headers=admin_a, json={}).json()["run"]
    assert client.get(f"{API}/playbooks/{pb['id']}", headers=admin_b).status_code == 404
    assert client.post(f"{API}/playbooks/{pb['id']}/run", headers=admin_b, json={}).status_code == 404
    assert client.get(f"{API}/runs/{run['id']}", headers=admin_b).status_code == 404
    assert client.post(f"{API}/runs/{run['id']}/cancel", headers=admin_b).status_code == 404
    assert client.get(f"{API}/playbooks", headers=admin_b).json()["items"] == []
    assert client.post(f"{API}/runs/{run['id']}/cancel", headers=admin_a).json()["state"] == "cancelled"
    assert client.post(f"{API}/runs/{run['id']}/cancel", headers=admin_a).status_code == 409
    assert client.post(f"{API}/runs/{uuid.uuid4()}/compensate", headers=admin_a).status_code == 404
