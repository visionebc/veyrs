"""Sentinel API: RBAC, tenant isolation, secrets never returned, SATOM peer, modes, feed."""
from __future__ import annotations

import datetime as dt
import json
import uuid

import httpx
import pytest

from _module_helpers import restore_module_state

from events_support import user_headers
from sentinel_support import API, arm, enable, ingest_waf, make_device, reset, waf_line
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.sentinel import peer
from veyrs.features.sentinel.models import SentinelAction, SentinelIncident

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():
        enable(True)
        reset()
        yield
        reset()


def _incident(org, src="203.0.113.9"):  # noqa: ANN001, ANN202
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        set_tenant(s, org)
        inc = SentinelIncident(organization_id=org, ref=f"SNT-A-{uuid.uuid4().hex[:6]}",
                               first_seen=now, last_seen=now, equipment="fw-lab", product="fortiweb",
                               policy="pol-web", src_ip=src, attack_family="sqli", score=95,
                               severity="high")
        s.add(inc)
        s.commit()
        return str(inc.id)


def test_module_off_is_404(client, admin_a):
    enable(False)
    r = client.get(f"{API}/status", headers=admin_a)
    assert r.status_code == 404 and r.json()["detail"] == "module_disabled"


def test_read_write_admin_separation(client, org_a, admin_a):
    org, slug, _ = org_a
    analyst = user_headers(client, admin_a, slug, ["soc-analyst"])
    approver = user_headers(client, admin_a, slug, ["sentinel-approver"])
    assert client.get(f"{API}/status", headers=analyst).status_code == 200
    make_device(org)
    arm(org)
    inc = _incident(org)
    r = client.post(f"{API}/incidents/{inc}/propose", headers=analyst, json={"action_type": "block_ip"})
    assert r.status_code == 403
    r = client.post(f"{API}/incidents/{inc}/propose", headers=approver, json={"action_type": "block_ip"})
    assert r.status_code == 200, r.text
    action = r.json()
    assert len(action["checks"]) == 13
    r = client.post(f"{API}/actions/{action['id']}/approve", headers=analyst, json={})
    assert r.status_code == 403
    r = client.post(f"{API}/actions/{action['id']}/approve", headers=approver, json={"note": "ok"})
    assert r.status_code == 403 and "another Sentinel approver" in r.text      # their own proposal
    r = client.post(f"{API}/actions/{action['id']}/approve", headers=admin_a, json={"note": "ok"})
    assert r.status_code == 200 and r.json()["status"] == "queued", r.text
    assert client.put(f"{API}/settings", headers=approver,
                      json={"values": {"baseline_k": 5}}).status_code == 403
    assert client.put(f"{API}/settings", headers=admin_a,
                      json={"values": {"baseline_k": 5}}).status_code == 200
    detail = client.get(f"{API}/incidents/{inc}", headers=analyst).json()
    assert detail["actions"][0]["status"] == "queued"
    assert {e["action"] for e in detail["audit"]} >= {"sentinel.proposal.created",
                                                       "sentinel.controls.evaluated",
                                                       "sentinel.action.authorized"}


def test_incident_detail_reads_action_results_in_one_query(client, org_a, admin_a):
    """AUD-03: one query for every action's results, each action keeping its own, oldest first."""
    from sqlalchemy import event

    from veyrs.db import engine
    from veyrs.features.sentinel.models import SentinelActionResult

    org = org_a[0]
    inc = _incident(org)
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        set_tenant(s, org)
        for n in range(3):
            a = SentinelAction(organization_id=org, incident_id=uuid.UUID(inc), correlation_id=f"c{n}",
                               action_type="block_ip", target="203.0.113.9", proposed_by="test")
            s.add(a)
            s.flush()
            for k in (2, 1):
                s.add(SentinelActionResult(organization_id=org, action_id=a.id, phase=f"p{n}-{k}",
                                           at=now - dt.timedelta(minutes=k), verdict="ok"))
        s.commit()
    seen: list[str] = []

    def count(conn, cursor, statement, *args):  # noqa: ANN001, ANN002
        if "FROM sentinel_action_results" in statement:
            seen.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        detail = client.get(f"{API}/incidents/{inc}", headers=admin_a).json()
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert len(seen) == 1, len(seen)
    assert sorted([r["phase"] for r in a["results"]] for a in detail["actions"]) == [
        ["p0-2", "p0-1"], ["p1-2", "p1-1"], ["p2-2", "p2-1"]]


def test_cross_tenant_incident_is_404(client, org_a, org_b, admin_b):
    inc = _incident(org_a[0])
    assert client.get(f"{API}/incidents/{inc}", headers=admin_b).status_code == 404
    assert client.get(f"{API}/incidents", headers=admin_b).json()["items"] == []


def test_secrets_are_never_returned(client, admin_a):
    r = client.put(f"{API}/metrics-token", headers=admin_a, json={"token": "mt-very-secret-1"})
    assert r.status_code == 200 and r.json() == {"metrics_token_set": True}
    s = client.get(f"{API}/settings", headers=admin_a)
    assert s.json()["metrics_token_set"] is True and "mt-very-secret-1" not in s.text
    r = client.put(f"{API}/peer", headers=admin_a,
                   json={"url": "https://198.51.100.30", "token": "fmk_peer_secret_2"})
    assert r.status_code == 200 and r.json()["peer"]["token_set"] is True
    assert "fmk_peer_secret_2" not in r.text
    assert "fmk_peer_secret_2" not in client.get(f"{API}/peer", headers=admin_a).text
    assert "credentials.json" not in client.get(f"{API}/devices", headers=admin_a).text


class FakeSatom:
    """The SATOM side of findings/satom-delegation.patch, as an httpx transport."""

    def __init__(self, *, honours: bool = True) -> None:
        self.honours = honours
        self.state = {"response_enabled": True, "delegated": False}
        self.calls: list = []

    def doc(self) -> dict:
        active = self.state["response_enabled"] and not self.state["delegated"]
        return {"responder_active": active, "delegated": self.state["delegated"],
                "response_enabled": self.state["response_enabled"], "mode": "alert_block"}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append((request.method, request.headers.get("authorization")))
        if not request.url.path.endswith("/api/v1/sentinel/coordination"):
            return httpx.Response(404, json={"error": "not_found"})
        if request.method == "PUT":
            body = json.loads(request.content or b"{}")
            if self.honours and body.get("delegate") is True:
                self.state.update(delegated=True, response_enabled=False)
        return httpx.Response(200, json=self.doc())


def test_arming_requests_delegation_reads_back_and_refuses_if_peer_still_active(client, org_a, admin_a):
    fake = FakeSatom(honours=False)
    peer.set_transport(httpx.MockTransport(fake))
    client.put(f"{API}/peer", headers=admin_a, json={"url": "https://198.51.100.30", "token": "t0k"})
    r = client.put(f"{API}/settings", headers=admin_a, json={"values": {"response_enabled": True}})
    assert r.status_code == 409 and r.json()["detail"]["error"] == "peer_responder_active"
    assert client.get(f"{API}/settings", headers=admin_a).json()["values"]["response_enabled"] is False
    assert ("PUT", "Bearer t0k") in fake.calls
    hist = client.get(f"{API}/peer", headers=admin_a).json()["history"]
    assert {"refused_enable", "delegate_request", "readback"} <= {h["kind"] for h in hist}


def test_peer_that_delegates_allows_arming_and_manual_revert_disarms(client, org_a, admin_a):
    from veyrs.features.sentinel import actions

    org = org_a[0]
    fake = FakeSatom(honours=True)
    peer.set_transport(httpx.MockTransport(fake))
    client.put(f"{API}/peer", headers=admin_a, json={"url": "https://198.51.100.30", "token": "t0k"})
    r = client.put(f"{API}/settings", headers=admin_a, json={"values": {"response_enabled": True}})
    assert r.status_code == 200, r.text
    p = client.get(f"{API}/peer", headers=admin_a).json()["peer"]
    assert p["state"] == "delegated" and p["responder_active"] is False
    with SessionLocal() as s:
        set_tenant(s, org)
        assert peer.clearance(s, org)[0] == actions.PASS
    r = client.post(f"{API}/peer/revert", headers=admin_a, json={"reason": "VEYRS maintenance"})
    assert r.status_code == 200 and r.json()["peer"]["state"] == "reverted"
    assert client.get(f"{API}/settings", headers=admin_a).json()["values"]["response_enabled"] is False
    with SessionLocal() as s:
        set_tenant(s, org)
        assert peer.clearance(s, org)[0] == actions.FAIL
    # a revert is never undone by a sync: only a person clears it
    client.post(f"{API}/peer/sync", headers=admin_a)
    assert client.get(f"{API}/peer", headers=admin_a).json()["peer"]["state"] == "reverted"


def test_peer_without_coordination_api_is_unknown_for_control_13(client, org_a, admin_a):
    from veyrs.features.sentinel import actions

    org = org_a[0]
    peer.set_transport(httpx.MockTransport(lambda r: httpx.Response(404, json={})))
    client.put(f"{API}/peer", headers=admin_a, json={"url": "https://198.51.100.30", "token": "t"})
    client.post(f"{API}/peer/sync", headers=admin_a)
    assert client.get(f"{API}/peer", headers=admin_a).json()["peer"]["state"] == "unsupported"
    with SessionLocal() as s:
        set_tenant(s, org)
        assert peer.clearance(s, org)[0] == actions.UNKNOWN


def test_modes_are_derived_and_ultra_high_needs_acknowledgement(client, admin_a):
    cat = client.get(f"{API}/catalog", headers=admin_a).json()
    assert cat["mode"] in ("alert_only", "custom") and len(cat["controls"]) == 13
    r = client.post(f"{API}/mode", headers=admin_a, json={"mode": "ultra_high"})
    assert r.status_code == 422
    r = client.post(f"{API}/mode", headers=admin_a, json={"mode": "ultra_high",
                                                          "acknowledge": cat["ack_text"]})
    assert r.status_code == 200, r.text
    cat = client.get(f"{API}/catalog", headers=admin_a).json()
    assert cat["mode"] == "ultra_high"
    pol = {p["action_type"]: p for p in cat["policies"]}
    assert pol["block_ip"]["level"] == 3 and pol["block_country"]["level"] == 1   # capped
    client.put(f"{API}/settings", headers=admin_a, json={"values": {"baseline_k": 3.5}})
    assert client.get(f"{API}/catalog", headers=admin_a).json()["mode"] == "custom"
    s = client.get(f"{API}/settings", headers=admin_a).json()
    assert s["risk_ack"]["by"] and "protect_cidrs" in s["values"]   # containment untouched


def test_feed_is_read_only_tokenised_and_renders_live(client, org_a, admin_a):
    org, slug, _ = org_a
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        set_tenant(s, org)
        for ip, exp in (("203.0.113.40", now + dt.timedelta(minutes=10)),
                        ("203.0.113.41", now - dt.timedelta(minutes=1)),
                        ("198.19.12.9", now + dt.timedelta(minutes=10))):
            s.add(SentinelAction(organization_id=org, correlation_id="c", action_type="block_ip",
                                 target=ip, proposed_by="t", status="applied", applied_at=now,
                                 expires_at=exp))
        s.commit()
    base = f"/api/v1/sentinel/feed/{slug}"
    assert client.get(f"{base}/anything/blocklist.txt").status_code == 404     # no token yet
    token = client.post(f"{API}/feed/rotate", headers=admin_a).json()["token"]
    assert client.get(f"{base}/{token}/blocklist.txt").status_code == 404      # feed disabled
    client.put(f"{API}/settings", headers=admin_a, json={"values": {"feed_enabled": True}})
    r = client.get(f"{base}/{token}/blocklist.txt")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    lines = [ln for ln in r.text.splitlines() if not ln.startswith("#")]
    assert lines == ["203.0.113.40"]                    # expired and protected are not served
    assert "generated_at=" in r.text and "stale_after=" in r.text
    assert client.get(f"{base}/wrong-{token}/blocklist.txt").status_code == 404
    assert client.get(f"/api/v1/sentinel/feed/no-such-org/{token}/blocklist.txt").status_code == 404
    token2 = client.post(f"{API}/feed/rotate", headers=admin_a).json()["token"]
    assert client.get(f"{base}/{token}/blocklist.txt").status_code == 404      # no grace period
    assert client.get(f"{base}/{token2}/blocklist.txt").status_code == 200
    assert client.post(f"{base}/{token2}/blocklist.txt").status_code == 405     # read-only


def test_feed_token_can_travel_in_a_header_not_the_url(client, org_a, admin_a):
    """SEC-11: Bearer, or HTTP Basic with the token as the password (FortiGate)."""
    import base64

    _, slug, _ = org_a
    url = f"/api/v1/sentinel/feed/{slug}/blocklist.txt"
    token = client.post(f"{API}/feed/rotate", headers=admin_a).json()["token"]
    client.put(f"{API}/settings", headers=admin_a, json={"values": {"feed_enabled": True}})
    basic = base64.b64encode(f"fortigate:{token}".encode()).decode()
    assert client.get(url, headers={"Authorization": f"Bearer {token}"}).status_code == 200
    r = client.get(url, headers={"Authorization": f"Basic {basic}"})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    for bad in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic !!"},
                {"Authorization": "Basic " + base64.b64encode(b"x:wrong").decode()}):
        assert client.get(url, headers=bad).status_code == 404
    status = client.get(f"{API}/feed", headers=admin_a).json()
    assert status["header_path"] == url and token not in json.dumps(status)


def test_the_vhosts_keep_a_token_in_the_path_out_of_their_access_logs():
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1] / "infrastructure"
    files = [root / "nginx-veyrs-console.conf", root / "nginx-veyrs-docs.conf",
             root.parent / "install.sh", root.parent / "docker" / "console.conf"]
    for path in files:   # every vhost VEYRS ships or writes
        text = path.read_text()
        block = text[text.index("location ~ ^/api/v1/sentinel/feed/"):]
        assert "access_log off;" in block[:block.index("}")], path.name


def test_devices_and_metric_queries_crud_and_capability_request(client, org_a, admin_a):
    r = client.post(f"{API}/devices", headers=admin_a, json={
        "name": "fw1", "observer_name": "fw1", "base_url": "https://198.51.100.5",
        "credential_ref": "fw1", "policies": ["pol-web"]})
    assert r.status_code == 201, r.text
    dev = r.json()
    r = client.post(f"{API}/devices/{dev['id']}/check", headers=admin_a)
    assert r.status_code == 200 and r.json()["capability_requested_at"]
    r = client.post("/api/v1/assets", headers=admin_a, json={"name": "web-vm", "asset_type": "server"})
    assert r.status_code in (200, 201), r.text
    aid = r.json()["id"]
    r = client.post(f"{API}/metric-queries", headers=admin_a, json={
        "asset_id": aid, "kind": "vm", "label": "VM CPU", "unit": "%", "query": 'cpu{vm="x"}'})
    assert r.status_code == 201, r.text
    assert len(client.get(f"{API}/metric-queries", headers=admin_a).json()["items"]) == 1
    r = client.post(f"{API}/metric-queries", headers=admin_a, json={
        "asset_id": str(uuid.uuid4()), "kind": "vm", "label": "x", "query": "y"})
    assert r.status_code == 422


def test_sweep_endpoint_and_incident_decisions(client, org_a, admin_a):
    org = org_a[0]
    ingest_waf(org, [waf_line(action="Alert")])
    r = client.post(f"{API}/sweep", headers=admin_a)
    assert r.status_code == 200 and r.json()["scored"] == 1
    inc = client.get(f"{API}/incidents?status=open", headers=admin_a).json()["items"][0]
    r = client.post(f"{API}/incidents/{inc['id']}/status", headers=admin_a,
                    json={"status": "false_positive"})
    assert r.status_code == 422                                    # a reason is mandatory
    r = client.post(f"{API}/incidents/{inc['id']}/status", headers=admin_a,
                    json={"status": "false_positive", "fp_reason": "noisy_signature"})
    assert r.status_code == 200 and r.json()["status"] == "false_positive"
    d = client.get(f"{API}/incidents/{inc['id']}", headers=admin_a).json()
    assert d["evidence"] and d["timeline"] and d["score_factors"]
    assert all({"observed", "baseline", "ts", "source", "confidence", "asset_id",
                "correlation"} <= set(e) for e in d["evidence"])
