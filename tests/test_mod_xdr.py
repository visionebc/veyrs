"""XDR: signal extraction, detections, cross-domain chains, timeline, connectors (fake HTTP)."""
from __future__ import annotations

import datetime as dt
import json
import sys
import threading
import types
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from events_support import count_events, ingest, reset
from grc_support import audit_actions, make_assets, make_finding, switch, user_headers
from veyrs import modules
from veyrs.config import settings
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events.models import RiskObservation
from veyrs.features.xdr import correlate, signals
from veyrs.features.xdr.models import XdrChain, XdrConnector, XdrDetection, XdrSignal

UTC = dt.timezone.utc
X = "/api/v1/xdr"
SECRET = "s3cr3t-value-never-shown"


@pytest.fixture(autouse=True)
def _mods():
    with restore_module_state():
        # xdr depends on detection now that the detection module is installed
        # (0.46 integration): a module whose dependency is off is off.
        switch(events=True, detection=True, xdr=True)
        reset()
        yield
        reset()


@pytest.fixture()
def alerts(monkeypatch):
    """A fake detection module: records raise_alert calls (contract signature)."""
    calls: list[dict] = []
    svc = types.ModuleType("veyrs.features.detection.service")

    def raise_alert(session, org_id, *, source_kind, source_id, title, severity, entities,  # noqa: ANN001
                    evidence, technique_ids=(), dedupe_key=None, description=""):
        calls.append({"source_kind": source_kind, "title": title, "severity": severity,
                      "dedupe_key": dedupe_key, "entities": entities})
        return f"alert-{len(calls)}"

    svc.raise_alert = raise_alert
    pkg = types.ModuleType("veyrs.features.detection")
    pkg.service = svc
    monkeypatch.setitem(sys.modules, "veyrs.features.detection", pkg)
    monkeypatch.setitem(sys.modules, "veyrs.features.detection.service", svc)
    reg = dict(modules.registry())
    reg["detection"] = modules.ModuleSpec("detection", "Detection", "SOC", "fake", default_enabled=True)
    monkeypatch.setattr(modules, "_specs", reg)
    modules.invalidate()
    return calls


def _win(eid: int, host: str, ts: dt.datetime, **data) -> str:  # noqa: ANN003
    return json.dumps({"@timestamp": ts.isoformat(), "host": {"name": host},
                       "winlog": {"event_id": eid, "channel": "Security", "computer_name": host,
                                  "event_data": data}})


def _row(**kw):  # noqa: ANN003, ANN202
    base = {"id": uuid.uuid4(), "ts": dt.datetime.now(UTC), "dataset": "windows.security",
            "severity": 10, "doc": {}}
    base.update(kw)
    return base


# ---------------------------------------------------------------------------
def test_signal_extraction_rules():
    enc = signals.extract(_row(event_category="process", process_name="powershell.exe",
                               process_command_line="powershell -nop -enc SQBFAFgAIAAoAE4AZQB3AC0A",
                               host_name="ws1", user_name="bob", doc={"winlog": {"event_id": 4688}}))
    assert enc["kind"] == "suspicious_process" and "T1059.001" in enc["technique_ids"]
    assert enc["domain"] == "endpoint"
    rdp = signals.extract(_row(event_category="authentication", user_name="bob", host_name="srv1",
                               doc={"winlog": {"event_id": 4624, "logon": {"type": "10"}}}))
    assert rdp["kind"] == "remote_logon" and rdp["domain"] == "identity" and "T1021.001" in rdp["technique_ids"]
    assert signals.extract(_row(event_category="authentication", user_name="bob",
                                doc={"winlog": {"event_id": 4624, "logon": {"type": "2"}}})) is None
    priv = signals.extract(_row(event_category="iam", user_name="bob", host_name="srv1",
                                doc={"winlog": {"event_id": 4672}}))
    assert priv["kind"] == "privilege_escalation"
    assert signals.extract(_row(event_category="iam", user_name="SRV1$",
                                doc={"winlog": {"event_id": 4672}})) is None
    cloud = signals.extract(_row(dataset="aws.cloudtrail", event_action="DeleteTrail", user_name="bob"))
    assert cloud["kind"] == "cloud_anomaly" and cloud["domain"] == "cloud"
    net = signals.extract(_row(dataset="fortinet.traffic", event_category="network",
                               src_ip="192.0.2.10", dst_ip="203.0.113.50", dst_port=4444))
    assert net["kind"] == "abnormal_connection" and net["domain"] == "network"
    assert signals.extract(_row(dataset="fortinet.traffic", event_category="network",
                                src_ip="192.0.2.10", dst_ip="203.0.113.50", dst_port=443)) is None
    edr = signals.extract(_row(dataset="xdr.crowdstrike", severity=80, rule_name="Ransomware",
                               doc={"labels": {"xdr_domain": "endpoint"}}))
    assert edr["kind"] == "edr_alert"
    agg = signals.aggregate([signals.extract(_row(event_category="authentication", user_name="eve",
                                                  src_ip="198.51.100.9",
                                                  doc={"winlog": {"event_id": 4625}})) for _ in range(5)])
    assert len(agg) == 1 and agg[0]["count"] == 5


def _attack(org_id) -> None:  # noqa: ANN001
    """bob: brute force, lateral RDP to 3 hosts, encoded PowerShell + privileges, cloud trail deleted."""
    t0 = dt.datetime.now(UTC) - dt.timedelta(minutes=50)
    ev = [_win(4625, "srv1", t0 + dt.timedelta(seconds=i), TargetUserName="bob", LogonType="10",
               IpAddress="203.0.113.5", Status="0xc000006d") for i in range(12)]
    for i, host in enumerate(("srv1", "srv2", "srv3")):
        ev.append(_win(4624, host, t0 + dt.timedelta(minutes=2 + i), TargetUserName="bob",
                       LogonType="10", IpAddress="203.0.113.5"))
    ev.append(_win(4688, "srv2", t0 + dt.timedelta(minutes=8), SubjectUserName="bob",
                   NewProcessName=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                   CommandLine="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi"))
    ev.append(_win(4672, "srv2", t0 + dt.timedelta(minutes=9), SubjectUserName="bob",
                   PrivilegeList="SeDebugPrivilege SeBackupPrivilege"))
    assert ingest(org_id, ev, kind="windows").stored == len(ev)
    cloud = [json.dumps({"@timestamp": (t0 + dt.timedelta(minutes=20)).isoformat(),
                         "event.action": "DeleteTrail", "user.name": "bob",
                         "source.ip": "203.0.113.5"})]
    assert ingest(org_id, cloud, kind="json", dataset="aws.cloudtrail").stored == 1


def test_end_to_end_detections_chain_alerts_and_rba(client, admin_a, org_a, alerts):
    org = org_a[0]
    asset = make_assets(org, 1)[0]
    with SessionLocal() as s:
        set_tenant(s, org)
        from veyrs.models import Asset

        s.get(Asset, asset).hostname = "srv2"
        s.commit()
    make_finding(org, asset, severity="critical", kev=True, title="RCE in remote desktop gateway")
    _attack(org)
    with SessionLocal() as s:
        set_tenant(s, org)
        kinds = [k for (k,) in s.execute(select(XdrSignal.kind).where(XdrSignal.organization_id == org))]
    assert {"auth_failure", "remote_logon", "suspicious_process", "privilege_escalation",
            "cloud_anomaly"} <= set(kinds)
    r = client.post(f"{X}/correlate", headers=admin_a)
    assert r.status_code == 200, r.text
    with SessionLocal() as s:
        set_tenant(s, org)
        rules = {d.rule for d in s.execute(select(XdrDetection).where(
            XdrDetection.organization_id == org)).scalars()}
        chains = s.execute(select(XdrChain).where(XdrChain.organization_id == org)).scalars().all()
        obs = s.execute(select(RiskObservation).where(RiskObservation.organization_id == org,
                                                      RiskObservation.source_kind == "xdr")).scalars().all()
    assert {"suspicious_authentication", "lateral_movement", "suspicious_process",
            "privilege_escalation", "endpoint_compromise", "cloud_anomaly"} <= rules
    assert len(chains) == 1
    chain = chains[0]
    assert {"identity", "endpoint", "cloud"} <= set(chain.domains)
    assert chain.entity_value == "bob" and "host:srv2" in chain.entities
    assert chain.vulnerabilities and chain.vulnerabilities[0]["kev"] is True
    assert chain.alert_id and any(c["dedupe_key"].startswith("xdr-chain:") for c in alerts)
    assert any(c["dedupe_key"].startswith("xdr-det:lateral_movement") for c in alerts)
    assert obs                                                        # RBA observations
    # Re-running is idempotent: no new chain, no duplicate alerts.
    n = len(alerts)
    client.post(f"{X}/correlate", headers=admin_a)
    assert len(alerts) == n
    detail = client.get(f"{X}/chains/{chain.id}", headers=admin_a).json()
    assert [t["ts"] for t in detail["timeline"]] == sorted(t["ts"] for t in detail["timeline"])
    tl = client.get(f"{X}/timeline/user/bob", headers=admin_a).json()
    assert {"identity", "endpoint", "cloud"} <= set(tl["domains"])
    assert tl["chains"] and tl["detections"]
    assert any(i["source"] == "event" for i in tl["items"]) or tl["event_query_error"] is None
    assert client.get(f"{X}/timeline/user/bob%22%20OR%201", headers=admin_a).status_code == 422
    ov = client.get(f"{X}/overview", headers=admin_a).json()
    assert ov["signals_by_domain"]["identity"] > 0 and ov["chains"]
    st = client.post(f"{X}/chains/{chain.id}/status", headers=admin_a, json={"status": "closed"})
    assert st.json()["status"] == "closed"
    assert "xdr.chain.status" in audit_actions(org, "xdr.")


def test_without_detection_module_alerts_are_a_noop_but_detections_are_kept(client, admin_a, org_a,
                                                                          monkeypatch):
    # The correlator's view of detection being off (the declared dependency
    # keeps the whole module off with it, so the API could not be called).
    monkeypatch.setattr(correlate, "modules", types.SimpleNamespace(
        registry=modules.registry, is_enabled=lambda k: k != "detection" and modules.is_enabled(k)))
    _attack(org_a[0])
    out = client.post(f"{X}/correlate", headers=admin_a).json()
    assert out["chains"] == 1 and out["detections"] >= 4
    chains = client.get(f"{X}/chains", headers=admin_a).json()["items"]
    assert chains[0]["alert_id"] is None


def test_chains_need_two_domains(org_a):
    org = org_a[0]
    t0 = dt.datetime.now(UTC) - dt.timedelta(minutes=10)
    ingest(org, [_win(4672, "ws9", t0, SubjectUserName="carol")], kind="windows")
    with SessionLocal() as s:
        out = correlate.run(s, org)
        s.commit()
    assert out["chains"] == 0


def test_tenant_isolation_permissions_and_module_off(client, admin_a, admin_b, org_a):
    _attack(org_a[0])
    client.post(f"{X}/correlate", headers=admin_a)
    assert client.get(f"{X}/chains", headers=admin_b).json()["items"] == []
    cid = client.get(f"{X}/chains", headers=admin_a).json()["items"][0]["id"]
    assert client.get(f"{X}/chains/{cid}", headers=admin_b).status_code == 404
    _, slug, _ = org_a
    analyst = user_headers(client, admin_a, slug, ["soc-analyst"])          # xdr:read
    assert client.get(f"{X}/chains", headers=analyst).status_code == 200
    assert client.post(f"{X}/correlate", headers=analyst).status_code == 403
    eng = user_headers(client, admin_a, slug, ["detection-engineer"])        # xdr:write
    assert client.post(f"{X}/correlate", headers=eng).status_code == 200
    assert client.post(f"{X}/connectors", headers=eng, json={
        "kind": "wazuh", "name": "w", "config": {"base_url": "https://192.0.2.10:9200",
                                                 "username": "u"}}).status_code == 403
    switch(xdr=False)
    assert client.get(f"{X}/chains", headers=admin_a).status_code == 404


# ---------------------------------------------------------------------------
# Connectors against fake vendor APIs
# ---------------------------------------------------------------------------
class _Fake:
    def __init__(self) -> None:
        self.requests: list[tuple[str, str, dict, bytes]] = []
        self.rate_limit = False
        handler = self._handler()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def _handler(self):  # noqa: ANN202
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # noqa: ANN002
                pass

            def _send(self, code: int, body: dict, headers: dict | None = None) -> None:
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _route(self, method: str) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                u = urlsplit(self.path)
                fake.requests.append((method, u.path, dict(self.headers), body))
                q = parse_qs(u.query)
                now = dt.datetime.now(UTC)
                ts = (now - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
                if fake.rate_limit and "oauth2" not in u.path:
                    return self._send(429, {"errors": ["slow down"]}, {"Retry-After": "120"})
                if u.path.endswith("/oauth2/v2.0/token") or u.path == "/oauth2/token":
                    form = parse_qs(body.decode())
                    if form.get("client_secret") != [SECRET]:
                        return self._send(401, {"error": "invalid_client"})
                    return self._send(200, {"access_token": "tok", "expires_in": 1799})
                if self.headers.get("Authorization") not in ("Bearer tok",) and "_search" not in u.path:
                    return self._send(401, {"error": "no token"})
                if u.path == "/v1.0/security/alerts_v2":
                    if "page" not in q:
                        return self._send(200, {"value": [{
                            "id": "da1", "title": "Suspicious PowerShell", "severity": "high",
                            "serviceSource": "microsoftDefenderForEndpoint", "category": "Execution",
                            "createdDateTime": ts, "lastUpdateDateTime": ts,
                            "mitreTechniques": ["T1059.001"],
                            "evidence": [{"@odata.type": "#microsoft.graph.security.deviceEvidence",
                                          "deviceDnsName": "ws7"},
                                         {"@odata.type": "#microsoft.graph.security.userEvidence",
                                          "userAccount": {"accountName": "dave"}}]}],
                            "@odata.nextLink": f"{fake.url}/v1.0/security/alerts_v2?page=2"})
                    return self._send(200, {"value": [{
                        "id": "da2", "title": "Impossible travel", "severity": "medium",
                        "serviceSource": "azureAdIdentityProtection", "createdDateTime": ts,
                        "lastUpdateDateTime": ts,
                        "evidence": [{"@odata.type": "#microsoft.graph.security.userEvidence",
                                      "userAccount": {"accountName": "dave"}}]}]})
                if u.path == "/v1.0/security/incidents":
                    return self._send(200, {"value": [{"id": "inc1", "displayName": "Multi-stage",
                                                       "severity": "high", "lastUpdateDateTime": ts}]})
                if u.path == "/alerts/queries/alerts/v2":
                    return self._send(200, {"resources": ["cid:1", "cid:2"],
                                            "meta": {"pagination": {"total": 2}}},
                                      {"X-RateLimit-Remaining": "5999"})
                if u.path == "/alerts/entities/alerts/v2":
                    ids = json.loads(body)["composite_ids"]
                    return self._send(200, {"resources": [{
                        "composite_id": i, "severity": 80, "display_name": "Credential dumping",
                        "technique_id": "T1003", "updated_timestamp": ts, "created_timestamp": ts,
                        "device": {"hostname": "ws8", "local_ip": "192.0.2.99"}, "user_name": "erin",
                        "filename": "procdump.exe", "cmdline": "procdump -ma lsass.exe"}
                        for i in ids]}, {"X-RateLimit-Remaining": "5998"})
                if u.path.endswith("/_search"):
                    if self.headers.get("Authorization", "").split(" ")[0] != "Basic":
                        return self._send(401, {"error": "auth"})
                    return self._send(200, {"hits": {"hits": [{"_source": {
                        "timestamp": ts, "rule": {"id": "5712", "level": 10,
                                                  "description": "sshd brute force",
                                                  "mitre": {"id": ["T1110"]}},
                        "agent": {"id": "001", "name": "web1", "ip": "192.0.2.55"},
                        "data": {"srcip": "203.0.113.77", "srcuser": "root"}}}]}})
                return self._send(404, {"error": "not found"})

            def do_GET(self) -> None:  # noqa: N802
                self._route("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._route("POST")

        return H

    def close(self) -> None:
        self.server.shutdown()


@pytest.fixture()
def fake(monkeypatch):
    monkeypatch.setattr(settings, "outbound_allow_loopback", True)
    f = _Fake()
    yield f
    f.close()


def _make(client, headers, kind, config, secret=SECRET):  # noqa: ANN001, ANN202
    r = client.post(f"{X}/connectors", headers=headers, json={
        "kind": kind, "name": f"{kind}-{uuid.uuid4().hex[:4]}", "config": config, "secret": secret})
    assert r.status_code == 201, r.text
    assert SECRET not in r.text and r.json()["has_credentials"] is bool(secret)
    return r.json()


def test_defender_connector(client, admin_a, org_a, fake):
    c = _make(client, admin_a, "defender", {"tenant_id": "contoso-tenant", "client_id": "app",
                                            "login_url": fake.url, "graph_url": fake.url})
    r = client.post(f"{X}/connectors/{c['id']}/pull", headers=admin_a)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["result"]["status"] == "ok" and body["result"]["pulled"] == 3     # 2 alerts + 1 incident
    h = body["connector"]["health"]
    assert h["status"] == "ok" and h["last_success_at"] and body["connector"]["cursor"]["since"]
    assert SECRET not in r.text
    assert count_events(org_a[0], "dataset = 'xdr.defender'") == 3
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        doms = {d for (d,) in s.execute(select(XdrSignal.domain).where(
            XdrSignal.organization_id == org_a[0], XdrSignal.kind == "edr_alert"))}
    assert {"endpoint", "identity"} <= doms                     # serviceSource -> domain
    assert any("$filter" in p or "alerts_v2" in p for _, p, _, _ in fake.requests)
    assert {"xdr.connector.created", "xdr.connector.pulled"} <= set(audit_actions(org_a[0], "xdr.connector"))


def test_crowdstrike_connector_and_rate_limit(client, admin_a, org_a, fake):
    c = _make(client, admin_a, "crowdstrike", {"client_id": "cs", "base_url": fake.url})
    out = client.post(f"{X}/connectors/{c['id']}/pull", headers=admin_a).json()
    assert out["result"]["pulled"] == 2 and out["connector"]["health"]["rate_limit_remaining"] == 5998
    assert count_events(org_a[0], "dataset = 'xdr.crowdstrike'") == 2
    fake.rate_limit = True
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        s.get(XdrConnector, uuid.UUID(c["id"])).cursor = {}
        s.commit()
    out = client.post(f"{X}/connectors/{c['id']}/pull", headers=admin_a).json()
    assert out["result"]["status"] == "rate_limited"
    assert out["connector"]["health"]["rate_limited_until"]
    again = client.post(f"{X}/connectors/{c['id']}/pull", headers=admin_a).json()
    assert again["result"]["status"] == "rate_limited" and len(
        [r for r in fake.requests if "alerts/queries" in r[1]]) == 2   # no request while limited


def test_wazuh_connector_uses_the_wazuh_parser(client, admin_a, org_a, fake):
    c = _make(client, admin_a, "wazuh", {"base_url": fake.url, "username": "reader"})
    out = client.post(f"{X}/connectors/{c['id']}/pull", headers=admin_a).json()
    assert out["result"]["status"] == "ok" and out["result"]["pulled"] == 1
    assert count_events(org_a[0], "dataset LIKE 'wazuh%'") == 1


def test_unconfigured_and_bad_credentials(client, admin_a, fake):
    c = _make(client, admin_a, "crowdstrike", {"client_id": "cs", "base_url": fake.url}, secret=None)
    assert c["health"]["status"] == "not_configured"
    out = client.post(f"{X}/connectors/{c['id']}/pull", headers=admin_a).json()
    assert out["result"]["status"] == "not_configured"
    p = client.patch(f"{X}/connectors/{c['id']}", headers=admin_a, json={"secret": "wrong"})
    assert p.json()["configured"] is True and "wrong" not in p.text
    out = client.post(f"{X}/connectors/{c['id']}/pull", headers=admin_a).json()
    assert out["result"]["status"] == "error" and "credentials rejected" in out["connector"]["health"]["last_error"]
    assert client.post(f"{X}/connectors", headers=admin_a, json={
        "kind": "defender", "name": "x", "config": {"client_id": "a"}}).status_code == 422
    assert client.post(f"{X}/connectors", headers=admin_a, json={
        "kind": "splunk", "name": "x", "config": {}}).status_code == 422
    listing = client.get(f"{X}/connectors", headers=admin_a)
    assert SECRET not in listing.text and "credentials_enc" not in listing.text
    assert client.delete(f"{X}/connectors/{c['id']}", headers=admin_a).status_code == 204


def test_outbound_guard_blocks_loopback_by_default(client, admin_a, fake, monkeypatch):
    monkeypatch.setattr(settings, "outbound_allow_loopback", False)
    c = _make(client, admin_a, "crowdstrike", {"client_id": "cs", "base_url": fake.url})
    out = client.post(f"{X}/connectors/{c['id']}/pull", headers=admin_a).json()
    assert out["result"]["status"] == "error" and "outbound connection refused" in out["result"]["error"]
