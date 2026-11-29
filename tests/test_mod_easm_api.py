"""EASM server side: scopes, verification/attestation, planning, intake re-check,
correlation, changes -> alerts/RBA, promote, priority factor, isolation, permissions."""
from __future__ import annotations

import datetime as dt
import json
import sys
import types
import uuid

import pytest
from sqlalchemy import select

from conftest import ADMIN_PASSWORD, auth_headers
from tests._module_helpers import restore_module_state, switch
from veyrs import modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.easm import jobs, service as svc
from veyrs.features.easm.models import (
    EasmCertificate, EasmChange, EasmHost, EasmRun, EasmScope, EasmService,
)
from veyrs.models import AgentJob, AgentTool, Asset, AuditLog, ExecAgent, Finding
from veyrs.services import agents as agent_svc, dedupe, priority_factors

API = "/api/v1/easm"
DOMAIN = "corp.example.com"
UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _on(monkeypatch):
    with restore_module_state():
        switch(easm=True, agents=True)
        # Documentation ranges are not globally routable; for these tests the
        # 203.0.113.0/24 block plays the public internet.
        monkeypatch.setattr(svc, "_public", lambda a: str(a).startswith("203.0.113."))
        yield


def _audit(org_id) -> list[str]:  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org_id)
        return list(s.execute(select(AuditLog.action).where(
            AuditLog.organization_id == org_id)).scalars())


def _agent(org_id, allowed, *, enabled=True) -> uuid.UUID:  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org_id)
        agent, _ = agent_svc.enroll(s, org_id, name=f"edge-{uuid.uuid4().hex[:6]}",
                                    allowed_targets=allowed, require_asset_match=False)
        agent.status = "idle"
        s.add(AgentTool(organization_id=org_id, agent_id=agent.id, name="easm", parser="easm",
                        enabled=enabled, profiles=list(svc.PROFILES)))
        s.commit()
        return agent.id


def _scope(org_id, *, attested=True, kind="domain", value=DOMAIN, **fields) -> uuid.UUID:  # noqa: ANN001, ANN003
    with SessionLocal() as s:
        set_tenant(s, org_id)
        scope = svc.create_scope(s, org_id, kind=kind, value=value, **fields)
        if attested:
            svc.attest(s, scope, justification="Owned by us: registrar account ACME-1, test",
                       expires_at=dt.datetime.now(UTC) + dt.timedelta(days=30), actor_label="t")
        s.commit()
        return scope.id


def _asset(org_id, **values) -> uuid.UUID:  # noqa: ANN001, ANN003
    with SessionLocal() as s:
        set_tenant(s, org_id)
        a = Asset(organization_id=org_id, name=values.pop("name", values.get("fqdn") or "asset"),
                  **values)
        s.add(a)
        s.commit()
        return a.id


def _queue(org_id, scope_id, profile="full") -> uuid.UUID:  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org_id)
        run = svc.queue_run(s, org_id, s.get(EasmScope, scope_id), profile=profile, trigger="manual")
        s.commit()
        return run.job_id


def _submit(org_id, job_id, doc, exit_code=0) -> dict:  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org_id)
        job = s.get(AgentJob, job_id)
        agent = s.get(ExecAgent, job.agent_id)
        job.state = "running"
        out = agent_svc.submit_result(s, agent, job, payload=json.dumps(doc).encode(),
                                      scanner="easm", exit_code=exit_code,
                                      stats={"easm": {"hosts": len(doc.get("hosts", []))}})
        s.commit()
        return out


def _doc(*, hosts=(), services=(), findings=(), certs=(), cloud=(), verification=(),
         profile="full") -> dict:
    return {"format": "veyrs-easm", "version": 1, "profile": profile,
            "started_at": dt.datetime.now(UTC).isoformat(), "cancelled": False,
            "verification": list(verification), "hosts": list(hosts),
            "services": list(services), "certificates": list(certs), "cloud": list(cloud),
            "findings": list(findings), "refused": [], "stats": {}}


def _host(name, ips, kind="domain"):  # noqa: ANN001, ANN202
    return {"name": name, "kind": kind, "ips": ips, "private_ips": [], "records": {"A": ips},
            "sources": ["dns"]}


def _svc(ip, port, host, **extra):  # noqa: ANN001, ANN003, ANN202
    return {"ip": ip, "port": port, "host": host, "names": [host], "service": "https",
            "product": "nginx", "version": None, "banner": None, "tls": None, "http": {"status": 200},
            "technologies": [], "admin_interfaces": [], "exposure": None, **extra}


# --------------------------------------------------------------------------
def test_module_off_answers_404(client, admin_a):
    switch(easm=False)
    assert client.get(f"{API}/overview", headers=admin_a).status_code == 404
    switch(easm=True)
    assert client.get(f"{API}/overview", headers=admin_a).status_code == 200


def test_scope_lifecycle_validation_and_audit(client, org_a, admin_a):
    r = client.post(f"{API}/scopes", headers=admin_a, json={"kind": "domain", "value": DOMAIN,
                                                            "exclusions": [f"dev.{DOMAIN}"]})
    assert r.status_code == 201, r.text
    scope = r.json()
    assert scope["status"] == "pending" and not scope["authorized"]
    assert scope["verification_record"].startswith("veyrs-verify=")
    for bad in ({"kind": "domain", "value": "not a domain"}, {"kind": "cidr", "value": "10.0.0.0/8"},
                {"kind": "asn", "value": "AS64500"}, {"kind": "domain", "value": DOMAIN},
                {"kind": "domain", "value": f"x.{DOMAIN}", "schedule_seconds": 60},
                {"kind": "domain", "value": f"y.{DOMAIN}", "exclusions": ["bad rule!"]}):
        assert client.post(f"{API}/scopes", headers=admin_a, json=bad).status_code == 422, bad
    asn = client.post(f"{API}/scopes", headers=admin_a, json={
        "kind": "asn", "value": "as64500", "cidrs": ["198.51.100.0/24"]})
    assert asn.status_code == 201 and asn.json()["value"] == "AS64500"
    # Not authorized: nothing is queued, nothing is probed.
    r = client.post(f"{API}/scopes/{scope['id']}/run", headers=admin_a, json={})
    assert r.status_code == 409 and "not authorized" in r.json()["detail"]
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        assert s.execute(select(AgentJob).where(AgentJob.organization_id == org_a[0])).first() is None
    sid = scope["id"]
    far = (dt.datetime.now(UTC) + dt.timedelta(days=400)).isoformat()
    soon = (dt.datetime.now(UTC) + dt.timedelta(days=30)).isoformat()
    assert client.post(f"{API}/scopes/{sid}/attest", headers=admin_a,
                       json={"justification": "too short", "expires_at": soon}).status_code == 422
    assert client.post(f"{API}/scopes/{sid}/attest", headers=admin_a, json={
        "justification": "Registrar account ACME-1 owns it", "expires_at": far}).status_code == 422
    ok = client.post(f"{API}/scopes/{sid}/attest", headers=admin_a, json={
        "justification": "Registrar account ACME-1 owns it", "expires_at": soon})
    assert ok.status_code == 200 and ok.json()["status"] == "attested" and ok.json()["authorized"]
    p = client.patch(f"{API}/scopes/{sid}", headers=admin_a, json={"qps": 2, "ports": [443, 8443]})
    assert p.status_code == 200 and p.json()["qps"] == 2 and p.json()["ports"] == [443, 8443]
    rv = client.post(f"{API}/scopes/{sid}/revoke", headers=admin_a)
    assert rv.json()["status"] == "revoked" and not rv.json()["authorized"]
    assert client.delete(f"{API}/scopes/{sid}", headers=admin_a).status_code == 204
    assert {"easm.scope.create", "easm.scope.attest", "easm.scope.update", "easm.scope.revoke",
            "easm.scope.delete"} <= set(_audit(org_a[0]))


def test_attestations_lapse_at_expiry(org_a):
    sid = _scope(org_a[0])
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        scope = s.get(EasmScope, sid)
        assert svc.lapse_expired(s, org_a[0], now=scope.expires_at + dt.timedelta(seconds=1)) == 1
        assert scope.status == "lapsed" and not svc.is_authorized(scope)
        s.commit()


def test_dns_txt_verification_through_the_agent(client, org_a, admin_a):
    org = org_a[0]
    _agent(org, [DOMAIN, f"*.{DOMAIN}"])
    sid = _scope(org, attested=False)
    r = client.post(f"{API}/scopes/{sid}/verify", headers=admin_a)
    assert r.status_code == 200, r.text
    job_id = uuid.UUID(r.json()["run"]["job_id"])
    with SessionLocal() as s:
        set_tenant(s, org)
        job = s.get(AgentJob, job_id)
        assert job.profile == "verify" and job.params["scope"]["domains"] == [DOMAIN]
        token = s.get(EasmScope, sid).verification_token
    wrong = _doc(profile="verify", verification=[{"domain": DOMAIN, "rcode": 0,
                                                  "records": ["veyrs-verify=something-else"]}])
    _submit(org, job_id, wrong)
    with SessionLocal() as s:
        set_tenant(s, org)
        assert s.get(EasmScope, sid).status == "pending"
    job2 = uuid.UUID(client.post(f"{API}/scopes/{sid}/verify", headers=admin_a).json()["run"]["job_id"])
    _submit(org, job2, _doc(profile="verify", verification=[
        {"domain": DOMAIN, "rcode": 0, "records": [f"veyrs-verify={token}"]}]))
    with SessionLocal() as s:
        set_tenant(s, org)
        scope = s.get(EasmScope, sid)
        assert scope.status == "verified" and scope.verification_method == "dns_txt"
    # A later run that no longer sees the record lapses the scope.
    job3 = _queue(org, sid)
    _submit(org, job3, _doc(verification=[{"domain": DOMAIN, "rcode": 0, "records": []}]))
    with SessionLocal() as s:
        set_tenant(s, org)
        assert s.get(EasmScope, sid).status == "lapsed"
        kinds = set(s.execute(select(EasmChange.kind).where(EasmChange.organization_id == org)).scalars())
        assert "verification_lost" in kinds
    assert "easm.scope.verified" in _audit(org) and "easm.scope.lapsed" in _audit(org)


def test_only_an_agent_covering_the_whole_scope_is_used(client, org_a, admin_a):
    org = org_a[0]
    sid = _scope(org)
    assert "no enabled agent" in client.post(f"{API}/scopes/{sid}/run", headers=admin_a,
                                             json={}).json()["detail"]
    _agent(org, [DOMAIN])                                   # apex only, no subdomains
    detail = client.post(f"{API}/scopes/{sid}/run", headers=admin_a, json={}).json()["detail"]
    assert f"*.{DOMAIN}" in detail
    cidr = _scope(org, kind="cidr", value="198.51.100.0/24")
    _agent(org, ["198.51.100.0/25"])                        # half the network
    assert "does not contain all" in client.post(f"{API}/scopes/{cidr}/run", headers=admin_a,
                                                 json={}).json()["detail"]
    good = _agent(org, [DOMAIN, f"*.{DOMAIN}", "198.51.100.0/24"])
    r = client.post(f"{API}/scopes/{sid}/run", headers=admin_a, json={"profile": "discover"})
    assert r.status_code == 202, r.text
    with SessionLocal() as s:
        set_tenant(s, org)
        job = s.get(AgentJob, uuid.UUID(r.json()["job_id"]))
        assert job.agent_id == good and job.tool == "easm" and job.target == DOMAIN
        assert "authorized scope" in job.reason
    assert client.post(f"{API}/scopes/{sid}/run", headers=admin_a, json={}).status_code == 409
    rc = client.post(f"{API}/scopes/{cidr}/run", headers=admin_a, json={})
    assert rc.status_code == 202
    with SessionLocal() as s:
        set_tenant(s, org)
        assert s.get(AgentJob, uuid.UUID(rc.json()["job_id"])).target == "198.51.100.0"


def test_planner_queues_due_authorized_scopes_only(org_a):
    org = org_a[0]
    _agent(org, [DOMAIN, f"*.{DOMAIN}", "*.other.example.com", "other.example.com"])
    due = _scope(org, schedule_seconds=3600)
    _scope(org, attested=False, value="other.example.com", schedule_seconds=3600)
    with SessionLocal() as s:
        set_tenant(s, org)
        assert svc.plan_due(s, org)["queued"] == 1
        s.commit()
        assert svc.plan_due(s, org)["queued"] == 0          # next_run_at moved forward
        runs = s.execute(select(EasmRun).where(EasmRun.organization_id == org)).scalars().all()
        assert [r.scope_id for r in runs] == [due]
    assert "run(s) queued" in jobs.schedule()


def test_intake_rechecks_every_result_against_the_server_scope(org_a):
    org = org_a[0]
    _agent(org, [DOMAIN, f"*.{DOMAIN}"])
    sid = _scope(org)
    www = _asset(org, fqdn=f"www.{DOMAIN}", hostname="www", ip_addresses=["203.0.113.10"])
    _asset(org, fqdn=f"old.{DOMAIN}", is_active=False)
    job = _queue(org, sid)
    finding = {"check_id": "easm-admin-interface", "title": "Administrative interface exposed: Grafana",
               "severity": "medium", "host": f"www.{DOMAIN}", "ip": "203.0.113.10", "port": 443,
               "description": "d", "solution": "s", "evidence": {}}
    doc = _doc(
        hosts=[_host(f"www.{DOMAIN}", ["203.0.113.10"]), _host(f"api.{DOMAIN}", ["203.0.113.11"]),
               _host(f"old.{DOMAIN}", ["203.0.113.12"]), _host("evil.example.net", ["203.0.113.66"]),
               _host(f"leak.{DOMAIN}", ["198.51.100.7"])],
        services=[_svc("203.0.113.10", 443, f"www.{DOMAIN}",
                       admin_interfaces=[{"product": "Grafana", "path": "/"}]),
                  _svc("203.0.113.11", 22, f"api.{DOMAIN}", service="ssh"),
                  _svc("203.0.113.12", 80, f"old.{DOMAIN}"),
                  _svc("203.0.113.66", 80, "evil.example.net"),
                  _svc("198.51.100.7", 80, f"leak.{DOMAIN}")],
        findings=[finding, {**finding, "host": "evil.example.net", "ip": "203.0.113.66"}],
        certs=[{"sha256": "a" * 64, "subject": {"CN": f"www.{DOMAIN}"}, "issuer": {"CN": "CA"},
                "san": [f"www.{DOMAIN}"], "not_after": (dt.datetime.now(UTC) + dt.timedelta(days=60)).isoformat(),
                "key_type": "RSA", "key_bits": 2048, "seen_on": [f"www.{DOMAIN}:443"]},
               {"sha256": "b" * 64, "seen_on": ["evil.example.net:443"]}])
    out = _submit(org, job, doc)
    assert out["state"] == "succeeded", out
    with SessionLocal() as s:
        set_tenant(s, org)
        hosts = {h.name: h for h in s.execute(select(EasmHost).where(EasmHost.organization_id == org)).scalars()}
        assert "evil.example.net" not in hosts
        assert hosts[f"leak.{DOMAIN}"].ips == []             # a non-public address was not accepted
        assert hosts[f"www.{DOMAIN}"].classification == "known"
        assert hosts[f"www.{DOMAIN}"].asset_id == www
        assert hosts[f"api.{DOMAIN}"].classification == "unknown"
        assert hosts[f"old.{DOMAIN}"].classification == "forgotten"
        assert hosts[f"www.{DOMAIN}"].admin_interfaces == ["Grafana"]
        ips = set(s.execute(select(EasmService.ip).where(EasmService.organization_id == org)).scalars())
        assert ips == {"203.0.113.10", "203.0.113.11", "203.0.113.12"}
        assert set(s.execute(select(EasmCertificate.sha256).where(
            EasmCertificate.organization_id == org)).scalars()) == {"a" * 64}
        run = s.execute(select(EasmRun).where(EasmRun.job_id == job)).scalar_one()
        assert run.state == "completed" and run.dropped_out_of_scope >= 4
        found = s.execute(select(Finding).where(Finding.organization_id == org,
                                                Finding.scanner == "easm")).scalars().all()
        assert [(f.asset_id, f.port) for f in found] == [(www, 443)]
        # The first completed run is the baseline: no change flood.
        assert s.execute(select(EasmChange).where(EasmChange.organization_id == org)).first() is None


def test_changes_raise_alerts_and_rba_observations(org_a, monkeypatch):
    org = org_a[0]
    raised: list[dict] = []
    fake_pkg = types.ModuleType("veyrs.features.detection")
    fake = types.ModuleType("veyrs.features.detection.service")
    fake.raise_alert = lambda session, org_id, **kw: raised.append(kw) or f"alert-{len(raised)}"
    fake_pkg.service = fake
    monkeypatch.setitem(sys.modules, "veyrs.features.detection", fake_pkg)
    monkeypatch.setitem(sys.modules, "veyrs.features.detection.service", fake)
    real = modules.is_enabled
    monkeypatch.setattr(modules, "is_enabled", lambda k, o=None: True if k == "detection" else real(k, o))
    switch(events=True)
    _agent(org, [DOMAIN, f"*.{DOMAIN}"])
    sid = _scope(org)
    base = [_host(f"www.{DOMAIN}", ["203.0.113.10"])]
    _submit(org, _queue(org, sid), _doc(hosts=base, services=[_svc("203.0.113.10", 443, f"www.{DOMAIN}")]))
    assert raised == []
    second = _doc(hosts=base + [_host(f"new.{DOMAIN}", ["203.0.113.20"])],
                  services=[_svc("203.0.113.10", 443, f"www.{DOMAIN}",
                                 admin_interfaces=[{"product": "Jenkins", "path": "/login"}]),
                            _svc("203.0.113.10", 6379, f"www.{DOMAIN}", service="redis",
                                 exposure={"kind": "redis", "auth": "none"}),
                            _svc("203.0.113.20", 80, f"new.{DOMAIN}", service="http")])
    _submit(org, _queue(org, sid), second)
    with SessionLocal() as s:
        set_tenant(s, org)
        kinds = {c.kind: c for c in s.execute(select(EasmChange).where(
            EasmChange.organization_id == org)).scalars()}
        assert {"new_subdomain", "new_port", "admin_ui", "unknown_asset"} <= set(kinds)
        assert kinds["admin_ui"].severity == "high" and kinds["admin_ui"].alert_id
        assert kinds["new_subdomain"].alert_id is None      # below the alert floor (medium)
        from veyrs.features.events.models import RiskObservation
        obs = s.execute(select(RiskObservation).where(RiskObservation.organization_id == org,
                                                      RiskObservation.source_kind == "external")).scalars().all()
        assert obs and all(o.source_id.startswith("easm:") for o in obs)
    keys = {a["dedupe_key"] for a in raised}
    assert f"easm:admin_ui:www.{DOMAIN}:443" in keys
    assert all(a["source_kind"] == "easm" for a in raised)
    # Third run: port 6379 gone -> port_closed; new host gone -> host_gone.
    _submit(org, _queue(org, sid), _doc(hosts=base, services=[_svc("203.0.113.10", 443, f"www.{DOMAIN}")]))
    with SessionLocal() as s:
        set_tenant(s, org)
        kinds = set(s.execute(select(EasmChange.kind).where(EasmChange.organization_id == org)).scalars())
        assert {"port_closed", "host_gone"} <= kinds


def test_api_reads_promote_link_and_acknowledge(client, org_a, admin_a):
    org = org_a[0]
    _agent(org, [DOMAIN, f"*.{DOMAIN}"])
    sid = _scope(org)
    _submit(org, _queue(org, sid), _doc(hosts=[_host(f"shadow.{DOMAIN}", ["203.0.113.30"])],
                                        services=[_svc("203.0.113.30", 443, f"shadow.{DOMAIN}")]))
    hosts = client.get(f"{API}/hosts", headers=admin_a, params={"classification": "unknown"}).json()
    assert hosts["total"] == 1
    hid = hosts["items"][0]["id"]
    detail = client.get(f"{API}/hosts/{hid}", headers=admin_a).json()
    assert detail["services"][0]["port"] == 443 and detail["history"]
    r = client.post(f"{API}/hosts/{hid}/promote", headers=admin_a, json={"criticality": "high"})
    assert r.status_code == 201, r.text
    with SessionLocal() as s:
        set_tenant(s, org)
        asset = s.get(Asset, uuid.UUID(r.json()["asset_id"]))
        assert asset.exposure == "internet" and asset.fqdn == f"shadow.{DOMAIN}" and asset.source == "easm"
    assert client.post(f"{API}/hosts/{hid}/promote", headers=admin_a, json={}).status_code == 409
    assert client.post(f"{API}/hosts/{hid}/link", headers=admin_a, json={}).json()["classification"] == "known"   # re-correlated by FQDN
    ov = client.get(f"{API}/overview", headers=admin_a).json()
    assert ov["open_services"] == 1 and ov["scopes"] == {"attested": 1}
    for path in ("/services", "/certificates", "/changes", "/runs", "/scopes", "/settings"):
        assert client.get(f"{API}{path}", headers=admin_a).status_code == 200, path
    st = client.put(f"{API}/settings", headers=admin_a, json={"expiry_thresholds": [45, 10]})
    assert st.json()["expiry_thresholds"] == [45, 10]
    assert {"easm.host.promote", "easm.host.link", "easm.settings.update"} <= set(_audit(org))


def test_tenant_isolation(client, org_a, admin_a, admin_b):
    org = org_a[0]
    _agent(org, [DOMAIN, f"*.{DOMAIN}"])
    sid = _scope(org)
    _submit(org, _queue(org, sid), _doc(hosts=[_host(f"www.{DOMAIN}", ["203.0.113.10"])]))
    hid = client.get(f"{API}/hosts", headers=admin_a).json()["items"][0]["id"]
    assert client.get(f"{API}/scopes", headers=admin_b).json()["items"] == []
    assert client.get(f"{API}/hosts", headers=admin_b).json()["total"] == 0
    for method, path, body in (("get", f"/scopes/{sid}", None), ("patch", f"/scopes/{sid}", {"qps": 1}),
                               ("delete", f"/scopes/{sid}", None), ("post", f"/scopes/{sid}/run", {}),
                               ("get", f"/hosts/{hid}", None), ("post", f"/hosts/{hid}/promote", {})):
        kwargs = {"json": body} if body is not None else {}
        assert getattr(client, method)(f"{API}{path}", headers=admin_b, **kwargs).status_code == 404, path


def test_permissions_separate_read_from_write(client, org_a, admin_a):
    _, slug, _ = org_a
    email = f"analyst-{uuid.uuid4().hex[:6]}@example.net"
    r = client.post("/api/v1/users", headers=admin_a, json={
        "email": email, "full_name": "Analyst", "password": ADMIN_PASSWORD,
        "role_slugs": ["soc-analyst"]})
    assert r.status_code in (200, 201), r.text
    analyst = auth_headers(client, email, slug)
    assert client.get(f"{API}/scopes", headers=analyst).status_code == 200
    assert client.post(f"{API}/scopes", headers=analyst,
                       json={"kind": "domain", "value": DOMAIN}).status_code == 403
    assert client.put(f"{API}/settings", headers=analyst, json={}).status_code == 403


def test_internet_exposure_priority_factor(org_a):
    org = org_a[0]
    asset = _asset(org, fqdn=f"pay.{DOMAIN}")
    with SessionLocal() as s:
        set_tenant(s, org)
        s.add(EasmHost(organization_id=org, kind="domain", name=f"pay.{DOMAIN}", ips=["203.0.113.40"],
                       asset_id=asset, classification="known", open_ports=[443],
                       internet_reachable=True, status="active"))
        s.commit()
    on_port = types.SimpleNamespace(id=uuid.uuid4(), asset_id=asset, port=443)
    other = types.SimpleNamespace(id=uuid.uuid4(), asset_id=asset, port=None)
    elsewhere = types.SimpleNamespace(id=uuid.uuid4(), asset_id=uuid.uuid4(), port=443)
    with SessionLocal() as s:
        set_tenant(s, org)
        out = priority_factors.contributions(s, org, [on_port, other, elsewhere])
        assert out[on_port.id]["exposure"].confidence == "confirmed"
        assert out[on_port.id]["exposure"].points == 15.0
        assert out[other.id]["exposure"].confidence == "observed"
        assert elsewhere.id not in out
        switch(easm=False)
        assert priority_factors.contributions(s, org, [on_port]) == {}


def test_certificate_expiry_alerts_at_each_threshold(org_a):
    org = org_a[0]
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        set_tenant(s, org)
        cert = EasmCertificate(organization_id=org, sha256="c" * 64, subject_cn=f"www.{DOMAIN}",
                               not_after=now + dt.timedelta(days=10), seen_on=[f"www.{DOMAIN}:443"],
                               last_seen_at=now)
        s.add(cert)
        s.commit()
        assert svc.cert_expiry_check(s, org, now) == 1
        assert svc.cert_expiry_check(s, org, now) == 0          # once per threshold
        assert svc.cert_expiry_check(s, org, now + dt.timedelta(days=4)) == 1   # 6 days left: 7
        assert svc.cert_expiry_check(s, org, now + dt.timedelta(days=11)) == 1  # expired
        s.commit()
        rows = s.execute(select(EasmChange).where(EasmChange.organization_id == org)
                         .order_by(EasmChange.ts)).scalars().all()
        assert [(r.kind, r.detail["threshold_days"]) for r in rows] == [
            ("cert_expiring", 14), ("cert_expiring", 7), ("cert_expired", 0)]
        assert [r.severity for r in rows] == ["medium", "high", "high"]


def test_dedupe_entry_and_the_parser_refuses_unchecked_results(org_a, monkeypatch):
    from veyrs.features.easm.parser import parse_easm
    from veyrs.services.importers.base import ParserError

    cfg = dedupe.config_for("easm")
    assert cfg.algorithm == dedupe.UNIQUE_ID_OR_HASH and cfg.fields == ("plugin_id", "asset", "port")
    with pytest.raises(ParserError):
        list(parse_easm(json.dumps(_doc()).encode()))
    (rec,) = parse_easm(json.dumps({"format": "veyrs-easm-findings", "findings": [
        {"check_id": "easm-cloud-public-bucket", "artifact": "aws_s3:corp-backup:x", "severity": "high",
         "title": "t"}]}).encode())
    assert rec.host_is_artifact and rec.hostname == "aws_s3:corp-backup:x" and rec.port is None
    # A crashing handler must fail the job, not import unchecked findings.
    org = org_a[0]
    _agent(org, [DOMAIN, f"*.{DOMAIN}"])
    sid = _scope(org)
    _asset(org, fqdn="evil.example.net")
    job = _queue(org, sid)

    def boom(*a, **k):  # noqa: ANN002, ANN003, ANN202
        raise RuntimeError("handler crashed")

    monkeypatch.setattr(svc, "ingest_document", boom)
    out = _submit(org, job, _doc(findings=[{"check_id": "easm-exposed-redis", "host": "evil.example.net",
                                            "severity": "critical", "title": "t"}]))
    assert out["state"] == "failed" and out["findings_created"] == 0
