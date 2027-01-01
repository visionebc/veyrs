"""Business services: composition, KPIs (fake Prometheus + VQL), health, correlation,
contracts, secrets, isolation, permissions. Local fake services only."""
from __future__ import annotations

import datetime as dt
import json
import sys
import types
import uuid

import pytest
from sqlalchemy import select

from conftest import ADMIN_PASSWORD, auth_headers
from easm_support import FakeHTTP
from tests._module_helpers import restore_module_state, switch
from veyrs import modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.bizservices import jobs, service as svc
from veyrs.features.bizservices.models import BizHealth
from veyrs.models import Asset, AuditLog, BusinessService
from veyrs.services import net_guard

API = "/api/v1/business-services"
UTC = dt.timezone.utc
TOKEN = "metrics-secret-token-value"


@pytest.fixture(autouse=True)
def _on(monkeypatch):
    with restore_module_state():
        switch(bizservices=True)
        monkeypatch.setattr(net_guard.settings, "outbound_allow_loopback", True)
        yield


@pytest.fixture()
def prom():
    values = {"q": "0"}

    def body(path):  # noqa: ANN001, ANN202
        return json.dumps({"status": "success", "data": {"resultType": "vector", "result": [
            {"metric": {}, "value": [1700000000, values["q"]]}]}}).encode()

    server = FakeHTTP({"/api/v1/query": (200, {"Content-Type": "application/json"}, body)})
    server.values = values
    yield server
    server.close()


def _asset(org, name, **kw):  # noqa: ANN001, ANN003, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        a = Asset(organization_id=org, name=name, hostname=name, **kw)
        s.add(a)
        s.commit()
        return a.id


def _service(client, headers, name="Checkout", **kw):  # noqa: ANN001, ANN003, ANN202
    r = client.post(API, headers=headers, json={"name": name, "criticality": "critical",
                                                "revenue_per_hour": 5000, **kw})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _kpi(client, headers, sid, **kw):  # noqa: ANN001, ANN003, ANN202
    body = {"name": "5xx rate", "source": "prometheus", "query": 'sum(rate(http_5xx[5m]))',
            "warning": 1, "critical": 5, "unit": "req/s"}
    body.update(kw)
    r = client.post(f"{API}/{sid}/kpis", headers=headers, json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _metrics(client, headers, prom):  # noqa: ANN001, ANN202
    r = client.put(f"{API}/settings", headers=headers, json={
        "metrics_url": f"http://127.0.0.1:{prom.port}", "metrics_token": TOKEN})
    assert r.status_code == 200, r.text
    return r.json()


def test_module_off_answers_404(client, admin_a):
    switch(bizservices=False)
    assert client.get(API, headers=admin_a).status_code == 404


def test_composition_crud_contract_and_audit(client, org_a, admin_a, org_b):
    org = org_a[0]
    sid = _service(client, admin_a, data_sensitivity="restricted", tags=["payments"])
    other = _service(client, admin_a, name="Identity")
    web, db = _asset(org, "web1"), _asset(org, "db1", business_service_id=None)
    foreign = _asset(org_b[0], "elsewhere")
    assert client.post(f"{API}/{sid}/components", headers=admin_a,
                       json={"asset_id": str(web), "role": "critical"}).status_code == 201
    assert client.post(f"{API}/{sid}/components", headers=admin_a,
                       json={"asset_id": str(foreign)}).status_code == 404
    with SessionLocal() as s:
        set_tenant(s, org)
        s.get(Asset, db).business_service_id = uuid.UUID(other)
        s.commit()
    assert client.post(f"{API}/{sid}/dependencies", headers=admin_a,
                       json={"depends_on_id": other}).status_code == 201
    assert client.post(f"{API}/{other}/dependencies", headers=admin_a,
                       json={"depends_on_id": sid}).status_code == 422          # cycle
    assert client.post(f"{API}/{sid}/dependencies", headers=admin_a,
                       json={"depends_on_id": sid}).status_code == 422
    assert client.post(API, headers=admin_a, json={"name": "Checkout"}).status_code == 409
    detail = client.get(f"{API}/{sid}", headers=admin_a).json()
    assert detail["data_sensitivity"] == "restricted" and detail["components"][0]["role"] == "critical"
    assert detail["depends_on"][0]["name"] == "Identity"
    with SessionLocal() as s:
        set_tenant(s, org)
        found = svc.services_for_assets(s, org, [web, db, foreign])
    assert found[web] == [{"id": sid, "name": "Checkout", "criticality": "critical"}]
    assert found[db][0]["name"] == "Identity" and foreign not in found
    api = client.get(f"{API}/for-assets", headers=admin_a, params={"asset_id": [str(web)]}).json()
    assert api["items"][str(web)][0]["id"] == sid
    p = client.patch(f"{API}/{sid}", headers=admin_a, json={"criticality": "high", "owner_label": "Payments"})
    assert p.json()["criticality"] == "high" and p.json()["owner_label"] == "Payments"
    smap = client.get(f"{API}/map", headers=admin_a).json()
    assert {(e["src"], e["dst"]) for e in smap["edges"]} == {(sid, other)}
    assert client.delete(f"{API}/{sid}/components/{web}", headers=admin_a).status_code == 204
    assert client.delete(f"{API}/{sid}/dependencies/{other}", headers=admin_a).status_code == 204
    assert client.delete(f"{API}/{other}", headers=admin_a).status_code == 204
    with SessionLocal() as s:
        set_tenant(s, org)
        assert s.get(Asset, db).business_service_id is None          # the asset survives, unlinked
        actions = set(s.execute(select(AuditLog.action).where(AuditLog.organization_id == org)).scalars())
    assert {"bizservices.service.create", "bizservices.service.update", "bizservices.service.delete",
            "bizservices.component.set", "bizservices.component.remove",
            "bizservices.dependency.create", "bizservices.dependency.delete"} <= actions


def test_metrics_token_is_write_only_and_sent_as_bearer(client, admin_a, prom):
    out = _metrics(client, admin_a, prom)
    assert out["metrics_token_set"] is True and TOKEN not in json.dumps(out)
    sid = _service(client, admin_a)
    kid = _kpi(client, admin_a, sid)
    prom.values["q"] = "0.4"
    r = client.post(f"{API}/kpis/{kid}/test", headers=admin_a)
    assert r.json()["value"] == 0.4 and r.json()["state"] == "ok"
    assert prom.headers[-1].get("Authorization") == f"Bearer {TOKEN}"
    assert "query=sum" in prom.paths[-1]
    for path in ("/settings", f"/{sid}", f"/kpis/{kid}/samples"):
        assert TOKEN not in client.get(f"{API}{path}", headers=admin_a).text
    assert client.put(f"{API}/settings", headers=admin_a,
                      json={"metrics_url": "http://169.254.169.254/latest"}).status_code == 422
    cleared = client.put(f"{API}/settings", headers=admin_a, json={"clear_metrics_token": True}).json()
    assert cleared["metrics_token_set"] is False


def test_kpi_thresholds_are_validated(client, admin_a):
    sid = _service(client, admin_a)
    r = client.post(f"{API}/{sid}/kpis", headers=admin_a, json={
        "name": "bad", "source": "prometheus", "query": "up", "warning": 5, "critical": 1})
    assert r.status_code == 422
    r = client.post(f"{API}/{sid}/kpis", headers=admin_a, json={
        "name": "avail", "source": "prometheus", "query": "up", "direction": "below",
        "category": "availability", "warning": 0.99, "critical": 0.95})
    assert r.status_code == 201
    assert client.patch(f"{API}/kpis/{r.json()['id']}", headers=admin_a,
                        json={"critical": 0.999}).status_code == 422


def test_infrastructure_failure_versus_security_impact(client, org_a, admin_a, prom, monkeypatch):
    org = org_a[0]
    _metrics(client, admin_a, prom)
    sid = _service(client, admin_a)
    web = _asset(org, "shop-web", ip_addresses=["198.51.100.20"], fqdn="shop.example.com")
    client.post(f"{API}/{sid}/components", headers=admin_a, json={"asset_id": str(web), "role": "critical"})
    _kpi(client, admin_a, sid)
    prom.values["q"] = "0.2"
    healthy = client.post(f"{API}/{sid}/evaluate", headers=admin_a).json()
    assert (healthy["state"], healthy["classification"], healthy["score"]) == ("ok", "healthy", 100.0)

    prom.values["q"] = "9"           # 5xx storm, no attack signal anywhere
    infra = client.post(f"{API}/{sid}/evaluate", headers=admin_a).json()
    assert infra["state"] == "critical" and infra["classification"] == "infrastructure_failure"
    assert any(e["type"] == "kpi" and e["state"] == "critical" for e in infra["evidence"])
    assert "no attack signal" in infra["reasoning"]

    # Same anomaly, now with an attack signal: the component's entity risk is over threshold.
    switch(events=True)
    from veyrs.features.events import rba

    with SessionLocal() as s:
        rba.add_observation(s, org, entity_type="host", entity_value="shop-web", score=180,
                            reason="WAF: injection burst", source_kind="external", source_id="test-1")
        s.commit()
    impact = client.post(f"{API}/{sid}/evaluate", headers=admin_a).json()
    assert impact["classification"] == "security_impact", impact
    assert any(e["type"] == "rba" and e["entity"] == "shop-web" for e in impact["evidence"])

    prom.values["q"] = "0.1"         # KPIs back to normal, risk still high
    pressure = client.post(f"{API}/{sid}/evaluate", headers=admin_a).json()
    assert pressure["classification"] == "under_attack" and pressure["state"] == "ok"

    hist = client.get(f"{API}/{sid}/health", headers=admin_a).json()
    assert [h["classification"] for h in hist["items"]] == [
        "healthy", "infrastructure_failure", "security_impact", "under_attack"]
    assert hist["availability"]["24h"] == 50.0      # critical twice out of four


def test_security_kpi_from_event_vql_and_incident_contract(client, org_a, admin_a, monkeypatch):
    org = org_a[0]
    switch(events=True)
    from events_support import ingest, reset

    reset()
    now = dt.datetime.now(UTC).replace(microsecond=0)
    lines = [json.dumps({"timestamp": (now - dt.timedelta(minutes=i)).isoformat(),
                         "message": "SQL injection blocked", "host.name": "shop-web"}) for i in range(6)]
    assert ingest(org, lines, kind="json", dataset="waf").stored == 6
    sid = _service(client, admin_a)
    web = _asset(org, "shop-web")
    client.post(f"{API}/{sid}/components", headers=admin_a, json={"asset_id": str(web)})
    _kpi(client, admin_a, sid, name="WAF attack rate", source="vql", category="security",
         query='"sql injection" | stats count() as n', warning=3, critical=5, window_minutes=30)
    out = client.post(f"{API}/{sid}/evaluate", headers=admin_a).json()
    kpi = out["kpis"][0]
    assert kpi["value"] == 6.0 and kpi["state"] == "critical", kpi
    assert out["classification"] == "under_attack" and out["score"] is None
    # A Sentinel incident on a component is an attack signal too (contract, faked).
    fake = types.ModuleType("veyrs.features.sentinel.service")
    fake.incidents_for_assets = lambda session, org_id, ids: {
        ids[0]: [{"id": "inc-1", "title": "Brute force", "severity": "high", "status": "open"}]}
    pkg = types.ModuleType("veyrs.features.sentinel")
    pkg.service = fake
    monkeypatch.setitem(sys.modules, "veyrs.features.sentinel", pkg)
    monkeypatch.setitem(sys.modules, "veyrs.features.sentinel.service", fake)
    real = modules.is_enabled
    monkeypatch.setattr(modules, "is_enabled", lambda k, o=None: True if k == "sentinel" else real(k, o))
    detail = client.get(f"{API}/{sid}", headers=admin_a).json()
    assert detail["incidents"][0]["title"] == "Brute force"
    reset()


def test_dependencies_propagate_and_unknown_is_explained(client, org_a, admin_a, prom):
    org = org_a[0]
    _metrics(client, admin_a, prom)
    core = _service(client, admin_a, name="Identity")
    shop = _service(client, admin_a, name="Shop")
    client.post(f"{API}/{shop}/dependencies", headers=admin_a, json={"depends_on_id": core, "kind": "hard"})
    _kpi(client, admin_a, core, name="login errors")
    _kpi(client, admin_a, shop, name="cart errors")
    prom.values["q"] = "10"
    with SessionLocal() as s:
        set_tenant(s, org)
        order = [x.name for x in svc.evaluation_order(s, org)]
        assert order.index("Identity") < order.index("Shop")
    # Only Identity is broken: make Shop's KPI healthy by giving it its own threshold.
    with SessionLocal() as s:
        set_tenant(s, org)
        from veyrs.features.bizservices.models import BizKpi
        k = s.execute(select(BizKpi).where(BizKpi.name == "cart errors", BizKpi.organization_id == org)).scalar_one()
        k.warning, k.critical = 100, 200
        s.commit()
        assert svc.evaluate_all(s, org) == 2
        s.commit()
        shop_health = s.execute(select(BizHealth).where(BizHealth.service_id == uuid.UUID(shop))).scalar_one()
        assert shop_health.state == "critical" and shop_health.classification == "dependency_impact"
    assert "service(s) evaluated" in jobs.evaluate()
    client.put(f"{API}/settings", headers=admin_a, json={"metrics_url": None})
    broken = _service(client, admin_a, name="Broken")
    _kpi(client, admin_a, broken, name="x")
    out = client.post(f"{API}/{broken}/evaluate", headers=admin_a).json()
    assert out["state"] == "unknown" and out["classification"] == "unknown"
    assert "no metrics URL" in out["kpis"][0]["error"]


def test_exposure_and_business_impact(client, org_a, admin_a, monkeypatch):
    org = org_a[0]
    sid = _service(client, admin_a)
    web = _asset(org, "pay-web")
    client.post(f"{API}/{sid}/components", headers=admin_a, json={"asset_id": str(web)})
    switch(attack_paths=True)
    from veyrs.features.attack_paths import service as ap

    monkeypatch.setattr(ap, "participation", lambda s, o, ids: {
        web: {"paths": 3, "to_crown_jewel": True, "max_score": 42.0}})
    detail = client.get(f"{API}/{sid}", headers=admin_a).json()
    assert detail["exposure"]["attack_paths"] == {"assets_on_paths": 1, "paths": 3, "max_score": 42.0}
    assert detail["business_impact"]["criticality_weight"] == 1.0
    assert detail["availability"] == {"24h": None, "7d": None, "30d": None}


def test_tenant_isolation_and_permissions(client, org_a, admin_a, admin_b):
    sid = _service(client, admin_a)
    kid = _kpi(client, admin_a, sid)
    assert client.get(API, headers=admin_b).json()["items"] == []
    for method, path, body in (("get", f"/{sid}", None), ("patch", f"/{sid}", {"name": "x"}),
                               ("delete", f"/{sid}", None), ("post", f"/{sid}/evaluate", None),
                               ("patch", f"/kpis/{kid}", {"weight": 2}), ("delete", f"/kpis/{kid}", None),
                               ("get", f"/{sid}/health", None)):
        kwargs = {"json": body} if body is not None else {}
        assert getattr(client, method)(f"{API}{path}", headers=admin_b, **kwargs).status_code == 404, path
    _, slug, _ = org_a
    email = f"ro-{uuid.uuid4().hex[:6]}@example.net"
    client.post("/api/v1/users", headers=admin_a, json={"email": email, "full_name": "Reader",
                                                        "password": ADMIN_PASSWORD,
                                                        "role_slugs": ["soc-analyst"]})
    reader = auth_headers(client, email, slug)
    assert client.get(API, headers=reader).status_code == 200
    assert client.post(API, headers=reader, json={"name": "nope"}).status_code == 403
    assert client.put(f"{API}/settings", headers=reader, json={}).status_code == 403
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        assert s.execute(select(BusinessService).where(BusinessService.name == "nope")).first() is None
