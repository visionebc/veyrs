"""Attack paths: graph construction from tenant data, analyses, contracts, API, isolation."""
from __future__ import annotations

import sys
import types
import uuid

import pytest
from sqlalchemy import select

from tests._module_helpers import restore_module_state, switch
from veyrs import modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.attack_paths import service as svc
from veyrs.features.attack_paths.models import ApRelationship, ApZone, ApZoneFlow
from veyrs.models import Asset, AuditLog, Cve, Finding, Vulnerability
from veyrs.services import priority_factors

API = "/api/v1/attack-paths"


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():
        switch(attack_paths=True, easm=False)
        yield


def _asset(s, org, name, **kw):  # noqa: ANN001, ANN003, ANN202
    a = Asset(organization_id=org, name=name, hostname=name, **kw)
    s.add(a)
    s.flush()
    return a


def _finding(s, org, asset, title, *, severity="high", kev=False, cve=None, port=None, epss=None):  # noqa: ANN001, ANN202
    v = Vulnerability(organization_id=org, title=title, cve_id=cve, severity=severity,
                      internal_ref=None if cve else f"TEST-{uuid.uuid4().hex[:12]}")
    s.add(v)
    s.flush()
    f = Finding(organization_id=org, vulnerability_id=v.id, asset_id=asset.id, title=title,
                severity=severity, kev=kev, port=port, epss_score=epss,
                dedupe_key=uuid.uuid4().hex, state="new")
    s.add(f)
    s.flush()
    return f


def scenario(org) -> dict:  # noqa: ANN001
    """internet -> web (KEV) -> dmz -> internal -> app -> svc-admin -> db (crown jewel)."""
    cve = f"CVE-2099-{uuid.uuid4().int % 90000 + 10000}"
    with SessionLocal() as s:
        set_tenant(s, org)
        s.merge(Cve(id=cve, exploit_known=True, kev=False))
        dmz = ApZone(organization_id=org, name="DMZ", kind="dmz", cidrs=["198.51.100.0/26"])
        internal = ApZone(organization_id=org, name="Internal", kind="internal", cidrs=["192.0.2.0/25"])
        restricted = ApZone(organization_id=org, name="Restricted", kind="restricted",
                            cidrs=["192.0.2.128/25"])
        inet = ApZone(organization_id=org, name="Internet", kind="internet", cidrs=[])
        s.add_all([dmz, internal, restricted, inet])
        s.flush()
        s.add_all([ApZoneFlow(organization_id=org, src_zone_id=inet.id, dst_zone_id=dmz.id, ports=[443]),
                   ApZoneFlow(organization_id=org, src_zone_id=dmz.id, dst_zone_id=internal.id, ports=[8080]),
                   ApZoneFlow(organization_id=org, src_zone_id=internal.id, dst_zone_id=restricted.id,
                              ports=[5432])])
        web = _asset(s, org, "web", exposure="internet", criticality="medium",
                     ip_addresses=["198.51.100.10"])
        app = _asset(s, org, "app", criticality="medium", ip_addresses=["192.0.2.20"],
                     attributes={"logged_on_users": ["svc-admin"]})
        db = _asset(s, org, "db", criticality="critical", data_classification="restricted",
                    asset_type="database", ip_addresses=["192.0.2.200"],
                    attributes={"local_admins": ["svc-admin"]})
        lab = _asset(s, org, "lab", criticality="low", ip_addresses=["192.0.2.30"])
        f_web = _finding(s, org, web, "RCE in the web tier", severity="critical", kev=True, port=443)
        f_app = _finding(s, org, app, "Deserialization in app", severity="high", cve=cve)
        f_db = _finding(s, org, db, "Database auth bypass", severity="medium")
        s.commit()
        return {"web": web.id, "app": app.id, "db": db.id, "lab": lab.id, "f_web": f_web.id,
                "f_app": f_app.id, "f_db": f_db.id, "zones": {"dmz": dmz.id, "internal": internal.id},
                "cve": cve}


def _recompute(org):  # noqa: ANN001, ANN202
    with SessionLocal() as s:
        snap = svc.recompute(s, org, trigger="test")
        s.commit()
        return snap


def test_module_off_answers_404(client, admin_a):
    switch(attack_paths=False)
    assert client.get(f"{API}/zones", headers=admin_a).status_code == 404


def test_paths_from_the_internet_to_the_crown_jewel(client, org_a, admin_a):
    org = org_a[0]
    ids = scenario(org)
    r = client.post(f"{API}/recompute", headers=admin_a)
    assert r.status_code == 200, r.text
    assert r.json()["stats"]["crown_jewels"] == 1
    paths = client.get(f"{API}/paths", headers=admin_a).json()
    assert paths["items"], paths
    assert all(p["assessment"] == "potential" and "not an observed compromise" in p["statement"]
               for p in paths["items"])
    db_node, web_node = f"asset:{ids['db']}", f"asset:{ids['web']}"
    assert {p["target"] for p in paths["items"]} == {db_node}
    best = paths["items"][0]
    assert best["nodes"][0] == "internet" and best["nodes"][1] == web_node
    assert str(ids["web"]) in best["asset_ids"] and best["confidence"] in ("inferred", "observed")
    assert best["confidence"] != "confirmed"          # zone flows are declared, not observed
    kinds = {k for p in paths["items"] for k in p["kinds"]}
    assert {"lateral", "privilege_escalation"} <= kinds
    via_identity = [p for p in paths["items"] if "identity:svc-admin" in p["nodes"]]
    assert via_identity and str(ids["f_web"]) in via_identity[0]["finding_ids"]
    detail = client.get(f"{API}/paths/{best['id']}", headers=admin_a).json()
    assert [e["id"] for e in detail["edge_details"]] == best["edges"]
    assert all(e["evidence"] for e in detail["edge_details"] if e["kind"] == "exploits")

    a = client.get(f"{API}/analyses", headers=admin_a).json()
    assert [e["asset_id"] for e in a["entry_points"]] == [str(ids["web"])]
    assert a["crown_jewels"][0]["asset_id"] == str(ids["db"])
    assert any(c["node"] == web_node and c["share"] == 1.0 for c in a["chokepoints"])
    assert any(c["node"] == web_node for c in a["crown_jewel_chokepoints"])
    assert {(w["src_label"], w["dst_label"]) for w in a["weak_segmentation"]} >= {
        ("Internet", "DMZ"), ("DMZ", "Internal")}
    admin = next(i for i in a["excessive_permissions"] if i["node"] == "identity:svc-admin")
    assert admin["excessive"] and admin["crown_jewel_admin"] == 1
    assert a["lateral_movement"] >= 1 and a["privilege_escalation"] >= 1

    g = client.get(f"{API}/graph", headers=admin_a).json()
    kinds = {e["kind"] for e in g["edges"]}
    assert {"reachable", "exploits", "admin_to", "credential_access"} <= kinds
    observed = client.get(f"{API}/graph", headers=admin_a, params={"min_confidence": "observed"}).json()
    assert all(e["confidence"] in ("observed", "confirmed") for e in observed["edges"])
    assert len(observed["edges"]) < len(g["edges"])
    lab = client.get(f"{API}/assets/{ids['lab']}", headers=admin_a).json()
    assert lab["paths"] == 0


def test_participation_contract_and_priority_factor(org_a):
    org = org_a[0]
    ids = scenario(org)
    _recompute(org)
    with SessionLocal() as s:
        set_tenant(s, org)
        part = svc.participation(s, org, [ids["web"], ids["lab"]])
        assert set(part) == {ids["web"]}
        assert part[ids["web"]]["to_crown_jewel"] and part[ids["web"]]["paths"] >= 1
        assert part[ids["web"]]["max_score"] > 0
        findings = s.execute(select(Finding).where(Finding.id.in_([ids["f_web"], ids["f_db"]]))).scalars().all()
        out = priority_factors.contributions(s, org, findings)
        step = out[ids["f_web"]]["attack_path"]
        assert step.points >= 8 and "potential attack path" in step.label
        assert step.confidence in ("inferred", "observed")
        switch(attack_paths=False)
        assert priority_factors.contributions(s, org, findings) == {}


def test_contracts_from_other_modules_are_used_when_present(org_a, monkeypatch):
    org = org_a[0]
    ids = scenario(org)
    intel = types.ModuleType("veyrs.features.intel_plus.service")
    intel.exploit_status = lambda session, cves: {c: {"kev": True, "public_exploit": True,
                                                       "exploit_refs": [], "epss": 0.97,
                                                       "active_exploitation": True} for c in cves}
    ident = types.ModuleType("veyrs.features.identity.service")
    ident.privileged_principals = lambda session, org_id: [
        {"name": "Domain Admin", "kind": "group", "admin_on": [str(ids["db"]), "lab"],
         "sessions_on": ["web"]}]
    for name, mod in (("veyrs.features.intel_plus", types.ModuleType("x")),
                      ("veyrs.features.intel_plus.service", intel),
                      ("veyrs.features.identity", types.ModuleType("y")),
                      ("veyrs.features.identity.service", ident)):
        monkeypatch.setitem(sys.modules, name, mod)
    sys.modules["veyrs.features.intel_plus"].service = intel
    sys.modules["veyrs.features.identity"].service = ident
    real = modules.is_enabled
    monkeypatch.setattr(modules, "is_enabled",
                        lambda k, o=None: True if k in ("intel_plus", "identity") else real(k, o))
    snap = _recompute(org)
    nodes = {n["id"]: n for n in snap.nodes}
    assert nodes["identity:domain admin"]["privileged"] is True
    edges = {(e["src"], e["kind"], e["dst"]) for e in snap.edges}
    assert (f"asset:{ids['web']}", "credential_access", "identity:domain admin") in edges
    assert ("identity:domain admin", "admin_to", f"asset:{ids['db']}") in edges
    app_exploit = next(e for e in snap.edges if e["dst"] == f"asset:{ids['app']}" and e["kind"] == "exploits")
    assert app_exploit["p"] >= 0.95 * 0.99 and app_exploit["confidence"] == "observed"
    # The shortest way in now uses the identity straight from the web tier.
    with SessionLocal() as s:
        set_tenant(s, org)
        from veyrs.features.attack_paths.models import ApPath
        best = s.execute(select(ApPath).where(ApPath.snapshot_id == snap.id).order_by(ApPath.rank)).scalars().first()
        assert best.nodes == ["internet", f"asset:{ids['web']}", "identity:domain admin", f"asset:{ids['db']}"]


def test_crown_jewel_rules_compensating_controls_and_assume_breach(client, org_a, admin_a):
    org = org_a[0]
    ids = scenario(org)
    r = client.put(f"{API}/settings", headers=admin_a, json={
        "crown_jewels": {"criticality": [], "classifications": [], "tags": [],
                         "asset_ids": [str(ids["lab"])]},
        "assume_breach_zones": [str(ids["zones"]["internal"])]})
    assert r.status_code == 200, r.text
    assert r.json()["crown_jewels"]["asset_ids"] == [str(ids["lab"])]
    with SessionLocal() as s:
        set_tenant(s, org)
        lab = s.get(Asset, ids["lab"])
        _finding(s, org, lab, "Weak service on lab", severity="high")
        s.commit()
    client.post(f"{API}/recompute", headers=admin_a)
    items = client.get(f"{API}/paths", headers=admin_a).json()["items"]
    assert {p["target"] for p in items} == {f"asset:{ids['lab']}"}
    assert any(p["entry"] == f"zone:{ids['zones']['internal']}" for p in items)
    before = max(p["probability"] for p in items if p["entry"] == "internet")
    with SessionLocal() as s:
        set_tenant(s, org)
        s.get(Asset, ids["web"]).compensating_controls = ["WAF virtual patch", {"name": "EDR"}]
        s.commit()
    client.post(f"{API}/recompute", headers=admin_a)
    items = client.get(f"{API}/paths", headers=admin_a).json()["items"]
    after = max(p["probability"] for p in items if p["entry"] == "internet")
    assert after < before * 0.4
    assert client.put(f"{API}/settings", headers=admin_a,
                      json={"crown_jewels": {"criticality": ["urgent"]}}).status_code == 422


def test_zone_flow_and_relationship_editing_is_validated_and_audited(client, org_a, admin_a, org_b):
    org = org_a[0]
    z1 = client.post(f"{API}/zones", headers=admin_a, json={"name": "A", "cidrs": ["192.0.2.0/24"]})
    z2 = client.post(f"{API}/zones", headers=admin_a, json={"name": "B", "kind": "restricted"})
    assert z1.status_code == 201 and z2.status_code == 201
    assert client.post(f"{API}/zones", headers=admin_a, json={"name": "A"}).status_code == 409
    assert client.post(f"{API}/zones", headers=admin_a,
                       json={"name": "C", "cidrs": ["not-a-net"]}).status_code == 422
    a, b = z1.json()["id"], z2.json()["id"]
    assert client.post(f"{API}/flows", headers=admin_a,
                       json={"src_zone_id": a, "dst_zone_id": a}).status_code == 422
    f = client.post(f"{API}/flows", headers=admin_a, json={"src_zone_id": a, "dst_zone_id": b,
                                                           "ports": [22, 443], "note": "jump"})
    assert f.status_code == 201
    assert client.post(f"{API}/flows", headers=admin_a, json={"src_zone_id": a, "dst_zone_id": b}).status_code == 409
    assert client.patch(f"{API}/zones/{a}", headers=admin_a, json={"cidrs": ["192.0.2.0/25"]}).json()["cidrs"] \
        == ["192.0.2.0/25"]
    with SessionLocal() as s:
        set_tenant(s, org)
        x = _asset(s, org, "x")
        y = _asset(s, org, "y")
        s.commit()
        xid, yid = x.id, y.id
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        other = _asset(s, org_b[0], "other")
        s.commit()
        other_id = other.id
    rel = client.post(f"{API}/relationships", headers=admin_a, json={
        "src": f"asset:{xid}", "dst": f"asset:{yid}", "kind": "hosts", "evidence": "hypervisor"})
    assert rel.status_code == 201, rel.text
    assert client.post(f"{API}/relationships", headers=admin_a, json={
        "src": f"asset:{xid}", "dst": f"asset:{other_id}", "kind": "trusts"}).status_code == 404
    assert client.post(f"{API}/relationships", headers=admin_a, json={
        "src": "host:x", "dst": f"asset:{yid}", "kind": "trusts"}).status_code == 422
    assert client.post(f"{API}/relationships", headers=admin_a, json={
        "src": "identity:Ops", "dst": f"asset:{yid}", "kind": "admin_to"}).json()["src"] == "identity:ops"
    assert client.delete(f"{API}/flows/{f.json()['id']}", headers=admin_a).status_code == 204
    assert client.delete(f"{API}/relationships/{rel.json()['id']}", headers=admin_a).status_code == 204
    assert client.delete(f"{API}/zones/{b}", headers=admin_a).status_code == 204
    with SessionLocal() as s:
        set_tenant(s, org)
        actions = set(s.execute(select(AuditLog.action).where(AuditLog.organization_id == org)).scalars())
    assert {"attack_paths.zone.create", "attack_paths.zone.update", "attack_paths.zone.delete",
            "attack_paths.flow.create", "attack_paths.flow.delete",
            "attack_paths.relationship.create", "attack_paths.relationship.delete"} <= actions


def test_tenant_isolation(client, org_a, admin_a, admin_b):
    ids = scenario(org_a[0])
    client.post(f"{API}/recompute", headers=admin_a)
    pid = client.get(f"{API}/paths", headers=admin_a).json()["items"][0]["id"]
    assert client.get(f"{API}/zones", headers=admin_b).json() == {"zones": [], "flows": []}
    assert client.get(f"{API}/paths", headers=admin_b).status_code == 404     # no graph of its own
    r = client.post(f"{API}/recompute", headers=admin_b)
    assert r.status_code == 200 and r.json()["stats"]["crown_jewels"] == 0
    assert client.get(f"{API}/paths/{pid}", headers=admin_b).status_code == 404
    zid = ids["zones"]["dmz"]
    assert client.patch(f"{API}/zones/{zid}", headers=admin_b, json={"name": "x"}).status_code == 404
    assert client.delete(f"{API}/zones/{zid}", headers=admin_b).status_code == 404
    g = client.get(f"{API}/graph", headers=admin_b).json()
    assert not any(n["id"].startswith("asset:") for n in g["nodes"])


def test_a_large_flat_estate_stays_bounded(org_a):
    org = org_a[0]
    with SessionLocal() as s:
        set_tenant(s, org)
        jewel = _asset(s, org, "vault", criticality="critical")
        _finding(s, org, jewel, "vault bug", severity="critical")
        for i in range(400):
            a = _asset(s, org, f"h{i}", exposure="internet" if i % 50 == 0 else "internal")
            if i % 3 == 0:
                _finding(s, org, a, f"bug {i}", severity="critical", kev=i % 50 == 0)
        s.commit()
    snap = _recompute(org)
    assert snap.stats["paths"] >= 1 and snap.duration_ms < 30000
    assert snap.stats["nodes"]["asset"] == 401
