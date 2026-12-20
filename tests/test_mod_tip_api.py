"""TIP API: module switch, CRUD, graph, sightings, import/export, permissions, audit, isolation."""
from __future__ import annotations

import json

import pytest

from _module_helpers import restore_module_state
from events_support import audit_actions, user_headers
from tip_support import enable, fixture, reset_tip

API = "/api/v1/tip"


@pytest.fixture(autouse=True)
def _tip():
    with restore_module_state():
        enable(tip=True)
        reset_tip()
        yield


def test_module_off_answers_404(client, admin_a):
    enable(tip=False)
    r = client.get(f"{API}/indicators", headers=admin_a)
    assert r.status_code == 404 and r.json()["detail"] == "module_disabled"


def test_indicator_lifecycle_through_the_api(client, admin_a, org_a):
    r = client.post(f"{API}/indicators", headers=admin_a, json={
        "value": "hxxp://Bad[.]Example/drop", "confidence": 80, "labels": ["dropper"], "tlp": "amber",
        "technique_ids": ["t1105"]})
    assert r.status_code == 201, r.text
    ind = r.json()
    assert ind["type"] == "url" and ind["value"] == "http://bad.example/drop" and ind["state"] == "active"
    assert ind["technique_ids"] == ["T1105"] and ind["created"] is True and ind["pattern"].startswith("[url:value")
    again = client.post(f"{API}/indicators", headers=admin_a, json={"value": "http://bad.example/drop",
                                                                     "confidence": 60, "labels": ["x"]})
    assert again.json()["created"] is False and again.json()["base_confidence"] == 80
    assert set(again.json()["labels"]) == {"dropper", "x"}
    bad = client.post(f"{API}/indicators", headers=admin_a, json={"value": "no idea what this is"})
    assert bad.status_code == 422
    listed = client.get(f"{API}/indicators", headers=admin_a, params={"state": "active", "type": "url"}).json()
    assert listed["total"] == 1
    iid = ind["id"]
    p = client.patch(f"{API}/indicators/{iid}", headers=admin_a, json={"confidence": 10, "tlp": "red"})
    assert p.status_code == 200 and p.json()["state"] == "low_confidence" and p.json()["tlp"] == "red"
    rv = client.post(f"{API}/indicators/{iid}/revoke", headers=admin_a)
    assert rv.json()["state"] == "revoked"
    assert client.post(f"{API}/lookup", headers=admin_a, json={"values": ["http://bad.example/drop"]}).json() \
        == {"results": {}}
    d = client.delete(f"{API}/indicators/{iid}", headers=admin_a)
    assert d.status_code == 204
    assert client.get(f"{API}/indicators/{iid}", headers=admin_a).status_code == 404
    assert audit_actions(org_a[0], "tip.indicator") == [
        "tip.indicator.create", "tip.indicator.merge", "tip.indicator.update", "tip.indicator.revoke",
        "tip.indicator.delete"]


def test_objects_relationships_graph_and_sightings(client, admin_a, org_a):
    actor = client.post(f"{API}/objects", headers=admin_a, json={"type": "threat-actor", "name": "Example Bear",
                                                                  "aliases": ["EB"]}).json()
    camp = client.post(f"{API}/objects", headers=admin_a, json={"type": "campaign", "name": "Winter test"}).json()
    ind = client.post(f"{API}/indicators", headers=admin_a, json={"value": "203.0.113.9", "confidence": 90}).json()
    bad = client.post(f"{API}/objects", headers=admin_a, json={"type": "planet", "name": "x"})
    assert bad.status_code == 422
    r1 = client.post(f"{API}/relationships", headers=admin_a, json={
        "source_ref": camp["stix_id"], "relationship_type": "attributed-to", "target_ref": actor["stix_id"]})
    r2 = client.post(f"{API}/relationships", headers=admin_a, json={
        "source_ref": ind["stix_id"], "relationship_type": "indicates", "target_ref": camp["stix_id"]})
    assert r1.status_code == 201 and r2.status_code == 201
    nope = client.post(f"{API}/relationships", headers=admin_a, json={
        "source_ref": ind["stix_id"], "relationship_type": "loves", "target_ref": camp["stix_id"]})
    assert nope.status_code == 422
    ghost = client.post(f"{API}/relationships", headers=admin_a, json={
        "source_ref": ind["stix_id"], "relationship_type": "indicates",
        "target_ref": "campaign--00000000-0000-4000-8000-000000000999"})
    assert ghost.status_code == 422
    g = client.get(f"{API}/graph", headers=admin_a, params={"ref": ind["stix_id"], "depth": 2}).json()
    assert {n["label"] for n in g["nodes"]} == {"203.0.113.9", "Winter test", "Example Bear"}
    assert len(g["edges"]) == 2
    detail = client.get(f"{API}/objects/{camp['id']}", headers=admin_a).json()
    assert len(detail["relationships"]) == 2 and actor["stix_id"] in detail["nodes"]
    s = client.post(f"{API}/sightings", headers=admin_a, json={
        "indicator_id": ind["id"], "where_kind": "host", "where_value": "MAIL01", "count": 3, "note": "found in logs"})
    assert s.status_code == 201 and s.json()["where_value"] == "mail01"
    s2 = client.post(f"{API}/sightings", headers=admin_a, json={
        "indicator_id": ind["id"], "where_kind": "host", "where_value": "mail01", "count": 2})
    assert s2.json()["count"] == 5
    listed = client.get(f"{API}/sightings", headers=admin_a, params={"indicator_id": ind["id"]}).json()["items"]
    assert len(listed) == 1 and listed[0]["indicator"]["value"] == "203.0.113.9"
    assert client.get(f"{API}/indicators/{ind['id']}", headers=admin_a).json()["sighting_count"] == 5
    assert client.delete(f"{API}/objects/{camp['id']}", headers=admin_a).status_code == 204
    assert client.get(f"{API}/relationships", headers=admin_a, params={"ref": actor["stix_id"]}).json()["items"] == []


def test_import_and_export_over_http(client, admin_a, org_a):
    body = json.dumps(fixture("stix_bundle.json"))
    dry = client.post(f"{API}/import/stix", headers={**admin_a, "Content-Type": "application/json"},
                      params={"dry_run": True}, content=body)
    assert dry.status_code == 200 and dry.json()["dry_run"] is True
    assert client.get(f"{API}/indicators", headers=admin_a).json()["total"] == 0
    r = client.post(f"{API}/import/stix", headers={**admin_a, "Content-Type": "application/json"}, content=body)
    assert r.status_code == 200 and r.json()["counts"]["indicators_created"] == 5
    assert client.post(f"{API}/import/stix", headers=admin_a, content=b"{nope").status_code == 400
    assert client.post(f"{API}/import/stix", headers=admin_a, json={"type": "bundle"}).status_code == 422
    e = client.post(f"{API}/export/stix", headers=admin_a, json={"types": ["indicator"], "max_tlp": "green"})
    assert e.status_code == 200 and e.headers["content-type"].startswith("application/stix+json")
    assert int(e.headers["x-veyrs-withheld"]) == 2
    assert {o["type"] for o in e.json()["objects"]} >= {"identity", "indicator", "marking-definition"}
    stats = client.get(f"{API}/stats", headers=admin_a).json()
    assert stats["indicators_active"] == 5 and stats["objects_by_type"]["campaign"] == 1
    assert "tip.import.stix" in audit_actions(org_a[0], "tip.") and "tip.export.stix" in audit_actions(org_a[0], "tip.")


def test_permissions(client, admin_a, org_a):
    slug = org_a[1]
    analyst = user_headers(client, admin_a, slug, ["soc-analyst"])
    lead = user_headers(client, admin_a, slug, ["team-lead"])
    assert client.get(f"{API}/indicators", headers=lead).status_code == 403
    r = client.post(f"{API}/indicators", headers=analyst, json={"value": "192.0.2.44"})
    assert r.status_code == 201
    assert client.delete(f"{API}/indicators/{r.json()['id']}", headers=analyst).status_code == 403   # tip:delete
    assert client.post(f"{API}/feeds", headers=analyst, json={"name": "x", "kind": "csv",
                                                              "url": "https://x.example/a.csv"}).status_code == 403
    assert client.put(f"{API}/settings", headers=analyst, json={"min_active_confidence": 1}).status_code == 403
    assert client.get(f"{API}/feeds", headers=analyst).status_code == 200


def test_settings_validation_and_effect(client, admin_a):
    assert client.put(f"{API}/settings", headers=admin_a, json={"nope": 1}).status_code == 422
    assert client.put(f"{API}/settings", headers=admin_a, json={"min_active_confidence": 101}).status_code == 422
    assert client.put(f"{API}/settings", headers=admin_a,
                      json={"decay_half_life_days": {"planet": 3}}).status_code == 422
    ok = client.put(f"{API}/settings", headers=admin_a, json={"min_active_confidence": 70,
                                                              "decay_half_life_days": {"ip": 7}})
    assert ok.status_code == 200
    v = ok.json()["values"]
    assert v["min_active_confidence"] == 70 and v["decay_half_life_days"]["ip"] == 7
    assert v["decay_half_life_days"]["domain"] == 120
    client.post(f"{API}/indicators", headers=admin_a, json={"value": "192.0.2.45", "confidence": 60})
    assert client.post(f"{API}/lookup", headers=admin_a, json={"values": ["192.0.2.45"]}).json()["results"] == {}


def test_tenant_isolation(client, admin_a, admin_b):
    ind = client.post(f"{API}/indicators", headers=admin_a, json={"value": "203.0.113.200", "confidence": 90}).json()
    obj = client.post(f"{API}/objects", headers=admin_a, json={"type": "malware", "name": "OnlyA"}).json()
    assert client.get(f"{API}/indicators/{ind['id']}", headers=admin_b).status_code == 404
    assert client.patch(f"{API}/indicators/{ind['id']}", headers=admin_b, json={"tlp": "red"}).status_code == 404
    assert client.delete(f"{API}/objects/{obj['id']}", headers=admin_b).status_code == 404
    assert client.get(f"{API}/indicators", headers=admin_b).json()["total"] == 0
    assert client.post(f"{API}/lookup", headers=admin_b, json={"values": ["203.0.113.200"]}).json()["results"] == {}
    assert client.get(f"{API}/graph", headers=admin_b, params={"ref": ind["stix_id"]}).json()["nodes"] == []
    e = client.post(f"{API}/export/stix", headers=admin_b, json={"ids": [ind["stix_id"], obj["stix_id"]],
                                                                 "max_tlp": "red"}).json()
    assert [o["type"] for o in e["objects"]] == ["identity"]
    s = client.post(f"{API}/sightings", headers=admin_b, json={"indicator_id": ind["id"], "where_value": "x"})
    assert s.status_code == 404
