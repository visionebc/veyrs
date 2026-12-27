"""0.97.0 -- the asset catalog and the asset editor's inputs.

The catalog lists the fixed classification/exposure tiers with their risk
weights and the tenant's description of each, the compensating controls the
risk engine credits, and the tenant's tag list. Writing it needs
settings:write; reading it only asset:read (the editor needs it). The asset
detail names its business service instead of a bare id.
"""
from __future__ import annotations

from tests.conftest import auth_headers
from tests.test_phase10_hardening import _user_with_role
from veyrs.engines.risk import CONTROL_CREDIT, CONTROL_NOTES, control_catalogue

BASE = "/api/v1/assets/catalog"


def test_catalog_defaults_follow_the_risk_engine(client, admin_a):
    cat = client.get(BASE, headers=admin_a).json()
    assert [r["value"] for r in cat["data_classification"]] == ["restricted", "confidential", "internal", "public"]
    assert {r["value"]: r["weight"] for r in cat["exposure"]}["internet"] == 1.0
    assert [r["value"] for r in cat["exposure"] if r["internet_facing"]] == ["internet"]
    assert {c["value"]: c["credit"] for c in cat["compensating_controls"]} == CONTROL_CREDIT
    assert cat["tags"] == []
    # 0.97.3: every tier ships a definition; 0.98.1: its examples are a field of their own
    tiers = cat["data_classification"] + cat["exposure"]
    assert all(r["description"] and r["example"] and "E.g." not in r["description"] for r in tiers)


def test_admin_describes_tiers_and_sets_tags(client, admin_a):
    body = {"data_classification": {"restricted": " PCI, PII ", "public": ""},
            "exposure": {"partner": "Reachable over the B2B VPN"},
            "tags": [{"value": "pci", "description": "Cardholder data"}, {"value": " PCI "}, {"value": "dmz"}]}
    r = client.put(BASE, headers=admin_a, json=body)
    assert r.status_code == 200, r.text
    cat = client.get(BASE, headers=admin_a).json()
    notes = {x["value"]: x["description"] for x in cat["data_classification"]}
    assert notes["restricted"] == "PCI, PII"
    assert notes["public"].startswith("Approved for anyone")  # blank -> built-in definition
    assert {x["value"]: x["description"] for x in cat["exposure"]}["partner"] == "Reachable over the B2B VPN"
    assert [t["value"] for t in cat["tags"]] == ["pci", "dmz"]  # case-insensitive dedupe


def test_new_tiers_are_refused(client, admin_a):
    r = client.put(BASE, headers=admin_a, json={"exposure": {"cloud": "x"}})
    assert r.status_code == 422
    assert "fixed risk weights" in r.text


def test_reading_needs_asset_read_writing_needs_settings_write(client, org_a):
    org_id, slug, _ = org_a
    h = auth_headers(client, _user_with_role(org_id, slug, "asset-owner"), slug)
    assert client.get(BASE, headers=h).status_code == 200
    assert client.put(BASE, headers=h, json={"tags": [{"value": "x"}]}).status_code == 403


def test_the_detail_names_its_business_service_and_owner(client, admin_a, org_a):
    svc = client.post("/api/v1/assets/services", headers=admin_a, json={"name": "Payments"}).json()
    me = client.get("/api/v1/auth/me", headers=admin_a).json()
    asset = client.post("/api/v1/assets", headers=admin_a, json={"name": "web-01"}).json()
    r = client.patch(f"/api/v1/assets/{asset['id']}", headers=admin_a, json={
        "business_service_id": svc["id"], "owner_id": me["id"],
        "compensating_controls": ["waf"], "tags": ["pci"]})
    assert r.status_code == 200, r.text
    d = client.get(f"/api/v1/assets/{asset['id']}", headers=admin_a).json()
    assert d["business_service_name"] == "Payments"
    assert d["owner_name"] == "Test Admin"
    assert d["compensating_controls"] == ["waf"] and d["tags"] == ["pci"]


def test_every_control_says_when_it_applies():
    """0.98.3: a control added to CONTROL_CREDIT without its text breaks the catalog here, not in the console."""
    assert set(CONTROL_NOTES) == set(CONTROL_CREDIT)
    rows = {c["value"]: c for c in control_catalogue()}
    assert all(c["description"] and c["applies"] and c["example"] for c in rows.values())
    assert "Firewall rules count" in rows["network_segmentation"]["applies"]
