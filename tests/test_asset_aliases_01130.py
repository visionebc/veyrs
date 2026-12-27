"""0.113.0 (owner request) -- a device has other names, and every search finds it by them.

What SATOM and some scanners report arrives as an asset named after its address.
Its aliases are what people call it.
"""
from __future__ import annotations

import uuid

import pytest

from tests.test_mod_sentinel_api import _incident, _on  # noqa: F401 - _on turns the module on
from tests.test_ticket_cve_sync_01120 import _estate
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.sentinel.models import SentinelDevice, SentinelIncident
from veyrs.models import AgentJob, Asset, Finding
from veyrs.services import autoticket

API = "/api/v1"


@pytest.fixture()
def device(client, admin_a, org_a):
    """An open finding with its ticket, on a device known only by its address."""
    _estate(org_a[0], 2)
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        asset = s.query(Asset).filter(Asset.organization_id == org_a[0]).order_by(Asset.id).first()
        asset.name, asset.ip_addresses, asset.exposure = "192.0.2.77", ["192.0.2.77"], "internet"
        assert autoticket.sweep(s, org_a[0])["created"] == 2
        s.commit()
        asset_id = str(asset.id)
    r = client.patch(f"{API}/assets/{asset_id}", headers=admin_a,
                     json={"aliases": [" WAF-Zürich ", "waf-zürich", "", "edge one, Edge Two"]})
    assert r.status_code == 200, r.text
    assert r.json()["aliases"] == ["WAF-Zürich", "edge one", "Edge Two"]
    return asset_id


def _items(client, headers, path, **params):
    r = client.get(API + path, headers=headers, params=params)
    assert r.status_code == 200, r.text
    return r.json()["items"]


@pytest.mark.parametrize("text", ["waf-zür", "EDGE TWO", "192.0.2.77"])
def test_every_list_finds_the_device(client, admin_a, device, text):
    assert [a["id"] for a in _items(client, admin_a, "/assets", q=text)] == [device]
    # `exposure` joins assets too: the alias subquery must not correlate with it.
    for extra in ({}, {"exposure": "internet"}):
        rows = _items(client, admin_a, "/findings", q=text, **extra)
        assert [(f["asset_id"], f["asset_aliases"][0]) for f in rows] == [(device, "WAF-Zürich")]
        groups = _items(client, admin_a, "/findings/groups", by="asset", q=text, **extra)
        assert [(g["key"], g["aliases"][0]) for g in groups] == [(device, "WAF-Zürich")]
    cve = _items(client, admin_a, "/findings/groups", by="cve", q=text)[0]
    assert (cve["sample_assets"], cve["sample_aliases"][0][0]) == (["192.0.2.77"], "WAF-Zürich")
    rows = _items(client, admin_a, "/tickets", q=text)
    assert [(t["asset_id"], t["asset_aliases"][0]) for t in rows if not t["is_group"]] == [(device, "WAF-Zürich")]
    # The board hides sub-tickets: the group that holds the device answers for it.
    groups = _items(client, admin_a, "/tickets", q=text, top_level=True)
    assert [t["is_group"] for t in groups] == [True]
    found = client.get(f"{API}/search", headers=admin_a, params={"q": text}).json()["results"]
    assert [a["id"] for a in found["asset"]] == [device]
    assert len(found["finding"]) == 1 and found["ticket"]


def test_it_can_be_left_empty_but_not_null_and_other_tenants_never_match(client, admin_a, admin_b, device):
    assert _items(client, admin_b, "/assets", q="edge one") == []
    assert _items(client, admin_b, "/findings", q="edge one") == []
    url = f"{API}/assets/{device}"
    assert client.patch(url, headers=admin_a, json={"aliases": None}).status_code == 422
    assert client.patch(url, headers=admin_a, json={"aliases": ["x" * 256]}).status_code == 422
    assert client.patch(url, headers=admin_a, json={"aliases": []}).json()["aliases"] == []
    assert _items(client, admin_a, "/assets", q="edge one") == []
    new = client.post(f"{API}/assets", headers=admin_a, json={"name": "198.51.100.9", "aliases": ["lab"]})
    assert new.status_code == 201 and new.json()["aliases"] == ["lab"]


def test_the_report_builder_filters_and_shows_them(client, admin_a, device):
    for entity, field in (("assets", "aliases"), ("findings", "asset.aliases"), ("tickets", "asset.aliases")):
        r = client.post(f"{API}/report-builder/run", headers=admin_a, json={
            "entity": entity, "columns": [field],
            "filters": [{"field": field, "op": "contains", "value": "edge o"}]})
        assert r.status_code == 200, r.text
        assert "WAF-Zürich, edge one, Edge Two" in r.text, entity


def test_a_scan_and_a_sentinel_incident_show_the_device_behind_the_address(client, admin_a, org_a, device):
    incident = _incident(org_a[0])
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        s.add(AgentJob(organization_id=org_a[0], tool="nuclei", target="192.0.2.77", asset_id=uuid.UUID(device)))
        waf = SentinelDevice(organization_id=org_a[0], name="waf", observer_name="192.0.2.77",
                             asset_id=uuid.UUID(device))
        s.add(waf)
        s.flush()
        s.get(SentinelIncident, uuid.UUID(str(incident))).device_id = waf.id
        s.commit()
    job = _items(client, admin_a, "/agents/jobs", limit=5)[0]
    assert (job["asset_name"], job["asset_aliases"][0]) == ("192.0.2.77", "WAF-Zürich")
    rows = _items(client, admin_a, "/sentinel/incidents", q="edge two")
    assert [(i["id"], i["equipment_aliases"][0]) for i in rows] == [(str(incident), "WAF-Zürich")]
