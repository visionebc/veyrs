"""0.110.1 (owner report) -- a sync that said "matched" and showed nothing.

A record keeps the asset it was linked to. Pinned here: an asset deleted in VEYRS
comes back when a person syncs, and not when the schedule does; an asset renamed in
VEYRS is still the asset of its record, not the reason to create a second one.
"""
from __future__ import annotations

import uuid

import httpx
import pytest
from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, Team
from veyrs.models.cmdb import AssetSource, AssetSourceRecord
from veyrs.services import cmdb

BASE = "https://netbox.example.com"


@pytest.fixture()
def world(client, org_a, admin_a, monkeypatch):
    tag = uuid.uuid4().hex[:8]
    rows = {i: {"id": i, "name": f"fw{i}-{tag}", "site": "Zurich", "tenant": {"name": f"Group {i} {tag}"}}
            for i in (1, 2, 3)}
    monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(base_url=BASE, transport=httpx.MockTransport(
        lambda request: httpx.Response(200, json={"count": len(rows), "next": None, "results": list(rows.values())}))))
    r = client.post("/api/v1/asset-sources", headers=admin_a, json={
        "slug": f"nb-{tag}", "name": "NetBox", "driver": "netbox", "base_url": BASE, "is_enabled": True,
        "collections": ["dcim.devices"], "credentials": {"token": "t" * 40}})
    assert r.status_code == 201, r.text
    url = "/api/v1/asset-sources/" + r.json()["id"]
    r = client.put(url + "/netbox-template", headers=admin_a, json={"template": {
        "kind": "veyrs.netbox-template/1", "assets": {"dcim.devices": {"filter": "", "fields": {
            "hostname": "name", "location": "site", "extra.tenant": "tenant.name"}}}}})
    assert r.status_code == 200, r.text
    assert _sync(client, admin_a, url)["assets_created"] == 3
    return rows, url, tag


def _sync(client, admin_a, url):
    r = client.post(url + "/sync", headers=admin_a)
    assert r.status_code == 200, r.text
    return r.json()


def _scheduled(org_id, url):
    with SessionLocal() as session:
        set_tenant(session, org_id)
        run = cmdb.sync(session, session.get(AssetSource, uuid.UUID(url.rsplit("/", 1)[1])), trigger="scheduled")
        session.commit()
        return run


def _assets(client, admin_a, tag):
    return {a["name"]: a for a in client.get("/api/v1/assets", headers=admin_a, params={
        "q": tag, "fields": "extra.tenant"}).json()["items"]}


def test_a_deleted_asset_comes_back_with_a_sync_by_hand_and_its_team_with_it(client, org_a, admin_a, world):
    rows, url, tag = world
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        team = Team(organization_id=org_a[0], slug=f"net-{tag}", name=f"Network {tag}", escalation_chain={})
        session.add(team)
        session.commit()
        team_id = str(team.id)
    # Several NetBox groups, one team.
    r = client.post("/api/v1/teams/import/match-assets", headers=admin_a, json={
        "source_id": url.rsplit("/", 1)[1], "field": "extra.tenant", "dry_run": False, "keep": True,
        "value_map": {row["tenant"]["name"]: team_id for row in rows.values()}})
    assert r.json()["assigned"] == 3, r.text
    name = rows[2]["name"]
    assert client.delete("/api/v1/assets/" + _assets(client, admin_a, tag)[name]["id"],
                         headers=admin_a).status_code == 204

    # The schedule leaves a deletion alone, also when NetBox changed the device.
    assert _scheduled(org_a[0], url).assets_created == 0
    rows[2]["site"] = "Bern"
    assert _scheduled(org_a[0], url).assets_created == 0
    assert name not in _assets(client, admin_a, tag)

    preview = client.post(url + "/preview", headers=admin_a).json()
    states = {x["external_key"]: (x["state"], x["asset"] is not None) for x in preview["records"]}
    assert states["dcim.device:2"] == ("changed", False) and states["dcim.device:1"] == ("unchanged", True)

    run = _sync(client, admin_a, url)
    assert (run["assets_created"], run["records_unchanged"]) == (1, 2)
    back = _assets(client, admin_a, tag)
    assert len(back) == 3 and back[name]["location"] == "Bern"
    assert back[name]["synced"]["extra.tenant"] == rows[2]["tenant"]["name"]
    assert back[name]["team_id"] == team_id
    assert _sync(client, admin_a, url)["records_unchanged"] == 3


def test_an_asset_renamed_here_keeps_its_record(client, org_a, admin_a, world):
    rows, url, tag = world
    asset = _assets(client, admin_a, tag)[rows[1]["name"]]
    r = client.patch("/api/v1/assets/" + asset["id"], headers=admin_a, json={
        "name": f"edge-{tag}", "hostname": f"edge-{tag}"})
    assert r.status_code == 200, r.text
    rows[1]["site"] = "Bern"
    assert _sync(client, admin_a, url)["assets_created"] == 0
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        assert str(session.execute(select(AssetSourceRecord.asset_id).where(
            AssetSourceRecord.source_id == uuid.UUID(url.rsplit("/", 1)[1]),
            AssetSourceRecord.external_key == "dcim.device:1")).scalar_one()) == asset["id"]
        assert session.get(Asset, uuid.UUID(asset["id"])).location == "Bern"
    assert len(_assets(client, admin_a, tag)) == 3
