"""0.109.0 (owner request) -- *Sync this device* on the page of an asset.

It is the sync of its source with one key. Pinned here: NetBox is asked for that
one record and not for its 20,000 neighbours; the asset follows; nothing else is
touched, including the schedule of the source; and a device NetBox no longer
returns is an error that changes nothing.
"""
from __future__ import annotations

import datetime as dt
import uuid

import httpx
import pytest

from veyrs.db import SessionLocal, set_tenant
from veyrs.models.cmdb import AssetSource
from veyrs.services import cmdb

BASE = "https://netbox.example.com"


class NetBox:
    def __init__(self):
        tag = uuid.uuid4().hex[:8]
        self.rows = {i: {"id": i, "name": f"fw{i}-{tag}", "serial": f"S{i}-{tag}", "site": "Zurich"}
                     for i in (1, 2, 3)}
        self.calls = []

    def __call__(self, request):
        self.calls.append(request.url.params.multi_items())
        ids = [int(v) for k, v in request.url.params.multi_items() if k == "id"]
        rows = [r for i, r in self.rows.items() if not ids or i in ids]
        return httpx.Response(200, json={"count": len(rows), "next": None, "results": rows})


@pytest.fixture()
def world(client, org_a, admin_a, monkeypatch):
    fake = NetBox()
    monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
        base_url=BASE, transport=httpx.MockTransport(fake)))
    r = client.post("/api/v1/asset-sources", headers=admin_a, json={
        "slug": f"nb-{uuid.uuid4().hex[:8]}", "name": "NetBox", "driver": "netbox", "base_url": BASE,
        "is_enabled": True, "collections": ["dcim.devices"], "credentials": {"token": "t" * 40}})
    assert r.status_code == 201, r.text
    url = "/api/v1/asset-sources/" + r.json()["id"]
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        session.get(AssetSource, uuid.UUID(r.json()["id"])).netbox_template = {"assets": {"dcim.devices": {
            "filter": "status=active", "fields": {"hostname": "name", "serial": "serial", "location": "site"}}}}
        session.commit()
    r = client.post(url + "/sync", headers=admin_a)
    assert r.status_code == 200 and r.json()["assets_created"] == 3, r.text
    fake.calls.clear()
    return fake, url


def _asset(client, admin_a, fake, i):
    items = client.get("/api/v1/assets", headers=admin_a, params={"q": fake.rows[i]["name"]}).json()["items"]
    assert len(items) == 1
    return client.get("/api/v1/assets/" + items[0]["id"], headers=admin_a).json()


def _one(client, admin_a, url, key="dcim.device:2"):
    return client.post(url + "/sync", headers=admin_a, json={"external_keys": [key]})


def test_one_device_is_read_alone_and_only_it_changes(client, org_a, admin_a, world):
    fake, url = world
    with SessionLocal() as session:   # the full sync was yesterday
        set_tenant(session, org_a[0])
        session.get(AssetSource, uuid.UUID(url.rsplit("/", 1)[1])).last_sync_at = \
            dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=20)
        session.commit()
    before = client.get(url, headers=admin_a).json()
    for row in fake.rows.values():
        row["site"] = "Bern"
    r = _one(client, admin_a, url)
    assert r.status_code == 200, r.text
    assert (r.json()["records_seen"], r.json()["records_updated"], r.json()["records_absent"]) == (1, 1, 0)
    assert fake.calls == [[("status", "active"), ("id", "2"), ("limit", "100")]]
    assert [_asset(client, admin_a, fake, i)["location"] for i in (1, 2, 3)] == ["Zurich", "Bern", "Zurich"]
    after = client.get(url, headers=admin_a).json()
    assert (after["last_sync_at"], after["next_sync_at"]) == (before["last_sync_at"], before["next_sync_at"])
    # Same row shape as the full sync, so asking again reports no change.
    assert _one(client, admin_a, url).json()["records_unchanged"] == 1


def test_a_filter_that_names_ids_does_not_bring_other_devices(org_a, world):
    fake, _ = world
    spec = cmdb.SourceSpec(
        driver="netbox", base_url=BASE, credentials={"token": "t"}, collections=[], field_map={}, value_maps={},
        template={"dcim.devices": {"filter": "id=1&id=2", "fields": {"hostname": "name"}}}, only_key="dcim.device:2")
    assert [r.external_key for r in cmdb.NetBoxDriver().fetch(spec)] == ["dcim.device:2"]


def test_a_device_netbox_does_not_return_changes_nothing(client, admin_a, world):
    fake, url = world
    del fake.rows[2]
    r = _one(client, admin_a, url)
    assert r.status_code == 502 and "did not return dcim.device:2" in r.text
    assert client.get(url, headers=admin_a).json()["last_error"] is None   # the source works
    run = client.get(url + "/runs", headers=admin_a).json()[0]
    assert run["status"] == "failed" and "did not return" in run["error"]
    records = client.get("/api/v1/asset-sources/records", headers=admin_a,
                         params={"source_id": url.rsplit("/", 1)[1]}).json()
    assert len(records) == 3 and not any(x["is_absent"] for x in records)


def test_the_page_knows_whether_the_device_can_be_synced(client, admin_a, world):
    fake, url = world
    synced = f"/api/v1/assets/{_asset(client, admin_a, fake, 1)['id']}/synced"
    assert client.get(synced, headers=admin_a).json()[0]["can_sync"] is True
    client.patch(url, headers=admin_a, json={"is_enabled": False})
    assert client.get(synced, headers=admin_a).json()[0]["can_sync"] is False
