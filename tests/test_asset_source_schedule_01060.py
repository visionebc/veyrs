"""0.106.0 (owner request) -- each asset source syncs on its own schedule and has its own log.

Before this nothing called `cmdb.sync` but a person: an upgrade written down in
NetBox stayed invisible for days. Pinned here: the default is one day; the tick
syncs only what is due; a failure is logged on the source and retried on the
next tick; clearing a source does not bring it back minutes later; the log is
per source and tenant; and the version on the asset follows the source.
"""
from __future__ import annotations

import datetime as dt
import uuid

import pytest

from veyrs.db import SessionLocal, set_tenant
from veyrs.models.cmdb import AssetSource
from veyrs.services import cmdb
from test_cmdb_os_cve_0770 import _state, world  # noqa: F401  (fixture)
from test_cmdb_os_fallbacks_0771 import _sync

H = dt.timedelta(hours=1)


@pytest.fixture()
def source(client, org_a, admin_a):
    """A NetBox source that can run."""
    r = client.post("/api/v1/asset-sources", headers=admin_a, json={
        "slug": f"nb-{uuid.uuid4().hex[:8]}", "name": "NetBox", "driver": "netbox",
        "base_url": "https://netbox.example.com", "is_enabled": True, "collections": ["dcim.devices"]})
    assert r.status_code == 201, r.text
    assert r.json()["next_sync_at"] is None  # no template yet: nothing to read
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        session.get(AssetSource, uuid.UUID(r.json()["id"])).netbox_template = {
            "assets": {"dcim.devices": {"fields": {"hostname": "name"}, "filter": ""}}}
        session.commit()
    return client.get("/api/v1/asset-sources/" + r.json()["id"], headers=admin_a).json()


def _get(client, admin_a, source):
    return client.get(f"/api/v1/asset-sources/{source['id']}", headers=admin_a).json()


def _runs(client, admin_a, source, **params):
    r = client.get(f"/api/v1/asset-sources/{source['id']}/runs", headers=admin_a, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _age(org_a, source, hours):
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        session.get(AssetSource, uuid.UUID(source["id"])).last_sync_at = \
            dt.datetime.now(dt.timezone.utc) - hours * H
        session.commit()


@pytest.fixture()
def netbox(monkeypatch, source):
    """Counts the reads of THIS source; other tests' sources are left alone."""
    reads = []

    def fetch(driver, spec):
        reads.append(spec.base_url)
        if netbox_state["down"]:
            raise cmdb.CmdbError("could not reach netbox.example.com")
        return []

    netbox_state = {"down": False, "reads": reads}
    real = cmdb.next_sync_at
    monkeypatch.setattr(cmdb, "fetch_records", fetch)
    monkeypatch.setattr(cmdb, "out_of_scope", lambda *a, **k: set())
    monkeypatch.setattr(cmdb, "next_sync_at",
                        lambda s: real(s) if str(s.id) == source["id"] else None)
    return netbox_state


def test_the_default_is_one_day_and_zero_is_by_hand(client, org_a, admin_a, source):
    assert source["sync_interval_hours"] == 24
    assert source["next_sync_at"] is not None
    url = f"/api/v1/asset-sources/{source['id']}"
    off = client.patch(url, headers=admin_a, json={"sync_interval_hours": 0}).json()
    assert (off["sync_interval_hours"], off["next_sync_at"]) == (0, None)
    assert client.patch(url, headers=admin_a, json={"name": "NB"}).json()["sync_interval_hours"] == 0
    for bad in (-1, 9000, None):
        assert client.patch(url, headers=admin_a, json={"sync_interval_hours": bad}).status_code == 422
    back = client.patch(url, headers=admin_a, json={"sync_interval_hours": 6, "is_enabled": False}).json()
    assert back["next_sync_at"] is None  # disabled


def test_the_tick_syncs_only_what_is_due(client, org_a, admin_a, source, netbox):
    cmdb.run_due()                       # just created: a day from now
    _age(org_a, source, 20)
    cmdb.run_due()
    assert netbox["reads"] == []
    _age(org_a, source, 23.9)            # inside the slack of one tick
    cmdb.run_due()
    cmdb.run_due()                       # already done
    assert len(netbox["reads"]) == 1
    run, = _runs(client, admin_a, source)
    assert (run["trigger"], run["status"], run["started_by"]) == ("scheduled", "complete", None)


def test_a_failure_is_logged_and_retried_on_the_next_tick(client, org_a, admin_a, source, netbox):
    _age(org_a, source, 25)
    netbox["down"] = True
    assert cmdb.run_due() == 0           # their NetBox being down is not our tick failing
    assert "could not reach" in _get(client, admin_a, source)["last_error"]
    netbox["down"] = False
    cmdb.run_due()
    assert [r["status"] for r in _runs(client, admin_a, source)] == ["complete", "failed"]
    assert "could not reach" in _runs(client, admin_a, source)[1]["error"]
    assert _get(client, admin_a, source)["last_error"] is None


def test_an_unexpected_error_is_logged_without_its_text(client, org_a, admin_a, source, netbox, monkeypatch):
    _age(org_a, source, 25)
    monkeypatch.setattr(cmdb, "sync", lambda *a, **k: 1 / 0)
    cmdb.run_due()
    run, = _runs(client, admin_a, source)
    assert run["status"] == "failed" and "ZeroDivisionError" in run["error"]
    assert "division by zero" not in run["error"]


def test_clearing_a_source_does_not_bring_it_back_at_once(client, org_a, admin_a, source, netbox):
    _age(org_a, source, 25)
    r = client.post(f"/api/v1/asset-sources/{source['id']}/clear", headers=admin_a,
                    json={"confirm": source["slug"]})
    assert r.status_code == 200, r.text
    cmdb.run_due()
    assert netbox["reads"] == []


def test_the_log_names_who_started_it_and_pages(client, admin_a, admin_b, source, netbox):
    for _ in range(3):
        r = client.post(f"/api/v1/asset-sources/{source['id']}/sync", headers=admin_a)
        assert r.status_code == 200, r.text
    runs = _runs(client, admin_a, source)
    assert len(runs) == 3 and all(r["trigger"] == "manual" and r["started_by"] for r in runs)
    assert [r["id"] for r in _runs(client, admin_a, source, limit=2, offset=2)] == [runs[2]["id"]]
    assert client.get(f"/api/v1/asset-sources/{source['id']}/runs", headers=admin_b).status_code == 404


def test_two_syncs_of_one_source_do_not_write_at_once(client, org_a, admin_a, source, netbox):
    with SessionLocal() as holder:
        set_tenant(holder, org_a[0])
        holder.execute(cmdb.select(AssetSource.id).where(
            AssetSource.id == uuid.UUID(source["id"])).with_for_update(key_share=True)).first()
        r = client.post(f"/api/v1/asset-sources/{source['id']}/sync", headers=admin_a)
        assert r.status_code == 502 and "another sync" in r.text


@pytest.mark.parametrize("record", [
    lambda os_, v: ({}, {"device_type": {"display": os_}, "custom_fields": {"os_version": v}}),
    lambda os_, v: ({"operating_system": f"{os_} {v}"}, {}),
    lambda os_, v: ({"operating_system": os_, "os_version": v}, {}),
], ids=["custom-field", "platform-with-version", "mapped"])
def test_the_version_on_the_asset_follows_an_upgrade(world, record):
    _sync(world, *record(world["os"], "7.2.4"))
    _sync(world, *record(world["os"], "7.6.9"))
    asset, products, _ = _state(world)
    assert (asset.os_version, [p.version for p in products]) == ("7.6.9", ["7.6.9"])
