"""0.62.0: clear the data of an asset source; no transaction open while a source is read.

Reported from an offline Docker install: Sync of a NetBox that took ~225 s to
read failed with a 500 `internal_error`. The sync held a transaction open
across the read and every connection has `idle_in_transaction_session_timeout
= 60s`, so PostgreSQL terminated it and the first query afterwards raised
`OperationalError`. The read now happens with no transaction open.

Clear data keeps the source configuration. A removes staged records and run
history; B also soft-deletes the assets the source created that no other
source describes.
"""
from __future__ import annotations

import time
import uuid

from sqlalchemy import select, text

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset
from veyrs.models.cmdb import AssetSource, AssetSourceRecord, AssetSourceRun
from veyrs.services import cmdb, inventory


def _rec(key, **fields):
    return cmdb.SourceRecord(external_key=key, fields=fields, raw=dict(fields))


class FakeDriver:
    driver = "netbox"
    credential_fields = ("token",)
    needs_field_map = False

    def __init__(self, records, on_fetch=None):
        self.records = records
        self.on_fetch = on_fetch

    def fetch(self, spec):
        if self.on_fetch:
            self.on_fetch()
        return list(self.records)


def _session(org_id):
    session = SessionLocal()
    set_tenant(session, org_id)
    return session


def _source(session, org_id, **kwargs):
    kwargs.setdefault("is_enabled", True)
    source = AssetSource(organization_id=org_id, slug=f"nb-{uuid.uuid4().hex[:8]}",
                         name="NetBox", driver="netbox", base_url="https://netbox.example",
                         collections=["dcim.devices"], **kwargs)
    session.add(source)
    session.flush()
    return source


def _hosts(tag, n=3):
    return [_rec(f"dcim.device:{tag}-{i}", hostname=f"h{i}-{tag}", serial=f"S{i}-{tag}")
            for i in range(n)]


def _staged(session, source):
    return session.execute(select(AssetSourceRecord).where(
        AssetSourceRecord.source_id == source.id)).scalars().all()


def _runs(session, source):
    return session.execute(select(AssetSourceRun).where(
        AssetSourceRun.source_id == source.id)).scalars().all()


def _assets(session, slug):
    return {a.name: a for a in session.execute(select(Asset).where(
        Asset.source == slug)).scalars()}


# --- the 500: no transaction open while the source is read -----------------
def test_sync_and_preview_read_the_source_with_no_transaction_open(org_a, monkeypatch):
    org_id, _, _ = org_a
    with _session(org_id) as session:
        seen = []
        monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", FakeDriver(
            _hosts(uuid.uuid4().hex[:6], 1), on_fetch=lambda: seen.append(session.in_transaction())))
        source = _source(session, org_id)
        assert session.in_transaction()
        cmdb.preview(session, source)
        session.flush()
        run = cmdb.sync(session, source)
        session.commit()
        assert seen == [False, False]
        assert run.status == "complete" and run.records_created == 1


def test_a_read_longer_than_the_idle_timeout_no_longer_kills_the_sync(org_a, monkeypatch):
    """The production failure, scaled down: 1 s timeout, 1.5 s read."""
    org_id, _, _ = org_a
    with _session(org_id) as session:
        monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", FakeDriver(
            _hosts(uuid.uuid4().hex[:6], 2), on_fetch=lambda: time.sleep(1.5)))
        source = _source(session, org_id)
        session.execute(text("SET LOCAL idle_in_transaction_session_timeout = 1000"))
        run = cmdb.sync(session, source)
        session.commit()
        assert run.records_created == 2
        assert len(_staged(session, source)) == 2


def test_a_failed_read_is_still_recorded_as_a_failed_run(org_a, monkeypatch):
    org_id, _, _ = org_a

    class Down(FakeDriver):
        def fetch(self, spec):
            raise cmdb.CmdbError("could not reach netbox.example: timed out")

    with _session(org_id) as session:
        monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", Down([]))
        source = _source(session, org_id)
        try:
            cmdb.sync(session, source)
        except cmdb.CmdbError:
            session.commit()
        else:
            raise AssertionError("expected a CmdbError")
        runs = _runs(session, source)
        assert [r.status for r in runs] == ["failed"]
        assert "could not reach" in runs[0].error
        assert "could not reach" in session.get(AssetSource, source.id).last_error


# --- Clear data -------------------------------------------------------------
def _promoting_source(session, org_id, tag):
    source = _source(session, org_id, auto_promote=True, promote_creates_assets=True)
    cmdb.sync(session, source)
    session.commit()
    assert len(_assets(session, source.slug)) == 3
    return source


def test_clear_a_removes_records_and_runs_and_keeps_config_and_assets(org_a, monkeypatch):
    org_id, _, _ = org_a
    tag = uuid.uuid4().hex[:6]
    monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", FakeDriver(_hosts(tag)))
    with _session(org_id) as session:
        source = _promoting_source(session, org_id, tag)
        out = cmdb.clear(session, source)
        session.commit()
        assert (out["records"], out["runs"], out["assets_deleted"]) == (3, 1, 0)
        assert _staged(session, source) == [] and _runs(session, source) == []
        kept = session.get(AssetSource, source.id)
        assert kept.collections == ["dcim.devices"] and kept.base_url == "https://netbox.example"
        assert kept.last_sync_at is None and kept.last_run_id is None
        assert all(a.deleted_at is None and a.is_active for a in _assets(session, source.slug).values())
        # The next sync starts from an empty staging area and finds the same assets.
        run = cmdb.sync(session, source)
        session.commit()
        assert run.records_created == 3
        assert len(_assets(session, source.slug)) == 3


def test_clear_b_deletes_only_the_assets_this_source_alone_created(org_a, monkeypatch):
    org_id, _, _ = org_a
    tag = uuid.uuid4().hex[:6]
    records = _hosts(tag)
    monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", FakeDriver(records))
    with _session(org_id) as session:
        source = _promoting_source(session, org_id, tag)
        # A second source describes h0 too: h0 is shared and must survive.
        monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", FakeDriver(records[:1]))
        other = _source(session, org_id)
        cmdb.sync(session, other)
        session.commit()
        # An asset a scanner created is never this source to delete.
        scanned, _ = inventory.upsert_asset(session, org_id, {"name": f"scan-{tag}"})
        scanned.source = "nessus"
        session.commit()

        summary = cmdb.clear_summary(session, source)
        assert (summary["assets"], summary["assets_shared"]) == (2, 1)
        out = cmdb.clear(session, source, delete_assets=True)
        session.commit()
        assert out["assets_deleted"] == 2
        assets = _assets(session, source.slug)
        assert assets[f"h0-{tag}"].deleted_at is None
        for name in (f"h1-{tag}", f"h2-{tag}"):
            assert assets[name].deleted_at is not None and not assets[name].is_active
        assert session.get(Asset, scanned.id).deleted_at is None
        assert len(_staged(session, other)) == 1


def _api_source(client, headers):
    created = client.post("/api/v1/asset-sources", headers=headers, json={
        "slug": f"nb-{uuid.uuid4().hex[:8]}", "name": "NetBox", "driver": "netbox",
        "base_url": "https://netbox.example", "collections": ["dcim.devices"],
        "credentials": {"token": "t"},
    })
    assert created.status_code == 201, created.text
    sid = created.json()["id"]
    assert client.patch(f"/api/v1/asset-sources/{sid}", headers=headers,
                        json={"is_enabled": True}).status_code == 200
    return sid, created.json()["slug"]


def test_the_clear_endpoints(client, admin_a, monkeypatch):
    monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", FakeDriver(_hosts(uuid.uuid4().hex[:6])))
    sid, slug = _api_source(client, admin_a)
    assert client.post(f"/api/v1/asset-sources/{sid}/sync", headers=admin_a).status_code == 200
    summary = client.get(f"/api/v1/asset-sources/{sid}/clear", headers=admin_a)
    assert summary.status_code == 200, summary.text
    assert summary.json()["records"] == 3 and summary.json()["runs"] == 1
    wrong = client.post(f"/api/v1/asset-sources/{sid}/clear", headers=admin_a,
                        json={"confirm": "not-the-slug"})
    assert wrong.status_code == 422 and slug in wrong.text
    done = client.post(f"/api/v1/asset-sources/{sid}/clear", headers=admin_a,
                       json={"confirm": slug, "delete_assets": True})
    assert done.status_code == 200, done.text
    assert done.json()["records"] == 3
    after = client.get(f"/api/v1/asset-sources/{sid}/clear", headers=admin_a).json()
    assert after["records"] == 0 and after["runs"] == 0
    assert client.get(f"/api/v1/asset-sources/{sid}", headers=admin_a).json()["last_sync_at"] is None
