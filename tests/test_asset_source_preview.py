"""Asset sources: preview what a sync would stage, then import a chosen part.

Test runs a full read and writes nothing; the operator picks the fields and the
records; `sync(only_keys=..., include_fields=...)` imports exactly those. A
partial import never marks anything absent: leaving a host out of one import
says nothing about whether it still exists.
"""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models.cmdb import AssetSource, AssetSourceRecord, AssetSourceRun
from veyrs.services import cmdb


def _rec(key, **fields):
    return cmdb.SourceRecord(external_key=key, fields=fields, raw=dict(fields))


RECORDS = [
    _rec("dcim.device:1", hostname="web01", serial="S1", ip_addresses=["192.0.2.1"],
         operating_system="Linux", location="rack-1"),
    _rec("dcim.device:2", hostname="db01", serial="S2", ip_addresses=["192.0.2.2"]),
    _rec("dcim.device:3", hostname="fw01", serial="S3"),
]


class FakeDriver:
    driver = "netbox"
    credential_fields = ("token",)
    needs_field_map = False

    def __init__(self, records):
        self.records = records
        self.specs = []

    def fetch(self, spec):
        self.specs.append(spec)
        return list(self.records)


@pytest.fixture
def fake(monkeypatch):
    driver = FakeDriver(RECORDS)
    monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", driver)
    return driver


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


def _staged(session, source):
    return {r.external_key: r for r in session.execute(select(AssetSourceRecord).where(
        AssetSourceRecord.source_id == source.id)).scalars()}


def test_a_preview_lists_every_record_and_writes_nothing(org_a, fake):
    org_id, _, _ = org_a
    with _session(org_id) as session:
        source = _source(session, org_id)
        out = cmdb.preview(session, source)
        session.commit()
        assert out["total"] == 3 and out["counts"]["new"] == 3
        assert [r["state"] for r in out["records"]] == ["new"] * 3
        assert out["coverage"]["hostname"] == 3 and out["coverage"]["location"] == 1
        assert out["coverage"]["criticality"] == 0
        assert _staged(session, source) == {}
        assert session.execute(select(AssetSourceRun).where(
            AssetSourceRun.source_id == source.id)).scalars().all() == []


def test_a_preview_shows_every_field_even_when_the_source_is_narrowed(org_a, fake):
    """The operator is choosing fields: hiding the ones not chosen yet defeats it."""
    org_id, _, _ = org_a
    with _session(org_id) as session:
        source = _source(session, org_id, include_fields=["hostname", "serial"])
        row = cmdb.preview(session, source)["records"][0]
        assert row["fields"]["operating_system"] == "Linux"
        assert row["fields"]["location"] == "rack-1"


def test_a_preview_after_a_sync_tells_unchanged_from_changed(org_a, fake):
    org_id, _, _ = org_a
    with _session(org_id) as session:
        source = _source(session, org_id)
        cmdb.sync(session, source)
        session.commit()
        fake.records = [RECORDS[0], _rec("dcim.device:2", hostname="db01-renamed", serial="S2"),
                        RECORDS[2]]
        out = cmdb.preview(session, source)
        states = {r["external_key"]: r["state"] for r in out["records"]}
        assert states == {"dcim.device:1": "unchanged", "dcim.device:2": "changed",
                          "dcim.device:3": "unchanged"}


def test_importing_a_selection_stages_only_it_and_marks_nothing_absent(org_a, fake):
    org_id, _, _ = org_a
    with _session(org_id) as session:
        source = _source(session, org_id)
        cmdb.sync(session, source)
        session.commit()
        run = cmdb.sync(session, source, only_keys=["dcim.device:1"])
        session.commit()
        staged = _staged(session, source)
        assert run.records_seen == 1 and run.records_absent == 0
        assert not any(r.is_absent for r in staged.values())


def test_a_first_import_of_a_selection_stages_nothing_else(org_a, fake):
    org_id, _, _ = org_a
    with _session(org_id) as session:
        source = _source(session, org_id)
        cmdb.sync(session, source, only_keys=["dcim.device:2", "dcim.device:3"])
        session.commit()
        assert set(_staged(session, source)) == {"dcim.device:2", "dcim.device:3"}


def test_fields_chosen_for_one_run_narrow_it_and_leave_the_source_alone(org_a, fake):
    org_id, _, _ = org_a
    with _session(org_id) as session:
        source = _source(session, org_id)
        cmdb.sync(session, source, include_fields=["hostname", "serial"])
        session.commit()
        row = _staged(session, source)["dcim.device:1"]
        assert row.hostname == "web01" and row.operating_system is None
        assert row.location is None
        assert list(source.include_fields or []) == []


# ---------------------------------------------------------------------------
# the API
# ---------------------------------------------------------------------------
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
    return sid


def test_the_preview_endpoint_returns_records_and_coverage(client, admin_a, fake):
    sid = _api_source(client, admin_a)
    response = client.post(f"/api/v1/asset-sources/{sid}/preview", headers=admin_a, json={})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["total"] == 3 and len(body["records"]) == 3
    assert body["records"][0]["asset"] is None


def test_an_empty_selection_is_refused(client, admin_a, fake):
    sid = _api_source(client, admin_a)
    response = client.post(f"/api/v1/asset-sources/{sid}/sync", headers=admin_a,
                           json={"external_keys": []})
    assert response.status_code == 422


def test_a_selection_past_the_match_ladder_is_refused(client, admin_a, fake):
    sid = _api_source(client, admin_a)
    response = client.post(f"/api/v1/asset-sources/{sid}/sync", headers=admin_a,
                           json={"include_fields": ["operating_system"]})
    assert response.status_code == 422
    assert "match" in response.text


def test_a_selected_import_through_the_api_and_saving_the_fields(client, admin_a, fake):
    sid = _api_source(client, admin_a)
    response = client.post(f"/api/v1/asset-sources/{sid}/sync", headers=admin_a, json={
        "external_keys": ["dcim.device:1"], "include_fields": ["hostname", "serial"],
        "save_include_fields": True})
    assert response.status_code == 200, response.text
    assert response.json()["records_seen"] == 1
    source = client.get(f"/api/v1/asset-sources/{sid}", headers=admin_a).json()
    assert source["include_fields"] == ["hostname", "serial"]


def test_a_plain_sync_with_no_body_still_imports_everything(client, admin_a, fake):
    sid = _api_source(client, admin_a)
    response = client.post(f"/api/v1/asset-sources/{sid}/sync", headers=admin_a)
    assert response.status_code == 200, response.text
    assert response.json()["records_seen"] == 3


class UnreachableDriver(FakeDriver):
    def fetch(self, spec):
        import httpx
        raise httpx.ConnectError("[Errno 113] No route to host")


def test_an_unreachable_source_is_a_clear_error_not_a_500(client, admin_a, monkeypatch):
    monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", UnreachableDriver([]))
    sid = _api_source(client, admin_a)
    for path in ("preview", "test", "sync"):
        response = client.post(f"/api/v1/asset-sources/{sid}/{path}", headers=admin_a, json={})
        assert response.status_code == 502, (path, response.status_code, response.text)
        assert "could not reach netbox.example" in response.text
        assert "No route to host" in response.text
    source = client.get(f"/api/v1/asset-sources/{sid}", headers=admin_a).json()
    assert "could not reach" in (source["last_error"] or "")
