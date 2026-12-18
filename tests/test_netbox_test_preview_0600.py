"""0.60.0 -- a NetBox of 22,746 devices: Test, Preview and Sync must survive it.

Reported by a tester whose console cut every request at 300 s: Test ran the
full preview (114 pages of 3 s), Sync read everything with `config_context`,
and NetBox answered 504 to a 200-row page. Pinned here:

* Test signs in and reads ONE record per section, reporting the totals;
* every device / VM read asks NetBox to leave out `config_context`;
* a 502/503/504 page is retried at the same offset with fewer rows;
* a preview reads at most PREVIEW_ROWS per section, one section if asked,
  and then reports nothing absent;
* the console Test button calls /test, Preview has one button per section,
  and the NetBox form saves only the sign-in method chosen.
"""
from __future__ import annotations

import json
import pathlib
import uuid

import httpx
import pytest

from veyrs.db import SessionLocal, set_tenant
from veyrs.models.cmdb import AssetSource
from veyrs.services import cmdb

BASE = "https://netbox.example"
ROOT = pathlib.Path(__file__).resolve().parents[1]


def _spec(collections=("dcim.devices",), **credentials):
    credentials = credentials or {"token": "t0k"}
    return cmdb.SourceSpec(driver="netbox", base_url=BASE, credentials=credentials,
                           collections=list(collections), field_map={}, value_maps={})


class Fake:
    """NetBox with `total` devices; `slow_above` rows per page answer 504."""

    def __init__(self, total=5, slow_above=None, always=None):
        self.total, self.slow_above, self.always = total, slow_above, always
        self.calls = []

    def __call__(self, request):
        q = dict(request.url.params)
        self.calls.append((request.method, request.url.path, q))
        if request.url.path == cmdb.NETBOX_PROVISION_PATH:
            return httpx.Response(201, json={"id": 7, "version": 1, "token": "x" * 40})
        if request.method == "DELETE":
            return httpx.Response(204)
        if self.always:
            return httpx.Response(self.always)
        limit, offset = int(q.get("limit", 50)), int(q.get("offset", 0))
        if self.slow_above and limit > self.slow_above:
            return httpx.Response(504, text="gateway timeout")
        ids = range(offset + 1, min(offset + limit, self.total) + 1)
        nxt = f"{BASE}{request.url.path}?limit={limit}&offset={offset + limit}" \
            if offset + limit < self.total else None
        return httpx.Response(200, json={"count": self.total, "next": nxt, "results": [
            {"id": i, "name": f"dev{i}", "serial": f"S{i}"} for i in ids]})

    def gets(self):
        return [c for c in self.calls if c[0] == "GET"]


@pytest.fixture
def netbox(monkeypatch):
    def install(fake):
        monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
            base_url=BASE, transport=httpx.MockTransport(fake)))
        return fake
    return install


def test_probe_reads_one_record_per_section_and_reports_the_totals(netbox):
    fake = netbox(Fake(total=22746))
    out = cmdb.NetBoxDriver().probe(
        _spec(collections=("dcim.devices", "virtualization.virtual-machines")))
    assert out["ok"] is True and out["auth"] == "token"
    assert [c["count"] for c in out["collections"]] == [22746, 22746]
    assert out["records"] == 2 * 22746
    assert out["sample"]["fields"]["name"] == "dev1"
    gets = fake.gets()
    assert len(gets) == 2
    assert all(q["limit"] == "1" and q["exclude"] == "config_context" for _, _, q in gets)


def test_probe_with_a_password_provisions_and_revokes(netbox):
    fake = netbox(Fake(total=3))
    out = cmdb.NetBoxDriver().probe(_spec(username="svc", password="pw"))
    assert out["auth"] == "username_password"
    methods = [m for m, _, _ in fake.calls]
    assert methods[0] == "POST" and methods[-1] == "DELETE"


def test_every_read_leaves_config_context_out(netbox):
    fake = netbox(Fake(total=450))
    records = cmdb.NetBoxDriver().fetch(_spec())
    assert len(records) == 450
    assert all(q.get("exclude") == "config_context" for _, _, q in fake.gets())
    assert [q["offset"] for _, _, q in fake.gets()] == ["0", "200", "400"]


def test_a_gateway_timeout_retries_the_same_offset_with_fewer_rows(netbox):
    fake = netbox(Fake(total=120, slow_above=50))
    records = cmdb.NetBoxDriver().fetch(_spec())
    assert [r.external_key for r in records][:2] == ["dcim.device:1", "dcim.device:2"]
    assert len(records) == 120 and len({r.external_key for r in records}) == 120
    pages = [(q["limit"], q["offset"]) for _, _, q in fake.gets()]
    assert pages[:2] == [("200", "0"), ("50", "0")]
    assert pages[2:] == [("50", "50"), ("50", "100")]


def test_a_netbox_that_never_answers_in_time_says_so(netbox):
    netbox(Fake(always=504))
    with pytest.raises(cmdb.CmdbError, match="did not answer in time"):
        cmdb.NetBoxDriver().fetch(_spec())


# -- preview ------------------------------------------------------------------
class FakeDriver:
    driver = "netbox"
    credential_fields = ("token",)
    needs_field_map = False

    def __init__(self, n):
        self.n, self.specs = n, []

    def fetch(self, spec):
        self.specs.append(spec)
        return [cmdb.SourceRecord(external_key=f"dcim.device:{i}",
                                  fields={"hostname": f"h{i}", "serial": f"S{i}"},
                                  raw={"id": i}) for i in range(self.n)]


def _source(session, org_id):
    source = AssetSource(organization_id=org_id, slug=f"nb-{uuid.uuid4().hex[:8]}",
                         name="NetBox", driver="netbox", base_url=BASE, is_enabled=True,
                         collections=["dcim.devices", "virtualization.virtual-machines"])
    session.add(source)
    session.flush()
    return source


def test_a_preview_reads_at_most_the_rows_it_can_show(org_a, monkeypatch):
    org_id, _, _ = org_a
    monkeypatch.setattr(cmdb, "PREVIEW_ROWS", 3)
    driver = FakeDriver(3)
    monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", driver)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        out = cmdb.preview(session, _source(session, org_id))
        assert driver.specs[0].max_records == 3
        assert out["complete"] is False and out["counts"]["absent"] == 0
        assert out["read_limit"] == 3
        session.rollback()


def test_a_preview_can_read_one_section(org_a, monkeypatch):
    org_id, _, _ = org_a
    driver = FakeDriver(2)
    monkeypatch.setitem(cmdb.ASSET_DRIVERS, "netbox", driver)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        source = _source(session, org_id)
        out = cmdb.preview(session, source, collections=["virtualization.virtual-machines"])
        assert driver.specs[0].collections == ["virtualization.virtual-machines"]
        assert out["collections"] == ["virtualization.virtual-machines"]
        assert out["complete"] is False   # one of two sections: nothing is absent
        with pytest.raises(cmdb.CmdbError, match="unknown collections"):
            cmdb.preview(session, source, collections=["dcim.cables"])
        session.rollback()


def test_test_connection_uses_the_probe(monkeypatch, netbox):
    netbox(Fake(total=9))
    source = AssetSource(organization_id=uuid.uuid4(), slug="nb", name="NetBox",
                         driver="netbox", base_url=BASE, collections=["dcim.devices"])
    monkeypatch.setattr(cmdb, "spec_for", lambda s: _spec())
    out = cmdb.test_connection(source)
    assert out["collections"] == [{"collection": "dcim.devices", "count": 9}]


# -- console --------------------------------------------------------------------
def test_the_console_test_button_tests_and_preview_is_per_section():
    js = (ROOT / "frontend/console/app.js").read_text()
    assert "if (t.dataset.test) return openTest(s, out, t);" in js
    assert "if (t.dataset.test) return openPreview" not in js
    assert "/asset-sources/${s.id}/test" in js
    assert "data-preview=" in js and "collections: [col]" in js


def test_the_netbox_form_saves_only_the_chosen_sign_in_method():
    js = (ROOT / "frontend/console/app.js").read_text()
    assert "name=\"cred_mode\" value=\"token\"" in js
    assert "name=\"cred_mode\" value=\"password\"" in js
    assert "?.disabled) return;   // the other method" in js
    assert "Type both the username and the password." in js
