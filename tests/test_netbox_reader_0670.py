"""0.67.0 -- NetBox is read the way netbox-explorer.py reads it, through the template.

Reported by the owner: a sync of a 22,746-device NetBox said "22746 seen ·
200 changed · 1 did not · 22545 rejected" -- the same ~200 devices on every
page -- while the standalone explorer listed every device. The sync built its
own `offset` pages with `fields=` / `exclude=`; the explorer follows NetBox's
own `next` link and adds nothing. Pinned here:

* the first page is `<list>?<template filter>&limit=100`, every later page is
  NetBox's `next` link with only its scheme and host put back to the base URL;
* nothing else is added (no fields, exclude, offset of our own);
* a page holding only records already read stops the run with an error;
* 429/502/503/504 ask the SAME page again; a v2 token goes as Bearer;
* a full read of many pages stages every record once;
* teams come from the template's teams list, every page, no cap.
"""
from __future__ import annotations

import types
import uuid

import httpx
import pytest
from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models.cmdb import AssetSource, AssetSourceRecord
from veyrs.services import cmdb, netbox_reader, netbox_template, team_import

BASE = "https://netbox.example"
KIND = "veyrs.netbox-template/1"
TEMPLATE = {"kind": KIND,
            "assets": {"dcim.devices": {"filter": "status=active",
                                        "fields": {"hostname": "name", "serial": "serial"}}},
            "teams": {"collection": "tenancy.tenants", "filter": "group=ops",
                      "fields": {"name": "name", "slug": "slug"}}}


class NetBox:
    """`total` rows per list; `next` written the way NetBox behind a proxy writes it
    (internal host, plain http). `stuck=True` ignores the offset, like a cache would."""

    def __init__(self, total=250, stuck=False, flaky=0):
        self.total, self.stuck, self.flaky, self.calls = total, stuck, flaky, []

    def __call__(self, request):
        self.calls.append((str(request.url), request.headers.get("authorization")))
        if self.flaky:
            self.flaky -= 1
            return httpx.Response(502, text="bad gateway")
        q = dict(request.url.params)
        limit, offset = int(q.get("limit", 50)), 0 if self.stuck else int(q.get("offset", 0))
        rest = "&".join(f"{k}={v}" for k, v in request.url.params.multi_items() if k != "offset")
        nxt = (f"http://netbox-internal:8080{request.url.path}?{rest}&offset={offset + limit}"
               if offset + limit < self.total else None)
        rows = [{"id": i, "name": f"n{i}", "slug": f"t{i}", "serial": f"S{i}"}
                for i in range(offset + 1, min(offset + limit, self.total) + 1)]
        return httpx.Response(200, json={"count": self.total, "next": nxt, "results": rows})


@pytest.fixture
def netbox(monkeypatch):
    monkeypatch.setattr(netbox_reader, "_sleep", lambda s: None)

    def install(fake):
        monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
            base_url=BASE, transport=httpx.MockTransport(fake)))
        return fake
    return install


def _spec(token="t" * 40):
    return cmdb.SourceSpec(driver="netbox", base_url=BASE, credentials={"token": token},
                           collections=["dcim.devices"], field_map={}, value_maps={},
                           template=netbox_template.validate(TEMPLATE)["assets"])


def test_the_reader_follows_next_on_the_typed_host_and_adds_nothing(netbox):
    fake = netbox(NetBox(total=250))
    records = cmdb.NetBoxDriver().fetch(_spec())
    assert len(records) == 250 and len({r.external_key for r in records}) == 250
    urls = [u for u, _ in fake.calls]
    assert urls[0] == f"{BASE}/api/dcim/devices/?status=active&limit=100"
    assert urls[1] == f"{BASE}/api/dcim/devices/?status=active&limit=100&offset=100"
    assert len(urls) == 3 and all(u.startswith(BASE + "/") for u in urls)
    assert not any("fields=" in u or "exclude=" in u for u in urls)
    assert records[0].fields == {"hostname": "n1", "serial": "S1", "asset_type": "server"}


def test_a_page_that_repeats_what_was_read_stops_the_run(netbox):
    netbox(NetBox(total=250, stuck=True))
    with pytest.raises(cmdb.CmdbError, match="only records already read"):
        cmdb.NetBoxDriver().fetch(_spec())


def test_a_bad_gateway_asks_the_same_page_again(netbox):
    fake = netbox(NetBox(total=50, flaky=2))
    assert len(cmdb.NetBoxDriver().fetch(_spec())) == 50
    assert len({u for u, _ in fake.calls}) == 1 and len(fake.calls) == 3


@pytest.mark.parametrize("token,sent", [("nbt_abc.def", "Bearer nbt_abc.def"),
                                        ("0123abcd", "Token 0123abcd"),
                                        ("Bearer xyz", "Bearer xyz")])
def test_the_token_is_sent_the_way_the_explorer_sends_it(netbox, token, sent):
    fake = netbox(NetBox(total=1))
    cmdb.NetBoxDriver().fetch(_spec(token))
    assert {a for _, a in fake.calls} == {sent}


def test_a_sync_of_many_pages_stages_every_record_once(org_a, netbox, monkeypatch):
    org_id, _, _ = org_a
    netbox(NetBox(total=1234))
    with SessionLocal() as session:
        set_tenant(session, org_id)
        source = AssetSource(organization_id=org_id, slug=f"nb-{uuid.uuid4().hex[:8]}",
                             name="NetBox", driver="netbox", base_url=BASE, is_enabled=True,
                             collections=[])
        session.add(source)
        session.flush()
        netbox_template.apply(session, source, TEMPLATE, actor_id=None)
        monkeypatch.setattr(cmdb, "credentials_of", lambda s: {"token": "t" * 40})
        run = cmdb.sync(session, source)
        assert (run.records_seen, run.records_created, run.records_rejected) == (1234, 1234, 0)
        staged = session.execute(select(AssetSourceRecord.external_key).where(
            AssetSourceRecord.source_id == source.id)).scalars().all()
        assert len(set(staged)) == 1234
        session.rollback()


def _team_source(teams=TEMPLATE["teams"]):
    return types.SimpleNamespace(driver="netbox", slug="nb", name="NetBox", base_url=BASE,
                                 netbox_template={"kind": KIND, "assets": {}, "teams": teams})


def test_teams_come_from_the_template_list_every_page_no_cap(netbox, monkeypatch):
    fake = netbox(NetBox(total=730))
    monkeypatch.setattr(cmdb, "spec_for", lambda source: _spec())
    out = team_import.from_netbox(_team_source())
    assert len(out) == 730 and out[0].slug == "t1" and out[-1].name == "n730"
    assert fake.calls[0][0] == f"{BASE}/api/tenancy/tenants/?group=ops&limit=100"


def test_teams_with_a_username_and_password_provision_and_revoke(monkeypatch):
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.url.path == cmdb.NETBOX_PROVISION_PATH:
            return httpx.Response(201, json={"id": 7, "version": 1, "token": "x" * 40})
        if request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(200, json={"count": 1, "next": None,
                                         "results": [{"id": 1, "name": "Ops", "slug": "ops"}]})
    monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
        base_url=BASE, transport=httpx.MockTransport(handler)))
    spec = cmdb.SourceSpec(driver="netbox", base_url=BASE, credentials={"username": "u", "password": "p"},
                           collections=[], field_map={}, value_maps={})
    monkeypatch.setattr(cmdb, "spec_for", lambda source: spec)
    assert [c.slug for c in team_import.from_netbox(_team_source())] == ["ops"]
    assert calls[0] == ("POST", cmdb.NETBOX_PROVISION_PATH) and calls[-1][0] == "DELETE"


def test_teams_name_what_is_wrong(monkeypatch):
    def down(request):
        raise httpx.ConnectError("[Errno 113] No route to host")
    monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
        base_url=BASE, transport=httpx.MockTransport(down)))
    monkeypatch.setattr(cmdb, "spec_for", lambda source: _spec())
    with pytest.raises(team_import.TeamImportError, match="could not reach netbox.example"):
        team_import.from_netbox(_team_source())
    with pytest.raises(team_import.TeamImportInvalid, match="no teams list"):
        team_import.from_netbox(_team_source(None))
    nocred = cmdb.SourceSpec(driver="netbox", base_url=BASE, credentials={}, collections=[],
                             field_map={}, value_maps={})
    monkeypatch.setattr(cmdb, "spec_for", lambda source: nocred)
    with pytest.raises(team_import.TeamImportError, match="API token, or a username"):
        team_import.from_netbox(_team_source())
