"""0.66.0 -- NetBox templates: pick fields anywhere in NetBox, sync exactly those.

Asked by the owner after hunting for fields in a 22,746-device NetBox: a
standalone explorer that saves a template, the same template applied in
VEYRS as "what this source syncs", and the same in Teams. Pinned here:

* a template is validated whole (every problem named), the token never in it;
* a template sync asks NetBox for its filter and its fields only, and reports
  only the named fields (plus asset_type);
* a record the filter leaves out is OUT OF SCOPE, never absent; a record
  NetBox deleted is still absent;
* plan / apply / export / remove through the API, Save cannot undo it;
* team import takes a filter and the path of each team attribute;
* Browse NetBox takes a filter and lists the fields inside lists;
* the standalone explorer agrees with the server on the template contract.
"""
from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import types
import uuid

import httpx
import pytest
from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models.cmdb import AssetSource, AssetSourceRecord
from veyrs.services import cmdb, netbox_template, team_import

BASE = "https://netbox.example"
ROOT = pathlib.Path(__file__).resolve().parents[1]
KIND = "veyrs.netbox-template/1"
TEMPLATE = {"kind": KIND,
            "assets": {"dcim.devices": {"filter": "status=active&name__regex=^dev.+$",
                                        "fields": {"hostname": "name", "extra.rack": "rack.name",
                                                   "extra.first_tag": "tags[0].name"}}},
            "teams": {"collection": "tenancy.contact-groups", "filter": "",
                      "fields": {"name": "name", "slug": "slug"}}}


def _device(i):
    return {"id": i, "name": f"dev{i}", "serial": f"S{i}", "role": {"slug": "firewall"},
            "site": {"name": "ZRH"}, "rack": {"name": f"R{i}"},
            "tags": [{"name": "dmz"}, {"name": "pci"}]}


class Fake:
    """NetBox with devices `ids`; a read filtered by status=active sees `active` only."""

    def __init__(self, ids=(1, 2, 3), active=None):
        self.ids, self.active, self.calls = list(ids), active, []

    def __call__(self, request):
        q = list(request.url.params.multi_items())
        d = dict(q)
        self.calls.append((request.url.path, q))
        if request.url.path != "/api/dcim/devices/":
            return httpx.Response(404, json={"detail": "Not found."})
        ids = self.ids
        if d.get("status") == "active" and self.active is not None:
            ids = [i for i in ids if i in self.active]
        limit, offset = int(d.get("limit", 50)), int(d.get("offset", 0))
        nxt = f"{BASE}/api/dcim/devices/?limit={limit}&offset={offset + limit}" \
            if offset + limit < len(ids) else None
        rows = [_device(i) if "brief" not in d else {"id": i, "display": f"dev{i}"}
                for i in ids[offset:offset + limit]]
        return httpx.Response(200, json={"count": len(ids), "next": nxt, "results": rows})


@pytest.fixture
def netbox(monkeypatch):
    def install(fake):
        monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
            base_url=BASE, transport=httpx.MockTransport(fake)))
        monkeypatch.setattr(cmdb, "credentials_of", lambda source: {"token": "t" * 40})
        return fake
    return install


# ---------------------------------------------------------------------------
# The document
# ---------------------------------------------------------------------------
def test_a_template_is_validated_whole_and_stored_without_extras():
    stored = netbox_template.validate({**TEMPLATE, "netbox_url": BASE, "token": "never"})
    assert set(stored) == {"kind", "assets", "teams"}
    bad = {"kind": KIND,
           "assets": {"ipam.ip-addresses": {"fields": {"hostname": "dns_name"}},
                      "dcim.devices": {"filter": "limit=5&status=active",
                                       "fields": {"external_id": "id", "extra.Rack": "rack.name",
                                                  "hostname": "name; drop"}}},
           "teams": {"collection": "tenancy.tenants", "fields": {"slug": "slug"}}}
    with pytest.raises(netbox_template.TemplateInvalid) as caught:
        netbox_template.validate(bad)
    text = str(caught.value)
    for expected in ("ipam.ip-addresses", "'limit' is set by VEYRS", "'external_id'",
                     "'extra.Rack'", "not a field path", "map the team \"name\""):
        assert expected in text, expected
    for empty in ({"kind": KIND}, {"kind": "other"}, None):
        with pytest.raises(netbox_template.TemplateInvalid):
            netbox_template.validate(empty)


def test_a_filter_is_kept_as_typed():
    assert netbox_template.filter_params("name__regex=^web.+$&site=a&site=b") == [
        ("name__regex", "^web.+$"), ("site", "a"), ("site", "b")]


# ---------------------------------------------------------------------------
# Reading NetBox under a template
# ---------------------------------------------------------------------------
def _spec(template=None):
    return cmdb.SourceSpec(driver="netbox", base_url=BASE, credentials={"token": "t"},
                           collections=["dcim.devices"], field_map={"extra.vmid": "x"},
                           value_maps={}, template=template)


def test_a_template_sync_asks_for_its_filter_and_fields_and_reports_only_those(netbox):
    fake = netbox(Fake(active=[1]))
    records = cmdb.NetBoxDriver().fetch(_spec(netbox_template.validate(TEMPLATE)["assets"]))
    path, params = fake.calls[0]
    assert ("status", "active") in params and ("name__regex", "^dev.+$") in params
    asked = set(dict(params)["fields"].split(","))
    assert asked == {"id", "role", "device_role", "name", "rack", "tags"}
    assert [r.external_key for r in records] == ["dcim.device:1"]
    fields = records[0].fields
    assert fields == {"hostname": "dev1", "asset_type": "firewall",
                      "extra": {"rack": "R1", "first_tag": "dmz"}}, fields


def test_without_a_template_nothing_changes(netbox):
    fake = netbox(Fake())
    records = cmdb.NetBoxDriver().fetch(_spec())
    assert "status" not in dict(fake.calls[0][1])
    assert records[0].fields["location"] == "ZRH" and "rack" not in records[0].fields.get("extra", {})


def _source(session, org_id, template=None):
    source = AssetSource(organization_id=org_id, slug=f"nb-{uuid.uuid4().hex[:8]}",
                         name="NetBox", driver="netbox", base_url=BASE, is_enabled=True,
                         collections=["dcim.devices"], netbox_template=template)
    session.add(source)
    session.flush()
    return source


def test_a_record_the_filter_leaves_out_is_out_of_scope_and_a_deleted_one_is_absent(org_a, netbox):
    org_id, _, _ = org_a
    fake = netbox(Fake(ids=(1, 2, 3)))
    with SessionLocal() as session:
        set_tenant(session, org_id)
        source = _source(session, org_id)
        source_id = source.id
        cmdb.sync(session, source)                      # 1, 2, 3 staged
        session.commit()
    fake.ids, fake.active = [1, 2], [1]                 # 3 deleted; 2 now outside the filter
    with SessionLocal() as session:
        set_tenant(session, org_id)
        source = session.get(AssetSource, source_id)
        netbox_template.apply(session, source, TEMPLATE, actor_id=None)
        preview = cmdb.preview(session, source)
        assert preview["counts"]["absent"] == 1 and preview["counts"]["out_of_scope"] == 1
        run = cmdb.sync(session, source)
        assert run.records_absent == 1
        state = {r.external_key: r.is_absent for r in session.execute(
            select(AssetSourceRecord).where(AssetSourceRecord.source_id == source_id)).scalars()}
        assert state == {"dcim.device:1": False, "dcim.device:2": False, "dcim.device:3": True}
        assert source.sync_state["out_of_scope"] == 1
        assert any(dict(q).get("brief") == "1" for _, q in fake.calls)  # the id pass
        session.rollback()


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
def _create(client, headers):
    response = client.post("/api/v1/asset-sources", headers=headers, json={
        "slug": f"s-{uuid.uuid4().hex[:8]}", "name": "NetBox", "driver": "netbox",
        "base_url": BASE, "collections": ["dcim.devices", "virtualization.virtual-machines"],
        "field_map": {"extra.vmid": "custom_fields.vmid"}, "include_fields": ["hostname", "serial"],
        "credentials": {"token": "n" * 40}})
    assert response.status_code in (200, 201), response.text
    return response.json()["id"]


def test_plan_apply_export_and_remove_through_the_api(client, admin_a, admin_b, netbox):
    netbox(Fake(ids=(1, 2, 3), active=[1]))
    sid = _create(client, admin_a)
    url = f"/api/v1/asset-sources/{sid}/netbox-template"
    plan = client.post(url + "/plan", headers=admin_a, json={"template": TEMPLATE})
    assert plan.status_code == 200, plan.text
    p = plan.json()
    assert p["netbox"] == {"dcim.devices": {"total": 3, "in_filter": 1}}
    assert p["collections"]["after"] == ["dcim.devices"]
    assert p["out_of_scope_collections"] == ["virtualization.virtual-machines"]
    assert "serial" in p["fields"]["lost"] and "extra.rack" in p["fields"]["added"]
    assert client.get(url, headers=admin_a).json()["applied"] is False   # plan wrote nothing

    bad = client.post(url + "/plan", headers=admin_a, json={"template": {"kind": KIND}})
    assert bad.status_code == 422
    assert client.put(url, headers=admin_b, json={"template": TEMPLATE}).status_code == 404

    applied = client.put(url, headers=admin_a, json={"template": TEMPLATE})
    assert applied.status_code == 200, applied.text
    src = applied.json()["source"]
    assert src["collections"] == ["dcim.devices"] and src["field_map"] == {}
    assert src["include_fields"] == [] and src["netbox_template"]["assets"]["dcim.devices"]
    exported = client.get(url, headers=admin_a).json()
    assert exported["applied"] is True and exported["template"]["kind"] == KIND
    assert "token" not in str(exported) and exported["template"]["netbox_url"] == BASE
    assert client.delete(url, headers=admin_a).status_code == 204
    assert client.get(url, headers=admin_a).json()["applied"] is False


def test_an_unreachable_netbox_is_named_not_a_500(client, admin_a, monkeypatch):
    def down(request):
        raise httpx.ConnectError("[Errno 113] No route to host")
    monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
        base_url=BASE, transport=httpx.MockTransport(down)))
    sid = _create(client, admin_a)
    plan = client.post(f"/api/v1/asset-sources/{sid}/netbox-template/plan", headers=admin_a,
                       json={"template": TEMPLATE})
    assert plan.status_code == 200, plan.text
    assert plan.json()["netbox"] is None and "could not reach netbox.example" in plan.json()["netbox_error"]
    with pytest.raises(cmdb.CmdbError, match="could not reach netbox.example"):
        cmdb.netbox_existing_keys(_spec(), ["dcim.devices"])


# ---------------------------------------------------------------------------
# Teams
# ---------------------------------------------------------------------------
GROUPS = [{"id": 1, "name": "x", "display": "x", "group": {"name": "Security"},
           "custom_fields": {"code": "sec", "mail": "sec@example.com"}},
          {"id": 2, "name": "y", "display": "y", "group": None, "custom_fields": {}}]


def test_team_import_takes_a_filter_and_the_path_of_each_attribute(monkeypatch):
    calls = []

    def handler(request):
        calls.append(list(request.url.params.multi_items()))
        return httpx.Response(200, json={"count": 2, "next": None, "results": GROUPS})
    monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
        base_url=BASE, transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(cmdb, "spec_for", lambda source: None)
    monkeypatch.setattr(team_import, "credentials_of", lambda source: {"token": "t" * 40})
    source = types.SimpleNamespace(driver="netbox", slug="nb", base_url=BASE)
    out = team_import.from_netbox(source, "tenancy.contacts", "group=sec&status=active",
                                  {"name": "group.name", "slug": "custom_fields.code",
                                   "email": "custom_fields.mail"})
    assert ("group", "sec") in calls[0] and ("status", "active") in calls[0]
    assert [(c.name, c.slug, c.email) for c in out] == [("Security", "sec", "sec@example.com")]
    plain = team_import.from_netbox(source, "tenancy.contacts")
    assert [c.name for c in plain] == ["x", "y"]


def test_the_team_import_route_refuses_a_bad_filter_or_fields(client, admin_a):
    sid = _create(client, admin_a)
    for extra in ({"filter": "offset=10"}, {"fields": {"slug": "slug"}},
                  {"fields": {"name": "name", "owner": "x"}}):
        r = client.post("/api/v1/teams/import/preview", headers=admin_a,
                        json={"provider": "netbox", "source_id": sid,
                              "collection": "tenancy.tenants", **extra})
        assert r.status_code == 422, (extra, r.text)


# ---------------------------------------------------------------------------
# Browse NetBox
# ---------------------------------------------------------------------------
def test_the_tree_takes_a_filter_and_lists_fields_inside_lists(monkeypatch):
    calls = []

    def handler(request):
        calls.append(list(request.url.params.multi_items()))
        return httpx.Response(200, json={"count": 1, "results": [_device(1), _device(2)]})
    monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
        base_url=BASE, transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(cmdb, "spec_for", lambda source: _spec())
    source = types.SimpleNamespace(driver="netbox")
    out = cmdb.netbox_tree(source, "dcim/devices", 10, "status=active")
    assert ("status", "active") in calls[0] and out["list_key"] == "dcim.devices"
    paths = {f["path"]: f for f in out["fields"]}
    assert paths["tags"]["examples"] == ["dmz, pci"]
    assert paths["tags[1].name"]["examples"] == ["pci"] and paths["tags[1].name"]["filled"] == 2
    with pytest.raises(cmdb.CmdbError, match="set by VEYRS"):
        cmdb.netbox_tree(source, "dcim/devices", 10, "limit=1000")


# ---------------------------------------------------------------------------
# Console and the standalone explorer
# ---------------------------------------------------------------------------
def test_the_console_has_the_template_editor_and_save_cannot_undo_it():
    js = (ROOT / "frontend/console/app.js").read_text()
    for needle in ("/netbox-template/plan`", "nb-tpl-add", 'name="nb_filter"', "nb-tpl-file",
                   "root.dataset.tplAssets === '1'", "id=\"nb-tfilter\"", "data-tset",
                   "template_teams"):
        assert needle in js, needle


def _explorer():
    spec = importlib.util.spec_from_file_location("netbox_explorer", ROOT / "tools/netbox_explorer.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_standalone_explorer_agrees_with_the_server_and_passes_its_selftest():
    ex = _explorer()
    assert ex.TEMPLATE_KIND == netbox_template.KIND
    assert tuple(ex.ASSET_TARGETS) == netbox_template.ASSET_TARGETS
    assert ex.ASSET_COLLECTIONS == tuple(cmdb.NETBOX_COLLECTIONS)
    assert tuple(ex.TEAM_TARGETS) == netbox_template.TEAM_TARGETS
    assert ex.EXTRA_TARGET_RE.pattern == netbox_template.EXTRA_TARGET_RE.pattern
    # A template the explorer builds is one the server accepts.
    t = ex.template_put(ex.new_template(BASE, "4.6.7"), "assets", "dcim.devices", "status=active",
                        {"hostname": "name", "extra.rack": "rack.name"})
    t = ex.template_put(t, "teams", "tenancy.tenants", "", {"name": "name"})
    assert netbox_template.validate(t)["assets"]["dcim.devices"]["filter"] == "status=active"
    done = subprocess.run([sys.executable, "-I", str(ROOT / "tools/netbox_explorer.py"), "--selftest"],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and "selftest ok" in done.stdout, done.stderr
