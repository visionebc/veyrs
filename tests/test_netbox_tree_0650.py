"""0.65.0 -- Browse the NetBox API, and read NetBox with fewer, lighter requests.

Reported by a tester whose NetBox answered 502 one request after another:

* the tree reads one level of /api/ per call; an endpoint answers N sample
  records flattened into field paths with examples;
* a sync asks NetBox only for the fields VEYRS uses (`?fields=`);
* 429/502/503 are waited out and the SAME page is asked again (504 still
  shrinks the page, pinned in test_netbox_test_preview_0600.py);
* a field override to a list keeps its names.
"""
from __future__ import annotations

import pathlib
import types

import httpx
import pytest

from veyrs.services import cmdb

BASE = "https://netbox.example"
ROOT = pathlib.Path(__file__).resolve().parents[1]
DEVICE = {"id": 1, "name": "fw1", "serial": "S1", "site": {"id": 3, "name": "ZRH"},
          "custom_fields": {"vmid": 101, "pve_node": None},
          "tags": [{"name": "dmz"}, {"name": "pci"}], "config_context": {"x": 1}}


def _spec(field_map=None):
    return cmdb.SourceSpec(driver="netbox", base_url=BASE, credentials={"token": "t"},
                           collections=["dcim.devices"], field_map=field_map or {},
                           value_maps={})


@pytest.fixture
def netbox(monkeypatch):
    waits: list[float] = []
    monkeypatch.setattr(cmdb, "_sleep", waits.append)

    def install(handler, field_map=None):
        calls: list[tuple[str, dict]] = []

        def transport(request):
            calls.append((request.url.path, dict(request.url.params)))
            return handler(request)
        monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
            base_url=BASE, transport=httpx.MockTransport(transport)))
        monkeypatch.setattr(cmdb, "spec_for", lambda source: _spec(field_map))
        return calls, waits
    return install


SOURCE = types.SimpleNamespace(driver="netbox")


def test_the_tree_lists_apps_then_endpoints_and_flags_what_becomes_assets(netbox):
    def handler(request):
        if request.url.path == "/api/":
            return httpx.Response(200, json={"dcim": f"{BASE}/api/dcim/", "ipam": f"{BASE}/api/ipam/"})
        return httpx.Response(200, json={"devices": f"{BASE}/api/dcim/devices/",
                                         "sites": f"{BASE}/api/dcim/sites/"})
    netbox(handler)
    root = cmdb.netbox_tree(SOURCE, "")
    assert root["kind"] == "index" and [c["path"] for c in root["children"]] == ["dcim", "ipam"]
    dcim = cmdb.netbox_tree(SOURCE, "dcim")
    assert {c["path"]: c["syncable"] for c in dcim["children"]} == {
        "dcim/devices": True, "dcim/sites": False}


def test_an_endpoint_answers_n_samples_as_field_paths_with_examples(netbox):
    calls, _ = netbox(lambda r: httpx.Response(200, json={"count": 22746, "results": [DEVICE] * 3}))
    out = cmdb.netbox_tree(SOURCE, "dcim/devices", limit=2)
    assert calls[-1] == ("/api/dcim/devices/", {"limit": "2", "exclude": "config_context"})
    assert out["collection"] == "dcim.devices" and out["count"] == 22746 and len(out["rows"]) == 2
    paths = {f["path"]: f for f in out["fields"]}
    assert paths["site.name"]["examples"] == ["ZRH"] and paths["site.name"]["default"] == "location"
    assert paths["custom_fields.vmid"]["examples"] == ["101"] and paths["custom_fields.vmid"]["default"] is None
    assert paths["custom_fields.pve_node"]["examples"] == []
    assert paths["tags"]["examples"] == ["dmz, pci"]


def test_the_tree_refuses_anything_that_is_not_an_api_path(netbox):
    netbox(lambda r: httpx.Response(200, json={}))
    for bad in ("../admin", "dcim/devices/1/../../x", "a/b/c/d", "dcim?x=1"):
        with pytest.raises(cmdb.CmdbError, match="not a NetBox API path"):
            cmdb.netbox_tree(SOURCE, bad)


def test_a_sync_asks_netbox_for_the_fields_it_uses_only(netbox):
    calls, _ = netbox(lambda r: httpx.Response(200, json={"count": 1, "next": None, "results": [DEVICE]}),
                      field_map={"extra.vmid": "custom_fields.vmid", "extra.rack": "rack.name"})
    cmdb.NetBoxDriver().fetch(_spec({"extra.vmid": "custom_fields.vmid", "extra.rack": "rack.name"}))
    asked = set(calls[0][1]["fields"].split(","))
    assert set(cmdb.NETBOX_BASE_KEYS) <= asked and {"custom_fields", "rack"} <= asked
    assert "config_context" not in asked and "interfaces" not in asked


def test_a_rate_limited_page_is_waited_out_and_asked_again_unchanged(netbox):
    answers = iter([httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(502),
                    httpx.Response(200, json={"count": 1, "next": None, "results": [DEVICE]})])
    calls, waits = netbox(lambda r: next(answers))
    records = cmdb.NetBoxDriver().fetch(_spec())
    assert len(records) == 1 and waits == [7.0, 5.0]
    assert [(q["limit"], q["offset"]) for _, q in calls] == [("200", "0")] * 3


def test_a_netbox_that_keeps_refusing_says_where_it_stopped(netbox):
    netbox(lambda r: httpx.Response(503))
    with pytest.raises(cmdb.CmdbError, match="kept refusing at record 0 .*HTTP 503, 4 tries"):
        cmdb.NetBoxDriver().fetch(_spec())


def test_an_override_to_a_list_keeps_its_names():
    fields, _ = cmdb.normalize(DEVICE, {"extra.tags": "tags"}, {})
    assert fields["extra"]["tags"] == "dmz, pci"


def test_the_console_edit_of_a_netbox_source_has_the_tree():
    js = (ROOT / "frontend/console/app.js").read_text()
    assert "/netbox-tree`" in js and 'name="nb_limit"' in js and "nb-use" in js


def test_update_sh_builds_docker_images_only_with_the_same_python_packages():
    sh = (ROOT / "scripts/veyrs-offline-update.sh").read_text()
    assert 'changes the Python packages: $full' in sh
    assert 'is older than $floor' in sh and '$HERE/PATCH_FROM' in sh
    assert "docker build --pull=false --network none" in sh
    setup = (ROOT / "veyrs-setup.sh").read_text()
    assert 'SETUP_IMAGES_READY:-0}" = 1' in setup
