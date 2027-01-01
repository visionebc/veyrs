"""0.131.0 - SATOM's devices as an asset source, and the VEYRS client on its Linux servers."""
from __future__ import annotations

import subprocess

import pytest
from sqlalchemy import select

from test_agent_devices_01250 import org, scanner  # noqa: F401 - fixtures
from test_satom_nuclei import _link, managed_dir  # noqa: F401 - fixture
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, AssetProduct, ExecAgent

SELF = "/api/v1/agents/self/satom"
SOURCES = "/api/v1/asset-sources"


def _device(key, adom, name, host, serial="", firmware=""):
    return {"key": key, "adom": adom, "adom_name": adom.title(), "name": name, "host": host,
            "serial": serial, "firmware": firmware, "model": "", "zone": ""}


FLEET = [
    _device("appliance:1", "fortiweb", "waf-a", "waf-a.example.com", "FVVM00SAME", "FortiWeb-KVM 8.0.8,build0140"),
    _device("appliance:2", "fortiweb", "waf-b", "waf-b.example.com", "FVVM00SAME", "FortiWeb-KVM 7.6.8,build1128"),
    _device("appliance:3", "fortigate", "fw-1", "192.0.2.14", "FGVM01", "FortiGate-VM64-KVM v8.0.3,build0253"),
    _device("server:web1", "linux", "web1", "192.0.2.24"),
]


def _post(client, code, path, body):
    return client.post(SELF + path, headers={"X-Agent-Token": code}, json=body)


def _assets(org_id):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        return {a.name: a for a in s.execute(select(Asset).where(
            Asset.organization_id == org_id, Asset.source == "satom-devices")).scalars()}


def _source(client, admin):
    return next(s for s in client.get(SOURCES, headers=admin).json() if s["driver"] == "satom")


def test_devices_become_assets_only_when_selected(client, admin_a, org_a):
    code = _link(client, admin_a)
    assert _post(client, code, "/devices", {"devices": []}).status_code == 422
    r = _post(client, code, "/devices", {"devices": FLEET})
    assert r.json() == {"devices": 4, "selected": 0, "enabled": False}, r.text
    source = _source(client, admin_a)
    assert source["is_inert"] and not source["is_enabled"] and len(source["catalog"]) == 4
    assert _assets(org_a[0]) == {}

    def choose(*what):
        r = client.patch(f"{SOURCES}/{source['id']}", headers=admin_a,
                         json={"collections": list(what), "is_enabled": True})
        assert r.status_code == 200, r.text
        r = client.post(f"{SOURCES}/{source['id']}/sync", headers=admin_a, json={})
        assert r.status_code == 200, r.text
        return r.json()

    # One whole ADOM and one device of another.
    run = choose("adom:fortiweb", "server:web1")
    assert (run["records_seen"], run["assets_created"]) == (3, 3)
    got = _assets(org_a[0])
    assert set(got) == {"waf-a", "waf-b", "web1"}, "two unlicensed VMs share a serial, not an asset"
    assert got["waf-a"].fqdn == "waf-a.example.com" and got["web1"].ip_addresses == ["192.0.2.24"]
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        assert s.execute(select(AssetProduct.version).where(
            AssetProduct.asset_id == got["waf-a"].id)).scalars().all() == ["8.0.8"]

    # A new device of the ADOM arrives by itself; one SATOM no longer has is absent.
    new = _device("appliance:9", "fortiweb", "waf-c", "waf-c.example.com")
    assert _post(client, code, "/devices", {"devices": FLEET[1:] + [new]}).json()["selected"] == 3
    assert "waf-c" in _assets(org_a[0])
    rows = client.get(f"{SOURCES}/records?source_id={source['id']}", headers=admin_a).json()
    rows = rows["items"] if isinstance(rows, dict) else rows
    assert {r["name"] for r in rows if r["is_absent"]} == {"waf-a"}

    # Everything. And what is no longer selected stays: it is still in SATOM.
    assert choose("*")["records_seen"] == 4
    assert _assets(org_a[0])["fw-1"].asset_type == "firewall"
    assert choose("appliance:3")["records_absent"] == 0


def test_selection_and_creation_are_checked(client, admin_a, org_a):
    code = _link(client, admin_a)
    _post(client, code, "/devices", {"devices": FLEET})
    url = f"{SOURCES}/{_source(client, admin_a)['id']}"
    assert client.patch(url, headers=admin_a, json={"collections": ["dcim.devices"]}).status_code == 422
    r = client.post(SOURCES, headers=admin_a, json={"slug": "x", "name": "x", "driver": "satom"})
    assert r.status_code == 422 and "by itself" in r.text


def _allow(client, admin, on=True):
    st = client.get("/api/v1/satom-link", headers=admin).json()
    r = client.put("/api/v1/satom-link", headers=admin,
                   json={"enabled": True, "addresses": st["addresses"], "servers": on})
    assert r.json()["servers"] is on, r.text


def test_the_client_of_a_server_comes_from_veyrs(client, admin_a, org_a):
    code, server = _link(client, admin_a), {"host": "192.0.2.24", "name": "web1", "by": "ana"}
    refused = _post(client, code, "/servers/client", server)
    assert refused.status_code == 403 and "administrator turns on" in refused.text
    _allow(client, admin_a)
    # A later save of the page that does not name the switch leaves it on.
    client.put("/api/v1/satom-link", headers=admin_a, json={"enabled": True, "addresses": ["192.0.2.48"]})

    got = _post(client, code, "/servers/client", server)
    assert got.status_code == 200, got.text
    script = got.json()["script"]
    assert "TARGET=192.0.2.24" in script and "@TOKEN@" not in script
    assert subprocess.run(["sh", "-n"], input=script, text=True).returncode == 0
    token = script.split("\nTOKEN=")[1].splitlines()[0]

    def report(tok):
        return client.post("/api/v1/agents/self/inventory", headers={"X-Agent-Token": tok}, json={
            "target": "192.0.2.24", "items": [{"product": "openssl", "version": "3.0.15"}]}).status_code
    assert report(token) == 200

    seen = _post(client, code, "/servers", {"hosts": ["192.0.2.24", "192.0.2.99"]}).json()
    assert seen["client"]["sha256"] == got.json()["sha256"] and seen["client"]["version"]
    web1 = seen["servers"]["192.0.2.24"]
    # SATOM removes it with what VEYRS says: every path and account the installer makes
    installer = got.json()["script"]
    for made in ("/opt/veyrs-inventory", "/etc/veyrs-inventory.env", "/etc/systemd/system/veyrs-inventory.service"):
        assert made in seen["client"]["remove"] and made in installer
    assert web1["asset"]["name"] == "web1" and web1["client"]["last_report"]["items"] == 1
    assert seen["servers"]["192.0.2.99"] == {"asset": None, "client": None}

    # An update gives the same server a new credential, not a second client.
    again = _post(client, code, "/servers/client", server).json()["script"]
    assert again.split("\nTOKEN=")[1].splitlines()[0] != token and report(token) == 401
    assert _post(client, code, "/servers/client/removed", server).json() == {"removed": True}
    assert _post(client, code, "/servers/client/removed", server).json() == {"removed": False}


def test_only_the_pairing_code_may_ask(client, admin_a, org_a):
    code = _link(client, admin_a)
    _allow(client, admin_a)
    script = _post(client, code, "/servers/client", {"host": "192.0.2.24"}).json()["script"]
    token = script.split("\nTOKEN=")[1].splitlines()[0]
    for path, body in (("/devices", {"devices": FLEET}), ("/servers", {"hosts": ["192.0.2.24"]}),
                       ("/servers/client", {"host": "192.0.2.30"}), ("/servers/scan", {"host": "192.0.2.24"})):
        assert _post(client, token, path, body).status_code == 403, path


def test_a_scan_is_queued_once_with_the_scanner_that_is_on(client, admin_a, org, scanner):  # noqa: F811
    code, server = _link(client, admin_a), {"host": "192.0.2.24", "name": "web1", "by": "ana"}
    _allow(client, admin_a)
    assert _post(client, code, "/servers/scan", server).json() == {
        "queued": 1, "skipped": 0, "scanner": scanner["name"]}
    assert _post(client, code, "/servers/scan", server).json()["skipped"] == 1
    seen = _post(client, code, "/servers", {"hosts": ["192.0.2.24"]}).json()
    assert seen["scanner"] == scanner["name"] and seen["servers"]["192.0.2.24"]["scan"]["state"] == "queued"
    with SessionLocal() as s:
        set_tenant(s, org)
        agent = s.execute(select(ExecAgent).where(ExecAgent.name == scanner["name"],
                                                  ExecAgent.organization_id == org)).scalar_one()
        assert "192.0.2.24" in agent.allowed_targets


@pytest.mark.parametrize("host", ["127.0.0.1", "https://192.0.2.24"])
def test_a_host_that_is_not_a_server_is_refused(client, admin_a, org_a, host):
    code = _link(client, admin_a)
    _allow(client, admin_a)
    assert _post(client, code, "/servers/client", {"host": host}).status_code == 422
