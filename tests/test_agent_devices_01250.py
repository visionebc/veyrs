"""0.125.0 - devices to scan and package inventories, from Scanning agents."""
from __future__ import annotations

import pathlib
import subprocess

import pytest

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import AgentTool, Asset
from veyrs.services import scanning

ROOT = pathlib.Path(__file__).resolve().parent.parent
API = "/api/v1/agents"
TOOLS = [{"name": "nuclei", "version": "3", "parser": "nuclei", "profiles": ["quick", "full"]}]


@pytest.fixture
def org(org_a):
    with SessionLocal() as s:
        scanning.set_enabled(s, org_a[0], True, reason="test")
        s.commit()
    return org_a[0]


@pytest.fixture
def scanner(client, admin_a, org):
    r = client.post(API, headers=admin_a, json={"name": "runner", "allowed_targets": ["*.example.com"]})
    assert r.status_code == 201, r.text
    agent = r.json()
    client.post(f"{API}/self/heartbeat", headers={"X-Agent-Token": agent["token"]}, json={"tools": TOOLS})
    client.patch(f"{API}/{agent['id']}/tools/nuclei", headers=admin_a, json={"enabled": True})
    return agent


def assets(org):
    with SessionLocal() as s:
        set_tenant(s, org)
        return {a.name: a for a in s.query(Asset).filter(Asset.organization_id == org)}


def test_devices_are_added_listed_and_scanned_once(client, admin_a, org, scanner):
    url = f"{API}/{scanner['id']}/devices"
    r = client.post(url, headers=admin_a, json={
        "devices": ["192.0.2.10 switch-01", "web.example.com", "", "198.51.100.7"],
        "asset_type": "switch", "group": "Office"})
    assert r.status_code == 200, r.text
    assert r.json() == {"created": 3, "known": 0}
    assert assets(org)["switch-01"].ip_addresses == ["192.0.2.10"]
    assert assets(org)["switch-01"].tags == ["Office"]
    # A name the allowlist already covers adds no rule; the addresses do.
    rules = client.get(f"{API}/{scanner['id']}", headers=admin_a).json()["allowed_targets"]
    assert rules == ["*.example.com", "192.0.2.10", "198.51.100.7"]

    # The same device again is the same asset.
    assert client.post(url, headers=admin_a, json={"devices": ["192.0.2.10"]}).json() == {"created": 0, "known": 1}
    listed = client.get(url, headers=admin_a).json()
    assert [(d["name"], d["target"]) for d in listed] == [
        ("198.51.100.7", "198.51.100.7"), ("switch-01", "192.0.2.10"), ("web.example.com", "web.example.com")]

    scan = {"asset_ids": [d["id"] for d in listed], "reason": "monthly check"}
    assert client.post(f"{url}/scan", headers=admin_a, json=scan).json() == {"queued": 3, "skipped": 0}
    assert client.post(f"{url}/scan", headers=admin_a, json=scan).json() == {"queued": 0, "skipped": 3}
    assert {d["last_state"] for d in client.get(url, headers=admin_a).json()} == {"queued"}


def test_a_job_carries_the_targets_of_the_console(client, admin_a, org, scanner):
    token = {"X-Agent-Token": client.post(f"{API}/{scanner['id']}/rotate-token", headers=admin_a).json()["token"]}
    seen = lambda: client.get(f"{API}/{scanner['id']}", headers=admin_a).json()["console_targets"]  # noqa: E731
    for said in (True, False, None):
        body = {"tools": TOOLS} | ({} if said is None else {"console_targets": said})
        assert client.post(f"{API}/self/heartbeat", headers=token, json=body).status_code == 200
        assert seen() is said
    client.post(f"{API}/{scanner['id']}/devices", headers=admin_a, json={"devices": ["192.0.2.10"]})
    device = client.get(f"{API}/{scanner['id']}/devices", headers=admin_a).json()[0]
    client.post(f"{API}/{scanner['id']}/devices/scan", headers=admin_a, json={"asset_ids": [device["id"]], "reason": "check"})
    claim = client.post(f"{API}/self/jobs/claim", headers=token).json()
    assert claim["job"]["target"] == "192.0.2.10"
    assert claim["allowed_targets"] == ["*.example.com", "192.0.2.10"]


def test_one_bad_line_adds_nothing(client, admin_a, org, scanner):
    before = set(assets(org))
    r = client.post(f"{API}/{scanner['id']}/devices", headers=admin_a, json={
        "devices": ["192.0.2.20", "192.0.2.0/24", "169.254.169.254", "https://web.example.com", "a,b"]})
    assert r.status_code == 422
    for n in (2, 3, 4, 5):
        assert f"line {n}:" in r.json()["detail"]
    assert set(assets(org)) == before
    assert client.get(f"{API}/{scanner['id']}", headers=admin_a).json()["allowed_targets"] == ["*.example.com"]


def test_an_address_joins_the_asset_of_that_name(client, admin_a, org, scanner):
    client.post("/api/v1/assets", headers=admin_a, json={"name": "FW-01", "asset_type": "firewall"})
    r = client.post(f"{API}/{scanner['id']}/devices", headers=admin_a, json={"devices": ["192.0.2.30 fw-01"]})
    assert r.json() == {"created": 0, "known": 1}
    assert assets(org)["FW-01"].ip_addresses == ["192.0.2.30"]


def test_a_device_out_of_the_allowlist_is_not_scanned(client, admin_a, org, scanner):
    other = client.post("/api/v1/assets", headers=admin_a, json={
        "name": "outside", "ip_addresses": ["203.0.113.5"]}).json()
    url = f"{API}/{scanner['id']}/devices"
    assert client.get(url, headers=admin_a).json() == []
    r = client.post(f"{url}/scan", headers=admin_a, json={"asset_ids": [other["id"]], "reason": "test it"})
    assert r.status_code == 422


def test_other_tenant_sees_nothing(client, admin_b, org, scanner):
    url = f"{API}/{scanner['id']}/devices"
    assert client.get(url, headers=admin_b).status_code == 404
    assert client.post(url, headers=admin_b, json={"devices": ["192.0.2.1"]}).status_code == 404


def test_package_inventory_from_enrolment_to_report(client, admin_a, org):
    # With active scanning off: this agent scans nothing.
    with SessionLocal() as s:
        scanning.set_enabled(s, org, False, reason="test")
        s.commit()
    r = client.post(f"{API}/inventory", headers=admin_a, json={"host": "Srv-01.example.com"})
    assert r.status_code == 201, r.text
    agent = r.json()
    assert agent["allowed_targets"] == ["srv-01.example.com"] and "srv-01.example.com" in assets(org)
    assert client.post(f"{API}/inventory", headers=admin_a,
                       json={"host": "srv-01.example.com"}).status_code == 422
    assert [a["id"] for a in client.get(f"{API}?inventory=true", headers=admin_a).json()["items"]] == [agent["id"]]
    assert client.get(f"{API}?inventory=false", headers=admin_a).json()["total"] == 0

    token = {"X-Agent-Token": agent["token"]}
    report = client.post(f"{API}/self/inventory", headers=token, json={
        "target": "srv-01.example.com", "items": [{"product": "bash", "version": "5.2", "raw_version": "5.2-1"}]})
    assert report.status_code == 200, report.text
    seen = client.get(f"{API}/{agent['id']}", headers=admin_a).json()["last_inventory"]
    assert seen["items"] == 1 and seen["target"] == "srv-01.example.com"
    with SessionLocal() as s:
        set_tenant(s, org)
        assert s.query(AgentTool).filter(AgentTool.organization_id == org).count() == 0


def test_install_script(client, admin_a, org, scanner, tmp_path):
    agent = client.post(f"{API}/inventory", headers=admin_a, json={"host": "192.0.2.40", "name": "db 01"}).json()
    r = client.get(f"{API}/self/installer", headers={"X-Agent-Token": agent["token"]})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert f"TOKEN={agent['token']}\n" in r.text and "TARGET=192.0.2.40\n" in r.text
    script = tmp_path / "i.sh"
    script.write_text(r.text)
    subprocess.run(["sh", "-n", str(script)], check=True)
    # The program inside is the one of this release, byte for byte.
    inside = r.text.split("<<'VEYRS_PROGRAM_END'\n", 1)[1].split("\nVEYRS_PROGRAM_END\n", 1)[0]
    assert inside + "\n" == (ROOT / "integrations/veyrs-agent/veyrs_agent.py").read_text()

    assert client.get(f"{API}/self/installer").status_code == 401
    assert client.get(f"{API}/self/installer", headers=admin_a).status_code == 401
    assert client.get(f"{API}/self/installer", headers={"X-Agent-Token": scanner["token"]}).status_code == 422


def test_an_inventory_takes_no_devices(client, admin_a, org):
    agent = client.post(f"{API}/inventory", headers=admin_a, json={"host": "192.0.2.41"}).json()
    r = client.post(f"{API}/{agent['id']}/devices", headers=admin_a, json={"devices": ["192.0.2.42"]})
    assert r.status_code == 422
    assert client.get(f"{API}/{agent['id']}/devices", headers=admin_a).json() == []


def test_the_images_carry_the_installer():
    for name in ("docker/Dockerfile", "scripts/veyrs-offline-update.sh"):
        assert "integrations/veyrs-agent/install-inventory.sh" in (ROOT / name).read_text()
