"""0.111.0 - the scanner on this server is turned on from the console.

What must hold:
* one call enrols the agent and leaves its token where only the scanner service
  reads it; the token never reaches the browser;
* nuclei is accepted only with the pinned SHA-256, and an archive with no
  templates is refused (nuclei would report every host as clean);
* the agent's own allowlist follows the console, and an empty one scans nothing;
* the service starts an agent only when both files are there, and stops it when
  the scanner is turned off.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import pathlib
import re
import stat
import sys
import time
import zipfile
from types import SimpleNamespace

import pytest

from veyrs.config import settings
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import AgentJob
from veyrs.services import agents as agent_service
from veyrs.services import local_scanner, satom_link, scanning

from tests.test_diagnostics import _platform_admin as platform_admin

ROOT = pathlib.Path(__file__).resolve().parent.parent
AGENT_DIR = ROOT / "integrations" / "veyrs-agent"
ON, OFF, STATE = ("/api/v1/agents/local/on", "/api/v1/agents/local/off", "/api/v1/agents/local")
TOOLS = [{"name": "nuclei", "version": "3", "parser": "nuclei", "profiles": ["quick", "full"]}]


def _zip(files: dict[str, str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return out.getvalue()


ENGINE = _zip({"README.md": "x", "nuclei": "#!/bin/sh\necho nuclei\n"})
TEMPLATES = _zip({"nuclei-templates-10.9.9/.nuclei-ignore": "tags: [dos]\n",
                  **{f"nuclei-templates-10.9.9/http/t{i}.yaml": "id: t" for i in range(120)}})


@pytest.fixture
def org(org_a):
    with SessionLocal() as s:
        scanning.set_enabled(s, org_a[0], True, reason="test")
        s.commit()
    return SimpleNamespace(id=org_a[0])


@pytest.fixture
def admin(admin_a):
    return admin_a


@pytest.fixture
def scanner(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "local_scanner", True)
    monkeypatch.setattr(settings, "local_scanner_dir", str(tmp_path / "agent" / "local"))
    monkeypatch.setattr(local_scanner, "NUCLEI_SHA256",
                        {local_scanner.arch(): hashlib.sha256(ENGINE).hexdigest()})
    return tmp_path / "agent" / "local"


@pytest.fixture
def files(scanner):
    local_scanner.store_upload("engine", ENGINE)
    local_scanner.store_upload("templates", TEMPLATES)
    return scanner


def _credential(files, org_id):
    return json.loads((files / f"{org_id}.json").read_text())


def _beat(token):
    with SessionLocal() as s:
        agent = agent_service.authenticate(s, token)
        assert agent is not None
        set_tenant(s, agent.organization_id)
        agent_service.heartbeat(s, agent, tools=TOOLS, ip_address="198.51.100.7")
        s.commit()


def test_one_call_turns_it_on_and_the_browser_never_sees_the_token(client, admin, org, files):
    assert client.get(STATE, headers=admin).json()["phase"] == "off"
    r = client.post(ON, headers=admin)
    assert r.status_code == 200, r.text
    assert r.json()["phase"] == "starting"
    cred = _credential(files, org.id)
    assert cred["token"] not in r.text
    assert stat.S_IMODE((files / f"{org.id}.json").stat().st_mode) == 0o640  # the scanner is another account of the group

    _beat(cred["token"])
    tools = client.get(f"/api/v1/agents/{r.json()['agent_id']}", headers=admin).json()["tools"]
    assert [(t["name"], t["enabled"]) for t in tools] == [("nuclei", True)]
    st = client.get(STATE, headers=admin).json()
    assert st["phase"] == "running" and st["templates"]["version"] == "10.9.9"

    r = client.post(OFF, headers=admin)
    assert r.json()["phase"] == "off" and not (files / f"{org.id}.json").exists()

    # On again: the same agent, with a new token.
    again = client.post(ON, headers=admin).json()
    assert again["agent_id"] == st["agent_id"]
    new = _credential(files, org.id)["token"]
    with SessionLocal() as s:
        assert agent_service.authenticate(s, cred["token"]) is None
        assert agent_service.authenticate(s, new) is not None


def test_the_satom_card_can_use_it_and_shows_the_host_address(client, admin, org, files, monkeypatch):
    monkeypatch.setenv(satom_link.MANAGED_ALLOW_ENV, str(files.parent / "managed-allow.d"))
    monkeypatch.setattr(settings, "host_address", "192.0.2.5")
    client.put("/api/v1/satom-link", headers=admin,
               json={"enabled": True, "addresses": ["192.0.2.48"]})
    body = {"enabled": True, "agent_id": None, "profile": "quick", "schedule": "off"}
    r = client.put("/api/v1/satom-link/nuclei", headers=admin, json=body)
    assert r.status_code == 422 and "Scanning agents" in r.json()["detail"]

    body["agent_id"] = client.post(ON, headers=admin).json()["agent_id"]
    _beat(_credential(files, org.id)["token"])
    r = client.put("/api/v1/satom-link/nuclei", headers=admin, json=body)
    assert r.status_code == 200, r.text
    assert r.json()["nuclei"]["scanner_addresses"] == ["192.0.2.5"]


def test_the_allowlist_of_the_agent_follows_the_console(client, admin, org, files, monkeypatch):
    agent = client.post(ON, headers=admin).json()["agent_id"]
    allow = files / f"{org.id}.allow"
    assert allow.read_text() == ""
    r = client.patch(f"/api/v1/agents/{agent}", headers=admin,
                     json={"allowed_targets": ["192.0.2.0/24", "*.Example.com"]})
    assert r.status_code == 200, r.text
    mod = _load("veyrs_agent")
    monkeypatch.setenv("VEYRS_AGENT_ALLOW_FILE", str(allow))
    rules = mod.load_allow_file()
    assert rules == ["192.0.2.0/24", "*.example.com"]
    assert mod.locally_allowed("https://192.0.2.9", rules)
    assert not mod.locally_allowed("https://192.0.2.9", [])
    # Its token is not for people: replacing it by hand would only break it.
    assert client.post(f"/api/v1/agents/{agent}/rotate-token", headers=admin).status_code == 409
    assert client.delete(f"/api/v1/agents/{agent}", headers=admin).status_code == 204
    assert not allow.exists()


def test_with_active_scanning_off_nothing_is_downloaded(client, admin, org, scanner, monkeypatch):
    monkeypatch.setattr(local_scanner, "ensure_files", lambda: pytest.fail("downloaded"))
    with SessionLocal() as s:
        scanning.set_enabled(s, org.id, False, reason="test")
        s.commit()
    assert client.post(ON, headers=admin).status_code == 403


def test_without_the_service_the_console_does_not_offer_it(client, admin, org, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "local_scanner", False)
    monkeypatch.setattr(local_scanner, "UNIT_FILE", tmp_path / "none")
    assert client.get(STATE, headers=admin).json()["available"] is False
    assert client.post(ON, headers=admin).status_code == 422


def test_uploads_are_checked(client, admin, org, org_a, scanner):
    refused = client.put("/api/v1/agents/local/files/engine", headers=admin, content=ENGINE)
    assert refused.status_code == 403, "the files serve every organization"
    admin = platform_admin(client, org_a)

    def put(kind, data):
        return client.put(f"/api/v1/agents/local/files/{kind}", headers=admin, content=data)

    assert put("engine", _zip({"nuclei": "something else"})).status_code == 422
    assert put("templates", b"not a zip").status_code == 422
    assert put("templates", _zip({"readme.md": "x"})).status_code == 422
    assert not list(scanner.glob("*")), "a refused file left something behind"
    assert put("engine", ENGINE).status_code == 200
    r = put("templates", TEMPLATES)
    assert r.status_code == 200 and r.json()["templates"]["source"] == "upload"


def test_a_failed_download_says_what_to_do(client, admin, org, scanner, monkeypatch):
    import httpx

    from veyrs.intel import feeds

    def boom(_request):
        raise httpx.ConnectError("no route")
    monkeypatch.setattr(feeds, "http_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(boom)))
    r = client.post(ON, headers=admin)
    assert r.status_code == 422 and "Outbound proxy" in r.json()["detail"]
    with SessionLocal() as s:
        set_tenant(s, org.id)
        assert local_scanner.find(s, org.id) is None


def test_the_pins_match_the_agent_image():
    text = (ROOT / "docker" / "Dockerfile").read_text()
    src = (ROOT / "backend/veyrs/services/local_scanner.py").read_text()
    assert f"NUCLEI_VERSION={local_scanner.NUCLEI_VERSION}\n" in text
    for arch in ("amd64", "arm64"):
        sha = re.search(rf"NUCLEI_SHA256_{arch}=([0-9a-f]{{64}})", text).group(1)
        assert sha in src


def _load(name):
    spec = importlib.util.spec_from_file_location(name, AGENT_DIR / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_turning_it_off_ends_the_scan_in_progress(client, admin, org, files, tmp_path, monkeypatch):
    agent = client.post(ON, headers=admin).json()["agent_id"]
    with SessionLocal() as s:
        set_tenant(s, org.id)
        s.add(AgentJob(organization_id=org.id, agent_id=agent, tool="nuclei",
                       target="192.0.2.9", state="running", reason="test"))
        s.commit()
    assert client.post(OFF, headers=admin).status_code == 200
    job = client.get("/api/v1/agents/jobs", headers=admin).json()["items"][0]
    assert job["state"] == "cancelled" and "turned off" in job["error"]

    # The scanner's side: nuclei ignores the first signal and outlives its agent.
    (tmp_path / "veyrs_agent.py").write_text(
        "import subprocess, sys, time\n"
        "subprocess.Popen(['sh', '-c', 'trap \"\" INT; echo ready; sleep 60; sleep 60'])\n"
        "time.sleep(60)\n")
    monkeypatch.setenv("VEYRS_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("HOME", str(tmp_path))
    mod = _load("local_scanner")
    monkeypatch.setattr(mod, "HERE", tmp_path)
    child = mod.Child("org", "token")
    time.sleep(1.5)
    child.stop()
    time.sleep(0.5)
    left = [p for p in pathlib.Path("/proc").glob("[0-9]*/stat")
            if (f := mod.read(p).rpartition(")")[2].split()) and f[2] == str(child.proc.pid)
            and f[0] != "Z"]
    assert not left


def test_the_service_runs_an_agent_only_while_it_is_on(files, tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VEYRS_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("VEYRS_LOCAL_SCANNER_DIR", str(files))
    mod = _load("local_scanner")
    monkeypatch.setattr(mod, "scanning", lambda: False)
    org = "00000000-0000-4000-8000-000000000001"
    children: dict = {}
    mod.step(children)
    assert not children and not mod.NUCLEI.exists(), "idle until it is turned on"

    (files / "templates.json").rename(files / "later")
    (files / f"{org}.json").write_text(json.dumps({"token": "veyrsagent_a_b"}))
    (files / f"{org}.allow").write_text("")
    mod.step(children)
    assert not children, "nuclei without templates reports every host as clean"

    (files / "later").rename(files / "templates.json")
    try:
        mod.step(children)
        child = children[org]
        assert mod.NUCLEI.stat().st_mode & 0o111
        assert len(list(mod.TEMPLATES.rglob("*.yaml"))) == 120
        assert (home / "resolvers.txt").exists()
        assert "dos" in (mod.CONFIG / ".nuclei-ignore").read_text()
        time.sleep(1)
        assert child.proc.poll() is None, "an empty allowlist must not stop the agent"
        (files / f"{org}.json").unlink()
        mod.step(children)
        assert not children and child.proc.poll() is not None
    finally:
        for c in children.values():
            c.stop()
