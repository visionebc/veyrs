"""0.92.0 - Nuclei scans of SATOM: VEYRS asks, SATOM allows, then VEYRS scans.

What must hold:
* SATOM's consent endpoint answers the contract SATOM codes against, with
  active scanning off too, and only to the SATOM connection's pairing code;
* switching it on adds exactly the SATOM addresses to the chosen agent's
  allowlist (and its nuclei authorisation), switching it off removes exactly
  that and nothing an operator set by hand;
* no scan is queued before SATOM allowed it or with active scanning off; with
  both, one job per node; a revoked consent cancels what has not started;
* the managed local allowlist follows the switch, and the agent reads only
  literal, non-reserved addresses from it.
"""
from __future__ import annotations

import importlib.util
import pathlib
import uuid

import pytest
from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import AgentJob, ExecAgent
from veyrs.models.agent import AgentTool
from veyrs.services import agents as agent_service
from veyrs.services import satom_link, scanning

TOOLS = [{"name": "nuclei", "version": "3.2.0", "parser": "nuclei", "profiles": ["quick", "full"]}]
NODES = ["192.0.2.48", "192.0.2.49"]
SCANNER_IP = "198.51.100.7"
ITEMS = [{"product": "openssl", "version": "3.0.15", "raw_version": "3.0.15-1~deb12u1"}]
CONTRACT = {"requested", "allowed", "scanner_addresses", "scanner", "profile", "schedule",
            "last_scan", "next_scan"}


@pytest.fixture(autouse=True)
def managed_dir(tmp_path, monkeypatch):
    monkeypatch.setenv(satom_link.MANAGED_ALLOW_ENV, str(tmp_path))
    return tmp_path


def _scanning(org_id, on):
    with SessionLocal() as s:
        scanning.set_enabled(s, org_id, on, reason="test")
        s.commit()


def _scanner(org_id, allowed=("*.example.com",)):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        agent, token = agent_service.enroll(s, org_id, name=f"runner-{uuid.uuid4().hex[:6]}",
                                            allowed_targets=list(allowed))
        agent_service.heartbeat(s, agent, tools=TOOLS, ip_address=SCANNER_IP)
        s.commit()
        return agent.id, token


def _link(client, admin):
    r = client.put("/api/v1/satom-link", headers=admin, json={"enabled": True, "addresses": NODES})
    assert r.status_code == 200, r.text
    code = r.json()["pairing_code"]
    for ip in NODES:   # SATOM's own inventory registers its nodes as assets
        rep = client.post("/api/v1/agents/self/inventory", headers={"X-Agent-Token": code},
                          json={"target": ip, "items": ITEMS})
        assert rep.status_code == 200, rep.text
    return code


def _consent(client, code, allowed):
    return client.post("/api/v1/agents/self/satom", headers={"X-Agent-Token": code},
                       json={"nuclei_allowed": allowed, "satom_version": "4.18.0"})


def _nuclei(client, admin, agent_id, **kw):
    body = {"enabled": True, "agent_id": str(agent_id), "profile": "quick", "schedule": "off", **kw}
    return client.put("/api/v1/satom-link/nuclei", headers=admin, json=body)


def _agent_policy(org_id, agent_id):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        agent = s.get(ExecAgent, agent_id)
        tool = s.execute(select(AgentTool).where(AgentTool.agent_id == agent_id,
                                                 AgentTool.name == "nuclei")).scalar_one()
        return list(agent.allowed_targets), tool.enabled


def _satom_jobs(org_id):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        jobs = s.execute(select(AgentJob).where(AgentJob.organization_id == org_id)).scalars()
        return sorted((j.target, j.state) for j in jobs if (j.meta or {}).get("satom_link"))


def _satom_job_params(org_id):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        jobs = s.execute(select(AgentJob).where(AgentJob.organization_id == org_id)).scalars()
        return [j.params for j in sorted(jobs, key=lambda j: j.target) if (j.meta or {}).get("satom_link")]


def test_consent_contract_and_only_the_pairing_code(client, org_a, admin_a):
    org_id = org_a[0]
    _scanning(org_id, True)
    agent_id, scanner_token = _scanner(org_id)
    code = _link(client, admin_a)
    _scanning(org_id, False)        # consent is not scanning

    first = _consent(client, code, False)
    assert first.status_code == 200, first.text
    assert set(first.json()["nuclei"]) == CONTRACT and first.json()["nuclei"]["requested"] is False

    assert _nuclei(client, admin_a, agent_id).status_code == 200
    view = _consent(client, code, False).json()["nuclei"]
    assert view["requested"] is True and view["allowed"] is False
    assert view["scanner_addresses"] == [SCANNER_IP] and view["profile"] == "quick"

    # 0.112.1: "not allowed yet" is not "revoked"; only taking it back is.
    def stored():
        return client.get("/api/v1/satom-link", headers=admin_a).json()["nuclei"]["consent"]
    assert not stored().get("revoked") and "at" not in stored()
    _consent(client, code, True)
    assert stored()["at"] and stored()["revoked"] is False
    _consent(client, code, False)
    assert stored()["revoked"] is True
    _consent(client, code, True)

    other = _consent(client, scanner_token, True)
    assert other.status_code == 403, "a scanner's own token must not grant consent"


def test_switch_adds_and_reverts_exactly_its_own_rules(client, org_a, admin_a, managed_dir):
    org_id = org_a[0]
    _scanning(org_id, True)
    agent_id, _ = _scanner(org_id, allowed=("*.example.com", "192.0.2.49"))
    _link(client, admin_a)

    assert _nuclei(client, admin_a, agent_id).status_code == 200
    rules, enabled = _agent_policy(org_id, agent_id)
    assert set(rules) == {"*.example.com", "192.0.2.48", "192.0.2.49"} and enabled
    path = managed_dir / f"{org_id}.txt"
    assert [ln for ln in path.read_text().splitlines() if not ln.startswith("#")] == NODES

    assert _nuclei(client, admin_a, agent_id, enabled=False).status_code == 200
    rules, enabled = _agent_policy(org_id, agent_id)
    assert rules == ["*.example.com", "192.0.2.49"], "an operator's own rule was removed"
    assert enabled is False and not path.exists()


def test_no_scan_without_consent_or_scanning_then_one_job_per_node(client, org_a, admin_a):
    org_id = org_a[0]
    _scanning(org_id, True)
    agent_id, _ = _scanner(org_id)
    code = _link(client, admin_a)
    assert _nuclei(client, admin_a, agent_id).status_code == 200

    early = client.post("/api/v1/satom-link/nuclei/scan", headers=admin_a)
    assert early.status_code == 422 and "not allowed" in early.json()["detail"]
    assert _satom_jobs(org_id) == []

    assert _consent(client, code, True).status_code == 200
    _scanning(org_id, False)
    assert client.post("/api/v1/satom-link/nuclei/scan", headers=admin_a).status_code == 403

    _scanning(org_id, True)
    r = client.post("/api/v1/satom-link/nuclei/scan", headers=admin_a)
    assert r.status_code == 200, r.text
    assert _satom_jobs(org_id) == [("https://192.0.2.48", "queued"), ("https://192.0.2.49", "queued")]
    assert _satom_job_params(org_id) == [{"rate_limit": 40}] * 2, "SATOM limits /api/v1/ to 50 r/s"
    again = client.post("/api/v1/satom-link/nuclei/scan", headers=admin_a)
    assert again.json()["queued"] == [], "a node with a scan in flight was queued twice"

    assert _consent(client, code, False).status_code == 200
    assert {s for _, s in _satom_jobs(org_id)} == {"cancelled"}


def test_turning_the_connection_off_takes_the_scans_with_it(client, org_a, admin_a):
    org_id = org_a[0]
    _scanning(org_id, True)
    agent_id, _ = _scanner(org_id)
    _link(client, admin_a)
    assert _nuclei(client, admin_a, agent_id).status_code == 200
    client.put("/api/v1/satom-link", headers=admin_a, json={"enabled": False, "addresses": NODES})
    rules, enabled = _agent_policy(org_id, agent_id)
    assert rules == ["*.example.com"] and enabled is False
    assert client.get("/api/v1/satom-link", headers=admin_a).json()["nuclei"]["enabled"] is False


def test_schedule_queues_once_per_period(client, org_a, admin_a):
    org_id = org_a[0]
    _scanning(org_id, True)
    agent_id, _ = _scanner(org_id)
    code = _link(client, admin_a)
    assert _nuclei(client, admin_a, agent_id, schedule="daily").status_code == 200
    satom_link.run_due()
    assert _satom_jobs(org_id) == [], "scheduled before SATOM allowed it"
    _consent(client, code, True)
    satom_link.run_due()
    assert len(_satom_jobs(org_id)) == 2
    satom_link.run_due()
    assert len(_satom_jobs(org_id)) == 2, "queued again inside the same day"


def test_agent_reads_only_literal_addresses(tmp_path):
    path = pathlib.Path(__file__).resolve().parents[1] / "integrations" / "veyrs-agent" / "veyrs_agent.py"
    spec = importlib.util.spec_from_file_location("veyrs_agent_under_test", path)
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    (tmp_path / "org.txt").write_text("# comment\n192.0.2.10\n10.0.0.0/8\n*.example.com\n"
                                      "127.0.0.1\n169.254.169.254\n192.0.2.10\n")
    (tmp_path / "ignored.conf").write_text("203.0.113.5\n")
    assert agent.load_managed_allow(str(tmp_path)) == ["192.0.2.10"]
    assert agent.load_managed_allow(str(tmp_path / "missing")) == []
