"""0.101.0 -- an asset source, a scanner or an agent is assigned to one organization.

The connection moves whole and only once: the credential, the agent token and
the sender addresses never work for two organizations, and nothing that was
already read moves with them.
"""
from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import select

from tests.conftest import _flush_rate_limits
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events.models import EventSource
from veyrs.features.xdr.models import XdrConnector
from veyrs.models import AssetSource, ExecAgent, ItsmConnector, ScannerConnector
from veyrs.models.agent import AgentJob, AgentTool
from veyrs.models.audit import AuditLog
from veyrs.models.tenancy import Organization
from veyrs.security import platform
from veyrs.security.secrets import decrypt, encrypt
from veyrs.services import intake

API = "/api/v1/admin/organizations"
NOW = dt.datetime.now(dt.timezone.utc)


@pytest.fixture()
def home(org_a, monkeypatch):
    monkeypatch.setattr(platform, "home_organization_id", lambda: org_a[0])
    return org_a


def _add(org_id, row) -> uuid.UUID:
    with SessionLocal() as s:
        set_tenant(s, org_id)
        row.organization_id = org_id
        s.add(row)
        s.commit()
        return row.id


def _all(org_id, model):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        return list(s.execute(select(model).where(model.organization_id == org_id)).scalars())


def _assign(client, headers, source, kind, item, target):
    return client.post(f"{API}/{source}/intake/{kind}/{item}/assign", headers=headers,
                       json={"organization_id": str(target)})


def _source(**kw):
    return AssetSource(**{"slug": "netbox", "name": "NetBox", "driver": "netbox", "is_enabled": True,
                          "base_url": "https://netbox.example.com", "credentials_enc": encrypt("tok-123"),
                          "sync_state": {"cursor": 9}, "team_match": {"field": "tenant"}, **kw})


def test_a_used_source_moves_and_leaves_a_dead_original(client, home, org_b, admin_a, admin_b):
    _add(org_b[0], _source(name="Theirs"))                                  # same slug over there
    item = _add(home[0], _source(last_sync_at=NOW))
    detail = client.get(f"{API}/{home[0]}", headers=admin_a).json()
    assert [(i["kind"], i["name"], i["address"]) for i in detail["intake"]] == [
        ("asset_source", "NetBox", "https://netbox.example.com")]
    assert "tok-123" not in str(detail) and "credentials" not in str(detail)
    r = _assign(client, admin_a, home[0], "asset_source", item, org_b[0])
    assert r.status_code == 200, r.text
    [old] = _all(home[0], AssetSource)
    assert (old.is_enabled, old.credentials_enc) == (False, None)
    new = next(x for x in _all(org_b[0], AssetSource) if x.name == "NetBox")
    assert (new.slug, new.is_enabled, new.sync_state, new.last_sync_at, new.team_match) == (
        "netbox-2", True, {}, None, None)
    assert decrypt(new.credentials_enc) == "tok-123"
    for org, action in ((home, "intake.assigned"), (org_b, "intake.received")):
        rows = [a for a in _all(org[0], AuditLog) if a.action == action]
        assert len(rows) == 1
        assert org is home or home[1] not in str(rows[0].changes)           # no other organization named
    assert _assign(client, admin_b, home[0], "asset_source", item, org_b[0]).status_code == 403


def test_never_used_is_removed_and_every_kind_moves(client, home, org_b, admin_a):
    rows = {
        "scanner": ScannerConnector(slug="nessus", name="Nessus", driver="nessus", credentials_enc=encrypt("k"),
                                    allowed_scans=["1"], close_absent=True),
        "event_source": EventSource(slug="fw", name="FW", sender_ips=["192.0.2.7"]),
        "xdr": XdrConnector(kind="defender", name="XDR", config={}, credentials_enc=encrypt("k"), cursor={"a": 1}),
        "itsm": ItsmConnector(slug="jira", name="Jira", system="jira", credentials_enc=encrypt("k"),
                              inbound_secret_enc=encrypt("i")),
        "asset_source": _source(),
        "agent": ExecAgent(slug="runner", name="Runner", token_prefix=uuid.uuid4().hex[:12], token_hash="x"),
    }
    assert set(rows) == set(intake.KINDS)
    for kind, row in rows.items():
        item = _add(home[0], row)
        r = _assign(client, admin_a, home[0], kind, item, org_b[0])
        assert r.status_code == 200, (kind, r.text)
        model = intake.KINDS[kind].model
        assert _all(home[0], model) == [] and len(_all(org_b[0], model)) == 1
    assert _all(org_b[0], ScannerConnector)[0].close_absent is False
    assert _all(org_b[0], XdrConnector)[0].cursor == {}


def test_an_agent_keeps_its_token_and_works_only_for_the_new_organization(client, home, org_b, admin_a):
    made = client.post("/api/v1/agents", headers=admin_a, json={"name": "Runner", "slug": "runner"})
    assert made.status_code == 201, made.text
    token, item = made.json()["token"], made.json().get("id") or made.json()["agent"]["id"]
    beat = lambda: client.post("/api/v1/agents/self/heartbeat", headers={"X-Agent-Token": token},  # noqa: E731
                               json={"tools": [{"name": "nuclei"}]})
    _flush_rate_limits()
    assert beat().status_code == 200
    with SessionLocal() as s:
        set_tenant(s, home[0])
        job = AgentJob(organization_id=home[0], agent_id=uuid.UUID(item), tool="nuclei", target="192.0.2.1", state="queued")
        s.add(job)
        s.commit()
        assert _assign(client, admin_a, home[0], "agent", item, org_b[0]).status_code == 409
        s.delete(job)
        s.commit()
    assert _assign(client, admin_a, home[0], "agent", item, org_b[0]).status_code == 200
    assert beat().status_code == 200
    [mine], [theirs] = _all(home[0], ExecAgent), _all(org_b[0], ExecAgent)
    assert mine.status == "disabled" and theirs.last_heartbeat_at is not None
    assert [t.name for t in _all(org_b[0], AgentTool)] == ["nuclei"]
    client.post(f"{API}/{org_b[0]}/suspend", headers=admin_a)
    assert beat().status_code in (401, 403)


def test_refusals(client, home, org_b, admin_a):
    item = _add(home[0], _source())
    assert _assign(client, admin_a, home[0], "asset_source", item, home[0]).status_code == 409
    assert _assign(client, admin_a, org_b[0], "asset_source", item, home[0]).status_code == 404   # not org_b's
    assert _assign(client, admin_a, home[0], "users", item, org_b[0]).status_code == 409
    satom = _add(home[0], ExecAgent(slug="satom", name="SATOM", token_prefix=uuid.uuid4().hex[:12], token_hash="x",
                                    labels=["satom"]))
    assert _assign(client, admin_a, home[0], "agent", satom, org_b[0]).status_code == 409
    client.post(f"{API}/{org_b[0]}/suspend", headers=admin_a)
    assert _assign(client, admin_a, home[0], "asset_source", item, org_b[0]).status_code == 409
    assert len(_all(home[0], AssetSource)) == 1
    with SessionLocal() as s:
        assert s.get(Organization, org_b[0]).is_active is False
