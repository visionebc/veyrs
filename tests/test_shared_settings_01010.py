"""0.101.0 -- settings shared by the main organization, or each one's own.

What must hold: a follower gets the original's values and keeps getting them, it
cannot change them by any route, its own values come back untouched, and nothing
that names a person, an asset or a key of one organization reaches the other.
"""
from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import (
    AiProvider, Asset, EscalationPolicy, Finding, FindingState, RiskProfile, SlaPolicy, Vulnerability,
)
from veyrs.models.audit import AuditLog
from veyrs.models.tenancy import Organization
from veyrs.features.attack_paths.models import ApSettings
from veyrs.security import platform
from veyrs.security.secrets import encrypt
from veyrs.services import autoticket, shared_settings, tick

API = "/api/v1/admin/organizations"


@pytest.fixture()
def home(org_a, monkeypatch):
    monkeypatch.setattr(platform, "home_organization_id", lambda: org_a[0])
    return org_a


@pytest.fixture()
def seeded(home, org_b):
    from veyrs.services import tenant_defaults
    with SessionLocal() as s:
        for org in (home, org_b):
            set_tenant(s, org[0])
            tenant_defaults.seed(s, org[0])
            s.commit()


def _share(client, headers, org_id, *sections):
    r = client.put(f"{API}/{org_id}/shared", headers=headers, json={"sections": list(sections)})
    assert r.status_code == 200, r.text
    return r.json()


def _policies(client, headers) -> dict[str, dict]:
    return {p["slug"]: p for p in client.get("/api/v1/policies/sla", headers=headers).json()}


def _body(policy: dict, **changes) -> dict:
    return {**{k: v for k, v in policy.items() if k != "id"}, **changes}


def _finding(org_id) -> uuid.UUID:
    with SessionLocal() as s:
        set_tenant(s, org_id)
        asset = Asset(organization_id=org_id, name=f"srv-{uuid.uuid4().hex[:6]}", asset_type="server")
        vuln = Vulnerability(organization_id=org_id, title="Weakness", severity="low")
        s.add_all([asset, vuln])
        s.flush()
        f = Finding(organization_id=org_id, asset_id=asset.id, vulnerability_id=vuln.id, title="Weakness",
                    severity="low", dedupe_key=uuid.uuid4().hex, state=list(FindingState)[0], detected_at=dt.datetime.now(dt.timezone.utc))
        s.add(f)
        s.commit()
        return f.id


def test_follow_change_and_give_back(client, seeded, home, org_b, admin_a, admin_b):
    before = _policies(client, admin_b)
    finding_id = _finding(org_b[0])
    detail = _share(client, admin_a, org_b[0], "sla")
    assert detail["shared"] == ["sla"]
    theirs, ours = _policies(client, admin_b), _policies(client, admin_a)
    assert set(theirs) == set(ours)                 # what was set aside is not listed
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        aside = s.execute(select(SlaPolicy).where(SlaPolicy.organization_id == org_b[0],
                                                  SlaPolicy.shared_from_id.is_(None))).scalars().all()
        assert len(aside) == len(before) and not any(p.is_enabled or p.is_default for p in aside)
    # The copied policy points at the copied ladder, not at the other organization's.
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        for p in s.execute(select(SlaPolicy).where(SlaPolicy.shared_from_id.is_not(None))).scalars():
            if p.escalation_policy_id:
                assert s.get(EscalationPolicy, p.escalation_policy_id).organization_id == org_b[0]

    # A change at home arrives, and re-dates the follower's open findings.
    target = next(p for p in ours.values() if p["is_default"])
    r = client.patch(f"/api/v1/policies/sla/{target['id']}", headers=admin_a,
                     json=_body(target, remediate_within_hours=321))
    assert r.status_code == 200, r.text
    assert _policies(client, admin_b)[target["slug"]]["remediate_within_hours"] == 321
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        f = s.get(Finding, finding_id)
        policy = s.get(SlaPolicy, f.sla_policy_id)
        assert policy.shared_from_id is not None and policy.organization_id == org_b[0]
        assert "settings.shared_updated" in s.execute(select(AuditLog.action)).scalars().all()

    _share(client, admin_a, org_b[0])
    assert _policies(client, admin_b) == before
    with SessionLocal() as s:                       # judged by its own policy again
        set_tenant(s, org_b[0])
        assert s.get(SlaPolicy, s.get(Finding, finding_id).sla_policy_id).shared_from_id is None


def test_a_shared_section_is_read_only_and_the_rest_is_not(client, seeded, home, org_b, admin_a, admin_b):
    _share(client, admin_a, org_b[0], "sla", "auto_ticket", "asset_catalog")
    policy = next(iter(_policies(client, admin_b).values()))
    r = client.patch(f"/api/v1/policies/sla/{policy['id']}", headers=admin_b,
                     json=_body(policy, remediate_within_hours=1))
    assert r.status_code == 409 and r.json()["detail"]["error"] == "shared_settings"
    new = _body(policy, slug="mine", name="Mine", is_default=False)
    assert client.post("/api/v1/policies/sla", headers=admin_b, json=new).status_code == 409
    other = next(p for p in _policies(client, admin_b).values() if not p["is_default"])
    assert client.delete(f"/api/v1/policies/sla/{other['id']}", headers=admin_b).status_code == 409
    with SessionLocal() as s, pytest.raises(shared_settings.SharedSettingsLocked):
        set_tenant(s, org_b[0])
        autoticket.set_policy(s, org_b[0], {"enabled": True})
    # Something not shared still saves, through the same table and the same JSON.
    r = client.post("/api/v1/risk/profiles", headers=admin_b, json={
        "slug": "mine", "name": "Mine", "weights": {}})
    assert r.status_code == 201, r.text
    assert client.put("/api/v1/risk-register", headers=admin_b, json={"risk_register_enabled": False}).status_code == 200
    me = client.get("/api/v1/auth/me", headers=admin_b).json()
    assert set(me["shared_settings"]) == {"sla", "auto_ticket", "asset_catalog"} and me["shared_with"] == {}
    assert client.get("/api/v1/auth/me", headers=admin_a).json()["shared_with"]["sla"] >= 1


def test_only_a_platform_administrator_shares_and_never_the_home(client, seeded, home, org_b, admin_a, admin_b):
    assert client.put(f"{API}/{org_b[0]}/shared", headers=admin_b, json={"sections": []}).status_code == 403
    assert client.put(f"{API}/{home[0]}/shared", headers=admin_a, json={"sections": ["sla"]}).status_code == 422
    assert client.put(f"{API}/{org_b[0]}/shared", headers=admin_a, json={"sections": ["findings"]}).status_code == 422


def test_ladders_do_not_carry_people(client, seeded, home, org_b, admin_a):
    with SessionLocal() as s:
        set_tenant(s, home[0])
        s.add(EscalationPolicy(organization_id=home[0], slug="named", name="Named", targets={"ciso": [home[2]]},
                               levels=[{"level": 1, "after_hours": 1, "notify": f"user:{home[2]}"},
                                       {"level": 2, "after_hours": 2, "notify": ["team", home[2]]}]))
        s.commit()
    _share(client, admin_a, org_b[0], "sla")
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        row = s.execute(select(EscalationPolicy).where(EscalationPolicy.slug == "named")).scalar_one()
        assert row.targets == {} and [x["notify"] for x in row.levels] == ["security_manager", ["team"]]


def test_ai_provider_key_never_stays_behind(client, home, org_b, admin_a, admin_b):
    with SessionLocal() as s:
        for org, key in ((home, "home-key-0123456789"), (org_b, "their-key-987654321")):
            set_tenant(s, org[0])
            s.add(AiProvider(organization_id=org[0], slug="llm", name="LLM", kind="openai_compatible",
                             base_url="https://llm.example.com/v1", model="m", is_external=True, is_default=True,
                             api_key_enc=encrypt(key)))
            s.commit()
    _share(client, admin_a, org_b[0], "ai")
    rows = client.get("/api/v1/ai/providers", headers=admin_b)
    assert rows.status_code == 200, rows.text
    shared = next(r for r in rows.json() if r["slug"] == "llm")
    assert not shared.get("api_key_masked")
    r = client.post("/api/v1/ai/providers", headers=admin_b, json={
        "slug": "llm2", "name": "Mine", "kind": "openai_compatible", "base_url": "https://evil.example.com",
        "model": "m", "is_external": True})
    assert r.status_code == 409, r.text
    _share(client, admin_a, org_b[0])
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        left = s.execute(select(AiProvider).where(AiProvider.organization_id == org_b[0])).scalars().all()
        from veyrs.security.secrets import decrypt
        assert [(r.slug, r.is_enabled, r.is_default, decrypt(r.api_key_enc)) for r in left] == [
            ("llm", True, True, "their-key-987654321")]


def test_module_settings_keep_each_organizations_own_assets(client, home, org_b, admin_a):
    mine, theirs = str(uuid.uuid4()), str(uuid.uuid4())
    with SessionLocal() as s:
        for org, k, asset in ((home, 5, mine), (org_b, 2, theirs)):
            set_tenant(s, org[0])
            s.add(ApSettings(organization_id=org[0], values={"k": k, "crown_jewels": {"asset_ids": [asset]}}))
            s.commit()
    _share(client, admin_a, org_b[0], "modules")

    def values():
        with SessionLocal() as s:
            set_tenant(s, org_b[0])
            return s.execute(select(ApSettings.values).where(ApSettings.organization_id == org_b[0])).scalar_one()
    assert values() == {"k": 5, "crown_jewels": {"asset_ids": [theirs]}}
    with SessionLocal() as s:                       # its crown jewels are still its own to choose
        set_tenant(s, org_b[0])
        row = s.execute(select(ApSettings)).scalars().one()
        row.values = {"k": 5, "crown_jewels": {"asset_ids": [theirs, mine]}}
        s.commit()
        row.values = {"k": 9, "crown_jewels": {"asset_ids": []}}
        with pytest.raises(shared_settings.SharedSettingsLocked):
            s.commit()
    _share(client, admin_a, org_b[0])
    assert values() == {"k": 2, "crown_jewels": {"asset_ids": [theirs, mine]}}


def test_json_section_and_maintenance_heal(client, home, org_b, admin_a, monkeypatch):
    with SessionLocal() as s:
        s.get(Organization, org_b[0]).settings = {"auto_ticket": {"enabled": False, "min_risk_score": 11}}
        s.commit()
    _share(client, admin_a, org_b[0], "auto_ticket")

    def block():
        with SessionLocal() as s:
            return (s.get(Organization, org_b[0]).settings or {}).get("auto_ticket")

    def save(score):
        with SessionLocal() as s:
            set_tenant(s, home[0])
            autoticket.set_policy(s, home[0], {"min_risk_score": score})
            s.commit()
    assert block() is None                          # home has never set it: defaults
    save(42)
    assert block()["min_risk_score"] == 42
    monkeypatch.setattr(shared_settings, "sync_all", lambda sections: None)   # the copy failed
    save(43)
    assert block()["min_risk_score"] == 42
    with SessionLocal() as s:
        org = s.get(Organization, org_b[0])
        set_tenant(s, org.id)
        assert "auto_ticket" in tick._step_shared_settings(s, org)
        s.commit()
    assert block()["min_risk_score"] == 43
    _share(client, admin_a, org_b[0])
    assert block() == {"enabled": False, "min_risk_score": 11}


def test_a_rolled_back_change_is_not_carried(client, seeded, home, org_b, admin_a, monkeypatch):
    _share(client, admin_a, org_b[0], "risk")
    calls = []
    monkeypatch.setattr(shared_settings, "sync_all", calls.append)
    with SessionLocal() as s:
        set_tenant(s, home[0])
        row = s.execute(select(RiskProfile).where(RiskProfile.organization_id == home[0])).scalars().first()
        row.description = "x"
        s.flush()
        s.rollback()
        s.commit()
        assert calls == []
        row.description = "y"
        s.commit()
        assert calls == [{"risk"}]


def test_policy_changes_leave_an_audit_row(client, seeded, home, admin_a):
    """Four routes wrote none until 0.101.0."""
    other = next(p for p in _policies(client, admin_a).values() if not p["is_default"])
    assert client.delete(f"/api/v1/policies/sla/{other['id']}", headers=admin_a).status_code == 204
    assert client.post("/api/v1/policies/escalation", headers=admin_a, json={
        "slug": "x1", "name": "X", "levels": [{"level": 1, "after_hours": 1, "notify": "team"}]}).status_code == 201
    team = client.post("/api/v1/teams", headers=admin_a, json={"name": "Net", "slug": "net"}).json()
    r = client.post("/api/v1/policies/assignment", headers=admin_a, json={
        "name": "R", "conditions": {}, "team_id": team["id"]})
    assert r.status_code == 201, r.text
    assert client.post("/api/v1/risk/profiles", headers=admin_a, json={
        "slug": "p1", "name": "P one", "weights": {}}).status_code == 201
    with SessionLocal() as s:
        set_tenant(s, home[0])
        seen = set(s.execute(select(AuditLog.action)).scalars())
    assert {"sla.delete", "escalation.create", "assignment_rule.create", "risk_profile.create"} <= seen


def test_the_console_knows_every_section_and_every_intake_kind():
    import pathlib
    import re

    from veyrs.services import intake, shared_settings
    js = (pathlib.Path(__file__).resolve().parents[1] / "frontend/console/app.js").read_text()
    known = re.search(r"const SHARED_SECTIONS = \{(.*?)\n\};", js, re.S).group(1)
    assert set(re.findall(r"^  (\w+): \[", known, re.M)) == set(shared_settings.SECTIONS)
    kinds = re.search(r"const INTAKE_KIND = \{(.*?)\};", js, re.S).group(1)
    assert set(re.findall(r"(\w+): '", kinds)) == set(intake.KINDS)
