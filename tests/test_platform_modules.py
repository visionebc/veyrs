"""Optional modules: the guard, the built-in sections, the admin API.

A module that is OFF answers 404 `module_disabled` (to everybody, signed in or
not); switching is platform-administrator only, audited, and refused with a
409 that names what to switch first when it would break a dependency.
Test-only modules are injected into the registry (tests/_module_helpers.py);
no feature package is shipped for them.
"""
from __future__ import annotations

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from tests._module_helpers import fake_registry, restore_module_state, switch
from tests.conftest import auth_headers
from veyrs import i18n, modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import AuditLog, User

PROBE = modules.ModuleSpec("zz_probe", "Probe", "Testing", "test-only module")
BASE = modules.ModuleSpec("zz_base", "Base module", "Testing", "test-only dependency")
CHILD = modules.ModuleSpec("zz_child", "Child module", "Testing", "test-only dependent",
                           depends=("zz_base",))


@pytest.fixture(autouse=True)
def _state():
    with restore_module_state():
        yield


def _platform_admin(client, org) -> dict[str, str]:
    org_id, slug, email = org
    with SessionLocal() as s:
        set_tenant(s, org_id)
        user = s.execute(select(User).where(User.email == email)).scalar_one()
        user.is_superuser = True
        s.commit()
    return auth_headers(client, email, slug)


@pytest.fixture()
def padmin(client, org_a):
    return _platform_admin(client, org_a)


# --------------------------------------------------------------------------
# The guard
# --------------------------------------------------------------------------
def _probe_app(paths=None) -> TestClient:
    router = APIRouter()

    @router.get("/probe")
    def probe() -> dict:
        return {"ok": True}

    @router.get("/core")
    def core() -> dict:
        return {"core": True}

    app = FastAPI()
    app.include_router(router, prefix="/api/v1",
                       dependencies=[Depends(modules.module_guard("zz_probe", paths))])
    return TestClient(app)


def test_a_feature_router_answers_404_while_off_and_200_while_on(monkeypatch):
    fake_registry(monkeypatch, PROBE)
    c = _probe_app()
    assert not modules.is_enabled("zz_probe")          # new modules default OFF
    r = c.get("/api/v1/probe")
    assert r.status_code == 404 and r.json()["detail"] == "module_disabled"
    switch(zz_probe=True)
    assert c.get("/api/v1/probe").json() == {"ok": True}
    switch(zz_probe=False)
    assert c.get("/api/v1/probe").status_code == 404


def test_a_path_scoped_guard_leaves_the_core_routes_of_a_mixed_router_alone(monkeypatch):
    fake_registry(monkeypatch, PROBE)
    c = _probe_app(paths=("/probe",))
    assert c.get("/api/v1/probe").status_code == 404
    assert c.get("/api/v1/core").status_code == 200


def test_an_unknown_module_key_fails_at_import_time():
    with pytest.raises(KeyError):
        modules.module_guard("no_such_module")


def test_a_module_whose_dependency_is_off_is_off(monkeypatch):
    fake_registry(monkeypatch, BASE, CHILD)
    switch(zz_child=True)
    assert modules.switch("zz_child") and not modules.is_enabled("zz_child")
    switch(zz_base=True)
    assert modules.is_enabled("zz_child")


# --------------------------------------------------------------------------
# Built-in sections
# --------------------------------------------------------------------------
@pytest.mark.parametrize("key,path", [
    ("compliance", "/api/v1/compliance/frameworks"),
    ("ai", "/api/v1/ai/capabilities"),
    ("risk_register", "/api/v1/risks/meta"),
    ("reports", "/api/v1/reports"),
    ("reports", "/api/v1/report-builder/catalog"),
    ("agents", "/api/v1/agents"),
    ("cmdb", "/api/v1/asset-sources/drivers"),
    ("knowledge", "/api/v1/knowledge"),
    ("knowledge", "/api/v1/documents"),
])
def test_builtin_sections_are_gated(client, admin_a, key, path):
    assert modules.get(key).builtin and modules.is_enabled(key)   # on by default
    assert client.get(path, headers=admin_a).status_code == 200
    switch(**{key: False})
    r = client.get(path, headers=admin_a)
    assert r.status_code == 404 and r.json()["detail"] == "module_disabled", r.text
    # Same answer for an anonymous caller: the section does not exist here.
    assert client.get(path).status_code == 404
    switch(**{key: True})
    assert client.get(path, headers=admin_a).status_code == 200


def test_switching_off_reports_keeps_the_dashboards(client, admin_a):
    switch(reports=False)
    assert client.get("/api/v1/reports", headers=admin_a).status_code == 404
    assert client.get("/api/v1/dashboard/executive", headers=admin_a).status_code == 200


def test_switching_off_knowledge_keeps_search_and_news(client, admin_a):
    switch(knowledge=False)
    assert client.get("/api/v1/knowledge", headers=admin_a).status_code == 404
    r = client.get("/api/v1/search", params={"q": "anything"}, headers=admin_a)
    assert r.status_code == 200
    assert "document" not in r.json()["results"] and "knowledge" not in r.json()["results"]
    assert client.get("/api/v1/intel/news", headers=admin_a).status_code == 200


def test_the_agent_self_endpoints_are_in_the_agents_section(client):
    """An enrolled agent gets 404 while the section is off and backs off
    (integrations/veyrs-agent: any API error sleeps min(poll*4, 120) s)."""
    switch(agents=False)
    r = client.post("/api/v1/agents/self/heartbeat", json={}, headers={"X-Agent-Token": "x"})
    assert r.status_code == 404 and r.json()["detail"] == "module_disabled"


def test_the_tick_skips_the_agent_reaper_while_agents_is_off(org_a):
    from veyrs.models import Organization
    from veyrs.services import tick

    switch(agents=False)
    with SessionLocal() as s:
        org = s.get(Organization, org_a[0])
        assert "skipped" in tick._step_reap(s, org)


def test_the_ai_gateway_refuses_while_ai_is_off(org_a):
    from veyrs.services.ai.gateway import AiRequest, invoke

    switch(ai=False)
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        res = invoke(s, organization_id=org_a[0], is_superuser=True,
                     request=AiRequest(capability="advisory_analysis", prompt="x",
                                       classification="internal"))
        assert not res.allowed and "switched off" in res.block_reason


# --------------------------------------------------------------------------
# Admin API
# --------------------------------------------------------------------------
def test_the_module_admin_is_for_platform_administrators_only(client, org_b, admin_b):
    assert client.get("/api/v1/admin/modules", headers=admin_b).status_code == 403
    assert client.put("/api/v1/admin/modules/ai", json={"enabled": False},
                      headers=admin_b).status_code == 403
    assert client.get("/api/v1/system/jobs", headers=admin_b).status_code == 403
    assert modules.is_enabled("ai")


def test_list_shows_every_module_with_state_and_jobs(client, padmin):
    r = client.get("/api/v1/admin/modules", headers=padmin)
    assert r.status_code == 200
    by = {m["key"]: m for m in r.json()["modules"]}
    assert {"ai", "compliance", "risk_register", "reports", "agents", "cmdb", "knowledge"} <= set(by)
    ai = by["ai"]
    for field in ("name", "domain", "description", "depends", "dependents", "enabled",
                  "effective", "default_enabled", "units", "jobs", "resource_note", "builtin"):
        assert field in ai, field
    assert ai["enabled"] is True and ai["effective"] is True


def test_dependency_checks_answer_409_with_a_clear_message(client, padmin, monkeypatch, org_a):
    fake_registry(monkeypatch, BASE, CHILD)
    put = lambda k, on: client.put(f"/api/v1/admin/modules/{k}", json={"enabled": on},
                                   headers=padmin)
    r = put("zz_child", True)
    assert r.status_code == 409, r.text
    d = r.json()["detail"]
    assert d["error"] == "module_dependency" and d["blockers"] == ["zz_base"]
    assert "Base module" in d["message"] and "Child module" in d["message"]
    assert put("zz_base", True).status_code == 200
    r = put("zz_child", True)
    assert r.status_code == 200 and r.json()["effective"] is True
    r = put("zz_base", False)
    assert r.status_code == 409 and r.json()["detail"]["blockers"] == ["zz_child"]
    assert "Turn off" in r.json()["detail"]["message"]
    assert put("zz_child", False).status_code == 200
    assert put("zz_base", False).status_code == 200
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        rows = s.execute(select(AuditLog).where(AuditLog.object_type == "module",
                                                AuditLog.object_id.in_(["zz_base", "zz_child"]))
                         .order_by(AuditLog.created_at)).scalars().all()
    actions = [(r.object_id, r.action) for r in rows]
    assert actions == [("zz_base", "platform.module.enabled"),
                       ("zz_child", "platform.module.enabled"),
                       ("zz_child", "platform.module.disabled"),
                       ("zz_base", "platform.module.disabled")], actions
    assert rows[0].changes["enabled"] == {"from": False, "to": True}


def test_an_unchanged_switch_writes_no_audit_row(client, padmin, org_a):
    r = client.put("/api/v1/admin/modules/ai", json={"enabled": True}, headers=padmin)
    assert r.status_code == 200
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        n = s.execute(select(AuditLog).where(AuditLog.object_type == "module",
                                             AuditLog.object_id == "ai")).scalars().all()
    assert n == []


def test_unknown_module_and_bad_payload(client, padmin):
    assert client.put("/api/v1/admin/modules/nope", json={"enabled": True},
                      headers=padmin).status_code == 404
    assert client.put("/api/v1/admin/modules/ai", json={"enabled": True, "x": 1},
                      headers=padmin).status_code == 422


def test_the_409_message_follows_the_language(client, padmin, monkeypatch):
    fake_registry(monkeypatch, BASE, CHILD)
    monkeypatch.setattr(i18n, "_catalogs", {"de": {
        "Turn on {modules} first: {module} cannot work without it.":
            "Zuerst {modules} einschalten: {module} braucht es."}})
    r = client.put("/api/v1/admin/modules/zz_child", json={"enabled": True},
                   headers={**padmin, "Accept-Language": "de-CH,de;q=0.9"})
    # The account's stored language (en) wins over the header.
    assert r.json()["detail"]["message"].startswith("Turn on")
    assert client.put("/api/v1/auth/me/locale", json={"locale": "de"},
                      headers=padmin).status_code == 200
    r = client.put("/api/v1/admin/modules/zz_child", json={"enabled": True}, headers=padmin)
    assert r.json()["detail"]["message"] == "Zuerst Base module einschalten: Child module braucht es."


# --------------------------------------------------------------------------
# What every signed-in user gets
# --------------------------------------------------------------------------
def test_system_modules_is_minimal_and_for_any_signed_in_user(client, admin_b, monkeypatch):
    fake_registry(monkeypatch, modules.ModuleSpec(
        "zz_ui", "UI module", "Testing", "x", console=("zz_ui.js", "zz_ui.css")))
    r = client.get("/api/v1/system/modules", headers=admin_b)
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"version", "enabled", "modules", "disabled", "languages", "locale"}
    assert "zz_ui" not in body["enabled"]
    assert {"key": "zz_ui", "name": "UI module"} in body["disabled"]
    assert [l["code"] for l in body["languages"]] == ["en", "de", "es", "fr", "it"]
    switch(zz_ui=True)
    body = client.get("/api/v1/system/modules", headers=admin_b).json()
    entry = next(m for m in body["modules"] if m["key"] == "zz_ui")
    assert entry == {"key": "zz_ui", "name": "UI module", "console": ["zz_ui.js", "zz_ui.css"]}
    assert client.get("/api/v1/system/modules").status_code == 401


def test_my_language_is_stored_on_the_account(client, admin_a):
    assert client.put("/api/v1/auth/me/locale", json={"locale": "it"},
                      headers=admin_a).json() == {"locale": "it"}
    assert client.get("/api/v1/system/modules", headers=admin_a).json()["locale"] == "it"
    assert client.get("/api/v1/auth/me", headers=admin_a).json()["locale"] == "it"
    r = client.put("/api/v1/auth/me/locale", json={"locale": "xx"}, headers=admin_a)
    assert r.status_code == 422 and "en, de, es, fr, it" in r.json()["detail"]
    # Romansh was withdrawn in 0.48: refused like any other unknown language.
    assert client.put("/api/v1/auth/me/locale", json={"locale": "rm"},
                      headers=admin_a).status_code == 422
