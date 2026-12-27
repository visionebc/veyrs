"""Dashboards module: widget registry and queries, layouts, scope, module gating."""
from __future__ import annotations

import datetime as dt
import uuid

import pytest

from _module_helpers import restore_module_state
from grc_support import make_assets, make_finding, switch, user_headers
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.dashboards import layouts, widgets
from veyrs.models import Team
from veyrs.security import permissions
from veyrs.security.deps import Principal
from veyrs.security.scope import TeamScope

UTC = dt.timezone.utc
D = "/api/v1/dashboards"


@pytest.fixture(autouse=True)
def _mods():
    with restore_module_state():
        switch(dashboards=True, grc=False, events=False, xdr=False)
        yield


def _ago(days: float) -> dt.datetime:
    return dt.datetime.now(UTC) - dt.timedelta(days=days)


def test_widget_registry_lists_only_available_widgets(client, admin_a):
    r = client.get(f"{D}/widgets", headers=admin_a)
    assert r.status_code == 200, r.text
    keys = {w["key"] for w in r.json()["widgets"]}
    assert {"vm.open_findings", "vm.cvss", "vm.flow", "risk.top_register"} <= keys
    assert not {k for k in keys if k.startswith(("secops.", "grc."))}     # modules off
    assert all(w["renderer"] in widgets.RENDERERS for w in r.json()["widgets"])
    switch(grc=True)
    keys = {w["key"] for w in client.get(f"{D}/widgets", headers=admin_a).json()["widgets"]}
    assert "grc.posture" in keys
    switch(events=True)
    keys = {w["key"] for w in client.get(f"{D}/widgets", headers=admin_a).json()["widgets"]}
    assert {"secops.event_volume", "secops.top_attackers", "secops.entity_risk"} <= keys


def test_widget_queries_read_real_data_and_compare_periods(client, admin_a, org_a):
    org = org_a[0]
    a1, a2 = make_assets(org, 2, exposure="internet", criticality="critical")
    make_finding(org, a1, severity="critical", kev=True, sla_breached=True, cvss_score=9.8,
                 epss_score=0.95, risk_score=92, detected_at=_ago(5), sla_due_at=_ago(1))
    make_finding(org, a1, severity="high", cvss_score=7.5, risk_score=70, detected_at=_ago(10))
    make_finding(org, a2, severity="medium", cvss_score=5.0, risk_score=40, detected_at=_ago(40))
    make_finding(org, a2, severity="low", state="closed", detected_at=_ago(45),
                 remediated_at=_ago(35), closed_at=_ago(35), risk_score=20)

    def data(key, **params):  # noqa: ANN001, ANN003, ANN202
        r = client.get(f"{D}/widgets/{key}/data", headers=admin_a, params=params)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "ok", body
        return body

    sev = data("vm.severity")["data"]["series"]
    assert sev == {"critical": 1, "high": 1, "medium": 1, "low": 0, "informational": 0}
    det = data("vm.detected", days=30, compare="true")
    assert det["data"]["value"] == 2 and det["previous"]["value"] == 2   # 40 d and 45 d ago
    opn = data("vm.open_findings", days=30, compare="true")
    # 3 open now; at the end of the previous window (30 days ago): the medium
    # (detected 40 d ago) and the low one (remediated 35 d ago -> closed by then): 1.
    assert opn["data"]["value"] == 3 and opn["previous"]["value"] == 1
    kev = data("vm.kev")
    assert kev["data"]["value"] == 1 and kev["data"]["tone"] == "crit"
    cvss = data("vm.cvss")["data"]
    assert cvss["series"]["9-10"] == 1 and cvss["series"]["7-8"] == 1 and cvss["sample"] == 3
    assert data("vm.epss")["data"]["series"][">=90%"] == 1
    sla = data("vm.sla", days=30)["data"]
    assert sla["total"] == 1 and sla["ratio"] == 0.0
    assert sum(r["total"] for r in sla["by_severity"]) == sla["total"] == 1
    assert sum(r["breached"] for r in sla["by_severity"]) == sla["breached"] == 1
    red = data("exec.risk_reduction", days=60, compare="true")["data"]
    assert red["value"] == 20.0
    crit = data("risk.critical_assets")["data"]
    assert {r["open_findings"] for r in crit["rows"]} == {2, 1}
    assert data("exposure.internet")["data"]["value"] == 1
    top = data("vm.top_assets", limit=3)["data"]["rows"]
    assert top[0]["value"] == 92
    assert data("vm.flow", buckets=4)["data"]["points"]
    # Parameters are validated.
    assert client.get(f"{D}/widgets/vm.top_assets/data", headers=admin_a,
                      params={"limit": 999}).status_code == 422
    assert client.get(f"{D}/widgets/vm.top_assets/data", headers=admin_a,
                      params={"bogus": 1}).status_code == 422
    assert client.get(f"{D}/widgets/nope/data", headers=admin_a).status_code == 404


def test_widgets_are_tenant_isolated(client, admin_a, admin_b, org_a):
    make_finding(org_a[0], make_assets(org_a[0], 1)[0], severity="critical")
    b = client.get(f"{D}/widgets/vm.severity/data", headers=admin_b).json()
    assert b["data"]["series"]["critical"] == 0


def _principal(org_id, scope, perms=("dashboard:read", "finding:read", "riskregister:read",
                                     "risk:read", "asset:read")):  # noqa: ANN001
    return Principal(user_id=None, organization_id=org_id, label="t", permissions=frozenset(perms),
                     scope=scope)


def test_team_scope_narrows_scoped_widgets_and_restricts_estate_ones(org_a):
    org = org_a[0]
    with SessionLocal() as s:
        set_tenant(s, org)
        team = Team(organization_id=org, name="Blue", slug=f"blue-{uuid.uuid4().hex[:6]}")
        s.add(team)
        s.commit()
        team_id = team.id
    mine = make_assets(org, 1, team_id=team_id)[0]
    other = make_assets(org, 1)[0]
    make_finding(org, mine, severity="critical")
    make_finding(org, other, severity="critical")
    scope = TeamScope(restricted=True, team_ids=frozenset({team_id}))
    p = _principal(org, scope)
    with SessionLocal() as s:
        set_tenant(s, org)
        out = widgets.run(s, p, "vm.severity")
        assert out["status"] == "ok" and out["data"]["series"]["critical"] == 1
        assert out["scope"]["restricted"] is True
        full = widgets.run(s, _principal(org, TeamScope()), "vm.severity")
        assert full["data"]["series"]["critical"] == 2
        est = widgets.run(s, p, "risk.top_register")
        assert est["status"] == "restricted"
        noperm = widgets.run(s, _principal(org, TeamScope(), ("dashboard:read",)), "vm.severity")
        assert noperm["status"] == "unavailable"


def test_builtin_dashboards_hide_widgets_of_modules_that_are_off(client, admin_a):
    r = client.get(D, headers=admin_a).json()
    assert {d["key"] for d in r["builtin"]} == set(layouts.BUILTIN)
    sec = client.get(f"{D}/secops", headers=admin_a).json()
    assert sec["widgets"] == [] and len(sec["hidden"]) == len(layouts.BUILTIN["secops"]["widgets"])
    vm = client.get(f"{D}/vulnerability", headers=admin_a).json()
    assert len(vm["widgets"]) == len(layouts.BUILTIN["vulnerability"]["widgets"])
    assert all(w["drill"] is None or w["drill"].startswith("#/") for w in vm["widgets"])
    batch = client.post(f"{D}/data", headers=admin_a, json={
        "days": 30, "compare": True,
        "widgets": [{"id": w["id"], "widget": w["widget"], "params": w["params"]} for w in vm["widgets"]]})
    assert batch.status_code == 200, batch.text
    assert all(v["status"] == "ok" for v in batch.json()["widgets"].values())


def test_personal_and_shared_layouts(client, admin_a, admin_b, org_a):
    _, slug, _ = org_a
    r = client.post(D, headers=admin_a, json={"name": "My view", "base": "executive"})
    assert r.status_code == 201, r.text
    mine = r.json()
    assert mine["mine"] and not mine["shared"] and mine["widgets"]
    order = [{"id": w["id"], "widget": w["widget"], "size": "L" if i == 0 else w["size"],
              "params": w["params"]} for i, w in enumerate(reversed(mine["widgets"]))]
    up = client.put(f"{D}/{mine['id']}", headers=admin_a, json={"widgets": order, "name": "Mine"})
    assert up.status_code == 200, up.text
    got = up.json()
    assert got["name"] == "Mine" and got["widgets"][0]["widget"] == mine["widgets"][-1]["widget"]
    assert got["widgets"][0]["size"] == "L"
    bad = client.put(f"{D}/{mine['id']}", headers=admin_a,
                     json={"widgets": [{"widget": "vm.cvss", "size": "XL"}]})
    assert bad.status_code == 422
    assert client.post(D, headers=admin_a, json={"name": "x", "widgets": [{"widget": "nope"}]}).status_code == 422
    # A personal layout is invisible to colleagues; a shared one needs dashboard:admin.
    reader = user_headers(client, admin_a, slug, ["read-only"])
    assert client.get(f"{D}/{mine['id']}", headers=reader).status_code == 404
    assert client.post(D, headers=reader, json={"name": "x", "base": "risk"}).status_code == 403
    engineer = user_headers(client, admin_a, slug, ["security-manager"])     # dashboard:write
    assert client.post(D, headers=engineer, json={"name": "s", "base": "risk",
                                                  "shared": True}).status_code == 403
    shared = client.post(D, headers=admin_a, json={"name": "Team wall", "base": "risk",
                                                   "shared": True}).json()
    assert client.get(f"{D}/{shared['id']}", headers=reader).status_code == 200
    assert client.put(f"{D}/{shared['id']}", headers=engineer, json={"name": "y"}).status_code == 403
    assert client.get(f"{D}/{shared['id']}", headers=admin_b).status_code == 404
    assert client.delete(f"{D}/{mine['id']}", headers=admin_a).status_code == 204


def test_module_off_and_default_on():
    from veyrs import modules

    assert modules.get("dashboards").default_enabled is True
    assert permissions.is_valid("dashboard:admin")


def test_module_off_answers_404(client, admin_a):
    switch(dashboards=False)
    assert client.get(f"{D}/widgets", headers=admin_a).status_code == 404
    # The core dashboards stay.
    assert client.get("/api/v1/dashboard/executive", headers=admin_a).status_code == 200
