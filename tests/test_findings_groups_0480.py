"""0.48.0 - the grouped work queue and the per-person console look.

`GET /findings/groups` rolls findings up by CVE, asset, owning team or
severity. The rule that matters: a group's `count` must equal what
`GET /findings` returns for the same filters plus the group's own filter, or
the console would promise rows it cannot show. Both routes share one WHERE
clause (`findings._filtered_findings`); these tests pin that.

The console's style and appearance live on the account
(`PATCH /auth/me/preferences`), from a closed list.
"""
from __future__ import annotations

import datetime as dt
import uuid

import pytest

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, Cve, Finding, Vulnerability
from veyrs.models.tenancy import Team


@pytest.fixture()
def estate(org_a):
    """Two CVEs on three assets, two teams plus one unowned asset."""
    org_id, slug, _ = org_a
    past = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3)
    future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=30)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        red = Team(organization_id=org_id, name="Red", slug=f"red-{uuid.uuid4().hex[:6]}")
        blue = Team(organization_id=org_id, name="Blue", slug=f"blue-{uuid.uuid4().hex[:6]}")
        session.add_all([red, blue])
        session.flush()
        assets = {}
        for name, team in (("web", red), ("db", blue), ("lab", None)):
            a = Asset(organization_id=org_id, name=f"{name}-{uuid.uuid4().hex[:6]}",
                      team_id=team.id if team else None)
            session.add(a)
            assets[name] = a
        vulns = {}
        for tag in ("hot", "cold"):
            cve_id = f"CVE-2026-{uuid.uuid4().int % 90000 + 9000}"
            session.merge(Cve(id=cve_id, source="test", title=tag))
            v = Vulnerability(organization_id=org_id, cve_id=cve_id, title=tag)
            session.add(v)
            vulns[tag] = v
        session.flush()

        def finding(asset, vuln, sev, risk, epss, kev=False, due=future):
            f = Finding(organization_id=org_id, asset_id=asset.id, vulnerability_id=vuln.id,
                        state="new", dedupe_key=uuid.uuid4().hex,
                        title=f"{vuln.cve_id} affects {asset.name}", severity=sev,
                        risk_score=risk, risk_level=sev, epss_score=epss, cvss_score=risk / 10,
                        kev=kev, sla_due_at=due)
            session.add(f)
            return f

        finding(assets["web"], vulns["hot"], "critical", 95, 0.9, kev=True, due=past)
        finding(assets["db"], vulns["hot"], "high", 80, 0.9, due=past)
        finding(assets["lab"], vulns["hot"], "high", 70, 0.9)
        finding(assets["web"], vulns["cold"], "low", 20, 0.01)
        session.commit()
        yield {"red": red.id, "blue": blue.id, "assets": {k: (v.id, v.name) for k, v in assets.items()},
               "vulns": {k: (v.id, v.cve_id) for k, v in vulns.items()}}


def _groups(client, headers, **params):
    r = client.get("/api/v1/findings/groups", params=params, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def test_groups_by_cve_roll_up_the_worst_of_each_group(client, admin_a, estate):
    body = _groups(client, admin_a, by="cve")
    assert body["total"] == 2 and body["findings"] == 4
    hot, cold = body["items"]                       # risk order: hot first
    assert hot["label"] == estate["vulns"]["hot"][1]
    assert hot["count"] == 3 and hot["severity"] == "critical" and hot["kev"] is True
    assert hot["risk_score"] == 95 and hot["overdue"] == 2 and hot["assets"] == 3
    assert hot["severity_counts"]["high"] == 2
    assert hot["team_count"] == 3                   # red, blue and "no owning team"
    assert len(hot["sample_assets"]) == 3
    assert cold["count"] == 1 and cold["kev"] is False and cold["overdue"] == 0


def test_a_group_count_equals_the_rows_its_filter_returns(client, admin_a, estate):
    """The console opens a group with GET /findings plus the group's filter."""
    for by, param in (("cve", "vulnerability_id"), ("asset", "asset_id"),
                      ("team", "owning_team_id"), ("severity", "severity")):
        for g in _groups(client, admin_a, by=by)["items"]:
            q = {param: g["key"]} if g["key"] is not None else {"unowned": "true"}
            rows = client.get("/api/v1/findings", params={**q, "size": 200},
                              headers=admin_a).json()
            assert rows["total"] == g["count"], (by, g)


def test_groups_honour_the_list_filters(client, admin_a, estate):
    body = _groups(client, admin_a, by="asset", kev="true")
    assert body["findings"] == 1 and body["items"][0]["key"] == str(estate["assets"]["web"][0])
    team = _groups(client, admin_a, by="team")
    assert {g["label"] for g in team["items"]} == {"Red", "Blue", None}


def test_group_orders_and_bad_values(client, admin_a, estate):
    by_count = _groups(client, admin_a, by="cve", order="count")["items"]
    assert by_count[0]["count"] >= by_count[-1]["count"]
    sev = _groups(client, admin_a, by="severity")["items"]
    assert [g["key"] for g in sev] == ["critical", "high", "low"]
    assert client.get("/api/v1/findings/groups?by=nope", headers=admin_a).status_code == 422
    assert client.get("/api/v1/findings/groups?order=nope", headers=admin_a).status_code == 422
    assert client.get("/api/v1/findings/groups").status_code == 401


def test_rows_carry_the_cve_and_the_asset_name(client, admin_a, estate):
    vid, cve = estate["vulns"]["cold"]
    body = client.get(f"/api/v1/findings?vulnerability_id={vid}", headers=admin_a).json()
    assert body["total"] == 1
    row = body["items"][0]
    assert row["cve_id"] == cve and row["asset_name"] == estate["assets"]["web"][1]


@pytest.mark.parametrize("order", ["epss", "cvss", "oldest"])
def test_the_new_list_orders_are_accepted(client, admin_a, estate, order):
    assert client.get(f"/api/v1/findings?order={order}", headers=admin_a).status_code == 200


def test_style_and_appearance_are_stored_on_the_account(client, admin_a):
    r = client.patch("/api/v1/auth/me/preferences",
                     json={"ui_style": "sentinel", "ui_appearance": "light"}, headers=admin_a)
    assert r.status_code == 200
    assert r.json()["ui_style"] == "sentinel" and r.json()["ui_appearance"] == "light"
    again = client.get("/api/v1/auth/me/preferences", headers=admin_a).json()
    assert again["ui_style"] == "sentinel" and again["ui_appearance"] == "light"
    # One key at a time leaves the other alone.
    client.patch("/api/v1/auth/me/preferences", json={"ui_appearance": "dark"}, headers=admin_a)
    again = client.get("/api/v1/auth/me/preferences", headers=admin_a).json()
    assert again["ui_style"] == "sentinel" and again["ui_appearance"] == "dark"


@pytest.mark.parametrize("body", [{"ui_style": "horizon"}, {"ui_style": "<b>"},
                                  {"ui_appearance": "sepia"}, {"theme": "dark"}])
def test_only_the_offered_looks_can_be_stored(client, admin_a, body):
    assert client.patch("/api/v1/auth/me/preferences", json=body,
                        headers=admin_a).status_code == 422
