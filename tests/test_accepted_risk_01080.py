"""0.108.0: accepted risk, its controls, its ticket column, and the hourly ticket pass.

Accepting a risk names controls from the catalogue, re-scores the finding with
them and parks its ticket in `risk_accepted`. The ticket resolves when the asset
is upgraded or removed and is work again when the acceptance ends. The scheduled
pass tickets what has none and never duplicates.
"""
from __future__ import annotations

import datetime as dt
import uuid

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import (
    Asset, AssetProduct, Cve, CveCpeMatch, Finding, FindingEvent, Product, Team, Ticket, Vendor,
    Vulnerability,
)
from veyrs.services import analytics, autoticket, correlation, engagements, risk_acceptance, ticketing

V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
WHY = "The vendor ships no more updates for this model"
ON = {"enabled": True, "min_risk_score": 0, "require_owner": False}


def _session(org_id):
    s = SessionLocal()
    set_tenant(s, org_id)
    return s


def _estate(session, org_id, n=2, state="assigned", risk=90.0):
    tag = uuid.uuid4().hex[:6]
    team = Team(organization_id=org_id, name=f"team-{tag}", slug=f"team-{tag}")
    vuln = Vulnerability(organization_id=org_id, internal_ref=f"vuln-{tag}", title=f"vuln-{tag}",
                         severity="critical", cvss_score=9.8, risk_score=risk)
    session.add_all([team, vuln])
    session.flush()
    findings = []
    for i in range(n):
        asset = Asset(organization_id=org_id, name=f"host-{tag}-{i}", team_id=team.id,
                      exposure="internal")
        session.add(asset)
        session.flush()
        findings.append(Finding(
            organization_id=org_id, vulnerability_id=vuln.id, asset_id=asset.id,
            dedupe_key=uuid.uuid4().hex, title=f"vuln-{tag}", severity="critical", state=state,
            risk_score=risk, cvss_score=9.8, cvss_vector=V31, assigned_team_id=team.id,
            detected_at=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3)))
        session.add(findings[-1])
    session.flush()
    return vuln, findings


def _accept(session, finding, controls=("network_segmentation", "edr"), until=None):
    return risk_acceptance.accept(session, finding, reason=WHY, controls=list(controls),
                                  until=until, user_id=None, user_label="tester")


def test_accepting_names_controls_rescores_and_parks_the_ticket(org_a):
    with _session(org_a[0]) as s:
        vuln, (f1, f2) = _estate(s, org_a[0])
        t1, _ = ticketing.ticket_for_finding(s, f1)
        t2, _ = ticketing.ticket_for_finding(s, f2)
        parent = s.get(Ticket, t1.parent_id)
        plain = risk_acceptance.rescore_with_controls(
            s, f1, controls=[], reason=WHY, user_id=None, user_label="t")["risk_after"]
        out = _accept(s, f1)
        assert f1.state == "accepted_risk" and f1.accepted_controls == ["network_segmentation", "edr"]
        assert out["risk_after"] < plain
        assert f1.environmental["controls"] == ["edr", "network_segmentation"]
        assert "MAV:A" in f1.environmental["vector"]
        # EDR has no CVSS metric: it is credited by the engine, segmentation is not twice.
        exposure = {x["factor"]: x for x in f1.risk_explanation["exposure"]}
        assert exposure["compensating_controls"]["value"] == ["edr"]
        assert t1.state == "risk_accepted" and t1.resolution == WHY and t1.due_at is None
        assert parent.state == "open"                       # f2 is still work
        _accept(s, f2)
        assert t2.state == parent.state == "risk_accepted"
        s.rollback()


def test_a_parked_ticket_is_still_the_ticket_of_its_finding(org_a):
    with _session(org_a[0]) as s:
        vuln, (f1,) = _estate(s, org_a[0], n=1)
        t1, _ = ticketing.ticket_for_finding(s, f1)
        _accept(s, f1)
        again, created = ticketing.ticket_for_finding(s, f1)
        assert again.id == t1.id and not created
        parent = s.get(Ticket, t1.parent_id)
        # A new asset with the same CVE joins the parked group and reopens it.
        asset = Asset(organization_id=org_a[0], name=f"late-{uuid.uuid4().hex[:6]}")
        s.add(asset)
        s.flush()
        late = Finding(organization_id=org_a[0], vulnerability_id=vuln.id, asset_id=asset.id,
                       dedupe_key=uuid.uuid4().hex, title="late", state="assigned",
                       risk_score=50, assigned_team_id=f1.assigned_team_id)
        s.add(late)
        s.flush()
        t2, _ = ticketing.ticket_for_finding(s, late)
        assert t2.parent_id == parent.id and parent.state == "open"
        # Closing the group's open work leaves the accepted one parked.
        ticketing.transition_ticket(s, parent, "resolved")
        assert t2.state == "resolved" and t1.state == parent.state == "risk_accepted"
        assert f1.state == "accepted_risk"
        s.rollback()


def test_ending_an_acceptance_gives_the_ticket_back(org_a):
    with _session(org_a[0]) as s:
        _, (f1, f2) = _estate(s, org_a[0])
        t1, _ = ticketing.ticket_for_finding(s, f1)
        t2, _ = ticketing.ticket_for_finding(s, f2)
        parent = s.get(Ticket, t1.parent_id)
        _accept(s, f1, until=dt.date.today())
        _accept(s, f2)
        assert parent.state == "risk_accepted"
        assert engagements.expire_finding_acceptances(s, org_a[0])["findings_expired"] >= 1
        assert f1.state == "triaged" and t1.state == parent.state == "open"
        assert t1.resolution is None and f1.accepted_controls is None
        risk_acceptance.withdraw(s, f2, reason=WHY, user_id=None, user_label="t")
        assert f2.state == "triaged" and t2.state == "open"
        s.rollback()


def test_removing_the_asset_resolves_the_parked_ticket_and_keeps_the_record(client, org_a, admin_a):
    with _session(org_a[0]) as s:
        vuln, (f1,) = _estate(s, org_a[0], n=1)
        t1, _ = ticketing.ticket_for_finding(s, f1)
        _accept(s, f1)
        s.commit()
        fid, tid, aid, pid = f1.id, t1.id, f1.asset_id, t1.parent_id
    assert client.delete(f"/api/v1/assets/{aid}", headers=admin_a).status_code == 204
    with _session(org_a[0]) as s:
        f1, t1 = s.get(Finding, fid), s.get(Ticket, tid)
        assert f1.state == "closed" and f1.remediated_at is None and f1.accepted_reason == WHY
        assert t1.state == s.get(Ticket, pid).state == "resolved" and "was removed" in t1.resolution
        assert s.query(FindingEvent).filter_by(finding_id=fid, event="asset_removed").count() == 1
    why = client.get(f"/api/v1/findings/{fid}/attribution", headers=admin_a).json()
    assert "asset_removed" in {t["cause"] for t in why["transitions"]}


def test_an_upgrade_reported_for_the_asset_moves_its_ticket_to_done(org_a):
    tag = uuid.uuid4().hex[:8]
    with _session(org_a[0]) as s:
        vendor = Vendor(name=f"v-{tag}", normalized_name=f"v-{tag}")
        s.add(vendor)
        s.flush()
        product = Product(vendor_id=vendor.id, name=f"p-{tag}", normalized_name=f"p-{tag}")
        cve = Cve(id=f"CVE-2099-{int(tag, 16) % 10**7:07d}", description="x", cvss3_base_score=9.8,
                  cvss3_vector=V31)
        s.add_all([product, cve])
        s.flush()
        s.add(CveCpeMatch(cve_id=cve.id, product_id=product.id, vulnerable=True,
                          cpe23=f"cpe:2.3:a:v-{tag}:p-{tag}:*:*:*:*:*:*:*:*",
                          version_end_excluding="2.0"))
        rows = []
        for i in range(2):
            asset = Asset(organization_id=org_a[0], name=f"up-{tag}-{i}")
            s.add(asset)
            s.flush()
            s.add(AssetProduct(organization_id=org_a[0], asset_id=asset.id,
                               product_id=product.id, version="1.0"))
            s.flush()
            correlation.correlate_asset(s, org_a[0], asset)
            rows.append((asset, s.query(Finding).filter_by(asset_id=asset.id).one()))
        (a1, f1), (a2, f2) = rows
        t1, _ = ticketing.ticket_for_finding(s, f1)
        t2, _ = ticketing.ticket_for_finding(s, f2)
        _accept(s, f2)
        s.query(AssetProduct).filter_by(asset_id=a1.id).one().version = "2.1"
        s.flush()
        assert correlation.correlate_asset(s, org_a[0], a1)["closed"] == 1
        assert f1.state == "remediated" and t1.state == "resolved"
        assert f2.state == "accepted_risk" and t2.state == "risk_accepted"
        # Software removed altogether, on the accepted one.
        s.delete(s.query(AssetProduct).filter_by(asset_id=a2.id).one())
        s.flush()
        correlation.correlate_asset(s, org_a[0], a2)
        assert f2.state == "remediated" and t2.state == "resolved"
        s.rollback()


def test_the_hourly_pass_tickets_what_has_none_and_nothing_else(org_b):
    org_id = org_b[0]
    with _session(org_id) as s:
        autoticket.set_policy(s, org_id, {"enabled": False})
        assert autoticket.sweep(s, org_id) is None          # off: does nothing
        autoticket.set_policy(s, org_id, ON)
        _, (missing, ticketed, fixed, accepted, declined, gone) = _estate(s, org_id, n=6)
        ticketing.ticket_for_finding(s, ticketed)
        fixed.state = "remediated"
        _accept(s, accepted)
        t, _ = ticketing.ticket_for_finding(s, declined)
        ticketing.transition_ticket(s, t, "cancelled")
        s.get(Asset, gone.asset_id).deleted_at = dt.datetime.now(dt.timezone.utc)
        s.flush()
        mine = {f.id for f in (missing, ticketed, fixed, accepted, declined, gone)}

        def tickets():
            return sorted(str(x.finding_id) for x in s.query(Ticket) if x.finding_id in mine)

        before = tickets()
        autoticket.sweep(s, org_id)
        assert tickets() == sorted(before + [str(missing.id)])
        assert autoticket.sweep(s, org_id)["created"] == 0
        assert autoticket.state(s, org_id)["last_sweep"]["created"] == 0
        # An asset deleted before 0.108.0 still had its findings open.
        assert correlation.retire_deleted_assets(s, org_id) == 1 and gone.state == "closed"
        assert correlation.retire_deleted_assets(s, org_id) == 0
        s.rollback()


def test_accept_and_rescore_a_whole_cve_over_the_api(client, org_a, admin_a):
    with _session(org_a[0]) as s:
        vuln, findings = _estate(s, org_a[0], n=3, state="new")
        findings[2].state = "remediated"
        for f in findings[:2]:
            ticketing.ticket_for_finding(s, f)
        s.commit()
        vid, fid = vuln.id, findings[0].id
    url = f"/api/v1/vulnerabilities/{vid}"
    body = {"reason": WHY, "controls": ["waf"]}
    r = client.post(url + "/rescore", json=body, headers=admin_a)
    assert r.status_code == 200 and r.json()["rescored"] == 2, r.text
    for bad in ({**body, "controls": ["prayer"]}, {**body, "reason": "no"},
                {**body, "until": "2020-01-01"}):
        assert client.post(url + "/accept-risk", json=bad, headers=admin_a).status_code == 422
    until = (dt.date.today() + dt.timedelta(days=20)).isoformat()
    r = client.post(url + "/accept-risk", json={**body, "until": until}, headers=admin_a)
    assert r.status_code == 200 and r.json()["accepted"] == 2 and r.json()["skipped"] == 1, r.text
    assert client.post(url + "/accept-risk", json=body, headers=admin_a).status_code == 409

    detail = client.get(url, headers=admin_a).json()
    assert detail["accepted_findings"] == 2 and detail["open_findings"] == 1
    listed = client.get("/api/v1/vulnerabilities", params={"q": detail["title"]},
                        headers=admin_a).json()["items"][0]
    assert listed["accepted_findings"] == 2
    f = client.get(f"/api/v1/findings/{fid}", headers=admin_a).json()
    assert f["accepted_controls"] == ["waf"] and f["ticket"]["state"] == "risk_accepted"

    # The column: parked, with its controls and review date, and not movable to "open" by hand.
    parked = client.get("/api/v1/tickets", params={"state": "risk_accepted", "top_level": "true",
                                                   "q": detail["title"]}, headers=admin_a).json()
    assert len(parked["items"]) == 1
    group = parked["items"][0]
    assert group["children_accepted"] == 2 and group["accepted_controls"] == ["waf"]
    assert group["accepted_until"] == until and group["allowed_transitions"] == ["resolved"]
    assert client.post(f"/api/v1/tickets/{group['id']}/transition", json={"state": "open"},
                       headers=admin_a).status_code == 409

    # The dashboards count it as accepted, not as open.
    dash = client.get("/api/v1/dashboard/executive", headers=admin_a).json()["accepted_risk"]
    assert dash["assets"] >= 2 and {"control": "waf"}.items() <= dash["controls"][0].items()

    r = client.delete(f"/api/v1/findings/{fid}/accept-risk", params={"reason": WHY}, headers=admin_a)
    assert r.status_code == 200 and r.json()["state"] == "triaged", r.text


def test_a_vulnerability_with_nothing_open_reports_no_risk(org_a):
    with _session(org_a[0]) as s:
        vuln, (f1,) = _estate(s, org_a[0], n=1)
        _accept(s, f1)
        risk_acceptance.rollup(s, vuln.id)
        assert vuln.risk_score is None and vuln.cvss_score == 9.8
        assert analytics.accepted_risk(s, org_a[0])["without_controls"] >= 0
        s.rollback()


def test_a_reaccepted_finding_keeps_the_analysts_rescore(org_a):
    from veyrs.services import cvss_environmental as env

    with _session(org_a[0]) as s:
        _, (f1,) = _estate(s, org_a[0], n=1)
        env.apply(s, f1, base_vector=V31, metrics={"MAV": "P"}, controls=["mfa"], reason=WHY,
                  user_id=None, user_label="analyst")
        _accept(s, f1, controls=["network_segmentation"])
        assert "MAV:P" in f1.environmental["vector"]
        assert f1.environmental["controls"] == ["mfa", "network_segmentation"]
        s.rollback()


def test_the_dashboards_count_accepted_risk_or_leave_it_out(client, org_a, admin_a):
    """0.120.0: the checkbox of the dashboards. Without it the figures are the old ones."""
    with _session(org_a[0]) as s:
        _, (f1, f2) = _estate(s, org_a[0])
        f1.sla_due_at = f2.sla_due_at = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=30)
        _accept(s, f1)
        team = str(f1.assigned_team_id)
        s.commit()

    def ask(path, accepted=None):
        r = client.get(f"/api/v1{path}", headers=admin_a, params={
            "team_id": team, **({} if accepted is None else {"accepted": accepted})})
        assert r.status_code == 200, r.text
        return r.json()

    for accepted, opened in ((None, 1), (True, 2), (False, 1)):
        d = ask("/dashboard/executive", accepted)
        assert d["totals"]["open_findings"] == d["by_severity"]["critical"] == opened
        assert d["top_teams"][0]["open_findings"] == opened
        assert d["accepted_risk"]["findings"] == 1                # its own card always says it
        t = ask("/dashboard/technical", accepted)
        assert t["sample"] == opened
        assert t["state_breakdown"].get("accepted_risk", 0) == (0 if accepted is False else 1)
        assert sum(p["detected"] for p in d["finding_trend"]) == (1 if accepted is False else 2)
        assert ask("/dashboard/sla", accepted)["with_sla"] == (1 if accepted is False else 2)
        assert ask("/policies/sla/summary", accepted)["open"] == opened
        r = client.post("/api/v1/dashboards/data", headers=admin_a, json={
            "team_id": team, "accepted": accepted,
            "widgets": [{"id": "a", "widget": "vm.open_findings"}, {"id": "b", "widget": "vm.severity"}]})
        data = {k: w["data"] for k, w in r.json()["widgets"].items()}
        assert data["a"]["value"] == data["b"]["series"]["critical"] == opened
        assert ("1 with accepted risk" in data["a"]["hint"]) is (accepted is True)
    assert analytics.open_states() == list(analytics.OPEN_STATES)  # nothing leaks out of a request
