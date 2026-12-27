"""0.98.0: Re-score opens the CVSS calculator of the finding (owner request).

The analyst sets the ENVIRONMENTAL metrics on the finding's own base vector
(v3 stays v3, v4 stays v4), with a mandatory reason; the risk engine scores the
environmental number, reads the modified attack vector in the exposure group,
does not credit a control twice, and lets a KEV floor go only under a dated
exception that lapses on its own. Everything lands in the compensating-controls
report.
"""
from __future__ import annotations

import datetime as dt
import uuid

from veyrs.db import SessionLocal, set_tenant
from veyrs.engines import risk as engine
from veyrs.models import Asset, Finding, Vulnerability
from veyrs.services import cvss_environmental as envsvc

V31 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _session(org_id):
    s = SessionLocal()
    set_tenant(s, org_id)
    return s


def _finding(org_id, *, exposure="internet", controls=(), kev=True):
    tag = uuid.uuid4().hex[:6]
    with _session(org_id) as s:
        asset = Asset(organization_id=org_id, name=f"tax-{tag}", hostname=f"tax-{tag}",
                      exposure=exposure, compensating_controls=list(controls),
                      data_classification="internal", criticality="medium")
        vuln = Vulnerability(organization_id=org_id, title=f"vuln {tag}")
        s.add_all([asset, vuln])
        s.flush()
        f = Finding(organization_id=org_id, vulnerability_id=vuln.id, asset_id=asset.id,
                    dedupe_key=tag, title=f"CVE probe {tag}", cvss_vector=V31, cvss_score=8.1,
                    epss_score=0.9, kev=kev)
        s.add(f)
        s.commit()
        return f.id


def _get(org_id, fid):
    with _session(org_id) as s:
        return s.get(Finding, fid)


# --- engine -----------------------------------------------------------------

def _input(**kw):
    base = dict(cvss_score=8.1, cvss_vector=V31, cvss_attack_vector="N",
                cvss_privileges_required="N", cvss_user_interaction="N",
                exposure="internet", kev=True, epss_score=0.9)
    return engine.RiskInput(**{**base, **kw})


def test_the_environmental_score_replaces_the_base_one_and_controls_count_once():
    plain = engine.evaluate(_input(compensating_controls=["network_segmentation"]))
    env = engine.evaluate(_input(compensating_controls=["network_segmentation"],
                                 cvss_environmental=6.8, cvss_modified={"MAV": "A", "MPR": "L"}))
    assert env.technical == 68.0 and plain.technical == 81.0
    exposure = {f["factor"]: f for f in env.explanation["exposure"]}
    assert exposure["attack_vector"]["value"] == "A"
    assert "unauthenticated_no_interaction" not in exposure          # MPR:L
    assert "compensating_controls" not in exposure                  # already in MAV
    assert exposure["controls_in_vector"]["value"] == ["network_segmentation"]


def test_the_kev_floor_moves_only_under_a_live_exception():
    today = dt.date(2026, 12, 21)
    now = dt.datetime(2026, 12, 21, 12, tzinfo=dt.timezone.utc)
    low = dict(cvss_environmental=2.0, cvss_modified={"MAV": "L"}, epss_score=0.01, now=now,
               exposure="internal", kev=True)
    assert engine.evaluate(_input(**low)).score == 75.0
    waived = engine.evaluate(_input(**low, floor_exception_until=today))
    assert waived.score < 75.0
    assert waived.explanation["adjustments"][0]["rule"] == "kev_floor_waived"
    lapsed = engine.evaluate(_input(**low, floor_exception_until=today - dt.timedelta(days=1)))
    assert lapsed.score == 75.0


# --- API --------------------------------------------------------------------

def test_the_calculator_round_trip(client, admin_a, org_a):
    org_id = org_a[0]
    fid = _finding(org_id, controls=["network_segmentation"])
    ctx = client.get(f"/api/v1/findings/{fid}/environmental", headers=admin_a)
    assert ctx.status_code == 200, ctx.text
    base = ctx.json()["bases"][0]
    assert base["vector"] == V31 and base["version"] == "3.1"
    assert base["suggested"]["MAV"] == "A" and base["suggested"]["CR"] == "M"

    put = lambda body: client.put(f"/api/v1/findings/{fid}/environmental",
                                  headers=admin_a, json=body)
    metrics = {"MAV": "A", "MPR": "L", "CR": "M", "IR": "M", "AR": "L"}
    # the base is not editable here, a reason is mandatory, v4 metrics are refused
    assert put({"base_vector": V31.replace("AC:H", "AC:L"), "metrics": metrics,
                "reason": "segmented VLAN, login required"}).status_code == 422
    assert put({"base_vector": V31, "metrics": metrics, "reason": "short"}).status_code == 422
    assert put({"base_vector": V31, "metrics": {"AV": "L"},
                "reason": "trying to edit the base"}).status_code == 422
    assert put({"base_vector": V31, "metrics": {"MAT": "P"},
                "reason": "a v4 metric on a v3 vector"}).status_code == 422

    ok = put({"base_vector": V31, "metrics": metrics, "controls": ["mfa"],
              "reason": "segmented VLAN, login required",
              "ai": {"metrics": {"MAV": "L"}, "summary": "s"}})
    assert ok.status_code == 200, ok.text
    env = ok.json()["environmental"]
    assert env["score"] == 6.8 and env["base_score"] == 8.1
    assert env["ai"]["overridden"] == {"MAV": {"ai": "L", "analyst": "A"}}
    assert ok.json()["risk_score"] >= 90.0           # internet + KEV, no exception

    ex = put({"base_vector": V31, "metrics": metrics, "reason": "segmented VLAN, login required",
              "floor_exception": {"reason": "cannot patch: vendor EOL, virtual patch in WAF",
                                  "until": (dt.date.today() + dt.timedelta(days=30)).isoformat()}})
    assert ex.status_code == 200, ex.text
    assert ex.json()["risk_score"] < 90.0
    too_long = (dt.date.today() + dt.timedelta(days=400)).isoformat()
    assert put({"base_vector": V31, "metrics": metrics, "reason": "segmented VLAN, login required",
                "floor_exception": {"reason": "cannot patch this year", "until": too_long}}
               ).status_code == 422

    report = client.get("/api/v1/findings-environmental/report?format=csv", headers=admin_a)
    assert report.status_code == 200 and str(fid) in report.text
    assert "cannot patch: vendor EOL" in report.text

    gone = client.delete(f"/api/v1/findings/{fid}/environmental", headers=admin_a)
    assert gone.status_code == 200 and gone.json()["risk_score"] >= 90.0
    assert _get(org_id, fid).environmental is None


def test_a_lapsed_exception_puts_the_floor_back(client, admin_a, org_a):
    org_id = org_a[0]
    fid = _finding(org_id)
    r = client.put(f"/api/v1/findings/{fid}/environmental", headers=admin_a, json={
        "base_vector": V31, "metrics": {"MAV": "L", "CR": "L", "IR": "L", "AR": "L"},
        "reason": "not reachable from the network",
        "floor_exception": {"reason": "isolated host awaiting replacement",
                            "until": dt.date.today().isoformat()}})
    assert r.status_code == 200 and r.json()["risk_score"] < 90.0
    with _session(org_id) as s:
        out = envsvc.expire_floor_exceptions(s, org_id, today=dt.date.today() + dt.timedelta(days=1))
        s.commit()
    assert out == {"lapsed": 1}
    f = _get(org_id, fid)
    assert f.environmental["floor_exception"]["lapsed"] is True and f.risk_score >= 90.0


def test_the_proposal_works_without_a_model(client, admin_a, org_a):
    fid = _finding(org_a[0], exposure="internal")
    r = client.post(f"/api/v1/findings/{fid}/environmental/propose", headers=admin_a,
                    json={"base_vector": V31, "controls": ["not_reachable", "waf"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["metrics"]["MAV"] == "L" and body["metric_source"]["MAV"] == "inventory"
    assert "MAC" not in body["metrics"]              # base AC is already H
    assert body["preview"]["score"] < 8.1


def test_another_tenant_cannot_read_or_write(client, admin_b, org_a):
    fid = _finding(org_a[0])
    assert client.get(f"/api/v1/findings/{fid}/environmental", headers=admin_b).status_code == 404
    assert client.put(f"/api/v1/findings/{fid}/environmental", headers=admin_b, json={
        "base_vector": V31, "metrics": {}, "reason": "cross-tenant probe"}).status_code == 404
