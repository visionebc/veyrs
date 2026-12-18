"""Change management: windows (shared, events off), CAB approval, scheduling in a window,
ticket lifecycle, verification hook moving findings to verified, calendar, isolation, module off."""
from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from conftest import auth_headers
from soar_support import asset, audit_actions, finding, switch, user
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.changes import service
from veyrs.features.changes.models import ChangeRequest
from veyrs.features.events.models import MaintenanceWindow
from veyrs.models import AgentJob, Finding, Ticket

API = "/api/v1/changes"
UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():
        switch(changes=True, events=False)          # windows must work with events OFF
        yield


def _next_saturday_22_zurich() -> dt.datetime:
    now = dt.datetime.now(UTC)
    day = now.date() + dt.timedelta(days=(5 - now.weekday()) % 7 or 7)
    # 22:00 Europe/Zurich is 21:00 UTC in winter and 20:00 in summer; the test only needs "inside".
    from zoneinfo import ZoneInfo

    return dt.datetime(day.year, day.month, day.day, 22, 0, tzinfo=ZoneInfo("Europe/Zurich")).astimezone(UTC)


def _window(client, headers, **over) -> dict:
    body = {"name": f"Saturday night {uuid.uuid4().hex[:4]}", "kind": "weekly", "weekdays": [5], "start_time": "22:00",
            "duration_minutes": 240, "timezone": "Europe/Zurich"}
    body.update(over)
    r = client.post(f"{API}/windows", headers=headers, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def test_window_for_contract(org_a, client, admin_a):
    org_id = org_a[0]
    with SessionLocal() as s:
        a = asset(s, org_id, hostname="db01")
        b = asset(s, org_id, hostname="web01", ip_addresses=["203.0.113.40"])
        s.commit()
        aid, bid = a.id, b.id
    _window(client, admin_a, hostnames=["db01"])
    start = _next_saturday_22_zurich()
    after = start - dt.timedelta(days=1)
    with SessionLocal() as s:
        w = service.window_for(s, org_id, [str(aid)], after)
        assert w and w["starts_at"] == start.isoformat() and not w["open_now"]
        assert dt.datetime.fromisoformat(w["ends_at"]) - start == dt.timedelta(hours=4)
        assert service.window_for(s, org_id, [str(aid), str(bid)], after) is None    # b not covered
        assert service.window_for(s, org_id, [str(uuid.uuid4())], after) is None     # unknown asset
        inside = service.window_for(s, org_id, [str(aid)], start + dt.timedelta(minutes=30))
        assert inside["open_now"] is True
    _window(client, admin_a, cidrs=["203.0.113.0/24"], weekdays=[6], start_time="01:00", duration_minutes=60)
    with SessionLocal() as s:
        w = service.window_for(s, org_id, [str(bid)], after)
        assert w and w["name"].startswith("Saturday night") and w["starts_at"] > start.isoformat()


def _setup(org_id, *, criticality="high"):
    with SessionLocal() as s:
        a = asset(s, org_id, hostname=f"app-{uuid.uuid4().hex[:6]}", criticality=criticality, exposure="internet")
        f = finding(s, org_id, a, state="in_progress")
        s.commit()
        return a.id, f.id


def _body(fid, **over):
    body = {"title": "Upgrade openssl on the API hosts", "change_type": "normal",
            "implementation_plan": "apt-get upgrade per the approved script", "backout_plan": "restore the snapshot",
            "verification_plan": {"method": "manual"}, "finding_ids": [str(fid)]}
    body.update(over)
    return body


def test_normal_change_end_to_end(client, org_a, admin_a):
    org_id, slug, _ = org_a
    requester_id, requester = user(org_id, ["security-engineer"])
    manager_id, manager = user(org_id, ["security-manager"])
    _, engineer2 = user(org_id, ["security-engineer"])
    req_h, mgr_h, eng2_h = (auth_headers(client, e, slug) for e in (requester, manager, engineer2))
    aid, fid = _setup(org_id)
    _window(client, admin_a, asset_ids=[str(aid)])
    r = client.post(f"{API}/requests", headers=req_h, json=_body(fid))
    assert r.status_code == 201, r.text
    c = r.json()
    assert c["asset_ids"] == [str(aid)] and c["state"] == "draft" and c["reference"].startswith("CHG-")
    assert c["risk_level"] in ("medium", "high") and {f["factor"] for f in c["risk_factors"]} >= {
        "asset_criticality", "production", "internet_facing"}
    cid = c["id"]
    r = client.post(f"{API}/requests/{cid}/submit", headers=req_h)
    assert r.status_code == 200 and r.json()["state"] == "submitted"
    assert r.json()["ticket"]["state"] == "awaiting_approval"
    assert [a["value"] for a in r.json()["approvals"]] == ["security-manager"]
    assert client.post(f"{API}/requests/{cid}/decide", headers=req_h,
                       json={"decision": "approved"}).status_code == 403          # own change
    assert client.post(f"{API}/requests/{cid}/decide", headers=eng2_h,
                       json={"decision": "approved"}).status_code == 403          # not an approver
    r = client.post(f"{API}/requests/{cid}/decide", headers=mgr_h, json={"decision": "approved", "comment": "ok"})
    assert r.status_code == 200 and r.json()["state"] == "approved" and r.json()["ticket"]["state"] == "approved"
    start = _next_saturday_22_zurich()
    bad = client.post(f"{API}/requests/{cid}/schedule", headers=req_h,
                      json={"start": (start - dt.timedelta(hours=5)).isoformat(),
                            "end": (start - dt.timedelta(hours=4)).isoformat()})
    assert bad.status_code == 409 and "next window" in bad.json()["detail"]
    over = client.post(f"{API}/requests/{cid}/schedule", headers=req_h,
                       json={"start": (start + dt.timedelta(hours=3)).isoformat(),
                             "end": (start + dt.timedelta(hours=5)).isoformat()})
    assert over.status_code == 409                                                 # runs past the window end
    r = client.post(f"{API}/requests/{cid}/schedule", headers=req_h,
                    json={"start": (start + dt.timedelta(minutes=15)).isoformat(),
                          "end": (start + dt.timedelta(hours=2)).isoformat()})
    assert r.status_code == 200 and r.json()["state"] == "scheduled" and r.json()["window_id"]
    assert r.json()["ticket"]["state"] == "scheduled" and r.json()["outside_window"] is False
    cal = client.get(f"{API}/calendar", headers=req_h, params={
        "start": (start - dt.timedelta(days=1)).isoformat(), "end": (start + dt.timedelta(days=1)).isoformat()}).json()
    assert [x["id"] for x in cal["changes"]] == [cid] and cal["windows"]
    assert client.post(f"{API}/requests/{cid}/start", headers=req_h).status_code == 409   # too early
    with SessionLocal() as s:                       # pretend the window has come
        set_tenant(s, org_id)
        ch = s.get(ChangeRequest, uuid.UUID(cid))
        ch.scheduled_start = dt.datetime.now(UTC)
        s.commit()
    assert client.post(f"{API}/requests/{cid}/start", headers=req_h).json()["state"] == "implementing"
    assert client.post(f"{API}/requests/{cid}/complete", headers=req_h).json()["state"] == "implemented"
    r = client.post(f"{API}/requests/{cid}/verify-request", headers=req_h)
    assert r.status_code == 200 and r.json()["state"] == "verifying"
    assert client.post(f"{API}/requests/{cid}/verification", headers=req_h,
                       json={"passed": True}).status_code == 403                 # implementer
    r = client.post(f"{API}/requests/{cid}/verification", headers=eng2_h,
                    json={"passed": True, "evidence": {"version": "3.0.13"}})
    assert r.status_code == 200 and r.json()["state"] == "verified", r.text
    assert r.json()["verification_result"]["findings"]["verified"] == [str(fid)]
    assert r.json()["ticket"]["state"] == "resolved"
    with SessionLocal() as s:
        set_tenant(s, org_id)
        assert s.get(Finding, fid).state == "verified"
    assert client.post(f"{API}/requests/{cid}/close", headers=req_h).json()["state"] == "closed"
    actions = set(audit_actions(org_id, "change."))
    assert {"change.create", "change.submit", "change.approved", "change.schedule", "change.start",
            "change.complete", "change.verify_request", "change.verification", "change.close",
            "change.window.create"} <= actions


def test_standard_pre_approved_and_emergency_outside_window(client, org_a, admin_a):
    org_id, slug, _ = org_a
    _, eng = user(org_id, ["security-engineer"])
    _, mgr = user(org_id, ["security-manager"])
    h, mh = auth_headers(client, eng, slug), auth_headers(client, mgr, slug)
    aid, fid = _setup(org_id, criticality="low")
    std = client.post(f"{API}/requests", headers=h, json=_body(fid, change_type="standard")).json()
    r = client.post(f"{API}/requests/{std['id']}/submit", headers=h)
    assert r.json()["state"] == "approved" and any(e["event"] == "pre_approved" for e in r.json()["events"])
    emer = client.post(f"{API}/requests", headers=h, json=_body(fid, change_type="emergency")).json()
    assert client.post(f"{API}/requests/{emer['id']}/submit", headers=h).status_code == 409   # no justification
    client.patch(f"{API}/requests/{emer['id']}", headers=h,
                 json={"emergency_justification": "KEV exploited in the wild against our API"})
    assert client.post(f"{API}/requests/{emer['id']}/submit", headers=h).json()["state"] == "submitted"
    assert client.post(f"{API}/requests/{emer['id']}/decide", headers=admin_a,
                       json={"decision": "approved"}).status_code == 403      # org-admin is not on the CAB
    client.post(f"{API}/requests/{emer['id']}/decide", headers=mh, json={"decision": "approved"})
    now = dt.datetime.now(UTC)
    r = client.post(f"{API}/requests/{emer['id']}/schedule", headers=h,
                    json={"start": now.isoformat(), "end": (now + dt.timedelta(hours=1)).isoformat()})
    assert r.status_code == 200 and r.json()["outside_window"] and r.json()["post_review_required"]
    client.post(f"{API}/requests/{emer['id']}/start", headers=h)
    client.post(f"{API}/requests/{emer['id']}/complete", headers=h)
    assert client.post(f"{API}/requests/{emer['id']}/close", headers=h).status_code == 409   # PIR note needed
    assert client.post(f"{API}/requests/{emer['id']}/close", headers=h,
                       json={"note": "Reviewed in the CAB on Monday"}).json()["state"] == "closed"


def test_critical_risk_needs_two_approvals_and_a_rejection_rejects(client, org_a, admin_a):
    org_id, slug, _ = org_a
    _, eng = user(org_id, ["security-engineer"])
    _, m1 = user(org_id, ["security-manager"])
    _, lead = user(org_id, ["security-engineer"])          # a second CAB seat
    h, m1h, leadh = (auth_headers(client, e, slug) for e in (eng, m1, lead))
    r = client.put(f"{API}/policies/normal", headers=admin_a,
                   json={"approvers": [{"kind": "role", "value": "team-lead"}]})
    assert r.status_code == 422 and "change:read" in r.json()["detail"]   # cannot see changes
    assert client.put(f"{API}/policies/normal", headers=admin_a, json={
        "approvers": [{"kind": "role", "value": "security-manager"}, {"kind": "role", "value": "security-engineer"}],
        "min_approvals": 1}).status_code == 200
    assert client.put(f"{API}/policies/normal", headers=admin_a,
                      json={"approvers": [{"kind": "role", "value": "no-such-role"}]}).status_code == 422
    aid, fid = _setup(org_id)
    c = client.post(f"{API}/requests", headers=h, json=_body(fid, risk_override="critical")).json()
    client.post(f"{API}/requests/{c['id']}/submit", headers=h)
    r = client.post(f"{API}/requests/{c['id']}/decide", headers=m1h, json={"decision": "approved"})
    assert r.json()["state"] == "submitted" and r.json()["required_approvals"] == 2
    assert client.post(f"{API}/requests/{c['id']}/decide", headers=m1h,
                       json={"decision": "approved"}).status_code == 409          # decided already
    r = client.post(f"{API}/requests/{c['id']}/decide", headers=leadh, json={"decision": "approved"})
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "approved"
    c2 = client.post(f"{API}/requests", headers=h, json=_body(fid)).json()
    client.post(f"{API}/requests/{c2['id']}/submit", headers=h)
    r = client.post(f"{API}/requests/{c2['id']}/decide", headers=leadh,
                    json={"decision": "rejected", "comment": "no backout test"})
    assert r.json()["state"] == "rejected" and r.json()["ticket"]["state"] == "rejected"
    assert client.post(f"{API}/requests/{c2['id']}/submit", headers=h).json()["state"] == "submitted"


def test_unapproved_scripts_block_scheduling(client, org_a, admin_a):
    from veyrs.features.remediation_plus import service as rem

    switch(changes=True, remediation_plus=True)
    org_id, slug, _ = org_a
    author_id, _ = user(org_id, ["security-engineer"])
    reviewer_id, _ = user(org_id, ["security-engineer"])
    aid, fid = _setup(org_id)
    with SessionLocal() as s:
        script = rem.generate(s, org_id, actor_id=author_id, actor_label="a", asset_id=aid, platform="linux_apt",
                              params={"package": "openssl"})
        s.commit()
        sid = script.id
    _window(client, admin_a)                         # tenant-wide
    c = client.post(f"{API}/requests", headers=admin_a, json=_body(fid, change_type="standard",
                                                                  script_ids=[str(sid)])).json()
    client.post(f"{API}/requests/{c['id']}/submit", headers=admin_a)
    start = _next_saturday_22_zurich()
    slot = {"start": (start + dt.timedelta(minutes=10)).isoformat(), "end": (start + dt.timedelta(hours=1)).isoformat()}
    r = client.post(f"{API}/requests/{c['id']}/schedule", headers=admin_a, json=slot)
    assert r.status_code == 409 and "not approved" in r.json()["detail"]
    with SessionLocal() as s:
        set_tenant(s, org_id)
        script = s.get(rem.RemediationScript, sid)
        rem.submit(s, script, actor_id=author_id, actor_label="a")
        rem.approve(s, script, actor_id=reviewer_id, actor_label="b")
        s.commit()
    assert client.post(f"{API}/requests/{c['id']}/schedule", headers=admin_a, json=slot).json()["state"] == "scheduled"


def test_rescan_verification_job_moves_findings(org_a):
    org_id = org_a[0]
    aid, fid = _setup(org_id)
    _, f2 = _setup(org_id)
    with SessionLocal() as s:
        c = service.create(s, org_id, actor_id=None, actor_label="t", values={
            "title": "patch", "change_type": "normal", "implementation_plan": "x", "backout_plan": "y",
            "verification_plan": {"method": "rescan"}, "finding_ids": [str(fid)]})
        c.state = "implemented"
        job = AgentJob(organization_id=org_id, tool="nuclei", target="app", state="succeeded", reason="verify",
                       params={}, meta={}, priority=0, max_attempts=1)
        s.add(job)
        s.flush()
        c.state = "verifying"
        c.verification_jobs = [{"asset_id": str(aid), "job_id": str(job.id)}]
        c.verification_result = {"method": "rescan", "status": "pending"}
        # The rescan did not see the finding any more: evidence moved it to remediated.
        from veyrs.services import correlation

        correlation.observe_fix(s, s.get(Finding, fid), "import_absent")
        open_change = service.create(s, org_id, actor_id=None, actor_label="t", values={
            "title": "patch 2", "change_type": "normal", "implementation_plan": "x", "backout_plan": "y",
            "verification_plan": {"method": "rescan"}, "finding_ids": [str(f2)]})
        open_change.state = "verifying"
        open_change.verification_jobs = [{"asset_id": "x", "job_id": str(job.id)}]
        open_change.verification_result = {"method": "rescan", "status": "pending"}
        s.commit()
        cid, cid2 = c.id, open_change.id
        assert service.evaluate_verifications(s, org_id) == {"passed": 1, "failed": 1, "waiting": 0,
                                                             "inconclusive": 0}
        s.commit()
        set_tenant(s, org_id)
        assert s.get(ChangeRequest, cid).state == "verified" and s.get(Finding, fid).state == "verified"
        assert s.get(ChangeRequest, cid2).state == "failed" and s.get(Finding, f2).state == "in_progress"


def test_isolation_permissions_and_module_switch(client, org_a, org_b, admin_a, admin_b):
    org_id, slug, _ = org_a
    aid, fid = _setup(org_id)
    c = client.post(f"{API}/requests", headers=admin_a, json=_body(fid)).json()
    assert client.get(f"{API}/requests/{c['id']}", headers=admin_b).status_code == 404
    assert client.get(f"{API}/requests", headers=admin_b).json()["items"] == []
    w = _window(client, admin_a)
    assert client.delete(f"{API}/windows/{w['id']}", headers=admin_b).status_code == 404
    with SessionLocal() as s:                         # the same row the events module would show
        set_tenant(s, org_id)
        assert s.get(MaintenanceWindow, uuid.UUID(w["id"])).name == w["name"]
    _, analyst = user(org_id, ["soc-analyst"])
    h = auth_headers(client, analyst, slug)
    assert client.get(f"{API}/requests", headers=h).status_code == 403
    _, eng = user(org_id, ["security-engineer"])
    eh = auth_headers(client, eng, slug)
    assert client.get(f"{API}/requests", headers=eh).status_code == 200
    assert client.post(f"{API}/windows", headers=eh, json={"name": "x", "kind": "weekly", "weekdays": [1],
                                                          "start_time": "01:00", "duration_minutes": 30}).status_code == 403
    assert client.post(f"{API}/requests", headers=admin_a,
                       json=_body(fid, asset_ids=[str(uuid.uuid4())])).status_code == 422
    switch(changes=False)
    r = client.get(f"{API}/requests", headers=admin_a)
    assert r.status_code == 404 and r.json()["detail"] == "module_disabled"
    with SessionLocal() as s:
        set_tenant(s, org_id)
        assert s.execute(select(Ticket).where(Ticket.organization_id == org_id,
                                              Ticket.ticket_type == "change")).scalars().all() == []
