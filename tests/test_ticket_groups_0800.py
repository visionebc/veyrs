"""0.80.0 - grouped remediation tickets, automatic closure, no cap, editable comments.

* A finding's remediation ticket is a sub-ticket of one parent per
  (vulnerability, team). The finding closing closes its sub-ticket with the
  reason; the last sub-ticket closing resolves the parent.
* The auto-ticket cap is gone.
* Comments can be edited/deleted; who may touch someone else's is the tenant's
  `ticket_comments` setting, and the old text stays in the ticket history.
"""
from __future__ import annotations

import uuid

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, Finding, Team, Ticket, TicketComment, TicketEvent, Vulnerability
from veyrs.services import autoticket, correlation, ticketing


def _estate(session, org_id, n=2):
    tag = uuid.uuid4().hex[:6]
    team = Team(organization_id=org_id, name=f"team-{tag}", slug=f"team-{tag}")
    vuln = Vulnerability(organization_id=org_id, internal_ref=f"vuln-{tag}",
                         title=f"vuln-{tag}", severity="high")
    session.add_all([team, vuln])
    session.flush()
    findings = []
    for i, risk in enumerate((95.0, 40.0, 60.0)[:n]):
        asset = Asset(organization_id=org_id, name=f"host-{tag}-{i}", asset_type="server",
                      team_id=team.id)
        session.add(asset)
        session.flush()
        finding = Finding(organization_id=org_id, vulnerability_id=vuln.id, asset_id=asset.id,
                          dedupe_key=uuid.uuid4().hex, title=f"vuln-{tag}", severity="high",
                          state="assigned", risk_score=risk, assigned_team_id=team.id)
        session.add(finding)
        findings.append(finding)
    session.flush()
    return team, vuln, findings


def _events(session, ticket):
    return [e.event for e in session.query(TicketEvent).filter_by(ticket_id=ticket.id)]


def test_findings_of_one_vulnerability_share_a_parent_and_close_it(org_a):
    org_id, _, _ = org_a
    with SessionLocal() as session:
        set_tenant(session, org_id)
        team, vuln, (f1, f2) = _estate(session, org_id)
        t1, _ = ticketing.ticket_for_finding(session, f1)
        t2, _ = ticketing.ticket_for_finding(session, f2)
        assert t1.parent_id and t1.parent_id == t2.parent_id
        parent = session.get(Ticket, t1.parent_id)
        assert ticketing.is_group(parent) and parent.finding_id is None
        assert parent.assigned_team_id == team.id
        assert parent.title.endswith("on 2 assets") and parent.priority == "critical"

        # The scan says f1 is fixed: its sub-ticket resolves with the reason.
        assert correlation.observe_fix(session, f1, "no_longer_applicable", details={
            "reason": "the installed version is no longer in the CVE's vulnerable range",
            "installed_version": "7.4.13"})
        assert t1.state == "resolved" and "installed version now 7.4.13" in t1.resolution
        assert "closed_by_finding" in _events(session, t1)
        assert parent.state == "open"

        # A person calls f2 a false positive: cancelled, and the parent resolves.
        correlation.advance(session, f2, "false_positive", note="not reachable")
        assert t2.state == "cancelled"
        assert parent.state == "resolved"
        assert "1 resolved, 1 cancelled" in parent.resolution
        assert "subtickets_all_closed" in _events(session, parent)
        session.rollback()


def test_resolving_the_parent_resolves_its_subtickets_and_their_findings(org_a):
    org_id, _, _ = org_a
    with SessionLocal() as session:
        set_tenant(session, org_id)
        _, _, (f1, f2) = _estate(session, org_id)
        t1, _ = ticketing.ticket_for_finding(session, f1)
        t2, _ = ticketing.ticket_for_finding(session, f2)
        parent = session.get(Ticket, t1.parent_id)
        ticketing.transition_ticket(session, t2, "on_hold")
        ticketing.transition_ticket(session, parent, "resolved", resolution="patched")
        assert (t1.state, t2.state) == ("resolved", "resolved")
        assert f1.state == "remediated" and f2.state == "remediated"
        # A sub-ticket reopened reopens its resolved parent.
        ticketing.transition_ticket(session, t1, "in_progress")
        assert parent.state == "in_progress"
        session.rollback()


def test_auto_ticketing_has_no_cap(org_a):
    org_id, _, _ = org_a
    with SessionLocal() as session:
        set_tenant(session, org_id)
        org_settings = autoticket.set_policy(
            session, org_id, {"enabled": True, "min_risk_score": 0, "severities": [],
                              "require_owner": False, "max_per_run": 1})
        assert "max_per_run" not in org_settings
        _, _, findings = _estate(session, org_id, n=3)
        made = [autoticket.consider(session, f) for f in findings]
        assert all(made)
        session.rollback()


def test_comment_policy_decides_who_edits_someone_elses_comment(client, org_a, admin_a):
    org_id, _, _ = org_a
    with SessionLocal() as session:
        set_tenant(session, org_id)
        ticket = ticketing.create_ticket(session, org_id, ticket_type="incident", title="t")
        other = ticketing.add_comment(session, ticket, "someone else wrote this",
                                      author_label="bob@example.test")
        session.commit()
        tid, cid = ticket.id, other.id

    mine = client.post(f"/api/v1/tickets/{tid}/comments", json={"body": "mine"},
                       headers=admin_a).json()["id"]
    assert client.patch(f"/api/v1/tickets/{tid}/comments/{mine}", json={"body": "mine, fixed"},
                        headers=admin_a).status_code == 200

    assert client.put("/api/v1/tickets/comment-policy", json={"edit_others": "own"},
                      headers=admin_a).status_code == 200
    assert client.patch(f"/api/v1/tickets/{tid}/comments/{cid}", json={"body": "x"},
                        headers=admin_a).status_code == 403
    assert client.put("/api/v1/tickets/comment-policy", json={"edit_others": "nobody"},
                      headers=admin_a).status_code == 422
    assert client.put("/api/v1/tickets/comment-policy", json={"edit_others": "everyone"},
                      headers=admin_a).status_code == 200
    assert client.patch(f"/api/v1/tickets/{tid}/comments/{cid}", json={"body": "edited"},
                        headers=admin_a).status_code == 200
    assert client.delete(f"/api/v1/tickets/{tid}/comments/{cid}",
                         headers=admin_a).status_code == 204

    detail = client.get(f"/api/v1/tickets/{tid}", headers=admin_a).json()
    by_id = {c["id"]: c for c in detail["comments"]}
    assert by_id[mine]["body"] == "mine, fixed" and by_id[mine]["edited_at"]
    assert by_id[str(cid)]["deleted"] and by_id[str(cid)]["body"] == ""
    edits = [e for e in detail["events"] if e["event"] == "comment_edited"]
    assert {e["details"]["before"] for e in edits} == {"mine", "someone else wrote this"}
    gone = [e for e in detail["events"] if e["event"] == "comment_deleted"]
    assert gone[0]["details"]["body"] == "edited"
    client.put("/api/v1/tickets/comment-policy", json={"edit_others": "own"}, headers=admin_a)
