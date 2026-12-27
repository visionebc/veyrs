"""0.92: request bodies that reached the database unvalidated (500s, rows that
never work) and decisions that left no audit trail."""
from __future__ import annotations

import uuid

import pytest

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, ControlRiskLink, Finding, Vulnerability


def _finding(org_id, state: str = "new") -> str:
    with SessionLocal() as session:
        set_tenant(session, org_id)
        asset = Asset(organization_id=org_id, name=f"host-{uuid.uuid4().hex[:8]}")
        vuln = Vulnerability(organization_id=org_id, title="fixture vulnerability",
                             internal_ref=f"fixture-{uuid.uuid4().hex[:12]}")
        session.add_all([asset, vuln])
        session.flush()
        finding = Finding(organization_id=org_id, asset_id=asset.id, vulnerability_id=vuln.id,
                          state=state, dedupe_key=uuid.uuid4().hex, title="fixture finding")
        session.add(finding)
        session.commit()
        return str(finding.id)


def _audit(client, headers, action: str) -> list[dict]:
    r = client.get("/api/v1/audit", headers=headers, params={"action": action, "limit": 50})
    assert r.status_code == 200, r.text
    return r.json()["items"]


# --- Romansh was withdrawn in 0.48.0 ---------------------------------------------
def test_organization_and_user_locale_refuse_romansh(client, admin_a):
    assert client.patch("/api/v1/organization", headers=admin_a,
                        json={"default_locale": "rm"}).status_code == 422
    assert client.patch("/api/v1/organization", headers=admin_a,
                        json={"default_locale": "it"}).status_code == 200
    tag = uuid.uuid4().hex[:6]
    assert client.post("/api/v1/users", headers=admin_a, json={
        "email": f"rm-{tag}@example.com", "full_name": "Rumantsch Person",
        "password": "a-long-enough-password", "locale": "rm"}).status_code == 422


# --- reject writes an audit record -------------------------------------------------
def test_rejecting_a_risk_acceptance_is_audited(client, admin_a, org_a):
    finding_id = _finding(org_a[0], state="triaged")
    made = client.post("/api/v1/engagements/risk-acceptances", headers=admin_a, json={
        "name": f"Reject me {uuid.uuid4().hex[:6]}", "reason": "Compensating control in place.",
        "finding_ids": [finding_id]})
    assert made.status_code == 201, made.text
    acceptance_id = made.json()["id"]
    r = client.post(f"/api/v1/engagements/risk-acceptances/{acceptance_id}/reject",
                    headers=admin_a, json={"note": "not convincing"})
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "rejected"
    rows = [a for a in _audit(client, admin_a, "risk_acceptance.reject")
            if a["object_id"] == acceptance_id]
    assert len(rows) == 1


# --- compliance link: object_id is a UUID ---------------------------------------------
@pytest.fixture()
def seeded():
    from veyrs.services import compliance

    with SessionLocal() as session:
        compliance.seed_frameworks(session)
        session.commit()


def _control_id(client, headers) -> str:
    frameworks = client.get("/api/v1/compliance/frameworks", headers=headers).json()
    fw = next(f for f in frameworks if f["slug"] == "cis-controls")
    return client.get(f"/api/v1/compliance/frameworks/{fw['id']}/controls",
                      headers=headers).json()[0]["id"]


def test_a_non_uuid_link_is_422_and_an_old_one_does_not_break_the_chain(client, admin_a, org_a,
                                                                          seeded):
    control_id = _control_id(client, admin_a)
    r = client.post(f"/api/v1/compliance/controls/{control_id}/links", headers=admin_a,
                    json={"object_type": "asset", "object_id": "web-01"})
    assert r.status_code == 422, r.text
    # A row stored before the route validated it must not turn the chain into a 500.
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        session.add(ControlRiskLink(organization_id=org_a[0], control_id=uuid.UUID(control_id),
                                    object_type="finding", object_id="not-a-uuid"))
        session.commit()
    chain = client.get(f"/api/v1/compliance/controls/{control_id}/chain", headers=admin_a)
    assert chain.status_code == 200, chain.text


# --- workflow trigger ------------------------------------------------------------
def test_a_workflow_with_an_unknown_trigger_is_refused(client, admin_a):
    body = {"slug": f"wf-{uuid.uuid4().hex[:6]}", "name": "never runs", "trigger": "manual",
            "steps": [{"action": "notify", "config": {}}]}
    assert client.post("/api/v1/workflows", headers=admin_a, json=body).status_code == 422
    body["trigger"] = "ticket.created"
    made = client.post("/api/v1/workflows", headers=admin_a, json=body)
    assert made.status_code == 201, made.text
    body["trigger"] = "finding.whatever"
    assert client.patch(f"/api/v1/workflows/{made.json()['id']}", headers=admin_a,
                        json=body).status_code == 422


# --- asset update -----------------------------------------------------------------
def _asset(client, headers) -> str:
    r = client.post("/api/v1/assets", headers=headers,
                    json={"name": f"upd-{uuid.uuid4().hex[:8]}"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


@pytest.mark.parametrize("body", [
    {"criticality": "extreme"}, {"exposure": "everywhere"}, {"environment": "moon"},
    {"data_classification": "secretish"}, {"asset_type": "toaster"},
    {"name": None}, {"criticality": None}, {"tags": None}, {"is_active": None},
])
def test_asset_update_validates_like_create(client, admin_a, body):
    asset_id = _asset(client, admin_a)
    r = client.patch(f"/api/v1/assets/{asset_id}", headers=admin_a, json=body)
    assert r.status_code == 422, f"{body} -> {r.status_code} {r.text[:200]}"


def test_asset_update_still_accepts_valid_values_and_clears(client, admin_a):
    asset_id = _asset(client, admin_a)
    r = client.patch(f"/api/v1/assets/{asset_id}", headers=admin_a,
                     json={"criticality": "high", "exposure": "internet", "location": None,
                           "owner_id": None})
    assert r.status_code == 200, r.text
    assert r.json()["criticality"] == "high" and r.json()["exposure"] == "internet"


# --- ticket create ----------------------------------------------------------------
@pytest.mark.parametrize("body", [
    {"ticket_type": "x" * 40}, {"ticket_type": "vulnerability_remediation"},
    {"priority": "p" * 25}, {"priority": "urgent"},
])
def test_ticket_create_refuses_unknown_type_and_priority(client, admin_a, body):
    r = client.post("/api/v1/tickets", headers=admin_a, json={"title": "probe", **body})
    assert r.status_code == 422, f"{body} -> {r.status_code} {r.text[:200]}"


def test_ticket_create_returns_the_derived_fields(client, admin_a):
    r = client.post("/api/v1/tickets", headers=admin_a,
                    json={"title": "derived fields", "ticket_type": "incident", "priority": "high"})
    assert r.status_code == 201, r.text
    made = r.json()
    listed = client.get(f"/api/v1/tickets/{made['id']}", headers=admin_a).json()
    assert made["allowed_transitions"], "a new ticket always has somewhere to go"
    assert made["allowed_transitions"] == listed["allowed_transitions"]
    assert made["is_group"] is False and made["children_total"] == 0
    moved = client.post(f"/api/v1/tickets/{made['id']}/transition", headers=admin_a,
                        json={"state": made["allowed_transitions"][0], "note": "go"})
    assert moved.status_code == 200, moved.text
    assert moved.json()["allowed_transitions"] == client.get(
        f"/api/v1/tickets/{made['id']}", headers=admin_a).json()["allowed_transitions"]


# --- ticket.created from automatic ticketing ---------------------------------------
def test_auto_ticketing_fires_ticket_created_and_workflow_tickets_do_not(client, admin_a, org_a):
    from sqlalchemy import select

    from veyrs.models import WorkflowRun
    from veyrs.services import autoticket, workflow

    org_id = org_a[0]
    made = client.post("/api/v1/workflows", headers=admin_a, json={
        "slug": f"on-ticket-{uuid.uuid4().hex[:6]}", "name": "on ticket", "trigger": "ticket.created",
        # opens a further (non-remediation) ticket: a loop if workflow tickets fired it
        "steps": [{"action": "create_ticket", "config": {"ticket_type": "incident"}}],
        "stop_on_error": False})
    assert made.status_code == 201, made.text
    definition_id = uuid.UUID(made.json()["id"])
    finding_id = _finding(org_id)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        finding = session.get(Finding, uuid.UUID(finding_id))
        finding.risk_score = 50.0
        ticket = autoticket.consider(session, finding, policy={
            "enabled": True, "min_risk_score": 0, "require_owner": False})
        assert ticket is not None
        session.commit()
        runs = session.execute(select(WorkflowRun).where(
            WorkflowRun.definition_id == definition_id)).scalars().all()
        assert len(runs) == 1, "auto-ticketing must fire ticket.created exactly once"
        assert workflow.TRIGGER_HELP["ticket.created"].startswith(
            "A ticket is opened by a person or by auto-ticketing")


# --- single-finding acceptance expiry in the hourly tick ---------------------------------
def test_tick_expires_a_single_finding_acceptance_on_its_until_date(client, admin_a, org_a):
    import datetime as dt

    from veyrs.models import FindingEvent, Organization
    from veyrs.services import tick

    org_id = org_a[0]
    today = dt.date.today()
    due, later = _finding(org_id, "triaged"), _finding(org_id, "triaged")
    for fid, until in ((due, today), (later, today + dt.timedelta(days=30))):
        r = client.post(f"/api/v1/findings/{fid}/accept-risk", headers=admin_a,
                        params={"reason": "Compensating control: segmented.", "until": until.isoformat()})
        assert r.status_code == 200, r.text

    with SessionLocal() as session:
        set_tenant(session, org_id)
        message = tick._step_expire(session, session.get(Organization, org_id))
        session.commit()
        assert "findings_expired': 1" in message
        ended = session.get(Finding, uuid.UUID(due))
        assert ended.state == "triaged" and ended.accepted_until is None
        assert ended.accepted_reason is None
        kept = session.get(Finding, uuid.UUID(later))
        assert kept.state == "accepted_risk" and kept.accepted_until is not None
        from sqlalchemy import select
        events = session.execute(select(FindingEvent).where(
            FindingEvent.finding_id == ended.id, FindingEvent.to_state == "triaged")).scalars().all()
        assert events and events[-1].details.get("via") == "accept_risk_expiry"

    assert [a for a in _audit(client, admin_a, "finding.accept_risk_expired") if a["object_id"] == due]
    # idempotent: a second tick has nothing left to do
    with SessionLocal() as session:
        set_tenant(session, org_id)
        assert "findings_expired': 0" in tick._step_expire(session, session.get(Organization, org_id))
        session.rollback()


def test_formal_acceptance_keeps_its_own_expiry_rule(client, admin_a, org_a):
    """A finding covered by an active formal acceptance is not ended by its copied date."""
    import datetime as dt

    from veyrs.services import engagements

    org_id = org_a[0]
    fid = _finding(org_id, "triaged")
    with SessionLocal() as session:
        set_tenant(session, org_id)
        from veyrs.models import RiskAcceptance, RiskAcceptanceFinding
        acc = RiskAcceptance(organization_id=org_id, name="formal", reason="a formal reason here",
                             state="active", expires_on=dt.date.today() + dt.timedelta(days=5))
        session.add(acc)
        session.flush()
        session.add(RiskAcceptanceFinding(organization_id=org_id, acceptance_id=acc.id,
                                          finding_id=uuid.UUID(fid), previous_state="triaged"))
        f = session.get(Finding, uuid.UUID(fid))
        f.state, f.accepted_until = "accepted_risk", dt.date.today()
        session.commit()
        assert engagements.expire_finding_acceptances(session, org_id) == {"findings_expired": 0}
        session.rollback()


# --- notification links ---------------------------------------------------------------
def test_notification_links_are_console_addresses(monkeypatch, org_a):
    import inspect

    from veyrs.config import settings
    from veyrs.services import sla, ticketing, workflow

    org_id = org_a[0]
    fid = _finding(org_id)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        ctx = workflow.WorkflowContext(org_id, trigger="sla.breached",
                                       finding=session.get(Finding, uuid.UUID(fid)))
        monkeypatch.setattr(settings, "public_base_url", "https://veyrs.example.com/")
        assert ctx.as_template(session)["link"] == f"https://veyrs.example.com/#/findings/{fid}"
        monkeypatch.setattr(settings, "public_base_url", "")
        assert ctx.as_template(session)["link"] == f"/#/findings/{fid}"
    # every SLA, escalation, workflow and mention link goes through the one helper
    for module in (sla, ticketing, workflow):
        assert '"link": f"/' not in inspect.getsource(module), module.__name__
