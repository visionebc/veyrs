"""0.71.0: several emails per team, responsibles (lead) with extra addresses,
and team notifications that reach them."""
from __future__ import annotations

import uuid

from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Notification, User
from veyrs.models.tenancy import Team
from veyrs.services import notifications
from veyrs.services.team_import import Candidate, apply

API = "/api/v1"


def _team(client, headers, **body):
    r = client.post(f"{API}/teams", headers=headers,
                    json={"name": "Network Security", "slug": f"netsec-{uuid.uuid4().hex[:6]}", **body})
    assert r.status_code == 201, r.text
    return r.json()


def test_a_team_keeps_several_emails_and_the_first_is_its_email(client, admin_a):
    t = _team(client, admin_a, emails=["soc@example.com", "noc@example.com", "soc@example.com"])
    assert t["emails"] == ["soc@example.com", "noc@example.com"]
    assert t["email"] == "soc@example.com"
    r = client.patch(f"{API}/teams/{t['id']}", headers=admin_a, json={"email": "ir@example.com"})
    assert r.json()["emails"] == ["ir@example.com", "noc@example.com"]
    r = client.patch(f"{API}/teams/{t['id']}", headers=admin_a, json={"emails": []})
    assert r.json()["emails"] == [] and r.json()["email"] is None
    assert client.post(f"{API}/teams", headers=admin_a, json={
        "name": "Bad", "slug": "bad-mail", "emails": ["not-an-address"]}).status_code == 422


def test_an_old_team_with_only_email_still_lists_it(client, admin_a, org_a):
    org_id = org_a[0]
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.add(Team(organization_id=org_id, name="Legacy", slug="legacy", email="old@example.com",
                   escalation_chain={}))
        s.commit()
    items = client.get(f"{API}/teams", headers=admin_a).json()["items"]
    assert next(x for x in items if x["slug"] == "legacy")["emails"] == ["old@example.com"]


def test_a_member_becomes_a_responsible_with_extra_addresses(client, admin_a, org_a):
    org_id, _, admin_email = org_a
    t = _team(client, admin_a)
    with SessionLocal() as s:
        set_tenant(s, org_id)
        uid = s.execute(select(User.id).where(User.email == admin_email)).scalar_one()
    assert client.post(f"{API}/teams/{t['id']}/members/{uid}", headers=admin_a).status_code == 204
    r = client.patch(f"{API}/teams/{t['id']}/members/{uid}", headers=admin_a,
                     json={"role_in_team": "lead", "emails": ["me@example.com", "pager@example.com"]})
    assert r.status_code == 200, r.text
    assert r.json()["role_in_team"] == "lead"
    members = client.get(f"{API}/teams/{t['id']}/members", headers=admin_a).json()
    assert members == [r.json()]
    row = next(x for x in client.get(f"{API}/teams", headers=admin_a).json()["items"] if x["id"] == t["id"])
    assert row["leads"] == [admin_email]
    assert client.patch(f"{API}/teams/{t['id']}/members/{uid}", headers=admin_a,
                        json={"role_in_team": "boss"}).status_code == 422
    assert client.patch(f"{API}/teams/{t['id']}/members/{uuid.uuid4()}", headers=admin_a,
                        json={"role_in_team": "lead"}).status_code == 404


def test_team_notifications_reach_team_and_member_addresses_once(client, admin_a, org_a):
    org_id, _, admin_email = org_a
    t = _team(client, admin_a, emails=["soc@example.com"])
    with SessionLocal() as s:
        set_tenant(s, org_id)
        uid = s.execute(select(User.id).where(User.email == admin_email)).scalar_one()
    client.post(f"{API}/teams/{t['id']}/members/{uid}", headers=admin_a)
    client.patch(f"{API}/teams/{t['id']}/members/{uid}", headers=admin_a,
                 json={"emails": ["pager@example.com", admin_email.upper()]})
    with SessionLocal() as s:
        set_tenant(s, org_id)
        rows = notifications.queue(s, org_id, "sla.breached", {}, team_id=uuid.UUID(t["id"]))
        to = sorted(r.recipient_address for r in rows if r.channel == "email")
        assert to == sorted([admin_email, "soc@example.com", "pager@example.com"])
        in_app = notifications.queue(s, org_id, "sla.breached", {}, team_id=uuid.UUID(t["id"]),
                                     channels=("in_app",))
        assert all(r.channel == "in_app" for r in in_app)
        s.rollback()
    assert Notification  # imported for the model registry


def test_an_import_keeps_the_addresses_added_in_veyrs(org_a):
    org_id = org_a[0]
    with SessionLocal() as s:
        set_tenant(s, org_id)
        team = Team(organization_id=org_id, name="Ops", slug="ops", escalation_chain={})
        team.set_emails(["first@example.com", "added@example.com"])
        s.add(team)
        s.flush()
        apply(s, org_id, [Candidate(slug="ops", name="Ops", email="nb@example.com")],
              provider="netbox", update_existing=True)
        assert team.all_emails == ["nb@example.com", "added@example.com"]
        apply(s, org_id, [Candidate(slug="new-one", name="New one", email="x@example.com")],
              provider="netbox")
        new = s.execute(select(Team).where(Team.organization_id == org_id, Team.slug == "new-one")).scalar_one()
        assert new.emails == ["x@example.com"] and new.email == "x@example.com"
        s.rollback()


def test_the_console_picks_records_into_an_id_filter_and_edits_team_people():
    from pathlib import Path
    js = (Path(__file__).resolve().parents[1] / "frontend/console/app.js").read_text()
    assert 'name="nbx-sel"' in js and "ids.map(i => `id=${i}`)" in js
    assert "/members/${uid}`, want)" in js and "data-lead" in js
