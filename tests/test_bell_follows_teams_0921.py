"""0.92.1: the bell (in-app) follows teams; email does not change."""
from __future__ import annotations

import uuid

from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Notification, Role, Team, TeamMember, User, UserRole
from veyrs.services import notifications


def _setup(org_id):
    """admin (org-admin, team A), member (read-only, team B), loner (read-only, no team)."""
    with SessionLocal() as s:
        set_tenant(s, org_id)
        admin = s.execute(select(User).where(User.organization_id == org_id)).scalars().first()
        ro = s.execute(select(Role).where(Role.slug == "read-only",
                                          Role.organization_id.is_(None))).scalar_one()
        a = Team(organization_id=org_id, name="A", slug=f"a-{uuid.uuid4().hex[:6]}", escalation_chain={})
        b = Team(organization_id=org_id, name="B", slug=f"b-{uuid.uuid4().hex[:6]}", escalation_chain={})
        member = User(organization_id=org_id, email=f"m-{uuid.uuid4().hex[:6]}@example.com", full_name="M")
        loner = User(organization_id=org_id, email=f"l-{uuid.uuid4().hex[:6]}@example.com", full_name="L")
        s.add_all([a, b, member, loner])
        s.flush()
        s.add_all([TeamMember(organization_id=org_id, team_id=a.id, user_id=admin.id),
                   TeamMember(organization_id=org_id, team_id=b.id, user_id=member.id),
                   UserRole(organization_id=org_id, user_id=member.id, role_id=ro.id),
                   UserRole(organization_id=org_id, user_id=loner.id, role_id=ro.id)])
        s.commit()
        return admin.id, member.id, loner.id, a.id, b.id


def _bell(s, org_id, event):
    return {r.recipient_user_id for r in s.execute(select(Notification).where(
        Notification.organization_id == org_id, Notification.event == event,
        Notification.channel == "in_app")).scalars()}


def test_team_notice_reaches_its_team_and_teamless_people_only(org_a):
    org_id = org_a[0]
    admin, member, loner, team_a, team_b = _setup(org_id)
    with SessionLocal() as s:
        set_tenant(s, org_id)
        users = s.execute(select(User).where(User.id.in_([admin, member]))).scalars().all()
        # addressed to both, about team B's work: the admin is in A, so no bell copy
        notifications.queue(s, org_id, "sla.breached", {}, users=users, team_id=team_b)
        assert _bell(s, org_id, "sla.breached") == {member, loner}
        # email is unaffected: the admin is still mailed
        mails = {r.recipient_user_id for r in s.execute(select(Notification).where(
            Notification.event == "sla.breached", Notification.channel == "email")).scalars()}
        assert admin in mails
        # a second queue of the same event (workflow + sweep) gives the loner one copy
        notifications.queue(s, org_id, "sla.breached", {}, team_id=team_b)
        n = s.execute(select(Notification).where(
            Notification.event == "sla.breached", Notification.channel == "in_app",
            Notification.recipient_user_id == loner)).scalars().all()
        assert len(n) == 1


def test_teamless_notice_reaches_only_who_it_was_addressed_to(org_a):
    org_id = org_a[0]
    admin, member, loner, _, _ = _setup(org_id)
    with SessionLocal() as s:
        set_tenant(s, org_id)
        users = s.execute(select(User).where(User.id.in_([admin, member]))).scalars().all()
        notifications.queue(s, org_id, "ticket.mentioned", {}, users=users)
        assert _bell(s, org_id, "ticket.mentioned") == {admin, member}
