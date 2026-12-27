"""0.101.0 -- organizations from the console, and one person in several.

The parts that must not break: a linked account is never a way in by itself, a
person sees one organization at a time, nobody outside the home organization
can link or enter, and each organization's audit trail holds what was done to it.
"""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from tests.conftest import ADMIN_PASSWORD, _flush_rate_limits, auth_headers, login
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Organization, Role, User, UserRole
from veyrs.models.audit import AuditLog, AuthEvent
from veyrs.security import lockout, mfa, platform
from veyrs.security.auth import hash_password
from veyrs.services import mfa_policy

API = "/api/v1/admin/organizations"


def _bearer(tokens: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens['access_token']}"}


@pytest.fixture()
def home(org_a, monkeypatch):
    monkeypatch.setattr(platform, "home_organization_id", lambda: org_a[0])
    return org_a


def _person(org_id, slug, *, role="read-only", username=None) -> tuple[uuid.UUID, str]:
    email = f"op-{uuid.uuid4().hex[:8]}@{slug}.test"
    with SessionLocal() as s:
        set_tenant(s, org_id)
        user = User(organization_id=org_id, email=email, username=username, full_name="Olga Operator",
                    password_hash=hash_password(ADMIN_PASSWORD))
        s.add(user)
        s.flush()
        r = s.execute(select(Role).where(Role.slug == role, Role.organization_id.is_(None))).scalar_one()
        s.add(UserRole(organization_id=org_id, user_id=user.id, role_id=r.id))
        s.commit()
        return user.id, email


def _role_slug() -> str:
    """Any built-in role below administrator."""
    with SessionLocal() as s:
        return s.execute(select(Role.slug).where(
            Role.organization_id.is_(None), Role.slug.not_in(("org-admin", "platform-admin")))
            .order_by(Role.slug)).scalars().first()


def _link(client, headers, org_id, user_id, roles=("org-admin",), **extra):
    return client.post(f"{API}/{org_id}/members", headers=headers,
                       json={"user_id": str(user_id), "role_slugs": list(roles), **extra})


def _actions(org_id) -> list[str]:
    with SessionLocal() as s:
        set_tenant(s, org_id)
        return list(s.execute(select(AuditLog.action).where(AuditLog.organization_id == org_id)).scalars())


@pytest.fixture()
def olga(client, home, org_b, admin_a):
    """An operator of home, administrator of org_b as well."""
    user_id, email = _person(home[0], home[1], role=_role_slug())
    r = _link(client, admin_a, org_b[0], user_id)
    assert r.status_code == 201, r.text
    return {"id": user_id, "email": email, "linked_id": r.json()["members"][0]["id"]}


def _switch(client, tokens, org_id, **extra):
    return client.post("/api/v1/auth/switch", headers=_bearer(tokens),
                       json={"organization_id": str(org_id), "refresh_token": tokens["refresh_token"],
                             **extra})


# --- organizations ---------------------------------------------------------


def test_only_the_home_organization_manages_organizations(client, home, org_b, admin_b):
    for method, path in (("get", API), ("get", f"{API}/{home[0]}"), ("post", f"{API}/{home[0]}/suspend")):
        assert getattr(client, method)(path, headers=admin_b).status_code == 403


def test_create_seeds_policies_and_audits_both_sides(client, home, admin_a):
    slug = f"acme-{uuid.uuid4().hex[:8]}"
    r = client.post(API, headers=admin_a, json={"name": "Acme", "slug": slug, "administrator": {
        "email": f"boss@{slug}.example.com", "full_name": "Acme Boss", "password": ADMIN_PASSWORD}})
    assert r.status_code == 201, r.text
    org_id = uuid.UUID(r.json()["id"])
    assert (r.json()["users"], r.json()["linked_users"]) == (1, 0)
    assert {"organization.created", "user.create"} <= set(_actions(org_id))
    assert "platform.organization.created" in _actions(home[0])
    # A password somebody else chose only opens the change-password screen.
    first = login(client, f"boss@{slug}.example.com", slug)
    assert client.get("/api/v1/findings", headers=_bearer(first)).status_code in (401, 403)
    from veyrs.models import SlaPolicy
    with SessionLocal() as s:
        set_tenant(s, org_id)
        assert s.execute(select(SlaPolicy.id)).first() is not None
    again = client.post(API, headers=admin_a, json={"name": "Acme", "slug": slug, "administrator": {
        "email": "x@acme.example.com", "full_name": "Acme Boss", "password": ADMIN_PASSWORD}})
    assert again.status_code == 409


def test_a_refused_first_administrator_leaves_no_organization(client, home, admin_a):
    slug = f"weak-{uuid.uuid4().hex[:8]}"
    r = client.post(API, headers=admin_a, json={"name": "Weak", "slug": slug, "administrator": {
        "email": "a@weak.example.com", "full_name": "Weak Boss", "password": "short"}})
    assert r.status_code == 422
    with SessionLocal() as s:
        assert s.execute(select(Organization).where(Organization.slug == slug)).first() is None


def test_suspend_closes_every_way_in_and_reactivate_does_not_revive_sessions(client, home, org_b, admin_a):
    tokens = login(client, org_b[2], org_b[1])
    r = client.post(f"{API}/{org_b[0]}/suspend", headers=admin_a)
    assert r.status_code == 200 and r.json()["is_active"] is False
    assert client.get("/api/v1/me", headers=_bearer(tokens)).status_code in (401, 404)
    assert client.get("/api/v1/auth/me", headers=_bearer(tokens)).status_code == 401
    bad = client.post("/api/v1/auth/login", json={
        "email": org_b[2], "password": ADMIN_PASSWORD, "organization": org_b[1]})
    assert bad.status_code == 401
    assert client.post(f"{API}/{org_b[0]}/reactivate", headers=admin_a).json()["is_active"] is True
    assert client.get("/api/v1/auth/me", headers=_bearer(tokens)).status_code == 401
    assert client.post("/api/v1/auth/refresh",
                       json={"refresh_token": tokens["refresh_token"]}).status_code == 401
    login(client, org_b[2], org_b[1])
    assert {"organization.suspended", "organization.reactivated"} <= set(_actions(org_b[0]))
    assert client.post(f"{API}/{home[0]}/suspend", headers=admin_a).status_code == 409


# --- one person, several organizations --------------------------------------


def test_switching_shows_one_organization_at_a_time(client, home, org_b, olga):
    tokens = login(client, olga["email"], home[1])
    me = client.get("/api/v1/auth/me", headers=_bearer(tokens)).json()
    assert [o["slug"] for o in me["organizations"]] == [home[1], org_b[1]] and me["linked"] is False
    assert client.get("/api/v1/users", headers=_bearer(tokens)).status_code == 403   # no role for it here

    r = _switch(client, tokens, org_b[0])
    assert r.status_code == 200, r.text
    there = r.json()
    me = client.get("/api/v1/auth/me", headers=_bearer(there)).json()
    assert me["linked"] is True and me["organization_id"] == str(org_b[0])
    users = client.get("/api/v1/users", headers=_bearer(there)).json()["items"]      # administrator here
    assert {u["email"] for u in users} == {org_b[2], olga["email"]}
    assert [u["linked"] for u in users if u["email"] == olga["email"]] == [True]
    # The refresh token used is spent; the new session renews inside org_b.
    assert client.post("/api/v1/auth/refresh",
                       json={"refresh_token": there["refresh_token"]}).status_code == 200
    with SessionLocal() as s:
        for org_id, reason in ((home[0], "switched_out"), (org_b[0], "switched_in")):
            set_tenant(s, org_id)
            assert s.execute(select(AuthEvent.id).where(
                AuthEvent.event == "switch", AuthEvent.reason == reason,
                AuthEvent.organization_id == org_id)).first() is not None


def test_signing_in_with_the_other_organization_uses_the_main_password(client, home, org_b, olga):
    there = login(client, olga["email"], org_b[1])
    me = client.get("/api/v1/auth/me", headers=_bearer(there)).json()
    assert me["organization_id"] == str(org_b[0]) and me["linked"] is True
    _flush_rate_limits()
    assert client.post("/api/v1/auth/login", json={
        "email": olga["email"], "password": "wrong-Password-1!", "organization": org_b[1]}).status_code == 401
    # Without an organization the address is not ambiguous: the main account.
    _flush_rate_limits()
    r = client.post("/api/v1/auth/login", json={"email": olga["email"], "password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    assert client.get("/api/v1/auth/me", headers=_bearer(r.json())).json()["organization_id"] == str(home[0])


def test_nobody_enters_an_organization_they_were_not_given(client, home, org_b, olga):
    user_id, email = _person(home[0], home[1], role=_role_slug())
    tokens = login(client, email, home[1])
    assert _switch(client, tokens, org_b[0]).status_code == 404
    # Nor with somebody else's refresh token.
    other = login(client, olga["email"], home[1])
    r = client.post("/api/v1/auth/switch", headers=_bearer(tokens), json={
        "organization_id": str(org_b[0]), "refresh_token": other["refresh_token"]})
    assert r.status_code == 401


def test_a_linked_account_has_no_credential_to_set(client, home, org_b, admin_b, olga):
    """org_b's administrator must not be able to make a way into the platform."""
    path = f"/api/v1/users/{olga['linked_id']}"
    assert client.post(f"{path}/password", headers=admin_b,
                       json={"password": "Another-Passw0rd!42"}).status_code == 409
    assert client.patch(path, headers=admin_b, json={"email": "taken-over@acme.example.com"}).status_code == 409
    assert client.post(f"{path}/require-password-change", headers=admin_b).status_code == 409
    there = login(client, olga["email"], org_b[1])
    assert client.post("/api/v1/auth/password", headers=_bearer(there), json={
        "current_password": ADMIN_PASSWORD, "new_password": "Another-Passw0rd!42"}).status_code == 409
    assert client.post("/api/v1/auth/mfa/enroll", headers=_bearer(there),
                       json={"password": ADMIN_PASSWORD}).status_code == 409


def test_each_organization_closes_its_own_door_and_the_main_account_closes_all(
        client, home, org_b, admin_a, admin_b, olga):
    here, there = login(client, olga["email"], home[1]), login(client, olga["email"], org_b[1])
    r = client.patch(f"/api/v1/users/{olga['linked_id']}", headers=admin_b, json={"is_active": False})
    assert r.status_code == 200, r.text
    assert client.get("/api/v1/auth/me", headers=_bearer(there)).status_code == 401
    assert client.get("/api/v1/auth/me", headers=_bearer(here)).status_code == 200
    assert _switch(client, here, org_b[0]).status_code == 404
    client.patch(f"/api/v1/users/{olga['linked_id']}", headers=admin_b, json={"is_active": True})

    there = login(client, olga["email"], org_b[1])
    assert client.patch(f"/api/v1/users/{olga['id']}", headers=admin_a,
                        json={"is_active": False}).status_code == 200
    assert client.get("/api/v1/auth/me", headers=_bearer(there)).status_code == 401
    assert "user.update" in _actions(org_b[0])
    # and org_b cannot reopen it alone
    assert client.patch(f"/api/v1/users/{olga['linked_id']}", headers=admin_b,
                        json={"is_active": True}).status_code == 422


def test_sign_out_ends_every_organization(client, home, org_b, olga):
    here, there = login(client, olga["email"], home[1]), login(client, olga["email"], org_b[1])
    assert client.post("/api/v1/auth/logout", headers=_bearer(there)).status_code == 204
    for tokens in (here, there):
        assert client.get("/api/v1/auth/me", headers=_bearer(tokens)).status_code == 401


def test_an_existing_account_is_converted_only_when_asked(client, home, org_b, admin_a):
    user_id, email = _person(home[0], home[1], role=_role_slug())
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        s.add(User(organization_id=org_b[0], email=email, full_name="Same address",
                   password_hash=hash_password("Their-0wn-Password!")))
        s.commit()
    r = _link(client, admin_a, org_b[0], user_id)
    assert r.status_code == 409 and r.json()["detail"]["error"] == "convert"
    assert _link(client, admin_a, org_b[0], user_id, convert=True).status_code == 201
    assert _link(client, admin_a, org_b[0], user_id).status_code == 409             # already there
    _flush_rate_limits()
    assert client.post("/api/v1/auth/login", json={
        "email": email, "password": "Their-0wn-Password!", "organization": org_b[1]}).status_code == 401
    login(client, email, org_b[1])


def test_removed_and_added_again(client, home, org_b, admin_a, olga):
    there = login(client, olga["email"], org_b[1])
    assert client.delete(f"{API}/{org_b[0]}/members/{olga['linked_id']}", headers=admin_a).status_code == 204
    assert client.get("/api/v1/auth/me", headers=_bearer(there)).status_code == 401
    _flush_rate_limits()
    assert client.post("/api/v1/auth/login", json={
        "email": olga["email"], "password": ADMIN_PASSWORD, "organization": org_b[1]}).status_code == 401
    assert _link(client, admin_a, org_b[0], olga["id"], roles=[_role_slug()]).status_code == 201
    there = login(client, olga["email"], org_b[1])
    assert client.get("/api/v1/users", headers=_bearer(there)).status_code == 403     # the new role, only
    assert {"user.linked", "user.unlinked"} <= set(_actions(org_b[0]))


def test_a_customer_account_can_never_be_the_main_one(client, home, org_b, admin_a):
    """It would let that organization's administrator into the others."""
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        theirs = s.execute(select(User.id).where(User.organization_id == org_b[0])).scalars().first()
    assert _link(client, admin_a, home[0], theirs).status_code == 404


def test_an_organization_that_requires_mfa_gets_it(client, home, org_b, olga, monkeypatch):
    real = mfa_policy.required_for
    monkeypatch.setattr(mfa_policy, "required_for",
                        lambda org, user: True if org and org.id == org_b[0] else real(org, user))
    tokens = login(client, olga["email"], home[1])
    r = _switch(client, tokens, org_b[0])
    assert r.status_code == 403 and r.json()["detail"]["error"] == "mfa_enrollment_required"
    # Naming it at sign-in lands in the person's own organization instead.
    landed = login(client, olga["email"], org_b[1])
    assert client.get("/api/v1/auth/me", headers=_bearer(landed)).json()["organization_id"] == str(home[0])

    secret = mfa.generate_secret()
    with SessionLocal() as s:
        set_tenant(s, home[0])
        u = s.get(User, olga["id"])
        u.mfa_secret, u.mfa_enabled, u.mfa_method = mfa.seal(secret), True, "totp"
        s.commit()
    r = _switch(client, tokens, org_b[0])
    assert r.status_code == 409 and r.json()["detail"] == {"error": "mfa_required", "method": "totp"}
    assert _switch(client, tokens, org_b[0], mfa_code="000000").status_code == 403
    with SessionLocal() as s:                       # the wrong code cost the main account's budget
        set_tenant(s, home[0])
        u = s.get(User, olga["id"])
        assert u.failed_logins == 1
        lockout.unlock(u)
        s.commit()
    r = _switch(client, tokens, org_b[0], mfa_code=mfa._code_at(secret, mfa.current_step()))
    assert r.status_code == 200, r.text
    # Proved once: going back and forth does not ask again.
    back = _switch(client, r.json(), home[0]).json()
    assert _switch(client, back, org_b[0]).status_code == 200



# --- the hole this closed in user administration -----------------------------


def test_user_write_cannot_take_over_an_administrator(client, home):
    with SessionLocal() as s:
        set_tenant(s, home[0])
        role = Role(organization_id=home[0], slug=f"desk-{uuid.uuid4().hex[:6]}", name="Help desk",
                    description="", permissions=["user:read", "user:write"], is_builtin=False)
        s.add(role)
        s.flush()
        desk = User(organization_id=home[0], email=f"desk-{uuid.uuid4().hex[:6]}@x.test", full_name="Desk",
                    password_hash=hash_password(ADMIN_PASSWORD))
        plain = User(organization_id=home[0], email=f"plain-{uuid.uuid4().hex[:6]}@x.test", full_name="Plain",
                     password_hash=hash_password(ADMIN_PASSWORD))
        s.add_all([desk, plain])
        s.flush()
        s.add(UserRole(organization_id=home[0], user_id=desk.id, role_id=role.id))
        s.commit()
        admin_id = s.execute(select(User.id).where(User.email == home[2])).scalar_one()
        desk_email, plain_id = desk.email, plain.id
    headers = auth_headers(client, desk_email, home[1])
    body = {"password": "Another-Passw0rd!42"}
    assert client.post(f"/api/v1/users/{admin_id}/password", headers=headers, json=body).status_code == 403
    assert client.patch(f"/api/v1/users/{admin_id}", headers=headers,
                        json={"email": "mine@acme.example.com"}).status_code == 403
    assert client.post(f"/api/v1/users/{plain_id}/password", headers=headers, json=body).status_code == 200


def test_changing_the_main_address_follows_everywhere(client, home, org_b, admin_a, olga):
    new = f"renamed-{uuid.uuid4().hex[:6]}@{home[1]}.example.com"
    r = client.patch(f"/api/v1/users/{olga['id']}", headers=admin_a, json={"email": new, "full_name": "Olga New"})
    assert r.status_code == 200, r.text
    login(client, new, org_b[1])
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        row = s.get(User, uuid.UUID(olga["linked_id"]))
        assert (row.email, row.full_name) == (new, "Olga New")
