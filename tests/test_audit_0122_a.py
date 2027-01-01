"""Audit of 2026-12, part A (accounts, sessions, authorization): one regression per finding.

The names carry the finding (A1 ... A15). Every test fails on 0.121.1, except
A1's, whose fix was already on the branch, and A4's second one, which keeps an
installation with one organization signing in as before.
"""
from __future__ import annotations

import datetime as dt
import inspect
import threading
import time
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from _module_helpers import restore_module_state, switch
from conftest import ADMIN_PASSWORD, _flush_rate_limits, auth_headers, login
from test_fix_auth import (  # noqa: F401 - memory_store is a fixture
    _add_user, _attempt, _bearer, _from, _refresh, _update_user, _user, memory_store,
)
from veyrs.api.v1 import auth as auth_api
from veyrs.db import SessionLocal, set_tenant
from veyrs.main import app
from veyrs.models import ComplianceControl, ComplianceFramework, Organization, User, UserRole
from veyrs.models.background_jobs import BackgroundJob
from veyrs.security import lockout, mfa_delivery, platform
from veyrs.services import background_jobs, ldap_auth

API = "/api/v1"
ASYNC = {"Prefer": "respond-async"}


def _key(client, headers, *scopes: str) -> dict[str, str]:
    r = client.post(f"{API}/api-keys", headers=headers,
                    json={"name": f"k-{uuid.uuid4().hex[:6]}", "scopes": list(scopes)})
    assert r.status_code == 201, r.text
    return {"X-API-Key": r.json()["api_key"]}


def _team(client, headers) -> str:
    r = client.post(f"{API}/teams", headers=headers,
                    json={"name": "Branch", "slug": f"branch-{uuid.uuid4().hex[:6]}"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _person(client, admin, slug, *permissions: str, **extra) -> tuple[str, dict[str, str], str]:
    """A user holding one custom role: (id, headers, role slug)."""
    role = f"r-{uuid.uuid4().hex[:8]}"
    r = client.post(f"{API}/roles", headers=admin,
                    json={"name": role, "slug": role, "permissions": list(permissions)})
    assert r.status_code == 201, r.text
    email = f"p-{uuid.uuid4().hex[:8]}@{slug}.test"
    r = client.post(f"{API}/users", headers=admin, json={
        "email": email, "full_name": "Some Person", "password": ADMIN_PASSWORD,
        "require_password_change": False, "role_slugs": [role], **extra})
    assert r.status_code == 201, r.text
    return r.json()["id"], auth_headers(client, email, slug), role


def _job_row(org_id, email, path) -> uuid.UUID:
    with SessionLocal() as s:
        set_tenant(s, org_id)
        job = BackgroundJob(organization_id=org_id, requested_by_id=_user(email).id, method="POST",
                            path=path, title="t", status="succeeded", http_status=201,
                            result_type="application/json", result_body=b'{"token":"clear"}')
        s.add(job)
        s.commit()
        return job.id


def _body(org_id, job_id) -> bytes | None:
    with SessionLocal() as s:
        set_tenant(s, org_id)
        return s.get(BackgroundJob, job_id).result_body


# --- A1, A2: background jobs ----------------------------------------------
def test_a1_an_api_key_reaches_no_background_job(client, org_a, admin_a):
    job = _job_row(org_a[0], org_a[2], f"{API}/assets")
    key = _key(client, admin_a)
    assert client.get(f"{API}/background-jobs", headers=key).status_code == 403
    assert client.get(f"{API}/background-jobs/{job}", headers=key).status_code == 403
    assert client.get(f"{API}/background-jobs/{job}/result", headers=key).status_code == 403
    assert client.post(f"{API}/background-jobs/{job}/cancel", headers=key).status_code == 403
    assert client.get(f"{API}/background-jobs/{job}/result", headers=admin_a).status_code == 201


def test_a2_a_secret_shown_once_is_answered_directly_and_never_stored(client, org_a, admin_a):
    r = client.post(f"{API}/agents", headers={**admin_a, **ASYNC},
                    json={"name": "edge", "allowed_targets": ["192.0.2.0/24"]})
    assert r.status_code == 201 and r.json()["token"], r.text
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        assert s.execute(select(BackgroundJob)).first() is None


def test_a2_every_route_that_answers_with_a_new_secret_is_listed():
    """Found in the handlers' source, so a route added tomorrow is caught too."""
    marks = ("token=token", '"token": token', '"secret": secret', "_secret_reply(", '"pairing_code"',
             "api_key=clear")
    found = set()
    for route in app.routes:
        if not background_jobs.WRITE_METHODS & set(getattr(route, "methods", None) or ()):
            continue
        path = route.path.removeprefix(API)
        if path.startswith("/auth/") or not any(m in inspect.getsource(route.endpoint) for m in marks):
            continue
        found.add(path)
        assert background_jobs.SECRET_ROUTES.match(path), f"{path} would store its secret in a job"
    assert len(found) == 11, sorted(found)
    # Their neighbours stay jobs.
    for path in ("/agents/x/jobs", "/satom-link/nuclei", "/soar/webhooks/x", "/api-keys-policy", "/sentinel/feed"):
        assert not background_jobs.SECRET_ROUTES.match(path), path


def test_a2_the_update_blanks_the_stored_secrets_and_only_those(org_a):
    org_id, _, email = org_a
    secret = [_job_row(org_id, email, API + p) for p in (
        "/agents", f"/agents/{uuid.uuid4()}/rotate-token", "/satom-link/code", "/notifications/webhooks?x=1")]
    other = _job_row(org_id, email, f"{API}/agents/{uuid.uuid4()}/jobs")
    assert background_jobs.forget_secret_results() >= len(secret)
    assert [_body(org_id, j) for j in secret] == [None] * len(secret)
    assert _body(org_id, other) == b'{"token":"clear"}'
    assert background_jobs.forget_secret_results() == 0


# --- A3: approvals ---------------------------------------------------------
@pytest.mark.parametrize("path, body, scope", [
    ("/engagements/risk-acceptances/{id}/approve", {}, "risk:write"),
    ("/changes/requests/{id}/decide", {"decision": "approved"}, "change:read"),
    ("/remediation/scripts/{id}/approve", {}, "remediation:write"),
    ("/detection/rules/{id}/transition", {"action": "approve"}, "detection:write"),
    ("/soar/approvals/{id}/decide", {"decision": "approved"}, "soar:read"),
])
def test_a3_an_api_key_approves_nothing(client, admin_a, path, body, scope):
    with restore_module_state():
        switch(events=True, changes=True, remediation_plus=True, detection=True, soar=True)
        url = API + path.format(id=uuid.uuid4())
        r = client.post(url, headers=_key(client, admin_a, scope), json=body)
        assert r.status_code == 403 and "not an API key" in r.text, r.text
        assert client.post(url, headers=admin_a, json=body).status_code == 404   # a person gets past it


# --- A4: sign-in without an organization ------------------------------------
@pytest.fixture()
def directory(monkeypatch, org_b):
    """organization B runs a directory with just-in-time accounts; `asked` is who it saw."""
    asked: list[str] = []

    def authenticate(_session, _org, identifier, _password):
        asked.append(identifier)
        return ldap_auth.LdapIdentity(dn=f"CN={identifier}", username=None, email=identifier,
                                      full_name="Upstream", groups=[])

    monkeypatch.setattr(ldap_auth, "authenticate", authenticate)
    with SessionLocal() as s:
        org = s.get(Organization, org_b[0])
        org.settings = {**(org.settings or {}), ldap_auth.SETTINGS_KEY: {
            "enabled": True, "host": "ldap.example.org", "base_dn": "DC=example,DC=org",
            "jit_provisioning": True}}
        s.commit()
    return asked


def _login_anywhere(client, identifier, password=ADMIN_PASSWORD, **extra):
    _flush_rate_limits()
    return client.post(f"{API}/auth/login", json={"identifier": identifier, "password": password, **extra})


def test_a4_no_tenant_receives_a_password_typed_for_another(client, org_a, org_b, directory, memory_store):
    email = org_a[2]
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        s.add(User(organization_id=org_b[0], email=email, full_name="Planted", password_hash=None))
        s.commit()
    r = _login_anywhere(client, email)
    assert r.status_code == 200 and r.json()["organization_id"] == str(org_a[0]), r.text
    assert _login_anywhere(client, email, "wrong-password-xyz").status_code == 401
    assert _login_anywhere(client, "nobody@example.org").status_code == 401   # no provisioning either
    assert directory == []
    # Naming the organization is what asks its directory.
    assert _login_anywhere(client, email, "upstream-password", organization=org_b[1]).status_code == 200
    assert directory == [email]


def test_a4_a_single_organization_still_signs_in_without_naming_it(client, org_b, directory, memory_store):
    with SessionLocal() as s:
        others = list(s.execute(select(Organization.id).where(
            Organization.id != org_b[0], Organization.is_active.is_(True))).scalars())
        s.execute(update(Organization).where(Organization.id.in_(others)).values(is_active=False))
        s.commit()
    platform.reset_cache()
    try:
        new = f"new-{uuid.uuid4().hex[:6]}@example.org"
        assert _login_anywhere(client, new, "upstream-password").status_code == 200     # provisioned
        assert _login_anywhere(client, new, "upstream-password").status_code == 200     # known
        assert set(directory) == {new}
    finally:
        with SessionLocal() as s:
            s.execute(update(Organization).where(Organization.id.in_(others)).values(is_active=True))
            s.commit()
        platform.reset_cache()


# --- A5, A8: acting on somebody who holds more -------------------------------
def test_a5_a8_a_helpdesk_cannot_rename_disable_or_delete_an_administrator(client, org_a, admin_a):
    org_id, slug, email = org_a
    boss = f"{API}/users/{_user(_add_user(org_id, slug)).id}"
    _, desk, role = _person(client, admin_a, slug, "user:read", "user:write", "user:delete")
    for change in ({"username": "helpdesk.person"}, {"is_active": False}, {"role_slugs": []},
                   {"mfa_required": True}):
        r = client.patch(boss, headers=desk, json=change)
        assert r.status_code == 403 and "do not hold" in r.text, (change, r.text)
    assert client.delete(boss, headers=desk).status_code == 403
    # What is not a way in or out stays theirs, and so do accounts within their reach.
    assert client.patch(boss, headers=desk, json={"job_title": "CISO", "is_active": True}).status_code == 200
    peer = f"{API}/users/{_person(client, admin_a, slug, 'user:read')[0]}"
    assert client.patch(peer, headers=desk, json={"username": f"n{uuid.uuid4().hex[:6]}",
                                                  "is_active": False}).status_code == 200
    assert client.delete(peer, headers=desk).status_code == 204
    assert client.patch(boss, headers=admin_a, json={"username": f"b{uuid.uuid4().hex[:6]}"}).status_code == 200


# --- A6: a team-scoped administrator -----------------------------------------
def test_a6_a_team_scope_cannot_be_lifted_from_inside(client, org_a, admin_a):
    org_id, slug, _ = org_a
    team = _team(client, admin_a)
    me, scoped, role = _person(client, admin_a, slug, "role:admin", "user:read", "user:write", "apikey:write",
                               scope_team_ids=[team])
    assert client.put(f"{API}/users/{me}/scope", headers=scoped, json={"team_ids": []}).status_code == 403
    r = client.post(f"{API}/users", headers=scoped, json={
        "email": f"x-{uuid.uuid4().hex[:6]}@{slug}.test", "full_name": "Second Me",
        "password": ADMIN_PASSWORD, "role_slugs": [role]})
    assert r.status_code == 403
    assert client.post(f"{API}/api-keys", headers=scoped, json={"name": "mine", "scopes": ["user:read"]}).status_code == 403
    # Nor through somebody else's account: one that sees more, or one with no role yet.
    peer, _, _ = _person(client, admin_a, slug, "user:read")
    assert client.post(f"{API}/users/{peer}/password", headers=scoped,
                       json={"password": "Another-Password-987"}).status_code == 403
    blank = client.post(f"{API}/users", headers=admin_a, json={
        "email": f"b-{uuid.uuid4().hex[:6]}@{slug}.test", "full_name": "No Role"}).json()["id"]
    assert client.patch(f"{API}/users/{blank}", headers=scoped, json={"role_slugs": [role]}).status_code == 403
    # An administrator of the whole estate still does all of it.
    assert client.put(f"{API}/users/{me}/scope", headers=admin_a, json={"team_ids": []}).status_code == 200


# --- A7: enrolling a second factor --------------------------------------------
def test_a7_enrolling_takes_a_person_and_their_password(client, org_a, admin_a, memory_store):
    enroll = f"{API}/auth/mfa/enroll"
    key = _key(client, admin_a)
    assert client.post(enroll, headers=key, json={"current_password": ADMIN_PASSWORD}).status_code == 401
    assert client.get(f"{API}/auth/mfa", headers=key).status_code == 401
    assert client.get(f"{API}/auth/mfa", headers=admin_a).json()["password_required"] is True
    r = client.post(enroll, headers=admin_a, json={"method": "totp"})
    assert r.status_code == 422 and r.json()["detail"]["error"] == "password_required"
    assert client.post(enroll, headers=admin_a, json={"current_password": "wrong"}).status_code == 401
    assert _user(org_a[2]).failed_logins == 1            # the sign-in budget pays for the guess
    assert _user(org_a[2]).mfa_secret is None
    assert client.post(enroll, headers=admin_a, json={"current_password": ADMIN_PASSWORD}).status_code == 200


def test_a7_an_account_without_a_local_password_still_enrolls(client, org_a, admin_a, memory_store):
    _update_user(org_a[2], password_hash=None)
    assert client.get(f"{API}/auth/mfa", headers=admin_a).json()["password_required"] is False
    assert client.post(f"{API}/auth/mfa/enroll", headers=admin_a).status_code == 200


def test_a7_the_console_asks_for_the_password():
    from pathlib import Path

    js = (Path(__file__).resolve().parents[1] / "frontend/console/app.js").read_text(encoding="utf-8")
    card = js[js.index("async function renderMfaCard"):js.index("route('account'")]
    assert "st.password_required" in card and "body.current_password = pw.value" in card
    assert "'/auth/mfa/enroll'" in js[js.index("const CREDENTIAL_CHECK"):].splitlines()[0]


# --- A9: lockout ----------------------------------------------------------------
def test_a9_a_lock_does_not_end_a_session_but_disabling_does(client, org_a, admin_a):
    org_id, slug, _ = org_a
    for end in (lambda u: client.patch(f"{API}/users/{u}", headers=admin_a, json={"is_active": False}),
                lambda u: client.delete(f"{API}/users/{u}", headers=admin_a)):
        email = _add_user(org_id, slug)
        tokens = login(client, email, slug)
        _update_user(email, locked_until=dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=30))
        assert client.get(f"{API}/auth/me", headers=_bearer(tokens["access_token"])).status_code == 200
        renewed = _refresh(client, tokens["refresh_token"])
        assert renewed.status_code == 200, renewed.text
        assert _attempt(client, email, slug).status_code == 401         # signing in stays locked
        assert end(_user(email).id).status_code in (200, 204)
        assert client.get(f"{API}/auth/me",
                          headers=_bearer(renewed.json()["access_token"])).status_code == 401
        assert _refresh(client, renewed.json()["refresh_token"]).status_code == 401


def test_a9_one_ipv6_network_is_one_source():
    assert lockout._source("2001:db8:1:2::1") == lockout._source("2001:db8:1:2:ffff:ffff:ffff:ffff")
    assert lockout._source("2001:db8:1:2::1") != lockout._source("2001:db8:1:3::1")
    assert lockout._source("::ffff:192.0.2.1") == lockout._source("192.0.2.1")
    assert lockout._source("192.0.2.1") != lockout._source("192.0.2.2")
    assert lockout._source("testclient") != lockout._source(None)


# --- A10: response time ------------------------------------------------------------
def test_a10_the_reset_answer_does_not_wait_for_the_mail(org_a, memory_store, monkeypatch):
    order: list[str] = []

    def slow_mail(*_args) -> None:
        time.sleep(0.4)
        order.append("mail")

    monkeypatch.setattr(mfa_delivery, "send_email", slow_mail)

    async def asgi(scope, receive, send):
        async def spy(message):
            await send(message)
            if message["type"] == "http.response.body" and not message.get("more_body"):
                order.append("answer")
        await app(scope, receive, spy)

    _flush_rate_limits()
    r = TestClient(asgi).post(f"{API}/auth/password/forgot",
                              json={"organization": org_a[1], "identifier": org_a[2]})
    assert r.status_code == 202
    assert order == ["answer", "mail"]


def test_a10_an_account_in_back_off_costs_one_hash_like_an_unknown_one(org_a, memory_store, monkeypatch):
    _, slug, email = org_a
    guesser = _from("198.51.100.7")
    for _ in range(lockout.SOURCE_FREE):
        _attempt(guesser, email, slug, password="wrong-password-xyz")
    hashed: list[str | None] = []
    real = auth_api.verify_password
    monkeypatch.setattr(auth_api, "verify_password", lambda p, h: hashed.append(h) or real(p, h))
    assert _attempt(guesser, email, slug).status_code == 401
    assert hashed == [None]
    hashed.clear()
    assert _attempt(guesser, "nobody@example.org", slug).status_code == 401
    assert hashed == [None]


# --- A12: one refresh token, one session ----------------------------------------------
def test_a12_of_two_simultaneous_refreshes_one_wins(client, org_a, monkeypatch):
    token = login(client, org_a[2], org_a[1])["refresh_token"]
    real = auth_api._issue

    def slow(*args, **kwargs):
        time.sleep(0.5)            # both requests are past the read before either commits
        return real(*args, **kwargs)

    monkeypatch.setattr(auth_api, "_issue", slow)
    codes: list[int] = []
    threads = [threading.Thread(target=lambda: codes.append(_refresh(TestClient(app), token).status_code))
               for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [200, 401]


# --- A13: role mappings ------------------------------------------------------------------
@pytest.mark.parametrize("path, field", [("ldap", "group_role_map"), ("oidc", "group_role_map"),
                                         ("radius", "value_role_map")])
def test_a13_nobody_maps_a_group_to_more_than_they_hold(client, org_a, admin_a, path, field):
    _, settings_admin, own_role = _person(client, admin_a, org_a[1], "settings:admin")
    url = f"{API}/{path}"
    r = client.put(url, headers=settings_admin, json={field: {"everyone": "org-admin"}})
    assert r.status_code == 403 and "org-admin" in r.text, r.text
    assert client.get(url, headers=admin_a).json()[field] == {}          # nothing was saved
    assert client.put(url, headers=settings_admin, json={field: {"everyone": own_role}}).status_code == 200
    # A mapping an administrator made does not stop the other settings from being saved.
    assert client.put(url, headers=admin_a, json={field: {"admins": "org-admin"}}).status_code == 200
    r = client.put(url, headers=settings_admin, json={field: {"admins": "org-admin", "more": own_role}})
    assert r.status_code == 200, r.text
    assert client.put(url, headers=settings_admin,
                      json={field: {"admins": "org-admin", "others": "org-admin"}}).status_code == 403


def test_a13_the_default_role_of_new_accounts_has_the_same_ceiling(client, org_a, admin_a):
    _, settings_admin, _ = _person(client, admin_a, org_a[1], "settings:admin")
    r = client.put(f"{API}/ldap", headers=settings_admin, json={"default_role_slugs": ["org-admin"]})
    assert r.status_code == 403, r.text


# --- A14: links to controls ------------------------------------------------------------------
def test_a14_a_risk_links_only_to_controls_this_organization_can_see(client, org_a, org_b, admin_a, admin_b):
    ids = {}
    with SessionLocal() as s:
        for who, org_id in (("mine", org_a[0]), ("theirs", org_b[0]), ("builtin", None)):
            fw = ComplianceFramework(slug=f"f-{uuid.uuid4().hex[:8]}", name="F", version="1", publisher="T",
                                     organization_id=org_id, is_builtin=org_id is None)
            s.add(fw)
            s.flush()
            control = ComplianceControl(framework_id=fw.id, ref="1", title=f"{who} control")
            s.add(control)
            s.flush()
            ids[who] = (fw.id, control.id)
        s.commit()
    try:
        risk = client.post(f"{API}/risks", headers=admin_a, json={
            "title": "A risk with links", "category": "third-party", "likelihood": 2, "impact": 2})
        assert risk.status_code == 201, risk.text
        links = f"{API}/risks/{risk.json()['id']}/links"

        def link(who):
            return client.post(links, headers=admin_a, json={"object_type": "control",
                                                             "object_id": str(ids[who][1])})
        refused = link("theirs")
        assert refused.status_code in (404, 422) and "theirs control" not in refused.text
        assert link("mine").status_code == 201 and link("builtin").status_code == 201
    finally:
        with SessionLocal() as s:       # a leftover built-in would be shown to every tenant
            s.delete(s.get(ComplianceFramework, ids["builtin"][0]))
            s.commit()


# --- A15: scheduled reports ---------------------------------------------------------------------
def test_a15_a_schedule_pauses_when_its_owner_may_no_longer_read_the_report(client, org_a, admin_a):
    from veyrs.features.dashboards import jobs, reports
    from veyrs.features.dashboards.models import ReportSchedule

    org_id, slug, _ = org_a
    with restore_module_state():
        switch(dashboards=True, reports=True)
        owner, headers, _ = _person(client, admin_a, slug, "report:read", reports.TYPES["executive"].permission)
        made = client.post(f"{API}/dashboards-reports/schedules", headers=headers, json={
            "name": "Mine", "report_type": "executive", "format": "json", "cron": "0 7 * * 1"})
        assert made.status_code == 201, made.text
        sid = uuid.UUID(made.json()["id"])

        def run_due() -> ReportSchedule:
            with SessionLocal() as s:
                set_tenant(s, org_id)
                s.get(ReportSchedule, sid).next_run_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)
                s.commit()
            jobs.report_schedules()
            with SessionLocal() as s:
                set_tenant(s, org_id)
                return s.get(ReportSchedule, sid)

        row = run_due()
        assert (row.enabled, row.last_status) == (True, "ok"), row.last_error
        with SessionLocal() as s:
            set_tenant(s, org_id)
            for grant in s.execute(select(UserRole).where(UserRole.user_id == uuid.UUID(owner))).scalars():
                s.delete(grant)
            s.commit()
        row = run_due()
        assert row.enabled is False and row.last_status == "failed"
        assert row.last_error.startswith("paused:") and "report:read" in row.last_error
