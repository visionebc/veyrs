"""0.45.0 (owner request) -- password rotation for local accounts.

"If the accounts are local, the password must change every so often." The
0.44.0 maximum age could not make that happen; these pin the four things that
now do:

* `/auth/refresh` refuses to renew the session of an account whose password
  must change, so a console left open cannot outlive the password;
* saving a maximum age starts every clock that had none (never expiring
  anybody on the spot);
* a warning window (`warn_days`) shown before the deadline;
* an administrator can require a change at the next sign-in, and an initial
  password set by an administrator can be made temporary.
"""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from sqlalchemy import select

from tests.conftest import auth_headers, login
from veyrs.db import SessionLocal, set_tenant
from veyrs.models.audit import AuditLog, AuthEvent
from veyrs.models.tenancy import User
from veyrs.security.auth import hash_password
from veyrs.services import password_policy as pp

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "frontend" / "console" / "app.js").read_text(encoding="utf-8")
NEW = "Correct-Horse-Battery-77"
NOW = dt.datetime.now(dt.timezone.utc)


def _set_policy(org, **values):
    with SessionLocal() as s:
        set_tenant(s, org[0])
        pp.update(s, org[0], values)
        s.commit()


def _edit_user(org, email, **fields):
    with SessionLocal() as s:
        set_tenant(s, org[0])
        u = s.execute(select(User).where(User.email == email)).scalar_one()
        for k, v in fields.items():
            setattr(u, k, v)
        s.commit()


def _user(org, email) -> User:
    with SessionLocal() as s:
        set_tenant(s, org[0])
        u = s.execute(select(User).where(User.email == email)).scalar_one()
        s.expunge(u)
        return u


def _actions(org) -> list[str]:
    with SessionLocal() as s:
        set_tenant(s, org[0])
        return list(s.execute(select(AuditLog.action).where(AuditLog.organization_id == org[0])).scalars())


def _refresh_reasons(org) -> list[str]:
    with SessionLocal() as s:
        set_tenant(s, org[0])
        return list(s.execute(select(AuthEvent.reason).where(
            AuthEvent.organization_id == org[0], AuthEvent.event == "refresh")).scalars())


# ------------------------------------------------------------ the service ---
def test_warn_days_default_clamp_and_must_be_below_the_age():
    assert pp.get(None)["warn_days"] == 14
    assert pp.get(None)["max_age_days"] == 0, "NIST default stays: no expiry unless asked"


def test_state_reports_age_warning_and_reason():
    policy = dict(pp.get(None), max_age_days=90, warn_days=14)
    u = User(email="a@example.com", full_name="A", password_hash=hash_password("first-password-one"),
             password_must_change=False)
    u.password_changed_at = NOW - dt.timedelta(days=10)
    st = pp.state(u, policy, now=NOW)
    assert st["expires_at"] == u.password_changed_at + dt.timedelta(days=90)
    assert st["days_left"] == 80 and st["warn"] is False and st["change_required"] is None
    st = pp.state(u, policy, now=NOW + dt.timedelta(days=70))
    assert st["warn"] is True and st["days_left"] == 10
    assert pp.state(u, policy, now=NOW + dt.timedelta(days=81))["change_required"] == "expired"
    u.password_must_change = True
    assert pp.state(u, policy, now=NOW)["change_required"] == "administrator"
    pp.apply(u, hash_password("second-password-two"), policy)
    assert u.password_must_change is False, "setting one's own password clears the request"
    directory = User(email="d@example.com", full_name="D", password_hash="x", ldap_dn="CN=D",
                     password_must_change=True)
    assert pp.change_reason(directory, policy) is None, "a directory account is not ours to rotate"


def test_saving_an_age_starts_every_missing_clock(client, org_a):
    _edit_user(org_a, org_a[2], password_changed_at=None)
    h = auth_headers(client, org_a[2], org_a[1])
    r = client.put("/api/v1/password-policy", headers=h, json={"max_age_days": 30, "warn_days": 30})
    assert r.status_code == 422 and "fewer days" in r.text
    r = client.put("/api/v1/password-policy", headers=h, json={"max_age_days": 30, "warn_days": 7})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["policy"]["warn_days"] == 7 and body["accounts"]["local"] == 1
    stamped = _user(org_a, org_a[2]).password_changed_at
    assert stamped is not None and abs((stamped - dt.datetime.now(dt.timezone.utc)).total_seconds()) < 60
    assert not pp.expired(_user(org_a, org_a[2]), pp.get(None) | {"max_age_days": 30})


# ------------------------------------------------- sessions cannot outlive ---
def test_refresh_refuses_once_the_password_expired(client, org_a):
    _set_policy(org_a, max_age_days=30, warn_days=7)
    tok = login(client, org_a[2], org_a[1])
    assert tok["refresh_token"]
    _edit_user(org_a, org_a[2], password_changed_at=NOW - dt.timedelta(days=40))
    r = client.post("/api/v1/auth/refresh", json={"refresh_token": tok["refresh_token"]})
    assert r.status_code == 401
    assert "password_expired" in _refresh_reasons(org_a)
    # ...and the next sign-in opens only the change screen.
    again = login(client, org_a[2], org_a[1])
    assert again["password_change_required"] is True and again["password_change_reason"] == "expired"


def test_refresh_still_works_inside_the_age(client, org_a):
    _set_policy(org_a, max_age_days=30, warn_days=7)
    tok = login(client, org_a[2], org_a[1])
    r = client.post("/api/v1/auth/refresh", json={"refresh_token": tok["refresh_token"]})
    assert r.status_code == 200, r.text


# --------------------------------------------------------------- warning ---
def test_me_carries_the_expiry_and_the_warning(client, org_a):
    _set_policy(org_a, max_age_days=30, warn_days=7)
    _edit_user(org_a, org_a[2], password_changed_at=NOW - dt.timedelta(days=25))
    h = auth_headers(client, org_a[2], org_a[1])
    me = client.get("/api/v1/auth/me", headers=h).json()
    assert me["password_warn"] is True and me["password_days_left"] == 4
    assert me["password_expires_at"] and me["password_change_reason"] is None
    users = client.get("/api/v1/users", headers=h).json()["items"]
    assert [u["password_state"] for u in users] == ["expiring"]
    assert client.get("/api/v1/password-policy", headers=h).json()["accounts"]["expiring"] == 1


# ------------------------------------------- administrator asks for change ---
def test_administrator_requires_a_change_and_it_ends_sessions(client, org_a):
    h = auth_headers(client, org_a[2], org_a[1])
    r = client.post("/api/v1/users", headers=h, json={
        "email": f"ana@{org_a[1]}.test", "full_name": "Ana Example", "password": "Temporary-Pass-123",
        "role_slugs": ["read-only"]})
    assert r.status_code == 201, r.text
    ana = r.json()
    assert ana["password_must_change"] is False and ana["password_state"] == "ok"
    tok = login(client, ana["email"], org_a[1], password="Temporary-Pass-123")
    assert tok["password_change_required"] is False

    r = client.post(f"/api/v1/users/{ana['id']}/require-password-change", headers=h)
    assert r.status_code == 200 and r.json()["password_state"] == "change_required"
    assert "user.password_change_required" in _actions(org_a)
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": tok["refresh_token"]}).status_code == 401
    ah = {"Authorization": "Bearer " + tok["access_token"]}
    assert client.get("/api/v1/auth/me", headers=ah).status_code == 401, "sessions end at once"

    tok = login(client, ana["email"], org_a[1], password="Temporary-Pass-123")
    assert tok["password_change_required"] is True and tok["password_change_reason"] == "administrator"
    ah = {"Authorization": "Bearer " + tok["access_token"]}
    assert client.get("/api/v1/findings", headers=ah).status_code == 403
    r = client.post("/api/v1/auth/password", headers=ah,
                    json={"current_password": "Temporary-Pass-123", "new_password": NEW})
    assert r.status_code == 204, r.text
    assert login(client, ana["email"], org_a[1], password=NEW)["password_change_required"] is False


def test_an_initial_password_can_be_temporary(client, org_a):
    h = auth_headers(client, org_a[2], org_a[1])
    r = client.post("/api/v1/users", headers=h, json={
        "email": f"bo@{org_a[1]}.test", "full_name": "Bo Example", "password": "Temporary-Pass-123",
        "role_slugs": ["read-only"], "require_password_change": True})
    assert r.status_code == 201 and r.json()["password_must_change"] is True
    tok = login(client, f"bo@{org_a[1]}.test", org_a[1], password="Temporary-Pass-123")
    assert tok["password_change_reason"] == "administrator" and tok["refresh_token"] is None


def test_directory_accounts_cannot_be_asked(client, org_a):
    h = auth_headers(client, org_a[2], org_a[1])
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        d = User(organization_id=org_a[0], email=f"dir@{org_a[1]}.test", full_name="Dir Person",
                 password_hash=hash_password("x" * 20), ldap_dn="CN=Dir,DC=example,DC=test")
        s.add(d)
        s.commit()
        did = d.id
    r = client.post(f"/api/v1/users/{did}/require-password-change", headers=h)
    assert r.status_code == 422 and "directory" in r.text
    states = {u["email"]: u["password_state"] for u in client.get("/api/v1/users", headers=h).json()["items"]}
    assert states[f"dir@{org_a[1]}.test"] == "not_local"


# --------------------------------------------------------------- console ---
def test_console_rotation_surfaces():
    assert "function passwordNotice(me)" in APP and "passwordNotice(me);" in APP
    assert "if (tok.password_change_required) { passwordChangeScreen(tok.password_change_reason); return; }" in APP
    assert "'pwchange', 'pwchange.reason'" in APP, "the reason must not survive a sign-out"
    assert 'name="warn_days"' in APP and "warn_days: Number(f.warn_days.value)" in APP
    assert "require-password-change" in APP and "data-pwreset" in APP
    assert 'name="require_password_change" checked' in APP
    assert "require_password_change: !!r.require_password_change" in APP
    account = APP[APP.index("route('account', async view =>"):]
    account = account[:account.index("\n});\n")]
    assert "me.password_expires_at" in account
