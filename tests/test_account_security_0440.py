"""0.44.0 (owner request) -- account security.

* Organization password policy (services/password_policy.py): rules, history,
  expiry, self-service reset switch; administered under Access.
* Forgotten password: a single-use 8-digit code by e-mail, with answers that
  never reveal whether an account exists.
* My account: the e-mail address can change, proved by a code sent to the new
  address; the old address is told.
* An expired password opens only the change-password routes.
* A wrong CURRENT password no longer signs the console out.
"""
from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

import pytest
from sqlalchemy import select

from tests.conftest import ADMIN_PASSWORD, auth_headers, login
from veyrs.db import SessionLocal, set_tenant
from veyrs.models.audit import AuditLog
from veyrs.models.tenancy import Organization, User
from veyrs.security import mfa_delivery
from veyrs.services import password_policy as pp

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "frontend" / "console" / "app.js").read_text(encoding="utf-8")
HTML = (ROOT / "frontend" / "console" / "index.html").read_text(encoding="utf-8")
CSS = (ROOT / "frontend" / "console" / "console.css").read_text(encoding="utf-8")
NEW = "Correct-Horse-Battery-77"


@pytest.fixture()
def mailbox(monkeypatch):
    sent: list[tuple[str, str, str]] = []
    monkeypatch.setattr(mfa_delivery, "_store", mfa_delivery.MemoryStore())
    monkeypatch.setattr(mfa_delivery.settings, "smtp_host", "relay.test")
    monkeypatch.setattr(mfa_delivery, "send_email", lambda to, subj, body: sent.append((to, subj, body)))
    return sent


def _code(mail) -> str:
    return re.search(r"\b(\d{8})\b", mail[-1][2]).group(1)


def _user(org) -> User:
    with SessionLocal() as s:
        set_tenant(s, org[0])
        u = s.execute(select(User).where(User.email == org[2])).scalar_one()
        s.expunge(u)
        return u


def _set_policy(org, **values):
    with SessionLocal() as s:
        set_tenant(s, org[0])
        pp.update(s, org[0], values)
        s.commit()


def _actions(org) -> list[str]:
    with SessionLocal() as s:
        set_tenant(s, org[0])
        return list(s.execute(select(AuditLog.action).where(AuditLog.organization_id == org[0])).scalars())


# ------------------------------------------------------------ the policy ---
def test_policy_defaults_floor_and_description():
    p = pp.get(None)
    assert p["min_length"] == max(12, pp.floor()) and p["max_age_days"] == 0 and p["self_service_reset"]
    p = pp.get(Organization(name="x", slug="x", settings={"password_policy": {"min_length": 4, "history": 99}}))
    assert p["min_length"] == pp.floor() and p["history"] == pp.HISTORY_MAX
    assert pp.describe(dict(p, require_digit=True, max_age_days=90))[-1] == "changed every 90 days"


def test_policy_check_lists_every_broken_rule():
    p = dict(pp.get(None), require_uppercase=True, require_digit=True, require_symbol=True)
    with pytest.raises(pp.PolicyViolation) as exc:
        pp.check(p, "short", user=None)
    assert len(exc.value.problems) == 4
    u = User(email="jane.doe@example.com", full_name="Jane Doe", username="jdoe")
    with pytest.raises(pp.PolicyViolation) as exc:
        pp.check(pp.get(None), "my-jane-password-2026", user=u)
    assert "name" in exc.value.problems[0]
    pp.check(pp.get(None), NEW, user=u)


def test_history_and_expiry():
    from veyrs.security.auth import hash_password
    policy = dict(pp.get(None), history=2, max_age_days=30)
    u = User(email="a@example.com", full_name="A", password_hash=hash_password("first-password-one"))
    pp.apply(u, hash_password("second-password-two"), policy)
    assert len(u.password_history) == 1
    with pytest.raises(pp.PolicyViolation):
        pp.check(policy, "first-password-one", user=u)
    with pytest.raises(pp.PolicyViolation):
        pp.check(policy, "second-password-two", user=u)
    assert not pp.expired(u, policy)
    assert pp.expired(u, policy, now=u.password_changed_at + dt.timedelta(days=31))
    u.password_changed_at = None
    assert not pp.expired(u, policy), "a password from before the column must not expire at once"


def test_admin_policy_api_and_audit(client, org_a):
    h = auth_headers(client, org_a[2], org_a[1])
    st = client.get("/api/v1/password-policy", headers=h).json()
    assert st["policy"]["min_length"] >= 12 and st["floor"] >= 12
    r = client.put("/api/v1/password-policy", headers=h, json={"min_length": 8})
    assert r.status_code == 422 and "floor" in r.text
    r = client.put("/api/v1/password-policy", headers=h, json={"min_length": 16, "require_digit": True, "history": 3})
    assert r.status_code == 200 and r.json()["policy"]["min_length"] == 16
    assert "organization.password_policy_changed" in _actions(org_a)
    r = client.post("/api/v1/auth/password", headers=h,
                    json={"current_password": ADMIN_PASSWORD, "new_password": "only-letters-here-long"})
    assert r.status_code == 422 and "digit" in r.json()["detail"]["message"]


# ----------------------------------------------------- forgotten password ---
def test_forgot_answers_the_same_for_unknown_and_known(client, org_a, mailbox):
    r1 = client.post("/api/v1/auth/password/forgot", json={"organization": org_a[1], "identifier": "nobody@x.test"})
    r2 = client.post("/api/v1/auth/password/forgot", json={"organization": org_a[1], "identifier": org_a[2]})
    assert r1.status_code == r2.status_code == 202 and r1.json() == r2.json()
    assert len(mailbox) == 1 and mailbox[0][0] == org_a[2]


def test_reset_with_the_code_works_once_and_ends_sessions(client, org_a, mailbox):
    old = auth_headers(client, org_a[2], org_a[1])
    client.post("/api/v1/auth/password/forgot", json={"organization": org_a[1], "identifier": org_a[2]})
    code = _code(mailbox)
    bad = client.post("/api/v1/auth/password/reset", json={"organization": org_a[1], "identifier": org_a[2],
                                                           "code": "00000000", "new_password": NEW})
    assert bad.status_code == 400
    r = client.post("/api/v1/auth/password/reset", json={"organization": org_a[1], "identifier": org_a[2],
                                                         "code": code, "new_password": NEW})
    assert r.status_code == 204, r.text
    again = client.post("/api/v1/auth/password/reset", json={"organization": org_a[1], "identifier": org_a[2],
                                                             "code": code, "new_password": NEW + "x"})
    assert again.status_code == 400, "a code works once"
    assert client.get("/api/v1/auth/me", headers=old).status_code == 401, "old sessions end"
    assert login(client, org_a[2], org_a[1], password=NEW)["access_token"]
    assert "password.reset" in _actions(org_a)


def test_five_wrong_codes_burn_it(client, org_a, mailbox):
    client.post("/api/v1/auth/password/forgot", json={"organization": org_a[1], "identifier": org_a[2]})
    code = _code(mailbox)
    for _ in range(5):
        client.post("/api/v1/auth/password/reset", json={"organization": org_a[1], "identifier": org_a[2],
                                                         "code": "12345678", "new_password": NEW})
    r = client.post("/api/v1/auth/password/reset", json={"organization": org_a[1], "identifier": org_a[2],
                                                         "code": code, "new_password": NEW})
    assert r.status_code == 400


def test_reset_can_be_switched_off_and_skips_directory_accounts(client, org_a, mailbox):
    _set_policy(org_a, self_service_reset=False)
    client.post("/api/v1/auth/password/forgot", json={"organization": org_a[1], "identifier": org_a[2]})
    assert mailbox == []
    _set_policy(org_a, self_service_reset=True)
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        u = s.execute(select(User).where(User.email == org_a[2])).scalar_one()
        u.ldap_dn = "cn=admin,dc=example,dc=test"
        s.commit()
    client.post("/api/v1/auth/password/forgot", json={"organization": org_a[1], "identifier": org_a[2]})
    assert mailbox == [], "a directory account resets in its directory"


# --------------------------------------------------------- e-mail change ---
def test_email_change_is_proved_by_a_code_to_the_new_address(client, org_a, mailbox):
    h = auth_headers(client, org_a[2], org_a[1])
    new = "renamed." + org_a[2]
    r = client.post("/api/v1/auth/me/email", headers=h, json={"new_email": new, "current_password": "wrong"})
    assert r.status_code == 401
    r = client.post("/api/v1/auth/me/email", headers=h, json={"new_email": new, "current_password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    assert mailbox[-1][0] == new and _user(org_a).email == org_a[2], "nothing changes before the code"
    code = _code(mailbox)
    r = client.post("/api/v1/auth/me/email/confirm", headers=h, json={"code": code})
    assert r.status_code == 200 and r.json()["email"] == new
    assert mailbox[-1][0] == org_a[2] and "changed" in mailbox[-1][1], "the old address is told"
    assert "user.email_changed" in _actions(org_a)
    assert client.post("/api/v1/auth/me/email/confirm", headers=h, json={"code": code}).status_code == 400


def test_a_failed_notice_to_the_old_address_is_logged_and_the_change_kept(client, org_a, mailbox,
                                                                          monkeypatch, caplog):
    """AUD-06: the security notice may fail, but never without a trace."""
    h = auth_headers(client, org_a[2], org_a[1])
    new = "moved." + org_a[2]
    assert client.post("/api/v1/auth/me/email", headers=h,
                       json={"new_email": new, "current_password": ADMIN_PASSWORD}).status_code == 200
    code = _code(mailbox)

    def down(to, subj, body):  # noqa: ANN001, ANN202
        raise OSError("relay down")

    monkeypatch.setattr(mfa_delivery, "send_email", down)
    with caplog.at_level("WARNING", logger="veyrs.api.v1.auth"):
        r = client.post("/api/v1/auth/me/email/confirm", headers=h, json={"code": code})
    assert r.status_code == 200 and r.json()["email"] == new
    assert "user.email_changed" in _actions(org_a)
    rec = [x for x in caplog.records if "e-mail change notice" in x.getMessage()]
    assert rec and rec[0].levelname == "WARNING" and rec[0].exc_info


# ---------------------------------------------------------------- expiry ---
def test_an_expired_password_opens_only_the_change(client, org_a):
    _set_policy(org_a, max_age_days=30)
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        u = s.execute(select(User).where(User.email == org_a[2])).scalar_one()
        u.password_changed_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=40)
        s.commit()
    tok = login(client, org_a[2], org_a[1])
    assert tok["password_change_required"] is True and tok["refresh_token"] is None
    h = {"Authorization": "Bearer " + tok["access_token"]}
    assert client.get("/api/v1/auth/me", headers=h).json()["password_change_required"] is True
    assert client.get("/api/v1/findings", headers=h).status_code == 403
    assert client.get("/api/v1/auth/password/policy", headers=h).status_code == 200
    r = client.post("/api/v1/auth/password", headers=h, json={"current_password": ADMIN_PASSWORD, "new_password": NEW})
    assert r.status_code == 204, r.text
    assert login(client, org_a[2], org_a[1], password=NEW).get("password_change_required") is False


# --------------------------------------------------------------- console ---
def test_console_account_reset_and_policy_screens():
    assert "id=\"forgot-btn\"" in HTML and "id=\"reset-form\"" in HTML
    for el in ("r-org", "r-id", "r-send", "r-code", "r-new", "r-again", "r-back", "r-msg", "r-step2"):
        assert f'id="{el}"' in HTML, el
    assert "post('/auth/password/forgot'" in APP and "post('/auth/password/reset'" in APP
    assert "post('/auth/me/email'" in APP and "post('/auth/me/email/confirm'" in APP
    assert "if (tok.password_change_required) { passwordChangeScreen(tok.password_change_reason); return; }" in APP
    assert "{ path: 'admin', label: 'Password policy', q: { tab: 'passwords' }" in APP
    assert "async function adminPasswordPolicy(body)" in APP
    account = APP[APP.index("route('account', async view =>"):]
    account = account[:account.index("\n});\n")]
    assert 'class="form-stack' in account and 'max-width:420px' not in account
    assert ".form-stack { display: grid; gap: 14px;" in CSS


def test_a_wrong_current_password_does_not_sign_out():
    assert "const CREDENTIAL_CHECK = ['/auth/password', '/auth/me/email'," in APP
    api = APP[APP.index("async function api(path, opts = {})"):]
    api = api[:api.index("\n}\n")]
    assert api.index("CREDENTIAL_CHECK.includes(path)") < api.index("logout();")
