"""0.52.0 -- change the organization slug; choose the two-factor methods.

* The slug (what people type at sign-in) can be changed; the old one keeps
  resolving (services/org_slug.py) so nobody is locked out and no firewall
  feed or webhook URL breaks.
* Bootstrap (docker/init.sh, install.sh) only runs on an empty database:
  matching the .env slug + e-mail re-created an organization after a rename.
* An organization chooses which second-factor methods people may set up.
"""
from __future__ import annotations

import uuid
from pathlib import Path

from tests.conftest import ADMIN_PASSWORD
from veyrs.db import SessionLocal
from veyrs.security import mfa_delivery
from veyrs.services import org_slug

API = "/api/v1"
ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "frontend" / "console" / "app.js").read_text(encoding="utf-8")
INIT = (ROOT / "docker" / "init.sh").read_text(encoding="utf-8")
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")


def _login(client, email, slug):
    return client.post(f"{API}/auth/login",
                       json={"email": email, "password": ADMIN_PASSWORD, "organization": slug})


def _new_slug() -> str:
    return f"renamed-{uuid.uuid4().hex[:8]}"


# ------------------------------------------------------------- the slug ---
def test_the_slug_changes_and_the_old_one_still_signs_in(client, admin_a, org_a):
    org_id, old, email = org_a
    new = _new_slug()
    r = client.put(f"{API}/organization/slug", headers=admin_a, json={"slug": new.upper()})
    assert r.status_code == 200, r.text
    assert r.json()["slug"] == new and r.json()["previous_slugs"] == [old]
    assert _login(client, email, new).status_code == 200
    assert _login(client, email, old).status_code == 200, "the old slug locked people out"
    assert _login(client, email, "no-such-org-x").status_code == 401
    org = client.get(f"{API}/organization", headers=admin_a).json()
    assert org["slug"] == new and org["previous_slugs"] == [old]


def test_going_back_to_the_old_slug_drops_it_from_the_aliases(client, admin_a, org_a):
    old = org_a[1]
    new = _new_slug()
    assert client.put(f"{API}/organization/slug", headers=admin_a, json={"slug": new}).status_code == 200
    r = client.put(f"{API}/organization/slug", headers=admin_a, json={"slug": old})
    assert r.status_code == 200, r.text
    assert r.json()["slug"] == old and r.json()["previous_slugs"] == [new]


def test_a_slug_or_alias_of_another_organization_is_refused(client, admin_a, admin_b, org_a, org_b):
    assert client.put(f"{API}/organization/slug", headers=admin_a, json={"slug": org_b[1]}).status_code == 422
    # B renames; A may not take B's old slug either (it still signs B's people in).
    old_b = org_b[1]
    assert client.put(f"{API}/organization/slug", headers=admin_b, json={"slug": _new_slug()}).status_code == 200
    assert client.put(f"{API}/organization/slug", headers=admin_a, json={"slug": old_b}).status_code == 422
    assert client.put(f"{API}/organization/slug", headers=admin_a, json={"slug": "Bad Slug!"}).status_code == 422


def test_an_exact_slug_wins_over_an_alias(org_a, org_b):
    with SessionLocal() as s:
        org_slug.change(s, org_a[0], _new_slug())
        s.commit()
        assert org_slug.find(s, org_a[1]).id == org_a[0]      # alias
        assert org_slug.find(s, org_b[1]).id == org_b[0]      # exact
        assert org_slug.find(s, "  " + org_a[1].upper()).id == org_a[0]


def test_an_alias_never_shadows_another_organizations_real_slug(org_a, org_b):
    # change() refuses to create this; data written another way must still not
    # send B's people to A.
    from veyrs.models import Organization
    with SessionLocal() as s:
        a = s.get(Organization, org_a[0])
        a.settings = dict(a.settings or {}, previous_slugs=[org_b[1]])
        s.commit()
        assert org_slug.find(s, org_b[1]).id == org_b[0]


def test_external_entry_points_resolve_previous_slugs():
    for rel in ("backend/veyrs/features/sentinel/api.py", "backend/veyrs/features/soar/api.py",
                "backend/veyrs/cli.py"):
        assert "org_slug_service.find(" in (ROOT / rel).read_text(encoding="utf-8"), rel
    auth = (ROOT / "backend/veyrs/api/v1/auth.py").read_text(encoding="utf-8")
    assert auth.count("org_slug_service.find(") >= 4      # login, reset, JIT, SSO start


def test_bootstrap_runs_only_on_an_empty_database():
    assert 'cur.execute("SELECT 1 FROM users LIMIT 1")' in INIT
    assert "o.slug = %s" not in INIT, "init.sh matches the .env slug again: a rename re-bootstraps"
    assert "select 1 from users limit 1" in INSTALL
    assert "where o.slug = '${ORG_SLUG}'" not in INSTALL


def test_the_console_changes_the_slug():
    assert "put('/organization/slug', { slug: next })" in APP
    assert "localStorage.setItem('veyrs.org', next)" in APP


# ---------------------------------------------------------- MFA methods ---
def test_methods_default_to_all_and_can_be_narrowed(client, admin_a, monkeypatch):
    monkeypatch.setattr(mfa_delivery.settings, "smtp_host", "relay.test")
    st = client.get(f"{API}/mfa-policy", headers=admin_a).json()
    assert st["methods"] == ["totp", "email", "telegram"]
    assert set(st["users_by_method"]) == {"totp", "email", "telegram"}
    r = client.put(f"{API}/mfa-policy", headers=admin_a, json={"methods": ["totp"]})
    assert r.status_code == 200, r.text
    assert r.json()["methods"] == ["totp"] and r.json()["require_mfa"] is False
    me = client.get(f"{API}/auth/mfa", headers=admin_a).json()
    assert me["available"]["email"] is False and me["installed"]["email"] is True
    refused = client.post(f"{API}/auth/mfa/enroll", headers=admin_a, json={"method": "email"})
    assert refused.status_code == 409 and refused.json()["detail"]["error"] == "mfa_method_disabled"
    assert client.post(f"{API}/auth/mfa/enroll", headers=admin_a, json={
        "method": "totp", "current_password": ADMIN_PASSWORD}).status_code == 200


def test_a_policy_nobody_could_enrol_under_is_refused(client, admin_a, monkeypatch):
    monkeypatch.setattr(mfa_delivery.settings, "smtp_host", "")
    monkeypatch.setattr(mfa_delivery.settings, "telegram_bot_token", "")
    assert client.put(f"{API}/mfa-policy", headers=admin_a, json={"methods": []}).status_code == 422
    assert client.put(f"{API}/mfa-policy", headers=admin_a, json={"methods": ["email"]}).status_code == 422
    assert client.put(f"{API}/mfa-policy", headers=admin_a, json={}).status_code == 422


def test_require_mfa_alone_leaves_the_methods_alone(client, admin_a):
    assert client.put(f"{API}/mfa-policy", headers=admin_a, json={"methods": ["totp"]}).status_code == 200
    r = client.put(f"{API}/mfa-policy", headers=admin_a, json={"require_mfa": True})
    assert r.status_code == 200 and r.json()["methods"] == ["totp"] and r.json()["require_mfa"] is True


def test_the_console_offers_the_switches():
    assert "put('/mfa-policy', { methods })" in APP
    assert "'Turned off by your organization.'" in APP
