"""0.51.0 -- tester inbox SI-0018, SI-0019, SI-0020.

* SI-0018: an administrator can edit a user from the console (the PATCH route
  existed, the console never called it), set a local account's password, and
  cannot lock themselves out. A role edit keeps the account's team scope.
* SI-0019: a semicolon CSV as Excel saves it (Tenable.sc column names, a
  quoted multi-line Plugin Output) imports; Plugin Output lands as evidence;
  Findings carries the import button.
* SI-0020: a second factor can be required for ONE account, at creation or
  afterwards; the policy card sits under Access.
"""
from __future__ import annotations

import io
import re
import uuid
from pathlib import Path

from sqlalchemy import select

from tests.conftest import login
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Finding, User, UserRole
from veyrs.services.importers import parsers

API = "/api/v1"
ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "frontend" / "console" / "app.js").read_text(encoding="utf-8")
PW = "Brisk-Orange-Kettle-4417"


def _create(client, headers, **extra) -> dict:
    email = f"u-{uuid.uuid4().hex[:8]}@example.com"
    body = {"email": email, "full_name": "Pat Example", "password": PW, "role_slugs": ["auditor"]}
    body.update(extra)
    r = client.post(f"{API}/users", headers=headers, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _me(client, headers) -> dict:
    return client.get(f"{API}/auth/me", headers=headers).json()


# ------------------------------------------------------------- SI-0018 ---
def test_an_administrator_edits_a_user(client, admin_a):
    u = _create(client, admin_a)
    r = client.patch(f"{API}/users/{u['id']}", headers=admin_a, json={
        "email": "Renamed.Person@Example.com", "full_name": "Pat Renamed", "job_title": "SOC",
        "role_slugs": ["soc-analyst"], "is_active": False})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["email"] == "renamed.person@example.com"
    assert out["full_name"] == "Pat Renamed" and out["job_title"] == "SOC"
    assert out["roles"] == ["soc-analyst"] and out["is_active"] is False


def test_a_null_for_a_required_field_leaves_it_alone(client, admin_a):
    u = _create(client, admin_a)
    r = client.patch(f"{API}/users/{u['id']}", headers=admin_a, json={"email": None, "full_name": None})
    assert r.status_code == 200, r.text
    assert r.json()["email"] == u["email"]


def test_an_address_already_taken_is_a_409(client, admin_a):
    a, b = _create(client, admin_a), _create(client, admin_a)
    r = client.patch(f"{API}/users/{b['id']}", headers=admin_a, json={"email": a["email"]})
    assert r.status_code == 409


def test_an_administrator_cannot_deactivate_or_demote_themselves(client, admin_a):
    me = _me(client, admin_a)
    r = client.patch(f"{API}/users/{me['id']}", headers=admin_a, json={"is_active": False})
    assert r.status_code == 422
    r = client.patch(f"{API}/users/{me['id']}", headers=admin_a, json={"role_slugs": ["auditor"]})
    assert r.status_code == 422
    # Re-sending the roles one already has is not a change, and is accepted.
    r = client.patch(f"{API}/users/{me['id']}", headers=admin_a,
                     json={"role_slugs": me.get("roles") or ["org-admin"], "full_name": "Admin Renamed"})
    assert r.status_code == 200, r.text


def test_a_role_edit_keeps_the_team_scope(client, admin_a, org_a):
    t = client.post(f"{API}/teams", headers=admin_a, json={"name": "Blue", "slug": f"blue-{uuid.uuid4().hex[:6]}"})
    assert t.status_code == 201, t.text
    u = _create(client, admin_a, scope_team_ids=[t.json()["id"]])
    r = client.patch(f"{API}/users/{u['id']}", headers=admin_a, json={"role_slugs": ["soc-analyst"]})
    assert r.status_code == 200, r.text
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        teams = s.execute(select(UserRole.team_id).where(UserRole.user_id == uuid.UUID(u["id"]))).scalars().all()
    assert teams and None not in teams, "a role edit widened a team-scoped account to estate-wide"


def test_an_administrator_sets_a_password(client, admin_a, org_a):
    u = _create(client, admin_a)
    weak = client.post(f"{API}/users/{u['id']}/password", headers=admin_a, json={"password": "short"})
    assert weak.status_code == 422
    r = client.post(f"{API}/users/{u['id']}/password", headers=admin_a,
                    json={"password": "Fresh-Granite-Window-2290", "require_password_change": True})
    assert r.status_code == 200, r.text
    assert r.json()["password_state"] == "change_required"
    tok = login(client, u["email"], org_a[1], "Fresh-Granite-Window-2290")
    assert tok["access_token"]
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        from veyrs.models.audit import AuditLog
        rows = s.execute(select(AuditLog).where(AuditLog.action == "user.password_set",
                                                AuditLog.object_id == str(u["id"]))).scalars().all()
    assert rows and "password_hash" not in str(rows[0].changes)


def test_a_directory_account_gets_no_veyrs_password(client, admin_a, org_a):
    u = _create(client, admin_a)
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        s.get(User, uuid.UUID(u["id"])).ldap_dn = "CN=Pat,OU=People,DC=example,DC=com"
        s.commit()
    r = client.post(f"{API}/users/{u['id']}/password", headers=admin_a, json={"password": "Fresh-Granite-Window-2290"})
    assert r.status_code == 422


def test_the_console_edits_users():
    assert "data-edit-user" in APP and "async function editUser(u)" in APP
    fn = APP[APP.index("async function editUser(u)"):]
    fn = fn[:fn.index("async function scopeUser")]
    assert "patch('/users/' + u.id, body)" in fn
    assert "post(`/users/${u.id}/password`" in fn
    assert "if (!same)" in fn, "roles must be sent only when they changed"


# ------------------------------------------------------------- SI-0020 ---
def test_two_factor_required_for_one_account(client, admin_a, org_a):
    u = _create(client, admin_a, require_mfa=True)
    assert u["mfa_required"] is True
    r = client.post(f"{API}/auth/login", json={"email": u["email"], "password": PW, "organization": org_a[1]})
    assert r.status_code == 200, r.text
    assert r.json()["mfa_enrollment_required"] is True and not r.json().get("refresh_token")
    # Another account of the same organization is untouched.
    other = _create(client, admin_a)
    r = client.post(f"{API}/auth/login", json={"email": other["email"], "password": PW, "organization": org_a[1]})
    assert r.json()["mfa_enrollment_required"] is False


def test_two_factor_can_be_required_after_the_first_sign_in(client, admin_a, org_a):
    u = _create(client, admin_a)
    assert login(client, u["email"], org_a[1], PW)["mfa_enrollment_required"] is False
    r = client.patch(f"{API}/users/{u['id']}", headers=admin_a, json={"mfa_required": True})
    assert r.status_code == 200 and r.json()["mfa_required"] is True
    assert login(client, u["email"], org_a[1], PW)["mfa_enrollment_required"] is True
    client.patch(f"{API}/users/{u['id']}", headers=admin_a, json={"mfa_required": False})
    assert login(client, u["email"], org_a[1], PW)["mfa_enrollment_required"] is False


def test_the_console_offers_it_and_the_policy_sits_under_access():
    assert "name=\"require_mfa\"" in APP and "require_mfa: !!r.require_mfa" in APP
    assert "name=\"mfa_required\"" in APP
    pw = APP[APP.index("} else if (tab === 'passwords') {"):]
    assert "await mfaPolicyCard($('#mfa-policy-card'))" in pw[:900]


# ------------------------------------------------------------- SI-0019 ---
HEADER = ("Plugin;Plugin Name;Plugin Display;Plugin URL;Repository;Severity;Family;First Discovered;"
          "Last Observed;CVE;See Also;Exploit;Plugin Output;Patch Publication Date;IP Address;Port;Hostname;"
          "Hostname Display;ContactByHostname;AppId;BS Name;Notes;Feedback;Feedback Contact (email);"
          "False-Positive (x);Snooze until (dd.mm.yyyy);Patched until (dd.mm.yyyy);Exception until (dd.mm.yyyy);"
          "I-Risk Propability (0-5);I-Risk Impact (0-5);R-Risk Propability (0-5);R-Risk Impact (0-5);"
          "Contact App;Contact OS")


def _row(plugin, name, sev, cve, output, ip, port, host) -> str:
    cells = [plugin, name, "", "", "Repo", sev, "General", "01.10.2026", "28.11.2026", cve, "", "No",
             output, "", ip, port, host] + [""] * 17
    return ";".join(cells)


def _tenable_csv(encoding: str = "utf-8-sig") -> bytes:
    # A quoted Plugin Output full of commas over several lines, longer than
    # the 4 KB the old sniffer read: it guessed "," and found no title column.
    long_output = '"' + ("Path : C:\\Program Files, Inc.\nInstalled version : 3.0.2, Fixed : 3.0.12\n" * 80) + '"'
    lines = [HEADER,
             _row("187001", "OpenSSL < 3.0.12 Multiple Vulnerabilities", "High",
                  "CVE-2023-5678, CVE-2023-5363", long_output, "192.0.2.11", "0", ""),
             _row("157288", "TLS Version 1.1 Deprecated Protocol (Zürich)", "Medium", "",
                  '"TLSv1.1 enabled on 443"', "192.0.2.10", "443", "web01.example.test")]
    return ("\r\n".join(lines) + "\r\n").encode(encoding)


def test_the_semicolon_export_parses_in_both_excel_encodings():
    for enc in ("utf-8-sig", "cp1252"):
        recs = list(parsers.parse_csv(_tenable_csv(enc)))
        assert len(recs) == 2, enc
        a, b = recs
        assert a.plugin_id == "187001" and a.severity == "High" and a.ip_address == "192.0.2.11"
        assert a.cve_ids == ["CVE-2023-5678", "CVE-2023-5363"]
        assert a.evidence["output"].startswith("Path : C:") and len(a.evidence["output"]) <= 4000
        assert a.evidence["first_seen"] == "01.10.2026" and a.evidence["last_seen"] == "28.11.2026"
        assert b.hostname == "web01.example.test" and b.port == 443 and "Zürich" in b.title


def test_the_semicolon_export_imports(client, admin_a, org_a):
    r = client.post(f"{API}/integrations/imports", headers=admin_a,
                    files={"file": ("tenable.csv", io.BytesIO(_tenable_csv()), "text/csv")},
                    data={"dry_run": "false", "create_assets": "true"})
    assert r.status_code == 201, r.text
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        n = len(s.execute(select(Finding.id).where(Finding.organization_id == org_a[0])).all())
    assert n == 2


def test_findings_carries_the_import_button():
    view = APP[APP.index("route('findings', listView({"):]
    actions = view[view.index("  actions: () =>"):]
    actions = actions[:actions.index("\n  emptyHint:")]
    # The import link is in the Findings actions and only behind importer:write.
    assert re.search(r"can\('importer:write'\)\s*\?\s*'<a [^']*href=\"#/integrations\?tab=import\">Import scan results</a>'",
                     actions), actions
    assert "typeof actions === 'function' ? actions() : actions" in APP
