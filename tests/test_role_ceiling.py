"""SEC-06 -- `role:admin` has a ceiling: nobody grants more than they hold.

A custom role editor (role:admin without the rest) cannot create a role with
permissions it lacks, cannot add such permissions to a role it holds, and
cannot make anybody an `org-admin`.
"""
from __future__ import annotations

import uuid

from tests.conftest import ADMIN_PASSWORD, auth_headers


def _editor(client, admin_h, slug) -> tuple[dict, str, str]:
    perms = ["role:admin", "role:read", "user:read", "user:write"]
    role_slug = f"editor-{uuid.uuid4().hex[:6]}"
    r = client.post("/api/v1/roles", headers=admin_h,
                    json={"name": "Role editor", "slug": role_slug, "permissions": perms})
    assert r.status_code == 201, r.text
    email = f"editor-{uuid.uuid4().hex[:6]}@{slug}.test"
    r = client.post("/api/v1/users", headers=admin_h,
                    json={"email": email, "full_name": "Role Editor", "password": ADMIN_PASSWORD,
                          "role_slugs": [role_slug]})
    assert r.status_code == 201, r.text
    return auth_headers(client, email, slug), r.json()["id"], role_slug


def test_a_role_editor_cannot_create_a_role_above_itself(client, org_a, admin_a):
    _, slug, _ = org_a
    h, _uid, _role = _editor(client, admin_a, slug)
    r = client.post("/api/v1/roles", headers=h,
                    json={"name": "Everything", "slug": "everything", "permissions": ["*:*"]})
    assert r.status_code == 403 and "do not hold" in r.text
    r = client.post("/api/v1/roles", headers=h,
                    json={"name": "Readers", "slug": f"r-{uuid.uuid4().hex[:6]}",
                          "permissions": ["user:read"]})
    assert r.status_code == 201, r.text


def test_a_role_editor_cannot_widen_a_role_it_holds(client, org_a, admin_a):
    _, slug, _ = org_a
    h, _uid, role_slug = _editor(client, admin_a, slug)
    roles = client.get("/api/v1/roles", headers=h).json()
    role_id = next(r["id"] for r in roles if r["slug"] == role_slug)
    r = client.patch(f"/api/v1/roles/{role_id}", headers=h,
                     json={"permissions": ["role:admin", "role:read", "user:read", "user:write",
                                           "platform:admin"]})
    assert r.status_code == 403
    # Narrowing is always allowed.
    r = client.patch(f"/api/v1/roles/{role_id}", headers=h,
                     json={"permissions": ["role:admin", "role:read", "user:read"]})
    assert r.status_code == 200, r.text


def test_a_role_editor_cannot_mint_an_org_admin(client, org_a, admin_a):
    _, slug, _ = org_a
    h, _uid, _role = _editor(client, admin_a, slug)
    r = client.post("/api/v1/users", headers=h,
                    json={"email": f"acc-{uuid.uuid4().hex[:6]}@{slug}.test", "full_name": "Accomplice",
                          "password": ADMIN_PASSWORD, "role_slugs": ["org-admin"]})
    assert r.status_code == 403 and "org-admin" in r.text
