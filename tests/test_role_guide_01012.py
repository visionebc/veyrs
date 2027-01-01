"""0.101.2 -- the (i) beside a role in the console says what that role can do."""
from __future__ import annotations

import re
from pathlib import Path

from veyrs.security import role_guide
from veyrs.security.permissions import BUILTIN_ROLES, expand

APP = (Path(__file__).resolve().parent.parent / "frontend/console/app.js").read_text(encoding="utf-8")
API = "/api/v1"


def test_every_built_in_role_is_fully_described():
    for slug, role in BUILTIN_ROLES.items():
        assert not role_guide.undescribed(role["permissions"]), slug
        guide = role_guide.explain(role["permissions"])
        assert not set(guide["can"]) & set(guide["cannot"]), slug
        if role["permissions"] != ["*:*"]:
            assert set(guide["permissions"]) == expand(role["permissions"]), slug


def test_the_guide_follows_the_permissions():
    manager = role_guide.explain(BUILTIN_ROLES["security-manager"]["permissions"])
    assert any("Re-score a finding" in t for t in manager["can"])
    assert any("Accept a risk with the button" in t for t in manager["cannot"])
    assert role_guide.explain(["*:*"])["cannot"] == []


def test_the_api_describes_built_in_and_custom_roles(client, admin_a):
    made = client.post(f"{API}/roles", headers=admin_a, json={
        "name": "Asset cleaner", "slug": "asset-cleaner-01012", "permissions": ["asset:read", "asset:delete"]})
    assert made.status_code == 201, made.text
    roles = {r["slug"]: r for r in client.get(f"{API}/roles", headers=admin_a).json()}
    assert roles["asset-cleaner-01012"]["guide"]["can"] == ["Delete assets"]
    assert roles["read-only"]["guide"]["reads"]


def test_every_role_list_of_the_console_carries_the_icon():
    # one helper builds the three pickers; no hand-made one may come back without the (i)
    assert len(re.findall(r"\$\{roleChoices\(", APP)) == 3
    assert len(re.findall(r'name="role:', APP)) == 1
    assert '<select name="role">' not in APP
