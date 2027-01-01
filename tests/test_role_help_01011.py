"""0.101.1 -- every built-in role is described in the docs, with an (i) beside it."""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "site"))

import build  # noqa: E402
from veyrs.security.permissions import BUILTIN_ROLES, expand  # noqa: E402


def _page(key):
    return (ROOT / "docs" / f"{key}.md").read_text(encoding="utf-8")


def test_every_role_has_a_card_with_exactly_its_permissions():
    cards = build.role_cards(_page(build.ROLE_DOC))
    assert set(cards) == set(BUILTIN_ROLES)
    for slug, role in BUILTIN_ROLES.items():
        name, card = cards[slug]
        assert name == build._plain(build._inline(role["name"]))
        if role["permissions"] != ["*:*"]:
            assert set(re.findall(r"<code>(\w+:\w+)</code>", card)) == expand(role["permissions"]), slug


def test_the_icon_sits_beside_every_role_of_every_role_table():
    cards = build.role_cards(_page(build.ROLE_DOC))
    for key in (build.ROLE_DOC, "security/authorization"):
        out = build.role_help(build.render(_page(key), rich=True)[0], cards)
        for slug in BUILTIN_ROLES:
            assert out.count(f'popovertarget="role-{slug}"') == 1, (key, slug)
            assert out.count(f'id="role-{slug}"') == 1, (key, slug)


def test_a_table_that_is_not_about_roles_is_left_alone():
    body = build.render("| Report | Use |\n|---|---|\n| `executive` | Monthly |\n", rich=True)[0]
    assert build.role_help(body, {"executive": ("Executive", "x")}) == body
