"""Sidebar open state. REVISED in 0.50.4 (owner request): an accordion that
follows the page, the same rule as the Settings menu (0.50.3).

History: 0.3x kept the open set per browser (exclusive per level); 0.44.0
made groups start open and remembered the closed ones. The owner now asks
that clicking one folds the others and that the menu holding the current
link is the open one. So:

* On every page only the group holding the current link is open (its header
  lit with `.here`), and inside it only the item holding it shows its
  sub-pages (`open: true` items such as Dashboards always do).
* Opening another group or item folds the others; clicking the open one folds
  it. Those clicks are transient: the next navigation follows the page again.
* Nothing about open state is persisted; the old keys are removed once. Only
  the icon rail is remembered.
"""
from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP_JS = ROOT / "frontend" / "console" / "app.js"
CSS = ROOT / "frontend" / "console" / "console.css"


def _src() -> str:
    return APP_JS.read_text(encoding="utf-8")


def test_only_the_rail_is_persisted_and_the_old_keys_are_removed():
    src = _src()
    m = re.search(r"^const NAV_LS = \{(.+?)\};$", src, re.MULTILINE)
    assert m and m.group(1).strip() == "rail: 'veyrs.nav.rail'"
    for k in ("veyrs.nav.open.groups", "veyrs.nav.open.items", "veyrs.nav.closed.groups"):
        assert f"'{k}'" in src  # in the one-off removal list
    assert ".forEach(k => localStorage.removeItem(k));" in src
    for gone in ("navReadSet", "navSave", "navSelect", "navClosed", "navOpen", "navGroupHoldsActive"):
        assert gone not in src, gone


def test_open_state_follows_the_page_unless_the_operator_picked():
    src = _src()
    assert "const open = navPick.group === undefined ? holdsActive : navPick.group === g.key;" in src
    assert ("const subOpen = kids.length > 0 && (!!i.open || "
            "(navPick.item === undefined ? isActive : navPick.item === i.path));") in src
    # A new page resets the picks, so the menu shows where you are.
    m = re.search(r"^function navFollow\(active\) \{(.+?)\n\}$", src, re.DOTALL | re.MULTILINE)
    assert m
    body = m.group(1)
    assert "if (navPick.at === active) return;" in body
    assert "navPick.group = undefined;" in body and "navPick.item = undefined;" in body
    render = src[src.index("function renderNav(active, params) {"):][:200]
    assert "navFollow(active);" in render


def test_both_levels_are_an_accordion():
    src = _src()
    assert "navPick.item = cur === k ? '' : k;" in src
    assert "navPick.group = cur === k ? '' : k;" in src
    # "cur" is what is open on screen right now: the pick, or the page's own.
    assert "const cur = navPick.item === undefined ? navCtx.name : navPick.item;" in src
    assert "const cur = navPick.group === undefined ? navGroupOf(navCtx.name) : navPick.group;" in src
    # The group is resolved by its items (route paths), never by its key.
    assert "const navGroupOf = name => (NAV.find(g => !g.pin && g.items.some(i => navHolds(i, name))) || {}).key;" in src


def test_the_group_holding_the_page_is_lit():
    src = _src()
    assert "class=\"nav-group${holdsActive ? ' here' : ''}\"" in src
    assert ".nav-group.here { color: var(--nav-text-active); }" in CSS.read_text(encoding="utf-8")


def test_dashboards_are_always_expanded():
    """0.44.1 (owner request): the Dashboards sub-menu is always open, with no caret."""
    src = _src()
    line = next(l for l in src.splitlines() if "{ path: 'dashboard', label: 'Dashboards'" in l)
    assert "open: true" in line
    assert "const caret = kids.length && !i.open" in src
    assert "i.path === k && i.open))) return;" in src, "its toggle must be refused, not flipped"
