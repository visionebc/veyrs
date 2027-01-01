"""0.98.5 (owner request): a search box in the Settings menu."""
from __future__ import annotations

import json
import re
from pathlib import Path

CON = Path(__file__).resolve().parent.parent / "frontend" / "console"
APP = (CON / "app.js").read_text(encoding="utf-8")
CATALOG = json.loads((CON / "i18n" / "en" / "core.json").read_text(encoding="utf-8"))

_block = APP[APP.index("const CONFIGURE_FIND = {"):]
_block = _block[:_block.index("\n};")]
FIND = {k: re.findall(r"'([^']+)'", labels)
        for k, labels in re.findall(r"^  '?([\w:-]+)'?: \[\[(.*?)\]", _block, re.M | re.S)}

_nav = APP[APP.index("{ group: 'Settings', key: 'settings'"):APP.index("/* ── Icons")]


def _targets() -> set[str]:
    """Every page of the Settings group: `path`, or `path:tab` when it has tabs."""
    tabs = set(re.findall(r"path: '([\w-]+)', label: '[^']+',\s*q: \{ tab: '(\w+)' \}", _nav))
    pages = set(re.findall(r"^    \{ path: '([\w-]+)', label:", _nav, re.M))
    return {f"{p}:{t}" for p, t in tabs} | (pages - {p for p, _ in tabs})


def test_every_entry_points_at_a_settings_page_or_tab():
    assert len(FIND) > 30
    assert set(FIND) <= _targets(), sorted(set(FIND) - _targets())


def test_every_page_and_tab_can_be_found_by_its_contents():
    # These are found by their name alone.
    assert _targets() - set(FIND) <= {"integrations:docs", "policies:events", "automation:runs",
                                      "admin:riskregister"}


def test_the_labels_are_strings_the_console_shows():
    # A label is shown next to the hit: it has to exist on screen, translated.
    stale = [(k, x) for k, labels in FIND.items() for x in labels if x not in CATALOG]
    assert not stale, stale


def test_the_search_reads_the_same_rows_as_the_menu():
    # Same filter as the menu: a page switched off never shows up in the search.
    assert "configureFind(sections, term)" in APP
    body = APP[APP.index("function configureFind("):APP.index("const CFG_RAIL_LS")]
    assert ".filter(navShown)" in body
