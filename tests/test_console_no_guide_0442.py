"""0.44.2 (owner request): the Getting Started page is removed completely."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "frontend" / "console" / "app.js").read_text(encoding="utf-8")
CSS = (ROOT / "frontend" / "console" / "console.css").read_text(encoding="utf-8")


def test_no_route_menu_entry_icon_or_link_remains():
    assert "route('guide'" not in APP and "path: 'guide'" not in APP
    assert "#/guide" not in APP and "Getting Started" not in APP
    assert not re.search(r"^  guide: '", APP, re.M), "the guide icon is dead without its menu entry"


def test_its_own_styles_are_gone_and_shared_ones_stay():
    for cls in ("guide-steps", "step-card"):
        assert f".{cls}" not in CSS
    assert not re.search(r"(?<!wf-)\.step-num\b", CSS)
    # The scanner page still draws its claim -> import chain with these.
    for cls in ("guide-chain", "chain-node", "guide-list"):
        assert f".{cls}" in CSS and cls in APP
