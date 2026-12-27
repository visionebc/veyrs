"""0.89.2: Compliance cards line up their title, description and publisher across a row."""
from __future__ import annotations

import pathlib
import re

CONSOLE = pathlib.Path(__file__).resolve().parents[1] / "frontend" / "console"


def test_compliance_cards_are_subgrid_rows_matching_their_children():
    css = (CONSOLE / "console.css").read_text(encoding="utf-8")
    rule = re.search(r"\.fw-grid > \.fw-card \{([^}]*)\}", css).group(1)
    assert "grid-template-rows: subgrid" in rule
    span = int(re.search(r"grid-row: span (\d+)", rule).group(1))
    js = (CONSOLE / "app.js").read_text(encoding="utf-8")
    card = re.search(r'<a class="card fw-card"[^>]*>(.*?)</a>', js, re.S).group(1)
    # in-flow children of the card = the subgrid rows it spans
    assert len(re.findall(r"^\s*<(h2|p)\b", card, re.M)) == span
    assert '<div class="grid cols-2 fw-grid">' in js
    # subgrid items keep both margins (no collapsing): the paragraphs drop their top one
    assert ".fw-grid > .fw-card > p { margin-top: 0; }" in css
