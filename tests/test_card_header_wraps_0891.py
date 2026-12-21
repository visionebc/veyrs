"""0.89.1: a long card title grows its header strip instead of being clipped."""
from __future__ import annotations

import pathlib
import re

CONSOLE = pathlib.Path(__file__).resolve().parents[1] / "frontend" / "console"


def test_card_header_strips_have_no_fixed_height():
    css = (CONSOLE / "console.css").read_text(encoding="utf-8")
    rules = re.findall(r"([^{}]*\.card > (?:h2|\.row-between):first-child[^{}]*)\{([^}]*)\}", css)
    strips = [body for sel, body in rules if "margin: -" in body]
    assert len(strips) >= 4, strips            # default + atlas, mono, sentinel
    for body in strips:
        assert re.search(r"(?<![-\w])height\s*:", body) is None, body
        assert "min-height" in body, body


def test_compliance_cards_wrap_name_and_version_as_one_text():
    js = (CONSOLE / "app.js").read_text(encoding="utf-8")
    assert '<h2><span>${esc(f.name)} <span class="muted small">${esc(fwVersion(f.version))}</span></span></h2>' in js
    assert "v${esc(f.version" not in js and "v${esc(fw.version" not in js
    assert "const fwVersion = v => (v ? (/^\\d/.test(v) ? 'v' : '') + v : '');" in js
