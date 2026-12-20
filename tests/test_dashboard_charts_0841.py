"""0.84.1: posture dashboard charts never emit SVG marks without a style.

An SVG shape whose class no stylesheet defines is filled black; the flow widget
drew `line-in` / `line-out` (and `*-dot`) that way.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "frontend" / "console"
DASH = (ROOT / "modules" / "dashboards.js").read_text()
APP = (ROOT / "app.js").read_text()
CSS = (ROOT / "console.css").read_text() + (ROOT / "modules" / "dashboards.css").read_text()


def test_flow_widget_reuses_the_overview_chart():
    assert "VEYRS.flowColumns(d.points" in DASH
    export = APP[APP.index("window.VEYRS = Object.freeze({"):]
    assert re.search(r"\bflowColumns\b", export)


def test_line_chart_classes_are_all_styled():
    for cls in set(re.findall(r"cls: '([a-z-]+)'", DASH)):
        assert re.search(r"\.%s\b" % re.escape(cls), CSS), cls
    assert '-dot"' not in DASH


def test_an_all_zero_window_is_not_drawn():
    assert "!all.some(v => v)" in DASH
