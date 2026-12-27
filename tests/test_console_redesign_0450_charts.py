"""Guards for the 0.45.0 console redesign: charts and data visualization.

Pins the decisions that would quietly erode:
- charts are drawn at their real pixel width (no scaled 720-unit picture);
- severity MARKS and severity TEXT are separate tokens (--sev-* / --veyrs-*);
- non-severity series use the categorical --series-* order;
- histograms read low to high, left to right;
- the hover layer also works from the keyboard, value first;
- the dashboard layout rules (KPI orphan, tablet span 6, donut legend);
- forced-colours keeps div-drawn marks visible.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = ROOT / "frontend" / "console"
RAW_CSS = (CONSOLE / "console.css").read_text(encoding="utf-8")
CSS = re.sub(r"/\*.*?\*/", "", RAW_CSS, flags=re.DOTALL)
JS = (CONSOLE / "app.js").read_text(encoding="utf-8")
NODE = shutil.which("node") or "/root/.nvm/versions/node/v20.20.2/bin/node"


def _fn(name: str) -> str:
    start = JS.index(f"function {name}(")
    return JS[start:JS.index("\n}\n", start)]


def _charts_section() -> str:
    a = RAW_CSS.index("0.45.0 redesign: charts and data visualization")
    return RAW_CSS[a:RAW_CSS.index("(end of charts section)", a)]


def _theme_overrides(theme: str) -> dict[str, str]:
    sec = _charts_section()
    m = re.search(r':root\[data-theme="%s"\] \{(.+?)\}' % theme, sec, re.DOTALL)
    assert m, f"charts section lost its {theme} token block"
    body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.DOTALL)
    return {k: v.strip() for k, v in re.findall(r"(--[\w-]+)\s*:\s*([^;]+);", body)}


# ── Real pixel width ────────────────────────────────────────────────────
def test_charts_are_redrawn_at_their_host_width():
    assert "function chartHost(draw)" in JS
    assert "new ResizeObserver(" in JS and "h.innerHTML = h._draw(w)" in JS
    for fn in ("trendChart", "flowColumns"):
        body = _fn(fn)
        assert "chartHost(draw)" in body, f"{fn} is back to a fixed viewBox"
        assert 'width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"' in body
        assert "const W = 720" not in body
    assert re.search(r"\.chart-host > svg \{[^}]*width: 100%", CSS)


def test_the_draw_in_animation_covers_any_line_length():
    assert 'class="trend-line" pathLength="1"' in _fn("trendChart")
    assert "stroke-dasharray: 2000" not in CSS
    assert re.search(r"\.trend \.trend-line \{[^}]*stroke-dasharray: 1;", CSS)


def test_kpi_spark_keeps_its_stroke_and_skips_stubs():
    body = _fn("kpiSpark")
    assert 'vector-effect="non-scaling-stroke"' in body
    assert "known.length < 4" in body


def test_the_dead_svg_sparkline_is_gone():
    assert "<svg" not in _fn("sparkline")


# ── Colour ─────────────────────────────────────────────────────────────
def test_severity_marks_use_mark_tokens_and_text_keeps_ink():
    m = re.search(r"const sevColour = k => \(\{(.+?)\}", JS, re.DOTALL)
    assert m and "var(--sev-critical)" in m.group(1) and "--veyrs-" not in m.group(1)
    assert "const sevInk = k =>" in JS
    for theme in ("dark", "light"):
        t = _theme_overrides(theme)
        for k in ("--sev-critical", "--sev-high", "--sev-medium", "--sev-low", "--sev-info",
                  "--series-1", "--series-2", "--series-3", "--series-4"):
            assert re.fullmatch(r"#[0-9A-Fa-f]{6}", t.get(k, "")), f"{theme}: {k} missing"
        assert t["--chart-in"] == "var(--series-1)" and t["--chart-out"] == "var(--series-2)"
        assert t["--chart-risk"] == "var(--series-1)"
    for sev, tok in (("critical", "critical"), ("high", "high"), ("medium", "medium"),
                     ("low", "low"), ("informational", "info")):
        assert f".pill.sev-{sev}::before {{ background: var(--sev-{tok}); }}" in CSS


def _rgb(h):
    return tuple(int(h[i:i + 2], 16) / 255 for i in (1, 3, 5))


def _lum(c):
    f = lambda v: v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = map(f, c)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _ratio(a, b):
    x, y = sorted((_lum(a), _lum(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


SURFACE = {"dark": "#0F131B", "light": "#FFFFFF"}


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_series_marks_hold_3_to_1_on_the_card(theme):
    t = _theme_overrides(theme)
    for k in ("--series-1", "--series-2", "--series-3", "--series-4"):
        assert _ratio(_rgb(t[k]), _rgb(SURFACE[theme])) >= 3, f"{theme} {k}"


def test_de_olived_light_text_holds_AA_on_its_own_tint():
    """test_console_contrast reads the Part 2 theme block; the light severity
    text overrides live in the charts section, so they are checked here with
    the same method (text over p x colour + (1 - p) x fill)."""
    t = _theme_overrides("light")
    for k in ("--veyrs-high", "--veyrs-medium", "--veyrs-warning"):
        c = _rgb(t[k])
        for fill in ("#FFFFFF", "#F6F7F9"):
            bg = _rgb(fill)
            for p in (0.13, 0.14):
                tint = tuple(p * a + (1 - p) * b for a, b in zip(c, bg))
                assert _ratio(c, tint) >= 4.5, f"{k} on {p:.0%} tint over {fill}"


def test_status_is_not_used_as_series_identity():
    exec_ = _fn("execDash")
    assert "tone('crit', x.kev_open)" in exec_, "KEV is critical everywhere else"
    assert "breach_ratio > 0 ? 'var(--veyrs-critical)'" not in exec_
    assert "meter(" not in _fn("slaDash"), "the ring already carries the SLA ratio"
    assert "bandMark(Number(r.compliance_ratio), 0.9)" in _fn("slaDash")


# ── Hover / keyboard layer ──────────────────────────────────────────────
def test_tooltips_cover_the_donut_and_follow_focus():
    block = JS[JS.index("/* One tooltip for every chart."):JS.index("const routes = {};")]
    assert ".donut-wrap" in re.search(r"const CHART = '([^']+)'", block).group(1)
    assert "addEventListener('focusin'" in block
    assert "createElement('strong')" in block and "textContent" in block
    assert "innerHTML" not in block, "tip text must go in as text"
    assert "function chartRove(" in JS and "ArrowRight" in JS
    assert re.search(r"\.trend \.hitg:is\(:hover, :focus-within\) :is\(\.xhair, \.xdot\)", CSS)
    assert 'title="${shown}&#10;' in _fn("rankedBars")
    assert "<title>${said}</title>" in _fn("ring")


# ── Layout ──────────────────────────────────────────────────────────────
def test_kpi_value_uses_proportional_figures():
    assert re.search(r"\.stat \.value \{[^}]*proportional-nums", CSS)


def test_dashboard_panels_pair_up_on_tablets():
    resp = RAW_CSS[RAW_CSS.index("/* ── Responsive"):]
    m900 = resp[resp.index("@media (max-width: 900px)"):]
    m900 = m900[:m900.index("\n}\n")]
    assert ".dash > *" not in m900
    m640 = resp[resp.index("@media (max-width: 640px)"):]
    m640 = m640[:m640.index("\n}\n")]
    assert ".dash > * { grid-column: span 12; }" in m640


def test_kpi_strip_never_orphans_a_tile():
    assert ".kpis > :last-child:nth-child(odd) { grid-column: 1 / -1; }" in CSS
    assert ".kpis:has(> :nth-child(5):last-child) { grid-template-columns: repeat(6, minmax(0, 1fr)); }" in CSS


def test_donut_legend_cannot_overflow_its_card():
    assert ".card:has(> .donut-wrap) { container-type: inline-size; }" in CSS
    assert "@container (max-width: 420px)" in CSS
    assert "minmax(70px, auto) 1fr 44px 34px" not in CSS


def test_forced_colours_keep_div_marks():
    # Several forced-colors blocks exist (charts, shell); take the one that
    # carries the chart marks rather than assuming it is the last.
    blocks = CSS.split("@media (forced-colors: active)")[1:]
    fc = next((b for b in blocks if ".bar-fill" in b), "")
    for sel in (".bar-fill", ".split-fill", ".hist-bar", ".stack-seg", ".lt-row i", ".legend .sw"):
        assert sel in fc
    assert "forced-color-adjust: none" in fc


def test_histogram_has_no_fake_grid_or_fade():
    assert not re.search(r"\.hist \{[^}]*background-image", CSS)
    assert not re.search(r"\.hist-bar \{[^}]*linear-gradient", CSS)


# ── Behaviour (node) ────────────────────────────────────────────────────
@pytest.mark.skipif(not Path(NODE).exists(), reason="node not installed on this host")
def test_histogram_order_axis_steps_and_labels(tmp_path):
    src = "\n".join([
        "const esc = s => String(s); const fmtNum = n => String(n);",
        _fn("histogram") + "\n}",
        JS[JS.index("function xLabelIdx("):JS.index("/* Line chart with axes")],
        """
const h = histogram({'9.0-10.0': 3, '7.0-8.9': 2, '4.0-6.9': 1, '0.0': 0, 'unscored': 4}, 'CVSS');
const axis = [...h.split('hist-axis')[1].matchAll(/<span>([^<]+)<\\/span>/g)].map(m => m[1]);
const labels = [12, 30, 52].map(n => xLabelIdx(n, 600));
console.log(JSON.stringify({ axis, labels, steps: [20, 30, 40, 60, 100].map(cleanStep) }));
""",
    ])
    f = tmp_path / "h.js"
    f.write_text(src, encoding="utf-8")
    out = json.loads(subprocess.run([NODE, str(f)], capture_output=True, text=True, check=True).stdout)
    assert out["axis"] == ["0.0", "4.0-6.9", "7.0-8.9", "9.0-10.0", "unscored"]
    for idx, n in zip(out["labels"], (12, 30, 52)):
        assert idx[-1] == n - 1, "the latest bucket is always labelled"
        gaps = {b - a for a, b in zip(idx, idx[1:])}
        assert len(gaps) <= 1, f"uneven label gaps {idx}"
        assert len(idx) <= 600 // 90 + 1
    assert all(s in (5, 10, 20, 25) for s in out["steps"])
