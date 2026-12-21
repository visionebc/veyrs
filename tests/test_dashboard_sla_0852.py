"""0.85.2: the Remediation SLA widget is bars per severity, not a ring.

A ring at 95% with a 90% target tick is full whatever happens; the widget now
shows inside vs late on one bar with the target marked and one row per
severity, each late count linking to the late findings of that severity.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASH = (ROOT / "frontend" / "console" / "modules" / "dashboards.js").read_text()
WIDGETS = (ROOT / "backend" / "veyrs" / "features" / "dashboards" / "widgets.py").read_text()


def test_the_meter_renderer_draws_bars_not_a_ring():
    assert "case 'meter':\n        return slaMeter(d, prev, w);" in DASH
    assert "VEYRS.ring(" not in DASH
    assert "left:${t * 100}%" in DASH            # the target is marked on the bar
    assert "'&severity=' + enc(sev)" in DASH      # late count drills to that severity


def test_the_query_returns_rows_per_severity():
    body = WIDGETS[WIDGETS.index("def q_sla"):WIDGETS.index("def q_mttr")]
    assert ".group_by(Finding.severity)" in body
    assert '"by_severity"' in body and '"breached"' in body
