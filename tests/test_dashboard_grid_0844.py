"""0.84.4: posture dashboard rows leave no holes and the SLA meter fills its card.

Four S widgets in a 3-per-row grid pushed the 4th next to a chart (an empty,
stretched card) and left an M widget alone on its row; the meter was a fixed
104 px ring in a half-width card.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "frontend" / "console"
DASH = (ROOT / "modules" / "dashboards.js").read_text()
CSS = (ROOT / "console.css").read_text() + (ROOT / "modules" / "dashboards.css").read_text()


def test_cards_take_the_packed_width():
    assert "const spans = packSpans(widgets);" in DASH
    assert "card span-${spans[i]}" in DASH
    assert "SPAN[w.size] || 'span-6'" not in DASH


def test_every_width_packspans_can_produce_has_a_rule():
    # spans only grow from 3/4/6/12 up to the row's end, so 3..12 except 2
    for n in range(3, 13):
        assert re.search(r"\.span-%d\s*\{\s*grid-column:\s*span %d" % (n, n), CSS), n


def test_the_sla_card_adapts_to_its_width():
    # 0.85.2 replaced the scaled ring with bars; a quarter card drops the rows
    assert ".dash-body:has(> .dash-sla) { container-type: inline-size" in CSS
    assert "@container (max-width: 360px) { .dash-sla-rows { display: none; }" in CSS
