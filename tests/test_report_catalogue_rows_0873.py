"""0.87.3: Report catalogue cards share their rows, so each part lines up across a row of cards."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "frontend" / "console" / "modules"
DASH = (ROOT / "dashboards.js").read_text()
CSS = (ROOT / "dashboards.css").read_text()


def test_the_cards_are_subgrid_rows_of_the_catalogue_grid():
    assert 'class="grid cols-3 rep-grid"' in DASH
    rule = re.search(r"\.rep-grid > \.rep-card \{([^}]*)\}", CSS).group(1)
    assert "grid-template-rows: subgrid" in rule
    # one subgrid row per in-flow child: h2, description, data sources, filters, formats
    card = DASH[DASH.index('rep-card" data-key'):DASH.index("</section>`).join")]
    parts = re.findall(r"<(h2|p|div)\b", card)
    assert "span 5" in rule and len(parts) == 5, parts
