"""0.81.0 (owner request): the Findings column filters also live in the
Grouped header (the default layout), the saved-view chips became a select in
the filter bar, Exposure and KEV are bar selects, and every grouping can be
expanded or collapsed at once. Console-only: these are source guards."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "frontend/console/app.js").read_text()


def findings_block():
    b = SRC[SRC.index("route('findings', listView({"):]
    return b[:b.index("  bulk:")]


def test_the_grouped_header_names_a_filter_per_visible_column():
    m = re.search(r"const FG_HEAD = \{([^}]*)\};", SRC)
    pairs = dict(re.findall(r"(\w+): '(\w+)'", m.group(1)))
    assert pairs == {"sev": "severity", "name": "q", "risk": "risk_score", "epss": "epss_score",
                     "cvss": "cvss_score", "sla": "sla_breached", "team": "owning_team_id",
                     "age": "age_days"}
    # every one is a real Findings filter, or its header cell shows nothing
    block = findings_block()
    for name in pairs.values():
        assert f"name: '{name}'" in block, name
    for k in pairs:
        assert f"hc('{k}'," in SRC, k
    # hidden columns give their filter back to the bar instead of hiding it
    assert "(max-width: 767px)" in SRC and "k === 'cvss' || k === 'team'" in SRC


def test_exposure_and_kev_are_bar_selects_and_the_chips_are_gone():
    block = findings_block()
    assert "{ name: 'exposure', label: 'Exposure', options: () => EXPOSURES }" in block
    assert re.search(r"\{ name: 'kev', label: 'KEV', options:", block)   # not `more: true`
    extra = re.search(r"extraParams: \[([^\]]*)\]", block).group(1)
    assert "'exposure'" not in extra
    assert "view-chips" not in SRC
    # the saved-view select has no name: picking a view never becomes a filter param
    assert "<select data-view-select aria-label=" in SRC
    assert "i.tagName === 'SELECT' && i.name" in SRC


def test_every_grouping_can_expand_and_collapse_at_once():
    assert "host.fgAll = open => Promise.all($$('.fg-g', list).map(sec => toggle(sec, open, true)))" in SRC
    assert SRC.count("data-fg-all=") == 2


def test_the_filters_and_the_layout_toolbar_share_one_row():
    # (0.83.1, owner request) one flex row; .seg's own bottom margin is cancelled there
    assert "`<div class=\"list-bar\">${filterBar}${layoutBar}</div>`" in SRC
    css = (ROOT / "frontend/console/console.css").read_text()
    assert ".list-bar .seg { margin: 0; }" in css
    assert ".list-bar > .filters, .list-bar > .fg-toolbar { margin: 0; }" in css
