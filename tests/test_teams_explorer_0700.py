"""0.70.0: Import teams carries the NetBox explorer of the source form (owner request)."""
from pathlib import Path

APP = (Path(__file__).resolve().parents[1] / "frontend/console/app.js").read_text()


def _branch(tab: str) -> str:
    start = APP.index(f"}} else if (tab === '{tab}') {{")
    return APP[start:APP.index("} else if (tab ===", start + 10)]


def test_import_teams_shows_the_same_explorer_as_the_source_form():
    teams = _branch("teamimport")
    assert "nbxPanel()" in teams and "nbWire(nbxRoot)" in teams
    assert 'data-only="teams"' in teams
    # One explorer: defined once, above every tab, used by both screens.
    assert APP.count("const nbxPanel = ") == 1
    assert APP.index("const nbxPanel = ") < APP.index("if (tab === 'users') {")
    assert "${nbxPanel()}" in _branch("sources")


def test_preview_and_import_store_the_ticked_teams_list_first():
    teams = _branch("teamimport")
    i = teams.index("id === 'nb-prev' || id === 'nb-run'")
    assert "nbxSaveTeams()" in teams[i:i + 200]
    assert "/netbox-template`, { template: tpl }" in teams


def test_a_screen_without_the_tls_box_keeps_the_saved_tls_setting():
    # Sending false would switch certificate checking off for an https source.
    conn = APP[APP.index("const nbxConn = "):APP.index("const nbxLimit = ")]
    assert "!!root.querySelector('[name=\"verify_tls\"]')" not in conn
    assert ".checked : null" in conn


def test_the_teams_screen_refuses_asset_lists():
    add = APP[APP.index("const nbxAdd = "):APP.index("const nbxPanel = ")]
    assert "root.dataset.only === 'teams'" in add
