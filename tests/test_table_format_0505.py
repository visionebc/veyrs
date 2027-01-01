"""0.50.5 (owner request): every table in the console has the Findings format.

* Every `.table-wrap` gets the list behaviour (sticky header while it fits,
  a named horizontal scroller when it does not) -- CSS on `.table-wrap`, and
  fitTables() run by an observer on #view, so module tables are covered.
* A table in a panel is the panel's body, not a second box.
* Sortable columns: server-side where the list is paged (Vulnerabilities,
  Assets, Tickets, Audit log now accept `order`, like Findings), in the
  browser where the table holds all its rows.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CON = ROOT / "frontend" / "console"
APP = (CON / "app.js").read_text(encoding="utf-8")
CSS = (CON / "console.css").read_text(encoding="utf-8")


def test_every_table_gets_the_list_behaviour():
    assert "function fitTables(root = document) {" in APP
    assert "fitLists" not in APP
    assert "new MutationObserver(fitSoon).observe($('#view'), { childList: true, subtree: true });" in APP
    assert re.search(r"\.table-wrap thead th \{ position: sticky; top: var\(--topbar-h\)", CSS)
    assert ".table-wrap.wide { overflow-x: auto; }" in CSS
    assert ".table-wrap.list" not in CSS


def test_a_wide_table_is_a_named_scrollable_region():
    body = APP[APP.index("function fitTables("):APP.index("function sortableTable(")]
    assert "w.setAttribute('role', 'region');" in body and "w.setAttribute('tabindex', '0');" in body
    assert "w.setAttribute('aria-label'" in body


def test_client_sort_only_where_the_table_holds_all_its_rows():
    body = APP[APP.index("function sortableTable("):APP.index("const SORT_UNIT")]
    assert "querySelector(':scope > .pager:not(.pager-local)')) return;" in body          # paged: server order only
    assert "th.sortable, [colspan], [rowspan]" in body                 # server-sorted / merged cells
    assert "details.chart-data, [data-no-sort]" in body
    assert "row.cells.length !== ths.length" in body
    click = APP[APP.index("const b = e.target.closest('thead button.th-sort[data-col]');"):][:1800]
    assert "th.setAttribute('aria-sort', dir);" in click
    assert "empty cells last" in click


def test_a_sortable_list_sends_its_order_to_the_api():
    # Found live: the headers were links but only Findings forwarded `order`.
    assert "if (ord && q.order === undefined && sortKeys(cols).includes(ord)) q.order = ord;" in APP


def test_a_table_in_a_panel_is_the_panel_body():
    assert ":root .card > div.table-wrap { margin-left: -16px; margin-right: -16px; border-left: 0; border-right: 0;" in CSS
    assert ":root .card > div.table-wrap:last-child { margin-bottom: -16px; border-bottom: 0;" in CSS


def _list_sorts(endpoint: str) -> set[str]:
    start = APP.index(f"  endpoint: '{endpoint}',\n")
    # The view ends at `}));` (route(..., listView({...}))) or `});` (const x = listView({...})).
    end = min(i for i in (APP.find("\n}));", start), APP.find("\n});", start)) if i != -1)
    # Any column object: other properties (num, filter, ...) may sit between label and sort.
    return set(re.findall(r"\{ label: '[^']+'[^}]*?\bsort: '(\w+)'", APP[start:end]))


@pytest.mark.parametrize("endpoint,pattern_file,keys", [
    ("/vulnerabilities", "findings.py", {"risk", "cvss", "epss", "severity", "id", "kev"}),
    ("/assets", "assets.py", {"name", "type", "environment", "criticality", "exposure", "classification"}),
    ("/tickets", "tickets.py", {"due", "priority", "state", "type", "reference", "created"}),
    ("/audit", "admin.py", {"newest", "actor", "action", "object"}),
])
def test_console_sort_keys_are_ones_the_api_accepts(endpoint, pattern_file, keys):
    assert _list_sorts(endpoint) == keys
    api = (ROOT / "backend" / "veyrs" / "api" / "v1" / pattern_file).read_text(encoding="utf-8")
    for k in keys:
        assert re.search(rf'pattern="\^\([^)]*\b{k}\b', api), (endpoint, k)


@pytest.mark.parametrize("path,orders", [
    ("/api/v1/vulnerabilities", ["risk", "cvss", "epss", "severity", "id", "kev"]),
    ("/api/v1/assets", ["name", "type", "environment", "criticality", "exposure", "classification"]),
    ("/api/v1/tickets", ["due", "priority", "state", "type", "reference", "created"]),
    ("/api/v1/audit", ["newest", "oldest", "actor", "action", "object"]),
])
def test_every_order_is_served_and_an_unknown_one_refused(client, admin_a, path, orders):
    for o in orders:
        r = client.get(path, params={"order": o}, headers=admin_a)
        assert r.status_code == 200, (path, o, r.text[:200])
    assert client.get(path, params={"order": "drop table"}, headers=admin_a).status_code == 422


def test_criticality_sorts_by_rank_not_alphabet(client, admin_a):
    for name, crit in (("t0505-low", "low"), ("t0505-crit", "critical"), ("t0505-med", "medium")):
        r = client.post("/api/v1/assets", headers=admin_a, json={"name": name, "criticality": crit})
        assert r.status_code in (200, 201), r.text[:200]
    items = client.get("/api/v1/assets", params={"order": "criticality", "q": "t0505-"}, headers=admin_a).json()["items"]
    assert [a["criticality"] for a in items] == ["critical", "medium", "low"]
