"""0.100.0 (owner request): every table says how many rows it shows.

One choice (10-200) under every table: sent to the API by the lists the server
pages, applied in the browser by the tables that already hold all their rows.
The logs that stopped at their newest 40-50 rows are paged to the end.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CON = ROOT / "frontend" / "console"
APP = (CON / "app.js").read_text(encoding="utf-8")


def _fn(name: str) -> str:
    i = APP.index(f"function {name}(")
    return APP[i:APP.index("\n}\n", i)]


def test_every_table_goes_through_the_row_choice():
    assert "pageTable(t, w);" in _fn("fitTables")          # observer on #view: module tables too
    assert "rowsSelect(limit)" in _fn("pager")
    assert "rowsSelect(size)" in APP[APP.index("async function findingsGrouped("):APP.index("function listView(")]


def test_a_browser_paged_table_never_hides_what_it_must_not():
    body = _fn("pageTable")
    # server-paged, chart data, and tables of form fields are left alone
    assert ".pager:not(.pager-local)" in body and "details.chart-data, [data-paged]" in body
    assert "input:not([type=checkbox]), select, textarea" in body
    # an unchanged footer is not rewritten: that would wake the observer for ever
    assert "if (nav && nav.dataset.sig === sig) return;" in body
    # print shows every row, as the section export does
    css = (CON / "console.css").read_text(encoding="utf-8")
    assert "@media print { tr.pg-off { display: table-row; } }" in css


def test_no_list_carries_its_own_page_size():
    assert not re.search(r"limit: 50\b", APP) and "const size = 50" not in APP and "FG_PAGE" not in APP
    for mod in ("cases", "detection", "identity", "grc"):
        src = (CON / "modules" / f"{mod}.js").read_text(encoding="utf-8")
        assert "VEYRS.pageState(params)" in src and "VEYRS.pager(" in src, mod
    assert re.search(r"pager, pageState,", APP)


@pytest.mark.parametrize("path", [
    "/findings", "/findings/groups", "/findings/changes", "/assets", "/tickets", "/vulnerabilities",
    "/audit", "/intel/cve", "/intel/kev", "/intel/feeds/runs", "/policies/sla/events", "/workflows/runs",
    "/ai/audit", "/integrations/imports", "/notifications", "/users", "/teams", "/asset-sources/records",
])
def test_the_largest_choice_is_one_the_api_serves(client, admin_a, path):
    top = max(int(n) for n in re.search(r"const ROWS = \[([\d, ]+)\]", APP)[1].split(","))
    r = client.get("/api/v1" + path, headers=admin_a, params={"limit": top, "offset": 0, "page": 1, "size": top})
    assert r.status_code == 200, (path, r.text[:200])


@pytest.mark.parametrize("path", ["/intel/feeds/runs", "/policies/sla/events", "/workflows/runs", "/ai/audit",
                                  "/integrations/imports"])
def test_the_logs_are_paged_to_the_end(client, admin_a, path):
    assert f"pageOf(await get('{path}' + qs(P.api)))" in APP
    assert "total" in client.get("/api/v1" + path, headers=admin_a).json()
