"""Guards for the 0.45.0 console redesign: lists, tables and dialogs.

These pin the behaviour that would quietly erode back to what the 0.45.0 audit
found: a pager that walks past the end, dialogs that close before the request
has answered (losing the typed input), labels that name nothing, sort controls
that sort one page in the browser, and list filters that need an "Apply".
Static file assertions only; the live behaviour was verified with a CDP probe
that exercised modal() with a fake `run` (nothing was submitted).
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = ROOT / "frontend" / "console"
BACKEND = ROOT / "backend" / "veyrs" / "api" / "v1"


@pytest.fixture(scope="module")
def js() -> str:
    return (CONSOLE / "app.js").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def css() -> str:
    return re.sub(r"/\*.*?\*/", "", (CONSOLE / "console.css").read_text(encoding="utf-8"), flags=re.DOTALL)


def _fn(js: str, name: str) -> str:
    start = js.index(f"function {name}(")
    nxt = re.search(r"\n(?:async )?function \w+\(|\n/\* ══", js[start + 10:])
    return js[start: start + 10 + (nxt.start() if nxt else len(js))]


# --- modal() --------------------------------------------------------------
def test_modal_validates_before_it_closes(js):
    body = _fn(js, "modal")
    assert "checkValidity()" in body and "reportValidity()" in body, "required/type=email were decoration"
    assert "aria-invalid" in body


def test_modal_keeps_open_while_run_answers_and_shows_the_error_inline(js):
    body = _fn(js, "modal")
    # `run` alone keeps the dialog open: no caller has to remember `keepOpen`.
    assert "if (!act.run) return close(form);" in body
    assert "act.keepOpen" not in body
    assert "form-error modal-error" in body and "'role', 'alert'" in body


def test_modal_links_every_label_and_makes_the_page_inert(js):
    body = _fn(js, "modal")
    assert "l.htmlFor = c.id" in body
    assert "shell.inert = true" in body and "shell.inert = false" in body


def test_dialogs_post_inside_run(js):
    # The create dialogs whose payloads test_console_dialog_payloads pins now
    # post from inside the dialog, so a 422 does not lose the input.
    # 0.96.1: the SLA editor builds one literal for POST and PATCH; anchor on it.
    for anchor in ("post('/teams', ", "post('/users', ", "const slaBody = ", "post('/risk/profiles', "):
        i = js.index(anchor)
        window = js[max(0, i - 600): i]
        assert "run" in window, f"{anchor} is no longer called from a dialog's run"
    assert js.count("run: ") >= 40


def test_upload_reads_the_file_from_the_open_dialog(js):
    # After close the input is gone from the document; reading it then always
    # answered "No file selected".
    assert "$('#doc-file', back)" in js
    assert "document.getElementById('doc-file')" not in js


def test_modal_css_keeps_head_and_actions_on_screen(css):
    assert re.search(r"\.modal \{ max-height: 84vh; display: flex; flex-direction: column; \}", css)
    assert re.search(r"\.modal-body \{[^}]*overflow-y: auto", css)
    phone = re.search(r"@media \(max-width: 640px\) \{\s*\.modal-backdrop \{ padding: 0;[^@]*min-height: 100dvh", css)
    assert phone, "phone dialogs must be full-screen with the actions reachable"


# --- pager / listView -----------------------------------------------------
def test_pager_has_an_end_and_real_disabled_state(js, css):
    body = _fn(js, "pager")
    assert "if (!total || (total <= Math.min(limit, ROWS[0]) && offset <= 0)) return '';" in body
    assert "offset + limit < total" in body
    assert 'aria-disabled="true"' in body
    assert "class=\"btn btn-sm ${offset <= 0 ? 'disabled' : ''}\"" not in js
    assert '.btn[aria-disabled="true"]' in css


def test_list_view_redirects_past_the_end_and_hides_chrome_when_empty(js):
    body = _fn(js, "listView")
    assert "offset >= data.total" in body and "lastOffset(" in body
    # 0.48.0: the grouped layout has no pager (groups page themselves).
    assert "unconfigured || layout === 'grouped' ? '' : pager(" in body
    assert "resolved.length && !unconfigured" in body


def test_filter_bar_applies_on_change_and_is_named(js):
    body = _fn(js, "listView")
    assert "wireFilterForm(f, typing," in body and "requestSubmit()" in _fn(js, "wireFilterForm")
    assert 'aria-label="${esc(f.label)}"' in body
    assert '<button class="btn btn-sm" type="submit">Apply</button>' not in body
    assert "more-filters" in body


def test_extra_params_are_words_not_code(js):
    body = _fn(js, "listView")
    assert "<code>${esc(n)}=${esc(q[n])}</code>" not in body
    assert "extraLabel(n, q[n])" in body


def test_paged_lists_beyond_list_view_use_the_pager(js):
    for where in ("noun: 'CVEs'", "noun: 'KEV entries'", "noun: 'notifications'"):
        assert where in js, f"{where} list lost its pager"
    assert "size: 50, q: params.get('q')" not in js, "the CVE tab is capped at 50 again"


# --- sorting --------------------------------------------------------------
def _order_values(py: str) -> set[str]:
    m = re.search(r'order: str = Query\(default="\w+", pattern="\^\(([a-z|]+)\)\$"\)', py)
    assert m, "the endpoint no longer declares its order values"
    return set(m.group(1).split("|"))


def test_sortable_headers_only_name_orders_the_api_accepts(js):
    findings = _order_values((BACKEND / "findings.py").read_text(encoding="utf-8"))
    intel = _order_values((BACKEND / "intel.py").read_text(encoding="utf-8"))
    fstart = js.index("route('findings', listView(")
    fblock = js[fstart: js.index("\n}));", fstart)]
    assert set(re.findall(r"sort: '(\w+)'", fblock)) <= findings
    cstart = js.index("if (tab === 'cve') {", js.index("route('intel'"))
    cblock = js[cstart: js.index("} else if (tab === 'kev')", cstart)]
    assert set(re.findall(r"sort: '(\w+)'", cblock)) <= intel


def test_sorting_is_server_side_with_aria_sort(js):
    body = _fn(js, "table")
    assert 'aria-sort="${dir}"' in body and "th-sort" in body
    assert ".sort(" not in body, "table() must never re-sort a page client-side"


# --- tables ---------------------------------------------------------------
def test_tables_have_region_caption_and_named_checkboxes(js):
    body = _fn(js, "table")
    assert 'role="region"' in body and "<caption class=\"sr-only\">" in body
    assert 'aria-label="Select ${esc(rowName(r))}"' in body
    assert 'aria-label="Select">' not in body
    assert "pick-hit" in body


def test_list_tables_have_a_sticky_header_that_steps_aside_when_wide(js, css):
    # 0.50.5: every table, not only lists (test_table_format_0505.py).
    assert re.search(r"\.table-wrap thead th \{ position: sticky; top: var\(--topbar-h\)", css)
    assert ".table-wrap.wide" in css
    assert "function fitTables(" in js


def test_checkbox_hit_area(css):
    assert re.search(r"\.pick-hit \{[^}]*min-width: 32px; min-height: 32px", css)


# --- pages ----------------------------------------------------------------
def test_cvss_metrics_are_radio_groups_under_h2(js):
    start = js.index("route('cvss'")
    block = js[start: js.index("\n});", start)]
    assert 'role="radiogroup"' in block and 'role="radio" aria-checked=' in block
    assert '<div class="metric-group"><h2>' in block
    assert '<div class="metric-group"><h3>' not in block


def test_finding_detail_explains_the_score_without_json(js):
    assert "function whyThisScore(" in js
    start = js.index("async function findingDetail(")
    block = js[start: start + 6000]
    assert "JSON.stringify(explanation" not in block
    assert 'class="more-menu"' in block


def test_ticket_state_is_a_select_and_overdue_is_marked(js):
    start = js.index("const ticketList = listView(")  # 0.82.0: the table is the List view
    block = js[start: start + 2500]
    assert "{ name: 'state', label: 'State', options: TICKET_STATES }" in block
    assert "ticketOverdue(r)" in block


def test_notifications_mark_the_page_read_with_the_existing_endpoint(js):
    tickets_py = (BACKEND / "tickets.py").read_text(encoding="utf-8")
    assert '"/notifications/{notification_id}/read"' in tickets_py
    start = js.index("async function notifInbox(")
    block = js[start: start + 5000]
    assert "#read-page" in block and "/notifications/${id}/read" in block
    assert "notifText(r.body)" in block


def test_configure_create_buttons_sit_in_the_page_head(js):
    assert "function headActions(" in js
    assert not re.search(r'<div class="row mb-2"><button class="btn btn-sm btn-primary"', js)


def test_risk_register_chips_are_toggle_buttons(js):
    assert 'class="chip ${on ? \'chip-on\' : \'\'}" aria-pressed="${on}" data-f="${k}"' in js
    assert '<span class="chip ${params.get(' not in js
