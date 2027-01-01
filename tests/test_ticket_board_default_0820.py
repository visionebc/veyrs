"""0.82.0 (owner request): #/tickets opens the kanban board, Jira-style; the
table is the List view (?view=list). Console-only: these are source guards."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "frontend/console/app.js").read_text()
CSS = (ROOT / "frontend/console/console.css").read_text()


def test_tickets_opens_the_board_and_list_params_open_the_table():
    # (0.84.0) the dispatcher also applies the saved picks: test_ticket_picks_0840
    b = SRC[SRC.index("route('tickets', (view, parts, params) => {"):][:1500]
    assert "if (parts.length) return ticketList(view, parts, params);" in b
    assert "if (picks.view !== 'list') return ticketBoard(" in b
    assert "if (params.has('limit')) return ticketList(view, parts, params);" in b
    # old 0.80.x links still land on the board
    assert "route('ticket-board', (view, _parts, params) => ticketBoard(" in SRC


def test_nav_and_both_views_offer_board_and_list():
    nav = SRC[SRC.index("{ path: 'tickets', label: 'Tickets'"):][:600]
    assert "{ path: 'tickets', label: 'Board', q: { view: 'board' } }" in nav
    assert "{ path: 'tickets', label: 'List', q: { view: 'list' } }" in nav
    assert "ticket-board" not in nav
    assert "ticketViewSeg('board')" in SRC and "ticketViewSeg('list')" in SRC
    # the list's actions are built at load time, before the i18n catalogue exists
    seg = SRC[SRC.index("const ticketViewSeg"):][:400]
    assert "tr(" not in seg


def test_board_quick_filters_reach_every_column_query():
    b = SRC[SRC.index("async function ticketBoard"):][:2000]
    for p in ("q: f.q", "priority: f.priority", "assigned_team_id: f.assigned_team_id", "asset_id: f.asset_id"):
        assert p in b, p
    assert "const BOARD_PARAMS = ['ticket_type', 'subs', 'accepted', 'q', 'priority', 'assigned_team_id', 'asset_id'];" in SRC


def test_columns_scroll_on_their_own_and_cards_never_overflow():
    assert re.search(r"\.kb-cards \{[^}]*overflow-y: auto", CSS)
    assert re.search(r"\.kb-key \{[^}]*text-overflow: ellipsis", CSS)
    assert re.search(r"\.kb-move \{[^}]*position: absolute", CSS)
