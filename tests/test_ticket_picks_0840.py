"""0.84.0 (owner request): what a person picks anywhere in Tickets is saved on
their account (preferences.list_defaults.tickets, the 0.83.0 store) and opens
every Tickets page. Console-only: these are source guards."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "frontend/console/app.js").read_text()


def dispatcher():
    return SRC[SRC.index("route('tickets', (view, parts, params) => {"):][:1500]


def test_the_picks_are_one_list_saved_on_the_account():
    assert "const TICKET_PICKS = ['view', 'ticket_type', 'priority', 'assigned_team_id', 'asset_id', 'subs', 'accepted', 'state', 'order'];" in SRC
    b = SRC[SRC.index("function rememberTicketPicks"):][:700]
    assert "patch('/auth/me/preferences', { list_defaults: { tickets: saved } })" in b
    # unchanged picks never write (every render passes through here)
    assert "if (saved === (listDefaults.tickets || '')) return;" in b
    # search text is not a pick
    assert "'q'" not in SRC[SRC.index("const TICKET_PICKS"):][:120]


def test_a_list_url_is_the_whole_choice_and_anything_else_is_laid_over_it():
    d = dispatcher()
    assert "params.has('limit') ? listPicks(url, prev)" in d
    assert "params.has('clear') ? { view: 'list' }" in d
    assert "Object.assign(prev, Object.fromEntries(TICKET_PICKS.filter(k => url[k]).map(k => [k, url[k]])))" in d
    # a followed link is for one reading (phase 38): only an in-console gesture saves
    assert "if (byGesture()) rememberTicketPicks(picks);" in d
    # a list opened from the menu or Board | List carries every pick into its URL
    assert "top_level: picks.subs === '0' ? 'true' : ''" in d and "limit: rowsPref()" in d
    # detail pages read and write nothing
    assert d.index("if (parts.length)") < d.index("ticketPicks()")


def test_sub_tickets_any_only_counts_when_it_undoes_a_hide():
    b = SRC[SRC.index("function listPicks"):][:600]
    assert "o.subs = url.top_level === 'true' ? '0' : prev.subs === '0' ? '1' : (prev.subs || '');" in b


def test_the_board_saves_a_pick_before_it_navigates():
    b = SRC[SRC.index("async function ticketBoard"):]
    b = b[:b.index("// Old links (0.80.x)")]
    assert "const pick = o => rememberTicketPicks(Object.assign(ticketPicks(), o, { view: 'board' }));" in b
    # "Any priority", "All" types, unticked sub-tickets have no URL to carry them
    assert "pick(chosen);" in b and "subs: o.subs ? '1' : '0'" in b
    assert "a.onclick = () => pick({ ticket_type: a.dataset.type });" in b


def test_the_list_has_the_team_pick_and_no_manual_default_button():
    lst = SRC[SRC.index("const ticketList = listView({"):][:2500]
    assert "{ name: 'assigned_team_id', label: 'Team', options: () => teamOptions() }" in lst
    assert "autoDefault: true," in lst
    assert "${!autoDefault && (shownQs || listDefaults[route])" in SRC
    nav = SRC[SRC.index("{ path: 'tickets', label: 'Tickets'"):][:600]
    assert re.search(r"label: 'Remediation', q: \{ ticket_type: 'remediation' \}", nav)
