"""0.73.0: the explorer's filter narrows the search; it limits the sync only when asked (owner request)."""
from pathlib import Path

APP = (Path(__file__).resolve().parents[1] / "frontend/console/app.js").read_text()
ADD = APP[APP.index("const nbxAdd = "):APP.index("const nbxPanel = ")]
PREVIEW = APP[APP.index("const nbxPreview = "):APP.index("const nbxAdd = ")]


def test_a_filtered_search_offers_both_scopes_and_defaults_to_the_whole_list():
    assert 'id="nbx-scope"' in PREVIEW and "${r.filter ?" in PREVIEW
    sel = PREVIEW[PREVIEW.index('id="nbx-scope"'):]
    # The first option is the default: the filter stays in the search.
    assert sel.index('value="search"') < sel.index('value="sync"')


def test_the_filter_reaches_the_template_only_when_the_sync_scope_is_chosen():
    assert "=== 'sync'" in ADD
    assert "(scoped ? r.filter || '' : '')" in ADD


def test_added_picks_are_unticked_so_save_cannot_restore_the_filter():
    # Save re-runs nbxAdd quietly; a pick still ticked would overwrite a filter
    # edited afterwards in What syncs.
    assert ADD.count("nbxUntick(root);") == 2
    assert "const nbxUntick = " in APP


def test_adding_a_field_keeps_the_filter_the_list_already_syncs_with():
    # 0.110.1: it was emptied without a word, and the next sync read the whole NetBox.
    assert "if (scoped || ids.length) entry.filter = filter;" in ADD
    assert ADD.count("entry.filter = ") == 1
