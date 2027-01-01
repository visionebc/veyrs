"""0.49.0 (owner request): Configure renamed Settings, its menu groups fold,
the content adapts to the window, and the account menu's Style, Appearance
and Language are submenus."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CON = ROOT / "frontend" / "console"
APP = (CON / "app.js").read_text(encoding="utf-8")
CSS = (CON / "console.css").read_text(encoding="utf-8")
HTML = (CON / "index.html").read_text(encoding="utf-8")


def test_the_group_is_settings_and_the_old_hash_redirects():
    assert "{ group: 'Settings', key: 'settings'," in APP
    assert "route('settings', async (view) =>" in APP
    assert "configure: '#/settings'," in APP
    # A module written against the old group key still lands in Settings.
    assert "const group = asked === 'configure' ? 'settings' : asked;" in APP


def test_no_console_hint_still_names_configure_as_a_menu():
    sources = [APP, HTML] + [p.read_text(encoding="utf-8") for p in (CON / "modules").glob("*.js")]
    for src in sources:
        code = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
        code = "\n".join(l for l in code.splitlines() if not l.lstrip().startswith("//"))
        assert not re.search(r"Configure (→|->)", code)
        assert "the Configure menu" not in code


def test_the_content_is_not_centred_in_a_fixed_column():
    assert "--pad: var(--gutter);" in CSS
    assert "1760px" not in CSS


def test_settings_menu_groups_are_buttons_that_fold():
    frame = APP[APP.index("function configureFrame("):APP.index("route('settings', async (view) =>")]
    assert '<button type="button" class="cfg-subhead" aria-expanded="${open}" aria-controls="${id}">' in frame
    # 0.50.3: an accordion driven by the active link, nothing remembered.
    assert "const open = s.rows.some(on);" in frame
    assert "${open ? ' here' : ' closed'}" in frame
    assert "if (open) heads.forEach(o => { if (o !== h) fold(o, false); });" in frame
    assert "CFG_OPEN_LS" not in APP and "cfgOpenGroups" not in APP
    assert ".cfg-grp.here > .cfg-subhead { color: var(--text); }" in CSS
    assert ".cfg-grp.closed .cfg-grp-rows { display: none; }" in CSS
    assert ".cfg.rail .cfg-grp.closed .cfg-grp-rows { display: block; }" in CSS


def test_style_appearance_and_language_are_submenus():
    menu = HTML[HTML.index('id="acct-menu"'):]
    for k in ("style", "theme", "lang"):
        btn = re.search(rf'<button[^>]*id="acct-{k}-btn"[^>]*>', menu).group(0)
        assert 'role="menuitem"' in btn and 'aria-haspopup="menu"' in btn
        assert f'aria-controls="acct-{k}-menu"' in btn and 'aria-expanded="false"' in btn
        assert f'<div class="acct-flyout" id="acct-{k}-menu" role="menu" aria-labelledby="acct-{k}-btn" hidden>' in menu
        assert f'id="acct-{k}-val"' in menu
    assert 'class="acct-sec"' not in HTML
    keys = APP[APP.index("function acctItems()"):APP.index("document.addEventListener('click', e => {\n  const m = $('#acct-menu')")]
    for k in ("'ArrowRight'", "'ArrowLeft'", "'Escape'", "'Tab'", "'Home'", "'End'"):
        assert k in keys
    # the account menu itself no longer scrolls on desktop: it would clip the submenus
    block = CSS[CSS.index(".acct-menu {"):CSS.index(".acct-menu[hidden]")]
    assert "overflow" not in block
