"""Guards for the 0.45.0 console redesign, shell area.

Pins the decisions that would quietly erode: three theme preferences with
System as the default and data-theme only ever light or dark, the head script
that resolves the theme before the first paint (and is installed with the rest
of the console), one setter behind every theme control, the drawer that is out
of the tab order when closed, the rail from 768 px, the nav without nested
interactive carets, error toasts that are announced and stay, and the palette
that the top-bar search now opens.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = ROOT / "frontend" / "console"


@pytest.fixture(scope="module")
def js() -> str:
    return (CONSOLE / "app.js").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def html() -> str:
    return (CONSOLE / "index.html").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def boot() -> str:
    return (CONSOLE / "theme-boot.js").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def css() -> str:
    return re.sub(r"/\*.*?\*/", "", (CONSOLE / "console.css").read_text(encoding="utf-8"), flags=re.DOTALL)


@pytest.fixture(scope="module")
def shell_css() -> str:
    raw = (CONSOLE / "console.css").read_text(encoding="utf-8")
    start = raw.index("0.45.0 redesign: shell, theme manager")
    return raw[start:raw.index("(end of shell section)", start)]


# ── Theme ────────────────────────────────────────────────────────────────

def test_the_theme_is_resolved_in_head_before_the_stylesheets(html):
    head = html[:html.index("</head>")]
    assert '<meta name="color-scheme" content="dark light">' in head
    boot_at = head.index('<script src="/theme-boot.js')
    assert boot_at < head.index('rel="stylesheet"'), "the theme must be set before the CSS paints"
    assert '<html lang="en" data-theme="dark">' in html, "no-JS fallback"


def test_theme_boot_defaults_to_system_and_never_writes_system(boot):
    assert "'veyrs.theme'" in boot
    assert "pref = 'system'" in boot, "nothing stored (or junk) must mean System"
    assert "prefers-color-scheme: light" in boot
    assert "setAttribute('data-theme', theme)" in boot and "setAttribute('data-theme-pref', pref)" in boot
    assert "innerHTML" not in boot and "document.write" not in boot


NODE = shutil.which("node") or "/root/.nvm/versions/node/v20.20.2/bin/node"


@pytest.mark.skipif(not Path(NODE).exists(), reason="node not installed on this host")
def test_theme_boot_resolves_every_case(boot, tmp_path):
    harness = """
const src = %s;
const out = [];
for (const [stored, osLight] of [[null, true], [null, false], ['system', true], ['system', false],
                                 ['light', false], ['dark', true], ['bogus', true]]) {
  const attrs = {};
  global.localStorage = { getItem: () => stored };
  global.window = { matchMedia: () => ({ matches: osLight }) };
  global.document = { documentElement: { setAttribute: (k, v) => { attrs[k] = v; } } };
  new Function(src)();
  out.push([stored, osLight, attrs['data-theme'], attrs['data-theme-pref']]);
}
console.log(JSON.stringify(out));
""" % json.dumps(boot)
    f = tmp_path / "boot.js"
    f.write_text(harness, encoding="utf-8")
    got = json.loads(subprocess.run([NODE, str(f)], capture_output=True, text=True, check=True).stdout)
    assert got == [
        [None, True, "light", "system"], [None, False, "dark", "system"],
        ["system", True, "light", "system"], ["system", False, "dark", "system"],
        ["light", False, "light", "light"], ["dark", True, "dark", "dark"],
        ["bogus", True, "light", "system"],
    ]


def test_one_setter_serves_every_theme_control(js):
    assert "const THEME_PREFS = ['light', 'dark', 'system'];" in js
    apply_fn = js[js.index("function applyTheme(t) {"):][:200]
    assert "t === 'light' ? 'light' : 'dark'" in apply_fn, "data-theme is only ever light or dark"
    # the sidebar menu, the Account card and the palette all go through setThemePref
    assert "setThemePref(t.dataset.themeSet)" in js          # the account menu (0.48.0)
    assert "setThemePref(r.value)" in js
    assert "run: () => setThemePref(t)" in js
    assert "localStorage.setItem('veyrs.theme'" not in js, "a second writer would bypass the setter"
    assert js.count("localStorage.setItem(THEME_LS") == 1


def test_system_follows_the_os_live(js):
    block = js[js.index("const mqLight"):js.index("/* ══ Views")]
    assert "addEventListener('change', follow)" in block
    assert "if (themeChoice === 'system')" in block


def test_the_theme_control_is_a_menu_of_three_radios(html, js):
    """0.48.0: the three modes live in the account menu (top right), next to
    the style and the language; the keyboard contract is the 0.45 one."""
    btn = re.search(r'<button[^>]*id="acct-btn"[^>]*>', html).group(0)
    assert 'aria-haspopup="menu"' in btn and 'aria-expanded="false"' in btn and 'aria-controls="acct-menu"' in btn
    assert 'id="acct-menu" role="menu"' in html
    menu_html = html[html.index('id="acct-menu"'):]
    for t in ("light", "dark", "system"):
        assert f'role="menuitemradio" class="theme-item" data-theme-set="{t}"' in menu_html
    for st in ("current", "atlas", "mono", "sentinel"):
        assert f'role="menuitemradio" class="theme-item" data-style-set="{st}"' in menu_html
    menu = js[js.index("function acctMenu("):js.index("document.addEventListener('click', e => {\n  const m = $('#acct-menu')")]
    for k in ("'Escape'", "'ArrowDown'", "'ArrowUp'", "'Home'", "'End'", "'Tab'"):
        assert k in menu, f"account menu lost {k}"


def test_the_account_page_offers_the_three_modes(js):
    acct = js[js.index("route('account', async view => {"):][:6000]
    assert 'id="appearance-card"' in acct
    assert 'type="radio" name="theme-pref"' in acct and "<fieldset" in acct and "<legend" in acct


def test_theme_boot_is_installed_with_the_console():
    sh = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert '"$VEYRS_DIR/frontend/console/theme-boot.js"' in sh
    assert "for f in app.js console.css index.html theme-boot.js; do" in sh
    # docker and publish-sites copy the whole directory
    assert "COPY frontend/console/ /usr/share/nginx/html/" in (ROOT / "docker" / "Dockerfile").read_text()
    assert 'cp -a "$SRC/frontend/console/." "$S/"' in (ROOT / "scripts" / "publish-sites.sh").read_text()


# ── Drawer, rail, nav ──────────────────────────────────────────────────

def test_the_closed_drawer_is_out_of_the_tab_order(html, js, shell_css):
    btn = re.search(r'<button[^>]*id="menu-btn"[^>]*>', html).group(0)
    assert 'aria-controls="sidebar"' in btn and 'aria-expanded="false"' in btn
    drawer = js[js.index("function setDrawer("):js.index("function railPref(")]
    assert "main.inert = open" in drawer and "aria-expanded" in drawer and ".focus()" in drawer
    assert "e.key !== 'Escape'" in js
    m = re.search(r"@media \(max-width: 767px\) \{(.+?)\n\}", shell_css, re.S)
    assert m and "visibility: hidden" in m.group(1) and ".sidebar.open" in m.group(1)
    assert ".shell.nav-open::after" in m.group(1), "no scrim"


def test_the_rail_starts_at_768(css, js):
    assert "@media (min-width: 768px) {\n  .shell.rail { grid-template-columns: 60px 1fr;" in css
    assert "(min-width: 768px) and (max-width: 1199px)" in js
    assert "@media (min-width: 901px) {\n  .shell.rail" not in css
    assert ".shell.rail .foot-actions { display: none; }" not in css, "rail mode lost sign out and theme"


def test_nav_has_no_nested_interactive_carets(js):
    nav = re.sub(r"/\*.*?\*/", "", js[js.index("function renderNav("):js.index("function navOverflow(")], flags=re.S)
    assert 'role="button" tabindex="-1"' not in nav
    assert '<button type="button" class="nav-toggle"' in nav
    assert '▾' not in nav and '▸' not in nav, "caret glyphs leak into accessible names"
    assert nav.count('aria-hidden="true"></span>') >= 2
    assert "aria-current=\"page\"" in nav


# ── Top bar, toasts, palette, errors ─────────────────────────────────────

def test_the_notification_count_is_in_the_buttons_name(js, html):
    assert "`Notifications, ${n.toLocaleString('en-US')} unread`" in js
    assert "n > 9 ? '9+'" in js
    assert 'id="notif-badge" aria-hidden="true"' in html


def test_error_toasts_are_alerts_that_stay(html, js):
    assert 'id="toast-alerts" class="toast-region" role="alert"' in html
    assert 'id="toast-status" class="toast-region" role="status" aria-live="polite"' in html
    t = js[js.index("function toast(msg"):js.index("const ok  = m => toast")]
    assert "toast-x" in t and "if (isErr)" in t
    assert "setTimeout(() => el.remove(), kind === 'err'" not in t, "errors must not time out"


def test_the_search_bar_opens_the_palette_with_a_search_row(js):
    assert "on('#q', 'input'" in js and "paletteOpen(q)" in js
    assert "All results for “${term}”" in js
    assert "v.entity === 'findings'" not in js[js.index("function paletteCommands"):js.index("function flattenSearch")]
    assert "aria-activedescendant" in js


def test_error_pages_have_a_head_and_a_next_step(js):
    assert "function statePage(" in js and "function deniedPage(" in js
    page = js[js.index("function statePage("):js.index("function deniedPage(")]
    assert '<div class="page-head"><div><h1>' in page and "Back to Dashboards" in page
    assert "title: 'Page not found'" in js
    assert "Nope" not in js


def test_route_changes_move_focus_and_refreshes_keep_the_page(js):
    r = js[js.index("async function render()"):js.index("/* ══ Auth flow")]
    assert "const keep = sameRoute" in r and "if (!keep) view.innerHTML = '<div class=\"loading\">" in r
    assert "h1.focus({ preventScroll: true })" in r


# ── CSS: tokens and global states ────────────────────────────────────────

def test_form_fields_have_a_3_to_1_boundary(css):
    assert re.search(r'input, select, textarea \{[^}]*border: 1px solid var\(--border-input\)', css)
    assert ':root[data-theme="dark"] { --border-input: #626E82; }' in css
    assert ':root[data-theme="light"] { --border-input: #7F8898; }' in css


def test_shell_section_carries_forced_colors_coarse_pointer_and_scroll_padding(shell_css):
    assert "@media (forced-colors: active)" in shell_css and "Highlight" in shell_css
    assert "@media (pointer: coarse)" in shell_css and "min-height: 44px" in shell_css
    assert "scroll-padding-top: calc(var(--topbar-h) + 8px)" in shell_css


def test_ultrawide_centres_with_full_bleed_bands(css):
    assert ".view { width: 100%; padding: 0 var(--pad) 64px;" in css
    assert "max-width: 1680px" not in css
    assert "margin: 0 calc(-1 * var(--pad)) 22px; padding: 22px var(--pad) 20px;" in css


def test_reduced_motion_stays_last():
    raw = (CONSOLE / "console.css").read_text(encoding="utf-8")
    assert raw.index("(end of shell section)") < raw.index("@media (prefers-reduced-motion: reduce)")


# QA round (0.46.0): fast typing + Enter in the top-bar search ran the rows of
# the first keystroke ("l" instead of "log4j"), and a debounced search that
# landed after the palette closed threw in paletteRender().
def test_palette_enter_uses_the_typed_text_and_late_searches_are_harmless():
    js = (CONSOLE / "app.js").read_text(encoding="utf-8")
    assert "if (term !== palette.term) { clearTimeout(palette.timer); palette.timer = null; paletteSearch(term); }" in js
    render = js[js.index("function paletteRender() {"):]
    assert render.splitlines()[1].strip().startswith("if (!palette.el) return;")
    close = js[js.index("function paletteClose("):js.index("function paletteRender() {")]
    assert "clearTimeout(palette.timer)" in close


def test_the_cvss_assist_dialog_closes_through_modal():
    js = (CONSOLE / "app.js").read_text(encoding="utf-8")
    block = js[js.index("Calculator filled"):][:400]
    assert "root.remove()" not in block
    assert '[data-x="cancel"]' in block
