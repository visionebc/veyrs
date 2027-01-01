"""The console's platform layer (0.46): module loader, window.VEYRS, i18n, themes.

The behaviour of the pure pieces (pattern translation, theme resolution,
registerModule merging NAV, the "module is off" route detection) is asserted
in node by tests/js/console_platform.mjs, run here when a node binary exists
(set VEYRS_NODE to point at one). The wiring that only a browser could
execute is pinned from the source, and the catalogs and the publish path are
exercised for real.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONSOLE = ROOT / "frontend" / "console"
APP = (CONSOLE / "app.js").read_text(encoding="utf-8")
CSS = (CONSOLE / "console.css").read_text(encoding="utf-8")
HTML = (CONSOLE / "index.html").read_text(encoding="utf-8")
LANGS = ("en", "de", "es", "fr", "it")


def _node() -> str | None:
    for cand in (os.environ.get("VEYRS_NODE"), shutil.which("node"),
                 "/root/.nvm/versions/node/v20.20.2/bin/node"):
        if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def _fn(name: str) -> str:
    start = APP.index(f"function {name}(")
    return APP[start:APP.index("\n}\n", start)]


# --------------------------------------------------------------------------
# Catalogs
# --------------------------------------------------------------------------
def test_the_english_catalogs_are_current():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "i18n-extract.py"), "--check"],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, ("a console string changed and the English catalog did not: run "
                               "python3 scripts/i18n-extract.py\n" + r.stdout + r.stderr)


def test_every_catalog_is_valid_and_coverage_is_reported():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "i18n-check.py")],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr
    for lang in LANGS[1:]:
        assert re.search(rf"console {lang}\s+\d+\.\d%", r.stdout), r.stdout


def test_the_check_rejects_a_bad_translation():
    import importlib.util

    spec = importlib.util.spec_from_file_location("i18n_check", ROOT / "scripts" / "i18n-check.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    en = {"{n} findings": "{n} findings", "Save": "Save"}
    errors: list[str] = []
    assert mod._check_pair(en, {"{n} findings": "Befunde", "Save": "Speichern", "Nope": "x"},
                           "de/core.json", errors) == 1
    assert any("placeholders differ" in e for e in errors)
    assert any("unknown key" in e for e in errors)


def test_the_core_catalog_holds_the_strings_people_see():
    core = json.loads((CONSOLE / "i18n" / "en" / "core.json").read_text(encoding="utf-8"))
    assert len(core) > 1500
    for s in ("Dashboards", "Settings", "Sign in", "Data intake", "Findings",
              "This module is turned off on this installation", "Language",
              "Skip to main content", "Search findings, assets, CVEs…",
              "Turn off {name}?", "every {minutes} min", "Modules", "Jobs",
              "Your password expires {when}. You can change it now under My account."):
        assert s in core, s
    # Blurbs of the Configure hub and Administration tabs.
    assert "Deadlines, escalation ladders, who owns new work and how risk is scored." in core
    assert "Switch whole sections of VEYRS on or off for this installation. A module that is off uses no resources; its data is kept." in core
    assert all(k == v for k, v in core.items())


def test_the_other_languages_fall_back_until_translated():
    for lang in LANGS[1:]:
        path = CONSOLE / "i18n" / lang / "core.json"
        if path.exists():
            assert isinstance(json.loads(path.read_text(encoding="utf-8")), dict)


def test_the_extractor_reads_template_text_attributes_and_ui_strings():
    import importlib.util

    spec = importlib.util.spec_from_file_location("i18n_extract", ROOT / "scripts" / "i18n-extract.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    js = r"""
      const x = `<div class="card"><h2>Hello world</h2>
        <p title="Shown on hover">You have ${fmtNum(r.total)} open findings ${icon('x')}Next</p>
        <code>veyrs jobs run-due</code><span class="mono">abc def</span>
        <input placeholder="Type a name"></div>`;
      toast('Saved.'); err(`Could not save ${esc(name)}`);
      const cols = [{ label: 'Created at', cell: r => r.ok ? 'Yes' : 'No' }];
      b.textContent = open ? 'Less' : 'More';
      const re = /a'b"c/g; const cls = 'st-ok';
      VEYRS.t('From a module {n}', { n: 1 });
    """
    keys = mod.extract_js(js)
    for k in ("Hello world", "Shown on hover", "You have {total} open findings", "Next",
              "Type a name", "Saved.", "Could not save {name}", "Created at", "Yes", "No",
              "Less", "More"):
        assert k in keys, (k, sorted(keys))
    assert "veyrs jobs run-due" not in keys and "abc def" not in keys and "st-ok" not in keys
    assert mod.extract_js(js, calls_only=True) == {"From a module {n}"}


def test_the_extractor_keeps_a_single_emphasised_lowercase_word():
    """`is <em>not</em> undone` is three text nodes in the DOM: "not" is a key
    of its own, although it looks like an identifier. Code never is."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("i18n_extract", ROOT / "scripts" / "i18n-extract.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    js = r"""
      const p = `<p>This is <em>not</em> undone; the <strong>tightest</strong> wins,
        <b>estate-wide</b> or <i>once</i>, but <code>raw</code> and <em data-no-i18n>mine</em> stay.</p>`;
      const m = `<p>${t('A module')} <strong>finished</strong></p>`;
    """
    keys = mod.extract_js(js)
    assert {"not", "tightest", "estate-wide", "once"} <= keys, sorted(keys)
    assert "raw" not in keys and "mine" not in keys
    assert "finished" in mod.extract_js(js, calls_only=True)


# --------------------------------------------------------------------------
# Node: pure i18n, themes, registerModule, module-off routes
# --------------------------------------------------------------------------
def test_the_platform_layer_in_node():
    node = _node()
    if node is None:
        pytest.skip("no node binary (set VEYRS_NODE); tests/js/console_platform.mjs not run")
    r = subprocess.run([node, str(ROOT / "tests" / "js" / "console_platform.mjs"),
                        str(CONSOLE / "app.js")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and r.stdout.startswith("ok "), r.stdout + r.stderr


def test_app_js_parses_in_node():
    node = _node()
    if node is None:
        pytest.skip("no node binary (set VEYRS_NODE)")
    files = [CONSOLE / "app.js", *sorted((CONSOLE / "modules").glob("*.js"))]
    for f in files:
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, f"{f.name}: {r.stderr}"


# --------------------------------------------------------------------------
# Wiring that needs a browser, pinned from the source
# --------------------------------------------------------------------------
def test_window_veyrs_exposes_the_module_api():
    block = APP[APP.index("window.VEYRS = Object.freeze({"):]
    block = block[:block.index("\n});")]
    for name in ("api", "get", "post", "put", "patch", "del", "esc", "t: tr", "icon", "route",
                 "toast", "modal", "fmtDate", "fmtDay", "sevPill", "critPill", "registerModule",
                 "moduleOn", "smoothPath", "trendChart", "donut", "stackBar", "table", "can",
                 "pager", "statePage", "fmtAgo", "setTheme", "download"):
        assert re.search(rf"\b{re.escape(name)}\b", block), name


def test_modules_load_after_sign_in_and_before_the_first_render():
    enter = _fn("enterApp")
    assert enter.index("await loadPlatform(me);") < enter.index("await render();")
    load = _fn("loadPlatform")
    assert "get('/system/modules')" in load
    assert "await loadAsset(asset, moduleState.version)" in load      # sequential
    asset = _fn("loadAsset")
    assert "`/modules/${asset}?v=${encodeURIComponent(version)}`" in asset
    assert "document.createElement('script')" in asset and "rel = 'stylesheet'" in asset
    assert "asset.includes('..')" in asset


def test_built_in_sections_hide_with_their_module_and_say_so_by_url():
    assert "&& !(i.module && !moduleOn(i.module))" in APP[APP.index("const navShown"):][:300]
    render = _fn("render")
    assert "routeModuleOff(name, params)" in render and "moduleOffState(offKey)" in render
    assert "#/admin?tab=modules" in _fn("moduleOffState")


def test_every_api_call_carries_the_console_language():
    assert "headers['Accept-Language'] = I18N.lang" in _fn("rawFetch")


def test_the_post_render_pass_covers_text_and_the_four_attributes_and_skips_data():
    assert "const I18N_ATTRS = ['title', 'placeholder', 'aria-label', 'alt'];" in APP
    obs = _fn("i18nObserve")
    assert "childList: true, subtree: true, attributes: true" in obs
    skip = APP[APP.index("const I18N_SKIP_TAGS"):][:400]
    for tag in ("CODE", "PRE", "TEXTAREA"):
        assert f"'{tag}'" in skip
    assert "data-no-i18n" in skip and "'mono'" in skip
    # Data containers are marked: account and organization names, record
    # headings, data columns, breadcrumb leaf.
    assert 'id="user-name" data-no-i18n' in HTML and 'id="org-name" data-no-i18n' in HTML
    assert "<h1 data-no-i18n>${esc(f.title || cve.cve_id || 'Finding')}</h1>" in APP
    assert "${dataCol(c) ? ' data-no-i18n' : ''}" in APP
    assert "document.documentElement.lang = lang" in _fn("i18nActivate")


def test_the_language_is_stored_locally_and_on_the_account():
    s = _fn("setLanguage")
    assert "localStorage.setItem(LANG_LS, lang)" in s and "put('/auth/me/locale'" in s
    assert "const LANG_LS = 'veyrs.lang';" in APP
    assert "displayCard($('#display-card'));" in APP


def test_one_theme_implementation_and_the_module_api_uses_its_setter():
    """0.47.0: the platform's own Light/Dark/System code was removed in favour of
    the 0.46.0 redesign's theme manager (behaviour pinned by
    test_console_redesign_0450_shell.py); modules reach it through VEYRS."""
    for decl in ("function themePref(", "function resolveTheme(", "function applyTheme(",
                 "function setThemePref(", "const THEME_PREFS =", "const THEME_LS =", "const THEME_LABEL ="):
        assert APP.count(decl) == 1, decl
    assert "function setTheme(" not in APP and "function nextTheme(" not in APP
    block = APP[APP.index("window.VEYRS = Object.freeze({"):]
    block = block[:block.index("\n});")]
    assert "setTheme: pref => setThemePref(pref)" in block
    assert "get theme() { return { pref: themePref()" in block
    assert "setThemePref(themePref(), { persist: false });" in _fn("boot")
    assert "await i18nBoot();" in _fn("boot")
    # Never a third CSS theme: System is a preference, not a palette.
    assert '[data-theme="system"]' not in CSS


def test_the_cache_busters_moved_with_this_release():
    # 0.47.0: above the 0.46.0 redesign's app.js v59 / console.css v29 / theme-boot.js v1.
    assert int(re.search(r"app\.js\?v=(\d+)", HTML).group(1)) >= 61
    assert int(re.search(r"console\.css\?v=(\d+)", HTML).group(1)) >= 31
    assert int(re.search(r"theme-boot\.js\?v=(\d+)", HTML).group(1)) >= 2


# --------------------------------------------------------------------------
# Publishing
# --------------------------------------------------------------------------
@pytest.mark.parametrize("conf", [
    ROOT / "infrastructure" / "nginx-veyrs-console.conf",
    ROOT / "docker" / "console.conf",
    "install.sh",
])
def test_the_vhosts_serve_modules_and_catalogs_with_expires_only(conf):
    if conf == "install.sh":
        text = (ROOT / "install.sh").read_text()
        text = text[text.index('cat > "$NGINX_SITE" <<NGEOF'):]
    else:
        text = Path(conf).read_text()
    for loc in ("/modules/", "/i18n/"):
        m = re.search(r"location %s \{([^}]*)\}" % re.escape(loc), text)
        assert m, f"{conf}: no location {loc}"
        assert "expires" in m.group(1) and "add_header" not in m.group(1)


def test_the_installer_and_the_image_ship_the_new_directories():
    install = (ROOT / "install.sh").read_text()
    assert "for sub in modules i18n; do" in install
    assert "COPY frontend/console/ /usr/share/nginx/html/" in (ROOT / "docker" / "Dockerfile").read_text()


def test_publish_console_copies_verifies_and_drops_stale_files(tmp_path):
    if shutil.which("bash") is None or shutil.which("install") is None:
        pytest.skip("needs bash and coreutils install")
    owner = f"{os.getuid()}:{os.getgid()}"
    docroot = tmp_path / "www"
    (docroot / "modules").mkdir(parents=True)
    (docroot / "modules" / "retired.js").write_text("old")
    r = subprocess.run(["bash", str(ROOT / "scripts" / "publish-console.sh"), str(docroot),
                        "--owner", owner], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "verified" in r.stdout and "console=" in r.stdout
    assert not (docroot / "modules" / "retired.js").exists()
    assert (docroot / "i18n" / "en" / "core.json").read_bytes() == \
        (CONSOLE / "i18n" / "en" / "core.json").read_bytes()
    assert (docroot / "app.js").read_bytes() == (CONSOLE / "app.js").read_bytes()
    assert oct((docroot / "app.js").stat().st_mode & 0o777) == "0o644"
    dry = subprocess.run(["bash", str(ROOT / "scripts" / "publish-console.sh"), str(tmp_path / "x"),
                          "--owner", owner, "--dry-run"], capture_output=True, text=True)
    assert dry.returncode == 0 and not (tmp_path / "x").exists()
