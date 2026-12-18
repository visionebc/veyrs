"""0.43.0 (owner request) -- configuration lives in Configure, the rest reads.

* Threat Intel keeps CVE / KEV / News; its Sources, Feed runs and Schedule are
  Configure -> Threat intel feeds (#/feeds).
* The AI Assistant keeps Ask and Natural-language search (now explained); its
  Providers, Policy (explained field by field) and AI audit are Configure ->
  AI providers & policy (#/aiconfig).
* Old links redirect; nothing in the console still points at the old tabs.
* Configure is grouped by purpose: every page and Administration tab sits in
  one CONFIGURE_SECTION group, and the frame and the hub read the same groups.
* The Knowledge Base is opened from the top bar beside the search; the footer
  names the version /healthz reports.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "frontend" / "console" / "app.js").read_text(encoding="utf-8")
HTML = (ROOT / "frontend" / "console" / "index.html").read_text(encoding="utf-8")
NAV = APP[APP.index("const NAV = ["):APP.index("/* ── Icons")]
CONFIGURE = NAV[NAV.index("{ group: 'Settings'"):]


def _route(name: str) -> str:
    start = APP.index(f"route('{name}', async")
    return APP[start:APP.index("\nroute(", start + 10)]


def _tabs(name: str) -> list[str]:
    m = re.search(r"<div class=\"tabs\">\s*\$\{\[(\[.+?\])\]", _route(name))
    return re.findall(r"\['(\w+)', '", m.group(1))


def _children(path: str) -> list[str]:
    return re.findall(r"\{ path: '%s', label: '[^']+',\s*q: \{ tab: '(\w+)' \}" % path, NAV)


def test_threat_intel_keeps_what_you_read():
    assert _tabs("intel") == ["cve", "kev", "news"]
    assert _children("intel") == ["cve", "kev", "news"]
    assert _tabs("feeds") == ["sources", "runs", "schedule"] == _children("feeds")
    assert "const FEED_TABS = ['sources', 'runs', 'schedule'];" in APP
    assert "'#/feeds?tab=' + params.get('tab')" in _route("intel"), "old bookmarks must redirect"


def test_the_assistant_keeps_ask_and_search():
    assert _tabs("ai") == ["ask", "search"] == _children("ai")
    assert _tabs("aiconfig") == ["providers", "policy", "audit"] == _children("aiconfig")
    assert "'#/aiconfig?tab=' + params.get('tab')" in _route("ai")


def test_no_link_still_points_at_a_moved_tab():
    assert not re.search(r"#/intel\?tab=(sources|runs|schedule)", APP)
    assert not re.search(r"#/ai\?tab=(policy|providers|audit)", APP)
    assert "Threat Intel → Schedule" not in APP and "Threat Intel → Sources" not in APP


def test_both_settings_pages_are_in_configure():
    for page in ("feeds", "aiconfig"):
        line = next(l for l in CONFIGURE.splitlines() if l.startswith(f"    {{ path: '{page}'"))
        assert "sec: 'Intelligence & AI'" in line, line


def test_natural_language_search_says_what_it_is():
    search = _route("ai")[_route("ai").index("tab === 'search'"):]
    assert "What natural-language search is" in search
    assert "structured filter" in search and "never writes or runs a database query" in search
    assert "data-example" in search


def test_the_ai_policy_explains_and_edits_every_field():
    route = _route("aiconfig")
    assert "What the AI policy is" in route
    fields = ("allow_local", "allow_external", "max_local_classification", "max_external_classification",
              "redact_secrets", "redact_pii", "block_on_injection", "max_prompt_chars", "daily_call_limit")
    put = route[route.index("await put('/ai/policy', {"):]
    put = put[:put.index("});")]
    for f in fields:
        assert f"{f}:" in put, f"the policy form does not save {f}"
        assert f'name="{f}"' in route or f"'{f}'" in route, f"the policy form has no input for {f}"
    # The backend accepts exactly these (plus the two allow-lists, edited elsewhere).
    api = (ROOT / "backend" / "veyrs" / "api" / "v1" / "ai.py").read_text()
    write = api[api.index("class PolicyWrite"):api.index("class ProviderOut")]
    assert set(fields) <= set(re.findall(r"^    (\w+):", write, re.M))


def test_every_configure_row_belongs_to_one_group():
    secs = list(dict.fromkeys(re.findall(r"^  '([^']+)': \['", APP[APP.index("const CONFIGURE_SECTION = {"):
                                                                         APP.index("function configureSections")], re.M)))
    assert secs == ["Data intake", "Intelligence & AI", "Policies & automation", "Access", "Platform"]
    for line in CONFIGURE.splitlines():
        if re.match(r"^    \{ path: '\w+', label:", line) and "flat: true" not in line:
            m = re.search(r"sec: '([^']+)'", line)
            assert m and m.group(1) in secs, f"page without a Configure group: {line.strip()[:80]}"
    used = set(re.findall(r"sec: '([^']+)'", CONFIGURE))
    assert used == set(secs)


def test_the_admin_section_switch_matches_the_menu_groups():
    block = APP[APP.index("const ADMIN_SECTIONS = ["):APP.index("const adminSection")]
    sections = re.findall(r"\['([^']+)',\s*\[([^\]]+)\]\]", block)
    admin = CONFIGURE[CONFIGURE.index("{ path: 'admin', label: 'Administration'"):]
    current, menu = None, {}
    for label_tab, sec in re.findall(r"q: \{ tab: '(\w+)' \}([^\n]*)", admin):
        m = re.search(r"sec: '([^']+)'", sec)
        current = m.group(1) if m else current
        menu.setdefault(current, []).append(label_tab)
    assert {s: re.findall(r"'(\w+)'", keys) for s, keys in sections} == menu


def test_frame_and_hub_read_the_same_groups():
    frame = APP[APP.index("function configureFrame(view, name, params) {"):]
    frame = frame[:frame.index("\n}\n")]
    hub = _route("settings")
    assert "configureSections(items)" in frame and "configureSections(items)" in hub
    assert "head('Operations')" not in frame


def test_knowledge_base_sits_beside_the_search():
    bar = HTML[HTML.index('<div class="topbar-right">'):HTML.index("</header>")]
    assert bar.index('id="search-form"') < bar.index('id="kb-btn"') < bar.index('id="notif-btn"')
    assert 'href="#/knowledge"' in bar
    line = next(l for l in NAV.splitlines() if "path: 'knowledge'" in l)
    assert "hidden: true" in line, "the knowledge base is in the top bar, not in the menu"
    assert "kb.hidden = !can('knowledge:read')" in APP


def test_the_footer_names_the_running_version():
    foot = HTML[HTML.index('<footer class="app-foot"'):HTML.index("</footer>")]
    assert 'id="app-version"' in foot
    fn = APP[APP.index("async function appVersion()"):]
    fn = fn[:fn.index("\n}\n")]
    assert "fetch('/healthz'" in fn and "h.version" in fn
    assert "appVersion();" in APP[APP.index("async function enterApp(me)"):]
