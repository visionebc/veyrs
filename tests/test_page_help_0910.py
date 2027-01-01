"""0.91.0: every menu and Settings page has an "About this section" help entry.

PAGE_HELP in app.js maps a route (Administration: ``admin:<tab>``) to
[purpose, what you'll find, what you can do]. A new page without an entry
would silently show no help icon, so the menu sources are read here and each
path must have one.
"""
import re
from pathlib import Path

CONSOLE = Path(__file__).resolve().parents[1] / "frontend" / "console"
APP = CONSOLE / "app.js"


def _help_table(src: str) -> dict[str, list[str]]:
    start = src.index("const PAGE_HELP = {")
    block = src[start:src.index("\n};", start) + 1]
    out: dict[str, list[str]] = {}
    for m in re.finditer(r"^  '?([a-z_:-]+)'?: \[(.*?)\],\n", block, re.S | re.M):
        out[m.group(1)] = re.findall(r"'((?:[^'\\]|\\.)*)'", m.group(2))
    return out


def _menu_paths() -> set[str]:
    paths: set[str] = set()
    src = APP.read_text()
    nav = src[src.index("const NAV = ["):src.index("\n];", src.index("const NAV = ["))]
    for path, rest in re.findall(r"\{ path: '([a-z_-]+)'([^\n]*)", nav):
        tab = re.search(r"q: \{ tab: '([a-z]+)' \}", rest)
        if path == "admin":
            paths.add(f"admin:{tab.group(1)}" if tab else "admin:users")
        else:
            paths.add(path)
    for mod in sorted((CONSOLE / "modules").glob("*.js")):
        msrc = mod.read_text()
        reg = msrc[msrc.index("registerModule({"):]
        reg = reg[:reg.index("routes:")]
        paths.update(re.findall(r"\bpath: '([a-z_-]+)'", reg))
    return paths


def test_every_menu_and_settings_page_has_help():
    table = _help_table(APP.read_text())
    missing = sorted(p for p in _menu_paths() if p not in table)
    assert not missing, missing


def test_every_entry_has_three_non_empty_parts():
    table = _help_table(APP.read_text())
    assert len(table) > 100
    bad = {k: v for k, v in table.items() if len(v) != 3 or not all(x.strip() for x in v)}
    assert not bad, bad


def test_help_sits_beside_the_title_not_inside_it():
    # The h1 text feeds document.title, the crumbs and export titles.
    src = APP.read_text()
    body = src[src.index("function decoratePageHelp()"):]
    body = body[:body.index("\n}\n")]
    assert "insertAdjacentHTML('afterend'" in body
    assert "fitTables(); decorateExports(); decoratePageHelp();" in src


def test_every_help_entry_opens_its_page_of_the_user_manual():
    # The link of the popover is built from the key (manualPage in app.js), so a key without a page is a dead link.
    manual = CONSOLE.parents[1] / "docs" / "manual"
    pages = {p.stem: p.read_text(encoding="utf-8") for p in manual.glob("*.md")}
    missing = sorted(k for k in _help_table(APP.read_text()) if k.replace(":", "-") not in pages)
    assert not missing, missing
    # Every page is in the contents, and every picture and page it names exists.
    listed = set(re.findall(r"\]\(([a-z0-9_-]+)\.md\)", pages["README"])) | {"README"}
    assert set(pages) == listed, sorted(set(pages) ^ listed)
    broken = [f"{page}: {ref}" for page, text in pages.items() for ref in re.findall(r"\]\(([^)#:]+)[^)]*\)", text)
              if not (manual / ref).is_file()]
    assert not broken, broken
