"""0.93.3: the Docs Center's header never leaves the Docs Center.

Capabilities, Architecture, Security and Download are rendered inside it
(site/build.py build_product_pages) with the product stylesheet scoped to
.web-embed, so it cannot restyle the Docs Center around them.
"""
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "site"))
sys.path.insert(0, str(ROOT / "site" / "web"))

import build  # noqa: E402
import build_web  # noqa: E402

PRODUCT = [href for href, _ in build_web.NAV if href != "docs.html"]


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    out = tmp_path_factory.mktemp("docs-center")
    build.build(str(out))
    return out


def test_scope_css_prefixes_every_rule_and_leaves_at_rules_alone():
    css = (":root{--a:1}/* x */body.kind-page .y,h1{c:1}html{s:1}"
           "@media (max-width:5px){.z{c:2}}@keyframes k{from{o:0}to{o:1}}")
    out = build.scope_css(css, ".s")
    assert ".s{--a:1}" in out
    assert ".s.kind-page .y,.s h1{c:1}" in out
    assert ".s{s:1}" in out
    assert "@media (max-width:5px){.s .z{c:2}" in out
    assert "@keyframes k{from{o:0}to{o:1}}" in out
    assert "x */" not in out


def test_the_header_links_stay_inside_the_docs_center(site):
    for page in ["index.html"] + [f"{build.PRODUCT_DIR}/{p}" for p in PRODUCT]:
        text = (site / page).read_text(encoding="utf-8")
        nav = re.search(r'<nav class="sitelinks"[^>]*>(.*?)</nav>', text, re.S).group(1)
        hrefs = re.findall(r'href="([^"]+)"', nav)
        assert len(hrefs) == len(build_web.NAV), (page, hrefs)
        assert all(h.startswith(build.BASE + "/") for h in hrefs), (page, hrefs)
        active = re.findall(r'href="([^"]+)" class="active"', nav)
        expected = f"{build.BASE}/" if page == "index.html" else f"{build.BASE}/{page}"
        assert active == [expected], (page, active)


def test_the_product_pages_are_embedded_and_their_stylesheet_is_scoped(site):
    for p in PRODUCT:
        text = (site / build.PRODUCT_DIR / p).read_text(encoding="utf-8")
        assert '<div class="web-embed kind-page">' in text, p
        assert "/static/web-embed.css?v=" in text, p
        # Documentation links open in this tab, inside the Docs Center.
        assert ".example.com/docs-center" not in text, p
    css = (site / "static" / "web-embed.css").read_text(encoding="utf-8")
    rules = [r.strip() for r in re.findall(r"(?:^|[{}])([^{}]*)\{", css)]
    rules = [r for r in rules if r and not r.startswith("@") and not r.startswith(("from", "to", "0%", "100%"))]
    assert len(rules) > 50
    for sel in rules:
        for s in sel.split(","):
            s = s.strip()
            assert s.startswith(".web-embed") or (s.startswith(":root") and " .web-embed" in s), sel


def test_the_overview_is_embedded_and_every_footer_links_it(site):
    # 0.121.0: the copy of the product site that every installation carries.
    home = (site / build.PRODUCT_DIR / "index.html").read_text(encoding="utf-8")
    assert '<div class="web-embed kind-home">' in home and 'class="hero"' in home
    body = home.split('<div class="web-embed', 1)[1].split("<footer", 1)[0]
    for href in re.findall(r'href="([^"#:]+)["#]', body):
        path = href.removeprefix(build.BASE + "/") if href.startswith(build.BASE) else f"{build.PRODUCT_DIR}/{href}"
        assert href == "/" or (site / path).exists(), href
    for page in ("index.html", "USER_MANUAL.html", f"{build.PRODUCT_DIR}/features.html"):
        assert f'href="{build.BASE}/{build.PRODUCT_DIR}/"' in (site / page).read_text(encoding="utf-8"), page


def test_the_dark_theme_reaches_the_embedded_pages():
    css = build.embed_dark_css()
    assert ':root[data-theme="dark"] .web-embed{color-scheme:dark;--bg:#0B1220' in css
    # Every rule web.css hard-codes light has a dark counterpart (outside
    # print; .skip/.lang-list are product chrome, never embedded; .kev and
    # .sev-* are pills with their own dark text).
    web = (ROOT / "site" / "web" / "assets" / "web.css").read_text(encoding="utf-8")
    web = re.sub(r"/\*.*?\*/", "", web.split("@media print")[0], flags=re.S)
    light_bg = re.compile(r"(?:^|;)\s*background(?:-color)?\s*:\s*#(?:fff\b|FFF\b|[EF][0-9A-Fa-f]{5})")
    dark_text = re.compile(r"(?:^|;)\s*color\s*:\s*#(?:1F2B3D|253041)")
    allowed = {".skip", ".lang-list", ".kev"}
    covered = {s.strip() for sels in build.EMBED_DARK for s in sels.split(",")}
    for sels, body in re.findall(r"([^{}]+)\{([^{}]*)\}", web):
        if not (light_bg.search(body) or dark_text.search(body)):
            continue
        for sel in sels.split(","):
            sel = sel.strip()
            if sel in allowed or sel.startswith(".sev-"):
                continue
            assert sel in covered, f"web.css hard-codes a light colour on {sel!r}: add it to EMBED_DARK"
