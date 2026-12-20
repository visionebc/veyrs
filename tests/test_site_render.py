"""The site renderer and the product site's manual pages.

`site/build.py` renders `docs/*.md` for both sites, with a deliberately small
Markdown subset. Two gaps in that subset mangled every manual in silence:

* a list item that wrapped onto an indented line was cut at the line break and
  the rest became a stray paragraph — 1185 such lines across `docs/`, splitting
  any **bold** that crossed the break;
* a fence or table indented under a list item was not recognised at all.

Nothing fails when a manual renders badly; these tests make it fail.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "site"))

from build import render  # noqa: E402


def html(md: str) -> str:
    return render(md)[0]


def test_a_wrapped_list_item_stays_one_item():
    out = html("- **Two keys,\n  both required.** More text.\n- next")
    assert out.count("<li>") == 2
    assert "<strong>Two keys, both required.</strong>" in out
    assert "<p>" not in out


def test_a_bare_quote_marker_separates_paragraphs_inside_the_quote():
    out = html("> one\n>\n> two")
    assert out == "<blockquote><p>one</p>\n<p>two</p></blockquote>"
    assert "&gt;" not in out


def test_a_fence_inside_a_quote_is_code():
    out = html("> Verify:\n>\n> ```bash\n> md5sum a b\n> ```")
    assert '<pre class="code" data-lang="bash"><code>md5sum a b</code></pre>' in out
    assert "```" not in out


def test_a_single_paragraph_quote_renders_as_before():
    assert html("> one\n> two") == "<blockquote>one two</blockquote>"


def test_an_indented_fence_under_a_list_item_is_code_with_the_indent_removed():
    out = html("1. Add:\n\n   ```ini\n   A=1\n     B=2\n   ```\n\n3. Start it")
    assert '<pre class="code" data-lang="ini"><code>A=1\n  B=2</code></pre>' in out
    assert "```" not in out


def test_numbering_survives_a_code_block_between_items():
    out = html("1. a\n2. b\n\n   ```\n   x\n   ```\n\n3. c")
    assert '<ol start="3"><li>c</li></ol>' in out


def test_an_indented_table_is_a_table():
    out = html("- item\n\n  | a | b |\n  |---|---|\n  | 1 | 2 |\n")
    assert "<table>" in out and "<td>1</td>" in out


def test_a_pipe_line_that_is_not_a_table_terminates():
    # Used to loop forever: the paragraph collector stopped at "|" without
    # consuming it.
    assert "a | b" in html("| a | b")


def test_every_doc_renders_without_stray_markup():
    for md in sorted((ROOT / "docs").glob("*.md")):
        out = html(md.read_text(encoding="utf-8"))
        prose = re.sub(r"<pre.*?</pre>|<code>.*?</code>", "", out, flags=re.S)
        assert "<p>&gt;" not in prose, md.name
        assert "```" not in prose, md.name


def _build_web(out, *extra):
    subprocess.run([sys.executable, str(ROOT / "site" / "web" / "build_web.py"), "--out", str(out), *extra],
                   check=True, capture_output=True)
    return sorted(out.rglob("*.html"))


DOCS_CENTER = "https://veyrs-web.example.com/docs-center"
DOC_PAGES = ("manual.html", "install.html")


def test_the_lan_site_links_the_docs_center_instead_of_carrying_copies(tmp_path):
    # One copy of each manual: the LAN product site renders no manual of its own;
    # every documentation link opens a Docs Center page that exists, in a new tab.
    # It does carry the documentation overview (docs.html), as the public site does.
    sys.path.insert(0, str(ROOT / "site"))
    import build
    keys = set(build.discover())
    built_pages = _build_web(tmp_path)
    assert len(built_pages) == 30          # six pages in each of five locales
    assert not [p for p in built_pages if p.name in DOC_PAGES]
    assert len([p for p in built_pages if p.name == "docs.html"]) == 5
    for built in built_pages:
        text = built.read_text()
        for page in DOC_PAGES:
            assert f'href="{page}"' not in text and f'href="../{page}"' not in text, (built.name, page)
        assert f'href="{DOCS_CENTER}/DOCKER_COMPOSE_MANUAL.html"' in text, f"{built.name} has no install link"
        for tag in re.findall(r"<a [^>]*" + re.escape(DOCS_CENTER) + r"[^>]*>", text):
            assert 'target="_blank" rel="noopener"' in tag, (built.name, tag)
            path = re.search(r'href="' + re.escape(DOCS_CENTER) + r'/([^"#]*)', tag).group(1)
            assert path == "" or path[:-5] in keys, (built.name, path)
        # Repo-relative links 404 on the site.
        for href in re.findall(r'href="([^"]+)"', text):
            if re.match(r"^(https?:|#|/)", href):
                continue
            assert (built.parent / href.split("#")[0].split("?")[0]).exists(), (built.name, href)


def test_the_public_site_keeps_its_manuals_on_the_mirror(tmp_path):
    built_pages = _build_web(tmp_path, "--public")
    assert len(built_pages) == 40          # eight pages in each of five locales
    page = (tmp_path / "install.html").read_text()
    assert "Docker Compose" in page
    assert "https://github.com/visionebc/veyrs/blob/main/INSTALL.md" in page
    for built in built_pages:
        assert 'href="install.html"' in built.read_text(), f"{built.name} has no Install link"


@pytest.mark.parametrize("public", [False, True], ids=["lan", "public"])
def test_the_header_has_no_console_button_and_documentation_opens_a_new_tab(tmp_path, public):
    sys.path.insert(0, str(ROOT / "site" / "web"))
    import build_web
    docs = "docs.html" if public else DOCS_CENTER + "/"
    for built in _build_web(tmp_path, *(["--public"] if public else [])):
        text = built.read_text()
        header = text.split('<header class="topnav">', 1)[1].split("</header>", 1)[0]
        assert "nav-cta" not in header and build_web.CONSOLE_URL not in header, built.name
        links = re.findall(r'<a class="(?:nav|menu)-link" href="([^"]+)"([^>]*)>([^<]+)</a>', header)
        doc_links = [(h, attrs) for h, attrs, _label in links if h.endswith(docs)]
        assert len(doc_links) == 2, (built.name, links)          # desktop bar and mobile menu
        for _h, attrs in doc_links:
            assert attrs.startswith(' target="_blank" rel="noopener"'), (built.name, attrs)


def test_the_architecture_page_has_no_console_link_and_its_docs_open_the_docs_center(tmp_path):
    sys.path.insert(0, str(ROOT / "site" / "web"))
    import build_web
    _build_web(tmp_path)
    for lang in ("", "es/", "de/", "fr/", "it/"):
        text = (tmp_path / lang / "architecture.html").read_text()
        assert build_web.CONSOLE_URL not in text, lang
        final = text.split('<section class="section final">', 1)[1].split("</section>", 1)[0]
        assert (f'href="{DOCS_CENTER}/architecture/overview.html" target="_blank" rel="noopener"') in final, lang
        assert f'href="{DOCS_CENTER}/HIGH_AVAILABILITY.html" target="_blank"' in text, lang


def test_the_public_build_never_links_to_the_lan_docs_site(tmp_path):
    # The Docs Center only resolves on the LAN: on the public site every such
    # link is dead. The public build sends documentation links to the mirror
    # instead, and each one must name a file that exists in the repository.
    subprocess.run([sys.executable, str(ROOT / "site" / "web" / "build_web.py"),
                    "--out", str(tmp_path), "--public"], check=True, capture_output=True)
    mirror = "https://github.com/visionebc/veyrs/blob/main/"
    built_pages = sorted(tmp_path.rglob("*.html"))
    assert built_pages
    for built in built_pages:
        text = built.read_text()
        assert "/docs-center" not in text and "veyrs-docs.example.com" not in text, built.name
        assert 'href="doc:' not in text, built.name
        for href in re.findall(r'href="' + re.escape(mirror) + r'([^"#]+)', text):
            assert (ROOT / href).exists(), (built.name, href)


def test_the_lan_build_has_no_unresolved_doc_links(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "site" / "web" / "build_web.py"),
                    "--out", str(tmp_path)], check=True, capture_output=True)
    for built in tmp_path.rglob("*.html"):
        text = built.read_text()
        assert 'href="doc:' not in text and "{doc_href" not in text, built.name
        # the decision-record pages are retired: nothing may link to them
        assert "/adr/" not in text and "ADRs/" not in text, built.name


def test_bold_may_contain_italics_and_sit_inside_a_word():
    out = html("1. **\"Due\" is measured from the last *successful* run.** Then.\n\n"
               "The chain: **V**isibility · **E**xposure.")
    assert "**" not in out
    assert '<strong>"Due" is measured from the last <em>successful</em> run.</strong>' in out
    assert "<strong>V</strong>isibility · <strong>E</strong>xposure" in out


def test_asterisks_inside_code_are_code_not_emphasis():
    out = html("Scopes are `*:*` or `a*b*c`, and **bold** stays bold.")
    assert "<code>*:*</code>" in out and "<code>a*b*c</code>" in out
    assert "<strong>bold</strong>" in out


def test_no_doc_leaves_markdown_emphasis_on_the_page():
    for md in sorted((ROOT / "docs").rglob("*.md")):
        out = html(md.read_text(encoding="utf-8"))
        for span in re.findall(r"<code>.*?</code>", out, flags=re.S):
            assert "<em>" not in span and "<strong>" not in span, (md.name, span)
        prose = re.sub(r"<pre.*?</pre>|<code>.*?</code>", "", out, flags=re.S)
        assert "**" not in prose, md.name


def _setup_gates():
    """The requirement gates exactly as check_requirements() in veyrs-setup.sh applies them."""
    src = (ROOT / "veyrs-setup.sh").read_text()
    body = src[src.index("check_requirements() {"):]
    body = body[:body.index("\n}\n")]
    return {
        "cpu_warn": int(re.search(r"\"\$cores\" -ge (\d+)", body).group(1)),
        "ram": [int(n) for n in re.findall(r"\"\$mem_mb\" -ge (\d+)", body)],
        "disk": [int(n) for n in re.findall(r"\"\$disk_mb\" -ge (\d+)", body)],
    }


def test_the_download_page_states_the_installer_gates(tmp_path):
    # The page restates the installer's thresholds to explain them. If one
    # side changes alone, the page tells operators a size the installer does
    # not enforce -- so the numbers are read back out of the installer here.
    sys.path.insert(0, str(ROOT / "site" / "web"))
    import build_web
    gates = _setup_gates()
    assert gates["cpu_warn"] == build_web.SETUP_CPU_WARN_BELOW
    assert gates["ram"] == [build_web.SETUP_RAM_OK_MB, build_web.SETUP_RAM_MIN_MB]
    assert gates["disk"] == [build_web.SETUP_DISK_OK_MB, build_web.SETUP_DISK_MIN_MB]

    subprocess.run([sys.executable, str(ROOT / "site" / "web" / "build_web.py"),
                    "--out", str(tmp_path)], check=True, capture_output=True)
    page = (tmp_path / "download.html").read_text()
    for mb in gates["ram"] + gates["disk"]:
        assert f"({mb:,} MB)" in page, mb
    assert "must run as root" in page
    for built in tmp_path.rglob("*.html"):
        assert 'href="download.html"' in built.read_text(), f"{built.name} has no Download link"


def test_no_product_page_title_repeats_the_brand(tmp_path):
    """0.35.4: the home page was titled "VEYRS — VEYRS" because the template
    appended the brand to a page already titled with it."""
    subprocess.run([sys.executable, str(ROOT / "site" / "web" / "build_web.py"),
                    "--out", str(tmp_path)], check=True, capture_output=True)
    pages = sorted(tmp_path.rglob("*.html"))
    assert pages
    for built in pages:
        m = re.search(r"<title>([^<]*)</title>", built.read_text())
        assert m, f"{built.name} has no <title>"
        title = m.group(1)
        assert title.count("VEYRS") == 1, f"{built.name}: {title!r} repeats the brand"
        assert not re.search(r"—\s*—|^\s*—|—\s*$", title), f"{built.name}: {title!r}"
    home = re.search(r"<title>([^<]*)</title>", (tmp_path / "index.html").read_text()).group(1)
    assert home == "VEYRS — Unified Cybersecurity Risk Management", home


def test_the_parser_count_on_the_site_is_the_registry_count():
    # The page said 19 while PARSERS (with the application-security registry
    # merged in) held 26 formats: the count must come from every registry.
    sys.path.insert(0, str(ROOT / "site" / "web"))
    import build_web
    from veyrs.services.importers.parsers import PARSERS
    # parse_easm is registered by the optional EASM module and reads only its own agent's output
    scanner_formats = {f for f in PARSERS.values() if f.__name__ != "parse_easm"}
    assert build_web._parser_count() == len(scanner_formats)
