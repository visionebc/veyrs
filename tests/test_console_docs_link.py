"""The console Documentation link must leave the console (0.38.1).

Since the console moved to its own vhost, ``href="/"`` on it was the console
itself: clicking Documentation just reloaded the page. The console now links
to ``/documentation`` and every vhost that serves it redirects that path to a
real documentation site.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "frontend" / "console" / "index.html"
VHOSTS = {
    "host": ROOT / "infrastructure" / "nginx-veyrs-console.conf",
    "docker": ROOT / "docker" / "console.conf",
    "install": ROOT / "install.sh",
}
REDIRECT = re.compile(r"location\s*=\s*/documentation\s*\{\s*(?:absolute_redirect\s+off;[^\n]*\s*)?return\s+30[12]\s+(\S+);")


def _doc_links() -> list[str]:
    html = INDEX.read_text()
    tags = re.findall(r"<a\b[^>]*>(?:(?!</a>).)*?</a>", html, re.S)
    return [t for t in tags if "Documentation" in t]


def test_every_documentation_link_targets_the_redirect() -> None:
    links = _doc_links()
    assert len(links) >= 2, "login footer and shell should both link to the docs"
    for tag in links:
        assert 'href="/documentation"' in tag, tag
        assert "target=" not in tag, tag


def test_no_console_link_points_at_its_own_root() -> None:
    assert 'href="/"' not in INDEX.read_text()


@pytest.mark.parametrize("name", sorted(VHOSTS))
def test_each_console_vhost_opens_its_own_docs_center(name: str) -> None:
    # 0.108.1: an installation used to send the operator to GitHub, which needs
    # Internet and shows the last public release, not the installed one.
    text = VHOSTS[name].read_text()
    block = re.search(r"location = /documentation \{(.*?)\n    \}", text, re.S)
    assert block, f"{name}: no `location = /documentation`"
    assert "absolute_redirect off;" in block.group(1), name
    assert re.findall(r"return 30[12] (\S+);", block.group(1))[-1] in ("/docs-center/", "${DOCS_URL}"), name
    docs = re.search(r"location /docs-center/ \{(.*?)\n    \}", text, re.S)
    assert docs and "try_files" not in docs.group(1), f"{name}: a missing page must be a 404, not the console"


def test_the_docker_image_carries_the_docs_and_falls_back_without_them() -> None:
    conf = VHOSTS["docker"].read_text()
    assert re.search(r"if \(!-f \$document_root/docs-center/index\.html\) \{\s*return 302 https://", conf)
    build = "RUN python3 -B site/build.py --out /docs-center --site-url \"\" --console-url /"
    for f in ("Dockerfile", "docs-center.Dockerfile"):
        text = (ROOT / "docker" / f).read_text()
        assert build in text, f
        assert "COPY --from=docs /docs-center/ /usr/share/nginx/html/docs-center/" in text, f


def test_the_host_vhost_keeps_operators_on_the_console_host() -> None:
    # 0.93.5: the Docs Center opens on the console host itself (owner: "debe
    # de quedarse interno"), served from the same build as the product site's.
    text = VHOSTS["host"].read_text()
    assert REDIRECT.search(text).group(1) == "/docs-center/"
    block = re.search(r"location\s+/docs-center/\s*\{(.*?)\n    \}", text, re.S)
    assert block, "the console vhost must serve /docs-center/ itself"
    assert "alias /var/www/veyrs/;" in block.group(1)
    assert "absolute_redirect off;" in block.group(1)
    assert "Content-Security-Policy" in block.group(1)


def test_install_sh_moves_only_its_own_old_redirect(tmp_path) -> None:
    """An update keeps the nginx site it finds, so the line written before
    0.108.1 is replaced, and an address the operator chose is not."""
    text = VHOSTS["install"].read_text()
    assert re.search(r'^DOCS_URL="\$\{DOCS_URL:-/docs-center/\}"', text, re.M)
    public = re.search(r'^PUBLIC_DOCS_URL="([^"]+)"', text, re.M).group(1)
    step = re.search(r'^ +if \[\[ "\$DOCS_URL" == /docs-center/ \]\] && grep.*?^ +fi$', text, re.S | re.M).group(0)
    site = tmp_path / "veyrs.conf"
    for before, after in ((public, "absolute_redirect off; return 302 /docs-center/;"),
                          ("https://docs.example.com/", "return 302 https://docs.example.com/;")):
        site.write_text(f"location = /documentation {{\n        return 302 {before};\n}}\n")
        subprocess.run(["bash", "-euc", 'run() { "$@"; }; ok() { :; }\n' + step], check=True,
                       env={"PATH": "/usr/bin:/bin", "DOCS_URL": "/docs-center/", "PUBLIC_DOCS_URL": public,
                            "NGINX_SITE": str(site)})
        assert f"        {after}\n" in site.read_text()


def test_the_docs_of_an_installation_name_no_other_host(tmp_path) -> None:
    """Built as the image and install.sh do: images are local (the console's CSP
    blocks any other origin) and nothing points at the product site."""
    out = tmp_path / "docs-center"
    subprocess.run([sys.executable, "-B", str(ROOT / "site" / "build.py"), "--out", str(out),
                    "--site-url", "", "--console-url", "/"], check=True, capture_output=True)
    pages = [out / "index.html", out / "USER_MANUAL.html", *(out / "product").glob("*.html")]
    assert len(pages) > 4
    for page in pages:
        text = page.read_text(encoding="utf-8")
        assert '<a class="console" href="/">' in text, page.name
        assert "Product site</a>" not in text, page.name
        for src in re.findall(r'<(?:img|script|link)\b[^>]*?\b(?:src|href)="([^"]+)"', text):
            assert src.startswith("/docs-center/"), (page.name, src)
            assert (out / src.split("?")[0].removeprefix("/docs-center/")).is_file(), (page.name, src)
