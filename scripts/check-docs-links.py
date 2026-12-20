#!/usr/bin/env python3
"""Check every internal link of a built Docs Center.

    python3 site/build.py --out /tmp/veyrs-portal [--base /docs-center]
    python3 scripts/check-docs-links.py /tmp/veyrs-portal [--base /docs-center]

For every *.html page: each href/src that stays on the site must resolve to a
file of the build, and each #fragment must exist as an id on the target page
(or on the same page). The tree is served under --base (default /docs-center,
as site/build.py): a root-absolute link must start with it, anything else
leaves the Docs Center and is reported. External links (http/https/mailto) are not fetched;
they are counted. Exit 1 on any broken link, listing page -> link.
"""
from __future__ import annotations

import html
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ATTR = re.compile(r'\s(?:href|src)="([^"]*)"')
ID = re.compile(r'\sid="([^"]+)"')


def main(argv: list[str]) -> int:
    args = argv[1:]
    base = "/docs-center"
    if "--base" in args:
        i = args.index("--base")
        base, args = args[i + 1].rstrip("/"), args[:i] + args[i + 2:]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    root = Path(args[0]).resolve()
    pages = sorted(root.rglob("*.html"))
    ids: dict[Path, set[str]] = {}

    def ids_of(p: Path) -> set[str]:
        if p not in ids:
            ids[p] = {html.unescape(i) for i in ID.findall(p.read_text(encoding="utf-8"))}
        return ids[p]

    broken, checked, external = [], 0, 0
    for page in pages:
        text = page.read_text(encoding="utf-8")
        # Ignore URLs inside code samples: only real attributes count.
        for raw in ATTR.findall(text):
            link = html.unescape(raw)
            if not link or link.startswith(("mailto:", "tel:", "javascript:", "data:")):
                continue
            parts = urlsplit(link)
            if parts.scheme in ("http", "https") or parts.netloc:
                external += 1
                continue
            checked += 1
            if parts.path.startswith("/") and not (parts.path + "/").startswith(base + "/"):
                broken.append((page, link, f"outside {base or '/'}"))
                continue
            if parts.path:
                target = (root / unquote(parts.path)[len(base):].lstrip("/")) if parts.path.startswith("/") \
                    else (page.parent / unquote(parts.path))
                target = target.resolve()
                if target.is_dir():
                    target = target / "index.html"
                if not target.is_file():
                    broken.append((page, link, "missing file"))
                    continue
            else:
                target = page
            # dev/dev-source.html builds its #L<n> line anchors in the browser (devref.js)
            js_anchors = target.name == "dev-source.html" and re.fullmatch(r"L\d+", parts.fragment or "")
            if parts.fragment and target.suffix == ".html" and not js_anchors and unquote(parts.fragment) not in ids_of(target):
                broken.append((page, link, "missing #anchor"))
    for page, link, why in broken:
        print(f"{page.relative_to(root)}: {link} ({why})")
    print(f"{len(pages)} pages, {checked} internal links checked, {external} external not fetched, "
          f"{len(broken)} broken")
    return 1 if broken else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
