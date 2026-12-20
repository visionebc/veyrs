#!/usr/bin/env python3
"""Build the English API catalog backend/veyrs/i18n/en.json from the backend.

    PYTHONPATH=backend venv/bin/python scripts/i18n-extract-api.py           # (re)write en.json
    PYTHONPATH=backend venv/bin/python scripts/i18n-extract-api.py --check   # exit 1 if stale

Two sources, both complete by construction (docs/functional/i18n.md):

* the source scan: every string literal passed as the first argument of
  ``gettext(...)`` or ``N_(...)`` anywhere under ``backend/veyrs`` (Python
  ``ast``, so implicit concatenation over several lines is one string);
* the display catalogs of ``veyrs.i18n_catalogs``: the module registry (name,
  domain, description, resource note, job descriptions) and every
  code-defined vocabulary the API localizes (dashboard widgets and layouts,
  SOAR step types, Sentinel's catalog and settings, remediation platforms,
  event fields, network requirements, workflow actions), read from the very
  objects the API serves.

The output maps each source to itself, sorted, so a diff shows exactly which
strings changed. Translators then fill ``<lang>.json`` (scripts/i18n-check.py
validates them). Needs the backend's dependencies (the catalogs import their
feature packages): run it with the installation's venv.
"""
from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "backend" / "veyrs"
OUT = BACKEND / "i18n" / "en.json"
CALLS = {"gettext", "N_"}


def source_strings(root: Path = BACKEND) -> set[str]:
    out: set[str] = set()
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else None
            if name not in CALLS:
                continue
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value:
                out.add(arg.value)
    return out


def build() -> dict[str, str]:
    sys.path.insert(0, str(ROOT / "backend"))
    from veyrs import i18n_catalogs

    keys = source_strings() | i18n_catalogs.all_strings()
    return {k: k for k in sorted(keys)}


def render(catalog: dict[str, str]) -> str:
    return json.dumps(catalog, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if en.json is stale")
    args = ap.parse_args(argv)
    catalog = build()
    text = render(catalog)
    current = OUT.read_text(encoding="utf-8") if OUT.exists() else None
    if current == text:
        return 0
    if args.check:
        old = set(json.loads(current)) if current else set()
        new = set(catalog)
        print(f"stale {OUT.relative_to(ROOT)} (run scripts/i18n-extract-api.py): "
              f"+{len(new - old)} -{len(old - new)}")
        for k in sorted(new - old)[:40]:
            print(f"  + {k[:100]}")
        for k in sorted(old - new)[:40]:
            print(f"  - {k[:100]}")
        return 1
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(catalog)} strings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
