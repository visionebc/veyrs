#!/usr/bin/env python3
"""Validate every console and API translation catalog; print coverage.

    python3 scripts/i18n-check.py            # report; exit 1 on an invalid catalog
    python3 scripts/i18n-check.py --quiet    # errors only

Checks, for ``frontend/console/i18n/<lang>/<part>.json`` and
``backend/veyrs/i18n/<lang>.json``:

* the file is a JSON object of string -> string;
* the English catalog maps every key to itself;
* a translation's keys all exist in the English catalog of the same part
  (no unknown keys: a key the sources no longer produce is dead weight that
  hides real gaps);
* every ``{placeholder}`` of the source is in the translation and nothing is
  added (a translation that drops the number it is about is worse than none);
* an empty string means "not translated yet" and is allowed (English shows).

Coverage per language = translated (non-empty) strings / English strings, over
all parts. A missing language file is 0 %, not an error: the console falls
back to English string by string.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONSOLE = ROOT / "frontend" / "console" / "i18n"
BACKEND = ROOT / "backend" / "veyrs" / "i18n"
LANGS = ("en", "de", "es", "fr", "it")
PH = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _load(path: Path, errors: list[str]) -> dict[str, str] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        errors.append(f"{path.relative_to(ROOT)}: not valid JSON ({exc})")
        return None
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                             for k, v in data.items()):
        errors.append(f"{path.relative_to(ROOT)}: must be an object of string -> string")
        return None
    return data


def _check_pair(en: dict[str, str], tr: dict[str, str], where: str, errors: list[str]) -> int:
    translated = 0
    for key, value in tr.items():
        if key not in en:
            errors.append(f"{where}: unknown key {key[:80]!r}")
            continue
        if not value:
            continue
        if sorted(PH.findall(value)) != sorted(PH.findall(key)):
            errors.append(f"{where}: placeholders differ for {key[:80]!r}: "
                          f"{sorted(PH.findall(key))} -> {sorted(PH.findall(value))}")
            continue
        translated += 1
    return translated


def check() -> tuple[list[str], dict[str, tuple[int, int]]]:
    errors: list[str] = []
    coverage: dict[str, tuple[int, int]] = {}
    # --- console: one en catalog per part
    en_parts: dict[str, dict[str, str]] = {}
    for path in sorted((CONSOLE / "en").glob("*.json")):
        data = _load(path, errors)
        if data is None:
            continue
        bad = [k for k, v in data.items() if k != v]
        if bad:
            errors.append(f"{path.relative_to(ROOT)}: English must map each source to itself ({bad[0][:60]!r})")
        en_parts[path.stem] = data
    if "core" not in en_parts:
        errors.append("frontend/console/i18n/en/core.json is missing (run scripts/i18n-extract.py)")
    total_en = sum(len(v) for v in en_parts.values())
    for lang in LANGS[1:]:
        done = 0
        lang_dir = CONSOLE / lang
        if lang_dir.is_dir():
            for path in sorted(lang_dir.glob("*.json")):
                data = _load(path, errors)
                if data is None:
                    continue
                if path.stem not in en_parts:
                    errors.append(f"{path.relative_to(ROOT)}: no English catalog {path.stem}.json")
                    continue
                done += _check_pair(en_parts[path.stem], data, str(path.relative_to(ROOT)), errors)
        coverage[f"console {lang}"] = (done, total_en)
    # --- backend
    en_api = _load(BACKEND / "en.json", errors) if (BACKEND / "en.json").exists() else {}
    for lang in LANGS[1:]:
        path = BACKEND / f"{lang}.json"
        done = 0
        if path.exists():
            data = _load(path, errors)
            if data is not None:
                done = _check_pair(en_api or {}, data, str(path.relative_to(ROOT)), errors)
        coverage[f"api {lang}"] = (done, len(en_api or {}))
    return errors, coverage


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    errors, coverage = check()
    if not args.quiet:
        for name, (done, total) in coverage.items():
            pct = 100.0 * done / total if total else 100.0
            print(f"{name:<12} {pct:5.1f}%  ({done}/{total})")
    for e in errors:
        print("ERROR " + e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
