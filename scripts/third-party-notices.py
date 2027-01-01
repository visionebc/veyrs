#!/usr/bin/env python3
"""Licences of the Python packages in requirements.txt, for THIRD_PARTY_NOTICES.md.

    <venv>/bin/python scripts/third-party-notices.py            print the table
    <venv>/bin/python scripts/third-party-notices.py --write    put it in the file

Reads what each installed package says about itself (importlib.metadata), so it
needs the environment requirements.txt was installed in, and nothing else. A
package that is absent, in another version, or silent about its licence says so
in the table: nothing here is filled in from memory.
"""
from __future__ import annotations

import re
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOTICES = ROOT / "THIRD_PARTY_NOTICES.md"
BEGIN, END = "<!-- python packages: begin -->\n", "<!-- python packages: end -->\n"


def pins() -> list[tuple[str, str]]:
    return re.findall(r"^([A-Za-z0-9_.-]+)==([^\s\\;]+)", (ROOT / "requirements.txt").read_text(), re.M)


def row(name: str, version: str) -> str:
    try:
        dist = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        return f"| {name} | {version} | not verified: not installed here | |"
    meta = dist.metadata
    if dist.version != version:
        return f"| {name} | {version} | not verified: {dist.version} is installed here | |"
    said = meta.get("License-Expression") or "; ".join(
        c.split(" :: ")[-1] for c in meta.get_all("Classifier", []) if c.startswith("License :: ")
        and c != "License :: OSI Approved")
    if not said:   # the free-text field may hold a whole licence: its first line names it
        said = (meta.get("License") or "").strip().split("\n")[0] or "not stated by the package"
    files = [Path(str(f)).name for f in dist.files or []
             if ".dist-info" in str(f) and re.search(r"licen[sc]e|copying|notice", Path(str(f)).name, re.I)]
    return f"| {name} | {version} | {said} | {', '.join(sorted(set(files))) or 'none in the package'} |"


def table() -> str:
    return "\n".join(["| Package | Version | Licence, as the package states it | Licence files in the package |",
                      "|---|---|---|---|", *(row(n, v) for n, v in pins())]) + "\n"


if __name__ == "__main__":
    if "--write" in sys.argv[1:]:
        text = NOTICES.read_text()
        head, rest = text.split(BEGIN)
        NOTICES.write_text(head + BEGIN + table() + END + rest.split(END)[1])
    else:
        print(table(), end="")
