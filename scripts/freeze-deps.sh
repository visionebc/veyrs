#!/usr/bin/env bash
# Regenerate requirements.txt from the venv this node actually runs.
#
# The lock is generated, never hand-edited: a hand-edited lock is a lock that
# lies. Change pyproject.toml, install, run the suite, then run this.
#
# Every pin is written with the sha256 of every file PyPI publishes for that
# exact version (wheels for each platform plus the sdist), so
# `pip install --require-hashes -r requirements.txt` accepts the right file on
# any supported platform and refuses a re-uploaded or substituted one. This
# needs network access to pypi.org. Python side is stdlib only.
#
# Test tooling goes to requirements-dev.txt (AUD-09): the packages that
# [project.optional-dependencies].dev needs and the runtime dependencies do not.
# Everything else stays in the production lock, a package nothing declares
# included: dropping one from production is a decision, not a side effect.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${ROOT}/venv/bin/python"
PIP="${ROOT}/venv/bin/pip"

[ -x "$PIP" ] || { echo "no venv at ${ROOT}/venv" >&2; exit 1; }

TMP="$(mktemp)"
TMP_DEV="$(mktemp)"
FROZEN="$(mktemp)"
FROZEN_DEV="$(mktemp)"
trap 'rm -f "$TMP" "$TMP_DEV" "$FROZEN" "$FROZEN_DEV"' EXIT

# pip/setuptools/wheel are bootstrap, not dependencies: pinning them makes
# `pip install -r` fight the installer that is running it.
"$PIP" freeze | grep -viE '^(pip|setuptools|wheel)==' | sort -f > "$FROZEN"

# Split off the test tooling: closure of the dev extra minus closure of the runtime.
"$PY" - "$ROOT/pyproject.toml" "$FROZEN" "$FROZEN_DEV" <<'PY'
import importlib.metadata as md, re, sys, tomllib

project = tomllib.load(open(sys.argv[1], "rb"))["project"]
REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?[^;]*(?:;(.*))?$")
norm = lambda n: re.sub(r"[-_.]+", "-", n).lower()

def closure(specs):
    seen, todo = set(), list(specs)
    while todo:
        m = REQ.match(todo.pop())
        name = norm(m.group(1))
        extras = {e.strip() for e in (m.group(2) or "").split(",") if e.strip()}
        if (name, frozenset(extras)) in seen:
            continue
        seen.add((name, frozenset(extras)))
        try:
            requires = md.distribution(name).requires or []
        except md.PackageNotFoundError:
            continue                      # not installed here (a platform marker)
        for r in requires:
            extra = re.search(r"extra\s*==\s*['\"]([^'\"]+)['\"]", REQ.match(r).group(3) or "")
            if not extra or extra.group(1) in extras:
                todo.append(r.split(";")[0])
    return {n for n, _ in seen}

dev_only = (closure(project.get("optional-dependencies", {}).get("dev", []))
            - closure(project["dependencies"]))
lines = open(sys.argv[2]).read().splitlines()
keep = [l for l in lines if norm(l.split("==")[0]) not in dev_only]
open(sys.argv[2], "w").write("".join(l + "\n" for l in keep))
open(sys.argv[3], "w").write("".join(l + "\n" for l in lines if l not in keep))
PY

# hashed <frozen file>: one pin per line, with every published sha256.
hashed() {
  "$PY" - "$1" <<'PY'
import json, sys, urllib.request

for line in open(sys.argv[1]):
    line = line.strip()
    if not line or line.startswith(("#", "-")):
        continue
    name, _, version = line.partition("==")
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            files = json.load(resp)["urls"]
    except Exception as exc:  # a lock without hashes would be a silent downgrade
        sys.exit(f"freeze-deps: cannot fetch hashes for {name}=={version}: {exc}")
    digests = sorted({f["digests"]["sha256"] for f in files})
    if not digests:
        sys.exit(f"freeze-deps: PyPI lists no files for {name}=={version}")
    print(f"{line} \\")
    print(" \\\n".join(f"    --hash=sha256:{d}" for d in digests))
PY
}

{
  echo "# VEYRS dependency lock — the exact set a production node runs."
  echo "#"
  echo "# Regenerate:  ./scripts/freeze-deps.sh   (needs network: it fetches the hashes)"
  echo "# Install:     venv/bin/pip install --require-hashes -r requirements.txt"
  echo "# Audit:       scripts/osv-check.py       SBOM: scripts/sbom.sh"
  echo "#"
  echo "# Direct dependencies and the reasoning behind them live in pyproject.toml."
  echo "# This file is the FULL resolved graph, transitive packages included, so a new"
  echo "# app node (a3, a disaster-recovery rebuild, a laptop) gets byte-identical"
  echo "# software instead of whatever PyPI resolves to that morning. Every pin carries"
  echo "# the sha256 of each published file of that version (--require-hashes)."
  echo "# The test tooling is not in it: requirements-dev.txt."
  echo "#"
  echo "# Python $("$PY" -V | cut -d' ' -f2)"
  hashed "$FROZEN"
} > "$TMP"

{
  echo "# VEYRS test tooling lock: what the test suite needs on top of requirements.txt."
  echo "#"
  echo "# Regenerate:  ./scripts/freeze-deps.sh   (writes both files; needs network for the hashes)"
  echo "# Install:     venv/bin/pip install --require-hashes -r requirements-dev.txt"
  echo "#"
  echo "# Production nodes install requirements.txt only. A node that runs the suite"
  echo "# (./scripts/test.sh) installs this file too. Every pin carries the sha256 of"
  echo "# each published file of that version, like the production lock."
  echo "#"
  echo "-r requirements.txt"
  hashed "$FROZEN_DEV"
} > "$TMP_DEV"

changed=0
for pair in "$TMP:requirements.txt" "$TMP_DEV:requirements-dev.txt"; do
  src="${pair%%:*}" dst="${ROOT}/${pair#*:}"
  if [ -f "$dst" ] && diff -q "$src" "$dst" >/dev/null; then
    echo "${dst##*/} already current ($(grep -c '^[A-Za-z]' "$src") packages)"
  else
    cp "$src" "$dst"
    echo "${dst##*/} regenerated ($(grep -c '^[A-Za-z]' "$dst") packages, hashed)"
    changed=1
  fi
done
[ "$changed" = 0 ] || echo "commit them together with pyproject.toml; then run scripts/osv-check.py."
