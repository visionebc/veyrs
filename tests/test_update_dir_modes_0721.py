"""0.72.1 — a code-only Docker update built unreadable images under umask 077.

The source tarball carries files only, no directory entries, so tar creates the
directories with the extracting shell's umask. On a host with umask 077 the
patch build COPYed 0700 directories into the image; init (uid 10001) then
failed with "No module named veyrs.cli" and the stack never came up.
"""
from __future__ import annotations

import os
import stat
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPDATE = ROOT / "scripts" / "veyrs-offline-update.sh"
SETUP = ROOT / "veyrs-setup.sh"


def _normalise_line(script: Path, anchor: str) -> str:
    """The chmod the script runs right around `anchor`, as written."""
    lines = script.read_text().splitlines()
    at = next(i for i, line in enumerate(lines) if anchor in line)
    near = lines[max(0, at - 4): at + 6]
    hits = [line.strip() for line in near if line.strip().startswith("chmod -R u+rwX,go+rX")]
    assert hits, f"{script.name}: no directory-mode normalisation next to {anchor!r}"
    return hits[0]


def test_both_scripts_normalise_the_tree_they_build_from():
    assert _normalise_line(UPDATE, 'tar -xzf "$SRC" -C "$WORK"') == 'chmod -R u+rwX,go+rX "$CTX"'
    assert _normalise_line(SETUP, 'mv "$dest.tmp" "$dest"') == 'chmod -R u+rwX,go+rX "$dest.tmp"'


def test_a_files_only_tarball_under_umask_077_ends_world_readable(tmp_path):
    src = tmp_path / "src" / "veyrs-9.9.9" / "backend" / "veyrs"
    src.mkdir(parents=True)
    (src / "cli.py").write_text("print('ok')\n")
    tgz = tmp_path / "src.tar.gz"
    with tarfile.open(tgz, "w:gz") as tar:  # files only, like the release tarball
        tar.add(src / "cli.py", arcname="veyrs-9.9.9/backend/veyrs/cli.py")
    work = tmp_path / "work"
    work.mkdir()
    ctx = work / "veyrs-9.9.9"
    line = _normalise_line(UPDATE, 'tar -xzf "$SRC" -C "$WORK"')
    subprocess.run(["bash", "-c", f'umask 077; tar -xzf "$SRC" -C "$WORK"; {line}'],
                   env={**os.environ, "SRC": str(tgz), "WORK": str(work), "CTX": str(ctx)},
                   check=True)
    for d in (ctx / "backend", ctx / "backend" / "veyrs"):
        assert stat.S_IMODE(d.stat().st_mode) == 0o755, d
    assert stat.S_IMODE((ctx / "backend" / "veyrs" / "cli.py").stat().st_mode) & 0o004
