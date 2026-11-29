"""`veyrs sbom osv-import FILE` (cli.py, extended block)."""
from __future__ import annotations

from sqlalchemy import select

from extended_support import FIXTURES
from veyrs import cli
from veyrs.db import SessionLocal
from veyrs.features.sbom.models import SbomOsvAdvisory


def test_osv_import_cli_loads_the_global_store(capsys):
    path = FIXTURES / "sbom" / "osv-advisories.jsonl"
    assert cli.main(["sbom", "osv-import", str(path)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("stored ") and "skipped" in out
    with SessionLocal() as session:
        ids = set(session.execute(select(SbomOsvAdvisory.id)).scalars())
    assert ids, "the fixture advisories are in the installation-wide store"
    # Idempotent: a second load stores the same advisories again, no duplicates.
    assert cli.main(["sbom", "osv-import", str(path)]) == 0
    with SessionLocal() as session:
        assert set(session.execute(select(SbomOsvAdvisory.id)).scalars()) == ids


def test_osv_import_cli_refuses_an_unreadable_file(tmp_path, capsys):
    assert cli.main(["sbom", "osv-import", str(tmp_path / "missing.json")]) == 2
    assert "cannot read" in capsys.readouterr().err
