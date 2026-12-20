"""CLI, timers and workers log like the API (AUD-07, AUD-08); a broken feature's
hooks do not disable the recovery commands (AUD-19)."""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"


def _run(code: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(BACKEND)}
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=120)


def _json_lines(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return [x for x in out if isinstance(x, dict)]


def test_a_cli_command_logs_info_as_json_on_stderr_and_keeps_stdout_clean():
    p = _run("import logging, sys\n"
             "from veyrs import cli\n"
             "rc = cli.main(['keygen'])\n"
             "logging.getLogger('veyrs.probe').info('after main')\n"
             "sys.exit(rc)\n")
    assert p.returncode == 0, p.stderr
    assert p.stdout.strip() and not _json_lines(p.stdout), "stdout is the command's answer only"
    probe = [(x["level"], x["msg"]) for x in _json_lines(p.stderr) if x.get("logger") == "veyrs.probe"]
    assert probe == [("INFO", "after main")], p.stderr


def test_workers_use_the_shared_logging_not_basicconfig():
    offenders = [str(f.relative_to(ROOT)) for f in (BACKEND / "veyrs").rglob("*.py")
                 if "logging.basicConfig(" in f.read_text(encoding="utf-8")]
    assert offenders == []


def test_nvd_progress_goes_to_the_log_not_stdout(monkeypatch, caplog, capsys):
    from veyrs.intel import feeds

    start = dt.datetime(2024, 1, 1, tzinfo=dt.timezone.utc)
    end = start + dt.timedelta(days=1)

    class Client:
        def close(self) -> None:
            pass

    def pages(client, s, e, api_key, on_page, on_window_done):  # noqa: ANN001, ANN202
        on_page(s, e, 0, 1)
        return iter(())

    monkeypatch.setattr(feeds, "nvd_plan", lambda session: {"start": start, "end": end, "mode": "backfill"})
    monkeypatch.setattr(feeds.nvd_backfill, "write", lambda **kw: None)
    monkeypatch.setattr(feeds, "http_client", Client)
    monkeypatch.setattr(feeds, "iter_nvd_pages", pages)
    monkeypatch.setattr(feeds.intelligence, "ingest_nvd_pages", lambda session, it, **kw: {})

    class Session:
        def commit(self) -> None:
            pass

    with caplog.at_level(logging.INFO, logger="veyrs.intel.feeds"):
        feeds.sync_nvd(Session(), correlate=False, verbose=True)
    assert capsys.readouterr().out == ""
    msgs = [r.getMessage() for r in caplog.records if r.name == "veyrs.intel.feeds"]
    assert msgs == ["nvd: loading the NVD history from 2024-01-01 (continues from here if interrupted)",
                    "nvd 2024-01-01..2024-01-02 offset 0 of 1"]


_BROKEN_TIP = (
    "import sys\n"
    "from veyrs import cli, modules\n"
    "spec = modules.registry()['tip']\n"
    "modules._specs = {**modules.registry(), 'tip': modules.dataclasses.replace(\n"
    "    spec, hooks=('veyrs.features.tip.no_such_hooks_module',))}\n"
)


def test_a_broken_feature_hook_is_skipped_by_recovery_commands_only():
    p = _run(_BROKEN_TIP + "sys.exit(cli.main(['keygen']))\n")
    assert p.returncode == 0, p.stderr
    errors = [x["msg"] for x in _json_lines(p.stderr) if x.get("level") == "ERROR"]
    assert errors == ["module tip: hooks veyrs.features.tip.no_such_hooks_module failed to import; "
                      "skipped for this command"], p.stderr
    # A command that needs the hooks still stops on the broken one.
    p = _run(_BROKEN_TIP + "sys.exit(cli.main(['run-sla']))\n")
    assert p.returncode != 0 and "ModuleNotFoundError" in p.stderr


def test_init_db_still_creates_every_table_with_a_broken_hook():
    """The tables come from veyrs.models (every module's models), not from the hooks."""
    from veyrs.models import Base

    p = _run(_BROKEN_TIP + "sys.exit(cli.main(['init-db']))\n")
    assert p.returncode == 0, p.stderr
    assert f"schema: {len(Base.metadata.tables)} tables ensured" in p.stdout


def test_the_cli_docstring_names_every_command(monkeypatch):
    """AUD-16: `python -m veyrs --help` starts with the module docstring; it must not omit commands."""
    import argparse
    import re

    from veyrs import cli

    names: set[str] = set()

    def capture(self, argv=None, namespace=None):  # noqa: ANN001, ANN202
        for action in self._actions:
            if isinstance(action, argparse._SubParsersAction):
                names.update(action.choices)
        raise SystemExit(0)

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", capture)
    try:
        cli.main(["keygen"])
    except SystemExit:
        pass
    documented = set()
    for line in cli.__doc__.splitlines():
        m = re.match(r"\s+python -m veyrs ([a-z0-9|-]+)", line)
        if m:
            documented.update(m.group(1).split("|"))
    assert len(names) > 30
    assert sorted(names - documented) == []
