"""`veyrs modules sync-units` / `is-enabled` against a fake systemctl.

The fake keeps one state file per unit (`enabled|disabled|masked` and
`active|inactive`) and logs every call, so what is asserted is exactly what the
reconciler asked systemd to do -- and, as important, what it did NOT ask on a
tick with nothing to change.
"""
from __future__ import annotations

import stat
from pathlib import Path

import pytest

from tests._module_helpers import fake_registry, restore_module_state, switch
from veyrs import cli, modules
from veyrs.services import module_units

FAKE = r"""#!/bin/bash
D="$FAKE_SYSTEMCTL_DIR"
echo "$*" >> "$D/calls.log"
case "$1" in
  is-enabled) [ -f "$D/$2.enabled" ] && cat "$D/$2.enabled" || { echo "Failed to get unit file state for $2: No such file or directory" >&2; exit 1; } ;;
  is-active)  [ -f "$D/$2.active" ] && cat "$D/$2.active" || echo inactive ;;
  enable)  echo enabled > "$D/$3.enabled"; echo active > "$D/$3.active" ;;
  disable) echo disabled > "$D/$3.enabled"; echo inactive > "$D/$3.active" ;;
esac
"""

WORKER = modules.ModuleSpec("zz_worker", "Worker module", "Testing", "x",
                            units=("veyrs-zz-worker.service", "veyrs-zz-absent.service"))


@pytest.fixture()
def fake(tmp_path, monkeypatch):
    script = tmp_path / "systemctl"
    script.write_text(FAKE)
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("VEYRS_SYSTEMCTL", str(script))
    monkeypatch.setenv("FAKE_SYSTEMCTL_DIR", str(tmp_path))
    (tmp_path / "calls.log").write_text("")
    (tmp_path / "veyrs-zz-worker.service.enabled").write_text("disabled\n")
    (tmp_path / "veyrs-zz-worker.service.active").write_text("inactive\n")
    with restore_module_state():
        fake_registry(monkeypatch, WORKER)
        yield tmp_path


def _calls(d: Path) -> list[str]:
    lines = (d / "calls.log").read_text().splitlines()
    (d / "calls.log").write_text("")
    return [l for l in lines if not l.startswith(("is-enabled", "is-active"))]


def test_units_follow_the_switch_and_a_quiet_tick_changes_nothing(fake, capsys):
    assert cli.main(["modules", "sync-units"]) == 0       # off, already stopped
    assert _calls(fake) == []
    assert "veyrs-zz-absent.service: not installed" in capsys.readouterr().out

    switch(zz_worker=True)
    assert cli.main(["modules", "sync-units"]) == 0
    assert _calls(fake) == ["enable --now veyrs-zz-worker.service"]
    assert cli.main(["modules", "sync-units"]) == 0       # idempotent
    assert _calls(fake) == []

    # Stopped by hand while the module is on: started again.
    (fake / "veyrs-zz-worker.service.active").write_text("failed\n")
    assert cli.main(["modules", "sync-units"]) == 0
    assert _calls(fake) == ["enable --now veyrs-zz-worker.service"]

    switch(zz_worker=False)
    assert cli.main(["modules", "sync-units"]) == 0
    assert _calls(fake) == ["disable --now veyrs-zz-worker.service"]
    assert cli.main(["modules", "sync-units"]) == 0
    assert _calls(fake) == []


def test_dry_run_and_masked_units_change_nothing(fake):
    switch(zz_worker=True)
    assert cli.main(["modules", "sync-units", "--dry-run"]) == 0
    assert _calls(fake) == []
    (fake / "veyrs-zz-worker.service.enabled").write_text("masked\n")
    report = module_units.sync(modules.load_state_strict(), out=lambda _: None)
    assert report["masked"] == ["veyrs-zz-worker.service"] and _calls(fake) == []


def test_an_unreadable_state_changes_nothing(fake, monkeypatch):
    switch(zz_worker=True)

    def broken():
        raise RuntimeError("database down")

    monkeypatch.setattr(modules, "load_state_strict", broken)
    assert cli.main(["modules", "sync-units"]) == 2
    assert _calls(fake) == []
    assert cli.main(["modules", "is-enabled", "zz_worker"]) == 255


def test_is_enabled_exit_codes(fake, capsys):
    assert cli.main(["modules", "is-enabled", "zz_worker"]) == 1
    switch(zz_worker=True)
    assert cli.main(["modules", "is-enabled", "zz_worker"]) == 0
    assert cli.main(["modules", "is-enabled", "no_such"]) == 255


def test_set_from_the_host_is_dependency_checked(fake, monkeypatch, capsys):
    child = modules.ModuleSpec("zz_needs_worker", "Needs worker", "Testing", "x",
                               depends=("zz_worker",))
    fake_registry(monkeypatch, WORKER, child)
    assert cli.main(["modules", "set", "zz_needs_worker", "on"]) == 4
    assert cli.main(["modules", "set", "zz_worker", "on"]) == 0
    assert cli.main(["modules", "set", "zz_needs_worker", "on"]) == 0
    assert cli.main(["modules", "set", "zz_worker", "off"]) == 4
    assert cli.main(["modules", "list"]) == 0
    assert "zz_needs_worker" in capsys.readouterr().out


def test_the_shipped_units_exist_and_match_the_house_style():
    root = Path(__file__).resolve().parents[1] / "infrastructure" / "systemd"
    jobs_svc = (root / "veyrs-jobs.service").read_text()
    assert "User=veyrs" in jobs_svc and "ProtectSystem=strict" in jobs_svc
    assert "NoNewPrivileges=yes" in jobs_svc and "-m veyrs jobs run-due" in jobs_svc
    assert "OnUnitActiveSec=60s" in (root / "veyrs-jobs.timer").read_text()
    sync_svc = (root / "veyrs-modules-sync.service").read_text()
    assert "User=root" in sync_svc and "modules sync-units" in sync_svc
    assert "OnUnitActiveSec=60s" in (root / "veyrs-modules-sync.timer").read_text()
