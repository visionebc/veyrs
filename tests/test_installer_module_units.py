"""0.47.0: install.sh installs the units of optional modules and enables none.

The long-running workers a module declares in `ModuleSpec.units` are installed
by the installer and left to `veyrs-modules-sync.timer`, which starts the units
of switched-on modules and stops the others. The behavioural test runs the real
block out of install.sh under bash with `run`/`systemctl` stubbed and
/etc/systemd/system redirected (the same harness as test_installer_timers).
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from veyrs import modules

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install.sh"
START = "MODULE_UNITS=("
END = "# --- end optional-module units"


@pytest.fixture(scope="module")
def block() -> str:
    src = INSTALLER.read_text()
    assert START in src and END in src, "the module-units block moved; update this guard"
    return src[src.index(START):src.index(END)]


def _module_units(block: str) -> list[str]:
    return re.search(r"MODULE_UNITS=\(([^)]*)\)", block).group(1).split()


def _run(block: str, tmp_path: Path, *, dry_run: int = 0, skip: int = 0) -> tuple[subprocess.CompletedProcess, str, Path]:
    unit_dir = tmp_path / "units"
    unit_dir.mkdir(exist_ok=True)
    log = tmp_path / "run.log"
    log.write_text("")
    body = block.replace("/etc/systemd/system", str(unit_dir))
    body = body.replace('"$VEYRS_DIR/infrastructure/systemd/$unit" ]]', '"$REPO/infrastructure/systemd/$unit" ]]')
    body = body.replace('sed -e "s#/opt/veyrs#${VEYRS_DIR}#g" "$VEYRS_DIR/infrastructure/systemd/$unit"',
                        'sed -e "s#/opt/veyrs#${VEYRS_DIR}#g" "$REPO/infrastructure/systemd/$unit"')
    prelude = f"""
set -euo pipefail
DRY_RUN={dry_run}; SKIP_TIMERS={skip}; VEYRS_DIR='/srv/veyrs-x'
LOG='{log}'; REPO='{ROOT}'
run()  {{ echo "RUN $*" >> "$LOG"; }}
warn() {{ echo "WARN $*" >> "$LOG"; }}
ok()   {{ echo "OK $*" >> "$LOG"; }}
info() {{ echo "INFO $*" >> "$LOG"; }}
die()  {{ echo "DIE $*" >> "$LOG"; exit 9; }}
"""
    proc = subprocess.run(["bash", "-c", prelude + body], capture_output=True, text=True)
    return proc, log.read_text(), unit_dir


def test_every_declared_module_unit_ships_and_is_installed(block):
    installed = set(_module_units(block))
    src = INSTALLER.read_text()
    for spec in modules.registry().values():
        for unit in spec.units:
            assert (ROOT / "infrastructure" / "systemd" / unit).is_file(), unit
            if unit.endswith(".timer"):
                service = unit[:-len(".timer")] + ".service"
                assert (ROOT / "infrastructure" / "systemd" / service).is_file(), service
                # Timer-driven units with their own user (Sentinel's responder) have
                # a dedicated block; both files must be installed by it.
                assert f"for unit in {service} {unit}" in src, unit
            else:
                assert unit in installed, f"{unit} ({spec.key}) is not installed by install.sh"
            text = (ROOT / "infrastructure" / "systemd" / (unit.replace(".timer", ".service"))).read_text()
            assert f"modules is-enabled {spec.key}" in text, f"{unit} must re-check its module switch"


def test_the_units_are_written_restarted_if_running_and_never_enabled(block, tmp_path):
    proc, log, unit_dir = _run(block, tmp_path)
    assert proc.returncode == 0, proc.stderr + log
    for unit in _module_units(block):
        text = (unit_dir / unit).read_text()
        assert "/srv/veyrs-x/venv/bin/python" in text and "/opt/veyrs" not in text
        assert f"RUN systemctl try-restart {unit}" in log
    assert "RUN systemctl daemon-reload" in log
    assert not re.search(r"(?m)^RUN systemctl (enable|start|restart) ", log), log
    assert "--now" not in log


def test_a_dry_run_writes_nothing(block, tmp_path):
    proc, log, unit_dir = _run(block, tmp_path, dry_run=1)
    assert proc.returncode == 0 and not list(unit_dir.iterdir())
    assert "[dry-run] would install" in log


def test_skip_timers_warns_that_nothing_will_start_them(block, tmp_path):
    proc, log, _ = _run(block, tmp_path, skip=1)
    assert proc.returncode == 0 and "veyrs-modules-sync.timer is not installed" in log


def test_the_container_stack_has_the_module_workers():
    compose = (ROOT / "docker" / "compose.yaml").read_text()
    assert '"/opt/veyrs/docker/module-worker.sh", "events",' in compose
    assert '"/opt/veyrs/docker/module-worker.sh", "soar",' in compose
    for name in ("ingest-worker", "soar-worker"):
        m = re.search(rf"(?ms)^  {name}:\n(.*?)(?=^  \S|\Z)", compose)
        assert m and 'profiles: ["workers"]' in m.group(1) and "<<: *hardening" in m.group(1), name
        assert "ports:" not in m.group(1), name
    # What the stack does not run is said where an operator reads it.
    assert "veyrs-ingest-syslog" in compose and "veyrs-responder" in compose
