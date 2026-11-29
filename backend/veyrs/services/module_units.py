"""Long-running units of optional modules follow the module switch.

`veyrs modules sync-units` runs as ROOT on every app node from
`veyrs-modules-sync.timer` (every 60 s). For every unit a module declares in
``ModuleSpec.units`` it makes systemd agree with the switch:

* module effectively ON  -> ``systemctl enable --now <unit>`` unless the unit is
  already enabled and active;
* module OFF             -> ``systemctl disable --now <unit>`` unless it is
  already disabled and inactive.

It only acts on a difference, so a tick with nothing to change runs a handful
of read-only `systemctl is-enabled/is-active` calls and logs nothing. A unit
that is not installed on this node is reported and skipped (a module may ship a
worker that only some nodes run); a MASKED unit is the operator's decision and
is never touched.

The switch is read STRICTLY (`modules.load_state_strict`): if the database
cannot be read the reconciler changes nothing and exits 2. Falling back to the
defaults during an outage would stop every default-off module's workers on
every node at once.

`veyrs modules is-enabled <key>` is the same answer for one module, as an exit
status, for a module unit's own ``ExecCondition=``: 0 = on, 1 = off (systemd
skips the start without marking a failure), 255 = unknown key or unreadable
state (a real failure).
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys
from typing import Callable

from .. import modules

log = logging.getLogger("veyrs.modules.units")

ACTIVE = {"active", "activating", "reloading"}


def _systemctl() -> list[str]:
    # Overridable for tests and for hosts with systemctl outside PATH.
    return [os.environ.get("VEYRS_SYSTEMCTL", "systemctl")]


def _query(verb: str, unit: str) -> str:
    proc = subprocess.run(_systemctl() + [verb, unit], capture_output=True, text=True, timeout=30)
    return (proc.stdout or "").strip().splitlines()[0].strip() if proc.stdout.strip() else ""


def desired_units(state: dict[str, bool]) -> dict[str, tuple[bool, list[str]]]:
    """unit -> (should run, modules declaring it). A unit shared by two
    modules runs while either is on."""
    out: dict[str, tuple[bool, list[str]]] = {}
    for spec in modules.registry().values():
        on = modules.is_enabled(spec.key, state)
        for unit in spec.units:
            prev_on, keys = out.get(unit, (False, []))
            out[unit] = (prev_on or on, keys + [spec.key])
    return out


def sync(state: dict[str, bool], *, dry_run: bool = False,
         out: Callable[[str], None] = print) -> dict[str, list[str]]:
    """Reconcile; returns {"started", "stopped", "missing", "masked", "failed", "unchanged"}."""
    report: dict[str, list[str]] = {k: [] for k in
                                    ("started", "stopped", "missing", "masked", "failed", "unchanged")}
    for unit, (want, keys) in sorted(desired_units(state).items()):
        enabled = _query("is-enabled", unit)
        if enabled in ("", "not-found") or enabled.startswith("Failed"):
            report["missing"].append(unit)
            out(f"{unit}: not installed on this node ({', '.join(keys)}) -- skipped")
            continue
        if enabled.startswith("masked"):
            report["masked"].append(unit)
            out(f"{unit}: masked -- left alone")
            continue
        active = _query("is-active", unit)
        running = active in ACTIVE
        if want and (enabled != "enabled" or not running):
            verb, bucket = ["enable", "--now"], "started"
        elif not want and (enabled == "enabled" or running):
            verb, bucket = ["disable", "--now"], "stopped"
        else:
            report["unchanged"].append(unit)
            continue
        label = f"{unit}: {' '.join(verb)} (module {', '.join(keys)} is {'on' if want else 'off'})"
        if dry_run:
            out("[dry-run] " + label)
            report[bucket].append(unit)
            continue
        proc = subprocess.run(_systemctl() + verb + [unit], capture_output=True, text=True,
                              timeout=120)
        if proc.returncode == 0:
            report[bucket].append(unit)
            out(label)
            log.info(label)
        else:
            report["failed"].append(unit)
            out(f"!!! {label} failed: {(proc.stderr or proc.stdout).strip()[:300]}")
    return report


def run_cli(*, dry_run: bool = False) -> int:
    try:
        state = modules.load_state_strict()
    except Exception as exc:  # noqa: BLE001 - never act on a state we could not read
        print(f"!!! module state unreadable, nothing changed: {type(exc).__name__}: {exc}")
        return 2
    report = sync(state, dry_run=dry_run)
    return 1 if report["failed"] else 0


def is_enabled_cli(key: str) -> int:
    try:
        modules.get(key)
        state = modules.load_state_strict()
    except KeyError as exc:
        print(f"unknown module: {exc.args[0]}", file=sys.stderr)
        return 255
    except Exception as exc:  # noqa: BLE001
        print(f"module state unreadable: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 255
    on = modules.is_enabled(key, state)
    print("on" if on else "off")
    return 0 if on else 1
