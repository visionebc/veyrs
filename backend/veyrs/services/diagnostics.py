"""Diagnostics: what runs, what should run, and what to do about the difference.

Administration > Diagnostics, ``GET /system/diagnostics`` and ``veyrs diagnose``.
Deterministic on purpose: every finding is a measured fact compared with a
rule written here, and every recommendation is a sentence written here. No
model is asked anything, so the page works when the AI provider is the thing
that is down -- and it never invents a cause.

Two halves:

* **The collector** (`collect` / `store`, ``veyrs diagnose collect``) runs on
  EVERY app node from ``veyrs-diagnose.timer`` (every minute, as the service
  account; reading unit state over D-Bus needs no privilege). It records the
  state of every unit the node should or should not run, a few host facts
  (disk, memory, load, clock against the database), Redis, and whether the
  console nginx serves is the one in the checkout. One row per node in
  ``diagnostic_nodes``.
* **The judge** (`evaluate`) reads every node's row plus live state from the
  database (job health, the hourly tick, feed freshness, the notification
  queue, agents, replication slots, the default AI provider) and returns
  checks: ``fail`` / ``warn`` / ``info`` / ``ok``, each with what was seen and
  what to do.

What a node SHOULD run is `UNIT_RULES` plus the units of the enabled optional
modules, decided by the node's ``VEYRS_NODE_ROLE``: a `primary` runs the
singletons (scan agent, intelligence tick, digest, module jobs and workers); a
`secondary` is a failover node with those installed but disabled until it is
promoted. A singleton running on both nodes is a finding, not a backup: two
scan agents claim the same jobs.

The judge never changes anything. Its actions are commands for an operator.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import logging
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from .. import i18n, modules
from ..config import settings
from ..i18n import N_

log = logging.getLogger("veyrs.diagnostics")

ROOT = Path(__file__).resolve().parents[3]
#: A node whose last report is older than this is "not reporting".
STALE_SECONDS = 300
#: A node silent for this long is probably retired: the action says "forget it".
RETIRED_SECONDS = 7 * 86400
SEVERITIES = ("fail", "warn", "info", "ok")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}
#: The console files a node publishes into its docroot (scripts/publish-console.sh).
CONSOLE_FILES = ("index.html", "app.js", "console.css", "theme-boot.js")
ACTIVE = {"active", "activating", "reloading"}


# ---------------------------------------------------------------------------
# What should run where
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class UnitRule:
    unit: str
    #: Expectation on a primary / on a secondary: run | stop | any.
    primary: str
    secondary: str
    purpose: str
    #: Not installed is acceptable (not every installation ships it).
    optional: bool = False
    #: Severity when it should run and does not.
    missing: str = "fail"
    #: Severity when it runs where it should not.
    conflict: str = "warn"
    #: Timers: longest acceptable gap between two firings.
    max_gap_seconds: int | None = None
    #: Only while this optional module is on; off = stopped everywhere.
    module: str | None = None


UNIT_RULES: tuple[UnitRule, ...] = (
    UnitRule("veyrs-api.service", "run", "run", N_("the API and the console's backend")),
    UnitRule("nginx.service", "run", "run", N_("the web server for the console, the sites and the API"),
             optional=True),
    UnitRule("veyrs-diagnose.timer", "run", "run", N_("the collector of this node's diagnostics report"),
             max_gap_seconds=300),
    UnitRule("veyrs-tls-sync.timer", "run", "run",
             N_("the installer of the web certificate chosen in the console"), optional=True,
             missing="warn", max_gap_seconds=300),
    UnitRule("veyrs-modules-sync.timer", "run", "stop",
             N_("the reconciler that starts the workers of enabled modules and stops the others"),
             max_gap_seconds=300),
    UnitRule("veyrs-jobs.timer", "run", "stop", N_("the runner of the jobs of enabled modules"),
             max_gap_seconds=300),
    UnitRule("veyrs-intel-sync.timer", "run", "stop",
             N_("the hourly tick: feeds, SLA sweep, notification dispatch and maintenance"),
             max_gap_seconds=3 * 3600),
    UnitRule("veyrs-digest.timer", "run", "stop", N_("the daily digest e-mail"), missing="warn",
             max_gap_seconds=2 * 86400),
    UnitRule("veyrs-retention.timer", "run", "any",
             N_("the daily deletion of audit records past their retention period"),
             optional=True, missing="warn", max_gap_seconds=2 * 86400),
    UnitRule("veyrs-agent.service", "run", "stop",
             N_("the scan agent (two agents would claim the same jobs)"), optional=True,
             conflict="fail", module="agents"),
    UnitRule("veyrs-scanner.service", "run", "any",
             N_("the scanner that Settings > Scanning agents turns on"), optional=True,
             missing="warn", module="agents"),
    UnitRule("veyrs-updater.path", "any", "any", N_("the hand-off of update requests to the root updater"),
             optional=True),
    UnitRule("veyrs-docker-updater.path", "any", "any",
             N_("the hand-off of console updates to the root updater of a Docker install"), optional=True),
)


def rules_for(state: dict[str, bool] | None = None) -> list[UnitRule]:
    """`UNIT_RULES` plus one rule per unit an optional module declares."""
    rules = list(UNIT_RULES)
    known = {r.unit for r in rules}
    for spec in modules.registry().values():
        for unit in spec.units:
            if unit in known:
                continue
            known.add(unit)
            rules.append(UnitRule(
                unit, "run", "stop", N_("a worker of the {module} module"), module=spec.key,
                max_gap_seconds=600 if unit.endswith(".timer") else None))
    return rules


def expectation(rule: UnitRule, role: str, state: dict[str, bool] | None) -> str:
    if rule.module and not _module_on(rule.module, state):
        return "stop"
    return rule.primary if role == "primary" else rule.secondary


def _module_on(key: str, state: dict[str, bool] | None) -> bool:
    try:
        return modules.is_enabled(key, state)
    except KeyError:
        return False


# ---------------------------------------------------------------------------
# The collector (runs on every node)
# ---------------------------------------------------------------------------
PROPS = ("Id", "LoadState", "ActiveState", "SubState", "UnitFileState", "Result", "NRestarts",
         "ExecMainStatus", "ExecMainExitTimestamp", "ActiveEnterTimestamp", "LastTriggerUSec",
         "Unit")


def _systemctl() -> str:
    return os.environ.get("VEYRS_SYSTEMCTL", "systemctl")


def _run(cmd: list[str], timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, "TZ": "UTC", "SYSTEMD_PAGER": "", "LC_ALL": "C"})


def parse_time(value: str | None) -> float | None:
    """systemd timestamps -> epoch seconds. `@1700000000` or `Sun 2026-11-29 17:05:41 UTC`."""
    value = (value or "").strip()
    if not value or value in ("n/a", "0"):
        return None
    if value.startswith("@"):
        try:
            return float(value[1:])
        except ValueError:
            return None
    for fmt in ("%a %Y-%m-%d %H:%M:%S %Z", "%a %Y-%m-%d %H:%M:%S"):
        try:
            parsed = dt.datetime.strptime(value, fmt)
            return parsed.replace(tzinfo=dt.timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def parse_show(output: str) -> dict[str, dict[str, str]]:
    """`systemctl show -p ... a b c` -> {Id: {prop: value}} (blocks split by blank lines)."""
    units: dict[str, dict[str, str]] = {}
    for block in output.split("\n\n"):
        props: dict[str, str] = {}
        for line in block.splitlines():
            key, sep, value = line.partition("=")
            if sep:
                props[key.strip()] = value.strip()
        if props.get("Id"):
            units[props["Id"]] = props
    return units


def installed_units() -> list[str]:
    proc = _run([_systemctl(), "list-unit-files", "veyrs-*", "--no-legend", "--plain"])
    return sorted({line.split()[0] for line in proc.stdout.splitlines() if line.strip()})


def unit_states(units: Iterable[str]) -> dict[str, dict[str, Any]]:
    names = sorted(set(units))
    if not names:
        return {}
    proc = _run([_systemctl(), "show", "--timestamp=unix", "-p", ",".join(PROPS), *names])
    if proc.returncode != 0 and not proc.stdout:
        # Older systemd without --timestamp=unix: the pretty form parses too.
        proc = _run([_systemctl(), "show", "-p", ",".join(PROPS), *names])
    raw = parse_show(proc.stdout)
    out: dict[str, dict[str, Any]] = {}
    for name in names:
        p = raw.get(name, {})
        out[name] = {
            "load": p.get("LoadState", "not-found") or "not-found",
            "active": p.get("ActiveState", ""),
            "sub": p.get("SubState", ""),
            "enabled": p.get("UnitFileState", ""),
            "result": p.get("Result", ""),
            "restarts": int(p["NRestarts"]) if p.get("NRestarts", "").isdigit() else 0,
            "exit_status": int(p["ExecMainStatus"]) if p.get("ExecMainStatus", "").isdigit()
            else None,
            "exited_at": parse_time(p.get("ExecMainExitTimestamp")),
            "active_since": parse_time(p.get("ActiveEnterTimestamp")),
            "last_trigger": parse_time(p.get("LastTriggerUSec")),
            "triggers": p.get("Unit") or None,
        }
    return out


class Unreadable(Exception):
    """A ref exists but the service account may not read it."""


def _read_ref(path: Path) -> str | None:
    """The ref's value; None if it does not exist; Unreadable if it may exist.

    `Path.is_file()` answers False for a file inside a directory we may not
    enter, and falling through to packed-refs would then report the commit
    packed at the last `git gc` -- an old one, stated as fact.
    """
    try:
        return path.read_text().strip()
    except FileNotFoundError:
        return None
    except (PermissionError, NotADirectoryError) as exc:
        raise Unreadable(str(path)) from exc


def git_commit(root: Path = ROOT) -> str:
    """HEAD of the checkout, read from the files (git refuses a root-owned repo to the service user).

    "" when there is no checkout or a ref cannot be read: unknown, never a guess.
    """
    try:
        git = root / ".git"
        if git.is_file():  # a worktree: "gitdir: <path>"
            git = Path(git.read_text().split(":", 1)[1].strip())
        head = (git / "HEAD").read_text().strip()
        if not head.startswith("ref:"):
            return head
        ref = head.split(":", 1)[1].strip()
        common = git
        if (git / "commondir").is_file():
            common = (git / (git / "commondir").read_text().strip()).resolve()
        for base in (git, common):
            value = _read_ref(base / ref)
            if value:
                return value
        packed = common / "packed-refs"
        if packed.is_file():
            for line in packed.read_text().splitlines():
                if line.endswith(" " + ref):
                    return line.split()[0]
    except (OSError, IndexError, Unreadable):
        pass
    return ""


def _sha(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def console_drift(docroot: str, root: Path = ROOT) -> dict[str, Any]:
    if not docroot:
        return {"state": "skipped"}
    target = Path(docroot)
    if not target.is_dir():
        return {"state": "absent", "docroot": docroot}
    differs = [name for name in CONSOLE_FILES
               if _sha(root / "frontend" / "console" / name) != _sha(target / name)]
    return {"state": "differs" if differs else "same", "docroot": docroot, "differs": differs}


def host_facts(root: Path = ROOT) -> dict[str, Any]:
    disks, seen = [], set()
    for path in ("/", str(root / "var")):
        try:
            dev = os.stat(path).st_dev
            if dev in seen:
                continue
            seen.add(dev)
            usage = shutil.disk_usage(path)
            disks.append({"path": path, "total": usage.total, "free": usage.free,
                          "used_pct": round(100.0 * (usage.total - usage.free) / usage.total, 1)
                          if usage.total else 0.0})
        except OSError:
            continue
    mem: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in ("MemTotal", "MemAvailable"):
                mem[key] = int(value.split()[0]) * 1024
    except (OSError, ValueError):
        pass
    try:
        load = list(os.getloadavg())
    except OSError:
        load = []
    return {"disks": disks, "mem_total": mem.get("MemTotal"), "mem_available": mem.get("MemAvailable"),
            "load": [round(x, 2) for x in load], "cpus": os.cpu_count() or 1}


def collect(session: Session | None = None) -> dict[str, Any]:
    """This node's report. Never raises: a failed probe is recorded as such."""
    errors: list[str] = []
    report: dict[str, Any] = {"node": socket.gethostname(), "role": settings.node_role,
                              "version": settings.version, "commit": git_commit(),
                              "collected_at": time.time(), "errors": errors}
    report["commit_unreadable"] = not report["commit"] and (ROOT / ".git").exists()
    systemd = shutil.which(_systemctl()) is not None and Path("/run/systemd/system").is_dir()
    report["systemd"] = systemd
    if systemd:
        try:
            wanted = {r.unit for r in rules_for()} | set(installed_units())
            wanted |= {u[:-len(".timer")] + ".service" for u in list(wanted) if u.endswith(".timer")}
            report["units"] = unit_states(wanted)
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"systemctl: {type(exc).__name__}: {exc}"[:300])
            report["units"] = {}
    else:
        report["units"] = {}
    report["host"] = host_facts()
    report["console"] = console_drift(settings.diagnostics_console_docroot)
    try:
        import redis

        redis.Redis.from_url(settings.redis_url, socket_timeout=3).ping()
        report["redis"] = "ok"
    except Exception as exc:  # noqa: BLE001
        report["redis"] = f"error: {type(exc).__name__}"
    if session is not None:
        try:
            db_now = session.execute(text("SELECT extract(epoch FROM now())")).scalar_one()
            report["clock_skew"] = round(time.time() - float(db_now), 2)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"database clock: {type(exc).__name__}")
            session.rollback()
    return report


def store(session: Session, report: dict[str, Any]) -> None:
    from ..models import DiagnosticNode

    row = session.get(DiagnosticNode, report["node"])
    if row is None:
        row = DiagnosticNode(node=report["node"])
        session.add(row)
    row.role = report["role"]
    row.version = report["version"]
    row.commit = report["commit"]
    row.collected_at = dt.datetime.fromtimestamp(report["collected_at"], dt.timezone.utc)
    row.report = report
    session.commit()


def collect_cli() -> int:
    from ..db import SessionLocal

    with SessionLocal() as session:
        report = collect(session)
        store(session, report)
    bad = [u for u, s in report["units"].items() if s["active"] == "failed"]
    print(f"{report['node']} ({report['role']}): {len(report['units'])} units, "
          f"{len(bad)} failed{': ' + ', '.join(bad) if bad else ''}")
    return 0


# ---------------------------------------------------------------------------
# The judge
# ---------------------------------------------------------------------------
@dataclasses.dataclass
class Check:
    id: str
    area: str
    severity: str
    title: str
    detail: str = ""
    action: str = ""
    node: str | None = None
    values: dict[str, Any] = dataclasses.field(default_factory=dict)

    def render(self, locale: str | None) -> dict[str, Any]:
        vals = dict(self.values)
        if "purpose" in vals:  # itself a display string, with its own {module}
            vals["purpose"] = i18n.gettext(vals["purpose"], locale, module=vals.get("module") or "")
        return {
            "id": self.id, "area": self.area, "severity": self.severity, "node": self.node,
            "title": i18n.gettext(self.title, locale, **vals),
            "detail": i18n.gettext(self.detail, locale, **vals) if self.detail else "",
            "action": i18n.gettext(self.action, locale, **vals) if self.action else "",
        }


def _ago(seconds: float | None) -> str:
    if seconds is None:
        return "never"
    seconds = max(0, int(seconds))
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    if seconds < 2 * 86400:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} d"


def _gb(n: float) -> str:
    return f"{n / 1024 ** 3:.1f} GB"


def judge_units(node: str, role: str, units: dict[str, dict[str, Any]],
                state: dict[str, bool] | None, now: float) -> tuple[list[Check], list[dict]]:
    """Checks for one node's units, and the rows of its "should / is" table."""
    checks: list[Check] = []
    table: list[dict[str, Any]] = []
    ok_count = 0
    rules = rules_for(state)
    ruled = {r.unit for r in rules}
    for rule in rules:
        want = expectation(rule, role, state)
        st = units.get(rule.unit) or {"load": "not-found"}
        installed = st.get("load") not in ("not-found", "", None)
        running = st.get("active") in ACTIVE
        enabled = st.get("enabled", "")
        verdict, found = "ok", []
        v = {"unit": rule.unit, "node": node, "role": role, "purpose": rule.purpose,
             "module": rule.module or ""}
        if not installed:
            if want == "run" and not rule.optional:
                verdict = rule.missing
                found.append(Check(
                    f"unit.missing.{rule.unit}", "services", rule.missing,
                    N_("{unit} is not installed on {node}"),
                    N_("It is {purpose}; a {role} node must have it."),
                    N_("Install it from infrastructure/systemd (install.sh does) and enable it: "
                       "systemctl enable --now {unit}"), node, v))
            else:
                verdict = "absent"
        elif enabled.startswith("masked"):
            verdict = "warn" if want == "run" else "ok"
            if want == "run":
                found.append(Check(f"unit.masked.{rule.unit}", "services", "warn",
                                   N_("{unit} is masked on {node}"),
                                   N_("An operator masked it. It is {purpose}."),
                                   N_("If that was not deliberate: systemctl unmask {unit} && "
                                      "systemctl enable --now {unit}"), node, v))
        elif st.get("active") == "failed":
            verdict = "fail"
            found.append(Check(f"unit.failed.{rule.unit}", "services", "fail",
                               N_("{unit} has failed on {node}"),
                               N_("It is {purpose}. systemd gave up on it (result: {result})."),
                               N_("Read why, then start it: journalctl -u {unit} -n 50 --no-pager; "
                                  "systemctl restart {unit}"), node,
                               {**v, "result": st.get("result") or "failed"}))
        elif want == "run" and not running:
            verdict = rule.missing
            found.append(Check(f"unit.stopped.{rule.unit}", "services", rule.missing,
                               N_("{unit} should run on {node} and does not"),
                               N_("It is {purpose}. State: {state}, {enabled}."),
                               N_("systemctl enable --now {unit}"), node,
                               {**v, "state": st.get("active") or "inactive",
                                "enabled": enabled or "unknown"}))
        elif want == "stop" and (running or enabled == "enabled"):
            verdict = rule.conflict if running else "warn"
            why = (N_("The {module} module is off, so its worker should be stopped.")
                   if rule.module and not _module_on(rule.module, state) else
                   N_("It is {purpose}; a {role} node keeps it disabled until it is promoted."))
            found.append(Check(f"unit.conflict.{rule.unit}", "services", verdict,
                               N_("{unit} is running on {node} and should not") if running else
                               N_("{unit} is enabled on {node} and should not be"),
                               why, N_("systemctl disable --now {unit}"), node, v))
        elif want == "run":
            if rule.unit.endswith(".timer"):
                last = st.get("last_trigger")
                gap = (now - last) if last else None
                if rule.max_gap_seconds and (gap is None or gap > rule.max_gap_seconds) and \
                        (st.get("active_since") or 0) < now - rule.max_gap_seconds:
                    verdict = "fail"
                    found.append(Check(f"unit.silent.{rule.unit}", "services", "fail",
                                       N_("{unit} has not fired for {gap} on {node}"),
                                       N_("It is {purpose}; it should fire at least every {limit}."),
                                       N_("systemctl list-timers {unit}; systemctl restart {unit}"),
                                       node, {**v, "gap": _ago(gap), "limit": _ago(rule.max_gap_seconds)}))
                svc_name = st.get("triggers") or rule.unit[:-len(".timer")] + ".service"
                svc = units.get(svc_name) or {}
                if svc.get("result") not in (None, "", "success") and verdict == "ok":
                    verdict = "fail"
                    found.append(Check(f"unit.job_fails.{rule.unit}", "services", "fail",
                                       N_("{unit} fires on {node}, but {service} fails"),
                                       N_("The timer is active, so systemctl looks green, but its "
                                          "last run ended with {result} (exit {code}). It is {purpose}."),
                                       N_("journalctl -u {service} -n 50 --no-pager"), node,
                                       {**v, "service": svc_name, "result": svc.get("result"),
                                        "code": svc.get("exit_status")}))
            elif (st.get("restarts") or 0) >= 3:
                verdict = "warn"
                found.append(Check(f"unit.restarts.{rule.unit}", "services", "warn",
                                   N_("{unit} restarted {count} times on {node}"),
                                   N_("systemd keeps restarting it: it is crashing and coming back."),
                                   N_("journalctl -u {unit} -n 100 --no-pager"), node,
                                   {**v, "count": st.get("restarts")}))
        if not found and verdict in ("ok",):
            ok_count += 1
        checks.extend(found)
        table.append({"unit": rule.unit, "should": want, "purpose": rule.purpose,
                      "module": rule.module, "optional": rule.optional,
                      "installed": installed, "active": st.get("active") or "",
                      "sub": st.get("sub") or "", "enabled": enabled,
                      "last_trigger": st.get("last_trigger"), "restarts": st.get("restarts"),
                      "verdict": verdict})
    # Anything else VEYRS installed: no expectation, but a failure is a failure.
    for name, st in sorted(units.items()):
        if name in ruled or not name.startswith("veyrs-") or name.endswith(".service") and \
                (name[:-len(".service")] + ".timer") in ruled:
            continue
        if st.get("active") == "failed":
            checks.append(Check(f"unit.failed.{name}", "services", "warn",
                                N_("{unit} has failed on {node}"),
                                N_("It is not one of the units Diagnostics expects, but it is "
                                   "installed and failed (result: {result})."),
                                N_("journalctl -u {unit} -n 50 --no-pager"), node,
                                {"unit": name, "node": node, "result": st.get("result") or "failed"}))
    if ok_count:
        checks.append(Check(f"units.ok.{node}", "services", "ok",
                            N_("Units as they should be on {node}: {count}"), node=node,
                            values={"count": ok_count, "node": node}))
    return checks, table


def judge_host(node: str, rep: dict[str, Any]) -> list[Check]:
    out: list[Check] = []
    host = rep.get("host") or {}
    v = {"node": node}
    for disk in host.get("disks") or []:
        pct = disk.get("used_pct") or 0
        if pct >= 90:
            sev = "fail" if pct >= 95 else "warn"
            out.append(Check(f"host.disk.{node}.{disk['path']}", "host", sev,
                             N_("{path} on {node} is {pct}% full"),
                             N_("{free} free. PostgreSQL dumps, uploads and logs stop being "
                                "written when it fills."),
                             N_("Find what grew: du -xh {path} --max-depth=2 | sort -h | tail"),
                             node, {**v, "path": disk["path"], "pct": pct,
                                    "free": _gb(disk.get("free") or 0)}))
    total, avail = host.get("mem_total"), host.get("mem_available")
    if total and avail is not None and avail / total < 0.10:
        out.append(Check(f"host.memory.{node}", "host", "warn",
                         N_("{node} has {pct}% of its memory free"),
                         N_("{free} available of {total}. The API workers are the first to be "
                            "killed when it runs out."),
                         N_("ps aux --sort=-rss | head"), node,
                         {**v, "pct": round(100 * avail / total), "free": _gb(avail),
                          "total": _gb(total)}))
    load, cpus = host.get("load") or [], host.get("cpus") or 1
    if load and load[1] > 2 * cpus:
        out.append(Check(f"host.load.{node}", "host", "warn",
                         N_("{node} is overloaded: load {load} on {cpus} CPUs"),
                         N_("The 5-minute load average is more than twice the CPU count."),
                         N_("top -o %CPU"), node, {**v, "load": load[1], "cpus": cpus}))
    skew = rep.get("clock_skew")
    if skew is not None and abs(skew) > 5:
        sev = "fail" if abs(skew) > 30 else "warn"
        out.append(Check(f"host.clock.{node}", "host", sev,
                         N_("The clock of {node} is {skew} s off the database"),
                         N_("Sign-in tokens and two-factor codes are time-based; a large skew "
                            "rejects valid ones."),
                         N_("timedatectl status; systemctl restart systemd-timesyncd"), node,
                         {**v, "skew": skew}))
    if str(rep.get("redis", "ok")) != "ok":
        out.append(Check(f"host.redis.{node}", "dependencies", "fail",
                         N_("{node} cannot reach Redis"),
                         N_("{error}. Rate limiting, the event streams and the module switch "
                            "cache depend on it."),
                         N_("Check VEYRS_REDIS_URL in /opt/veyrs/.env and redis-cli -u <url> ping"),
                         node, {**v, "error": rep.get("redis")}))
    if rep.get("commit_unreadable"):
        out.append(Check(f"host.commit.{node}", "deployment", "warn",
                         N_("{node} cannot tell which commit it runs"),
                         N_("A directory under .git is not readable by the service account "
                            "(git ran with a restrictive umask), so Diagnostics cannot compare "
                            "this node's code with the others."),
                         N_("On {node}: chmod -R go+rX /opt/veyrs/.git/refs"), node, v))
    console = rep.get("console") or {}
    if console.get("state") == "differs":
        out.append(Check(f"host.console.{node}", "deployment", "warn",
                         N_("The console {node} serves is not the one in its checkout"),
                         N_("{files} differ in {docroot}: the release was deployed without "
                            "publishing the console, so browsers get old code."),
                         N_("On {node}: bash /opt/veyrs/scripts/publish-sites.sh"), node,
                         {**v, "files": ", ".join(console.get("differs") or []),
                          "docroot": console.get("docroot")}))
    for err in rep.get("errors") or []:
        out.append(Check(f"host.collector.{node}", "host", "warn",
                         N_("The collector on {node} could not read everything"),
                         N_("{error}"), "", node, {**v, "error": err}))
    return out


def judge_nodes(rows: list[Any], now: float, state: dict[str, bool] | None
                ) -> tuple[list[Check], list[dict[str, Any]]]:
    checks: list[Check] = []
    nodes: list[dict[str, Any]] = []
    if not rows:
        checks.append(Check("nodes.none", "nodes", "warn", N_("No node has reported yet"),
                            N_("Every app node writes a report every minute from "
                               "veyrs-diagnose.timer. Until one does, Diagnostics can only judge "
                               "what the database shows."),
                            N_("On every app node: systemctl enable --now veyrs-diagnose.timer")))
        return checks, nodes
    fresh = []
    for row in rows:
        rep = row.report or {}
        age = now - row.collected_at.timestamp()
        is_fresh = age <= STALE_SECONDS
        v = {"node": row.node, "age": _ago(age), "role": row.role}
        entry = {"node": row.node, "role": row.role, "version": row.version, "commit": row.commit,
                 "collected_at": row.collected_at, "age_seconds": round(age), "fresh": is_fresh,
                 "host": rep.get("host") or {}, "clock_skew": rep.get("clock_skew"),
                 "systemd": rep.get("systemd", False), "console": rep.get("console") or {},
                 "units": []}
        if not is_fresh:
            retired = age > RETIRED_SECONDS
            checks.append(Check(f"nodes.stale.{row.node}", "nodes", "info" if retired else "fail",
                                N_("{node} has not reported for {age}"),
                                N_("Its last report is the one shown below. Either the node is "
                                   "down, or its veyrs-diagnose.timer stopped."),
                                N_("Retired? Forget it below. Otherwise, on {node}: systemctl "
                                   "status veyrs-api veyrs-diagnose.timer") if not retired else
                                N_("If {node} was retired, forget it below."), row.node, v))
        else:
            fresh.append(row)
            if rep.get("systemd"):
                unit_checks, entry["units"] = judge_units(row.node, row.role, rep.get("units") or {},
                                                          state, now)
                checks.extend(unit_checks)
            else:
                checks.append(Check(f"nodes.nosystemd.{row.node}", "nodes", "info",
                                    N_("{node} has no systemd: its services are not judged"),
                                    N_("A container installation runs its workers as compose "
                                       "services; check them with docker compose ps."), "",
                                    row.node, v))
            checks.extend(judge_host(row.node, rep))
        nodes.append(entry)
    if fresh:
        # An unknown commit ("" -- no checkout, or unreadable) is not a
        # difference: the version still is, and judge_host says why it is unknown.
        commits = {r.commit for r in fresh if r.commit}
        if len({r.version for r in fresh}) > 1 or len(commits) > 1:
            listing = "; ".join(f"{r.node} {r.version} {r.commit[:10] or '?'}" for r in fresh)
            checks.append(Check("nodes.version_mismatch", "deployment", "fail",
                                N_("The app nodes run different code"),
                                N_("{listing}. A failover would serve a different release."),
                                N_("Deploy the same commit on every node."),
                                values={"listing": listing}))
        primaries = [r for r in fresh if r.role == "primary"]
        secondaries = [r for r in fresh if r.role == "secondary"]
        if not primaries:
            names = ", ".join(r.node for r in secondaries)
            checks.append(Check("nodes.no_primary", "nodes", "fail",
                                N_("No primary node is reporting"),
                                N_("Only {nodes} (secondary) is up. The scan agent, the hourly "
                                   "tick, the digest and the module jobs and workers run on the "
                                   "primary only: they are all stopped."),
                                N_("To promote {first}: set VEYRS_NODE_ROLE=primary in its "
                                   "/opt/veyrs/.env, restart veyrs-api, then systemctl enable --now "
                                   "veyrs-modules-sync.timer veyrs-jobs.timer veyrs-intel-sync.timer "
                                   "veyrs-digest.timer (and veyrs-agent if it runs the agent). "
                                   "Demote the old primary before it comes back."),
                                values={"nodes": names, "first": secondaries[0].node if secondaries else ""}))
        elif len(primaries) > 1:
            checks.append(Check("nodes.two_primaries", "nodes", "fail",
                                N_("{count} nodes say they are primary"),
                                N_("{nodes}. Each runs the singletons: two scan agents claim the "
                                   "same jobs and the digest goes out twice."),
                                N_("On the failover node set VEYRS_NODE_ROLE=secondary in "
                                   "/opt/veyrs/.env and disable the singletons it runs (listed "
                                   "below as conflicts)."),
                                values={"count": len(primaries),
                                        "nodes": ", ".join(r.node for r in primaries)}))
        elif secondaries:
            checks.append(Check("nodes.failover", "nodes", "info",
                                N_("Failover: {secondary} serves if {primary} goes down"),
                                N_("It answers the console and the API, but the scan agent, the "
                                   "hourly tick, the digest and the module jobs and workers stay "
                                   "stopped until it is promoted."),
                                N_("Promotion is manual on purpose: VEYRS_NODE_ROLE=primary on "
                                   "{secondary}, then enable the singleton timers."),
                                values={"secondary": ", ".join(r.node for r in secondaries),
                                        "primary": primaries[0].node}))
    return checks, nodes


def judge_database(session: Session) -> list[Check]:
    out: list[Check] = []
    try:
        if session.execute(text("SELECT pg_is_in_recovery()")).scalar_one():
            out.append(Check("db.recovery", "database", "fail",
                             N_("The API is connected to a standby database"),
                             N_("The database answers read-only: every change fails."),
                             N_("Point VEYRS_DATABASE_URL at the primary, or promote the standby "
                                "(docs/HIGH_AVAILABILITY.md).")))
        slots = session.execute(text(
            "SELECT slot_name, active, "
            "COALESCE(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn), 0)::bigint "
            "FROM pg_replication_slots")).all()
        for name, active, retained in slots:
            v = {"slot": name, "size": _gb(retained or 0)}
            if not active:
                out.append(Check(f"db.slot.{name}", "database", "fail",
                                 N_("Replication slot {slot} has no standby attached"),
                                 N_("The primary keeps WAL for it ({size} so far) until the "
                                    "standby returns or the slot's size limit drops it."),
                                 N_("On the standby: systemctl status postgresql; or drop the slot "
                                    "if the standby was retired."), values=v))
            elif (retained or 0) > 1024 ** 3:
                out.append(Check(f"db.slot.{name}", "database", "warn",
                                 N_("Standby {slot} is {size} behind"),
                                 N_("A failover now would lose that much of the latest changes."),
                                 N_("Check the standby's disk and network."), values=v))
            else:
                out.append(Check(f"db.slot.{name}", "database", "ok",
                                 N_("Standby {slot} is attached and current"), values=v))
        used, limit = session.execute(text(
            "SELECT (SELECT count(*) FROM pg_stat_activity), "
            "current_setting('max_connections')::int")).one()
        if limit and used / limit > 0.8:
            out.append(Check("db.connections", "database", "warn",
                             N_("{used} of {limit} database connections in use"),
                             N_("New requests start failing when the limit is reached."),
                             N_("Look for idle connections: SELECT application_name, state, "
                                "count(*) FROM pg_stat_activity GROUP BY 1, 2."),
                             values={"used": used, "limit": limit}))
        else:
            out.append(Check("db.reachable", "database", "ok",
                             N_("Database reachable ({used} of {limit} connections)"),
                             values={"used": used, "limit": limit}))
    except Exception as exc:  # noqa: BLE001
        session.rollback()
        out.append(Check("db.query", "database", "warn",
                         N_("Could not read the database's replication state"),
                         N_("{error}"), "", values={"error": f"{type(exc).__name__}"}))
    return out


def judge_jobs(session: Session, now_dt: dt.datetime) -> list[Check]:
    from . import jobs

    out: list[Check] = []
    healthy = 0
    for job in jobs.health(session, now_dt):
        v = {"job": job["name"], "module": job["module"],
             "error": (job.get("last_error") or "")[:300], "count": job.get("consecutive_errors"),
             "since": _ago((now_dt - job["last_success_at"]).total_seconds())
             if job.get("last_success_at") else "never"}
        if job["status"] == "failing":
            out.append(Check(f"job.failing.{job['name']}", "jobs", "fail",
                             N_("Job {job} is failing (consecutive failures: {count})"),
                             N_("Last error: {error}"),
                             N_("veyrs jobs run {job} --force on the primary shows the full error."),
                             values=v))
        elif job["status"] == "stale":
            out.append(Check(f"job.stale.{job['name']}", "jobs", "fail",
                             N_("Job {job} has not run successfully for {since}"),
                             N_("It is due far more often: veyrs-jobs.timer is not running on "
                                "any node."),
                             N_("On the primary: systemctl enable --now veyrs-jobs.timer"),
                             values=v))
        elif job["status"] == "never_run":
            out.append(Check(f"job.never.{job['name']}", "jobs", "warn",
                             N_("Job {job} has never run"),
                             N_("The {module} module is on, but its job was never attempted."),
                             N_("On the primary: systemctl status veyrs-jobs.timer"), values=v))
        elif job["status"] == "ok":
            healthy += 1
    if healthy:
        out.append(Check("jobs.ok", "jobs", "ok", N_("Module jobs running on time: {count}"),
                         values={"count": healthy}))
    return out


FEED_LIMIT_HOURS = {"nvd": 48, "epss": 48, "kev": 72, "cwe": 72}


def judge_intel(session: Session, organization_id, now_dt: dt.datetime) -> list[Check]:
    from . import intel_schedule, intelligence, tick

    out: list[Check] = []
    t = tick.health(session, organization_id, now=now_dt)
    v = {"since": f"{t['minutes_since_success']} min" if t["minutes_since_success"] is not None
         else "never", "detail": (t.get("last_detail") or "")[:300]}
    if t["status"] in ("stale", "failing", "never_run"):
        out.append(Check("tick.health", "intelligence", "warn" if t["status"] == "never_run" else "fail",
                         N_("The hourly tick has not succeeded for {since}"),
                         N_("It refreshes the feeds, sweeps SLAs, dispatches notifications and "
                            "runs maintenance. Last detail: {detail}"),
                         N_("On the primary: journalctl -u veyrs-intel-sync -n 80 --no-pager"),
                         values=v))
    else:
        out.append(Check("tick.health", "intelligence", "ok",
                         N_("The hourly tick last succeeded {since} ago"), values=v))
    try:
        effective = intel_schedule.effective_schedule(session)
    except Exception:  # noqa: BLE001
        effective = {}
    for feed, limit in FEED_LIMIT_HOURS.items():
        if effective.get(feed, {}).get("enabled") is False:
            continue
        run = intelligence.last_successful_run(session, feed)
        fv = {"feed": feed.upper(), "limit": limit}
        if run is None:
            out.append(Check(f"feed.{feed}", "intelligence", "warn",
                             N_("The {feed} feed has never been loaded"),
                             N_("Prioritisation runs without it."),
                             N_("veyrs sync-{name} on the primary (or upload the file offline)."),
                             values={**fv, "name": feed}))
            continue
        finished = run.finished_at or run.started_at
        if finished.tzinfo is None:
            finished = finished.replace(tzinfo=dt.timezone.utc)
        age_h = (now_dt - finished).total_seconds() / 3600
        fv["age"] = f"{age_h:.0f} h"
        if age_h > limit:
            out.append(Check(f"feed.{feed}", "intelligence", "fail" if age_h > 2 * limit else "warn",
                             N_("The {feed} feed is {age} old"),
                             N_("It should be refreshed at least every {limit} h; risk scores use "
                                "the old data meanwhile."),
                             N_("journalctl -u veyrs-intel-sync -n 80 --no-pager on the primary"),
                             values=fv))
        else:
            out.append(Check(f"feed.{feed}", "intelligence", "ok",
                             N_("The {feed} feed is {age} old"), values=fv))
    return out


def judge_notifications(session: Session, organization_id, now_dt: dt.datetime) -> list[Check]:
    from ..models import Notification

    out: list[Check] = []
    rows = session.execute(
        select(Notification.channel, func.count(), func.min(Notification.created_at))
        .where(Notification.organization_id == organization_id, Notification.status == "pending")
        .group_by(Notification.channel)).all()
    for channel, count, oldest in rows:
        if oldest.tzinfo is None:
            oldest = oldest.replace(tzinfo=dt.timezone.utc)
        age = (now_dt - oldest).total_seconds()
        v = {"count": count, "channel": channel, "age": _ago(age)}
        if channel == "email" and not settings.notify_email_enabled:
            out.append(Check("notify.held.email", "notifications", "info",
                             N_("Notification e-mail is held on purpose: {count} queued, the "
                                "oldest for {age}"),
                             N_("VEYRS_NOTIFY_EMAIL_ENABLED=false keeps them pending. The hourly "
                                "tick expires those older than VEYRS_NOTIFY_EMAIL_MAX_AGE_HOURS "
                                "(held or not), so the queue holds at most that window; when "
                                "e-mail is switched on, what is left is sent."),
                             N_("Nothing to do while e-mail stays off on purpose."), values=v))
        elif age > 3 * 3600:
            out.append(Check(f"notify.backlog.{channel}", "notifications", "fail",
                             N_("Notifications waiting on {channel}: {count}, the oldest for {age}"),
                             N_("Dispatch runs in the hourly tick; nothing has been delivered "
                                "since."),
                             N_("Check the hourly tick above; then veyrs maintenance on the primary."),
                             values=v))
    failed = session.execute(
        select(func.count(), func.max(Notification.error))
        .where(Notification.organization_id == organization_id, Notification.status == "failed",
               Notification.created_at > now_dt - dt.timedelta(hours=24))).one()
    if failed[0]:
        out.append(Check("notify.failed", "notifications", "warn",
                         N_("Failed notifications in the last 24 h: {count}"),
                         N_("Example error: {error}"),
                         N_("Check the mail relay (VEYRS_SMTP_HOST) and the recipients."),
                         values={"count": failed[0], "error": (failed[1] or "")[:300]}))
    if not out:
        out.append(Check("notify.ok", "notifications", "ok", N_("The notification queue is moving")))
    return out


def judge_agents(session: Session, organization_id, now_dt: dt.datetime) -> list[Check]:
    from ..models import AgentJob, ExecAgent

    out: list[Check] = []
    agents = session.execute(select(ExecAgent).where(
        ExecAgent.organization_id == organization_id, ExecAgent.status != "disabled")).scalars().all()
    alive = 0
    for agent in agents:
        hb = agent.last_heartbeat_at
        if hb is not None and hb.tzinfo is None:
            hb = hb.replace(tzinfo=dt.timezone.utc)
        silent = (now_dt - hb).total_seconds() if hb else None
        if (silent is None or silent > 600) and "inventory" in (agent.labels or []):
            out.append(Check(f"agent.silent.{agent.slug}", "agents", "warn",
                             N_("The package inventory of {agent} has not checked in for {age}"),
                             N_("Its installed packages are not up to date, so new CVEs may be missed."),
                             N_("On that server: systemctl status veyrs-inventory; journalctl -u "
                                "veyrs-inventory -n 50"),
                             values={"agent": agent.name, "age": _ago(silent)}))
        elif silent is None or silent > 600:
            out.append(Check(f"agent.silent.{agent.slug}", "agents", "warn",
                             N_("Scan agent {agent} has not checked in for {age}"),
                             N_("Jobs for it wait in the queue."),
                             N_("On its host: systemctl status veyrs-agent; journalctl -u "
                                "veyrs-agent -n 50"),
                             values={"agent": agent.name, "age": _ago(silent)}))
        else:
            alive += 1
    stuck = session.execute(select(func.count()).select_from(AgentJob).where(
        AgentJob.organization_id == organization_id, AgentJob.state.in_(("leased", "running")),
        AgentJob.lease_expires_at < now_dt - dt.timedelta(minutes=30))).scalar_one()
    if stuck:
        out.append(Check("agent.leases", "agents", "warn",
                         N_("Scan jobs holding a lease that expired over 30 min ago: {count}"),
                         N_("Expired leases are reaped by the hourly tick; it has not run."),
                         N_("Check the hourly tick above."), values={"count": stuck}))
    if agents and alive:
        out.append(Check("agents.ok", "agents", "ok", N_("Scan agents checking in: {count}"),
                         values={"count": alive}))
    return out


def judge_ai(session: Session, organization_id) -> list[Check]:
    from urllib.parse import urlsplit

    from ..models import AiProvider

    provider = session.execute(select(AiProvider).where(
        AiProvider.organization_id == organization_id, AiProvider.is_enabled.is_(True),
        AiProvider.is_default.is_(True))).scalars().first()
    if provider is None:
        return [Check("ai.default", "ai", "info", N_("No default AI provider"),
                      N_("AI features answer from the deterministic writer."), "")]
    v = {"provider": provider.name, "url": provider.base_url or ""}
    if provider.base_url and not provider.is_external:
        parts = urlsplit(provider.base_url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            socket.create_connection((parts.hostname, port), timeout=2).close()
        except OSError as exc:
            return [Check("ai.reachable", "ai", "fail",
                          N_("The default AI provider {provider} is unreachable"),
                          N_("{url}: {error}. Every AI answer now comes from the deterministic "
                             "writer: fluent, but no model read it."),
                          N_("Start the model host, or make another provider the default in "
                             "Settings > AI."), values={**v, "error": type(exc).__name__})]
    if provider.last_error:
        return [Check("ai.error", "ai", "warn", N_("The default AI provider {provider} reported an error"),
                      N_("{error}"), N_("Settings > AI > Providers: test the provider."),
                      values={**v, "error": provider.last_error[:300]})]
    return [Check("ai.reachable", "ai", "ok", N_("The default AI provider {provider} answers"),
                  values=v)]


def evaluate(session: Session, organization_id, *, locale: str | None = None,
             now: float | None = None) -> dict[str, Any]:
    from ..models import DiagnosticNode

    now = now or time.time()
    now_dt = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    try:
        state = modules.load_state_strict()
    except Exception:  # noqa: BLE001 - judge against the defaults, say so below
        state = None
    rows = session.execute(select(DiagnosticNode).order_by(DiagnosticNode.node)).scalars().all()
    checks, nodes = judge_nodes(list(rows), now, state)
    sections = [lambda: judge_database(session), lambda: judge_jobs(session, now_dt),
                lambda: judge_intel(session, organization_id, now_dt),
                lambda: judge_notifications(session, organization_id, now_dt)]
    if _module_on("agents", state):
        sections.append(lambda: judge_agents(session, organization_id, now_dt))
    if _module_on("ai", state):
        sections.append(lambda: judge_ai(session, organization_id))
    for section in sections:
        try:
            checks.extend(section())
        except Exception as exc:  # noqa: BLE001 - one broken probe never hides the others
            session.rollback()
            log.exception("diagnostics section failed")
            checks.append(Check("diagnostics.error", "diagnostics", "warn",
                                N_("One diagnostic could not run"), N_("{error}"), "",
                                values={"error": f"{type(exc).__name__}: {exc}"[:300]}))
    if state is None:
        checks.append(Check("modules.unreadable", "diagnostics", "warn",
                            N_("The module switches could not be read"),
                            N_("Units were judged against the modules' defaults."), ""))
    checks.sort(key=lambda c: (_RANK[c.severity], c.area, c.node or "", c.id))
    counts = {s: sum(1 for c in checks if c.severity == s) for s in SEVERITIES}
    for node in nodes:
        for unit in node["units"]:
            unit["purpose"] = i18n.gettext(unit["purpose"], locale,
                                           module=unit.get("module") or "")
    return {
        "generated_at": now_dt,
        "status": "fail" if counts["fail"] else "warn" if counts["warn"] else "ok",
        "counts": counts,
        "checks": [c.render(locale) for c in checks],
        "nodes": nodes,
        "stale_after_seconds": STALE_SECONDS,
    }


def forget(session: Session, node: str) -> bool:
    from ..models import DiagnosticNode

    row = session.get(DiagnosticNode, node)
    if row is None:
        return False
    session.delete(row)
    return True


# ---------------------------------------------------------------------------
# CLI: `veyrs diagnose [collect|report]`
# ---------------------------------------------------------------------------
def add_parsers(sub) -> None:  # noqa: ANN001
    p = sub.add_parser("diagnose", help="diagnostics: collect this node's report, or print the verdict")
    p.add_argument("action", nargs="?", default="report", choices=("collect", "report"),
                   help="collect = write this node's report (veyrs-diagnose.timer); "
                        "report = print every check (default)")
    p.add_argument("--org", default=None, help="organization slug for the tenant checks "
                                               "(default: the oldest active organization)")


def report_cli(org_slug: str | None = None) -> int:
    from ..db import SessionLocal
    from ..models import Organization
    from ..db import set_tenant

    with SessionLocal() as session:
        q = select(Organization).where(Organization.is_active.is_(True))
        q = q.where(Organization.slug == org_slug) if org_slug else q.order_by(Organization.created_at)
        org = session.execute(q).scalars().first()
        if org is None:
            print("no such organization")
            return 2
        set_tenant(session, org.id)
        result = evaluate(session, org.id)
    mark = {"fail": "FAIL", "warn": "WARN", "info": "info", "ok": " ok "}
    for c in result["checks"]:
        print(f"[{mark[c['severity']]}] {c['title']}")
        if c["severity"] != "ok":
            if c["detail"]:
                print(f"        {c['detail']}")
            if c["action"]:
                print(f"     -> {c['action']}")
    print(f"\n{result['counts']['fail']} failing, {result['counts']['warn']} warnings, "
          f"{result['counts']['ok']} ok -- {org.slug}")
    return 1 if result["counts"]["fail"] else 0


def run_cli(args) -> int:  # noqa: ANN001
    if args.action == "collect":
        return collect_cli()
    return report_cli(args.org)
