#!/usr/bin/env python3
"""Runs the scanner that the console turns on (Settings -> Scanning agents).

Reads the directory the API writes (backend/veyrs/services/local_scanner.py) and
never writes to it: unpacks nuclei and its templates into its own HOME and keeps
one veyrs_agent.py per organization while that organization's credential exists.
Standard library only, like the agent.

  VEYRS_URL                  where the API answers
  VEYRS_LOCAL_SCANNER_DIR    what the API wrote (read-only here)
  HOME                       this service's own writable directory
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHARED = Path(os.environ.get("VEYRS_LOCAL_SCANNER_DIR", "/opt/veyrs/var/agent/local"))
HOME = Path(os.environ.get("HOME", "/opt/veyrs/var/scanner"))
POLL = float(os.environ.get("VEYRS_LOCAL_SCANNER_POLL", "5"))
NUCLEI = HOME / "bin" / "nuclei"
TEMPLATES = HOME / "nuclei-templates"
CONFIG = HOME / ".config" / "nuclei"

running = True


def log(text: str) -> None:
    print(f"local-scanner: {text}", flush=True)


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def scanning() -> bool:
    """Is a nuclei of ours running? Its templates must not change under it."""
    for comm in Path("/proc").glob("[0-9]*/comm"):
        if read(comm).strip() == "nuclei":
            return True
    return False


def unpack_engine() -> None:
    NUCLEI.parent.mkdir(parents=True, exist_ok=True)
    tmp = NUCLEI.with_suffix(".new")
    with zipfile.ZipFile(SHARED / "engine.zip") as archive, archive.open("nuclei") as src, \
            open(tmp, "wb") as out:
        shutil.copyfileobj(src, out)
    tmp.chmod(0o755)
    tmp.replace(NUCLEI)


def unpack_templates() -> None:
    new, old = HOME / "templates.new", HOME / "templates.old"
    for path in (new, old):
        shutil.rmtree(path, ignore_errors=True)
    with zipfile.ZipFile(SHARED / "templates.zip") as archive:
        archive.extractall(new)
    tops = list(new.iterdir())
    source = tops[0] if len(tops) == 1 and tops[0].is_dir() else new
    if TEMPLATES.exists():
        TEMPLATES.rename(old)
    source.rename(TEMPLATES)
    CONFIG.mkdir(parents=True, exist_ok=True)
    # The project's own list of templates not to run by default (denial of service,
    # fuzzing). nuclei reads it from here and only installs it when it updates itself.
    if (TEMPLATES / ".nuclei-ignore").exists():
        shutil.copy(TEMPLATES / ".nuclei-ignore", CONFIG / ".nuclei-ignore")
    (CONFIG / "config.yaml").write_text("disable-update-check: true\n", encoding="utf-8")
    for path in (new, old):
        shutil.rmtree(path, ignore_errors=True)


def install(kind: str, unpack) -> bool:
    """Unpack `kind` when the API stored a new one. True while there is one to use."""
    wanted, marker = read(SHARED / f"{kind}.json"), HOME / f"{kind}.installed"
    if wanted and wanted != read(marker) and not scanning():
        log(f"installing {kind} {json.loads(wanted).get('version')}")
        unpack()
        marker.write_text(wanted, encoding="utf-8")
    return marker.exists()


def write_resolvers() -> str:
    """The DNS servers of this server, for nuclei: on its own it asks public ones,
    and an internal name then reads as a clean scan (load_resolvers in veyrs_agent.py)."""
    path = HOME / "resolvers.txt"
    lines = [line.split() for line in read(Path("/etc/resolv.conf")).splitlines()]
    path.write_text("".join(f"{p[1]}\n" for p in lines if len(p) > 1 and p[0] == "nameserver"),
                    encoding="utf-8")
    return str(path)


class Child:
    def __init__(self, org: str, token: str) -> None:
        self.org, self.token = org, token
        env = {
            "PATH": f"{NUCLEI.parent}:/usr/local/bin:/usr/bin:/bin", "HOME": str(HOME),
            "TMPDIR": str(HOME / "tmp"), "PYTHONUNBUFFERED": "1", "TZ": os.environ.get("TZ", "UTC"),
            "VEYRS_URL": os.environ["VEYRS_URL"], "VEYRS_AGENT_TOKEN": token,
            "VEYRS_AGENT_ALLOW_FILE": str(SHARED / f"{org}.allow"),
            "VEYRS_AGENT_RESOLVERS": write_resolvers(),
            "VEYRS_AGENT_MANAGED_ALLOW_DIR": str(SHARED.parent / "managed-allow.d"),
        }
        log(f"starting the agent of organization {org}")
        self.proc = subprocess.Popen(
            [sys.executable, str(HERE / "veyrs_agent.py"), "--poll", "5", "--job-timeout", "3600"],
            env=env, start_new_session=True)

    def stop(self) -> None:
        # The whole group, twice: a scan in progress is nuclei, a child of the agent,
        # and it outlives both the agent and the first signal.
        for sig in (signal.SIGINT, signal.SIGKILL):
            try:
                os.killpg(self.proc.pid, sig)
                self.proc.wait(timeout=20)
            except ProcessLookupError:
                break
            except subprocess.TimeoutExpired:
                continue
        try:      # as process 1 of a container the orphan is ours to collect
            while True:
                os.waitpid(-self.proc.pid, 0)
        except ChildProcessError:
            pass


def wanted_agents() -> dict[str, str]:
    out = {}
    for path in SHARED.glob("*-*-*-*-*.json"):
        try:
            out[path.stem] = json.loads(read(path))["token"]
        except (ValueError, KeyError):
            continue
    return out


def step(children: dict[str, Child]) -> None:
    wanted = wanted_agents()
    for org, child in list(children.items()):
        if wanted.get(org) != child.token or child.proc.poll() is not None:
            child.stop()
            del children[org]
    if not wanted:
        return
    (HOME / "tmp").mkdir(parents=True, exist_ok=True)
    # Both, always: nuclei without templates reports every host as clean.
    ready = [install("engine", unpack_engine), install("templates", unpack_templates)]
    if all(ready):
        for org in wanted.keys() - children.keys():
            children[org] = Child(org, wanted[org])


def main() -> int:
    def stop(*_a) -> None:
        global running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log(f"waiting for the console (reading {SHARED})")
    children: dict[str, Child] = {}
    while running:
        try:
            step(children)
        except Exception as exc:  # noqa: BLE001 - retried; the service must stay up
            log(f"{type(exc).__name__}: {exc}")
        time.sleep(POLL)
    for child in children.values():
        child.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
