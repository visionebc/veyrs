"""The module jobs runner: `veyrs jobs run-due | list | run <name> [--force]`.

One systemd timer (`veyrs-jobs.timer`, every 60 s, as the service account) or
one compose service (`jobs`, the `workers` profile) calls `run-due`. It runs
the jobs of every ENABLED module whose interval has elapsed since their last
attempt. A disabled module's jobs are not run, not recorded and cost nothing
but the registry lookup.

Guarantees:

* **One run per job at a time, installation-wide.** Each job runs under
  ``pg_try_advisory_lock(hashtext(name))`` on its own connection. The timer
  belongs on the primary node (``VEYRS_NODE_ROLE``; Diagnostics flags it on a
  secondary); if two nodes run it anyway, the second finds the lock held and
  records the run as ``skipped``. Nothing is ever waited on.
* **Isolation.** An exception in one job is recorded (``error``, truncated
  message) and the next job still runs; the exit status is 1 if any job
  failed, so the timer unit shows a real failure.
* **Every run is recorded** in ``job_runs``; ``job_state`` keeps the last
  outcome per job (what `due`, `list` and `GET /system/jobs` read). The
  history is pruned by ``VEYRS_RETENTION_JOB_RUNS_DAYS`` (services/retention,
  run hourly by the maintenance tick).

"Due" is measured from the last ATTEMPT, not the last success: a failing job
is retried on its interval, never every minute.
"""
from __future__ import annotations

import datetime as dt
import logging
import socket
import time
from typing import Any, Callable

from sqlalchemy import select, text

from .. import modules

log = logging.getLogger("veyrs.jobs")

TRUNCATE = 2000
#: A job is reported `stale` when its last success is older than this many
#: intervals (or it never succeeded after this long since its first attempt).
STALE_FACTOR = 3


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _trunc(value: Any) -> str | None:
    if value is None:
        return None
    s = str(value)
    return s if len(s) <= TRUNCATE else s[: TRUNCATE - 1] + "…"


def find(name: str) -> tuple[modules.ModuleSpec, modules.JobSpec]:
    for spec, job in modules.all_jobs():
        if job.name == name:
            return spec, job
    raise KeyError(f"unknown job {name!r}")


def states(session) -> dict[str, Any]:
    from ..models.jobs import JobRunState

    return {s.name: s for s in session.execute(select(JobRunState)).scalars().all()}


def is_due(job: modules.JobSpec, state: Any, now: dt.datetime) -> bool:
    last = getattr(state, "last_started_at", None) if state is not None else None
    if last is None:
        return True
    if last.tzinfo is None:
        last = last.replace(tzinfo=dt.timezone.utc)
    return (now - last).total_seconds() >= job.interval_seconds


def due_jobs(session, now: dt.datetime | None = None,
             enabled: Callable[[str], bool] | None = None
             ) -> list[tuple[modules.ModuleSpec, modules.JobSpec]]:
    now = now or _now()
    enabled = enabled or modules.is_enabled
    known = states(session)
    return [(spec, job) for spec, job in modules.all_jobs()
            if enabled(spec.key) and is_due(job, known.get(job.name), now)]


def _record(session, spec: modules.ModuleSpec, job: modules.JobSpec, *, started: dt.datetime,
            status: str, duration_ms: int, result: str | None, error: str | None) -> None:
    from ..models.jobs import JobRun, JobRunState

    finished = _now()
    session.add(JobRun(name=job.name, module=spec.key, started_at=started, finished_at=finished,
                       status=status, duration_ms=duration_ms, result=_trunc(result),
                       error=_trunc(error), node=socket.gethostname()[:255]))
    if status == "skipped":
        # Another node is running it right now: that node records the outcome.
        session.commit()
        return
    st = session.get(JobRunState, job.name)
    if st is None:
        st = JobRunState(name=job.name, module=spec.key, consecutive_errors=0)
        session.add(st)
    st.module = spec.key
    st.last_started_at = started
    st.last_finished_at = finished
    st.last_status = status
    st.last_duration_ms = duration_ms
    st.last_result = _trunc(result)
    st.last_error = _trunc(error)
    if status == "ok":
        st.last_success_at = finished
        st.consecutive_errors = 0
    else:
        st.consecutive_errors = (st.consecutive_errors or 0) + 1
    session.commit()


def run_job(spec: modules.ModuleSpec, job: modules.JobSpec) -> str:
    """Run one job under its advisory lock and record it. Returns the status."""
    from ..db import SessionLocal, engine

    started = _now()
    t0 = time.monotonic()
    status, result, error = "ok", None, None
    with engine.connect() as lock_conn:
        got = lock_conn.execute(text("SELECT pg_try_advisory_lock(hashtext(:n))"),
                                {"n": "veyrs-job:" + job.name}).scalar()
        lock_conn.commit()
        if not got:
            status, result = "skipped", "another node holds this job's lock"
        else:
            try:
                out = modules.resolve(job.func)()
                result = "" if out is None else str(out)
            except Exception as exc:  # noqa: BLE001 - one job never stops the others
                status, error = "error", f"{type(exc).__name__}: {exc}"
                log.exception("job %s failed", job.name)
            finally:
                lock_conn.execute(text("SELECT pg_advisory_unlock(hashtext(:n))"),
                                  {"n": "veyrs-job:" + job.name})
                lock_conn.commit()
    duration = int((time.monotonic() - t0) * 1000)
    try:
        with SessionLocal() as session:
            _record(session, spec, job, started=started, status=status, duration_ms=duration,
                    result=result, error=error)
    except Exception:  # noqa: BLE001 - recording must not hide the job's own outcome
        log.exception("could not record the run of job %s", job.name)
    return status


def run_due(*, now: dt.datetime | None = None, out: Callable[[str], None] = print) -> int:
    """`veyrs jobs run-due`. 0 when every due job succeeded (or none was due)."""
    from ..db import SessionLocal

    with SessionLocal() as session:
        due = due_jobs(session, now)
    failed = 0
    for spec, job in due:
        status = run_job(spec, job)
        out(f"{job.name} [{spec.key}]: {status}")
        failed += status == "error"
    if not due:
        out("no job due")
    return 1 if failed else 0


def run_named(name: str, *, force: bool = False, out: Callable[[str], None] = print) -> int:
    """`veyrs jobs run <name> [--force]`. --force ignores the interval, never
    the module switch: a disabled module's job is refused (exit 3)."""
    from ..db import SessionLocal

    try:
        spec, job = find(name)
    except KeyError as exc:
        out(f"!!! {exc.args[0]}")
        return 2
    if not modules.is_enabled(spec.key):
        out(f"!!! {name}: module {spec.key!r} is switched off on this installation")
        return 3
    if not force:
        with SessionLocal() as session:
            if not is_due(job, states(session).get(name), _now()):
                out(f"{name}: not due (use --force to run it now)")
                return 0
    status = run_job(spec, job)
    out(f"{name} [{spec.key}]: {status}")
    return 1 if status == "error" else 0


def health(session, now: dt.datetime | None = None) -> list[dict[str, Any]]:
    """One entry per declared job, for `GET /system/jobs` and the Modules page."""
    now = now or _now()
    known = states(session)
    out = []
    for spec, job in modules.all_jobs():
        st = known.get(job.name)
        on = modules.is_enabled(spec.key)
        if not on:
            status = "disabled"
        elif st is None or st.last_started_at is None:
            status = "never_run"
        elif st.last_status == "error":
            status = "failing"
        else:
            ref = st.last_success_at or st.last_started_at
            if ref.tzinfo is None:
                ref = ref.replace(tzinfo=dt.timezone.utc)
            # Succeeded last time, but too long ago: the timer is not running.
            status = "stale" if (now - ref).total_seconds() > STALE_FACTOR * job.interval_seconds \
                else "ok"
        nxt = None
        if on and st is not None and st.last_started_at is not None:
            nxt = st.last_started_at + dt.timedelta(seconds=job.interval_seconds)
        out.append({
            "name": job.name, "module": spec.key, "description": job.description,
            "interval_seconds": job.interval_seconds, "enabled": on, "status": status,
            "last_started_at": st.last_started_at if st else None,
            "last_finished_at": st.last_finished_at if st else None,
            "last_status": st.last_status if st else None,
            "last_success_at": st.last_success_at if st else None,
            "last_duration_ms": st.last_duration_ms if st else None,
            "last_result": st.last_result if st else None,
            "last_error": st.last_error if st else None,
            "consecutive_errors": st.consecutive_errors if st else 0,
            "next_due_at": nxt,
        })
    return out


def recent_runs(session, name: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    from ..models.jobs import JobRun

    q = select(JobRun).order_by(JobRun.started_at.desc()).limit(limit)
    if name:
        q = q.where(JobRun.name == name)
    return [{
        "name": r.name, "module": r.module, "started_at": r.started_at,
        "finished_at": r.finished_at, "status": r.status, "duration_ms": r.duration_ms,
        "result": r.result, "error": r.error, "node": r.node,
    } for r in session.execute(q).scalars().all()]


def list_jobs(out: Callable[[str], None] = print) -> int:
    from ..db import SessionLocal

    with SessionLocal() as session:
        rows = health(session)
    if not rows:
        out("no module declares a job")
        return 0
    for r in rows:
        last = r["last_started_at"].isoformat(timespec="seconds") if r["last_started_at"] else "never"
        out(f"{r['name']:<40} {r['module']:<16} every {r['interval_seconds']:>6}s  "
            f"{r['status']:<9} last {last}")
    return 0


# ---------------------------------------------------------------------------
# CLI wiring (kept here so cli.py gains two lines, like mfa_admin)
# ---------------------------------------------------------------------------
def add_parsers(sub) -> None:  # noqa: ANN001 - argparse subparsers
    jobs = sub.add_parser("jobs", help="module jobs: run the due ones, list, run one")
    jsub = jobs.add_subparsers(dest="jobs_command", required=True)
    jsub.add_parser("run-due", help="run every enabled module's due jobs (veyrs-jobs.timer)")
    jsub.add_parser("list", help="every declared job with its module, interval and last run")
    one = jsub.add_parser("run", help="run one job now (if due, or always with --force)")
    one.add_argument("name")
    one.add_argument("--force", action="store_true", help="ignore the interval")

    mods = sub.add_parser("modules", help="optional modules: list, switch, reconcile units")
    msub = mods.add_subparsers(dest="modules_command", required=True)
    msub.add_parser("list", help="every module with its switch and effective state")
    ie = msub.add_parser("is-enabled",
                         help="exit 0 if the module is effectively on, 1 if off (ExecCondition=)")
    ie.add_argument("key")
    st = msub.add_parser("set", help="switch a module on or off (dependency checked, audited)")
    st.add_argument("key")
    st.add_argument("state", choices=["on", "off"])
    sy = msub.add_parser("sync-units",
                         help="start the units of enabled modules, stop the others (root)")
    sy.add_argument("--dry-run", action="store_true", help="report, change nothing")


def _modules_cli(args) -> int:  # noqa: ANN001
    from . import module_units

    cmd = args.modules_command
    if cmd == "sync-units":
        return module_units.run_cli(dry_run=args.dry_run)
    if cmd == "is-enabled":
        return module_units.is_enabled_cli(args.key)
    if cmd == "list":
        for m in modules.overview():
            flag = "on " if m["effective"] else ("off*" if m["enabled"] else "off")
            deps = f" needs {','.join(m['depends'])}" if m["depends"] else ""
            print(f"{m['key']:<20} {flag:<4} {m['domain']}{deps}")
        print("(* switched on, but a dependency is off)")
        return 0
    if cmd == "set":
        return set_cli(args.key, args.state == "on")
    return 2


def set_cli(key: str, enabled: bool) -> int:
    from ..db import SessionLocal
    from ..security import platform

    try:
        modules.get(key)
        modules.check_change(key, enabled, modules.load_state_strict())
    except KeyError as exc:
        print(f"!!! {exc.args[0]}")
        return 2
    except modules.DependencyConflict as exc:
        print(f"!!! {exc}")
        return 4
    with SessionLocal() as session:
        before = modules.switch(key)
        modules.set_state(session, {key: enabled}, actor_label="cli")
        record_switch(session, key, before, enabled, actor_label="cli (host)",
                      organization_id=platform.home_organization_id())
        session.commit()
    print(f"{key}: {'on' if enabled else 'off'}")
    return 0


def record_switch(session, key: str, before: bool, after: bool, *, actor_label: str,
                  organization_id=None, actor_id=None, ip_address=None, user_agent=None,
                  correlation_id=None) -> None:
    """The audit row of a module switch (API and CLI write the same one).

    The audit trail is tenant-isolated; an installation-wide change is filed
    under the home organization, whose platform administrators are the only
    people who can make it.
    """
    from ..db import set_tenant
    from . import audit

    if organization_id is not None:
        set_tenant(session, organization_id)
    audit.record(
        session,
        action="platform.module." + ("enabled" if after else "disabled"),
        object_type="module", object_id=key, object_label=modules.get(key).name,
        organization_id=organization_id, actor_id=actor_id, actor_label=actor_label,
        changes={"enabled": {"from": before, "to": after}},
        ip_address=ip_address, user_agent=user_agent, correlation_id=correlation_id,
    )


HANDLERS: dict[str, Callable[[Any], int]] = {}


def _jobs_cli(args) -> int:  # noqa: ANN001
    if args.jobs_command == "run-due":
        return run_due()
    if args.jobs_command == "list":
        return list_jobs()
    if args.jobs_command == "run":
        return run_named(args.name, force=args.force)
    return 2


HANDLERS.update({"jobs": _jobs_cli, "modules": _modules_cli})

