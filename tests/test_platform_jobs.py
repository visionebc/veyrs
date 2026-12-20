"""The module jobs runner (`veyrs jobs run-due | list | run`).

Due logic, the advisory lock, error isolation, disabled modules never run,
every run recorded, retention of the history. Jobs are test-only functions in
this file, attached to test-only modules in the registry.
"""
from __future__ import annotations

import datetime as dt
import sys
import types

import pytest
from sqlalchemy import delete, select, text

from tests._module_helpers import fake_registry, restore_module_state, switch
from veyrs import cli, modules
from veyrs.db import SessionLocal, engine
from veyrs.models import JobRun, JobRunState
from veyrs.services import jobs, retention

CALLS: list[str] = []


def job_ok() -> str:
    CALLS.append("ok")
    return "did the thing"


def job_boom() -> str:
    CALLS.append("boom")
    raise RuntimeError("kaputt " + "x" * (jobs.TRUNCATE + 100))


def job_off() -> str:
    CALLS.append("off")
    return "must never run"


ON = modules.ModuleSpec("zz_jobs_on", "Jobs on", "Testing", "x", jobs=(
    modules.JobSpec("zz-boom", "zz_test_jobs:job_boom", 60),
    modules.JobSpec("zz-ok", "zz_test_jobs:job_ok", 300, "a test job"),
))
OFF = modules.ModuleSpec("zz_jobs_off", "Jobs off", "Testing", "x", jobs=(
    modules.JobSpec("zz-off", "zz_test_jobs:job_off", 60),
))


def _clean() -> None:
    with SessionLocal() as s:
        s.execute(delete(JobRun).where(JobRun.name.like("zz-%")))
        s.execute(delete(JobRunState).where(JobRunState.name.like("zz-%")))
        s.commit()


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    # The job functions live in a module of their own name: pytest may import
    # this file under a different module name than a dotted path resolves to.
    mod = types.ModuleType("zz_test_jobs")
    mod.job_ok, mod.job_boom, mod.job_off = job_ok, job_boom, job_off
    monkeypatch.setitem(sys.modules, "zz_test_jobs", mod)
    CALLS.clear()
    _clean()
    with restore_module_state():
        fake_registry(monkeypatch, ON, OFF)
        switch(zz_jobs_on=True)
        yield
    _clean()


def _runs(name: str) -> list[JobRun]:
    with SessionLocal() as s:
        return s.execute(select(JobRun).where(JobRun.name == name)
                         .order_by(JobRun.started_at)).scalars().all()


def _state(name: str) -> JobRunState | None:
    with SessionLocal() as s:
        return s.get(JobRunState, name)


def test_due_is_measured_from_the_last_attempt():
    job = modules.JobSpec("zz-x", "m:f", 300)
    now = dt.datetime(2026, 1, 1, 12, 0, tzinfo=dt.timezone.utc)
    assert jobs.is_due(job, None, now)
    st = types.SimpleNamespace(last_started_at=now - dt.timedelta(seconds=299))
    assert not jobs.is_due(job, st, now)
    st.last_started_at = now - dt.timedelta(seconds=300)
    assert jobs.is_due(job, st, now)


def test_run_due_runs_enabled_jobs_isolates_errors_and_skips_disabled_modules():
    out: list[str] = []
    assert jobs.run_due(out=out.append) == 1             # one job failed
    assert sorted(CALLS) == ["boom", "ok"]               # the failure did not stop zz-ok
    assert "off" not in CALLS and not _runs("zz-off")    # disabled module: not run, not recorded
    ok, boom = _runs("zz-ok"), _runs("zz-boom")
    assert [r.status for r in ok] == ["ok"] and ok[0].result == "did the thing"
    assert [r.status for r in boom] == ["error"]
    assert boom[0].error.startswith("RuntimeError: kaputt") and len(boom[0].error) <= jobs.TRUNCATE
    assert ok[0].duration_ms is not None and ok[0].node
    st = _state("zz-boom")
    assert st.last_status == "error" and st.consecutive_errors == 1 and st.last_success_at is None
    assert _state("zz-ok").last_success_at is not None
    # Nothing is due a moment later: no second run, exit 0.
    CALLS.clear()
    assert jobs.run_due(out=out.append) == 0
    assert CALLS == [] and len(_runs("zz-ok")) == 1


def test_a_job_whose_lock_is_held_elsewhere_is_skipped_not_run():
    with engine.connect() as other:
        other.execute(text("SELECT pg_advisory_lock(hashtext('veyrs-job:zz-ok'))"))
        other.commit()
        try:
            assert jobs.run_job(ON, ON.jobs[1]) == "skipped"
        finally:
            other.execute(text("SELECT pg_advisory_unlock(hashtext('veyrs-job:zz-ok'))"))
            other.commit()
    assert CALLS == []
    assert [r.status for r in _runs("zz-ok")] == ["skipped"]
    assert _state("zz-ok") is None          # the node holding the lock records the outcome
    assert jobs.run_job(ON, ON.jobs[1]) == "ok"   # the lock was released


def test_run_named_force_disabled_and_unknown(capsys):
    assert cli.main(["jobs", "run", "zz-ok"]) == 0 and CALLS == ["ok"]
    assert cli.main(["jobs", "run", "zz-ok"]) == 0 and CALLS == ["ok"]   # not due
    assert "not due" in capsys.readouterr().out
    assert cli.main(["jobs", "run", "zz-ok", "--force"]) == 0 and CALLS == ["ok", "ok"]
    assert cli.main(["jobs", "run", "zz-off", "--force"]) == 3 and "off" not in CALLS
    assert cli.main(["jobs", "run", "zz-nope"]) == 2


def test_list_and_health(capsys):
    assert cli.main(["jobs", "list"]) == 0
    out = capsys.readouterr().out
    assert "zz-ok" in out and "never_run" in out and "disabled" in out
    jobs.run_due(out=lambda _: None)
    with SessionLocal() as s:
        h = {j["name"]: j for j in jobs.health(s)}
        assert h["zz-ok"]["status"] == "ok" and h["zz-ok"]["next_due_at"] is not None
        assert h["zz-boom"]["status"] == "failing"
        assert h["zz-off"]["status"] == "disabled"
        later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=300 * 4)
        assert {j["name"]: j for j in jobs.health(s, later)}["zz-ok"]["status"] == "stale"


def test_the_history_is_pruned_by_its_own_retention(monkeypatch):
    from veyrs.config import settings

    old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)
    with SessionLocal() as s:
        s.add(JobRun(name="zz-old", module="zz_jobs_on", started_at=old, finished_at=old,
                     status="ok"))
        s.add(JobRun(name="zz-new", module="zz_jobs_on", status="ok",
                     finished_at=dt.datetime.now(dt.timezone.utc)))
        s.commit()
    monkeypatch.setattr(settings, "retention_job_runs_days", 14)
    retention.prune(apply=True, tables=["job_runs"])
    assert not _runs("zz-old") and _runs("zz-new")


def test_job_tables_are_installation_wide():
    from veyrs.models import GLOBAL_TABLES

    assert {"job_runs", "job_state"} <= GLOBAL_TABLES
    with engine.connect() as c:
        forced = c.execute(text("SELECT relforcerowsecurity FROM pg_class WHERE relname='job_runs'"))
        assert forced.scalar_one() is False
