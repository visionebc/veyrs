"""Administration > Diagnostics (0.50.0): what runs, what should, what to do.

The judge is deterministic, so every rule is tested with a fabricated node
report: a primary missing a singleton, a failover node running the scan agent,
a timer that fires while its job fails, a node that stopped reporting, two
primaries, no primary. Plus the collector's parsers, the platform-admin API,
and a guard that every unit VEYRS ships is known to the judge.
"""
from __future__ import annotations

import datetime as dt
import os
import stat
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy import delete, select

from tests.conftest import auth_headers
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import GLOBAL_TABLES, DiagnosticNode, User
from veyrs.models.audit import AuditLog
from veyrs.services import diagnostics as diag

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_800_000_000.0
ALL_ON: dict[str, bool] = {}  # judged against defaults, then overridden per test


def _running(**kw):
    return {"load": "loaded", "active": "active", "sub": "running", "enabled": "enabled",
            "result": "success", "restarts": 0, "exit_status": 0, "exited_at": None,
            "active_since": NOW - 86400, "last_trigger": None, "triggers": None, **kw}


def _timer(**kw):
    return _running(**{"sub": "waiting", "last_trigger": NOW - 30, **kw})


def _stopped(**kw):
    return _running(**{"active": "inactive", "sub": "dead", "enabled": "disabled", **kw})


def _healthy_primary_units(state):
    units = {}
    for rule in diag.rules_for(state):
        want = diag.expectation(rule, "primary", state)
        if want != "run":
            continue
        units[rule.unit] = _timer() if rule.unit.endswith(".timer") else _running()
        if rule.unit.endswith(".timer"):
            units[rule.unit[:-6] + ".service"] = _stopped(enabled="static")
    return units


def _ids(checks, severity=None):
    return {c.id for c in checks if severity is None or c.severity == severity}


# ---------------------------------------------------------------- parsers ---
def test_systemctl_show_blocks_and_both_timestamp_forms_parse():
    out = ("Id=veyrs-api.service\nActiveState=active\nNRestarts=2\n\n"
           "Id=veyrs-intel-sync.timer\nLastTriggerUSec=Sun 2026-11-29 17:05:41 UTC\n")
    parsed = diag.parse_show(out)
    assert parsed["veyrs-api.service"]["NRestarts"] == "2"
    assert diag.parse_time(parsed["veyrs-intel-sync.timer"]["LastTriggerUSec"]) == \
        dt.datetime(2026, 11, 29, 17, 5, 41, tzinfo=dt.timezone.utc).timestamp()
    assert diag.parse_time("@1795971949") == 1795971949.0
    assert diag.parse_time("n/a") is None and diag.parse_time("") is None


def test_unit_states_reads_a_fake_systemctl(tmp_path, monkeypatch):
    fake = tmp_path / "systemctl"
    fake.write_text("#!/bin/sh\ncat <<'EOF'\nId=veyrs-api.service\nLoadState=loaded\n"
                    "ActiveState=failed\nResult=exit-code\nExecMainStatus=3\n\n"
                    "Id=veyrs-nope.service\nLoadState=not-found\nActiveState=inactive\nEOF\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("VEYRS_SYSTEMCTL", str(fake))
    st = diag.unit_states(["veyrs-api.service", "veyrs-nope.service"])
    assert st["veyrs-api.service"]["active"] == "failed"
    assert st["veyrs-api.service"]["exit_status"] == 3
    assert st["veyrs-nope.service"]["load"] == "not-found"


def test_git_commit_is_read_from_the_files_loose_packed_and_worktree(tmp_path):
    sha1, sha2 = "a" * 40, "b" * 40
    repo = tmp_path / "repo"
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (repo / ".git" / "refs" / "heads" / "main").write_text(sha1 + "\n")
    assert diag.git_commit(repo) == sha1
    (repo / ".git" / "refs" / "heads" / "main").unlink()
    (repo / ".git" / "packed-refs").write_text(f"# pack-refs\n{sha2} refs/heads/main\n")
    assert diag.git_commit(repo) == sha2
    wt = tmp_path / "wt"
    gitdir = repo / ".git" / "worktrees" / "wt"
    gitdir.mkdir(parents=True)
    (gitdir / "HEAD").write_text("ref: refs/heads/main\n")
    (gitdir / "commondir").write_text("../..\n")
    wt.mkdir()
    (wt / ".git").write_text(f"gitdir: {gitdir}\n")
    assert diag.git_commit(wt) == sha2


def test_an_unreadable_ref_is_unknown_never_the_stale_packed_one(tmp_path, monkeypatch):
    """a1, 2026-11-29: refs/heads/release was 0700, packed-refs held an old sha."""
    repo = tmp_path / "repo"
    loose = repo / ".git" / "refs" / "heads" / "release" / "0.27.0"
    loose.parent.mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/release/0.27.0\n")
    loose.write_text("a" * 40 + "\n")
    (repo / ".git" / "packed-refs").write_text(f"{'0' * 40} refs/heads/release/0.27.0\n")
    real = Path.read_text

    def denied(self, *a, **kw):
        if self == loose:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *a, **kw)

    monkeypatch.setattr(Path, "read_text", denied)
    assert diag.git_commit(repo) == ""


def test_an_unknown_commit_is_not_a_difference_but_is_reported():
    a1 = _row("a1", "primary", commit="", commit_unreadable=True)
    a2 = _row("a2", "secondary")
    checks, _ = diag.judge_nodes([a1, a2], NOW, ALL_ON)
    assert "nodes.version_mismatch" not in _ids(checks)
    assert "host.commit.a1" in _ids(checks, "warn")
    a2.version = "0.0.1"
    checks, _ = diag.judge_nodes([a1, a2], NOW, ALL_ON)
    assert "nodes.version_mismatch" in _ids(checks, "fail")


def test_console_drift_names_the_files_that_differ(tmp_path):
    root = tmp_path / "co"
    (root / "frontend" / "console").mkdir(parents=True)
    docroot = tmp_path / "www"
    docroot.mkdir()
    for name in diag.CONSOLE_FILES:
        (root / "frontend" / "console" / name).write_text(name)
        (docroot / name).write_text(name)
    assert diag.console_drift(str(docroot), root)["state"] == "same"
    (docroot / "app.js").write_text("old")
    assert diag.console_drift(str(docroot), root)["differs"] == ["app.js"]
    assert diag.console_drift(str(tmp_path / "missing"), root)["state"] == "absent"
    assert diag.console_drift("", root)["state"] == "skipped"


# ---------------------------------------------------------------- units -----
def test_a_healthy_primary_has_no_unit_problem():
    units = _healthy_primary_units(ALL_ON)
    checks, table = diag.judge_units("a1", "primary", units, ALL_ON, NOW)
    assert [c for c in checks if c.severity != "ok"] == []
    assert {r["unit"] for r in table} >= {"veyrs-api.service", "veyrs-intel-sync.timer"}


def test_a_primary_missing_a_singleton_fails_and_says_how_to_start_it():
    units = _healthy_primary_units(ALL_ON)
    units["veyrs-intel-sync.timer"] = _stopped()
    checks, _ = diag.judge_units("a1", "primary", units, ALL_ON, NOW)
    bad = [c for c in checks if c.id == "unit.stopped.veyrs-intel-sync.timer"]
    assert bad and bad[0].severity == "fail"
    assert "systemctl enable --now {unit}" in bad[0].action


def test_the_scan_agent_on_a_secondary_is_a_failure_not_a_backup():
    units = {"veyrs-api.service": _running(), "veyrs-agent.service": _running()}
    checks, _ = diag.judge_units("a2", "secondary", units, ALL_ON, NOW)
    agent = [c for c in checks if c.id == "unit.conflict.veyrs-agent.service"]
    assert agent and agent[0].severity == "fail"
    # The singletons a secondary keeps disabled are not reported missing.
    assert not any(c.id.startswith("unit.stopped.") for c in checks)


def test_a_timer_that_fires_while_its_job_fails_is_caught():
    units = _healthy_primary_units(ALL_ON)
    units["veyrs-intel-sync.service"] = _stopped(enabled="static", active="failed",
                                                 result="exit-code", exit_status=1)
    checks, _ = diag.judge_units("a1", "primary", units, ALL_ON, NOW)
    assert "unit.job_fails.veyrs-intel-sync.timer" in _ids(checks, "fail")


def test_a_timer_that_stopped_firing_is_caught():
    units = _healthy_primary_units(ALL_ON)
    units["veyrs-jobs.timer"] = _timer(last_trigger=NOW - 3600)
    checks, _ = diag.judge_units("a1", "primary", units, ALL_ON, NOW)
    assert "unit.silent.veyrs-jobs.timer" in _ids(checks, "fail")


def test_a_worker_of_a_module_that_is_off_should_be_stopped():
    state = {"events": False}
    rule = next(r for r in diag.rules_for(state) if r.unit == "veyrs-ingest-worker.service")
    assert diag.expectation(rule, "primary", state) == "stop"
    units = _healthy_primary_units(state)
    units["veyrs-ingest-worker.service"] = _running()
    checks, _ = diag.judge_units("a1", "primary", units, state, NOW)
    assert "unit.conflict.veyrs-ingest-worker.service" in _ids(checks)


def test_a_restart_loop_is_a_warning():
    units = _healthy_primary_units(ALL_ON)
    units["veyrs-api.service"] = _running(restarts=7)
    checks, _ = diag.judge_units("a1", "primary", units, ALL_ON, NOW)
    assert "unit.restarts.veyrs-api.service" in _ids(checks, "warn")


# ---------------------------------------------------------------- nodes -----
def _row(node, role, age=10, version="0.50.0", commit="c" * 40, units=None, **rep):
    return SimpleNamespace(node=node, role=role, version=version, commit=commit,
                           collected_at=dt.datetime.fromtimestamp(NOW - age, dt.timezone.utc),
                           report={"systemd": True, "units": units or {}, "host": {}, **rep})


def test_a_node_that_stopped_reporting_fails_and_a_retired_one_is_a_note():
    checks, nodes = diag.judge_nodes([_row("a1", "primary", units=_healthy_primary_units(ALL_ON)),
                                      _row("a2", "secondary", age=900),
                                      _row("old", "secondary", age=30 * 86400)], NOW, ALL_ON)
    sev = {c.id: c.severity for c in checks}
    assert sev["nodes.stale.a2"] == "fail"
    assert sev["nodes.stale.old"] == "info"
    assert [n["fresh"] for n in nodes] == [True, False, False]


def test_no_primary_tells_how_to_promote_the_secondary():
    checks, _ = diag.judge_nodes([_row("a1", "primary", age=900), _row("a2", "secondary")],
                                 NOW, ALL_ON)
    np = next(c for c in checks if c.id == "nodes.no_primary")
    assert np.severity == "fail" and np.values["first"] == "a2"
    assert "VEYRS_NODE_ROLE=primary" in np.action


def test_two_primaries_and_different_code_are_failures():
    checks, _ = diag.judge_nodes([_row("a1", "primary"), _row("a2", "primary", commit="d" * 40)],
                                 NOW, ALL_ON)
    assert {"nodes.two_primaries", "nodes.version_mismatch"} <= _ids(checks, "fail")


def test_host_rules_disk_clock_redis_and_console():
    rep = {"host": {"disks": [{"path": "/", "total": 100, "free": 4, "used_pct": 96.0}],
                    "mem_total": 100, "mem_available": 50, "load": [0.1, 0.1, 0.1], "cpus": 4},
           "clock_skew": 45.0, "redis": "error: ConnectionError",
           "console": {"state": "differs", "differs": ["app.js"], "docroot": "/var/www/x"}}
    sev = {c.id: c.severity for c in diag.judge_host("a1", rep)}
    assert sev["host.disk.a1./"] == "fail"
    assert sev["host.clock.a1"] == "fail"
    assert sev["host.redis.a1"] == "fail"
    assert sev["host.console.a1"] == "warn"


def test_every_check_renders_in_every_language_without_losing_a_placeholder():
    checks, _ = diag.judge_nodes([_row("a1", "primary", age=900), _row("a2", "secondary")],
                                 NOW, ALL_ON)
    for lang in ("en", "de", "es", "fr", "it"):
        for c in checks:
            out = c.render(lang)
            assert "{" not in out["title"] + out["detail"] + out["action"], (lang, c.id, out)


# ---------------------------------------------------------------- guard -----
def test_every_unit_veyrs_ships_is_known_to_diagnostics():
    """A new unit must get a rule (or be the job of a ruled timer/path)."""
    shipped = {p.name for p in (ROOT / "infrastructure" / "systemd").glob("veyrs-*")}
    ruled = {r.unit for r in diag.rules_for({})}
    for name in sorted(shipped):
        stem, kind = name.rsplit(".", 1)
        if name in ruled:
            continue
        if kind == "service" and ({f"{stem}.timer", f"{stem}.path"} & ruled):
            continue
        raise AssertionError(f"{name} is shipped but Diagnostics has no rule for it")


def test_the_collector_unit_runs_unprivileged_and_sandboxed():
    unit = (ROOT / "infrastructure" / "systemd" / "veyrs-diagnose.service").read_text()
    assert "User=veyrs" in unit and "NoNewPrivileges=yes" in unit
    assert "ProtectSystem=strict" in unit and "diagnose collect" in unit
    assert "diagnostic_nodes" in GLOBAL_TABLES


# ---------------------------------------------------------------- API -------
def _platform_admin(client, org):
    org_id, slug, email = org
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.execute(select(User).where(User.email == email)).scalar_one().is_superuser = True
        s.commit()
    return auth_headers(client, email, slug)


def test_the_api_is_platform_admin_only(client, org_a):
    _, slug, email = org_a
    org_admin = auth_headers(client, email, slug)
    assert client.get("/api/v1/system/diagnostics").status_code == 401
    assert client.get("/api/v1/system/diagnostics", headers=org_admin).status_code == 403
    assert client.delete("/api/v1/system/diagnostics/nodes/x", headers=org_admin).status_code == 403


def test_a_collected_report_is_judged_and_a_retired_node_can_be_forgotten(client, org_a):
    h = _platform_admin(client, org_a)
    live, gone = f"diag-live-{uuid.uuid4().hex[:6]}", f"diag-gone-{uuid.uuid4().hex[:6]}"
    with SessionLocal() as s:
        report = diag.collect(s)
        report["node"] = live
        diag.store(s, report)
        s.add(DiagnosticNode(node=gone, role="secondary", version="0.1.0", commit="",
                             collected_at=dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2),
                             report={"systemd": False}))
        s.commit()
    try:
        r = client.get("/api/v1/system/diagnostics", headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        assert set(body["counts"]) == {"fail", "warn", "info", "ok"}
        names = {n["node"]: n for n in body["nodes"]}
        assert names[live]["fresh"] is True and names[gone]["fresh"] is False
        assert any(c["id"] == f"nodes.stale.{gone}" and c["severity"] == "fail"
                   for c in body["checks"])
        assert any(c["area"] == "database" for c in body["checks"])
        # every check carries a title in plain text, no template left
        assert all("{" not in c["title"] for c in body["checks"])
        assert client.delete(f"/api/v1/system/diagnostics/nodes/{gone}", headers=h).status_code == 204
        assert client.delete(f"/api/v1/system/diagnostics/nodes/{gone}", headers=h).status_code == 404
        with SessionLocal() as s:
            assert s.get(DiagnosticNode, gone) is None
            org_id = org_a[0]
            set_tenant(s, org_id)
            assert s.execute(select(AuditLog).where(
                AuditLog.action == "diagnostics.forget_node",
                AuditLog.object_label == gone)).scalars().first() is not None
    finally:
        with SessionLocal() as s:
            s.execute(delete(DiagnosticNode).where(DiagnosticNode.node.in_((live, gone))))
            s.commit()
