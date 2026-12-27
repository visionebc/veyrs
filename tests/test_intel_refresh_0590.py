"""0.59.0: the NVD history loads by itself and resumes; the console refreshes every feed now.

Owner report: an offline Docker install behind a proxy had failed its first
feed runs. Forcing them by hand worked for CWE, but `sync-nvd` without
`--full` only reaches back 90 days, so findings on older CVEs would never get
CVSS, EPSS or KEV -- and the only way to force anything was a shell on the
host. Pinned here:

* an installation without the NVD history loads it from 2002 on its next NVD
  pull, scheduled or not; an interrupted load continues from its cursor;
* NVD stays due until the history is loaded;
* a feed already running elsewhere is skipped, never run twice at once;
* the console refresh is queued in the database, run by the intelligence
  worker in the fixed order, recorded per feed, resumable and cancellable;
* the API is platform-admin only and audited;
* scripts/sync-intel.sh runs a queued refresh every minute and keeps its
  hourly work hourly.
"""
from __future__ import annotations

import datetime as dt
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import delete, select

from tests.conftest import auth_headers
from veyrs.db import SessionLocal, set_tenant
from veyrs.intel import feeds
from veyrs.models import User
from veyrs.models.audit import AuditLog
from veyrs.models.intelligence import FeedRun
from veyrs.models.web_tls import InstallationSetting
from veyrs.services import intel_refresh, intel_schedule, nvd_backfill

ROOT = Path(__file__).resolve().parents[1]
BASE = "/api/v1/admin/intel-refresh"
UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _clean():
    started = dt.datetime.now(UTC) - dt.timedelta(seconds=1)

    def wipe():
        with SessionLocal() as s:
            s.execute(delete(InstallationSetting).where(InstallationSetting.key.in_(
                [nvd_backfill.SETTINGS_KEY, intel_refresh.SETTINGS_KEY])))
            s.execute(delete(FeedRun).where(FeedRun.feed == "nvd", FeedRun.started_at >= started))
            s.commit()

    wipe()
    yield
    wipe()


class _Resp:
    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload


class _Client:
    def close(self):
        pass


def _fake_nvd(monkeypatch, *, fail_from=None):
    """Empty NVD windows; raises from `fail_from` on while `state["fail"]`."""
    state = {"fail": fail_from is not None, "calls": []}

    def fake_get(client, url, **kwargs):
        start = dt.datetime.fromisoformat(kwargs["params"]["lastModStartDate"])
        state["calls"].append(start)
        if state["fail"] and start >= fail_from:
            raise feeds.FeedError("network down")
        return _Resp({"vulnerabilities": [], "totalResults": 0, "resultsPerPage": 0})

    monkeypatch.setattr(feeds, "_get", fake_get)
    monkeypatch.setattr(feeds, "http_client", lambda: _Client())
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)
    return state


# ---------------------------------------------------------------------------
# the NVD history load
# ---------------------------------------------------------------------------

def test_an_installation_without_the_history_loads_it_from_2002():
    with SessionLocal() as s:
        plan = feeds.nvd_plan(s)
        assert nvd_backfill.public(s)["status"] == "pending"
    assert plan["mode"] == "backfill"
    assert plan["start"] == feeds.EPOCH_START


def test_an_install_that_loaded_the_history_before_0590_is_recognised(monkeypatch):
    monkeypatch.setattr(nvd_backfill, "legacy_corpus", lambda s: nvd_backfill.LEGACY_CORPUS_FLOOR)
    with SessionLocal() as s:
        assert nvd_backfill.state(s) == {"status": "complete", "legacy": True}
        assert feeds.nvd_plan(s)["mode"] == "incremental"


def test_an_interrupted_history_load_continues_where_it_stopped(monkeypatch):
    fail_from = feeds.EPOCH_START + 3 * feeds.MAX_WINDOW
    nvd = _fake_nvd(monkeypatch, fail_from=fail_from)
    with SessionLocal() as s, pytest.raises(feeds.FeedError):
        feeds.sync_nvd(s, correlate=False)
    with SessionLocal() as s:
        st = nvd_backfill.state(s)
    assert st["status"] == "pending"
    assert st["cursor"] == fail_from, "the cursor moves per stored window, not per attempt"

    nvd["fail"], nvd["calls"] = False, []
    with SessionLocal() as s:
        out = feeds.sync_nvd(s, correlate=False)
    assert nvd["calls"][0] == fail_from, "resumed from the cursor, not from 2002"
    assert out["mode"] == "backfill"
    with SessionLocal() as s:
        assert nvd_backfill.state(s)["status"] == "complete"
        plan = feeds.nvd_plan(s)
    assert plan["mode"] == "incremental"
    assert plan["start"] >= dt.datetime.fromisoformat(out["window_end"]) - dt.timedelta(seconds=1)


def test_full_starts_the_history_load_again_from_2002(monkeypatch):
    nvd = _fake_nvd(monkeypatch)
    with SessionLocal() as s:
        nvd_backfill.save(s, status="complete")
        s.commit()
        feeds.sync_nvd(s, full=True, correlate=False)
    assert nvd["calls"][0] == feeds.EPOCH_START
    with SessionLocal() as s:
        assert nvd_backfill.state(s)["status"] == "complete"


def test_nvd_stays_due_until_the_history_is_loaded(org_a, monkeypatch):
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        s.add(FeedRun(feed="nvd", status="succeeded", started_at=now, finished_at=now,
                      watermark=now.isoformat()))
        s.commit()
        nvd = next(d for d in intel_schedule.due_feeds(s) if d["feed"] == "nvd")
        assert nvd["due"], nvd
        assert "history not loaded" in nvd["reason"]
        nvd_backfill.save(s, status="complete")
        s.commit()
        nvd = next(d for d in intel_schedule.due_feeds(s) if d["feed"] == "nvd")
    assert not nvd["due"], "once loaded, the interval decides again"


def test_a_feed_already_running_elsewhere_is_skipped_not_doubled(monkeypatch, capsys):
    monkeypatch.setattr(feeds, "sync_kev", lambda *a, **k: pytest.fail("ran while locked"))
    with feeds.feed_lock("kev") as mine:
        assert mine
        assert feeds.run_cli("sync-kev") == 0
    assert "already running in another process" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# the console refresh
# ---------------------------------------------------------------------------

def _fake_feeds(monkeypatch, *, fail=()):
    ran: list[tuple[str, dict]] = []

    def make(feed):
        def run(session, **kwargs):
            ran.append((feed, kwargs))
            if feed in fail:
                raise RuntimeError(f"{feed} broke")
            return {"seen": 3, "created": 1, "updated": 2}
        return run

    for feed in intel_refresh.STEPS:
        monkeypatch.setattr(feeds, f"sync_{feed}", make(feed))
    return ran


def _value():
    with SessionLocal() as s:
        return intel_refresh._value(s)


def test_a_queued_refresh_runs_every_feed_in_order_and_one_failure_stops_none(monkeypatch):
    ran = _fake_feeds(monkeypatch, fail=("epss",))
    with SessionLocal() as s:
        intel_refresh.request(s, full_nvd=True, actor_label="tester")
        s.commit()
    assert intel_refresh.run_requested(out=lambda m: None) == 1
    assert [f for f, _ in ran] == ["cwe", "nvd", "epss", "kev"]
    assert dict(ran)["nvd"]["full"] is True
    v = _value()
    assert v["status"] == "failed"
    assert {f: v["steps"][f]["status"] for f in intel_refresh.STEPS} == {
        "cwe": "ok", "nvd": "ok", "epss": "failed", "kev": "ok"}
    assert "epss broke" in v["steps"]["epss"]["error"]
    assert "seen=3" in v["steps"]["kev"]["summary"]
    ran.clear()
    assert intel_refresh.run_requested(out=lambda m: None) == 0
    assert ran == [], "a finished refresh is not run again"


def test_an_interrupted_refresh_resumes_its_unfinished_feeds(monkeypatch):
    ran = _fake_feeds(monkeypatch)
    with SessionLocal() as s:
        intel_refresh._store(s, {
            "status": "running", "full_nvd": True,
            "steps": {"cwe": {"status": "ok"}, "nvd": {"status": "running", "attempts": 1},
                      "epss": {"status": "pending"}, "kev": {"status": "pending"}}})
        s.commit()
        assert intel_refresh.overview(s)["request"]["status"] == "interrupted"
    assert intel_refresh.run_requested(out=lambda m: None) == 0
    assert [f for f, _ in ran] == ["nvd", "epss", "kev"]
    assert dict(ran)["nvd"]["full"] is False, "a resumed NVD continues its cursor"
    assert _value()["status"] == "done"


def test_a_feed_that_keeps_dying_is_given_up(monkeypatch):
    ran = _fake_feeds(monkeypatch)
    with SessionLocal() as s:
        intel_refresh._store(s, {
            "status": "running",
            "steps": {"cwe": {"status": "ok"},
                      "nvd": {"status": "running", "attempts": intel_refresh.MAX_ATTEMPTS},
                      "epss": {"status": "pending"}, "kev": {"status": "pending"}}})
        s.commit()
    intel_refresh.run_requested(out=lambda m: None)
    assert [f for f, _ in ran] == ["epss", "kev"]
    assert "given up" in _value()["steps"]["nvd"]["error"]


def test_one_refresh_at_a_time_and_a_queued_one_can_be_cancelled(monkeypatch):
    ran = _fake_feeds(monkeypatch)
    with SessionLocal() as s:
        intel_refresh.request(s, actor_label="tester")
        s.commit()
        with pytest.raises(intel_refresh.RefreshError):
            intel_refresh.request(s, actor_label="tester")
        intel_refresh.cancel(s, actor_label="tester")
        s.commit()
        with pytest.raises(intel_refresh.RefreshError):
            intel_refresh.cancel(s, actor_label="tester")
    assert intel_refresh.run_requested(out=lambda m: None) == 0
    assert ran == []
    assert _value()["status"] == "cancelled"


def test_the_hourly_gate(monkeypatch):
    now = dt.datetime.now(UTC)
    monkeypatch.setattr(intel_refresh, "_last_tick", lambda s: None)
    assert intel_refresh.hourly_due(now=now)
    monkeypatch.setattr(intel_refresh, "_last_tick", lambda s: now - dt.timedelta(minutes=10))
    assert not intel_refresh.hourly_due(now=now)
    monkeypatch.setattr(intel_refresh, "_last_tick",
                        lambda s: now - dt.timedelta(minutes=intel_refresh.HOURLY_MINUTES))
    assert intel_refresh.hourly_due(now=now)


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

def _platform_admin(client, org):
    org_id, slug, email = org
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.execute(select(User).where(User.email == email)).scalar_one().is_superuser = True
        s.commit()
    return auth_headers(client, email, slug)


def test_the_api_is_platform_admin_only_and_audited(client, org_a):
    org_id, slug, email = org_a
    org_admin = auth_headers(client, email, slug)
    assert client.get(BASE, headers=org_admin).status_code == 403
    assert client.post(BASE, headers=org_admin, json={}).status_code == 403
    assert client.delete(BASE, headers=org_admin).status_code == 403

    h = _platform_admin(client, org_a)
    body = client.get(BASE, headers=h).json()
    assert body["steps"] == ["cwe", "nvd", "epss", "kev"]
    assert body["nvd_history"]["status"] == "pending"
    assert body["request"] is None

    r = client.post(BASE, headers=h, json={"full_nvd": True})
    assert r.status_code == 202, r.text
    assert r.json()["request"]["status"] == "queued"
    assert r.json()["request"]["full_nvd"] is True
    assert client.post(BASE, headers=h, json={}).status_code == 409
    r = client.delete(BASE, headers=h)
    assert r.status_code == 200 and r.json()["request"]["status"] == "cancelled"
    assert client.delete(BASE, headers=h).status_code == 409

    with SessionLocal() as s:
        set_tenant(s, org_id)
        actions = s.execute(select(AuditLog.action).where(
            AuditLog.organization_id == org_id,
            AuditLog.action.like("intel.refresh_%"))).scalars().all()
    assert sorted(actions) == ["intel.refresh_cancelled", "intel.refresh_requested"]


# ---------------------------------------------------------------------------
# the worker: scripts/sync-intel.sh, the host timer, the intel container
# ---------------------------------------------------------------------------

STUB = r"""#!/usr/bin/env bash
shift 2
cmd="$1"; shift || true
case "$cmd" in
    intel-refresh)
        case "$1" in
            run-requested) echo "refresh" >> "${STUB_LOG}" ;;
            hourly-due) exit "${STUB_HOURLY:-0}" ;;
        esac ;;
    intel-due)
        [ "${1:-}" = "--quiet" ] && echo "kev" ;;
    sync-*) echo "${cmd#sync-}" >> "${STUB_LOG}" ;;
    run-sla) echo "run-sla" >> "${STUB_LOG}" ;;
esac
exit 0
"""


def _script(tmp_path: Path, *args: str, hourly: str) -> list[str]:
    (tmp_path / "scripts").mkdir()
    (tmp_path / "backend").mkdir()
    (tmp_path / "venv" / "bin").mkdir(parents=True)
    shutil.copy2(ROOT / "scripts" / "sync-intel.sh", tmp_path / "scripts" / "sync-intel.sh")
    py = tmp_path / "venv" / "bin" / "python"
    py.write_text(STUB)
    py.chmod(py.stat().st_mode | stat.S_IXUSR)
    log = tmp_path / "calls.log"
    p = subprocess.run(["bash", str(tmp_path / "scripts" / "sync-intel.sh"), *args],
                       env=dict(os.environ, STUB_LOG=str(log), STUB_HOURLY=hourly),
                       capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stdout + p.stderr
    return log.read_text().split() if log.exists() else []


def test_every_minute_the_tick_runs_a_queued_refresh_and_nothing_else(tmp_path):
    assert _script(tmp_path, hourly="1") == ["refresh"]


def test_on_the_hour_the_tick_also_does_its_hourly_work(tmp_path):
    assert _script(tmp_path, hourly="0") == ["refresh", "kev", "run-sla"]


def test_full_run_by_hand_skips_the_gate(tmp_path):
    calls = _script(tmp_path, "--full-run", hourly="1")
    assert "refresh" not in calls
    assert calls[:4] == ["cwe", "nvd", "epss", "kev"]


def test_the_worker_wakes_every_minute_on_host_and_docker():
    timer = (ROOT / "integrations/systemd/veyrs-intel-sync.timer").read_text()
    assert "OnCalendar=minutely" in timer
    compose = (ROOT / "docker/compose.yaml").read_text()
    assert "\"/opt/veyrs/docker/tick.sh\", \"intel\", \"60\"" in compose


def test_the_console_offers_the_refresh_where_the_feeds_are_listed():
    app = (ROOT / "frontend/console/app.js").read_text()
    assert "async function intelRefreshPanel(el)" in app
    assert "\"/admin/intel-refresh\"" in app
    assert "g.key === \"intelligence\"" in app, "the panel lives in the Threat intelligence feeds card"
    assert "feed buttons on the other tabs" not in app, "that help text pointed at buttons that never existed"
