"""Refresh every intelligence feed now, asked for in the console (0.59.0).

Settings -> Network access -> Threat intelligence feeds has a button that
queues a refresh of the four authoritative feeds in their fixed order (CWE,
NVD, EPSS, KEV -- see scripts/sync-intel.sh for why that order). Before it,
forcing a refresh meant a shell on the host: `veyrs-docker cli sync-nvd`.

Who runs it, and why not the API or the jobs runner:

* The request is a row, ``installation_settings["intel_refresh"]``, so any app
  node can take it and the node that runs the feeds sees it.
* It is executed by **the intelligence worker** (`scripts/sync-intel.sh`: the
  host timer `veyrs-intel-sync`, the `intel` container), the one process built
  for runs of hours: EPSS takes over an hour on a production database and the
  first NVD history load longer. The module jobs runner is a 15-minute oneshot
  on host installs and runs its jobs one after another -- a refresh there would
  be killed on the host and would stall every module job on Docker.
* So the worker wakes **every minute** (0.59.0; it was hourly): it first runs a
  queued refresh, then does its hourly work only when ``hourly_due`` says the
  last tick started at least ``HOURLY_MINUTES`` ago. The cadence of the feeds
  themselves still comes from Threat intel feeds -> Schedule.

Resumable: every step is recorded as it starts and ends. A worker that dies
mid-refresh resumes the unfinished steps on its next minute (``attempts`` caps
a step that keeps dying); NVD additionally resumes its history load from its
own cursor (services/nvd_backfill). A feed already running elsewhere (the
scheduled tick, a hand run) is not started twice: the step reads ``skipped``.
"""
from __future__ import annotations

import datetime as dt
from contextlib import contextmanager
from typing import Any, Callable, Iterator

from sqlalchemy import select, text

from . import nvd_backfill

SETTINGS_KEY = "intel_refresh"
STEPS = ("cwe", "nvd", "epss", "kev")
LOCK = "veyrs-intel-refresh"
#: The hourly part of the tick (due feeds, intel sources, SLA, maintenance)
#: runs when the last tick started at least this long ago.
HOURLY_MINUTES = 55
#: A step interrupted this many times is given up (logged as failed).
MAX_ATTEMPTS = 3
#: A queued request nobody picked up after this long is flagged in the console.
UNCLAIMED_MINUTES = 3


class RefreshError(RuntimeError):
    """The request cannot be taken (409)."""


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _parse(value: Any) -> dt.datetime | None:
    if not value:
        return None
    try:
        moment = dt.datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=dt.timezone.utc)


def _row(session):
    from ..models.web_tls import InstallationSetting

    return session.get(InstallationSetting, SETTINGS_KEY)


def _value(session) -> dict[str, Any]:
    row = _row(session)
    return dict(row.value or {}) if row is not None else {}


def _store(session, value: dict[str, Any], actor_label: str | None = None) -> None:
    from ..models.web_tls import InstallationSetting

    row = _row(session)
    if row is None:
        row = InstallationSetting(key=SETTINGS_KEY, value={})
        session.add(row)
    row.value = value
    row.updated_at = _now()
    if actor_label:
        row.updated_by_label = actor_label[:255]


def _update(mutate: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    from ..db import SessionLocal

    with SessionLocal() as session:
        value = _value(session)
        mutate(value)
        _store(session, value)
        session.commit()
        return value


@contextmanager
def _advisory(name: str) -> Iterator[bool]:
    from ..db import engine

    with engine.connect() as conn:
        got = bool(conn.execute(text("SELECT pg_try_advisory_lock(hashtext(:n))"),
                                {"n": name}).scalar())
        conn.commit()
        try:
            yield got
        finally:
            if got:
                conn.execute(text("SELECT pg_advisory_unlock(hashtext(:n))"), {"n": name})
                conn.commit()


def runner_active() -> bool:
    """True while some process is executing a refresh (it holds ``LOCK``)."""
    with _advisory(LOCK) as free:
        return not free


# --------------------------------------------------------------------------
# what the console reads
# --------------------------------------------------------------------------


def _feed_runs(session) -> dict[str, Any]:
    from ..models.intelligence import FeedRun

    out: dict[str, Any] = {}
    for feed in STEPS:
        last = session.execute(
            select(FeedRun).where(FeedRun.feed == feed)
            .order_by(FeedRun.started_at.desc()).limit(1)
        ).scalars().first()
        ok = session.execute(
            select(FeedRun.finished_at).where(FeedRun.feed == feed,
                                              FeedRun.status == "succeeded")
            .order_by(FeedRun.started_at.desc()).limit(1)
        ).scalars().first()
        out[feed] = {
            "last_status": last.status if last else None,
            "last_started_at": last.started_at if last else None,
            "last_error": (last.error or "")[:500] if last and last.status == "failed" else None,
            "last_success_at": ok,
        }
    return out


def _tick_blocks(session) -> list[dict[str, Any]]:
    from ..models import Organization
    from . import tick

    return [((org.settings or {}).get(tick.SETTINGS_KEY) or {})
            for org in session.execute(
                select(Organization).where(Organization.is_active.is_(True))).scalars()]


def _last_tick(session) -> dt.datetime | None:
    starts = [_parse(b.get("last_started_at")) for b in _tick_blocks(session)]
    starts = [s for s in starts if s is not None]
    return max(starts) if starts else None


def _tick_running(session) -> bool:
    # The hourly work of the worker is in progress (mark_start without a
    # mark_finish yet): a queued refresh starts when it ends, maybe an hour.
    return any(b.get("last_status") == "running" for b in _tick_blocks(session))


def overview(session) -> dict[str, Any]:
    request = _value(session) or None
    if request:
        if request.get("status") == "running" and not runner_active():
            request["status"] = "interrupted"
        queued = _parse(request.get("requested_at"))
        request["unclaimed"] = bool(
            request.get("status") == "queued" and queued
            and (_now() - queued).total_seconds() > UNCLAIMED_MINUTES * 60)
    return {
        "request": request,
        "steps": list(STEPS),
        "nvd_history": nvd_backfill.public(session),
        "feeds": _feed_runs(session),
        "last_tick_at": _last_tick(session),
        "tick_running": _tick_running(session),
    }


# --------------------------------------------------------------------------
# asking, cancelling
# --------------------------------------------------------------------------


def request(session, *, full_nvd: bool = False, actor_label: str | None = None) -> dict[str, Any]:
    """Queue a refresh. No commit. Refuses while one is queued or running."""
    current = _value(session)
    status = current.get("status")
    if status == "queued" or (status == "running" and runner_active()):
        raise RefreshError(f"a refresh is already {status}")
    value = {
        "status": "queued",
        "requested_at": _now().isoformat(),
        "requested_by": (actor_label or "")[:255] or None,
        "full_nvd": bool(full_nvd),
        "steps": {feed: {"status": "pending"} for feed in STEPS},
    }
    _store(session, value, actor_label)
    return value


def cancel(session, *, actor_label: str | None = None) -> dict[str, Any]:
    """Drop a queued refresh, or stop a running one before its next feed. No commit."""
    value = _value(session)
    status = value.get("status")
    if status == "queued" or (status == "running" and not runner_active()):
        value.update(status="cancelled", finished_at=_now().isoformat(),
                     cancelled_by=(actor_label or "")[:255] or None)
    elif status == "running":
        value.update(cancel_requested=True, cancelled_by=(actor_label or "")[:255] or None)
    else:
        raise RefreshError("no refresh is queued or running")
    _store(session, value, actor_label)
    return value


# --------------------------------------------------------------------------
# the worker side
# --------------------------------------------------------------------------


def _summary(result: dict[str, Any]) -> str:
    keys = ("seen", "created", "updated", "rejected", "scores", "entries")
    parts = [f"{k}={result[k]}" for k in keys if isinstance(result.get(k), int)]
    if result.get("mode"):
        parts.insert(0, str(result["mode"]))
    return " ".join(parts)[:300]


def _run_feed(feed: str, *, full_nvd: bool) -> dict[str, Any]:
    from ..db import SessionLocal
    from ..intel import feeds

    with feeds.feed_lock(feed) as mine:
        if not mine:
            return {"status": "skipped",
                    "summary": "already running in another process (the scheduled tick or a hand run)"}
        with SessionLocal() as session:
            try:
                if feed == "cwe":
                    result = feeds.sync_cwe(session)
                elif feed == "nvd":
                    result = feeds.sync_nvd(session, full=full_nvd, verbose=True)
                elif feed == "epss":
                    result = feeds.sync_epss(session)
                else:
                    result = feeds.sync_kev(session)
            except Exception as exc:  # noqa: BLE001 - one feed never stops the others
                session.rollback()
                return {"status": "failed", "error": f"{type(exc).__name__}: {exc}"[:500]}
    return {"status": "ok", "summary": _summary(result)}


def run_requested(out: Callable[[str], None] = print) -> int:
    """Run a queued (or interrupted) refresh. 0 = nothing to do or every feed ok."""
    from ..db import SessionLocal

    with _advisory(LOCK) as mine:
        if not mine:
            return 0
        with SessionLocal() as session:
            value = _value(session)
        if value.get("status") not in ("queued", "running"):
            return 0

        def _start(v: dict[str, Any]) -> None:
            v["status"] = "running"
            v.setdefault("started_at", _now().isoformat())

        value = _update(_start)
        who, when = value.get("requested_by") or "?", value.get("requested_at")
        out(f"=== intel refresh asked by {who} at {when} ===")
        full_nvd = bool(value.get("full_nvd"))
        for feed in STEPS:
            with SessionLocal() as session:
                cancelled = bool(_value(session).get("cancel_requested"))
            if cancelled:
                _update(lambda v: v.update(status="cancelled", finished_at=_now().isoformat(),
                                           current=None))
                out("refresh cancelled")
                return 0
            step = (value.get("steps") or {}).get(feed) or {}
            if step.get("status") in ("ok", "skipped"):
                continue
            attempts = int(step.get("attempts") or 0) + 1
            if attempts > MAX_ATTEMPTS:
                result = {"status": "failed",
                          "error": f"interrupted {MAX_ATTEMPTS} times; given up"}
            else:
                def _running(v: dict[str, Any], feed=feed, attempts=attempts) -> None:
                    v["current"] = feed
                    v.setdefault("steps", {})[feed] = {"status": "running", "attempts": attempts,
                                                       "started_at": _now().isoformat()}
                value = _update(_running)
                out(f"=== refresh {feed} ===")
                # A resumed NVD step continues its history load from the
                # cursor; only the first attempt may restart it from 2002.
                result = _run_feed(feed, full_nvd=full_nvd and attempts == 1)
            state = result.get("status")
            note = result.get("summary") or result.get("error") or ""
            out(f"{feed}: {state} {note}")

            def _done(v: dict[str, Any], feed=feed, result=result, attempts=attempts) -> None:
                v.setdefault("steps", {})[feed] = {**result, "attempts": attempts,
                                                   "finished_at": _now().isoformat()}
            value = _update(_done)

        # New CVEs and new scores: ticket what they left without one, whether or
        # not every feed worked. A failure is printed and never fails the refresh.
        from . import tick

        tick.after_feeds()
        ok = all((value.get("steps") or {}).get(f, {}).get("status") in ("ok", "skipped")
                 for f in STEPS)
        _update(lambda v: v.update(status="done" if ok else "failed", current=None,
                                   finished_at=_now().isoformat()))
        return 0 if ok else 1


def hourly_due(*, now: dt.datetime | None = None) -> bool:
    """Whether this minute of the tick should also do the hourly work."""
    from ..db import SessionLocal

    with SessionLocal() as session:
        last = _last_tick(session)
    if last is None:
        return True
    return ((now or _now()) - last).total_seconds() >= HOURLY_MINUTES * 60
