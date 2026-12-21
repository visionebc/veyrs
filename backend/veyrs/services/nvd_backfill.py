"""Whether this installation holds the whole NVD history, and where a load stopped (0.59.0).

Before 0.59.0 the first NVD pull reached back only ``DEFAULT_BACKFILL`` (90
days of *modifications*), and only ``veyrs sync-nvd --full`` -- typed by hand --
loaded the rest. An installation whose first runs failed (no route out, a proxy
not configured yet) or that simply never ran ``--full`` kept a corpus of a few
tens of thousands of CVEs for ever: every finding on an older CVE stayed without
CVSS, EPSS or KEV, and nothing said so. The scheduled tick looked green.

Now the history load is a state of the installation, not something an operator
has to remember:

* ``installation_settings["nvd_backfill"]`` holds ``status`` (``pending``,
  ``running``, ``complete``) and a **cursor**: the start of the first 120-day
  ``lastModified`` window not yet loaded. Every NVD pull, scheduled or asked
  for, continues the load from the cursor until it reaches today; then the
  feed is incremental again (the watermark of the last successful run).
* The cursor moves only when a whole window has been stored, so a load that
  is killed, loses its network or hits the NVD rate limit continues where it
  stopped instead of starting again from 2002. That is sound because a record
  can only leave an old window by being modified, which moves it into the last
  window -- one the load still has to read.
* **No row = decide from the corpus.** Installations that loaded the history
  before this state existed (environment A did on 2026-08-12, in a run that
  never closed) are recognised by holding at least ``LEGACY_CORPUS_FLOOR`` CVEs
  published more than a year ago; anything less is a pending load.
"""
from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import func, select

SETTINGS_KEY = "nvd_backfill"
#: The NVD earliest record (the same boundary `sync-nvd --full` always used).
EPOCH_START = dt.datetime(2002, 1, 1, tzinfo=dt.timezone.utc)
#: NVD holds ~250k CVEs published more than a year ago. A 90-day pull of
#: modifications brings a few tens of thousands; only a history load passes this.
LEGACY_CORPUS_FLOOR = 150_000
STATUSES = ("pending", "running", "complete")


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


def legacy_corpus(session) -> int:
    """CVEs published more than a year ago (what only a history load brings)."""
    from ..models.intelligence import Cve

    cutoff = _now() - dt.timedelta(days=365)
    return int(session.execute(
        select(func.count()).select_from(Cve).where(Cve.published_at < cutoff)
    ).scalar() or 0)


def state(session) -> dict[str, Any]:
    """``{"status", "cursor", ...}``; ``cursor`` is a datetime while not complete."""
    row = _row(session)
    if row is not None and (row.value or {}).get("status") in STATUSES:
        value = dict(row.value)
        if value["status"] != "complete":
            value["cursor"] = _parse(value.get("cursor")) or EPOCH_START
        return value
    if legacy_corpus(session) >= LEGACY_CORPUS_FLOOR:
        return {"status": "complete", "legacy": True}
    return {"status": "pending", "cursor": EPOCH_START, "reason": "never loaded"}


def pending(session) -> bool:
    return state(session)["status"] != "complete"


def public(session) -> dict[str, Any]:
    """JSON-safe view for the API and the console."""
    value = state(session)
    out = {k: v for k, v in value.items() if k != "cursor"}
    cursor = value.get("cursor")
    if isinstance(cursor, dt.datetime):
        out["cursor"] = cursor.isoformat()
        span = (_now() - EPOCH_START).total_seconds()
        done = (cursor - EPOCH_START).total_seconds()
        out["progress"] = round(max(0.0, min(1.0, done / span)), 3) if span > 0 else 0.0
    elif value["status"] == "complete":
        out["progress"] = 1.0
    return out


def save(session, **fields: Any) -> dict[str, Any]:
    """Merge ``fields`` into the stored state (datetimes stored as ISO text). No commit."""
    from ..models.web_tls import InstallationSetting

    row = _row(session)
    if row is None:
        row = InstallationSetting(key=SETTINGS_KEY, value={})
        session.add(row)
    value = dict(row.value or {})
    for key, item in fields.items():
        value[key] = item.isoformat() if isinstance(item, dt.datetime) else item
    value["updated_at"] = _now().isoformat()
    row.value = value
    row.updated_at = _now()
    return value


def write(**fields: Any) -> None:
    """`save` + commit on a session of its own.

    The NVD pull commits and expunges its session between pages; the cursor is
    written beside it, never inside it, so a cursor write can neither detach
    the run row nor ride on a page transaction that is later rolled back.
    """
    from ..db import SessionLocal

    with SessionLocal() as session:
        save(session, **fields)
        session.commit()


def reset(session, *, reason: str, actor_label: str | None = None) -> None:
    """Start the history load again from 2002 (``sync-nvd --full``, the console). No commit."""
    save(session, status="pending", cursor=EPOCH_START, reason=reason[:200],
         requested_by=(actor_label or "")[:255] or None, completed_at=None)
