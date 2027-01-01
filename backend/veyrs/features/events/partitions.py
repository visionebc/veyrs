"""Day partitions of `security_events` (PostgreSQL backend).

* ``ensure(session, days_ahead)`` creates yesterday .. today + N
  (``veyrs_security_events_partition`` also applies RLS to each new one).
* ``drop_expired(session, retention_days)`` drops whole partitions whose day
  ended before ``now - retention_days`` - the installation cap
  (``VEYRS_EVENTS_RETENTION_DAYS``); a tenant with a shorter retention has its
  rows deleted by the retention job instead (see jobs.retention).
"""
from __future__ import annotations

import datetime as dt
import re

from sqlalchemy import text
from sqlalchemy.orm import Session

UTC = dt.timezone.utc
_NAME = re.compile(r"^security_events_p(\d{8})$")


def ensure(session: Session, days_ahead: int, *, today: dt.date | None = None) -> list[str]:
    today = today or dt.datetime.now(UTC).date()
    names = []
    for i in range(-1, days_ahead + 1):
        names.append(session.execute(text("SELECT veyrs_security_events_partition(:d)"),
                                     {"d": today + dt.timedelta(days=i)}).scalar_one())
    return names


def existing(session: Session) -> list[tuple[str, dt.date]]:
    rows = session.execute(text(
        "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
        "JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = 'security_events' "
        "ORDER BY c.relname")).scalars().all()
    out = []
    for name in rows:
        m = _NAME.match(name)
        if m:
            out.append((name, dt.datetime.strptime(m.group(1), "%Y%m%d").date()))
    return out


def drop_expired(session: Session, retention_days: int, *, today: dt.date | None = None) -> list[str]:
    today = today or dt.datetime.now(UTC).date()
    cutoff = today - dt.timedelta(days=int(retention_days))
    dropped = []
    for name, day in existing(session):
        # The partition holds [day, day + 1); it is expired once day + 1 <= cutoff.
        if day + dt.timedelta(days=1) <= cutoff:
            if not _NAME.match(name):  # pragma: no cover - defensive, names come from the catalog
                continue
            # Owner-only DDL, through the SECURITY DEFINER function (SEC-08).
            if session.execute(text("SELECT veyrs_security_events_drop_partition(:p)"),
                               {"p": name}).scalar_one():
                dropped.append(name)
    return dropped
