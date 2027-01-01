"""Time-range values: ``now``, relative (``-15m``, ``-24h``, ``-7d``, ``-2w``,
``-1mon``, optionally snapped: ``-1d@d`` = midnight UTC yesterday, ``@h``),
ISO-8601 (``2026-11-29T08:00:00Z``; naive = UTC) and epoch seconds."""
from __future__ import annotations

import datetime as dt
import re

from ..parsers.base import to_utc
from .errors import VQLError

UTC = dt.timezone.utc
_REL = re.compile(r"^(?:(?P<sign>[-+])(?P<n>\d+)(?P<unit>s|sec|m|min|h|hr|d|day|w|wk|mon|y))?"
                  r"(?:@(?P<snap>s|m|h|d|w|mon|y))?$", re.I)
_SECONDS = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "hr": 3600, "d": 86400, "day": 86400,
            "w": 604800, "wk": 604800}


def _snap(t: dt.datetime, unit: str) -> dt.datetime:
    unit = unit.lower()
    if unit == "s":
        return t.replace(microsecond=0)
    if unit == "m":
        return t.replace(second=0, microsecond=0)
    if unit == "h":
        return t.replace(minute=0, second=0, microsecond=0)
    if unit == "d":
        return t.replace(hour=0, minute=0, second=0, microsecond=0)
    if unit == "w":
        d = t.replace(hour=0, minute=0, second=0, microsecond=0)
        return d - dt.timedelta(days=d.weekday())
    if unit == "mon":
        return t.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return t.replace(month=1, day=1, hour=0, minute=0, second=0, microsecond=0)


def _add_months(t: dt.datetime, months: int) -> dt.datetime:
    m = t.month - 1 + months
    y = t.year + m // 12
    m = m % 12 + 1
    days = [31, 29 if y % 4 == 0 and (y % 100 != 0 or y % 400 == 0) else 28, 31, 30, 31, 30, 31,
            31, 30, 31, 30, 31][m - 1]
    return t.replace(year=y, month=m, day=min(t.day, days))


def parse_time(value: str | dt.datetime | None, now: dt.datetime, pos: int | None = None,
               ) -> dt.datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    s = str(value).strip()
    if s.lower() == "now":
        return now
    m = _REL.match(s)
    if m and (m.group("n") or m.group("snap")):
        t = now
        if m.group("n"):
            n = int(m.group("n")) * (-1 if m.group("sign") == "-" else 1)
            unit = m.group("unit").lower()
            if unit == "mon":
                t = _add_months(t, n)
            elif unit == "y":
                t = _add_months(t, 12 * n)
            else:
                t = t + dt.timedelta(seconds=n * _SECONDS[unit])
        if m.group("snap"):
            t = _snap(t, m.group("snap"))
        return t
    parsed = to_utc(s)
    if parsed is None:
        raise VQLError(f"cannot read time {s!r} (use now, -24h, -7d@d, ISO-8601 or epoch)", pos,
                       kind="vql_time")
    return parsed
