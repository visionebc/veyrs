"""Five-field cron expressions for scheduled playbook triggers (no dependency).

`minute hour day-of-month month day-of-week`, each field `*`, `N`, `A-B`,
`*/S`, `A-B/S` or a comma list of those; month and weekday names (`jan`,
`mon`) are accepted; weekday 0 and 7 are Sunday. When both day fields are
restricted a day matches either of them (the classic cron rule).

Evaluated in the playbook's time zone (default UTC). `next_after` walks days,
then hours, then minutes, so even a rare schedule costs a few thousand
comparisons, never a minute-by-minute year.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}
_DAYS = {d: i for i, d in enumerate(["sun", "mon", "tue", "wed", "thu", "fri", "sat"])}
_FIELDS = (("minute", 0, 59, {}), ("hour", 0, 23, {}), ("day of month", 1, 31, {}),
           ("month", 1, 12, _MONTHS), ("day of week", 0, 7, _DAYS))


class CronError(ValueError):
    pass


@dataclasses.dataclass(frozen=True)
class Cron:
    minutes: frozenset[int]
    hours: frozenset[int]
    days: frozenset[int]
    months: frozenset[int]
    weekdays: frozenset[int]      # 0 = Sunday
    dom_star: bool
    dow_star: bool
    tz: str = "UTC"

    def day_matches(self, d: dt.date) -> bool:
        if d.month not in self.months:
            return False
        dom = d.day in self.days
        dow = ((d.weekday() + 1) % 7) in self.weekdays
        if self.dom_star and self.dow_star:
            return True
        if self.dom_star:
            return dow
        if self.dow_star:
            return dom
        return dom or dow


def _value(token: str, lo: int, hi: int, names: dict, label: str) -> int:
    t = token.strip().lower()
    if t in names:
        return names[t]
    if not t.isdigit():
        raise CronError(f"{label}: {token!r} is not a number")
    v = int(t)
    if not lo <= v <= hi:
        raise CronError(f"{label}: {v} is outside {lo}-{hi}")
    return v


def _field(text: str, lo: int, hi: int, names: dict, label: str) -> tuple[frozenset[int], bool]:
    out: set[int] = set()
    star = text.strip() == "*"
    for part in text.split(","):
        part = part.strip()
        if not part:
            raise CronError(f"{label}: empty list entry")
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            if not s.isdigit() or int(s) < 1:
                raise CronError(f"{label}: bad step {s!r}")
            step = int(s)
        if part == "*":
            a, b = lo, hi
        elif "-" in part:
            x, y = part.split("-", 1)
            a, b = _value(x, lo, hi, names, label), _value(y, lo, hi, names, label)
            if a > b:
                raise CronError(f"{label}: range {part} runs backwards")
        else:
            a = _value(part, lo, hi, names, label)
            b = a if step == 1 else hi
        out.update(range(a, b + 1, step))
    return frozenset(out), star


def parse(expression: str, tz: str = "UTC") -> Cron:
    if not isinstance(expression, str):
        raise CronError("a cron expression must be a string")
    parts = expression.split()
    if len(parts) != 5:
        raise CronError("a cron expression has five fields: minute hour day month weekday")
    try:
        ZoneInfo(tz or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        raise CronError(f"unknown time zone {tz!r}") from None
    values = [_field(p, lo, hi, names, label) for p, (label, lo, hi, names) in zip(parts, _FIELDS)]
    weekdays = frozenset(0 if d == 7 else d for d in values[4][0])
    return Cron(values[0][0], values[1][0], values[2][0], values[3][0], weekdays,
                dom_star=values[2][1], dow_star=values[4][1], tz=tz or "UTC")


def next_after(cron: Cron, after: dt.datetime) -> dt.datetime | None:
    """The first matching minute strictly after `after` (UTC result), within ~4 years."""
    tz = ZoneInfo(cron.tz)
    if after.tzinfo is None:
        after = after.replace(tzinfo=dt.timezone.utc)
    local = (after.astimezone(tz) + dt.timedelta(minutes=1)).replace(second=0, microsecond=0)
    hours = sorted(cron.hours)
    minutes = sorted(cron.minutes)
    day = local.date()
    for _ in range(366 * 4 + 1):
        if cron.day_matches(day):
            start_h = local.hour if day == local.date() else 0
            for h in hours:
                if h < start_h:
                    continue
                start_m = local.minute if (day == local.date() and h == local.hour) else 0
                for m in minutes:
                    if m < start_m:
                        continue
                    cand = dt.datetime(day.year, day.month, day.day, h, m, tzinfo=tz)
                    # A wall time that does not exist (DST gap) round-trips to
                    # another hour; skip it rather than firing at a guess.
                    back = cand.astimezone(dt.timezone.utc).astimezone(tz)
                    if (back.hour, back.minute) != (h, m):
                        continue
                    return cand.astimezone(dt.timezone.utc)
        day = day + dt.timedelta(days=1)
    return None


def validate(expression: str, tz: str = "UTC") -> None:
    cron = parse(expression, tz)
    if next_after(cron, dt.datetime.now(dt.timezone.utc)) is None:
        raise CronError("this schedule never fires")
