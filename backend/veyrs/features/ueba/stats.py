"""Robust statistics for UEBA baselines (pure functions, no database).

* hour of week: Monday 00:00 UTC = 0 ... Sunday 23:00 UTC = 167;
* baseline of a feature at an hour = the values at the same hour of week in
  the previous ``weeks`` weeks (an hour without events counts as 0, but only
  hours after the entity was first seen are samples at all);
* centre = median, spread = MAD (median absolute deviation); the robust
  z-score is ``(x - median) / (1.4826 * MAD)`` -- 1.4826 makes MAD a
  consistent estimator of the standard deviation for normal data;
* when MAD is 0 (a perfectly regular history, typically all zeros) the
  divisor is a floor: ``max(abs_floor, rel_floor * |median|)`` per feature,
  so "one login at an hour that never had one" is z = 1 / floor rather than
  infinity, and a busy server's normal jitter is not an anomaly;
* a baseline needs ``min_history_days`` of entity history and
  ``min_samples`` samples at that hour of week; otherwise the state is
  ``insufficient_baseline`` -- never "normal".
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import statistics
from typing import Iterable

UTC = dt.timezone.utc
MAD_SCALE = 1.4826
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def hour_floor(t: dt.datetime) -> dt.datetime:
    t = t if t.tzinfo else t.replace(tzinfo=UTC)
    return t.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


def hour_of_week(t: dt.datetime) -> int:
    t = hour_floor(t)
    return t.weekday() * 24 + t.hour


def how_label(how: int) -> str:
    return f"{DAYS[how // 24]} {how % 24:02d}:00 UTC"


def median(values: Iterable[float]) -> float:
    v = list(values)
    return float(statistics.median(v)) if v else 0.0


def mad(values: Iterable[float], centre: float | None = None) -> float:
    v = list(values)
    if not v:
        return 0.0
    c = median(v) if centre is None else centre
    return float(statistics.median(abs(x - c) for x in v))


def robust_z(x: float, med: float, mad_value: float, *, abs_floor: float = 1.0, rel_floor: float = 0.1) -> tuple[float, float]:
    """(z, sigma used)."""
    sigma = MAD_SCALE * mad_value
    floor = max(abs_floor, rel_floor * abs(med))
    sigma = max(sigma, floor)
    return (x - med) / sigma, sigma


def samples_at(history: dict[dt.datetime, float], hour: dt.datetime, *, weeks: int,
               first_seen: dt.datetime) -> list[float]:
    """Values at the same hour of week in the ``weeks`` weeks before ``hour``."""
    hour = hour_floor(hour)
    first = hour_floor(first_seen)
    out = []
    for k in range(1, weeks + 1):
        h = hour - dt.timedelta(days=7 * k)
        if h < first:
            break
        out.append(float(history.get(h, 0.0)))
    return out


@dataclasses.dataclass(frozen=True)
class Evaluation:
    state: str               # insufficient_baseline | normal | anomalous
    observed: float
    median: float | None
    mad: float | None
    samples: int
    z: float | None
    sigma: float | None


def evaluate(x: float, history: dict[dt.datetime, float], hour: dt.datetime, *, first_seen: dt.datetime,
             weeks: int, min_history_days: float, min_samples: int, z_threshold: float,
             abs_floor: float = 1.0, rel_floor: float = 0.1) -> Evaluation:
    hour = hour_floor(hour)
    history_days = (hour - hour_floor(first_seen)).total_seconds() / 86400.0
    samples = samples_at(history, hour, weeks=weeks, first_seen=first_seen)
    if history_days < min_history_days or len(samples) < min_samples:
        return Evaluation("insufficient_baseline", x, None, None, len(samples), None, None)
    med = median(samples)
    m = mad(samples, med)
    z, sigma = robust_z(x, med, m, abs_floor=abs_floor, rel_floor=rel_floor)
    state = "anomalous" if (x > med and z >= z_threshold) else "normal"
    return Evaluation(state, x, med, m, len(samples), round(z, 3), sigma)


def hour_of_week_baseline(history: dict[dt.datetime, float], *, until: dt.datetime, weeks: int,
                          first_seen: dt.datetime) -> tuple[list[float | None], list[float | None], list[int]]:
    """168 medians / MADs / sample counts as of ``until`` (for charts and the baseline table)."""
    until = hour_floor(until)
    medians: list[float | None] = [None] * 168
    mads: list[float | None] = [None] * 168
    counts = [0] * 168
    for offset in range(168):
        h = until - dt.timedelta(hours=offset)
        how = hour_of_week(h)
        s = samples_at(history, h + dt.timedelta(days=7), weeks=weeks, first_seen=first_seen)
        counts[how] = len(s)
        if s:
            medians[how] = round(median(s), 4)
            mads[how] = round(mad(s), 4)
    return medians, mads, counts


def score(z: float, classification: str) -> float:
    base = min(100.0, max(1.0, 10.0 * z))
    factor = {"statistical_anomaly": 1.0, "suspicious": 1.5, "confirmed_malicious": 2.0}[classification]
    return round(min(100.0, base * factor), 1)
