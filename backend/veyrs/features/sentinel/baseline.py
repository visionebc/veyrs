"""Behavioural baselines - median + MAD per series, per hour of week (SATOM port).

Why robust statistics: a security baseline is trained on data that CONTAINS
attacks. With mean + standard deviation one flood drags the centre up and
inflates the spread, so the next identical flood scores as LESS anomalous than
the first. The median ignores a minority of extreme samples and the MAD
inherits that immunity.

Why 168 buckets: 8,000 req/s at Tuesday noon may be a sale; at Sunday 03:00 it
is not. "17x the Tuesday-12h median" is a sentence someone can argue with.

A bucket below the sample floor stays ``learning`` and never fires. Samples
inside a maintenance window are dropped by the recompute, never learned.
"""
from __future__ import annotations

import datetime as dt
import math
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import set_tenant
from .models import SentinelBaseline

#: Makes the MAD a consistent estimator of sigma for normal data, so ``k`` keeps
#: its sigma-multiple intuition on well-behaved series.
MAD_SCALE = 1.4826
UTC = dt.timezone.utc


def dow_hour(when: dt.datetime) -> int:
    """Bucket 0..167 in UTC; Monday 00:00 is 0."""
    if when.tzinfo is not None:
        when = when.astimezone(UTC)
    return when.weekday() * 24 + when.hour


def series_key(metric: str, labels: dict) -> str:
    """Stable identity of one series (labels sorted, so two call sites agree)."""
    parts = ",".join(f"{k}={labels[k]}" for k in sorted(labels or {}))
    return f"{metric}{{{parts}}}" if parts else metric


def median(values: list) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    n = len(s)
    mid = n // 2
    return float(s[mid]) if n % 2 else (s[mid - 1] + s[mid]) / 2.0


def mad(values: list, med: float | None = None) -> float:
    if not values:
        return 0.0
    m = median(values) if med is None else med
    return MAD_SCALE * median([abs(v - m) for v in values])


def percentile(values: list, q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return float(s[idx])


def deviation(value: float | None, med: float | None, m: float | None) -> float:
    """Robust z; a flat series (MAD 0) yields a sign-preserving value capped at 10."""
    if value is None or med is None:
        return 0.0
    diff = float(value) - float(med)
    if m and m > 1e-9:
        return diff / m
    if abs(diff) < 1e-9:
        return 0.0
    return math.copysign(min(abs(diff), 10.0), diff)


def ratio(value: float | None, med: float | None) -> float:
    try:
        if not med:
            return 0.0
        return float(value) / float(med)
    except (TypeError, ValueError, ZeroDivisionError):
        return 0.0


def get_bucket(session: Session, org_id: uuid.UUID, key: str, bucket: int) -> SentinelBaseline | None:
    return session.execute(select(SentinelBaseline).where(
        SentinelBaseline.organization_id == org_id, SentinelBaseline.series_key == key,
        SentinelBaseline.dow_hour == bucket)).scalar_one_or_none()


def upsert(session: Session, org_id: uuid.UUID, key: str, bucket: int, values: list, *,
           min_samples: int, frozen: bool = False) -> SentinelBaseline:
    row = get_bucket(session, org_id, key, bucket)
    if row is None:
        row = SentinelBaseline(organization_id=org_id, series_key=key, dow_hour=bucket)
        session.add(row)
    if frozen:
        row.state = SentinelBaseline.STATE_FROZEN
        return row
    med = median(values)
    row.median = med
    row.mad = mad(values, med)
    row.p95 = percentile(values, 0.95)
    row.n = len(values)
    row.state = (SentinelBaseline.STATE_ACTIVE if len(values) >= int(min_samples)
                 else SentinelBaseline.STATE_LEARNING)
    row.updated_at = dt.datetime.now(UTC)
    return row


def evaluate(session: Session, org_id: uuid.UUID, key: str, value: float | None,
             when: dt.datetime, *, k: float) -> dict:
    """Judge one sample against its bucket. Always carries ``usable``."""
    bucket = dow_hour(when)
    row = get_bucket(session, org_id, key, bucket)
    if row is None or not row.usable or value is None:
        return {"usable": False, "state": row.state if row else "missing",
                "n": row.n if row else 0, "value": value, "median": None, "mad": None,
                "deviation": 0.0, "ratio": 0.0, "anomalous": False, "bucket": bucket}
    dev = deviation(value, row.median, row.mad)
    return {"usable": True, "state": row.state, "n": row.n, "value": value,
            "median": row.median, "mad": row.mad, "p95": row.p95, "deviation": dev,
            "ratio": ratio(value, row.median), "anomalous": abs(dev) >= float(k),
            "bucket": bucket, "threshold_k": float(k)}


def recompute(session: Session, org_id: uuid.UUID, key: str, samples: list, *,
              min_samples: int) -> int:
    """Rebuild every bucket of one series from [(datetime, value)]; returns buckets written."""
    buckets: dict[int, list] = {}
    for when, value in samples:
        if value is None:
            continue
        buckets.setdefault(dow_hour(when), []).append(float(value))
    for bucket, vals in buckets.items():
        upsert(session, org_id, key, bucket, vals, min_samples=min_samples)
    return len(buckets)


def coverage(session: Session, org_id: uuid.UUID) -> dict:
    set_tenant(session, org_id)
    rows = list(session.execute(select(SentinelBaseline).where(
        SentinelBaseline.organization_id == org_id)).scalars())
    total = len(rows)
    usable = sum(1 for r in rows if r.usable)
    newest = max((r.updated_at for r in rows if r.updated_at), default=None)
    return {"total": total, "usable": usable,
            "learning": sum(1 for r in rows if r.state == SentinelBaseline.STATE_LEARNING),
            "frozen": sum(1 for r in rows if r.state == SentinelBaseline.STATE_FROZEN),
            "series": len({r.series_key for r in rows}),
            "pct_usable": round(100.0 * usable / total, 1) if total else 0.0,
            "updated_at": newest.isoformat() if newest else None}
