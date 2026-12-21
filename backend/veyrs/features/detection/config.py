"""Per-tenant detection settings (``detection_settings``; absent = defaults)."""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import set_tenant
from .models import DetectionSettings

DEFAULTS: dict[str, Any] = {
    #: Same dedupe key inside this window -> one alert updated (storm aggregation).
    "dedupe_window_seconds": 3600,
    #: Rows a post-filtered (regex) rule may read per run, and per test.
    "max_scan_rows": 10000,
    #: Groups (entities) one rule run may report; more is a noisy rule.
    "max_hits_per_run": 500,
    #: Consecutive timeouts before a rule is disabled (with an alert).
    "auto_disable_timeouts": 3,
    #: Consecutive errors before a rule is disabled (with an alert).
    "auto_disable_errors": 10,
    #: Events may be ingested this late (event time vs ingestion) and still be seen.
    "late_window_seconds": 86400,
    #: A rule that fell behind processes at most this much ingestion time per run.
    "max_catchup_seconds": 21600,
    #: Risk-notable alerts when an entity crosses its RBA threshold.
    "rba_notables": True,
    "notable_severity": "high",
    #: Retention of the performance records and rule hits.
    "run_retention_days": 14,
    "hit_retention_days": 90,
    "test_retention_days": 30,
    #: Install the built-in starter rules (disabled) for this tenant.
    "starter_rules": True,
}

LIMITS: dict[str, tuple[int, int]] = {
    "dedupe_window_seconds": (0, 7 * 86400),
    "max_scan_rows": (100, 100000),
    "max_hits_per_run": (1, 10000),
    "auto_disable_timeouts": (1, 100),
    "auto_disable_errors": (1, 1000),
    "late_window_seconds": (0, 7 * 86400),
    "max_catchup_seconds": (300, 7 * 86400),
    "run_retention_days": (1, 365),
    "hit_retention_days": (1, 3650),
    "test_retention_days": (1, 365),
}
SEVERITIES = ("informational", "low", "medium", "high", "critical")


class SettingsError(ValueError):
    pass


def get_settings(session: Session, org_id: uuid.UUID) -> dict[str, Any]:
    set_tenant(session, org_id)
    row = session.execute(select(DetectionSettings).where(
        DetectionSettings.organization_id == org_id)).scalar_one_or_none()
    values = dict(DEFAULTS)
    if row is not None:
        values.update({k: v for k, v in (row.values or {}).items() if k in DEFAULTS})
    return values


def validate(changes: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in changes.items():
        if key not in DEFAULTS:
            raise SettingsError(f"unknown setting {key!r}")
        default = DEFAULTS[key]
        if isinstance(default, bool):
            if not isinstance(value, bool):
                raise SettingsError(f"{key} must be true or false")
        elif isinstance(default, int):
            if isinstance(value, bool) or not isinstance(value, int):
                raise SettingsError(f"{key} must be an integer")
            lo, hi = LIMITS[key]
            if not lo <= value <= hi:
                raise SettingsError(f"{key} must be between {lo} and {hi}")
        elif key == "notable_severity":
            if value not in SEVERITIES:
                raise SettingsError(f"{key} must be one of {', '.join(SEVERITIES)}")
        out[key] = value
    return out


def put_settings(session: Session, org_id: uuid.UUID, changes: dict[str, Any]) -> dict[str, Any]:
    clean = validate(changes)
    set_tenant(session, org_id)
    row = session.execute(select(DetectionSettings).where(
        DetectionSettings.organization_id == org_id)).scalar_one_or_none()
    if row is None:
        row = DetectionSettings(organization_id=org_id, values={})
        session.add(row)
    row.values = {**(row.values or {}), **clean}
    session.flush()
    return get_settings(session, org_id)
