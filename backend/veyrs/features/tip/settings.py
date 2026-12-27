"""Per-tenant TIP settings (one `tip_settings` row; absent keys take the defaults)."""
from __future__ import annotations

import copy
import datetime as dt
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import set_tenant
from .models import TipSettings
from .normalize import TYPES

UTC = dt.timezone.utc

DEFAULTS: dict[str, Any] = {
    # Below this (decayed) confidence an indicator is never an active threat:
    # not returned by lookup(), never matched against events.
    "min_active_confidence": 30,
    # A sighting of an indicator at or above this confidence raises an alert
    # (detection contract); below it, it is a risk observation only.
    "alert_min_confidence": 75,
    "sighting_alerts": True,
    # Risk score of a sighting observation = rba_max_score * confidence / 100.
    "rba_max_score": 60,
    # Confidence half-life by type, in days (0 = no decay). Infrastructure
    # (addresses, URLs) churns fast; a file hash does not change meaning.
    "decay_half_life_days": {"ip": 30, "cidr": 60, "domain": 120, "url": 60, "md5": 0,
                             "sha1": 0, "sha256": 0, "sha512": 0, "email": 180,
                             "filename": 90, "ja3": 180, "user-agent": 90, "cve": 0},
    # Lifetime given to an indicator that arrives without valid_until (0 = none).
    "default_lifetime_days": {"ip": 90, "cidr": 180, "domain": 365, "url": 180, "md5": 0,
                              "sha1": 0, "sha256": 0, "sha512": 0, "email": 365,
                              "filename": 365, "ja3": 365, "user-agent": 365, "cve": 0},
    # A domain indicator `example.net` also matches `www.example.net`.
    "match_parent_domains": True,
    # Admiralty weights applied to a feed item's confidence:
    # effective = confidence * (reliability weight + credibility weight) / 2.
    "reliability_weights": {"A": 1.0, "B": 0.9, "C": 0.75, "D": 0.5, "E": 0.3, "F": 0.6},
    "credibility_weights": {"1": 1.0, "2": 0.9, "3": 0.75, "4": 0.5, "5": 0.3, "6": 0.6},
    # A campaign / actor / intrusion set seen within this many days is "active"
    # for the active_exploitation_tip priority factor.
    "active_campaign_days": 180,
    "priority_points": 15.0,
    # Keep sightings this many days after their last occurrence.
    "sighting_retention_days": 365,
}

_cache: dict[uuid.UUID, tuple[float, dict]] = {}


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if k not in base:
            continue
        if isinstance(base[k], dict) and isinstance(v, dict):
            out[k] = {**base[k], **{kk: vv for kk, vv in v.items() if kk in base[k]}}
        else:
            out[k] = v
    return out


def get_settings(session: Session, org_id: uuid.UUID, fresh: bool = False) -> dict:
    import time

    now = time.monotonic()
    hit = _cache.get(org_id)
    if hit and not fresh and now - hit[0] < 30:
        return hit[1]
    set_tenant(session, org_id)
    row = session.execute(select(TipSettings).where(TipSettings.organization_id == org_id)) \
        .scalar_one_or_none()
    values = _merge(DEFAULTS, row.values if row else {})
    _cache[org_id] = (now, values)
    return values


def invalidate(org_id: uuid.UUID | None = None) -> None:
    if org_id is None:
        _cache.clear()
    else:
        _cache.pop(org_id, None)


class SettingsError(ValueError):
    pass


def validate(values: dict) -> dict:
    unknown = sorted(set(values) - set(DEFAULTS))
    if unknown:
        raise SettingsError(f"unknown settings: {', '.join(unknown)}")
    out: dict = {}
    for k, v in values.items():
        d = DEFAULTS[k]
        if isinstance(d, bool):
            if not isinstance(v, bool):
                raise SettingsError(f"{k} must be true or false")
            out[k] = v
        elif isinstance(d, (int, float)) and not isinstance(d, bool):
            if not isinstance(v, (int, float)) or isinstance(v, bool) or v < 0:
                raise SettingsError(f"{k} must be a non-negative number")
            if k.endswith("confidence") and v > 100:
                raise SettingsError(f"{k} must be between 0 and 100")
            out[k] = type(d)(v)
        elif isinstance(d, dict):
            if not isinstance(v, dict):
                raise SettingsError(f"{k} must be an object")
            bad = sorted(set(v) - set(d))
            if bad:
                raise SettingsError(f"{k}: unknown keys {', '.join(bad)}")
            for kk, vv in v.items():
                if not isinstance(vv, (int, float)) or isinstance(vv, bool) or vv < 0:
                    raise SettingsError(f"{k}.{kk} must be a non-negative number")
                if k.endswith("_weights") and vv > 1:
                    raise SettingsError(f"{k}.{kk} must be between 0 and 1")
            out[k] = v
    return out


def put_settings(session: Session, org_id: uuid.UUID, values: dict, actor_label: str | None = None) -> dict:
    clean = validate(values)
    set_tenant(session, org_id)
    row = session.execute(select(TipSettings).where(TipSettings.organization_id == org_id)) \
        .scalar_one_or_none()
    if row is None:
        row = TipSettings(organization_id=org_id, values={})
        session.add(row)
    merged = dict(row.values or {})
    for k, v in clean.items():
        merged[k] = {**(merged.get(k) or {}), **v} if isinstance(v, dict) else v
    row.values = merged
    row.updated_at = dt.datetime.now(UTC)
    row.updated_by_label = actor_label
    session.flush()
    invalidate(org_id)
    return get_settings(session, org_id, fresh=True)


def bump_generation(session: Session, org_id: uuid.UUID) -> None:
    set_tenant(session, org_id)
    row = session.execute(select(TipSettings).where(TipSettings.organization_id == org_id)) \
        .scalar_one_or_none()
    if row is None:
        row = TipSettings(organization_id=org_id, values={}, index_generation=1)
        session.add(row)
    else:
        row.index_generation = (row.index_generation or 0) + 1
    session.flush()


def generation(session: Session, org_id: uuid.UUID) -> int:
    set_tenant(session, org_id)
    return int(session.execute(select(TipSettings.index_generation)
                               .where(TipSettings.organization_id == org_id)).scalar() or 0)


assert set(DEFAULTS["decay_half_life_days"]) == set(TYPES)
assert set(DEFAULTS["default_lifetime_days"]) == set(TYPES)
