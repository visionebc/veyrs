"""Maintenance windows: the shared "this noise is planned" concept.

VEYRS had no maintenance-window model (tickets, changes, workflow and SLA were
checked), so this module owns `maintenance_windows` and exposes the public
functions other modules use:

    from veyrs.features.events import maintenance
    maintenance.in_maintenance(session, org_id, at=ts, asset_id=..., host=..., ip=...)
    maintenance.active_windows(session, org_id, at)
    maintenance.is_active(window, at) / maintenance.next_start(window, at)

Recurrence: ``one_off`` (``starts_at`` .. ``ends_at``) and ``weekly``
(``weekdays`` 0 = Monday, ``start_time`` HH:MM local to ``timezone``,
``duration_minutes``; optionally bounded by ``starts_at`` / ``ends_at``). A
weekly window may run past midnight; durations up to 7 days.

Scope: a window applies to an event when its ``asset_ids`` contain the event's
resolved asset, its ``hostnames`` contain ``host.name`` (case-insensitive), or
one of its ``cidrs`` contains ``host.ip``, ``destination.ip`` or ``source.ip``.
All three lists empty = the whole tenant.

Event ingestion only FLAGS events (`veyrs.in_maintenance`); what a flag means
(suppress, downgrade, annotate) is the consuming module's decision.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import re
import uuid
from typing import Any, Iterable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import set_tenant
from .models import MaintenanceWindow

UTC = dt.timezone.utc
KINDS = ("one_off", "weekly")
_HHMM = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])$")
MAX_DURATION_MINUTES = 7 * 24 * 60


class WindowError(ValueError):
    pass


def _tz(name: str | None) -> dt.tzinfo:
    try:
        return ZoneInfo(name or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        return UTC


def _aware(value: dt.datetime | None) -> dt.datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _occurrences(w: MaintenanceWindow, around: dt.datetime, back_days: int, ahead_days: int):
    tz = _tz(w.timezone)
    hh, mm = (int(x) for x in (w.start_time or "00:00").split(":"))
    duration = dt.timedelta(minutes=int(w.duration_minutes or 0))
    local = around.astimezone(tz)
    days = set(int(d) for d in (w.weekdays or []))
    for offset in range(-back_days, ahead_days + 1):
        day = local.date() + dt.timedelta(days=offset)
        if day.weekday() not in days:
            continue
        start = dt.datetime(day.year, day.month, day.day, hh, mm, tzinfo=tz).astimezone(UTC)
        yield start, start + duration


def _bounded(w: MaintenanceWindow, start: dt.datetime, end: dt.datetime) -> bool:
    lo, hi = _aware(w.starts_at), _aware(w.ends_at)
    if lo is not None and end <= lo:
        return False
    if hi is not None and start >= hi:
        return False
    return True


def is_active(w: MaintenanceWindow, at: dt.datetime) -> bool:
    if not w.enabled:
        return False
    at = _aware(at)
    if w.kind == "one_off":
        lo, hi = _aware(w.starts_at), _aware(w.ends_at)
        return lo is not None and hi is not None and lo <= at < hi
    if w.kind == "weekly":
        for start, end in _occurrences(w, at, 8, 0):
            if start <= at < end and _bounded(w, start, end):
                lo, hi = _aware(w.starts_at), _aware(w.ends_at)
                if (lo is None or at >= lo) and (hi is None or at < hi):
                    return True
    return False


def next_start(w: MaintenanceWindow, at: dt.datetime) -> dt.datetime | None:
    """The next start strictly after ``at`` (None if there is none)."""
    if not w.enabled:
        return None
    at = _aware(at)
    if w.kind == "one_off":
        lo = _aware(w.starts_at)
        return lo if lo is not None and lo > at else None
    for start, end in sorted(_occurrences(w, at, 0, 8)):
        if start > at and _bounded(w, start, end):
            return start
    return None


def matches_scope(w: MaintenanceWindow, *, asset_id: Any = None, host: str | None = None,
                  ips: Iterable[str] = ()) -> bool:
    assets = {str(a) for a in (w.asset_ids or [])}
    hosts = {str(h).lower() for h in (w.hostnames or [])}
    cidrs = list(w.cidrs or [])
    if not assets and not hosts and not cidrs:
        return True
    if asset_id is not None and str(asset_id) in assets:
        return True
    if host and host.lower() in hosts:
        return True
    for ip in ips:
        if not ip:
            continue
        try:
            addr = ipaddress.ip_address(str(ip).split("/")[0])
        except ValueError:
            continue
        for c in cidrs:
            try:
                if addr in ipaddress.ip_network(c, strict=False):
                    return True
            except ValueError:
                continue
    return False


def windows(session: Session, organization_id: uuid.UUID, *, enabled_only: bool = True
            ) -> list[MaintenanceWindow]:
    set_tenant(session, organization_id)
    q = select(MaintenanceWindow).where(MaintenanceWindow.organization_id == organization_id)
    if enabled_only:
        q = q.where(MaintenanceWindow.enabled.is_(True))
    return list(session.execute(q.order_by(MaintenanceWindow.name)).scalars())


def active_windows(session: Session, organization_id: uuid.UUID,
                   at: dt.datetime | None = None) -> list[MaintenanceWindow]:
    at = _aware(at) or dt.datetime.now(UTC)
    return [w for w in windows(session, organization_id) if is_active(w, at)]


def in_maintenance(session: Session, organization_id: uuid.UUID, *, at: dt.datetime | None = None,
                   asset_id: Any = None, host: str | None = None, ip: str | None = None,
                   cached: list[MaintenanceWindow] | None = None) -> bool:
    """Public: is this asset/host/address inside an active window at ``at``?"""
    at = _aware(at) or dt.datetime.now(UTC)
    candidates = cached if cached is not None else windows(session, organization_id)
    return any(is_active(w, at) and matches_scope(w, asset_id=asset_id, host=host,
                                                   ips=[ip] if ip else [])
               for w in candidates)


def validate(values: dict) -> dict:
    """Check and normalize a create/patch payload (merged with the current row)."""
    kind = values.get("kind") or "one_off"
    if kind not in KINDS:
        raise WindowError(f"kind must be one of {', '.join(KINDS)}")
    out = dict(values)
    out["kind"] = kind
    for key in ("starts_at", "ends_at"):
        if out.get(key) is not None:
            out[key] = _aware(out[key])
    if out.get("timezone"):
        try:
            ZoneInfo(out["timezone"])
        except (ZoneInfoNotFoundError, ValueError):
            raise WindowError(f"unknown time zone {out['timezone']!r}") from None
    if kind == "one_off":
        if out.get("starts_at") is None or out.get("ends_at") is None:
            raise WindowError("a one-off window needs starts_at and ends_at")
        if out["ends_at"] <= out["starts_at"]:
            raise WindowError("ends_at must be after starts_at")
    else:
        days = out.get("weekdays") or []
        if not days or any(not isinstance(d, int) or isinstance(d, bool) or not 0 <= d <= 6
                           for d in days):
            raise WindowError("a weekly window needs weekdays (0 = Monday .. 6 = Sunday)")
        out["weekdays"] = sorted(set(days))
        if not _HHMM.match(str(out.get("start_time") or "")):
            raise WindowError("start_time must be HH:MM (24 h)")
        minutes = out.get("duration_minutes")
        if not isinstance(minutes, int) or not 1 <= minutes <= MAX_DURATION_MINUTES:
            raise WindowError(f"duration_minutes must be 1..{MAX_DURATION_MINUTES}")
        if out.get("starts_at") and out.get("ends_at") and out["ends_at"] <= out["starts_at"]:
            raise WindowError("ends_at must be after starts_at")
    out["asset_ids"] = [str(uuid.UUID(str(a))) for a in (out.get("asset_ids") or [])] \
        if _all_uuid(out.get("asset_ids") or []) else _bad("asset_ids must be asset UUIDs")
    out["hostnames"] = [str(h).strip()[:255] for h in (out.get("hostnames") or []) if str(h).strip()]
    cidrs = []
    for c in out.get("cidrs") or []:
        try:
            cidrs.append(str(ipaddress.ip_network(str(c).strip(), strict=False)))
        except ValueError:
            raise WindowError(f"{c!r} is not an address or CIDR") from None
    out["cidrs"] = cidrs
    return out


def _all_uuid(items: list) -> bool:
    try:
        for a in items:
            uuid.UUID(str(a))
    except ValueError:
        return False
    return True


def _bad(msg: str):
    raise WindowError(msg)


def as_dict(w: MaintenanceWindow, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(UTC)
    nxt = next_start(w, now)
    return {
        "id": str(w.id), "name": w.name, "description": w.description, "kind": w.kind,
        "starts_at": w.starts_at.isoformat() if w.starts_at else None,
        "ends_at": w.ends_at.isoformat() if w.ends_at else None,
        "weekdays": list(w.weekdays or []), "start_time": w.start_time,
        "duration_minutes": w.duration_minutes, "timezone": w.timezone,
        "asset_ids": list(w.asset_ids or []), "hostnames": list(w.hostnames or []),
        "cidrs": list(w.cidrs or []), "enabled": w.enabled,
        "active_now": is_active(w, now), "next_start": nxt.isoformat() if nxt else None,
        "created_by_label": w.created_by_label,
        "created_at": w.created_at.isoformat() if w.created_at else None,
        "updated_at": w.updated_at.isoformat() if w.updated_at else None,
    }
