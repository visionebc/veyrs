"""Security events: tenant settings, sources, trusted networks (the logic behind api.py).

Public functions other modules may call (all tolerate the module being off -
check ``veyrs.modules.is_enabled("events")`` first if you must not write):

* ``get_settings(session, org_id) -> dict`` - effective tenant settings.
* ``is_trusted(session, org_id, ip) -> bool`` - inside a trusted network?
* ``trusted_networks(session, org_id)`` / ``sources(session, org_id)``.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import re
import time
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import SessionLocal, set_tenant
from ...models.tenancy import Organization
from .config import events_settings
from .models import EventSettings, EventSource, TrustedNetwork
from .parsers import KINDS
from .parsers.jsonmap import compile_path, valid_field_name

UTC = dt.timezone.utc
ENTITY_TYPES = ("user", "host", "ip", "asset", "application", "service", "indicator", "technique")

DEFAULT_SETTINGS: dict[str, Any] = {
    "retention_days": None,             # None = the installation cap
    "dedupe_window_seconds": 300,
    "rba_half_life_hours": 24.0,
    "rba_window_hours": 24.0,
    "rba_thresholds": {"user": 100.0, "host": 100.0, "ip": 80.0, "asset": 100.0,
                       "application": 100.0, "service": 100.0, "indicator": 60.0,
                       "technique": 100.0},
    "query_max_days": 31,
    "query_max_days_admin": 400,
    "query_max_rows": 10000,
    "query_timeout_seconds": 30,
    "silent_after_minutes": 60,
}

_BOUNDS: dict[str, tuple[float, float]] = {
    "retention_days": (1, 3650), "dedupe_window_seconds": (0, 86400),
    "rba_half_life_hours": (0.25, 24 * 90), "rba_window_hours": (0.25, 24 * 30),
    "query_max_days": (1, 3650), "query_max_days_admin": (1, 3650),
    "query_max_rows": (1, 50000), "query_timeout_seconds": (1, 300),
    "silent_after_minutes": (1, 7 * 24 * 60),
}
_INT_KEYS = {"retention_days", "dedupe_window_seconds", "query_max_days", "query_max_days_admin",
             "query_max_rows", "query_timeout_seconds", "silent_after_minutes"}


class EventsError(ValueError):
    """A request the module refuses (422)."""


# --------------------------------------------------------------------------
# tenant settings
# --------------------------------------------------------------------------
_settings_cache: dict[uuid.UUID, tuple[float, dict]] = {}
SETTINGS_TTL = 30.0


def _stored(session: Session, org_id: uuid.UUID) -> EventSettings | None:
    set_tenant(session, org_id)
    return session.execute(
        select(EventSettings).where(EventSettings.organization_id == org_id)
    ).scalar_one_or_none()


def get_settings(session: Session, org_id: uuid.UUID, *, fresh: bool = False) -> dict:
    """Effective settings: defaults, overlaid by the tenant's, capped by the installation."""
    now = time.monotonic()
    hit = _settings_cache.get(org_id)
    if hit and not fresh and now - hit[0] < SETTINGS_TTL:
        return hit[1]
    row = _stored(session, org_id)
    values = {**DEFAULT_SETTINGS, "rba_thresholds": dict(DEFAULT_SETTINGS["rba_thresholds"])}
    for k, v in ((row.values or {}) if row else {}).items():
        if k == "rba_thresholds" and isinstance(v, dict):
            values["rba_thresholds"].update(v)
        elif k in values:
            values[k] = v
    cap = events_settings().events_retention_days
    values["retention_days"] = min(int(values["retention_days"] or cap), cap)
    _settings_cache[org_id] = (now, values)
    return values


def validate_settings(patch: dict) -> dict:
    out: dict[str, Any] = {}
    for key, value in patch.items():
        if key not in DEFAULT_SETTINGS:
            raise EventsError(f"unknown setting {key!r}")
        if key == "rba_thresholds":
            if not isinstance(value, dict):
                raise EventsError("rba_thresholds must be an object")
            th = {}
            for et, n in value.items():
                if et not in ENTITY_TYPES:
                    raise EventsError(f"unknown entity type {et!r} in rba_thresholds")
                if not isinstance(n, (int, float)) or isinstance(n, bool) or not 1 <= n <= 100000:
                    raise EventsError(f"threshold for {et} must be a number 1..100000")
                th[et] = float(n)
            out[key] = th
            continue
        if value is None and key == "retention_days":
            out[key] = None
            continue
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise EventsError(f"{key} must be a number")
        lo, hi = _BOUNDS[key]
        if not lo <= value <= hi:
            raise EventsError(f"{key} must be between {lo:g} and {hi:g}")
        out[key] = int(value) if key in _INT_KEYS else float(value)
    if "retention_days" in out and out["retention_days"] is not None:
        cap = events_settings().events_retention_days
        if out["retention_days"] > cap:
            raise EventsError(f"retention_days cannot exceed the installation cap ({cap} days, "
                              "VEYRS_EVENTS_RETENTION_DAYS)")
    return out


def put_settings(session: Session, org_id: uuid.UUID, patch: dict) -> tuple[dict, dict]:
    """Merge ``patch`` into the tenant's settings. Returns (before, after) stored values."""
    clean = validate_settings(patch)
    row = _stored(session, org_id)
    before = dict(row.values or {}) if row else {}
    after = dict(before)
    for k, v in clean.items():
        if k == "rba_thresholds":
            after[k] = {**(before.get(k) or {}), **v}
        else:
            after[k] = v
    if row is None:
        row = EventSettings(organization_id=org_id, values=after)
        session.add(row)
    else:
        row.values = after
    session.flush()
    _settings_cache.pop(org_id, None)
    return before, after


def invalidate_settings(org_id: uuid.UUID | None = None) -> None:
    if org_id is None:
        _settings_cache.clear()
    else:
        _settings_cache.pop(org_id, None)


# --------------------------------------------------------------------------
# tenants (installation-wide work iterates them; RLS is per tenant)
# --------------------------------------------------------------------------
def organization_ids(session: Session) -> list[uuid.UUID]:
    return list(session.execute(
        select(Organization.id).where(Organization.is_active.is_(True)).order_by(Organization.id)
    ).scalars())


# --------------------------------------------------------------------------
# sources
# --------------------------------------------------------------------------
_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,78}[a-z0-9]$|^[a-z0-9]$")


def slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:80].strip("-")
    return s or "source"


def normalize_senders(values: list) -> list[str]:
    out = []
    for v in values or []:
        s = str(v).strip()
        if not s:
            continue
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            raise EventsError(f"{s!r} is not an IP address or CIDR") from None
        if net.num_addresses > 65536:
            raise EventsError(f"{s}: sender ranges larger than /16 (IPv4) are refused")
        out.append(str(net))
    return sorted(set(out))


def validate_field_map(fmap: dict) -> dict:
    if not isinstance(fmap, dict):
        raise EventsError("field_map must be an object")
    if len(fmap) > 200:
        raise EventsError("field_map has too many entries (max 200)")
    out = {}
    for field, expr in fmap.items():
        if not valid_field_name(field):
            raise EventsError(f"field_map: {field!r} is not a valid field name")
        if not isinstance(expr, str):
            raise EventsError(f"field_map: the expression for {field} must be a string")
        try:
            compile_path(expr)
        except ValueError as exc:
            raise EventsError(f"field_map: {field}: {exc}") from None
        out[field] = expr
    return out


def sender_claims(session: Session) -> list[tuple[ipaddress._BaseNetwork, uuid.UUID, uuid.UUID]]:
    """Every (network, organization, source) of every tenant's enabled sources.

    Installation-wide by necessity (the syslog receiver maps a sender address
    to a tenant). Reads each tenant under its own RLS binding; never returns
    anything but ids and networks.
    """
    claims = []
    for org_id in organization_ids(session):
        set_tenant(session, org_id)
        for src_id, senders in session.execute(
            select(EventSource.id, EventSource.sender_ips).where(
                EventSource.organization_id == org_id, EventSource.enabled.is_(True))
        ):
            for s in senders or []:
                try:
                    claims.append((ipaddress.ip_network(s, strict=False), org_id, src_id))
                except ValueError:
                    continue
    set_tenant(session, None)
    return claims


def check_sender_conflicts(org_id: uuid.UUID, senders: list[str],
                           source_id: uuid.UUID | None = None) -> None:
    """Refuse a sender range that overlaps another tenant's (or another own source's).

    Uses its own session: the check reads every tenant, and must not leave the
    caller's session bound to anybody else.
    """
    if not senders:
        return
    nets = [ipaddress.ip_network(s, strict=False) for s in senders]
    with SessionLocal() as other:
        claims = sender_claims(other)
    for net in nets:
        for claimed, claim_org, claim_src in claims:
            if claimed.version != net.version or not claimed.overlaps(net):
                continue
            if claim_org != org_id:
                raise EventsError(f"{net} overlaps a sender address that another organization "
                                  "already receives events from")
            if claim_src != source_id:
                raise EventsError(f"{net} overlaps the sender addresses of another source of "
                                  "this organization")


def source_health(src: EventSource) -> dict:
    return {
        "status": src.health_status if src.enabled else "disabled",
        "last_event_at": src.last_event_at.isoformat() if src.last_event_at else None,
        "events_total": int(src.events_total or 0),
        "parse_errors_total": int(src.parse_errors_total or 0),
        "dropped_total": int(src.dropped_total or 0),
        "duplicates_total": int(src.duplicates_total or 0),
        "silent_since": src.silent_since.isoformat() if src.silent_since else None,
        "last_error": src.last_error, "last_error_at":
            src.last_error_at.isoformat() if src.last_error_at else None,
        "checked_at": src.health_checked_at.isoformat() if src.health_checked_at else None,
    }


def source_as_dict(src: EventSource, rates: dict | None = None) -> dict:
    health = source_health(src)
    health.update(rates or {"events_per_min": 0.0, "parse_error_rate": 0.0})
    return {
        "id": str(src.id), "name": src.name, "slug": src.slug, "kind": src.kind,
        "description": src.description, "enabled": src.enabled,
        "sender_ips": list(src.sender_ips or []), "field_map": dict(src.field_map or {}),
        "dataset": src.dataset, "timezone": src.timezone, "options": dict(src.options or {}),
        "expected_interval_minutes": src.expected_interval_minutes,
        "created_at": src.created_at.isoformat() if src.created_at else None,
        "updated_at": src.updated_at.isoformat() if src.updated_at else None,
        "health": health,
    }


def resolve_source(session: Session, org_id: uuid.UUID, ref: str | None) -> EventSource | None:
    """A source by id or slug (None when ``ref`` is empty)."""
    if not ref:
        return None
    set_tenant(session, org_id)
    q = select(EventSource).where(EventSource.organization_id == org_id)
    try:
        q = q.where(EventSource.id == uuid.UUID(str(ref)))
    except ValueError:
        q = q.where(EventSource.slug == str(ref).lower())
    return session.execute(q).scalar_one_or_none()


def validate_source(values: dict) -> dict:
    out = dict(values)
    if "kind" in out and out["kind"] not in KINDS:
        raise EventsError(f"kind must be one of {', '.join(KINDS)}")
    if "slug" in out and out["slug"] is not None:
        out["slug"] = str(out["slug"]).lower()
        if not _SLUG.match(out["slug"]):
            raise EventsError("slug: lower-case letters, digits and dashes, 1-80 characters")
    if "sender_ips" in out:
        out["sender_ips"] = normalize_senders(out["sender_ips"] or [])
    if "field_map" in out:
        out["field_map"] = validate_field_map(out["field_map"] or {})
    if out.get("timezone"):
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
        try:
            ZoneInfo(out["timezone"])
        except (ZoneInfoNotFoundError, ValueError):
            raise EventsError(f"unknown time zone {out['timezone']!r}") from None
    if out.get("dataset") is not None:
        ds = str(out["dataset"]).strip().lower()
        if ds and not re.match(r"^[a-z0-9_]+(\.[a-z0-9_]+){0,5}$", ds):
            raise EventsError("dataset: lower-case dotted name, e.g. myapp.audit")
        out["dataset"] = ds or None
    if "options" in out and not isinstance(out["options"] or {}, dict):
        raise EventsError("options must be an object")
    return out


# --------------------------------------------------------------------------
# trusted networks
# --------------------------------------------------------------------------
def normalize_cidr(value: str) -> str:
    try:
        return str(ipaddress.ip_network(str(value).strip(), strict=False))
    except ValueError:
        raise EventsError(f"{value!r} is not an IP address or CIDR") from None


def trusted_networks(session: Session, org_id: uuid.UUID) -> list[TrustedNetwork]:
    set_tenant(session, org_id)
    return list(session.execute(select(TrustedNetwork).where(
        TrustedNetwork.organization_id == org_id).order_by(TrustedNetwork.cidr)).scalars())


def trusted_set(session: Session, org_id: uuid.UUID) -> list[ipaddress._BaseNetwork]:
    out = []
    for row in trusted_networks(session, org_id):
        try:
            out.append(ipaddress.ip_network(row.cidr, strict=False))
        except ValueError:
            continue
    return out


def ip_in(nets: list, ip: str | None) -> bool:
    if not ip or not nets:
        return False
    try:
        addr = ipaddress.ip_address(str(ip).split("/")[0])
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in nets)


def is_trusted(session: Session, org_id: uuid.UUID, ip: str) -> bool:
    """Public: is ``ip`` inside one of the tenant's trusted networks?"""
    return ip_in(trusted_set(session, org_id), ip)


def trusted_as_dict(row: TrustedNetwork) -> dict:
    return {"id": str(row.id), "cidr": row.cidr, "reason": row.reason,
            "created_by_label": row.created_by_label,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None}
