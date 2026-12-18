"""Per-tenant case settings (``case_settings``; absent = defaults)."""
from __future__ import annotations

import copy
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import set_tenant
from .models import SEVERITIES, CaseSettings

DEFAULTS: dict[str, Any] = {
    #: Automatic grouping of new alerts into cases.
    "grouping": {"enabled": True, "window_seconds": 3600, "min_severity": "medium",
                 "entity_types": ["user", "host", "ip", "asset"]},
    #: Minutes to acknowledge / to resolve, per severity.
    "sla": {"critical": {"ack_minutes": 15, "resolve_minutes": 240},
            "high": {"ack_minutes": 60, "resolve_minutes": 1440},
            "medium": {"ack_minutes": 240, "resolve_minutes": 4320},
            "low": {"ack_minutes": 1440, "resolve_minutes": 10080},
            "informational": {"ack_minutes": 2880, "resolve_minutes": 20160}},
    #: Severities whose cases cannot be closed without a completed review.
    "require_review_for": ["critical", "high"],
    #: Notifications (in-app and e-mail through the notification service).
    "notify_assignee": True,
    "notify_team_on_escalation": True,
    "default_team_id": None,
}


class CaseSettingsError(ValueError):
    pass


def get_settings(session: Session, org_id: uuid.UUID) -> dict[str, Any]:
    set_tenant(session, org_id)
    row = session.execute(select(CaseSettings).where(CaseSettings.organization_id == org_id)
                          ).scalar_one_or_none()
    values = copy.deepcopy(DEFAULTS)
    stored = (row.values or {}) if row else {}
    for key, value in stored.items():
        if key not in DEFAULTS:
            continue
        if isinstance(DEFAULTS[key], dict) and isinstance(value, dict):
            values[key] = {**values[key], **value}
        else:
            values[key] = value
    return values


def validate(changes: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in changes.items():
        if key not in DEFAULTS:
            raise CaseSettingsError(f"unknown setting {key!r}")
        if key == "grouping":
            if not isinstance(value, dict):
                raise CaseSettingsError("grouping must be an object")
            g = {}
            if "enabled" in value:
                g["enabled"] = bool(value["enabled"])
            if "window_seconds" in value:
                w = value["window_seconds"]
                if isinstance(w, bool) or not isinstance(w, int) or not 60 <= w <= 7 * 86400:
                    raise CaseSettingsError("grouping.window_seconds must be 60..604800")
                g["window_seconds"] = w
            if "min_severity" in value:
                if value["min_severity"] not in SEVERITIES:
                    raise CaseSettingsError("grouping.min_severity must be a severity")
                g["min_severity"] = value["min_severity"]
            if "entity_types" in value:
                types = value["entity_types"]
                if not isinstance(types, list) or not all(isinstance(t, str) and t for t in types):
                    raise CaseSettingsError("grouping.entity_types must be a list of entity types")
                g["entity_types"] = types[:12]
            out[key] = g
        elif key == "sla":
            if not isinstance(value, dict):
                raise CaseSettingsError("sla must be an object per severity")
            s = {}
            for sev, v in value.items():
                if sev not in SEVERITIES or not isinstance(v, dict):
                    raise CaseSettingsError(f"sla.{sev}: unknown severity")
                a, r = v.get("ack_minutes"), v.get("resolve_minutes")
                for n in (a, r):
                    if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= 525600:
                        raise CaseSettingsError(f"sla.{sev}: minutes must be 1..525600")
                if r < a:
                    raise CaseSettingsError(f"sla.{sev}: resolve must not be shorter than acknowledge")
                s[sev] = {"ack_minutes": a, "resolve_minutes": r}
            out[key] = s
        elif key == "require_review_for":
            if not isinstance(value, list) or any(v not in SEVERITIES for v in value):
                raise CaseSettingsError("require_review_for must be a list of severities")
            out[key] = value
        elif key in ("notify_assignee", "notify_team_on_escalation"):
            if not isinstance(value, bool):
                raise CaseSettingsError(f"{key} must be true or false")
            out[key] = value
        elif key == "default_team_id":
            if value is not None:
                try:
                    value = str(uuid.UUID(str(value)))
                except ValueError:
                    raise CaseSettingsError("default_team_id must be a team id") from None
            out[key] = value
    return out


def put_settings(session: Session, org_id: uuid.UUID, changes: dict[str, Any]) -> dict[str, Any]:
    clean = validate(changes)
    set_tenant(session, org_id)
    row = session.execute(select(CaseSettings).where(CaseSettings.organization_id == org_id)
                          ).scalar_one_or_none()
    if row is None:
        row = CaseSettings(organization_id=org_id, values={})
        session.add(row)
    merged = dict(row.values or {})
    for k, v in clean.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = {**merged[k], **v}
        else:
            merged[k] = v
    row.values = merged
    session.flush()
    return get_settings(session, org_id)
