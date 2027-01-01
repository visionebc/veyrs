"""NVD API key set in the console (0.93.6).

Installation-wide (the CVE corpus has no tenant column), stored sealed in
``installation_settings["nvd_api_key"]`` and read by the intel worker at each
NVD pull, so a change needs no restart and reaches every node. A key stored
here wins over ``VEYRS_NVD_API_KEY`` in ``.env``; with neither, NVD is called
without a key (5 instead of 50 requests per 30 s: slower, not broken).
The key itself is never returned by the API.
"""
from __future__ import annotations

import datetime as dt
import re

from ..config import settings

SETTINGS_KEY = "nvd_api_key"
REQUEST_URL = "https://nvd.nist.gov/developers/request-an-api-key"
#: NVD issues UUID-shaped keys; anything else is a paste error.
_KEY_RE = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")


class NvdKeyError(ValueError):
    """The submitted key cannot be used; the message says why."""


def _row(session):
    from ..models.web_tls import InstallationSetting
    return session.get(InstallationSetting, SETTINGS_KEY)


def _stored(session) -> str:
    from ..security import secrets
    row = _row(session)
    sealed = (row.value or {}).get("key") if row is not None else None
    return (secrets.decrypt(sealed) or "") if sealed else ""


def current() -> str:
    """The key for the next NVD request: console, else environment, else ""."""
    from ..db import SessionLocal
    try:
        with SessionLocal() as session:
            key = _stored(session)
    except Exception:  # noqa: BLE001 - an unreadable setting must not stop the sync
        key = ""
    return key or settings.nvd_api_key


def overview(session) -> dict:
    row = _row(session)
    in_console = bool(row is not None and (row.value or {}).get("key"))
    source = "console" if in_console else ("environment" if settings.nvd_api_key else "none")
    return {
        "source": source,
        "has_key": source != "none",
        "requests_per_30s": 50 if source != "none" else 5,
        "updated_at": row.updated_at.isoformat() if in_console and row.updated_at else None,
        "updated_by": row.updated_by_label if in_console else None,
        "request_url": REQUEST_URL,
    }


def save(session, key: str | None, *, actor_label: str | None) -> str | None:
    """Store (key) or remove ("") the console key; returns "set" / "cleared" /
    None (nothing changed) for the audit record -- never the key."""
    from ..models.web_tls import InstallationSetting
    from ..security import secrets

    key = (key or "").strip()
    if key and not _KEY_RE.fullmatch(key):
        raise NvdKeyError("not an NVD API key: expected xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx "
                          "as in the activation e-mail")
    row = _row(session)
    had = bool(row is not None and (row.value or {}).get("key"))
    if not key and not had:
        return None
    if row is None:
        row = InstallationSetting(key=SETTINGS_KEY, value={})
        session.add(row)
    row.value = {"key": secrets.encrypt(key) if key else None}
    row.updated_at = dt.datetime.now(dt.timezone.utc)
    row.updated_by_label = (actor_label or "")[:255] or None
    return "set" if key else "cleared"
