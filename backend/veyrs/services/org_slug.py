"""The organization slug, and changing it (0.52.0).

The slug is what people type in the Organization field at sign-in, and it is
in URLs other systems keep: the Sentinel blocklist a FortiGate fetches
(`/sentinel/feed/{slug}/...`), SOAR inbound webhooks and the SSO start route.
Changing it must therefore not lock anybody out nor silently break a firewall
feed. The old slug is kept in `organizations.settings["previous_slugs"]` and
keeps resolving here, wherever a slug comes from outside.

Resolution order: an exact slug wins over an alias, so an alias can never
shadow another organization's real slug. A new slug may not be any other
organization's slug or alias.
"""
from __future__ import annotations

import datetime as dt
import re
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models.tenancy import Organization

SETTINGS_KEY = "previous_slugs"
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,79}$")
#: Old slugs kept per organization. Enough for a few renames; the oldest drop.
KEEP = 5


class SlugError(ValueError):
    """The requested slug is malformed or taken."""


def normalise(slug: str | None) -> str:
    return (slug or "").strip().lower()


def find(session: Session, slug: str | None) -> Organization | None:
    """The organization a slug names: by its slug, else by a previous one."""
    value = normalise(slug)
    if not value:
        return None
    org = session.execute(
        select(Organization).where(Organization.slug == value)
    ).scalars().first()
    if org is not None:
        return org
    return session.execute(
        select(Organization).where(Organization.settings[SETTINGS_KEY].contains([value]))
        .order_by(Organization.created_at)
    ).scalars().first()


def previous(organization: Organization | None) -> list[str]:
    if organization is None:
        return []
    return [str(s) for s in (organization.settings or {}).get(SETTINGS_KEY) or []]


def change(session: Session, organization_id: uuid.UUID, new_slug: str) -> dict[str, Any]:
    """Rename the slug; the old one becomes an alias. Returns before/after."""
    org = session.get(Organization, organization_id)
    if org is None:
        raise SlugError("organization not found")
    value = normalise(new_slug)
    if not SLUG_RE.match(value):
        raise SlugError("a slug is 2-80 characters: lower-case letters, digits and hyphens, "
                        "starting with a letter or digit")
    old = org.slug
    if value == old:
        return {"from": old, "to": old, "previous_slugs": previous(org), "changed": False}
    owner = find(session, value)
    if owner is not None and owner.id != org.id:
        raise SlugError("another organization already uses that slug")
    kept = [s for s in previous(org) if s != value]
    kept = ([old] + [s for s in kept if s != old])[:KEEP]
    stored = dict(org.settings or {})
    stored[SETTINGS_KEY] = kept
    stored["slug_changed_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    org.settings = stored            # reassigned: JSONB edits in place are not tracked
    org.slug = value
    session.flush()
    return {"from": old, "to": value, "previous_slugs": kept, "changed": True}
