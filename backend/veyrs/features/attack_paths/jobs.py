"""Periodic job of the attack-paths module."""
from __future__ import annotations

import logging

from sqlalchemy import select

from ...db import SessionLocal
from ...models import Organization
from . import service

log = logging.getLogger("veyrs.attack_paths.jobs")


def recompute() -> str:
    tenants = paths = 0
    failed: list[str] = []
    with SessionLocal() as session:
        orgs = list(session.execute(select(Organization.id).where(
            Organization.is_active.is_(True)).order_by(Organization.id)).scalars())
        for org_id in orgs:
            try:
                snap = service.recompute(session, org_id, trigger="schedule")
                session.commit()
            except Exception as exc:  # noqa: BLE001 - one tenant must not stop the others
                session.rollback()
                log.exception("attack path recompute failed for %s", org_id)
                failed.append(f"{org_id}: {type(exc).__name__}")
                continue
            tenants += 1
            paths += snap.stats.get("paths", 0)
    tail = f"; failed: {', '.join(failed)[:300]}" if failed else ""
    return f"{tenants} tenant graph(s) rebuilt, {paths} potential path(s){tail}"
