"""Periodic job of the identity module (ModuleSpec.jobs; run by `veyrs jobs run-due`)."""
from __future__ import annotations

import datetime as dt
import logging

from ...db import SessionLocal
from . import service

log = logging.getLogger("veyrs.identity.jobs")


def collect_due() -> str:
    """Collect every enabled directory whose interval has elapsed, tenant by tenant."""
    now = dt.datetime.now(dt.timezone.utc)
    done = failed = 0
    with SessionLocal() as session:
        orgs = service.organization_ids(session)
    for org_id in orgs:
        with SessionLocal() as session:
            for directory in service.due_directories(session, org_id, now):
                try:
                    outcome = service.collect_directory(session, org_id, directory, now=now)
                    session.commit()
                except Exception:  # noqa: BLE001 - one directory must not stop the others
                    session.rollback()
                    log.exception("identity collection of directory %s crashed", directory.id)
                    failed += 1
                    continue
                if outcome["status"] == "failed":
                    failed += 1
                else:
                    done += 1
    return f"{done} directories collected, {failed} failed"
