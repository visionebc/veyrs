"""Jobs of the DNS and connections review (run by `veyrs jobs run-due` while the module is on)."""
from __future__ import annotations

import datetime as dt
import logging

from ...db import SessionLocal
from ..events.service import organization_ids
from . import lists as address_lists
from . import service

log = logging.getLogger("veyrs.dns_review.jobs")


def review(now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(dt.timezone.utc)
    done = queries = found = failed = 0
    with SessionLocal() as session:
        orgs = organization_ids(session)
    for org in orgs:
        with SessionLocal() as session:
            try:
                out = service.run_due(session, org, now)
                session.commit()
            except Exception:  # noqa: BLE001 - one organization's failure never stops the others
                session.rollback()
                log.exception("DNS review failed for %s", org)
                failed += 1
                continue
        if out:
            done, queries, found = done + 1, queries + out["queries"], found + out["findings"]
    return f"{done} organization(s) reviewed, {queries} questions, {found} findings, {failed} failed"


def lists() -> str:
    return address_lists.refresh()
