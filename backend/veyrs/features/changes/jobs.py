"""Change management job (ModuleSpec.jobs; `veyrs jobs run-due`).

`changes.verification` decides changes whose verification rescans have
finished: all findings fixed -> verified (findings advance to verified);
anything still open -> failed; a scan that did not succeed -> inconclusive
(a person records the result).
"""
from __future__ import annotations

import logging

from ...db import SessionLocal
from ..soar.engine import organization_ids
from . import service

log = logging.getLogger("veyrs.changes.jobs")


def verification() -> str:
    totals = {"passed": 0, "failed": 0, "waiting": 0, "inconclusive": 0}
    with SessionLocal() as session:
        for org_id in organization_ids(session):
            try:
                for k, v in service.evaluate_verifications(session, org_id).items():
                    totals[k] += v
                session.commit()
            except Exception:  # noqa: BLE001 - one tenant must not stop the others
                log.exception("change verification failed for %s", org_id)
                session.rollback()
    return ", ".join(f"{v} {k}" for k, v in totals.items())
