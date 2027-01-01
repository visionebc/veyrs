"""Periodic job of the cloud module (run by `veyrs jobs run-due` while the module is on)."""
from __future__ import annotations

import logging

from ...db import SessionLocal, set_tenant
from . import service

log = logging.getLogger("veyrs.cloud.jobs")


def collect_due() -> str:
    """Collect every enabled cluster whose interval elapsed, tenant by tenant."""
    ok = failed = 0
    with SessionLocal() as session:
        org_ids = service.organization_ids(session)
    for org_id in org_ids:
        with SessionLocal() as session:
            set_tenant(session, org_id)
            for cluster in service.due_clusters(session, org_id):
                try:
                    analysis = service.collect_cluster(session, org_id, cluster, actor_label="cloud.collect")
                    session.commit()
                except Exception:  # noqa: BLE001 - one cluster must not stop the others
                    session.rollback()
                    log.exception("cloud.collect: cluster %s failed", cluster.id)
                    failed += 1
                    continue
                if analysis is None:
                    failed += 1
                else:
                    ok += 1
    return f"{ok} clusters collected, {failed} failed"
