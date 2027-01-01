"""Periodic jobs of the secrets-exposure module (run by `veyrs jobs run-due`).

`scan_queued` runs queued repository scans; `sync_findings` folds secret
findings of ordinary scanner imports. Both iterate the active tenants, each
under its own RLS binding, and return a one-line summary.
"""
from __future__ import annotations

import logging
import uuid

from sqlalchemy import select

from ...db import SessionLocal, set_tenant
from ...models import Asset, Organization
from ...security import secrets
from . import fetch, service
from .models import SecretRepository, SecretScanJob
from .scanner import Limits

log = logging.getLogger("veyrs.secrets_exposure.jobs")
MAX_JOBS_PER_TENANT = 5
MAX_JOBS_PER_RUN = 50


def _orgs(session) -> list[uuid.UUID]:  # noqa: ANN001
    return list(session.execute(select(Organization.id).where(
        Organization.is_active.is_(True)).order_by(Organization.id)).scalars())


def run_repository_job(session, org_id: uuid.UUID, job: SecretScanJob) -> SecretScanJob:  # noqa: ANN001
    """Run one queued repository scan to completion (status done or failed)."""
    set_tenant(session, org_id)
    repo = session.get(SecretRepository, job.repository_id) if job.repository_id else None
    job.status, job.started_at = "running", service.now()
    session.commit()
    set_tenant(session, org_id)
    try:
        if repo is None or repo.organization_id != org_id:
            raise fetch.FetchError("the repository no longer exists")
        token = secrets.decrypt(repo.token_enc) if repo.token_enc else None
        limits = Limits(max_total_bytes=max(1, min(repo.max_bytes * 4, 1024 * 1024 * 1024)))
        if repo.mode == "git":
            outcome = fetch.clone_and_scan(repo.url, branch=repo.branch, token=token,
                                           max_bytes=repo.max_bytes, limits=limits)
        else:
            outcome = fetch.scan_archive(repo.url, token=token, max_bytes=repo.max_bytes, limits=limits)
        del token
        asset = session.get(Asset, repo.asset_id) if repo.asset_id else None
        service.record_outcome(session, org_id, outcome, source="repo", repository=repo.name,
                               asset=asset, repository_id=repo.id, job=job)
        job.status = "done"
        repo.last_status, repo.last_error = "ok", None
    except (fetch.FetchError, secrets.SecretError) as exc:
        session.rollback()
        set_tenant(session, org_id)
        job = session.get(SecretScanJob, job.id)
        repo = session.get(SecretRepository, job.repository_id) if job.repository_id else None
        job.status, job.error = "failed", str(exc)[:1000]
        if repo is not None:
            repo.last_status, repo.last_error = "failed", str(exc)[:1000]
    except Exception as exc:  # noqa: BLE001 - one bad repository must not stop the queue
        log.error("secrets scan job %s failed: %s", job.id, exc.__class__.__name__)
        session.rollback()
        set_tenant(session, org_id)
        job = session.get(SecretScanJob, job.id)
        repo = session.get(SecretRepository, job.repository_id) if job.repository_id else None
        job.status, job.error = "failed", f"internal error ({exc.__class__.__name__})"
        if repo is not None:
            repo.last_status, repo.last_error = "failed", job.error
    job.finished_at = service.now()
    if repo is not None:
        repo.last_scan_at = job.finished_at
    session.commit()
    return job


def scan_queued() -> str:
    done = failed = 0
    with SessionLocal() as session:
        for org_id in _orgs(session):
            set_tenant(session, org_id)
            queued = session.execute(select(SecretScanJob).where(
                SecretScanJob.organization_id == org_id, SecretScanJob.kind == "repo",
                SecretScanJob.status == "queued").order_by(SecretScanJob.created_at)
                .limit(min(MAX_JOBS_PER_TENANT, MAX_JOBS_PER_RUN - done - failed))).scalars().all()
            for job in queued:
                result = run_repository_job(session, org_id, job)
                done += result.status == "done"
                failed += result.status == "failed"
            if done + failed >= MAX_JOBS_PER_RUN:
                break
    return f"{done} repository scans done, {failed} failed"


def sync_findings() -> str:
    tenants = folded = 0
    with SessionLocal() as session:
        for org_id in _orgs(session):
            out = service.sync_findings(session, org_id)
            session.commit()
            tenants += 1
            folded += out["findings_folded"]
    return f"{folded} secret findings folded across {tenants} tenants"
