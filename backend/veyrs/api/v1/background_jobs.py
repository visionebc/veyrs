"""Background jobs (0.68.0): list, follow, stop, and collect the result.

Everybody sees their own jobs; a platform administrator, a superuser or a
holder of `settings:admin` may list (and stop) every job of the organization.
Only the person who started a job may collect its result: the response of a
request belongs to whoever made it.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select

from ...models.background_jobs import BACKGROUND_JOB_ACTIVE, BackgroundJob
from ...security.deps import CurrentPrincipal, Principal, TenantSession
from ...services import audit, background_jobs

def _require_person(principal: CurrentPrincipal) -> None:
    # A background job belongs to the person who created it; an API key carries
    # its creator's user_id, so without this check any key could read or cancel
    # the creator's jobs, including "shown once" secrets in a stored result
    # (audit A1). API keys cannot create jobs, so none loses a legitimate path.
    if principal.kind != "user":
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "background jobs belong to a person, not an API key")


router = APIRouter(prefix="/background-jobs", tags=["background jobs"],
                   dependencies=[Depends(_require_person)])


class BackgroundJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    method: str
    path: str
    status: str
    progress: str | None
    requested_by_id: uuid.UUID | None
    requested_by_label: str | None
    created_at: dt.datetime
    started_at: dt.datetime | None
    finished_at: dt.datetime | None
    http_status: int | None
    error: str | None
    cancel_requested: bool
    node: str | None


def _sees_all(principal: Principal) -> bool:
    return principal.is_superuser or principal.can("settings:admin")


def _job(session, principal: Principal, job_id: uuid.UUID) -> BackgroundJob:
    job = session.get(BackgroundJob, job_id)
    if job is None or (job.requested_by_id != principal.user_id and not _sees_all(principal)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such job")
    return job


@router.get("", summary="Background jobs: yours, or every job of the organization")
def list_jobs(
    session: TenantSession,
    principal: CurrentPrincipal,
    scope: Literal["mine", "all"] = "mine",
    state: str | None = Query(None, description="queued, running, succeeded, failed, "
                                                "cancelled, interrupted, or active"),
    limit: int = Query(100, ge=1, le=500),
) -> dict[str, Any]:
    if background_jobs.expire_stale(session):
        session.commit()
    q = select(BackgroundJob)
    if scope == "mine" or not _sees_all(principal):
        q = q.where(BackgroundJob.requested_by_id == principal.user_id)
    active = session.execute(q.with_only_columns(func.count()).where(
        BackgroundJob.status.in_(BACKGROUND_JOB_ACTIVE))).scalar_one()
    if state == "active":
        q = q.where(BackgroundJob.status.in_(BACKGROUND_JOB_ACTIVE))
    elif state:
        q = q.where(BackgroundJob.status == state)
    rows = session.execute(q.order_by(BackgroundJob.created_at.desc()).limit(limit)).scalars().all()
    return {"items": [BackgroundJobOut.model_validate(r).model_dump(mode="json") for r in rows],
            "active": active, "sees_all": _sees_all(principal)}


@router.get("/{job_id}", response_model=BackgroundJobOut, summary="One background job")
def get_job(job_id: uuid.UUID, session: TenantSession, principal: CurrentPrincipal) -> BackgroundJob:
    if background_jobs.expire_stale(session):
        session.commit()
    return _job(session, principal, job_id)


@router.get("/{job_id}/result", summary="The response of a finished job, replayed")
def job_result(job_id: uuid.UUID, session: TenantSession, principal: CurrentPrincipal) -> Response:
    job = _job(session, principal, job_id)
    if job.requested_by_id != principal.user_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only who started a job collects its result")
    if job.status in BACKGROUND_JOB_ACTIVE:
        raise HTTPException(status.HTTP_409_CONFLICT, f"the job is still {job.status}")
    if job.status in ("cancelled", "interrupted") or job.http_status is None:
        raise HTTPException(status.HTTP_409_CONFLICT, job.error or f"the job is {job.status}")
    if job.http_status == 204 or job.result_body is None and job.http_status < 400:
        return Response(status_code=204 if job.http_status == 204 else job.http_status)
    return Response(content=job.result_body or b"", status_code=job.http_status,
                    media_type=job.result_type or "application/octet-stream")


@router.post("/{job_id}/cancel", response_model=BackgroundJobOut, summary="Stop a background job")
def cancel_job(job_id: uuid.UUID, session: TenantSession, principal: CurrentPrincipal) -> BackgroundJob:
    job = _job(session, principal, job_id)
    if job.status not in BACKGROUND_JOB_ACTIVE:
        raise HTTPException(status.HTTP_409_CONFLICT, f"the job already ended ({job.status})")
    job.cancel_requested = True
    audit.record(session, action="background_job.cancel", object_type="background_job",
                 object_id=job.id, object_label=job.title[:200],
                 organization_id=principal.organization_id,
                 actor_id=principal.user_id, actor_label=principal.label,
                 changes={"path": job.path, "requested_by": job.requested_by_label})
    session.commit()
    background_jobs.request_stop(job.id)
    return job
