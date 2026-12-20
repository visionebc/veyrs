"""Background jobs (0.68.0): every write the console makes runs as a job.

The console sends its writes with `Prefer: respond-async`; the API answers
202 at once and runs the request in the background
(`services/background_jobs.py`). This table is what the Jobs page lists, what
the console polls, and where the response waits until the console fetches it.

Tenant data (TenantMixin, RLS): a job belongs to the organization of the
person who started it.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import Boolean, DateTime, Index, Integer, LargeBinary, String, Text, func
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, TenantMixin, uuid_pk

#: queued -> running -> succeeded | failed | cancelled | interrupted
BACKGROUND_JOB_STATES = ("queued", "running", "succeeded", "failed", "cancelled", "interrupted")
BACKGROUND_JOB_ACTIVE = ("queued", "running")


class BackgroundJob(Base, TenantMixin):
    __tablename__ = "background_jobs"
    __table_args__ = (Index("ix_background_jobs_org_created", "organization_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    requested_by_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    requested_by_label: Mapped[str | None] = mapped_column(String(255), default=None)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    progress: Mapped[str | None] = mapped_column(String(500), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: Written every few seconds by the process running it; a job whose
    #: heartbeat stops (the process restarted) is reported `interrupted`.
    heartbeat_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    http_status: Mapped[int | None] = mapped_column(Integer, default=None)
    result_type: Mapped[str | None] = mapped_column(String(120), default=None)
    #: The response body, replayed by GET /background-jobs/{id}/result.
    result_body: Mapped[bytes | None] = mapped_column(LargeBinary, default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    node: Mapped[str | None] = mapped_column(String(255), default=None)
