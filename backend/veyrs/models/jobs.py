"""Module jobs: every run, and the last state of each job.

Installation-wide (``GLOBAL_TABLES``): a job is a property of the
installation, not of one organization -- `veyrs jobs run-due` runs it once,
and the job itself iterates the tenants it serves. Read through the
platform-administrator routes only (`GET /admin/modules`, `GET /system/jobs`).

``job_runs`` is append-only history, pruned by the retention setting
``VEYRS_RETENTION_JOB_RUNS_DAYS`` (`services/retention`). ``job_state`` is one
row per job name: what the due computation and the health view read, so
neither has to scan the history.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import DateTime, Index, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, uuid_pk

JOB_RUN_STATUSES = ("ok", "error", "skipped")


class JobRun(Base):
    __tablename__ = "job_runs"
    __table_args__ = (Index("ix_job_runs_name_started", "name", "started_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    module: Mapped[str] = mapped_column(String(64), nullable=False)
    started_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: ok | error | skipped (another node held the job's lock)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    duration_ms: Mapped[int | None] = mapped_column(Integer, default=None)
    result: Mapped[str | None] = mapped_column(Text, default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    #: hostname of the node that ran it (two app nodes share one timer design)
    node: Mapped[str | None] = mapped_column(String(255), default=None)


class JobRunState(Base):
    __tablename__ = "job_state"

    name: Mapped[str] = mapped_column(String(120), primary_key=True)
    module: Mapped[str] = mapped_column(String(64), nullable=False)
    last_started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_status: Mapped[str | None] = mapped_column(String(16), default=None)
    last_success_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_duration_ms: Mapped[int | None] = mapped_column(Integer, default=None)
    last_result: Mapped[str | None] = mapped_column(Text, default=None)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    consecutive_errors: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
