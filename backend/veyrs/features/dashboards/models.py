"""Tables of the dashboards module (tenant-owned, RLS through TenantMixin)."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, LargeBinary, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk


class DashboardLayout(Base, TenantMixin, TimestampMixin):
    """A customised dashboard: widgets in order, each with a size and params.

    `owner_id` set -> personal to that user; NULL -> shared with the tenant.
    """

    __tablename__ = "dashboard_layouts"
    __table_args__ = (Index("ix_dashboard_layouts_org_owner", "organization_id", "owner_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), default=None)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    #: The built-in dashboard this one started from (posture, secops, ...).
    base: Mapped[str | None] = mapped_column(String(40), default=None)
    #: [{"id": str, "widget": key, "size": "S"|"M"|"L", "params": {...}}]
    widgets: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class ReportSchedule(Base, TenantMixin, TimestampMixin):
    """A report generated on a cron schedule and delivered to named users."""

    __tablename__ = "report_schedules"
    __table_args__ = (Index("ix_report_schedules_due", "organization_id", "enabled", "next_run_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    report_type: Mapped[str] = mapped_column(String(60), nullable=False)
    format: Mapped[str] = mapped_column(String(10), nullable=False)
    params: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: Five-field cron expression, evaluated in UTC.
    cron: Mapped[str] = mapped_column(String(120), nullable=False)
    #: users.id of this organization; delivery is in-app + e-mail notification.
    recipient_user_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    next_run_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_run_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_status: Mapped[str | None] = mapped_column(String(20), default=None)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class ReportSnapshot(Base, TenantMixin):
    """A generated report file, kept as history (scheduled or on demand)."""

    __tablename__ = "report_snapshots"
    __table_args__ = (Index("ix_report_snapshots_org_generated", "organization_id", "generated_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    schedule_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("report_schedules.id", ondelete="SET NULL"), default=None)
    report_type: Mapped[str] = mapped_column(String(60), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    format: Mapped[str] = mapped_column(String(10), nullable=False)
    params: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    data_sources: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    generated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: dt.datetime.now(dt.timezone.utc))
    generated_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    status: Mapped[str] = mapped_column(String(20), default="ok", nullable=False)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    delivered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256: Mapped[str | None] = mapped_column(String(64), default=None)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    content: Mapped[bytes | None] = mapped_column(LargeBinary, default=None)
