"""Change management tables (tenant tables, RLS forced by init-db).

Change WINDOWS are not here: they are the shared maintenance windows of
`veyrs.features.events.maintenance` (table `maintenance_windows`). See the
package docstring for why that does not make this module depend on `events`.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

CHANGE_TYPES = ("standard", "normal", "emergency")
STATES = ("draft", "submitted", "approved", "rejected", "scheduled", "implementing", "implemented",
          "verifying", "verified", "failed", "closed", "cancelled")
FINAL_STATES = ("closed", "cancelled")


class ChangeRequest(Base, TenantMixin, TimestampMixin):
    __tablename__ = "change_requests"
    __table_args__ = (
        UniqueConstraint("organization_id", "reference", name="uq_change_requests_org_reference"),
        Index("ix_change_requests_org_state", "organization_id", "state"),
        Index("ix_change_requests_org_start", "organization_id", "scheduled_start"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    reference: Mapped[str] = mapped_column(String(30), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    change_type: Mapped[str] = mapped_column(String(20), default="normal", nullable=False)
    state: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    risk_level: Mapped[str | None] = mapped_column(String(20), default=None)
    risk_score: Mapped[int | None] = mapped_column(Integer, default=None)
    #: [{"factor", "points", "detail"}] -- how the score was reached
    risk_factors: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    risk_override: Mapped[str | None] = mapped_column(String(20), default=None)
    #: {"assets": n, "services": [...], "users_affected": "...", "summary": "..."}
    impact: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    implementation_plan: Mapped[str | None] = mapped_column(Text, default=None)
    backout_plan: Mapped[str | None] = mapped_column(Text, default=None)
    #: {"method": "rescan" | "version_check" | "manual", "tool": "nuclei", "notes": "..."}
    verification_plan: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    emergency_justification: Mapped[str | None] = mapped_column(Text, default=None)
    asset_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    finding_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    ticket_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    script_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: The ITIL change ticket this request drives (services.ticketing, ticket_type "change").
    ticket_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    scheduled_start: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    scheduled_end: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    window_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    outside_window: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    post_review_required: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    requested_by_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    requested_by_label: Mapped[str] = mapped_column(String(200), nullable=False)
    implementer_label: Mapped[str | None] = mapped_column(String(200), default=None)
    implemented_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: [{"asset_id", "job_id" | null, "reason"}]
    verification_jobs: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    verification_result: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    verified_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    closed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    review_notes: Mapped[str | None] = mapped_column(Text, default=None)


class ChangeApproval(Base, TenantMixin):
    __tablename__ = "change_approvals"
    __table_args__ = (Index("ix_change_approvals_change", "change_id"),
                      Index("ix_change_approvals_org_decision", "organization_id", "decision"))

    id: Mapped[uuid.UUID] = uuid_pk()
    change_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("change_requests.id", ondelete="CASCADE"), nullable=False)
    #: role | user
    approver_kind: Mapped[str] = mapped_column(String(10), nullable=False)
    approver_value: Mapped[str] = mapped_column(String(200), nullable=False)
    #: pending | approved | rejected | superseded
    decision: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    decided_by_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    decided_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    decided_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    comment: Mapped[str | None] = mapped_column(Text, default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class ChangePolicy(Base, TenantMixin, TimestampMixin):
    __tablename__ = "change_policies"
    __table_args__ = (UniqueConstraint("organization_id", "change_type", name="uq_change_policies_org_type"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    change_type: Mapped[str] = mapped_column(String(20), nullable=False)
    #: [{"kind": "role" | "user", "value": "<role slug> | <user id>"}]
    approvers: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    min_approvals: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    auto_approve: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    require_window: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    require_approved_scripts: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class ChangeEvent(Base, TenantMixin):
    __tablename__ = "change_events"
    __table_args__ = (Index("ix_change_events_change", "change_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    change_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("change_requests.id", ondelete="CASCADE"), nullable=False)
    event: Mapped[str] = mapped_column(String(40), nullable=False)
    from_state: Mapped[str | None] = mapped_column(String(20), default=None)
    to_state: Mapped[str | None] = mapped_column(String(20), default=None)
    actor_label: Mapped[str] = mapped_column(String(200), nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)
