"""Remediation intelligence tables (tenant tables, RLS forced by init-db).

* `remediation_guidance`       the curated knowledge layer: a tenant's own answer
                               for a CVE (optionally narrowed to one product) that
                               overrides the derived one, field by field, with
                               its author recorded as the source.
* `remediation_scripts`        generated procedures/scripts: always drafts until a
                               DIFFERENT person approves the exact text (digest).
* `remediation_script_events`  their history (generate, edit, polish, submit,
                               approve, reject, download).

The derived layer (NVD ranges, references, KEV, the fix plan) is computed on
read from the intelligence tables and is never copied here.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

SCRIPT_STATES = ("draft", "in_review", "approved", "rejected")


class RemediationGuidance(Base, TenantMixin, TimestampMixin):
    __tablename__ = "remediation_guidance"
    __table_args__ = (
        UniqueConstraint("organization_id", "cve_id", "vendor_key", "product_key",
                         name="uq_remediation_guidance_org_cve_product"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    cve_id: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    #: Empty strings (not NULL) = CVE-wide, so the unique constraint holds.
    vendor_key: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    product_key: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    recommended_patch: Mapped[str | None] = mapped_column(Text, default=None)
    mitigation: Mapped[str | None] = mapped_column(Text, default=None)
    workaround: Mapped[str | None] = mapped_column(Text, default=None)
    dependencies: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    effort: Mapped[str | None] = mapped_column(String(20), default=None)
    effort_hours: Mapped[float | None] = mapped_column(Float, default=None)
    downtime: Mapped[str | None] = mapped_column(String(30), default=None)
    downtime_minutes: Mapped[int | None] = mapped_column(Integer, default=None)
    restart: Mapped[str | None] = mapped_column(String(20), default=None)
    rollback: Mapped[str | None] = mapped_column(Text, default=None)
    verification: Mapped[str | None] = mapped_column(Text, default=None)
    references: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, default=None)
    updated_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class RemediationScript(Base, TenantMixin, TimestampMixin):
    __tablename__ = "remediation_scripts"
    __table_args__ = (
        Index("ix_remediation_scripts_org_status", "organization_id", "status"),
        Index("ix_remediation_scripts_finding", "finding_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    cve_id: Mapped[str | None] = mapped_column(String(30), default=None)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    product: Mapped[str | None] = mapped_column(String(300), default=None)
    platform: Mapped[str] = mapped_column(String(40), nullable=False)
    language: Mapped[str] = mapped_column(String(20), nullable=False)
    template_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    params: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: The script text. Only templates and people write it; the AI never does.
    body: Mapped[str] = mapped_column(Text, nullable=False)
    procedure: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: The AI-polished wording of the procedure, kept only if it adds no command.
    procedure_polished: Mapped[list | None] = mapped_column(JSONB, default=None)
    verification: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    rollback: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    notes: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    restart: Mapped[str | None] = mapped_column(String(20), default=None)
    downtime: Mapped[str | None] = mapped_column(String(30), default=None)
    sources: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: sha256 of body + procedure + rollback + verification: what an approval binds to.
    digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    author_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    author_label: Mapped[str] = mapped_column(String(200), nullable=False)
    last_editor_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    approver_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    approver_label: Mapped[str | None] = mapped_column(String(200), default=None)
    approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    approved_digest: Mapped[str | None] = mapped_column(String(64), default=None)
    review_note: Mapped[str | None] = mapped_column(Text, default=None)
    ai_decision: Mapped[str | None] = mapped_column(String(20), default=None)
    ai_note: Mapped[str | None] = mapped_column(Text, default=None)
    downloads: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class RemediationScriptEvent(Base, TenantMixin):
    __tablename__ = "remediation_script_events"
    __table_args__ = (Index("ix_remediation_script_events_script", "script_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    script_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("remediation_scripts.id", ondelete="CASCADE"), nullable=False)
    event: Mapped[str] = mapped_column(String(30), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    actor_label: Mapped[str] = mapped_column(String(200), nullable=False)
    digest: Mapped[str | None] = mapped_column(String(64), default=None)
    note: Mapped[str | None] = mapped_column(Text, default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)
