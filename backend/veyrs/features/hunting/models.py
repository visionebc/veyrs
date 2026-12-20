"""Tables of the threat-hunting module (tenant tables, RLS forced by init-db)."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk


class Hunt(Base, TenantMixin, TimestampMixin):
    __tablename__ = "hunts"
    __table_args__ = (Index("ix_hunts_status", "organization_id", "status"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    hypothesis: Mapped[str] = mapped_column(Text, nullable=False)
    #: draft | active | concluded
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    priority: Mapped[str] = mapped_column(String(10), default="medium", nullable=False)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    data_sources: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    tags: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), default=None)
    owner_label: Mapped[str | None] = mapped_column(String(200), default=None)
    template_id: Mapped[str | None] = mapped_column(String(80), default=None)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    concluded_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: true_positive | no_finding | inconclusive
    outcome: Mapped[str | None] = mapped_column(String(20), default=None)
    conclusion: Mapped[str | None] = mapped_column(Text, default=None)
    case_id: Mapped[str | None] = mapped_column(String(80), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class HuntQuery(Base, TenantMixin, TimestampMixin):
    __tablename__ = "hunt_queries"
    __table_args__ = (Index("ix_hunt_queries_hunt", "organization_id", "hunt_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    hunt_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("hunts.id", ondelete="CASCADE"), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    query: Mapped[str] = mapped_column(Text, nullable=False)
    earliest: Mapped[str | None] = mapped_column(String(60), default=None)
    latest: Mapped[str | None] = mapped_column(String(60), default=None)
    saved_query_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("hunt_saved_queries.id", ondelete="SET NULL"), default=None)
    last_run_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_row_count: Mapped[int | None] = mapped_column(Integer, default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class HuntNote(Base, TenantMixin, TimestampMixin):
    __tablename__ = "hunt_notes"
    __table_args__ = (Index("ix_hunt_notes_hunt", "organization_id", "hunt_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    hunt_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("hunts.id", ondelete="CASCADE"), nullable=False)
    #: note | finding
    kind: Mapped[str] = mapped_column(String(10), default="note", nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class HuntEvidence(Base, TenantMixin, TimestampMixin):
    """A frozen copy of what was seen: the result rows, the query and the
    range that produced them, and a SHA-256 over the canonical JSON so a
    snapshot shown months later can be checked against what was pinned."""

    __tablename__ = "hunt_evidence"
    __table_args__ = (Index("ix_hunt_evidence_hunt", "organization_id", "hunt_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    hunt_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("hunts.id", ondelete="CASCADE"), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    #: query_result | events
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    query: Mapped[str | None] = mapped_column(Text, default=None)
    earliest: Mapped[str | None] = mapped_column(String(60), default=None)
    latest: Mapped[str | None] = mapped_column(String(60), default=None)
    columns: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    rows: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    row_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    note: Mapped[str | None] = mapped_column(Text, default=None)
    pinned_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class HuntTimelineEntry(Base, TenantMixin):
    __tablename__ = "hunt_timeline"
    __table_args__ = (Index("ix_hunt_timeline_hunt", "organization_id", "hunt_id", "ts"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    hunt_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("hunts.id", ondelete="CASCADE"), nullable=False)
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    ref_id: Mapped[str | None] = mapped_column(String(80), default=None)
    actor_label: Mapped[str | None] = mapped_column(String(200), default=None)


class HuntSavedQuery(Base, TenantMixin, TimestampMixin):
    __tablename__ = "hunt_saved_queries"
    __table_args__ = (Index("ix_hunt_saved_owner", "organization_id", "owner_user_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    query: Mapped[str] = mapped_column(Text, nullable=False)
    #: private | shared
    visibility: Mapped[str] = mapped_column(String(10), default="private", nullable=False)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    tags: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), default=None)
    owner_label: Mapped[str] = mapped_column(String(200), nullable=False)


class HuntTemplate(Base, TenantMixin, TimestampMixin):
    """A tenant's own hunting template (the built-in starter set is code, see templates.py)."""

    __tablename__ = "hunt_templates"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    tactic: Mapped[str] = mapped_column(String(40), nullable=False)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    hypothesis: Mapped[str] = mapped_column(Text, nullable=False)
    query: Mapped[str] = mapped_column(Text, nullable=False)
    data_sources: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
