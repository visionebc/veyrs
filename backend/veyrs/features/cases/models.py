"""Tables of the cases module (all tenant tables, RLS forced by init-db)."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, LargeBinary, String, Text,
    UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

CASE_STATUSES = ("new", "in_progress", "on_hold", "resolved", "closed")
OPEN_STATUSES = ("new", "in_progress", "on_hold")
SEVERITIES = ("informational", "low", "medium", "high", "critical")
PRIORITIES = ("P1", "P2", "P3", "P4")
TLP = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED")
PAP = ("PAP:CLEAR", "PAP:GREEN", "PAP:AMBER", "PAP:RED")
RESOLUTIONS = ("true_positive", "benign_positive", "false_positive", "duplicate", "other")
TASK_STATUSES = ("todo", "in_progress", "done", "cancelled")
LINK_KINDS = ("alert", "finding", "asset", "ticket", "sentinel_incident", "indicator", "hunt",
              "playbook_run", "attack_path", "service", "case")
OBSERVABLE_TYPES = ("ip", "domain", "url", "fqdn", "hash_md5", "hash_sha1", "hash_sha256", "email",
                    "user", "host", "file", "registry", "process", "user_agent", "other")


def _case_fk() -> Mapped[uuid.UUID]:
    return mapped_column(PgUUID(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"),
                         nullable=False)


class Case(Base, TenantMixin, TimestampMixin):
    """A security case: the unit of investigation and response."""

    __tablename__ = "cases"
    __table_args__ = (
        UniqueConstraint("organization_id", "number", name="uq_cases_org_number"),
        Index("ix_cases_org_status", "organization_id", "status", "last_activity_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    number: Mapped[int] = mapped_column(BigInteger, nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    priority: Mapped[str] = mapped_column(String(4), default="P3", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="new", nullable=False)
    resolution: Mapped[str | None] = mapped_column(String(30), default=None)
    resolution_note: Mapped[str | None] = mapped_column(Text, default=None)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    owner_label: Mapped[str | None] = mapped_column(String(200), default=None)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    assignee_label: Mapped[str | None] = mapped_column(String(200), default=None)
    team_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    tlp: Mapped[str] = mapped_column(String(20), default="TLP:AMBER", nullable=False)
    pap: Mapped[str] = mapped_column(String(20), default="PAP:AMBER", nullable=False)
    tags: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    source_kind: Mapped[str] = mapped_column(String(40), default="manual", nullable=False)
    source_id: Mapped[str | None] = mapped_column(String(200), default=None)
    #: [{"type", "value"}] the case is about (grouping matches on these).
    entities: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    auto_grouped: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # --- SLA and escalation
    ack_due_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    resolve_due_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    acknowledged_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    resolved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    closed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    sla_ack_breached: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sla_resolve_breached: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    escalation_level: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    escalated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    merged_into_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    last_activity_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class CaseTask(Base, TenantMixin, TimestampMixin):
    __tablename__ = "case_tasks"
    __table_args__ = (Index("ix_case_tasks_case", "case_id", "position"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    case_id: Mapped[uuid.UUID] = _case_fk()
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="todo", nullable=False)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    assignee_label: Mapped[str | None] = mapped_column(String(200), default=None)
    due_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    position: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class CaseNote(Base, TenantMixin):
    """An analyst note (markdown). Immutable: an edit is a new note that
    supersedes the previous one, so the history is always readable (an UPDATE
    is refused by a trigger)."""

    __tablename__ = "case_notes"
    __table_args__ = (Index("ix_case_notes_case", "case_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    case_id: Mapped[uuid.UUID] = _case_fk()
    body: Mapped[str] = mapped_column(Text, nullable=False)
    supersedes_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    author_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    author_label: Mapped[str] = mapped_column(String(200), nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class CaseObservable(Base, TenantMixin, TimestampMixin):
    __tablename__ = "case_observables"
    __table_args__ = (
        UniqueConstraint("case_id", "type", "value", name="uq_case_observables_case_type_value"),
        Index("ix_case_observables_org_value", "organization_id", "value"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    case_id: Mapped[uuid.UUID] = _case_fk()
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    value: Mapped[str] = mapped_column(String(2000), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    ioc: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sighted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    tlp: Mapped[str] = mapped_column(String(20), default="TLP:AMBER", nullable=False)
    tags: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    source: Mapped[str] = mapped_column(String(40), default="manual", nullable=False)
    #: TIP indicator summaries from the last lookup (None = never looked up).
    tip_matches: Mapped[list | None] = mapped_column(JSONB, default=None)
    tip_checked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class CaseEvidence(Base, TenantMixin):
    """An evidence file. The bytes are kept (PostgreSQL is the only store both
    nodes share) with their SHA-256; evidence is never deleted, only withdrawn
    with a reason, and every download is audited (chain of custody)."""

    __tablename__ = "case_evidence"
    __table_args__ = (Index("ix_case_evidence_case", "case_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    case_id: Mapped[uuid.UUID] = _case_fk()
    filename: Mapped[str] = mapped_column(String(400), nullable=False)
    content_type: Mapped[str] = mapped_column(String(120), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    data: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, deferred=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    text_preview: Mapped[str | None] = mapped_column(Text, default=None, deferred=True)
    uploaded_by_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    uploaded_by_label: Mapped[str] = mapped_column(String(200), nullable=False)
    withdrawn_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    withdrawn_reason: Mapped[str | None] = mapped_column(Text, default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class CaseLink(Base, TenantMixin):
    """A relationship from a case to another record (alert, finding, asset,
    ticket, Sentinel incident, indicator, hunt, playbook run, attack path...)."""

    __tablename__ = "case_links"
    __table_args__ = (
        UniqueConstraint("case_id", "kind", "ref_id", name="uq_case_links_case_kind_ref"),
        Index("ix_case_links_org_ref", "organization_id", "kind", "ref_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    case_id: Mapped[uuid.UUID] = _case_fk()
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    ref_id: Mapped[str] = mapped_column(String(200), nullable=False)
    label: Mapped[str | None] = mapped_column(String(500), default=None)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class CaseEvent(Base, TenantMixin):
    """What happened to the case (the case's own part of the timeline)."""

    __tablename__ = "case_events"
    __table_args__ = (Index("ix_case_events_case", "case_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    case_id: Mapped[uuid.UUID] = _case_fk()
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    actor_label: Mapped[str] = mapped_column(String(200), default="system", nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class CaseReview(Base, TenantMixin, TimestampMixin):
    """The post-incident review of a case."""

    __tablename__ = "case_reviews"
    __table_args__ = (UniqueConstraint("case_id", name="uq_case_reviews_case"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    case_id: Mapped[uuid.UUID] = _case_fk()
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    root_cause: Mapped[str] = mapped_column(Text, default="", nullable=False)
    lessons_learned: Mapped[str] = mapped_column(Text, default="", nullable=False)
    went_well: Mapped[str] = mapped_column(Text, default="", nullable=False)
    went_wrong: Mapped[str] = mapped_column(Text, default="", nullable=False)
    #: [{"title", "owner", "due", "status", "ticket_id"}]
    actions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    completed_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    updated_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class CaseSettings(Base, TenantMixin, TimestampMixin):
    __tablename__ = "case_settings"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_case_settings_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


__all__ = ["Case", "CaseTask", "CaseNote", "CaseObservable", "CaseEvidence", "CaseLink",
           "CaseEvent", "CaseReview", "CaseSettings"]
