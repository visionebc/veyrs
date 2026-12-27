"""Tables of the detection module (all tenant tables, RLS forced by init-db)."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    BigInteger, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text,
    UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

RULE_TYPES = ("vql", "sigma", "statistical", "sequence", "correlation")
RULE_STATUSES = ("draft", "testing", "review", "approved", "deployed", "monitoring", "tuning",
                 "retired")
SEVERITIES = ("informational", "low", "medium", "high", "critical")
ALERT_STATUSES = ("new", "acknowledged", "investigating", "escalated", "resolved", "closed")
RESOLUTIONS = ("true_positive", "benign_positive", "false_positive", "duplicate", "not_applicable")


class DetectionRule(Base, TenantMixin, TimestampMixin):
    """A detection rule. Its logic lives in immutable versions; the rule row
    holds the working copy (``current_version``), what runs
    (``deployed_version``), the lifecycle status and the scheduling state."""

    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint("organization_id", "key", name="uq_detection_rules_org_key"),
        Index("ix_detection_rules_org_due", "organization_id", "enabled", "next_run_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    key: Mapped[str] = mapped_column(String(120), nullable=False)
    name: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    rule_type: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=40.0, nullable=False)
    #: Low-signal rules may only feed risk (RBA) and never raise an alert.
    rba_only: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    tactics: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    tags: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: The documented logic, data dependencies and false-positive notes.
    logic_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    data_dependencies: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    false_positive_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    references: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Type-specific logic (query, threshold, Sigma YAML + compiled form, steps...).
    definition: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: [{"type": "user", "field": "user.name"}, ...]
    entity_mapping: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    interval_seconds: Mapped[int] = mapped_column(Integer, default=300, nullable=False)
    lookback_seconds: Mapped[int] = mapped_column(Integer, default=300, nullable=False)
    lag_seconds: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    dedupe_window_seconds: Mapped[int] = mapped_column(Integer, default=3600, nullable=False)
    title_template: Mapped[str | None] = mapped_column(String(300), default=None)
    builtin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source_meta: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    current_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    deployed_version: Mapped[int | None] = mapped_column(Integer, default=None)
    #: Last version tested without error (Test -> Review needs the current one).
    tested_version: Mapped[int | None] = mapped_column(Integer, default=None)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    author_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    author_label: Mapped[str | None] = mapped_column(String(200), default=None)
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    approved_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    approved_version: Mapped[int | None] = mapped_column(Integer, default=None)
    deployed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    retired_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)

    # --- scheduling
    watermark: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    next_run_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_run_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_status: Mapped[str | None] = mapped_column(String(20), default=None)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    consecutive_timeouts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    consecutive_errors: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    auto_disabled_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    auto_disabled_reason: Mapped[str | None] = mapped_column(Text, default=None)
    # --- performance roll-up
    runs_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    hits_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    alerts_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    errors_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    avg_runtime_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    last_runtime_ms: Mapped[float | None] = mapped_column(Float, default=None)
    last_rows_scanned: Mapped[int | None] = mapped_column(BigInteger, default=None)


class DetectionRuleVersion(Base, TenantMixin):
    """An immutable snapshot of a rule's logic (UPDATE refused by a trigger)."""

    __tablename__ = "detection_rule_versions"
    __table_args__ = (
        UniqueConstraint("rule_id", "version", name="uq_detection_rule_versions_rule_version"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    rule_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    snapshot: Mapped[dict] = mapped_column(JSONB, nullable=False)
    change_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class DetectionRuleEvent(Base, TenantMixin):
    """Lifecycle history of a rule (transitions, enable/disable, auto-disable)."""

    __tablename__ = "detection_rule_events"
    __table_args__ = (Index("ix_detection_rule_events_rule", "rule_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    rule_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False)
    action: Mapped[str] = mapped_column(String(40), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(20), default=None)
    to_status: Mapped[str | None] = mapped_column(String(20), default=None)
    version: Mapped[int | None] = mapped_column(Integer, default=None)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    actor_label: Mapped[str | None] = mapped_column(String(200), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class DetectionRuleTest(Base, TenantMixin):
    """One test run (historical range or pasted samples) of one rule version."""

    __tablename__ = "detection_rule_tests"
    __table_args__ = (Index("ix_detection_rule_tests_rule", "rule_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    rule_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"), default=None)
    version: Mapped[int | None] = mapped_column(Integer, default=None)
    mode: Mapped[str] = mapped_column(String(20), nullable=False)
    earliest: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    latest: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    sample_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rows_scanned: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    runtime_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    ok: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    result: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class DetectionRuleRun(Base, TenantMixin):
    """One scheduled execution: the performance record."""

    __tablename__ = "detection_rule_runs"
    __table_args__ = (
        Index("ix_detection_rule_runs_rule", "rule_id", "started_at"),
        Index("ix_detection_rule_runs_org", "organization_id", "started_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    rule_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False)
    version: Mapped[int | None] = mapped_column(Integer, default=None)
    started_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_start: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    window_end: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    status: Mapped[str] = mapped_column(String(20), nullable=False)    # ok | error | timeout | skipped
    runtime_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    rows_scanned: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    hits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    alerts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    suppressed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, default=None)


class DetectionHit(Base, TenantMixin):
    """A rule match on one group (entity) for one window."""

    __tablename__ = "detection_hits"
    __table_args__ = (
        Index("ix_detection_hits_rule_group", "rule_id", "group_key", "last_ts"),
        Index("ix_detection_hits_org_last", "organization_id", "last_ts"),
        Index("ix_detection_hits_org_created", "organization_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    rule_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"), nullable=False)
    rule_key: Mapped[str] = mapped_column(String(120), nullable=False)
    rule_type: Mapped[str] = mapped_column(String(20), nullable=False)
    version: Mapped[int | None] = mapped_column(Integer, default=None)
    group_key: Mapped[str] = mapped_column(String(64), nullable=False)
    group_values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    entities: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    value: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    event_count: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    first_ts: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_ts: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: [{"id": event uuid, "ts": iso|None}] (at most 50)
    events: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    context: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: None | exception:<id> | suppression:<id>
    suppressed_by: Mapped[str | None] = mapped_column(String(80), default=None)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    updates: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class Alert(Base, TenantMixin, TimestampMixin):
    """An alert in the triage queue. Raised by rules, risk notables or any module
    through ``service.raise_alert``; repeated raises with the same dedupe key
    inside the window update one alert (storm aggregation)."""

    __tablename__ = "detection_alerts"
    __table_args__ = (
        Index("ix_detection_alerts_org_status", "organization_id", "status", "last_seen_at"),
        Index("ix_detection_alerts_org_dedupe", "organization_id", "dedupe_key", "last_seen_at"),
        Index("ix_detection_alerts_org_created", "organization_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    number: Mapped[int] = mapped_column(BigInteger, nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="new", nullable=False)
    resolution: Mapped[str | None] = mapped_column(String(30), default=None)
    source_kind: Mapped[str] = mapped_column(String(40), nullable=False)
    source_id: Mapped[str] = mapped_column(String(200), nullable=False)
    rule_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    rule_version: Mapped[int | None] = mapped_column(Integer, default=None)
    entities: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    dedupe_key: Mapped[str | None] = mapped_column(String(300), default=None)
    occurrence_count: Mapped[int] = mapped_column(BigInteger, default=1, nullable=False)
    event_count: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    first_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    assignee_label: Mapped[str | None] = mapped_column(String(200), default=None)
    case_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    acknowledged_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    resolved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class AlertEvent(Base, TenantMixin):
    """Alert history: status changes, assignment, comments, case links."""

    __tablename__ = "detection_alert_events"
    __table_args__ = (Index("ix_detection_alert_events_alert", "alert_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    alert_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("detection_alerts.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(20), default=None)
    to_status: Mapped[str | None] = mapped_column(String(20), default=None)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    actor_label: Mapped[str | None] = mapped_column(String(200), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class Suppression(Base, TenantMixin, TimestampMixin):
    """Silence alerts (not risk) matching field values, optionally for a time window.

    ``conditions``: [{"field": "host.name", "op": "equals|contains|prefix|cidr|in",
    "value": ...}] all of which must hold (on the alert's entities and the
    rule hit's group values). ``rule_id`` None = every rule and every module.
    """

    __tablename__ = "detection_suppressions"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    rule_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"), default=None)
    conditions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    starts_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    ends_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    hit_count: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    last_hit_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class RuleException(Base, TenantMixin, TimestampMixin):
    """A tuning exception: hits matching it are not detections (no alert, no risk).

    Always has a reason and an expiry; expired exceptions stop applying and are
    pruned after the retention.
    """

    __tablename__ = "detection_exceptions"

    id: Mapped[uuid.UUID] = uuid_pk()
    rule_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"), default=None)
    conditions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    hit_count: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    last_hit_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class DetectionSettings(Base, TenantMixin, TimestampMixin):
    """Per-tenant settings (one row; absent = defaults)."""

    __tablename__ = "detection_settings"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_detection_settings_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
