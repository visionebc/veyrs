"""Tables of the security-events module.

`security_events` itself is NOT an ORM model on ``Base.metadata``:
``create_all`` would create it as an ordinary heap table, and a table cannot
be turned into a partitioned one afterwards. It is described here as a Core
``Table`` on a private ``MetaData`` (for typed inserts/queries) and created by
the module's schema steps (``schema.py``) as ``PARTITION BY RANGE (ts)``.

Every other table is an ordinary tenant table (``TenantMixin``): ``init-db``
forces RLS on it like on every other customer table.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    BigInteger, Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, MetaData,
    SmallInteger, String, Table, Text, UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

# --------------------------------------------------------------------------
# security_events (partitioned; created by schema.py, never by create_all)
# --------------------------------------------------------------------------
event_metadata = MetaData()

security_events = Table(
    "security_events", event_metadata,
    Column("id", PgUUID(as_uuid=True), nullable=False),
    Column("ts", DateTime(timezone=True), nullable=False),
    Column("ingested_at", DateTime(timezone=True), nullable=False),
    Column("organization_id", PgUUID(as_uuid=True), nullable=False),
    Column("source_id", PgUUID(as_uuid=True)),
    Column("dataset", String(120), nullable=False),
    Column("event_kind", String(40)),
    Column("event_category", String(60)),
    Column("event_type", String(60)),
    Column("event_action", String(160)),
    Column("event_outcome", String(20)),
    Column("severity", SmallInteger, nullable=False),
    Column("event_count", Integer, nullable=False),
    Column("src_ip", INET),
    Column("src_port", Integer),
    Column("src_geo_country", String(2)),
    Column("dst_ip", INET),
    Column("dst_port", Integer),
    Column("host_name", String(255)),
    Column("host_ip", INET),
    Column("asset_id", PgUUID(as_uuid=True)),
    Column("user_name", String(255)),
    Column("user_domain", String(255)),
    Column("process_name", String(255)),
    Column("process_command_line", Text),
    Column("process_pid", BigInteger),
    Column("parent_process_name", String(255)),
    Column("parent_process_pid", BigInteger),
    Column("file_path", Text),
    Column("file_sha256", String(64)),
    Column("url_full", Text),
    Column("url_domain", String(255)),
    Column("url_path", Text),
    Column("http_method", String(16)),
    Column("http_status_code", SmallInteger),
    Column("user_agent", Text),
    Column("network_protocol", String(40)),
    Column("network_bytes", BigInteger),
    Column("network_packets", BigInteger),
    Column("network_direction", String(20)),
    Column("rule_id", String(160)),
    Column("rule_name", Text),
    Column("threat_technique_ids", ARRAY(Text)),
    Column("observer_vendor", String(120)),
    Column("observer_product", String(120)),
    Column("observer_name", String(255)),
    Column("observer_serial", String(120)),
    Column("message", Text),
    Column("labels", JSONB),
    Column("in_maintenance", Boolean, nullable=False),
    Column("trusted_source", Boolean, nullable=False),
    Column("fingerprint", String(64), nullable=False),
    Column("doc", JSONB, nullable=False),
    Column("raw", Text),
)


# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------
class EventSource(Base, TenantMixin, TimestampMixin):
    """Where events come from: a parser, the senders that map to it, its health."""

    __tablename__ = "event_sources"
    __table_args__ = (UniqueConstraint("organization_id", "slug", name="uq_event_sources_org_slug"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    #: Parser kind (`parsers.KINDS`); `auto` detects per record.
    kind: Mapped[str] = mapped_column(String(30), default="auto", nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: Syslog sender addresses/CIDRs that belong to this source.
    sender_ips: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Generic JSON: normalized field -> JSONPath-lite expression.
    field_map: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    dataset: Mapped[str | None] = mapped_column(String(120), default=None)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)
    options: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: Silent after this many minutes without an event (None = tenant default).
    expected_interval_minutes: Mapped[int | None] = mapped_column(Integer, default=None)
    # --- health (folded in by the worker and the source-health job)
    last_event_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    events_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    parse_errors_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    dropped_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    duplicates_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    last_error_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    health_status: Mapped[str] = mapped_column(String(20), default="never", nullable=False)
    health_checked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    silent_since: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class EventSourceStat(Base, TenantMixin):
    """Per-source, per-minute counters (events/min and parse error rate)."""

    __tablename__ = "event_source_stats"
    __table_args__ = (
        UniqueConstraint("source_id", "minute", name="uq_event_source_stats_source_minute"),
        Index("ix_event_source_stats_org_minute", "organization_id", "minute"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    source_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("event_sources.id", ondelete="CASCADE"), nullable=False)
    minute: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    stored: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    parse_errors: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicates: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dropped: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class TrustedNetwork(Base, TenantMixin, TimestampMixin):
    """A CIDR whose traffic the tenant vouches for (scanners, jump hosts...)."""

    __tablename__ = "trusted_networks"
    __table_args__ = (UniqueConstraint("organization_id", "cidr", name="uq_trusted_networks_org_cidr"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    cidr: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class MaintenanceWindow(Base, TenantMixin, TimestampMixin):
    """A planned window during which noise from the scoped assets is expected.

    Shared platform concept (events, detection, cases, ITSI and Sentinel read
    it through `veyrs.features.events.maintenance`). `kind`:

    * ``one_off`` - ``starts_at`` .. ``ends_at``;
    * ``weekly`` - every ``weekdays`` (0 = Monday) at ``start_time`` (HH:MM in
      ``timezone``) for ``duration_minutes``, optionally bounded by
      ``starts_at`` / ``ends_at``.

    Scope: assets, host names and CIDRs; all three empty = the whole tenant.
    """

    __tablename__ = "maintenance_windows"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    kind: Mapped[str] = mapped_column(String(20), default="one_off", nullable=False)
    starts_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    ends_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    weekdays: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    start_time: Mapped[str | None] = mapped_column(String(5), default=None)
    duration_minutes: Mapped[int | None] = mapped_column(Integer, default=None)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)
    asset_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    hostnames: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    cidrs: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class EventSettings(Base, TenantMixin, TimestampMixin):
    """Per-tenant settings of the module (one row; absent = defaults)."""

    __tablename__ = "event_settings"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_event_settings_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


# --------------------------------------------------------------------------
# risk-based alerting
# --------------------------------------------------------------------------
class RiskObservation(Base, TenantMixin):
    """One piece of risk attributed to an entity by a rule, model or analyst."""

    __tablename__ = "risk_observations"
    __table_args__ = (
        Index("ix_risk_observations_entity", "organization_id", "entity_type", "entity_value", "ts"),
        Index("ix_risk_observations_org_ts", "organization_id", "ts"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(20), nullable=False)
    entity_value: Mapped[str] = mapped_column(String(400), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    source_kind: Mapped[str] = mapped_column(String(30), nullable=False)
    source_id: Mapped[str] = mapped_column(String(200), nullable=False)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: [{"id": "<event uuid>", "ts": "<iso>"}] - refs into security_events.
    evidence: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class EntityRisk(Base, TenantMixin):
    """The decayed risk rollup of one entity (recomputed, never hand-edited)."""

    __tablename__ = "entity_risk"
    __table_args__ = (
        UniqueConstraint("organization_id", "entity_type", "entity_value",
                         name="uq_entity_risk_entity"),
        Index("ix_entity_risk_org_score", "organization_id", "score"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    entity_type: Mapped[str] = mapped_column(String(20), nullable=False)
    entity_value: Mapped[str] = mapped_column(String(400), nullable=False)
    score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    threshold: Mapped[float] = mapped_column(Float, nullable=False)
    above_threshold: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    crossed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    observation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    source_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_observation_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True),
                                                                    default=None)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: The explanation: one entry per counted (source, window) contribution.
    contributions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    computed_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
