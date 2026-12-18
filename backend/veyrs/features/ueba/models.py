"""Tables of the UEBA module (tenant tables, RLS forced by init-db)."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk


class UebaEntity(Base, TenantMixin, TimestampMixin):
    __tablename__ = "ueba_entities"
    __table_args__ = (UniqueConstraint("organization_id", "entity_type", "name", name="uq_ueba_entity"),
                      Index("ix_ueba_entities_risk", "organization_id", "risk_score"))

    id: Mapped[uuid.UUID] = uuid_pk()
    #: user | service_account | host | application | network_device | business_service
    entity_type: Mapped[str] = mapped_column(String(20), nullable=False)
    name: Mapped[str] = mapped_column(String(400), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(400), default=None)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    #: {"peer_group": "...", "sensitive": bool, "asset_id": "...", "business_service_id": "..."}
    attributes: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: {"countries": {CC: hours}, "hosts": {name: hours}, "src_ips": {...}, "dsts": {...}}
    profile: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: insufficient_baseline | baselined
    baseline_state: Mapped[str] = mapped_column(String(30), default="insufficient_baseline", nullable=False)
    history_hours: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    anomaly_count_7d: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_anomaly_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class UebaHourly(Base, TenantMixin):
    __tablename__ = "ueba_hourly"
    __table_args__ = (UniqueConstraint("organization_id", "entity_id", "hour", name="uq_ueba_hourly"),
                      Index("ix_ueba_hourly_hour", "organization_id", "hour"))

    id: Mapped[uuid.UUID] = uuid_pk()
    entity_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("ueba_entities.id", ondelete="CASCADE"), nullable=False)
    hour: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    metrics: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: bounded value lists of the hour: countries, hosts, src_ips, dsts
    sets: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class UebaBaseline(Base, TenantMixin):
    """Hour-of-week baseline of one feature: 168 medians / MADs / sample counts (Monday 00 UTC = 0)."""

    __tablename__ = "ueba_baselines"
    __table_args__ = (UniqueConstraint("organization_id", "entity_id", "feature", name="uq_ueba_baseline"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    entity_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("ueba_entities.id", ondelete="CASCADE"), nullable=False)
    feature: Mapped[str] = mapped_column(String(40), nullable=False)
    medians: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    mads: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    samples: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    computed_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class UebaAnomaly(Base, TenantMixin, TimestampMixin):
    __tablename__ = "ueba_anomalies"
    __table_args__ = (UniqueConstraint("organization_id", "entity_id", "detector", "feature", "hour",
                                       name="uq_ueba_anomaly"),
                      Index("ix_ueba_anomalies_hour", "organization_id", "hour"))

    id: Mapped[uuid.UUID] = uuid_pk()
    entity_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("ueba_entities.id", ondelete="CASCADE"), nullable=False)
    detector: Mapped[str] = mapped_column(String(40), nullable=False)
    feature: Mapped[str] = mapped_column(String(40), nullable=False)
    hour: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    observed: Mapped[float] = mapped_column(Float, nullable=False)
    baseline_median: Mapped[float | None] = mapped_column(Float, default=None)
    baseline_mad: Mapped[float | None] = mapped_column(Float, default=None)
    samples: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    z_score: Mapped[float] = mapped_column(Float, nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    #: statistical_anomaly | suspicious | confirmed_malicious
    classification: Mapped[str] = mapped_column(String(30), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: open | dismissed | suppressed
    status: Mapped[str] = mapped_column(String(20), default="open", nullable=False)
    suppressed_by: Mapped[str | None] = mapped_column(String(80), default=None)
    rba_observation_id: Mapped[str | None] = mapped_column(String(80), default=None)
    alert_id: Mapped[str | None] = mapped_column(String(80), default=None)
    reviewed_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class UebaSuppression(Base, TenantMixin, TimestampMixin):
    """Known-good: an anomaly matching every non-null field is stored as suppressed (no risk)."""

    __tablename__ = "ueba_suppressions"

    id: Mapped[uuid.UUID] = uuid_pk()
    entity_type: Mapped[str | None] = mapped_column(String(20), default=None)
    #: exact name or a glob (`svc_*`)
    entity_pattern: Mapped[str | None] = mapped_column(String(400), default=None)
    detector: Mapped[str | None] = mapped_column(String(40), default=None)
    #: a novel value to accept (a country code, a host name), for the novelty detectors
    value: Mapped[str | None] = mapped_column(String(400), default=None)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    hits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class UebaState(Base, TenantMixin):
    """One row per tenant: settings overrides, processing watermark, peer-group statistics."""

    __tablename__ = "ueba_state"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_ueba_state_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: the last hour (start) folded into ueba_hourly
    last_hour: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    peers: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    last_run: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    updated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    updated_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
