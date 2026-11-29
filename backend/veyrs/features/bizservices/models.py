"""Tables of the business-services module (tenant tables, RLS forced by init-db).

The service itself is the core `business_services` row (name, criticality,
owner, team, revenue per hour, SLA tier); this module adds what it needs
around it without changing that table.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

UTC = dt.timezone.utc


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


class BizServiceProfile(Base, TenantMixin, TimestampMixin):
    __tablename__ = "bizservice_profiles"
    __table_args__ = (UniqueConstraint("organization_id", "service_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    service_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("business_services.id", ondelete="CASCADE"), nullable=False)
    #: restricted | confidential | internal | public (same ladder as assets)
    data_sensitivity: Mapped[str] = mapped_column(String(20), default="internal", nullable=False)
    owner_label: Mapped[str | None] = mapped_column(String(200), default=None)
    availability_target: Mapped[float | None] = mapped_column(Float, default=None)
    tags: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)


class BizServiceComponent(Base, TenantMixin, TimestampMixin):
    __tablename__ = "bizservice_components"
    __table_args__ = (
        UniqueConstraint("organization_id", "service_id", "asset_id"),
        Index("ix_bizsvc_comp_org_asset", "organization_id", "asset_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    service_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("business_services.id", ondelete="CASCADE"), nullable=False)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    #: critical (the service is down without it) | supporting
    role: Mapped[str] = mapped_column(String(12), default="supporting", nullable=False)
    note: Mapped[str | None] = mapped_column(Text, default=None)


class BizServiceDependency(Base, TenantMixin, TimestampMixin):
    __tablename__ = "bizservice_dependencies"
    __table_args__ = (UniqueConstraint("organization_id", "service_id", "depends_on_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    service_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("business_services.id", ondelete="CASCADE"), nullable=False)
    depends_on_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("business_services.id", ondelete="CASCADE"), nullable=False)
    #: hard (down when it is down) | soft (degraded when it is down)
    kind: Mapped[str] = mapped_column(String(8), default="hard", nullable=False)
    note: Mapped[str | None] = mapped_column(Text, default=None)


class BizKpi(Base, TenantMixin, TimestampMixin):
    __tablename__ = "bizservice_kpis"
    __table_args__ = (UniqueConstraint("organization_id", "service_id", "name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    service_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("business_services.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    #: prometheus (PromQL / MetricsQL instant query) | vql (security events)
    source: Mapped[str] = mapped_column(String(12), nullable=False)
    query: Mapped[str] = mapped_column(Text, nullable=False)
    unit: Mapped[str | None] = mapped_column(String(20), default=None)
    #: infrastructure | security | availability
    category: Mapped[str] = mapped_column(String(16), default="infrastructure", nullable=False)
    #: above = a high value is bad (error rate); below = a low value is bad (availability)
    direction: Mapped[str] = mapped_column(String(6), default="above", nullable=False)
    warning: Mapped[float] = mapped_column(Float, nullable=False)
    critical: Mapped[float] = mapped_column(Float, nullable=False)
    weight: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    window_minutes: Mapped[int] = mapped_column(Integer, default=15, nullable=False)
    interval_seconds: Mapped[int] = mapped_column(Integer, default=300, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_value: Mapped[float | None] = mapped_column(Float, default=None)
    last_state: Mapped[str] = mapped_column(String(10), default="unknown", nullable=False)
    last_evaluated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)


class BizKpiSample(Base, TenantMixin):
    __tablename__ = "bizservice_kpi_samples"
    __table_args__ = (Index("ix_bizsvc_samples_org_kpi_ts", "organization_id", "kpi_id", "ts"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    kpi_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("bizservice_kpis.id", ondelete="CASCADE"), nullable=False)
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    value: Mapped[float | None] = mapped_column(Float, default=None)
    state: Mapped[str] = mapped_column(String(10), nullable=False)
    error: Mapped[str | None] = mapped_column(Text, default=None)


class BizHealth(Base, TenantMixin):
    __tablename__ = "bizservice_health"
    __table_args__ = (Index("ix_bizsvc_health_org_svc_ts", "organization_id", "service_id", "ts"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    service_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("business_services.id", ondelete="CASCADE"), nullable=False)
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    score: Mapped[float | None] = mapped_column(Float, default=None)
    #: ok | warning | critical | unknown
    state: Mapped[str] = mapped_column(String(10), nullable=False)
    #: healthy | infrastructure_failure | security_impact | under_attack |
    #: dependency_impact | unknown
    classification: Mapped[str] = mapped_column(String(24), nullable=False)
    available: Mapped[bool | None] = mapped_column(Boolean, default=None)
    kpis: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    evidence: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    reasoning: Mapped[str | None] = mapped_column(Text, default=None)


class BizSettings(Base, TenantMixin, TimestampMixin):
    __tablename__ = "bizservice_settings"
    __table_args__ = (UniqueConstraint("organization_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: `security.secrets.encrypt` of the metrics bearer token. Never returned.
    metrics_token_enc: Mapped[str | None] = mapped_column(Text, default=None)
