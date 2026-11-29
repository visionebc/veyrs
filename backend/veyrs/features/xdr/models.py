"""Tables of the XDR module (tenant-owned, RLS through TenantMixin).

* `xdr_connectors`  -- vendor pull connectors (Defender XDR, CrowdStrike
  Falcon, Wazuh indexer): config, sealed credentials, cursor and health.
* `xdr_signals`     -- the notable events the post-store hook extracted from
  the event stream (EDR alerts, process, logon, privilege, auth, network,
  cloud), each classified into a domain. Small by construction: only events a
  detector cares about become signals.
* `xdr_detections`  -- single- and multi-event detections (deduplicated per
  rule, entity and hour bucket) with their evidence.
* `xdr_chains`      -- cross-domain chains (identity -> endpoint -> network ->
  cloud) built by entity across datasets within a window.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    BigInteger, Boolean, DateTime, Float, Index, Integer, SmallInteger, String, Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

CONNECTOR_KINDS = ("defender", "crowdstrike", "wazuh")
DOMAINS = ("identity", "endpoint", "network", "cloud", "other")


class XdrConnector(Base, TenantMixin, TimestampMixin):
    __tablename__ = "xdr_connectors"
    __table_args__ = (UniqueConstraint("organization_id", "name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: Non-secret settings: tenant id / client id / base URLs / region / index.
    config: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: security.secrets.encrypt(json) of the credentials (client secret / password).
    credentials_enc: Mapped[str | None] = mapped_column(Text, default=None)
    poll_interval_minutes: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    #: {"since": iso timestamp of the newest record already pulled}
    cursor: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    # --- health
    status: Mapped[str] = mapped_column(String(20), default="never", nullable=False)
    last_pull_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_success_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    consecutive_errors: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pulled_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    last_pull_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rate_limit_remaining: Mapped[int | None] = mapped_column(Integer, default=None)
    rate_limited_until: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class XdrSignal(Base, TenantMixin):
    __tablename__ = "xdr_signals"
    __table_args__ = (
        Index("ix_xdr_signals_org_ts", "organization_id", "ts"),
        Index("ix_xdr_signals_org_user", "organization_id", "user_name"),
        Index("ix_xdr_signals_org_host", "organization_id", "host_name"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    event_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    event_ts: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    dataset: Mapped[str] = mapped_column(String(120), nullable=False)
    domain: Mapped[str] = mapped_column(String(20), nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    user_name: Mapped[str | None] = mapped_column(String(255), default=None)
    host_name: Mapped[str | None] = mapped_column(String(255), default=None)
    source_ip: Mapped[str | None] = mapped_column(String(64), default=None)
    destination_ip: Mapped[str | None] = mapped_column(String(64), default=None)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    detail: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class XdrDetection(Base, TenantMixin, TimestampMixin):
    __tablename__ = "xdr_detections"
    __table_args__ = (
        UniqueConstraint("organization_id", "dedupe_key"),
        Index("ix_xdr_detections_org_last", "organization_id", "last_seen"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    rule: Mapped[str] = mapped_column(String(60), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    severity: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    entity_type: Mapped[str] = mapped_column(String(20), nullable=False)
    entity_value: Mapped[str] = mapped_column(String(255), nullable=False)
    domains: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    hits: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(200), nullable=False)
    alert_id: Mapped[str | None] = mapped_column(String(80), default=None)


class XdrChain(Base, TenantMixin, TimestampMixin):
    __tablename__ = "xdr_chains"
    __table_args__ = (
        UniqueConstraint("organization_id", "dedupe_key"),
        Index("ix_xdr_chains_org_last", "organization_id", "last_seen"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    entity_type: Mapped[str] = mapped_column(String(20), nullable=False)
    entity_value: Mapped[str] = mapped_column(String(255), nullable=False)
    #: Every entity the chain joined on: ["user:alice", "host:ws-7", "ip:203.0.113.9"].
    entities: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Domains in order of first appearance.
    domains: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    steps: Mapped[int] = mapped_column(Integer, nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: [{"signal_id", "event_id", "ts", "domain", "kind", "severity", "summary", "entities"}]
    timeline: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Open critical/high/KEV findings on the hosts involved.
    vulnerabilities: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="open", nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(200), nullable=False)
    alert_id: Mapped[str | None] = mapped_column(String(80), default=None)
