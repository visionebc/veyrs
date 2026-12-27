"""Tables of the EASM module. Every table is a tenant table (RLS forced by init-db)."""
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


class EasmScope(Base, TenantMixin, TimestampMixin):
    """One authorized boundary: a root domain, a CIDR or an ASN (with its CIDRs).

    Nothing outside an `authorized` scope is ever probed. A domain becomes
    authorized by a DNS TXT record ``veyrs-verify=<token>`` observed by an agent
    (re-checked on every run); any kind can be authorized by an administrator's
    attestation with a justification and an expiry (audited).
    """

    __tablename__ = "easm_scopes"
    __table_args__ = (
        UniqueConstraint("organization_id", "kind", "value"),
        Index("ix_easm_scopes_org_status", "organization_id", "status"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    kind: Mapped[str] = mapped_column(String(10), nullable=False)      # domain | cidr | asn
    value: Mapped[str] = mapped_column(String(253), nullable=False)
    #: For an ASN scope: the announced prefixes the organization attests to.
    cidrs: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    #: pending | verified | attested | lapsed | revoked
    status: Mapped[str] = mapped_column(String(12), default="pending", nullable=False)
    verification_token: Mapped[str] = mapped_column(String(80), nullable=False)
    verification_method: Mapped[str | None] = mapped_column(String(20), default=None)
    verified_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_verification_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), default=None)
    verification_detail: Mapped[str | None] = mapped_column(Text, default=None)
    attestation_justification: Mapped[str | None] = mapped_column(Text, default=None)
    attested_by_label: Mapped[str | None] = mapped_column(String(255), default=None)
    attested_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    expires_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)

    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    exclusions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    cloud_patterns: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    allow_resolved_addresses: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: Seconds between scheduled runs; 0 = on demand only.
    schedule_seconds: Mapped[int] = mapped_column(Integer, default=86400, nullable=False)
    profile: Mapped[str] = mapped_column(String(12), default="full", nullable=False)
    qps: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    concurrency: Mapped[int] = mapped_column(Integer, default=8, nullable=False)
    max_hosts: Mapped[int] = mapped_column(Integer, default=256, nullable=False)
    ports_profile: Mapped[str] = mapped_column(String(12), default="top", nullable=False)
    ports: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    http_paths: Mapped[str] = mapped_column(String(10), default="admin", nullable=False)
    ct: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    brute: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    cloud: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: Pin to one agent; NULL = the planner picks an agent that covers the scope.
    agent_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("exec_agents.id", ondelete="SET NULL"), default=None)
    next_run_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_run_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(255), default=None)


class EasmRun(Base, TenantMixin, TimestampMixin):
    __tablename__ = "easm_runs"
    __table_args__ = (Index("ix_easm_runs_org_scope", "organization_id", "scope_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    scope_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("easm_scopes.id", ondelete="CASCADE"), nullable=False)
    job_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("agent_jobs.id", ondelete="SET NULL"), default=None,
        index=True)
    profile: Mapped[str] = mapped_column(String(12), nullable=False)
    trigger: Mapped[str] = mapped_column(String(12), default="schedule", nullable=False)
    #: queued | completed | failed
    state: Mapped[str] = mapped_column(String(12), default="queued", nullable=False)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    stats: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    changes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dropped_out_of_scope: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    requested_by_label: Mapped[str | None] = mapped_column(String(255), default=None)


class EasmHost(Base, TenantMixin, TimestampMixin):
    """A discovered name or address (or cloud storage name), aggregated over runs."""

    __tablename__ = "easm_hosts"
    __table_args__ = (
        UniqueConstraint("organization_id", "kind", "name"),
        Index("ix_easm_hosts_org_class", "organization_id", "classification"),
        Index("ix_easm_hosts_org_asset", "organization_id", "asset_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    scope_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("easm_scopes.id", ondelete="SET NULL"), default=None)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)      # domain | ip | bucket
    name: Mapped[str] = mapped_column(String(400), nullable=False)
    ips: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    private_ips: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    records: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    sources: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: active | gone
    status: Mapped[str] = mapped_column(String(10), default="active", nullable=False)
    #: known | unknown | forgotten
    classification: Mapped[str] = mapped_column(String(12), default="unknown", nullable=False)
    match_reason: Mapped[str | None] = mapped_column(String(200), default=None)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), default=None)
    open_ports: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    technologies: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    admin_interfaces: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    exposures: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    attributes: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: A service answered from outside in the last run: externally reachable.
    internet_reachable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    first_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                       nullable=False)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                      nullable=False)


class EasmService(Base, TenantMixin, TimestampMixin):
    __tablename__ = "easm_services"
    __table_args__ = (
        UniqueConstraint("organization_id", "ip", "port", "transport"),
        Index("ix_easm_services_org_host", "organization_id", "host_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    host_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("easm_hosts.id", ondelete="SET NULL"), default=None)
    ip: Mapped[str] = mapped_column(String(64), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    transport: Mapped[str] = mapped_column(String(4), default="tcp", nullable=False)
    names: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    service: Mapped[str | None] = mapped_column(String(40), default=None)
    product: Mapped[str | None] = mapped_column(String(120), default=None)
    version: Mapped[str | None] = mapped_column(String(80), default=None)
    banner: Mapped[str | None] = mapped_column(Text, default=None)
    tls: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    http: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    technologies: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    admin_interfaces: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    exposure: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    certificate_sha256: Mapped[str | None] = mapped_column(String(64), default=None)
    #: open | closed (not seen in the last run of its scope)
    status: Mapped[str] = mapped_column(String(10), default="open", nullable=False)
    first_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                       nullable=False)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                      nullable=False)


class EasmCertificate(Base, TenantMixin, TimestampMixin):
    __tablename__ = "easm_certificates"
    __table_args__ = (
        UniqueConstraint("organization_id", "sha256"),
        Index("ix_easm_certs_org_expiry", "organization_id", "not_after"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    subject_cn: Mapped[str | None] = mapped_column(String(400), default=None)
    issuer_cn: Mapped[str | None] = mapped_column(String(400), default=None)
    issuer_org: Mapped[str | None] = mapped_column(String(400), default=None)
    san: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    not_before: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    not_after: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    key_type: Mapped[str | None] = mapped_column(String(20), default=None)
    key_bits: Mapped[int | None] = mapped_column(Integer, default=None)
    signature_algorithm: Mapped[str | None] = mapped_column(String(60), default=None)
    weak: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    self_signed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    seen_on: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Lowest expiry threshold (days) already alerted on: 30, 14, 7, 0 (expired).
    alerted_threshold: Mapped[int | None] = mapped_column(Integer, default=None)
    first_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                       nullable=False)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                      nullable=False)


class EasmObservation(Base, TenantMixin):
    """What one run saw for one host: the history behind every diff."""

    __tablename__ = "easm_observations"
    __table_args__ = (Index("ix_easm_obs_org_host_ts", "organization_id", "host_id", "ts"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("easm_runs.id", ondelete="SET NULL"), default=None)
    host_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("easm_hosts.id", ondelete="CASCADE"), nullable=False)
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    ips: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    ports: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    services: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    certificates: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    technologies: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)


class EasmChange(Base, TenantMixin):
    """A difference between two runs, raised as an alert while detection is on."""

    __tablename__ = "easm_changes"
    __table_args__ = (Index("ix_easm_changes_org_ts", "organization_id", "ts"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("easm_runs.id", ondelete="SET NULL"), default=None)
    host_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("easm_hosts.id", ondelete="CASCADE"), default=None)
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="low", nullable=False)
    target: Mapped[str] = mapped_column(String(400), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    detail: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    alert_id: Mapped[str | None] = mapped_column(String(64), default=None)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class EasmSettings(Base, TenantMixin, TimestampMixin):
    __tablename__ = "easm_settings"
    __table_args__ = (UniqueConstraint("organization_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
