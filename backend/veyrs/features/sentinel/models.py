"""Tables of the Sentinel module (ported from SATOM Sentinel, see ADR 0014).

Every table is a tenant table (``TenantMixin``, RLS forced by ``init-db``)
except ``sentinel_responder_status``: the responder is ONE process per
installation, and its heartbeat (did the last tick run, could it load its
device credentials, for which device ids) is a fact about the node, not about
a customer. It never holds a credential value, only device ids.

Security events are NOT copied here: the WAF attack log and the HTTP status
outcomes live in ``security_events`` (events module) and are read through VQL
at correlation time. Time-series (CPU, memory, latency) live in the tenant's
VictoriaMetrics/Prometheus endpoint. What this module stores is what it
DECIDED: incidents, their evidence and timeline, the behavioural baselines,
proposals, control evaluations, execution and verification results.

Device WRITE credentials are deliberately absent from every table: they live
in a root-owned file only the ``veyrs-responder`` user's unit can load
(docs/security/sentinel-isolation.md).
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk


class SentinelSettings(Base, TenantMixin, TimestampMixin):
    """One row per tenant; ``values`` holds only keys that differ from defaults."""

    __tablename__ = "sentinel_settings"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_sentinel_settings_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: Sealed (security.secrets) bearer token for the metrics endpoint, if any.
    metrics_token_enc: Mapped[str | None] = mapped_column(Text, default=None)
    #: SHA-256 of the FortiGate external-list feed token (the token itself is
    #: shown once, at rotation; it is the only authentication of that URL).
    feed_token_hash: Mapped[str | None] = mapped_column(String(64), default=None)
    feed_token_rotated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True),
                                                                      default=None)
    #: Sweep cursor over security_events.ingested_at (+ ids already read at it).
    sweep_cursor: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    sweep_cursor_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    last_sweep_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_sweep: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: Acknowledgement recorded when the Ultra high posture was applied.
    risk_ack_label: Mapped[str | None] = mapped_column(String(200), default=None)
    risk_ack_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class SentinelPolicy(Base, TenantMixin, TimestampMixin):
    """What one catalog action is allowed to do in this tenant."""

    __tablename__ = "sentinel_policies"
    __table_args__ = (UniqueConstraint("organization_id", "action_type",
                                       name="uq_sentinel_policies_action"),)

    LEVEL_OBSERVE = 0       # never act
    LEVEL_RECOMMEND = 1     # propose, a human applies elsewhere
    LEVEL_SEMI_AUTO = 2     # pre-authorised, one approval
    LEVEL_AUTONOMOUS = 3    # queued without an approval

    id: Mapped[uuid.UUID] = uuid_pk()
    action_type: Mapped[str] = mapped_column(String(40), nullable=False)
    level: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    min_confidence: Mapped[int] = mapped_column(Integer, default=85, nullable=False)
    ttl_minutes: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    max_ttl_minutes: Mapped[int] = mapped_column(Integer, default=240, nullable=False)
    max_per_hour: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    note: Mapped[str | None] = mapped_column(String(300), default=None)


class SentinelDevice(Base, TenantMixin, TimestampMixin):
    """A WAF appliance Sentinel reads events from and may act on.

    ``observer_name`` is how its events identify it (``observer.name`` in the
    events platform). ``credential_ref`` names its entry in the responder's
    credentials file; the value itself is never here.
    """

    __tablename__ = "sentinel_devices"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_sentinel_devices_name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    product: Mapped[str] = mapped_column(String(20), default="fortiweb", nullable=False)
    observer_name: Mapped[str] = mapped_column(String(255), nullable=False)
    base_url: Mapped[str | None] = mapped_column(String(500), default=None)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    vdom: Mapped[str | None] = mapped_column(String(64), default=None)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), default=None)
    credential_ref: Mapped[str | None] = mapped_column(String(120), default=None)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: Server policies the responder verifies (capability check) on this device.
    policies: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Last capability check written by the responder: per policy and mechanism.
    capability: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    capability_checked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True),
                                                                      default=None)
    capability_requested_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True),
                                                                        default=None)


class SentinelMetricQuery(Base, TenantMixin, TimestampMixin):
    """One PromQL/MetricsQL series bound to an asset (SATOM's collectors, as data).

    ``kind`` = proxmox | esxi (the hypervisor layer), host, vm, backend,
    traffic. ``query`` is sent as written to the tenant's metrics endpoint.
    """

    __tablename__ = "sentinel_metric_queries"
    __table_args__ = (Index("ix_sentinel_metric_queries_asset", "organization_id", "asset_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    asset_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    unit: Mapped[str] = mapped_column(String(20), default="", nullable=False)
    query: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class SentinelBaseline(Base, TenantMixin):
    """Median / MAD / p95 of one series in one hour-of-week bucket (0..167)."""

    __tablename__ = "sentinel_baselines"
    __table_args__ = (UniqueConstraint("organization_id", "series_key", "dow_hour",
                                       name="uq_sentinel_baselines_bucket"),)

    STATE_LEARNING = "learning"
    STATE_ACTIVE = "active"
    STATE_FROZEN = "frozen"

    id: Mapped[uuid.UUID] = uuid_pk()
    series_key: Mapped[str] = mapped_column(String(300), nullable=False)
    dow_hour: Mapped[int] = mapped_column(Integer, nullable=False)
    median: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    mad: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    p95: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    n: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    state: Mapped[str] = mapped_column(String(16), default="learning", nullable=False)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True),
                                                    server_default=func.now(), nullable=False)

    @property
    def usable(self) -> bool:
        return self.state == self.STATE_ACTIVE


class SentinelIncident(Base, TenantMixin, TimestampMixin):
    """One correlated scenario, keyed (equipment, source, attack family)."""

    __tablename__ = "sentinel_incidents"
    __table_args__ = (
        UniqueConstraint("organization_id", "ref", name="uq_sentinel_incidents_ref"),
        Index("ix_sentinel_incidents_key", "organization_id", "equipment", "src_ip",
              "attack_family", "status"),
        Index("ix_sentinel_incidents_org_score", "organization_id", "score"),
    )

    STATUS_OPEN = "open"
    STATUS_VERIFYING = "verifying"
    STATUS_MITIGATED = "mitigated"
    STATUS_CLOSED = "closed"
    STATUS_FALSE_POSITIVE = "false_positive"
    STATUSES = (STATUS_OPEN, STATUS_VERIFYING, STATUS_MITIGATED, STATUS_CLOSED,
                STATUS_FALSE_POSITIVE)
    LIVE = (STATUS_OPEN, STATUS_VERIFYING)

    BAND_OBSERVE = 40
    BAND_RECOMMEND = 70
    BAND_SEMI_AUTO = 85

    id: Mapped[uuid.UUID] = uuid_pk()
    ref: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="open", nullable=False, index=True)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    closed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    device_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("sentinel_devices.id", ondelete="SET NULL"), default=None)
    #: The appliance as its events name it (denormalised: survives a device delete).
    equipment: Mapped[str] = mapped_column(String(255), nullable=False)
    product: Mapped[str] = mapped_column(String(20), default="", nullable=False)
    policy: Mapped[str | None] = mapped_column(String(200), default=None)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    src_country: Mapped[str | None] = mapped_column(String(64), default=None)
    src_trusted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    attack_family: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="info", nullable=False)
    #: [{"at": iso, "severity": s, "score": n}] - append-only.
    severity_history: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    blocked_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    passed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    score_factors: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: {"box"|"vm"|"host"|"backend"|"traffic": true|false|null} - null = unknown.
    impact: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    layers_unknown: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    notes: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    exploit_available: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    target_vulnerable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    waf_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    window_start: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    window_end: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: [{"id": asset uuid, "name", "role": equipment|target}]
    related_assets: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: CVE context: [{"cve", "kev", "epss", "cvss", "exploit", "on_asset", ...}]
    cves: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: The correlated context of the last scoring (layers, http picture, edge).
    context: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    recommendation: Mapped[str | None] = mapped_column(String(40), default=None)
    #: Model opinion ONLY (slow path). Never read by scoring or the controls.
    ai: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    similar: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    fp_reason: Mapped[str | None] = mapped_column(String(60), default=None)
    resolution_note: Mapped[str | None] = mapped_column(Text, default=None)
    closed_by_label: Mapped[str | None] = mapped_column(String(200), default=None)

    @property
    def band(self) -> str:
        s = int(self.score or 0)
        if s >= self.BAND_SEMI_AUTO:
            return "semi_auto"
        if s >= self.BAND_RECOMMEND:
            return "recommend"
        if s >= self.BAND_OBSERVE:
            return "investigate"
        return "observe"

    @property
    def is_open(self) -> bool:
        return self.status in self.LIVE


class SentinelIncidentEvent(Base, TenantMixin):
    """Append-only timeline of an incident."""

    __tablename__ = "sentinel_incident_events"
    __table_args__ = (Index("ix_sentinel_incident_events_inc", "organization_id", "incident_id", "ts"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    incident_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("sentinel_incidents.id", ondelete="CASCADE"), nullable=False)
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)   # attack|decision|action|verify
    layer: Mapped[str | None] = mapped_column(String(24), default=None)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    #: security_events id (+ ts) when the row is an attack event.
    event_ref: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class SentinelEvidence(Base, TenantMixin):
    """One measured claim: observed value, its baseline, when, where from, how sure."""

    __tablename__ = "sentinel_evidence"
    __table_args__ = (Index("ix_sentinel_evidence_inc", "organization_id", "incident_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    incident_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("sentinel_incidents.id", ondelete="CASCADE"), nullable=False)
    layer: Mapped[str] = mapped_column(String(24), nullable=False)
    claim: Mapped[str] = mapped_column(Text, nullable=False)
    observed: Mapped[float | None] = mapped_column(Float, default=None)
    baseline: Mapped[float | None] = mapped_column(Float, default=None)
    deviation: Mapped[float | None] = mapped_column(Float, default=None)
    unit: Mapped[str | None] = mapped_column(String(24), default=None)
    ts: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    source: Mapped[str] = mapped_column(String(60), nullable=False)
    #: confirmed | observed | inferred | unknown
    confidence: Mapped[str] = mapped_column(String(16), default="observed", nullable=False)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    correlation: Mapped[str | None] = mapped_column(String(120), default=None)
    weight_hint: Mapped[str] = mapped_column(String(16), default="context", nullable=False)
    detail: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class SentinelAction(Base, TenantMixin, TimestampMixin):
    """A proposal from the closed catalog and everything that happened to it."""

    __tablename__ = "sentinel_actions"
    __table_args__ = (
        Index("ix_sentinel_actions_status", "organization_id", "status"),
        Index("ix_sentinel_actions_incident", "organization_id", "incident_id"),
    )

    STATUS_PROPOSED = "proposed"
    STATUS_APPROVED = "approved"
    STATUS_QUEUED = "queued"
    STATUS_APPLIED = "applied"
    STATUS_FAILED = "failed"
    STATUS_EXPIRED = "expired"
    STATUS_ROLLED_BACK = "rolled_back"
    STATUS_REJECTED = "rejected"
    LIVE = (STATUS_PROPOSED, STATUS_APPROVED, STATUS_QUEUED, STATUS_APPLIED)

    id: Mapped[uuid.UUID] = uuid_pk()
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("sentinel_incidents.id", ondelete="SET NULL"), default=None)
    correlation_id: Mapped[str] = mapped_column(String(80), nullable=False)
    action_type: Mapped[str] = mapped_column(String(40), nullable=False)
    target: Mapped[str] = mapped_column(String(200), nullable=False)
    device_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    params: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    level: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="proposed", nullable=False)
    proposed_by: Mapped[str] = mapped_column(String(200), nullable=False)
    source_kind: Mapped[str] = mapped_column(String(40), default="sentinel", nullable=False)
    source_id: Mapped[str | None] = mapped_column(String(200), default=None)
    reason: Mapped[str | None] = mapped_column(Text, default=None)
    #: Evidence the proposal rests on (incident evidence ids + caller evidence).
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: The policy row as it was when the proposal was evaluated.
    policy_snapshot: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: The 13 control verdicts at proposal time.
    checks: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: The 13 control verdicts immediately before execution (responder).
    exec_checks: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, default=None)
    approved_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    applied_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    expires_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    rolled_back_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: effective | partial | unknown | ineffective (null until judged)
    effect: Mapped[str | None] = mapped_column(String(16), default=None)
    #: How many times the responder tried to apply it. Never more than one.
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    escalated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class SentinelActionResult(Base, TenantMixin):
    """One verification step of an action: refused, applied, re-read, judged, expired."""

    __tablename__ = "sentinel_action_results"
    __table_args__ = (Index("ix_sentinel_action_results_action", "organization_id", "action_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    action_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("sentinel_actions.id", ondelete="CASCADE"), nullable=False)
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    phase: Mapped[str] = mapped_column(String(20), nullable=False)
    applied_ok: Mapped[bool | None] = mapped_column(Boolean, default=None)
    effective: Mapped[bool | None] = mapped_column(Boolean, default=None)
    expected: Mapped[str | None] = mapped_column(String(300), default=None)
    observed: Mapped[str | None] = mapped_column(String(500), default=None)
    verdict: Mapped[str] = mapped_column(String(24), nullable=False)
    detail: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class SentinelPeer(Base, TenantMixin, TimestampMixin):
    """The SATOM installation this tenant shares appliances with (at most one)."""

    __tablename__ = "sentinel_peers"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_sentinel_peers_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(120), default="SATOM", nullable=False)
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    token_enc: Mapped[str | None] = mapped_column(Text, default=None)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: unknown | delegated | active | unreachable | unsupported | reverted
    state: Mapped[str] = mapped_column(String(20), default="unknown", nullable=False)
    responder_active: Mapped[bool | None] = mapped_column(Boolean, default=None)
    last_checked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_detail: Mapped[str | None] = mapped_column(Text, default=None)
    delegated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    reverted_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    reverted_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    revert_reason: Mapped[str | None] = mapped_column(Text, default=None)


class SentinelCoordination(Base, TenantMixin):
    """Append-only record of every coordination step with the SATOM peer."""

    __tablename__ = "sentinel_coordination"
    __table_args__ = (Index("ix_sentinel_coordination_org_ts", "organization_id", "ts"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    #: read | delegate_request | readback | refused_enable | revert | config
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    peer_state: Mapped[str] = mapped_column(String(20), nullable=False)
    responder_active: Mapped[bool | None] = mapped_column(Boolean, default=None)
    detail: Mapped[str | None] = mapped_column(Text, default=None)
    actor_label: Mapped[str] = mapped_column(String(200), default="system", nullable=False)


class SentinelResponderStatus(Base):
    """Heartbeat of the responder process on one node (installation-wide)."""

    __tablename__ = "sentinel_responder_status"

    node: Mapped[str] = mapped_column(String(120), primary_key=True)
    last_tick_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    run_as: Mapped[str | None] = mapped_column(String(64), default=None)
    credentials_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    #: Human-readable problems with the credentials file (never its content).
    credential_problems: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: credential_ref names present in the file (ids only, never values).
    credential_refs: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    summary: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
