"""Tables of the cloud-security module (all tenant tables, RLS forced by init-db)."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk


class CloudCluster(Base, TenantMixin, TimestampMixin):
    """A Kubernetes API server VEYRS may READ with a read-only bearer token.

    ``token_enc`` is sealed by ``security.secrets`` and never leaves the
    service layer: the API reports only whether a token is stored.
    """

    __tablename__ = "cloud_clusters"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_cloud_clusters_org_name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    server_url: Mapped[str] = mapped_column(String(500), nullable=False)
    token_enc: Mapped[str | None] = mapped_column(Text, default=None)
    #: Extra CA (PEM) that signed the API server certificate, added to the trust store's set.
    ca_pem: Mapped[str | None] = mapped_column(Text, default=None)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: The asset findings are filed against (none = analyses only, no findings).
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), default=None)
    #: 0 = collect only on demand.
    collect_interval_hours: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    include_system_namespaces: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_collected_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_status: Mapped[str] = mapped_column(String(20), default="never", nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    last_analysis_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)


class CloudAnalysis(Base, TenantMixin, TimestampMixin):
    """One run of a native analyzer (Kubernetes RBAC/workloads or Docker)."""

    __tablename__ = "cloud_analyses"
    __table_args__ = (Index("ix_cloud_analyses_org_created", "organization_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    #: k8s_rbac | docker_config
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    #: upload | live
    origin: Mapped[str] = mapped_column(String(20), nullable=False)
    label: Mapped[str] = mapped_column(String(300), nullable=False)
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("cloud_clusters.id", ondelete="SET NULL"), default=None)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), default=None)
    #: {"objects": {...counts}, "severity": {...counts}, "rules": {...counts}}
    summary: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    detections: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    findings_created: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_updated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class CloudPostureRun(Base, TenantMixin, TimestampMixin):
    """One posture report imported through the module (Prowler, kube-bench, ...)."""

    __tablename__ = "cloud_posture_runs"
    __table_args__ = (Index("ix_cloud_posture_runs_org_created", "organization_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    source: Mapped[str] = mapped_column(String(40), nullable=False)
    filename: Mapped[str | None] = mapped_column(String(400), default=None)
    import_run_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("import_runs.id", ondelete="SET NULL"), default=None)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    target_asset: Mapped[str | None] = mapped_column(String(300), default=None)
    #: counts by provider/account/region/service/severity/status
    summary: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    findings_created: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_updated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    records_rejected: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
