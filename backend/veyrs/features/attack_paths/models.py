"""Tables of the attack-paths module (tenant tables, RLS forced by init-db)."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

UTC = dt.timezone.utc


class ApZone(Base, TenantMixin, TimestampMixin):
    """A network zone (segment): assets whose address falls in its CIDRs belong to it."""

    __tablename__ = "ap_zones"
    __table_args__ = (UniqueConstraint("organization_id", "name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    #: internet | dmz | internal | restricted | management | cloud | ot
    kind: Mapped[str] = mapped_column(String(20), default="internal", nullable=False)
    cidrs: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)


class ApZoneFlow(Base, TenantMixin, TimestampMixin):
    """An allowed flow between two zones (the segmentation matrix). `ports` empty = any."""

    __tablename__ = "ap_zone_flows"
    __table_args__ = (UniqueConstraint("organization_id", "src_zone_id", "dst_zone_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    src_zone_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("ap_zones.id", ondelete="CASCADE"), nullable=False)
    dst_zone_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("ap_zones.id", ondelete="CASCADE"), nullable=False)
    ports: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    note: Mapped[str | None] = mapped_column(Text, default=None)
    #: Where the rule came from (firewall export, design document, analyst).
    source: Mapped[str | None] = mapped_column(String(200), default=None)


class ApRelationship(Base, TenantMixin, TimestampMixin):
    """A directed edge IN THE ATTACK DIRECTION: control of `src` gives `kind` access to `dst`.

    Ends are assets or identities (`asset:<uuid>` / `identity:<name>`). Kinds:
    admin_to, credential_access, trusts, hosts, depends_on (impact only, not
    traversed), reachable (network reachability between two assets).
    """

    __tablename__ = "ap_relationships"
    __table_args__ = (
        UniqueConstraint("organization_id", "src", "dst", "kind"),
        Index("ix_ap_rel_org_src", "organization_id", "src"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    src: Mapped[str] = mapped_column(String(300), nullable=False)
    dst: Mapped[str] = mapped_column(String(300), nullable=False)
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    confidence: Mapped[str] = mapped_column(String(12), default="observed", nullable=False)
    evidence: Mapped[str | None] = mapped_column(Text, default=None)
    source: Mapped[str] = mapped_column(String(40), default="analyst", nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(255), default=None)


class ApSettings(Base, TenantMixin, TimestampMixin):
    __tablename__ = "ap_settings"
    __table_args__ = (UniqueConstraint("organization_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class ApSnapshot(Base, TenantMixin):
    """One computed graph with its analyses (the last few are kept)."""

    __tablename__ = "ap_snapshots"
    __table_args__ = (Index("ix_ap_snapshots_org_ts", "organization_id", "computed_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    computed_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: dt.datetime.now(UTC), nullable=False)
    trigger: Mapped[str] = mapped_column(String(20), default="schedule", nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    nodes: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    edges: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    stats: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    analyses: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class ApPath(Base, TenantMixin):
    __tablename__ = "ap_paths"
    __table_args__ = (
        Index("ix_ap_paths_org_snapshot", "organization_id", "snapshot_id", "score"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    snapshot_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("ap_snapshots.id", ondelete="CASCADE"), nullable=False)
    rank: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    entry: Mapped[str] = mapped_column(String(300), nullable=False)
    target: Mapped[str] = mapped_column(String(300), nullable=False)
    target_asset_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    nodes: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    edges: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    asset_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    finding_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    probability: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    impact: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    confidence: Mapped[str] = mapped_column(String(12), default="inferred", nullable=False)
    hops: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    #: direct | lateral | privilege_escalation (several may apply)
    kinds: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
