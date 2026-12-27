"""Tables of the IP blocking module. Every one is a tenant table (RLS)."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Index, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk


class IpBlockPoint(Base, TenantMixin, TimestampMixin):
    """Where blocks are enforced: one FortiGate (VDOM), one OPNsense, one Cloudflare zone
    or the firewall policies of one Cloudflare account."""

    __tablename__ = "ip_block_points"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_ip_block_points_org_name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)      # fortigate | opnsense | cloudflare | cf_network
    base_url: Mapped[str | None] = mapped_column(String(500), default=None)   # a firewall
    vdom: Mapped[str | None] = mapped_column(String(64), default=None)        # fortigate
    zone: Mapped[str | None] = mapped_column(String(253), default=None)       # cloudflare
    account_id: Mapped[str | None] = mapped_column(String(64), default=None)  # cf_network
    #: cf_network: a condition every policy of VEYRS also has, `cf.colo.name ne "test"`.
    condition: Mapped[str | None] = mapped_column(String(500), default=None)
    #: Queries only: VEYRS reads it and never changes it.
    read_only: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: The API token (OPNsense: key:secret), sealed (services/secret_storage.COLUMNS).
    credentials_enc: Mapped[str | None] = mapped_column(Text, default=None)
    checked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    #: Last read of the device: what it can do and what it quarantines by itself.
    state: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class IpBlock(Base, TenantMixin, TimestampMixin):
    """One decision: this address or site, in this direction, until this moment."""

    __tablename__ = "ip_blocks"
    __table_args__ = (
        Index("ux_ip_blocks_active", "organization_id", "ip", "direction", unique=True,
              postgresql_where=text("status = 'active'")),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    #: An address or, as a destination, the name of a site.
    ip: Mapped[str] = mapped_column(String(253), nullable=False)
    direction: Mapped[str] = mapped_column(String(12), nullable=False)   # source | destination
    status: Mapped[str] = mapped_column(String(12), default="active", nullable=False)
    #: Off: it stays in the list and no device enforces it.
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: What it is about. NULL in the rows from before 0.115.0, like requested_by.
    name: Mapped[str | None] = mapped_column(String(120), default=None)
    requested_by: Mapped[str | None] = mapped_column(String(200), default=None)
    reason: Mapped[str] = mapped_column(String(600), nullable=False)
    #: NULL: it has no end, somebody has to remove it.
    expires_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    edited_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    edited_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    released_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    released_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    release_reason: Mapped[str | None] = mapped_column(String(600), default=None)

    def over(self, now: dt.datetime) -> bool:
        return self.status != "active" or (self.expires_at is not None and self.expires_at <= now)

    def live(self, now: dt.datetime) -> bool:
        """Whether a device has to enforce it now."""
        return self.enabled and not self.over(now)


class IpBlockPush(Base, TenantMixin):
    """One block on one enforcement point: queued | changed | applied | failed | removed.

    The API only writes ``queued`` and, for a new end, ``changed``: the device must
    take that end even if it holds the address for longer. A removal is not a status somebody sets: it
    is due whenever the block is no longer live.
    """

    __tablename__ = "ip_block_pushes"
    __table_args__ = (UniqueConstraint("block_id", "point_id", name="uq_ip_block_pushes_block_point"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    block_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("ip_blocks.id", ondelete="CASCADE"), nullable=False)
    #: NULL once the enforcement point is deleted; its name stays for the history.
    point_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("ip_block_points.id", ondelete="SET NULL"),
        default=None, index=True)
    point_name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(12), default="queued", nullable=False)
    detail: Mapped[str] = mapped_column(Text, default="", nullable=False)
    #: Cloudflare: the rule that holds it, and what that rule stopped in the last 24 hours
    #: (requests of this entry in a zone; packets of the whole policy in an account).
    rule_id: Mapped[str | None] = mapped_column(String(64), default=None)
    hits: Mapped[int | None] = mapped_column(BigInteger, default=None)
    changed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
