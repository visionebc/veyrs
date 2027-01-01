"""Tables of the DNS and connections review.

Tenant tables (RLS forced by ``init-db``): findings, the organization's own
list, the domains it has seen and the state of the job. Global tables
(``MODULE.global_tables``): the public address lists, the same for everybody.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import Boolean, Date, DateTime, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk


class DnsFinding(Base, TenantMixin, TimestampMixin):
    """One device, one subject, one day (UTC). The next run of the same day replaces it."""

    __tablename__ = "dns_findings"
    __table_args__ = (UniqueConstraint("organization_id", "day", "device", "subject", name="uq_dns_findings"),
                      Index("ix_dns_findings_score", "organization_id", "day", "score"))

    id: Mapped[uuid.UUID] = uuid_pk()
    day: Mapped[dt.date] = mapped_column(Date, nullable=False)
    #: the address that asked, or the host name when the log has no address
    device: Mapped[str] = mapped_column(String(255), nullable=False)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    #: domain | pattern | network
    kind: Mapped[str] = mapped_column(String(12), nullable=False)
    #: network: `in` when somebody outside came to the device
    direction: Mapped[str] = mapped_column(String(3), default="out", nullable=False)
    #: a domain, `dga`, `nxdomain`, `tunnel:<domain>`, an address, or `out:` / `in:` / `signin:` and what
    subject: Mapped[str] = mapped_column(String(300), nullable=False)
    #: [{"code", "points", "params"}] -- the score is the sum of the points
    reasons: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    blocked: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    examples: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: open | allowed
    status: Mapped[str] = mapped_column(String(10), default="open", nullable=False)
    risk_recorded: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    case_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)


class DnsRule(Base, TenantMixin, TimestampMixin):
    """The organization's own list. Empty until somebody writes in it, countries included."""

    __tablename__ = "dns_rules"
    __table_args__ = (Index("ix_dns_rules_kind", "organization_id", "kind"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    #: allow | deny | country | resolver
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    #: a domain, an address or network, a finding's subject, or an ISO country code
    value: Mapped[str] = mapped_column(String(300), nullable=False)
    #: only for this device; NULL = for all
    device: Mapped[str | None] = mapped_column(String(255), default=None)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class DnsDomain(Base, TenantMixin):
    """Every domain somebody in the organization has asked for, and since when."""

    __tablename__ = "dns_domains"
    __table_args__ = (UniqueConstraint("organization_id", "domain", name="uq_dns_domains"),
                      Index("ix_dns_domains_first", "organization_id", "first_day"))

    id: Mapped[uuid.UUID] = uuid_pk()
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    first_day: Mapped[dt.date] = mapped_column(Date, nullable=False)
    last_day: Mapped[dt.date] = mapped_column(Date, nullable=False)
    first_device: Mapped[str | None] = mapped_column(String(255), default=None)


class DnsState(Base, TenantMixin):
    """One row per organization: when it started, the last run and whether one was asked for."""

    __tablename__ = "dns_state"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_dns_state_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    #: the first day with DNS questions: a domain is "new" only a week later
    first_day: Mapped[dt.date | None] = mapped_column(Date, default=None)
    reviewed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    requested_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_run: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class IpList(Base):
    """A public list of address ranges (global)."""

    __tablename__ = "ip_lists"

    #: country | tor | vpn | hosting (see lists.LISTS)
    key: Mapped[str] = mapped_column(String(20), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    ranges: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    #: when the ranges in use arrived, and from where (`download` or a file name)
    loaded_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    origin: Mapped[str | None] = mapped_column(String(300), default=None)
    tried_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)


class IpRange(Base):
    """One range of a list. The ranges of a list never overlap, so one index step finds an address."""

    __tablename__ = "ip_ranges"

    list_key: Mapped[str] = mapped_column(String(20), primary_key=True)
    first: Mapped[str] = mapped_column(INET, primary_key=True)
    last: Mapped[str] = mapped_column(INET, nullable=False)
    #: the country code; empty in the other lists
    label: Mapped[str] = mapped_column(String(8), default="", nullable=False)
