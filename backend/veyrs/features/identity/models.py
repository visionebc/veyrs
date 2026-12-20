"""Tables of the identity-exposure module. All are tenant tables (RLS FORCEd by init-db).

Nothing here can hold a credential of a principal: the collectors request an
explicit attribute allowlist and `attributes.sanitize` drops anything on the
denylist a second time before a row is built. The only secret in this module
is the directory's own read-only credential, sealed in
``IdentityDirectory.secret_enc`` by ``security.secrets``.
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


class IdentityDirectory(Base, TenantMixin, TimestampMixin):
    """One directory VEYRS reads: an AD domain, an LDAP tree or an Entra tenant."""

    __tablename__ = "identity_directories"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_identity_directories_org_name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    #: ad | ldap | entra
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: Connection and analysis settings (no secret): see service.DEFAULTS.
    config: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: Bind password (ad/ldap) or client secret (entra), sealed. Write-only.
    secret_enc: Mapped[str | None] = mapped_column(Text, default=None)
    #: 0 = manual collection only.
    collect_interval_hours: Mapped[int] = mapped_column(Integer, default=24, nullable=False)
    last_collected_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_attempt_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: never | ok | partial | failed
    last_status: Mapped[str] = mapped_column(String(10), default="never", nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    last_counts: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: Optional surfaces and whether the account could read them
    #: ({"signInActivity": false, "pim": true, ...}).
    availability: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class IdentityPrincipal(Base, TenantMixin, TimestampMixin):
    """A user, group, computer, service principal, application or role of one directory."""

    __tablename__ = "identity_principals"
    __table_args__ = (
        UniqueConstraint("directory_id", "external_id", name="uq_identity_principals_dir_ext"),
        Index("ix_identity_principals_org_priv", "organization_id", "privileged"),
        Index("ix_identity_principals_org_score", "organization_id", "exposure_score"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    directory_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("identity_directories.id", ondelete="CASCADE"),
        nullable=False, index=True)
    #: The DN (lower-cased) for AD/LDAP, the object id for Entra.
    external_id: Mapped[str] = mapped_column(String(600), nullable=False)
    #: user | group | computer | service_principal | application | role | foreign
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    name: Mapped[str] = mapped_column(String(400), nullable=False)
    upn: Mapped[str | None] = mapped_column(String(400), default=None)
    sam: Mapped[str | None] = mapped_column(String(256), default=None)
    display_name: Mapped[str | None] = mapped_column(String(400), default=None)
    dn: Mapped[str | None] = mapped_column(Text, default=None)
    sid: Mapped[str | None] = mapped_column(String(200), default=None)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: member | guest (Entra userType)
    user_type: Mapped[str | None] = mapped_column(String(20), default=None)
    uac: Mapped[int | None] = mapped_column(Integer, default=None)
    flags: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    last_logon_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    pwd_last_set_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_in_source_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    admin_count: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    spns: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    delegation: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    is_service_account: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    privileged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    tier0: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    privileged_reasons: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    exposure_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    #: [{"points": n, "reason": "..."}]
    exposure_explanation: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Assets this principal administers, from directory data only.
    asset_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Allowlisted, non-secret attributes (mail, title, dNSHostName, ...).
    attributes: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: Application credentials metadata only: key id, name, type, start, end.
    credentials: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    last_seen_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class IdentityMembership(Base, TenantMixin):
    """A direct edge group -> member (`kind` = member, or `eligible` for PIM)."""

    __tablename__ = "identity_memberships"
    __table_args__ = (
        UniqueConstraint("group_id", "member_id", "kind", name="uq_identity_memberships_edge"),
        Index("ix_identity_memberships_member", "member_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    directory_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("identity_directories.id", ondelete="CASCADE"),
        nullable=False, index=True)
    group_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("identity_principals.id", ondelete="CASCADE"), nullable=False)
    member_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("identity_principals.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(10), default="member", nullable=False)


class IdentityPolicy(Base, TenantMixin, TimestampMixin):
    """Directory-level configuration: password policies, PSOs, CA policies, trusts."""

    __tablename__ = "identity_policies"
    __table_args__ = (
        UniqueConstraint("directory_id", "kind", "name", name="uq_identity_policies_dir_kind_name"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    directory_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("identity_directories.id", ondelete="CASCADE"),
        nullable=False, index=True)
    #: domain_password | fine_grained_password | conditional_access | trust
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    name: Mapped[str] = mapped_column(String(400), nullable=False)
    data: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class IdentityDetection(Base, TenantMixin, TimestampMixin):
    """One identity weakness, deduplicated per directory by `dedupe_key`."""

    __tablename__ = "identity_detections"
    __table_args__ = (
        UniqueConstraint("directory_id", "dedupe_key", name="uq_identity_detections_dir_key"),
        Index("ix_identity_detections_org_status", "organization_id", "status", "severity"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    directory_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("identity_directories.id", ondelete="CASCADE"),
        nullable=False, index=True)
    principal_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("identity_principals.id", ondelete="SET NULL"), default=None)
    kind: Mapped[str] = mapped_column(String(60), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, default=None)
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(700), nullable=False)
    #: open | resolved | accepted | auto_resolved
    status: Mapped[str] = mapped_column(String(20), default="open", nullable=False)
    first_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    status_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    note: Mapped[str | None] = mapped_column(Text, default=None)
