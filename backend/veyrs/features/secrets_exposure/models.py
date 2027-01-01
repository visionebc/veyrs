"""Tables of the secrets-exposure module. Every one is a tenant table (RLS).

None of them can hold the plaintext of a secret: an exposed secret is its
type, an HMAC fingerprint, a 4+2 character preview and its length; a sighting
is a place. Scan jobs record counts and an error string, never content.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

STATUSES = ("open", "rotated", "revoked", "false_positive", "accepted")
SEVERITIES = ("informational", "low", "medium", "high", "critical")


class ExposedSecret(Base, TenantMixin, TimestampMixin):
    """One leaked credential, whatever tool or file it was seen in."""

    __tablename__ = "exposed_secrets"
    __table_args__ = (
        UniqueConstraint("organization_id", "fingerprint", name="uq_exposed_secrets_org_fp"),
        Index("ix_exposed_secrets_org_status", "organization_id", "status"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    #: `v1:<hmac>` for a value-fingerprinted secret, `loc:<hmac>` when the tool
    #: redacted the value and only the place is known.
    fingerprint: Mapped[str] = mapped_column(String(40), nullable=False)
    secret_type: Mapped[str] = mapped_column(String(80), nullable=False)
    preview: Mapped[str] = mapped_column(String(16), default="…", nullable=False)
    length: Mapped[int | None] = mapped_column(Integer, default=None)
    severity: Mapped[str] = mapped_column(String(20), default="high", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="open", nullable=False)
    status_reason: Mapped[str | None] = mapped_column(Text, default=None)
    status_changed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    status_changed_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    first_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    sources: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    sighting_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    #: Key into guidance.GUIDANCE.
    remediation_key: Mapped[str] = mapped_column(String(80), default="generic", nullable=False)


class SecretSighting(Base, TenantMixin):
    """Where one exposed secret was seen (repository, file, line, commit...)."""

    __tablename__ = "secret_sightings"
    __table_args__ = (
        UniqueConstraint("secret_id", "location_hash", name="uq_secret_sightings_secret_loc"),
        Index("ix_secret_sightings_place", "organization_id", "asset_id", "path", "line"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    secret_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("exposed_secrets.id", ondelete="CASCADE"),
        nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(40), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(120), default=None)
    repository: Mapped[str | None] = mapped_column(String(400), default=None)
    path: Mapped[str | None] = mapped_column(Text, default=None)
    line: Mapped[int | None] = mapped_column(Integer, default=None)
    commit_sha: Mapped[str | None] = mapped_column(String(80), default=None)
    archive_member: Mapped[str | None] = mapped_column(Text, default=None)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), default=None)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("findings.id", ondelete="SET NULL"), default=None)
    repository_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("secret_repositories.id", ondelete="SET NULL"), default=None)
    scan_job_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("secret_scan_jobs.id", ondelete="SET NULL"), default=None)
    location_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    seen_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SecretRepository(Base, TenantMixin, TimestampMixin):
    """A repository the native scanner reads (archive download or shallow clone)."""

    __tablename__ = "secret_repositories"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_secret_repositories_org_name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    branch: Mapped[str | None] = mapped_column(String(200), default=None)
    #: `archive` (HTTP download of a zip / tar.gz) or `git` (read-only shallow clone).
    mode: Mapped[str] = mapped_column(String(10), default="archive", nullable=False)
    #: Read-only access token, sealed by security.secrets. Write-only in the API.
    token_enc: Mapped[str | None] = mapped_column(Text, default=None)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), default=None)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    max_bytes: Mapped[int] = mapped_column(BigInteger, default=100 * 1024 * 1024, nullable=False)
    last_scan_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_status: Mapped[str] = mapped_column(String(20), default="never", nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class SecretScanJob(Base, TenantMixin):
    """One scan (upload, repository, report import, sync). Counts only, never content."""

    __tablename__ = "secret_scan_jobs"
    __table_args__ = (Index("ix_secret_scan_jobs_org_status", "organization_id", "status"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="queued", nullable=False)
    repository_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("secret_repositories.id", ondelete="CASCADE"), default=None)
    label: Mapped[str | None] = mapped_column(String(400), default=None)
    requested_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    files_scanned: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    bytes_scanned: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    hits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    secrets_new: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sightings_new: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    #: {"reason": count} - binary files, size limits, ratio, nesting...
    skipped: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, default=None)


class SecretExposureState(Base, TenantMixin):
    """Per-tenant bookkeeping (one row): the findings-sync watermark."""

    __tablename__ = "secret_exposure_state"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_secret_exposure_state_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    last_sync_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
