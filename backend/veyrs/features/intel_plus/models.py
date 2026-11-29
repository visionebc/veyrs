"""Global intelligence collected by the intel_plus sources.

Installation-wide (no ``organization_id``, listed in the module's
``global_tables``) for the same reason as ``cve`` / ``kev_entries``: an
advisory or a public exploit is the same fact for every tenant. Tenant
judgement stays on findings.

Only REFERENCES are stored: no exploit code, no module source, no advisory
body beyond a title and the identifiers needed to correlate.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    Boolean, Date, DateTime, Float, Index, String, Text, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, uuid_pk


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class IntelAdvisory(Base):
    """A security advisory: GHSA, OSV record, vendor bulletin (one row per source id)."""

    __tablename__ = "intel_advisories"
    __table_args__ = (
        UniqueConstraint("source", "advisory_id"),
        Index("ix_intel_advisories_cves", "cve_ids", postgresql_using="gin"),
        # osv_lookup: `packages @> [{"ecosystem": .., "key": ..}]` per SBOM component.
        Index("ix_intel_advisories_packages", "packages", postgresql_using="gin",
              postgresql_ops={"packages": "jsonb_path_ops"}),
        Index("ix_intel_advisories_source_updated", "source", "updated_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    source: Mapped[str] = mapped_column(String(30), nullable=False)
    advisory_id: Mapped[str] = mapped_column(String(160), nullable=False)
    #: advisory | malicious (OSV MAL-*, GHSA type=malware)
    kind: Mapped[str] = mapped_column(String(20), default="advisory", nullable=False)
    title: Mapped[str | None] = mapped_column(String(500), default=None)
    severity: Mapped[str | None] = mapped_column(String(20), default=None)
    url: Mapped[str | None] = mapped_column(Text, default=None)
    published_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    updated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    withdrawn_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    cve_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    aliases: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: [{"ecosystem","name","vulnerable_range","fixed":[...]}]
    packages: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    patch_available: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    patched_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: the vendor states exploitation (MSRC "Exploited: Yes")
    exploited: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    cvss_vector: Mapped[str | None] = mapped_column(String(400), default=None)
    cvss_score: Mapped[float | None] = mapped_column(Float, default=None)
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    first_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                       nullable=False)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                      nullable=False)


class IntelExploitRef(Base):
    """A public exploit, a framework module, or a report of exploitation, for one CVE."""

    __tablename__ = "intel_exploit_refs"
    __table_args__ = (
        UniqueConstraint("source", "ref_id", "cve_id"),
        Index("ix_intel_exploit_refs_cve", "cve_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    source: Mapped[str] = mapped_column(String(30), nullable=False)
    ref_id: Mapped[str] = mapped_column(String(200), nullable=False)
    #: NOT a foreign key: an exploit may name a CVE NVD has not published yet.
    cve_id: Mapped[str] = mapped_column(String(30), nullable=False)
    #: exploit (Exploit-DB) | module (Metasploit) | exploitation (VulnCheck KEV, MSRC)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str | None] = mapped_column(String(500), default=None)
    url: Mapped[str | None] = mapped_column(Text, default=None)
    published_on: Mapped[dt.date | None] = mapped_column(Date, default=None)
    verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    rank: Mapped[str | None] = mapped_column(String(20), default=None)
    platform: Mapped[str | None] = mapped_column(String(80), default=None)
    exploit_type: Mapped[str | None] = mapped_column(String(40), default=None)
    details: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    first_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                       nullable=False)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                      nullable=False)


class IntelCveHistory(Base):
    """What changed about a CVE, when it happened, and when VEYRS learned it.

    Append-only and idempotent: `dedupe_key` = sha256 of (cve, kind, source,
    ref), so re-running a source never writes the same change twice. EPSS
    evolution is NOT copied here: `epss_history` already holds it and the API
    merges it in.
    """

    __tablename__ = "intel_cve_history"
    __table_args__ = (
        Index("ix_intel_cve_history_cve", "cve_id", "occurred_at"),
        Index("ix_intel_cve_history_recorded", "recorded_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    cve_id: Mapped[str] = mapped_column(String(30), nullable=False)
    #: cvss_changed | kev_added | exploit_published | exploitation_reported |
    #: advisory_published | patch_available | malicious_package
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    source: Mapped[str] = mapped_column(String(30), nullable=False)
    occurred_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    recorded_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                     nullable=False)
    old_value: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    new_value: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    ref: Mapped[str | None] = mapped_column(String(300), default=None)
    url: Mapped[str | None] = mapped_column(Text, default=None)
    dedupe_key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
