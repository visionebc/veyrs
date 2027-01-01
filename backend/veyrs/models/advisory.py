"""Vendor advisories entered by hand or pasted from an e-mail (0.63.0).

An advisory names its own affected version ranges, so VEYRS can find the
affected assets before NVD has published the CVE -- the case of a vendor
advance notice under embargo. Each CVE the advisory lists becomes (or reuses)
one tenant vulnerability; see services/advisories.py.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, TenantMixin, TimestampMixin, uuid_pk

#: Traffic Light Protocol labels (FIRST TLP 2.0). WHITE is read as CLEAR.
TLP_LABELS = ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED")
#: Labels whose content must not leave the installation: findings carrying one
#: are sent to AI only as `restricted` data, which external providers never get.
TLP_RESTRICTED = frozenset({"AMBER", "AMBER+STRICT", "RED"})


class VendorAdvisory(Base, TenantMixin, TimestampMixin):
    __tablename__ = "vendor_advisories"
    __table_args__ = (
        Index("ix_vendor_advisories_org_created", "organization_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    #: The vendor identifier, e.g. FG-IR-26-281.
    reference: Mapped[str | None] = mapped_column(String(120), default=None)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    vendor: Mapped[str | None] = mapped_column(String(200), default=None)
    product: Mapped[str | None] = mapped_column(String(300), default=None)
    cve_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    cwe_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    severity: Mapped[str | None] = mapped_column(String(20), default=None)
    #: As published -- may carry temporal metrics; the vulnerability gets the base vector.
    cvss_vector: Mapped[str | None] = mapped_column(String(400), default=None)
    cvss_version: Mapped[str | None] = mapped_column(String(5), default=None)
    cvss_base_score: Mapped[float | None] = mapped_column(Float, default=None)
    tlp: Mapped[str | None] = mapped_column(String(20), default=None)
    known_exploited: Mapped[bool | None] = mapped_column(Boolean, default=None)
    summary: Mapped[str | None] = mapped_column(Text, default=None)
    solution: Mapped[str | None] = mapped_column(Text, default=None)
    #: [{product, affected_from, affected_to, fixed_below, exact, all_versions,
    #:   fixed_in, solution}] -- see services/advisories.covers().
    affected: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: The pasted text, kept as evidence when the operator chose to keep it.
    source_text: Mapped[str | None] = mapped_column(Text, default=None)
    #: Empty until the advisory is integrated (services/advisories.py: recheck).
    vulnerability_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), default=None
    )
    created_by_label: Mapped[str | None] = mapped_column(String(255), default=None)
    last_checked_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), default=None)
    #: Counts of the last inventory check (affected / not affected / unknown version).
    last_check: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)

    @property
    def integrated(self) -> bool:
        """Its CVEs, findings and tickets are in VEYRS, not only its record."""
        return bool(self.vulnerability_ids)
