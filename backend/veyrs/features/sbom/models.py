"""Tables of the SBOM module.

Tenant tables (``TenantMixin``, RLS forced by ``init-db``): subjects, their
imported versions, the components and dependency edges of each version, the
vulnerability matches and the per-tenant settings.

Global tables (``MODULE.global_tables``): the local OSV advisory store. OSV is
public intelligence, like the CVE catalogue, so it is shared by every tenant
and holds no customer data.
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


class SbomSubject(Base, TenantMixin, TimestampMixin):
    """What an SBOM describes: an application, image or service, over time."""

    __tablename__ = "sbom_subjects"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_sbom_subjects_org_name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    #: Free-form application name (the CMDB's application, a repository...).
    application: Mapped[str | None] = mapped_column(String(300), default=None)
    #: "Deployed on": the asset findings are raised against. None = no findings.
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), default=None, index=True)
    business_service_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("business_services.id", ondelete="SET NULL"), default=None)
    latest_version_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class SbomVersion(Base, TenantMixin):
    """One imported document of a subject."""

    __tablename__ = "sbom_versions"
    __table_args__ = (
        UniqueConstraint("subject_id", "version_no", name="uq_sbom_versions_subject_no"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    subject_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("sbom_subjects.id", ondelete="CASCADE"), nullable=False, index=True)
    version_no: Mapped[int] = mapped_column(Integer, nullable=False)
    #: cyclonedx-json | cyclonedx-xml | spdx-json | spdx-tag
    format: Mapped[str] = mapped_column(String(20), nullable=False)
    spec_version: Mapped[str] = mapped_column(String(20), nullable=False)
    serial_number: Mapped[str | None] = mapped_column(String(200), default=None)
    document_name: Mapped[str | None] = mapped_column(String(300), default=None)
    document_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    filename: Mapped[str | None] = mapped_column(String(400), default=None)
    #: bom-ref / SPDXID of the described root component.
    root_ref: Mapped[str | None] = mapped_column(String(500), default=None)
    #: tools, timestamp, root component as the document states them.
    doc_metadata: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    warnings: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    component_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dependency_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    vulnerable_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    matched_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    imported_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class SbomComponent(Base, TenantMixin):
    __tablename__ = "sbom_components"
    __table_args__ = (
        UniqueConstraint("version_id", "bom_ref", name="uq_sbom_components_version_ref"),
        Index("ix_sbom_components_pkg", "organization_id", "ecosystem", "package_name"),
        Index("ix_sbom_components_purl", "organization_id", "purl"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    version_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("sbom_versions.id", ondelete="CASCADE"), nullable=False, index=True)
    bom_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    type: Mapped[str] = mapped_column(String(40), default="library", nullable=False)
    name: Mapped[str] = mapped_column(String(400), nullable=False)
    group_name: Mapped[str | None] = mapped_column(String(400), default=None)
    version: Mapped[str | None] = mapped_column(String(200), default=None)
    purl: Mapped[str | None] = mapped_column(Text, default=None)
    cpe: Mapped[str | None] = mapped_column(String(600), default=None)
    #: OSV ecosystem (npm, PyPI, Maven, Go...) derived from the purl type.
    ecosystem: Mapped[str | None] = mapped_column(String(40), default=None)
    #: The package name as OSV spells it in that ecosystem.
    package_name: Mapped[str | None] = mapped_column(String(500), default=None)
    supplier: Mapped[str | None] = mapped_column(String(300), default=None)
    scope: Mapped[str | None] = mapped_column(String(20), default=None)
    hashes: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    license_expression: Mapped[str | None] = mapped_column(Text, default=None)
    license_class: Mapped[str] = mapped_column(String(20), default="unknown", nullable=False)
    is_root: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    direct: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    #: Shortest distance from the root (1 = direct); None = unreachable.
    depth: Mapped[int | None] = mapped_column(Integer, default=None)
    #: Set by matching: {"malicious": bool, "confusion": [indicator, ...],
    #: "license_decision": allow|warn|deny}.
    flags: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class SbomDependency(Base, TenantMixin):
    __tablename__ = "sbom_dependencies"
    __table_args__ = (
        UniqueConstraint("version_id", "parent_ref", "child_ref", name="uq_sbom_dependencies_edge"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    version_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("sbom_versions.id", ondelete="CASCADE"), nullable=False, index=True)
    parent_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    child_ref: Mapped[str] = mapped_column(String(500), nullable=False)


class SbomVulnerability(Base, TenantMixin):
    """One advisory matched to one component of one version (recomputed)."""

    __tablename__ = "sbom_vulnerabilities"
    __table_args__ = (
        UniqueConstraint("component_id", "advisory_id", name="uq_sbom_vulnerabilities_comp_adv"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    version_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("sbom_versions.id", ondelete="CASCADE"), nullable=False, index=True)
    component_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("sbom_components.id", ondelete="CASCADE"), nullable=False, index=True)
    advisory_id: Mapped[str] = mapped_column(String(120), nullable=False)
    #: osv | nvd | intel
    source: Mapped[str] = mapped_column(String(20), nullable=False)
    aliases: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, default=None)
    severity: Mapped[str | None] = mapped_column(String(20), default=None)
    cvss_score: Mapped[float | None] = mapped_column(Float, default=None)
    cvss_vector: Mapped[str | None] = mapped_column(String(400), default=None)
    fixed_versions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    malicious: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    #: Dependency chains root -> ... -> component (names@versions), shortest first.
    chains: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    direct: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class SbomSettings(Base, TenantMixin, TimestampMixin):
    """Per-tenant settings (one row; absent = defaults, see service.DEFAULT_SETTINGS)."""

    __tablename__ = "sbom_settings"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_sbom_settings_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


# --------------------------------------------------------------------------
# global: the local OSV store
# --------------------------------------------------------------------------
class SbomOsvAdvisory(Base):
    """One OSV advisory (https://ossf.github.io/osv-schema/), as stored locally."""

    __tablename__ = "sbom_osv_advisories"

    id: Mapped[str] = mapped_column(String(120), primary_key=True)
    aliases: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, default=None)
    details: Mapped[str | None] = mapped_column(Text, default=None)
    severity: Mapped[str | None] = mapped_column(String(20), default=None)
    cvss_vector: Mapped[str | None] = mapped_column(String(400), default=None)
    cvss_score: Mapped[float | None] = mapped_column(Float, default=None)
    #: [{"ecosystem","name","ranges":[...],"versions":[...]}] as OSV gives it.
    affected: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    published: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    modified: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    withdrawn: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: import | online
    origin: Mapped[str] = mapped_column(String(20), default="import", nullable=False)
    fetched_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class SbomOsvPackage(Base):
    """(ecosystem, package) -> advisory: the lookup index of the OSV store."""

    __tablename__ = "sbom_osv_packages"
    __table_args__ = (
        UniqueConstraint("advisory_id", "ecosystem", "name", name="uq_sbom_osv_packages_key"),
        Index("ix_sbom_osv_packages_pkg", "ecosystem", "name"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    advisory_id: Mapped[str] = mapped_column(
        String(120), ForeignKey("sbom_osv_advisories.id", ondelete="CASCADE"), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(60), nullable=False)
    name: Mapped[str] = mapped_column(String(500), nullable=False)
