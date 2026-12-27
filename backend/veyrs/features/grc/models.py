"""Tables of the GRC module. All tenant-owned (RLS through TenantMixin).

The module EXTENDS the built-in compliance section instead of forking it:
frameworks, controls, implementations and evidence stay in the compliance
tables (`compliance_frameworks`, `compliance_controls`,
`control_implementations`, `compliance_evidence`, `control_risk_links`,
`compliance_assessments`). What is new lives here:

* policies and their immutable, approvable versions;
* per-control assessment results (append-only history), assessment scope and
  frozen assessment snapshots;
* risk treatment plans against the risk register;
* control exceptions bound to the existing risk-acceptance workflow;
* generated audit-preparation packages (stored, so the bundle given to an
  auditor can be produced again byte for byte).
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    Date, DateTime, ForeignKey, Index, Integer, LargeBinary, String, Text, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

POLICY_STATUSES = ("draft", "in_review", "approved", "retired")
RESULT_STATUSES = ("implemented", "partial", "not_implemented", "not_applicable")
TREATMENT_STRATEGIES = ("mitigate", "transfer", "avoid", "accept")
TREATMENT_STATUSES = ("planned", "in_progress", "done", "cancelled")
EXCEPTION_STATUSES = ("requested", "active", "rejected", "expired", "revoked")


def _uuid_fk(target: str, ondelete: str = "CASCADE", nullable: bool = False):  # noqa: ANN202
    return mapped_column(PgUUID(as_uuid=True), ForeignKey(target, ondelete=ondelete),
                         nullable=nullable, default=None)


class GrcPolicy(Base, TenantMixin, TimestampMixin):
    """A governed document: owner, review cycle, approval, mapped controls."""

    __tablename__ = "grc_policies"
    __table_args__ = (
        UniqueConstraint("organization_id", "code"),
        Index("ix_grc_policies_org_review", "organization_id", "next_review_on"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    code: Mapped[str] = mapped_column(String(40), nullable=False)          # POL-0001
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    category: Mapped[str | None] = mapped_column(String(80), default=None)
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    owner_id: Mapped[uuid.UUID | None] = _uuid_fk("users.id", "SET NULL", True)
    owner_label: Mapped[str | None] = mapped_column(String(200), default=None)
    review_period_days: Mapped[int] = mapped_column(Integer, default=365, nullable=False)
    #: The approved version people must follow (NULL until one is approved).
    current_version: Mapped[int | None] = mapped_column(Integer, default=None)
    approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    approved_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    next_review_on: Mapped[dt.date | None] = mapped_column(Date, default=None)
    #: ["iso-27001:A.5.1", "nist-csf:GV.PO-01"] -- the controls this policy evidences.
    control_refs: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    tags: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)


class GrcPolicyVersion(Base, TenantMixin, TimestampMixin):
    """One immutable text of a policy. Approval is recorded on the version."""

    __tablename__ = "grc_policy_versions"
    __table_args__ = (UniqueConstraint("organization_id", "policy_id", "version"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    policy_id: Mapped[uuid.UUID] = _uuid_fk("grc_policies.id")
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    change_note: Mapped[str | None] = mapped_column(Text, default=None)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    approved_by_id: Mapped[uuid.UUID | None] = _uuid_fk("users.id", "SET NULL", True)
    approved_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class GrcAssessmentScope(Base, TenantMixin, TimestampMixin):
    """What an assessment covers: asset tags/ids, teams, environments, notes."""

    __tablename__ = "grc_assessment_scopes"
    __table_args__ = (UniqueConstraint("organization_id", "assessment_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    assessment_id: Mapped[uuid.UUID] = _uuid_fk("compliance_assessments.id")
    scope: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)


class GrcControlResult(Base, TenantMixin):
    """An assessor's verdict on one control in one assessment. Append-only.

    The current result is the newest row per (assessment, control); every
    earlier row is the history. Nothing is updated in place.
    """

    __tablename__ = "grc_control_results"
    __table_args__ = (
        Index("ix_grc_results_assessment_control", "organization_id", "assessment_id",
              "control_id", "assessed_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    assessment_id: Mapped[uuid.UUID] = _uuid_fk("compliance_assessments.id")
    control_id: Mapped[uuid.UUID] = _uuid_fk("compliance_controls.id")
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    justification: Mapped[str | None] = mapped_column(Text, default=None)
    assessor_id: Mapped[uuid.UUID | None] = _uuid_fk("users.id", "SET NULL", True)
    assessor_label: Mapped[str] = mapped_column(String(200), nullable=False)
    evidence_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    finding_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    assessed_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: dt.datetime.now(dt.timezone.utc))


class GrcAssessmentSnapshot(Base, TenantMixin):
    """A frozen copy of an assessment's results at a moment (hashed)."""

    __tablename__ = "grc_assessment_snapshots"
    __table_args__ = (Index("ix_grc_snapshots_assessment", "organization_id", "assessment_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    assessment_id: Mapped[uuid.UUID] = _uuid_fk("compliance_assessments.id")
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    taken_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: dt.datetime.now(dt.timezone.utc))
    taken_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    data: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class GrcTreatmentPlan(Base, TenantMixin, TimestampMixin):
    """How a register risk is being treated, with which controls, by when."""

    __tablename__ = "grc_treatment_plans"
    __table_args__ = (Index("ix_grc_treatment_org_risk", "organization_id", "risk_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    risk_id: Mapped[uuid.UUID] = _uuid_fk("risk_register.id")
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    strategy: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="planned", nullable=False)
    owner_id: Mapped[uuid.UUID | None] = _uuid_fk("users.id", "SET NULL", True)
    owner_label: Mapped[str | None] = mapped_column(String(200), default=None)
    due_on: Mapped[dt.date | None] = mapped_column(Date, default=None)
    #: compliance_controls ids the plan implements or relies on.
    control_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: [{"title": str, "done": bool, "due_on": "YYYY-MM-DD"|None}]
    actions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    target_residual_score: Mapped[int | None] = mapped_column(Integer, default=None)
    notes: Mapped[str | None] = mapped_column(Text, default=None)
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class GrcException(Base, TenantMixin, TimestampMixin):
    """A control that will knowingly not be met, bound to a risk acceptance.

    The exception is only ever `active` while its risk acceptance
    (`risk_acceptances`, the existing approval workflow) is active and neither
    has expired: approval authority stays where it already is.
    """

    __tablename__ = "grc_exceptions"
    __table_args__ = (Index("ix_grc_exceptions_org_status", "organization_id", "status"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    control_id: Mapped[uuid.UUID] = _uuid_fk("compliance_controls.id")
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    compensating_controls: Mapped[str | None] = mapped_column(Text, default=None)
    risk_acceptance_id: Mapped[uuid.UUID | None] = _uuid_fk("risk_acceptances.id", "SET NULL", True)
    risk_id: Mapped[uuid.UUID | None] = _uuid_fk("risk_register.id", "SET NULL", True)
    finding_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="requested", nullable=False)
    requested_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    decided_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    decided_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    decision_note: Mapped[str | None] = mapped_column(Text, default=None)
    expires_on: Mapped[dt.date | None] = mapped_column(Date, default=None)


class GrcAuditPackage(Base, TenantMixin):
    """A generated audit-preparation bundle (ZIP), kept for re-download."""

    __tablename__ = "grc_audit_packages"
    __table_args__ = (Index("ix_grc_packages_org_created", "organization_id", "created_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    framework_id: Mapped[uuid.UUID] = _uuid_fk("compliance_frameworks.id")
    assessment_id: Mapped[uuid.UUID | None] = _uuid_fk("compliance_assessments.id", "SET NULL", True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: dt.datetime.now(dt.timezone.utc))
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    manifest: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
