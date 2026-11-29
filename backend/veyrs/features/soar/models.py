"""SOAR tables. Every one is a tenant table (TenantMixin, RLS forced by init-db).

* `soar_playbooks`          one row per playbook: the editable DRAFT, the switch,
                            the published version pointer, schedule bookkeeping.
* `soar_playbook_versions`  published definitions. Immutable: no API updates
                            them and a trigger (schema step) refuses UPDATE.
                            `digest` is re-checked before every run.
* `soar_runs`               durable executions (state machine, cursor, context).
* `soar_step_runs`          one row per step attempt (and per loop item).
* `soar_approvals`          human-in-the-loop gates.
* `soar_compensations`      how to undo an internal change a run made.
* `soar_evidence`           context snapshots collected into a case.
* `soar_webhooks`           signed inbound triggers (secret sealed at rest).
* `soar_webhook_deliveries` signature digests seen, to refuse a replay.
* `soar_settings`           per tenant: kill switch, limits, allow-lists.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk

RUN_STATES = ("queued", "running", "waiting", "waiting_approval", "succeeded", "failed",
              "cancelled", "killed")
ACTIVE_RUN_STATES = ("queued", "running", "waiting", "waiting_approval")
FINAL_RUN_STATES = ("succeeded", "failed", "cancelled", "killed")


class SoarPlaybook(Base, TenantMixin, TimestampMixin):
    __tablename__ = "soar_playbooks"
    __table_args__ = (UniqueConstraint("organization_id", "slug", name="uq_soar_playbooks_org_slug"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    #: The definition being edited. Never executed: only published versions run.
    draft: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    draft_updated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    draft_updated_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    current_version_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    current_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    tags: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Starter playbook this row was seeded from (None = written by the tenant).
    starter: Mapped[str | None] = mapped_column(String(80), default=None)
    #: {"<trigger index>": "<iso of the last scheduled fire>"}
    schedule_state: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    run_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_run_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class SoarPlaybookVersion(Base, TenantMixin):
    __tablename__ = "soar_playbook_versions"
    __table_args__ = (
        UniqueConstraint("playbook_id", "version", name="uq_soar_playbook_versions_pb_version"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    playbook_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("soar_playbooks.id", ondelete="CASCADE"), nullable=False,
        index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    definition: Mapped[dict] = mapped_column(JSONB, nullable=False)
    #: sha256 of the canonical JSON; re-checked before a run starts.
    digest: Mapped[str] = mapped_column(String(64), nullable=False)
    #: {step_id: class} as computed at publish (shown in the editor and the run view).
    step_classes: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, default=None)
    published_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    published_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class SoarRun(Base, TenantMixin):
    __tablename__ = "soar_runs"
    __table_args__ = (
        UniqueConstraint("organization_id", "idempotency_key", name="uq_soar_runs_org_idem"),
        Index("ix_soar_runs_org_state_resume", "organization_id", "state", "resume_at"),
        Index("ix_soar_runs_playbook_created", "playbook_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    playbook_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("soar_playbooks.id", ondelete="CASCADE"), nullable=False)
    version_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("soar_playbook_versions.id", ondelete="CASCADE"),
        nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    trigger_event: Mapped[str] = mapped_column(String(60), nullable=False)
    trigger_payload: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    inputs: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    state: Mapped[str] = mapped_column(String(20), default="queued", nullable=False)
    #: The step to execute next (None = finished).
    cursor: Mapped[str | None] = mapped_column(String(80), default=None)
    #: {"steps": {id: output}, "vars": {...}, "approved_by": [...], "path": [...]}
    context: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    outputs: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    idempotency_key: Mapped[str] = mapped_column(String(64), nullable=False)
    resume_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    claimed_by: Mapped[str | None] = mapped_column(String(120), default=None)
    claimed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    steps_executed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    compensated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    initiated_by_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    initiated_by_label: Mapped[str] = mapped_column(String(200), default="trigger", nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class SoarStepRun(Base, TenantMixin):
    __tablename__ = "soar_step_runs"
    __table_args__ = (
        UniqueConstraint("run_id", "step_id", "iteration", "attempt",
                         name="uq_soar_step_runs_run_step_iter_attempt"),
        Index("ix_soar_step_runs_run", "run_id", "started_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("soar_runs.id", ondelete="CASCADE"), nullable=False)
    step_id: Mapped[str] = mapped_column(String(80), nullable=False)
    step_type: Mapped[str] = mapped_column(String(40), nullable=False)
    step_class: Mapped[str] = mapped_column(String(30), nullable=False)
    #: -1 for the step itself; 0..n for loop items.
    iteration: Mapped[int] = mapped_column(Integer, default=-1, nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    #: running | succeeded | failed | retrying | waiting | skipped | refused
    status: Mapped[str] = mapped_column(String(20), default="running", nullable=False)
    input: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    output: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    next_step: Mapped[str | None] = mapped_column(String(80), default=None)
    resume_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    started_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class SoarApproval(Base, TenantMixin):
    __tablename__ = "soar_approvals"
    __table_args__ = (
        UniqueConstraint("run_id", "step_id", name="uq_soar_approvals_run_step"),
        Index("ix_soar_approvals_org_state_due", "organization_id", "state", "due_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("soar_runs.id", ondelete="CASCADE"), nullable=False)
    playbook_id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), nullable=False)
    step_id: Mapped[str] = mapped_column(String(80), nullable=False)
    #: pending | approved | rejected | timed_out | cancelled
    state: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    approver_role: Mapped[str] = mapped_column(String(80), nullable=False)
    escalate_to_role: Mapped[str | None] = mapped_column(String(80), default=None)
    escalation_minutes: Mapped[int | None] = mapped_column(Integer, default=None)
    prompt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    summary: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    requested_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)
    due_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    escalated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    decided_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    decided_by_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), default=None)
    decided_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    comment: Mapped[str | None] = mapped_column(Text, default=None)


class SoarCompensation(Base, TenantMixin):
    __tablename__ = "soar_compensations"
    __table_args__ = (Index("ix_soar_compensations_run", "run_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("soar_runs.id", ondelete="CASCADE"), nullable=False)
    step_id: Mapped[str] = mapped_column(String(80), nullable=False)
    #: field_set | tags_added | labels_added | ticket_created
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    target_type: Mapped[str] = mapped_column(String(30), nullable=False)
    target_id: Mapped[str] = mapped_column(String(80), nullable=False)
    field: Mapped[str | None] = mapped_column(String(60), default=None)
    before: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    after: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: pending | reverted | failed | skipped
    state: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, default=None)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)
    reverted_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class SoarEvidence(Base, TenantMixin):
    __tablename__ = "soar_evidence"
    __table_args__ = (Index("ix_soar_evidence_run", "run_id"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("soar_runs.id", ondelete="CASCADE"), nullable=False)
    step_id: Mapped[str] = mapped_column(String(80), nullable=False)
    case_id: Mapped[str | None] = mapped_column(String(80), default=None)
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    snapshot: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    digest: Mapped[str] = mapped_column(String(64), nullable=False)
    collected_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class SoarWebhook(Base, TenantMixin, TimestampMixin):
    __tablename__ = "soar_webhooks"
    __table_args__ = (UniqueConstraint("organization_id", "slug", name="uq_soar_webhooks_org_slug"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    secret_enc: Mapped[str | None] = mapped_column(Text, default=None)
    last_received_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    received_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class SoarWebhookDelivery(Base, TenantMixin):
    __tablename__ = "soar_webhook_deliveries"
    __table_args__ = (
        UniqueConstraint("organization_id", "signature_digest", name="uq_soar_webhook_deliveries_sig"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    webhook_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("soar_webhooks.id", ondelete="CASCADE"), nullable=False)
    signature_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    received_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)


class SoarSettings(Base, TenantMixin, TimestampMixin):
    __tablename__ = "soar_settings"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_soar_settings_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    #: Stops every run of this tenant at the next step boundary and refuses new ones.
    kill_switch: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kill_reason: Mapped[str | None] = mapped_column(Text, default=None)
    killed_by_label: Mapped[str | None] = mapped_column(String(200), default=None)
    killed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    max_concurrent_runs: Mapped[int] = mapped_column(Integer, default=10, nullable=False)
    max_runs_per_hour: Mapped[int] = mapped_column(Integer, default=500, nullable=False)
    #: Read-only integration operations a playbook may call (subset of steps.READ_OPERATIONS).
    allowed_integration_ops: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: When true, "authorized-automated" steps also need an approval gate.
    approval_for_automated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=180, nullable=False)
    suppressed_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
