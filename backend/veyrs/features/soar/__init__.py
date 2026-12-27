"""SOAR: security orchestration with versioned playbooks (XSOAR-inspired, written for VEYRS).

Playbooks are versioned JSON DAGs (draft editing, immutable published
versions, diff), triggered by alerts, cases, Sentinel incidents, KEV findings,
schedules, signed webhooks or a person, executed durably by a worker with
retries, compensation, idempotency, concurrency limits and a per-tenant kill
switch. Every step type declares its class; nothing but
`propose_sentinel_action` can lead to an infrastructure change, and that only
through the Sentinel contract.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="soar",
    name="Security orchestration (SOAR)",
    domain="Security Operations",
    description=("Versioned playbooks (visual editor) triggered by alerts, cases, Sentinel incidents, "
                 "KEV findings, schedules, signed webhooks or by hand: enrichment, VQL, tickets, cases, "
                 "notifications, evidence, human approvals, and Sentinel proposals as the only route "
                 "to an infrastructure change."),
    default_enabled=False,
    routers=("veyrs.features.soar.api:router",),
    models=("veyrs.features.soar.models",),
    global_tables=frozenset(),
    schema_steps=("veyrs.features.soar.schema:STEPS",),
    hooks=("veyrs.features.soar.hooks",),
    jobs=(
        JobSpec("soar.executor", "veyrs.features.soar.jobs:executor", 60,
                "Safety net for the worker unit: advance due playbook runs of every tenant."),
        JobSpec("soar.housekeeping", "veyrs.features.soar.jobs:housekeeping", 60,
                "Scheduled triggers, approval escalation and timeouts, retention of finished runs."),
    ),
    units=("veyrs-soar-worker.service",),
    console=("soar.js", "soar.css"),
    resource_note=("Stops the playbook worker (one process, ~70 MB, polling every 15 s) and both jobs; "
                   "no run is started or advanced and trigger() returns nothing. Playbooks, versions "
                   "and run history stay in the database."),
)
