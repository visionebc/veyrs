"""Change management: CAB approval, windows, risk, backout, verification.

Change requests linked to tickets, findings and remediation scripts; standard
(pre-approved), normal and emergency changes with configurable approvers;
scheduling only inside approved change windows -- the SHARED maintenance
windows of the events package, usable while `events` is off (no dependency,
see service.py); risk and impact assessment; implementation and backout
plans; post-implementation verification by rescan, with the findings moving
to `verified` when it passes; a calendar.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="changes",
    name="Change management",
    domain="Remediation Intelligence",
    description=("Change requests with CAB approval (standard, normal, emergency), scheduling inside "
                 "approved change windows, risk and impact assessment, backout plans and "
                 "post-implementation verification that moves findings to verified."),
    depends=(),
    default_enabled=False,
    routers=("veyrs.features.changes.api:router",),
    models=("veyrs.features.changes.models",),
    global_tables=frozenset(),
    hooks=("veyrs.features.changes.hooks",),
    jobs=(
        JobSpec("changes.verification", "veyrs.features.changes.jobs:verification", 300,
                "Decide changes whose verification rescans have finished."),
    ),
    console=("changes.js", "changes.css"),
    resource_note=("One job every 5 minutes stops; no other background work. Change requests and "
                   "approvals stay in the database; windows are shared with the events module."),
)
