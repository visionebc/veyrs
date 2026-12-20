"""Cases: security case management.

Cases with severity, priority, status, owner/assignee, team, TLP/PAP, tags,
SLA timers and escalation; tasks; immutable analyst notes; observables with a
threat-intelligence lookup; evidence files with chain of custody;
relationships to alerts, findings, assets, tickets and the other SOC modules;
merging; the reconstructed timeline; the post-incident review; automatic
grouping of alerts into cases; vulnerability context of the involved assets.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="cases",
    name="Case management",
    domain="Security Operations",
    description=("Security cases with tasks, notes, observables, evidence, SLA and escalation, "
                 "links to alerts, findings, assets and tickets, a reconstructed timeline, "
                 "post-incident reviews and automatic alert grouping."),
    depends=("detection",),
    default_enabled=False,
    routers=("veyrs.features.cases.api:router",),
    models=("veyrs.features.cases.models",),
    global_tables=frozenset(),
    schema_steps=("veyrs.features.cases.schema:STEPS",),
    hooks=("veyrs.features.cases.hooks",),
    jobs=(
        JobSpec("cases.sla", "veyrs.features.cases.service:sla_job", 300,
                "Flag cases past their acknowledge / resolve deadline, escalate them and "
                "notify the owner and team."),
    ),
    console=("cases.js", "cases.css"),
    resource_note=("No SLA job and no automatic alert grouping; alerts keep arriving in the "
                   "detection queue; stored cases, notes and evidence stay."),
)
