"""Threat hunting workspace.

Hunts (hypothesis, ATT&CK techniques, data sources, owner, status), linked VQL
queries, notes and findings, evidence snapshots of query results and pinned
events, a timeline, a conclusion that can open a case; quick pivots (IOC, IP,
domain, hash, user, asset) across the events store; saved queries (private
or shared), hunting templates (a starter set by ATT&CK tactic ships with the
module), query export; the ATT&CK coverage and detection-gap view.

Depends on ``events`` (every query is VQL over the event store).
Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import ModuleSpec

MODULE = ModuleSpec(
    key="hunting",
    name="Threat hunting",
    domain="Security Operations",
    description=("Hypothesis-driven hunts over the event store: VQL queries, pivots, evidence "
                 "snapshots, notes, timeline and conclusion (opens a case); saved queries, "
                 "ATT&CK hunting templates and the coverage / detection-gap view."),
    depends=("events",),
    default_enabled=False,
    routers=("veyrs.features.hunting.api:router",),
    models=("veyrs.features.hunting.models",),
    global_tables=frozenset(),
    console=("hunting.js", "hunting.css"),
    resource_note=("No jobs or workers: switching it off removes the API and the console "
                   "pages. Queries only run when an analyst runs them."),
)
