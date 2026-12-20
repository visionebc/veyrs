"""Attack paths: a per-tenant attack graph and the analyses built on it.

Nodes: the internet, network zones, assets (servers, applications, databases,
cloud resources...), identities. Edges carry a type, evidence references and
a confidence state (confirmed / observed / inferred / unknown). Analyses:
entry points, crown jewels, k most likely paths, lateral movement, privilege
escalation chains, single points of compromise, weak segmentation, excessive
permissions, business-impact prioritization. Every path is a POTENTIAL path:
never presented as an observed compromise.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="attack_paths",
    name="Attack paths",
    domain="Exposure Management",
    description=("Attack graph built from assets, relationships, network zones and allowed "
                 "flows, exposed services, exploitable vulnerabilities and privileged "
                 "identities; most likely paths to crown jewels, chokepoints, weak "
                 "segmentation and excessive permissions."),
    default_enabled=False,
    routers=("veyrs.features.attack_paths.api:router",),
    models=("veyrs.features.attack_paths.models",),
    global_tables=frozenset(),
    hooks=("veyrs.features.attack_paths.hooks",),
    jobs=(
        JobSpec("attack_paths.recompute", "veyrs.features.attack_paths.jobs:recompute", 3600,
                "Rebuild every tenant's attack graph and path analyses."),
    ),
    console=("attack_paths.js", "attack_paths.css"),
    resource_note=("The hourly graph rebuild stops (CPU-bound, seconds per thousand assets) "
                   "and the attack_path priority factor is no longer applied. The last "
                   "snapshot stays in the database."),
)
