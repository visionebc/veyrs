"""Remediation intelligence: what fixes a vulnerability, how, how long, and how to prove it.

Affected/fixed versions from NVD configurations and advisories (via the
existing fix plan), vendor advisories, KEV required actions, mitigation,
workaround, dependencies, effort, downtime, restart and rollback, verification
procedures, a curated tenant knowledge layer, and DRAFT procedures/scripts for
Windows, Linux (apt/dnf/zypper), ESXi, Proxmox, FortiOS, Kubernetes, Docker,
PostgreSQL, MySQL and web-application package managers -- approved by a second
person before they download as approved. VEYRS never executes them.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import ModuleSpec

MODULE = ModuleSpec(
    key="remediation_plus",
    name="Remediation intelligence",
    domain="Remediation Intelligence",
    description=("Per-vulnerability fix intelligence with source attribution and tenant overrides, and "
                 "template-generated remediation procedures and scripts for 14 platforms with a "
                 "four-eyes approval; optional local-AI wording polish that may never add a command."),
    default_enabled=False,
    routers=("veyrs.features.remediation_plus.api:router",),
    models=("veyrs.features.remediation_plus.models",),
    global_tables=frozenset(),
    console=("remediation_plus.js", "remediation_plus.css"),
    resource_note=("No background work at all: switching it off only removes its API and pages. "
                   "Guidance and scripts stay in the database."),
)
