"""External attack surface management (EASM).

Authorized scopes (verified domains, attested networks), discovery through the
scan agent's built-in `easm` tool (CT, DNS, ports, services, TLS, technology
fingerprints, admin interfaces, exposed databases, cloud storage hints),
inventory correlation (known / unknown / forgotten), exposure history, change
events and the internet-exposure priority factor (`exposure`).

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="easm",
    name="External attack surface",
    domain="Exposure Management",
    description=("Authorized-scope discovery of the internet-facing estate from the scan "
                 "agent: subdomains (Certificate Transparency, DNS), public addresses, "
                 "open ports and services, TLS certificates, technologies, exposed admin "
                 "interfaces and databases, cloud storage hints; correlation with the "
                 "asset register and change alerts."),
    depends=("agents",),
    default_enabled=False,
    routers=("veyrs.features.easm.api:router",),
    models=("veyrs.features.easm.models",),
    global_tables=frozenset(),
    hooks=("veyrs.features.easm.hooks",),
    jobs=(
        JobSpec("easm.schedule", "veyrs.features.easm.jobs:schedule", 300,
                "Queue discovery jobs for authorized scopes whose schedule is due; lapse "
                "expired attestations."),
        JobSpec("easm.cert_expiry", "veyrs.features.easm.jobs:cert_expiry", 3600,
                "Raise certificate expiry alerts at 30, 14 and 7 days."),
        JobSpec("easm.retention", "veyrs.features.easm.jobs:retention", 86400,
                "Prune exposure observations and change events past the retention."),
    ),
    console=("easm.js", "easm.css"),
    resource_note=("No discovery jobs are queued (the agent's easm tool stays idle), the "
                   "three jobs stop and the exposure priority factor is no longer "
                   "applied. Discovered inventory stays in the database."),
)
