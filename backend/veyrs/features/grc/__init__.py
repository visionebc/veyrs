"""Governance, Risk & Compliance: extends the built-in compliance section.

Framework library (ISO/IEC 27001/27002, NIST CSF 2.0, NIST SP 800-53 Rev. 5,
CIS v8, OWASP ASVS, PCI DSS 4.0.1, DORA, NIS2, GDPR; ATT&CK by technique ID),
cross-framework mapping, policies, automatic and manual evidence, assessments
with history and snapshots, statement of applicability, risk treatment plans,
exceptions bound to risk acceptance, audit preparation packages and
finding-to-control links.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="grc",
    name="GRC",
    domain="Governance, Risk & Compliance",
    description=("Framework library (ISO 27001/27002, NIST CSF 2.0 and SP 800-53, CIS v8, "
                 "OWASP ASVS, PCI DSS, DORA, NIS2, GDPR), cross-framework mapping, policies, "
                 "automatic evidence with coverage attestation, assessments, statement of "
                 "applicability, treatment plans, exceptions and audit packages."),
    depends=("compliance",),
    default_enabled=False,
    routers=("veyrs.features.grc.api:router",),
    models=("veyrs.features.grc.models",),
    global_tables=frozenset(),
    jobs=(
        JobSpec("grc.seed_library", "veyrs.features.grc.jobs:seed_library", 3600,
                "Install or refresh the framework library when its version changes."),
        JobSpec("grc.collect_evidence", "veyrs.features.grc.jobs:collect_evidence", 21600,
                "Measure scan coverage, KEV exposure, SLA, patch latency, MFA, access, logging, "
                "intel feeds, risk-register and policy currency; record evidence on mapped "
                "controls."),
        JobSpec("grc.lifecycle", "veyrs.features.grc.jobs:lifecycle", 3600,
                "Expire exceptions whose date or risk acceptance lapsed; prune old audit "
                "packages."),
    ),
    console=("grc.js", "grc.css"),
    resource_note=("Three jobs stop (evidence collection every 6 h is the only one that reads "
                   "much). The extended framework library stays installed; the built-in "
                   "Compliance pages keep working."),
)
