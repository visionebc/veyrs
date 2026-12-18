"""Intelligence+ : more sources, intel history, exploitability timelines,
the extended finding lifecycle and explainable prioritization (ADR 0013).

On by default because it improves the core. Off = the core exactly as it was:
no extra source is fetched, the risk engine asks no provider and writes no
breakdown, and no finding can ENTER an extended lifecycle state (findings
already in one keep working and can leave it).

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="intel_plus",
    name="Intelligence+",
    domain="Vulnerability Management",
    description=("GitHub Security Advisories, OSV (incl. malicious packages), Exploit-DB, "
                 "Metasploit, VulnCheck KEV and vendor advisories (Fortinet PSIRT, Microsoft "
                 "MSRC, Red Hat, CISA ICS) with per-source health and reliability; CVE "
                 "change history; exploitability timelines per CVE and finding; the extended "
                 "finding lifecycle; explainable, provider-extensible prioritization."),
    default_enabled=True,
    routers=("veyrs.features.intel_plus.api:router",
             "veyrs.features.intel_plus.api:findings_router"),
    models=("veyrs.features.intel_plus.models",),
    global_tables=frozenset({"intel_advisories", "intel_exploit_refs", "intel_cve_history"}),
    jobs=(
        JobSpec("intel_plus.recompute", "veyrs.features.intel_plus.jobs:recompute", 900,
                "Record KEV inclusions in the CVE history, then re-score open findings "
                "whose CVE gained intelligence since the last run."),
        JobSpec("intel_plus.requested", "veyrs.features.intel_plus.jobs:requested", 60,
                "Run the intelligence sources an administrator asked to sync now."),
    ),
    hooks=("veyrs.features.intel_plus.hooks",),
    console=("intel_plus.js", "intel_plus.css"),
    resource_note=("No download of the nine extra intelligence sources from the hourly tick "
                   "(OSV archives are the largest); scoring stops asking factor providers and "
                   "returns to the classic explanation at the next re-score; the extended "
                   "lifecycle states cannot be entered. Stored intelligence is kept."),
)
