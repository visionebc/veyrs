"""Threat intelligence platform: indicators, STIX objects, feeds, sightings.

A STIX 2.1-aligned store of indicators and the objects around them (threat
actors, campaigns, malware, intrusion sets, ATT&CK attack patterns,
infrastructure, reports) with their relationships and sightings; STIX bundle
import/export, a TAXII 2.1 client, a MISP connector and CSV / plain-list
feeds; the events indicator matcher, the VQL ``indicators`` lookup and the
``active_exploitation_tip`` finding-priority factor.

The threat NEWS feed (``threat_sources`` / ``threat_articles``, RSS and
advisories scored against the inventory) stays in the core: a TIP report may
point at one of those articles, it does not copy it.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="tip",
    name="Threat intelligence platform",
    domain="Threat Intelligence",
    description=("Indicators of compromise and STIX 2.1 objects (actors, campaigns, malware, "
                 "intrusion sets, ATT&CK techniques, infrastructure, reports) with "
                 "relationships and sightings; STIX import/export, TAXII 2.1, MISP and CSV "
                 "feeds; indicator matching on ingested events."),
    default_enabled=False,
    routers=("veyrs.features.tip.api:router",),
    models=("veyrs.features.tip.models",),
    global_tables=frozenset(),
    hooks=("veyrs.features.tip.hooks",),
    jobs=(
        JobSpec("tip.feeds", "veyrs.features.tip.jobs:sync_feeds", 300,
                "Synchronise every enabled feed that is due (TAXII, MISP, CSV, STIX URL), "
                "with retries and back-off."),
        JobSpec("tip.lifecycle", "veyrs.features.tip.jobs:lifecycle", 3600,
                "Expire indicators past valid_until and decay confidence by age "
                "(half-life per indicator type)."),
    ),
    console=("tip.js", "tip.css"),
    resource_note=("No feed polling (outbound HTTP to TAXII/MISP/CSV servers stops), no "
                   "per-batch indicator matching in the ingest worker (the in-memory index "
                   "is never built), the two jobs stop. Stored intelligence stays."),
)
