"""Business service intelligence (ITSI-inspired).

Business services (the existing `business_services` register) composed of
assets with roles, dependencies between services, KPIs from Prometheus /
VictoriaMetrics queries and from security-event VQL queries, a weighted health
score with history and availability, related incidents and security exposure,
and correlation that tells "security impact" (attack signals AND anomaly)
from "infrastructure failure" (anomaly without attack signals) with evidence.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="bizservices",
    name="Business services",
    domain="Service Intelligence",
    description=("Business services built from assets and dependencies, KPI health "
                 "(Prometheus/VictoriaMetrics and security-event queries), availability, "
                 "security exposure and incidents per service, and security-impact versus "
                 "infrastructure-failure correlation."),
    default_enabled=False,
    routers=("veyrs.features.bizservices.api:router",),
    models=("veyrs.features.bizservices.models",),
    global_tables=frozenset(),
    jobs=(
        JobSpec("bizservices.evaluate", "veyrs.features.bizservices.jobs:evaluate", 300,
                "Evaluate due KPIs and record each service's health and classification."),
        JobSpec("bizservices.retention", "veyrs.features.bizservices.jobs:retention", 86400,
                "Prune KPI samples and health history past the retention."),
    ),
    console=("bizservices.js", "bizservices.css"),
    resource_note=("No KPI queries are sent to Prometheus/VictoriaMetrics or the event "
                   "store, and health is no longer recorded; the business service register "
                   "itself (core) is unaffected."),
)
