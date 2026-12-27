"""Security events: the event platform the SOC modules build on.

Normalized (ECS-aligned) event storage, ingestion (HTTP, syslog, Redis
Streams worker), parsers, enrichment, the VQL query language, risk-based
alerting (risk observations and the decaying entity risk) and source health.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="events",
    name="Security events",
    domain="Security Operations",
    description=("Normalized security-event storage and search (VQL), HTTP and syslog "
                 "ingestion with parsers for CEF, syslog, Fortinet, Suricata, Zeek, Wazuh "
                 "and Windows, enrichment, risk-based alerting and source health."),
    default_enabled=False,
    routers=("veyrs.features.events.api:router",),
    models=("veyrs.features.events.models",),
    global_tables=frozenset(),
    schema_steps=("veyrs.features.events.schema:STEPS",),
    jobs=(
        JobSpec("events.partitions", "veyrs.features.events.jobs:partition_maintenance", 3600,
                "Create the security_events day partitions for the next 7 days; drop "
                "partitions past the installation retention."),
        JobSpec("events.retention", "veyrs.features.events.jobs:retention", 3600,
                "Delete events of tenants whose retention is shorter than the installation's; "
                "prune source statistics."),
        JobSpec("events.rba_decay", "veyrs.features.events.jobs:rba_decay", 900,
                "Recompute the decaying entity risk and fire threshold callbacks."),
        JobSpec("events.source_health", "veyrs.features.events.jobs:source_health", 300,
                "Fold receiver/worker counters into source health; flag silent sources."),
    ),
    units=("veyrs-ingest-syslog.service", "veyrs-ingest-worker.service"),
    console=("events.js", "events.css"),
    resource_note=("Stops the syslog receiver (one asyncio process, ~60 MB) and the ingest "
                   "worker (~80 MB plus one PostgreSQL connection); no Redis stream traffic; "
                   "the four jobs stop. Stored events stay on disk until switched back on "
                   "(partitions are no longer created or dropped while off)."),
)
