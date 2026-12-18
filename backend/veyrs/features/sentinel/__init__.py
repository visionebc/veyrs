"""Sentinel: WAF correlation, deterministic scoring and a separated responder.

Ported from SATOM Sentinel (ADR 0014). Fast path every 3 minutes: WAF events
and HTTP outcomes from the events platform, host / VM / hypervisor / backend
metrics from the tenant's metrics endpoint, CVE context from VEYRS findings ->
incidents with evidence -> proposals from a closed catalog gated by 13
controls. A separate process (``veyrs-responder``, its own system user and
the only holder of device write credentials) re-checks the 13 controls,
verifies the FortiWeb configuration, applies, re-reads, judges and rolls back.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="sentinel",
    name="Sentinel",
    domain="Security Operations",
    description=("Correlates WAF attacks with HTTP outcomes, host / VM / hypervisor / backend "
                 "metrics and CVE context into scored incidents, and proposes responses from a "
                 "closed catalog gated by 13 controls; a separate responder executes on FortiWeb "
                 "and publishes a read-only FortiGate block list."),
    depends=("events",),
    default_enabled=False,
    routers=("veyrs.features.sentinel.api:router",),
    models=("veyrs.features.sentinel.models",),
    global_tables=frozenset({"sentinel_responder_status"}),
    jobs=(
        JobSpec("sentinel_sweep", "veyrs.features.sentinel.jobs:sweep", 180,
                "Read new WAF events, correlate, baseline, score, update incidents, propose."),
        JobSpec("sentinel_baseline", "veyrs.features.sentinel.jobs:baselines", 86400,
                "Recompute median/MAD hour-of-week baselines from the metrics endpoint and the "
                "event store (maintenance windows excluded)."),
        JobSpec("sentinel_peer", "veyrs.features.sentinel.jobs:peer_sync", 120,
                "Read the SATOM peer's coordination state; while armed, request delegation and "
                "read it back."),
        JobSpec("sentinel_retention", "veyrs.features.sentinel.jobs:retention", 86400,
                "Delete closed incidents and coordination records past the retention."),
    ),
    units=("veyrs-responder.timer",),
    console=("sentinel.js", "sentinel.css"),
    hooks=("veyrs.features.sentinel.hooks",),
    resource_note=("Stops the 3-minute sweep (VQL reads + metrics queries per open incident), the "
                   "nightly baseline recompute, the peer sync and the responder timer; no device "
                   "is contacted. Incidents and history stay on disk."),
)
