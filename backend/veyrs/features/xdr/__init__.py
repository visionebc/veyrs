"""XDR: cross-domain detection and correlation on top of the events platform.

Pull connectors for Microsoft Defender XDR, CrowdStrike Falcon and the Wazuh
indexer feed vendor alerts into the event store; a post-store hook keeps the
notable events of every source as signals; a correlator builds detections
(suspicious process, lateral movement, privilege escalation, suspicious
authentication, abnormal connections, endpoint compromise, cloud anomalies)
and identity -> endpoint -> network -> cloud chains by entity, with the
related vulnerabilities of the hosts involved; alerts go through the
detection module's `raise_alert`.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
import importlib.util

from ...modules import JobSpec, ModuleSpec

# `detection` is a dependency once that module exists on the installation
# (it does after the wave-2 merge). Declaring an unknown key would stop the
# registry from loading, so the dependency is added only when the package is
# present -- find_spec locates it without importing it.
_DEPENDS = ("events", "detection") if importlib.util.find_spec(
    "veyrs.features.detection") is not None else ("events",)

MODULE = ModuleSpec(
    key="xdr",
    name="XDR",
    domain="Security Operations",
    description=("Cross-domain correlation: Defender XDR, CrowdStrike Falcon and Wazuh pull "
                 "connectors, endpoint/identity/network/cloud signals, attack chains by entity, "
                 "unified timelines and detections raised as alerts."),
    depends=_DEPENDS,
    default_enabled=False,
    routers=("veyrs.features.xdr.api:router",),
    models=("veyrs.features.xdr.models",),
    global_tables=frozenset(),
    hooks=("veyrs.features.xdr.hooks",),
    jobs=(
        JobSpec("xdr.pull", "veyrs.features.xdr.jobs:pull_connectors", 60,
                "Pull vendor alerts from the connectors whose poll interval elapsed."),
        JobSpec("xdr.correlate", "veyrs.features.xdr.jobs:correlate_all", 300,
                "Detections and cross-domain chains over the signals of the correlation window."),
        JobSpec("xdr.retention", "veyrs.features.xdr.jobs:retention", 86400,
                "Delete XDR signals older than 14 days."),
    ),
    console=("xdr.js", "xdr.css"),
    resource_note=("No vendor API calls, no signal extraction in the ingest worker, no "
                   "correlation job. Stored chains and detections stay readable when switched "
                   "back on."),
)
