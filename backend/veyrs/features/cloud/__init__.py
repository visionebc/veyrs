"""Cloud security: read-only posture of clouds, Kubernetes clusters and Docker hosts.

Posture comes from imported reports (Prowler, kube-bench, Trivy k8s, Checkov)
through the core unified ingest, plus native analyzers: Kubernetes RBAC and
workload settings (from an uploaded `kubectl get ... -o json` dump or a live,
GET-only collection with a read-only token) and Docker container / daemon
configuration. Cloud resources named in a Prowler inventory can be registered
as assets. Nothing here ever writes to a cloud, a cluster or a host.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="cloud",
    name="Cloud security",
    domain="Exposure Management",
    description=("Read-only cloud and container posture: Prowler, kube-bench, Trivy k8s and "
                 "Checkov imports, Kubernetes RBAC and workload analysis (uploaded dumps or "
                 "a read-only token), Docker configuration analysis and cloud asset discovery."),
    default_enabled=False,
    routers=("veyrs.features.cloud.api:router",),
    models=("veyrs.features.cloud.models",),
    global_tables=frozenset(),
    jobs=(
        JobSpec("cloud.collect", "veyrs.features.cloud.jobs:collect_due", 900,
                "Collect RBAC and workloads from clusters whose collection interval has "
                "elapsed (GET-only, read-only token) and analyse them."),
    ),
    console=("cloud.js",),
    resource_note=("No cluster API calls and no collection job; uploads and the cloud pages "
                   "disappear. Stored analyses and the findings they produced stay."),
)
