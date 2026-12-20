---
title: Cloud security
purpose: Describe the read-only cloud and container posture module - posture report imports, the Kubernetes RBAC and workload analyzer, the Docker configuration analyzer, live cluster collection with a read-only token, and cloud asset discovery.
scope: The optional module `cloud` (feature package backend/veyrs/features/cloud, API tag "cloud security" under /cloud, one job). Remediation is out of scope by design (see "No write path").
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/cloud/__init__.py, backend/veyrs/features/cloud/models.py, backend/veyrs/features/cloud/k8s.py, backend/veyrs/features/cloud/docker.py, backend/veyrs/features/cloud/posture.py, backend/veyrs/features/cloud/collector.py, backend/veyrs/features/cloud/service.py, backend/veyrs/features/cloud/api.py, backend/veyrs/features/cloud/jobs.py, frontend/console/modules/cloud.js, tests/test_mod_cloud_analyzers.py, tests/test_mod_cloud_api.py]
related: [functional/application-security.md, functional/engagements-scan-import.md, functional/modules.md]
---

# Cloud security

The `cloud` module (name "Cloud security", domain "Exposure Management",
**off by default**, `features/cloud/__init__.py:14-33`) gives a read-only view of the security posture of cloud
accounts, Kubernetes clusters and Docker hosts. It has four parts:

1. **Posture imports** - Prowler, kube-bench, Trivy k8s and Checkov reports.
2. **Kubernetes RBAC and workload analysis** - from an uploaded dump or a
   live, GET-only collection with a read-only token.
3. **Docker configuration analysis** - `docker inspect` output and `daemon.json`.
4. **Cloud asset discovery** - cloud resources named in a Prowler report become
   `cloud_resource` assets.

Switched off, `/cloud/*` answers 404 `module_disabled`, the `cloud.collect` job
does not run, no cluster is contacted and the console does not load
`cloud.js`. Stored analyses, posture runs and the findings they produced stay.

## Posture imports

`POST /cloud/posture/imports` (multipart `file`, optional `source`, optional
`target_asset`) runs the **core importer** (`services.importers.run_import`)
for one of `prowler`, `kube_bench`, `trivy_k8s`, `checkov`: the same parsers,
deduplication identities and scoped reconciliation as `/integrations/imports`
(see [application security](application-security.md)). `create_assets` is
always off: a finding whose asset is unknown is rejected with a reason.

| Format | Asset of a finding | Needs `target_asset` |
|---|---|---|
| Prowler (OCSF JSON, native JSON; AWS, Azure, GCP, Kubernetes) | the resource uid (or the account) | no - register the resources with discovery first |
| Trivy k8s (`trivy k8s -f json`) | the cluster (`ClusterName`) | no |
| kube-bench JSON | none in the report | yes (the cluster or node asset) |
| Checkov JSON | none in the report | yes (the repository / IaC asset) |

The module reads the same bytes a second time (`posture.summarize`) for what
the importers deliberately drop: PASS rows. Each import is recorded as a
`cloud_posture_runs` row with the link to the core `import_runs` row and a
summary - counts by status (pass/fail/warn/manual), severity of failures,
provider, account, region and service.

`GET /cloud/posture/overview` (and the `overview` page) rolls up the OPEN
findings of the posture scanners and of the two native analyzers: by scanner
and severity, Prowler findings by account/region/service, and the ten most
affected assets.

## Kubernetes RBAC and workloads

Input: the documented Kubernetes object model - `Role`, `ClusterRole`,
`RoleBinding`, `ClusterRoleBinding` (rbac.authorization.k8s.io/v1), `Pod` and
`ServiceAccount` (core/v1). Either an uploaded
`kubectl get roles,clusterroles,rolebindings,clusterrolebindings,pods -A -o json`
dump (`POST /cloud/rbac/analyze`, a `List`, a typed `*List` or a bare array;
add `serviceaccounts` to the command to honour per-account automount
settings) or a live collection (below).

The analysis is binding by binding - a role nobody is bound to grants nothing -
and ignores `system:` subjects, bindings and roles (the control plane's own).

| Rule | Severity | What |
|---|---|---|
| `k8s.cluster_admin_binding` | critical (ClusterRoleBinding) / high (RoleBinding) | `cluster-admin` granted to a non-system subject |
| `k8s.wildcard_grant` | critical cluster-wide / high namespaced | the bound role uses `*` in verbs, resources or apiGroups |
| `k8s.wildcard_role` | medium | a custom Role/ClusterRole carries wildcards (bound or not) |
| `k8s.secrets_read` | high cluster-wide / medium namespaced | get/list/watch on Secrets |
| `k8s.pod_exec` | high / medium | `pods/exec` (create or get) |
| `k8s.rbac_escalation` | high | explicit `escalate`, `bind` or `impersonate` |
| `k8s.nodes_proxy` | high | `nodes/proxy` (reaches the kubelet API) |
| `k8s.pod_privileged` | high | a privileged container |
| `k8s.pod_hostpath` | critical for `/`, `/etc`, `/root`, `/var/run`, `/run`, `/proc`, `/sys`, `/var/lib/kubelet`, `/var/lib/docker` (`CRITICAL_HOST_PATHS`, `features/cloud/k8s.py:29-30`) and `*.sock`; high otherwise | a hostPath volume |
| `k8s.pod_hostpid` / `k8s.pod_hostnetwork` / `k8s.pod_hostipc` | high / medium / medium | host namespaces shared |
| `k8s.pod_privilege_escalation` | medium | `allowPrivilegeEscalation: true` set explicitly |
| `k8s.default_sa_automount` | low | the pod runs as `default` with its token mounted (pod and service-account settings both honoured) |

Each detection names the subjects, binding, role (or workload, container,
host path) and a recommendation. Pods are folded onto their controller (a
ReplicaSet with a `pod-template-hash` becomes its Deployment; a Job of a
CronJob its CronJob), so 30 replicas are one detection with one stable
reference. `kube-system`, `kube-public` and `kube-node-lease` workloads are
skipped unless `include_system_namespaces` is set.

## Docker

`POST /cloud/docker/analyze` with `inspect` (the array `docker inspect` prints)
and/or `daemon` (`/etc/docker/daemon.json`); each file is classified by shape.

Containers: `docker.privileged` (critical), `docker.socket_mount` (critical:
docker/containerd/cri-o/podman socket), `docker.sensitive_mount` (host `/`,
`/etc`, `/root`, `/proc`, `/sys`, `/var/run`, `/run`, `/boot`, `/var/lib/docker`; high,
medium when read-only), `docker.dangerous_caps` (ALL, SYS_ADMIN, SYS_MODULE,
SYS_PTRACE, NET_ADMIN, DAC_* ... ; high; `DANGEROUS_CAPS`,
`features/cloud/docker.py:16-20`), `docker.root_user` (no USER or root;
medium), `docker.writable_rootfs` (low), `docker.ports_all_interfaces` (a
published port bound to every address; medium), `docker.host_network` /
`docker.host_pid` (high) / `docker.host_ipc` (medium),
`docker.seccomp_unconfined` / `docker.apparmor_unconfined` (high),
`docker.selinux_disabled` (medium), `docker.new_privileges` (low).

Daemon: `docker.daemon_tcp_no_tls` (a `tcp://` host without `tlsverify`;
critical), `docker.daemon_icc` (medium), `docker.daemon_insecure_registries`
(medium), `docker.daemon_no_userns`, `docker.daemon_new_privileges`,
`docker.daemon_live_restore` (low).

## Analyses and findings

Every analyzer run is a `cloud_analyses` row (kind `k8s_rbac` or
`docker_config`, origin `upload` or `live`, a summary by severity/rule/object
and the detections). **Only when the run names an asset** (`asset_id` on the
upload, or the cluster's linked asset) are the detections also filed as
findings, through the core `ingest()` with scanner `k8s_rbac` /
`docker_config`, `target_asset` = that asset's name and `unique_id` = the
detection's stable reference (dedupe `hash_code` over plugin id, unique id and
asset). No asset is ever inferred or created. Because these go through the
unified ingest, re-analysing updates the same findings, and a detection that
disappears is closed by the usual scoped reconciliation after the
engagement's absence threshold: closure is decided per asset the run covered,
so a run that names one cluster never closes findings of another (see
[engagements-scan-import](engagements-scan-import.md#4-absence-based-reconciliation)).

## Live cluster collection

A cluster record (`/cloud/clusters`, `cloud:admin`) holds the API server URL
(https only), a bearer token **sealed with `security.secrets`** (write-only:
responses report `has_token`, never the value; audit rows say "set" /
"replaced" / "cleared"), an optional cluster CA PEM, `verify_tls`, the linked
asset, a collection interval (0 = on demand) and whether system namespaces are
included.

`POST /cloud/clusters/{id}/collect` (and the `cloud.collect` job every 15
minutes, for clusters whose interval elapsed) issues **GET requests only** to
`/apis/rbac.authorization.k8s.io/v1/{clusterroles,clusterrolebindings,roles,rolebindings}`,
`/api/v1/serviceaccounts` and `/api/v1/pods`, paginated with `limit`/`continue`
(500 per page, at most 40 pages per list and 50,000 objects; `features/cloud/collector.py:28-39`). The URL passes
`net_guard.check_url` (metadata and link-local addresses are refused); TLS is
verified against the installation trust store plus the stored cluster CA. A
403 on service accounts or pods is tolerated (an RBAC-only token); any other
error marks the cluster `failed` with a message that never contains the token.
`managedFields` and the `last-applied-configuration` annotation are dropped on
receipt.

The minimal read-only ClusterRole to bind the token's service account to:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: veyrs-reader}
rules:
- apiGroups: ["rbac.authorization.k8s.io"]
  resources: ["roles", "clusterroles", "rolebindings", "clusterrolebindings"]
  verbs: ["get", "list"]
- apiGroups: [""]
  resources: ["pods", "serviceaccounts"]
  verbs: ["get", "list"]
```

It grants no access to Secrets, exec or any write verb.

## Cloud asset discovery

`POST /cloud/discovery/preview` (`cloud:read`) and `/cloud/discovery/apply`
(`cloud:write`, audited) take a Prowler report (OCSF or native, PASS and FAIL
rows alike) and register one asset per (provider, resource uid):
`asset_type=cloud_resource`, `external_id=cloud:<provider>:<uid>`,
`name` = the resource name, `hostname` = the uid (so posture findings that
name the uid land on it), `source=cloud:prowler`, tags from the resource tags,
and `attributes.cloud = {provider, account, region, resource_type, uid,
last_seen}`. Preview is the default; apply is explicit.

**Ownership is never inferred.** Owner, team, business service, criticality
and exposure are left at their defaults for an operator to set - even a tag
such as `owner=team-data` stays a tag. An existing asset is refreshed (cloud
attributes, tags merged, `last_seen_at`) but never renamed; an asset an
operator deleted is reported as `deleted` and left deleted.

## No write path

This module never writes to a cloud account, a cluster or a Docker host, and
it ships no remediation action. Remediation that changes infrastructure is a
separate, authorized workflow: a SOAR playbook or an operator proposes it
through `veyrs.features.sentinel.service.propose_action` (the platform's only
write path to infrastructure, with its own approval and denied-control
checks), and the change itself is scheduled through the changes module. The
findings this module files carry the evidence (object, subjects, role,
recommendation) such a proposal needs. Keep the stored token read-only: the
code issues GET only, but only the cluster's RBAC can guarantee it.

## API (prefix `/cloud`, tag "cloud security")

| Method | Path | Permission |
|---|---|---|
| GET | `/overview` | cloud:read |
| POST | `/posture/imports` | cloud:write |
| GET | `/posture/runs`, `/posture/runs/{id}`, `/posture/overview` | cloud:read |
| GET | `/clusters`, `/clusters/{id}` | cloud:read |
| POST / PATCH / DELETE | `/clusters`, `/clusters/{id}` | cloud:admin |
| POST | `/clusters/{id}/collect` | cloud:write |
| POST | `/rbac/analyze`, `/docker/analyze` | cloud:write |
| GET | `/analyses` (`?kind=&cluster_id=`), `/analyses/{id}` (`?severity=&rule=`) | cloud:read |
| DELETE | `/analyses/{id}` (findings stay) | cloud:delete |
| POST | `/discovery/preview` | cloud:read |
| POST | `/discovery/apply` | cloud:write |

Audit actions: `cloud.posture.import`, `cloud.cluster.create|update|delete|collect`,
`cloud.analysis.create|delete`, `cloud.discovery.apply`. The tag is in
`security.scope.REFUSED_TAGS`: a team-restricted identity is refused, because a
posture overview narrowed to one team would read as complete.

## Tables

All tenant tables (RLS forced): `cloud_clusters`, `cloud_analyses`,
`cloud_posture_runs`. Findings live in the core `findings` table; discovered
assets in `assets`.

## Console

`cloud.js` adds **Cloud security** to the exposure menu group (key `exposure`; the
group is labelled by whichever exposure module registers first, *Exposure* when
`cloud` does) with four tabs (`registerModule`,
`frontend/console/modules/cloud.js:343-356`): Overview (KPIs,
open findings by source, accounts/regions/services, most affected assets,
posture import, recent imports), Analyses (RBAC dump and Docker uploads, list),
Clusters (records, collect now, edit/delete) and Discovery (preview, then
register). `#/cloud-analysis/<id>` shows one analysis with its detections,
filterable by rule. The page title carries the 0.91.0 ⓘ *About this section*
help (`PAGE_HELP.cloud`). The console never calls `GET /posture/runs`,
`GET /posture/runs/{id}`, `GET /posture/overview`, `GET /clusters/{id}` or
`DELETE /analyses/{id}`: those are API only.
