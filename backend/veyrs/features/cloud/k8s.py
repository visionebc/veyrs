"""Kubernetes RBAC and workload analysis (pure: objects in, detections out).

Input is the documented Kubernetes object model (rbac.authorization.k8s.io/v1
Role, ClusterRole, RoleBinding, ClusterRoleBinding; core/v1 Pod and
ServiceAccount), either from an uploaded ``kubectl get ... -A -o json`` dump
(a ``List`` whose items carry ``kind``) or from the live collector, which
stamps ``kind`` onto list items itself (the API omits it in list responses).

The analysis answers "who can do what dangerous thing" BINDING by binding,
because a role nobody is bound to grants nothing, plus a role-level check for
custom wildcard roles (a loaded gun waiting for a binding) and a workload
check per pod controller (one Deployment with 30 replicas is one detection,
not 30: pods are folded onto their owning workload).

Every detection carries a stable ``ref`` -- the identity of the finding it
becomes -- built from object names only, never from generated suffixes.
"""
from __future__ import annotations

import json
from typing import Any, Iterable

#: Objects this analyzer reads; anything else in a dump is counted and ignored.
KINDS = ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "Pod", "ServiceAccount")
SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})
READ_VERBS = frozenset({"get", "list", "watch", "*"})
ESCALATION_VERBS = ("escalate", "bind", "impersonate")
#: hostPath sources that hand over the node outright.
CRITICAL_HOST_PATHS = ("/", "/etc", "/root", "/var/run", "/run", "/proc", "/sys",
                       "/var/lib/kubelet", "/var/lib/docker")
SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")


class K8sInputError(ValueError):
    """The upload is not a Kubernetes object list."""


def load_objects(payload: bytes) -> list[dict]:
    """Objects from a `kubectl get -o json` dump (List / *List / bare array / one object)."""
    try:
        data = json.loads(payload.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise K8sInputError(f"not JSON: {exc}") from None
    return objects_from(data)


def objects_from(data: Any) -> list[dict]:
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict) and isinstance(data.get("items"), list):
        list_kind = str(data.get("kind") or "")
        # `kubectl get roles -o json` -> RoleList; items then lack `kind`.
        implied = list_kind[:-4] if list_kind.endswith("List") and list_kind != "List" else None
        items = [{**i, "kind": i.get("kind") or implied} if isinstance(i, dict) else i
                 for i in data["items"]]
    elif isinstance(data, dict) and data.get("kind"):
        items = [data]
    else:
        raise K8sInputError("expected a Kubernetes List (kubectl get ... -o json)")
    out = [i for i in items if isinstance(i, dict) and i.get("kind")]
    if items and not out:
        raise K8sInputError("no Kubernetes objects (no item carries a kind)")
    return out


def _meta(obj: dict) -> tuple[str, str]:
    meta = obj.get("metadata") or {}
    return str(meta.get("namespace") or ""), str(meta.get("name") or "")


def _is_system_name(name: str) -> bool:
    return name.startswith("system:")


def _subject_label(subject: dict) -> str:
    kind = subject.get("kind") or "Subject"
    name = subject.get("name") or "?"
    ns = subject.get("namespace")
    return f"{kind} {ns}/{name}" if kind == "ServiceAccount" and ns else f"{kind} {name}"


def _rule_flags(rules: Iterable[dict]) -> dict[str, Any]:
    """What a set of PolicyRules grants that matters for security."""
    flags = {"wildcard": [], "secrets_read": False, "pod_exec": False, "escalation": set(),
             "nodes_proxy": False}
    for rule in rules or []:
        if not isinstance(rule, dict):
            continue
        verbs = {str(v).lower() for v in rule.get("verbs") or []}
        resources = {str(r).lower() for r in rule.get("resources") or []}
        groups = {str(g) for g in rule.get("apiGroups") or []}
        if rule.get("nonResourceURLs") and not resources:
            continue
        wild = []
        if "*" in verbs:
            wild.append("verbs")
        if "*" in resources:
            wild.append("resources")
        if "*" in groups:
            wild.append("apiGroups")
        if wild:
            flags["wildcard"].append({"verbs": sorted(verbs), "resources": sorted(resources),
                                      "apiGroups": sorted(groups), "wild": wild})
        core = not groups or "" in groups or "*" in groups
        any_resource = "*" in resources
        if core and (any_resource or "secrets" in resources) and verbs & READ_VERBS:
            flags["secrets_read"] = True
        if core and (any_resource or "pods/exec" in resources or "pods/*" in resources) and \
                verbs & {"create", "get", "*"}:
            flags["pod_exec"] = True
        if core and (any_resource or "nodes/proxy" in resources) and verbs & {"get", "create", "*"}:
            flags["nodes_proxy"] = True
        # Explicit verbs only: a '*' verb is already reported as a wildcard grant.
        flags["escalation"].update(v for v in ESCALATION_VERBS if v in verbs)
    flags["escalation"] = sorted(flags["escalation"])
    return flags


def _workload(pod: dict) -> tuple[str, str]:
    """(kind, name) of the controller that owns this pod, else the pod itself."""
    meta = pod.get("metadata") or {}
    owners = [o for o in meta.get("ownerReferences") or [] if isinstance(o, dict)]
    owner = next((o for o in owners if o.get("controller")), owners[0] if owners else None)
    if owner is None:
        return "Pod", str(meta.get("name") or "")
    kind, name = str(owner.get("kind") or "Owner"), str(owner.get("name") or "")
    template_hash = (meta.get("labels") or {}).get("pod-template-hash")
    if kind == "ReplicaSet" and template_hash and name.endswith("-" + str(template_hash)):
        return "Deployment", name[: -len(str(template_hash)) - 1]
    if kind == "Job" and name.rsplit("-", 1)[-1].isdigit():
        return "CronJob", name.rsplit("-", 1)[0]
    return kind, name


def _containers(spec: dict) -> list[dict]:
    return [c for key in ("initContainers", "containers", "ephemeralContainers")
            for c in (spec.get(key) or []) if isinstance(c, dict)]


def analyze(objects: list[dict], *, include_system_namespaces: bool = False) -> dict[str, Any]:
    """Detections for one cluster's objects. Returns {"detections", "objects"}."""
    counts: dict[str, int] = {}
    roles: dict[tuple[str, str], list] = {}
    cluster_roles: dict[str, list] = {}
    bindings: list[dict] = []
    pods: list[dict] = []
    service_accounts: dict[tuple[str, str], dict] = {}
    for obj in objects:
        kind = str(obj.get("kind"))
        counts[kind] = counts.get(kind, 0) + 1
        ns, name = _meta(obj)
        if kind == "Role":
            roles[(ns, name)] = obj.get("rules") or []
        elif kind == "ClusterRole":
            cluster_roles[name] = obj.get("rules") or []
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            bindings.append(obj)
        elif kind == "Pod":
            pods.append(obj)
        elif kind == "ServiceAccount":
            service_accounts[(ns, name)] = obj

    detections: list[dict] = []
    seen: set[str] = set()

    def add(ref: str, rule: str, severity: str, title: str, **detail: Any) -> None:
        if ref in seen:
            return
        seen.add(ref)
        detections.append({"ref": ref, "rule": rule, "severity": severity, "title": title, **detail})

    # --- bindings: who is granted what
    for binding in bindings:
        kind = binding.get("kind")
        ns, name = _meta(binding)
        role_ref = binding.get("roleRef") or {}
        role_kind, role_name = str(role_ref.get("kind") or ""), str(role_ref.get("name") or "")
        subjects = [s for s in binding.get("subjects") or []
                    if isinstance(s, dict) and not _is_system_name(str(s.get("name") or ""))]
        if _is_system_name(name) or not subjects:
            continue
        if role_kind == "ClusterRole":
            rules = cluster_roles.get(role_name)
        else:
            rules = roles.get((ns, role_name))
        cluster_wide = kind == "ClusterRoleBinding"
        scope = "cluster-wide" if cluster_wide else f"in namespace {ns}"
        binding_ref = f"{kind}/{ns + '/' if ns else ''}{name}"
        labels = [_subject_label(s) for s in subjects]
        common = {"object": binding_ref, "namespace": ns or None, "binding": binding_ref,
                  "role": f"{role_kind}/{role_name}", "subjects": labels}

        if role_kind == "ClusterRole" and role_name == "cluster-admin":
            add(f"k8s.cluster_admin_binding:{binding_ref}", "k8s.cluster_admin_binding",
                "critical" if cluster_wide else "high",
                f"cluster-admin granted {scope} by {binding_ref}",
                detail=f"{', '.join(labels)} hold cluster-admin {scope}: every verb on every resource.",
                recommendation="Bind a role limited to what the subject needs; keep cluster-admin "
                               "for break-glass identities only.", **common)
            continue
        if rules is None:
            continue
        flags = _rule_flags(rules)
        if flags["wildcard"]:
            add(f"k8s.wildcard_grant:{binding_ref}", "k8s.wildcard_grant",
                "critical" if cluster_wide else "high",
                f"Wildcard permissions granted {scope} by {binding_ref}",
                detail=f"{role_kind}/{role_name} uses '*' ({', '.join(sorted({w for r in flags['wildcard'] for w in r['wild']}))}).",
                recommendation="Replace wildcards with the explicit verbs, resources and API groups required.",
                rules=flags["wildcard"][:10], **common)
        if flags["secrets_read"]:
            add(f"k8s.secrets_read:{binding_ref}", "k8s.secrets_read",
                "high" if cluster_wide else "medium",
                f"Secrets readable {scope} via {binding_ref}",
                detail=f"{', '.join(labels)} can get/list/watch Secrets {scope}.",
                recommendation="Grant access to the specific Secrets by resourceNames, or mount them instead.",
                **common)
        if flags["pod_exec"]:
            add(f"k8s.pod_exec:{binding_ref}", "k8s.pod_exec",
                "high" if cluster_wide else "medium",
                f"Pod exec allowed {scope} via {binding_ref}",
                detail=f"{', '.join(labels)} can open a shell in running pods (pods/exec) {scope}.",
                recommendation="Remove pods/exec from standing roles; grant it just in time.", **common)
        if flags["escalation"]:
            add(f"k8s.rbac_escalation:{binding_ref}", "k8s.rbac_escalation", "high",
                f"RBAC escalation verbs ({', '.join(flags['escalation'])}) granted {scope} by {binding_ref}",
                detail="escalate/bind let a subject grant itself permissions it does not hold; "
                       "impersonate lets it act as any user, group or service account.",
                recommendation="Remove escalate, bind and impersonate from the role.",
                verbs=flags["escalation"], **common)
        if flags["nodes_proxy"]:
            add(f"k8s.nodes_proxy:{binding_ref}", "k8s.nodes_proxy", "high",
                f"Kubelet API reachable through nodes/proxy {scope} via {binding_ref}",
                detail="nodes/proxy reaches the kubelet API, which can run commands in any pod on the node.",
                recommendation="Remove nodes/proxy from the role.", **common)

    # --- custom roles carrying wildcards, bound or not
    for (ns, name), rules in sorted(roles.items()):
        if not _is_system_name(name) and _rule_flags(rules)["wildcard"]:
            ref = f"Role/{ns}/{name}"
            add(f"k8s.wildcard_role:{ref}", "k8s.wildcard_role", "medium",
                f"Role {ns}/{name} uses wildcard permissions",
                object=ref, namespace=ns, role=ref, subjects=[],
                detail="A role with '*' grants everything its binding scope allows, including "
                       "resources added later.",
                recommendation="Replace wildcards with explicit verbs and resources.")
    for name, rules in sorted(cluster_roles.items()):
        if _is_system_name(name) or name in ("cluster-admin", "admin", "edit", "view"):
            continue
        if _rule_flags(rules)["wildcard"]:
            ref = f"ClusterRole/{name}"
            add(f"k8s.wildcard_role:{ref}", "k8s.wildcard_role", "medium",
                f"ClusterRole {name} uses wildcard permissions",
                object=ref, namespace=None, role=ref, subjects=[],
                detail="A role with '*' grants everything its binding scope allows, including "
                       "resources added later.",
                recommendation="Replace wildcards with explicit verbs and resources.")

    # --- workloads
    for pod in pods:
        ns, pod_name = _meta(pod)
        if ns in SYSTEM_NAMESPACES and not include_system_namespaces:
            continue
        wkind, wname = _workload(pod)
        workload = f"{ns}/{wkind}/{wname}"
        spec = pod.get("spec") or {}
        base = {"object": workload, "namespace": ns, "workload": workload, "pod": pod_name}
        for flag, sev, label in (("hostNetwork", "medium", "host network"),
                                 ("hostPID", "high", "host PID namespace"),
                                 ("hostIPC", "medium", "host IPC namespace")):
            if spec.get(flag) is True:
                add(f"k8s.pod_{flag.lower()}:{workload}", f"k8s.pod_{flag.lower()}", sev,
                    f"{workload} shares the {label}",
                    detail=f"spec.{flag} is true: the pod sees the node's {label}.",
                    recommendation=f"Remove spec.{flag} unless the workload is a node agent.", **base)
        for volume in spec.get("volumes") or []:
            host_path = (volume or {}).get("hostPath") if isinstance(volume, dict) else None
            if not isinstance(host_path, dict):
                continue
            path = str(host_path.get("path") or "")
            norm = path.rstrip("/") or "/"
            critical = norm in CRITICAL_HOST_PATHS or norm.endswith(".sock")
            add(f"k8s.pod_hostpath:{workload}:{norm}", "k8s.pod_hostpath",
                "critical" if critical else "high",
                f"{workload} mounts host path {norm}",
                detail=f"Volume {volume.get('name')} is a hostPath of {path}.",
                recommendation="Use a persistent volume or a projected volume instead of hostPath.",
                host_path=norm, **base)
        for container in _containers(spec):
            cname = str(container.get("name") or "")
            ctx = container.get("securityContext") or {}
            if ctx.get("privileged") is True:
                add(f"k8s.pod_privileged:{workload}:{cname}", "k8s.pod_privileged", "high",
                    f"{workload} runs privileged container {cname}",
                    detail="A privileged container has every capability and the host's devices.",
                    recommendation="Drop privileged; add the specific capability the container needs.",
                    container=cname, **base)
            if ctx.get("allowPrivilegeEscalation") is True:
                add(f"k8s.pod_privilege_escalation:{workload}:{cname}", "k8s.pod_privilege_escalation",
                    "medium", f"{workload} allows privilege escalation in {cname}",
                    detail="securityContext.allowPrivilegeEscalation is true (setuid binaries can gain root).",
                    recommendation="Set allowPrivilegeEscalation: false.", container=cname, **base)
        sa_name = str(spec.get("serviceAccountName") or spec.get("serviceAccount") or "default")
        sa = service_accounts.get((ns, sa_name)) or {}
        automount = spec.get("automountServiceAccountToken")
        if automount is None:
            automount = sa.get("automountServiceAccountToken")
        if sa_name == "default" and automount is not False:
            add(f"k8s.default_sa_automount:{workload}", "k8s.default_sa_automount", "low",
                f"{workload} mounts the default service-account token",
                detail="The pod runs as the namespace's default service account with its token "
                       "mounted; any permission later granted to 'default' reaches it.",
                recommendation="Set automountServiceAccountToken: false or use a dedicated service account.",
                service_account=f"{ns}/default", **base)

    detections.sort(key=lambda d: (-SEVERITY_ORDER.index(d["severity"]), d["ref"]))
    return {"detections": detections, "objects": counts}
