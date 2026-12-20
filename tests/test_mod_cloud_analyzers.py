"""Cloud module: the pure analyzers (Kubernetes RBAC/workloads, Docker, posture
summaries, Prowler inventory) and the live collector against a mock API server."""
from __future__ import annotations

import json

import httpx
import pytest

from extended_support import fixture
from veyrs.features.cloud import collector, docker, k8s, posture


def _refs(result) -> dict[str, str]:  # noqa: ANN001
    return {d["ref"]: d["severity"] for d in result["detections"]}


@pytest.fixture(scope="module")
def dump() -> list[dict]:
    return k8s.load_objects(fixture("cloud/k8s_dump.json"))


def test_rbac_bindings(dump):
    refs = _refs(k8s.analyze(dump))
    assert refs["k8s.cluster_admin_binding:ClusterRoleBinding/alice-admin"] == "critical"
    # cluster-admin through a RoleBinding is namespace-wide admin: high, not critical
    assert refs["k8s.cluster_admin_binding:RoleBinding/apps/ns-admin"] == "high"
    assert refs["k8s.secrets_read:ClusterRoleBinding/deployer-secrets"] == "high"
    assert refs["k8s.pod_exec:RoleBinding/apps/devs-shell"] == "medium"
    assert refs["k8s.rbac_escalation:RoleBinding/apps/lead-granter"] == "high"
    assert refs["k8s.wildcard_grant:ClusterRoleBinding/ops-all"] == "critical"
    assert refs["k8s.wildcard_role:ClusterRole/ops-everything"] == "medium"
    # system subjects, system bindings and system roles are not reported
    assert not any("system:" in r for r in refs)
    detection = next(d for d in k8s.analyze(dump)["detections"]
                     if d["ref"] == "k8s.secrets_read:ClusterRoleBinding/deployer-secrets")
    assert detection["subjects"] == ["ServiceAccount ci/deployer"]
    assert detection["role"] == "ClusterRole/secret-reader"


def test_workloads_fold_onto_their_controller(dump):
    result = k8s.analyze(dump)
    refs = _refs(result)
    privileged = [r for r in refs if r.startswith("k8s.pod_privileged:")]
    # two replicas of one Deployment = one detection, keyed on the Deployment
    assert privileged == ["k8s.pod_privileged:apps/Deployment/web:web"]
    assert refs["k8s.pod_hostpath:monitoring/DaemonSet/agent:/var/run/docker.sock"] == "critical"
    assert refs["k8s.pod_hostpath:monitoring/DaemonSet/agent:/var/log/app"] == "high"
    assert refs["k8s.pod_hostpid:monitoring/DaemonSet/agent"] == "high"
    assert refs["k8s.pod_hostnetwork:monitoring/DaemonSet/agent"] == "medium"
    assert "k8s.pod_privilege_escalation:monitoring/DaemonSet/agent:agent" in refs
    assert refs["k8s.default_sa_automount:apps/Pod/batch-1"] == "low"
    # the ServiceAccount turns automount off for namespace `quiet`
    assert not any("quiet" in r for r in refs)
    # kube-system is skipped unless asked for
    assert not any("kube-proxy" in r for r in refs)
    assert any("kube-proxy" in r for r in _refs(k8s.analyze(dump, include_system_namespaces=True)))
    assert result["objects"]["Pod"] == 6
    severities = [d["severity"] for d in result["detections"]]
    assert severities == sorted(severities, key=lambda s: -k8s.SEVERITY_ORDER.index(s))


def test_typed_lists_and_bad_input():
    rolelist = {"kind": "ClusterRoleBindingList", "items": [{
        "metadata": {"name": "x"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
        "subjects": [{"kind": "User", "name": "carol"}]}]}
    objs = k8s.objects_from(rolelist)
    assert objs[0]["kind"] == "ClusterRoleBinding"
    assert _refs(k8s.analyze(objs)) == {"k8s.cluster_admin_binding:ClusterRoleBinding/x": "critical"}
    for bad in (b"not json", b'{"a": 1}', b'{"kind": "List", "items": [{"metadata": {}}]}'):
        with pytest.raises(k8s.K8sInputError):
            k8s.load_objects(bad)


def test_docker_containers_and_daemon():
    result = docker.analyze(inspect=json.loads(fixture("cloud/docker_inspect.json")),
                            daemon=json.loads(fixture("cloud/daemon.json")))
    refs = _refs(result)
    assert refs["docker.privileged:proxy"] == "critical"
    assert refs["docker.socket_mount:proxy:/var/run/docker.sock"] == "critical"
    assert refs["docker.dangerous_caps:proxy"] == "high"
    assert refs["docker.host_network:proxy"] == "high"
    assert refs["docker.seccomp_unconfined:proxy"] == "high"
    assert refs["docker.sensitive_mount:proxy:/etc"] == "medium"        # read-only bind
    assert refs["docker.root_user:proxy"] == "medium"
    assert refs["docker.writable_rootfs:proxy"] == "low"
    ports = next(d for d in result["detections"] if d["rule"] == "docker.ports_all_interfaces")
    assert ports["ports"] == ["8080->80/tcp"]                            # 127.0.0.1 binding is fine
    caps = next(d for d in result["detections"] if d["rule"] == "docker.dangerous_caps")
    assert caps["capabilities"] == ["SYS_ADMIN"]
    # the hardened container raises nothing
    assert not any(r.endswith(":app") or ":app:" in r for r in refs)
    assert refs["docker.daemon_tcp_no_tls:daemon.json"] == "critical"
    assert refs["docker.daemon_insecure_registries:daemon.json"] == "medium"
    assert {"docker.daemon_icc:daemon.json", "docker.daemon_no_userns:daemon.json",
            "docker.daemon_live_restore:daemon.json"} <= set(refs)
    hardened = docker.analyze(daemon={"hosts": ["unix:///var/run/docker.sock"], "icc": False,
                                      "userns-remap": "default", "no-new-privileges": True,
                                      "live-restore": True})
    assert hardened["detections"] == []
    assert docker.classify([]) == "inspect" and docker.classify({"icc": False}) == "daemon"
    with pytest.raises(docker.DockerInputError):
        docker.classify([{"x": 1}])


def test_posture_summaries():
    s = posture.summarize("prowler", fixture("cloud/prowler_ocsf.json"))
    assert s["evaluated"] == 3 and s["status"] == {"fail": 2, "pass": 1}
    assert s["severity"] == {"high": 1, "medium": 1}           # failures only
    assert s["region"] == {"eu-central-1": 2, "us-east-1": 1} and s["service"]["s3"] == 2
    n = posture.summarize("prowler", fixture("cloud/prowler_native.json"))
    assert n["provider"] == {"azure": 2} and n["account"] == {"sub-0001": 2}
    c = posture.summarize("checkov", fixture("cloud/checkov.json"))
    assert c["status"] == {"pass": 1, "fail": 1} and c["severity"] == {"high": 1}
    kb = posture.summarize("kube_bench", fixture("cloud/kube_bench.json"))
    assert kb["status"] == {"fail": 1, "pass": 1, "warn": 1}
    tk = posture.summarize("trivy_k8s", fixture("cloud/trivy_k8s.json"))
    assert tk["account"] == {"prod-cluster": 1} and tk["status"] == {"fail": 2}
    with pytest.raises(posture.PostureInputError):
        posture.summarize("nessus", b"{}")


def test_prowler_inventory_both_formats():
    ocsf = posture.prowler_resources(fixture("cloud/prowler_ocsf.json"))
    bucket = next(r for r in ocsf if r["uid"] == "arn:aws:s3:::acme-logs")
    assert bucket == {**bucket, "provider": "aws", "account": "111122223333", "region": "eu-central-1",
                      "resource_type": "AwsS3Bucket", "name": "acme-logs", "checks": 2, "failed": 1}
    assert bucket["tags"] == ["env:prod"]
    native = posture.prowler_resources(fixture("cloud/prowler_native.json"))
    assert len(native) == 1 and native[0]["provider"] == "azure"
    assert native[0]["tags"] == ["env=prod", "owner=team-data"]
    with pytest.raises(posture.PostureInputError):
        posture.prowler_resources(b'[{"something": "else"}]')


# --------------------------------------------------------------------------
# live collector
# --------------------------------------------------------------------------
TOKEN = "kube-token-" + "x" * 24


def _mock_api(calls: list):  # noqa: ANN202
    dump = json.loads(fixture("cloud/k8s_dump.json"))["items"]
    by_kind: dict[str, list] = {}
    for item in dump:
        clean = {k: v for k, v in item.items() if k not in ("kind", "apiVersion")}
        by_kind.setdefault(item["kind"], []).append(clean)
    paths = {path: kind for path, kind in collector.ENDPOINTS}

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path, dict(request.url.params),
                      request.headers.get("authorization")))
        kind = paths.get(request.url.path)
        if kind is None:
            return httpx.Response(404)
        items = by_kind.get(kind, [])
        if kind == "Pod":   # paginate pods two at a time
            start = int(request.url.params.get("continue") or 0)
            page = items[start:start + 2]
            cont = str(start + 2) if start + 2 < len(items) else ""
            return httpx.Response(200, json={"kind": "PodList", "items": page,
                                             "metadata": {"continue": cont}})
        return httpx.Response(200, json={"kind": f"{kind}List", "items": items, "metadata": {}})
    return httpx.MockTransport(handler)


def test_collector_is_get_only_and_paginates():
    calls: list = []
    objects = collector.collect("https://203.0.113.10:6443", TOKEN, transport=_mock_api(calls))
    assert {m for m, *_ in calls} == {"GET"}
    assert all(auth == f"Bearer {TOKEN}" for *_, auth in calls)
    pod_calls = [c for c in calls if c[1] == "/api/v1/pods"]
    assert len(pod_calls) == 3 and pod_calls[1][2]["continue"] == "2"
    kinds = {o["kind"] for o in objects}
    assert kinds == set(k8s.KINDS)
    refs = _refs(k8s.analyze(objects))
    assert "k8s.cluster_admin_binding:ClusterRoleBinding/alice-admin" in refs
    assert "k8s.pod_privileged:apps/Deployment/web:web" in refs


def test_collector_errors_never_carry_the_token():
    def deny(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "Unauthorized"})
    with pytest.raises(collector.CollectError) as err:
        collector.collect("https://203.0.113.10:6443", TOKEN, transport=httpx.MockTransport(deny))
    assert "401" in str(err.value) and TOKEN not in str(err.value)

    def rbac_only(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/api/v1/"):
            return httpx.Response(403)
        return httpx.Response(200, json={"items": []})
    assert collector.collect("https://203.0.113.10:6443", TOKEN,
                             transport=httpx.MockTransport(rbac_only)) == []
    with pytest.raises(collector.CollectError):
        collector.collect("https://169.254.169.254", TOKEN, transport=httpx.MockTransport(rbac_only))
    with pytest.raises(collector.CollectError):
        collector._verify(True, "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")


def test_collector_strips_last_applied_configuration():
    obj = {"metadata": {"name": "a", "managedFields": [{}], "annotations": {
        "kubectl.kubernetes.io/last-applied-configuration": "{...}", "team": "x"}}, "spec": {}}
    stripped = collector._strip(obj)
    assert stripped["metadata"]["annotations"] == {"team": "x"}
    assert "managedFields" not in stripped["metadata"]
