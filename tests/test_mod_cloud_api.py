"""Cloud module API: switch, RBAC, audit, tenant isolation, findings only on a
linked asset, cluster tokens write-only, discovery without ownership, posture imports."""
from __future__ import annotations

import json
import logging
import uuid

import httpx
import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from extended_support import API, audit_actions, enable, fixture, make_asset, user_headers
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.cloud import collector, jobs
from veyrs.features.cloud.models import CloudCluster
from veyrs.models import Asset, Finding

CLOUD = f"{API}/cloud"
TOKEN = "kube-token-" + uuid.uuid4().hex


@pytest.fixture(autouse=True)
def _cloud():
    with restore_module_state():
        enable("cloud")
        yield
    collector.set_transport(None)


def _up(client, headers, path, name, data=None, field="file"):  # noqa: ANN001
    return client.post(f"{CLOUD}{path}", headers=headers, data=data or {},
                       files={field: (name.split("/")[-1], fixture(name), "application/json")})


def _findings(org_id, scanner: str) -> list[Finding]:  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org_id)
        return list(s.execute(select(Finding).where(Finding.organization_id == org_id,
                                                    Finding.scanner == scanner)).scalars())


def test_module_off_is_404(client, admin_a):
    enable("cloud", False)
    assert client.get(f"{CLOUD}/overview", headers=admin_a).status_code == 404
    assert client.get(f"{CLOUD}/overview", headers=admin_a).json()["detail"] == "module_disabled"
    enable("cloud", True)
    assert client.get(f"{CLOUD}/overview", headers=admin_a).status_code == 200


def test_rbac_upload_without_asset_stores_analysis_only(client, org_a, admin_a):
    r = _up(client, admin_a, "/rbac/analyze", "cloud/k8s_dump.json")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["kind"] == "k8s_rbac" and body["asset_id"] is None and body["findings_created"] == 0
    assert body["summary"]["severity"]["critical"] == 3
    assert any(d["rule"] == "k8s.cluster_admin_binding" for d in body["detections"])
    assert _findings(org_a[0], "k8s_rbac") == []
    detail = client.get(f"{CLOUD}/analyses/{body['id']}?severity=critical", headers=admin_a).json()
    assert {d["severity"] for d in detail["detections"]} == {"critical"}
    assert client.get(f"{CLOUD}/analyses", headers=admin_a).json()["items"][0]["id"] == body["id"]
    assert "cloud.analysis.create" in audit_actions(org_a[0], "cloud.")


def test_rbac_upload_with_asset_files_findings_and_reconciles(client, org_a, admin_a):
    asset_id = make_asset(org_a[0], "prod-cluster", asset_type="kubernetes")
    r = _up(client, admin_a, "/rbac/analyze", "cloud/k8s_dump.json", {"asset_id": str(asset_id)})
    assert r.status_code == 201, r.text
    created = r.json()["findings_created"]
    assert created == r.json()["summary"]["detections"] > 10
    rows = _findings(org_a[0], "k8s_rbac")
    assert len(rows) == created and {f.asset_id for f in rows} == {asset_id}
    admin_finding = next(f for f in rows if f.unique_id_from_tool ==
                         "k8s.cluster_admin_binding:ClusterRoleBinding/alice-admin")
    assert admin_finding.severity == "critical"
    assert admin_finding.evidence["cloud"]["subjects"] == ["User alice@example.com"]
    # the same dump again updates, never duplicates
    again = _up(client, admin_a, "/rbac/analyze", "cloud/k8s_dump.json", {"asset_id": str(asset_id)}).json()
    assert again["findings_created"] == 0 and again["findings_updated"] == created
    assert len(_findings(org_a[0], "k8s_rbac")) == created


def test_docker_upload(client, org_a, admin_a):
    host = make_asset(org_a[0], "docker-host-1", asset_type="server")
    r = client.post(f"{CLOUD}/docker/analyze", headers=admin_a, data={"asset_id": str(host)}, files={
        "inspect": ("inspect.json", fixture("cloud/docker_inspect.json"), "application/json"),
        "daemon": ("daemon.json", fixture("cloud/daemon.json"), "application/json")})
    assert r.status_code == 201, r.text
    rules = {d["rule"] for d in r.json()["detections"]}
    assert {"docker.privileged", "docker.socket_mount", "docker.daemon_tcp_no_tls"} <= rules
    assert r.json()["findings_created"] == len(r.json()["detections"])
    assert {f.asset_id for f in _findings(org_a[0], "docker_config")} == {host}
    assert client.post(f"{CLOUD}/docker/analyze", headers=admin_a).status_code == 422
    bad = client.post(f"{CLOUD}/docker/analyze", headers=admin_a,
                      files={"inspect": ("x.json", b"[{\"x\": 1}]", "application/json")})
    assert bad.status_code == 422


def test_asset_of_another_tenant_is_refused(client, org_b, admin_a):
    foreign = make_asset(org_b[0], "b-cluster")
    r = _up(client, admin_a, "/rbac/analyze", "cloud/k8s_dump.json", {"asset_id": str(foreign)})
    assert r.status_code == 422 and "asset not found" in r.text


def test_cluster_token_is_write_only(client, org_a, admin_a, caplog):
    caplog.set_level(logging.DEBUG)
    asset_id = make_asset(org_a[0], "live-cluster", asset_type="kubernetes")
    r = client.post(f"{CLOUD}/clusters", headers=admin_a, json={
        "name": "live", "server_url": "https://203.0.113.10:6443", "token": TOKEN,
        "asset_id": str(asset_id), "collect_interval_hours": 6})
    assert r.status_code == 201, r.text
    cluster = r.json()
    assert cluster["has_token"] is True and TOKEN not in r.text
    assert client.post(f"{CLOUD}/clusters", headers=admin_a, json={
        "name": "live", "server_url": "https://203.0.113.10:6443"}).status_code == 409
    assert client.post(f"{CLOUD}/clusters", headers=admin_a, json={
        "name": "plain", "server_url": "http://203.0.113.10:6443"}).status_code == 422

    calls: list = []
    dump = json.loads(fixture("cloud/k8s_dump.json"))["items"]

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.headers.get("authorization")))
        kind = dict(collector.ENDPOINTS).get(request.url.path)
        return httpx.Response(200, json={"items": [{k: v for k, v in i.items() if k != "kind"}
                                                   for i in dump if i["kind"] == kind]})
    collector.set_transport(httpx.MockTransport(handler))
    c = client.post(f"{CLOUD}/clusters/{cluster['id']}/collect", headers=admin_a)
    assert c.status_code == 200, c.text
    out = c.json()
    assert out["cluster"]["last_status"] == "ok" and out["analysis"]["origin"] == "live"
    assert out["analysis"]["findings_created"] > 0
    assert calls and {m for m, _ in calls} == {"GET"} and calls[0][1] == f"Bearer {TOKEN}"

    p = client.patch(f"{CLOUD}/clusters/{cluster['id']}", headers=admin_a,
                     json={"token": TOKEN + "-rotated", "verify_tls": False})
    assert p.status_code == 200 and p.json()["verify_tls"] is False and TOKEN not in p.text
    listing = client.get(f"{CLOUD}/clusters", headers=admin_a)
    assert TOKEN not in listing.text and "token_enc" not in listing.text

    # failure is recorded on the cluster, without the token
    collector.set_transport(httpx.MockTransport(lambda r: httpx.Response(401)))
    failed = client.post(f"{CLOUD}/clusters/{cluster['id']}/collect", headers=admin_a).json()
    assert failed["cluster"]["last_status"] == "failed" and "401" in failed["cluster"]["last_error"]

    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        sealed = s.get(CloudCluster, uuid.UUID(cluster["id"])).token_enc
        from veyrs.models.audit import AuditLog
        audit_text = " ".join(json.dumps(v) for v in s.execute(select(AuditLog.changes).where(
            AuditLog.organization_id == org_a[0])).scalars())
    assert sealed and TOKEN not in sealed
    assert TOKEN not in audit_text and TOKEN not in caplog.text
    assert {"cloud.cluster.create", "cloud.cluster.update", "cloud.cluster.collect"} <= set(
        audit_actions(org_a[0], "cloud."))
    assert client.delete(f"{CLOUD}/clusters/{cluster['id']}", headers=admin_a).status_code == 204


def test_collect_job_runs_due_clusters(client, org_a, admin_a):
    r = client.post(f"{CLOUD}/clusters", headers=admin_a, json={
        "name": "scheduled", "server_url": "https://203.0.113.11:6443", "token": TOKEN,
        "collect_interval_hours": 1})
    cluster_id = r.json()["id"]
    collector.set_transport(httpx.MockTransport(lambda req: httpx.Response(200, json={"items": []})))
    summary = jobs.collect_due()
    assert "collected" in summary
    got = client.get(f"{CLOUD}/clusters/{cluster_id}", headers=admin_a).json()
    assert got["last_status"] == "ok" and got["last_collected_at"]
    # not due again within the hour
    with SessionLocal() as s:
        from veyrs.features.cloud import service
        assert all(str(c.id) != cluster_id for c in service.due_clusters(s, org_a[0]))


def test_discovery_preview_then_apply_never_sets_ownership(client, org_a, admin_a):
    preview = _up(client, admin_a, "/discovery/preview", "cloud/prowler_ocsf.json")
    assert preview.status_code == 200, preview.text
    assert preview.json()["counts"]["create"] == 2 and preview.json()["apply"] is False
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        assert s.execute(select(Asset).where(Asset.organization_id == org_a[0],
                                             Asset.asset_type == "cloud_resource")).first() is None
    applied = _up(client, admin_a, "/discovery/apply", "cloud/prowler_ocsf.json").json()
    assert applied["counts"]["create"] == 2
    native = _up(client, admin_a, "/discovery/apply", "cloud/prowler_native.json").json()
    assert native["counts"]["create"] == 1
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        assets = list(s.execute(select(Asset).where(Asset.organization_id == org_a[0],
                                                    Asset.asset_type == "cloud_resource")).scalars())
    assert len(assets) == 3
    for a in assets:
        assert a.owner_id is None and a.team_id is None and a.business_service_id is None
        assert a.external_id.startswith("cloud:") and a.attributes["cloud"]["provider"] in ("aws", "azure")
    azure = next(a for a in assets if a.attributes["cloud"]["provider"] == "azure")
    assert "owner=team-data" in azure.tags and azure.owner_id is None       # a tag, not an owner
    again = _up(client, admin_a, "/discovery/preview", "cloud/prowler_ocsf.json").json()
    assert again["counts"] == {"create": 0, "update": 0, "unchanged": 2, "deleted": 0}
    assert _up(client, admin_a, "/discovery/preview", "cloud/checkov.json").status_code == 422
    assert "cloud.discovery.apply" in audit_actions(org_a[0], "cloud.")


def test_posture_imports(client, org_a, admin_a):
    _up(client, admin_a, "/discovery/apply", "cloud/prowler_ocsf.json")
    r = _up(client, admin_a, "/posture/imports", "cloud/prowler_ocsf.json")
    assert r.status_code == 201, r.text
    run = r.json()
    assert run["source"] == "prowler" and run["status"] == "complete"
    assert run["summary"]["status"] == {"fail": 2, "pass": 1}
    # findings land on the discovered cloud assets (the resource uid is their host)
    assert run["findings_created"] == 2 and run["records_rejected"] == 0
    c = _up(client, admin_a, "/posture/imports", "cloud/checkov.json",
            {"target_asset": make_asset_name(org_a[0], "iac-repo")})
    assert c.status_code == 201 and c.json()["source"] == "checkov" and c.json()["findings_created"] == 1
    bad = _up(client, admin_a, "/posture/imports", "cloud/docker_inspect.json", {"source": "nessus"})
    assert bad.status_code == 422
    overview = client.get(f"{CLOUD}/posture/overview", headers=admin_a).json()
    assert overview["by_scanner"]["prowler"] == {"high": 1, "medium": 1}
    assert overview["by_scanner"]["checkov"] == {"high": 1}
    full = client.get(f"{CLOUD}/overview", headers=admin_a).json()
    assert len(full["recent_runs"]) == 2 and full["open"] >= 3
    runs = client.get(f"{CLOUD}/posture/runs", headers=admin_a).json()["items"]
    assert client.get(f"{CLOUD}/posture/runs/{runs[0]['id']}", headers=admin_a).status_code == 200
    assert "cloud.posture.import" in audit_actions(org_a[0], "cloud.")


@pytest.mark.parametrize("name,source", [("cloud/kube_bench.json", "kube_bench"),
                                         ("cloud/trivy_k8s.json", "trivy_k8s")])
def test_posture_imports_kubernetes_formats(client, org_a, admin_a, name, source):
    make_asset(org_a[0], "prod-cluster", asset_type="kubernetes")
    r = _up(client, admin_a, "/posture/imports", name, {"source": source, "target_asset": "prod-cluster"})
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "complete", r.json()
    assert r.json()["findings_created"] >= 1


def make_asset_name(org_id, name: str) -> str:  # noqa: ANN001
    make_asset(org_id, name)
    return name


def test_read_only_role_and_tenant_isolation(client, org_a, admin_a, admin_b):
    analysis = _up(client, admin_a, "/rbac/analyze", "cloud/k8s_dump.json").json()
    cluster = client.post(f"{CLOUD}/clusters", headers=admin_a, json={
        "name": "iso", "server_url": "https://203.0.113.12:6443"}).json()
    _, slug, _ = org_a
    engineer = user_headers(client, admin_a, slug, ["security-engineer"])   # cloud:read only
    assert client.get(f"{CLOUD}/analyses/{analysis['id']}", headers=engineer).status_code == 200
    assert _up(client, engineer, "/rbac/analyze", "cloud/k8s_dump.json").status_code == 403
    assert client.post(f"{CLOUD}/clusters", headers=engineer, json={
        "name": "x", "server_url": "https://203.0.113.13:6443"}).status_code == 403
    assert client.delete(f"{CLOUD}/analyses/{analysis['id']}", headers=engineer).status_code == 403
    assert _up(client, engineer, "/discovery/apply", "cloud/prowler_ocsf.json").status_code == 403
    # tenant B sees nothing of A
    assert client.get(f"{CLOUD}/analyses", headers=admin_b).json()["items"] == []
    assert client.get(f"{CLOUD}/clusters", headers=admin_b).json()["items"] == []
    assert client.get(f"{CLOUD}/analyses/{analysis['id']}", headers=admin_b).status_code == 404
    assert client.patch(f"{CLOUD}/clusters/{cluster['id']}", headers=admin_b,
                        json={"name": "y"}).status_code == 404
    assert client.post(f"{CLOUD}/clusters/{cluster['id']}/collect", headers=admin_b).status_code == 404
    assert client.delete(f"{CLOUD}/analyses/{analysis['id']}", headers=admin_b).status_code == 404
    assert client.delete(f"{CLOUD}/analyses/{analysis['id']}", headers=admin_a).status_code == 204
    assert "cloud.analysis.delete" in audit_actions(org_a[0], "cloud.")
