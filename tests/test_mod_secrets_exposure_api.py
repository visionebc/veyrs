"""Secrets exposure: API, unification across sources, repositories, RBAC, isolation, module switch."""
from __future__ import annotations

import io
import json
import uuid
import zipfile

import httpx
import pytest
from sqlalchemy import select

from extended_support import API, audit_actions, enable, make_asset, user_headers
from test_mod_secrets_exposure_rules import make
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.secrets_exposure import fetch, jobs
from veyrs.features.secrets_exposure.models import SecretScanJob
from veyrs.models import Finding
from veyrs.services import net_guard

SX = f"{API}/secrets-exposure"


@pytest.fixture(autouse=True)
def _module():
    enable("secrets_exposure", True)
    yield


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _gitleaks(value: str, path: str, line: int) -> bytes:
    return json.dumps([{
        "Description": "GitHub Personal Access Token", "StartLine": line, "EndLine": line,
        "StartColumn": 14, "EndColumn": 54, "Match": f"GITHUB_TOKEN={value}", "Secret": value,
        "File": path, "SymlinkFile": "", "Commit": "0f1e2d3c4b5a69788796a5b4c3d2e1f0a1b2c3d4",
        "Entropy": 4.9, "Author": "Dev", "Email": "dev@example.net", "Date": "2026-11-01T10:00:00Z",
        "Message": "add config", "Tags": [], "RuleID": "github-pat",
        "Fingerprint": f"0f1e2d3c:{path}:github-pat:{line}"}]).encode()


def _trivy(artifact: str, target: str, line: int) -> bytes:
    return json.dumps({"SchemaVersion": 2, "ArtifactName": artifact, "ArtifactType": "filesystem",
                       "Results": [{"Target": target, "Class": "secret", "Secrets": [{
                           "RuleID": "github-pat", "Category": "GitHub", "Severity": "CRITICAL",
                           "Title": "GitHub Personal Access Token", "StartLine": line, "EndLine": line,
                           "Match": "GITHUB_TOKEN=****************************************"}]}]}).encode()


def _upload(client, headers, name: str, data: bytes, **form):  # noqa: ANN001, ANN003
    return client.post(f"{SX}/scan", headers=headers, files={"file": (name, data)}, data=form)


def _import(client, headers, name: str, data: bytes, **form):  # noqa: ANN001, ANN003
    return client.post(f"{SX}/import", headers=headers, files={"file": (name, data)}, data=form)


def test_upload_scan_creates_masked_secrets_findings_and_guidance(client, org_a, admin_a):
    asset_id = make_asset(org_a[0], "web-repo")
    value, line = make("github_token")
    aws, aws_line = make("aws_access_key_id")
    r = _upload(client, admin_a, "src.zip", _zip({"config/app.env": f"A=1\nB=2\n{line}\n{aws_line}\n"}),
                asset_id=str(asset_id), repository="acme/web")
    assert r.status_code == 201, r.text
    job = r.json()
    assert job["status"] == "done" and job["hits"] == 2 and job["secrets_new"] == 2 and job["findings"] == 2
    items = client.get(f"{SX}/secrets", headers=admin_a).json()["items"]
    gh = next(i for i in items if i["type"] == "github_token")
    assert gh["preview"] == f"{value[:4]}…{value[-2:]}" and gh["sources"] == ["upload"]
    detail = client.get(f"{SX}/secrets/{gh['id']}", headers=admin_a).json()
    (s,) = detail["sightings"]
    assert (s["path"], s["line"], s["repository"], s["archive_member"]) == ("config/app.env", 3, "acme/web", "src.zip")
    assert s["asset_id"] == str(asset_id) and s["finding_id"]
    assert detail["guidance"]["key"] == "github_token" and "Revoke" in detail["guidance"]["revoke"]
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        f = session.get(Finding, uuid.UUID(s["finding_id"]))
        assert f.scanner == "secrets_exposure" and f.asset_id == asset_id
        assert f.evidence["secret"]["fingerprint"] == gh["fingerprint"]
    # Re-scanning the same content: same secret, same sighting, no new finding.
    again = _upload(client, admin_a, "src.zip", _zip({"config/app.env": f"A=1\nB=2\n{line}\n{aws_line}\n"}),
                    asset_id=str(asset_id), repository="acme/web").json()
    assert again["secrets_new"] == 0 and again["sightings_new"] == 0
    assert "secrets_exposure.scan.upload" in audit_actions(org_a[0], "secrets_exposure.")


def test_without_an_asset_there_are_no_findings(client, org_a, admin_a):
    value, line = make("gitlab_token")
    job = _upload(client, admin_a, "notes.txt", f"{line}\n".encode()).json()
    assert job["hits"] == 1 and job["findings"] == 0
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        assert session.execute(select(Finding).where(Finding.scanner == "secrets_exposure")).first() is None


def test_dedupe_across_gitleaks_native_and_trivy_location_merge(client, org_a, admin_a):
    make_asset(org_a[0], "svc-repo")
    asset_id = make_asset(org_a[0], "svc-repo-2", hostname="svc-repo-2")
    value, line = make("github_token")
    # 1. Trivy first: it redacts the value, so it is a `loc:` secret.
    r = _import(client, admin_a, "trivy.json", _trivy("svc-repo-2", "config/app.env", 3), source="trivy")
    assert r.status_code == 201 and r.json()["status"] == "complete", r.text
    items = client.get(f"{SX}/secrets", headers=admin_a).json()["items"]
    assert len(items) == 1 and items[0]["redacted_by_tool"] and items[0]["fingerprint"].startswith("loc:")
    # 2. The native scanner sees the VALUE at the same asset + path + line -> merged.
    _upload(client, admin_a, "src.zip", _zip({"config/app.env": f"A=1\nB=2\n{line}\n"}), asset_id=str(asset_id))
    items = client.get(f"{SX}/secrets", headers=admin_a).json()["items"]
    assert len(items) == 1, items
    merged = items[0]
    assert merged["fingerprint"].startswith("v1:") and set(merged["sources"]) == {"trivy", "upload"}
    # 3. Gitleaks reports the same value elsewhere -> same secret, one more sighting.
    r = _import(client, admin_a, "gitleaks.json", _gitleaks(value, "deploy/old.env", 9),
                source="gitleaks", target_asset="svc-repo", repository="acme/svc")
    assert r.status_code == 201 and r.json()["hits"] == 1, r.text
    items = client.get(f"{SX}/secrets", headers=admin_a).json()["items"]
    assert len(items) == 1
    detail = client.get(f"{SX}/secrets/{items[0]['id']}", headers=admin_a).json()
    assert {s["source"] for s in detail["sightings"]} == {"trivy", "upload", "gitleaks"}
    gl = next(s for s in detail["sightings"] if s["source"] == "gitleaks")
    assert (gl["path"], gl["line"], gl["repository"]) == ("deploy/old.env", 9, "acme/svc")
    assert gl["commit"].startswith("0f1e2d3c")


def test_value_first_then_redacted_sighting_joins_it(client, org_a, admin_a):
    asset_id = make_asset(org_a[0], "img-repo")
    value, line = make("github_token")
    _upload(client, admin_a, "a.zip", _zip({"x/y.env": f"{line}\n"}), asset_id=str(asset_id))
    _import(client, admin_a, "trivy.json", _trivy("img-repo", "x/y.env", 1), source="trivy")
    items = client.get(f"{SX}/secrets", headers=admin_a).json()["items"]
    assert len(items) == 1 and set(items[0]["sources"]) == {"trivy", "upload"}


def test_sync_folds_findings_of_the_normal_import_api(client, org_a, admin_a):
    make_asset(org_a[0], "ci-repo")
    value, _ = make("github_token")
    r = client.post(f"{API}/integrations/imports", headers=admin_a, files={"file": ("gitleaks.json", _gitleaks(value, "a.env", 2))},
                    data={"source": "gitleaks", "target_asset": "ci-repo"})
    assert r.status_code == 201, r.text
    assert client.get(f"{SX}/secrets", headers=admin_a).json()["items"] == []
    out = client.post(f"{SX}/sync", headers=admin_a, json={}).json()
    assert out["findings_folded"] == 1 and out["secrets_new"] == 1
    again = client.post(f"{SX}/sync", headers=admin_a, json={"full": True}).json()
    assert again["secrets_new"] == 0 and again["sightings_new"] == 0
    (item,) = client.get(f"{SX}/secrets", headers=admin_a).json()["items"]
    assert item["sources"] == ["gitleaks"] and item["preview"] == f"{value[:4]}…{value[-2:]}"
    assert "secrets_exposure.sync" in audit_actions(org_a[0], "secrets_exposure.")


def test_status_lifecycle_is_validated_and_audited(client, org_a, admin_a):
    _upload(client, admin_a, "n.txt", (make("slack_token")[1] + "\n").encode())
    (item,) = client.get(f"{SX}/secrets", headers=admin_a).json()["items"]
    url = f"{SX}/secrets/{item['id']}"
    assert client.patch(url, headers=admin_a, json={"status": "false_positive"}).status_code == 422
    assert client.patch(url, headers=admin_a, json={"status": "nonsense"}).status_code == 422
    r = client.patch(url, headers=admin_a, json={"status": "rotated", "reason": "rotated in vault"})
    assert r.status_code == 200 and r.json()["status"] == "rotated" and r.json()["status_changed_by"]
    assert client.get(f"{SX}/secrets?status=rotated", headers=admin_a).json()["total"] == 1
    assert client.get(f"{SX}/summary", headers=admin_a).json()["by_status"] == {"rotated": 1}
    assert "secrets_exposure.secret.status" in audit_actions(org_a[0], "secrets_exposure.")


def test_rbac_read_write_admin(client, org_a, admin_a):
    slug = org_a[1]
    readonly = user_headers(client, admin_a, slug, ["read-only"])
    engineer = user_headers(client, admin_a, slug, ["security-engineer"])
    assert client.get(f"{SX}/secrets", headers=readonly).status_code == 403
    assert client.get(f"{SX}/secrets", headers=engineer).status_code == 200
    assert _upload(client, readonly, "n.txt", b"x").status_code == 403
    assert _upload(client, engineer, "n.txt", (make("stripe_key")[1]).encode()).status_code == 201
    repo = {"name": "r", "url": "https://git.example.net/acme/r/archive/main.zip"}
    assert client.post(f"{SX}/repositories", headers=engineer, json=repo).status_code == 403
    assert client.post(f"{SX}/repositories", headers=admin_a, json=repo).status_code == 201


def test_tenant_isolation(client, org_a, admin_a, admin_b):
    _upload(client, admin_a, "n.txt", (make("gitlab_token")[1]).encode())
    (item,) = client.get(f"{SX}/secrets", headers=admin_a).json()["items"]
    assert client.get(f"{SX}/secrets", headers=admin_b).json()["items"] == []
    assert client.get(f"{SX}/secrets/{item['id']}", headers=admin_b).status_code == 404
    assert client.patch(f"{SX}/secrets/{item['id']}", headers=admin_b,
                        json={"status": "revoked"}).status_code == 404
    assert client.get(f"{SX}/secrets/{item['id']}/explain", headers=admin_b).status_code == 404
    assert client.get(f"{SX}/sightings", headers=admin_b).json()["items"] == []
    repo = client.post(f"{SX}/repositories", headers=admin_a,
                       json={"name": "only-a", "url": "https://git.example.net/a.zip"}).json()
    assert client.get(f"{SX}/repositories", headers=admin_b).json()["items"] == []
    assert client.patch(f"{SX}/repositories/{repo['id']}", headers=admin_b, json={"name": "x"}).status_code == 404
    assert client.post(f"{SX}/repositories/{repo['id']}/scan", headers=admin_b).status_code == 404
    assert client.get(f"{SX}/export?format=json", headers=admin_b).json()["items"] == []


def test_module_off_is_404(client, admin_a):
    enable("secrets_exposure", False)
    r = client.get(f"{SX}/secrets", headers=admin_a)
    assert r.status_code == 404 and r.json()["detail"] == "module_disabled"
    enable("secrets_exposure", True)
    assert client.get(f"{SX}/secrets", headers=admin_a).status_code == 200


def test_repository_validation_and_token_is_write_only(client, org_a, admin_a):
    bad = [{"name": "a", "url": "http://git.example.net/a.zip"},
           {"name": "a", "url": "https://user:pw@git.example.net/a.zip"},
           {"name": "a", "url": "https://git.example.net/a.zip", "mode": "svn"}]
    for body in bad:
        assert client.post(f"{SX}/repositories", headers=admin_a, json=body).status_code == 422, body
    token = "rt-" + make("generic_high_entropy")[0]
    r = client.post(f"{SX}/repositories", headers=admin_a,
                    json={"name": "acme-web", "url": "https://git.example.net/acme/web.zip", "token": token})
    assert r.status_code == 201 and r.json()["has_token"] is True and token not in r.text
    assert client.post(f"{SX}/repositories", headers=admin_a,
                       json={"name": "acme-web", "url": "https://git.example.net/b.zip"}).status_code == 409
    rid = r.json()["id"]
    assert token not in client.get(f"{SX}/repositories", headers=admin_a).text
    p = client.patch(f"{SX}/repositories/{rid}", headers=admin_a, json={"clear_token": True, "branch": "dev"})
    assert p.json()["has_token"] is False and p.json()["branch"] == "dev"
    assert client.delete(f"{SX}/repositories/{rid}", headers=admin_a).status_code == 204
    actions = audit_actions(org_a[0], "secrets_exposure.repository.")
    assert {"secrets_exposure.repository.create", "secrets_exposure.repository.update",
            "secrets_exposure.repository.delete"} <= set(actions)
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        from veyrs.models.audit import AuditLog
        rows = session.execute(select(AuditLog).where(AuditLog.organization_id == org_a[0])).scalars().all()
        assert all(token not in json.dumps(a.as_dict(), default=str) for a in rows)


def _queue(client, headers, **repo):  # noqa: ANN001, ANN003
    r = client.post(f"{SX}/repositories", headers=headers, json=repo)
    assert r.status_code == 201, r.text
    q = client.post(f"{SX}/repositories/{r.json()['id']}/scan", headers=headers)
    assert q.status_code == 202, q.text
    assert client.post(f"{SX}/repositories/{r.json()['id']}/scan", headers=headers).status_code == 409
    return r.json(), q.json()


def _run(org_id, job_id):  # noqa: ANN001
    with SessionLocal() as session:
        set_tenant(session, org_id)
        job = session.get(SecretScanJob, job_id)
        return jobs.run_repository_job(session, org_id, job).status


def test_repository_archive_scan_job_with_redirect_and_token_scoping(client, org_a, admin_a, monkeypatch):
    asset_id = make_asset(org_a[0], "arch-repo")
    value, line = make("github_token")
    token = "rt-" + make("generic_high_entropy")[0]
    archive = _zip({"web-main/settings.py": f"DEBUG=False\n{line}\n"})
    seen: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("authorization")))
        if request.url.host == "git.example.net":
            return httpx.Response(302, headers={"location": "https://codeload.example.org/acme/web.zip"})
        return httpx.Response(200, content=archive)

    checked: list[str] = []
    monkeypatch.setattr(net_guard, "check_url", lambda url, **kw: checked.append(url))
    monkeypatch.setattr(fetch, "TRANSPORT", httpx.MockTransport(handler))
    repo, job = _queue(client, admin_a, name="web", url="https://git.example.net/acme/web/archive/main.zip",
                       token=token, asset_id=str(asset_id))
    assert job["status"] == "queued"
    assert _run(org_a[0], job["id"]) == "done"
    assert seen[0] == ("https://git.example.net/acme/web/archive/main.zip", f"Bearer {token}")
    assert seen[1] == ("https://codeload.example.org/acme/web.zip", None)   # never forwarded cross-origin
    assert checked == [seen[0][0], seen[1][0]]                              # every hop checked
    detail = client.get(f"{SX}/scans/{job['id']}", headers=admin_a).json()
    assert detail["status"] == "done" and detail["hits"] == 1 and detail["findings"] == 1
    items = client.get(f"{SX}/secrets", headers=admin_a).json()["items"]
    sight = client.get(f"{SX}/secrets/{items[0]['id']}", headers=admin_a).json()["sightings"][0]
    assert (sight["source"], sight["repository"], sight["path"]) == ("repo", "web", "web-main/settings.py")
    repos = client.get(f"{SX}/repositories", headers=admin_a).json()["items"]
    assert repos[0]["last_status"] == "ok"


def test_repository_download_failure_is_recorded_without_the_token(client, org_a, admin_a, monkeypatch):
    token = "rt-" + make("generic_high_entropy")[0]
    monkeypatch.setattr(net_guard, "check_url", lambda url, **kw: None)
    monkeypatch.setattr(fetch, "TRANSPORT", httpx.MockTransport(lambda r: httpx.Response(404)))
    _, job = _queue(client, admin_a, name="gone", url="https://git.example.net/gone.zip", token=token)
    assert _run(org_a[0], job["id"]) == "failed"
    detail = client.get(f"{SX}/scans/{job['id']}", headers=admin_a)
    assert "HTTP 404" in detail.json()["error"] and token not in detail.text


def test_repository_byte_cap(client, org_a, admin_a, monkeypatch):
    monkeypatch.setattr(net_guard, "check_url", lambda url, **kw: None)
    monkeypatch.setattr(fetch, "TRANSPORT", httpx.MockTransport(
        lambda r: httpx.Response(200, content=b"z" * (1024 * 1024 + 10))))
    _, job = _queue(client, admin_a, name="huge", url="https://git.example.net/huge.zip", max_bytes=1024 * 1024)
    assert _run(org_a[0], job["id"]) == "failed"
    assert "limit" in client.get(f"{SX}/scans/{job['id']}", headers=admin_a).json()["error"]


def test_git_mode_uses_env_for_the_token_and_cleans_up(client, org_a, admin_a, monkeypatch):
    import os

    value, line = make("gitlab_token")
    token = "rt-" + make("generic_high_entropy")[0]
    calls: dict = {}

    class Done:
        returncode = 0
        stderr = b""

    def runner(argv, env, cwd, capture_output, timeout, check):  # noqa: ANN001
        calls.update(argv=argv, env=env, cwd=cwd, timeout=timeout)
        target = argv[-1]
        os.makedirs(os.path.join(target, "src"))
        os.makedirs(os.path.join(target, ".git"))
        with open(os.path.join(target, "src", "ci.yml"), "w") as fh:
            fh.write(f"stages: [build]\n{line}\n")
        with open(os.path.join(target, ".git", "config"), "w") as fh:
            fh.write(line)
        return Done()

    monkeypatch.setattr(net_guard, "check_url", lambda url, **kw: None)
    monkeypatch.setattr(fetch, "GIT_RUNNER", runner)
    _, job = _queue(client, admin_a, name="g", url="https://git.example.net/acme/g.git", mode="git",
                    branch="main", token=token)
    assert _run(org_a[0], job["id"]) == "done"
    argv, env = calls["argv"], calls["env"]
    assert argv[:7] == ["git", "clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet"]
    assert "--branch" in argv and "main" in argv and argv[-2] == "https://git.example.net/acme/g.git"
    assert all(token not in a for a in argv)
    assert env["GIT_CONFIG_VALUE_0"] == f"Authorization: Bearer {token}"
    assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GIT_ALLOW_PROTOCOL"] == "https"
    assert not os.path.exists(calls["cwd"])                                  # temp dir removed
    detail = client.get(f"{SX}/scans/{job['id']}", headers=admin_a).json()
    assert detail["hits"] == 1                                               # .git/ not scanned


def test_scan_queued_job_runs_this_tenants_queue(client, org_a, admin_a, monkeypatch):
    value, line = make("slack_token")
    monkeypatch.setattr(net_guard, "check_url", lambda url, **kw: None)
    monkeypatch.setattr(fetch, "TRANSPORT", httpx.MockTransport(
        lambda r: httpx.Response(200, content=_zip({"a.txt": line}))))
    _, job = _queue(client, admin_a, name="q", url="https://git.example.net/q.zip")
    summary = jobs.scan_queued()
    assert "repository scans done" in summary
    assert client.get(f"{SX}/scans/{job['id']}", headers=admin_a).json()["status"] == "done"
    assert "folded across" in jobs.sync_findings()


def test_rules_guidance_and_export_endpoints(client, admin_a):
    rules_out = client.get(f"{SX}/rules", headers=admin_a).json()
    assert {"aws_access_key_id", "private_key_pem", "generic_high_entropy"} <= {r["id"] for r in rules_out["items"]}
    assert client.get(f"{SX}/guidance?type=github-pat", headers=admin_a).json()["key"] == "github_token"
    _upload(client, admin_a, "n.txt", (make("stripe_key")[1]).encode())
    csv_text = client.get(f"{SX}/export?format=csv", headers=admin_a).text
    assert csv_text.splitlines()[0].startswith("id,type,preview")
    assert len(client.get(f"{SX}/export?format=json", headers=admin_a).json()["items"]) == 1
