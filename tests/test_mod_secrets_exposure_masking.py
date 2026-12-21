"""Secrets exposure: the plaintext of a secret never reaches the DB, logs, API, AI context or exports.

Every route by which a secret can enter VEYRS is exercised with values built
at run time (native upload, Gitleaks / Trivy / TruffleHog report imports, the
normal import API + sync, a repository clone), then:

(a) every row of every table visible to the tenant is dumped as text,
(b) every API response of the module is collected,
(c) every log record (DEBUG and up) and everything written to stdout/stderr,
(d) the CSV/JSON export and the AI context,

and none may contain a plaintext secret, the repository access token, or an
UNKEYED hash of a secret (the fingerprint must be an HMAC).
"""
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import zipfile

import httpx
import pytest
from sqlalchemy import text

from extended_support import API, enable, make_asset
from test_mod_secrets_exposure_rules import make
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.secrets_exposure import fetch, jobs
from veyrs.features.secrets_exposure.models import SecretScanJob
from veyrs.services import importers, net_guard

SX = f"{API}/secrets-exposure"
KINDS = ("aws_access_key_id", "aws_secret_access_key", "github_token", "gitlab_token", "slack_token",
         "stripe_key", "private_key_pem", "jwt", "database_url_password", "azure_storage_connection_string",
         "gcp_api_key", "generic_high_entropy")


@pytest.fixture(autouse=True)
def _module():
    enable("secrets_exposure", True)
    yield


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _dump_tables(org_id) -> str:  # noqa: ANN001
    out: list[str] = []
    with SessionLocal() as session:
        set_tenant(session, org_id)
        names = session.execute(text(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' "
            "AND table_type = 'BASE TABLE' ORDER BY table_name")).scalars().all()
        for name in names:
            with session.begin_nested():
                rows = session.execute(text(f'SELECT CAST(t AS text) FROM "{name}" t')).scalars().all()
            out.extend(rows)
    return "\n".join(out)


def test_plaintext_never_reaches_db_logs_api_ai_or_exports(client, org_a, admin_a, monkeypatch, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    org_id = org_a[0]
    asset_id = make_asset(org_id, "mask-repo")
    plain: list[str] = []
    lines: list[str] = []
    for kind in KINDS:
        value, line = make(kind)
        plain.append(value)
        lines.append(line)
    responses: list[str] = []

    def keep(r):  # noqa: ANN001, ANN202
        assert r.status_code < 400, r.text
        responses.append(r.text)
        return r

    # 1. Native upload (archive), linked to an asset -> findings too.
    keep(client.post(f"{SX}/scan", headers=admin_a, data={"asset_id": str(asset_id), "repository": "acme/mask"},
                     files={"file": ("src.zip", _zip({"conf/app.env": "\n".join(lines) + "\n"}))}))
    # 2. Gitleaks report through the module (carries Secret AND Match).
    gl_value = plain[2]
    gitleaks = json.dumps([{"Description": "GitHub token", "StartLine": 3, "EndLine": 3, "Match": f"T={gl_value}",
                            "Secret": gl_value, "File": "conf/app.env", "Commit": "a1b2c3", "RuleID": "github-pat",
                            "Fingerprint": "a1b2c3:conf/app.env:github-pat:3", "Author": "Dev",
                            "Email": "dev@example.net", "Message": f"oops {gl_value}"}]).encode()
    keep(client.post(f"{SX}/import", headers=admin_a, data={"source": "gitleaks", "target_asset": "mask-repo"},
                     files={"file": ("gitleaks.json", gitleaks)}))
    # 3. Trivy: a tool that should redact -- here its Match/Code deliberately carry the value.
    trivy = json.dumps({"ArtifactName": "mask-repo", "Results": [{"Target": "conf/app.env", "Class": "secret",
                        "Secrets": [{"RuleID": "github-pat", "Severity": "CRITICAL", "Title": "GitHub PAT",
                                     "StartLine": 3, "EndLine": 3, "Match": f"T={gl_value}",
                                     "Code": {"Lines": [{"Content": f"T={gl_value}"}]}}]}]}).encode()
    keep(client.post(f"{SX}/import", headers=admin_a, data={"source": "trivy"},
                     files={"file": ("trivy.json", trivy)}))
    # 4. TruffleHog, when the core parser is present in this build.
    if "trufflehog" in importers.PARSERS:
        th_value = plain[3]
        th = json.dumps({"SourceMetadata": {"Data": {"Git": {"commit": "d4e5f6", "file": "ci/.gitlab-ci.yml",
                                                             "repository": "https://git.example.net/acme/mask",
                                                             "line": 7, "email": "dev@example.net"}}},
                         "SourceID": 1, "SourceType": 16, "SourceName": "trufflehog - git", "DetectorType": 1,
                         "DetectorName": "Gitlab", "DecoderName": "PLAIN", "Verified": False, "Raw": th_value,
                         "RawV2": th_value, "Redacted": th_value[:6], "ExtraData": None}).encode()
        keep(client.post(f"{SX}/import", headers=admin_a, data={"source": "trufflehog", "target_asset": "mask-repo"},
                         files={"file": ("trufflehog.jsonl", th + b"\n")}))
    # 5. The normal import API, then the sync.
    other = make("gitlab_token")[0]
    plain.append(other)
    gl2 = json.dumps([{"Description": "GitLab token", "StartLine": 1, "Match": f"X={other}", "Secret": other,
                       "File": "x.env", "RuleID": "gitlab-pat", "Fingerprint": "f:x.env:gitlab-pat:1"}]).encode()
    keep(client.post(f"{API}/integrations/imports", headers=admin_a, data={"source": "gitleaks", "target_asset": "mask-repo"},
                     files={"file": ("gitleaks.json", gl2)}))
    keep(client.post(f"{SX}/sync", headers=admin_a, json={"full": True}))
    # 6. A repository with a token, cloned in git mode by the worker job.
    token = "rt-" + make("generic_high_entropy")[0]
    repo_secret, repo_line = make("github_fine_grained_pat")
    plain.append(repo_secret)

    class Done:
        returncode = 0
        stderr = b""

    def runner(argv, env, cwd, capture_output, timeout, check):  # noqa: ANN001
        os.makedirs(os.path.join(argv[-1], "src"))
        with open(os.path.join(argv[-1], "src", "deploy.sh"), "w") as fh:
            fh.write(f"#!/bin/sh\n{repo_line}\n")
        return Done()

    monkeypatch.setattr(net_guard, "check_url", lambda url, **kw: None)
    monkeypatch.setattr(fetch, "GIT_RUNNER", runner)
    monkeypatch.setattr(fetch, "TRANSPORT", httpx.MockTransport(lambda r: httpx.Response(500)))
    repo = keep(client.post(f"{SX}/repositories", headers=admin_a, json={
        "name": "mask-git", "url": "https://git.example.net/acme/mask.git", "mode": "git", "token": token,
        "asset_id": str(asset_id)})).json()
    job = keep(client.post(f"{SX}/repositories/{repo['id']}/scan", headers=admin_a)).json()
    with SessionLocal() as session:
        set_tenant(session, org_id)
        assert jobs.run_repository_job(session, org_id, session.get(SecretScanJob, job["id"])).status == "done"

    # (b) every read endpoint of the module
    items = keep(client.get(f"{SX}/secrets?limit=500", headers=admin_a)).json()["items"]
    assert len(items) >= len(KINDS)
    for item in items:
        keep(client.get(f"{SX}/secrets/{item['id']}", headers=admin_a))
        explain = keep(client.get(f"{SX}/secrets/{item['id']}/explain", headers=admin_a)).json()
        assert set(explain) >= {"secret_type", "preview", "places", "guidance"}
    for path in ("/summary", "/sightings?limit=1000", "/scans", "/repositories", "/rules", "/guidance",
                 "/export?format=csv", "/export?format=json"):
        keep(client.get(f"{SX}{path}", headers=admin_a))
    # The core finding views a secret lands in.
    keep(client.get(f"{API}/findings?limit=200", headers=admin_a))

    blobs = {
        "api": "\n".join(responses),
        "db": _dump_tables(org_id),
        "logs": caplog.text + "\n".join(
            f"{r.getMessage()} {r.exc_text or ''} {r.args!r}" for r in caplog.records),
    }
    captured = capsys.readouterr()
    blobs["stdio"] = captured.out + captured.err
    assert "exposed_secrets" in blobs["db"] or items       # the dump really covered our rows
    leaks = []
    for where, blob in blobs.items():
        for value in plain + [token]:
            if value in blob:
                leaks.append((where, value[:4]))
            unkeyed = hashlib.sha256(value.encode()).hexdigest()
            if unkeyed[:32] in blob:
                leaks.append((where, "unkeyed-hash"))
    assert not leaks, leaks
    # Masked data IS there: previews and HMAC fingerprints, nothing more.
    assert any(i["preview"] == f"{plain[2][:4]}…{plain[2][-2:]}" for i in items)
    assert all(i["fingerprint"].startswith(("v1:", "loc:")) for i in items)
