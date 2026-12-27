"""Identity exposure API: module switch, directories (secret write-only), collection,
principals, privileged inventory, detections, policies, RBAC, audit, tenant isolation."""
from __future__ import annotations

import logging
import secrets as pysecrets

import pytest
from sqlalchemy import text

from extended_support import API, audit_actions, enable, make_asset, user_headers
from test_mod_identity_collect import ad_config, ad_factory, ad_tokens, dump_identity_tables
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.identity import graph_collector, ldap_collector

ID = f"{API}/identity"


@pytest.fixture(autouse=True)
def _module_on():
    enable("identity", True)
    yield
    enable("identity", True)
    ldap_collector.CONNECTION_FACTORY = None
    graph_collector.TRANSPORT = None


def _create(client, headers, tokens, **extra):  # noqa: ANN001,ANN003,ANN202
    body = {"name": extra.pop("name", "corp-ad"), "kind": "ad", "config": ad_config(),
            "secret": tokens["bind"], "collect_interval_hours": 12, **extra}
    return client.post(f"{ID}/directories", headers=headers, json=body)


def test_module_off_answers_404(client, admin_a):
    enable("identity", False)
    for path in ("/summary", "/directories", "/principals", "/detections", "/privileged", "/policies"):
        r = client.get(ID + path, headers=admin_a)
        assert r.status_code == 404 and r.json()["detail"] == "module_disabled", path


def test_directory_crud_validation_and_secret_is_write_only(client, org_a, admin_a):
    tokens = ad_tokens()
    r = _create(client, admin_a, tokens)
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["secret_set"] is True and tokens["bind"] not in r.text and "secret_enc" not in d
    assert _create(client, admin_a, tokens).status_code == 409
    bad = [
        {"kind": "ad", "config": {**ad_config(), "host": "ldaps://dc.example.test"}},
        {"kind": "ad", "config": {**ad_config(), "base_dn": ""}},
        {"kind": "ad", "config": {**ad_config(), "port": 70000}},
        {"kind": "ad", "config": {**ad_config(), "use_ssl": True, "start_tls": True}},
        {"kind": "ad", "config": {**ad_config(), "admin_group_pattern": "adm-(.+)"}},
        {"kind": "ad", "config": {**ad_config(), "surprise": 1}},
        {"kind": "entra", "config": {"tenant_id": "x y", "client_id": "nope"}},
        {"kind": "ftp", "config": {}},
    ]
    for i, payload in enumerate(bad):
        r = client.post(f"{ID}/directories", headers=admin_a, json={"name": f"bad-{i}", **payload})
        assert r.status_code == 422, (payload, r.text)
    listing = client.get(f"{ID}/directories", headers=admin_a)
    assert listing.status_code == 200 and tokens["bind"] not in listing.text
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        stored = session.execute(text("SELECT secret_enc FROM identity_directories WHERE id = :i"),
                                 {"i": d["id"]}).scalar_one()
    assert stored.startswith(("v1:", "vault:", "vm1:")) and tokens["bind"] not in stored
    p = client.patch(f"{ID}/directories/{d['id']}", headers=admin_a,
                     json={"collect_interval_hours": 0, "config": ad_config(inactive_days=30)})
    assert p.status_code == 200 and p.json()["config"]["inactive_days"] == 30
    p = client.patch(f"{ID}/directories/{d['id']}", headers=admin_a, json={"clear_secret": True})
    assert p.json()["secret_set"] is False
    assert client.delete(f"{ID}/directories/{d['id']}", headers=admin_a).status_code == 204
    assert client.get(f"{ID}/directories", headers=admin_a).json()["items"] == []
    actions = audit_actions(org_a[0], "identity.")
    assert {"identity.directory.create", "identity.directory.update", "identity.directory.delete"} <= set(actions)
    assert tokens["bind"] not in dump_identity_tables(org_a[0])


def test_collect_and_read_everything_through_the_api(client, org_a, admin_a, caplog):
    tokens = ad_tokens()
    ldap_collector.CONNECTION_FACTORY = ad_factory(tokens)
    make_asset(org_a[0], "web01", asset_type="server")
    d = _create(client, admin_a, tokens).json()
    t = client.post(f"{ID}/directories/{d['id']}/test", headers=admin_a)
    assert t.status_code == 200 and t.json()["ok"] is True
    caplog.set_level(logging.DEBUG)
    r = client.post(f"{ID}/directories/{d['id']}/collect", headers=admin_a)
    assert r.status_code == 200 and r.json()["status"] == "ok", r.text
    assert r.json()["counts"]["user"] >= 10

    summary = client.get(f"{ID}/summary", headers=admin_a).json()
    assert summary["tier0"] >= 2 and summary["open_detections"].get("critical", 0) >= 1
    assert summary["top_exposure"][0]["exposure_score"] >= summary["top_exposure"][-1]["exposure_score"]

    page = client.get(f"{ID}/principals", headers=admin_a, params={"kind": "user", "privileged": True}).json()
    names = {i["name"] for i in page["items"]}
    assert {"alice", "carol", "svc_backup"} <= names and "bob" not in names
    svc = client.get(f"{ID}/principals", headers=admin_a, params={"service_account": True}).json()
    assert {"svc_sql", "svc_backup"} <= {i["name"] for i in svc["items"]}
    found = client.get(f"{ID}/principals", headers=admin_a, params={"q": "CAROL"}).json()["items"]
    carol = client.get(f"{ID}/principals/{found[0]['id']}", headers=admin_a).json()
    assert [g["name"] for g in carol["groups"]] == ["Nested L2"]
    assert {"Nested L2", "Tier0 Ops", "Domain Admins", "Administrators"} <= {g["name"] for g in carol["transitive_groups"]}
    da = next(g for g in carol["transitive_groups"] if g["name"] == "Domain Admins")
    assert da["depth"] == 3 and da["path"] == ["Nested L2", "Tier0 Ops", "Domain Admins"]
    assert carol["exposure_explanation"] and any(x["kind"] == "deep_nesting" for x in carol["detections"])

    privileged = client.get(f"{ID}/privileged", headers=admin_a).json()["items"]
    assert privileged[0]["tier0"] and all(i["kind"] not in ("group", "role") for i in privileged)

    dets = client.get(f"{ID}/detections", headers=admin_a, params={"severity": "critical"}).json()
    assert dets["total"] >= 1 and all(i["severity"] == "critical" for i in dets["items"])
    every = client.get(f"{ID}/detections", headers=admin_a, params={"status": "all", "limit": 1000}).json()
    one = every["items"][0]
    assert client.patch(f"{ID}/detections/{one['id']}", headers=admin_a,
                        json={"status": "accepted"}).status_code == 422          # acceptance needs a reason
    ok = client.patch(f"{ID}/detections/{one['id']}", headers=admin_a,
                      json={"status": "accepted", "note": "compensating control in place"})
    assert ok.status_code == 200 and ok.json()["status"] == "accepted" and ok.json()["status_by_label"]
    policies = client.get(f"{ID}/policies", headers=admin_a, params={"kind": "trust"}).json()["items"]
    assert policies[0]["name"] == "partner.example"

    actions = set(audit_actions(org_a[0], "identity."))
    assert {"identity.directory.test", "identity.directory.collect", "identity.detection.accepted"} <= actions
    # nothing secret anywhere: responses, database, logs
    responses = " ".join(client.get(f"{ID}{p}", headers=admin_a).text for p in
                         ("/summary", "/directories", "/principals?limit=500", "/privileged",
                          "/detections?status=all&limit=1000", "/policies"))
    blob = responses + carol.__repr__() + dump_identity_tables(org_a[0]) + caplog.text
    for value in tokens.values():
        assert value not in blob
    assert "unicodePwd" not in blob and "supplementalCredentials" not in blob


def test_rbac_read_write_admin(client, org_a, admin_a):
    tokens = ad_tokens()
    ldap_collector.CONNECTION_FACTORY = ad_factory(tokens)
    d = _create(client, admin_a, tokens).json()
    reader = user_headers(client, admin_a, org_a[1], ["security-engineer"])     # identity:read
    manager = user_headers(client, admin_a, org_a[1], ["security-manager"])     # identity:read+write
    nobody = user_headers(client, admin_a, org_a[1], ["read-only"])             # no identity permission
    assert client.get(f"{ID}/summary", headers=reader).status_code == 200
    assert client.get(f"{ID}/summary", headers=nobody).status_code == 403
    assert client.post(f"{ID}/directories/{d['id']}/collect", headers=reader).status_code == 403
    assert _create(client, reader, tokens, name="x").status_code == 403
    assert _create(client, manager, tokens, name="y").status_code == 403          # directories are admin
    assert client.delete(f"{ID}/directories/{d['id']}", headers=manager).status_code == 403
    assert client.post(f"{ID}/directories/{d['id']}/collect", headers=manager).status_code == 200
    det = client.get(f"{ID}/detections", headers=reader).json()["items"][0]
    assert client.patch(f"{ID}/detections/{det['id']}", headers=reader,
                        json={"status": "resolved"}).status_code == 403
    assert client.patch(f"{ID}/detections/{det['id']}", headers=manager,
                        json={"status": "resolved"}).status_code == 200


def test_tenant_isolation(client, org_a, admin_a, admin_b):
    tokens = ad_tokens()
    ldap_collector.CONNECTION_FACTORY = ad_factory(tokens)
    d = _create(client, admin_a, tokens).json()
    client.post(f"{ID}/directories/{d['id']}/collect", headers=admin_a)
    principal = client.get(f"{ID}/principals", headers=admin_a).json()["items"][0]
    detection = client.get(f"{ID}/detections", headers=admin_a).json()["items"][0]
    assert client.get(f"{ID}/directories", headers=admin_b).json()["items"] == []
    assert client.get(f"{ID}/principals", headers=admin_b).json() == {"total": 0, "items": []}
    assert client.get(f"{ID}/detections", headers=admin_b).json()["total"] == 0
    assert client.get(f"{ID}/privileged", headers=admin_b).json()["items"] == []
    assert client.get(f"{ID}/policies", headers=admin_b).json()["items"] == []
    assert client.get(f"{ID}/principals/{principal['id']}", headers=admin_b).status_code == 404
    assert client.patch(f"{ID}/detections/{detection['id']}", headers=admin_b,
                        json={"status": "resolved"}).status_code == 404
    for verb, path in (("post", "/collect"), ("post", "/test"), ("delete", "")):
        r = getattr(client, verb)(f"{ID}/directories/{d['id']}{path}", headers=admin_b)
        assert r.status_code == 404, (verb, path)
    assert client.patch(f"{ID}/directories/{d['id']}", headers=admin_b, json={"enabled": False}).status_code == 404
    summary = client.get(f"{ID}/summary", headers=admin_b).json()
    assert summary["privileged"] == 0 and summary["directories"] == []


def test_failed_test_connection_reports_without_the_secret(client, admin_a):
    password = "Wrong-" + pysecrets.token_urlsafe(10)

    def broken(cfg, pw):  # noqa: ANN001,ANN202
        raise RuntimeError(f"refused for {pw}")
    ldap_collector.CONNECTION_FACTORY = broken
    d = _create(client, admin_a, {"bind": password}).json()
    r = client.post(f"{ID}/directories/{d['id']}/test", headers=admin_a)
    assert r.status_code == 200 and r.json()["ok"] is False and password not in r.text
    c = client.post(f"{ID}/directories/{d['id']}/collect", headers=admin_a)
    assert c.json()["status"] == "failed" and password not in c.text
    listing = client.get(f"{ID}/directories", headers=admin_a).json()["items"][0]
    assert listing["last_status"] == "failed" and "[redacted]" in listing["last_error"]
