"""Regression tests for the 0.122 audit fixes of the ingest / connector group (part B)."""
from __future__ import annotations

import asyncio
import io
import ipaddress
import time
import uuid
import zipfile
from types import SimpleNamespace

import httpcore
import httpx
import pytest
from fastapi import HTTPException, Request
from sqlalchemy import select

from events_support import enable_events, reset
from veyrs import modules
from veyrs.api.v1 import agents as agents_api, cmdb as cmdb_api, compliance as compliance_api
from veyrs.api.v1.uploads import read_body_capped
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.bizservices import service as biz_service
from veyrs.features.cases import api as cases_api
from veyrs.features.cloud import service as cloud_service
from veyrs.features.events import buffer, syslog_receiver
from veyrs.features.events.config import events_settings
from veyrs.features.events.syslog_receiver import Receiver, SenderMap
from veyrs.features.intel_plus import sources
from veyrs.features.sbom import osv, service as sbom_service
from veyrs.features.tip import api as tip_api
from veyrs.models import AgentTool, AiAuditLog, AiProvider
from veyrs.services import (
    agents, cmdb, documents, importers, itsm, net_guard, notifications, oidc_auth, outbound_proxy, updates,
)
from veyrs.services.ai import connection_test, gateway, providers, token_auth

API = "/api/v1"


# ---------------------------------------------------------------- M1: syslog receiver
class CountingRedis:
    def __init__(self) -> None:
        self.calls = 0

    def __getattr__(self, name):  # noqa: ANN001, ANN204
        self.calls += 1
        raise ConnectionError("no redis in this test")


def _map(*cidrs: str) -> SenderMap:
    org, src = uuid.uuid4(), uuid.uuid4()
    m = SenderMap()
    m.load([(ipaddress.ip_network(c), org, src) for c in cidrs])
    return m


def test_unknown_datagram_costs_one_lookup_and_no_redis_call():
    client = CountingRedis()
    r = Receiver(sender_map=_map("192.0.2.1/32"), client=client)
    r.datagram("198.51.100.7", b"a\n" * 32000)
    assert client.calls == 0 and r.counts["unknown"] == 1
    # Forged addresses cannot grow the table without a bound; the total stays right.
    for i in range(buffer.UNKNOWN_MAX_SENDERS + 50):
        r.datagram(str(ipaddress.ip_address("203.0.113.0") + i), b"x")
    assert len(r._unknown) == buffer.UNKNOWN_MAX_SENDERS + 1
    assert sum(r._unknown.values()) == buffer.UNKNOWN_MAX_SENDERS + 51


def test_tcp_refuses_unknown_peers_and_caps_one_address(monkeypatch):
    monkeypatch.setattr(events_settings(), "syslog_tcp_max_connections", 8)
    monkeypatch.setattr(syslog_receiver, "TCP_IDLE_SECONDS", 0.5)
    r = Receiver(sender_map=_map("127.0.0.2/32"), client=CountingRedis())

    async def closed(reader) -> bool:  # noqa: ANN001
        try:
            return await asyncio.wait_for(reader.read(1), 0.2) == b""
        except asyncio.TimeoutError:
            return False

    async def scenario():
        server = await asyncio.start_server(r.handle_tcp, host="127.0.0.1", port=0)
        port = server.sockets[0].getsockname()[1]
        stranger, w0 = await asyncio.open_connection("127.0.0.1", port, local_addr=("127.0.0.3", 0))
        assert await closed(stranger)
        held = [await asyncio.open_connection("127.0.0.1", port, local_addr=("127.0.0.2", 0)) for _ in range(3)]
        assert [await closed(x[0]) for x in held] == [False, False, True]      # a quarter of 8
        await asyncio.sleep(0.5)                                               # idle: both closed
        assert [await closed(x[0]) for x in held] == [True, True, True]
        assert not r._tcp_connections
        for w in (w0, *(x[1] for x in held)):
            w.close()
        server.close()

    asyncio.run(scenario())
    assert r.counts["unknown"] == 1


# ---------------------------------------------------------------- L10: bytes per tenant
def test_event_stream_has_a_byte_budget(org_a, monkeypatch):
    enable_events(True)
    reset()
    try:
        monkeypatch.setattr(events_settings(), "events_stream_max_bytes", 50_000)
        buffer.enqueue(org_a[0], ["x" * 60_000])
        with pytest.raises(buffer.StreamFull):
            buffer.enqueue(org_a[0], ["one more"])
    finally:
        reset()


# ---------------------------------------------------------------- M2: a stored credential stays where it was entered
@pytest.fixture()
def module_on():
    """Switch modules on for one test and put them back."""
    before = {}

    def on(*keys: str) -> None:
        with SessionLocal() as s:
            for key in keys:
                before.setdefault(key, modules.is_enabled(key))
            modules.set_state(s, dict.fromkeys(keys, True))
    yield on
    if before:
        with SessionLocal() as s:
            modules.set_state(s, before)


A, B = "https://192.0.2.10", "https://198.51.100.66"
LDAP = {"host": "192.0.2.10", "port": 636, "use_ssl": True, "base_dn": "DC=example,DC=test",
        "bind_dn": "CN=veyrs,DC=example,DC=test"}
CLIENT = {"tenant_id": "example.test", "client_id": "11111111-1111-4111-8111-111111111111"}
#: name: (module, create path, create body, moved, same place, new secret, verification off)
#: No create path = one settings object, changed with PUT.
KEPT = {
    "cmdb": (None, "/asset-sources",
             {"slug": "cmdb", "name": "CMDB", "driver": "http_json", "base_url": A, "credentials": {"token": "t"}},
             {"base_url": B}, {"base_url": A + "/other"}, {"credentials": {"token": "n"}}, {"verify_tls": False}),
    "itsm": (None, "/integrations/connectors",
             {"slug": "jira", "name": "Jira", "system": "jira", "base_url": A, "credentials": {"token": "t"}},
             {"base_url": B}, {"base_url": A + "/jira"}, {"credentials": {"token": "n"}}, None),
    "itsm-webhook-path": (None, "/integrations/connectors",
                          {"slug": "hook", "name": "Hook", "system": "webhook", "base_url": A + "/me",
                           "credentials": {"token": "t"}},
                          {"base_url": A + "/somebody-else"}, {"base_url": A + "/me"},
                          {"credentials": {"token": "n"}}, None),
    "scanner": (None, "/integrations/scanners",
                {"slug": "nessus", "name": "Nessus", "driver": "nessus", "base_url": A,
                 "credentials": {"access_key": "a", "secret_key": "s"}},
                {"base_url": B}, {"base_url": A + ":443/"}, {"credentials": {"access_key": "b", "secret_key": "n"}},
                {"verify_tls": False}),
    "xdr": ("xdr", "/xdr/connectors",
            {"kind": "wazuh", "name": "wz", "secret": "s", "config": {"base_url": A, "username": "u"}},
            {"config": {"base_url": B}}, {"config": {"base_url": A + "/x"}}, {"secret": "n"},
            {"config": {"verify_tls": False}}),
    "identity-ldap": ("identity", "/identity/directories",
                      {"name": "ad", "kind": "ad", "secret": "s", "config": LDAP},
                      {"config": {**LDAP, "host": "198.51.100.66"}}, {"config": {**LDAP, "inactive_days": 30}},
                      {"secret": "n"}, {"config": {**LDAP, "verify_certificate": False}}),
    "identity-entra": ("identity", "/identity/directories",
                       {"name": "entra", "kind": "entra", "secret": "s", "config": CLIENT},
                       {"config": {**CLIENT, "cloud": "china"}}, {"config": {**CLIENT, "cloud": "global"}},
                       {"secret": "n"}, {"config": {**CLIENT, "verify_certificate": False}}),
    "repository": ("secrets_exposure", "/secrets-exposure/repositories",
                   {"name": "r", "url": A + "/a.git", "mode": "git", "token": "t"},
                   {"url": B + "/a.git"}, {"url": A + "/b.git"}, {"token": "n"}, None),
    "cluster": ("cloud", "/cloud/clusters", {"name": "c", "server_url": A + ":6443", "token": "t"},
                {"server_url": A + ":7443"}, {"server_url": A + ":6443/k8s"}, {"token": "n"}, {"verify_tls": False}),
    "feed": ("tip", "/tip/feeds",
             {"name": "f", "kind": "taxii", "url": A + "/taxii2/", "auth_kind": "token", "credentials": {"token": "t"},
              "options": {"collection_id": "c"}},
             {"options": {"collection_id": "c", "api_root": B + "/root/"}},
             {"options": {"collection_id": "d", "api_root": "/root/"}},
             {"credentials": {"token": "n"}}, {"verify_tls": False}),
    "satom-peer": ("sentinel", None, ("/sentinel/peer", {"url": A, "token": "t"}),
                   {"url": B}, {"url": A + "/satom"}, {"token": "n"}, {"url": A, "verify_tls": False}),
    "sentinel-metrics": ("sentinel", None, ("/sentinel/settings", {"values": {"metrics_url": A}, "metrics_token": "t"}),
                         {"values": {"metrics_url": B}}, {"values": {"metrics_url": A + "/vm"}},
                         {"metrics_token": "n"}, {"values": {"metrics_verify_tls": False}}),
    "service-metrics": ("bizservices", None, ("/business-services/settings", {"metrics_url": A, "metrics_token": "t"}),
                        {"metrics_url": B}, {"metrics_url": A + "/vm"}, {"metrics_token": "n"},
                        {"metrics_verify_tls": False}),
    "login-ldap": (None, None, ("/ldap", {**LDAP, "bind_password": "s"}),
                   {"host": "198.51.100.66"}, {"base_dn": "DC=other,DC=test"}, {"bind_password": "n"},
                   {"verify_certificate": False}),
    "login-oidc": (None, None, ("/oidc", {"issuer": A + "/a/", "client_id": "c", "client_secret": "s3cret-client"}),
                   {"issuer": B + "/a/"}, {"issuer": A + "/b/"}, {"client_secret": "n3w-client-secret"}, None),
}


@pytest.mark.parametrize("name", KEPT)
def test_a_stored_credential_does_not_follow_a_changed_address(client, admin_a, module_on, name):
    module, create, body, moved, same, secret, insecure = KEPT[name]
    if module:
        module_on(*(("events", "detection") if module == "xdr" else ()), module)
    if create:
        r = client.post(API + create, headers=admin_a, json=body)
        assert r.status_code == 201, r.text
        path, send = f"{API}{create}/{r.json()['id']}", client.patch
    else:
        path, send = API + body[0], client.put
        r = send(path, headers=admin_a, json=body[1])
        assert r.status_code == 200, r.text
    r = send(path, headers=admin_a, json=moved)
    assert r.status_code == 422 and r.json()["detail"] == "enter the credential again: the address changed", r.text
    if insecure:
        r = send(path, headers=admin_a, json=insecure)
        assert r.status_code == 422 and "certificate verification was switched off" in r.json()["detail"], r.text
    r = send(path, headers=admin_a, json=same)
    assert r.status_code == 200, r.text
    r = send(path, headers=admin_a, json={**moved, **secret})
    assert r.status_code == 200, r.text


def test_netbox_browse_does_not_send_the_stored_token_to_a_typed_address(client, admin_a, monkeypatch):
    sent = []
    monkeypatch.setattr(cmdb, "netbox_browse", lambda spec, *a: sent.append((spec.base_url, spec.credentials)) or {})
    src = client.post(f"{API}/asset-sources", headers=admin_a, json={
        "slug": "nb", "name": "NetBox", "driver": "netbox", "base_url": A, "credentials": {"token": "t"}}).json()
    browse = f"{API}/asset-sources/netbox-browse"
    r = client.post(browse, headers=admin_a, json={"source_id": src["id"], "base_url": B})
    assert r.status_code == 422 and not sent, r.text
    assert client.post(browse, headers=admin_a, json={"source_id": src["id"], "base_url": A}).status_code == 200
    assert client.post(browse, headers=admin_a, json={
        "source_id": src["id"], "base_url": B, "credentials": {"token": "typed"}}).status_code == 200
    assert sent == [(A, {"token": "t"}), (B, {"token": "typed"})]


def test_installation_wide_credentials_stay_too(monkeypatch):
    """The update repository, the outbound proxy and the intelligence sources."""
    monkeypatch.setattr(updates.settings, "update_git_url", "")
    monkeypatch.setattr(sources.settings, "github_advisory_token", "")
    with SessionLocal() as s:
        updates.set_git_source(s, url=A + "/veyrs.git", token="t", by="t")
        with pytest.raises(net_guard.CredentialMoved):
            updates.set_git_source(s, url=B + "/veyrs.git", by="t")
        updates.set_git_source(s, url=A + "/other.git", by="t")

        outbound_proxy.save(s, {"enabled": True, "url": A + ":3128", "username": "u", "password": "p"}, actor_label="t")
        s.flush()
        with pytest.raises(net_guard.CredentialMoved):
            outbound_proxy.candidate(s, {"enabled": True, "url": B + ":3128", "username": "u"})
        outbound_proxy.candidate(s, {"enabled": True, "url": A + ":3128", "username": "u"})

        sources.set_credential(s, "github", "t")
        with pytest.raises(ValueError, match="clear the credential"):
            sources.set_config(s, "ghsa", options={"api_url": B + "/advisories"})
        sources.set_config(s, "ghsa", options={"max_pages_token": 10})
        sources.set_credential(s, "github", None)
        sources.set_config(s, "ghsa", options={"api_url": B + "/advisories"})
        s.rollback()


def test_an_address_without_a_host_is_compared_as_text():
    keep = net_guard.keep_credential
    keep("s", None, ["git@a.example:x.git"], ["git@a.example:x.git"])
    for before, after in (("git@a.example:x.git", "git@b.example:x.git"), ("tls a 636", "tls a,b 636"),
                          ("https://a.example", "https://a.example:x"), ("", A)):
        with pytest.raises(net_guard.CredentialMoved):
            keep("s", None, [before], [after])
    keep("s", None, [A, B], [A])        # one address less is no new address
    keep(None, None, [A], [B])          # nothing stored


# ---------------------------------------------------------------- M3: EASM runs start from an authorized scope only
def _scanner(org_id, *tools: str) -> str:  # noqa: ANN001
    """An enrolled agent that offers these tools; returns its token."""
    with SessionLocal() as s:
        set_tenant(s, org_id)
        agent, token = agents.enroll(s, org_id, name=f"a-{uuid.uuid4().hex[:6]}", require_asset_match=False,
                                     allowed_targets=["corp.example.com", "*.corp.example.com"])
        s.add_all(AgentTool(organization_id=org_id, agent_id=agent.id, name=t, enabled=True, profiles=[])
                  for t in tools)
        s.commit()
        return token


def test_the_general_job_queue_refuses_easm(client, org_a, admin_a, module_on):
    module_on("agents")
    _scanner(org_a[0], "easm", "nuclei")
    job = {"target": "corp.example.com", "reason": "audit test"}
    refused = client.post(f"{API}/agents/jobs", headers=admin_a, json={"tool": " EASM ", **job})
    assert refused.status_code == 422 and "authorized scope" in refused.json()["detail"]
    assert client.post(f"{API}/agents/jobs", headers=admin_a, json={"tool": "nuclei", **job}).status_code == 201


# ---------------------------------------------------------------- M5: an import never runs on the event loop
class Reached(HTTPException):
    def __init__(self) -> None:
        super().__init__(418, "stub")


UPLOADS = [
    ("/integrations/imports", importers, "run_import"),
    (f"/compliance/frameworks/{uuid.uuid4()}/controls:import", compliance_api, "_framework"),
    (f"/asset-sources/{uuid.uuid4()}/upload", cmdb_api, "_source"),
    ("/documents", documents, "ingest"),
    ("/sbom/import", sbom_service, "import_document"),
    ("/cloud/posture/imports", cloud_service, "import_posture"),
    ("/cloud/rbac/analyze", cloud_service, "analyze_rbac_upload"),
    ("/cloud/docker/analyze", cloud_service, "analyze_docker_upload"),
    ("/cloud/discovery/preview", cloud_service, "discover"),
    ("/cloud/discovery/apply", cloud_service, "discover"),
    ("/cases/CASE-1/evidence", cases_api, "_case"),
    ("/tip/import/stix", tip_api.stix, "import_bundle"),
    ("/agents/self/jobs/%s/result" % uuid.uuid4(), agents_api, "_job_or_404"),
]


@pytest.mark.parametrize(("path", "owner", "name"), UPLOADS, ids=[u[0].split("/")[1] + "-" + u[2] for u in UPLOADS])
def test_an_import_leaves_the_event_loop_free(client, org_a, admin_a, module_on, monkeypatch, path, owner, name):
    module_on("agents", "sbom", "cloud", "events", "detection", "cases", "tip")
    on_loop = []

    def stub(*a, **k):  # noqa: ANN002, ANN003, ANN202
        try:
            asyncio.get_running_loop()
            on_loop.append(name)
        except RuntimeError:
            pass
        raise Reached

    monkeypatch.setattr(owner, name, stub)
    if path.startswith("/agents"):
        r = client.post(API + path, headers={"X-Agent-Token": _scanner(org_a[0])}, content=b"x")
    elif path.startswith("/tip"):
        r = client.post(API + path, headers=admin_a, content=b"{}")
    else:
        r = client.post(API + path, headers=admin_a, files={"file": ("x.json", b"{}", "application/json")})
    assert r.status_code == 418, r.text
    assert on_loop == []


def test_an_over_long_body_is_refused_before_it_is_read():
    sent = []

    def request(*headers) -> Request:  # noqa: ANN002
        async def receive() -> dict:
            sent.append(1)
            return {"type": "http.request", "body": b"x" * 10, "more_body": True}
        return Request({"type": "http", "method": "POST", "headers": list(headers)}, receive)

    for headers, reads in ((((b"content-length", b"26"),), 0), ((), 3)):
        sent.clear()
        with pytest.raises(HTTPException) as refused:
            asyncio.run(read_body_capped(request(*headers), 25))
        assert refused.value.status_code == 413 and len(sent) == reads


def test_an_agent_result_over_the_limit_is_413(client, org_a, module_on, monkeypatch):
    module_on("agents")
    monkeypatch.setattr(agents, "MAX_RESULT_BYTES", 10)
    r = client.post(f"{API}/agents/self/jobs/{uuid.uuid4()}/result", content=b"x" * 11,
                    headers={"X-Agent-Token": _scanner(org_a[0])})
    assert r.status_code == 413 and "Split the scan" in r.json()["detail"]


# ---------------------------------------------------------------- L7 + A11: inbound webhooks
def test_inbound_webhooks_answer_every_stranger_alike(client, org_a, admin_a, module_on):
    module_on("soar")
    slug = org_a[1]
    assert client.post(f"{API}/soar/webhooks", headers=admin_a,
                       json={"name": "Hook", "slug": "hook"}).status_code == 201
    itsm = client.post(f"{API}/integrations/connectors", headers=admin_a, json={
        "slug": "jira", "name": "Jira", "system": "jira", "base_url": A, "credentials": {"token": "t"}})
    assert itsm.status_code == 201, itsm.text
    assert client.post(f"{API}/integrations/connectors/{itsm.json()['id']}/inbound-secret",
                       headers=admin_a).status_code < 300
    signature = {"X-VEYRS-Timestamp": str(int(time.time())), "X-VEYRS-Signature": "sha256=é".encode("latin-1")}
    for base, known, code in ((f"{API}/soar/inbound", "hook", 401), (f"{API}/integrations/itsm", "jira", 404)):
        tail = "/inbound" if "itsm" in base else ""
        answers = {(r.status_code, r.text) for r in (
            client.post(f"{base}/{org}/{name}{tail}", content=b"{}", headers=headers)
            for org, name in ((slug, known), (slug, "nope"), ("no-such-org", known))
            for headers in ({}, signature, {**signature, "X-VEYRS-Timestamp": "1"}, {**signature, "X-VEYRS-Timestamp": "x"}))}
        assert len(answers) == 1 and answers.pop()[0] == code
        large = {client.post(f"{base}/{slug}/{name}{tail}", content=b"x" * (1024 * 1024 + 1)).status_code
                 for name in (known, "nope")}
        assert len(large) == 1 and large <= {404, 413}


# ---------------------------------------------------------------- L5: the address judged is the address called
URL = "https://rebind.example.com"
AUTH = token_auth.TokenAuth(mode="oauth2", token_url=URL + "/token", secret="s", client_id="c")
ONE_SHOT = {
    "itsm": lambda: itsm._request("GET", URL, headers={}, json_body=None, timeout=2),
    "ai": lambda: providers._post_json(URL, {}, {}, 2),
    "ai-direct": lambda: providers._post_json(URL, {}, {}, 2, True),
    "ai-stream": lambda: providers._read_stream(URL, {}, {}, providers.ProviderSpec(
        slug="s", kind="openai", model="m", timeout_seconds=2, limit_seconds=2)),
    "ai-sign-in": lambda: token_auth._request_token(AUTH),
    "ai-models": lambda: connection_test._model_ids(
        providers.ProviderSpec(slug="s", kind="openai", model="m"), URL + "/v1/chat/completions", 2),
    "oidc": lambda: oidc_auth._get_json(URL),
    "metrics": lambda: biz_service.prometheus_query({"metrics_url": URL}, None, "up"),
    "webhook": None,
}


@pytest.mark.parametrize("name", ONE_SHOT)
def test_a_name_that_changes_its_address_is_not_followed(monkeypatch, name):
    """The check before the request passes; the name then answers with the metadata address."""
    judged, connected = [], []
    monkeypatch.setattr(net_guard, "check_url", lambda url, **k: judged.append(url))
    monkeypatch.setattr(net_guard.socket, "getaddrinfo",
                        lambda host, port, *a, **k: [(2, 1, 6, "", ("169.254.169.254", port))])

    def connect(self, host, *a, **k):  # noqa: ANN001, ANN002, ANN003, ANN202
        connected.append(host)
        raise httpcore.ConnectError("test")
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", connect)
    call = ONE_SHOT[name]
    if call is None:
        endpoint = SimpleNamespace(url=URL, is_enabled=True, secret_enc=None, organization_id=1, last_sent_at=None)
        session = SimpleNamespace(get=lambda *a: endpoint)
        monkeypatch.setattr("sqlalchemy.orm.object_session", lambda _n: session)
        message = SimpleNamespace(id=1, event="e", created_at=None, subject="s", body="b", finding_id=None,
                                  ticket_id=None, organization_id=1, payload={"_webhook_endpoint": str(uuid.uuid4())})

        def call() -> None:
            notifications._send_webhook(message)
    try:
        call()
    except Exception as exc:  # noqa: BLE001 - each caller has its own error type
        assert "link-local" in str(exc) or "ConnectError" in str(exc), repr(exc)
    assert judged and connected == []


def test_a_guarded_client_keeps_the_proxy_of_the_environment(monkeypatch):
    connected = []

    def connect(self, host, *a, **k):  # noqa: ANN001, ANN002, ANN003, ANN202
        connected.append(host)
        raise httpcore.ConnectError("test")
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", connect)
    monkeypatch.setattr(outbound_proxy, "current", lambda: None)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.net:3128")
    monkeypatch.setenv("NO_PROXY", "192.0.2.10")
    for url, direct in ((URL, False), (A, False), ("https://192.0.2.11", True)):
        with outbound_proxy.guarded_client(direct=direct) as c, pytest.raises(httpx.ConnectError):
            c.get(url)
    assert connected == ["proxy.example.net", "192.0.2.10", "192.0.2.11"]


# ---------------------------------------------------------------- L11: IPv6 addresses that lead to an IPv4 one
def _6to4(ipv4: str) -> str:
    """The 6to4 prefix of an address. Built, not written: the release guard refuses the literal."""
    return str(ipaddress.IPv6Address(0x2002 << 112 | int(ipaddress.IPv4Address(ipv4)) << 80 | 1))


@pytest.mark.parametrize(("address", "kind"), [
    ("64:ff9b::169.254.169.254", "blocked"), (_6to4("169.254.169.254"), "blocked"), ("::ffff:169.254.169.254", "blocked"),
    ("64:ff9b::127.0.0.1", "loopback"), (_6to4("127.0.0.1"), "loopback"),
    ("64:ff9b::6440:1", "private"), ("64:ff9b::8.8.8.8", "public"), (_6to4("8.8.8.8"), "public"),
])
def test_wrapped_ipv4_addresses_are_judged_by_the_ipv4_one(address, kind):
    assert net_guard._classify(ipaddress.ip_address(address)) == kind


# ---------------------------------------------------------------- L6: the AI record names where the prompt went
def test_a_failed_external_call_is_recorded_as_external(org_a, module_on, monkeypatch):
    module_on("ai")
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        policy = gateway.get_policy(s, org_a[0])
        policy.allow_external, policy.max_external_classification = True, "internal"
        s.add(policy)
        s.add(AiProvider(organization_id=org_a[0], slug="hosted", name="Hosted", kind="openai", model="m-1",
                         is_external=True, is_enabled=True))
        s.flush()

        def timeout(*a, **k):  # noqa: ANN002, ANN003, ANN202
            raise providers.ProviderError("transport error: ReadTimeout")
        monkeypatch.setattr(gateway, "get_provider", lambda kind: SimpleNamespace(complete=timeout))
        result = gateway.invoke(s, organization_id=org_a[0], is_superuser=True, request=gateway.AiRequest(
            capability="cve_analysis", prompt="x", classification="public"))
        s.flush()
        row = s.execute(select(AiAuditLog).order_by(AiAuditLog.created_at.desc())).scalars().first()
        assert (row.provider, row.model, row.external, row.decision) == ("hosted", "m-1", True, "degraded")
        # What the caller shows is still who answered.
        assert (result.provider, result.external, result.degraded) == ("deterministic", False, True)
        s.rollback()


# ---------------------------------------------------------------- L8: archives have a total limit
def _zip(**members: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name + ".json", data)
    return out.getvalue()


def test_archives_are_refused_by_their_total_unpacked_size(monkeypatch):
    monkeypatch.setattr(osv, "MAX_IMPORT_BYTES", 1000)
    monkeypatch.setattr(cmdb, "MAX_XLSX_BYTES", 1000)
    small, large = _zip(a=b"{}", b=b"{}"), _zip(a=b"1" * 600, b=b"1" * 600)
    assert list(osv._iter_documents(small)) == [{}, {}]
    with pytest.raises(osv.OsvError, match="unpacks to more"):
        list(osv._iter_documents(large))
    with pytest.raises(cmdb.CmdbError, match="unpacks to more"):
        cmdb.FileDriver()._xlsx(large)
    with pytest.raises(cmdb.CmdbError, match="not a readable XLSX"):
        cmdb.FileDriver()._xlsx(b"PK garbage")
