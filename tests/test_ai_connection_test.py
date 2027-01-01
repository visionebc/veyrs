"""*Test connection* of an AI provider, and gateways with a path of their own.

No test here reaches the network: `httpx` is replaced by a small gateway.
"""
from __future__ import annotations

import json
import uuid
from urllib.parse import urlsplit

import httpx
import pytest
from sqlalchemy import select

from tests.conftest import stream_through, through_httpx
from veyrs.db import SessionLocal, set_tenant
from veyrs.models.ai import AiProvider
from veyrs.models.audit import AuditLog
from veyrs.security import secrets as secretstore
from veyrs.services import net_guard, outbound_proxy
from veyrs.services.ai import connection_test, token_auth
from veyrs.services.ai.providers import OpenAICompatibleProvider, ProviderError, ProviderSpec, chat_url

HOST = "https://gw.example.com"


class Answer:
    def __init__(self, status_code, body):
        self.status_code, self._body, self.headers = status_code, body, {}

    def read(self):
        pass

    def json(self):
        return self._body


class Stream(Answer):
    """Server-sent events, as a gateway that streams writes them."""
    def __init__(self, *events):
        super().__init__(200, None)
        self.headers, self._events = {"content-type": "text/event-stream; charset=utf-8"}, events

    def iter_lines(self):
        for event in self._events:
            yield "data: " + (event if isinstance(event, str) else json.dumps(event))
            yield ""


@pytest.fixture
def gateway(monkeypatch):
    """Serves ``model`` at ``path``; everything else is 404 ``{"error": "Not Found"}``."""
    class Gateway:
        path, model, refuse, posts = "/ai/m", "m", None, []

    gw = Gateway()
    gw.posts = []

    def post(url, **kw):
        gw.posts.append((url, kw))
        if url.endswith("/token"):
            return Answer(200, {"access_token": "tok", "expires_in": 300})
        if gw.refuse:
            return gw.refuse
        if urlsplit(url).path != gw.path + "/chat/completions":
            return Answer(404, {"error": "Not Found"})
        if kw["json"]["model"] != gw.model:
            return Answer(404, {"message": "unknown"})
        return Answer(200, {"choices": [{"message": {"content": "pong"}}]})

    def get(url, **kw):
        if urlsplit(url).path == gw.path + "/models":
            return Answer(200, {"data": [{"id": gw.model}]})
        return Answer(404, {})

    through_httpx(monkeypatch)
    monkeypatch.setattr(httpx, "post", post)
    monkeypatch.setattr(httpx, "stream", stream_through(post))
    monkeypatch.setattr(httpx, "get", get)
    monkeypatch.setattr(net_guard, "check_url", lambda *a, **k: None)
    token_auth.invalidate()
    yield gw
    token_auth.invalidate()


def _spec(base_url, auth=None):
    return ProviderSpec(slug="k", kind="openai_compatible", model="m", base_url=base_url,
                        api_key="sk-static", auth=auth)


@pytest.mark.parametrize("base,expected", [
    ("https://api.openai.com", "https://api.openai.com/v1/chat/completions"),
    (f"{HOST}/ai/m/", f"{HOST}/ai/m/v1/chat/completions"),
    (f"{HOST}/ai/m/v1", f"{HOST}/ai/m/v1/chat/completions"),
    (f"{HOST}/ai/m/chat/completions", f"{HOST}/ai/m/chat/completions"),
])
def test_base_url_is_a_server_address_or_the_full_endpoint(base, expected):
    assert chat_url(base) == expected


@pytest.mark.parametrize("serves", ["/ai/m", "/ai/m/v1", "/ai/m/openai/v1", "/ai/v1", "/v1"])
@pytest.mark.parametrize("typed", ["/ai/m", "/ai/m/openai/v1", "/ai/m/chat/completions"])
def test_the_right_path_is_found_from_any_address_typed(gateway, typed, serves):
    gateway.path = serves
    result = connection_test.run(_spec(HOST + typed))
    right = f"{HOST}{serves}/chat/completions"
    assert result["ok"] is True
    assert result.get("base_url_found", chat_url(HOST + typed)) == right
    assert all(url.startswith(HOST + "/") for url, _ in gateway.posts), "never another host"


def test_a_wrong_model_id_is_named_not_changed(gateway):
    gateway.model = "org/M"
    result = connection_test.run(_spec(f"{HOST}/ai/m/chat/completions"))
    assert result["ok"] is False and "base_url_found" not in result
    assert "offers these model IDs, use one as Model: org/M" in result["error"]


def test_no_address_answers(gateway):
    gateway.path = "/elsewhere"
    error = connection_test.run(_spec(f"{HOST}/ai/m"))["error"]
    assert "HTTP 404 (Not Found)" in error
    assert f"{HOST}/ai/m/openai/v1/chat/completions" in error


def test_a_refusal_is_not_a_wrong_path(gateway):
    gateway.refuse = Answer(403, {"error": {"message": "no quota"}})
    result = connection_test.run(_spec(f"{HOST}/ai/m"))
    assert result["error"].endswith("provider returned HTTP 403 (no quota)")
    assert len(gateway.posts) == 1, "nothing to search for"


def _create(client, admin, **kw):
    return client.post("/api/v1/ai/providers", headers=admin, json={
        "slug": f"gw-{uuid.uuid4().hex[:8]}", "name": "Gateway", "kind": "openai_compatible",
        "model": "m", "base_url": f"{HOST}/ai/m", "is_external": False, **kw}).json()["id"]


def test_the_button_saves_the_address_and_audits_it(client, admin_a, org_a, gateway):
    pid = _create(client, admin_a, auth_mode="oauth2", auth_secret="s3cret",
                  auth_config={"token_url": f"{HOST}/token", "client_id": "cid"})
    result = client.post(f"/api/v1/ai/providers/{pid}/test", headers=admin_a).json()
    right = f"{HOST}/ai/m/chat/completions"
    assert (result["ok"], result["base_url_found"], result["base_url_saved"]) == (True, right, True)
    assert "tok" not in result.values() and "s3cret" not in json.dumps(result)
    assert sum(url.endswith("/token") for url, _ in gateway.posts) == 1
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        assert session.get(AiProvider, uuid.UUID(pid)).base_url == right
        entry = session.execute(select(AuditLog).where(
            AuditLog.action == "ai.provider.sign_in_tested",
            AuditLog.object_id == pid)).scalar_one()
        assert entry.changes["base_url"] == {"from": f"{HOST}/ai/m", "to": right}


def test_a_shared_provider_is_reported_not_changed(client, admin_a, org_a, gateway):
    pid = _create(client, admin_a)
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        session.get(AiProvider, uuid.UUID(pid)).shared_from_id = uuid.uuid4()
        session.commit()
    result = client.post(f"/api/v1/ai/providers/{pid}/test", headers=admin_a).json()
    assert result["ok"] is True and result["base_url_saved"] is False
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        assert session.get(AiProvider, uuid.UUID(pid)).base_url == f"{HOST}/ai/m"


# ---------------------------------------------------------------------------
# the request itself
# ---------------------------------------------------------------------------
def _complete(**spec):
    return OpenAICompatibleProvider().complete(
        ProviderSpec(slug="k", kind="openai_compatible", model="m", base_url=f"{HOST}/v1",
                     api_key="sk", **spec), "sys", "q")


def test_the_request_has_no_sampling_settings_and_asks_for_a_stream(gateway):
    gateway.path = "/v1"
    assert _complete(temperature=0.7, max_output_tokens=99).text == "pong"
    assert set(gateway.posts[0][1]["json"]) == {"model", "messages", "stream", "stream_options"}


def test_a_streamed_answer_is_put_together_with_its_token_count(gateway):
    gateway.refuse = Stream(
        {"model": "org/m-1", "choices": [{"delta": {"role": "assistant"}}]},
        {"choices": [{"delta": {"content": "po"}}]}, {"choices": [{"delta": {"content": "ng"}}]},
        {"choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 2}}, "[DONE]")
    answer = _complete()
    assert (answer.text, answer.model) == ("pong", "org/m-1")
    assert (answer.prompt_tokens, answer.completion_tokens) == (7, 2)


def test_an_error_in_the_middle_of_a_stream_is_an_error(gateway):
    gateway.refuse = Stream({"choices": [{"delta": {"content": "po"}}]}, {"error": {"message": "out of memory"}})
    with pytest.raises(ProviderError) as exc:
        _complete()
    assert "out of memory" in exc.value.answer


def test_an_answer_that_never_ends_is_stopped(gateway):
    gateway.refuse = Stream({"choices": [{"delta": {"content": "po"}}]})
    with pytest.raises(ProviderError, match="did not end"):
        _complete(limit_seconds=-1)


def test_a_gateway_that_refuses_stream_options_is_asked_without_them(gateway, monkeypatch):
    seen = []

    def post(url, **kw):
        seen.append(kw["json"])
        return Answer(400, {"error": "unknown field"}) if "stream_options" in kw["json"] else Stream(
            {"choices": [{"delta": {"content": "pong"}}]})

    monkeypatch.setattr(httpx, "stream", stream_through(post))
    assert _complete().text == "pong"
    assert [("stream_options" in body, body["stream"]) for body in seen] == [(True, True), (False, True)]


# ---------------------------------------------------------------------------
# the outbound proxy in between
# ---------------------------------------------------------------------------
class ProxyPage(Answer):
    """What a corporate proxy writes when it cannot reach an internal host."""
    def __init__(self):
        super().__init__(504, ValueError("not JSON"))
        self.headers = {"content-type": "text/html"}

    def json(self):
        raise self._body


@pytest.fixture
def behind_proxy(gateway, monkeypatch):
    """The outbound proxy is on, applies to the gateway and answers 504 for it."""
    cfg = outbound_proxy.build({"enabled": True, "url": "http://proxy.example.net:3128", "bypass": [],
                                "bypass_private": True})
    monkeypatch.setattr(outbound_proxy, "current", lambda *a, **k: cfg)
    direct = httpx.post
    monkeypatch.setattr(httpx, "post", lambda url, **kw: ProxyPage() if kw.get("proxy") else direct(url, **kw))
    monkeypatch.setattr(httpx, "stream", stream_through(httpx.post))
    return gateway


def test_a_504_of_the_proxy_is_named_and_a_direct_connection_is_found_and_saved(
        client, admin_a, org_a, behind_proxy):
    pid = _create(client, admin_a, base_url=f"{HOST}/ai/m/chat/completions", auth_mode="oauth2",
                  auth_secret="s3cret", auth_config={"token_url": f"{HOST}/token", "client_id": "cid"})
    result = client.post(f"/api/v1/ai/providers/{pid}/test", headers=admin_a).json()
    assert (result["ok"], result["reply"], result["direct_found"], result["direct_saved"]) == (
        True, "pong", True, True)
    assert all(kw["trust_env"] is False for _, kw in behind_proxy.posts), "sign-in and question"
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        assert session.get(AiProvider, uuid.UUID(pid)).direct is True
    again = client.post(f"/api/v1/ai/providers/{pid}/test", headers=admin_a).json()
    assert again["ok"] is True and "direct_found" not in again


@pytest.fixture
def two_networks(gateway, monkeypatch):
    """The proxy reaches the sign-in address and not the model; without it, the reverse."""
    cfg = outbound_proxy.build({"enabled": True, "url": "http://proxy.example.net:3128", "bypass": [],
                                "bypass_private": True})
    monkeypatch.setattr(outbound_proxy, "current", lambda *a, **k: cfg)
    answers = httpx.post

    def post(url, **kw):
        if url.endswith("/token") and not kw.get("proxy"):
            raise httpx.ConnectTimeout("timed out")
        return ProxyPage() if kw.get("proxy") and not url.endswith("/token") else answers(url, **kw)
    monkeypatch.setattr(httpx, "post", post)
    monkeypatch.setattr(httpx, "stream", stream_through(post))
    return gateway


@pytest.mark.parametrize("direct", [False, True])
def test_the_sign_in_and_the_model_each_find_their_own_way(client, admin_a, org_a, two_networks, direct):
    pid = _create(client, admin_a, base_url=f"{HOST}/ai/m/chat/completions", auth_mode="oauth2", direct=direct,
                  auth_secret="s3cret", auth_config={"token_url": "https://sso.example.com/token", "client_id": "cid"})
    url = f"/api/v1/ai/providers/{pid}/test"
    result = client.post(url, headers=admin_a).json()
    assert result["ok"] is True, result
    assert result["sign_in_direct_found"] is False and result["sign_in_direct_saved"] is True
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        row = session.get(AiProvider, uuid.UUID(pid))
        assert (row.direct, row.auth_config["direct"]) == (True, False)
    again = client.post(url, headers=admin_a).json()
    assert again["ok"] is True and not [k for k in again if k.endswith("_found")], again


@pytest.mark.parametrize("bypass, reaches, says", [
    (None, None, "No outbound proxy is set"),
    (["example.com"], 404, "The outbound proxy does reach it: take sso.example.com out"),
    (["example.com"], 504, "The outbound proxy does not reach it either"),
])
def test_a_sign_in_without_any_answer_says_what_to_look_at(gateway, monkeypatch, bypass, reaches, says):
    cfg = None if bypass is None else outbound_proxy.build(
        {"enabled": True, "url": "http://proxy.example.net:3128", "bypass": bypass, "bypass_private": True})
    monkeypatch.setattr(outbound_proxy, "current", lambda *a, **k: cfg)
    monkeypatch.setattr(outbound_proxy, "_env_proxy", lambda: [])
    asked = []

    def probe(url, through):
        asked.append((url, outbound_proxy.bypasses(through, "sso.example.com")))
        return {"reachable": True, "status": reaches}
    monkeypatch.setattr(outbound_proxy, "test", probe)
    monkeypatch.setattr(connection_test.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("192.0.2.9", 443))])

    def post(url, **kw):
        raise httpx.ConnectTimeout("timed out")
    monkeypatch.setattr(httpx, "post", post)
    auth = token_auth.TokenAuth(mode="oauth2", token_url="https://sso.example.com/token", secret="s", client_id="c")
    error = connection_test.run(_spec(f"{HOST}/ai/m", auth=auth))["error"]
    assert "ConnectTimeout (timed out). VEYRS tried 192.0.2.9 on port 443" in error and says in error
    assert asked == ([] if cfg is None else [("https://sso.example.com/", False)])


def test_both_ways_failing_says_what_each_one_answered(behind_proxy):
    behind_proxy.refuse = Answer(503, {"error": "starting"})
    error = connection_test.run(_spec(f"{HOST}/ai/m"))["error"]
    assert "Through the outbound proxy: " in error and "HTTP 504 (a web page" in error
    assert "Without it: " in error and "HTTP 503 (starting)" in error


def test_a_wrong_key_is_not_asked_again_without_the_proxy(gateway, monkeypatch):
    monkeypatch.setattr(outbound_proxy, "proxied", lambda url: True)
    gateway.refuse = Answer(401, {"error": "bad key"})
    assert "Without it" not in connection_test.run(_spec(f"{HOST}/ai/m"))["error"]
    assert len(gateway.posts) == 1


# ---------------------------------------------------------------------------
# editing
# ---------------------------------------------------------------------------
def _form(**kw):
    return {"slug": f"gw-{uuid.uuid4().hex[:8]}", "name": "Gateway", "kind": "openai_compatible", "model": "m",
            "base_url": f"{HOST}/ai/m/chat/completions", "is_external": False, "api_key": "sk-stored", **kw}


def _row(org, pid):
    with SessionLocal() as session:
        set_tenant(session, org[0])
        row = session.get(AiProvider, uuid.UUID(pid))
        return row, secretstore.decrypt(row.api_key_enc) if row.api_key_enc else None


def test_a_provider_is_edited_and_keeps_its_key(client, admin_a, org_a, gateway):
    form = _form()
    pid = client.post("/api/v1/ai/providers", headers=admin_a, json=form).json()["id"]
    edited = {**form, "name": "Renamed", "model": "n", "base_url": f"{HOST}/other/v1", "timeout_seconds": 90,
              "is_default": True, "direct": True, "api_key": None}
    response = client.put(f"/api/v1/ai/providers/{pid}", headers=admin_a, json=edited)
    assert response.status_code == 200, response.text
    row, key = _row(org_a, pid)
    assert (row.name, row.model, row.base_url, row.timeout_seconds, row.is_default, row.direct, key) == (
        "Renamed", "n", f"{HOST}/other/v1", 90, True, True, "sk-stored")
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        changes = session.execute(select(AuditLog.changes).where(
            AuditLog.action == "ai.provider.updated", AuditLog.object_id == pid)).scalar_one()
        defaults = session.scalars(select(AiProvider.id).where(AiProvider.is_default,
                                                               AiProvider.organization_id == row.organization_id)).all()
    assert changes["model"] == {"from": "m", "to": "n"} and changes["key_replaced"] is False
    assert "sk-stored" not in json.dumps(changes) and [str(x) for x in defaults] == [pid]


@pytest.mark.parametrize("change", [
    {"base_url": "https://elsewhere.example.net/v1"}, {"base_url": "http://gw.example.com/v1"},
    {"base_url": None}, {"kind": "openai"}])
def test_a_stored_key_never_goes_to_another_address(client, admin_a, org_a, gateway, change):
    form = _form()
    pid = client.post("/api/v1/ai/providers", headers=admin_a, json=form).json()["id"]
    edited = {**form, **change, "api_key": None}
    assert client.put(f"/api/v1/ai/providers/{pid}", headers=admin_a, json=edited).status_code == 422
    assert client.post("/api/v1/ai/providers/test", headers=admin_a,
                       json={**edited, "provider_id": pid}).status_code == 422
    assert gateway.posts == [], "nothing was sent"
    assert client.put(f"/api/v1/ai/providers/{pid}", headers=admin_a,
                      json={**edited, "api_key": "sk-new"}).status_code == 200
    assert _row(org_a, pid)[1] == "sk-new"


def test_a_stored_client_secret_never_goes_to_another_token_url(client, admin_a, gateway):
    form = _form(api_key=None, auth_mode="oauth2", auth_secret="s3cret",
                 auth_config={"token_url": f"{HOST}/token", "client_id": "cid"})
    pid = client.post("/api/v1/ai/providers", headers=admin_a, json=form).json()["id"]
    edited = {**form, "auth_secret": None}
    assert client.put(f"/api/v1/ai/providers/{pid}", headers=admin_a, json=edited).status_code == 200
    edited["auth_config"] = {"token_url": "https://elsewhere.example.net/token", "client_id": "cid"}
    assert client.put(f"/api/v1/ai/providers/{pid}", headers=admin_a, json=edited).status_code == 422


def test_a_provider_of_an_earlier_version_waits_longer_than_it_did(client, admin_a, org_a, gateway):
    pid = client.post("/api/v1/ai/providers", headers=admin_a, json=_form(timeout_seconds=60)).json()["id"]
    waits = lambda: next(r["timeout_seconds"] for r in client.get(  # noqa: E731
        "/api/v1/ai/providers", headers=admin_a).json() if r["id"] == pid)
    assert waits() == 60, "somebody chose it"
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        session.get(AiProvider, uuid.UUID(pid)).direct = None
        session.commit()
    assert waits() == 180


def test_the_form_is_tested_before_it_is_saved(client, admin_a, org_a, gateway):
    form = _form(model="old")
    pid = client.post("/api/v1/ai/providers", headers=admin_a, json=form).json()["id"]
    result = client.post("/api/v1/ai/providers/test", headers=admin_a, json={
        **form, "model": "m", "api_key": None, "base_url": f"{HOST}/ai/m", "provider_id": pid}).json()
    assert (result["ok"], result["base_url_found"]) == (True, f"{HOST}/ai/m/chat/completions")
    assert gateway.posts[-1][1]["headers"]["Authorization"] == "Bearer sk-stored"
    row, _key = _row(org_a, pid)
    assert (row.model, row.base_url) == ("old", form["base_url"]), "nothing was saved"


def test_a_shared_provider_is_edited_where_it_comes_from(client, admin_a, admin_b, org_a, gateway):
    form = _form()
    pid = client.post("/api/v1/ai/providers", headers=admin_a, json=form).json()["id"]
    assert client.put(f"/api/v1/ai/providers/{pid}", headers=admin_b, json=form).status_code == 404
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        session.get(AiProvider, uuid.UUID(pid)).shared_from_id = uuid.uuid4()
        session.commit()
    assert client.put(f"/api/v1/ai/providers/{pid}", headers=admin_a, json=form).status_code == 409
    assert client.post("/api/v1/ai/providers/test", headers=admin_a,
                       json={**form, "provider_id": pid}).status_code == 409
