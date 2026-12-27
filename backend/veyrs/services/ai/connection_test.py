"""*Test connection* of an AI provider.

Asks the model one word through the same code as a real call. An OpenAI-compatible
gateway that answers 404 usually serves the model at another path, so the test then
asks the usual paths of the SAME host, with the same credential, and names the one that
works. A connection that fails on the way is tried again the other way: without the outbound
proxy, or through it.
"""
from __future__ import annotations

import dataclasses
import socket
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from . import token_auth
from .providers import OpenAICompatibleProvider, ProviderError, ProviderSpec, chat_url, get_provider

#: Whole test, in seconds: a proxy in front of VEYRS often gives up at 60. Half of what
#: is left is kept for the other way, when there is one.
BUDGET = 50.0

#: Paths a gateway serves the OpenAI API at, under a model's address or the host.
_API_PREFIXES = ("", "/v1", "/openai/v1", "/openai", "/api/v1")
_CHAT = "/chat/completions"
_WRONG_PATH = (404, 405)
#: No answer at all, or one that a proxy gives when it cannot reach the server or refuses to.
_ON_THE_WAY = (None, 403, 407, 502, 503, 504)


def routes(base_url: str) -> list[str]:
    """Every chat endpoint worth asking on the host of ``base_url``, nearest first."""
    parts = urlsplit(chat_url(base_url))
    path = parts.path.removesuffix(_CHAT)
    path = next((path.removesuffix(x) for x in _API_PREFIXES if x and path.endswith(x)), path)
    roots = [path]
    while path:
        path = path.rpartition("/")[0]
        roots.append(path)
    return list(dict.fromkeys(urlunsplit(parts._replace(path=root + x + _CHAT))
                              for root in roots for x in _API_PREFIXES))


def _ask(spec: ProviderSpec, url: str | None, timeout: float) -> str:
    """What the model answered."""
    return get_provider(spec.kind).complete(
        dataclasses.replace(spec, base_url=url, timeout_seconds=max(1, int(timeout)), limit_seconds=max(1, timeout)),
        "This is a connection test. Answer with one word.", "ping").text[:200]


def _model_ids(spec: ProviderSpec, url: str, timeout: float) -> list[str]:
    """Model IDs the gateway lists next to ``url``; empty when it lists none."""
    import httpx

    from .. import net_guard, outbound_proxy, trust_store

    url = url.removesuffix(_CHAT) + "/models"
    try:
        net_guard.check_url(url)
        key = token_auth.get_token(spec.auth) if spec.auth is not None else spec.api_key
        response = httpx.get(url, headers={"Authorization": f"Bearer {key}"} if key else {},
                             timeout=max(1, int(timeout)), verify=trust_store.httpx_verify(),
                             **outbound_proxy.call_kwargs(url, direct=spec.direct))
        if response.status_code != 200:
            return []
        return [str(m["id"]) for m in response.json()["data"]][:20]
    except Exception:  # noqa: BLE001 - a hint only: no list is a normal answer
        return []


def _describe(url: str, exc: ProviderError) -> str:
    return f"{url}: {exc}" + (f" ({exc.answer})" if exc.answer else "")


def run(spec: ProviderSpec) -> dict[str, Any]:
    """``ok`` with the ``reply``, or ``error``. What had to be different for it to work:
    ``base_url_found``, ``direct_found``, ``sign_in_direct_found``. A provider that signs in
    does it here, once more, and says how long its token lives. The sign-in and the model
    may be on two servers, so each one finds its own way."""
    end = time.monotonic() + BUDGET
    signed: dict[str, Any] = {}
    sign_in_direct = None
    if spec.auth is not None:
        auth = spec.auth
        token_auth.invalidate(auth.cache_key)
        signed, sign_in_direct = _by_route(auth.token_url, auth.direct, end, lambda direct, _end: _attempt_sign_in(
            dataclasses.replace(auth, direct=direct)))
        if not signed.pop("ok"):
            return {"ok": False, **signed}
        spec = dataclasses.replace(spec, auth=dataclasses.replace(auth, direct=sign_in_direct))
    url = spec.base_url or getattr(get_provider(spec.kind), "default_base", "")
    result, direct = _by_route(url, spec.direct, end, lambda direct, until: _attempt_chat(
        dataclasses.replace(spec, direct=direct), until))
    found = {} if direct == spec.direct else {"direct_found": direct}
    # Not said, the sign-in goes the way of the model: a new way for the model must not move it.
    if spec.auth is not None and (sign_in_direct != auth.direct or (found and sign_in_direct != direct)):
        found["sign_in_direct_found"] = sign_in_direct
    return {**signed, **result, **found}


def _by_route(url: str, direct: bool, end: float,
              attempt: Callable[[bool, float], tuple[dict[str, Any], ProviderError | None]]) -> tuple[dict[str, Any], bool]:
    """``attempt`` the way that is set and, when it fails on the way and a proxy applies to
    ``url``, the other one. The result, and the way it took."""
    from .. import outbound_proxy

    two = outbound_proxy.proxied(url)
    now = time.monotonic()
    result, failure = attempt(direct, now + (end - now) / 2 if two else end)
    if failure is None or failure.status not in _ON_THE_WAY:
        return result, direct
    if not two:
        return {**result, "error": result["error"] + _why_not(url, failure)}, direct
    again, _failure = attempt(not direct, end)
    if again["ok"]:
        return again, not direct
    first, second = ("Without the outbound proxy", "Through it") if direct else ("Through the outbound proxy", "Without it")
    return {**result, "error": f"{first}: {result['error']}. {second}: {again['error']}"}, direct


def _why_not(url: str, failure: ProviderError) -> str:
    """What to look at when no connection could be opened without a proxy."""
    from .. import outbound_proxy

    if "Connect" not in str(failure) or "certificate" in failure.answer.lower() or "ssl" in failure.answer.lower():
        return ""
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or (80 if parts.scheme == "http" else 443)
    try:
        found = sorted({str(a[4][0]) for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
        why = f". VEYRS tried {', '.join(found)} on port {port}, without a proxy, and could not connect"
    except OSError:
        why = f". The server of VEYRS cannot resolve the name {host}"
    where = "Settings › Platform › Outbound proxy"
    cfg = outbound_proxy.current()
    if cfg is None:
        return (f"{why}. No outbound proxy is set: if this network needs one, set it in {where}. "
                f"If it does not, a firewall has to let the server of VEYRS reach {host} on port {port}.")
    # The rules reach this host directly. Would the proxy? No credential goes with this request.
    probe = outbound_proxy.test(urlunsplit((parts.scheme, parts.netloc, "/", "", "")), dataclasses.replace(
        cfg, bypass=(), bypass_private=False, _nets=(), _names=()))
    if probe["reachable"] and probe["status"] not in _ON_THE_WAY:
        return f"{why}. The outbound proxy does reach it: take {host} out of the addresses reached without the proxy, in {where}."
    return f"{why}. The outbound proxy does not reach it either. A firewall has to let the server of VEYRS reach {host} on port {port}."


def _attempt_sign_in(auth: token_auth.TokenAuth) -> tuple[dict[str, Any], ProviderError | None]:
    try:
        token = token_auth.sign_in(dataclasses.replace(auth, timeout_seconds=min(15, auth.timeout_seconds)))
        return {"ok": True, **token_auth.describe(token)}, None
    except ProviderError as exc:
        return {"ok": False, "error": _describe(auth.token_url, exc)}, exc


def _attempt_chat(spec: ProviderSpec, end: float) -> tuple[dict[str, Any], ProviderError | None]:
    openai = isinstance(get_provider(spec.kind), OpenAICompatibleProvider)
    configured = chat_url(spec.base_url or OpenAICompatibleProvider.default_base) if openai else spec.base_url
    try:
        return {"ok": True, "reply": _ask(spec, configured, min(spec.timeout_seconds, end - time.monotonic()))}, None
    except ProviderError as exc:
        failed, failure = _describe(configured or spec.kind, exc), exc
        if not openai or exc.status not in _WRONG_PATH:
            return {"ok": False, "error": failed}, failure

    tried, found = [], []
    for url in routes(configured):
        left = end - time.monotonic()
        if left < 1:
            break
        tried.append(url)
        try:
            return {"ok": True, "reply": _ask(spec, url, min(15, left)), "base_url_found": url}, None
        except ProviderError as exc:
            ids = _model_ids(spec, url, min(5, max(1, end - time.monotonic())))
            if ids:
                found.append(f"{url} exists and offers these model IDs, use one as Model: "
                             + ", ".join(ids))
            # an answer that only echoes the path says nothing about the model
            elif (exc.status and exc.status not in _WRONG_PATH) or (
                    spec.model in exc.answer.replace(urlsplit(url).path, "")):
                found.append(_describe(url, exc))
    if found:
        hint = "Other addresses on this host: " + "; ".join(found[:5])
    else:
        hint = ("None of these serves the chat API either: " + ", ".join(tried)
                + ". Copy the endpoint that ends in /chat/completions from the gateway's own "
                  "endpoint list and use it as Base URL.")
    return {"ok": False, "error": f"{failed}. {hint}"}, failure
