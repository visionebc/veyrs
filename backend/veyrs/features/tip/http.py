"""Outbound HTTP for TIP feeds: net_guard on every URL, trust_store for TLS.

Every request URL is checked (`net_guard.check_url`) -- not only the feed's
base URL: a TAXII discovery document or a `next` page may point elsewhere, and
following it unchecked would turn a feed into an SSRF primitive. Redirects are
not followed for the same reason. Bodies are read with a size cap.

Credentials come decrypted from the feed row (`security.secrets`) and are only
ever placed in request headers; they are never logged or returned.
"""
from __future__ import annotations

import dataclasses
import json
from typing import Any

from ...services import net_guard, trust_store
from ...services import outbound_proxy

MAX_BYTES = 64 * 1024 * 1024
USER_AGENT = "VEYRS-TIP/1.0"


class FeedHttpError(RuntimeError):
    """A failed fetch, with a message an operator can act on (no secrets in it)."""

    def __init__(self, message: str, status: int | None = None, retryable: bool = True):
        super().__init__(message)
        self.status = status
        self.retryable = retryable


@dataclasses.dataclass
class FeedSpec:
    """A feed as the fetchers need it: copied out of the row so no DB
    transaction stays open while a remote server answers."""

    id: Any
    name: str
    kind: str
    url: str
    auth_kind: str
    credentials: dict
    verify_tls: bool
    options: dict
    cursor: str | None
    default_type: str
    timeout: float = 30.0


def auth_headers(spec: FeedSpec) -> dict[str, str]:
    c = spec.credentials or {}
    if spec.auth_kind == "basic" and c.get("username") is not None:
        import base64

        raw = f"{c.get('username', '')}:{c.get('password', '')}".encode()
        return {"Authorization": "Basic " + base64.b64encode(raw).decode()}
    if spec.auth_kind == "token" and c.get("token"):
        return {"Authorization": f"Bearer {c['token']}"}
    if spec.auth_kind == "misp_key" and c.get("api_key"):
        return {"Authorization": str(c["api_key"])}
    if spec.auth_kind == "header" and c.get("name") and c.get("value"):
        return {str(c["name"]): str(c["value"])}
    return {}


def request(spec: FeedSpec, method: str, url: str, *, headers: dict | None = None,
            params: dict | None = None, json_body: Any = None) -> tuple[int, dict, bytes]:
    """(status, lower-cased headers, body). Raises FeedHttpError."""
    import httpx

    try:
        net_guard.check_url(url)
    except net_guard.OutboundBlocked as exc:
        raise FeedHttpError(f"outbound connection refused: {exc}", retryable=False) from None
    h = {"User-Agent": USER_AGENT, **auth_headers(spec), **(headers or {})}
    limit = int(spec.options.get("max_bytes") or MAX_BYTES)
    try:
        with httpx.Client(**outbound_proxy.client_kwargs(trust_store.httpx_verify(spec.verify_tls), guard=True), timeout=spec.timeout,
                          follow_redirects=False) as client:
            with client.stream(method, url, headers=h, params=params,
                               content=None if json_body is None else json.dumps(json_body).encode(),
                               ) as resp:
                chunks, size = [], 0
                for chunk in resp.iter_bytes():
                    size += len(chunk)
                    if size > limit:
                        raise FeedHttpError(f"response larger than {limit} bytes", retryable=False)
                    chunks.append(chunk)
                body = b"".join(chunks)
                status = resp.status_code
                rh = {k.lower(): v for k, v in resp.headers.items()}
    except httpx.TimeoutException:
        raise FeedHttpError(f"timed out after {spec.timeout:g} s") from None
    except httpx.HTTPError as exc:
        raise FeedHttpError(f"connection failed ({exc.__class__.__name__})") from None
    if status in (401, 403):
        raise FeedHttpError(f"HTTP {status}: the server refused the credentials", status, retryable=False)
    if 300 <= status < 400:
        raise FeedHttpError(f"HTTP {status}: redirects are not followed (configure the final URL)",
                            status, retryable=False)
    if status == 429 or status >= 500:
        raise FeedHttpError(f"HTTP {status} from the server", status)
    if status >= 400:
        raise FeedHttpError(f"HTTP {status} from the server", status, retryable=False)
    return status, rh, body


def get_json(spec: FeedSpec, method: str, url: str, **kw: Any) -> tuple[Any, dict]:
    _status, headers, body = request(spec, method, url, **kw)
    try:
        return json.loads(body.decode("utf-8") or "null"), headers
    except (ValueError, UnicodeDecodeError):
        raise FeedHttpError("the server did not answer JSON", retryable=False) from None
