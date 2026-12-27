"""Outbound HTTP for the intel_plus sources: trust store, net guard, retries.

* TLS is verified against `services.trust_store` (the installation's CA
  bundle plus the operator's private CAs), like every other connector.
* EVERY request -- redirects included, through an httpx request hook -- is
  checked by `services.net_guard` first, so a source URL an administrator
  edits cannot be pointed at the metadata service or a loopback port.
* Transient answers (429, 5xx, connection errors) are retried with
  exponential backoff; GitHub's "rate limit exhausted" is NOT retried, it is
  raised as `RateLimited` so the source can stop and keep its watermark.
* Large downloads (OSV archives) are spooled to disk with a size ceiling, never
  held in memory.
"""
from __future__ import annotations

import tempfile
import time
from typing import IO, Any

import httpx

from ...config import settings
from ...services import net_guard, trust_store
from ...services import outbound_proxy

RETRY_STATUSES = (429, 500, 502, 503, 504)
ATTEMPTS = 3
#: Seconds before the first retry; doubled per attempt, capped at 60. Tests set 0.
BACKOFF_BASE = 4.0
SLEEP = time.sleep


class SourceError(RuntimeError):
    """A source could not be collected (recorded on the run, data kept)."""


class RateLimited(SourceError):
    """The remote API's budget is spent; resume after `reset_at` (epoch seconds)."""

    def __init__(self, message: str, reset_at: float | None = None) -> None:
        super().__init__(message)
        self.reset_at = reset_at


def _guard(request: httpx.Request) -> None:
    try:
        net_guard.check_url(str(request.url))
    except net_guard.OutboundBlocked as exc:
        raise SourceError(f"refused by the outbound guard: {exc}") from None


def client(*, timeout: float | None = None) -> httpx.Client:
    return httpx.Client(
        timeout=timeout or settings.feed_http_timeout,
        follow_redirects=True,
        **outbound_proxy.client_kwargs(trust_store.httpx_verify(), guard=True),
        headers={"User-Agent": f"VEYRS/{settings.version} (+intelligence-sources)"},
        event_hooks={"request": [_guard]},
    )


def _backoff(attempt: int) -> None:
    if BACKOFF_BASE > 0:
        SLEEP(min(60.0, BACKOFF_BASE * (2 ** (attempt - 1))))


def _rate_limited(response: httpx.Response) -> RateLimited | None:
    if response.status_code in (403, 429) and response.headers.get("x-ratelimit-remaining") == "0":
        reset = response.headers.get("x-ratelimit-reset")
        try:
            reset_at = float(reset) if reset else None
        except ValueError:
            reset_at = None
        return RateLimited(f"{response.request.url.host} rate limit exhausted", reset_at)
    return None


def get(http: httpx.Client, url: str, *, params: dict | None = None,
        headers: dict | None = None, allow: tuple[int, ...] = ()) -> httpx.Response:
    """GET with retries. `allow` lists extra statuses returned as-is (e.g. 304)."""
    last: Exception | None = None
    for attempt in range(1, ATTEMPTS + 1):
        try:
            response = http.get(url, params=params, headers=headers)
        except SourceError:
            raise
        except httpx.HTTPError as exc:
            last = exc
        else:
            limited = _rate_limited(response)
            if limited is not None:
                raise limited
            if response.status_code in allow:
                return response
            if response.status_code not in RETRY_STATUSES:
                if response.status_code >= 400:
                    raise SourceError(f"{_short(url)} answered HTTP {response.status_code}")
                return response
            last = SourceError(f"{_short(url)} answered HTTP {response.status_code}")
        if attempt < ATTEMPTS:
            _backoff(attempt)
    raise SourceError(f"giving up on {_short(url)} after {ATTEMPTS} attempts: {last}")


def download(http: httpx.Client, url: str, *, max_bytes: int,
             headers: dict | None = None) -> tuple[int, IO[bytes] | None, dict[str, str]]:
    """Stream `url` to a temporary file. Returns (status, file or None on 304, headers)."""
    last: Exception | None = None
    for attempt in range(1, ATTEMPTS + 1):
        spool = tempfile.TemporaryFile()
        try:
            with http.stream("GET", url, headers=headers) as response:
                limited = _rate_limited(response)
                if limited is not None:
                    raise limited
                if response.status_code == 304:
                    spool.close()
                    return 304, None, dict(response.headers)
                if response.status_code in RETRY_STATUSES:
                    raise _Retry(f"{_short(url)} answered HTTP {response.status_code}")
                if response.status_code >= 400:
                    raise SourceError(f"{_short(url)} answered HTTP {response.status_code}")
                size = 0
                for chunk in response.iter_bytes(1 << 16):
                    size += len(chunk)
                    if size > max_bytes:
                        raise SourceError(f"{_short(url)} is larger than {max_bytes} bytes; "
                                          "raise the source's max_bytes option to accept it")
                    spool.write(chunk)
                spool.seek(0)
                return response.status_code, spool, dict(response.headers)
        except (_Retry, httpx.HTTPError) as exc:
            spool.close()
            last = exc
        except BaseException:
            spool.close()
            raise
        if attempt < ATTEMPTS:
            _backoff(attempt)
    raise SourceError(f"giving up on {_short(url)} after {ATTEMPTS} attempts: {last}")


class _Retry(Exception):
    pass


def _short(url: str) -> str:
    """The URL without its query: queries may carry tokens, errors are stored."""
    return str(url).split("?", 1)[0]


def json_of(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError as exc:
        raise SourceError(f"{_short(str(response.request.url))} did not answer JSON") from exc


__all__ = ["SourceError", "RateLimited", "client", "get", "download", "json_of"]
