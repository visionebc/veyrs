"""Read-only client of the tenant's VictoriaMetrics / Prometheus endpoint.

SATOM read its own node-local VictoriaMetrics over loopback; a VEYRS tenant
names its endpoint (Settings -> Sentinel -> Metrics endpoint). Only two
Prometheus HTTP API calls are used: ``/api/v1/query_range`` and
``/api/v1/status/buildinfo`` (health). Nothing is ever written.

Outbound HTTP goes through ``net_guard`` (the installation's outbound policy)
and the VEYRS trust store (private CAs). A failure is DATA: the caller marks
the layer ``unknown``; nothing here raises into the sweep.
"""
from __future__ import annotations

import datetime as dt
from typing import Any

import httpx

from ...services import net_guard, trust_store
from ...services import outbound_proxy

#: Test seam: an ``httpx.BaseTransport`` used instead of the network.
_transport: httpx.BaseTransport | None = None


def set_transport(transport: httpx.BaseTransport | None) -> None:
    global _transport
    _transport = transport


class MetricsClient:
    def __init__(self, url: str, *, token: str | None = None, verify: bool = True,
                 timeout: float = 10.0) -> None:
        self.url = (url or "").rstrip("/")
        self._token = token
        self._verify = verify
        self._timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.url)

    def _get(self, path: str, params: dict) -> dict:
        if not self.url:
            return {"status": "error", "error": "no metrics endpoint configured"}
        try:
            if _transport is None:
                net_guard.check_url(self.url)
        except net_guard.OutboundBlocked as exc:
            return {"status": "error", "error": f"refused by the outbound policy: {exc}"}
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        try:
            with httpx.Client(timeout=self._timeout, headers=headers,
                              **outbound_proxy.client_kwargs(trust_store.httpx_verify(self._verify), _transport,
                                                            guard=True)) as client:
                resp = client.get(self.url + path, params=params)
        except httpx.HTTPError as exc:
            return {"status": "error", "error": f"{exc.__class__.__name__}"}
        if resp.status_code >= 400:
            return {"status": "error", "error": f"HTTP {resp.status_code}"}
        try:
            body = resp.json()
        except ValueError:
            return {"status": "error", "error": "the endpoint did not answer JSON"}
        return body if isinstance(body, dict) else {"status": "error", "error": "bad shape"}

    def query_range(self, expr: str, start: dt.datetime, end: dt.datetime,
                    step: str = "30s") -> dict:
        return self._get("/api/v1/query_range", {
            "query": expr, "start": f"{start.timestamp():.3f}", "end": f"{end.timestamp():.3f}",
            "step": step})

    def health(self) -> dict:
        if not self.url:
            return {"up": False, "detail": "no metrics endpoint configured"}
        out = self._get("/api/v1/status/buildinfo", {})
        if out.get("status") == "success":
            version = (out.get("data") or {}).get("version") or ""
            return {"up": True, "detail": f"answered ({version})" if version else "answered"}
        return {"up": False, "detail": out.get("error") or "no answer"}


def points(payload: dict) -> list[tuple[float, float]]:
    """[(epoch, value)] merged across series by MAXIMUM (one saturated series must
    not be averaged away against nine idle ones)."""
    if (payload or {}).get("status") != "success":
        return []
    merged: dict[float, float] = {}
    for series in ((payload.get("data") or {}).get("result") or []):
        for point in (series.get("values") or []):
            try:
                ts, raw = float(point[0]), float(point[1])
            except (TypeError, ValueError, IndexError):
                continue
            if raw != raw:  # NaN
                continue
            if ts not in merged or raw > merged[ts]:
                merged[ts] = raw
    return sorted(merged.items())


def client_for(session: Any, org_id: Any, cfg: dict) -> MetricsClient:
    """The tenant's client (token unsealed in memory only, never logged)."""
    from ...security import secrets as sec
    from .config import _row

    token = None
    row = _row(session, org_id)
    if row is not None and row.metrics_token_enc:
        try:
            token = sec.decrypt(row.metrics_token_enc)
        except Exception:  # noqa: BLE001 - an unreadable token = unauthenticated, reported by health
            token = None
    return MetricsClient(str(cfg.get("metrics_url") or ""), token=token,
                         verify=bool(cfg.get("metrics_verify_tls", True)),
                         timeout=float(cfg.get("metrics_timeout_s") or 10.0))
