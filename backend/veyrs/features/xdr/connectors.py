"""Vendor pull connectors: Microsoft Defender XDR, CrowdStrike Falcon, Wazuh indexer.

Each connector authenticates with credentials held in secret storage
(`security.secrets`, Fernet / vault), pulls alerts updated since its cursor,
and turns them into ECS-shaped records that go through the events pipeline
(`pipeline.ingest_batch`, parser `json`, or `wazuh` for Wazuh alerts) -- so
they are stored, enriched, searchable in VQL and seen by the XDR signal hook
exactly like any other event.

Written from the vendors' public API documentation:

* Defender XDR -- Microsoft Graph security API, OAuth2 client credentials
  (`https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`, scope
  `https://graph.microsoft.com/.default`), `GET /v1.0/security/alerts_v2` and
  `/v1.0/security/incidents` with `$filter=lastUpdateDateTime ge ...` and
  `@odata.nextLink` paging. Permission: SecurityAlert.Read.All /
  SecurityIncident.Read.All (application).
* CrowdStrike Falcon -- OAuth2 client credentials (`POST /oauth2/token`),
  `GET /alerts/queries/alerts/v2` (FQL filter on updated_timestamp) then
  `POST /alerts/entities/alerts/v2` with the composite ids. Rate limit from
  `X-RateLimit-Remaining` / `X-RateLimit-RetryAfter`. Scope: Alerts (read).
* Wazuh -- alerts live in the Wazuh indexer (`wazuh-alerts-*`), not in the
  manager API; `POST /<index>/_search` with a range on `timestamp`, basic
  auth. Syslog/HTTP forwarding into the events module remains the push
  alternative (no connector needed).

All HTTP goes through `net_guard.check_url` and the trust store. 429 sets
`rate_limited_until` from `Retry-After`; errors are kept on the connector row
(health), never raised past the job.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import json
import logging
import uuid
from typing import Any

from sqlalchemy.orm import Session

from ...security import secrets as secretstore
from .models import CONNECTOR_KINDS, XdrConnector

log = logging.getLogger("veyrs.xdr.connectors")
UTC = dt.timezone.utc
PAGE_LIMIT = 20
TIMEOUT_S = 30

#: config keys per kind: (required, optional with defaults)
CONFIG = {
    "defender": ({"tenant_id", "client_id"},
                 {"login_url": "https://login.microsoftonline.com",
                  "graph_url": "https://graph.microsoft.com", "include_incidents": True}),
    "crowdstrike": ({"client_id"}, {"base_url": "https://api.crowdstrike.com"}),
    "wazuh": ({"base_url", "username"}, {"index": "wazuh-alerts-*", "verify_tls": True,
                                         "min_level": 3}),
}
SECRET_FIELD = {"defender": "client_secret", "crowdstrike": "client_secret", "wazuh": "password"}
BACKFILL = dt.timedelta(hours=24)


class ConnectorError(RuntimeError):
    pass


class RateLimited(ConnectorError):
    def __init__(self, retry_after: float, message: str = "rate limited"):
        super().__init__(message)
        self.retry_after = retry_after


@dataclasses.dataclass
class PullResult:
    records: list[dict]
    kind_hint: str                 # events parser: json | wazuh
    newest: dt.datetime | None
    rate_limit_remaining: int | None = None


def validate_config(kind: str, config: dict[str, Any]) -> dict[str, Any]:
    if kind not in CONNECTOR_KINDS:
        raise ValueError(f"kind must be one of {list(CONNECTOR_KINDS)}")
    required, optional = CONFIG[kind]
    unknown = set(config) - required - set(optional)
    if unknown:
        raise ValueError(f"unknown setting(s) {sorted(unknown)} for {kind}")
    missing = [k for k in required if not str(config.get(k) or "").strip()]
    if missing:
        raise ValueError(f"missing setting(s) {sorted(missing)} for {kind}")
    out = {**optional, **{k: v for k, v in config.items() if v not in (None, "")}}
    for key in ("login_url", "graph_url", "base_url"):
        if key in out:
            url = str(out[key]).rstrip("/")
            if not url.startswith(("https://", "http://")):
                raise ValueError(f"{key} must be an http(s) URL")
            out[key] = url
    return out


def seal(kind: str, secret: str | None) -> str | None:
    if not secret:
        return None
    return secretstore.encrypt(json.dumps({SECRET_FIELD[kind]: secret}))


def _secret(conn: XdrConnector) -> str | None:
    if not conn.credentials_enc:
        return None
    try:
        return json.loads(secretstore.decrypt(conn.credentials_enc) or "{}").get(SECRET_FIELD[conn.kind])
    except Exception:  # noqa: BLE001 - an unreadable credential is "not configured"
        return None


def configured(conn: XdrConnector) -> bool:
    required, _ = CONFIG[conn.kind]
    return bool(_secret(conn)) and all(str((conn.config or {}).get(k) or "").strip() for k in required)


def _client(base_url: str, verify: bool = True):  # noqa: ANN202
    import httpx

    from ...services import net_guard, outbound_proxy, trust_store

    try:
        net_guard.check_url(base_url)
    except net_guard.OutboundBlocked as exc:
        raise ConnectorError(f"outbound connection refused: {exc}") from None
    return httpx.Client(**outbound_proxy.client_kwargs(trust_store.httpx_verify(verify), guard=True), timeout=TIMEOUT_S,
                        follow_redirects=False)


def _check(resp, what: str) -> None:  # noqa: ANN001
    if resp.status_code == 429:
        retry = resp.headers.get("Retry-After") or resp.headers.get("X-RateLimit-RetryAfter")
        try:
            value = float(retry) if retry else 60.0
        except ValueError:
            value = 60.0
        if value > 10_000_000:      # CrowdStrike sends an epoch, not seconds
            value = max(1.0, value - dt.datetime.now(UTC).timestamp())
        raise RateLimited(value, f"{what}: rate limited (HTTP 429), retry in {int(value)} s")
    if resp.status_code in (401, 403):
        raise ConnectorError(f"{what}: credentials rejected (HTTP {resp.status_code}); check the "
                             "client secret and the API permissions")
    if resp.status_code >= 400:
        raise ConnectorError(f"{what}: HTTP {resp.status_code}")


def _iso(ts: dt.datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _parse_ts(value: Any) -> dt.datetime | None:
    if not value:
        return None
    try:
        t = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


# ---------------------------------------------------------------------------
# Microsoft Defender XDR (Graph security API)
# ---------------------------------------------------------------------------
DEFENDER_SEVERITY = {"informational": 10, "low": 30, "medium": 60, "high": 85, "unknown": 40}
DEFENDER_DOMAIN = {
    "microsoftDefenderForEndpoint": "endpoint", "microsoftDefenderForIdentity": "identity",
    "azureAdIdentityProtection": "identity", "microsoftDefenderForCloudApps": "cloud",
    "microsoftDefenderForCloud": "cloud", "microsoftDefenderForOffice365": "cloud",
    "microsoft365Defender": "endpoint", "microsoftDataLossPrevention": "cloud",
}


def _defender_alert(a: dict) -> dict:
    users, hosts, ips, procs = [], [], [], []
    for ev in a.get("evidence") or []:
        t = str(ev.get("@odata.type") or "")
        if t.endswith("userEvidence"):
            acct = ev.get("userAccount") or {}
            users.append(acct.get("accountName") or acct.get("userPrincipalName"))
        elif t.endswith("deviceEvidence"):
            hosts.append(ev.get("deviceDnsName") or ev.get("hostName"))
            ips.extend([ip for ip in [ev.get("lastIpAddress")] if ip])
        elif t.endswith("ipEvidence"):
            ips.append(ev.get("ipAddress"))
        elif t.endswith("processEvidence"):
            img = ev.get("imageFile") or {}
            procs.append((img.get("fileName"), ev.get("processCommandLine")))
    users, hosts, ips = [x for x in users if x], [x for x in hosts if x], [x for x in ips if x]
    rec: dict[str, Any] = {
        "@timestamp": a.get("createdDateTime") or a.get("lastUpdateDateTime"),
        "event.kind": "alert", "event.category": "intrusion_detection",
        "event.action": a.get("category"), "event.severity": DEFENDER_SEVERITY.get(
            str(a.get("severity") or "unknown").lower(), 40),
        "rule.id": a.get("detectorId") or a.get("id"), "rule.name": a.get("title"),
        "message": a.get("description") or a.get("title"),
        "observer.vendor": "Microsoft", "observer.product": "Defender XDR",
        "threat.technique.id": list(a.get("mitreTechniques") or []),
        "labels": {"xdr_domain": DEFENDER_DOMAIN.get(a.get("serviceSource"), "endpoint"),
                   "vendor_id": a.get("id"), "incident_id": a.get("incidentId"),
                   "status": a.get("status"), "service_source": a.get("serviceSource")},
        "url.full": a.get("alertWebUrl"),
    }
    if users:
        rec["user.name"] = users[0]
    if hosts:
        rec["host.name"] = hosts[0]
    if ips:
        rec["source.ip"] = ips[0]
    if procs:
        rec["process.name"], rec["process.command_line"] = procs[0]
    return {k: v for k, v in rec.items() if v not in (None, [], "")}


def _defender_incident(i: dict) -> dict:
    return {"@timestamp": i.get("lastUpdateDateTime") or i.get("createdDateTime"),
            "event.kind": "event", "event.category": "intrusion_detection",
            "event.action": "incident", "event.severity": DEFENDER_SEVERITY.get(
                str(i.get("severity") or "unknown").lower(), 40),
            "rule.name": i.get("displayName"), "message": i.get("displayName"),
            "observer.vendor": "Microsoft", "observer.product": "Defender XDR",
            "labels": {"xdr_domain": "endpoint", "vendor_id": i.get("id"),
                       "status": i.get("status"), "kind": "incident"}}


def pull_defender(conn: XdrConnector, since: dt.datetime) -> PullResult:
    cfg = conn.config or {}
    secret = _secret(conn)
    with _client(cfg["login_url"]) as http:
        tok = http.post(f"{cfg['login_url']}/{cfg['tenant_id']}/oauth2/v2.0/token", data={
            "client_id": cfg["client_id"], "client_secret": secret, "grant_type": "client_credentials",
            "scope": f"{cfg['graph_url']}/.default"})
        _check(tok, "token")
        token = tok.json().get("access_token")
        if not token:
            raise ConnectorError("token: no access_token in the response")
    records: list[dict] = []
    newest = None
    headers = {"Authorization": f"Bearer {token}"}
    streams = [("alerts_v2", _defender_alert)]
    if cfg.get("include_incidents", True):
        streams.append(("incidents", _defender_incident))
    with _client(cfg["graph_url"]) as http:
        for stream, mapper in streams:
            url = f"{cfg['graph_url']}/v1.0/security/{stream}"
            params: dict | None = {"$filter": f"lastUpdateDateTime ge {_iso(since)}", "$top": "100"}
            for _ in range(PAGE_LIMIT):
                resp = http.get(url, params=params, headers=headers)
                _check(resp, stream)
                body = resp.json()
                for item in body.get("value") or []:
                    records.append(mapper(item))
                    t = _parse_ts(item.get("lastUpdateDateTime"))
                    newest = max(newest, t) if newest and t else (t or newest)
                url = body.get("@odata.nextLink")
                params = None
                if not url:
                    break
    return PullResult(records, "json", newest)


# ---------------------------------------------------------------------------
# CrowdStrike Falcon (Alerts API v2)
# ---------------------------------------------------------------------------
def _cs_alert(a: dict) -> dict:
    device = a.get("device") or {}
    sev = a.get("severity")
    try:
        sev = max(0, min(100, int(sev)))
    except (TypeError, ValueError):
        sev = {"critical": 95, "high": 80, "medium": 55, "low": 30, "informational": 10}.get(
            str(a.get("severity_name") or "").lower(), 40)
    rec = {"@timestamp": a.get("created_timestamp") or a.get("timestamp"),
           "event.kind": "alert", "event.category": "malware" if a.get("filename") else "intrusion_detection",
           "event.action": a.get("tactic"), "event.severity": sev,
           "rule.id": a.get("pattern_id") or a.get("composite_id"),
           "rule.name": a.get("display_name") or a.get("name"),
           "message": a.get("description") or a.get("display_name"),
           "observer.vendor": "CrowdStrike", "observer.product": "Falcon",
           "host.name": device.get("hostname"), "host.ip": device.get("local_ip"),
           "source.ip": device.get("external_ip"),
           "user.name": a.get("user_name"), "process.name": a.get("filename"),
           "process.command_line": a.get("cmdline"), "file.hash.sha256": a.get("sha256"),
           "threat.technique.id": [a["technique_id"]] if a.get("technique_id") else [],
           "url.full": a.get("falcon_host_link"),
           "labels": {"xdr_domain": "endpoint", "vendor_id": a.get("composite_id"),
                      "status": a.get("status"), "device_id": device.get("device_id")}}
    return {k: v for k, v in rec.items() if v not in (None, [], "")}


def pull_crowdstrike(conn: XdrConnector, since: dt.datetime) -> PullResult:
    cfg = conn.config or {}
    base = cfg["base_url"]
    with _client(base) as http:
        tok = http.post(f"{base}/oauth2/token", data={"client_id": cfg["client_id"],
                                                      "client_secret": _secret(conn)})
        _check(tok, "token")
        token = tok.json().get("access_token")
        if not token:
            raise ConnectorError("token: no access_token in the response")
        headers = {"Authorization": f"Bearer {token}"}
        records: list[dict] = []
        newest = None
        remaining = None
        offset = 0
        for _ in range(PAGE_LIMIT):
            q = http.get(f"{base}/alerts/queries/alerts/v2", headers=headers, params={
                "filter": f"updated_timestamp:>'{_iso(since)}'", "limit": 100, "offset": offset,
                "sort": "updated_timestamp.asc"})
            _check(q, "alert query")
            remaining = _int(q.headers.get("X-RateLimit-Remaining"), remaining)
            ids = q.json().get("resources") or []
            if not ids:
                break
            d = http.post(f"{base}/alerts/entities/alerts/v2", headers=headers,
                          json={"composite_ids": ids})
            _check(d, "alert details")
            remaining = _int(d.headers.get("X-RateLimit-Remaining"), remaining)
            for a in d.json().get("resources") or []:
                records.append(_cs_alert(a))
                t = _parse_ts(a.get("updated_timestamp"))
                newest = max(newest, t) if newest and t else (t or newest)
            total = ((q.json().get("meta") or {}).get("pagination") or {}).get("total") or 0
            offset += len(ids)
            if offset >= total:
                break
    return PullResult(records, "json", newest, remaining)


def _int(v: Any, default: int | None) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Wazuh indexer
# ---------------------------------------------------------------------------
def pull_wazuh(conn: XdrConnector, since: dt.datetime) -> PullResult:
    cfg = conn.config or {}
    base = cfg["base_url"]
    with _client(base, bool(cfg.get("verify_tls", True))) as http:
        body = {"size": 500, "sort": [{"timestamp": {"order": "asc"}}],
                "query": {"bool": {"filter": [
                    {"range": {"timestamp": {"gt": _iso(since)}}},
                    {"range": {"rule.level": {"gte": int(cfg.get("min_level") or 3)}}}]}}}
        resp = http.post(f"{base}/{cfg.get('index') or 'wazuh-alerts-*'}/_search",
                         json=body, auth=(cfg["username"], _secret(conn) or ""))
        _check(resp, "search")
        hits = ((resp.json().get("hits") or {}).get("hits")) or []
    records, newest = [], None
    for h in hits:
        src = h.get("_source") or {}
        records.append(src)
        t = _parse_ts(src.get("timestamp") or src.get("@timestamp"))
        newest = max(newest, t) if newest and t else (t or newest)
    return PullResult(records, "wazuh", newest)


PULLERS = {"defender": pull_defender, "crowdstrike": pull_crowdstrike, "wazuh": pull_wazuh}


def pull(session: Session, conn: XdrConnector, *, now: dt.datetime | None = None) -> dict[str, Any]:
    """Pull one connector, ingest what it returns, record its health. Caller commits."""
    from ..events.pipeline import SourceConfig, ingest_batch

    now = now or dt.datetime.now(UTC)
    conn.last_pull_at = now
    if not configured(conn):
        conn.status, conn.last_error = "not_configured", "credentials or required settings missing"
        return {"status": conn.status, "ingested": 0}
    if conn.rate_limited_until and conn.rate_limited_until > now:
        conn.status = "rate_limited"
        return {"status": conn.status, "ingested": 0}
    since = _parse_ts((conn.cursor or {}).get("since")) or (now - BACKFILL)
    try:
        result = PULLERS[conn.kind](conn, since)
    except RateLimited as exc:
        conn.status, conn.last_error = "rate_limited", str(exc)
        conn.rate_limited_until = now + dt.timedelta(seconds=exc.retry_after)
        conn.consecutive_errors += 1
        return {"status": conn.status, "ingested": 0, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001 - health, not a crash
        conn.status, conn.last_error = "error", f"{type(exc).__name__}: {exc}"[:2000]
        conn.consecutive_errors += 1
        return {"status": conn.status, "ingested": 0, "error": conn.last_error}
    stored = 0
    if result.records:
        batch = ingest_batch(session, conn.organization_id,
                             SourceConfig(kind=result.kind_hint, dataset=f"xdr.{conn.kind}"
                                          if result.kind_hint == "json" else None),
                             [json.dumps(r, default=str) for r in result.records],
                             kind_hint=result.kind_hint, received_at=now)
        stored = batch.stored + batch.duplicates
    if result.newest:
        conn.cursor = {**(conn.cursor or {}), "since": result.newest.isoformat()}
    conn.status, conn.last_error, conn.consecutive_errors = "ok", None, 0
    conn.last_success_at, conn.rate_limited_until = now, None
    conn.rate_limit_remaining = result.rate_limit_remaining
    conn.last_pull_count = len(result.records)
    conn.pulled_total = (conn.pulled_total or 0) + len(result.records)
    return {"status": "ok", "pulled": len(result.records), "ingested": stored}


def connector_dict(conn: XdrConnector) -> dict[str, Any]:
    """Never includes the credential: only whether one is stored."""
    due = None
    if conn.last_pull_at:
        due = (conn.last_pull_at + dt.timedelta(minutes=conn.poll_interval_minutes)).isoformat()
    return {"id": str(conn.id), "kind": conn.kind, "name": conn.name, "enabled": conn.enabled,
            "config": dict(conn.config or {}), "has_credentials": bool(conn.credentials_enc),
            "configured": configured(conn), "poll_interval_minutes": conn.poll_interval_minutes,
            "health": {"status": conn.status if configured(conn) or conn.status != "never"
                       else "not_configured",
                       "last_pull_at": conn.last_pull_at.isoformat() if conn.last_pull_at else None,
                       "last_success_at": conn.last_success_at.isoformat() if conn.last_success_at else None,
                       "last_error": conn.last_error, "consecutive_errors": conn.consecutive_errors,
                       "last_pull_count": conn.last_pull_count, "pulled_total": conn.pulled_total,
                       "rate_limit_remaining": conn.rate_limit_remaining,
                       "rate_limited_until": conn.rate_limited_until.isoformat()
                       if conn.rate_limited_until else None, "next_pull_due": due},
            "cursor": dict(conn.cursor or {})}


__all__ = ["CONFIG", "ConnectorError", "PULLERS", "RateLimited", "configured", "connector_dict",
           "pull", "seal", "validate_config", "uuid"]
