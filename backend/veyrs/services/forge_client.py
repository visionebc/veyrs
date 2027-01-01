"""Hand a decided WAF-signature request to FORGE, and read what FORGE proved.

The counterpart, on the far side of the pipeline, to `services/scanners.py`:
scanners pull scanner bytes *in*; this pushes one decided signature request
*out*, to FORGE `POST /api/v1/findings`. Like a scanner driver it speaks HTTP
and nothing else -- no session, no finding writes; `services.artex_decision`
owns those.

FORGE contract (confirmed from the FORGE source):

    POST {base_url}/api/v1/findings
    headers: Authorization: Bearer <token>, Idempotency-Key: <stable key>
    body:    {"title", "summary", "source_ref", "evidence", "cves": [...]}
             title is 4-300 chars
    returns: 201 {"research_case_id": <uuid>}
             200 {"research_case_id": <uuid>, "idempotent_replay": true}

    GET {base_url}/api/v1/range/coverage   (FORGE 0.32.0, any key)
    returns: 200 {"items": [{device, asset, policy, check, technique, verdict, stale, at, run_id, ...}]}

    GET {base_url}/api/v1/ips/coverage     (FORGE 0.35.0, any key)
    returns: 200 {"devices": [{device, read_at, stale, zones: [[{network, gaps}]], cves: {CVE: {zone, signatures}}}]}

The connection (base_url + api key) lives in `organization.settings["forge"]`,
the key sealed with `security.secrets` exactly like a scanner connector credential,
so it is never stored or returned in clear.
"""
from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger("veyrs.forge")

#: Key of the FORGE connection block inside `organization.settings`.
SETTINGS_KEY = "forge"
HTTP_TIMEOUT_S = 15


class ForgeError(RuntimeError):
    """FORGE could not be reached, or refused the request."""


def connection_for(org: Any) -> dict | None:
    """The tenant's FORGE connection, decrypted, or None if not configured."""
    from ..security.secrets import decrypt

    settings = (getattr(org, "settings", None) or {}) if org is not None else {}
    block = settings.get(SETTINGS_KEY) if isinstance(settings, dict) else None
    if not isinstance(block, dict):
        return None
    base_url = (block.get("base_url") or "").strip()
    api_key = decrypt(block.get("api_key_enc"))
    if not base_url or not api_key:
        return None
    return {"base_url": base_url, "api_key": api_key,
            "verify_tls": bool(block.get("verify_tls", True))}


def set_connection(org: Any, base_url: str, api_key: str, *,
                   verify_tls: bool = True) -> dict:
    """Store a FORGE connection on the org, sealing the key. Caller commits."""
    from ..security.secrets import encrypt

    block = {"base_url": (base_url or "").strip(),
             "api_key_enc": encrypt(api_key),
             "verify_tls": bool(verify_tls)}
    org.settings = {**(org.settings or {}), SETTINGS_KEY: block}
    return block


def push_finding(base_url: str, api_key: str, signature_request: dict,
                 idempotency_key: str, *, verify_tls: bool = True,
                 transport: Any = None) -> dict:
    """POST one signature request to FORGE and return its JSON answer.

    `transport` is a test seam (httpx.MockTransport); production leaves it None
    and gets the guarded, proxy-aware transport every outbound call in VEYRS
    uses (net_guard + outbound_proxy + trust_store, as in services/scanners).
    Raises ForgeError on a refused connection or an error status.
    """
    body = {
        "title": signature_request.get("title"),
        "summary": signature_request.get("summary"),
        "source_ref": signature_request.get("source_ref"),
        "evidence": signature_request.get("evidence"),
        "cves": list(signature_request.get("cves") or []),
    }
    return _call("POST", base_url, api_key, "/api/v1/findings", verify_tls=verify_tls, transport=transport,
                 json=body, headers={"Idempotency-Key": idempotency_key})


#: What the console shows of a proof; anything else FORGE sends is dropped.
PROOF_FIELDS = ("device", "asset", "policy", "firmware", "check", "technique", "verdict", "reason",
                "stale", "at", "run_id")


def proven_protection(connection: dict, *, transport: Any = None) -> list[dict]:
    """The last conclusive ARES test of each check on each asset of FORGE."""
    answer = _call("GET", connection["base_url"], connection["api_key"], "/api/v1/range/coverage",
                   verify_tls=connection.get("verify_tls", True), transport=transport)
    items = answer.get("items") if isinstance(answer, dict) else None
    if not isinstance(items, list):
        raise ForgeError("this address did not answer like FORGE 0.32.0 or later")
    return [{k: str(i.get(k) or "")[:300] for k in PROOF_FIELDS} for i in items[:2000] if isinstance(i, dict)]


def ips_coverage(connection: dict, *, transport: Any = None) -> list[dict]:
    """What the IPS of each FortiGate blocks today. A stale device proves nothing and lists nothing."""
    answer = _call("GET", connection["base_url"], connection["api_key"], "/api/v1/ips/coverage",
                   verify_tls=connection.get("verify_tls", True), transport=transport)
    devices = answer.get("devices") if isinstance(answer, dict) else None
    if not isinstance(devices, list):
        raise ForgeError("this address did not answer like FORGE 0.35.0 or later")
    return [{"device": str(d.get("device") or "")[:200], "read_at": d.get("read_at"),
             "zones": [[z for z in zone if isinstance(z, dict)] if isinstance(zone, list) else []
                       for zone in (d.get("zones") if isinstance(d.get("zones"), list) else [])],
             "cves": {str(c): h for c, h in d["cves"].items() if isinstance(h, dict)}
                     if isinstance(d.get("cves"), dict) and not d.get("stale") else {}}
            for d in devices if isinstance(d, dict)]


def _call(method: str, base_url: str, api_key: str, path: str, *, verify_tls: bool, transport: Any,
          json: Any = None, headers: dict | None = None) -> Any:
    import httpx

    from . import net_guard, outbound_proxy, trust_store

    url = base_url.rstrip("/") + path
    if transport is None:
        try:
            net_guard.check_url(url)
        except net_guard.OutboundBlocked as exc:
            raise ForgeError("outbound connection refused: {}".format(exc)) from None
    headers = {"Authorization": "Bearer {}".format(api_key), **(headers or {})}
    kwargs = outbound_proxy.client_kwargs(
        trust_store.httpx_verify(verify_tls), transport=transport, guard=True)
    try:
        with httpx.Client(timeout=HTTP_TIMEOUT_S, follow_redirects=False, **kwargs) as client:
            response = client.request(method, url, json=json, headers=headers)
    except httpx.HTTPError as exc:
        raise ForgeError("FORGE request failed: {}".format(exc)) from exc

    if response.status_code in (401, 403):
        raise ForgeError("FORGE rejected the API key (HTTP {})".format(response.status_code))
    if response.status_code >= 400:
        raise ForgeError("FORGE returned HTTP {}: {}".format(
            response.status_code, response.text[:300]))
    try:
        return response.json()
    except ValueError as exc:
        raise ForgeError("FORGE returned a non-JSON response") from exc
