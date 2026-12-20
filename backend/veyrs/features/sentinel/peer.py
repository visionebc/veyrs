"""SATOM coexistence: while VEYRS and SATOM share appliances, ONE responder acts.

Owner decisions (2026-11-29): when both are connected the VEYRS Sentinel is
the active responder and SATOM's must not respond; reverting to SATOM is a
manual, audited act; there is no automatic failover of a write-capable
responder.

How the VEYRS side enforces it
------------------------------
* A tenant may configure ONE peer: URL + API token (sealed with
  ``security.secrets``; never returned, logged or shown).
* While VEYRS' response engine is armed, :func:`sync` asks SATOM to delegate
  response (``PUT /api/v1/sentinel/coordination {"delegate": true}`` - the
  SATOM side of this is ``findings/satom-delegation.patch``, applied by the
  integrator) and READS IT BACK (``GET`` the same resource). Only a read-back
  saying SATOM's responder is NOT active counts.
* :func:`clearance` is an input of control 13: with a peer configured,
  execution needs a fresh (< 10 min) read-back of ``responder_active: false``.
  Unreachable, unsupported, stale or "active" all deny.
* Arming VEYRS is REFUSED while the peer reports an active responder.
* :func:`revert` is the manual act: it disarms VEYRS, records who and why,
  and leaves re-arming SATOM to a person in SATOM (its patch refuses to
  release a delegation through the API).
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import set_tenant
from ...services import net_guard, trust_store
from ...services import outbound_proxy
from .models import SentinelCoordination, SentinelPeer

UTC = dt.timezone.utc
PATH = "/api/v1/sentinel/coordination"
FRESH = dt.timedelta(minutes=10)

#: Test seam: an ``httpx.BaseTransport`` used instead of the network.
_transport: httpx.BaseTransport | None = None


def set_transport(transport: httpx.BaseTransport | None) -> None:
    global _transport
    _transport = transport


def get_peer(session: Session, org_id: uuid.UUID) -> SentinelPeer | None:
    set_tenant(session, org_id)
    return session.execute(select(SentinelPeer).where(
        SentinelPeer.organization_id == org_id)).scalar_one_or_none()


def as_dict(p: SentinelPeer | None) -> dict | None:
    if p is None:
        return None
    return {"id": str(p.id), "name": p.name, "url": p.url, "verify_tls": p.verify_tls,
            "enabled": p.enabled, "token_set": bool(p.token_enc), "state": p.state,
            "responder_active": p.responder_active,
            "last_checked_at": p.last_checked_at.isoformat() if p.last_checked_at else None,
            "last_detail": p.last_detail,
            "delegated_at": p.delegated_at.isoformat() if p.delegated_at else None,
            "reverted_at": p.reverted_at.isoformat() if p.reverted_at else None,
            "reverted_by_label": p.reverted_by_label, "revert_reason": p.revert_reason}


def _record(session: Session, org_id: uuid.UUID, kind: str, p: SentinelPeer, detail: str,
            actor: str = "system") -> None:
    session.add(SentinelCoordination(organization_id=org_id, ts=dt.datetime.now(UTC), kind=kind,
                                     peer_state=p.state, responder_active=p.responder_active,
                                     detail=(detail or "")[:2000], actor_label=actor[:200]))


def clearance(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> tuple[str, str]:
    """Control-13 input: may VEYRS act on devices it shares with the peer?"""
    from .actions import FAIL, PASS, UNKNOWN

    now = now or dt.datetime.now(UTC)
    p = get_peer(session, org_id)
    if p is None or not p.enabled:
        return PASS, "no SATOM peer configured"
    if p.state == "reverted":
        return FAIL, (f"response was reverted to {p.name} by {p.reverted_by_label or 'an operator'}"
                      " - VEYRS does not act until a person re-delegates")
    if p.state == "active" or p.responder_active:
        return FAIL, f"{p.name} reports that its own responder is ACTIVE"
    if p.state != "delegated" or p.responder_active is not False:
        return UNKNOWN, f"{p.name} coordination state is '{p.state}': {p.last_detail or ''}".strip()
    if p.last_checked_at is None or now - p.last_checked_at > FRESH:
        return UNKNOWN, f"the last read-back from {p.name} is older than 10 minutes"
    return PASS, f"{p.name} confirmed response is delegated (responder inactive)"


def _call(p: SentinelPeer, method: str, body: dict | None = None) -> tuple[int | None, dict, str]:
    from ...security import secrets as sec

    token = None
    if p.token_enc:
        try:
            token = sec.decrypt(p.token_enc)
        except Exception:  # noqa: BLE001
            return None, {}, "the stored peer token cannot be unsealed"
    if not token:
        return None, {}, "no peer token configured"
    url = p.url.rstrip("/") + PATH
    try:
        if _transport is None:
            net_guard.check_url(url)
    except net_guard.OutboundBlocked as exc:
        return None, {}, f"refused by the outbound policy: {exc}"
    try:
        with httpx.Client(timeout=15.0,
                          **outbound_proxy.client_kwargs(trust_store.httpx_verify(p.verify_tls), _transport, guard=True),
                          headers={"Authorization": f"Bearer {token}",
                                   "Accept": "application/json"}) as c:
            resp = c.request(method, url, json=body)
    except httpx.HTTPError as exc:
        return None, {}, f"{exc.__class__.__name__}"
    try:
        data = resp.json()
    except ValueError:
        data = {}
    return resp.status_code, data if isinstance(data, dict) else {}, ""


def _apply_read(p: SentinelPeer, status: int | None, data: dict, err: str) -> None:
    p.last_checked_at = dt.datetime.now(UTC)
    if status is None:
        p.state, p.responder_active, p.last_detail = "unreachable", None, err
        return
    if status == 404:
        p.state, p.responder_active = "unsupported", None
        p.last_detail = ("the peer has no coordination API (SATOM needs "
                         "findings/satom-delegation.patch)")
        return
    if status >= 400:
        p.state, p.responder_active = "unreachable", None
        p.last_detail = f"HTTP {status}: {data.get('error') or data.get('message') or ''}"[:500]
        return
    active = data.get("responder_active")
    if not isinstance(active, bool):
        p.state, p.responder_active = "unsupported", None
        p.last_detail = "the peer answered without a responder_active flag"
        return
    p.responder_active = active
    if p.state == "reverted":
        p.last_detail = f"read: responder_active={active}, delegated={data.get('delegated')}"
        return
    p.state = "active" if active else ("delegated" if data.get("delegated") else "unknown")
    p.last_detail = (f"read: responder_active={active}, delegated={data.get('delegated')}, "
                     f"mode={data.get('mode') or '-'}")


def sync(session: Session, org_id: uuid.UUID, *, armed: bool, actor: str = "system",
         installation: str = "VEYRS") -> SentinelPeer | None:
    """Read the peer; while VEYRS is armed, request delegation and read it back."""
    p = get_peer(session, org_id)
    if p is None or not p.enabled:
        return p
    status, data, err = _call(p, "GET")
    _apply_read(p, status, data, err)
    _record(session, org_id, "read", p, p.last_detail or "", actor)
    if armed and p.state not in ("reverted", "delegated", "unsupported", "unreachable"):
        status, data, err = _call(p, "PUT", {"delegate": True, "peer": installation,
                                             "reason": "VEYRS Sentinel is the active responder"})
        _record(session, org_id, "delegate_request", p,
                f"HTTP {status}" if status is not None else err, actor)
        status, data, err = _call(p, "GET")        # the write is not the proof: read back
        _apply_read(p, status, data, err)
        if p.state == "delegated" and p.delegated_at is None:
            p.delegated_at = dt.datetime.now(UTC)
        _record(session, org_id, "readback", p, p.last_detail or "", actor)
    session.flush()
    return p


def revert(session: Session, org_id: uuid.UUID, *, actor: str, reason: str) -> SentinelPeer:
    """The manual, audited return of response to SATOM. Disarms VEYRS."""
    from . import config as cfgmod

    p = get_peer(session, org_id)
    if p is None:
        raise ValueError("no SATOM peer is configured")
    if not (reason or "").strip():
        raise ValueError("a reason is required to revert response to the peer")
    cfgmod.put(session, org_id, {"response_enabled": False})
    p.state = "reverted"
    p.reverted_at = dt.datetime.now(UTC)
    p.reverted_by_label = actor[:200]
    p.revert_reason = reason.strip()[:2000]
    p.delegated_at = None
    _record(session, org_id, "revert", p,
            f"VEYRS disarmed; re-arming {p.name} is a manual act in {p.name}: {reason}", actor)
    session.flush()
    return p


def redelegate(session: Session, org_id: uuid.UUID, *, actor: str) -> SentinelPeer:
    """Leave the reverted state (a person decided VEYRS responds again)."""
    p = get_peer(session, org_id)
    if p is None:
        raise ValueError("no SATOM peer is configured")
    if p.state == "reverted":
        p.state = "unknown"
        _record(session, org_id, "config", p, "revert cleared by an operator", actor)
    session.flush()
    return p


def history(session: Session, org_id: uuid.UUID, limit: int = 50) -> list[dict[str, Any]]:
    set_tenant(session, org_id)
    rows = session.execute(select(SentinelCoordination).where(
        SentinelCoordination.organization_id == org_id)
        .order_by(SentinelCoordination.ts.desc()).limit(limit)).scalars()
    return [{"ts": r.ts.isoformat(), "kind": r.kind, "peer_state": r.peer_state,
             "responder_active": r.responder_active, "detail": r.detail,
             "actor_label": r.actor_label} for r in rows]
