"""The FortiGate external block list - a list VEYRS publishes, never a write it performs.

VEYRS has NO FortiGate client and no credential that could write one. The
border is told what to block by READING this list (a FortiGate "external
block list" / threat-feed connector); the deny policy that references it is
created by the operator. Same rule as FortiWeb: Sentinel never binds its own
enforcement point.

The list is rendered from the database on EVERY request and filtered by
``expires_at``, so a stopped responder cannot serve an expired address. What a
border keeps when it cannot reach VEYRS is stated in the header:
``generated_at`` and ``stale_after``.

Entries: addresses of ``block_ip`` actions currently APPLIED on a FortiWeb
(verified by re-read), within their TTL. Never listed: anything that is not a
unicast host address, anything in the never-block list, and ANYTHING while
the never-block list has a line that does not parse.

The URL is ``/sentinel/feed/<org slug>/<token>/blocklist.txt``. The token is
the whole authentication; only its SHA-256 is stored. An unset token, a wrong
token, an unknown organization and a disabled feed all answer the same 404.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import secrets as pysecrets
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import actions
from . import config as cfgmod
from .models import SentinelAction

UTC = dt.timezone.utc


def token_hash(token: str) -> str:
    return hashlib.sha256((token or "").encode()).hexdigest()


def rotate(session: Session, org_id: uuid.UUID) -> str:
    """New token (returned ONCE). No grace period: the old URL stops working now."""
    token = pysecrets.token_urlsafe(32)
    row = cfgmod.ensure_row(session, org_id)
    row.feed_token_hash = token_hash(token)
    row.feed_token_rotated_at = dt.datetime.now(UTC)
    session.flush()
    return token


def token_ok(session: Session, org_id: uuid.UUID, token: str) -> bool:
    row = cfgmod._row(session, org_id)
    if row is None or not row.feed_token_hash or not token:
        return False
    return hmac.compare_digest(row.feed_token_hash, token_hash(token))


def entries(session: Session, org_id: uuid.UUID, cfg: dict,
            now: dt.datetime | None = None) -> tuple[list[dict], list[str]]:
    now = now or dt.datetime.now(UTC)
    notes: list[str] = []
    _nets, bad = cfgmod.protected_networks(cfg.get("protect_cidrs", ""))
    if bad:
        return [], ["the never-block list has unparseable lines: nothing is listed"]
    rows = session.execute(select(SentinelAction).where(
        SentinelAction.organization_id == org_id, SentinelAction.action_type == "block_ip",
        SentinelAction.status == SentinelAction.STATUS_APPLIED,
        SentinelAction.expires_at.is_not(None), SentinelAction.expires_at > now)
        .order_by(SentinelAction.applied_at.desc())).scalars()
    out: dict[str, dict] = {}
    for a in rows:
        status, why = actions.target_ip_verdict(a.target, cfg.get("protect_cidrs", ""))
        if status != actions.PASS:
            notes.append(f"skipped {a.target}: {why}")
            continue
        if a.target in out:
            continue
        out[a.target] = {"ip": a.target, "expires_at": a.expires_at.isoformat(),
                         "action_id": str(a.id)}
    cap = int(cfg.get("feed_max_entries") or 500)
    listed = list(out.values())
    if len(listed) > cap:
        notes.append(f"{len(listed) - cap} entr(y/ies) beyond the {cap} cap not published")
        listed = listed[:cap]
    return listed, notes


def render(session: Session, org_id: uuid.UUID, cfg: dict, now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(UTC)
    listed, notes = entries(session, org_id, cfg, now)
    stale = now + dt.timedelta(minutes=int(cfg.get("feed_stale_minutes") or 30))
    lines = ["# VEYRS Sentinel external block list (read-only)",
             f"# generated_at={now.isoformat(timespec='seconds')}",
             f"# stale_after={stale.isoformat(timespec='seconds')}",
             f"# entries={len(listed)}"]
    lines += [f"# note: {n}" for n in notes[:20]]
    lines += [e["ip"] for e in listed]
    return "\n".join(lines) + "\n"
