"""Where data comes in, assigned to one organization (0.101.0).

Asset sources, scanners, agents, event sources, XDR and ITSM connectors have
always belonged to one organization. What was missing was moving one: whoever
runs the installation connects a system and then decides whose it is.

`assign` creates it in the target with its configuration and its credential,
and starts it from zero there. What it had already brought in stays where it
was: inventory and findings are never moved or shared. The original loses its
credential and is turned off, or deleted if it was never used, so two
organizations never read through the same connection.
"""
from __future__ import annotations

import copy
import json
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import inspect, or_, select
from sqlalchemy.orm import Session

from ..features.events.models import EventSource
from ..features.xdr.models import XdrConnector
from ..models import AssetSource, ExecAgent, ItsmConnector, ScannerConnector
from ..models.agent import AgentJob, AgentStatus, AgentTool, TERMINAL_JOB_STATES
from ..models.tenancy import Organization
from . import identity, satom_link

_ALWAYS_NEW = {"id", "organization_id", "created_at", "updated_at"}


class IntakeError(ValueError):
    """Refused; the text is for the administrator."""


@dataclass(frozen=True)
class Kind:
    model: Any
    last: str                                  # when it last did something; None = never used
    #: Runtime state and references to rows of the old organization: start empty.
    fresh: dict[str, Any] = field(default_factory=dict)
    secret: tuple[str, ...] = ("credentials_enc",)
    enabled: str = "is_enabled"
    unique: str = "slug"


KINDS: dict[str, Kind] = {
    "asset_source": Kind(AssetSource, "last_sync_at", {
        "sync_state": {}, "last_error": None, "last_run_id": None, "team_match": None}),
    "scanner": Kind(ScannerConnector, "last_sync_at", {
        "sync_state": {}, "last_error": None, "last_run_id": None,
        # Closing what is absent is only right inside an engagement, and that stays behind.
        "engagement_id": None, "close_absent": False}),
    "agent": Kind(ExecAgent, "last_heartbeat_at", {"created_by_id": None}, secret=()),
    "event_source": Kind(EventSource, "last_event_at", {
        "events_total": 0, "parse_errors_total": 0, "dropped_total": 0, "duplicates_total": 0,
        "last_error": None, "last_error_at": None, "health_status": "never",
        "health_checked_at": None, "silent_since": None}, secret=(), enabled="enabled"),
    "xdr": Kind(XdrConnector, "last_pull_at", {
        "cursor": {}, "status": "never", "last_success_at": None, "last_error": None,
        "consecutive_errors": 0, "pulled_total": 0, "last_pull_count": 0,
        "rate_limit_remaining": None, "rate_limited_until": None}, enabled="enabled", unique="name"),
    "itsm": Kind(ItsmConnector, "last_sync_at", {"last_error": None, "last_inbound_at": None, "last_pull_at": None},
                 secret=("credentials_enc", "inbound_secret_enc")),
}


def _address(row: Any) -> str | None:
    if isinstance(row, ExecAgent):
        return row.hostname or row.last_ip
    if isinstance(row, EventSource):
        return ", ".join(row.sender_ips or []) or None
    if isinstance(row, XdrConnector):
        return (row.config or {}).get("base_url") or row.kind
    return row.base_url


def listing(session: Session, org: Organization) -> list[dict[str, Any]]:
    """What brings data into one organization. Names and addresses, never a credential."""
    out = []
    with identity.bound(session, org.id):
        for key, kind in KINDS.items():
            for row in session.execute(select(kind.model).where(
                    kind.model.organization_id == org.id).order_by(kind.model.name)).scalars():
                out.append({"kind": key, "id": str(row.id), "name": row.name, "address": _address(row),
                            "enabled": bool(getattr(row, kind.enabled)),
                            "last_activity_at": getattr(row, kind.last)})
    return out


def _free(session: Session, kind: Kind, org: Organization, value: str) -> str:
    column = getattr(kind.model, kind.unique)
    taken = set(session.execute(select(column).where(kind.model.organization_id == org.id)).scalars())
    size, n, out = column.type.length, 2, value
    while out in taken:
        out, n = f"{value[:size - 4]}-{n}", n + 1
    return out


def _refuse_agent_in_use(session: Session, source: Organization, agent: ExecAgent) -> None:
    link = (source.settings or {}).get(satom_link.SETTINGS_KEY)
    if satom_link.LABEL in (agent.labels or []) or str(agent.id) in json.dumps(link or {}):
        raise IntakeError("this agent belongs to the SATOM link of its organization: remove it there first")
    busy = session.execute(select(AgentJob.id).where(
        or_(AgentJob.agent_id == agent.id, AgentJob.requested_agent_id == agent.id),
        AgentJob.state.not_in(tuple(TERMINAL_JOB_STATES)))).first()
    if busy is not None:
        raise IntakeError("this agent has scans queued or running: wait for them or cancel them first")


def assign(session: Session, kind_key: str, item_id: uuid.UUID, source: Organization,
           target: Organization) -> dict[str, Any]:
    """Move one intake from `source` to `target`. The caller audits and commits."""
    kind = KINDS.get(kind_key)
    if kind is None:
        raise IntakeError("unknown kind of intake")
    if source.id == target.id:
        raise IntakeError("it already belongs to that organization")
    if not target.is_active or target.is_deleted:
        raise IntakeError("that organization is suspended")
    with identity.bound(session, source.id):
        old = session.execute(select(kind.model).where(
            kind.model.id == item_id, kind.model.organization_id == source.id)
            .with_for_update()).scalars().first()
        if old is None:
            raise LookupError(kind_key)
        if isinstance(old, ExecAgent):
            _refuse_agent_in_use(session, source, old)
        values = {c.key: copy.deepcopy(getattr(old, c.key)) for c in inspect(kind.model).column_attrs
                  if c.key not in _ALWAYS_NEW}
        values.update({**copy.deepcopy(kind.fresh), kind.last: None})
        tools = []
        if isinstance(old, ExecAgent):
            tools = [{c.key: copy.deepcopy(getattr(t, c.key)) for c in inspect(AgentTool).column_attrs
                      if c.key not in _ALWAYS_NEW | {"agent_id"}} for t in old.tools]
        name, used = old.name, getattr(old, kind.last) is not None
        # The credential, the token and the sender addresses move: they leave here first.
        if used:
            for column in kind.secret:
                setattr(old, column, None)
            if isinstance(old, ExecAgent):
                old.token_prefix, old.token_hash = secrets.token_hex(8), secrets.token_hex(32)
                old.status = AgentStatus.DISABLED.value
            else:
                setattr(old, kind.enabled, False)
            if isinstance(old, EventSource):
                old.sender_ips = []
            if isinstance(old, ItsmConnector):
                old.inbound_enabled = False
        else:
            session.delete(old)
        session.flush()
    with identity.bound(session, target.id):
        values[kind.unique] = _free(session, kind, target, values[kind.unique])
        new = kind.model(id=uuid.uuid4(), organization_id=target.id, **values)
        session.add(new)
        session.flush()
        for tool in tools:
            session.add(AgentTool(organization_id=target.id, agent_id=new.id, **tool))
        session.flush()
    return {"id": new.id, "name": name, "original": "turned off" if used else "removed"}
