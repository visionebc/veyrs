"""SATOM's devices and its Linux servers in VEYRS (0.131.0, owner request).

VEYRS never contacts SATOM: every function here answers a call SATOM makes with
its pairing code (`/agents/self/satom/...`).

* **Devices.** SATOM reports the list of devices it manages. The list is kept on
  an asset source of driver ``satom``, created disabled with nothing selected; a
  person picks what is imported in *Settings -> Asset sources* (everything, whole
  ADOMs, or single devices). What is not selected never becomes an asset.
* **Linux servers.** SATOM asks for the install script of the package inventory
  client and runs it over its own SSH connection. It keeps no copy: the script it
  gets is always the one of this version. It may also ask for a nuclei scan.

The second half lets the pairing code add servers and start scans, so it needs its
own switch (``satom_link.servers``), off by default.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import ACTIVE_JOB_STATES, OPEN_STATES, AgentJob, AgentStatus, ExecAgent, Finding
from ..models.cmdb import AssetSource
from . import agent_devices, agents as agent_service, audit, cmdb, local_scanner, satom_link
from .agents import AgentError
from .satom_link import LinkError

SOURCE_SLUG = "satom-devices"
MAX_SERVERS = 500


def _link(session: Session, link: ExecAgent) -> dict:
    _, block = satom_link._block(session, link.organization_id)
    if str(link.id) != block.get("agent_id"):
        raise LinkError("only the SATOM connection's pairing code may do this")
    return block


def _servers_link(session: Session, link: ExecAgent) -> dict:
    block = _link(session, link)
    if not block.get("servers"):
        raise LinkError("VEYRS does not allow this yet: an administrator turns on "
                        "Linux servers of SATOM there (Settings > Data intake > SATOM)")
    return block


def _actor(link: ExecAgent, by: str = "") -> dict[str, Any]:
    return {"organization_id": link.organization_id,
            "actor_label": f"agent:{link.slug}" + (f" ({by})" if by else "")}


# ------------------------------------------------------------------- devices
def receive_devices(session: Session, link: ExecAgent, devices: list[dict]) -> dict[str, Any]:
    """The whole list, every time: a device that is not in it is gone from SATOM."""
    _link(session, link)
    source = session.execute(select(AssetSource).where(
        AssetSource.organization_id == link.organization_id,
        AssetSource.driver == "satom")).scalars().first()
    if source is None:
        source = AssetSource(
            organization_id=link.organization_id, slug=SOURCE_SLUG, name="SATOM", driver="satom",
            description="The devices SATOM manages. Choose which ones become assets.",
            auto_promote=True, promote_creates_assets=True, sync_interval_hours=0)
        session.add(source)
        session.flush()
        audit.record(session, action="cmdb.source.created", object_type="asset_source",
                     object_id=source.id, object_label=source.slug,
                     changes={"driver": "satom", "is_enabled": False}, **_actor(link))
    catalog = sorted({d["key"]: d for d in devices}.values(),
                     key=lambda d: (d["adom_name"].lower(), d["name"].lower()))
    source.sync_state = {**(source.sync_state or {}), "catalog": catalog,
                         "catalog_at": dt.datetime.now(dt.timezone.utc).isoformat()}
    session.commit()
    if source.is_enabled and not cmdb.is_inert(source):
        try:
            # "scheduled": an asset somebody deleted here does not come back by itself.
            cmdb.sync(session, source, trigger="scheduled")
        except cmdb.CmdbError:
            pass        # recorded on the source, where its owner looks
        session.commit()
    return {"devices": len(catalog),
            "selected": len(cmdb.satom_selected(catalog, source.collections)),
            "enabled": source.is_enabled}


# ------------------------------------------------------------- Linux servers
def _client_of(session: Session, organization_id: uuid.UUID, host: str) -> ExecAgent | None:
    return next((a for a in session.execute(select(ExecAgent).where(
        ExecAgent.organization_id == organization_id,
        ExecAgent.labels.contains([agent_devices.INVENTORY_LABEL]))).scalars()
        if a.allowed_targets == [host]), None)


def _scanner(session: Session, organization_id: uuid.UUID, block: dict) -> ExecAgent | None:
    """The scanner chosen for SATOM itself, else the first one with nuclei on."""
    usable = [s["id"] for s in satom_link.scanners(session, organization_id, block)
              if s["nuclei_enabled"]]
    chosen = (block.get("nuclei") or {}).get("agent_id")
    pick = chosen if chosen in usable else next(iter(usable), None)
    return session.get(ExecAgent, uuid.UUID(pick)) if pick else None


def servers(session: Session, link: ExecAgent, hosts: Sequence[str]) -> dict[str, Any]:
    """What VEYRS knows about each of these servers, and the client it would install now."""
    block, org = _servers_link(session, link), link.organization_id
    clients = {a.allowed_targets[0]: a for a in session.execute(select(ExecAgent).where(
        ExecAgent.organization_id == org,
        ExecAgent.labels.contains([agent_devices.INVENTORY_LABEL]))).scalars()
        if len(a.allowed_targets or []) == 1}
    out: dict[str, Any] = {}
    for host in dict.fromkeys(hosts):
        try:
            key = agent_devices._host(host)
        except AgentError:
            out[host] = {"client": None, "asset": None}
            continue
        client, asset = clients.get(key), agent_service.find_asset(session, org, key)
        row: dict[str, Any] = {"asset": None, "client": client and {
            "status": client.status, "version": client.agent_version,
            "last_report": (client.meta or {}).get("last_inventory")}}
        if asset is not None:
            found = dict(session.execute(
                select(Finding.severity, func.count()).where(
                    Finding.organization_id == org, Finding.asset_id == asset.id,
                    Finding.state.in_(tuple(OPEN_STATES))).group_by(Finding.severity)).all())
            job = session.execute(select(AgentJob).where(
                AgentJob.organization_id == org, AgentJob.asset_id == asset.id,
                AgentJob.tool == agent_devices.TOOL)
                .order_by(AgentJob.created_at.desc()).limit(1)).scalars().first()
            row["asset"] = {"id": str(asset.id), "name": asset.name}
            row["findings"] = {(k or "unknown"): n for k, n in found.items()}
            row["scan"] = job and {
                "state": job.state, "at": (job.finished_at or job.created_at).isoformat(),
                "error": job.error}
        out[host] = row
    scanner = _scanner(session, org, block)
    return {"client": agent_devices.client_release(), "scanner": scanner and scanner.name,
            "servers": out}


def client_installer(session: Session, link: ExecAgent, *, host: str, name: str,
                     by: str) -> dict[str, Any]:
    """Enrol the server, or give its client a new credential, and return the script."""
    _servers_link(session, link)
    agent = _client_of(session, link.organization_id, agent_devices._host(host))
    if agent is None:
        agent, token = agent_devices.enrol_inventory(
            session, link.organization_id, host=host, name=name, actor=_actor(link, by))
    elif agent.status == AgentStatus.DISABLED.value:
        raise LinkError(f"the client of {agent.name} was disabled in VEYRS (Scanning agents)")
    else:
        token = agent_service.rotate_token(session, agent)
    audit.record(session, action="satom_link.client_script", object_type="exec_agent",
                 object_id=agent.id, object_label=agent.name, changes={"host": host},
                 **_actor(link, by))
    session.flush()
    return {**agent_devices.client_release(), "script": agent_devices.installer(agent, token)}


def client_removed(session: Session, link: ExecAgent, *, host: str, by: str) -> bool:
    """SATOM took the client off the server: its credential goes too. The asset stays."""
    _servers_link(session, link)
    agent = _client_of(session, link.organization_id, agent_devices._host(host))
    if agent is None:
        return False
    audit.record(session, action="agent.deleted", object_type="exec_agent", object_id=agent.id,
                 object_label=agent.name, **_actor(link, by))
    session.delete(agent)
    session.flush()
    return True


def scan(session: Session, link: ExecAgent, *, host: str, name: str, by: str) -> dict[str, Any]:
    """Put the server in the scanner's targets and queue one nuclei scan of it."""
    block, org = _servers_link(session, link), link.organization_id
    scanner = _scanner(session, org, block)
    if scanner is None:
        raise LinkError("VEYRS has no scanner turned on (Settings > Data intake > Scanning agents)")
    key = agent_devices._host(host)
    agent_devices.add_devices(session, scanner, [f"{key} {name}"], asset_type="server",
                              actor=_actor(link, by))
    asset = agent_service.find_asset(session, org, key)
    done = agent_devices.scan_devices(
        session, scanner, [asset.id], profile="quick", actor_id=None,
        reason=f"Asked from SATOM by {by or 'an operator'}")
    session.commit()
    local_scanner.write_allow(scanner)
    return {**done, "scanner": scanner.name}
