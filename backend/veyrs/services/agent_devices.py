"""Devices an agent scans, and the package inventory of a Linux server (0.125.0).

Settings -> Scanning agents could already do both, one hand edit at a time: write
the asset, repeat its name in the allowlist, type it again to scan it. Here one
request does the steps that have to agree:

* ``add_devices`` puts devices in the asset inventory AND in the allowlist;
* ``scannable`` / ``scan_devices`` list what the agent may scan and queue it;
* ``enrol_inventory`` + ``installer`` give a Linux server its own credential and
  the script that reports its packages.

The policy stays where it was (`services/agents`): nothing here scans or accepts
a target that `authorise_target` would refuse.
"""
from __future__ import annotations

import hashlib
import re
import shlex
import uuid
from pathlib import Path
from typing import Any, Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import ACTIVE_JOB_STATES, AgentJob, Asset, ExecAgent
from . import agents as agent_service, audit, satom_link
from .agents import AgentError, TargetRefused

INVENTORY_LABEL = "inventory"
TOOL = "nuclei"
#: The API accepts at most this many rules on an agent (AgentUpdate).
MAX_RULES = 200
PROGRAM_DIR = Path(__file__).resolve().parents[3] / "integrations" / "veyrs-agent"


def is_inventory(agent: ExecAgent) -> bool:
    return INVENTORY_LABEL in (agent.labels or [])


# ------------------------------------------------------------------- devices
def _host(text: str) -> str:
    host, port = agent_service.split_target(text)
    if port is not None or "://" in text:
        raise TargetRefused(f"{text!r}: write only the name or the address")
    address = agent_service._as_ip(host)
    if address is not None and agent_service._is_reserved(address):
        raise TargetRefused(f"{host} is a reserved address (loopback, link-local or multicast)")
    return host


def _ensure_asset(session: Session, organization_id: uuid.UUID, host: str, *,
                  name: str = "", asset_type: str = "server", group: str = "",
                  actor: dict[str, Any]) -> tuple[Asset, bool]:
    """The asset `host` belongs to; created when the inventory has none."""
    asset = agent_service.find_asset(session, organization_id, host)
    is_ip = agent_service._as_ip(host) is not None
    created = False
    if asset is None and name:
        asset = session.execute(select(Asset).where(
            Asset.organization_id == organization_id, Asset.deleted_at.is_(None),
            func.lower(Asset.name) == name.lower())).scalars().first()
        if asset is not None:           # known by name, not yet by this address
            if is_ip:
                asset.ip_addresses = [*(asset.ip_addresses or []), host]
            elif not asset.fqdn:
                asset.fqdn = host
            else:
                raise AgentError(f"{host}: the asset {asset.name} already has the name {asset.fqdn}")
            audit.record(session, action="asset.update", object_type="asset", object_id=str(asset.id),
                         object_label=asset.name, changes={"added": host}, **actor)
    if asset is None:
        created = True
        asset = Asset(organization_id=organization_id, name=name or host, asset_type=asset_type,
                      hostname=None if is_ip else host, ip_addresses=[host] if is_ip else [])
        session.add(asset)
        session.flush()
        audit.record(session, action="asset.create", object_type="asset", object_id=str(asset.id),
                     object_label=asset.name, changes=audit.diff(None, {"name": asset.name}), **actor)
    if group and group not in (asset.tags or []):
        asset.tags = [*(asset.tags or []), group]
    session.flush()
    return asset, created


def add_devices(session: Session, agent: ExecAgent, lines: Sequence[str], *,
                asset_type: str, group: str = "", actor: dict[str, Any]) -> dict[str, int]:
    """One device per line, ``address`` or ``address name``. All of them or none: the
    message names every bad line, and the caller rolls back."""
    if is_inventory(agent) or satom_link.LABEL in (agent.labels or []):
        raise AgentError("this agent only reports installed software; pick one that runs scans")
    rules, errors, created, known = list(agent.allowed_targets or []), [], 0, 0
    for number, line in enumerate(lines, 1):
        text, _, name = line.strip().partition(" ")
        if not text:
            continue
        try:
            host = _host(text)
            is_ip = agent_service._as_ip(host) is not None
            if any(agent_service._matches(host, is_ip, r) for r in agent.denied_targets or []):
                raise TargetRefused(f"{host} is in the denied targets of this agent")
            _, new = _ensure_asset(session, agent.organization_id, host, name=name.strip()[:255],
                                   asset_type=asset_type, group=group, actor=actor)
            created, known = created + new, known + (not new)
            if not any(agent_service._matches(host, is_ip, r) for r in rules):
                rules.append(host)
        except AgentError as exc:
            errors.append(f"line {number}: {exc}")
    if errors:
        more = f"; and {len(errors) - 5} more" if len(errors) > 5 else ""
        raise AgentError("; ".join(errors[:5]) + more)
    if not created + known:
        raise AgentError("write at least one device")
    if len(rules) > MAX_RULES:
        raise AgentError(f"an agent holds at most {MAX_RULES} allowed targets: "
                         "allow the network instead, for example 192.0.2.0/24")
    if rules != list(agent.allowed_targets or []):
        agent.allowed_targets = rules
        audit.record(session, action="agent.updated", object_type="exec_agent", object_id=agent.id,
                     object_label=agent.name, changes={"allowed_targets": rules}, **actor)
    session.flush()
    return {"created": created, "known": known}


def scannable(session: Session, agent: ExecAgent) -> list[dict[str, Any]]:
    """The assets this agent may scan, by name, each with the target that is accepted."""
    if is_inventory(agent):
        return []
    # shortcut: every asset is compared with every rule here; move the match to SQL
    # if a tenant with tens of thousands of assets finds this page slow.
    rows = session.execute(
        select(Asset.id, Asset.name, Asset.asset_type, Asset.tags, Asset.fqdn, Asset.hostname,
               Asset.ip_addresses)
        .where(Asset.organization_id == agent.organization_id, Asset.deleted_at.is_(None))
        .order_by(func.lower(Asset.name))).all()
    last = {j.asset_id: j for j in session.execute(
        select(AgentJob.asset_id, AgentJob.state, AgentJob.created_at, AgentJob.finished_at)
        .where(AgentJob.organization_id == agent.organization_id, AgentJob.tool == TOOL,
               AgentJob.asset_id.is_not(None))
        .distinct(AgentJob.asset_id)
        .order_by(AgentJob.asset_id, AgentJob.created_at.desc()))}
    out = []
    for row in rows:
        for text in (row.fqdn, row.hostname, *(row.ip_addresses or [])):
            try:
                host, _ = agent_service.split_target(text or "")
                agent_service.policy_rule(agent, host)
            except TargetRefused:
                continue
            job = last.get(row.id)
            out.append({"id": row.id, "name": row.name, "asset_type": row.asset_type,
                        "tags": row.tags or [], "target": host,
                        "last_state": job.state if job else None,
                        "last_at": (job.finished_at or job.created_at) if job else None})
            break
    return out


def scan_devices(session: Session, agent: ExecAgent, asset_ids: Sequence[uuid.UUID], *,
                 profile: str, reason: str, actor_id: uuid.UUID | None) -> dict[str, int]:
    """One job per device, in the order of the list. A device with a scan waiting or
    running is skipped, so a second click does not scan it twice."""
    wanted = set(asset_ids)
    devices = [d for d in scannable(session, agent) if d["id"] in wanted]
    if len(devices) != len(wanted):
        raise TargetRefused("some of these devices are no longer allowed for this agent: reload the page")
    busy = set(session.execute(select(AgentJob.asset_id).where(
        AgentJob.organization_id == agent.organization_id, AgentJob.tool == TOOL,
        AgentJob.asset_id.in_(wanted), AgentJob.state.in_(tuple(ACTIVE_JOB_STATES)))).scalars())
    todo = [d for d in devices if d["id"] not in busy]
    for device in todo:
        agent_service.queue_job(session, agent.organization_id, tool=TOOL, target=device["target"],
                                agent=agent, profile=profile, reason=reason, requested_by_id=actor_id)
    return {"queued": len(todo), "skipped": len(devices) - len(todo)}


# --------------------------------------------------------- package inventory
def enrol_inventory(session: Session, organization_id: uuid.UUID, *, host: str, name: str,
                    actor: dict[str, Any]) -> tuple[ExecAgent, str]:
    """A credential that reports the packages of one server. It works with active
    scanning off: it holds no tools and sends nothing to other hosts."""
    host = _host(host.strip())
    for other in session.execute(select(ExecAgent).where(
            ExecAgent.organization_id == organization_id,
            ExecAgent.labels.contains([INVENTORY_LABEL]))).scalars():
        if other.allowed_targets == [host]:
            raise AgentError(f"{host} already has a package inventory: use New install command in its row")
    asset, _ = _ensure_asset(session, organization_id, host, name=name.strip(), actor=actor)
    return agent_service.enroll(
        session, organization_id, name=asset.name, allowed_targets=[host],
        description="Reports the installed packages of this server.",
        labels=[INVENTORY_LABEL], created_by_id=actor.get("actor_id"), inventory_only=True)


#: Takes the client off a server: the steps in the head of install-inventory.sh, and the check.
CLIENT_REMOVE = """systemctl disable --now veyrs-inventory
rm -rf /opt/veyrs-inventory /etc/veyrs-inventory.env /etc/systemd/system/veyrs-inventory.service
systemctl daemon-reload
userdel veyrs-inventory
[ ! -e /opt/veyrs-inventory ] && [ ! -e /etc/veyrs-inventory.env ] && ! systemctl is-active -q veyrs-inventory
"""


def client_release() -> dict[str, str]:
    """The client this VEYRS installs: its version, the hash of its files, and how to remove it."""
    files = [(PROGRAM_DIR / n).read_bytes() for n in ("install-inventory.sh", "veyrs_agent.py")]
    version = re.search(rb'^VERSION = "([^"]+)"', files[1], re.M)
    return {"version": version.group(1).decode() if version else "",
            "sha256": hashlib.sha256(b"\0".join(files)).hexdigest(), "remove": CLIENT_REMOVE}


def installer(agent: ExecAgent, token: str) -> str:
    """The shell script a server runs: the agent program and this credential inside."""
    if not is_inventory(agent):
        raise AgentError("only the agent of a package inventory has an install script")
    script = (PROGRAM_DIR / "install-inventory.sh").read_text(encoding="utf-8")
    program = (PROGRAM_DIR / "veyrs_agent.py").read_text(encoding="utf-8")
    return (script.replace("@TOKEN@", shlex.quote(token))
            .replace("@TARGET@", shlex.quote(agent.allowed_targets[0]))
            .replace("@PROGRAM@", program.rstrip("\n")))
