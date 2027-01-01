"""SATOM connection: one switch plus SATOM's addresses (0.79.0, owner request).

SATOM reports its own installed software -- OS components, every Python
package of its venv, vendored browser assets -- to the endpoint an execution
agent uses, ``POST /agents/self/inventory``. It does not install the agent:
its own inventory is the more complete of the two.

This module only manages the credential that endpoint needs. Turning the
connection on enrols ONE inventory-only ``ExecAgent`` (label ``satom``) whose
allowlist is exactly the addresses typed here, and returns its token ONCE as
the pairing code the operator pastes into SATOM. The agent holds no tools and
never heartbeats, so it cannot be handed a scan; the target policy of
``submit_inventory`` still applies, so a code copied elsewhere can only write
the inventory of the addresses listed here.

Turning it off disables that agent (its reports answer 403); turning it back
on re-enables the same agent and the code already in SATOM keeps working.

Nuclei scans of SATOM (0.92.0, owner request): on the same page an operator
picks an execution agent that declares nuclei, a profile and a schedule. VEYRS
then ASKS; it scans only after SATOM allowed it with one click (SATOM reports
that consent through ``POST /agents/self/satom`` with the same pairing code).
The target being scanned grants the permission, never the scanner. Switching
it on adds the SATOM addresses, as literals, to that agent's allowlist and
writes them to the agent's managed local allowlist
(``managed-allow.d/<org>.txt``); switching it off removes exactly what it
added and cancels the scans not yet started.

SATOM's devices and Linux servers (0.131.0) are in `services/satom_fleet`; this
module only keeps the switch of the Linux servers, ``servers`` in the block.
With it on, the code may also enrol servers and start scans of them.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import os
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..models import ExecAgent
from ..models.agent import ACTIVE_JOB_STATES, AgentJob, AgentStatus, AgentTool, JobState
from ..models.tenancy import Organization, settings_block
from . import agents as agent_service
from . import audit, scanning

SETTINGS_KEY = "satom_link"
LABEL = "satom"
MAX_ADDRESSES = 8

NUCLEI_TOOL = "nuclei"
PROFILES = ("quick", "full")
SCHEDULE_DAYS = {"off": None, "daily": 1, "weekly": 7}
MAX_JOBS_KEPT = 10
#: SATOM's nginx allows 50 requests/s per client on /api/v1/ (burst 100); at
#: nuclei's default 150/s the 0.92.0 end-to-end scan drew 28 HTTP 429 there.
SATOM_RATE_LIMIT = 40
MANAGED_ALLOW_ENV = "VEYRS_AGENT_MANAGED_ALLOW_DIR"
MANAGED_ALLOW_DEFAULT = "/opt/veyrs/var/agent/managed-allow.d"

log = logging.getLogger("veyrs.satom_link")


class LinkError(ValueError):
    pass


def normalise_addresses(raw: Any) -> list[str]:
    """IP literals only: the allowlist must name exactly the SATOM nodes."""
    if isinstance(raw, str):
        raw = raw.replace(";", ",").replace("\n", ",").split(",")
    out: list[str] = []
    for item in raw or []:
        text = str(item).strip()
        if not text:
            continue
        try:
            address = str(ipaddress.ip_address(text))
        except ValueError:
            raise LinkError(f"{text!r} is not an IP address") from None
        if address not in out:
            out.append(address)
    if len(out) > MAX_ADDRESSES:
        raise LinkError(f"at most {MAX_ADDRESSES} SATOM addresses")
    return out


def _block(session: Session, organization_id: uuid.UUID) -> tuple[Organization, dict]:
    organization = session.get(Organization, organization_id)
    if organization is None:
        raise LinkError("organization not found")
    return organization, settings_block(organization, SETTINGS_KEY)


def _agent(session: Session, organization_id: uuid.UUID, block: dict) -> ExecAgent | None:
    agent_id = block.get("agent_id")
    if not agent_id:
        return None
    agent = session.get(ExecAgent, uuid.UUID(agent_id))
    if agent is None or agent.organization_id != organization_id:
        return None
    return agent


def _iso(value: dt.datetime | None) -> str | None:
    return value.isoformat() if value else None


def state(session: Session, organization_id: uuid.UUID) -> dict[str, Any]:
    from .. import modules

    _, block = _block(session, organization_id)
    agent = _agent(session, organization_id, block)
    return {
        "enabled": bool(block.get("enabled")) and agent is not None,
        "addresses": list(block.get("addresses") or []),
        "agent_id": str(agent.id) if agent else None,
        "agent_slug": agent.slug if agent else None,
        "code_issued_at": _iso(agent.token_issued_at) if agent else None,
        "last_report": (agent.meta or {}).get("last_inventory") if agent else None,
        "changed_at": block.get("changed_at"),
        # The inventory endpoint lives in the agents router: with that section
        # switched off every SATOM report answers 404.
        "agents_module_on": modules.is_enabled("agents"),
        "nuclei": nuclei_state(session, organization_id, block),
        "servers": bool(block.get("servers")),
    }


def save(
    session: Session,
    organization_id: uuid.UUID,
    *,
    enabled: bool,
    addresses: Any,
    servers: bool | None = None,
    actor_id: uuid.UUID | None = None,
) -> tuple[dict[str, Any], str | None]:
    """Apply the switch. Returns (state, pairing code or None). ``servers`` None
    leaves that switch as it is.

    A code is minted only when the agent is created; later saves keep the code
    SATOM already holds. ``new_code`` replaces it on demand.
    """
    organization, block = _block(session, organization_id)
    addresses = normalise_addresses(addresses)
    agent = _agent(session, organization_id, block)
    code = None

    if enabled:
        if not addresses:
            raise LinkError("give at least one SATOM address")
        if agent is None:
            agent, code = agent_service.enroll(
                session, organization_id,
                name="SATOM",
                description="SATOM connection: reports SATOM's installed software. "
                            "Inventory only; managed in Administration -> SATOM.",
                allowed_targets=addresses,
                # SATOM nodes are usually not in the asset register yet; the
                # allowlist above is what bounds them.
                require_asset_match=False,
                labels=[LABEL],
                created_by_id=actor_id,
                inventory_only=True,
            )
        else:
            agent.allowed_targets = addresses
            if agent.status == AgentStatus.DISABLED.value:
                agent_service.set_status(session, agent, AgentStatus.PENDING.value,
                                         actor_id=actor_id)
    elif agent is not None and agent.status != AgentStatus.DISABLED.value:
        agent_service.set_status(session, agent, AgentStatus.DISABLED.value, actor_id=actor_id)

    # Nuclei scans follow the connection: new addresses reach the scanner's
    # allowlist, and a connection switched off takes the scans with it.
    nuclei = _nuclei(block)
    if nuclei.get("enabled"):
        scanner = _scanner(session, organization_id, nuclei.get("agent_id"))
        if enabled and scanner is not None:
            _apply(session, scanner, addresses, nuclei, actor_id)
        else:
            _switch_off(session, organization_id, nuclei, actor_id,
                        "the SATOM connection was switched off")
        block["nuclei"] = nuclei

    block.update({
        "enabled": bool(enabled),
        "addresses": addresses,
        "servers": bool(block.get("servers") if servers is None else servers),
        "agent_id": str(agent.id) if agent else None,
        "changed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "changed_by_id": str(actor_id) if actor_id else None,
    })
    _store(organization, block)
    session.flush()
    write_managed_allow(organization_id, block)
    return state(session, organization_id), code


def new_code(session: Session, organization_id: uuid.UUID, *,
             actor_id: uuid.UUID | None = None) -> str:
    """Replace the pairing code. The old one stops working at once."""
    _, block = _block(session, organization_id)
    agent = _agent(session, organization_id, block)
    if agent is None or not block.get("enabled"):
        raise LinkError("turn the SATOM connection on first")
    return agent_service.rotate_token(session, agent, actor_id=actor_id)


# --------------------------------------------------------------------------- #
#  Nuclei scans of SATOM (0.92.0)                                               #
# --------------------------------------------------------------------------- #
def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _store(organization: Organization, block: dict) -> None:
    settings = dict(organization.settings or {})   # reassign: JSONB mutation is not tracked
    settings[SETTINGS_KEY] = block
    organization.settings = settings


def _nuclei(block: dict) -> dict:
    return dict(block.get("nuclei") or {})


def _consent(block: dict) -> dict:
    return dict(block.get("satom_consent") or {})


def _scanner(session: Session, organization_id: uuid.UUID, agent_id: Any) -> ExecAgent | None:
    if not agent_id:
        return None
    try:
        agent = session.get(ExecAgent, uuid.UUID(str(agent_id)))
    except ValueError:
        return None
    return agent if agent is not None and agent.organization_id == organization_id else None


def scanners(session: Session, organization_id: uuid.UUID, block: dict | None = None) -> list[dict]:
    """Enabled agents that declared nuclei, the SATOM link agent excluded."""
    if block is None:
        _, block = _block(session, organization_id)
    rows = session.execute(
        select(ExecAgent, AgentTool)
        .join(AgentTool, AgentTool.agent_id == ExecAgent.id)
        .where(ExecAgent.organization_id == organization_id,
               ExecAgent.status != AgentStatus.DISABLED.value,
               AgentTool.name == NUCLEI_TOOL)
        .order_by(ExecAgent.name)
    ).all()
    return [{"id": str(a.id), "name": a.name, "slug": a.slug, "last_ip": a.last_ip,
             "status": a.status, "nuclei_enabled": bool(t.enabled),
             "profiles": list(t.profiles or [])}
            for a, t in rows if str(a.id) != block.get("agent_id")]


def _satom_jobs(session: Session, organization_id: uuid.UUID, states) -> list[AgentJob]:
    return list(session.execute(select(AgentJob).where(
        AgentJob.organization_id == organization_id,
        AgentJob.meta.contains({"satom_link": True}),
        AgentJob.state.in_(list(states)),
    )).scalars())


def _cancel_pending(session: Session, organization_id: uuid.UUID,
                    actor_id: uuid.UUID | None, note: str) -> int:
    """Cancel SATOM scans that have not started; a running scan is left to finish."""
    jobs = _satom_jobs(session, organization_id, (JobState.QUEUED.value, JobState.LEASED.value))
    for job in jobs:
        agent_service.cancel_job(session, job, actor_id=actor_id, note=note)
    return len(jobs)


def _apply(session: Session, agent: ExecAgent, addresses: list[str], nuclei: dict,
           actor_id: uuid.UUID | None) -> None:
    """Make the scanner's allowlist carry exactly the SATOM addresses we added."""
    prev = set(nuclei.get("added_targets") or [])
    rules = [r for r in (agent.allowed_targets or []) if not (r in prev and r not in addresses)]
    added = [a for a in prev if a in addresses]
    for address in addresses:
        if address not in rules:
            rules.append(address)
            added.append(address)
    agent.allowed_targets = rules
    tool = session.execute(select(AgentTool).where(
        AgentTool.agent_id == agent.id, AgentTool.name == NUCLEI_TOOL)).scalars().first()
    if tool is None:
        raise LinkError(f"agent {agent.slug} has not declared nuclei")
    if not tool.enabled:
        agent_service.set_tool_enabled(session, agent, NUCLEI_TOOL, True, actor_id=actor_id)
        nuclei["tool_enabled_by_link"] = True
    nuclei["added_targets"] = added
    nuclei["agent_id"] = str(agent.id)


def _revert(session: Session, organization_id: uuid.UUID, nuclei: dict,
            actor_id: uuid.UUID | None) -> None:
    """Undo exactly what ``_apply`` did; what an operator set by hand stays."""
    agent = _scanner(session, organization_id, nuclei.get("agent_id"))
    if agent is not None:
        added = set(nuclei.get("added_targets") or [])
        agent.allowed_targets = [r for r in (agent.allowed_targets or []) if r not in added]
        if nuclei.get("tool_enabled_by_link"):
            try:
                agent_service.set_tool_enabled(session, agent, NUCLEI_TOOL, False, actor_id=actor_id)
            except agent_service.ToolRefused:
                pass
    nuclei.update(added_targets=[], tool_enabled_by_link=False)


def _switch_off(session: Session, organization_id: uuid.UUID, nuclei: dict,
                actor_id: uuid.UUID | None, note: str) -> None:
    _revert(session, organization_id, nuclei, actor_id)
    _cancel_pending(session, organization_id, actor_id, note)
    nuclei["enabled"] = False


def save_nuclei(
    session: Session,
    organization_id: uuid.UUID,
    *,
    enabled: bool,
    agent_id: Any = None,
    profile: str | None = None,
    schedule: str | None = None,
    actor_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    organization, block = _block(session, organization_id)
    profile = (profile or "quick").strip().lower()
    schedule = (schedule or "off").strip().lower()
    if profile not in PROFILES:
        raise LinkError(f"profile must be one of {', '.join(PROFILES)}")
    if schedule not in SCHEDULE_DAYS:
        raise LinkError(f"schedule must be one of {', '.join(SCHEDULE_DAYS)}")
    nuclei = _nuclei(block)
    if enabled:
        if not (block.get("enabled") and _agent(session, organization_id, block)):
            raise LinkError("turn the SATOM connection on first")
        if str(agent_id or "") not in {s["id"] for s in scanners(session, organization_id, block)}:
            raise LinkError("there is no scanner to use: turn one on in Settings -> Scanning agents")
        agent = _scanner(session, organization_id, agent_id)
        if nuclei.get("agent_id") and nuclei["agent_id"] != str(agent.id):
            _revert(session, organization_id, nuclei, actor_id)
        _apply(session, agent, list(block.get("addresses") or []), nuclei, actor_id)
        nuclei["enabled"] = True
    else:
        _switch_off(session, organization_id, nuclei, actor_id,
                    "nuclei scans of SATOM were switched off")
    nuclei.update(profile=profile, schedule=schedule, changed_at=_now(),
                  changed_by_id=str(actor_id) if actor_id else None)
    block["nuclei"] = nuclei
    _store(organization, block)
    session.flush()
    write_managed_allow(organization_id, block)
    return state(session, organization_id)


def record_consent(session: Session, link_agent: ExecAgent, *, allowed: bool,
                   version: str | None = None) -> dict[str, Any]:
    """SATOM's answer: may VEYRS scan it? Returns what VEYRS is asking for."""
    organization_id = link_agent.organization_id
    organization, block = _block(session, organization_id)
    if str(link_agent.id) != block.get("agent_id"):
        raise LinkError("only the SATOM connection's pairing code may report scan consent")
    consent, now, allowed = _consent(block), _now(), bool(allowed)
    # Only a change is an answer: until somebody there clicks, SATOM reports
    # "not allowed" every 10 minutes, and that is not a revocation.
    if bool(consent.get("nuclei_allowed")) != allowed:
        consent.update(at=now, revoked=not allowed)
        audit.record(session, action="satom_link.consent_" + ("allowed" if allowed else "revoked"),
                     object_type="organization", object_id=organization_id,
                     object_label="SATOM connection", organization_id=organization_id,
                     actor_label=f"agent:{link_agent.slug}",
                     changes={"nuclei_allowed": allowed, "satom_version": version})
        if not allowed:
            _cancel_pending(session, organization_id, None, "SATOM revoked its permission")
    consent.update(nuclei_allowed=allowed, reported_at=now,
                   satom_version=str(version)[:40] if version else None)
    block["satom_consent"] = consent
    _store(organization, block)
    session.flush()
    return {"nuclei": _view(session, organization_id, block)}


EVENT_SOURCE_SLUG = "satom-waf-attacks"


def receive_events(session: Session, link_agent: ExecAgent, *, events: list[dict],
                   verdicts: list[dict], sender: str | None = None) -> dict[str, Any]:
    """WAF attacks SATOM read from its appliances, and what its operators decided about them.

    Raises LinkError when the caller is not the SATOM connection or the event
    source was disabled here; ``events.buffer`` errors pass through (429/503).
    """
    from ..features.events import buffer
    from ..features.events.models import EventSource
    from ..features.sentinel import incident as sentinel_incident

    organization_id = link_agent.organization_id
    _, block = _block(session, organization_id)
    if str(link_agent.id) != block.get("agent_id"):
        raise LinkError("only the SATOM connection's pairing code may report attacks")
    src = session.execute(select(EventSource).where(
        EventSource.organization_id == organization_id,
        EventSource.slug == EVENT_SOURCE_SLUG)).scalar_one_or_none()
    if src is None:
        # An attack log can be quiet for days; the tenant's silence default would call that a fault.
        src = EventSource(organization_id=organization_id, name="SATOM", slug=EVENT_SOURCE_SLUG,
                          kind="satom", expected_interval_minutes=7 * 24 * 60,
                          description="WAF attacks SATOM reads from its FortiWeb and FortiADC "
                                      "appliances (Administration -> SATOM).")
        session.add(src)
        session.flush()
        audit.record(session, action="events.source.create", object_type="event_source",
                     object_id=src.id, object_label=src.slug, organization_id=organization_id,
                     actor_label=f"agent:{link_agent.slug}", changes={"kind": "satom"})
    if not src.enabled:
        raise LinkError("the SATOM event source is disabled in VEYRS")
    source_id = src.id
    unmatched = [v["incident"] for v in verdicts if not sentinel_incident.satom_verdict(
        session, organization_id, incident=v["incident"], verdict=v["verdict"], by=v["by"],
        detail=v["detail"], close_incident=v["close"])]
    # The worker reads the source by id: it has to be committed before its first event is queued.
    session.commit()
    if events:
        buffer.enqueue(organization_id, events, source_id=source_id, kind="satom",
                       encoding="json", sender=sender)
    return {"accepted": len(events), "verdicts_unmatched": unmatched}


def _target(address: str) -> str:
    return f"https://[{address}]" if ":" in address else f"https://{address}"


def scan_now(session: Session, organization_id: uuid.UUID, *,
             actor_id: uuid.UUID | None = None) -> list[AgentJob]:
    """One nuclei job per SATOM node; a node with a scan in flight is skipped."""
    organization, block = _block(session, organization_id)
    nuclei = _nuclei(block)
    if not (block.get("enabled") and nuclei.get("enabled")):
        raise LinkError("switch nuclei scans of SATOM on first")
    if not _consent(block).get("nuclei_allowed"):
        raise LinkError("SATOM has not allowed nuclei scans yet "
                        "(SATOM: Settings > Integrations > VEYRS)")
    scanner = _scanner(session, organization_id, nuclei.get("agent_id"))
    if scanner is None:
        raise LinkError("the scanning agent no longer exists; pick another one")
    busy = {(j.meta or {}).get("authorised_host")
            for j in _satom_jobs(session, organization_id, ACTIVE_JOB_STATES)}
    queued = []
    for address in block.get("addresses") or []:
        if address in busy:
            continue
        job = agent_service.queue_job(
            session, organization_id, tool=NUCLEI_TOOL, target=_target(address), agent=scanner,
            profile=nuclei.get("profile") or "quick",
            params={"rate_limit": SATOM_RATE_LIMIT},
            reason=f"Nuclei scan of SATOM node {address} (Administration -> SATOM)",
            requested_by_id=actor_id,
        )
        job.meta = {**(job.meta or {}), "satom_link": True}
        queued.append(job)
    # Stamped even when every node was busy, so the schedule does not retry each tick.
    nuclei["last_queued_at"] = _now()
    if queued:
        ids = [str(j.id) for j in queued]
        nuclei["last_batch"] = ids
        nuclei["jobs"] = (ids + [i for i in nuclei.get("jobs") or [] if i not in ids])[:MAX_JOBS_KEPT]
    block["nuclei"] = nuclei
    _store(organization, block)
    session.flush()
    return queued


def _jobs(session: Session, organization_id: uuid.UUID, ids) -> list[AgentJob]:
    wanted = []
    for raw in ids or []:
        try:
            wanted.append(uuid.UUID(str(raw)))
        except ValueError:
            continue
    if not wanted:
        return []
    rows = session.execute(select(AgentJob).where(
        AgentJob.organization_id == organization_id, AgentJob.id.in_(wanted))).scalars()
    by_id = {r.id: r for r in rows}
    return [by_id[i] for i in wanted if i in by_id]


def _batch_state(jobs: list[AgentJob]) -> str:
    states = {j.state for j in jobs}
    for s in (JobState.RUNNING.value, JobState.LEASED.value, JobState.QUEUED.value):
        if s in states:
            return "running" if s == JobState.LEASED.value else s
    if states & {JobState.FAILED.value, JobState.EXPIRED.value}:
        return "failed"
    return "succeeded" if states == {JobState.SUCCEEDED.value} else "cancelled"


def _scanner_addresses(scanner: ExecAgent | None) -> list[str]:
    from . import local_scanner

    if scanner is None or not scanner.last_ip:
        return []
    if settings.host_address and local_scanner.is_local(scanner):
        return [settings.host_address]
    return [scanner.last_ip]


def _view(session: Session, organization_id: uuid.UUID, block: dict) -> dict[str, Any]:
    """The contract SATOM reads (``POST /agents/self/satom``)."""
    nuclei, consent = _nuclei(block), _consent(block)
    requested = bool(block.get("enabled") and nuclei.get("enabled"))
    scanner = _scanner(session, organization_id, nuclei.get("agent_id")) if requested else None
    batch = _jobs(session, organization_id, nuclei.get("last_batch"))
    last_scan = None
    if batch:
        stamps = [j.finished_at or j.created_at for j in batch if (j.finished_at or j.created_at)]
        last_scan = {"at": _iso(max(stamps)) if stamps else None, "state": _batch_state(batch),
                     "targets": [j.target for j in batch],
                     "error": next((j.error for j in batch if j.error), None)}
    days = SCHEDULE_DAYS.get(nuclei.get("schedule") or "off")
    next_scan = None
    if requested and days and consent.get("nuclei_allowed"):
        last = nuclei.get("last_queued_at")
        next_scan = (_iso(dt.datetime.fromisoformat(last) + dt.timedelta(days=days))
                     if last else _now())
    return {
        "requested": requested,
        "allowed": bool(consent.get("nuclei_allowed")),
        "scanner_addresses": _scanner_addresses(scanner),
        "scanner": scanner.name if scanner is not None else None,
        "profile": nuclei.get("profile") or "quick",
        "schedule": nuclei.get("schedule") or "off",
        "last_scan": last_scan,
        "next_scan": next_scan,
    }


def nuclei_state(session: Session, organization_id: uuid.UUID, block: dict) -> dict[str, Any]:
    nuclei = _nuclei(block)
    return {
        **_view(session, organization_id, block),
        "enabled": bool(nuclei.get("enabled")),
        "agent_id": nuclei.get("agent_id"),
        "consent": _consent(block),
        "scanners": scanners(session, organization_id, block),
        "active_scanning": scanning.is_enabled(session, organization_id),
        "jobs": [{"id": str(j.id), "target": j.target, "state": j.state,
                  "finished_at": _iso(j.finished_at), "error": j.error}
                 for j in _jobs(session, organization_id, nuclei.get("jobs"))],
        "managed_allow": managed_allow_status(organization_id, block),
    }


# ----------------------------------------------------------------- local list
def managed_allow_path(organization_id: uuid.UUID) -> str:
    return os.path.join(os.environ.get(MANAGED_ALLOW_ENV) or MANAGED_ALLOW_DEFAULT,
                        f"{organization_id}.txt")


def _managed_addresses(block: dict) -> list[str]:
    on = block.get("enabled") and _nuclei(block).get("enabled")
    return list(block.get("addresses") or []) if on else []


def write_managed_allow(organization_id: uuid.UUID, block: dict) -> str | None:
    """Keep the co-located agent's managed allowlist equal to the SATOM addresses
    while nuclei scans are on. Returns an error text; never raises."""
    path, addresses = managed_allow_path(organization_id), _managed_addresses(block)
    body = ("# Written by VEYRS: Administration -> SATOM -> Nuclei scans of SATOM.\n"
            "# Literal SATOM node addresses the local agent may scan. Edits are overwritten.\n"
            + "".join(f"{a}\n" for a in addresses))
    try:
        if not addresses:
            if os.path.exists(path):
                os.remove(path)
            return None
        try:
            with open(path, encoding="utf-8") as fh:
                if fh.read() == body:
                    return None
        except FileNotFoundError:
            os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.chmod(tmp, 0o644)  # whatever the umask: the scanner is another account
        os.replace(tmp, path)
        return None
    except OSError as exc:
        log.warning("managed allowlist %s not written: %s", path, exc)
        return str(exc)


def managed_allow_status(organization_id: uuid.UUID, block: dict) -> dict[str, Any]:
    path, expected = managed_allow_path(organization_id), _managed_addresses(block)
    try:
        with open(path, encoding="utf-8") as fh:
            found = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    except OSError:
        found = []
    return {"path": path, "addresses": found, "in_sync": found == expected}


def run_due() -> str:
    """Module job: resync the managed allowlist, queue scheduled SATOM scans."""
    from ..db import SessionLocal, set_tenant

    with SessionLocal() as session:
        org_ids = list(session.execute(
            select(Organization.id).where(Organization.is_active.is_(True))).scalars())
    queued = 0
    for org_id in org_ids:
        try:
            with SessionLocal() as session:
                set_tenant(session, org_id)
                _, block = _block(session, org_id)
                write_managed_allow(org_id, block)
                nuclei = _nuclei(block)
                days = SCHEDULE_DAYS.get(nuclei.get("schedule") or "off")
                if not (block.get("enabled") and nuclei.get("enabled") and days
                        and _consent(block).get("nuclei_allowed")
                        and scanning.is_enabled(session, org_id)):
                    continue
                last = nuclei.get("last_queued_at")
                if last and (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(last)
                             < dt.timedelta(days=days)):
                    continue
                queued += len(scan_now(session, org_id))
                session.commit()
        except Exception:  # noqa: BLE001 - one tenant must not stop the others
            log.exception("SATOM nuclei schedule failed for %s", org_id)
    return f"{queued} SATOM nuclei job(s) queued"
