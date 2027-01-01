"""EASM logic: authorized scopes, planning, result intake, correlation, changes.

The authorization boundary is enforced in three places, and this module owns
two of them:

1. **Planning** (`queue_run`): only an authorized scope (verified by DNS TXT or
   attested, not expired, enabled) is ever sent to an agent for anything but
   the `verify` lookup, and only to an agent whose own allowlist covers the
   whole scope. The job carries the scope; the agent's engine refuses every
   probe outside it (and outside the agent's local allowlist).
2. **Intake** (`handle_result`): every host, address, service, certificate and
   finding in an agent's result is re-checked against the scope stored on the
   SERVER (the run's scope row, not what the agent echoes). Anything outside is
   dropped and counted: a compromised agent cannot plant inventory or findings
   outside the boundary.

Caller commits, except in `handle_result` (runs inside the agent result
request, which commits).
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import ipaddress
import json
import logging
import re
import secrets
import uuid
from typing import Any, Iterable

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ... import modules
from ...db import set_tenant
from ...models import AgentTool, Asset, ExecAgent, Finding, OPEN_STATES
from ...services import audit
from .models import (
    EasmCertificate, EasmChange, EasmHost, EasmObservation, EasmRun, EasmScope, EasmService,
    EasmSettings,
)

log = logging.getLogger("veyrs.easm")
UTC = dt.timezone.utc
MODULE_KEY = "easm"
TOOL = "easm"
SCOPE_KINDS = ("domain", "cidr", "asn")
PROFILES = ("verify", "discover", "services", "cloud", "full")
AUTHORIZED = ("verified", "attested")
SEVERITY_ORDER = {"informational": 0, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
RBA_SCORE = {"low": 10.0, "medium": 25.0, "high": 50.0, "critical": 80.0}
DEFAULT_SETTINGS: dict[str, Any] = {
    "retention_days": 180,
    "expiry_thresholds": [30, 14, 7],
    "max_attestation_days": 365,
    "alert_min_severity": "medium",
    "reachable_window_days": 30,
    "exposure_points_confirmed": 15.0,
    "exposure_points_observed": 8.0,
}


class EasmError(ValueError):
    """A refusal with a reason the API returns as 422/409."""


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _aware(value: dt.datetime | None) -> dt.datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


# ==========================================================================
# settings
# ==========================================================================
def get_settings(session: Session, org_id: uuid.UUID) -> dict:
    set_tenant(session, org_id)
    row = session.execute(select(EasmSettings).where(
        EasmSettings.organization_id == org_id)).scalar_one_or_none()
    return {**DEFAULT_SETTINGS, **((row.values or {}) if row else {})}


def put_settings(session: Session, org_id: uuid.UUID, values: dict) -> dict:
    clean: dict[str, Any] = {}
    if "retention_days" in values:
        clean["retention_days"] = max(7, min(3650, int(values["retention_days"])))
    if "expiry_thresholds" in values:
        days = sorted({int(d) for d in values["expiry_thresholds"] if 0 < int(d) <= 365},
                      reverse=True)
        if not days:
            raise EasmError("expiry_thresholds needs at least one day count between 1 and 365")
        clean["expiry_thresholds"] = days[:6]
    if "max_attestation_days" in values:
        clean["max_attestation_days"] = max(1, min(730, int(values["max_attestation_days"])))
    if "alert_min_severity" in values:
        if values["alert_min_severity"] not in ("low", "medium", "high", "critical"):
            raise EasmError("alert_min_severity must be low, medium, high or critical")
        clean["alert_min_severity"] = values["alert_min_severity"]
    if "reachable_window_days" in values:
        clean["reachable_window_days"] = max(1, min(365, int(values["reachable_window_days"])))
    for key in ("exposure_points_confirmed", "exposure_points_observed"):
        if key in values:
            clean[key] = max(0.0, min(50.0, float(values[key])))
    set_tenant(session, org_id)
    row = session.execute(select(EasmSettings).where(
        EasmSettings.organization_id == org_id)).scalar_one_or_none()
    if row is None:
        row = EasmSettings(organization_id=org_id, values={})
        session.add(row)
    row.values = {**(row.values or {}), **clean}
    session.flush()
    return get_settings(session, org_id)


# ==========================================================================
# scope values
# ==========================================================================
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def clean_domain(value: str) -> str:
    name = (value or "").strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if not name or len(name) > 253 or "." not in name or \
            not all(_LABEL.match(label) for label in name.split(".")):
        raise EasmError(f"{value!r} is not a domain name")
    if name.split(".")[-1].isdigit():
        raise EasmError(f"{value!r} looks like an address; use a cidr scope")
    return name


def clean_cidr(value: str) -> str:
    try:
        net = ipaddress.ip_network((value or "").strip(), strict=False)
    except ValueError as exc:
        raise EasmError(f"{value!r} is not a network: {exc}") from None
    if net.num_addresses > 65536:
        raise EasmError(f"{net} is wider than a /16 (65,536 addresses); split it")
    return str(net)


def clean_exclusion(value: str) -> str:
    rule = (value or "").strip().lower()
    if not rule:
        raise EasmError("empty exclusion")
    if "/" in rule or re.fullmatch(r"[0-9.:]+", rule):
        return clean_cidr(rule)
    if not re.fullmatch(r"[a-z0-9*?._-]{1,253}", rule):
        raise EasmError(f"{value!r} is neither a name, a name glob nor a network")
    return rule


def normalize(kind: str, value: str, cidrs: Iterable[str] = ()) -> tuple[str, list[str]]:
    if kind not in SCOPE_KINDS:
        raise EasmError(f"kind must be one of {', '.join(SCOPE_KINDS)}")
    if kind == "domain":
        return clean_domain(value), []
    if kind == "cidr":
        return clean_cidr(value), []
    asn = (value or "").strip().upper()
    if asn.startswith("AS"):
        asn = asn[2:]
    if not asn.isdigit() or not 0 < int(asn) < 2 ** 32:
        raise EasmError(f"{value!r} is not an AS number")
    nets = sorted({clean_cidr(c) for c in cidrs})
    if not nets:
        raise EasmError("an ASN scope lists the announced prefixes it covers (cidrs)")
    return f"AS{int(asn)}", nets


def verification_record(scope: EasmScope) -> str:
    return f"veyrs-verify={scope.verification_token}"


def is_authorized(scope: EasmScope, now: dt.datetime | None = None) -> bool:
    now = now or _now()
    if not scope.enabled or scope.status not in AUTHORIZED:
        return False
    expires = _aware(scope.expires_at)
    return expires is None or expires > now


def scope_payload(scope: EasmScope) -> dict:
    """What the agent receives (and what intake re-checks against)."""
    domains = [scope.value] if scope.kind == "domain" else []
    cidrs = [scope.value] if scope.kind == "cidr" else list(scope.cidrs or [])
    return {"scope_id": str(scope.id), "domains": domains, "cidrs": cidrs,
            "exclusions": list(scope.exclusions or []),
            "cloud_patterns": list(scope.cloud_patterns or []),
            "allow_resolved_addresses": bool(scope.allow_resolved_addresses)}


def scope_dict(scope: EasmScope, now: dt.datetime | None = None) -> dict:
    return {
        "id": str(scope.id), "kind": scope.kind, "value": scope.value, "cidrs": scope.cidrs,
        "description": scope.description, "status": scope.status,
        "authorized": is_authorized(scope, now),
        "verification_record": verification_record(scope) if scope.kind == "domain" else None,
        "verification_method": scope.verification_method,
        "verified_at": scope.verified_at, "last_verification_at": scope.last_verification_at,
        "verification_detail": scope.verification_detail,
        "attestation_justification": scope.attestation_justification,
        "attested_by": scope.attested_by_label, "attested_at": scope.attested_at,
        "expires_at": scope.expires_at, "enabled": scope.enabled,
        "exclusions": scope.exclusions, "cloud_patterns": scope.cloud_patterns,
        "allow_resolved_addresses": scope.allow_resolved_addresses,
        "schedule_seconds": scope.schedule_seconds, "profile": scope.profile,
        "qps": scope.qps, "concurrency": scope.concurrency, "max_hosts": scope.max_hosts,
        "ports_profile": scope.ports_profile, "ports": scope.ports,
        "http_paths": scope.http_paths, "ct": scope.ct, "brute": scope.brute,
        "cloud": scope.cloud,
        "agent_id": str(scope.agent_id) if scope.agent_id else None,
        "next_run_at": scope.next_run_at, "last_run_at": scope.last_run_at,
        "created_at": scope.created_at,
    }


SCOPE_FIELDS = ("description", "enabled", "exclusions", "cloud_patterns",
                "allow_resolved_addresses", "schedule_seconds", "profile", "qps",
                "concurrency", "max_hosts", "ports_profile", "ports", "http_paths", "ct",
                "brute", "cloud", "agent_id")


def apply_scope_fields(scope: EasmScope, values: dict) -> None:
    for key, value in values.items():
        if key not in SCOPE_FIELDS or value is None and key not in ("agent_id", "description"):
            continue
        if key == "exclusions":
            value = sorted({clean_exclusion(v) for v in value})[:200]
        elif key == "cloud_patterns":
            value = [p for p in (str(v).strip().lower() for v in value) if p][:50]
            if any(not re.fullmatch(r"[a-z0-9*?._-]{1,80}", p) for p in value):
                raise EasmError("cloud patterns are name globs: a-z 0-9 * ? . _ -")
        elif key == "schedule_seconds":
            value = int(value)
            if value and value < 3600:
                raise EasmError("schedule_seconds is 0 (on demand) or at least 3600")
        elif key == "profile":
            if value not in PROFILES or value == "verify":
                raise EasmError("profile must be discover, services, cloud or full")
        elif key == "qps":
            value = max(0.2, min(50.0, float(value)))
        elif key == "concurrency":
            value = max(1, min(32, int(value)))
        elif key == "max_hosts":
            value = max(1, min(2000, int(value)))
        elif key == "ports_profile":
            if value not in ("top", "web", "minimal"):
                raise EasmError("ports_profile must be top, web or minimal")
        elif key == "ports":
            ports = sorted({int(p) for p in value})
            if len(ports) > 64 or any(not 0 < p < 65536 for p in ports):
                raise EasmError("ports: at most 64 ports between 1 and 65535")
            value = ports
        elif key == "http_paths":
            if value not in ("light", "admin"):
                raise EasmError("http_paths must be light or admin")
        elif key == "agent_id":
            value = uuid.UUID(str(value)) if value else None
        setattr(scope, key, value)


def create_scope(session: Session, org_id: uuid.UUID, *, kind: str, value: str,
                 cidrs: Iterable[str] = (), actor_label: str | None = None,
                 **fields: Any) -> EasmScope:
    value, nets = normalize(kind, value, cidrs)
    set_tenant(session, org_id)
    if session.execute(select(EasmScope.id).where(
            EasmScope.organization_id == org_id, EasmScope.kind == kind,
            EasmScope.value == value)).first():
        raise EasmError(f"{value} is already a scope")
    scope = EasmScope(organization_id=org_id, kind=kind, value=value, cidrs=nets,
                      verification_token=secrets.token_urlsafe(24)[:32], status="pending",
                      created_by_label=actor_label)
    apply_scope_fields(scope, fields)
    session.add(scope)
    session.flush()
    return scope


def attest(session: Session, scope: EasmScope, *, justification: str, expires_at: dt.datetime,
           actor_label: str, now: dt.datetime | None = None) -> EasmScope:
    now = now or _now()
    text = (justification or "").strip()
    if len(text) < 20:
        raise EasmError("an attestation needs a justification of at least 20 characters "
                        "(who owns this, and on what authority)")
    expires_at = _aware(expires_at)
    limit = get_settings(session, scope.organization_id)["max_attestation_days"]
    if expires_at is None or expires_at <= now:
        raise EasmError("an attestation needs an expiry in the future")
    if expires_at > now + dt.timedelta(days=limit):
        raise EasmError(f"an attestation may last at most {limit} days")
    scope.status = "attested"
    scope.verification_method = "attestation"
    scope.attestation_justification = text[:4000]
    scope.attested_by_label = actor_label
    scope.attested_at = now
    scope.expires_at = expires_at
    scope.next_run_at = scope.next_run_at or now
    session.flush()
    return scope


def revoke(scope: EasmScope) -> None:
    scope.status = "revoked"
    scope.enabled = False
    scope.next_run_at = None


# ==========================================================================
# the server-side copy of the guard (intake re-check)
# ==========================================================================
def _public(address) -> bool:  # noqa: ANN001 - test seam (documentation ranges are not global)
    return bool(address.is_global) and not address.is_multicast


class ServerScope:
    """The same rules the engine applies, evaluated on the SERVER's scope row."""

    def __init__(self, payload: dict):
        self.domains = [d.lower() for d in payload.get("domains") or []]
        self.networks = [ipaddress.ip_network(c) for c in payload.get("cidrs") or []]
        self.allow_resolved = payload.get("allow_resolved_addresses", True) is not False
        self.ex_nets, self.ex_names = [], []
        for rule in payload.get("exclusions") or []:
            try:
                self.ex_nets.append(ipaddress.ip_network(rule, strict=False))
            except ValueError:
                self.ex_names.append(rule)

    def name_ok(self, name: str | None) -> bool:
        name = (name or "").strip().lower().rstrip(".")
        if not name or not any(name == d or name.endswith("." + d) for d in self.domains):
            return False
        return not any(name == r or fnmatch.fnmatch(name, r) for r in self.ex_names)

    def ip_ok(self, ip: str | None, via: Iterable[str] = ()) -> bool:
        try:
            address = ipaddress.ip_address(str(ip or "").strip())
        except ValueError:
            return False
        if any(address in n for n in self.ex_nets if n.version == address.version):
            return False
        if any(address in n for n in self.networks if n.version == address.version):
            return True
        if not self.allow_resolved or not _public(address):
            return False
        return any(self.name_ok(v) for v in via)


# ==========================================================================
# agents and planning
# ==========================================================================
def _agent_rule_covers_name(rule: str, name: str) -> bool:
    rule = (rule or "").strip().lower()
    return rule == "*" or fnmatch.fnmatch(name, rule)


def agent_covers(agent: ExecAgent, scope: EasmScope) -> str | None:
    """None when this agent's allowlist covers the WHOLE scope, else why not."""
    allowed = [r.strip().lower() for r in agent.allowed_targets or [] if str(r).strip()]
    denied = [r.strip().lower() for r in agent.denied_targets or [] if str(r).strip()]
    if not allowed:
        return f"agent {agent.slug} has no allowed targets"
    if scope.kind == "domain":
        probe = f"veyrs-probe.{scope.value}"
        for name in (scope.value, probe):
            if not any(_agent_rule_covers_name(r, name) for r in allowed if "/" not in r):
                return (f"agent {agent.slug}'s allowlist does not cover {name} "
                        f"(add {scope.value} and *.{scope.value})")
            if any(_agent_rule_covers_name(r, name) for r in denied if "/" not in r):
                return f"agent {agent.slug} denies {name}"
        return None
    nets = [scope.value] if scope.kind == "cidr" else list(scope.cidrs or [])
    for cidr in nets:
        net = ipaddress.ip_network(cidr)
        ok = False
        for rule in allowed:
            if "/" not in rule:
                continue
            try:
                rnet = ipaddress.ip_network(rule, strict=False)
            except ValueError:
                continue
            if rnet.version == net.version and net.subnet_of(rnet):
                ok = True
                break
        if not ok:
            return f"agent {agent.slug}'s allowlist does not contain all of {cidr}"
    return None


def job_target(scope: EasmScope) -> str:
    if scope.kind == "domain":
        return scope.value
    nets = [scope.value] if scope.kind == "cidr" else list(scope.cidrs or [])
    return str(ipaddress.ip_network(nets[0]).network_address)


def candidate_agents(session: Session, org_id: uuid.UUID) -> list[ExecAgent]:
    set_tenant(session, org_id)
    ids = session.execute(select(AgentTool.agent_id).where(
        AgentTool.organization_id == org_id, AgentTool.name == TOOL,
        AgentTool.enabled.is_(True))).scalars().all()
    if not ids:
        return []
    return [a for a in session.execute(select(ExecAgent).where(
        ExecAgent.organization_id == org_id, ExecAgent.id.in_(ids))).scalars()
        if a.is_enabled]


def choose_agent(session: Session, org_id: uuid.UUID, scope: EasmScope) -> ExecAgent:
    from ...services import agents as agent_svc

    reasons: list[str] = []
    pool = candidate_agents(session, org_id)
    if scope.agent_id:
        pool = [a for a in pool if a.id == scope.agent_id]
        if not pool:
            raise EasmError("the pinned agent does not provide an enabled easm tool")
    if not pool:
        raise EasmError("no enabled agent in this organization provides the easm tool "
                        "(enable it on an agent that runs veyrs_easm.py)")
    for agent in sorted(pool, key=lambda a: (a.status != "idle", a.slug)):
        why = agent_covers(agent, scope)
        if why is None:
            try:
                agent_svc.authorise_target(session, org_id, agent, job_target(scope))
            except agent_svc.AgentError as exc:
                why = str(exc)
        if why is None:
            return agent
        reasons.append(why)
    raise EasmError("; ".join(reasons)[:1000])


def job_params(scope: EasmScope, profile: str) -> dict:
    return {"scope": scope_payload(scope), "scope_id": str(scope.id), "profile": profile,
            "qps": scope.qps, "concurrency": scope.concurrency, "max_hosts": scope.max_hosts,
            "ports_profile": scope.ports_profile, "ports": list(scope.ports or []),
            "http_paths": scope.http_paths, "ct": scope.ct, "brute": scope.brute,
            "cloud": scope.cloud, "verify_token": scope.verification_token}


def queue_run(session: Session, org_id: uuid.UUID, scope: EasmScope, *, profile: str | None = None,
              trigger: str = "schedule", actor_label: str | None = None,
              actor_id: uuid.UUID | None = None, now: dt.datetime | None = None) -> EasmRun:
    """Queue one agent job for this scope. Raises EasmError when not allowed."""
    from ...services import agents as agent_svc

    now = now or _now()
    profile = profile or scope.profile
    if profile not in PROFILES:
        raise EasmError(f"profile must be one of {', '.join(PROFILES)}")
    if profile == "verify":
        if scope.kind != "domain":
            raise EasmError("only a domain scope is verified by DNS; attest a network scope")
        if scope.status == "revoked":
            raise EasmError("the scope is revoked")
    elif not is_authorized(scope, now):
        raise EasmError(f"scope {scope.value} is not authorized ({scope.status}); verify the "
                        "DNS record or attest ownership first. Nothing is probed until then.")
    active = session.execute(select(EasmRun.id).where(
        EasmRun.organization_id == org_id, EasmRun.scope_id == scope.id,
        EasmRun.state == "queued")).first()
    if active:
        raise EasmError("a run of this scope is already queued or running")
    agent = choose_agent(session, org_id, scope)
    reason = (f"EASM {profile} of authorized scope {scope.kind} {scope.value} "
              f"({trigger}{', by ' + actor_label if actor_label else ''})")
    try:
        job = agent_svc.queue_job(session, org_id, tool=TOOL, target=job_target(scope),
                                  agent=agent, profile=profile,
                                  params=job_params(scope, profile), reason=reason,
                                  requested_by_id=actor_id, easm_run=True)
    except agent_svc.AgentError as exc:
        raise EasmError(str(exc)) from None
    run = EasmRun(organization_id=org_id, scope_id=scope.id, job_id=job.id, profile=profile,
                  trigger=trigger, state="queued", requested_by_label=actor_label)
    session.add(run)
    if profile != "verify":
        scope.last_run_at = now
        scope.next_run_at = (now + dt.timedelta(seconds=scope.schedule_seconds)
                             if scope.schedule_seconds else None)
    session.flush()
    return run


def lapse_expired(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> int:
    now = now or _now()
    set_tenant(session, org_id)
    n = 0
    for scope in session.execute(select(EasmScope).where(
            EasmScope.organization_id == org_id, EasmScope.status == "attested",
            EasmScope.expires_at.is_not(None), EasmScope.expires_at <= now)).scalars():
        scope.status = "lapsed"
        scope.next_run_at = None
        scope.verification_detail = "attestation expired"
        audit.record(session, action="easm.scope.lapsed", object_type="easm_scope",
                     object_id=scope.id, object_label=scope.value, organization_id=org_id,
                     changes={"expired_at": str(scope.expires_at)})
        n += 1
    return n


def plan_due(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> dict:
    now = now or _now()
    set_tenant(session, org_id)
    queued, skipped = 0, []
    due = session.execute(select(EasmScope).where(
        EasmScope.organization_id == org_id, EasmScope.enabled.is_(True),
        EasmScope.status.in_(AUTHORIZED), EasmScope.schedule_seconds > 0,
        or_(EasmScope.next_run_at.is_(None), EasmScope.next_run_at <= now))).scalars().all()
    for scope in due:
        try:
            with session.begin_nested():
                queue_run(session, org_id, scope, trigger="schedule", now=now)
            queued += 1
        except EasmError as exc:
            skipped.append(f"{scope.value}: {exc}"[:300])
            scope.next_run_at = now + dt.timedelta(hours=1)    # retry later, not every tick
    return {"queued": queued, "skipped": skipped}


# ==========================================================================
# intake
# ==========================================================================
def _run_for_job(session: Session, org_id: uuid.UUID, job) -> tuple[EasmRun | None, EasmScope | None]:  # noqa: ANN001
    run = session.execute(select(EasmRun).where(
        EasmRun.organization_id == org_id, EasmRun.job_id == job.id)).scalar_one_or_none()
    scope_id = run.scope_id if run else None
    if scope_id is None:
        raw = (job.params or {}).get("scope_id")
        try:
            scope_id = uuid.UUID(str(raw)) if raw else None
        except ValueError:
            scope_id = None
    scope = session.get(EasmScope, scope_id) if scope_id else None
    if scope is not None and scope.organization_id != org_id:
        scope = None
    if scope is not None and run is None:
        run = EasmRun(organization_id=org_id, scope_id=scope.id, job_id=job.id,
                      profile=job.profile or "full", trigger="external", state="queued")
        session.add(run)
        session.flush()
    return run, scope


def handle_result(session: Session, agent, job, payload: bytes, exit_code: int) -> bytes:  # noqa: ANN001
    """The agent result handler: store the inventory, return in-scope findings only.

    Registered for tool `easm` (hooks.py). Returns the bytes the importer sees:
    a `veyrs-easm-findings` document the `easm` parser accepts. Raw engine output
    never reaches the importer (the parser refuses it), so a crash here fails
    the job instead of importing unchecked findings.
    """
    org_id = agent.organization_id
    empty = json.dumps({"format": "veyrs-easm-findings", "version": 1, "findings": []}).encode()
    try:
        doc = json.loads(payload.decode("utf-8")) if payload.strip() else {}
    except (ValueError, UnicodeDecodeError):
        return empty
    if not isinstance(doc, dict) or doc.get("format") != "veyrs-easm":
        return empty
    run, scope = _run_for_job(session, org_id, job)
    if scope is None:
        log.warning("easm result for job %s has no scope on the server; dropped", job.id)
        return empty
    now = _now()
    summary = ingest_document(session, org_id, scope, run, doc, now=now,
                              store=modules.is_enabled(MODULE_KEY), failed=exit_code != 0)
    run.state = "failed" if exit_code != 0 else "completed"
    run.finished_at = now
    started = doc.get("started_at")
    try:
        run.started_at = dt.datetime.fromisoformat(started) if started else None
    except ValueError:
        run.started_at = None
    run.stats = {**(doc.get("stats") or {}), "summary": summary}
    run.changes = summary.get("changes", 0)
    run.dropped_out_of_scope = summary.get("dropped", 0)
    session.flush()
    return json.dumps({"format": "veyrs-easm-findings", "version": 1,
                       "findings": summary.pop("_findings", [])}).encode()


def _verify_from(session: Session, scope: EasmScope, doc: dict, now: dt.datetime) -> list[dict]:
    """Apply the DNS TXT evidence. Returns change dicts (verification lost)."""
    if scope.kind != "domain":
        return []
    entry = next((v for v in doc.get("verification") or []
                  if isinstance(v, dict) and str(v.get("domain", "")).lower() == scope.value), None)
    if entry is None:
        return []
    wanted = verification_record(scope)
    found = any(str(r).strip() == wanted for r in entry.get("records") or [])
    scope.last_verification_at = now
    out: list[dict] = []
    if found:
        if scope.status in ("pending", "lapsed"):
            scope.status = "verified"
            scope.verification_method = "dns_txt"
            scope.verified_at = now
            scope.next_run_at = scope.next_run_at or now
            audit.record(session, action="easm.scope.verified", object_type="easm_scope",
                         object_id=scope.id, object_label=scope.value,
                         organization_id=scope.organization_id,
                         changes={"method": "dns_txt", "record": wanted})
        scope.verification_detail = f"TXT {wanted} found"
    else:
        scope.verification_detail = (f"TXT {wanted} not found (rcode {entry.get('rcode')})")
        if scope.status == "verified" and scope.verification_method == "dns_txt":
            scope.status = "lapsed"
            scope.next_run_at = None
            audit.record(session, action="easm.scope.lapsed", object_type="easm_scope",
                         object_id=scope.id, object_label=scope.value,
                         organization_id=scope.organization_id,
                         changes={"reason": "verification record removed"})
            out.append({"kind": "verification_lost", "severity": "medium", "target": scope.value,
                        "summary": f"The DNS verification record of {scope.value} is gone; "
                                   "discovery of this scope has stopped.", "detail": {}})
    return out


def _clean_text(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return text[:limit] or None


def _parse_ts(value: Any) -> dt.datetime | None:
    try:
        return _aware(dt.datetime.fromisoformat(str(value))) if value else None
    except ValueError:
        return None


def ingest_document(session: Session, org_id: uuid.UUID, scope: EasmScope, run: EasmRun | None,
                    doc: dict, *, now: dt.datetime | None = None, store: bool = True,
                    failed: bool = False) -> dict:
    """Store one engine document. Returns counts plus `_findings` (in scope only)."""
    now = now or _now()
    set_tenant(session, org_id)
    guard = ServerScope(scope_payload(scope))
    changes: list[dict] = _verify_from(session, scope, doc, now)
    dropped = 0
    profile = str(doc.get("profile") or (run.profile if run else "full"))
    complete = not failed and not doc.get("cancelled")
    authorized = is_authorized(scope, now)
    baseline = run is not None and not session.execute(select(EasmRun.id).where(
        EasmRun.organization_id == org_id, EasmRun.scope_id == scope.id,
        EasmRun.state == "completed", EasmRun.id != run.id,
        EasmRun.profile != "verify")).first()

    # -- findings: re-checked against the server's scope ---------------------
    findings: list[dict] = []
    for f in doc.get("findings") or []:
        if not isinstance(f, dict):
            continue
        host, ip = f.get("host"), f.get("ip")
        artifact = f.get("artifact")
        ok = (artifact and isinstance(artifact, str) and _artifact_ok(scope, artifact, guard)) \
            or (host and guard.name_ok(host) and (not ip or guard.ip_ok(ip, [host]))) \
            or (not host and ip and guard.ip_ok(ip))
        if ok and authorized:
            findings.append(f)
        else:
            dropped += 1
    if not store or not authorized or profile == "verify":
        stored = record_changes(session, org_id, run, changes, now) if store else 0
        return {"hosts": 0, "services": 0, "certificates": 0, "changes": stored,
                "dropped": dropped, "_findings": findings if authorized else []}

    # -- certificates ----------------------------------------------------------
    certs: dict[str, EasmCertificate] = {}
    for c in doc.get("certificates") or []:
        if not isinstance(c, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(c.get("sha256", ""))):
            continue
        seen_on = [s for s in (c.get("seen_on") or []) if isinstance(s, str)
                   and _seen_on_ok(s, guard)]
        if not seen_on:
            dropped += 1
            continue
        row = session.execute(select(EasmCertificate).where(
            EasmCertificate.organization_id == org_id,
            EasmCertificate.sha256 == c["sha256"])).scalar_one_or_none()
        if row is None:
            row = EasmCertificate(organization_id=org_id, sha256=c["sha256"], first_seen_at=now)
            session.add(row)
        subject, issuer = c.get("subject") or {}, c.get("issuer") or {}
        row.subject_cn = _clean_text(subject.get("CN"), 400)
        row.issuer_cn = _clean_text(issuer.get("CN"), 400)
        row.issuer_org = _clean_text(issuer.get("O"), 400)
        row.san = [str(s)[:253] for s in (c.get("san") or [])][:200]
        row.not_before = _parse_ts(c.get("not_before"))
        row.not_after = _parse_ts(c.get("not_after"))
        row.key_type = _clean_text(c.get("key_type"), 20)
        row.key_bits = c.get("key_bits") if isinstance(c.get("key_bits"), int) else None
        row.signature_algorithm = _clean_text(c.get("signature_algorithm"), 60)
        row.weak = bool(c.get("weak_signature")) or (row.key_type == "RSA" and (row.key_bits or 0) < 2048)
        row.self_signed = bool(c.get("self_signed"))
        row.seen_on = sorted(set((row.seen_on or []) + seen_on))[-100:]
        row.last_seen_at = now
        certs[row.sha256] = row
    session.flush()

    # -- hosts -------------------------------------------------------------------
    hosts: dict[str, EasmHost] = {}
    seen_names: set[str] = set()
    new_names: set[str] = set()
    for h in doc.get("hosts") or []:
        if not isinstance(h, dict):
            continue
        name = str(h.get("name") or "").strip().lower()
        kind = "ip" if h.get("kind") == "ip" else "domain"
        if (kind == "domain" and not guard.name_ok(name)) or (kind == "ip" and not guard.ip_ok(name)):
            dropped += 1
            continue
        ips = [ip for ip in (h.get("ips") or []) if guard.ip_ok(ip, [name] if kind == "domain" else [])]
        private = [str(ip)[:64] for ip in (h.get("private_ips") or [])][:20]
        row = _upsert_host(session, org_id, scope, kind, name, now)
        is_new = row.id is None
        session.flush()
        if is_new:
            new_names.add(name)
        if is_new and not baseline:
            changes.append({"kind": "new_subdomain" if kind == "domain" else "new_address",
                            "severity": "low", "target": name, "host": row,
                            "summary": f"New {'subdomain' if kind == 'domain' else 'address'} "
                                       f"discovered: {name}",
                            "detail": {"sources": h.get("sources"), "ips": ips}})
        if row.status == "gone":
            changes.append({"kind": "host_returned", "severity": "low", "target": name,
                            "host": row, "summary": f"{name} answers again", "detail": {}})
        if set(ips) != set(row.ips or []) and row.ips and ips:
            changes.append({"kind": "address_changed", "severity": "low", "target": name,
                            "host": row, "summary": f"{name} now resolves to {', '.join(ips)}",
                            "detail": {"before": row.ips, "after": ips}})
        row.ips = ips
        row.private_ips = private
        row.records = {str(k)[:10]: [str(v)[:500] for v in (vals or [])][:50]
                       for k, vals in (h.get("records") or {}).items()} if isinstance(
            h.get("records"), dict) else {}
        row.sources = sorted(set((row.sources or []) + [str(s)[:20] for s in h.get("sources") or []]))
        row.status = "active"
        row.last_seen_at = now
        hosts[name] = row
        seen_names.add(name)

    # -- services ----------------------------------------------------------------
    by_ip: dict[str, list[EasmHost]] = {}
    for row in hosts.values():
        for ip in row.ips or []:
            by_ip.setdefault(ip, []).append(row)
    per_host_ports: dict[uuid.UUID, set[int]] = {h.id: set() for h in hosts.values()}
    per_host_obs: dict[uuid.UUID, list[dict]] = {h.id: [] for h in hosts.values()}
    seen_services: set[tuple[str, int]] = set()
    for s in doc.get("services") or []:
        if not isinstance(s, dict):
            continue
        ip = str(s.get("ip") or "")
        try:
            port = int(s.get("port"))
        except (TypeError, ValueError):
            continue
        names = [n for n in (s.get("names") or []) if isinstance(n, str)]
        if not guard.ip_ok(ip, names + ([s["host"]] if s.get("host") else [])) or not 0 < port < 65536:
            dropped += 1
            continue
        owners = by_ip.get(ip) or []
        host_row = next((h for h in owners if h.name == s.get("host")), owners[0] if owners else None)
        svc = session.execute(select(EasmService).where(
            EasmService.organization_id == org_id, EasmService.ip == ip,
            EasmService.port == port, EasmService.transport == "tcp")).scalar_one_or_none()
        target = f"{(host_row.name if host_row else ip)}:{port}"
        tls = s.get("tls") if isinstance(s.get("tls"), dict) else {}
        cert_sha = tls.get("certificate") if tls.get("certificate") in certs else None
        admin = [a for a in (s.get("admin_interfaces") or []) if isinstance(a, dict)][:10]
        exposure = s.get("exposure") if isinstance(s.get("exposure"), dict) else {}
        if svc is None:
            svc = EasmService(organization_id=org_id, ip=ip, port=port, transport="tcp",
                              first_seen_at=now)
            session.add(svc)
            if not baseline:
                changes.append({"kind": "new_port", "severity": "medium" if exposure else "low",
                                "target": target, "host": host_row,
                                "summary": f"New open port {port} on {target.rsplit(':', 1)[0]}"
                                           f" ({s.get('service') or 'unknown'})",
                                "detail": {"service": s.get("service"), "product": s.get("product")}})
        else:
            if svc.status == "closed" and not baseline:
                changes.append({"kind": "new_port", "severity": "low", "target": target,
                                "host": host_row, "summary": f"Port {port} reopened on {target}",
                                "detail": {}})
            if (svc.service, svc.product) != (s.get("service"), s.get("product")) and svc.service:
                changes.append({"kind": "new_service", "severity": "low", "target": target,
                                "host": host_row,
                                "summary": f"{target} changed from {svc.service} to "
                                           f"{s.get('service')}",
                                "detail": {"before": [svc.service, svc.product],
                                           "after": [s.get("service"), s.get("product")]}})
            if svc.certificate_sha256 and cert_sha and svc.certificate_sha256 != cert_sha:
                changes.append({"kind": "cert_changed", "severity": "low", "target": target,
                                "host": host_row, "summary": f"New TLS certificate on {target}",
                                "detail": {"before": svc.certificate_sha256, "after": cert_sha}})
        before_admin = {a.get("product") for a in svc.admin_interfaces or []}
        for a in admin:
            if a.get("product") not in before_admin and not baseline:
                changes.append({"kind": "admin_ui", "severity": "high", "target": target,
                                "host": host_row,
                                "summary": f"Administrative interface appeared: {a.get('product')} "
                                           f"on {target}",
                                "detail": a})
        if exposure and not svc.exposure and not baseline and svc.id is not None:
            changes.append({"kind": "exposed_service", "severity": "high", "target": target,
                            "host": host_row,
                            "summary": f"{exposure.get('kind')} now exposed on {target}",
                            "detail": exposure})
        svc.host_id = host_row.id if host_row else None
        svc.names = sorted({n for n in names if guard.name_ok(n)})[:50]
        svc.service = _clean_text(s.get("service"), 40)
        svc.product = _clean_text(s.get("product"), 120)
        svc.version = _clean_text(s.get("version"), 80)
        svc.banner = _clean_text(s.get("banner"), 1000)
        svc.tls = {k: tls.get(k) for k in ("version", "cipher", "alpn", "trusted", "verify_error",
                                           "name_match", "certificate")} if tls else {}
        http = s.get("http") if isinstance(s.get("http"), dict) else {}
        svc.http = {k: http.get(k) for k in ("status", "title", "server", "generator", "favicon_hash",
                                             "location", "directory_listing", "default_page",
                                             "security_headers", "cookies", "paths_checked")} if http else {}
        svc.technologies = [t for t in (s.get("technologies") or []) if isinstance(t, dict)][:40]
        svc.admin_interfaces = admin
        svc.exposure = exposure
        svc.certificate_sha256 = cert_sha
        svc.status = "open"
        svc.last_seen_at = now
        seen_services.add((ip, port))
        for owner in owners:
            per_host_ports[owner.id].add(port)
            per_host_obs[owner.id].append({"port": port, "service": svc.service,
                                           "product": svc.product, "certificate": cert_sha})
    session.flush()

    # -- cloud storage -----------------------------------------------------------
    for c in doc.get("cloud") or []:
        if not isinstance(c, dict):
            continue
        provider, name = str(c.get("provider") or ""), str(c.get("name") or "")
        artifact = f"{provider}:{name}"
        if not _artifact_ok(scope, artifact, guard):
            dropped += 1
            continue
        row = _upsert_host(session, org_id, scope, "bucket", artifact, now)
        was_public = (row.attributes or {}).get("status") == "public"
        session.flush()
        row.attributes = {"provider": provider, "url": str(c.get("url") or "")[:500],
                          "status": c.get("status"), "http_status": c.get("http_status")}
        row.status, row.last_seen_at = "active", now
        row.sources = ["cloud"]
        row.internet_reachable = c.get("status") == "public"
        if c.get("status") == "public" and not was_public:
            changes.append({"kind": "bucket_public", "severity": "high", "target": artifact,
                            "host": row, "summary": f"Publicly readable storage {artifact}",
                            "detail": row.attributes})

    # -- per-host rollup, correlation, observations, disappearance ----------------
    for row in hosts.values():
        svcs = [s for s in session.execute(select(EasmService).where(
            EasmService.organization_id == org_id, EasmService.ip.in_(row.ips or ["-"]),
            EasmService.status == "open")).scalars()]
        if profile in ("services", "full") and complete:
            for s in svcs:
                if (s.ip, s.port) not in seen_services and s.ip in (row.ips or []):
                    s.status = "closed"
                    changes.append({"kind": "port_closed", "severity": "low",
                                    "target": f"{row.name}:{s.port}", "host": row,
                                    "summary": f"Port {s.port} on {row.name} no longer answers",
                                    "detail": {"service": s.service}})
            svcs = [s for s in svcs if s.status == "open"]
        row.open_ports = sorted({s.port for s in svcs})
        row.technologies = sorted({t.get("name") for s in svcs for t in s.technologies or []
                                   if t.get("name")})[:60]
        row.admin_interfaces = sorted({a.get("product") for s in svcs for a in s.admin_interfaces or []
                                       if a.get("product")})
        row.exposures = sorted({(s.exposure or {}).get("kind") for s in svcs
                                if (s.exposure or {}).get("kind")})
        row.internet_reachable = bool(svcs)
        previous = row.classification
        correlate(session, org_id, row, certs=list(certs.values()))
        if (previous != row.classification or row.name in new_names) \
                and row.classification in ("unknown", "forgotten") \
                and row.internet_reachable and not baseline:
            changes.append({"kind": f"{row.classification}_asset",
                            "severity": "high" if row.classification == "forgotten" else "medium",
                            "target": row.name, "host": row,
                            "summary": (f"{row.name} answers from the internet but is "
                                        + ("retired in the asset register"
                                           if row.classification == "forgotten"
                                           else "not in the asset register")),
                            "detail": {"open_ports": row.open_ports}})
        session.add(EasmObservation(organization_id=org_id, run_id=run.id if run else None,
                                    host_id=row.id, ts=now, ips=row.ips,
                                    ports=sorted(per_host_ports.get(row.id) or []),
                                    services=per_host_obs.get(row.id) or [],
                                    certificates=sorted({o["certificate"] for o in
                                                         per_host_obs.get(row.id) or []
                                                         if o.get("certificate")}),
                                    technologies=row.technologies))
    if profile in ("discover", "services", "full") and complete:
        for row in session.execute(select(EasmHost).where(
                EasmHost.organization_id == org_id, EasmHost.scope_id == scope.id,
                EasmHost.kind == "domain", EasmHost.status == "active")).scalars():
            if row.name not in seen_names:
                row.status = "gone"
                row.internet_reachable = False
                changes.append({"kind": "host_gone", "severity": "low", "target": row.name,
                                "host": row, "summary": f"{row.name} no longer resolves",
                                "detail": {}})
    session.flush()
    stored = record_changes(session, org_id, run, changes, now)
    return {"hosts": len(hosts), "services": len(seen_services), "certificates": len(certs),
            "changes": stored, "dropped": dropped, "baseline": baseline, "_findings": findings}


def _artifact_ok(scope: EasmScope, artifact: str, guard: ServerScope) -> bool:
    """A cloud storage name is in scope when it derives from an authorized domain
    and matches the scope's naming patterns (the same rule the engine applied)."""
    provider, _, name = artifact.partition(":")
    if provider not in ("aws_s3", "azure_blob", "gcp_gcs") or not name:
        return False
    if scope.kind != "domain":
        return False
    labels = set()
    parts = scope.value.split(".")
    labels.add(parts[-2])
    labels.add("-".join(parts[:-1]))
    patterns = list(scope.cloud_patterns or []) or [p for lb in labels
                                                    for p in (lb, f"{lb}-*", f"{lb}*")]
    return any(fnmatch.fnmatch(name, p) for p in patterns)


def _seen_on_ok(where: str, guard: ServerScope) -> bool:
    host, _, port = where.rpartition(":")
    if not port.isdigit():
        return False
    return guard.name_ok(host) or guard.ip_ok(host)


def _upsert_host(session: Session, org_id: uuid.UUID, scope: EasmScope, kind: str, name: str,
                 now: dt.datetime) -> EasmHost:
    row = session.execute(select(EasmHost).where(
        EasmHost.organization_id == org_id, EasmHost.kind == kind,
        EasmHost.name == name)).scalar_one_or_none()
    if row is None:
        row = EasmHost(organization_id=org_id, scope_id=scope.id, kind=kind, name=name,
                       first_seen_at=now, last_seen_at=now)
        session.add(row)
    return row


# ==========================================================================
# correlation with the asset register
# ==========================================================================
def _retired(asset: Asset, today: dt.date) -> bool:
    return bool(asset.deleted_at is not None or not asset.is_active
                or (asset.decommissioned_at is not None and asset.decommissioned_at <= today))


def correlate(session: Session, org_id: uuid.UUID, host: EasmHost,
              certs: list[EasmCertificate] | None = None) -> None:
    """known (active asset) / forgotten (retired asset still answering) / unknown."""
    if host.asset_id is not None:
        asset = session.get(Asset, host.asset_id)
        if asset is not None:
            host.classification = "forgotten" if _retired(asset, dt.date.today()) else "known"
            host.match_reason = host.match_reason or "linked"
            return
        host.asset_id = None
    name = host.name.lower()
    conditions = []
    if host.kind == "domain":
        conditions += [func.lower(Asset.fqdn) == name, func.lower(Asset.hostname) == name,
                       func.lower(Asset.hostname) == name.split(".")[0]]
    elif host.kind == "bucket":
        conditions += [func.lower(Asset.hostname) == name]
    matches: list[tuple[Asset, str]] = []
    if conditions:
        for a in session.execute(select(Asset).where(Asset.organization_id == org_id,
                                                     or_(*conditions))).scalars():
            exact = (a.fqdn or "").lower() == name or (a.hostname or "").lower() == name
            matches.append((a, "fqdn" if exact else "short hostname"))
    if not matches:
        for ip in (host.ips or [])[:8]:
            for a in session.execute(select(Asset).where(
                    Asset.organization_id == org_id,
                    Asset.ip_addresses.contains([ip]))).scalars():
                matches.append((a, f"ip {ip}"))
    if not matches and host.kind == "domain":
        for cert in certs or []:
            if name in (cert.san or []):
                for san in cert.san or []:
                    for a in session.execute(select(Asset).where(
                            Asset.organization_id == org_id,
                            func.lower(Asset.fqdn) == san.lower())).scalars():
                        matches.append((a, f"certificate SAN {san}"))
    if not matches:
        host.classification, host.asset_id, host.match_reason = "unknown", None, None
        return
    today = dt.date.today()
    active = [m for m in matches if not _retired(m[0], today)]
    asset, reason = (active or matches)[0]
    host.asset_id = asset.id
    host.match_reason = reason
    host.classification = "known" if active else "forgotten"


def promote(session: Session, org_id: uuid.UUID, host: EasmHost, *, criticality: str = "medium",
            name: str | None = None) -> Asset:
    if host.asset_id is not None:
        raise EasmError("this host is already linked to an asset")
    web = any((s.http or {}) for s in session.execute(select(EasmService).where(
        EasmService.organization_id == org_id, EasmService.host_id == host.id)).scalars())
    asset_type = "cloud_resource" if host.kind == "bucket" else ("website" if web else "server")
    asset = Asset(organization_id=org_id, name=(name or host.name)[:255], asset_type=asset_type,
                  hostname=host.name if host.kind == "bucket" else
                  (host.name.split(".")[0] if host.kind == "domain" else None),
                  fqdn=host.name if host.kind == "domain" else None,
                  ip_addresses=list(host.ips or ([host.name] if host.kind == "ip" else [])),
                  criticality=criticality if criticality in ("critical", "high", "medium", "low")
                  else "medium",
                  exposure="internet", source="easm",
                  first_seen_at=host.first_seen_at, last_seen_at=host.last_seen_at,
                  attributes={"easm_host_id": str(host.id),
                              "easm_technologies": list(host.technologies or [])})
    session.add(asset)
    session.flush()
    host.asset_id = asset.id
    host.classification = "known"
    host.match_reason = "promoted"
    session.flush()
    return asset


# ==========================================================================
# changes -> alerts + RBA
# ==========================================================================
def record_changes(session: Session, org_id: uuid.UUID, run: EasmRun | None, changes: list[dict],
                   now: dt.datetime) -> int:
    if not changes:
        return 0
    settings = get_settings(session, org_id)
    floor = SEVERITY_ORDER.get(settings["alert_min_severity"], 2)
    for c in changes[:2000]:
        host = c.get("host")
        row = EasmChange(organization_id=org_id, run_id=run.id if run else None,
                         host_id=host.id if host is not None else None, ts=now, kind=c["kind"],
                         severity=c["severity"], target=str(c["target"])[:400],
                         summary=str(c["summary"])[:2000],
                         detail=json.loads(json.dumps(c.get("detail") or {}, default=str)))
        session.add(row)
        session.flush()
        if SEVERITY_ORDER.get(row.severity, 0) >= floor:
            row.alert_id = _raise_alert(session, org_id, row, host)
            _rba(session, org_id, row, host)
    return min(len(changes), 2000)


def _entities(row: EasmChange, host: EasmHost | None) -> list[dict]:
    out = []
    if host is not None:
        out.append({"type": "ip" if host.kind == "ip" else "host", "value": host.name})
        for ip in (host.ips or [])[:4]:
            if host.kind != "ip":
                out.append({"type": "ip", "value": ip})
        if host.asset_id:
            out.append({"type": "asset", "value": str(host.asset_id)})
    else:
        out.append({"type": "host", "value": row.target.rsplit(":", 1)[0]})
    return out


def _raise_alert(session: Session, org_id: uuid.UUID, row: EasmChange,
                 host: EasmHost | None) -> str | None:
    try:
        if not modules.is_enabled("detection"):
            return None
        from ..detection import service as detection  # type: ignore[import-not-found]
    except (ImportError, KeyError):
        return None
    try:
        alert_id = detection.raise_alert(
            session, org_id, source_kind="easm", source_id=str(row.id),
            title=f"EASM: {row.summary}"[:300], severity=row.severity,
            entities=_entities(row, host), evidence={"change_id": str(row.id), "kind": row.kind,
                                                     "target": row.target, "detail": row.detail},
            technique_ids=["T1595"] if row.kind in ("new_port", "admin_ui", "exposed_service")
            else [], dedupe_key=f"easm:{row.kind}:{row.target}", description=row.summary)
    except (AttributeError, TypeError, ValueError):
        log.exception("detection.raise_alert failed for EASM change %s", row.id)
        return None
    return str(alert_id) if alert_id else None


def _rba(session: Session, org_id: uuid.UUID, row: EasmChange, host: EasmHost | None) -> None:
    try:
        if not modules.is_enabled("events"):
            return
        from ..events import rba
    except (ImportError, KeyError):
        return
    if host is None or host.kind == "bucket":
        return
    try:
        rba.add_observation(session, org_id, entity_type="ip" if host.kind == "ip" else "host",
                            entity_value=host.name, score=RBA_SCORE.get(row.severity, 10.0),
                            reason=f"EASM {row.kind}: {row.summary}"[:2000],
                            source_kind="external", source_id=f"easm:{row.id}")
    except rba.RbaError:
        log.exception("RBA observation refused for EASM change %s", row.id)


def cert_expiry_check(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> int:
    now = now or _now()
    set_tenant(session, org_id)
    thresholds = sorted(get_settings(session, org_id)["expiry_thresholds"], reverse=True)
    changes = []
    for cert in session.execute(select(EasmCertificate).where(
            EasmCertificate.organization_id == org_id, EasmCertificate.not_after.is_not(None),
            EasmCertificate.last_seen_at >= now - dt.timedelta(days=14))).scalars():
        days = (_aware(cert.not_after) - now).total_seconds() / 86400
        crossed = 0 if days < 0 else next((t for t in reversed(thresholds) if days <= t), None)
        if crossed is None:
            continue
        if cert.alerted_threshold is not None and crossed >= cert.alerted_threshold:
            continue
        cert.alerted_threshold = crossed
        where = ", ".join((cert.seen_on or [])[:5]) or cert.subject_cn or cert.sha256[:16]
        if crossed == 0:
            kind, severity = "cert_expired", "high"
            summary = f"TLS certificate {cert.subject_cn or cert.sha256[:16]} expired ({where})"
        else:
            kind = "cert_expiring"
            severity = "high" if crossed <= 7 else "medium" if crossed <= 14 else "low"
            summary = (f"TLS certificate {cert.subject_cn or cert.sha256[:16]} expires in "
                       f"{max(0, int(days))} day(s) ({where})")
        host = None
        if cert.seen_on:
            name = cert.seen_on[0].rsplit(":", 1)[0]
            host = session.execute(select(EasmHost).where(
                EasmHost.organization_id == org_id, EasmHost.name == name)).scalars().first()
        changes.append({"kind": kind, "severity": severity, "target": where[:400], "host": host,
                        "summary": summary,
                        "detail": {"sha256": cert.sha256, "not_after": cert.not_after,
                                   "threshold_days": crossed}})
    return record_changes(session, org_id, None, changes, now)


# ==========================================================================
# read models
# ==========================================================================
def host_dict(h: EasmHost) -> dict:
    return {"id": str(h.id), "kind": h.kind, "name": h.name, "ips": h.ips,
            "private_ips": h.private_ips, "status": h.status, "classification": h.classification,
            "match_reason": h.match_reason, "asset_id": str(h.asset_id) if h.asset_id else None,
            "open_ports": h.open_ports, "technologies": h.technologies,
            "admin_interfaces": h.admin_interfaces, "exposures": h.exposures,
            "internet_reachable": h.internet_reachable, "sources": h.sources,
            "scope_id": str(h.scope_id) if h.scope_id else None, "attributes": h.attributes,
            "first_seen_at": h.first_seen_at, "last_seen_at": h.last_seen_at}


def service_dict(s: EasmService) -> dict:
    return {"id": str(s.id), "host_id": str(s.host_id) if s.host_id else None, "ip": s.ip,
            "port": s.port, "transport": s.transport, "names": s.names, "service": s.service,
            "product": s.product, "version": s.version, "banner": s.banner, "tls": s.tls,
            "http": s.http, "technologies": s.technologies,
            "admin_interfaces": s.admin_interfaces, "exposure": s.exposure,
            "certificate_sha256": s.certificate_sha256, "status": s.status,
            "first_seen_at": s.first_seen_at, "last_seen_at": s.last_seen_at}


def cert_dict(c: EasmCertificate, now: dt.datetime | None = None) -> dict:
    now = now or _now()
    days = None
    if c.not_after is not None:
        days = int((_aware(c.not_after) - now).total_seconds() // 86400)
    return {"id": str(c.id), "sha256": c.sha256, "subject_cn": c.subject_cn,
            "issuer_cn": c.issuer_cn, "issuer_org": c.issuer_org, "san": c.san,
            "not_before": c.not_before, "not_after": c.not_after, "days_left": days,
            "key_type": c.key_type, "key_bits": c.key_bits,
            "signature_algorithm": c.signature_algorithm, "weak": c.weak,
            "self_signed": c.self_signed, "seen_on": c.seen_on,
            "first_seen_at": c.first_seen_at, "last_seen_at": c.last_seen_at}


def change_dict(c: EasmChange) -> dict:
    return {"id": str(c.id), "ts": c.ts, "kind": c.kind, "severity": c.severity,
            "target": c.target, "summary": c.summary, "detail": c.detail,
            "host_id": str(c.host_id) if c.host_id else None,
            "run_id": str(c.run_id) if c.run_id else None, "alert_id": c.alert_id,
            "acknowledged": c.acknowledged}


def run_dict(r: EasmRun) -> dict:
    return {"id": str(r.id), "scope_id": str(r.scope_id),
            "job_id": str(r.job_id) if r.job_id else None, "profile": r.profile,
            "trigger": r.trigger, "state": r.state, "started_at": r.started_at,
            "finished_at": r.finished_at, "stats": r.stats, "changes": r.changes,
            "dropped_out_of_scope": r.dropped_out_of_scope, "error": r.error,
            "requested_by": r.requested_by_label, "created_at": r.created_at}


def sync_run_states(session: Session, org_id: uuid.UUID) -> None:
    """A queued run whose agent job ended without a result (failed, expired)."""
    from ...models import AgentJob

    for run in session.execute(select(EasmRun).where(
            EasmRun.organization_id == org_id, EasmRun.state == "queued",
            EasmRun.job_id.is_not(None))).scalars():
        job = session.get(AgentJob, run.job_id)
        if job is not None and job.is_terminal and job.state != "succeeded":
            run.state = "failed"
            run.error = (job.error or job.state)[:2000]
            run.finished_at = job.finished_at or _now()


def overview(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> dict:
    now = now or _now()
    set_tenant(session, org_id)
    hosts = session.execute(select(EasmHost.classification, EasmHost.status, func.count()).where(
        EasmHost.organization_id == org_id).group_by(EasmHost.classification,
                                                     EasmHost.status)).all()
    by_class: dict[str, int] = {}
    for cls, status, n in hosts:
        if status == "active":
            by_class[cls] = by_class.get(cls, 0) + n
    services = session.execute(select(func.count()).where(
        EasmService.organization_id == org_id, EasmService.status == "open")).scalar_one()
    admin = session.execute(select(func.count()).where(
        EasmService.organization_id == org_id, EasmService.status == "open",
        func.jsonb_array_length(EasmService.admin_interfaces) > 0)).scalar_one()
    exposed = session.execute(select(func.count()).where(
        EasmService.organization_id == org_id, EasmService.status == "open",
        EasmService.exposure.has_key("kind"))).scalar_one()
    expiring = session.execute(select(func.count()).where(
        EasmCertificate.organization_id == org_id,
        EasmCertificate.not_after <= now + dt.timedelta(days=30),
        EasmCertificate.last_seen_at >= now - dt.timedelta(days=14))).scalar_one()
    changes = session.execute(select(func.count()).where(
        EasmChange.organization_id == org_id,
        EasmChange.ts >= now - dt.timedelta(days=7))).scalar_one()
    scopes = dict(session.execute(select(EasmScope.status, func.count()).where(
        EasmScope.organization_id == org_id).group_by(EasmScope.status)).all())
    findings = session.execute(select(func.count()).where(
        Finding.organization_id == org_id, Finding.scanner == "easm",
        Finding.state.in_(tuple(OPEN_STATES)))).scalar_one()
    return {"hosts": by_class, "open_services": services, "admin_interfaces": admin,
            "exposed_services": exposed, "certificates_expiring_30d": expiring,
            "changes_7d": changes, "scopes": scopes, "open_findings": findings}


def surface_summary(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> dict:
    """The external attack surface in one flat record (contract read by the
    posture dashboards' attack-surface report). Scalar values only, so a
    report table can show it as one row; ``{}`` while the module is off."""
    from ... import modules

    if not modules.is_enabled(MODULE_KEY):
        return {}
    o = overview(session, org_id, now)
    hosts = o.get("hosts") or {}
    scopes = o.get("scopes") or {}
    set_tenant(session, org_id)
    reachable = session.execute(select(func.count()).where(
        EasmHost.organization_id == org_id, EasmHost.status == "active",
        EasmHost.internet_reachable.is_(True))).scalar_one()
    return {"hosts_active": int(sum(hosts.values())), "hosts_known": int(hosts.get("known", 0)),
            "hosts_unknown": int(hosts.get("unknown", 0)),
            "hosts_forgotten": int(hosts.get("forgotten", 0)),
            "hosts_internet_reachable": int(reachable),
            "open_services": int(o["open_services"]), "admin_interfaces": int(o["admin_interfaces"]),
            "exposed_services": int(o["exposed_services"]),
            "certificates_expiring_30d": int(o["certificates_expiring_30d"]),
            "changes_7d": int(o["changes_7d"]), "open_findings": int(o["open_findings"]),
            "scopes_total": int(sum(scopes.values())),
            "scopes_authorized": int(sum(scopes.get(s, 0) for s in AUTHORIZED))}


# ==========================================================================
# priority factor `exposure` (internet exposure observed by EASM)
# ==========================================================================
def internet_exposure_factor(session: Session, org_id: uuid.UUID, findings: list) -> dict:
    from ...services.priority_factors import Contribution

    asset_ids = {f.asset_id for f in findings if getattr(f, "asset_id", None)}
    if not asset_ids:
        return {}
    settings = get_settings(session, org_id)
    since = _now() - dt.timedelta(days=int(settings["reachable_window_days"]))
    rows = session.execute(select(EasmHost).where(
        EasmHost.organization_id == org_id, EasmHost.asset_id.in_(asset_ids),
        EasmHost.internet_reachable.is_(True), EasmHost.status == "active",
        EasmHost.last_seen_at >= since)).scalars().all()
    by_asset: dict[uuid.UUID, list[EasmHost]] = {}
    for h in rows:
        by_asset.setdefault(h.asset_id, []).append(h)
    out = {}
    for f in findings:
        hosts = by_asset.get(f.asset_id)
        if not hosts:
            continue
        ports = sorted({p for h in hosts for p in h.open_ports or []})
        confirmed = f.port is not None and f.port in ports
        points = float(settings["exposure_points_confirmed" if confirmed else "exposure_points_observed"])
        out[f.id] = Contribution(
            points=points,
            label=("Service of this finding answers from the internet (EASM)" if confirmed
                   else "Asset answers from the internet (EASM)"),
            evidence={"hosts": [h.name for h in hosts][:10], "open_ports": ports[:40],
                      "finding_port": f.port,
                      "last_seen": max(h.last_seen_at for h in hosts).isoformat()},
            confidence="confirmed" if confirmed else "observed")
    return out


# ==========================================================================
# public read for other modules (attack paths, business services)
# ==========================================================================
def exposed_assets(session: Session, org_id: uuid.UUID, *, days: int | None = None) -> dict:
    """{asset_id: {"hosts", "ports", "admin_interfaces", "exposures", "last_seen"}} for
    assets EASM verified as externally reachable (a service answered from outside)."""
    settings = get_settings(session, org_id)
    since = _now() - dt.timedelta(days=int(days or settings["reachable_window_days"]))
    set_tenant(session, org_id)
    out: dict[uuid.UUID, dict] = {}
    for h in session.execute(select(EasmHost).where(
            EasmHost.organization_id == org_id, EasmHost.asset_id.is_not(None),
            EasmHost.internet_reachable.is_(True), EasmHost.status == "active",
            EasmHost.last_seen_at >= since)).scalars():
        entry = out.setdefault(h.asset_id, {"hosts": [], "ports": set(), "admin_interfaces": set(),
                                            "exposures": set(), "last_seen": h.last_seen_at})
        entry["hosts"].append(h.name)
        entry["ports"].update(h.open_ports or [])
        entry["admin_interfaces"].update(h.admin_interfaces or [])
        entry["exposures"].update(h.exposures or [])
        entry["last_seen"] = max(entry["last_seen"], h.last_seen_at)
    return {k: {**v, "ports": sorted(v["ports"]), "admin_interfaces": sorted(v["admin_interfaces"]),
                "exposures": sorted(v["exposures"])} for k, v in out.items()}
