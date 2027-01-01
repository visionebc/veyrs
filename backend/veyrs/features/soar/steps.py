"""Playbook step types: what each one may do, declared next to what it does.

Every step type carries a CLASS and an EFFECT, and both are enforced -- at
publish (`dag.validate`) and again by the engine before each step runs:

    class                 effect                       examples
    read-only             none                         enrich, vql_query, call_integration
    analytical            none (run-local state only)  condition, branch, loop, wait, schedule,
                                                       set_variable, approval
    recommendation        internal (advice only)       recommend
    authorized-automated  internal VEYRS records       create/update ticket, case, task, notify,
                                                       set_field, collect_evidence
    requires-approval     infrastructure VIA SENTINEL  propose_sentinel_action

There is no step that talks to a device, opens a socket of its choosing, runs a
command or evaluates code. `propose_sentinel_action` is the only route that can
lead to an infrastructure change, and it only calls the Sentinel contract
`propose_action` -- Sentinel's own 13 controls and approvers decide; SOAR never
touches the device. A type whose effect is `infrastructure` is refused outright
(none is registered; the check exists so that adding one is a failing test, not
a silent capability).

Integration calls are restricted to `READ_OPERATIONS` -- GET-type adapter
methods of the existing ITSM connectors -- intersected with the tenant's
allow-list.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import importlib
import ipaddress
import json
import logging
import re
import uuid
from typing import Any, Callable

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from . import expr

log = logging.getLogger("veyrs.soar.steps")
UTC = dt.timezone.utc

CLASSES = ("read-only", "analytical", "recommendation", "authorized-automated",
           "requires-approval")
#: Strictness: a definition may declare a STRICTER class than the type's own,
#: never a weaker one.
CLASS_RANK = {c: i for i, c in enumerate(CLASSES)}
EFFECTS = ("none", "internal", "infrastructure_via_sentinel", "infrastructure")
#: The ONE effect that may lead to an infrastructure change, and the one type allowed to have it.
SENTINEL_EFFECT = "infrastructure_via_sentinel"
SENTINEL_STEP = "propose_sentinel_action"
SENTINEL_ACTIONS = ("block_ip", "block_country", "raise_protection", "tune_signature")

#: Types somebody will try. Named so the refusal says why instead of "unknown".
FORBIDDEN_TYPES = {
    "http": "arbitrary HTTP is not a playbook step",
    "http_request": "arbitrary HTTP is not a playbook step",
    "webhook_out": "arbitrary HTTP is not a playbook step",
    "rest": "arbitrary HTTP is not a playbook step",
    "shell": "shell commands are not a playbook step",
    "command": "shell commands are not a playbook step",
    "ssh": "remote shells are not a playbook step",
    "script": "code is not a playbook step",
    "python": "code is not a playbook step",
    "code": "code is not a playbook step",
    "exec": "code is not a playbook step",
    "eval": "code is not a playbook step",
    "block_ip": "infrastructure changes go through propose_sentinel_action only",
    "firewall": "infrastructure changes go through propose_sentinel_action only",
    "firewall_block": "infrastructure changes go through propose_sentinel_action only",
    "isolate_host": "infrastructure changes go through propose_sentinel_action only",
    "disable_user": "infrastructure changes go through propose_sentinel_action only",
}

#: Read-only (GET-type) operations of existing connectors. Anything that
#: creates, updates or deletes remotely is not listed and cannot be called.
READ_OPERATIONS: dict[str, dict[str, Any]] = {
    "itsm.fetch_ticket": {"method": "GET", "label": "Read the remote status of a ticket",
                          "params": ["connector", "remote_id", "ticket_id"]},
    "itsm.verify_connector": {"method": "GET", "label": "Check an ITSM connector can be read",
                              "params": ["connector"]},
}

SET_FIELD_TARGETS = {
    "ticket.priority": "set", "ticket.labels": "add", "asset.tags": "add",
    "finding.assigned_team": "set",
}
TICKET_TYPES = ("incident", "remediation", "problem", "service_request")
PRIORITIES = ("critical", "high", "medium", "low")
ENRICH_KINDS = ("indicator", "asset", "finding", "cve", "network")
MAX_LOOP = 100
MAX_WAIT_SECONDS = 30 * 24 * 3600
OUTPUT_LIMIT = 16_000


class StepError(RuntimeError):
    """A permanent failure: retrying will not help."""


class TransientError(RuntimeError):
    """A failure worth retrying (network, a module briefly unavailable)."""


class Refused(RuntimeError):
    """Class/effect enforcement refused the step at run time."""


@dataclasses.dataclass
class StepResult:
    status: str = "ok"           # ok | wait | approval | error | skipped
    output: dict = dataclasses.field(default_factory=dict)
    branch: str | None = None    # which named edge to follow (condition/branch/approval)
    resume_at: dt.datetime | None = None
    error: str | None = None


@dataclasses.dataclass
class StepContext:
    session: Session
    organization_id: uuid.UUID
    run: Any
    playbook: Any
    step: dict
    data: dict
    now: dt.datetime
    actor_label: str
    iteration: int = -1
    compensations: list = dataclasses.field(default_factory=list)

    def compensation(self, kind: str, target_type: str, target_id: Any, *, field: str | None,
                     before: Any, after: Any) -> None:
        self.compensations.append({
            "kind": kind, "target_type": target_type, "target_id": str(target_id),
            "field": field, "before": {"value": _jsonable(before)}, "after": {"value": _jsonable(after)},
        })


@dataclasses.dataclass(frozen=True)
class StepType:
    name: str
    step_class: str
    effect: str
    label: str
    summary: str
    fields: tuple[dict, ...] = ()
    #: Named outgoing edges the editor draws (condition: true/false, ...).
    branches: tuple[str, ...] = ()
    #: May this type be the nested step of a loop?
    loopable: bool = False
    #: Is a retry safe (idempotent or read-only)?
    retry_safe: bool = True
    run: Callable[[StepContext, dict], StepResult] | None = None
    validate: Callable[[dict], list[str]] | None = None

    def as_public(self) -> dict:
        return {"type": self.name, "class": self.step_class, "effect": self.effect,
                "label": self.label, "summary": self.summary, "fields": list(self.fields),
                "branches": list(self.branches), "loopable": self.loopable}


REGISTRY: dict[str, StepType] = {}


def register(step: StepType) -> StepType:
    if step.step_class not in CLASSES:
        raise ValueError(f"unknown step class {step.step_class!r}")
    if step.effect not in EFFECTS:
        raise ValueError(f"unknown step effect {step.effect!r}")
    REGISTRY[step.name] = step
    return step


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _jsonable(v: Any) -> Any:
    try:
        return json.loads(json.dumps(v, default=str))
    except (TypeError, ValueError):
        return str(v)


def clip(value: Any, limit: int = OUTPUT_LIMIT) -> Any:
    """JSON-safe and bounded: what is stored on a step run or in a run context."""
    value = _jsonable(value)
    text = json.dumps(value, default=str)
    if len(text) <= limit:
        return value
    return _shrink(value, limit)


def _shrink(value: Any, limit: int) -> Any:
    if isinstance(value, str):
        return value[: max(64, limit // 4)] + "…"
    if isinstance(value, list):
        keep = []
        size = 2
        for item in value:
            item = _shrink(item, limit // 4)
            size += len(json.dumps(item, default=str)) + 1
            if size > limit:
                keep.append({"_truncated": f"{len(value) - len(keep)} more items"})
                break
            keep.append(item)
        return keep
    if isinstance(value, dict):
        out, size = {}, 2
        for k, v in value.items():
            v = _shrink(v, limit // 4)
            size += len(json.dumps(v, default=str)) + len(str(k)) + 4
            if size > limit:
                out["_truncated"] = True
                break
            out[k] = v
        return out
    return value


def owner(module_key: str, dotted: str, attr: str):
    """A cross-module public function, or None when that module is off or absent."""
    from ... import modules

    try:
        if not modules.is_enabled(module_key):
            return None
    except KeyError:
        return None
    try:
        return getattr(importlib.import_module(dotted), attr)
    except (ImportError, AttributeError):
        return None


def _uuid(value: Any) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


def _as_list(value: Any) -> list:
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return [v for v in value if v is not None and v != ""]
    if isinstance(value, str) and "," in value:
        return [v.strip() for v in value.split(",") if v.strip()]
    return [value]


def _p(ctx: StepContext, params: dict, key: str, default: Any = None) -> Any:
    value = params.get(key, default)
    try:
        return expr.render(value, ctx.data)
    except expr.ExprError as exc:
        raise StepError(f"parameter {key!r}: {exc}") from None


def _org_row(ctx: StepContext, model, ident: Any):
    rid = _uuid(ident)
    if rid is None:
        return None
    row = ctx.session.get(model, rid)
    if row is None or getattr(row, "organization_id", None) != ctx.organization_id:
        return None
    return row


def users_with_role(session: Session, organization_id: uuid.UUID, slug: str) -> list:
    from ...models import Role, User, UserRole

    return list(session.execute(
        select(User).join(UserRole, UserRole.user_id == User.id).join(Role, Role.id == UserRole.role_id)
        .where(UserRole.organization_id == organization_id, Role.slug == slug,
               or_(Role.organization_id.is_(None), Role.organization_id == organization_id),
               User.is_active.is_(True))
        .distinct()
    ).scalars())


def role_exists(session: Session, organization_id: uuid.UUID, slug: str) -> bool:
    from ...models import Role

    return session.execute(
        select(func.count(Role.id)).where(
            Role.slug == slug,
            or_(Role.organization_id.is_(None), Role.organization_id == organization_id))
    ).scalar_one() > 0


def _field(name: str, label: str, type_: str = "text", **extra: Any) -> dict:
    return {"name": name, "label": label, "type": type_, **extra}


def _need(params: dict, *names: str) -> list[str]:
    return [f"'{n}' is required" for n in names if params.get(n) in (None, "", [])]


def _literal(value: Any) -> bool:
    """A literal (no template) value, which can be checked at publish time."""
    return not (isinstance(value, str) and "{{" in value)


def _check_choice(params: dict, name: str, choices: tuple, required: bool = False) -> list[str]:
    v = params.get(name)
    if v in (None, ""):
        return [f"'{name}' is required"] if required else []
    if _literal(v) and v not in choices:
        return [f"'{name}' must be one of {', '.join(choices)}"]
    return []


def _check_expr(params: dict, name: str, required: bool = True) -> list[str]:
    v = params.get(name)
    if v in (None, ""):
        return [f"'{name}' is required"] if required else []
    if not isinstance(v, str):
        return [f"'{name}' must be an expression"]
    try:
        expr.parse(v)
    except expr.ExprError as exc:
        return [f"'{name}': {exc}"]
    return []


def _check_int(params: dict, name: str, lo: int, hi: int, required: bool = False) -> list[str]:
    v = params.get(name)
    if v in (None, ""):
        return [f"'{name}' is required"] if required else []
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        return [f"'{name}' must be a whole number {lo}..{hi}"]
    return []


# --------------------------------------------------------------------------
# analytical steps
# --------------------------------------------------------------------------
def _run_condition(ctx: StepContext, params: dict) -> StepResult:
    try:
        value = expr.truth(params.get("expression") or "false", ctx.data)
    except expr.ExprError as exc:
        raise StepError(f"condition: {exc}") from None
    return StepResult(output={"result": value}, branch="true" if value else "false")


def _run_branch(ctx: StepContext, params: dict) -> StepResult:
    for case in params.get("cases") or []:
        try:
            if expr.truth(case.get("when") or "false", ctx.data):
                return StepResult(output={"branch": case.get("branch")}, branch=case.get("branch"))
        except expr.ExprError as exc:
            raise StepError(f"branch case {case.get('branch')!r}: {exc}") from None
    default = params.get("default") or "default"
    return StepResult(output={"branch": default}, branch=default)


def _validate_branch(params: dict) -> list[str]:
    errors = []
    cases = params.get("cases")
    if not isinstance(cases, list) or not cases:
        return ["'cases' needs at least one {when, branch}"]
    if len(cases) > 20:
        errors.append("at most 20 cases")
    for i, case in enumerate(cases):
        if not isinstance(case, dict) or not case.get("branch"):
            errors.append(f"case {i}: needs a 'branch' name")
            continue
        errors += [f"case {i}: {e}" for e in _check_expr(case, "when")]
    return errors


def _run_set_variable(ctx: StepContext, params: dict) -> StepResult:
    name = str(params.get("name") or "")
    value = clip(_p(ctx, params, "value"), 4000)
    ctx.data.setdefault("vars", {})[name] = value
    return StepResult(output={"name": name, "value": value})


def _validate_set_variable(params: dict) -> list[str]:
    errors = _need(params, "name")
    if params.get("name") and not re.fullmatch(r"[a-z][a-z0-9_]{0,40}", str(params["name"])):
        errors.append("'name' must be lower-case letters, digits and _")
    return errors + expr.check_template(params.get("value"))


def _seconds(ctx: StepContext, params: dict) -> int:
    seconds = _p(ctx, params, "seconds", 0)
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        raise StepError("'seconds' is not a number") from None
    if not 1 <= seconds <= MAX_WAIT_SECONDS:
        raise StepError(f"'seconds' must be 1..{MAX_WAIT_SECONDS}")
    return seconds


def _run_wait(ctx: StepContext, params: dict) -> StepResult:
    if params.get("until"):
        until = _parse_time(_p(ctx, params, "until"))
        if until is None:
            raise StepError("'until' is not a date-time")
        if until > ctx.now + dt.timedelta(seconds=MAX_WAIT_SECONDS):
            raise StepError("'until' is more than 30 days away")
    else:
        until = ctx.now + dt.timedelta(seconds=_seconds(ctx, params))
    return StepResult(status="wait", resume_at=until, output={"until": until.isoformat()})


def _validate_wait(params: dict) -> list[str]:
    if params.get("until"):
        return expr.check_template(params.get("until"))
    if params.get("seconds") in (None, ""):
        return ["'seconds' or 'until' is required"]
    if _literal(params.get("seconds")):
        return _check_int(params, "seconds", 1, MAX_WAIT_SECONDS)
    return expr.check_template(params.get("seconds"))


def _parse_time(value: Any) -> dt.datetime | None:
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        t = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _run_schedule(ctx: StepContext, params: dict) -> StepResult:
    """Resume at a time, or at the next approved change window of some assets."""
    if params.get("change_window"):
        window_for = owner("changes", "veyrs.features.changes.service", "window_for")
        if window_for is None:
            raise StepError("the change management module is off: no change window to wait for")
        assets = [a for a in (_uuid(x) for x in _as_list(_p(ctx, params, "asset_ids"))) if a]
        window = window_for(ctx.session, ctx.organization_id, assets, ctx.now)
        if not window:
            raise StepError("no approved change window covers these assets")
        start = _parse_time(window.get("starts_at"))
        when = max(start, ctx.now) if start else ctx.now
        return StepResult(status="wait", resume_at=when,
                          output={"scheduled_for": when.isoformat(), "window": clip(window, 2000)})
    when = _parse_time(_p(ctx, params, "at"))
    if when is None:
        raise StepError("'at' is not a date-time")
    if when > ctx.now + dt.timedelta(days=90):
        raise StepError("'at' is more than 90 days away")
    return StepResult(status="wait", resume_at=max(when, ctx.now),
                      output={"scheduled_for": max(when, ctx.now).isoformat()})


def _validate_schedule(params: dict) -> list[str]:
    if params.get("change_window"):
        return _need(params, "asset_ids") + expr.check_template(params.get("asset_ids"))
    return _need(params, "at") + expr.check_template(params.get("at"))


def _run_approval(ctx: StepContext, params: dict) -> StepResult:
    # The engine owns the approval row (creation, decision, timeout); this
    # only renders what the approver will be shown.
    return StepResult(status="approval", output={
        "prompt": str(_p(ctx, params, "prompt", "") or "")[:2000],
        "summary": clip(_p(ctx, params, "summary", {}) or {}, 4000),
    })


def _validate_approval(params: dict) -> list[str]:
    errors = _need(params, "approver_role")
    errors += _check_int(params, "timeout_minutes", 1, 7 * 24 * 60, required=True)
    if params.get("escalate_to_role"):
        errors += _check_int(params, "escalation_minutes", 1, 7 * 24 * 60, required=True)
    return errors + expr.check_template(params.get("prompt")) + expr.check_template(params.get("summary"))


def _run_loop(ctx: StepContext, params: dict) -> StepResult:
    # Executed by the engine (it records one step run per item); see engine._run_loop.
    raise StepError("loop is executed by the engine")


def _validate_loop(params: dict) -> list[str]:
    errors = _need(params, "items") + expr.check_template(params.get("items"))
    errors += _check_int(params, "max_items", 1, MAX_LOOP)
    nested = params.get("step")
    if not isinstance(nested, dict) or not nested.get("type"):
        return errors + ["'step' must be a nested step {type, params}"]
    kind = REGISTRY.get(nested["type"])
    if kind is None:
        return errors + [f"nested step type {nested['type']!r} is not known"]
    if not kind.loopable:
        errors.append(f"a {nested['type']} step cannot run inside a loop")
    if kind.validate:
        errors += [f"nested: {e}" for e in kind.validate(nested.get("params") or {})]
    return errors


# --------------------------------------------------------------------------
# read-only steps
# --------------------------------------------------------------------------
def _asset_summary(a) -> dict:
    return {"id": str(a.id), "name": a.name, "hostname": a.hostname, "fqdn": a.fqdn,
            "ip_addresses": list(a.ip_addresses or []), "criticality": a.criticality,
            "exposure": a.exposure, "environment": a.environment, "asset_type": a.asset_type,
            "owner_id": str(a.owner_id) if a.owner_id else None,
            "team_id": str(a.team_id) if a.team_id else None,
            "tags": list(a.tags or [])}


def _find_assets(session: Session, org_id: uuid.UUID, value: str) -> list:
    from ...models import Asset

    q = select(Asset).where(Asset.organization_id == org_id, Asset.is_active.is_(True))
    rid = _uuid(value)
    if rid is not None:
        q = q.where(Asset.id == rid)
    else:
        try:
            ipaddress.ip_address(value)
            q = q.where(Asset.ip_addresses.contains([value]))
        except ValueError:
            v = value.lower()
            q = q.where(or_(func.lower(Asset.hostname) == v, func.lower(Asset.fqdn) == v,
                            func.lower(Asset.name) == v))
    return list(session.execute(q.limit(10)).scalars())


def _enrich_assets(ctx: StepContext, values: list[str]) -> dict:
    out: dict[str, list] = {}
    ids: list[uuid.UUID] = []
    for v in values:
        rows = _find_assets(ctx.session, ctx.organization_id, str(v))
        out[str(v)] = [_asset_summary(a) for a in rows]
        ids += [a.id for a in rows]
    extras: dict[str, Any] = {}
    for key, mod, fn in (("services", "bizservices", "services_for_assets"),
                         ("sentinel_incidents", "sentinel", "incidents_for_assets"),
                         ("attack_paths", "attack_paths", "participation")):
        f = owner(mod, f"veyrs.features.{mod}.service", fn)
        if f is not None and ids:
            try:
                extras[key] = clip({str(k): v for k, v in (f(ctx.session, ctx.organization_id, ids) or {}).items()}, 4000)
            except Exception as exc:  # noqa: BLE001 - another module's failure is a note, not a crash
                extras[key] = {"error": exc.__class__.__name__}
    return {"results": out, "matched": sum(1 for v in out.values() if v), **extras}


def _enrich_findings(ctx: StepContext, values: list[str]) -> dict:
    from ...models import Finding, Vulnerability

    out: dict[str, list] = {}
    for v in values:
        q = select(Finding, Vulnerability.cve_id).join(
            Vulnerability, Vulnerability.id == Finding.vulnerability_id
        ).where(Finding.organization_id == ctx.organization_id)
        rid = _uuid(v)
        if rid is not None:
            q = q.where(or_(Finding.id == rid, Finding.asset_id == rid))
        elif re.fullmatch(r"CVE-\d{4}-\d{4,}", str(v).upper()):
            q = q.where(Vulnerability.cve_id == str(v).upper())
        else:
            out[str(v)] = []
            continue
        rows = ctx.session.execute(q.order_by(Finding.risk_score.desc().nullslast()).limit(25)).all()
        out[str(v)] = [{"id": str(f.id), "title": f.title, "state": f.state, "severity": f.severity,
                        "risk_score": f.risk_score, "kev": bool(f.kev), "cve_id": cve,
                        "asset_id": str(f.asset_id),
                        "sla_due_at": f.sla_due_at.isoformat() if f.sla_due_at else None}
                       for f, cve in rows]
    return {"results": out, "matched": sum(1 for v in out.values() if v)}


def _enrich_cves(ctx: StepContext, values: list[str]) -> dict:
    from ...models import Cve

    ids = sorted({str(v).upper() for v in values if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(v).upper())})
    out: dict[str, Any] = {}
    for cid in ids:
        c = ctx.session.get(Cve, cid)
        out[cid] = None if c is None else {
            "id": c.id, "title": c.title, "cvss3": c.cvss3_base_score, "severity": c.cvss3_severity,
            "epss": c.epss_score, "kev": bool(c.kev), "exploit_known": bool(c.exploit_known)}
    status = owner("intel_plus", "veyrs.features.intel_plus.service", "exploit_status")
    if status is not None and ids:
        try:
            for cid, s in (status(ctx.session, ids) or {}).items():
                if out.get(cid) is not None:
                    out[cid]["exploit_status"] = clip(s, 2000)
        except Exception as exc:  # noqa: BLE001
            log.warning("exploit_status failed: %s", exc)
    return {"results": out, "matched": sum(1 for v in out.values() if v)}


def _enrich_indicators(ctx: StepContext, values: list[str]) -> dict:
    lookup = owner("tip", "veyrs.features.tip.service", "lookup")
    if lookup is None:
        return {"results": {}, "matched": 0, "skipped": "the threat intelligence module is off"}
    try:
        found = lookup(ctx.session, ctx.organization_id, [str(v) for v in values]) or {}
    except Exception as exc:  # noqa: BLE001 - TIP failing is worth a retry
        raise TransientError(f"indicator lookup failed: {exc.__class__.__name__}") from None
    results = {str(v): clip(found.get(str(v)) or [], 3000) for v in values}
    return {"results": results, "matched": sum(1 for v in results.values() if v)}


def _network_facts(ctx: StepContext, value: str) -> dict:
    """Offline facts about an address, domain, URL or e-mail (no WHOIS, no DNS)."""
    v = str(value).strip()
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        ip = None
    if ip is not None:
        trusted = None
        is_trusted = owner("events", "veyrs.features.events.service", "is_trusted")
        if is_trusted is not None:
            try:
                trusted = bool(is_trusted(ctx.session, ctx.organization_id, v))
            except Exception:  # noqa: BLE001
                trusted = None
        return {"kind": "ip", "version": ip.version, "internal": expr.is_internal(ip),
                "documentation": expr.is_documentation(ip),
                "reserved": ip.is_reserved or ip.is_multicast,
                "loopback": ip.is_loopback, "trusted_network": trusted,
                "assets": [a["id"] for a in (_asset_summary(x) for x in
                                              _find_assets(ctx.session, ctx.organization_id, v))]}
    host = expr.FUNCTIONS["domain_of"][0](v)
    if not host:
        return {"kind": "unknown"}
    labels = host.split(".")
    return {"kind": "email" if "@" in v and "://" not in v else ("url" if "://" in v else "domain"),
            "host": host, "tld": labels[-1] if len(labels) > 1 else None,
            "registrable": ".".join(labels[-2:]) if len(labels) >= 2 else host,
            "subdomain_depth": max(0, len(labels) - 2), "punycode": any(x.startswith("xn--") for x in labels),
            "digits": sum(c.isdigit() for c in host), "length": len(host)}


def _run_enrich(ctx: StepContext, params: dict) -> StepResult:
    kind = params.get("kind")
    values = [str(v) for v in _as_list(_p(ctx, params, "values"))][:50]
    if kind == "indicator":
        out = _enrich_indicators(ctx, values)
    elif kind == "asset":
        out = _enrich_assets(ctx, values)
    elif kind == "finding":
        out = _enrich_findings(ctx, values)
    elif kind == "cve":
        out = _enrich_cves(ctx, values)
    elif kind == "network":
        results = {v: _network_facts(ctx, v) for v in values}
        out = {"results": results, "matched": len(results)}
    else:
        raise StepError(f"unknown enrichment kind {kind!r}")
    return StepResult(output={"kind": kind, "values": values, **out})


def _validate_enrich(params: dict) -> list[str]:
    return (_check_choice(params, "kind", ENRICH_KINDS, required=True) + _need(params, "values")
            + expr.check_template(params.get("values")))


def _run_vql(ctx: StepContext, params: dict) -> StepResult:
    from ... import modules

    if not modules.is_enabled("events"):
        raise StepError("the security events module is off: no event store to query")
    from ..events import vql

    text = str(_p(ctx, params, "query") or "")
    limit = min(int(params.get("limit") or 100), 500)
    earliest = _p(ctx, params, "earliest") or "-24h"
    try:
        result = vql.run(ctx.session, ctx.organization_id, text, earliest=earliest,
                         latest=_p(ctx, params, "latest"), limit=limit)
    except vql.VQLError as exc:
        if getattr(exc, "kind", "") == "vql_timeout":
            raise TransientError(f"VQL timed out: {exc}") from None
        raise StepError(f"VQL: {exc}") from None
    data = result.as_dict()
    rows = data.get("rows") or []
    return StepResult(output={"kind": data.get("kind"), "columns": data.get("columns"),
                              "rows": clip(rows[:limit], 12000), "count": len(rows)})


def _validate_vql(params: dict) -> list[str]:
    errors = _need(params, "query") + expr.check_template(params.get("query"))
    return errors + _check_int(params, "limit", 1, 500)


def _connector(ctx: StepContext, slug: str):
    from ...models import ItsmConnector

    row = ctx.session.execute(select(ItsmConnector).where(
        ItsmConnector.organization_id == ctx.organization_id, ItsmConnector.slug == slug)).scalars().first()
    if row is None:
        raise StepError(f"no ITSM connector {slug!r}")
    return row


def _allowed_ops(ctx: StepContext) -> set[str]:
    from .models import SoarSettings

    row = ctx.session.execute(select(SoarSettings).where(
        SoarSettings.organization_id == ctx.organization_id)).scalars().first()
    configured = list(row.allowed_integration_ops or []) if row is not None else []
    return set(configured or READ_OPERATIONS) & set(READ_OPERATIONS)


def _run_call_integration(ctx: StepContext, params: dict) -> StepResult:
    from ...services import itsm

    op = params.get("operation")
    if op not in READ_OPERATIONS:
        raise Refused(f"operation {op!r} is not a read-only integration operation")
    if op not in _allowed_ops(ctx):
        raise Refused(f"operation {op!r} is not allowed for this organization")
    connector = _connector(ctx, str(_p(ctx, params, "connector") or ""))
    adapter_class = itsm.ADAPTERS.get(connector.system)
    if adapter_class is None:
        raise StepError(f"unsupported ITSM system {connector.system!r}")
    try:
        spec = itsm.build_spec(connector)
        adapter = adapter_class()
        if op == "itsm.verify_connector":
            return StepResult(output={"operation": op, "connector": connector.slug,
                                      "checks": clip(adapter.verify(spec), 3000)})
        remote_id = _p(ctx, params, "remote_id")
        if not remote_id and params.get("ticket_id"):
            from ...models import ExternalLink

            link = ctx.session.execute(select(ExternalLink).where(
                ExternalLink.organization_id == ctx.organization_id,
                ExternalLink.connector_id == connector.id, ExternalLink.object_type == "ticket",
                ExternalLink.object_id == str(_p(ctx, params, "ticket_id")))).scalars().first()
            remote_id = link.remote_id if link is not None else None
        if not remote_id:
            raise StepError("no remote ticket to read")
        if not hasattr(adapter, "fetch"):
            raise StepError(f"{connector.system} connectors cannot be read back")
        remote = adapter.fetch(spec, str(remote_id))
        # Deliberately not written anywhere: a read step changes nothing.
        return StepResult(output={"operation": op, "connector": connector.slug,
                                  "remote_id": remote.remote_id, "remote_key": remote.remote_key,
                                  "status": remote.status})
    except itsm.ItsmError as exc:
        raise TransientError(f"{connector.slug}: {exc}") from None


def _validate_call_integration(params: dict) -> list[str]:
    op = params.get("operation")
    if op not in READ_OPERATIONS:
        return [f"operation {op!r} is not a read-only (GET-type) integration operation; "
                f"allowed: {', '.join(sorted(READ_OPERATIONS))}"]
    errors = _need(params, "connector")
    if op == "itsm.fetch_ticket" and not (params.get("remote_id") or params.get("ticket_id")):
        errors.append("'remote_id' or 'ticket_id' is required")
    return errors


# --------------------------------------------------------------------------
# authorized-automated steps (internal VEYRS records)
# --------------------------------------------------------------------------
def _ticket_out(ticket) -> dict:
    return {"ticket_id": str(ticket.id), "reference": ticket.reference, "state": ticket.state,
            "priority": ticket.priority, "due_at": ticket.due_at.isoformat() if ticket.due_at else None}


def _run_create_ticket(ctx: StepContext, params: dict) -> StepResult:
    from ...models import Asset, Finding
    from ...services import remediation, ticketing, ticketing_mode

    ticket_type = _p(ctx, params, "ticket_type", "incident") or "incident"
    if ticket_type not in TICKET_TYPES:
        raise StepError(f"ticket_type must be one of {', '.join(TICKET_TYPES)}")
    finding = _org_row(ctx, Finding, _p(ctx, params, "finding_id"))
    priority = _p(ctx, params, "priority")
    if priority and priority not in PRIORITIES:
        raise StepError(f"priority must be one of {', '.join(PRIORITIES)}")
    if finding is not None and ticket_type == "remediation":
        # The ONE dispatcher (services.remediation): internal ticket or the
        # external ITSM issue, deduplicated per finding, with the finding's SLA.
        try:
            record, created = remediation.open_for_finding(ctx.session, finding, actor_label=ctx.actor_label)
        except ticketing_mode.TicketingModeError as exc:
            raise StepError(str(exc)) from None
        out = {"kind": record.kind, "reference": record.reference, "created": created,
               "url": record.url, "ticket_id": str(record.ticket.id) if record.ticket else None}
        if record.ticket is not None:
            if priority and priority != record.ticket.priority:
                ctx.compensation("field_set", "ticket", record.ticket.id, field="priority",
                                 before=record.ticket.priority, after=priority)
                record.ticket.priority = priority
            if created:
                ctx.compensation("ticket_created", "ticket", record.ticket.id, field=None,
                                 before=None, after=record.ticket.reference)
            out.update(_ticket_out(record.ticket))
        return StepResult(output=out)
    asset = _org_row(ctx, Asset, _p(ctx, params, "asset_id")) or (
        ctx.session.get(Asset, finding.asset_id) if finding is not None else None)
    due_at = None
    hours = _p(ctx, params, "due_in_hours")
    if hours not in (None, ""):
        try:
            due_at = ctx.now + dt.timedelta(hours=float(hours))
        except (TypeError, ValueError):
            raise StepError("'due_in_hours' is not a number") from None
    elif finding is not None and finding.sla_due_at:
        due_at = finding.sla_due_at
    title = str(_p(ctx, params, "title") or "").strip()
    if not title:
        raise StepError("a ticket needs a title")
    ticket = ticketing.create_ticket(
        ctx.session, ctx.organization_id, ticket_type=ticket_type, title=title[:500],
        description=str(_p(ctx, params, "description") or "")[:20000] or None,
        finding_id=finding.id if finding is not None else None,
        asset_id=asset.id if asset is not None else None,
        priority=priority or (ticketing.priority_for(finding.risk_score, finding.severity)
                              if finding is not None else "medium"),
        due_at=due_at, labels=[str(x)[:60] for x in _as_list(_p(ctx, params, "labels"))][:20],
        attributes={"soar_run_id": str(ctx.run.id), "soar_playbook": ctx.playbook.slug},
        actor_label=ctx.actor_label,
    )
    ctx.compensation("ticket_created", "ticket", ticket.id, field=None, before=None, after=ticket.reference)
    out = {"kind": "internal", "created": True, **_ticket_out(ticket)}
    push_to = _p(ctx, params, "push_to")
    if push_to:
        from ...services import itsm

        connector = _connector(ctx, str(push_to))
        try:
            link = itsm.push_ticket(ctx.session, connector, ticket)
        except itsm.ItsmError as exc:
            out["push_error"] = str(exc)[:300]
        else:
            out.update({"remote_key": link.remote_key, "remote_url": link.remote_url})
    return StepResult(output=out)


def _validate_create_ticket(params: dict) -> list[str]:
    errors = _check_choice(params, "ticket_type", TICKET_TYPES) + _check_choice(params, "priority", PRIORITIES)
    if (params.get("ticket_type") or "incident") != "remediation" or not params.get("finding_id"):
        errors += _need(params, "title")
    return errors + expr.check_template(params)


def _run_update_ticket(ctx: StepContext, params: dict) -> StepResult:
    from ...models import Ticket
    from ...services import ticketing

    ticket = _org_row(ctx, Ticket, _p(ctx, params, "ticket_id"))
    if ticket is None:
        raise StepError("no such ticket")
    changed: dict[str, Any] = {}
    priority = _p(ctx, params, "priority")
    if priority:
        if priority not in PRIORITIES:
            raise StepError(f"priority must be one of {', '.join(PRIORITIES)}")
        if priority != ticket.priority:
            ctx.compensation("field_set", "ticket", ticket.id, field="priority",
                             before=ticket.priority, after=priority)
            changed["priority"] = {"from": ticket.priority, "to": priority}
            ticket.priority = priority
    state = _p(ctx, params, "state")
    if state:
        try:
            before = ticket.state
            ticketing.transition_ticket(ctx.session, ticket, str(state), actor_label=ctx.actor_label,
                                        note=f"playbook {ctx.playbook.slug}")
            changed["state"] = {"from": before, "to": ticket.state}
        except ticketing.TicketError as exc:
            raise StepError(str(exc)) from None
    comment = _p(ctx, params, "comment")
    if comment:
        ticketing.add_comment(ctx.session, ticket, str(comment)[:10000], author_label=ctx.actor_label,
                              is_internal=True)
        changed["comment"] = True
    ctx.session.flush()
    return StepResult(output={"changed": changed, **_ticket_out(ticket)})


def _validate_update_ticket(params: dict) -> list[str]:
    errors = _need(params, "ticket_id") + _check_choice(params, "priority", PRIORITIES)
    if not any(params.get(k) for k in ("priority", "state", "comment")):
        errors.append("set at least one of priority, state, comment")
    return errors + expr.check_template(params)


#: Case fields an `update_case` step may set (cases.service.UPDATE_FIELDS
#: accepts these; anything else in `fields` is dropped before the call).
CASE_UPDATE_FIELDS = ("status", "resolution", "resolution_note", "severity", "priority", "title",
                      "assignee", "summary", "tags")


def _cases(fn: str):
    return owner("cases", "veyrs.features.cases.service", fn)


def _run_create_case(ctx: StepContext, params: dict) -> StepResult:
    open_case = _cases("open_case")
    if open_case is None:
        return StepResult(status="skipped", output={"skipped": "the cases module is off"})
    entities = [e for e in _as_list(_p(ctx, params, "entities")) if isinstance(e, dict)][:200]
    case_id = open_case(ctx.session, ctx.organization_id,
                        title=str(_p(ctx, params, "title") or "")[:300],
                        severity=str(_p(ctx, params, "severity") or "medium"),
                        source_kind="playbook_run", source_id=str(ctx.run.id),
                        entities=entities, evidence=clip(_p(ctx, params, "evidence") or {}, 8000))
    link = _cases("link")
    if link is not None and case_id:
        link(ctx.session, ctx.organization_id, case_id, "playbook_run", str(ctx.run.id),
             note=f"opened by playbook {ctx.playbook.slug}")
    return StepResult(output={"case_id": str(case_id) if case_id else None})


def _run_update_case(ctx: StepContext, params: dict) -> StepResult:
    update = _cases("update")
    if update is None:
        return StepResult(status="skipped", output={"skipped": "the cases module is off"})
    case_id = _p(ctx, params, "case_id")
    fields = clip(_p(ctx, params, "fields") or {}, 4000)
    allowed = {k: v for k, v in fields.items() if k in CASE_UPDATE_FIELDS}
    result = update(ctx.session, ctx.organization_id, case_id,
                    actor_label=f"playbook {getattr(ctx.playbook, 'slug', None) or ctx.run.id}", **allowed) or {}
    return StepResult(output={"case_id": str(case_id), "fields": allowed,
                              "changed": result.get("changed", [])})


def _run_add_case_task(ctx: StepContext, params: dict) -> StepResult:
    add_task = _cases("add_task")
    if add_task is None:
        return StepResult(status="skipped", output={"skipped": "the cases module is off"})
    case_id = _p(ctx, params, "case_id")
    task_id = add_task(ctx.session, ctx.organization_id, case_id,
                       title=str(_p(ctx, params, "title") or "")[:300],
                       description=str(_p(ctx, params, "description") or "")[:4000],
                       actor_label=f"playbook {getattr(ctx.playbook, 'slug', None) or ctx.run.id}")
    return StepResult(output={"case_id": str(case_id), "task_id": str(task_id) if task_id else None})


def _run_link_case(ctx: StepContext, params: dict) -> StepResult:
    link = _cases("link")
    if link is None:
        return StepResult(status="skipped", output={"skipped": "the cases module is off"})
    case_id, kind, ref = _p(ctx, params, "case_id"), _p(ctx, params, "kind"), _p(ctx, params, "ref_id")
    link(ctx.session, ctx.organization_id, case_id, str(kind), str(ref),
         note=str(_p(ctx, params, "note") or "")[:1000])
    return StepResult(output={"case_id": str(case_id), "kind": kind, "ref_id": str(ref)})


CASE_LINK_KINDS = ("alert", "finding", "asset", "ticket", "sentinel_incident", "indicator", "hunt",
                   "playbook_run", "attack_path", "service")


def _run_notify(ctx: StepContext, params: dict) -> StepResult:
    from ...models import Finding, Ticket
    from ...services import notifications, workflow

    finding = _org_row(ctx, Finding, _p(ctx, params, "finding_id"))
    ticket = _org_row(ctx, Ticket, _p(ctx, params, "ticket_id"))
    targets = [str(t) for t in _as_list(_p(ctx, params, "to"))]
    # assignee / asset_owner / team:<slug> / address: the workflow engine's own resolver.
    wctx = workflow.WorkflowContext(ctx.organization_id, trigger=ctx.run.trigger_event,
                                    finding=finding, ticket=ticket, actor_label=ctx.actor_label)
    plain = [t for t in targets if not t.startswith("role:")]
    # The resolver defaults an empty list to the assignee; a role-only list must stay role-only.
    users, team_ids, addresses = (workflow._resolve_recipients(ctx.session, wctx, {"to": plain})
                                  if plain else ([], [], []))
    for t in targets:
        if t.startswith("role:"):
            users += users_with_role(ctx.session, ctx.organization_id, t.split(":", 1)[1])
    channels = tuple(c for c in _as_list(params.get("channels") or ["in_app", "email"])
                     if c in ("in_app", "email")) or ("in_app",)
    context = {
        "subject": str(_p(ctx, params, "subject") or f"Playbook {ctx.playbook.name}")[:250],
        "body": str(_p(ctx, params, "body") or "")[:8000],
        "playbook": ctx.playbook.name, "run_id": str(ctx.run.id),
        "link": f"/soar-runs?run={ctx.run.id}",
    }
    created = notifications.queue(ctx.session, ctx.organization_id, "soar.notify", context,
                                  users=users, addresses=addresses, channels=channels,
                                  finding_id=finding.id if finding else None,
                                  ticket_id=ticket.id if ticket else None)
    for team_id in team_ids:
        created += notifications.queue(ctx.session, ctx.organization_id, "soar.notify", context,
                                       team_id=team_id, channels=channels)
    if not created:
        return StepResult(output={"queued": 0, "warning": "no recipients resolved"})
    return StepResult(output={"queued": len(created), "recipients": len({n.recipient_user_id or
                                                                          n.recipient_address
                                                                          for n in created})})


def _validate_notify(params: dict) -> list[str]:
    errors = _need(params, "to", "subject")
    for c in _as_list(params.get("channels")):
        if c not in ("in_app", "email"):
            errors.append(f"channel {c!r} has no transport (in_app, email)")
    return errors + expr.check_template(params)


def _run_set_field(ctx: StepContext, params: dict) -> StepResult:
    from ...models import Asset, Finding, Team, Ticket

    target = params.get("target")
    if target not in SET_FIELD_TARGETS:
        raise Refused(f"set_field target {target!r} is not allowed")
    ident, value = _p(ctx, params, "id"), _p(ctx, params, "value")
    if target == "ticket.priority":
        row = _org_row(ctx, Ticket, ident)
        if row is None:
            raise StepError("no such ticket")
        if value not in PRIORITIES:
            raise StepError(f"priority must be one of {', '.join(PRIORITIES)}")
        before = row.priority
        if before != value:
            ctx.compensation("field_set", "ticket", row.id, field="priority", before=before, after=value)
            row.priority = value
        return StepResult(output={"target": target, "id": str(row.id), "before": before, "after": value})
    if target in ("ticket.labels", "asset.tags"):
        model, attr = (Ticket, "labels") if target == "ticket.labels" else (Asset, "tags")
        row = _org_row(ctx, model, ident)
        if row is None:
            raise StepError(f"no such {model.__tablename__[:-1]}")
        current = list(getattr(row, attr) or [])
        add = [str(v)[:60] for v in _as_list(value) if str(v) not in current][:20]
        if add:
            ctx.compensation("tags_added", model.__tablename__[:-1], row.id, field=attr,
                             before=current, after=add)
            setattr(row, attr, sorted(set(current) | set(add)))
        return StepResult(output={"target": target, "id": str(row.id), "added": add})
    if target == "finding.assigned_team":
        row = _org_row(ctx, Finding, ident)
        team = None
        if value:
            team = ctx.session.execute(select(Team).where(
                Team.organization_id == ctx.organization_id,
                or_(Team.slug == str(value), Team.id == _uuid(value)) if _uuid(value)
                else Team.slug == str(value))).scalars().first()
            if team is None:
                raise StepError(f"no team {value!r}")
        if row is None:
            raise StepError("no such finding")
        before = str(row.assigned_team_id) if row.assigned_team_id else None
        after = str(team.id) if team else None
        if before != after:
            ctx.compensation("field_set", "finding", row.id, field="assigned_team_id", before=before, after=after)
            row.assigned_team_id = team.id if team else None
            row.assignment_reason = "playbook set_field"
        return StepResult(output={"target": target, "id": str(row.id), "before": before, "after": after})
    raise Refused(f"set_field target {target!r} is not allowed")


def _validate_set_field(params: dict) -> list[str]:
    if params.get("target") not in SET_FIELD_TARGETS:
        return [f"target must be one of {', '.join(sorted(SET_FIELD_TARGETS))}"]
    return _need(params, "id", "value") + expr.check_template(params)


def _run_collect_evidence(ctx: StepContext, params: dict) -> StepResult:
    from .models import SoarEvidence

    snapshot = clip(_p(ctx, params, "data") or {}, 32000)
    digest = hashlib.sha256(json.dumps(snapshot, sort_keys=True, default=str).encode()).hexdigest()
    case_id = _p(ctx, params, "case_id")
    row = SoarEvidence(organization_id=ctx.organization_id, run_id=ctx.run.id,
                       step_id=ctx.step["id"], case_id=str(case_id) if case_id else None,
                       label=str(_p(ctx, params, "label") or "Playbook evidence")[:200],
                       snapshot=snapshot if isinstance(snapshot, dict) else {"value": snapshot},
                       digest=digest)
    ctx.session.add(row)
    ctx.session.flush()
    linked = False
    if case_id:
        link = _cases("link")
        if link is not None:
            link(ctx.session, ctx.organization_id, case_id, "playbook_run", str(ctx.run.id),
                 note=f"evidence {row.label} (sha256 {digest[:12]})")
            linked = True
    return StepResult(output={"evidence_id": str(row.id), "digest": digest, "linked_to_case": linked})


def _run_recommend(ctx: StepContext, params: dict) -> StepResult:
    rec = {"title": str(_p(ctx, params, "title") or "")[:300],
           "detail": str(_p(ctx, params, "detail") or "")[:4000],
           "suggested_action": str(_p(ctx, params, "suggested_action") or "")[:300] or None}
    ctx.data.setdefault("vars", {}).setdefault("recommendations", []).append(rec)
    return StepResult(output=rec)


# --------------------------------------------------------------------------
# the one step that may lead to an infrastructure change
# --------------------------------------------------------------------------
def _run_propose(ctx: StepContext, params: dict) -> StepResult:
    action = params.get("action")
    if action not in SENTINEL_ACTIONS:
        raise Refused(f"Sentinel action {action!r} is not one SOAR may propose")
    approved = (ctx.data.get("run") or {}).get("approved_by") or []
    if not approved:
        # Static validation already guarantees an approval dominates this
        # step; this is the run-time half of the same rule.
        raise Refused("propose_sentinel_action ran without an approval in this run")
    propose = owner("sentinel", "veyrs.features.sentinel.service", "propose_action")
    if propose is None:
        raise StepError("the Sentinel module is off: nothing was proposed")
    target = _p(ctx, params, "target")
    if target in (None, "", []):
        raise StepError("no target to propose an action for")
    result = propose(ctx.session, ctx.organization_id, action=action, target=target,
                     reason=str(_p(ctx, params, "reason") or "")[:2000],
                     evidence=clip(_p(ctx, params, "evidence") or {}, 8000),
                     requested_by_label=f"soar:{ctx.playbook.slug} (approved by {', '.join(approved)})",
                     source_kind="playbook_run", source_id=f"{ctx.run.id}:{ctx.step['id']}")
    return StepResult(output={"action": action, "target": target, **clip(result or {}, 4000)})


def _validate_propose(params: dict) -> list[str]:
    errors = _check_choice(params, "action", SENTINEL_ACTIONS, required=True)
    if params.get("action") and not _literal(params.get("action")):
        errors.append("'action' must be a literal (it decides the step's risk at publish)")
    return errors + _need(params, "target", "reason") + expr.check_template(params)


# --------------------------------------------------------------------------
# registry
# --------------------------------------------------------------------------
_TPL = "Values may use {{ expressions }}."

register(StepType("condition", "analytical", "none", "Condition",
                  "Evaluates an expression and follows the true or false edge.",
                  (_field("expression", "Expression", "expression", required=True),),
                  branches=("true", "false"), run=_run_condition,
                  validate=lambda p: _check_expr(p, "expression")))
register(StepType("branch", "analytical", "none", "Branch",
                  "Follows the edge of the first case whose expression is true, else the default.",
                  (_field("cases", "Cases", "cases", required=True), _field("default", "Default edge")),
                  branches=("*",), run=_run_branch, validate=_validate_branch))
register(StepType("loop", "analytical", "none", "Loop",
                  "Runs one nested step for each item of a list (at most 100), collecting results.",
                  (_field("items", "Items", "template", required=True),
                   _field("max_items", "Maximum items", "number", default=25),
                   _field("step", "Nested step", "step", required=True)),
                  run=_run_loop, validate=_validate_loop))
register(StepType("wait", "analytical", "none", "Wait",
                  "Pauses the run for a number of seconds or until a time (at most 30 days).",
                  (_field("seconds", "Seconds", "number"), _field("until", "Until", "template")),
                  run=_run_wait, validate=_validate_wait))
register(StepType("schedule", "analytical", "none", "Schedule",
                  "Resumes the run at a time, or at the next approved change window of the assets.",
                  (_field("at", "At", "template"), _field("change_window", "Next change window", "bool"),
                   _field("asset_ids", "Assets", "template")),
                  run=_run_schedule, validate=_validate_schedule))
register(StepType("set_variable", "analytical", "none", "Set variable",
                  "Stores a value in the run's variables (vars.<name>).",
                  (_field("name", "Name", required=True), _field("value", "Value", "template", required=True)),
                  run=_run_set_variable, validate=_validate_set_variable, loopable=True))
register(StepType("approval", "analytical", "none", "Approval",
                  "Stops until a person holding the approver role approves or rejects; times out "
                  "to the timeout edge (or rejected), optionally escalating first.",
                  (_field("approver_role", "Approver role", "role", required=True),
                   _field("timeout_minutes", "Timeout (minutes)", "number", required=True, default=60),
                   _field("escalate_to_role", "Escalate to role", "role"),
                   _field("escalation_minutes", "Escalation timeout (minutes)", "number"),
                   _field("prompt", "Question for the approver", "textarea"),
                   _field("summary", "Details shown", "template")),
                  branches=("approved", "rejected", "timeout"), run=_run_approval,
                  validate=_validate_approval, retry_safe=False))
register(StepType("enrich", "read-only", "none", "Enrich",
                  "Looks values up: indicators (TIP), assets, findings, CVEs, or offline network facts.",
                  (_field("kind", "Lookup", "select", required=True, options=list(ENRICH_KINDS)),
                   _field("values", "Values", "template", required=True, help=_TPL)),
                  run=_run_enrich, validate=_validate_enrich, loopable=True))
register(StepType("vql_query", "read-only", "none", "Event query (VQL)",
                  "Runs a VQL query over the security events (at most 500 rows).",
                  (_field("query", "VQL", "textarea", required=True), _field("earliest", "Earliest", default="-24h"),
                   _field("latest", "Latest"), _field("limit", "Row limit", "number", default=100)),
                  run=_run_vql, validate=_validate_vql))
register(StepType("call_integration", "read-only", "none", "Read from an integration",
                  "Calls a read-only (GET-type) operation of an existing ITSM connector.",
                  (_field("operation", "Operation", "select", required=True, options=sorted(READ_OPERATIONS)),
                   _field("connector", "Connector slug", required=True), _field("remote_id", "Remote id"),
                   _field("ticket_id", "VEYRS ticket id")),
                  run=_run_call_integration, validate=_validate_call_integration, loopable=True))
register(StepType("create_ticket", "authorized-automated", "internal", "Create ticket",
                  "Opens a ticket (the remediation dispatcher for a finding: internal or the ITSM "
                  "issue, deduplicated), optionally pushed to an ITSM connector.",
                  (_field("ticket_type", "Type", "select", options=list(TICKET_TYPES), default="incident"),
                   _field("title", "Title", "template"), _field("description", "Description", "textarea"),
                   _field("priority", "Priority", "select", options=list(PRIORITIES)),
                   _field("finding_id", "Finding"), _field("asset_id", "Asset"),
                   _field("due_in_hours", "Due in (hours)", "number"), _field("labels", "Labels", "template"),
                   _field("push_to", "Push to ITSM connector")),
                  run=_run_create_ticket, validate=_validate_create_ticket, loopable=True))
register(StepType("update_ticket", "authorized-automated", "internal", "Update ticket",
                  "Changes priority, moves the state (legal transitions only) or comments.",
                  (_field("ticket_id", "Ticket", required=True),
                   _field("priority", "Priority", "select", options=list(PRIORITIES)),
                   _field("state", "State"), _field("comment", "Comment", "textarea")),
                  run=_run_update_ticket, validate=_validate_update_ticket, loopable=True, retry_safe=False))
register(StepType("create_case", "authorized-automated", "internal", "Open case",
                  "Opens an investigation case (cases module) and links this run to it.",
                  (_field("title", "Title", "template", required=True),
                   _field("severity", "Severity", "select", options=["critical", "high", "medium", "low"]),
                   _field("entities", "Entities", "template"), _field("evidence", "Evidence", "template")),
                  run=_run_create_case, validate=lambda p: _need(p, "title") + expr.check_template(p)))
register(StepType("update_case", "authorized-automated", "internal", "Update case",
                  "Changes status, severity, title, assignee or summary of a case.",
                  (_field("case_id", "Case", required=True), _field("fields", "Fields", "template", required=True)),
                  run=_run_update_case, validate=lambda p: _need(p, "case_id", "fields") + expr.check_template(p)))
register(StepType("add_case_task", "authorized-automated", "internal", "Add case task",
                  "Adds a task to a case.",
                  (_field("case_id", "Case", required=True), _field("title", "Title", required=True),
                   _field("description", "Description", "textarea")),
                  run=_run_add_case_task, validate=lambda p: _need(p, "case_id", "title") + expr.check_template(p),
                  loopable=True))
register(StepType("link_case", "authorized-automated", "internal", "Link to case",
                  "Links an alert, finding, asset, ticket, indicator... to a case.",
                  (_field("case_id", "Case", required=True),
                   _field("kind", "Kind", "select", required=True, options=list(CASE_LINK_KINDS)),
                   _field("ref_id", "Reference", required=True), _field("note", "Note")),
                  run=_run_link_case,
                  validate=lambda p: (_need(p, "case_id", "kind", "ref_id")
                                      + _check_choice(p, "kind", CASE_LINK_KINDS) + expr.check_template(p)),
                  loopable=True))
register(StepType("notify", "authorized-automated", "internal", "Notify",
                  "Queues a notification through the existing channels (in-app, e-mail) to the "
                  "assignee, the asset owner, a team, a role or an address.",
                  (_field("to", "Recipients", "tags", required=True,
                          help="assignee, asset_owner, team:<slug>, role:<slug>, or an e-mail address"),
                   _field("subject", "Subject", "template", required=True), _field("body", "Message", "textarea"),
                   _field("channels", "Channels", "multiselect", options=["in_app", "email"]),
                   _field("finding_id", "Finding"), _field("ticket_id", "Ticket")),
                  run=_run_notify, validate=_validate_notify, loopable=True, retry_safe=False))
register(StepType("set_field", "authorized-automated", "internal", "Set field",
                  "Sets one allow-listed field (ticket priority, ticket labels, asset tags, finding "
                  "team). Recorded for compensation.",
                  (_field("target", "Field", "select", required=True, options=sorted(SET_FIELD_TARGETS)),
                   _field("id", "Record id", required=True), _field("value", "Value", "template", required=True)),
                  run=_run_set_field, validate=_validate_set_field, loopable=True))
register(StepType("collect_evidence", "authorized-automated", "internal", "Collect evidence",
                  "Snapshots data (hash-stamped) and attaches it to a case.",
                  (_field("label", "Label"), _field("data", "Data", "template", required=True),
                   _field("case_id", "Case")),
                  run=_run_collect_evidence, validate=lambda p: _need(p, "data") + expr.check_template(p)))
register(StepType("recommend", "recommendation", "internal", "Recommend",
                  "Records a recommendation in the run (advice only, nothing is changed).",
                  (_field("title", "Title", required=True), _field("detail", "Detail", "textarea"),
                   _field("suggested_action", "Suggested action")),
                  run=_run_recommend, validate=lambda p: _need(p, "title") + expr.check_template(p),
                  loopable=True))
register(StepType(SENTINEL_STEP, "requires-approval", SENTINEL_EFFECT, "Propose Sentinel action",
                  "Asks Sentinel to consider a response action (block_ip, block_country, "
                  "raise_protection, tune_signature). Sentinel's controls and approvers decide; "
                  "SOAR never touches the device. Must follow an approval.",
                  (_field("action", "Action", "select", required=True, options=list(SENTINEL_ACTIONS)),
                   _field("target", "Target", "template", required=True),
                   _field("reason", "Reason", "template", required=True),
                   _field("evidence", "Evidence", "template")),
                  run=_run_propose, validate=_validate_propose, retry_safe=False))


def catalogue() -> dict:
    return {"steps": [s.as_public() for s in REGISTRY.values()], "classes": list(CLASSES),
            "read_operations": READ_OPERATIONS, "sentinel_actions": list(SENTINEL_ACTIONS),
            "set_field_targets": sorted(SET_FIELD_TARGETS), "functions": sorted(expr.FUNCTIONS)}
