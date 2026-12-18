"""Playbook definitions: shape, DAG validation, class enforcement, digest, diff.

A definition is JSON:

    {"schema": 1, "start": "enrich",
     "triggers": [{"event": "alert.created", "when": "trigger.payload.severity == 'high'"},
                  {"event": "schedule", "cron": "*/15 * * * *", "timezone": "UTC"},
                  {"event": "webhook", "webhook": "mail-gateway"}],
     "inputs":  [{"name": "sender", "type": "string", "from": "trigger.payload.sender", "required": true}],
     "outputs": {"case": "{{ steps.case.case_id }}"},
     "settings": {"compensate_on_failure": true, "max_concurrent": 3, "timeout_minutes": 1440},
     "steps": [{"id": "enrich", "type": "enrich", "name": "Look up the IOCs",
                "params": {...}, "next": "case", "on_error": "stop",
                "retry": {"max_attempts": 3, "backoff_seconds": 30, "factor": 2},
                "branches": {"true": "a", "false": "b"}, "class": "read-only",
                "position": {"x": 40, "y": 80}}]}

The graph is a DAG (no edge leads back), executed one step at a time from
`start`: `next`, a named branch, or `on_error` (a step id, "stop" or
"continue") chooses the following step. Loops are bounded and live INSIDE a
`loop` step (one nested step per item), never as a back edge.

`validate()` is run at publish AND by the engine before each run (a version
row edited behind the API's back is refused, not executed).
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from typing import Any

from . import cron, expr
from .steps import (CLASS_RANK, FORBIDDEN_TYPES, REGISTRY, SENTINEL_EFFECT, SENTINEL_STEP)

SCHEMA = 1
MAX_STEPS = 100
TRIGGER_EVENTS = ("alert.created", "case.created", "case.updated", "sentinel.incident",
                  "sentinel.action_ineffective", "finding.kev", "schedule", "manual", "webhook")
INPUT_TYPES = ("string", "number", "boolean", "list", "object")
_ID = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,78}[a-z0-9]$|^[a-z0-9]$")
_EDGE_KEYS = ("next", "branches", "on_error")


@dataclasses.dataclass
class Report:
    errors: list[dict] = dataclasses.field(default_factory=list)
    warnings: list[dict] = dataclasses.field(default_factory=list)
    step_classes: dict[str, str] = dataclasses.field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.errors

    def error(self, message: str, step: str | None = None, field: str | None = None) -> None:
        self.errors.append({"step": step, "field": field, "message": message})

    def warn(self, message: str, step: str | None = None) -> None:
        self.warnings.append({"step": step, "field": None, "message": message})

    def as_dict(self) -> dict:
        return {"ok": self.ok, "errors": self.errors, "warnings": self.warnings,
                "step_classes": self.step_classes}


def canonical(definition: dict) -> str:
    return json.dumps(definition, sort_keys=True, separators=(",", ":"), default=str)


def digest(definition: dict) -> str:
    return hashlib.sha256(canonical(definition).encode()).hexdigest()


def empty_definition() -> dict:
    return {"schema": SCHEMA, "start": None, "triggers": [{"event": "manual"}], "inputs": [],
            "outputs": {}, "settings": {"compensate_on_failure": False}, "steps": []}


def effective_class(step: dict) -> str | None:
    kind = REGISTRY.get(step.get("type"))
    if kind is None:
        return None
    declared = step.get("class")
    if declared in CLASS_RANK and CLASS_RANK[declared] > CLASS_RANK[kind.step_class]:
        return declared
    return kind.step_class


def edges(step: dict) -> list[tuple[str, str]]:
    """(label, target) for every outgoing edge of a step."""
    out: list[tuple[str, str]] = []
    if isinstance(step.get("next"), str) and step["next"]:
        out.append(("next", step["next"]))
    for name, target in (step.get("branches") or {}).items():
        if isinstance(target, str) and target:
            out.append((f"branch:{name}", target))
    on_error = step.get("on_error")
    if isinstance(on_error, str) and on_error not in ("stop", "continue", ""):
        out.append(("on_error", on_error))
    return out


def _needs_gate(step: dict, approval_for_automated: bool) -> bool:
    cls = effective_class(step)
    if cls == "requires-approval":
        return True
    if approval_for_automated and cls == "authorized-automated":
        return True
    if step.get("type") == "loop":
        nested = (step.get("params") or {}).get("step") or {}
        ncls = effective_class(nested) if isinstance(nested, dict) else None
        return ncls == "requires-approval" or (approval_for_automated and ncls == "authorized-automated")
    return False


def _reachable(by_id: dict[str, dict], start: str, *, skip_approved: bool) -> set[str]:
    seen: set[str] = set()
    stack = [start]
    while stack:
        sid = stack.pop()
        if sid in seen or sid not in by_id:
            continue
        seen.add(sid)
        step = by_id[sid]
        for label, target in edges(step):
            if skip_approved and step.get("type") == "approval" and label == "branch:approved":
                continue
            stack.append(target)
    return seen


def _cycle(by_id: dict[str, dict]) -> list[str] | None:
    WHITE, GREY, BLACK = 0, 1, 2
    colour = {sid: WHITE for sid in by_id}
    path: list[str] = []

    def visit(sid: str) -> list[str] | None:
        colour[sid] = GREY
        path.append(sid)
        for _, target in edges(by_id[sid]):
            if target not in by_id:
                continue
            if colour[target] == GREY:
                return path[path.index(target):] + [target]
            if colour[target] == WHITE:
                found = visit(target)
                if found:
                    return found
        path.pop()
        colour[sid] = BLACK
        return None

    for sid in by_id:
        if colour[sid] == WHITE:
            found = visit(sid)
            if found:
                return found
    return None


def _validate_step(report: Report, step: dict, ids: set[str]) -> None:
    sid = step.get("id")
    stype = step.get("type")
    if stype in FORBIDDEN_TYPES:
        report.error(f"step type {stype!r} refused: {FORBIDDEN_TYPES[stype]}", sid, "type")
        return
    kind = REGISTRY.get(stype)
    if kind is None:
        report.error(f"unknown step type {stype!r}; playbooks can only use the built-in steps "
                     "(no arbitrary HTTP, shell or code)", sid, "type")
        return
    if kind.effect == "infrastructure":
        report.error(f"step type {stype!r} would change infrastructure directly; only "
                     f"{SENTINEL_STEP} may lead to an infrastructure change", sid, "type")
    if kind.effect == SENTINEL_EFFECT and stype != SENTINEL_STEP:
        report.error(f"only {SENTINEL_STEP} may carry the Sentinel effect", sid, "type")
    declared = step.get("class")
    if declared is not None:
        if declared not in CLASS_RANK:
            report.error(f"unknown class {declared!r}", sid, "class")
        elif CLASS_RANK[declared] < CLASS_RANK[kind.step_class]:
            report.error(f"declared class {declared!r} is weaker than what a {stype} step does "
                         f"({kind.step_class})", sid, "class")
    report.step_classes[sid] = effective_class(step) or kind.step_class
    params = step.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        report.error("params must be an object", sid, "params")
        return
    if len(json.dumps(params, default=str)) > 32000:
        report.error("params are larger than 32 kB", sid, "params")
    for message in (kind.validate(params) if kind.validate else []):
        report.error(message, sid, "params")
    # edges
    nxt = step.get("next")
    if nxt not in (None, "") and (not isinstance(nxt, str) or nxt not in ids):
        report.error(f"next step {nxt!r} does not exist", sid, "next")
    if nxt == sid:
        report.error("a step cannot lead to itself", sid, "next")
    branches = step.get("branches") or {}
    if not isinstance(branches, dict):
        report.error("branches must be an object", sid, "branches")
        branches = {}
    allowed = set(kind.branches)
    if stype == "branch":
        allowed = {c.get("branch") for c in (params.get("cases") or []) if isinstance(c, dict)}
        allowed.add(params.get("default") or "default")
    for name, target in branches.items():
        if name not in allowed:
            report.error(f"edge {name!r} is not an outcome of a {stype} step "
                         f"({', '.join(sorted(a for a in allowed if a)) or 'none'})", sid, "branches")
        if target not in (None, "") and target not in ids:
            report.error(f"edge {name!r} leads to missing step {target!r}", sid, "branches")
    if kind.branches and nxt:
        report.warn("'next' is ignored on a step with named outcomes; use its edges", sid)
    on_error = step.get("on_error", "stop")
    if on_error not in ("stop", "continue", None, "") and on_error not in ids:
        report.error(f"on_error must be stop, continue or a step id (got {on_error!r})", sid, "on_error")
    retry = step.get("retry") or {}
    if not isinstance(retry, dict):
        report.error("retry must be an object", sid, "retry")
        retry = {}
    attempts = retry.get("max_attempts", 1)
    if isinstance(attempts, bool) or not isinstance(attempts, int) or not 1 <= attempts <= 5:
        report.error("retry.max_attempts must be 1..5", sid, "retry")
    elif attempts > 1 and not kind.retry_safe:
        report.error(f"a {stype} step is not safe to retry automatically", sid, "retry")
    backoff = retry.get("backoff_seconds", 30)
    if isinstance(backoff, bool) or not isinstance(backoff, (int, float)) or not 1 <= backoff <= 3600:
        report.error("retry.backoff_seconds must be 1..3600", sid, "retry")
    factor = retry.get("factor", 2)
    if isinstance(factor, bool) or not isinstance(factor, (int, float)) or not 1 <= factor <= 4:
        report.error("retry.factor must be 1..4", sid, "retry")
    if stype == "loop":
        nested = params.get("step") or {}
        if isinstance(nested, dict) and nested.get("type") in FORBIDDEN_TYPES:
            report.error(f"nested step type {nested['type']!r} refused: {FORBIDDEN_TYPES[nested['type']]}",
                         sid, "params")


def _validate_triggers(report: Report, triggers: Any) -> None:
    if not isinstance(triggers, list) or not triggers:
        report.error("a playbook needs at least one trigger", None, "triggers")
        return
    if len(triggers) > 10:
        report.error("at most 10 triggers", None, "triggers")
    for i, trig in enumerate(triggers):
        where = f"triggers[{i}]"
        if not isinstance(trig, dict):
            report.error("a trigger is an object", None, where)
            continue
        event = trig.get("event")
        if event not in TRIGGER_EVENTS:
            report.error(f"unknown trigger event {event!r}; known: {', '.join(TRIGGER_EVENTS)}", None, where)
        if trig.get("when"):
            try:
                expr.parse(trig["when"])
            except expr.ExprError as exc:
                report.error(f"trigger condition: {exc}", None, where)
        if event == "schedule":
            try:
                cron.validate(str(trig.get("cron") or ""), trig.get("timezone") or "UTC")
            except cron.CronError as exc:
                report.error(f"schedule: {exc}", None, where)
        if event == "webhook" and not _SLUG.match(str(trig.get("webhook") or "")):
            report.error("a webhook trigger names the webhook slug it listens to", None, where)


def _validate_io(report: Report, definition: dict) -> None:
    inputs = definition.get("inputs") or []
    if not isinstance(inputs, list) or len(inputs) > 30:
        report.error("inputs must be a list of at most 30", None, "inputs")
        inputs = []
    names = set()
    for i, item in enumerate(inputs):
        if not isinstance(item, dict) or not _ID.match(str(item.get("name") or "")):
            report.error("an input needs a lower-case name", None, f"inputs[{i}]")
            continue
        if item["name"] in names:
            report.error(f"input {item['name']!r} is declared twice", None, f"inputs[{i}]")
        names.add(item["name"])
        if (item.get("type") or "string") not in INPUT_TYPES:
            report.error(f"input type must be one of {', '.join(INPUT_TYPES)}", None, f"inputs[{i}]")
        if item.get("from"):
            try:
                expr.parse(item["from"])
            except expr.ExprError as exc:
                report.error(f"input {item['name']}: {exc}", None, f"inputs[{i}]")
    outputs = definition.get("outputs") or {}
    if not isinstance(outputs, dict) or len(outputs) > 30:
        report.error("outputs must be an object of at most 30", None, "outputs")
    else:
        for message in expr.check_template(outputs):
            report.error(f"output: {message}", None, "outputs")
    settings = definition.get("settings") or {}
    if not isinstance(settings, dict):
        report.error("settings must be an object", None, "settings")
        return
    mc = settings.get("max_concurrent", 5)
    if isinstance(mc, bool) or not isinstance(mc, int) or not 1 <= mc <= 50:
        report.error("settings.max_concurrent must be 1..50", None, "settings")
    tm = settings.get("timeout_minutes", 1440)
    if isinstance(tm, bool) or not isinstance(tm, int) or not 1 <= tm <= 60 * 24 * 45:
        report.error("settings.timeout_minutes must be 1..64800", None, "settings")


def validate(definition: Any, *, approval_for_automated: bool = False) -> Report:
    report = Report()
    if not isinstance(definition, dict):
        report.error("a definition is a JSON object")
        return report
    if definition.get("schema", SCHEMA) != SCHEMA:
        report.error(f"unsupported definition schema {definition.get('schema')!r}")
    steps = definition.get("steps")
    if not isinstance(steps, list) or not steps:
        report.error("a playbook needs at least one step", None, "steps")
        steps = []
    if len(steps) > MAX_STEPS:
        report.error(f"at most {MAX_STEPS} steps", None, "steps")
    by_id: dict[str, dict] = {}
    for i, step in enumerate(steps):
        if not isinstance(step, dict):
            report.error(f"steps[{i}] is not an object", None, "steps")
            continue
        sid = step.get("id")
        if not isinstance(sid, str) or not _ID.match(sid):
            report.error(f"steps[{i}]: an id is lower-case letters, digits and _ (max 40)", None, "steps")
            continue
        if sid in by_id:
            report.error(f"step id {sid!r} is used twice", sid, "id")
            continue
        by_id[sid] = step
    ids = set(by_id)
    for step in by_id.values():
        _validate_step(report, step, ids)
    _validate_triggers(report, definition.get("triggers"))
    _validate_io(report, definition)

    start = definition.get("start") or (steps[0].get("id") if steps and isinstance(steps[0], dict) else None)
    if by_id and start not in by_id:
        report.error(f"start step {start!r} does not exist", None, "start")
        return report
    if not by_id:
        return report
    loop = _cycle(by_id)
    if loop:
        report.error("the playbook loops back on itself (" + " -> ".join(loop) + "); use a loop "
                     "step for repetition", loop[0], "next")
        return report
    reachable = _reachable(by_id, start, skip_approved=False)
    for sid in ids - reachable:
        report.warn("this step can never run (nothing leads to it)", sid)
    ungated = _reachable(by_id, start, skip_approved=True)
    for sid, step in by_id.items():
        if sid in reachable and sid in ungated and _needs_gate(step, approval_for_automated):
            report.error(f"a {report.step_classes.get(sid, 'requires-approval')} step must only be "
                         "reachable through the 'approved' edge of an approval step", sid, "class")
    return report


def triggers_of(definition: dict) -> list[dict]:
    return [t for t in (definition.get("triggers") or []) if isinstance(t, dict)]


def diff(old: dict | None, new: dict | None) -> dict:
    """What changed between two definitions, by step id."""
    old, new = old or {}, new or {}
    a = {s.get("id"): s for s in old.get("steps") or [] if isinstance(s, dict)}
    b = {s.get("id"): s for s in new.get("steps") or [] if isinstance(s, dict)}
    changed = {}
    for sid in sorted(set(a) & set(b)):
        keys = sorted(k for k in set(a[sid]) | set(b[sid])
                      if k != "position" and a[sid].get(k) != b[sid].get(k))
        if keys:
            changed[sid] = {k: {"from": a[sid].get(k), "to": b[sid].get(k)} for k in keys}
    moved = sorted(sid for sid in set(a) & set(b)
                   if a[sid].get("position") != b[sid].get("position") and sid not in changed)
    return {
        "added": sorted(set(b) - set(a)), "removed": sorted(set(a) - set(b)), "changed": changed,
        "moved": moved,
        **{f"{k}_changed": old.get(k) != new.get(k) for k in ("start", "triggers", "inputs", "outputs",
                                                              "settings")},
    }
