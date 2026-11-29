"""Rules: validation, immutable versions, the engineering lifecycle, testing.

Lifecycle (``status``) describes the working copy (``current_version``);
what the scheduler runs is ``deployed_version``, which only changes on
``deploy``. So a live rule can be tuned (``tuning`` -> ``review`` ->
``approved`` -> ``deploy``) while its previous approved version keeps running.

=================  =======================================================
action             transition / rule
=================  =======================================================
submit_test        draft -> testing
submit_review      testing | tuning -> review  (the current version passed a test)
approve            review -> approved  (four eyes: not the version's author,
                   not an API key)
reject             review -> draft  (a note is required)
deploy             approved -> deployed  (deployed_version = approved version)
monitor            deployed -> monitoring
tune               deployed | monitoring -> tuning
cancel_tuning      tuning -> monitoring  (the deployed version keeps running)
retire             any -> retired  (stops running)
revive             retired -> draft
=================  =======================================================

Editing the logic creates a new immutable version. Editing is allowed in
draft, testing and tuning; an edit in review or approved sends the rule back
to draft (what was reviewed is no longer what would be deployed).
"""
from __future__ import annotations

import datetime as dt
import difflib
import json
import re
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...db import set_tenant
from . import engine, sigma
from .models import (
    RULE_TYPES, SEVERITIES, DetectionRule, DetectionRuleEvent, DetectionRuleTest,
    DetectionRuleVersion,
)

UTC = dt.timezone.utc
LOGIC_FIELDS = ("name", "description", "rule_type", "severity", "risk_score", "rba_only",
                "technique_ids", "tactics", "tags", "logic_notes", "data_dependencies",
                "false_positive_notes", "references", "definition", "entity_mapping",
                "interval_seconds", "lookback_seconds", "lag_seconds", "dedupe_window_seconds",
                "title_template")
EDITABLE = ("draft", "testing", "tuning")
RESET_ON_EDIT = ("review", "approved")
LIVE = ("deployed", "monitoring", "tuning", "review", "approved")
ACTIONS: dict[str, tuple[tuple[str, ...], str]] = {
    "submit_test": (("draft",), "testing"),
    "submit_review": (("testing", "tuning"), "review"),
    "approve": (("review",), "approved"),
    "reject": (("review",), "draft"),
    "deploy": (("approved",), "deployed"),
    "monitor": (("deployed",), "monitoring"),
    "tune": (("deployed", "monitoring"), "tuning"),
    "cancel_tuning": (("tuning",), "monitoring"),
    "retire": (("draft", "testing", "review", "approved", "deployed", "monitoring", "tuning"),
               "retired"),
    "revive": (("retired",), "draft"),
}
_KEY = re.compile(r"^[a-z0-9][a-z0-9_.\-]{1,118}$")
_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")
THRESHOLD_FUNCS = ("count", "dc", "sum", "avg", "min", "max")
THRESHOLD_OPS = (">", ">=", "<", "<=", "=", "!=")
CONTEXT_TYPES = ("asset_kev_finding", "asset_open_finding")


class RuleError(ValueError):
    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


# --------------------------------------------------------------------------
# validation
# --------------------------------------------------------------------------
def _int(d: dict, key: str, default: int, lo: int, hi: int) -> int:
    v = d.get(key, default)
    if v is None:
        v = default
    if isinstance(v, bool) or not isinstance(v, (int, float)) or int(v) != v:
        raise RuleError(f"{key} must be an integer")
    v = int(v)
    if not lo <= v <= hi:
        raise RuleError(f"{key} must be between {lo} and {hi}")
    return v


def _field(name: Any, what: str) -> str:
    if not isinstance(name, str) or not engine.field_ok(name.strip()):
        raise RuleError(f"{what}: {name!r} is not a valid field name")
    return name.strip()


def _query(q: Any, what: str = "query") -> str:
    from ..events import vql

    if not isinstance(q, str) or not q.strip():
        raise RuleError(f"{what} is required")
    if len(q) > 20000:
        raise RuleError(f"{what} is longer than 20000 characters")
    try:
        parsed = vql.parse(q)
    except vql.VQLError as exc:
        raise RuleError(f"{what}: {exc.message} (at {exc.position})") from None
    if parsed.earliest or parsed.latest:
        raise RuleError(f"{what}: earliest/latest are set by the rule's window, not in the query")
    return q.strip()


def _threshold(t: Any) -> dict | None:
    if t in (None, {}, ""):
        return None
    if not isinstance(t, dict):
        raise RuleError("threshold must be {func, field, op, value}")
    func_ = t.get("func") or "count"
    if func_ not in THRESHOLD_FUNCS:
        raise RuleError(f"threshold func must be one of {', '.join(THRESHOLD_FUNCS)}")
    field = t.get("field") or None
    if field is not None:
        field = _field(field, "threshold field")
    if func_ != "count" and field is None:
        raise RuleError(f"threshold {func_}() needs a field")
    op = t.get("op") or ">="
    if op not in THRESHOLD_OPS:
        raise RuleError(f"threshold op must be one of {' '.join(THRESHOLD_OPS)}")
    value = t.get("value", 1)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RuleError("threshold value must be a number")
    return {"func": func_, "field": field, "op": op, "value": value}


def _entity_mapping(m: Any) -> list[dict]:
    if m in (None, ""):
        return []
    if not isinstance(m, list) or len(m) > 10:
        raise RuleError("entity_mapping is a list of at most 10 {type, field}")
    out = []
    for e in m:
        if not isinstance(e, dict) or e.get("type") not in engine.ENTITY_TYPES:
            raise RuleError(f"entity type must be one of {', '.join(engine.ENTITY_TYPES)}")
        out.append({"type": e["type"], "field": _field(e.get("field"), "entity field")})
    return out


def _context(c: Any) -> list[dict]:
    if not c:
        return []
    if not isinstance(c, list) or len(c) > 5:
        raise RuleError("context_conditions is a list of at most 5 conditions")
    out = []
    for x in c:
        if not isinstance(x, dict) or x.get("type") not in CONTEXT_TYPES:
            raise RuleError(f"context condition type must be one of {', '.join(CONTEXT_TYPES)}")
        item = {"type": x["type"]}
        if x["type"] == "asset_open_finding":
            sev = x.get("min_severity") or "high"
            if sev not in ("low", "medium", "high", "critical"):
                raise RuleError("min_severity must be low, medium, high or critical")
            item["min_severity"] = sev
        out.append(item)
    return out


def validate_definition(rule_type: str, d: Any) -> tuple[dict, sigma.SigmaRule | None]:
    if rule_type not in RULE_TYPES:
        raise RuleError(f"rule_type must be one of {', '.join(RULE_TYPES)}")
    if not isinstance(d, dict):
        raise RuleError("definition must be an object")
    common = {"include_maintenance": bool(d.get("include_maintenance", False)),
              "context_conditions": _context(d.get("context_conditions"))}
    if rule_type == "vql":
        q = _query(d.get("query"))
        threshold = _threshold(d.get("threshold"))
        group_by = [_field(f, "group_by") for f in (d.get("group_by") or [])][:8]
        return {**common, "query": q, "threshold": threshold, "group_by": group_by}, None
    if rule_type == "sigma":
        text = d.get("yaml")
        if not isinstance(text, str) or not text.strip():
            raise RuleError("definition.yaml (the Sigma rule) is required")
        try:
            rule = sigma.compile_one(text)
        except sigma.SigmaError as exc:
            raise RuleError(f"Sigma: {exc}") from None
        return {**common, "yaml": text, "compiled": rule.compiled()}, rule
    if rule_type == "statistical":
        metric = d.get("metric") or "count"
        if metric not in ("count", "dc", "sum"):
            raise RuleError("metric must be count, dc or sum")
        mfield = d.get("metric_field") or None
        if metric != "count":
            mfield = _field(mfield, "metric_field")
        k = d.get("k", 3.0)
        if isinstance(k, bool) or not isinstance(k, (int, float)) or not 1 <= float(k) <= 20:
            raise RuleError("k (deviations) must be between 1 and 20")
        mv = d.get("min_value", 10)
        if isinstance(mv, bool) or not isinstance(mv, (int, float)) or mv < 0:
            raise RuleError("min_value must be a number >= 0")
        return {**common, "query": _query(d.get("query")), "entity_field": _field(d.get("entity_field"), "entity_field"),
                "metric": metric, "metric_field": mfield, "k": float(k), "min_value": float(mv),
                "bucket_seconds": _int(d, "bucket_seconds", 3600, 300, 86400),
                "baseline_buckets": _int(d, "baseline_buckets", 168, 6, 720),
                "min_history_buckets": _int(d, "min_history_buckets", 24, 1, 720)}, None
    if rule_type == "sequence":
        steps = d.get("steps")
        if not isinstance(steps, list) or not 2 <= len(steps) <= 6:
            raise RuleError("a sequence has 2 to 6 steps")
        by = [_field(f, "by") for f in (d.get("by") or [])][:3]
        if not by:
            raise RuleError("a sequence needs the entity field(s) it follows (by)")
        clean = []
        for i, s in enumerate(steps, start=1):
            if not isinstance(s, dict):
                raise RuleError(f"step {i} must be an object")
            item = {"name": str(s.get("name") or f"step {i}")[:120],
                    "query": _query(s.get("query"), f"step {i} query"),
                    "min_count": _int(s, "min_count", 1, 1, 1000)}
            if s.get("by"):
                item["by"] = [_field(f, f"step {i} by") for f in s["by"]][:3]
                if len(item["by"]) != len(by):
                    raise RuleError(f"step {i}: by must name as many fields as the sequence's by")
            clean.append(item)
        return {**common, "steps": clean, "by": by,
                "window_seconds": _int(d, "window_seconds", 3600, 60, 7 * 86400)}, None
    # correlation
    keys = d.get("rule_keys") or []
    if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
        raise RuleError("rule_keys must be a list of rule keys")
    types = d.get("entity_types") or []
    if not isinstance(types, list) or any(t not in engine.ENTITY_TYPES for t in types):
        raise RuleError(f"entity_types must be among {', '.join(engine.ENTITY_TYPES)}")
    return {**common, "min_distinct_rules": _int(d, "min_distinct_rules", 2, 2, 20),
            "window_seconds": _int(d, "window_seconds", 3600, 60, 7 * 86400),
            "rule_keys": [k[:120] for k in keys][:50], "entity_types": types}, None


def validate(data: dict, *, existing: DetectionRule | None = None) -> dict:
    """The clean logic fields of a create/update payload (merged onto ``existing``)."""
    base = snapshot_of(existing) if existing is not None else {}
    merged = {**base, **{k: v for k, v in data.items() if k in LOGIC_FIELDS}}
    rule_type = merged.get("rule_type")
    definition, srule = validate_definition(rule_type, merged.get("definition") or {})
    merged["definition"] = definition
    if srule is not None:
        # Sigma metadata fills what the author left empty.
        merged["name"] = merged.get("name") or srule.title
        merged["description"] = merged.get("description") or srule.description
        if "severity" not in data and existing is None:
            merged["severity"] = srule.severity
        merged["technique_ids"] = merged.get("technique_ids") or srule.technique_ids
        merged["tactics"] = merged.get("tactics") or srule.tactics
        merged["false_positive_notes"] = merged.get("false_positive_notes") or "\n".join(srule.falsepositives)
        merged["references"] = merged.get("references") or srule.references
        if not merged.get("data_dependencies"):
            merged["data_dependencies"] = [srule.search]
        if srule.window_seconds and "lookback_seconds" not in data:
            merged["lookback_seconds"] = srule.window_seconds
    name = str(merged.get("name") or "").strip()
    if not name:
        raise RuleError("name is required")
    merged["name"] = name[:300]
    merged["description"] = str(merged.get("description") or "")[:20000]
    sev = merged.get("severity") or "medium"
    if sev not in SEVERITIES:
        raise RuleError(f"severity must be one of {', '.join(SEVERITIES)}")
    merged["severity"] = sev
    rs = merged.get("risk_score", None)
    if rs is None:
        rs = {"informational": 5, "low": 20, "medium": 40, "high": 70, "critical": 90}[sev]
    if isinstance(rs, bool) or not isinstance(rs, (int, float)) or not 1 <= rs <= 1000:
        raise RuleError("risk_score must be between 1 and 1000")
    merged["risk_score"] = float(rs)
    merged["rba_only"] = bool(merged.get("rba_only", False))
    techs = merged.get("technique_ids") or []
    if not isinstance(techs, list) or any(not _TECH.match(str(t).upper()) for t in techs):
        raise RuleError("technique_ids must be ATT&CK ids such as T1110 or T1110.001")
    merged["technique_ids"] = sorted({str(t).upper() for t in techs})[:32]
    for key, limit in (("tactics", 14), ("tags", 30), ("references", 50), ("data_dependencies", 30)):
        v = merged.get(key) or []
        if not isinstance(v, list):
            raise RuleError(f"{key} must be a list")
        merged[key] = [str(x)[:500] for x in v][:limit]
    for key in ("logic_notes", "false_positive_notes"):
        merged[key] = str(merged.get(key) or "")[:20000]
    merged["entity_mapping"] = _entity_mapping(merged.get("entity_mapping"))
    merged["interval_seconds"] = _int(merged, "interval_seconds", 300, 60, 86400)
    merged["lookback_seconds"] = _int(merged, "lookback_seconds", merged["interval_seconds"], 60,
                                      7 * 86400)
    merged["lag_seconds"] = _int(merged, "lag_seconds", 60, 0, 3600)
    merged["dedupe_window_seconds"] = _int(merged, "dedupe_window_seconds", 3600, 0, 7 * 86400)
    tt = merged.get("title_template")
    merged["title_template"] = str(tt)[:300] if tt else None
    return {k: merged.get(k) for k in LOGIC_FIELDS}


def dry_compile(session: Session, org_id: uuid.UUID, snap: dict) -> dict:
    """Compile and execute the rule against an empty sample table: every VQL
    the rule would run is checked by the real compiler (fields, functions,
    pipeline order) without touching the event store. Returns facts about the
    query (its result kind) that are stored with the definition."""
    from .config import get_settings

    nested = session.begin_nested()
    try:
        src = engine.SampleSource(session, org_id, [])
        now = dt.datetime.now(UTC)
        settings = get_settings(session, org_id)
        if snap["rule_type"] == "vql":
            from ..events import vql

            search, pipes = engine.split_query(snap["definition"]["query"])
            try:
                res = src.run(engine._compose(search, pipes, []), now - dt.timedelta(hours=1), now, 1, now)
            except vql.VQLError as exc:
                raise RuleError(f"query: {exc.message}") from None
            if res.kind == "timechart":
                raise RuleError("a rule query cannot end in timechart")
            snap["definition"]["result_kind"] = res.kind
            if res.kind == "table" and snap["definition"].get("threshold"):
                raise RuleError("the query already aggregates (stats/top); remove the threshold "
                                "or the aggregation")
        if snap["rule_type"] != "correlation":
            try:
                engine.evaluate(session, org_id, snap, engine.Window(
                    "samples", now - dt.timedelta(seconds=snap["lookback_seconds"] * 2), now, now),
                    settings, source=src)
            except engine.EngineError as exc:
                raise RuleError(str(exc)) from None
        return snap
    finally:
        if nested.is_active:
            nested.rollback()


# --------------------------------------------------------------------------
# versions
# --------------------------------------------------------------------------
def snapshot_of(rule: DetectionRule) -> dict:
    return {k: getattr(rule, k) for k in LOGIC_FIELDS}


def _apply(rule: DetectionRule, snap: dict) -> None:
    for k in LOGIC_FIELDS:
        setattr(rule, k, snap[k])


def _new_version(session: Session, rule: DetectionRule, snap: dict, *, actor_id, actor_label,  # noqa: ANN001
                 note: str) -> DetectionRuleVersion:
    v = DetectionRuleVersion(organization_id=rule.organization_id, rule_id=rule.id,
                             version=rule.current_version, snapshot=json.loads(json.dumps(snap, default=str)),
                             change_note=note[:5000], created_by_id=actor_id,
                             created_by_label=actor_label)
    session.add(v)
    return v


def get_version(session: Session, rule: DetectionRule, version: int) -> DetectionRuleVersion | None:
    return session.execute(select(DetectionRuleVersion).where(
        DetectionRuleVersion.rule_id == rule.id, DetectionRuleVersion.version == version)
    ).scalar_one_or_none()


def deployed_snapshot(session: Session, rule: DetectionRule) -> dict | None:
    if rule.deployed_version is None:
        return None
    v = get_version(session, rule, rule.deployed_version)
    return v.snapshot if v else None


def event(session: Session, rule: DetectionRule, action: str, *, frm=None, to=None,  # noqa: ANN001
          version=None, note: str = "", actor_id=None, actor_label: str = "system") -> None:  # noqa: ANN001
    session.add(DetectionRuleEvent(organization_id=rule.organization_id, rule_id=rule.id,
                                   action=action, from_status=frm, to_status=to, version=version,
                                   note=note[:5000], actor_id=actor_id, actor_label=actor_label))


def unique_key(session: Session, org_id: uuid.UUID, base: str) -> str:
    slug = re.sub(r"[^a-z0-9_.\-]+", "-", base.lower()).strip("-.")[:100] or "rule"
    if len(slug) < 2:
        slug = f"rule-{slug}"
    key, n = slug, 1
    while session.execute(select(DetectionRule.id).where(
            DetectionRule.organization_id == org_id, DetectionRule.key == key)).first():
        n += 1
        key = f"{slug}-{n}"
    return key


def create(session: Session, org_id: uuid.UUID, data: dict, *, actor_id, actor_label: str,  # noqa: ANN001
           builtin: bool = False, key: str | None = None, source_meta: dict | None = None,
           compile_check: bool = True) -> DetectionRule:
    set_tenant(session, org_id)
    snap = validate(data)
    if compile_check:
        snap = dry_compile(session, org_id, snap)
    if key is not None:
        if not _KEY.match(key):
            raise RuleError("key: lower-case letters, digits, '.', '_' and '-' (2-119 characters)")
        if session.execute(select(DetectionRule.id).where(
                DetectionRule.organization_id == org_id, DetectionRule.key == key)).first():
            raise RuleError(f"a rule with key {key!r} exists", 409)
    else:
        key = unique_key(session, org_id, snap["name"])
    rule = DetectionRule(organization_id=org_id, key=key, status="draft", current_version=1,
                         author_id=actor_id, author_label=actor_label, builtin=builtin,
                         source_meta=source_meta or {})
    _apply(rule, snap)
    session.add(rule)
    session.flush()
    _new_version(session, rule, snap, actor_id=actor_id, actor_label=actor_label, note="created")
    event(session, rule, "created", to="draft", version=1, actor_id=actor_id, actor_label=actor_label)
    session.flush()
    return rule


def update(session: Session, rule: DetectionRule, data: dict, *, actor_id, actor_label: str,  # noqa: ANN001
           note: str = "") -> bool:
    """Apply logic changes (new version) and/or the key; True when a version was created."""
    if rule.status == "retired":
        raise RuleError("a retired rule cannot be edited; revive it first", 409)
    if rule.status in ("deployed", "monitoring"):
        raise RuleError("a live rule is edited in tuning: use the 'tune' action first", 409)
    snap = validate(data, existing=rule)
    snap = dry_compile(session, rule.organization_id, snap)
    current = json.loads(json.dumps(snapshot_of(rule), default=str))
    if json.dumps(snap, sort_keys=True, default=str) == json.dumps(current, sort_keys=True, default=str):
        return False
    previous = rule.status
    rule.current_version += 1
    _apply(rule, snap)
    _new_version(session, rule, snap, actor_id=actor_id, actor_label=actor_label, note=note or "edited")
    if previous in RESET_ON_EDIT:
        rule.status = "draft"
        rule.approved_version = None
        event(session, rule, "edited", frm=previous, to="draft", version=rule.current_version,
              note="edited after review; back to draft", actor_id=actor_id, actor_label=actor_label)
    else:
        event(session, rule, "edited", version=rule.current_version, note=note,
              actor_id=actor_id, actor_label=actor_label)
    session.flush()
    return True


def transition(session: Session, rule: DetectionRule, action: str, *, actor_id, actor_label: str,  # noqa: ANN001
               note: str = "", enable: bool = True, now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(UTC)
    if action not in ACTIONS:
        raise RuleError(f"action must be one of {', '.join(ACTIONS)}")
    allowed, target = ACTIONS[action]
    if rule.status not in allowed:
        raise RuleError(f"'{action}' is not possible while the rule is {rule.status}", 409)
    if action == "submit_review" and rule.tested_version != rule.current_version:
        raise RuleError("test the current version first (a test without error is required "
                        "before review)", 409)
    if action == "approve":
        if actor_id is None:
            raise RuleError("only a person can approve a rule (not an API key)", 403)
        version = get_version(session, rule, rule.current_version)
        if version is not None and version.created_by_id == actor_id:
            raise RuleError("four eyes: the author of a version cannot approve it", 403)
        rule.approved_by_id, rule.approved_by_label = actor_id, actor_label
        rule.approved_at, rule.approved_version = now, rule.current_version
    if action == "reject" and not note.strip():
        raise RuleError("a rejection needs a note explaining why", 422)
    if action == "deploy":
        if rule.approved_version != rule.current_version:
            raise RuleError("the approved version is not the current one; review again", 409)
        rule.deployed_version = rule.current_version
        rule.deployed_at = now
        rule.enabled = bool(enable)
        rule.watermark = now
        rule.next_run_at = now
        rule.auto_disabled_at = rule.auto_disabled_reason = None
        rule.consecutive_errors = rule.consecutive_timeouts = 0
    if action == "retire":
        rule.enabled = False
        rule.retired_at = now
    if action == "revive":
        rule.retired_at = None
        rule.deployed_version = None
        rule.approved_version = None
    previous = rule.status
    rule.status = target
    event(session, rule, action, frm=previous, to=target, version=rule.current_version, note=note,
          actor_id=actor_id, actor_label=actor_label)
    session.flush()
    return target


def set_enabled(session: Session, rule: DetectionRule, enabled: bool, *, actor_id,  # noqa: ANN001
                actor_label: str, now: dt.datetime | None = None) -> None:
    now = now or dt.datetime.now(UTC)
    if enabled:
        if rule.deployed_version is None or rule.status == "retired":
            raise RuleError("only a deployed rule can be enabled", 409)
        if not rule.enabled:
            rule.watermark = now
            rule.next_run_at = now
        rule.auto_disabled_at = rule.auto_disabled_reason = None
        rule.consecutive_errors = rule.consecutive_timeouts = 0
    rule.enabled = bool(enabled)
    event(session, rule, "enabled" if enabled else "disabled", version=rule.deployed_version,
          actor_id=actor_id, actor_label=actor_label)
    session.flush()


def diff(session: Session, rule: DetectionRule, a: int, b: int) -> dict:
    va, vb = get_version(session, rule, a), get_version(session, rule, b)
    if va is None or vb is None:
        raise RuleError("no such version", 404)
    ja = json.dumps(va.snapshot, indent=2, sort_keys=True, default=str).splitlines()
    jb = json.dumps(vb.snapshot, indent=2, sort_keys=True, default=str).splitlines()
    changed = sorted(k for k in set(va.snapshot) | set(vb.snapshot)
                     if va.snapshot.get(k) != vb.snapshot.get(k))
    lines = list(difflib.unified_diff(ja, jb, fromfile=f"v{a}", tofile=f"v{b}", lineterm=""))
    return {"from": a, "to": b, "changed_fields": changed, "diff": lines[:4000]}


# --------------------------------------------------------------------------
# testing
# --------------------------------------------------------------------------
def run_test(session: Session, org_id: uuid.UUID, snap: dict, *, mode: str,
             earliest: dt.datetime | None = None, latest: dt.datetime | None = None,
             samples: list | None = None, kind: str = "auto", rule: DetectionRule | None = None,
             version: int | None = None, actor_label: str = "system",
             now: dt.datetime | None = None) -> DetectionRuleTest:
    """Dry run: hit counts and sample events. Nothing is persisted but the test record."""
    from .config import get_settings

    now = now or dt.datetime.now(UTC)
    settings = get_settings(session, org_id)
    out: dict[str, Any] = {}
    ok, error = True, None
    hits: list = []
    res = None
    rec = DetectionRuleTest(organization_id=org_id, rule_id=rule.id if rule else None,
                            version=version, mode=mode, created_by_label=actor_label)
    nested = session.begin_nested()
    try:
        if mode == "samples":
            if snap["rule_type"] == "correlation":
                hits_in = []
                for h in samples or []:
                    if isinstance(h, dict):
                        hits_in.append({"rule_id": "", "rule_key": str(h.get("rule_key") or ""),
                                        "entities": h.get("entities") or [], "created_at": now,
                                        "last_ts": h.get("ts") or now.isoformat(), "id": ""})
                win = engine.Window("samples", now - dt.timedelta(days=7), now, now)
                res = engine.evaluate(session, org_id, snap, win, settings, sample_hits=hits_in)
                rec.sample_count = len(hits_in)
            else:
                src = engine.SampleSource(session, org_id, list(samples or []), kind=kind,
                                          received_at=now)
                rec.sample_count = len(src.rows)
                out["parse_errors"] = src.parse_errors
                if src.last_error:
                    out["last_parse_error"] = src.last_error
                span = src.span()
                if span is None:
                    raise engine.EngineError("no sample event to test")
                lookback = dt.timedelta(seconds=int(snap.get("lookback_seconds") or 300))
                if snap["rule_type"] == "statistical":
                    lookback = dt.timedelta(seconds=int(snap["definition"].get("bucket_seconds") or 3600)
                                            * (int(snap["definition"].get("baseline_buckets") or 168) + 2))
                win = engine.Window("samples", span[0] - lookback, span[1] + dt.timedelta(seconds=1), now)
                res = engine.evaluate(session, org_id, snap, win, settings, source=src)
                for h in res.hits[:20]:
                    h.context["sample_events"] = engine.sample_events(src, h, 3)
        else:
            if earliest is None or latest is None or earliest >= latest:
                raise engine.EngineError("a historical test needs earliest < latest")
            if (latest - earliest).total_seconds() > 31 * 86400:
                raise engine.EngineError("a historical test covers at most 31 days")
            rec.earliest, rec.latest = earliest, latest
            src = engine.LiveSource(session, org_id)
            res = engine.evaluate(session, org_id, snap, engine.Window("historical", earliest, latest, now),
                                  settings, source=src, rule_id=rule.id if rule else None)
            for h in res.hits[:20]:
                h.context["sample_events"] = engine.sample_events(src, h, 3)
        hits = [h.as_dict() for h in res.hits]
    except engine.EngineError as exc:
        ok, error = False, str(exc)
    finally:
        if nested.is_active:
            nested.rollback()
    set_tenant(session, org_id)
    rec.ok, rec.error = ok, error
    if res is not None:
        rec.hit_count = len(res.hits)
        rec.rows_scanned = res.rows_scanned
        rec.runtime_ms = res.runtime_ms
        out.update({"hits": hits[:50], "queries": res.queries, "warnings": res.warnings,
                    "truncated": res.truncated})
    rec.result = json.loads(json.dumps(out, default=str))
    session.add(rec)
    if rule is not None and ok and version == rule.current_version:
        rule.tested_version = version
    session.flush()
    return rec


def serialize(rule: DetectionRule, *, full: bool = False) -> dict:
    out = {
        "id": str(rule.id), "key": rule.key, "name": rule.name, "rule_type": rule.rule_type,
        "status": rule.status, "severity": rule.severity, "risk_score": rule.risk_score,
        "rba_only": rule.rba_only, "enabled": rule.enabled, "builtin": rule.builtin,
        "technique_ids": rule.technique_ids, "tactics": rule.tactics, "tags": rule.tags,
        "current_version": rule.current_version, "deployed_version": rule.deployed_version,
        "tested_version": rule.tested_version, "approved_version": rule.approved_version,
        "author_label": rule.author_label, "approved_by_label": rule.approved_by_label,
        "interval_seconds": rule.interval_seconds, "last_run_at": _iso(rule.last_run_at),
        "last_status": rule.last_status, "hits_total": rule.hits_total,
        "alerts_total": rule.alerts_total, "runs_total": rule.runs_total,
        "errors_total": rule.errors_total, "avg_runtime_ms": round(rule.avg_runtime_ms or 0, 1),
        "auto_disabled_at": _iso(rule.auto_disabled_at),
        "auto_disabled_reason": rule.auto_disabled_reason,
        "updated_at": _iso(rule.updated_at),
    }
    if full:
        out.update({k: getattr(rule, k) for k in LOGIC_FIELDS})
        out.update({"source_meta": rule.source_meta, "watermark": _iso(rule.watermark),
                    "next_run_at": _iso(rule.next_run_at), "last_error": rule.last_error,
                    "last_runtime_ms": rule.last_runtime_ms, "last_rows_scanned": rule.last_rows_scanned,
                    "consecutive_timeouts": rule.consecutive_timeouts,
                    "consecutive_errors": rule.consecutive_errors,
                    "approved_at": _iso(rule.approved_at), "deployed_at": _iso(rule.deployed_at),
                    "retired_at": _iso(rule.retired_at), "created_at": _iso(rule.created_at),
                    "author_id": str(rule.author_id) if rule.author_id else None,
                    "actions": [a for a, (frm, _t) in ACTIONS.items() if rule.status in frm]})
    return out


def _iso(t: Any) -> str | None:
    return t.isoformat() if t else None


def count_by_status(session: Session, org_id: uuid.UUID) -> dict:
    rows = session.execute(select(DetectionRule.status, func.count()).where(
        DetectionRule.organization_id == org_id).group_by(DetectionRule.status)).all()
    return {s: n for s, n in rows}
