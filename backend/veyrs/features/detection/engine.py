"""Rule evaluation: one rule snapshot, one time window, one event source.

The engine is read-only. It turns a rule into VQL (run by the events module
for the tenant, so tenant isolation and query limits are the events
module's), and returns :class:`Hit` objects; ``runner`` persists them,
applies exceptions and suppressions, adds risk and raises alerts.

Windows (``Window.mode``):

* ``scheduled`` -- ``start`` is the rule's watermark, ``end`` = now - lag.
  Event-level rules read the events INGESTED in ``[start, end)`` (so every
  event is evaluated exactly once even when it arrives late); aggregating
  rules count the events of ``[end - window, end]`` by event time and report
  only groups that received an event ingested since the watermark.
* ``historical`` / ``samples`` -- a test: the whole ``[start, end]`` range by
  event time, aggregations in tumbling windows of the rule's lookback.

Sources: :class:`LiveSource` reads the event store; :class:`SampleSource`
reads pasted sample events from a temporary table in the same session, so a
test against samples runs the very same SQL as production.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import json
import math
import re
import statistics
import time
import uuid
from typing import Any

from sqlalchemy import Column, MetaData, Table, text
from sqlalchemy.orm import Session

from ..events import vql
from ..events.fields import BY_NAME
from ..events.models import security_events
from ..events.store import get_store, jsonable
from ..events.vql.lexer import tokenize
from . import logic

UTC = dt.timezone.utc
FUTURE_SKEW = dt.timedelta(days=1)
#: Entity fields recognised without an explicit mapping.
DEFAULT_ENTITY_FIELDS = {"user.name": "user", "host.name": "host", "source.ip": "ip",
                         "destination.ip": "ip", "asset.id": "asset", "user.target.name": "user",
                         "host.ip": "ip", "url.domain": "application", "service.name": "service"}
ENTITY_TYPES = ("user", "host", "ip", "asset", "application", "service", "indicator",
                "domain", "url", "hash", "process", "email")
RBA_ENTITY_TYPES = ("user", "host", "ip", "asset", "application", "service", "indicator")
_OPS = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b,
        "<=": lambda a, b: a <= b, "=": lambda a, b: a == b, "!=": lambda a, b: a != b}


class EngineError(ValueError):
    """A rule that cannot be evaluated (bad definition, query error)."""

    def __init__(self, message: str, kind: str = "rule_error") -> None:
        super().__init__(message)
        self.kind = kind


@dataclasses.dataclass
class Window:
    mode: str                       # scheduled | historical | samples
    start: dt.datetime
    end: dt.datetime
    now: dt.datetime


@dataclasses.dataclass
class Hit:
    group_values: dict
    entities: list
    value: float
    event_count: int
    first_ts: dt.datetime | None
    last_ts: dt.datetime | None
    events: list
    context: dict = dataclasses.field(default_factory=dict)
    new: bool = True

    @property
    def group_key(self) -> str:
        canon = json.dumps({k: (str(v).lower() if v is not None else None)
                            for k, v in sorted(self.group_values.items())}, sort_keys=True)
        return hashlib.sha256(canon.encode()).hexdigest()[:32]

    def as_dict(self) -> dict:
        return {"group_values": self.group_values, "entities": self.entities, "value": self.value,
                "event_count": self.event_count, "first_ts": _iso(self.first_ts),
                "last_ts": _iso(self.last_ts), "events": self.events[:20], "context": self.context,
                "group_key": self.group_key}


@dataclasses.dataclass
class Result:
    hits: list
    rows_scanned: int = 0
    truncated: bool = False
    runtime_ms: float = 0.0
    queries: list = dataclasses.field(default_factory=list)
    warnings: list = dataclasses.field(default_factory=list)
    watermark: dt.datetime | None = None


def _iso(t: Any) -> str | None:
    if t is None:
        return None
    return t.isoformat() if isinstance(t, dt.datetime) else str(t)


def _ts(value: Any) -> dt.datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    try:
        t = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _q(t: dt.datetime) -> str:
    return '"' + t.astimezone(UTC).isoformat() + '"'


# --------------------------------------------------------------------------
# event sources
# --------------------------------------------------------------------------
class LiveSource:
    def __init__(self, session: Session, org_id: uuid.UUID, store=None) -> None:  # noqa: ANN001
        self.session, self.org_id = session, org_id
        self.store = store or get_store()

    def run(self, text_: str, earliest: dt.datetime, latest: dt.datetime, limit: int,
            now: dt.datetime) -> vql.Result:
        return vql.run(self.session, self.org_id, text_, earliest=earliest, latest=latest,
                       limit=limit, is_admin=True, store=self.store, now=now)

    def get(self, event_id: str, ts: Any = None) -> dict | None:
        try:
            eid = uuid.UUID(str(event_id))
        except ValueError:
            return None
        return self.store.get(self.session, self.org_id, eid, _ts(ts))


class _SampleStore:
    """An EventStore over a temporary table holding pasted sample events."""

    name = "postgres"
    TABLE = "veyrs_detection_samples"

    def execute(self, session, organization_id, sql, params, *, timeout_seconds, max_rows,  # noqa: ANN001
                param_types=None):
        marker = " FROM security_events WHERE "
        if marker not in sql:
            raise EngineError("unexpected query shape for a sample test")
        sql = sql.replace(marker, f" FROM pg_temp.{self.TABLE} WHERE ")
        session.execute(text("SELECT set_config('statement_timeout', :v, true)"),
                        {"v": f"{max(1, int(timeout_seconds * 1000))}"})
        result = session.execute(text(sql), params)
        return list(result.keys()), [list(r) for r in result.fetchmany(max_rows)]

    def get(self, session, organization_id, event_id, ts=None):  # noqa: ANN001
        row = session.execute(text(f"SELECT * FROM pg_temp.{self.TABLE} WHERE id = :id LIMIT 1"),
                              {"id": event_id}).mappings().first()
        return dict(row) if row else None


class SampleSource(LiveSource):
    """Pasted events, parsed and normalized exactly like ingestion would."""

    def __init__(self, session: Session, org_id: uuid.UUID, records: list, *, kind: str = "auto",
                 received_at: dt.datetime | None = None) -> None:
        super().__init__(session, org_id, _SampleStore())
        from ..events.pipeline import SourceConfig, build_rows

        received_at = received_at or dt.datetime.now(UTC)
        rows, result = build_rows(org_id, SourceConfig(kind=kind), records,
                                  received_at=received_at)
        self.rows = rows
        self.parse_errors = result.parse_errors
        self.last_error = result.last_error
        try:
            from ..events.enrich import enrich

            with session.begin_nested():
                enrich(session, org_id, rows, None)
        except Exception:  # noqa: BLE001 - enrichment is a bonus for a test
            pass
        session.execute(text(f"CREATE TEMP TABLE IF NOT EXISTS {_SampleStore.TABLE} "
                             "(LIKE security_events INCLUDING DEFAULTS)"))
        session.execute(text(f"TRUNCATE {_SampleStore.TABLE}"))
        table = Table(_SampleStore.TABLE, MetaData(),
                      *(Column(c.name, c.type) for c in security_events.columns),
                      schema="pg_temp")
        if rows:
            session.execute(table.insert(), [{c.name: r.get(c.name) for c in security_events.columns}
                                             for r in rows])

    def span(self) -> tuple[dt.datetime, dt.datetime] | None:
        if not self.rows:
            return None
        tss = [r["ts"] for r in self.rows]
        return min(tss), max(tss)

    def close(self) -> None:
        self.session.execute(text(f"DROP TABLE IF EXISTS pg_temp.{_SampleStore.TABLE}"))


# --------------------------------------------------------------------------
# plans
# --------------------------------------------------------------------------
@dataclasses.dataclass
class MatchPlan:
    search: str
    pipes: str
    post: Any                       # logic node re-checked in Python, or None
    threshold: dict | None
    group_by: list
    window_seconds: int
    aggregating: bool
    kind: str = "events"            # events | table (the query already aggregates)


def split_query(query: str) -> tuple[str, str]:
    """('search part', '| commands...') at the first top-level pipe."""
    q = (query or "").strip()
    tokens = tokenize(q)
    depth = 0
    cut = None
    for tok in tokens:
        if tok.kind == "LBRACK":
            depth += 1
        elif tok.kind == "RBRACK":
            depth -= 1
        elif tok.kind == "PIPE" and depth == 0:
            cut = tok.pos
            break
    search, pipes = (q, "") if cut is None else (q[:cut].strip(), q[cut:].strip())
    if re.match(r"^search\b", search, re.I):
        search = search[6:].strip()
    return search, (" " + pipes if pipes else "")


def entity_fields(snapshot: dict) -> list[tuple[str, str]]:
    out = []
    for m in snapshot.get("entity_mapping") or []:
        if m.get("field") and m.get("type"):
            out.append((m["type"], m["field"]))
    return out


def match_plan(snapshot: dict) -> MatchPlan:
    rtype = snapshot.get("rule_type")
    d = snapshot.get("definition") or {}
    window = int(snapshot.get("lookback_seconds") or 300)
    ents = [f for _t, f in entity_fields(snapshot)]
    if rtype == "sigma":
        c = d.get("compiled") or {}
        if not c.get("search"):
            raise EngineError("the Sigma rule has no compiled form; save it again")
        pipes = "".join(f" | eval {e}" for e in c.get("evals") or []) + f" | where {c['where']}"
        post = logic.from_json(c["logic"]) if c.get("needs_python") else None
        threshold = c.get("threshold")
        group_by = list(c.get("group_by") or [])
        if c.get("window_seconds"):
            window = int(c["window_seconds"])
        if threshold is None:
            group_by = list(dict.fromkeys(ents))
        return MatchPlan(c["search"], pipes, post, threshold, group_by, window,
                         aggregating=threshold is not None)
    if rtype == "vql":
        search, pipes = split_query(d.get("query") or "")
        threshold = d.get("threshold") or None
        group_by = list(d.get("group_by") or []) if threshold else list(dict.fromkeys(
            d.get("group_by") or ents))
        return MatchPlan(search, pipes, None, threshold, group_by, window,
                         aggregating=threshold is not None, kind=d.get("result_kind") or "events")
    raise EngineError(f"{rtype} rules have no match plan")


def _compose(search: str, pipes: str, clauses: list[str]) -> str:
    parts = [c for c in clauses if c]
    if search:
        parts.append(f"({search})")
    head = " ".join(parts) if parts else "*"
    return head + pipes


def _base_clauses(snapshot: dict, window: Window, *, ingest: bool, start: dt.datetime) -> list[str]:
    d = snapshot.get("definition") or {}
    clauses = []
    if ingest:
        clauses.append(f"ingested_at>={_q(start)} ingested_at<{_q(window.end)}")
    if not d.get("include_maintenance"):
        clauses.append("veyrs.in_maintenance=false")
    return clauses


# --------------------------------------------------------------------------
# match rules (vql / sigma)
# --------------------------------------------------------------------------
def _agg_expr(threshold: dict | None) -> tuple[str | None, str]:
    if not threshold:
        return None, "__n"
    func = threshold.get("func") or "count"
    field = threshold.get("field")
    if func == "count" and not field:
        return None, "__n"
    if func == "count":
        return f"count({field}) as __v", "__v"
    return f"{func}({field}) as __v", "__v"


def _entities_from(snapshot: dict, values: dict, extra: dict[str, list]) -> list[dict]:
    out: list[dict] = []
    seen = set()
    mapping = entity_fields(snapshot)
    if not mapping:
        mapping = [(t, f) for f, t in DEFAULT_ENTITY_FIELDS.items() if f in values]
    for etype, field in mapping:
        candidates = [values[field]] if values.get(field) not in (None, "") else list(extra.get(field) or [])
        for v in candidates[:10]:
            if v in (None, ""):
                continue
            key = (etype, str(v).lower())
            if key not in seen:
                seen.add(key)
                out.append({"type": etype, "value": str(v), "field": field})
    return out


def _run(source: LiveSource, res: Result, text_: str, earliest: dt.datetime, latest: dt.datetime,
         limit: int, now: dt.datetime) -> vql.Result:
    res.queries.append({"vql": text_, "earliest": _iso(earliest), "latest": _iso(latest)})
    try:
        out = source.run(text_, earliest, latest, limit, now)
    except vql.VQLError as exc:
        raise EngineError(exc.message, kind=exc.kind) from None
    if out.stats.get("truncated"):
        res.truncated = True
    return out


def _match_ranges(snapshot: dict, plan: MatchPlan, window: Window, late: int
                  ) -> tuple[dt.datetime, dt.datetime, bool, int | None]:
    """(earliest, latest, use_ingest_clause, bucket_seconds) for the query."""
    if window.mode == "scheduled":
        if plan.aggregating or plan.kind == "table":
            return window.end - dt.timedelta(seconds=plan.window_seconds), window.end, False, None
        return (window.start - dt.timedelta(seconds=late), window.end + FUTURE_SKEW, True, None)
    span = (window.end - window.start).total_seconds()
    bucket = plan.window_seconds if plan.aggregating and span > plan.window_seconds else None
    return window.start, window.end, False, bucket


def evaluate_match(source: LiveSource, snapshot: dict, window: Window, settings: dict,
                   res: Result) -> list[Hit]:
    plan = match_plan(snapshot)
    late = int(settings.get("late_window_seconds", 86400))
    max_hits = int(settings.get("max_hits_per_run", 500))
    earliest, latest, ingest, bucket = _match_ranges(snapshot, plan, window, late)
    clauses = _base_clauses(snapshot, window, ingest=ingest, start=window.start)
    base = _compose(plan.search, plan.pipes, clauses)
    ents = entity_fields(snapshot)
    if plan.kind == "table":
        out = _run(source, res, base, earliest, latest, max_hits, window.now)
        hits = []
        for row in out.rows:
            values = dict(zip(out.columns, row))
            hits.append(Hit(values, _entities_from(snapshot, values, {}), 1.0, 0, None, None, []))
        return hits
    if plan.post is not None:
        return _match_python(source, snapshot, plan, window, settings, res, base, earliest,
                             latest, bucket, ents)
    extra_ent = [f for _t, f in ents if f not in plan.group_by]
    agg, col = _agg_expr(plan.threshold)
    aggs = ["count() as __n"] + ([agg] if agg else []) + [
        "min(__t) as __first", "max(__t) as __last", "max(ingested_at) as __ingested",
        "values(id) as __ids", "values(asset.id) as __assets"]
    aggs += [f"values({f}) as __e{i}" for i, f in enumerate(extra_ent)]
    by = list(plan.group_by)
    pre = " | eval __t = ts"
    if bucket:
        pre += f" | bin ts span={int(bucket)}s"
        by = ["ts"] + by
    # The threshold is applied here rather than in VQL so that the rows read
    # by groups below it are counted too (performance: rows read).
    op = (plan.threshold or {}).get("op") or ">="
    need = float((plan.threshold or {}).get("value", 1))
    order = "" if op in ("<", "<=") else "-"
    text_ = (base + pre + " | stats " + ", ".join(aggs) + (" by " + ", ".join(by) if by else "")
             + f" | sort {order}{col} | head {max_hits * 4}")
    out = _run(source, res, text_, earliest, latest, max_hits * 4, window.now)
    cols = out.columns
    hits = []
    for row in out.rows:
        r = dict(zip(cols, row))
        res.rows_scanned += int(r.get("__n") or 0)
        measured = float(r.get(col) or 0)
        if not int(r.get("__n") or 0) or not _OPS[op](measured, need):
            continue
        if len(hits) >= max_hits:
            res.truncated = True
            continue
        group = {g: r.get(g) for g in plan.group_by}
        if plan.group_by and all(v in (None, "") for v in group.values()):
            continue
        last_ingested = _ts(r.get("__ingested"))
        new = not (window.mode == "scheduled" and plan.aggregating and last_ingested is not None
                   and last_ingested < window.start)
        if window.mode == "scheduled" and plan.aggregating and not new:
            continue
        extra = {f: (r.get(f"__e{i}") or []) for i, f in enumerate(extra_ent)}
        value = float(r.get(col) or 0) if col == "__v" else float(r.get("__n") or 0)
        hit = Hit(group, _entities_from(snapshot, group, extra), value, int(r.get("__n") or 0),
                  _ts(r.get("__first")), _ts(r.get("__last")),
                  [{"id": str(i), "ts": None} for i in (r.get("__ids") or [])[:50]])
        assets = [a for a in (r.get("__assets") or []) if a]
        if assets:
            hit.context["asset_ids"] = assets[:20]
        if bucket:
            hit.context["window_start"] = _iso(_ts(r.get("ts")))
        hits.append(hit)
    return hits


def _agg_python(func: str, values: list) -> float:
    if func == "count":
        return float(len([v for v in values if v is not None]))
    if func == "dc":
        return float(len({str(v).lower() for v in values if v not in (None, "")}))
    nums = []
    for v in values:
        try:
            nums.append(float(v))
        except (TypeError, ValueError):
            continue
    if not nums:
        return 0.0
    return {"sum": sum(nums), "min": min(nums), "max": max(nums), "avg": sum(nums) / len(nums)}[func]


def _match_python(source, snapshot, plan, window, settings, res, base, earliest, latest,  # noqa: ANN001
                  bucket, ents) -> list[Hit]:
    max_rows = int(settings.get("max_scan_rows", 10000))
    want = ["id", "ts", "ingested_at", "asset.id"]
    for f in logic.fields_of(plan.post) + list(plan.group_by) + [f for _t, f in ents]:
        if f not in want:
            want.append(f)
    tf = (plan.threshold or {}).get("field")
    if tf and tf not in want:
        want.append(tf)
    text_ = base + " | fields " + ", ".join(want) + f" | sort ts | head {max_rows}"
    out = _run(source, res, text_, earliest, latest, max_rows, window.now)
    res.rows_scanned += len(out.rows)
    if len(out.rows) >= max_rows:
        res.truncated = True
        res.warnings.append(f"the rule read its limit of {max_rows} rows; later events of this "
                            "window were not evaluated")
    groups: dict[tuple, dict] = {}
    found = [dict(zip(out.columns, row)) for row in out.rows]
    verdicts = logic.evaluate_rows(plan.post, found)
    late = verdicts.count(None)
    if late:
        res.warnings.append(f"{late} event(s) were not evaluated: the regular expression of the "
                            "rule took too long on them; simplify it")
    for r, matched in zip(found, verdicts):
        if not matched:
            continue
        t = _ts(r.get("ts"))
        b = None
        if bucket and t is not None:
            b = int(t.timestamp() // bucket * bucket)
        key = (b,) + tuple(str(r.get(g)).lower() if r.get(g) is not None else None for g in plan.group_by)
        g = groups.setdefault(key, {"rows": [], "group": {x: r.get(x) for x in plan.group_by}})
        g["rows"].append(r)
    func = (plan.threshold or {}).get("func") or "count"
    hits = []
    for key, g in groups.items():
        rows = g["rows"]
        if plan.group_by and all(v in (None, "") for v in g["group"].values()):
            continue
        values = [r.get(tf) for r in rows] if tf else [1] * len(rows)
        value = _agg_python(func, values) if plan.threshold else float(len(rows))
        op = (plan.threshold or {}).get("op") or ">="
        need = float((plan.threshold or {}).get("value", 1))
        if not _OPS[op](value, need):
            continue
        ingested = [_ts(r.get("ingested_at")) for r in rows]
        if window.mode == "scheduled" and plan.aggregating and all(
                i is not None and i < window.start for i in ingested):
            continue
        tss = [t for t in (_ts(r.get("ts")) for r in rows) if t]
        extra = {f: list(dict.fromkeys(r.get(f) for r in rows if r.get(f) not in (None, "")))
                 for _t, f in ents}
        hit = Hit(g["group"], _entities_from(snapshot, g["group"], extra), value, len(rows),
                  min(tss) if tss else None, max(tss) if tss else None,
                  [{"id": str(r.get("id")), "ts": _iso(_ts(r.get("ts")))} for r in rows[:50]])
        assets = list(dict.fromkeys(str(r["asset.id"]) for r in rows if r.get("asset.id")))
        if assets:
            hit.context["asset_ids"] = assets[:20]
        if key[0] is not None:
            hit.context["window_start"] = _iso(dt.datetime.fromtimestamp(key[0], UTC))
        hits.append(hit)
    hits.sort(key=lambda h: -h.value)
    return hits[: int(settings.get("max_hits_per_run", 500))]


# --------------------------------------------------------------------------
# statistical (per-entity baseline, median / MAD)
# --------------------------------------------------------------------------
MAD_SCALE = 1.4826


def robust_score(value: float, history: list[float]) -> tuple[float, float, float]:
    """(median, scaled MAD, robust z). A flat history gets a Poisson-like floor
    (sqrt of the median, at least 1) instead of a zero spread."""
    med = statistics.median(history)
    mad = statistics.median([abs(x - med) for x in history]) * MAD_SCALE
    spread = max(mad, math.sqrt(max(med, 1.0)), 1.0) if mad == 0 else mad
    return med, mad, (value - med) / spread


def evaluate_statistical(source: LiveSource, snapshot: dict, window: Window, settings: dict,
                         res: Result) -> list[Hit]:
    d = snapshot.get("definition") or {}
    bucket = int(d.get("bucket_seconds") or 3600)
    nbuckets = int(d.get("baseline_buckets") or 168)
    k = float(d.get("k") or 3.0)
    min_value = float(d.get("min_value") or 0)
    min_hist = int(d.get("min_history_buckets") or 24)
    entity = d.get("entity_field")
    metric = d.get("metric") or "count"
    mfield = d.get("metric_field")
    if not entity:
        raise EngineError("a statistical rule needs an entity field")
    search, pipes = split_query(d.get("query") or "")
    agg = "count() as __v" if metric == "count" else f"{metric}({mfield}) as __v"
    # The complete buckets to evaluate: scheduled = those not evaluated yet
    # (the watermark is the end of the last evaluated bucket), at most 24;
    # a test = every complete bucket inside the range, at most the last 48.
    end_b = int(window.end.timestamp() // bucket * bucket)
    if window.mode == "scheduled":
        first_b = int(window.start.timestamp() // bucket * bucket)
        buckets = list(range(max(first_b, end_b - 24 * bucket), end_b, bucket))
    else:
        first_b = -(-int(window.start.timestamp()) // bucket) * bucket
        buckets = list(range(first_b, end_b, bucket))[-48:]
    hits: list[Hit] = []
    for b in buckets:
        b_start = dt.datetime.fromtimestamp(b, UTC)
        b_end = b_start + dt.timedelta(seconds=bucket)
        clauses = _base_clauses(snapshot, window, ingest=False, start=b_start)
        base = _compose(search, pipes, clauses)
        cur = _run(source, res, base + f" | stats {agg}, count() as __n, values(id) as __ids by {entity}"
                   f" | where __v >= {min_value!r} | sort -__v | head 50", b_start, b_end, 50, window.now)
        cands = {}
        for row in cur.rows:
            r = dict(zip(cur.columns, row))
            res.rows_scanned += int(r.get("__n") or 0)
            if r.get(entity) in (None, ""):
                continue
            cands[str(r[entity])] = r
        if not cands:
            continue
        values = ", ".join(logic.vql_string(v) for v in cands)
        hist_start = b_start - dt.timedelta(seconds=bucket * nbuckets)
        hist = _run(source, res, base + f" | search {entity} IN ({values}) | bin ts span={bucket}s"
                    f" | stats {agg}, count() as __n by ts, {entity}", hist_start, b_start,
                    50 * nbuckets + 1, window.now)
        series: dict[str, dict[int, float]] = {}
        for row in hist.rows:
            r = dict(zip(hist.columns, row))
            res.rows_scanned += int(r.get("__n") or 0)
            t = _ts(r.get("ts"))
            if t is None or r.get(entity) is None:
                continue
            series.setdefault(str(r[entity]), {})[int(t.timestamp())] = float(r.get("__v") or 0)
        for name, r in cands.items():
            points = series.get(name, {})
            if not points:
                continue
            first_seen = min(points)
            slots = list(range(max(first_seen, int(hist_start.timestamp())), b, bucket))
            if len(slots) < min_hist:
                continue
            history = [points.get(s, 0.0) for s in slots]
            value = float(r.get("__v") or 0)
            med, mad, z = robust_score(value, history)
            if z < k or value < min_value:
                continue
            group = {entity: r[entity]}
            hit = Hit(group, _entities_from(snapshot, group, {}), value, int(r.get("__n") or 0),
                      b_start, b_end, [{"id": str(i), "ts": None} for i in (r.get("__ids") or [])[:50]])
            hit.context.update({"bucket_start": _iso(b_start), "bucket_seconds": bucket,
                                "median": round(med, 3), "mad": round(mad, 3), "z": round(z, 2),
                                "history_buckets": len(history)})
            hits.append(hit)
    if window.mode == "scheduled":
        res.watermark = dt.datetime.fromtimestamp(end_b, UTC)
    return hits


# --------------------------------------------------------------------------
# sequence (ordered steps per entity inside a window)
# --------------------------------------------------------------------------
def evaluate_sequence(source: LiveSource, snapshot: dict, window: Window, settings: dict,
                      res: Result) -> list[Hit]:
    d = snapshot.get("definition") or {}
    steps = d.get("steps") or []
    span = int(d.get("window_seconds") or snapshot.get("lookback_seconds") or 3600)
    by_default = list(d.get("by") or [])
    if len(steps) < 2 or not by_default:
        raise EngineError("a sequence needs at least two steps and an entity field (by)")
    late = int(settings.get("late_window_seconds", 86400))
    max_rows = int(settings.get("max_scan_rows", 10000))

    def by_of(step: dict) -> list[str]:
        return list(step.get("by") or by_default)

    def fetch(step: dict, earliest, latest, ingest_from=None, entities=None) -> list[dict]:  # noqa: ANN001
        search, pipes = split_query(step.get("query") or "")
        clauses = _base_clauses(snapshot, window, ingest=False, start=window.start)
        if ingest_from is not None:
            clauses.insert(0, f"ingested_at>={_q(ingest_from)} ingested_at<{_q(window.end)}")
        base = _compose(search, pipes, clauses)
        fields = by_of(step)
        if entities is not None:
            if not entities:
                return []
            vals = ", ".join(logic.vql_string(v) for v in sorted(entities)[:500])
            base += f" | where lower(tostring({fields[0]})) IN ({vals})" if len(fields) == 1 else ""
        out = _run(source, res, base + " | fields id, ts, " + ", ".join(fields)
                   + f" | sort ts | head {max_rows}", earliest, latest, max_rows, window.now)
        res.rows_scanned += len(out.rows)
        rows = []
        for row in out.rows:
            r = dict(zip(out.columns, row))
            ent = tuple(str(r.get(f)).lower() if r.get(f) is not None else None for f in fields)
            if all(e is None for e in ent):
                continue
            rows.append({"id": str(r["id"]), "ts": _ts(r["ts"]), "entity": ent,
                         "values": {f: r.get(f) for f in fields}})
        return rows

    last = steps[-1]
    if window.mode == "scheduled":
        finals = fetch(last, window.start - dt.timedelta(seconds=late), window.end + FUTURE_SKEW,
                       ingest_from=window.start)
    else:
        finals = fetch(last, window.start, window.end)
    if not finals:
        return []
    ents = {r["entity"] for r in finals}
    t_lo = min(r["ts"] for r in finals) - dt.timedelta(seconds=span)
    t_hi = max(r["ts"] for r in finals)
    single = all(len(by_of(s)) == 1 for s in steps)
    filt = {e[0] for e in ents if e[0] is not None} if single else None
    prior = [fetch(s, t_lo, t_hi + dt.timedelta(seconds=1), entities=filt) for s in steps[:-1]]
    index: list[dict[tuple, list]] = []
    for rows in prior:
        m: dict[tuple, list] = {}
        for r in rows:
            m.setdefault(r["entity"], []).append(r)
        index.append(m)
    hits: dict[tuple, Hit] = {}
    for fin in sorted(finals, key=lambda r: r["ts"]):
        chain = [fin]
        bound = fin["ts"]
        lo = fin["ts"] - dt.timedelta(seconds=span)
        ok = True
        for i in range(len(steps) - 2, -1, -1):
            need = max(1, int(steps[i].get("min_count") or 1))
            cands = [r for r in index[i].get(fin["entity"], []) if lo <= r["ts"] < bound]
            if len(cands) < need:
                ok = False
                break
            chosen = cands[-need:]
            chain = chosen + chain
            bound = chosen[0]["ts"]
        if not ok:
            continue
        group = dict(fin["values"])
        hit = Hit(group, _entities_from(snapshot, group, {}), float(len(chain)), len(chain),
                  chain[0]["ts"], fin["ts"], [{"id": r["id"], "ts": _iso(r["ts"])} for r in chain][-50:])
        hit.context["steps"] = [s.get("name") or f"step {i + 1}" for i, s in enumerate(steps)]
        hits[fin["entity"]] = hit      # the latest completed chain per entity
    return list(hits.values())


# --------------------------------------------------------------------------
# correlation (distinct rule hits on one entity)
# --------------------------------------------------------------------------
def evaluate_correlation(session: Session, org_id: uuid.UUID, snapshot: dict, window: Window,
                         settings: dict, res: Result, *, rule_id: uuid.UUID | None,
                         sample_hits: list[dict] | None = None) -> list[Hit]:
    from sqlalchemy import select

    from .models import DetectionHit

    d = snapshot.get("definition") or {}
    need = int(d.get("min_distinct_rules") or 2)
    span = int(d.get("window_seconds") or snapshot.get("lookback_seconds") or 3600)
    types = set(d.get("entity_types") or [])
    keys = set(d.get("rule_keys") or [])
    if sample_hits is not None:
        rows = sample_hits
    else:
        lo = (window.end if window.mode == "scheduled" else window.start) - dt.timedelta(seconds=span)
        stmt = (select(DetectionHit.rule_id, DetectionHit.rule_key, DetectionHit.entities,
                       DetectionHit.created_at, DetectionHit.last_ts, DetectionHit.id)
                .where(DetectionHit.organization_id == org_id, DetectionHit.last_ts >= lo,
                       DetectionHit.last_ts <= window.end, DetectionHit.suppressed_by.is_(None),
                       DetectionHit.rule_type != "correlation")
                .order_by(DetectionHit.last_ts.desc()).limit(int(settings.get("max_scan_rows", 10000))))
        if rule_id is not None:
            stmt = stmt.where(DetectionHit.rule_id != rule_id)
        rows = [{"rule_id": str(r[0]), "rule_key": r[1], "entities": r[2], "created_at": r[3],
                 "last_ts": r[4], "id": str(r[5])} for r in session.execute(stmt).all()]
    res.rows_scanned += len(rows)
    by_entity: dict[tuple, dict] = {}
    for h in rows:
        if keys and h["rule_key"] not in keys:
            continue
        for e in h.get("entities") or []:
            et, ev = e.get("type"), str(e.get("value") or "").lower()
            if not et or not ev or (types and et not in types):
                continue
            slot = by_entity.setdefault((et, ev), {"rules": {}, "new": False, "value": e.get("value"),
                                                   "first": None, "last": None})
            slot["rules"].setdefault(h["rule_key"], h["id"])
            created = _ts(h.get("created_at"))
            if window.mode != "scheduled" or (created is not None and window.start <= created < window.end):
                slot["new"] = True
            t = _ts(h.get("last_ts"))
            if t:
                slot["first"] = t if slot["first"] is None or t < slot["first"] else slot["first"]
                slot["last"] = t if slot["last"] is None or t > slot["last"] else slot["last"]
    hits = []
    for (et, ev), slot in by_entity.items():
        if len(slot["rules"]) < need or not slot["new"]:
            continue
        group = {"entity.type": et, "entity.value": ev}
        hit = Hit(group, [{"type": et, "value": slot["value"], "field": "entity"}],
                  float(len(slot["rules"])), 0, slot["first"], slot["last"], [])
        hit.context["rules"] = sorted(slot["rules"])
        hit.context["hit_ids"] = list(slot["rules"].values())[:50]
        hits.append(hit)
    return hits


# --------------------------------------------------------------------------
# context conditions (joins to the asset inventory and findings)
# --------------------------------------------------------------------------
SEV_RANK = {"informational": 0, "info": 0, "none": 0, "low": 1, "medium": 2, "high": 3,
            "critical": 4}


def _resolve_assets(session: Session, org_id: uuid.UUID, hit: Hit) -> list[uuid.UUID]:
    from sqlalchemy import func, or_, select
    from sqlalchemy.dialects.postgresql import array as pg_array

    from ...models.assets import Asset

    ids: list[uuid.UUID] = []
    for a in list(hit.context.get("asset_ids") or []) + [
            e["value"] for e in hit.entities if e.get("type") == "asset"]:
        try:
            ids.append(uuid.UUID(str(a)))
        except ValueError:
            continue
    names = [str(e["value"]).lower() for e in hit.entities if e.get("type") == "host"]
    ips = [str(e["value"]) for e in hit.entities if e.get("type") == "ip"]
    if names or ips:
        conds = []
        if ips:
            conds.append(Asset.ip_addresses.has_any(pg_array(ips)))
        if names:
            conds += [func.lower(Asset.hostname).in_(names), func.lower(Asset.fqdn).in_(names),
                      func.lower(Asset.name).in_(names)]
        ids += list(session.execute(select(Asset.id).where(
            Asset.organization_id == org_id, Asset.deleted_at.is_(None), or_(*conds)).limit(20)).scalars())
    return list(dict.fromkeys(ids))


def resolve_assets(session: Session, org_id: uuid.UUID, entities: list[dict],
                   asset_ids: list = ()) -> list[uuid.UUID]:
    """Asset ids behind entities (asset ids, host names, IP addresses). Shared with cases."""
    return _resolve_assets(session, org_id, Hit({}, list(entities or []), 0, 0, None, None, [],
                                                context={"asset_ids": list(asset_ids or [])}))


def asset_findings(session: Session, org_id: uuid.UUID, asset_ids: list[uuid.UUID]) -> list[dict]:
    """Open findings summary per asset (shared with the cases module)."""
    from sqlalchemy import select

    from ...models import OPEN_STATES
    from ...models.assets import Asset
    from ...models.vulnerability import Finding

    if not asset_ids:
        return []
    rows = session.execute(
        select(Finding.id, Finding.asset_id, Finding.title, Finding.severity, Finding.kev,
               Finding.risk_score, Asset.name)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.organization_id == org_id, Finding.asset_id.in_(asset_ids),
               Finding.state.in_(tuple(OPEN_STATES)))
        .order_by(Finding.kev.desc(), Finding.risk_score.desc().nullslast()).limit(500)).all()
    out: dict[uuid.UUID, dict] = {}
    for fid, aid, title, sev, kev, risk, aname in rows:
        slot = out.setdefault(aid, {"asset_id": str(aid), "asset_name": aname, "open_findings": 0,
                                    "kev_findings": 0, "max_severity": None, "top": []})
        slot["open_findings"] += 1
        slot["kev_findings"] += 1 if kev else 0
        if sev and SEV_RANK.get(sev, 0) > SEV_RANK.get(slot["max_severity"] or "none", -1):
            slot["max_severity"] = sev
        if len(slot["top"]) < 5:
            slot["top"].append({"id": str(fid), "title": title, "severity": sev, "kev": bool(kev),
                                "risk_score": risk})
    return list(out.values())


def apply_context(session: Session, org_id: uuid.UUID, snapshot: dict, hits: list[Hit]) -> list[Hit]:
    conds = (snapshot.get("definition") or {}).get("context_conditions") or []
    if not conds:
        return hits
    kept = []
    for hit in hits:
        summary = asset_findings(session, org_id, _resolve_assets(session, org_id, hit))
        hit.context["assets"] = summary
        ok = True
        for c in conds:
            if c.get("type") == "asset_kev_finding":
                ok = ok and any(a["kev_findings"] > 0 for a in summary)
            elif c.get("type") == "asset_open_finding":
                need = SEV_RANK.get(str(c.get("min_severity") or "high"), 3)
                ok = ok and any(SEV_RANK.get(a["max_severity"] or "none", 0) >= need for a in summary)
        if ok:
            kept.append(hit)
    return kept


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------
def evaluate(session: Session, org_id: uuid.UUID, snapshot: dict, window: Window,
             settings: dict, *, source: LiveSource | None = None,
             rule_id: uuid.UUID | None = None, sample_hits: list[dict] | None = None) -> Result:
    started = time.monotonic()
    res = Result(hits=[])
    source = source or LiveSource(session, org_id)
    rtype = snapshot.get("rule_type")
    if rtype in ("vql", "sigma"):
        hits = evaluate_match(source, snapshot, window, settings, res)
    elif rtype == "statistical":
        hits = evaluate_statistical(source, snapshot, window, settings, res)
    elif rtype == "sequence":
        hits = evaluate_sequence(source, snapshot, window, settings, res)
    elif rtype == "correlation":
        hits = evaluate_correlation(session, org_id, snapshot, window, settings, res,
                                    rule_id=rule_id, sample_hits=sample_hits)
    else:
        raise EngineError(f"unknown rule type {rtype!r}")
    res.hits = apply_context(session, org_id, snapshot, hits)
    res.runtime_ms = round((time.monotonic() - started) * 1000, 1)
    return res


def sample_events(source: LiveSource, hit: Hit, n: int = 5) -> list[dict]:
    out = []
    for ref in hit.events[:n]:
        row = source.get(ref.get("id"), ref.get("ts"))
        if row:
            out.append({k: jsonable(v) for k, v in row.items()
                        if k in ("id", "ts", "dataset", "severity", "host_name", "user_name",
                                 "src_ip", "dst_ip", "event_action", "message", "doc")})
    return out


def field_ok(name: str) -> bool:
    from ..events.vql.errors import VQLError
    from ..events.vql.parser import check_field

    try:
        check_field(name, 0)
    except VQLError:
        return False
    return True


__all__ = ["Window", "Hit", "Result", "EngineError", "evaluate", "LiveSource", "SampleSource",
           "match_plan", "split_query", "robust_score", "asset_findings", "BY_NAME"]
