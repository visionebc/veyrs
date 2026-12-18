"""Run a VQL query for one tenant: parse, bound, compile, execute, shape.

Limits (per tenant, ``event_settings``): the time range may not exceed
``query_max_days`` (``query_max_days_admin`` for holders of ``event:admin``),
including every subsearch; results stop at ``query_max_rows`` (and the
installation's ``VEYRS_VQL_HARD_MAX_ROWS``) with ``truncated`` set; the
statement runs under ``statement_timeout = query_timeout_seconds``
(ClickHouse: ``max_execution_time``).
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import time
import uuid
from typing import Any

from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from ..config import events_settings
from ..store import EventStore, StoreError, get_store, jsonable, jsonable_rows
from . import ast
from .compiler import Compiled, Compiler
from .dialects import ClickHouseDialect, PostgresDialect
from .errors import VQLError
from .lookups import builtin_provider
from .parser import parse
from .timeparse import parse_time

UTC = dt.timezone.utc
DEFAULT_EARLIEST = "-24h"
ADDITIVE = ("count", "sum")


@dataclasses.dataclass
class Result:
    kind: str
    columns: list[str]
    rows: list[list]
    stats: dict
    plan: dict
    timechart: dict | None = None

    def as_dict(self) -> dict:
        out = {"kind": self.kind, "columns": self.columns, "rows": self.rows, "stats": self.stats,
               "plan": self.plan}
        if self.timechart is not None:
            out["timechart"] = self.timechart
        return out


def _dialect_for(store: EventStore):
    if store.name == "clickhouse":
        return ClickHouseDialect(getattr(store, "database", "veyrs"))
    return PostgresDialect()


def compile_query(org_id: uuid.UUID, text: str, *, store: EventStore | None = None,
                  earliest: Any = None, latest: Any = None, now: dt.datetime | None = None,
                  max_rows: int = 1000, max_days: float | None = None,
                  subsearch_max: int | None = None) -> Compiled:
    """Parse + compile without executing (tests, the plan endpoint, other modules)."""
    cfg = events_settings()
    store = store or get_store()
    now = (now or dt.datetime.now(UTC)).astimezone(UTC)
    query = parse(text)
    e_text, e_pos = query.earliest if query.earliest else (earliest or DEFAULT_EARLIEST, None)
    l_text, l_pos = query.latest if query.latest else (latest or "now", None)
    start = parse_time(e_text, now, e_pos)
    end = parse_time(l_text, now, l_pos)
    if start >= end:
        raise VQLError("earliest must be before latest", e_pos, kind="vql_time")
    _check_range(start, end, max_days, e_pos)
    compiler = Compiler(_dialect_for(store), org_id, earliest=start, latest=end, now=now,
                        max_rows=max_rows,
                        subsearch_max=min(subsearch_max or cfg.vql_subsearch_max_rows,
                                          cfg.vql_subsearch_max_rows))
    compiled = compiler.compile(query)
    for s, e in compiled.subsearch_ranges:
        _check_range(s, e, max_days, None)
    return compiled


def _check_range(start: dt.datetime, end: dt.datetime, max_days: float | None, pos) -> None:  # noqa: ANN001
    if max_days is not None and (end - start).total_seconds() > max_days * 86400 + 1:
        raise VQLError(f"the time range exceeds the {max_days:g} days your role may search",
                       pos, kind="vql_limit")


def run(session: Session | None, org_id: uuid.UUID, text: str, *, earliest: Any = None,
        latest: Any = None, limit: int | None = None, is_admin: bool = False,
        store: EventStore | None = None, now: dt.datetime | None = None,
        include_sql: bool = False) -> Result:
    """Execute ``text`` for tenant ``org_id`` (the only tenant it can ever read)."""
    from ..service import get_settings

    cfg = events_settings()
    store = store or get_store()
    tenant = get_settings(session, org_id) if session is not None else {
        "query_max_rows": 10000, "query_max_days": 31, "query_max_days_admin": 400,
        "query_timeout_seconds": 30}
    max_rows = min(int(limit or tenant["query_max_rows"]), int(tenant["query_max_rows"]),
                   cfg.vql_hard_max_rows)
    max_days = float(tenant["query_max_days_admin"] if is_admin else tenant["query_max_days"])
    started = time.monotonic()
    compiled = compile_query(org_id, text, store=store, earliest=earliest, latest=latest, now=now,
                             max_rows=max_rows, max_days=max_days)
    fetch = cfg.vql_hard_max_rows + 1 if compiled.kind == "timechart" else max_rows + 1
    try:
        columns, rows = store.execute(session, org_id, compiled.sql, compiled.params,
                                      timeout_seconds=float(tenant["query_timeout_seconds"]),
                                      max_rows=fetch, param_types=compiled.param_types)
    except DBAPIError as exc:
        if session is not None:
            session.rollback()
        message = str(getattr(exc, "orig", exc))
        if "statement timeout" in message or "canceling statement" in message:
            raise VQLError("the query ran longer than the allowed "
                           f"{tenant['query_timeout_seconds']} s; narrow the time range or the search",
                           None, kind="vql_timeout") from None
        raise VQLError("the query could not be executed: " + message.splitlines()[0][:200], None,
                       kind="vql_execution") from None
    except StoreError as exc:
        raise VQLError(str(exc)[:300], None, kind="vql_execution") from None
    truncated = len(rows) > (fetch - 1)
    rows = rows[: fetch - 1]
    columns = [str(c) for c in columns]
    rows = jsonable_rows(rows)
    if compiled.post_lookups:
        columns, rows = _post_lookups(session, org_id, compiled, columns, rows)
    timechart = None
    if compiled.kind == "timechart" and compiled.timechart is not None:
        timechart, columns, rows = _pivot(compiled, columns, rows)
    elapsed = round((time.monotonic() - started) * 1000, 1)
    plan = {"backend": store.name, "commands": compiled.commands, "stages": compiled.stages,
            "kind": compiled.kind}
    if include_sql:
        plan["sql"] = compiled.sql
    stats = {"row_count": len(rows), "truncated": truncated, "elapsed_ms": elapsed,
             "earliest": compiled.earliest.isoformat(), "latest": compiled.latest.isoformat(),
             "max_rows": max_rows}
    return Result(compiled.kind, columns, rows, stats, plan, timechart)


def _post_lookups(session, org_id, compiled: Compiled, columns: list[str], rows: list[list]):  # noqa: ANN001
    from .. import hooks

    for lk in compiled.post_lookups:
        provider = builtin_provider(lk.table) or hooks.lookup_provider(lk.table)
        if provider is None or lk.field not in columns:
            continue
        idx = columns.index(lk.field)
        found = provider.resolve(session, org_id, [r[idx] for r in rows]) if session is not None else {}
        new_cols = [n for n, _ in provider.columns if n not in columns]
        for r in rows:
            hit = found.get(str(r[idx])) if r[idx] is not None else None
            r.extend(jsonable((hit or {}).get(n)) for n in new_cols)
        columns = columns + new_cols
    return columns, rows


def _pivot(compiled: Compiled, columns: list[str], rows: list[list]):
    tc = compiled.timechart
    span = tc.span_seconds
    start = int(compiled.earliest.timestamp() // span * span)
    end = compiled.latest.timestamp()
    buckets = []
    t = start
    while t < end and len(buckets) <= 5000:
        buckets.append(t)
        t += span
    index = {b: i for i, b in enumerate(buckets)}

    def bucket_of(value: Any) -> int | None:
        if value is None:
            return None
        try:
            ts = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        return int(ts.timestamp() // span * span)

    series: dict[str, list] = {}
    fill = {}
    if tc.by:
        agg = tc.aggs[0]
        fn = tc.agg_funcs[0]
        bi, vi = columns.index(tc.by), columns.index(agg)
        totals: dict[str, float] = {}
        cells: dict[str, dict[int, Any]] = {}
        for r in rows:
            b = bucket_of(r[0])
            if b not in index:
                continue
            name = "NULL" if r[bi] is None else str(r[bi])
            cells.setdefault(name, {})[b] = r[vi]
            try:
                totals[name] = totals.get(name, 0.0) + float(r[vi] or 0)
            except (TypeError, ValueError):
                pass
        ranked = sorted(cells, key=lambda n: (-totals.get(n, 0.0), n))
        keep, rest = ranked[: tc.limit], ranked[tc.limit:]
        default = 0 if fn in ADDITIVE + ("dc",) else None
        for name in keep:
            series[name] = [cells[name].get(b, default) for b in buckets]
        if rest and fn in ADDITIVE:
            other = [0] * len(buckets)
            for name in rest:
                for i, b in enumerate(buckets):
                    other[i] += cells[name].get(b) or 0
            series["OTHER"] = other
    else:
        for agg, fn in zip(tc.aggs, tc.agg_funcs):
            vi = columns.index(agg)
            fill[agg] = 0 if fn in ADDITIVE + ("dc",) else None
            values = {}
            for r in rows:
                b = bucket_of(r[0])
                if b in index:
                    values[b] = r[vi]
            series[agg] = [values.get(b, fill[agg]) for b in buckets]
    iso = [dt.datetime.fromtimestamp(b, UTC).isoformat() for b in buckets]
    chart = {"span_seconds": span, "buckets": iso,
             "series": [{"name": n, "values": v} for n, v in series.items()], "by": tc.by}
    table_cols = ["_time"] + list(series)
    table_rows = [[iso[i]] + [series[n][i] for n in series] for i in range(len(buckets))]
    return chart, table_cols, table_rows


__all__ = ["run", "compile_query", "Result", "VQLError", "parse", "ast"]
