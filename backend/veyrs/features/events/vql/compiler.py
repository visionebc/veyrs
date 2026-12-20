"""VQL AST -> one parameterized SQL statement (per dialect).

Shape of the output: the search becomes the innermost ``SELECT ... FROM
security_events WHERE organization_id = <tenant> AND ts >= <earliest> AND
ts < <latest> AND <search>``; every pipe command wraps the previous stage in
a subquery (``SELECT ... FROM (<previous>) AS sN ...``); a final stage applies
the order and the row limit.

Safety properties (tested):

* Values only ever reach SQL as parameters (``Dialect.param``).
* Identifiers are catalogue columns, validated dotted document paths (resolved
  to ``doc #>> <path param>``), or names the query itself created, validated
  by the parser; every one is quoted.
* The tenant predicate and the time bounds are added here, from the
  executor's arguments - a query cannot name, remove or widen them
  (``organization_id`` is not a VQL field).
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import ipaddress
import re
import uuid
from typing import Any

from .. import hooks
from ..fields import BY_NAME
from . import ast
from .dialects import UUID_COLUMNS, Dialect
from .errors import VQLError
from .parser import is_number
from .timeparse import parse_time

UTC = dt.timezone.utc
DEFAULT_DISPLAY = ("ts", "event.dataset", "event.severity", "host.name", "source.ip",
                   "destination.ip", "user.name", "event.action", "message")
#: Auto spans for timechart, smallest first.
AUTO_SPANS = (60, 300, 900, 1800, 3600, 10800, 21600, 43200, 86400, 604800)
MAX_BUCKETS = 5000
TRANSFORMING = (ast.CStats, ast.CTop, ast.CTimechart)


@dataclasses.dataclass
class Col:
    name: str
    type: str


@dataclasses.dataclass
class TimechartPlan:
    span_seconds: int
    by: str | None
    aggs: list[str]           # output column names of the aggregations
    agg_funcs: list[str]
    limit: int


@dataclasses.dataclass
class Compiled:
    sql: str
    params: dict[str, Any]
    param_types: dict[str, str]
    columns: list[str]
    kind: str                         # events | table | timechart
    earliest: dt.datetime
    latest: dt.datetime
    commands: list[str]
    stages: int
    dialect: str
    timechart: TimechartPlan | None = None
    #: Lookups executed in Python after the query (backends without a SQL join).
    post_lookups: list[ast.CLookup] = dataclasses.field(default_factory=list)
    subsearch_ranges: list[tuple[dt.datetime, dt.datetime]] = dataclasses.field(default_factory=list)


def _like_pattern(value: str, *, contains: bool = False) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").replace("*", "%")
    return f"%{escaped}%" if contains else escaped


def _field_type(name: str) -> tuple[str | None, str]:
    """(column or None, type) of a canonical field name at the base stage."""
    f = BY_NAME.get(name)
    if f is not None:
        t = "uuid" if f.column in UUID_COLUMNS else f.type
        return f.column, t
    return None, "keyword"


class Stage:
    def __init__(self, sql: str, cols: list[Col], *, event_shaped: bool) -> None:
        self.sql = sql
        self.cols = cols
        self.event_shaped = event_shaped

    def col(self, name: str) -> Col | None:
        for c in self.cols:
            if c.name == name:
                return c
        return None


class Compiler:
    def __init__(self, dialect: Dialect, org_id: uuid.UUID, *, earliest: dt.datetime,
                 latest: dt.datetime, now: dt.datetime, max_rows: int, subsearch_max: int,
                 depth: int = 0, parent: "Compiler | None" = None) -> None:
        self.d = dialect
        self.org_id = org_id
        self.earliest = earliest
        self.latest = latest
        self.now = now
        self.max_rows = max_rows
        self.subsearch_max = subsearch_max
        self.depth = depth
        self.parent = parent
        self._alias = 0 if parent is None else parent._alias + 100 * (depth + 1)
        self.order: list[tuple[str, bool]] = []
        self.post_lookups: list[ast.CLookup] = []
        self.created: list[str] = []
        self.sub_ranges: list[tuple[dt.datetime, dt.datetime]] = []

    def alias(self) -> str:
        self._alias += 1
        return f"s{self._alias}"

    # --- field references ---------------------------------------------------------
    def base_expr(self, name: str) -> tuple[str, str]:
        column, typ = _field_type(name)
        if column is not None:
            return self.d.q(column), typ
        return self.d.doc(name.split(".")), "keyword"

    def ref(self, stage: Stage, name: str, pos: int) -> tuple[str, str]:
        col = stage.col(name)
        if col is None:
            raise VQLError(f"unknown field {name!r} at this point of the pipeline", pos,
                           kind="vql_field")
        return self.d.q(name), col.type

    # --- base ------------------------------------------------------------------------
    def referenced(self, query: ast.Query) -> list[str]:
        names: list[str] = []

        def add(n: str | None) -> None:
            if n and n not in names:
                names.append(n)

        def walk_s(e: Any) -> None:
            if isinstance(e, (ast.SCompare, ast.SIn)):
                add(e.field)
            elif isinstance(e, ast.SCidr):
                add(e.field)
            elif isinstance(e, ast.SText):
                add("message")
            elif isinstance(e, (ast.SAnd, ast.SOr)):
                for x in e.items:
                    walk_s(x)
            elif isinstance(e, ast.SNot):
                walk_s(e.item)

        def walk_e(e: Any) -> None:
            if isinstance(e, ast.EField):
                add(e.name)
            elif isinstance(e, ast.EFunc):
                for a in e.args:
                    walk_e(a)
            elif isinstance(e, ast.EBin):
                walk_e(e.left)
                walk_e(e.right)
            elif isinstance(e, ast.ENot):
                walk_e(e.item)
            elif isinstance(e, ast.EIn):
                walk_e(e.item)
                for v in e.values:
                    walk_e(v)

        walk_s(query.search)
        for c in query.commands:
            if isinstance(c, ast.CSearch):
                walk_s(c.expr)
            elif isinstance(c, ast.CWhere):
                walk_e(c.expr)
            elif isinstance(c, ast.CEval):
                for _, e in c.assignments:
                    walk_e(e)
            elif isinstance(c, ast.CFields):
                for f in c.fields:
                    add(f)
            elif isinstance(c, ast.CRename):
                for a, _ in c.pairs:
                    add(a)
            elif isinstance(c, ast.CStats):
                for a in c.aggs:
                    add(a.field)
                for f in c.by:
                    add(f)
            elif isinstance(c, ast.CTimechart):
                for a in c.aggs:
                    add(a.field)
                add(c.by)
            elif isinstance(c, ast.CSort):
                for f, _ in c.keys:
                    add(f)
            elif isinstance(c, (ast.CDedup, ast.CTop)):
                for f in c.fields:
                    add(f)
            elif isinstance(c, ast.CJoin):
                for f in c.on:
                    add(f)
            elif isinstance(c, ast.CLookup):
                add(c.field)
            elif isinstance(c, ast.CBin):
                add(c.field)
            if any(isinstance(c, t) for t in TRANSFORMING):
                break  # later references are to the transformed table
        return names

    def base(self, query: ast.Query) -> Stage:
        wanted = ["id", "ts"] + [n for n in DEFAULT_DISPLAY if n != "ts"]
        for n in self.referenced(query):
            if n not in wanted:
                wanted.append(n)
        cols, select = [], []
        for n in wanted:
            expr, typ = self.base_expr(n)
            select.append(f"{expr} AS {self.d.q(n)}")
            cols.append(Col(n, typ))
        org = self.d.param(self.org_id, "uuid", name="__org" if self.depth == 0 and self.parent is None else None)
        where = [f"organization_id = {org}",
                 f"ts >= {self.d.param(self.earliest, 'ts')}",
                 f"ts < {self.d.param(self.latest, 'ts')}"]
        if query.search is not None:
            where.append(self.search_pred(query.search, None))
        sql = f"SELECT {', '.join(select)} FROM {self.d.table} WHERE " + " AND ".join(where)
        return Stage(sql, cols, event_shaped=True)

    # --- search predicates -------------------------------------------------------
    def _expr_of(self, stage: Stage | None, name: str, pos: int) -> tuple[str, str]:
        return self.base_expr(name) if stage is None else self.ref(stage, name, pos)

    def search_pred(self, e: Any, stage: Stage | None) -> str:
        if isinstance(e, ast.SAnd):
            return "(" + " AND ".join(self.search_pred(x, stage) for x in e.items) + ")"
        if isinstance(e, ast.SOr):
            return "(" + " OR ".join(self.search_pred(x, stage) for x in e.items) + ")"
        if isinstance(e, ast.SNot):
            return f"NOT COALESCE({self.search_pred(e.item, stage)}, {self.d.false()})"
        if isinstance(e, ast.SAll):
            return self.d.true()
        if isinstance(e, ast.SText):
            expr, _ = self._expr_of(stage, "message", e.pos)
            return self.d.like(expr, _like_pattern(e.text, contains=True))
        if isinstance(e, ast.SCidr):
            expr, typ = self._expr_of(stage, e.field, e.pos)
            try:
                net = str(ipaddress.ip_network(e.cidr.strip(), strict=False))
            except ValueError:
                raise VQLError(f"{e.cidr!r} is not a CIDR", e.pos) from None
            return self.d.ip_in(expr, net, typ)
        if isinstance(e, ast.SIn):
            expr, typ = self._expr_of(stage, e.field, e.pos)
            return "(" + " OR ".join(self.compare(expr, typ, "=", v, e.pos) for v in e.values) + ")"
        if isinstance(e, ast.SCompare):
            expr, typ = self._expr_of(stage, e.field, e.pos)
            return self.compare(expr, typ, e.op, e.value, e.pos)
        raise VQLError("unsupported search expression", getattr(e, "pos", None))

    def compare(self, expr: str, typ: str, op: str, value: str, pos: int) -> str:
        d = self.d
        wildcard = "*" in value
        if typ == "ip":
            if op not in ("=", "!="):
                raise VQLError("address fields compare with = and != (or cidrmatch)", pos)
            if "/" in value:
                try:
                    pred = d.ip_in(expr, str(ipaddress.ip_network(value, strict=False)), "ip")
                except ValueError:
                    raise VQLError(f"{value!r} is not a CIDR", pos) from None
            elif wildcard:
                pred = d.like(d.ip_text(expr), _like_pattern(value), ci=False)
            else:
                try:
                    pred = d.ip_eq(expr, str(ipaddress.ip_address(value)))
                except ValueError:
                    raise VQLError(f"{value!r} is not an IP address", pos) from None
            return pred if op == "=" else f"({expr} IS NOT NULL AND NOT ({pred}))"
        if typ == "uuid":
            if op not in ("=", "!="):
                raise VQLError("id fields compare with = and !=", pos)
            try:
                u = uuid.UUID(value)
            except ValueError:
                raise VQLError(f"{value!r} is not a UUID", pos) from None
            pred = d.uuid_eq(expr, str(u))
            return pred if op == "=" else f"({expr} IS NOT NULL AND NOT ({pred}))"
        if typ == "keywords":
            if op not in ("=", "!="):
                raise VQLError("list fields compare with = and !=", pos)
            pred = d.array_like(expr, _like_pattern(value)) if wildcard else d.array_has(expr, value)
            return pred if op == "=" else f"NOT COALESCE({pred}, {d.false()})"
        if typ in ("long", "number"):
            if wildcard:
                pred = d.like(d.text(expr), _like_pattern(value), ci=False)
                return pred if op == "=" else f"NOT COALESCE({pred}, {d.false()})"
            if not is_number(value):
                raise VQLError(f"{value!r} is not a number", pos)
            num = float(value) if any(c in value for c in ".eE") else int(value)
            sql_op = "<>" if op == "!=" else op
            return f"{expr} {sql_op} {d.param(num, 'float' if isinstance(num, float) else 'int')}"
        if typ == "date":
            t = parse_time(value, self.now, pos)
            return f"{expr} {'<>' if op == '!=' else op} {d.param(t, 'ts')}"
        if typ == "bool":
            if value.lower() not in ("true", "false"):
                raise VQLError("boolean fields compare with true or false", pos)
            pred = f"{expr} = {d.param(value.lower() == 'true', 'bool')}"
            return pred if op == "=" else f"NOT COALESCE({pred}, {d.false()})"
        # keyword / text / document paths
        if op in ("=", "!="):
            pred = d.like(expr, _like_pattern(value)) if wildcard else f"{expr} = {d.param(value, 'str')}"
            return pred if op == "=" else f"({expr} IS NOT NULL AND NOT ({pred}))"
        if is_number(value):
            num = float(value)
            return f"{d.num(expr, typ)} {op} {d.param(num, 'float')}"
        return f"{expr} {op} {d.param(value, 'str')}"

    # --- eval expressions ------------------------------------------------------------
    def expr(self, e: Any, stage: Stage) -> tuple[str, str]:
        d = self.d
        if isinstance(e, ast.EField):
            return self.ref(stage, e.name, e.pos)
        if isinstance(e, ast.ELit):
            v = e.value
            if v is None:
                return "NULL", "unknown"
            if isinstance(v, bool):
                return (d.true() if v else d.false()), "bool"
            if isinstance(v, int):
                return d.param(v, "int"), "number"
            if isinstance(v, float):
                return d.param(v, "float"), "number"
            return d.param(v, "str"), "string"
        if isinstance(e, ast.ENot):
            inner, _ = self.expr(e.item, stage)
            return f"(NOT COALESCE({inner}, {d.false()}))", "bool"
        if isinstance(e, ast.EIn):
            left, lt = self.expr(e.item, stage)
            parts = [self._cmp(left, lt, "=", v, stage, e.pos) for v in e.values]
            return "(" + " OR ".join(parts) + ")", "bool"
        if isinstance(e, ast.EBin):
            if e.op in ("AND", "OR"):
                a, _ = self.expr(e.left, stage)
                b, _ = self.expr(e.right, stage)
                return f"({a} {e.op} {b})", "bool"
            if e.op in ("+", "-", "*", "/"):
                a, at = self.expr(e.left, stage)
                b, bt = self.expr(e.right, stage)
                if e.op == "+" and (at == "string" or bt == "string"):
                    raise VQLError("use a function for strings; + adds numbers", e.pos)
                a, b = d.num(a, at), d.num(b, bt)
                if e.op == "/":
                    return d.div(a, b), "number"
                return f"({a} {e.op} {b})", "number"
            left, lt = self.expr(e.left, stage)
            return self._cmp(left, lt, e.op, e.right, stage, e.pos), "bool"
        if isinstance(e, ast.EFunc):
            return self.func(e, stage)
        raise VQLError("unsupported expression", getattr(e, "pos", None))

    def _cmp(self, left: str, lt: str, op: str, right_node: Any, stage: Stage, pos: int) -> str:
        d = self.d
        sql_op = "<>" if op == "!=" else op
        if isinstance(right_node, ast.ELit) and isinstance(right_node.value, str) and lt in (
                "ip", "date", "uuid", "keywords"):
            # A typed field against a string literal: same rules as the search.
            return self.compare(left, lt, op, right_node.value, pos)
        right, rt = self.expr(right_node, stage)
        if lt in ("long", "number") or rt in ("long", "number"):
            return f"({d.num(left, lt)} {sql_op} {d.num(right, rt)})"
        if lt == "ip" or rt == "ip":
            return f"({d.ip_text(left) if lt == 'ip' else left} {sql_op} {d.ip_text(right) if rt == 'ip' else right})"
        if lt == "bool" or rt == "bool":
            return f"({left} {sql_op} {right})"
        if lt == "date" and rt == "date":
            return f"({left} {sql_op} {right})"
        lt_s = left if lt in ("keyword", "text", "string", "unknown") else d.text(left)
        rt_s = right if rt in ("keyword", "text", "string", "unknown") else d.text(right)
        return f"({lt_s} {sql_op} {rt_s})"

    def func(self, e: ast.EFunc, stage: Stage) -> tuple[str, str]:
        d = self.d
        name, args = e.name, e.args

        def need(lo: int, hi: int | None = None) -> None:
            hi = lo if hi is None else hi
            if not lo <= len(args) <= hi:
                want = str(lo) if lo == hi else f"{lo}-{hi}"
                raise VQLError(f"{name}() takes {want} argument(s)", e.pos)

        def lit_str(node: Any, what: str) -> str:
            if not isinstance(node, ast.ELit) or not isinstance(node.value, str):
                raise VQLError(f"{name}(): {what} must be a quoted string", getattr(node, "pos", e.pos))
            return node.value

        def lit_int(node: Any, what: str) -> int:
            if not isinstance(node, ast.ELit) or not isinstance(node.value, int) or isinstance(node.value, bool):
                raise VQLError(f"{name}(): {what} must be an integer", getattr(node, "pos", e.pos))
            return node.value

        if name in ("lower", "upper"):
            need(1)
            a, at = self.expr(args[0], stage)
            return f"{name.upper()}({d.ip_text(a) if at == 'ip' else d.text(a)})", "keyword"
        if name == "len":
            need(1)
            a, _ = self.expr(args[0], stage)
            return d.length(a), "number"
        if name in ("tostring",):
            need(1)
            a, at = self.expr(args[0], stage)
            return (d.ip_text(a) if at == "ip" else d.text(a)), "keyword"
        if name == "tonumber":
            need(1)
            a, at = self.expr(args[0], stage)
            return d.num(a, at), "number"
        if name in ("floor", "abs"):
            need(1)
            a, at = self.expr(args[0], stage)
            return f"{name}({d.num(a, at)})", "number"
        if name == "round":
            need(1, 2)
            a, at = self.expr(args[0], stage)
            digits = d.param(lit_int(args[1], "digits"), "i32") if len(args) == 2 else None
            return d.round(d.num(a, at), digits), "number"
        if name == "now":
            need(0)
            return d.param(self.now, "ts"), "date"
        if name == "strftime":
            need(2)
            a, at = self.expr(args[0], stage)
            if at != "date":
                raise VQLError("strftime() needs a time field (e.g. ts)", e.pos)
            try:
                return d.strftime(a, lit_str(args[1], "the format")), "keyword"
            except ValueError as exc:
                raise VQLError(str(exc), args[1].pos) from None
        if name in ("isnull", "isnotnull"):
            need(1)
            a, _ = self.expr(args[0], stage)
            return f"({a} IS {'NOT ' if name == 'isnotnull' else ''}NULL)", "bool"
        if name == "like":
            need(2)
            a, at = self.expr(args[0], stage)
            return d.like(d.ip_text(a) if at == "ip" else d.text(a), lit_str(args[1], "the pattern"),
                          ci=False), "bool"
        if name == "cidrmatch":
            need(2)
            cidr = lit_str(args[0], "the CIDR")
            try:
                net = str(ipaddress.ip_network(cidr.strip(), strict=False))
            except ValueError:
                raise VQLError(f"{cidr!r} is not a CIDR", args[0].pos) from None
            a, at = self.expr(args[1], stage)
            return d.ip_in(a, net, at), "bool"
        if name == "substr":
            need(2, 3)
            a, _ = self.expr(args[0], stage)
            start = d.param(lit_int(args[1], "start"), "i32")
            length = d.param(lit_int(args[2], "length"), "i32") if len(args) == 3 else None
            return d.substr(a, start, length), "keyword"
        if name in ("coalesce", "if", "case"):
            if name == "coalesce":
                if not args:
                    raise VQLError("coalesce() needs arguments", e.pos)
                parts = [self.expr(a, stage) for a in args]
                return f"COALESCE({', '.join(self._unify(parts))})", self._utype(parts)
            if name == "if":
                need(3)
                c, _ = self.expr(args[0], stage)
                parts = [self.expr(args[1], stage), self.expr(args[2], stage)]
                a, b = self._unify(parts)
                return f"(CASE WHEN {c} THEN {a} ELSE {b} END)", self._utype(parts)
            if len(args) < 2:
                raise VQLError("case() takes condition, value pairs and an optional default", e.pos)
            conds, values = [], []
            for i in range(0, len(args) - 1, 2):
                conds.append(self.expr(args[i], stage)[0])
                values.append(self.expr(args[i + 1], stage))
            default = self.expr(args[-1], stage) if len(args) % 2 == 1 else ("NULL", "unknown")
            unified = self._unify(values + [default])
            body = " ".join(f"WHEN {c} THEN {v}" for c, v in zip(conds, unified[:-1]))
            return f"(CASE {body} ELSE {unified[-1]} END)", self._utype(values + [default])
        raise VQLError(f"unknown function {name!r}", e.pos)

    def _utype(self, parts: list[tuple[str, str]]) -> str:
        types = {t for _, t in parts if t != "unknown"}
        if len(types) == 1:
            return types.pop()
        if types <= {"number", "long"}:
            return "number"
        return "keyword"

    def _unify(self, parts: list[tuple[str, str]]) -> list[str]:
        types = {t for _, t in parts if t != "unknown"}
        if len(types) <= 1 or types <= {"number", "long"}:
            return [p for p, _ in parts]
        return [p if t == "unknown" else (self.d.ip_text(p) if t == "ip" else self.d.text(p))
                for p, t in parts]

    # --- ordering helpers -----------------------------------------------------------
    def order_sql(self, stage: Stage, *, reverse: bool = False) -> str:
        keys = [(n, desc) for n, desc in self.order if stage.col(n)]
        if not keys and stage.event_shaped and stage.col("ts"):
            keys = [("ts", True)]
            if stage.col("id"):
                keys.append(("id", True))
        parts = []
        for n, desc in keys:
            desc = (not desc) if reverse else desc
            parts.append(f"{self.d.q(n)} {'DESC' if desc else 'ASC'}")
        return ", ".join(parts)

    # --- commands -------------------------------------------------------------------
    def wrap(self, stage: Stage, select: str, rest: str = "", *, cols: list[Col] | None = None,
             event_shaped: bool | None = None) -> Stage:
        a = self.alias()
        sql = f"SELECT {select} FROM ({stage.sql}) AS {a}" + (f" {rest}" if rest else "")
        return Stage(sql, cols if cols is not None else stage.cols,
                     event_shaped=stage.event_shaped if event_shaped is None else event_shaped)

    def select_list(self, cols: list[Col]) -> str:
        return ", ".join(self.d.q(c.name) for c in cols)

    def apply(self, stage: Stage, c: Any, is_last: bool) -> Stage:
        d = self.d
        if isinstance(c, ast.CSearch):
            return self.wrap(stage, "*", "WHERE " + self.search_pred(c.expr, stage))
        if isinstance(c, ast.CWhere):
            pred, _ = self.expr(c.expr, stage)
            return self.wrap(stage, "*", f"WHERE COALESCE({pred}, {d.false()})")
        if isinstance(c, ast.CEval):
            for target, e in c.assignments:
                sql, typ = self.expr(e, stage)
                keep = [col for col in stage.cols if col.name != target]
                stage = self.wrap(stage, ", ".join([self.d.q(col.name) for col in keep]
                                                   + [f"{sql} AS {d.q(target)}"]),
                                  cols=keep + [Col(target, typ)])
                if target not in self.created:
                    self.created.append(target)
            return stage
        if isinstance(c, ast.CFields):
            for f in c.fields:
                self.ref(stage, f, c.pos)
            if c.mode == "keep":
                names = list(c.fields)
                if stage.event_shaped:
                    names = [n for n in ("id", "ts") if stage.col(n) and n not in names] + names
                cols = [stage.col(n) for n in names]
            else:
                cols = [col for col in stage.cols if col.name not in c.fields]
                if not cols:
                    raise VQLError("fields - would remove every column", c.pos)
            self.created = [n for n in self.created if any(col.name == n for col in cols)]
            self.display = [n for n in (c.fields if c.mode == "keep" else [col.name for col in cols])]
            return self.wrap(stage, self.select_list(cols), cols=cols)
        if isinstance(c, ast.CRename):
            cols = list(stage.cols)
            select = {col.name: d.q(col.name) for col in cols}
            for src, dst in c.pairs:
                col = next((x for x in cols if x.name == src), None)
                if col is None:
                    raise VQLError(f"unknown field {src!r} at this point of the pipeline", c.pos,
                                   kind="vql_field")
                cols = [x for x in cols if x.name != dst]
                select.pop(dst, None)
                expr = select.pop(src)
                cols = [Col(dst, col.type) if x.name == src else x for x in cols]
                select[dst] = expr
                if dst not in self.created:
                    self.created.append(dst)
                self.order = [(dst if n == src else n, desc) for n, desc in self.order]
                if self.display is not None:
                    self.display = [x for x in self.display if x != dst]
                    self.display = [dst if x == src else x for x in self.display]
            sel = ", ".join(f"{select[col.name]} AS {d.q(col.name)}" for col in cols)
            return self.wrap(stage, sel, cols=cols)
        if isinstance(c, ast.CStats):
            by_exprs = [self.ref(stage, f, c.pos) for f in c.by]
            select, cols = [], []
            for f, (e, t) in zip(c.by, by_exprs):
                select.append(f"{e} AS {d.q(f)}")
                cols.append(Col(f, t))
            for agg in c.aggs:
                sql, typ = self.agg_sql(agg, stage)
                select.append(f"{sql} AS {d.q(agg.alias)}")
                cols.append(Col(agg.alias, typ))
            rest = ("GROUP BY " + ", ".join(e for e, _ in by_exprs)) if by_exprs else ""
            self.order = [(f, False) for f in c.by]
            self.created = []
            return self.wrap(stage, ", ".join(select), rest, cols=cols, event_shaped=False)
        if isinstance(c, ast.CTimechart):
            ts = stage.col("ts")
            if ts is None or ts.type != "date":
                raise VQLError("timechart needs the event time (ts) - it must come before any stats",
                               c.pos)
            span = c.span_seconds or self.auto_span()
            buckets = (self.latest - self.earliest).total_seconds() / span
            if buckets > MAX_BUCKETS:
                raise VQLError(f"span too small for the time range ({int(buckets)} buckets; max "
                               f"{MAX_BUCKETS})", c.pos)
            select = [f"{d.bucket(d.q('ts'), span)} AS {d.q('_time')}"]
            cols = [Col("_time", "date")]
            group = ["1"]
            if c.by:
                e, t = self.ref(stage, c.by, c.pos)
                select.append(f"{e} AS {d.q(c.by)}")
                cols.append(Col(c.by, t))
                group.append("2")
            for agg in c.aggs:
                sql, typ = self.agg_sql(agg, stage)
                select.append(f"{sql} AS {d.q(agg.alias)}")
                cols.append(Col(agg.alias, typ))
            self.order = [("_time", False)]
            self.created = []
            self.timechart = TimechartPlan(span, c.by, [a.alias for a in c.aggs],
                                           [a.func for a in c.aggs], c.limit)
            return self.wrap(stage, ", ".join(select), "GROUP BY " + ", ".join(group), cols=cols,
                             event_shaped=False)
        if isinstance(c, ast.CSort):
            for f, _ in c.keys:
                self.ref(stage, f, c.pos)
            self.order = list(c.keys)
            return stage
        if isinstance(c, ast.CHead):
            order = self.order_sql(stage)
            return self.wrap(stage, "*", (f"ORDER BY {order} " if order else "")
                             + f"LIMIT {d.param(c.n, 'int')}")
        if isinstance(c, ast.CTail):
            order = self.order_sql(stage, reverse=True)
            if not order:
                raise VQLError("tail needs an order: add | sort first", c.pos)
            inner = self.wrap(stage, "*", f"ORDER BY {order} LIMIT {d.param(c.n, 'int')}")
            return self.wrap(inner, "*")
        if isinstance(c, ast.CDedup):
            keys = [self.ref(stage, f, c.pos)[0] for f in c.fields]
            sql = d.distinct_on(stage.sql, self.alias(), keys, self.order_sql(stage))
            return Stage(sql, stage.cols, event_shaped=stage.event_shaped)
        if isinstance(c, ast.CTop):
            exprs = [self.ref(stage, f, c.pos) for f in c.fields]
            select = [f"{e} AS {d.q(f)}" for f, (e, _) in zip(c.fields, exprs)]
            count = "count()" if d.name == "clickhouse" else "count(*)"
            select += [f"{count} AS {d.q('count')}", f"{d.percent_of_total()} AS {d.q('percent')}"]
            cols = [Col(f, t) for f, (_, t) in zip(c.fields, exprs)] + [Col("count", "long"),
                                                                         Col("percent", "number")]
            not_null = " AND ".join(f"{e} IS NOT NULL" for e, _ in exprs)
            rest = (f"WHERE {not_null} GROUP BY {', '.join(e for e, _ in exprs)} "
                    f"ORDER BY {d.q('count')} {'ASC' if c.rare else 'DESC'}, "
                    + ", ".join(d.q(f) for f in c.fields)
                    + f" LIMIT {d.param(c.n, 'int')}")
            self.order = [("count", not c.rare)] + [(f, False) for f in c.fields]
            self.created = []
            return self.wrap(stage, ", ".join(select), rest, cols=cols, event_shaped=False)
        if isinstance(c, ast.CJoin):
            return self.join(stage, c)
        if isinstance(c, ast.CLookup):
            return self.lookup(stage, c, is_last)
        if isinstance(c, ast.CBin):
            col = stage.col(c.field)
            if col is None:
                raise VQLError(f"unknown field {c.field!r} at this point of the pipeline", c.pos,
                               kind="vql_field")
            if c.is_time:
                expr = d.bucket(d.q(c.field), int(c.span))
                typ = "date"
            else:
                span = d.param(c.span, "float")
                expr = f"(floor({d.num(d.q(c.field), col.type)} / {span}) * {span})"
                typ = "number"
            keep = [x for x in stage.cols if x.name != c.alias]
            sel = ", ".join([d.q(x.name) for x in keep] + [f"{expr} AS {d.q(c.alias)}"])
            if c.alias not in self.created and c.alias != c.field:
                self.created.append(c.alias)
            return self.wrap(stage, sel, cols=keep + [Col(c.alias, typ)])
        raise VQLError(f"unsupported command {getattr(c, 'name', '?')}", getattr(c, "pos", None))

    def agg_sql(self, agg: ast.Agg, stage: Stage) -> tuple[str, str]:
        if agg.field is None:
            return self.d.agg("count", None, "long"), "long"
        e, t = self.ref(stage, agg.field, agg.pos)
        if t == "ip" and agg.func in ("sum", "avg") or agg.func.startswith("p") and t == "ip":
            raise VQLError(f"{agg.func}() needs a numeric field", agg.pos)
        out_t = {"count": "long", "dc": "long", "sum": "number", "avg": "number",
                 "values": "keywords"}.get(agg.func, "number" if agg.func.startswith("p") else t)
        return self.d.agg(agg.func, e, t), out_t

    def auto_span(self) -> int:
        seconds = max(1.0, (self.latest - self.earliest).total_seconds())
        for span in AUTO_SPANS:
            if seconds / span <= 200:
                return span
        return AUTO_SPANS[-1]

    def join(self, stage: Stage, c: ast.CJoin) -> Stage:
        d = self.d
        sub_q = c.sub
        earliest = parse_time(sub_q.earliest[0], self.now, sub_q.earliest[1]) if sub_q.earliest else self.earliest
        latest = parse_time(sub_q.latest[0], self.now, sub_q.latest[1]) if sub_q.latest else self.latest
        if earliest >= latest:
            raise VQLError("subsearch: earliest must be before latest", c.pos, kind="vql_time")
        self.sub_ranges.append((earliest, latest))
        child = Compiler(d, self.org_id, earliest=earliest, latest=latest, now=self.now,
                         max_rows=self.subsearch_max, subsearch_max=self.subsearch_max,
                         depth=self.depth + 1, parent=self)
        sub_stage, sub_cols = child.compile_stage(sub_q, final_limit=self.subsearch_max)
        self.sub_ranges.extend(child.sub_ranges)
        self._alias = child._alias
        for f in c.on:
            self.ref(stage, f, c.pos)
            if not any(col.name == f for col in sub_cols):
                raise VQLError(f"the subsearch has no field {f!r} to join on", c.pos,
                               kind="vql_field")
        # The subsearch's columns overwrite same-named left columns, except the
        # join keys and the event identity (id, ts) of the left side.
        protected = set(c.on) | {"id", "ts"}
        right = [col for col in sub_cols if col.name not in protected]
        right_names = {col.name for col in right}
        left = [col for col in stage.cols if col.name not in right_names]
        la, ra = self.alias(), self.alias()
        select = [f"{la}.{d.q(col.name)} AS {d.q(col.name)}" for col in left]
        select += [f"{ra}.{d.q(col.name)} AS {d.q(col.name)}" for col in right]
        on = " AND ".join(f"{la}.{d.q(f)} = {ra}.{d.q(f)}" for f in c.on)
        kind = "LEFT JOIN" if c.type == "left" else "INNER JOIN"
        sql = (f"SELECT {', '.join(select)} FROM ({stage.sql}) AS {la} {kind} "
               f"({sub_stage}) AS {ra} ON {on}")
        for col in right:
            if col.name not in self.created:
                self.created.append(col.name)
        return Stage(sql, left + right, event_shaped=stage.event_shaped)

    def lookup(self, stage: Stage, c: ast.CLookup, is_last: bool) -> Stage:
        from .lookups import builtin_provider

        provider = builtin_provider(c.table) or hooks.lookup_provider(c.table)
        if provider is None:
            raise VQLError(f"lookup table {c.table!r} is not available on this installation "
                           "(no enabled module provides it)", c.pos, kind="vql_lookup")
        expr, typ = self.ref(stage, c.field, c.pos)
        sql_join = getattr(provider, "sql", None)
        fragment = sql_join(self.d, expr, typ, self.org_id) if sql_join else None
        if fragment is None:
            # Resolved in Python after the query (executor.apply_post_lookups).
            self.post_lookups.append(c)
            self.pending_post = True
            if c.field not in self.post_need:
                self.post_need.append(c.field)
            for name, _t in provider.columns:
                if name not in self.post_cols and stage.col(name) is None:
                    self.post_cols.append(name)
            return stage
        join_sql, columns = fragment
        a, la = self.alias(), self.alias()
        keep = [x for x in stage.cols if x.name not in {n for n, _ in columns}]
        select = [f"{a}.{self.d.q(x.name)} AS {self.d.q(x.name)}" for x in keep]
        select += [f"{la}.{self.d.q(n)} AS {self.d.q(n)}" for n, _ in columns]
        join_sql = join_sql.replace("{value}", f"{a}.{expr}")
        sql = f"SELECT {', '.join(select)} FROM ({stage.sql}) AS {a} {join_sql.replace('{alias}', la)}"
        for n, _ in columns:
            if n not in self.created:
                self.created.append(n)
        return Stage(sql, keep + [Col(n, t) for n, t in columns], event_shaped=stage.event_shaped)

    # --- whole query ------------------------------------------------------------------
    def compile_stage(self, query: ast.Query, *, final_limit: int) -> tuple[str, list[Col]]:
        self.timechart = None
        self.pending_post = False
        self.post_cols: list[str] = []
        self.post_need: list[str] = []
        stage = self.base(query)
        self.display = None
        n = len(query.commands)
        for i, c in enumerate(query.commands):
            if getattr(self, "pending_post", False) and not isinstance(c, ast.CLookup):
                raise VQLError("on this backend, lookup must be the last command", c.pos,
                               kind="vql_lookup")
            stage = self.apply(stage, c, i == n - 1)
            if any(isinstance(c, t) for t in TRANSFORMING):
                self.display = None
        display = self.display
        if stage.event_shaped:
            if display is None:
                display = [x for x in DEFAULT_DISPLAY if stage.col(x)] + [
                    x for x in self.created if stage.col(x) and x not in DEFAULT_DISPLAY]
            names = [x for x in ("id",) if stage.col(x)] + [x for x in display if x != "id"]
            if stage.col("ts") and "ts" not in names:
                names.insert(1 if names and names[0] == "id" else 0, "ts")
            cols = [stage.col(x) for x in names if stage.col(x)]
        else:
            cols = list(stage.cols)
        for need in self.post_need:
            if stage.col(need) and all(x.name != need for x in cols):
                cols.append(stage.col(need))
        order = self.order_sql(stage)
        sql = f"SELECT {self.select_list(cols)} FROM ({stage.sql}) AS {self.alias()}"
        if order:
            sql += f" ORDER BY {order}"
        sql += f" LIMIT {self.d.param(final_limit, 'int')}"
        self.final_cols = cols
        self.event_shaped = stage.event_shaped
        return sql, cols

    def compile(self, query: ast.Query) -> Compiled:
        sql, cols = self.compile_stage(query, final_limit=self.max_rows + 1)
        last = query.commands[-1] if query.commands else None
        if isinstance(last, ast.CTimechart):
            kind = "timechart"
        elif self.event_shaped:
            kind = "events"
        else:
            kind = "table"
        return Compiled(
            sql=sql, params=dict(self.d.params), param_types=dict(self.d.types),
            columns=[c.name for c in cols] + list(self.post_cols), kind=kind, earliest=self.earliest, latest=self.latest,
            commands=[c.name for c in query.commands], stages=sql.count("SELECT "),
            dialect=self.d.name, timechart=self.timechart if kind == "timechart" else None,
            post_lookups=list(self.post_lookups), subsearch_ranges=list(self.sub_ranges))
