"""SQL dialects for the VQL compiler: PostgreSQL and ClickHouse.

A dialect renders expressions; it never sees a user value except through
:meth:`Dialect.param`, which stores the value in the statement's parameter
dict and returns a placeholder (``:p3`` for PostgreSQL via SQLAlchemy
``text()``, ``{p3:String}`` for ClickHouse query parameters). Identifiers
are quoted with :meth:`q` and come only from the field catalogue, validated
names (``[A-Za-z_][A-Za-z0-9_.]*`` / dotted document paths) or generated
aggregate names.
"""
from __future__ import annotations

from typing import Any

#: Columns of uuid type (compared through a cast, never as text).
UUID_COLUMNS = {"id", "source_id", "asset_id", "organization_id"}

_STRFTIME_PG = {"%Y": "YYYY", "%y": "YY", "%m": "MM", "%d": "DD", "%H": "HH24", "%I": "HH12",
                "%M": "MI", "%S": "SS", "%j": "DDD", "%a": "Dy", "%A": "Day", "%b": "Mon",
                "%B": "Month", "%p": "AM", "%F": "YYYY-MM-DD", "%T": "HH24:MI:SS", "%%": "%",
                "%u": "ID", "%w": "D", "%Z": "\"UTC\"", "%z": "\"+0000\""}
_STRFTIME_CH = {"%Y": "%Y", "%y": "%y", "%m": "%m", "%d": "%d", "%H": "%H", "%I": "%I",
                "%M": "%i", "%S": "%S", "%j": "%j", "%a": "%a", "%A": "%W", "%b": "%b",
                "%B": "%M", "%p": "%p", "%F": "%F", "%T": "%T", "%%": "%%", "%u": "%u",
                "%w": "%w", "%Z": "UTC", "%z": "+0000"}


class Dialect:
    name = ""
    table = ""

    def __init__(self) -> None:
        self.params: dict[str, Any] = {}
        self.types: dict[str, str] = {}
        self._n = 0

    # --- identifiers / params -----------------------------------------------
    @staticmethod
    def q(name: str) -> str:
        return '"' + name.replace('"', '""') + '"'

    def _name(self) -> str:
        name = f"p{self._n}"
        self._n += 1
        return name

    def param(self, value: Any, typ: str, *, name: str | None = None) -> str:
        raise NotImplementedError

    # --- expressions every dialect implements --------------------------------
    def doc(self, path: list[str]) -> str:
        raise NotImplementedError

    def text(self, expr: str) -> str:
        raise NotImplementedError

    def num(self, expr: str, typ: str) -> str:
        raise NotImplementedError

    def ip_eq(self, expr: str, ip: str) -> str:
        raise NotImplementedError

    def ip_in(self, expr: str, cidr: str, typ: str) -> str:
        raise NotImplementedError

    def ip_text(self, expr: str) -> str:
        return self.text(expr)

    def like(self, expr: str, pattern: str, ci: bool = True) -> str:
        raise NotImplementedError

    def array_has(self, expr: str, value: str) -> str:
        raise NotImplementedError

    def array_like(self, expr: str, pattern: str) -> str:
        raise NotImplementedError

    def bucket(self, expr: str, span: int) -> str:
        raise NotImplementedError

    def agg(self, fn: str, expr: str | None, typ: str) -> str:
        raise NotImplementedError

    def length(self, expr: str) -> str:
        raise NotImplementedError

    def strftime(self, expr: str, fmt: str) -> str:
        raise NotImplementedError

    def substr(self, expr: str, start: str, length: str | None) -> str:
        raise NotImplementedError

    def round(self, expr: str, digits: str | None) -> str:
        raise NotImplementedError

    def div(self, a: str, b: str) -> str:
        return f"({a} / NULLIF({b}, 0))"

    def uuid_eq(self, expr: str, value: str) -> str:
        raise NotImplementedError

    def percent_of_total(self) -> str:
        return "round(100.0 * count(*) / sum(count(*)) OVER (), 2)"

    def distinct_on(self, inner: str, alias: str, keys: list[str], order: str) -> str:
        raise NotImplementedError

    def true(self) -> str:
        return "TRUE"

    def false(self) -> str:
        return "FALSE"


class PostgresDialect(Dialect):
    name = "postgres"
    table = "security_events"

    def param(self, value: Any, typ: str, *, name: str | None = None) -> str:
        name = name or self._name()
        self.params[name] = value
        self.types[name] = typ
        cast = {"int": "bigint", "float": "double precision", "ts": "timestamptz", "ip": "inet",
                "strs": "text[]", "path": "text[]", "uuid": "uuid", "str": "text",
                "i32": "integer", "bool": "boolean", "nums": "double precision[]",
                "ips": "inet[]"}.get(typ)
        return f"CAST(:{name} AS {cast})" if cast else f":{name}"

    def doc(self, path: list[str]) -> str:
        return f"(doc #>> {self.param(path, 'path')})"

    def text(self, expr: str) -> str:
        return f"CAST({expr} AS text)"

    def ip_text(self, expr: str) -> str:
        return f"host({expr})"

    def num(self, expr: str, typ: str) -> str:
        if typ in ("long", "number"):
            return expr
        if typ == "bool":
            return f"CAST({expr} AS integer)"
        return f"veyrs_try_numeric(CAST({expr} AS text))"

    def ip_eq(self, expr: str, ip: str) -> str:
        return f"{expr} = {self.param(ip, 'ip')}"

    def ip_in(self, expr: str, cidr: str, typ: str) -> str:
        target = expr if typ == "ip" else f"veyrs_try_inet(CAST({expr} AS text))"
        return f"{target} <<= {self.param(cidr, 'ip')}"

    def like(self, expr: str, pattern: str, ci: bool = True) -> str:
        return f"{expr} {'ILIKE' if ci else 'LIKE'} {self.param(pattern, 'str')}"

    def array_has(self, expr: str, value: str) -> str:
        return f"{self.param(value, 'str')} = ANY({expr})"

    def array_like(self, expr: str, pattern: str) -> str:
        return f"EXISTS (SELECT 1 FROM unnest({expr}) AS _t(v) WHERE _t.v ILIKE {self.param(pattern, 'str')})"

    def bucket(self, expr: str, span: int) -> str:
        p = self.param(span, "int")
        return f"to_timestamp(floor(extract(epoch FROM {expr}) / {p}) * {p})"

    def agg(self, fn: str, expr: str | None, typ: str) -> str:
        if fn == "count":
            return "count(*)" if expr is None else f"count({expr})"
        if fn == "dc":
            return f"count(DISTINCT {expr})"
        if fn in ("sum", "avg"):
            return f"{fn}({self.num(expr, typ)})"
        if fn in ("min", "max"):
            inner = expr if typ in ("long", "number", "date", "ip") else expr
            return f"{fn}({inner})"
        if fn.startswith("p"):
            frac = {"p50": "0.5", "p90": "0.9", "p95": "0.95", "p99": "0.99"}[fn]
            return f"percentile_cont({frac}) WITHIN GROUP (ORDER BY {self.num(expr, typ)})"
        if fn == "values":
            t = self.text(expr) if typ != "ip" else self.ip_text(expr)
            return f"(array_agg(DISTINCT {t}) FILTER (WHERE {expr} IS NOT NULL))[1:100]"
        raise ValueError(fn)

    def length(self, expr: str) -> str:
        return f"length({self.text(expr)})"

    def strftime(self, expr: str, fmt: str) -> str:
        return f"to_char({expr} AT TIME ZONE 'UTC', {self.param(_translate(fmt, _STRFTIME_PG, True), 'str')})"

    def substr(self, expr: str, start: str, length: str | None) -> str:
        if length is None:
            return f"substring({self.text(expr)} FROM {start})"
        return f"substring({self.text(expr)} FROM {start} FOR {length})"

    def round(self, expr: str, digits: str | None) -> str:
        if digits is None:
            return f"round(CAST({expr} AS numeric))"
        return f"round(CAST({expr} AS numeric), {digits})"

    def uuid_eq(self, expr: str, value: str) -> str:
        return f"{expr} = {self.param(value, 'uuid')}"

    def distinct_on(self, inner: str, alias: str, keys: list[str], order: str) -> str:
        ks = ", ".join(keys)
        return f"SELECT DISTINCT ON ({ks}) * FROM ({inner}) AS {alias} ORDER BY {ks}" + (
            f", {order}" if order else "")


class ClickHouseDialect(Dialect):
    name = "clickhouse"

    def __init__(self, database: str = "veyrs") -> None:
        super().__init__()
        self.table = f"{database}.security_events"

    _CH_TYPES = {"str": "String", "int": "Int64", "float": "Float64", "ts": "DateTime64(3, 'UTC')",
                 "ip": "String", "strs": "Array(String)", "path": "String", "uuid": "UUID",
                 "i32": "Int32", "bool": "Bool", "nums": "Array(Float64)", "ips": "Array(String)"}

    def param(self, value: Any, typ: str, *, name: str | None = None) -> str:
        name = name or self._name()
        self.params[name] = value
        self.types[name] = typ
        return "{" + name + ":" + self._CH_TYPES.get(typ, "String") + "}"

    def doc(self, path: list[str]) -> str:
        keys = ", ".join(self.param(p, "str") for p in path)
        return (f"nullIf(if(JSONType(doc, {keys}) = 'String', JSONExtractString(doc, {keys}), "
                f"JSONExtractRaw(doc, {keys})), '')")

    def text(self, expr: str) -> str:
        return f"toString({expr})"

    def num(self, expr: str, typ: str) -> str:
        if typ in ("long", "number"):
            return expr
        return f"toFloat64OrNull(toString({expr}))"

    def ip_eq(self, expr: str, ip: str) -> str:
        return f"{expr} = {self.param(ip, 'ip')}"

    def ip_in(self, expr: str, cidr: str, typ: str) -> str:
        return f"isIPAddressInRange(ifNull(toString({expr}), ''), {self.param(cidr, 'str')})"

    def like(self, expr: str, pattern: str, ci: bool = True) -> str:
        return f"{'ilike' if ci else 'like'}({expr}, {self.param(pattern, 'str')})"

    def array_has(self, expr: str, value: str) -> str:
        return f"has({expr}, {self.param(value, 'str')})"

    def array_like(self, expr: str, pattern: str) -> str:
        return f"arrayExists(x -> ilike(x, {self.param(pattern, 'str')}), {expr})"

    def bucket(self, expr: str, span: int) -> str:
        p = self.param(span, "int")
        return f"toDateTime64(intDiv(toUnixTimestamp({expr}), {p}) * {p}, 3, 'UTC')"

    def agg(self, fn: str, expr: str | None, typ: str) -> str:
        if fn == "count":
            return "count()" if expr is None else f"count({expr})"
        if fn == "dc":
            return f"uniqExact({expr})"
        if fn in ("sum", "avg"):
            return f"{fn}({self.num(expr, typ)})"
        if fn in ("min", "max"):
            return f"{fn}({expr})"
        if fn.startswith("p"):
            frac = {"p50": "0.5", "p90": "0.9", "p95": "0.95", "p99": "0.99"}[fn]
            return f"quantile({frac})({self.num(expr, typ)})"
        if fn == "values":
            return f"arraySlice(arraySort(groupUniqArray(toString({expr}))), 1, 100)"
        raise ValueError(fn)

    def length(self, expr: str) -> str:
        return f"lengthUTF8({self.text(expr)})"

    def strftime(self, expr: str, fmt: str) -> str:
        return f"formatDateTime({expr}, {self.param(_translate(fmt, _STRFTIME_CH, False), 'str')}, 'UTC')"

    def substr(self, expr: str, start: str, length: str | None) -> str:
        if length is None:
            return f"substringUTF8({self.text(expr)}, {start})"
        return f"substringUTF8({self.text(expr)}, {start}, {length})"

    def round(self, expr: str, digits: str | None) -> str:
        return f"round({expr})" if digits is None else f"round({expr}, {digits})"

    def uuid_eq(self, expr: str, value: str) -> str:
        return f"{expr} = {self.param(value, 'uuid')}"

    def percent_of_total(self) -> str:
        return "round(100.0 * count() / sum(count()) OVER (), 2)"

    def distinct_on(self, inner: str, alias: str, keys: list[str], order: str) -> str:
        return (f"SELECT * FROM ({inner}) AS {alias}" + (f" ORDER BY {order}" if order else "")
                + f" LIMIT 1 BY {', '.join(keys)}")

    def true(self) -> str:
        return "true"

    def false(self) -> str:
        return "false"


def _translate(fmt: str, table: dict[str, str], quote_literals: bool) -> str:
    """strftime-style format -> the dialect's; unknown % codes are refused."""
    out = []
    i = 0
    literal = []

    def flush() -> None:
        if literal:
            text = "".join(literal)
            out.append('"' + text.replace('"', "") + '"' if quote_literals else text.replace("%", "%%"))
            literal.clear()

    while i < len(fmt):
        if fmt[i] == "%" and i + 1 < len(fmt):
            code = fmt[i:i + 2]
            if code not in table:
                raise ValueError(f"strftime: unsupported directive {code}")
            flush()
            out.append(table[code])
            i += 2
        else:
            literal.append(fmt[i])
            i += 1
    flush()
    return "".join(out)
