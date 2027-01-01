"""Detection logic trees: the compiled form of a Sigma detection.

A tree is built from a handful of node types (``And``, ``Or``, ``Not``,
``AtLeast``, ``Match``, ``Const``) and has two back ends:

* :func:`to_vql` renders it as a VQL ``where`` expression, so the events
  module's compiler turns it into parameterized SQL (values never reach SQL
  text). Sigma matching is case-insensitive, so string comparisons are made
  on ``lower(field)``; wildcards become ``like()`` patterns.
* :func:`evaluate` interprets it in Python on one result row. The engine
  uses it only where VQL has no equivalent (regular expressions): the regex
  leaf is relaxed in SQL (``true`` where it is not negated, ``false`` under a
  ``not``) so the SQL returns a superset, and the rows are re-checked here.

Values are compared as text the way PostgreSQL renders them
(``doc #>> path``), so both back ends agree on numbers and booleans.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import json
import re
import signal
import subprocess
import sys
import time
from typing import Any, Callable

MAX_REGEX = 1000
MAX_VALUE = 10000
#: Time one row, and all rows of one call, may take in :func:`evaluate_rows`.
ROW_SECONDS = 0.25
TOTAL_SECONDS = 20.0


# --------------------------------------------------------------------------
# patterns (Sigma wildcards)
# --------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class Pattern:
    """A string with Sigma wildcards: parts are ("lit", s) | ("any",) | ("one",)."""

    parts: tuple
    cased: bool = False

    @classmethod
    def literal(cls, text: str, cased: bool = False) -> "Pattern":
        return cls((("lit", text),) if text else (), cased)

    @classmethod
    def parse(cls, text: str, cased: bool = False) -> "Pattern":
        r"""Sigma escaping: ``\*`` ``\?`` ``\\`` are literals, a lone ``\`` is literal."""
        parts: list = []
        buf: list[str] = []
        i = 0
        while i < len(text):
            c = text[i]
            if c == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
                buf.append(text[i + 1])
                i += 2
                continue
            if c in "*?":
                if buf:
                    parts.append(("lit", "".join(buf)))
                    buf = []
                parts.append(("any",) if c == "*" else ("one",))
            else:
                buf.append(c)
            i += 1
        if buf:
            parts.append(("lit", "".join(buf)))
        return cls(tuple(parts), cased)

    def wrap(self, prefix_any: bool, suffix_any: bool) -> "Pattern":
        parts = list(self.parts)
        if prefix_any and (not parts or parts[0] != ("any",)):
            parts.insert(0, ("any",))
        if suffix_any and (not parts or parts[-1] != ("any",)):
            parts.append(("any",))
        return Pattern(tuple(parts), self.cased)

    @property
    def has_wildcards(self) -> bool:
        return any(p[0] != "lit" for p in self.parts)

    def text(self) -> str:
        return "".join(p[1] if p[0] == "lit" else ("*" if p[0] == "any" else "?") for p in self.parts)

    def like(self) -> str:
        """SQL LIKE pattern (backslash escapes), lower-cased unless cased."""
        out = []
        for p in self.parts:
            if p[0] == "any":
                out.append("%")
            elif p[0] == "one":
                out.append("_")
            else:
                s = p[1] if self.cased else p[1].lower()
                out.append(s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
        return "".join(out)

    def regex(self) -> re.Pattern:
        body = "".join(".*" if p[0] == "any" else "." if p[0] == "one" else re.escape(p[1])
                       for p in self.parts)
        return re.compile(body, re.DOTALL | (0 if self.cased else re.IGNORECASE))

    def as_json(self) -> dict:
        return {"parts": [list(p) for p in self.parts], "cased": self.cased}

    @classmethod
    def from_json(cls, d: dict) -> "Pattern":
        return cls(tuple(tuple(p) for p in d.get("parts", [])), bool(d.get("cased")))


# --------------------------------------------------------------------------
# nodes
# --------------------------------------------------------------------------
@dataclasses.dataclass
class And:
    items: list


@dataclasses.dataclass
class Or:
    items: list


@dataclasses.dataclass
class Not:
    item: Any


@dataclasses.dataclass
class AtLeast:
    n: int
    items: list


@dataclasses.dataclass
class Const:
    value: bool


@dataclasses.dataclass
class Match:
    """One comparison of a (possibly coalesced) field.

    ``op``: ``pattern`` (value: Pattern), ``re`` (value: regex text, flags),
    ``cidr`` (value: network text), ``null``, ``exists`` (value: bool),
    ``cmp`` (cmp: lt|lte|gt|gte, value: number), ``fieldref`` (value: tuple of
    field names).
    """

    fields: tuple
    op: str
    value: Any = None
    cmp: str | None = None
    flags: str = ""


Node = Any
_CMP = {"lt": "<", "lte": "<=", "gt": ">", "gte": ">="}


def simplify(node: Node) -> Node:
    if isinstance(node, (And, Or)):
        items = [simplify(x) for x in node.items]
        kind = type(node)
        flat: list = []
        for x in items:
            if isinstance(x, kind):
                flat.extend(x.items)
            else:
                flat.append(x)
        absorbing = isinstance(node, Or)
        if any(isinstance(x, Const) and x.value is absorbing for x in flat):
            return Const(absorbing)
        flat = [x for x in flat if not isinstance(x, Const)]
        if not flat:
            return Const(not absorbing)
        return flat[0] if len(flat) == 1 else kind(flat)
    if isinstance(node, Not):
        inner = simplify(node.item)
        if isinstance(inner, Const):
            return Const(not inner.value)
        if isinstance(inner, Not):
            return inner.item
        return Not(inner)
    if isinstance(node, AtLeast):
        items = [simplify(x) for x in node.items]
        if node.n <= 1:
            return simplify(Or(items))
        if node.n >= len(items):
            return simplify(And(items))
        return AtLeast(node.n, items)
    return node


def fields_of(node: Node) -> list[str]:
    out: list[str] = []

    def add(names) -> None:  # noqa: ANN001
        for n in names:
            if n not in out:
                out.append(n)

    def walk(n: Node) -> None:
        if isinstance(n, (And, Or, AtLeast)):
            for x in n.items:
                walk(x)
        elif isinstance(n, Not):
            walk(n.item)
        elif isinstance(n, Match):
            add(n.fields)
            if n.op == "fieldref":
                add(n.value)

    walk(node)
    return out


def needs_python(node: Node) -> bool:
    if isinstance(node, (And, Or, AtLeast)):
        return any(needs_python(x) for x in node.items)
    if isinstance(node, Not):
        return needs_python(node.item)
    return isinstance(node, Match) and node.op == "re"


# --------------------------------------------------------------------------
# VQL back end
# --------------------------------------------------------------------------
def vql_string(value: str) -> str:
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _field_expr(fields: tuple) -> str:
    if len(fields) == 1:
        return fields[0]
    return "coalesce(" + ", ".join(fields) + ")"


def to_vql(node: Node, positive: bool = True) -> str:
    """A VQL boolean expression for ``| where``."""
    if isinstance(node, Const):
        return "true" if node.value else "false"
    if isinstance(node, And):
        return "(" + " AND ".join(to_vql(x, positive) for x in node.items) + ")"
    if isinstance(node, Or):
        return "(" + " OR ".join(to_vql(x, positive) for x in node.items) + ")"
    if isinstance(node, Not):
        return "(NOT " + to_vql(node.item, not positive) + ")"
    if isinstance(node, AtLeast):
        # A regex leaf cannot be relaxed inside a count without changing it.
        terms = " + ".join(f"if({to_vql(x, positive)}, 1, 0)" for x in node.items)
        return f"(({terms}) >= {int(node.n)})"
    if not isinstance(node, Match):
        raise TypeError(f"not a logic node: {node!r}")
    f = _field_expr(node.fields)
    if node.op == "pattern":
        pat: Pattern = node.value
        target = f"tostring({f})" if pat.cased else f"lower({f})"
        if not pat.has_wildcards:
            lit = pat.text() if pat.cased else pat.text().lower()
            return f"({target} = {vql_string(lit)})"
        return f"like({target}, {vql_string(pat.like())})"
    if node.op == "re":
        return "true" if positive else "false"
    if node.op == "cidr":
        return f"cidrmatch({vql_string(node.value)}, {f})"
    if node.op == "null":
        return f"isnull({f})"
    if node.op == "exists":
        return f"isnotnull({f})" if node.value else f"isnull({f})"
    if node.op == "cmp":
        num = node.value
        lit = repr(float(num)) if isinstance(num, float) else str(int(num))
        return f"(tonumber({f}) {_CMP[node.cmp]} {lit})"
    if node.op == "fieldref":
        g = _field_expr(tuple(node.value))
        return f"(lower({f}) = lower({g}))" if not node.flags else f"(tostring({f}) = tostring({g}))"
    raise ValueError(f"unknown match op {node.op!r}")


# --------------------------------------------------------------------------
# Python back end
# --------------------------------------------------------------------------
def as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, dict)):
        return json.dumps(value, separators=(", ", ": "), default=str)
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _coalesce(get: Callable[[str], Any], fields: tuple) -> Any:
    for f in fields:
        v = get(f)
        if v is not None and v != "":
            return v
    for f in fields:
        v = get(f)
        if v is not None:
            return v
    return None


_regex_cache: dict[tuple[str, str], re.Pattern] = {}


def compile_regex(text: str, flags: str = "") -> re.Pattern:
    key = (text, flags)
    rx = _regex_cache.get(key)
    if rx is None:
        if len(text) > MAX_REGEX:
            raise ValueError(f"regular expression longer than {MAX_REGEX} characters")
        f = 0
        for c in flags:
            f |= {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}[c]
        rx = re.compile(text, f)
        if len(_regex_cache) > 2000:
            _regex_cache.clear()
        _regex_cache[key] = rx
    return rx


def evaluate(node: Node, get: Callable[[str], Any]) -> bool:
    if isinstance(node, Const):
        return node.value
    if isinstance(node, And):
        return all(evaluate(x, get) for x in node.items)
    if isinstance(node, Or):
        return any(evaluate(x, get) for x in node.items)
    if isinstance(node, Not):
        return not evaluate(node.item, get)
    if isinstance(node, AtLeast):
        return sum(1 for x in node.items if evaluate(x, get)) >= node.n
    m: Match = node
    raw = _coalesce(get, m.fields)
    if m.op == "null":
        return raw is None
    if m.op == "exists":
        return (raw is not None) is bool(m.value)
    value = as_text(raw)
    if value is None:
        return False
    value = value[:MAX_VALUE]
    if m.op == "pattern":
        pat: Pattern = m.value
        return bool(pat.regex().fullmatch(value))
    if m.op == "re":
        return bool(compile_regex(m.value, m.flags).search(value))
    if m.op == "cidr":
        try:
            return ipaddress.ip_address(value.strip()) in ipaddress.ip_network(m.value, strict=False)
        except ValueError:
            return False
    if m.op == "cmp":
        try:
            v = float(value)
        except ValueError:
            return False
        n = float(m.value)
        return {"lt": v < n, "lte": v <= n, "gt": v > n, "gte": v >= n}[m.cmp]
    if m.op == "fieldref":
        other = as_text(_coalesce(get, tuple(m.value)))
        if other is None:
            return False
        return value == other if m.flags else value.lower() == other.lower()
    raise ValueError(f"unknown match op {m.op!r}")


def evaluate_rows(node: Node, rows: list[dict]) -> list[bool | None]:
    """:func:`evaluate` for each row; ``None`` where a row ran out of time.

    In a child process (this file run as a script): ``re`` holds the interpreter
    lock while it matches, so a slow pattern would stop every thread of the
    caller, and only a signal in a main thread can interrupt it.
    """
    if not rows:
        return []
    names = fields_of(node)
    job = {"logic": to_json(node), "rows": [{f: r.get(f) for f in names} for r in rows]}
    out = subprocess.run(
        [sys.executable, "-I", __file__], capture_output=True, text=True, check=True,
        input=json.dumps(job, default=as_text), timeout=TOTAL_SECONDS + 60)
    return json.loads(out.stdout)


def _child() -> None:
    def late(*_: Any) -> None:
        raise TimeoutError

    signal.signal(signal.SIGALRM, late)
    job = json.load(sys.stdin)
    node = from_json(job["logic"])
    deadline = time.monotonic() + TOTAL_SECONDS
    out: list[bool | None] = []
    for row in job["rows"]:
        verdict = None
        if time.monotonic() < deadline:
            try:
                signal.setitimer(signal.ITIMER_REAL, ROW_SECONDS)
                verdict = evaluate(node, row.get)
                signal.setitimer(signal.ITIMER_REAL, 0)
            except TimeoutError:
                pass
        out.append(verdict)
    json.dump(out, sys.stdout)


# --------------------------------------------------------------------------
# serialisation (stored in the immutable rule version)
# --------------------------------------------------------------------------
def to_json(node: Node) -> dict:
    if isinstance(node, Const):
        return {"t": "const", "v": node.value}
    if isinstance(node, (And, Or)):
        return {"t": "and" if isinstance(node, And) else "or", "items": [to_json(x) for x in node.items]}
    if isinstance(node, Not):
        return {"t": "not", "item": to_json(node.item)}
    if isinstance(node, AtLeast):
        return {"t": "atleast", "n": node.n, "items": [to_json(x) for x in node.items]}
    m: Match = node
    value = m.value.as_json() if isinstance(m.value, Pattern) else (
        list(m.value) if isinstance(m.value, tuple) else m.value)
    return {"t": "match", "fields": list(m.fields), "op": m.op, "value": value, "cmp": m.cmp,
            "flags": m.flags}


def from_json(d: dict) -> Node:
    t = d.get("t")
    if t == "const":
        return Const(bool(d["v"]))
    if t == "and":
        return And([from_json(x) for x in d["items"]])
    if t == "or":
        return Or([from_json(x) for x in d["items"]])
    if t == "not":
        return Not(from_json(d["item"]))
    if t == "atleast":
        return AtLeast(int(d["n"]), [from_json(x) for x in d["items"]])
    if t == "match":
        value = d.get("value")
        if d["op"] == "pattern":
            value = Pattern.from_json(value)
        elif d["op"] == "fieldref":
            value = tuple(value)
        return Match(tuple(d["fields"]), d["op"], value, d.get("cmp"), d.get("flags") or "")
    raise ValueError(f"bad logic node {t!r}")


if __name__ == "__main__":
    _child()
