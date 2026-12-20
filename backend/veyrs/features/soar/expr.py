"""The playbook expression language: small, total, and unable to reach Python.

Playbook conditions (`severity == 'high' and len(steps.enrich.matches) > 0`)
and parameter templates (`"Phishing from {{ trigger.payload.sender }}"`) are
written by tenants. Running tenant-authored logic inside a multi-tenant
security product is a remote-code-execution surface, so this is NOT `eval`,
not `ast.literal_eval` plus attribute access, and not a template engine. It is
a hand-written tokenizer, a recursive-descent parser producing plain tuples,
and an evaluator that only ever:

* reads **dict keys and list indices** of the JSON context it is given -- there
  is no attribute access, so no `__class__`, no `__globals__`, no method call;
* calls the functions in `FUNCTIONS` (pure, bounded, reviewed);
* stops on budgets: source length, token count, nesting depth, evaluation
  steps, and the size of every string and list it builds. `*` multiplies
  numbers only (no `'a' * 10**9`), and there is no power operator.

Unknown names and missing keys evaluate to `null` rather than raising, so
`exists(trigger.payload.sender)` and `default(x, 'n/a')` work on partial data.
A syntax error raises `ExprError` with the position, at publish time.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import math
import re
from typing import Any

MAX_SOURCE = 2000
MAX_TOKENS = 400
MAX_DEPTH = 40
MAX_STEPS = 20000
MAX_STRING = 100_000
MAX_LIST = 10_000
MAX_INT = 10 ** 18

_TEMPLATE = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)


class ExprError(ValueError):
    def __init__(self, message: str, position: int | None = None):
        self.position = position
        super().__init__(message if position is None else f"{message} (at {position})")


# --------------------------------------------------------------------------
# tokens
# --------------------------------------------------------------------------
_KEYWORDS = {"and", "or", "not", "in", "true", "false", "null", "contains", "startswith",
             "endswith"}
_TWO = {"==", "!=", "<=", ">="}
_ONE = set("<>+-*/%()[],.")


def tokenize(src: str) -> list[tuple[str, Any, int]]:
    if not isinstance(src, str):
        raise ExprError("an expression must be a string")
    if len(src) > MAX_SOURCE:
        raise ExprError(f"expression longer than {MAX_SOURCE} characters")
    out: list[tuple[str, Any, int]] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
            continue
        if c.isdigit():
            j = i
            while j < n and (src[j].isdigit() or src[j] in "._"):
                j += 1
            text = src[i:j].replace("_", "")
            try:
                value: Any = float(text) if "." in text else int(text)
            except ValueError:
                raise ExprError(f"bad number {src[i:j]!r}", i) from None
            if isinstance(value, int) and abs(value) > MAX_INT:
                raise ExprError("number too large", i)
            out.append(("num", value, i))
            i = j
            continue
        if c in "'\"":
            quote, j, buf = c, i + 1, []
            while j < n and src[j] != quote:
                if src[j] == "\\" and j + 1 < n:
                    esc = src[j + 1]
                    buf.append({"n": "\n", "t": "\t", "\\": "\\", "'": "'", '"': '"'}.get(esc, esc))
                    j += 2
                    continue
                buf.append(src[j])
                j += 1
            if j >= n:
                raise ExprError("unterminated string", i)
            out.append(("str", "".join(buf), i))
            i = j + 1
            continue
        if c.isalpha() or c == "_":
            j = i
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            word = src[i:j]
            out.append(("kw" if word in _KEYWORDS else "name", word, i))
            i = j
            continue
        if src[i:i + 2] in _TWO:
            out.append(("op", src[i:i + 2], i))
            i += 2
            continue
        if c in _ONE:
            out.append(("op", c, i))
            i += 1
            continue
        raise ExprError(f"unexpected character {c!r}", i)
    if len(out) > MAX_TOKENS:
        raise ExprError(f"expression has more than {MAX_TOKENS} tokens")
    out.append(("end", None, n))
    return out


# --------------------------------------------------------------------------
# parser -> tuples
# --------------------------------------------------------------------------
class _Parser:
    def __init__(self, tokens: list[tuple[str, Any, int]]):
        self.t = tokens
        self.i = 0
        self.depth = 0

    def peek(self) -> tuple[str, Any, int]:
        return self.t[self.i]

    def take(self) -> tuple[str, Any, int]:
        tok = self.t[self.i]
        self.i += 1
        return tok

    def accept(self, kind: str, value: Any = None) -> bool:
        k, v, _ = self.peek()
        if k == kind and (value is None or v == value):
            self.i += 1
            return True
        return False

    def expect(self, kind: str, value: Any = None) -> tuple[str, Any, int]:
        k, v, pos = self.peek()
        if k != kind or (value is not None and v != value):
            raise ExprError(f"expected {value or kind}, found {v if v is not None else 'end'}", pos)
        return self.take()

    def nest(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ExprError("expression nested too deeply", self.peek()[2])

    def parse(self) -> tuple:
        node = self.or_()
        k, v, pos = self.peek()
        if k != "end":
            raise ExprError(f"unexpected {v!r}", pos)
        return node

    def or_(self) -> tuple:
        node = self.and_()
        while self.accept("kw", "or"):
            node = ("or", node, self.and_())
        return node

    def and_(self) -> tuple:
        node = self.not_()
        while self.accept("kw", "and"):
            node = ("and", node, self.not_())
        return node

    def not_(self) -> tuple:
        if self.accept("kw", "not"):
            self.nest()
            node = ("not", self.not_())
            self.depth -= 1
            return node
        return self.cmp()

    def cmp(self) -> tuple:
        node = self.add()
        while True:
            k, v, _ = self.peek()
            if k == "op" and v in ("==", "!=", "<", "<=", ">", ">="):
                self.take()
                node = ("bin", v, node, self.add())
            elif k == "kw" and v in ("in", "contains", "startswith", "endswith"):
                self.take()
                node = ("bin", v, node, self.add())
            elif k == "kw" and v == "not" and self.t[self.i + 1][:2] == ("kw", "in"):
                self.i += 2
                node = ("not", ("bin", "in", node, self.add()))
            else:
                return node

    def add(self) -> tuple:
        node = self.mul()
        while True:
            k, v, _ = self.peek()
            if k == "op" and v in ("+", "-"):
                self.take()
                node = ("bin", v, node, self.mul())
            else:
                return node

    def mul(self) -> tuple:
        node = self.unary()
        while True:
            k, v, _ = self.peek()
            if k == "op" and v in ("*", "/", "%"):
                self.take()
                node = ("bin", v, node, self.unary())
            else:
                return node

    def unary(self) -> tuple:
        if self.accept("op", "-"):
            self.nest()
            node = ("neg", self.unary())
            self.depth -= 1
            return node
        return self.postfix()

    def postfix(self) -> tuple:
        node = self.atom()
        while True:
            if self.accept("op", "."):
                k, v, pos = self.take()
                if k not in ("name", "kw"):
                    raise ExprError("expected a field name after '.'", pos)
                node = ("get", node, ("lit", v))
            elif self.accept("op", "["):
                self.nest()
                key = self.or_()
                self.depth -= 1
                self.expect("op", "]")
                node = ("get", node, key)
            else:
                return node

    def atom(self) -> tuple:
        k, v, pos = self.take()
        if k in ("num", "str"):
            return ("lit", v)
        if k == "kw":
            if v == "true":
                return ("lit", True)
            if v == "false":
                return ("lit", False)
            if v == "null":
                return ("lit", None)
            raise ExprError(f"unexpected {v!r}", pos)
        if k == "name":
            if self.accept("op", "("):
                if v not in FUNCTIONS:
                    raise ExprError(f"unknown function {v!r}", pos)
                args = []
                self.nest()
                if not self.accept("op", ")"):
                    while True:
                        args.append(self.or_())
                        if self.accept("op", ")"):
                            break
                        self.expect("op", ",")
                self.depth -= 1
                lo, hi = FUNCTIONS[v][1]
                if not lo <= len(args) <= hi:
                    raise ExprError(f"{v}() takes {lo}..{hi} arguments, got {len(args)}", pos)
                return ("call", v, args)
            return ("name", v)
        if k == "op" and v == "(":
            self.nest()
            node = self.or_()
            self.depth -= 1
            self.expect("op", ")")
            return node
        if k == "op" and v == "[":
            items = []
            self.nest()
            if not self.accept("op", "]"):
                while True:
                    items.append(self.or_())
                    if self.accept("op", "]"):
                        break
                    self.expect("op", ",")
            self.depth -= 1
            return ("list", items)
        raise ExprError(f"unexpected {v if v is not None else 'end of expression'}", pos)


_CACHE: dict[str, tuple] = {}


def parse(src: str) -> tuple:
    """Parse (and cache) one expression. Raises ExprError."""
    hit = _CACHE.get(src)
    if hit is not None:
        return hit
    node = _Parser(tokenize(src)).parse()
    if len(_CACHE) > 2000:
        _CACHE.clear()
    _CACHE[src] = node
    return node


# --------------------------------------------------------------------------
# evaluation
# --------------------------------------------------------------------------
class _Budget:
    __slots__ = ("left",)

    def __init__(self, steps: int):
        self.left = steps

    def tick(self) -> None:
        self.left -= 1
        if self.left < 0:
            raise ExprError("expression evaluation budget exceeded")


def _bounded(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_STRING:
        raise ExprError(f"string result longer than {MAX_STRING} characters")
    if isinstance(value, list) and len(value) > MAX_LIST:
        raise ExprError(f"list result longer than {MAX_LIST} items")
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > MAX_INT:
        raise ExprError("integer result too large")
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        raise ExprError("numeric result is not finite")
    return value


def _get(obj: Any, key: Any) -> Any:
    # JSON traversal only. A tuple/object/whatever-else yields null: this is
    # the line that keeps the language from ever touching a Python attribute.
    if isinstance(obj, dict):
        if isinstance(key, str):
            return obj.get(key)
        return None
    if isinstance(obj, list):
        if isinstance(key, bool) or not isinstance(key, int):
            return None
        if -len(obj) <= key < len(obj):
            return obj[key]
        return None
    return None


def _num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _binop(op: str, a: Any, b: Any) -> Any:
    if op == "==":
        return a == b
    if op == "!=":
        return a != b
    if op in ("<", "<=", ">", ">="):
        if not ((_num(a) and _num(b)) or (isinstance(a, str) and isinstance(b, str))):
            return False
        return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
    if op == "in":
        return _contains(b, a)
    if op == "contains":
        return _contains(a, b)
    if op == "startswith":
        return isinstance(a, str) and isinstance(b, str) and a.startswith(b)
    if op == "endswith":
        return isinstance(a, str) and isinstance(b, str) and a.endswith(b)
    if op == "+":
        if _num(a) and _num(b):
            return a + b
        if isinstance(a, str) and isinstance(b, str):
            if len(a) + len(b) > MAX_STRING:
                raise ExprError("string result too long")
            return a + b
        if isinstance(a, list) and isinstance(b, list):
            if len(a) + len(b) > MAX_LIST:
                raise ExprError("list result too long")
            return a + b
        raise ExprError("'+' needs two numbers, two strings or two lists")
    if not (_num(a) and _num(b)):
        raise ExprError(f"'{op}' needs two numbers")
    if op == "-":
        return a - b
    if op == "*":
        return a * b
    if op == "/":
        if b == 0:
            raise ExprError("division by zero")
        return a / b
    if op == "%":
        if b == 0:
            raise ExprError("division by zero")
        return a % b
    raise ExprError(f"unknown operator {op}")


def _contains(container: Any, item: Any) -> bool:
    if isinstance(container, str):
        return isinstance(item, str) and item in container
    if isinstance(container, list):
        return item in container
    if isinstance(container, dict):
        return isinstance(item, str) and item in container
    return False


def _truthy(v: Any) -> bool:
    return bool(v)


def _eval(node: tuple, ctx: dict, budget: _Budget) -> Any:
    budget.tick()
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "name":
        return ctx.get(node[1]) if isinstance(ctx, dict) else None
    if kind == "get":
        return _get(_eval(node[1], ctx, budget), _eval(node[2], ctx, budget))
    if kind == "list":
        return _bounded([_eval(x, ctx, budget) for x in node[1]])
    if kind == "and":
        left = _eval(node[1], ctx, budget)
        return _eval(node[2], ctx, budget) if _truthy(left) else left
    if kind == "or":
        left = _eval(node[1], ctx, budget)
        return left if _truthy(left) else _eval(node[2], ctx, budget)
    if kind == "not":
        return not _truthy(_eval(node[1], ctx, budget))
    if kind == "neg":
        v = _eval(node[1], ctx, budget)
        if not _num(v):
            raise ExprError("'-' needs a number")
        return -v
    if kind == "bin":
        return _bounded(_binop(node[1], _eval(node[2], ctx, budget), _eval(node[3], ctx, budget)))
    if kind == "call":
        fn = FUNCTIONS[node[1]][0]
        args = [_eval(a, ctx, budget) for a in node[2]]
        try:
            return _bounded(fn(*args))
        except ExprError:
            raise
        except (TypeError, ValueError, AttributeError, OverflowError) as exc:
            raise ExprError(f"{node[1]}(): {exc.__class__.__name__}") from None
    raise ExprError(f"unknown node {kind}")


def evaluate(src: str, ctx: dict, *, steps: int = MAX_STEPS) -> Any:
    return _eval(parse(src), ctx, _Budget(steps))


def truth(src: str, ctx: dict) -> bool:
    return _truthy(evaluate(src, ctx))


# --------------------------------------------------------------------------
# templates: "{{ expr }}" inside parameter values
# --------------------------------------------------------------------------
def template_expressions(value: Any) -> list[str]:
    """Every `{{ ... }}` expression inside a (nested) parameter value."""
    out: list[str] = []
    if isinstance(value, str):
        out.extend(m.group(1).strip() for m in _TEMPLATE.finditer(value))
    elif isinstance(value, list):
        for v in value:
            out.extend(template_expressions(v))
    elif isinstance(value, dict):
        for v in value.values():
            out.extend(template_expressions(v))
    return out


def check_template(value: Any) -> list[str]:
    errors = []
    for e in template_expressions(value):
        try:
            parse(e)
        except ExprError as exc:
            errors.append(f"{{{{ {e} }}}}: {exc}")
    return errors


def _text(v: Any) -> str:
    if v is None:
        return ""
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (dict, list)):
        import json

        return json.dumps(v, default=str, sort_keys=True)[:MAX_STRING]
    return str(v)


def render(value: Any, ctx: dict, *, _depth: int = 0) -> Any:
    """Fill templates. A string that is exactly one `{{ expr }}` keeps the
    expression's type (a list stays a list); anything else is interpolated."""
    if _depth > 20:
        raise ExprError("parameter value nested too deeply")
    if isinstance(value, str):
        stripped = value.strip()
        whole = _TEMPLATE.fullmatch(stripped)
        if whole:
            return evaluate(whole.group(1).strip(), ctx)
        if "{{" not in value:
            return value
        out = _TEMPLATE.sub(lambda m: _text(evaluate(m.group(1).strip(), ctx)), value)
        if len(out) > MAX_STRING:
            raise ExprError("rendered text too long")
        return out
    if isinstance(value, list):
        return [render(v, ctx, _depth=_depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: render(v, ctx, _depth=_depth + 1) for k, v in value.items()}
    return value


# --------------------------------------------------------------------------
# functions (pure, bounded)
# --------------------------------------------------------------------------
def _len(x: Any) -> int:
    return len(x) if isinstance(x, (str, list, dict)) else 0


def _str(x: Any) -> str:
    return _text(x)


def _int(x: Any) -> int | None:
    if isinstance(x, bool):
        return int(x)
    if _num(x):
        return int(x)
    if isinstance(x, str) and re.fullmatch(r"\s*-?\d{1,18}\s*", x):
        return int(x)
    return None


def _float(x: Any) -> float | None:
    if _num(x):
        return float(x)
    if isinstance(x, str):
        try:
            v = float(x)
        except ValueError:
            return None
        return v if math.isfinite(v) else None
    return None


def _lower(x: Any) -> Any:
    return x.lower() if isinstance(x, str) else x


def _upper(x: Any) -> Any:
    return x.upper() if isinstance(x, str) else x


def _trim(x: Any) -> Any:
    return x.strip() if isinstance(x, str) else x


def _default(x: Any, y: Any) -> Any:
    return y if x is None or x == "" else x


def _coalesce(*xs: Any) -> Any:
    return next((x for x in xs if x is not None and x != ""), None)


def _as_list(x: Any) -> list:
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def _join(xs: Any, sep: Any = ", ") -> str:
    parts = [_text(x) for x in _as_list(xs)]
    sep = _text(sep)
    # Size BEFORE building: a 10k-item list joined with a 100k separator would
    # allocate a gigabyte before any after-the-fact check could object.
    if sum(len(p) for p in parts) + len(sep) * max(0, len(parts) - 1) > MAX_STRING:
        raise ExprError("join() result too long")
    return sep.join(parts)


def _split(s: Any, sep: Any = ",") -> list:
    if not isinstance(s, str):
        return []
    if not isinstance(sep, str) or not sep:
        raise ExprError("split() needs a non-empty separator")
    parts = [p.strip() for p in s.split(sep)]
    if len(parts) > MAX_LIST:
        raise ExprError("split() result too long")
    return [p for p in parts if p]


def _keys(x: Any) -> list:
    return sorted(x.keys()) if isinstance(x, dict) else []


def _first(x: Any) -> Any:
    xs = _as_list(x)
    return xs[0] if xs else None


def _last(x: Any) -> Any:
    xs = _as_list(x)
    return xs[-1] if xs else None


def _unique(x: Any) -> list:
    seen, out = [], []
    for v in _as_list(x):
        if v not in seen:
            seen.append(v)
            out.append(v)
    return out


def _pluck(xs: Any, key: Any) -> list:
    return [_get(x, key) for x in _as_list(xs)]


def _where(xs: Any, key: Any, value: Any) -> list:
    return [x for x in _as_list(xs) if _get(x, key) == value]


def _numbers(xs: Any) -> list:
    return [v for v in _as_list(xs) if _num(v)]


def _min(*xs: Any) -> Any:
    vals = _numbers(xs[0]) if len(xs) == 1 else _numbers(list(xs))
    return min(vals) if vals else None


def _max(*xs: Any) -> Any:
    vals = _numbers(xs[0]) if len(xs) == 1 else _numbers(list(xs))
    return max(vals) if vals else None


def _sum(xs: Any) -> Any:
    return sum(_numbers(xs))


def _round(x: Any, n: Any = 0) -> Any:
    if not _num(x):
        return None
    digits = _int(n) or 0
    return round(x, max(0, min(10, digits)))


def _ip(x: Any):
    if not isinstance(x, str):
        return None
    try:
        return ipaddress.ip_address(x.strip().split("/")[0])
    except ValueError:
        return None


def _in_cidr(ip: Any, cidr: Any) -> bool:
    addr = _ip(ip)
    if addr is None or not isinstance(cidr, str):
        return False
    try:
        return addr in ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return False


#: "Internal" in the sense a responder means it: RFC 1918, carrier-grade NAT,
#: loopback, link-local and IPv6 unique-local. NOT Python's `is_private`, which
#: also answers True for the documentation ranges and other special blocks.
INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fe80::/10", "fc00::/7"))
DOCUMENTATION_NETS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))


def is_internal(addr) -> bool:  # noqa: ANN001
    return any(addr.version == n.version and addr in n for n in INTERNAL_NETS)


def is_documentation(addr) -> bool:  # noqa: ANN001
    return any(addr.version == n.version and addr in n for n in DOCUMENTATION_NETS)


def _is_private_ip(ip: Any) -> bool:
    addr = _ip(ip)
    return bool(addr is not None and is_internal(addr))


def _is_ip(x: Any) -> bool:
    return _ip(x) is not None


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _parse_ts(x: Any) -> dt.datetime | None:
    if not isinstance(x, str):
        return None
    try:
        t = dt.datetime.fromisoformat(x.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _hours_since(x: Any) -> float | None:
    t = _parse_ts(x)
    if t is None:
        return None
    return round((dt.datetime.now(dt.timezone.utc) - t).total_seconds() / 3600, 3)


def _add_minutes(x: Any, minutes: Any) -> str | None:
    t = _parse_ts(x)
    m = _int(minutes)
    if t is None or m is None or abs(m) > 525600 * 5:
        return None
    return (t + dt.timedelta(minutes=m)).isoformat()


def _exists(x: Any) -> bool:
    return x is not None


def _any(x: Any) -> bool:
    return any(bool(v) for v in _as_list(x))


def _all(x: Any) -> bool:
    return all(bool(v) for v in _as_list(x))


def _replace(s: Any, old: Any, new: Any) -> Any:
    if not (isinstance(s, str) and isinstance(old, str) and isinstance(new, str)) or not old:
        return s
    if s.count(old) * max(1, len(new)) + len(s) > MAX_STRING:
        raise ExprError("replace() result too long")
    return s.replace(old, new)


def _domain_of(x: Any) -> str | None:
    """Host part of an e-mail address or URL (no network lookup)."""
    if not isinstance(x, str) or not x.strip():
        return None
    v = x.strip().lower()
    if "@" in v and "://" not in v:
        v = v.rsplit("@", 1)[1]
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)
    v = v.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    v = v.rsplit("@", 1)[-1].split(":", 1)[0].strip(" <>\"'.")
    return v or None


#: name -> (function, (min args, max args)). Nothing else is callable.
FUNCTIONS: dict[str, tuple[Any, tuple[int, int]]] = {
    "len": (_len, (1, 1)), "count": (_len, (1, 1)),
    "str": (_str, (1, 1)), "int": (_int, (1, 1)), "float": (_float, (1, 1)),
    "bool": (lambda x: bool(x), (1, 1)),
    "lower": (_lower, (1, 1)), "upper": (_upper, (1, 1)), "trim": (_trim, (1, 1)),
    "exists": (_exists, (1, 1)), "default": (_default, (2, 2)), "coalesce": (_coalesce, (1, 8)),
    "list": (_as_list, (1, 1)), "join": (_join, (1, 2)), "split": (_split, (1, 2)),
    "keys": (_keys, (1, 1)), "first": (_first, (1, 1)), "last": (_last, (1, 1)),
    "unique": (_unique, (1, 1)), "pluck": (_pluck, (2, 2)), "where": (_where, (3, 3)),
    "min": (_min, (1, 8)), "max": (_max, (1, 8)), "sum": (_sum, (1, 1)), "round": (_round, (1, 2)),
    "any": (_any, (1, 1)), "all": (_all, (1, 1)),
    "replace": (_replace, (3, 3)),
    "is_ip": (_is_ip, (1, 1)), "in_cidr": (_in_cidr, (2, 2)), "is_private_ip": (_is_private_ip, (1, 1)),
    "domain_of": (_domain_of, (1, 1)),
    "now": (_now, (0, 0)), "hours_since": (_hours_since, (1, 1)), "add_minutes": (_add_minutes, (2, 2)),
}

__all__ = ["ExprError", "FUNCTIONS", "parse", "evaluate", "truth", "render", "check_template",
           "template_expressions", "tokenize"]
