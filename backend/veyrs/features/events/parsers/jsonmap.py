"""Generic JSON with an optional per-source field map.

``ctx.field_map`` is ``{normalized_field: expression}``; each expression is
JSONPath-lite:

* optional leading ``$`` or ``$.`` (the root);
* dotted keys ``a.b.c`` (a bare key is any run of characters other than
  ``.``, ``[``, ``]``, quotes and whitespace);
* bracketed quoted keys ``a["key.with.dots"]`` / ``a['x']`` (backslash
  escapes the quote or a backslash);
* list indices ``a[0]``, negative ``a[-1]``.

No wildcards, slices, filters or evaluation. A missing path yields nothing
(the field is not set). :func:`compile_path` raises ``ValueError`` naming the
character position of a bad expression (the API validates field maps with it);
:func:`extract` returns the value or None.

Values are coerced to the field's catalogue type (``ts``/date -> aware UTC,
long -> int, ip -> valid address else ``<prefix>.address``, keyword/text ->
str, keywords -> list[str], labels -> dict of str); document-only names keep
the JSON value.

Without a field map a conservative default mapping applies: timestamp/
@timestamp/time/ts/event_time -> ts; message/msg -> message; severity/level
(words via severity_word; numbers 0-10 x10, 11-100 as is) ->
event.severity; src_ip/source_ip/client_ip/srcip -> source.ip (+ ports
src_port/source_port/srcport); dst_ip/dest_ip/destination_ip/dstip ->
destination.ip (+ dst_port/dest_port/destination_port/dstport); host/hostname
(strings) -> host.name; user/username (strings) -> user.name; action ->
event.action; outcome -> event.outcome. Keys that already are canonical
dotted names (``{"source.ip": ...}``) and nested ECS objects (``{"source":
{"ip": ...}}``) under known ECS roots pass through and win over the defaults.
Dataset = ``ctx.dataset`` or ``json``; ``_ns`` ``json``; ``_original`` = the
object.
"""
from __future__ import annotations

import functools
from typing import Any

from ..fields import BY_NAME, DOC_PATH_RE
from .base import (
    ParseContext, Record, blank, compact, guarded, json_of, put_ip, scale, severity_word, to_int,
    to_utc,
)

MAX_EXPR = 512
MAX_STEPS = 32
Path = tuple  # tuple[str | int, ...]

_STOP = frozenset(".[]\"' \t\r\n")


def compile_path(expr: str) -> Path:
    """Parse a JSONPath-lite expression into a tuple of keys / indices."""
    if not isinstance(expr, str):
        raise ValueError("path must be a string")
    if not expr.strip():
        raise ValueError("empty path at position 0")
    if len(expr) > MAX_EXPR:
        raise ValueError(f"path longer than {MAX_EXPR} characters at position {MAX_EXPR}")
    s, n, i = expr, len(expr), 0
    steps: list[Any] = []
    if s[0] == "$":
        i = 1
        if i < n and s[i] not in ".[":
            raise ValueError(f"expected '.' or '[' after '$' at position {i}")
        if i < n and s[i] == ".":
            i += 1
            if i >= n:
                raise ValueError(f"expected a key after '$.' at position {i}")
    elif s[0] == ".":
        raise ValueError("unexpected '.' at position 0")
    need_key = i > 1 or (i == 0)
    while i < n:
        if len(steps) >= MAX_STEPS:
            raise ValueError(f"more than {MAX_STEPS} steps at position {i}")
        c = s[i]
        if c == "[":
            i, step = _bracket(s, i)
            steps.append(step)
            need_key = False
        elif c == ".":
            if need_key:
                raise ValueError(f"unexpected '.' at position {i}")
            i += 1
            if i >= n:
                raise ValueError(f"expected a key after '.' at position {i}")
            need_key = True
            if s[i] == "[":
                raise ValueError(f"unexpected '[' after '.' at position {i}")
        elif c in _STOP:
            raise ValueError(f"unexpected {c!r} at position {i}")
        else:
            if not need_key and steps:
                raise ValueError(f"expected '.' or '[' at position {i}")
            j = i
            while j < n and s[j] not in _STOP:
                j += 1
            steps.append(s[i:j])
            i = j
            need_key = False
    if need_key and steps:
        raise ValueError(f"expected a key at position {n}")
    return tuple(steps)


def _bracket(s: str, i: int) -> tuple[int, Any]:
    n = len(s)
    j = i + 1
    if j >= n:
        raise ValueError(f"unterminated '[' at position {i}")
    q = s[j]
    if q in "\"'":
        j += 1
        buf: list[str] = []
        while j < n and s[j] != q:
            if s[j] == "\\" and j + 1 < n:
                buf.append(s[j + 1])
                j += 2
                continue
            buf.append(s[j])
            j += 1
        if j >= n:
            raise ValueError(f"unterminated quoted key starting at position {i + 1}")
        j += 1
        if j >= n or s[j] != "]":
            raise ValueError(f"expected ']' at position {j}")
        return j + 1, "".join(buf)
    k = j
    if k < n and s[k] == "-":
        k += 1
    start = k
    while k < n and s[k].isdigit():
        k += 1
    if k == start:
        raise ValueError(f"expected an index or a quoted key at position {j}")
    if k >= n or s[k] != "]":
        raise ValueError(f"expected ']' at position {k}")
    if k - start > 9:
        raise ValueError(f"index too large at position {start}")
    return k + 1, int(s[j:k])


@functools.lru_cache(maxsize=1024)
def _compiled(expr: str) -> Path:
    return compile_path(expr)


def extract(obj: Any, expr: str | Path) -> Any:
    """The value at ``expr`` in ``obj``, or None when the path is missing/invalid."""
    try:
        steps = _compiled(expr) if isinstance(expr, str) else expr
    except ValueError:
        return None
    cur = obj
    for step in steps:
        if isinstance(step, int):
            if not isinstance(cur, list) or not -len(cur) <= step < len(cur):
                return None
            cur = cur[step]
        else:
            if not isinstance(cur, dict) or step not in cur:
                return None
            cur = cur[step]
    return cur


# --- coercion ------------------------------------------------------------------

def coerce(out: dict, field: str, value: Any, ctx: ParseContext) -> None:
    """Set ``out[field]`` from a JSON value, typed by the field catalogue."""
    if value is None or blank(value) and not isinstance(value, (int, float)):
        return
    if field == "event.severity":
        sev = severity_number(value)
        if sev is not None:
            out[field] = sev
        return
    f = BY_NAME.get(field)
    typ = f.type if f else None
    if typ == "date":
        t = to_utc(value, ctx.tzinfo()) if isinstance(value, (str, int, float)) else None
        if t is not None:
            out[field] = t
    elif typ == "long":
        n = to_int(value) if isinstance(value, (str, int, float)) else None
        if n is not None and (f.min_value is None or n >= f.min_value) \
                and (f.max_value is None or n <= f.max_value):
            out[field] = n
    elif typ == "ip":
        if isinstance(value, str):
            put_ip(out, field, value)
    elif typ in ("keyword", "text"):
        if isinstance(value, (str, int, float, bool)):
            out[field] = str(value)[:32768]
    elif typ == "keywords":
        if isinstance(value, list):
            out[field] = [str(v) for v in value[:256] if isinstance(v, (str, int, float))]
        elif isinstance(value, (str, int)):
            out[field] = [str(value)]
    elif typ == "bool":
        if isinstance(value, bool):
            out[field] = value
        elif isinstance(value, str) and value.lower() in ("true", "false", "1", "0", "yes", "no"):
            out[field] = value.lower() in ("true", "1", "yes")
    elif typ == "object":
        if isinstance(value, dict):
            out[field] = {str(k)[:128]: str(v) for k, v in list(value.items())[:256]
                          if not isinstance(v, (dict, list))}
    else:
        out[field] = value


def severity_number(value: Any) -> int | None:
    """Word -> severity_word; number 0-10 -> x10, 11-100 -> as is."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and not value.strip().lstrip("-").replace(".", "", 1).isdigit():
        return severity_word(value)
    n = to_int(value)
    if n is None or n < 0:
        return None
    if n <= 10:
        return scale(n, 10)
    return n if n <= 100 else None


def valid_field_name(name: Any) -> bool:
    """A field-map target the pipeline accepts."""
    return (isinstance(name, str) and not name.startswith("_")
            and (name in ("ts", "labels", "message") or bool(DOC_PATH_RE.match(name))))


# --- defaults ------------------------------------------------------------------

ECS_ROOTS = frozenset({
    "agent", "client", "cloud", "container", "destination", "dns", "event", "file", "group",
    "host", "http", "labels", "log", "network", "observer", "process", "rule", "server",
    "service", "source", "threat", "tls", "url", "user", "user_agent", "winlog", "email",
    "registry", "vulnerability",
})
CANONICAL = frozenset(BY_NAME) | frozenset({
    "event.code", "event.provider", "event.reason", "source.domain", "source.bytes",
    "source.packets", "destination.domain", "destination.bytes", "destination.packets",
    "network.transport", "network.application", "user.target.name", "group.name",
    "service.name", "agent.name", "agent.id", "rule.category",
})
SYSTEM = frozenset(f.name for f in BY_NAME.values() if f.system) | {"event.dataset"}

_DEFAULTS = (
    ("ts", ("@timestamp", "timestamp", "time", "ts", "event_time", "eventTime")),
    ("message", ("message", "msg")),
    ("event.severity", ("severity", "level")),
    ("source.ip", ("src_ip", "source_ip", "client_ip", "srcip")),
    ("source.port", ("src_port", "source_port", "srcport")),
    ("destination.ip", ("dst_ip", "dest_ip", "destination_ip", "dstip")),
    ("destination.port", ("dst_port", "dest_port", "destination_port", "dstport")),
    ("host.name", ("hostname", "host")),
    ("user.name", ("username", "user")),
    ("event.action", ("action",)),
    ("event.outcome", ("outcome",)),
)


def default_map(obj: dict, ctx: ParseContext) -> dict:
    out: dict[str, Any] = {}
    for field, keys in _DEFAULTS:
        for k in keys:
            v = obj.get(k)
            if v is None or isinstance(v, (dict, list)):
                continue
            before = len(out)
            coerce(out, field, v, ctx)
            if len(out) > before:
                break
    return out


def passthrough(obj: dict, ctx: ParseContext) -> dict:
    """Canonical dotted keys and nested ECS objects, typed."""
    out: dict[str, Any] = {}
    for k, v in obj.items():
        if not isinstance(k, str):
            continue
        if "." in k and (k in CANONICAL or k.split(".", 1)[0] in ECS_ROOTS) and DOC_PATH_RE.match(k):
            if k == "event.severity" and isinstance(v, (int, float)) and not isinstance(v, bool) \
                    and 0 <= v <= 100:
                out[k] = int(v)          # already the VEYRS 0-100 scale
            elif k not in SYSTEM:
                coerce(out, k, v, ctx)
        elif k in ECS_ROOTS and isinstance(v, dict):
            if k == "labels":
                coerce(out, "labels", v, ctx)
                continue
            for name, leaf in _flatten(k, v, 0):
                if name == "event.severity" and isinstance(leaf, (int, float)) \
                        and not isinstance(leaf, bool) and 0 <= leaf <= 100:
                    out[name] = int(leaf)
                elif name not in SYSTEM and DOC_PATH_RE.match(name):
                    coerce(out, name, leaf, ctx)
    return out


def _flatten(prefix: str, d: dict, depth: int):
    if depth > 6:
        return
    for k, v in list(d.items())[:512]:
        if not isinstance(k, str) or not k:
            continue
        name = f"{prefix}.{k}"
        if isinstance(v, dict):
            yield from _flatten(name, v, depth + 1)
        else:
            yield name, v


def apply_field_map(obj: dict, field_map: dict, ctx: ParseContext) -> dict:
    out: dict[str, Any] = {}
    for field, expr in (field_map or {}).items():
        if not valid_field_name(field) or field in SYSTEM or not isinstance(expr, str):
            continue
        coerce(out, field, extract(obj, expr), ctx)
    return out


@guarded
def parse_json(record: Record, ctx: ParseContext) -> dict:
    obj = json_of(record)
    if ctx.field_map:
        out = apply_field_map(obj, ctx.field_map, ctx)
    else:
        out = default_map(obj, ctx)
        out.update(passthrough(obj, ctx))
    out["event.dataset"] = ctx.dataset or "json"
    out = compact(out)
    out["_ns"] = "json"
    out["_original"] = obj
    return out


parse = parse_json

__all__ = ["compile_path", "extract", "coerce", "parse_json", "valid_field_name"]
