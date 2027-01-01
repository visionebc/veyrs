"""The parser contract shared by every log-format parser.

A parser is a PURE function ``parse(record, ctx) -> dict``:

* ``record`` is one log record: ``str`` for line formats (CEF, syslog,
  key=value) or an already-decoded ``dict`` for JSON formats. A JSON parser
  given a ``str`` decodes it itself.
* ``ctx`` (:class:`ParseContext`) carries the event source's configuration.
* The result is a FLAT dict keyed by normalized dotted field names
  (``veyrs.features.events.fields``): ``"source.ip": "192.0.2.10"``,
  ``"event.severity": 70``, ``"ts": <aware datetime>``. Values are plain
  Python (str / int / float / bool / list[str]; ``labels`` is a dict of str).
  Two reserved keys carry the vendor's own fields into the stored document:
  ``"_ns"`` (dotted namespace, e.g. ``"fortinet.fortiweb"``) and
  ``"_original"`` (dict of the fields as the vendor named them).
* ``"event.dataset"`` is always set. ``"ts"`` is set whenever the record
  carries a timestamp (the pipeline falls back to the receive time).
* A record the parser does not recognise raises :class:`ParseError`; the
  pipeline then stores it with dataset ``unparsed`` and counts a parse error
  for the source. Parsers never touch the database, the network or the clock
  (``ctx.received_at`` is "now").
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import json
from typing import Any, Callable, Union
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

Record = Union[str, dict]
UTC = dt.timezone.utc


class ParseError(ValueError):
    """The record is not in the format this parser reads."""


@dataclasses.dataclass
class ParseContext:
    #: Parser kind configured on the source (`auto` = detect per record).
    kind: str = "auto"
    #: Generic JSON: normalized field name -> JSONPath-lite source expression.
    field_map: dict[str, str] = dataclasses.field(default_factory=dict)
    #: IANA zone for timestamps that carry none (RFC 3164, FortiOS date/time).
    timezone: str = "UTC"
    #: Receive time ("now" for the parser); also supplies the year RFC 3164 lacks.
    received_at: dt.datetime = dataclasses.field(default_factory=lambda: dt.datetime.now(UTC))
    #: Address the record arrived from (syslog sender / HTTP client), or None.
    sender_ip: str | None = None
    #: Dataset forced by the source configuration (generic JSON / webhook).
    dataset: str | None = None
    #: Free per-source options (e.g. {"zeek_log": "conn"}).
    options: dict[str, Any] = dataclasses.field(default_factory=dict)

    def tzinfo(self) -> dt.tzinfo:
        try:
            return ZoneInfo(self.timezone or "UTC")
        except (ZoneInfoNotFoundError, ValueError):
            return UTC


Parser = Callable[[Record, ParseContext], dict]


# --- helpers every parser may use ------------------------------------------

def as_json(record: Record) -> dict:
    """The record as a JSON object, or ParseError."""
    if isinstance(record, dict):
        return record
    text = (record or "").strip()
    if not text.startswith("{"):
        raise ParseError("not a JSON object")
    try:
        value = json.loads(text)
    except ValueError as exc:
        raise ParseError(f"invalid JSON: {exc}") from None
    if not isinstance(value, dict):
        raise ParseError("not a JSON object")
    return value


def to_utc(value: Any, tz: dt.tzinfo = UTC) -> dt.datetime | None:
    """Parse a timestamp (ISO-8601, epoch s/ms/us/ns, datetime) to aware UTC.

    Naive values are interpreted in ``tz``. Returns None for anything that is
    not recognisably a time.
    """
    if value is None or value == "":
        return None
    if isinstance(value, dt.datetime):
        d = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        return epoch_to_utc(value)
    else:
        s = str(value).strip()
        if s.replace(".", "", 1).isdigit():
            return epoch_to_utc(float(s) if "." in s else int(s))
        s = s.replace("Z", "+00:00").replace("z", "+00:00")
        # +0000 -> +00:00 (Suricata, Wazuh)
        if len(s) > 5 and s[-5] in "+-" and s[-4:].isdigit() and s[-3] != ":":
            s = s[:-2] + ":" + s[-2:]
        if " " in s and "T" not in s:
            s = s.replace(" ", "T", 1)
        # Python < 3.12 fromisoformat only takes 3 or 6 fraction digits.
        if "." in s:
            head, _, rest = s.partition(".")
            frac = ""
            i = 0
            while i < len(rest) and rest[i].isdigit():
                frac += rest[i]
                i += 1
            s = head + "." + (frac[:6].ljust(6, "0")) + rest[i:]
        try:
            d = dt.datetime.fromisoformat(s)
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=tz)
    return d.astimezone(UTC)


def epoch_to_utc(value: float | int) -> dt.datetime | None:
    """Epoch in s, ms, us or ns (by magnitude) -> aware UTC."""
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    if v <= 0:
        return None
    if v > 1e17:
        v /= 1e9
    elif v > 1e14:
        v /= 1e6
    elif v > 1e11:
        v /= 1e3
    try:
        return dt.datetime.fromtimestamp(v, UTC)
    except (OverflowError, OSError, ValueError):
        return None


def to_int(value: Any) -> int | None:
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        return int(float(value)) if isinstance(value, str) and "." in value else int(value)
    except (TypeError, ValueError):
        return None


#: Words vendors use for a severity -> VEYRS 0-100.
SEVERITY_WORDS = {
    "emergency": 100, "emerg": 100, "critical": 90, "crit": 90, "very-high": 90, "veryhigh": 90,
    "alert": 85, "high": 75, "error": 60, "err": 60, "medium": 50, "warning": 45, "warn": 45,
    "notice": 30, "low": 25, "information": 15, "informational": 15, "info": 15, "debug": 5,
    "unknown": 0, "none": 0,
}


def severity_word(value: Any, default: int | None = None) -> int | None:
    """'High' / 'notice' / 'very-high' -> 0-100 (None when unknown)."""
    if value is None:
        return default
    return SEVERITY_WORDS.get(str(value).strip().lower().replace(" ", "-"), default)


def scale(value: Any, top: float) -> int | None:
    """Linear map of a 0..top vendor number to 0-100."""
    n = to_int(value)
    if n is None:
        return None
    return max(0, min(100, round(n * 100 / top)))


def compact(d: dict) -> dict:
    """Drop None / empty-string values (parsers return only what they know)."""
    return {k: v for k, v in d.items() if v is not None and v != "" and v != [] and v != {}}


# --- shared helpers for the format parsers ----------------------------------
# (added with the parser set; pure stdlib, no clock, no I/O)

import functools as _functools
import ipaddress as _ipaddress
import re as _re

#: Line formats (CEF, syslog, key=value) are truncated to this many characters
#: before tokenizing; JSON text records may be up to MAX_JSON characters.
MAX_LINE = 64 * 1024
MAX_JSON = 1024 * 1024

#: Placeholder values vendors write for "no value".
EMPTY_WORDS = frozenset({"", "-", "none", "n/a", "na", "null", "nil", "(null)", "undefined"})


def clip(text: str, limit: int = MAX_LINE) -> str:
    """``text`` truncated to ``limit`` characters."""
    return text if len(text) <= limit else text[:limit]


def text_of(record: Any, limit: int = MAX_LINE) -> str:
    """A line record as ``str`` (bytes decoded leniently, clipped), or ParseError."""
    if isinstance(record, (bytes, bytearray)):
        record = bytes(record[: limit * 4]).decode("utf-8", "replace")
    if not isinstance(record, str):
        raise ParseError("expected a text line")
    return clip(record, limit)


def json_of(record: Any) -> dict:
    """Like :func:`as_json`, but also accepts bytes and bounds the text size."""
    if isinstance(record, dict):
        return record
    return as_json(text_of(record, MAX_JSON))


def blank(value: Any) -> bool:
    """None, empty or a vendor placeholder such as ``-`` / ``none`` / ``N/A``."""
    if value is None:
        return True
    if isinstance(value, str):
        return value.strip().lower() in EMPTY_WORDS
    return value == [] or value == {}


def clean(value: Any) -> Any:
    """``value`` (stripped when a string), or None when :func:`blank`."""
    if blank(value):
        return None
    return value.strip() if isinstance(value, str) else value


def first(d: dict, *keys: str) -> Any:
    """The first non-blank value of ``keys`` in ``d`` (None if none)."""
    for k in keys:
        v = d.get(k)
        if not blank(v):
            return v.strip() if isinstance(v, str) else v
    return None


def valid_ip(value: Any) -> str | None:
    """Canonical text of an IPv4/IPv6 address, or None when not an address."""
    if value is None or isinstance(value, bool):
        return None
    s = str(value).strip()
    if not s or len(s) > 64:
        return None
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    try:
        return str(_ipaddress.ip_address(s))
    except ValueError:
        return None


def put_ip(out: dict, field: str, value: Any, fallback: str | None = None) -> None:
    """Set ``out[field]`` to a valid address; an invalid non-blank value goes to
    ``fallback`` (default ``<prefix>.address``, e.g. ``source.address``)."""
    if blank(value) or field in out:
        return
    ip = valid_ip(value)
    if ip is not None:
        out[field] = ip
    else:
        key = fallback or (field[:-3] + ".address" if field.endswith(".ip") else field + "_invalid")
        out.setdefault(key, str(value)[:256])


def to_port(value: Any) -> int | None:
    """A TCP/UDP port (0-65535) or None."""
    n = to_int(value)
    return n if n is not None and 0 <= n <= 65535 else None


def to_count(value: Any) -> int | None:
    """A non-negative integer (bytes, packets) or None."""
    n = to_int(value)
    return n if n is not None and n >= 0 else None


def to_pid(value: Any) -> int | None:
    """A process id: decimal or ``0x`` hex text / int, 0..2**31-1, else None."""
    if isinstance(value, str):
        s = value.strip().lower()
        if s.startswith("0x"):
            try:
                n = int(s[2:], 16) if 0 < len(s) <= 18 else None
            except ValueError:
                n = None
        else:
            n = to_int(s) if len(s) <= 20 else None
    else:
        n = to_int(value)
    return n if n is not None and 0 <= n <= 2**31 - 1 else None


_DATASET_BAD = _re.compile(r"[^a-z0-9_.]+")


def dataset_name(*parts: Any) -> str:
    """``cef.<vendor>.<product>``-style dataset: lower-case, [a-z0-9_.] only."""
    out = []
    for p in parts:
        s = _DATASET_BAD.sub("_", str(p if p is not None else "").strip().lower()[:64])
        s = _re.sub(r"_{2,}", "_", s).strip("_.")
        s = _re.sub(r"\.{2,}", ".", s)
        out.append(s or "unknown")
    return ".".join(out)


def basename(path: Any) -> str | None:
    """Last component of a Windows or POSIX path."""
    if blank(path):
        return None
    s = str(path).strip().rstrip("\\/")
    i = max(s.rfind("\\"), s.rfind("/"))
    return s[i + 1:] or None


def guarded(fn: Callable[..., dict]) -> Callable[..., dict]:
    """Decorator: any unexpected exception inside a parser becomes ParseError
    (hostile input must never surface anything else)."""

    @_functools.wraps(fn)
    def wrapper(record: Record, ctx: ParseContext) -> dict:
        try:
            return fn(record, ctx)
        except ParseError:
            raise
        except Exception as exc:  # noqa: BLE001 - contract: only ParseError (incl. RecursionError)
            raise ParseError(f"{fn.__module__.rsplit('.', 1)[-1]}: {type(exc).__name__}") from None

    return wrapper

