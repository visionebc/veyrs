"""Syslog: RFC 5424 and RFC 3164 (BSD) lines.

RFC 5424::

    <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA [MSG]

``-`` is the nil value of every header field; STRUCTURED-DATA is ``-`` or one
or more ``[sd-id name="value" ...]`` elements (``\\"``, ``\\\\`` and ``\\]``
escapes inside values); MSG may start with a UTF-8 BOM (removed).

RFC 3164 (and what devices really send)::

    <PRI>Mmm dd hh:mm:ss HOSTNAME TAG[PID]: MSG

The year is missing: it is taken from ``ctx.received_at`` and moved one year
back when the result would be more than one day in the future (December lines
received in January). The time is in ``ctx.tzinfo()``. Tolerated: a missing
hostname (``<13>Jan  5 10:00:00 sshd[42]: ...``), a year after the day
(``Jan 15 2024 10:00:00``), fractional seconds, an ISO-8601 timestamp instead
of the BSD one, a missing TAG, a line without ``<PRI>`` that starts with a
timestamp (file shipping), and a ``<PRI>`` directly followed by the message
(FortiOS sends ``<189>date=... time=...``).

Output: ``ts``, ``host.name``, ``syslog.facility`` / ``syslog.severity``
(numbers from PRI), ``event.severity`` (syslog severity 0..7 ->
100/90/80/60/45/30/15/5), ``syslog.appname`` and ``process.name`` (APP-NAME or
TAG), ``process.pid`` (numeric PROCID), ``syslog.msgid``, ``message`` = MSG,
``labels`` = structured data flattened as ``<sd-id>.<name>``. Dataset is
always ``syslog`` (the APP-NAME is in ``syslog.appname``, so per-program
datasets are not needed for searching). ``_original`` = the header fields as
read plus ``structured_data`` (``{sd-id: {name: value}}``).

:func:`split_header` is shared with the registry, which uses it to unwrap
CEF / FortiOS key=value / JSON payloads carried inside syslog.
"""
from __future__ import annotations

import datetime as dt
import re
from typing import Any

from .base import ParseContext, ParseError, Record, UTC, clean, guarded, text_of, to_utc

#: Syslog severity 0..7 -> VEYRS 0-100.
SEVERITY_MAP = {0: 100, 1: 90, 2: 80, 3: 60, 4: 45, 5: 30, 6: 15, 7: 5}

_MONTHS = {m: i for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}

_PRI_RE = re.compile(r"<(\d{1,3})>")
_BSD_RE = re.compile(
    r"([A-Za-z]{3}) {1,2}(\d{1,2}) (?:(\d{4}) )?(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?: +|$)")
_ISO_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|z|[+-]\d{2}:?\d{2})?)(?: +|$)")
#: TAG[PID]: — the colon must be followed by a space or the end ("CEF:0|" is not a tag).
_TAG_RE = re.compile(r"([A-Za-z0-9_%][A-Za-z0-9_.\-/%]{0,47})(?:\[([^\]\s]{1,24})\])?:(?: +|$)")
_NO_HOST_PREFIXES = ("CEF:", "LEEF:", "{", "[")


def split_header(line: str, ctx: ParseContext | None = None) -> tuple[dict, str] | None:
    """(header fields as normalized keys, MSG) of a syslog line, or None.

    Keys: ``syslog.priority``, ``syslog.facility``, ``syslog.severity``,
    ``syslog.version``, ``syslog.timestamp`` (as written), ``ts`` (only when
    ``ctx`` is given, or the timestamp carries its own year and zone),
    ``host.name``, ``syslog.appname``, ``process.name``, ``process.pid``,
    ``syslog.procid``, ``syslog.msgid``, ``syslog.structured_data``.
    """
    if not isinstance(line, str):
        return None
    s = line.lstrip("﻿ \t").rstrip("\r\n")
    hdr: dict[str, Any] = {}
    m = _PRI_RE.match(s)
    if m:
        pri = int(m.group(1))
        if pri > 191:
            return None
        hdr["syslog.priority"] = pri
        hdr["syslog.facility"] = pri // 8
        hdr["syslog.severity"] = pri % 8
        s = s[m.end():]
        if len(s) > 2 and s[0] in "123456789" and (s[1] == " " or (s[1].isdigit() and s[2] == " ")):
            got = _split_5424(s, hdr)
            if got is not None:
                return got
    rest = _timestamp(s, hdr, ctx)
    if rest is None:
        if "syslog.priority" not in hdr:
            return None
        return hdr, s  # <PRI> directly followed by the message
    return hdr, _host_tag(rest, hdr)


def _split_5424(s: str, hdr: dict) -> tuple[dict, str] | None:
    parts = s.split(" ", 6)
    if len(parts) < 7:
        if len(parts) == 6:
            parts.append("-")
        else:
            return None
    version, ts, host, app, procid, msgid, rest = parts
    stamp = None
    if ts != "-":
        stamp = to_utc(ts)
        if stamp is None or "T" not in ts:
            return None
    hdr["syslog.version"] = int(version)
    if stamp is not None:
        hdr["syslog.timestamp"] = ts
        hdr["ts"] = stamp
    _set(hdr, "host.name", host)
    if clean(app):
        hdr["syslog.appname"] = app
        hdr["process.name"] = app
    _procid(hdr, procid)
    _set(hdr, "syslog.msgid", msgid)
    sd, msg = _structured_data(rest)
    if sd:
        hdr["syslog.structured_data"] = sd
    if msg.startswith("﻿"):
        msg = msg[1:]
    return hdr, msg


def _structured_data(s: str) -> tuple[dict[str, dict[str, str]], str]:
    """Parse ``-`` or ``[id k="v" ...]...``; malformed SD is left in the message."""
    if s == "-" or s.startswith("- "):
        return {}, s[2:]
    if not s.startswith("["):
        return {}, s
    n = len(s)
    i = 0
    sd: dict[str, dict[str, str]] = {}
    while i < n and s[i] == "[" and len(sd) < 64:
        j = i + 1
        while j < n and s[j] not in " ]":
            j += 1
        sd_id = s[i + 1:j]
        params: dict[str, str] = {}
        ok = bool(sd_id)
        while ok and j < n and s[j] == " ":
            j += 1
            k = j
            while j < n and s[j] not in '= ]"':
                j += 1
            name = s[k:j]
            if not name or j + 1 >= n or s[j] != "=" or s[j + 1] != '"':
                ok = False
                break
            j += 2
            buf: list[str] = []
            while j < n and s[j] != '"':
                if s[j] == "\\" and j + 1 < n and s[j + 1] in '"\\]':
                    buf.append(s[j + 1])
                    j += 2
                    continue
                buf.append(s[j])
                j += 1
            if j >= n:
                ok = False
                break
            j += 1  # closing quote
            if len(params) < 128:
                params.setdefault(name[:64], "".join(buf))
        if not ok or j >= n or s[j] != "]":
            return ({}, s) if not sd else (sd, s[i:])
        sd.setdefault(sd_id[:64], params)
        i = j + 1
    msg = s[i:]
    return sd, msg[1:] if msg.startswith(" ") else msg


def _timestamp(s: str, hdr: dict, ctx: ParseContext | None) -> str | None:
    m = _BSD_RE.match(s)
    if m:
        mon = _MONTHS.get(m.group(1).lower())
        if mon is None:
            return None
        hdr["syslog.timestamp"] = m.group(0).strip()
        day, hh, mm, ss = int(m.group(2)), int(m.group(4)), int(m.group(5)), int(m.group(6))
        frac = int((m.group(7) or "0")[:6].ljust(6, "0"))
        year = int(m.group(3)) if m.group(3) else None
        if ctx is not None:
            stamp = _bsd_time(ctx, year, mon, day, hh, mm, ss, frac)
            if stamp is not None:
                hdr["ts"] = stamp
        return s[m.end():]
    m = _ISO_RE.match(s)
    if m:
        raw = m.group(1).replace(",", ".")
        stamp = to_utc(raw, ctx.tzinfo() if ctx is not None else UTC)
        if stamp is None:
            return None
        hdr["syslog.timestamp"] = m.group(1)
        if ctx is not None or raw[-1] in "Zz" or raw[-5] in "+-" or raw[-6] in "+-":
            hdr["ts"] = stamp
        return s[m.end():]
    return None


def _bsd_time(ctx: ParseContext, year: int | None, mon: int, day: int, hh: int, mm: int,
              ss: int, frac: int) -> dt.datetime | None:
    tz = ctx.tzinfo()
    now = ctx.received_at if ctx.received_at.tzinfo else ctx.received_at.replace(tzinfo=UTC)
    years = [year] if year else [now.astimezone(tz).year, now.astimezone(tz).year - 1]
    for y in years:
        try:
            stamp = dt.datetime(y, mon, day, hh, mm, ss, frac, tzinfo=tz).astimezone(UTC)
        except ValueError:  # Feb 29 in a non-leap year, hour 25, ...
            continue
        if year or stamp <= now + dt.timedelta(days=1):
            return stamp
    return None


def _host_tag(rest: str, hdr: dict) -> str:
    if not rest or rest.startswith(_NO_HOST_PREFIXES):
        return rest
    m = _TAG_RE.match(rest)
    if m:  # no hostname, the first token is the TAG
        _tag(hdr, m)
        return rest[m.end():]
    host, _, after = rest.partition(" ")
    if "=" in host or len(host) > 255:
        return rest  # key=value message right after the timestamp
    hdr["host.name"] = host
    if after.startswith(_NO_HOST_PREFIXES):
        return after
    m = _TAG_RE.match(after)
    if m:
        _tag(hdr, m)
        return after[m.end():]
    return after


def _tag(hdr: dict, m: re.Match) -> None:
    hdr["syslog.appname"] = m.group(1)
    hdr["process.name"] = m.group(1)
    if m.group(2):
        _procid(hdr, m.group(2))


def _procid(hdr: dict, procid: str) -> None:
    if not clean(procid):
        return
    hdr["syslog.procid"] = procid
    if procid.isdigit() and len(procid) <= 10 and int(procid) <= 2**31 - 1:
        hdr["process.pid"] = int(procid)


def _set(hdr: dict, key: str, value: str) -> None:
    if clean(value):
        hdr[key] = value[:255]


def flatten_sd(sd: dict[str, dict[str, str]]) -> dict[str, str]:
    """``{"id": {"k": "v"}}`` -> ``{"id.k": "v"}`` (labels)."""
    out: dict[str, str] = {}
    for sd_id, params in sd.items():
        for k, v in params.items():
            out[f"{sd_id}.{k}"] = v
    return out


@guarded
def parse_syslog(record: Record, ctx: ParseContext) -> dict:
    text = text_of(record)
    got = split_header(text, ctx)
    if got is None:
        raise ParseError("no syslog header")
    hdr, msg = got
    out: dict[str, Any] = {"event.dataset": "syslog", "event.kind": "event"}
    for k in ("ts", "host.name", "syslog.facility", "syslog.severity", "syslog.appname",
              "process.name", "process.pid", "syslog.msgid"):
        if k in hdr:
            out[k] = hdr[k]
    if "syslog.severity" in hdr:
        out["event.severity"] = SEVERITY_MAP[hdr["syslog.severity"]]
    msg = msg.strip()
    if msg:
        out["message"] = msg
    sd = hdr.get("syslog.structured_data") or {}
    if sd:
        out["labels"] = flatten_sd(sd)
    out["_ns"] = "syslog"
    out["_original"] = {
        "priority": hdr.get("syslog.priority"), "version": hdr.get("syslog.version"),
        "timestamp": hdr.get("syslog.timestamp"), "hostname": hdr.get("host.name"),
        "appname": hdr.get("syslog.appname"), "procid": hdr.get("syslog.procid"),
        "msgid": hdr.get("syslog.msgid"), "structured_data": sd or None,
    }
    out["_original"] = {k: v for k, v in out["_original"].items() if v is not None}
    return out


parse = parse_syslog
