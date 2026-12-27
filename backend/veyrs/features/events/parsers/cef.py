"""ArcSight Common Event Format (CEF), from the public CEF specification.

::

    CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension

Header fields escape ``\\|`` and ``\\\\``. The extension is ``key=value``
pairs separated by spaces; values may contain spaces, so a value runs up to
the next `` key=`` boundary (a run of key characters preceded by a space and
followed by an unescaped ``=``). Value escapes: ``\\=``, ``\\\\``, ``\\n``,
``\\r`` (and ``\\|`` tolerated). Full key names (``sourceAddress``,
``destinationPort``, ``deviceCustomString1`` ...) are folded to the short ones.

Mapping decisions:

* ``Severity`` 0-10 -> 0-100 (x10); the words Low/Medium/High/Very-High via
  ``severity_word`` (25/50/75/90).
* ``src``/``dst`` -> source/destination.ip (invalid -> ``*.address``), ``spt``/
  ``dpt`` ports, ``shost``/``dhost`` -> ``*.domain``, ``suser`` -> user.name
  (``duser`` -> destination.user.name, and user.name when there is no suser),
  ``sproc``/``dproc`` -> process.name (source first), ``spid``/``dpid`` ->
  process.pid, ``act`` -> event.action, ``app`` -> network.protocol, ``proto``
  -> network.transport, ``request`` -> url.full (+ url.domain/url.path),
  ``requestMethod``, ``requestClientApplication`` -> user_agent.original,
  ``rt`` -> ts (``start``/``end`` -> event.start/event.end ISO strings),
  ``msg`` -> message (else the Name), ``outcome`` -> event.outcome
  (success/failure/unknown), ``cat`` -> rule.category, ``fname``/``filePath``/
  ``fileHash`` -> file.* (hash by length: md5/sha1/sha256), ``in``/``out`` ->
  source.bytes/destination.bytes (+ network.bytes), ``cnt`` ->
  event.repeat_count, ``deviceExternalId`` -> observer.serial_number,
  ``dvchost`` -> observer.name, ``dvc`` -> observer.ip, ``deviceDirection``
  0/1 -> network.direction inbound/outbound.
* ``cs1..cs6``/``cn1..cn3`` (and ``cfp``, ``c6a``, ``flexString``,
  ``flexNumber``, ``deviceCustomDate``) with their ``*Label`` -> ``labels``
  keyed by the label text (the bare key when unlabelled).
* Dataset ``cef.<vendor>.<product>`` (lower-case, [a-z0-9_.]). Header ->
  observer.vendor/product/version, rule.id = Signature ID, rule.name = Name.
  ``_original`` = the header (``version``, ``device_vendor``, ...) + every
  extension key as sent.

Timestamps: epoch milliseconds, ``MMM dd yyyy HH:mm:ss[.SSS] [zone]``,
``MMM dd HH:mm:ss[.SSS] [zone]`` (year from ctx.received_at) or ISO-8601;
zone = UTC/GMT/Z, ``+hh:mm``/``+hhmm`` or an IANA name, else ctx timezone.
"""
from __future__ import annotations

import datetime as dt
import re
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .base import (
    ParseContext, ParseError, Record, UTC, blank, compact, dataset_name, epoch_to_utc, guarded,
    put_ip, scale, severity_word, text_of, to_count, to_int, to_pid, to_port, to_utc,
)

#: Long extension names -> CEF short keys.
FULL_NAMES = {
    "sourceAddress": "src", "destinationAddress": "dst", "sourcePort": "spt",
    "destinationPort": "dpt", "sourceHostName": "shost", "destinationHostName": "dhost",
    "sourceUserName": "suser", "destinationUserName": "duser", "sourceProcessName": "sproc",
    "destinationProcessName": "dproc", "sourceProcessId": "spid", "destinationProcessId": "dpid",
    "deviceAction": "act", "applicationProtocol": "app", "transportProtocol": "proto",
    "requestUrl": "request", "bytesIn": "in", "bytesOut": "out", "deviceHostName": "dvchost",
    "deviceAddress": "dvc", "fileName": "fname", "deviceReceiptTime": "rt", "startTime": "start",
    "endTime": "end", "message": "msg", "eventOutcome": "outcome", "deviceEventCategory": "cat",
    "baseEventCount": "cnt", "sourceUserId": "suid", "destinationUserId": "duid",
    **{f"deviceCustomString{i}": f"cs{i}" for i in range(1, 7)},
    **{f"deviceCustomString{i}Label": f"cs{i}Label" for i in range(1, 7)},
    **{f"deviceCustomNumber{i}": f"cn{i}" for i in range(1, 4)},
    **{f"deviceCustomNumber{i}Label": f"cn{i}Label" for i in range(1, 4)},
    **{f"deviceCustomFloatingPoint{i}": f"cfp{i}" for i in range(1, 5)},
    **{f"deviceCustomFloatingPoint{i}Label": f"cfp{i}Label" for i in range(1, 5)},
    **{f"deviceCustomIPv6Address{i}": f"c6a{i}" for i in range(1, 5)},
    **{f"deviceCustomIPv6Address{i}Label": f"c6a{i}Label" for i in range(1, 5)},
}

_CUSTOM_RE = re.compile(r"(cs[1-6]|cn[1-3]|cfp[1-4]|c6a[1-4]|flexString[12]|flexNumber[12]"
                        r"|flexDate1|deviceCustomDate[12])$")
_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-[]")
_VALUE_ESC = {"=": "=", "\\": "\\", "n": "\n", "r": "\r", "|": "|"}
_CEF_TIME_RE = re.compile(
    r"([A-Za-z]{3}) (\d{1,2})(?: (\d{4}))? (\d{1,2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(?: (\S{1,64}))?$")
_MONTHS = {m: i for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
_OFFSET_RE = re.compile(r"(?:GMT|UTC)?([+-])(\d{1,2}):?(\d{2})?$")
_HEX = frozenset("0123456789abcdef")


def split_header(text: str) -> tuple[list[str], str]:
    """The 7 unescaped header fields and the raw extension of a ``CEF:`` line."""
    s = text.lstrip()
    if not s.startswith("CEF:"):
        raise ParseError("not CEF (no 'CEF:' prefix)")
    s = s[4:]
    fields: list[str] = []
    buf: list[str] = []
    i, n = 0, len(s)
    while i < n and len(fields) < 7:
        c = s[i]
        if c == "\\" and i + 1 < n and s[i + 1] in "|\\":
            buf.append(s[i + 1])
            i += 2
            continue
        if c == "|":
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(c)
        i += 1
    if len(fields) == 6:  # no trailing pipe: header without an extension
        fields.append("".join(buf))
        return fields, ""
    if len(fields) < 7:
        raise ParseError("CEF header has fewer than 8 fields")
    return fields, s[i:]


def parse_extension(ext: str, max_pairs: int = 512) -> dict[str, str]:
    """CEF extension ``k=v k2=v with spaces`` -> dict (linear time)."""
    n = len(ext)
    bounds: list[tuple[int, int]] = []  # (key start, '=' index)
    i = 0
    while i < n:
        c = ext[i]
        if c == "\\":
            i += 2
            continue
        if c == "=":
            k = i
            while k > 0 and i - k < 64 and ext[k - 1] in _KEY_CHARS:
                k -= 1
            if k < i and (k == 0 or ext[k - 1] == " "):
                bounds.append((k, i))
                if len(bounds) >= max_pairs:
                    break
        i += 1
    out: dict[str, str] = {}
    for idx, (k, eq) in enumerate(bounds):
        end = bounds[idx + 1][0] if idx + 1 < len(bounds) else n
        key = ext[k:eq]
        raw = ext[eq + 1:end].rstrip(" " if idx + 1 < len(bounds) else None)
        out.setdefault(FULL_NAMES.get(key, key), _unescape(raw))
    return out


def _unescape(v: str) -> str:
    if "\\" not in v:
        return v
    out: list[str] = []
    i, n = 0, len(v)
    while i < n:
        c = v[i]
        if c == "\\" and i + 1 < n and v[i + 1] in _VALUE_ESC:
            out.append(_VALUE_ESC[v[i + 1]])
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def cef_time(value: Any, ctx: ParseContext) -> dt.datetime | None:
    """CEF timestamp (see module docstring) -> aware UTC."""
    if blank(value):
        return None
    s = str(value).strip()
    if s.isdigit():
        return epoch_to_utc(int(s))
    m = _CEF_TIME_RE.match(s)
    if m:
        mon = _MONTHS.get(m.group(1).lower())
        if mon is None:
            return None
        tz = _zone(m.group(8), ctx)
        if tz is None:
            return None
        frac = int((m.group(7) or "0").ljust(6, "0"))
        try:
            year = int(m.group(3)) if m.group(3) else ctx.received_at.astimezone(tz).year
            d = dt.datetime(year, mon, int(m.group(2)), int(m.group(4)), int(m.group(5)),
                            int(m.group(6)), frac, tzinfo=tz)
        except ValueError:
            return None
        if not m.group(3) and d - ctx.received_at > dt.timedelta(days=1):
            try:
                d = d.replace(year=d.year - 1)
            except ValueError:
                return None
        return d.astimezone(UTC)
    return to_utc(s, ctx.tzinfo())


def _zone(name: str | None, ctx: ParseContext) -> dt.tzinfo | None:
    if not name:
        return ctx.tzinfo()
    if name.upper() in ("UTC", "GMT", "Z", "UT"):
        return UTC
    m = _OFFSET_RE.match(name.upper())
    if m:
        hours, minutes = int(m.group(2)), int(m.group(3) or 0)
        if hours > 14 or minutes > 59:
            return None
        delta = dt.timedelta(hours=hours, minutes=minutes)
        return dt.timezone(-delta if m.group(1) == "-" else delta)
    if "/" in name:
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            pass
    return ctx.tzinfo()  # abbreviations (CET, PST) are ambiguous: use the source's zone


def cef_severity(value: Any) -> int | None:
    if blank(value):
        return None
    s = str(value).strip()
    if s.isdigit():
        return scale(s, 10)
    return severity_word(s)


def set_url(out: dict, url: Any) -> None:
    """url.full + url.domain/url.path from a URL or a request target."""
    if blank(url):
        return
    u = str(url).strip()[:8192]
    out.setdefault("url.full", u)
    try:
        parts = urlsplit(u)
    except ValueError:
        return
    if parts.hostname:
        out.setdefault("url.domain", parts.hostname)
    if parts.path:
        out.setdefault("url.path", parts.path)


def set_hash(out: dict, value: Any) -> None:
    if blank(value):
        return
    h = str(value).strip().lower()
    algo = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(h))
    if algo and set(h) <= _HEX:
        out[f"file.hash.{algo}"] = h
    else:
        out["file.hash.original"] = str(value)[:256]


def outcome_word(value: Any) -> str | None:
    if blank(value):
        return None
    v = str(value).strip().lower()
    if v in ("success", "succeeded", "successful", "ok", "pass", "passed", "allowed", "true"):
        return "success"
    if v in ("failure", "fail", "failed", "error", "denied", "blocked", "false"):
        return "failure"
    return "unknown"


@guarded
def parse_cef(record: Record, ctx: ParseContext) -> dict:
    text = text_of(record)
    header, ext = split_header(text)
    version, vendor, product, dev_version, sig_id, name, severity = header
    if not version.strip().isdigit():
        raise ParseError("CEF version is not a number")
    x = parse_extension(ext)
    out: dict[str, Any] = {
        "event.dataset": dataset_name("cef", vendor, product),
        "event.kind": "event",
        "observer.vendor": vendor.strip() or None,
        "observer.product": product.strip() or None,
        "observer.version": dev_version.strip() or None,
        "rule.id": sig_id.strip() or None,
        "rule.name": name.strip() or None,
        "event.severity": cef_severity(severity),
    }
    put_ip(out, "source.ip", x.get("src"))
    put_ip(out, "destination.ip", x.get("dst"))
    put_ip(out, "observer.ip", x.get("dvc"))
    out["source.port"] = to_port(x.get("spt"))
    out["destination.port"] = to_port(x.get("dpt"))
    out["source.domain"] = x.get("shost")
    out["destination.domain"] = x.get("dhost")
    if not blank(x.get("suser")):
        out["user.name"] = x["suser"]
        out["destination.user.name"] = x.get("duser")
    elif not blank(x.get("duser")):
        out["user.name"] = x["duser"]
    out["source.process.name"] = x.get("sproc")
    out["destination.process.name"] = x.get("dproc")
    out["process.name"] = x.get("sproc") or x.get("dproc")
    out["process.pid"] = to_pid(x.get("spid")) if x.get("spid") else to_pid(x.get("dpid"))
    out["event.action"] = x.get("act")
    out["network.protocol"] = (x.get("app") or "").strip().lower() or None
    out["network.transport"] = (x.get("proto") or "").strip().lower() or None
    set_url(out, x.get("request"))
    out["http.request.method"] = (x.get("requestMethod") or "").strip().upper() or None
    out["user_agent.original"] = x.get("requestClientApplication")
    ts = cef_time(x.get("rt"), ctx)
    if ts is not None:
        out["ts"] = ts
    for key, field in (("start", "event.start"), ("end", "event.end")):
        t = cef_time(x.get(key), ctx)
        if t is not None:
            out[field] = t.isoformat()
    out["message"] = x.get("msg") or name.strip() or None
    out["event.outcome"] = outcome_word(x.get("outcome"))
    out["rule.category"] = x.get("cat")
    out["file.name"] = x.get("fname")
    out["file.path"] = x.get("filePath")
    set_hash(out, x.get("fileHash"))
    sb, db = to_count(x.get("in")), to_count(x.get("out"))
    out["source.bytes"], out["destination.bytes"] = sb, db
    if sb is not None or db is not None:
        out["network.bytes"] = (sb or 0) + (db or 0)
    out["event.repeat_count"] = to_count(x.get("cnt"))
    out["observer.serial_number"] = x.get("deviceExternalId")
    out["observer.name"] = x.get("dvchost")
    direction = (x.get("deviceDirection") or "").strip()
    out["network.direction"] = {"0": "inbound", "1": "outbound"}.get(direction)
    labels: dict[str, str] = {}
    for key, value in x.items():
        if _CUSTOM_RE.match(key) and not blank(value):
            label = (x.get(key + "Label") or "").strip()[:64] or key
            labels.setdefault(label, value)
    if labels:
        out["labels"] = labels
    out = compact(out)
    out["_ns"] = "cef"
    out["_original"] = {
        "version": to_int(version), "device_vendor": vendor, "device_product": product,
        "device_version": dev_version, "signature_id": sig_id, "name": name,
        "severity": severity, **x,
    }
    return out


parse = parse_cef
