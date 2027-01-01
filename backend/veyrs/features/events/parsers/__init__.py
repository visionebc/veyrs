"""Parser registry: kind -> parser, per-record detection, syslog unwrapping.

``parse(record, ctx)`` dispatches on ``ctx.kind``; ``auto`` asks
:func:`detect`. An explicit kind always wins over detection.

Detection (:func:`detect`):

* JSON object (a dict, or a line that is one):
  ``suricata`` - ``event_type`` plus ``src_ip``/``dest_ip`` or ``flow_id``;
  ``zeek`` - ``uid`` plus ``id.orig_h`` (flat or nested), or ``_path``;
  ``wazuh`` - a ``rule`` object with ``level`` plus ``agent`` or ``manager``;
  ``windows`` - a ``winlog`` object / ``winlog.event_id`` key, or ``EventID``
  / ``event_id`` together with ``Channel``/``Hostname``/``Computer``/
  ``computer_name``/``SourceName``; anything else ``json``.
* Text: ``cef`` when it starts with ``CEF:`` or the syslog MSG does;
  Fortinet key=value (at least 3 pairs) -> :func:`fortinet.forti_kind`:
  FortiOS keys without underscores (``logid``/``devid``/``srcip``+``dstip``)
  -> ``fortigate``; ``log_id``/``msg_id`` with FortiWeb-only keys
  (``main_type``, ``sub_type``, ``severity_level``, ``threat_level``,
  ``timezone``/``device_id``) -> ``fortiweb``; otherwise ``fortiadc``
  (``ibytes``/``obytes``/``trans_*``); a syslog line whose MSG is a JSON
  object -> that JSON kind; a question or an answer in the log of a DNS server
  (BIND, Unbound, dnsmasq, Windows DNS; AdGuard Home as JSON) -> ``dns``; any other line with ``<PRI>`` or a leading
  RFC 3164 / ISO timestamp -> ``syslog``; else None (``parse`` raises
  ParseError).
* ``webhook`` and ``satom`` are never detected (explicit only).

Syslog-wrapped payloads: for the line kinds (cef, fortiweb, fortigate,
fortiadc) and the JSON kinds, a record that carries an RFC 3164/5424 header
is split with :func:`syslog.split_header` and the MSG goes to the inner
parser. Inner fields win; the header fills ``ts`` and the device name
(``observer.name`` for CEF/Fortinet, ``host.name`` for JSON) only when the
inner parser did not set them, ``event.severity`` likewise, and is kept as
``syslog.*`` keys (facility, severity, hostname, appname, procid, msgid).
An explicit ``syslog`` kind parses the line as plain syslog (no unwrapping).

Every parser is wrapped so hostile input can only raise :class:`ParseError`.
"""
from __future__ import annotations

import json
from typing import Any

from .base import MAX_JSON, MAX_LINE, ParseContext, ParseError, Parser, Record, clip, text_of
from .cef import parse_cef
from .dns import is_adguard, looks_like_dns, parse_dns
from .fortinet import forti_kind, parse_fortiadc, parse_fortigate, parse_fortiweb, parse_satom
from .jsonmap import parse_json
from .kv import looks_like_kv, parse_kv
from .suricata import parse_suricata
from .syslog import SEVERITY_MAP, flatten_sd, parse_syslog, split_header
from .wazuh import parse_wazuh
from .webhook import parse_webhook
from .windows import parse_windows
from .zeek import parse_zeek

PARSERS: dict[str, Parser] = {
    "cef": parse_cef,
    "syslog": parse_syslog,
    "dns": parse_dns,
    "json": parse_json,
    "fortiweb": parse_fortiweb,
    "fortigate": parse_fortigate,
    "fortiadc": parse_fortiadc,
    "suricata": parse_suricata,
    "zeek": parse_zeek,
    "wazuh": parse_wazuh,
    "windows": parse_windows,
    "webhook": parse_webhook,
    "satom": parse_satom,
}

#: Source kinds the API accepts.
KINDS = ("auto", *PARSERS)

LINE_KINDS = frozenset({"cef", "fortiweb", "fortigate", "fortiadc"})
JSON_KINDS = frozenset({"json", "suricata", "zeek", "wazuh", "windows", "webhook",
                        "satom"})
_WIN_HINTS = ("Channel", "Hostname", "Computer", "computer", "computer_name", "SourceName")


def _detect_json(d: dict) -> str:
    if is_adguard(d):
        return "dns"
    if "event_type" in d and ("src_ip" in d or "dest_ip" in d or "flow_id" in d):
        return "suricata"
    idd = d.get("id")
    if "_path" in d or ("uid" in d and ("id.orig_h" in d or (isinstance(idd, dict) and "orig_h" in idd))):
        return "zeek"
    rule = d.get("rule")
    if isinstance(rule, dict) and "level" in rule and ("agent" in d or "manager" in d):
        return "wazuh"
    if isinstance(d.get("winlog"), dict) or "winlog.event_id" in d:
        return "windows"
    if ("EventID" in d or "event_id" in d) and any(k in d for k in _WIN_HINTS):
        return "windows"
    return "json"


def _load_json(text: str) -> dict | None:
    s = text.strip()
    if not s.startswith("{"):
        return None
    try:
        v = json.loads(s)
    except (ValueError, RecursionError):
        return None
    return v if isinstance(v, dict) else None


def _detect_text(msg: str) -> str | None:
    """Kind of a bare message (no syslog header): cef / forti* / JSON kind."""
    s = msg.lstrip()
    if s.startswith("CEF:"):
        return "cef"
    if s.startswith("{"):
        obj = _load_json(clip(s, MAX_JSON))
        return _detect_json(obj) if obj is not None else None
    if looks_like_kv(s):
        return forti_kind(parse_kv(s))
    return None


def detect(record: Any) -> str | None:
    """Best-guess parser kind of one record (see the module docstring)."""
    if isinstance(record, dict):
        return _detect_json(record)
    if isinstance(record, (bytes, bytearray)):
        record = bytes(record[:MAX_JSON]).decode("utf-8", "replace")
    if not isinstance(record, str):
        return None
    text = record.strip()
    if not text:
        return None
    if text.startswith("{"):
        return _detect_text(text)
    text = clip(text)
    if text.startswith("CEF:"):
        return "cef"
    if looks_like_dns(text):
        return "dns"
    split = split_header(text)
    if split is None:
        return _detect_text(text)
    inner = _detect_text(split[1]) if split[1] else None
    return inner or "syslog"


def _unwrap(text: str, kind: str, ctx: ParseContext) -> tuple[dict, str] | None:
    s = text.lstrip()
    if kind == "cef":
        if s.startswith("CEF:"):
            return None
        got = split_header(s, ctx)
        if got and got[1].lstrip().startswith("CEF:"):
            return got
        idx = s.find("CEF:", 0, 2048)  # non-standard prefix before the CEF payload
        return ({}, s[idx:]) if idx > 0 else None
    if kind in JSON_KINDS:
        if s.startswith("{"):
            return None
        got = split_header(s, ctx)
        return got if got and got[1].lstrip().startswith("{") else None
    # Fortinet key=value
    if not s.startswith("<") and "=" in s.split(" ", 1)[0]:
        return None
    got = split_header(s, ctx)
    return got if got and got[1].strip() else None


def _merge(hdr: dict, inner: dict, kind: str) -> dict:
    out = dict(inner)
    if "ts" not in out and hdr.get("ts") is not None:
        out["ts"] = hdr["ts"]
    host = hdr.get("host.name")
    if host:
        name_field = "host.name" if kind in JSON_KINDS else "observer.name"
        out.setdefault(name_field, host)
        out["syslog.hostname"] = host
    if "event.severity" not in out and "syslog.severity" in hdr:
        out["event.severity"] = SEVERITY_MAP[hdr["syslog.severity"]]
    for k in ("syslog.facility", "syslog.severity", "syslog.appname", "syslog.procid",
              "syslog.msgid", "syslog.version"):
        if k in hdr:
            out[k] = hdr[k]
    sd = hdr.get("syslog.structured_data")
    if sd:
        labels = flatten_sd(sd)
        labels.update(out.get("labels") or {})
        out["labels"] = labels
    return out


def parse(record: Record, ctx: ParseContext) -> dict:
    """Parse one record with the source's kind (``auto`` = detect)."""
    kind = (ctx.kind or "auto").strip().lower()
    if kind == "auto":
        kind = detect(record) or ""
        if not kind:
            raise ParseError("unrecognised record format")
    parser = PARSERS.get(kind)
    if parser is None:
        raise ParseError(f"unknown parser kind {kind!r}")
    if isinstance(record, (bytes, bytearray)):
        record = text_of(record, MAX_JSON if kind in JSON_KINDS else MAX_LINE)
    if isinstance(record, str) and kind in LINE_KINDS | JSON_KINDS:
        try:
            wrapped = _unwrap(clip(record, MAX_JSON) if kind in JSON_KINDS else clip(record), kind, ctx)
        except Exception:  # noqa: BLE001 - header parsing must never break dispatch
            wrapped = None
        if wrapped is not None:
            hdr, msg = wrapped
            return _merge(hdr, parser(msg, ctx), kind)
    return parser(record, ctx)


__all__ = ["PARSERS", "KINDS", "LINE_KINDS", "JSON_KINDS", "detect", "parse", "ParseContext",
           "ParseError"]
