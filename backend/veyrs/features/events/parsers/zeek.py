"""Zeek JSON logs (``LogAscii::use_json=T``): conn, http, dns, ssl, notice.

The log type comes from ``_path`` (written by most shippers), else
``ctx.options["zeek_log"]``, else key heuristics (conn_state -> conn,
method/uri/status_code -> http, query/qtype_name -> dns, server_name/
validation_status/established -> ssl, note -> notice), else ``generic``.
``ts`` is epoch float seconds or ISO-8601 (``JSON::TimestampFormat``). The
connection tuple is ``id.orig_h/id.orig_p/id.resp_h/id.resp_p`` (flat keys;
a nested ``id`` object is accepted too). ``uid`` -> zeek.session_id.

* conn: proto -> network.transport, service -> network.protocol (first of a
  comma list), duration -> event.duration (ns), orig/resp bytes/pkts ->
  source/destination.bytes/packets (+ network.* sums), conn_state ->
  event.action, local_orig/local_resp -> network.direction (T/T internal,
  T/F outbound, F/T inbound, F/F external).
* http: method, host -> url.domain, uri -> url.full (request target) and
  url.path, user_agent, status_code. Category web.
* dns: query, qtype_name, rcode_name, answers -> dns.*.
* ssl: server_name -> tls.server.name, version -> tls.version,
  validation_status and established in the document.
* notice: note -> rule.name, msg -> message, sub -> event.reason,
  src/dst/p -> source.ip/destination.ip/destination.port, event.kind alert,
  severity 60.

Dataset ``zeek.<log>``; ``_ns`` ``zeek``; ``_original`` = the record.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .base import (
    ParseContext, ParseError, Record, blank, compact, dataset_name, guarded, json_of, put_ip,
    to_count, to_port, to_utc,
)

_HEURISTICS = (
    ("conn", ("conn_state", "orig_bytes", "resp_bytes", "history")),
    ("http", ("method", "uri", "status_code", "trans_depth")),
    ("dns", ("query", "qtype_name", "rcode_name", "qtype")),
    ("ssl", ("server_name", "validation_status", "established", "cipher")),
    ("notice", ("note",)),
)


def log_type(rec: dict, ctx: ParseContext) -> str:
    path = rec.get("_path")
    if isinstance(path, str) and path:
        return path
    opt = (ctx.options or {}).get("zeek_log")
    if isinstance(opt, str) and opt:
        return opt
    for name, keys in _HEURISTICS:
        if any(k in rec for k in keys):
            return name
    return "generic"


def _get(rec: dict, key: str) -> Any:
    """``id.orig_h`` from flat keys, or from a nested ``id`` object."""
    if key in rec:
        return rec[key]
    head, _, tail = key.partition(".")
    sub = rec.get(head)
    return sub.get(tail) if tail and isinstance(sub, dict) else None


def _s(v: Any) -> str | None:
    return v if isinstance(v, str) and not blank(v) else None


def _bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v in ("T", "F", "true", "false"):
        return v in ("T", "true")
    return None


@guarded
def parse_zeek(record: Record, ctx: ParseContext) -> dict:
    rec = json_of(record)
    log = log_type(rec, ctx)
    if log == "generic" and "uid" not in rec and _get(rec, "id.orig_h") is None:
        raise ParseError("not a Zeek log record")
    out: dict[str, Any] = {
        "event.dataset": dataset_name("zeek", log),
        "event.kind": "event",
        "event.category": "network",
        "observer.vendor": "Zeek",
        "observer.product": "Zeek",
    }
    ts = to_utc(rec.get("ts"), ctx.tzinfo())
    if ts is not None:
        out["ts"] = ts
    put_ip(out, "source.ip", _get(rec, "id.orig_h"))
    put_ip(out, "destination.ip", _get(rec, "id.resp_h"))
    out["source.port"] = to_port(_get(rec, "id.orig_p"))
    out["destination.port"] = to_port(_get(rec, "id.resp_p"))
    out["zeek.session_id"] = _s(rec.get("uid"))
    if _s(rec.get("proto")):
        out["network.transport"] = rec["proto"].lower()[:16]

    if log == "conn":
        svc = _s(rec.get("service"))
        if svc:
            out["network.protocol"] = svc.split(",", 1)[0].lower()[:32]
        dur = rec.get("duration")
        if isinstance(dur, (int, float)) and not isinstance(dur, bool) and 0 <= dur < 1e9:
            out["event.duration"] = int(dur * 1e9)
        sb, db = to_count(rec.get("orig_bytes")), to_count(rec.get("resp_bytes"))
        sp, dp = to_count(rec.get("orig_pkts")), to_count(rec.get("resp_pkts"))
        out["source.bytes"], out["destination.bytes"] = sb, db
        out["source.packets"], out["destination.packets"] = sp, dp
        if sb is not None or db is not None:
            out["network.bytes"] = (sb or 0) + (db or 0)
        if sp is not None or dp is not None:
            out["network.packets"] = (sp or 0) + (dp or 0)
        out["event.action"] = _s(rec.get("conn_state"))
        lo, lr = _bool(rec.get("local_orig")), _bool(rec.get("local_resp"))
        if lo is not None and lr is not None:
            out["network.direction"] = {(True, True): "internal", (True, False): "outbound",
                                        (False, True): "inbound", (False, False): "external"}[(lo, lr)]
    elif log == "http":
        out["event.category"] = "web"
        out["network.protocol"] = "http"
        if _s(rec.get("method")):
            out["http.request.method"] = rec["method"].upper()[:16]
        out["url.domain"] = _s(rec.get("host"))
        uri = _s(rec.get("uri"))
        if uri:
            out["url.full"] = uri[:8192]
            try:
                out["url.path"] = urlsplit(uri).path or None
            except ValueError:
                pass
        out["user_agent.original"] = _s(rec.get("user_agent"))
        status = to_port(rec.get("status_code"))
        if status is not None and status <= 999:
            out["http.response.status_code"] = status
    elif log == "dns":
        out["network.protocol"] = "dns"
        out["dns.question.name"] = _s(rec.get("query"))
        out["dns.question.type"] = _s(rec.get("qtype_name"))
        out["dns.response_code"] = _s(rec.get("rcode_name"))
        answers = rec.get("answers")
        if isinstance(answers, list):
            out["dns.answers"] = [str(a) for a in answers[:64] if not isinstance(a, (dict, list))]
    elif log == "ssl":
        out["network.protocol"] = "tls"
        out["tls.server.name"] = _s(rec.get("server_name"))
        out["tls.version"] = _s(rec.get("version"))
        out["tls.validation_status"] = _s(rec.get("validation_status"))
        est = _bool(rec.get("established"))
        if est is not None:
            out["tls.established"] = est
        out["tls.client.ja3"] = _s(rec.get("ja3"))
    elif log == "notice":
        out["event.kind"] = "alert"
        out["event.category"] = "intrusion_detection"
        out["event.severity"] = 60
        out["rule.name"] = _s(rec.get("note"))
        out["message"] = _s(rec.get("msg"))
        out["event.reason"] = _s(rec.get("sub"))
        put_ip(out, "source.ip", rec.get("src"))
        put_ip(out, "destination.ip", rec.get("dst"))
        if out.get("destination.port") is None:
            out["destination.port"] = to_port(rec.get("p"))
        actions = rec.get("actions")
        if isinstance(actions, list):
            out["event.action"] = ",".join(str(a) for a in actions[:8]) or None
    out = compact(out)
    out["_ns"] = "zeek"
    out["_original"] = rec
    return out


parse = parse_zeek
