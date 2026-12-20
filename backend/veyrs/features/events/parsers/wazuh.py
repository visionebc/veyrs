"""Wazuh alerts (``alerts.json`` layout, one JSON alert per line).

Written from the documented JSON layout only::

    {"timestamp": "...", "rule": {"level": 10, "id": "5763", "description": "...",
     "groups": [...], "mitre": {"id": [...], "tactic": [...], "technique": [...]}},
     "agent": {"id", "name", "ip"}, "manager": {"name"}, "decoder": {"name"},
     "data": {"srcip", "srcport", "dstip", "dstport", "srcuser", "dstuser",
              "protocol", "url", "status", "id", ...},
     "full_log": "...", "location": "...", "syscheck": {...}}

Mapping: rule.level 0-15 -> event.severity 0-100 (x100/15), rule.id,
rule.description -> rule.name and message, rule.groups -> rule.category (the
LAST, most specific group; all groups in the document), rule.mitre.id ->
threat.technique.id. agent.name -> host.name and agent.name, agent.ip ->
host.ip, manager.name -> observer.name. data: srcip/dstip/ports, srcuser ->
user.name (dstuser -> user.target.name, or user.name when there is no
srcuser), protocol -> http.request.method when it is an HTTP verb (web
decoders) else network.transport, url -> url.*, a 3-digit status (or ``id``
next to a url) -> http.response.status_code. syscheck: path -> file.path,
sha256_after -> file.hash.sha256 (md5/sha1 too), size_after -> file.size,
event -> event.action, category file. Groups mentioning authentication
success/failure set category authentication and the outcome.
full_log -> event.original, location -> log.file.path.
event.kind ``alert``; dataset ``wazuh.alerts``; ``_ns`` ``wazuh``.
"""
from __future__ import annotations

from typing import Any

from .base import (
    ParseContext, ParseError, Record, blank, compact, guarded, json_of, put_ip, scale, to_count,
    to_int, to_port, to_utc,
)
from .cef import set_url

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT",
                           "TRACE", "PROPFIND"})
_HEX = frozenset("0123456789abcdef")


def _d(v: Any) -> dict:
    return v if isinstance(v, dict) else {}


def _s(v: Any) -> str | None:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return str(v)
    return v.strip() if isinstance(v, str) and not blank(v) else None


def _strs(v: Any) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v[:64] if isinstance(x, (str, int))]
    return [v] if isinstance(v, str) and v else []


def _hash(out: dict, algo: str, value: Any, size: int) -> None:
    h = _s(value)
    if h and len(h) == size and set(h.lower()) <= _HEX:
        out[f"file.hash.{algo}"] = h.lower()


@guarded
def parse_wazuh(record: Record, ctx: ParseContext) -> dict:
    a = json_of(record)
    rule = _d(a.get("rule"))
    if not rule or ("level" not in rule and "id" not in rule):
        raise ParseError("not a Wazuh alert (no rule)")
    agent, manager, data = _d(a.get("agent")), _d(a.get("manager")), _d(a.get("data"))
    out: dict[str, Any] = {
        "event.dataset": "wazuh.alerts",
        "event.kind": "alert",
        "observer.vendor": "Wazuh",
        "observer.product": "Wazuh",
        "observer.name": _s(manager.get("name")),
        "event.severity": scale(rule.get("level"), 15),
        "rule.id": _s(rule.get("id")),
        "rule.name": _s(rule.get("description")),
        "message": _s(rule.get("description")),
        "agent.id": _s(agent.get("id")),
        "agent.name": _s(agent.get("name")),
        "host.name": _s(agent.get("name")),
        "event.original": _s(a.get("full_log")),
        "log.file.path": _s(a.get("location")),
        "event.id": _s(a.get("id")),
        "threat.technique.id": _strs(_d(rule.get("mitre")).get("id")),
        "threat.technique.name": _strs(_d(rule.get("mitre")).get("technique")),
        "threat.tactic.name": _strs(_d(rule.get("mitre")).get("tactic")),
    }
    ts = to_utc(a.get("timestamp") or a.get("@timestamp"), ctx.tzinfo())
    if ts is not None:
        out["ts"] = ts
    put_ip(out, "host.ip", agent.get("ip"))
    groups = _strs(rule.get("groups"))
    if groups:
        out["rule.category"] = groups[-1]
        out["rule.groups"] = groups
    decoder = _d(a.get("decoder"))
    out["rule.ruleset"] = _s(decoder.get("name"))

    put_ip(out, "source.ip", data.get("srcip"))
    put_ip(out, "destination.ip", data.get("dstip"))
    out["source.port"] = to_port(data.get("srcport"))
    out["destination.port"] = to_port(data.get("dstport"))
    srcuser, dstuser = _s(data.get("srcuser")), _s(data.get("dstuser"))
    out["user.name"] = srcuser or dstuser
    if srcuser and dstuser:
        out["user.target.name"] = dstuser
    proto = _s(data.get("protocol"))
    if proto:
        if proto.upper() in _HTTP_METHODS:
            out["http.request.method"] = proto.upper()
        else:
            out["network.transport"] = proto.lower()[:16]
    url = _s(data.get("url"))
    if url:
        set_url(out, url)
    status = to_int(data.get("status") if _s(data.get("status")) else None)
    if status is None and url:
        status = to_int(_s(data.get("id")))
    if status is not None and 100 <= status <= 599:
        out["http.response.status_code"] = status
    out["event.action"] = _s(data.get("action"))

    joined = " ".join(groups).lower()
    if "authentication_fail" in joined or "invalid_login" in joined:
        out["event.category"], out["event.outcome"] = "authentication", "failure"
    elif "authentication_success" in joined:
        out["event.category"], out["event.outcome"] = "authentication", "success"

    sc = _d(a.get("syscheck"))
    if sc:
        out["event.category"] = "file"
        out["file.path"] = _s(sc.get("path"))
        _hash(out, "sha256", sc.get("sha256_after"), 64)
        _hash(out, "sha1", sc.get("sha1_after"), 40)
        _hash(out, "md5", sc.get("md5_after"), 32)
        out["file.size"] = to_count(sc.get("size_after"))
        out["file.owner"] = _s(sc.get("uname_after"))
        out["event.action"] = _s(sc.get("event")) or out.get("event.action")
    out = compact(out)
    out["_ns"] = "wazuh"
    out["_original"] = a
    return out


parse = parse_wazuh
