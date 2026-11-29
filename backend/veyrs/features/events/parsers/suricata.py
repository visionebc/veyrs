"""Suricata EVE JSON (one JSON object per line, ``event_type`` selects the log).

Common: ``timestamp`` -> ts, ``src_ip``/``src_port``/``dest_ip``/``dest_port``
-> source/destination, ``proto`` -> network.transport, ``app_proto`` ->
network.protocol, ``community_id`` -> network.community_id, ``host`` (sensor
name, when configured) -> observer.name, ``in_iface`` -> observer.ingress.
Dataset ``suricata.<event_type>``; event.kind ``alert`` for alerts, else
``event``. ``_original`` = the EVE object.

* ``alert``: action allowed/blocked -> event.action + event.type
  allowed/denied, signature_id -> rule.id, signature -> rule.name and message,
  category -> rule.category, severity 1/2/3 -> 80/55/30 (1 is the highest;
  4+ -> 15), ``metadata.mitre_technique_id`` -> threat.technique.id.
  Category intrusion_detection.
* ``http``: hostname -> url.domain, url -> url.full/url.path, http_user_agent,
  http_method, status, length (-> http.response.body.bytes). Category web.
* ``dns``: v1 (one record per event: type/rrname/rrtype/rcode/rdata) and v2
  (``version: 2``: answers list and/or ``grouped`` map; Suricata 8 also
  ``queries`` list) -> dns.question.name/type, dns.response_code, dns.answers.
* ``tls``: sni -> tls.server.name, version -> tls.version, ja3.hash ->
  tls.client.ja3 (ja3s.hash -> tls.server.ja3s).
* ``flow`` (also the ``flow`` member of other events): pkts/bytes toserver ->
  source.*, toclient -> destination.*, network.bytes/packets sums,
  start/end -> event.start/event.end, state/reason in the document.
* ``fileinfo``: filename -> file.name, sha256 -> file.hash.sha256, size.
* anything else: the 5-tuple and dataset ``suricata.<event_type>``.
"""
from __future__ import annotations

from typing import Any

from .base import (
    ParseContext, ParseError, Record, blank, compact, dataset_name, guarded, json_of, put_ip,
    to_count, to_int, to_port, to_utc,
)
from .cef import set_url

ALERT_SEVERITY = {1: 80, 2: 55, 3: 30}


def _d(v: Any) -> dict:
    return v if isinstance(v, dict) else {}


def _strs(v: Any, limit: int = 64) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v[:limit] if not isinstance(x, (dict, list)) and not blank(x)]
    if blank(v) or isinstance(v, dict):
        return []
    return [str(v)]


def _dns(out: dict, dns: dict) -> None:
    name = dns.get("rrname")
    rtype = dns.get("rrtype")
    queries = dns.get("queries")
    if blank(name) and isinstance(queries, list) and queries and isinstance(queries[0], dict):
        name, rtype = queries[0].get("rrname"), rtype or queries[0].get("rrtype")
    out["dns.question.name"] = name if isinstance(name, str) else None
    out["dns.question.type"] = rtype if isinstance(rtype, str) else None
    out["dns.response_code"] = dns.get("rcode") if isinstance(dns.get("rcode"), str) else None
    out["dns.type"] = dns.get("type") if isinstance(dns.get("type"), str) else None
    answers: list[str] = []
    raw_answers = dns.get("answers")
    for a in raw_answers if isinstance(raw_answers, list) else []:
        if isinstance(a, dict) and not blank(a.get("rdata")):
            answers.append(str(a["rdata"]))
        if len(answers) >= 64:
            break
    if not answers and isinstance(dns.get("grouped"), dict):
        for values in dns["grouped"].values():
            answers.extend(_strs(values))
            if len(answers) >= 64:
                break
    if not answers and dns.get("type") == "answer" and not blank(dns.get("rdata")):
        answers = _strs(dns.get("rdata"))
    out["dns.answers"] = answers[:64]


def _flow(out: dict, flow: dict) -> None:
    sb, db = to_count(flow.get("bytes_toserver")), to_count(flow.get("bytes_toclient"))
    sp, dp = to_count(flow.get("pkts_toserver")), to_count(flow.get("pkts_toclient"))
    out["source.bytes"], out["destination.bytes"] = sb, db
    out["source.packets"], out["destination.packets"] = sp, dp
    if sb is not None or db is not None:
        out["network.bytes"] = (sb or 0) + (db or 0)
    if sp is not None or dp is not None:
        out["network.packets"] = (sp or 0) + (dp or 0)
    for key, field in (("start", "event.start"), ("end", "event.end")):
        t = to_utc(flow.get(key))
        if t is not None:
            out[field] = t.isoformat()
    out["flow.state"] = flow.get("state") if isinstance(flow.get("state"), str) else None
    out["flow.reason"] = flow.get("reason") if isinstance(flow.get("reason"), str) else None


@guarded
def parse_suricata(record: Record, ctx: ParseContext) -> dict:
    ev = json_of(record)
    etype = ev.get("event_type")
    if not isinstance(etype, str) or not etype:
        raise ParseError("not Suricata EVE (no event_type)")
    out: dict[str, Any] = {
        "event.dataset": dataset_name("suricata", etype),
        "event.kind": "alert" if etype == "alert" else "event",
        "event.category": "network",
        "observer.vendor": "OISF",
        "observer.product": "Suricata",
    }
    ts = to_utc(ev.get("timestamp"), ctx.tzinfo())
    if ts is not None:
        out["ts"] = ts
    put_ip(out, "source.ip", ev.get("src_ip"))
    put_ip(out, "destination.ip", ev.get("dest_ip"))
    out["source.port"] = to_port(ev.get("src_port"))
    out["destination.port"] = to_port(ev.get("dest_port"))
    if isinstance(ev.get("proto"), str):
        out["network.transport"] = ev["proto"].lower()[:16]
    ap = ev.get("app_proto")
    if isinstance(ap, str) and ap not in ("failed", "unknown"):
        out["network.protocol"] = ap.lower()[:32]
    if isinstance(ev.get("community_id"), str):
        out["network.community_id"] = ev["community_id"]
    if isinstance(ev.get("host"), str):
        out["observer.name"] = ev["host"]
    if isinstance(ev.get("in_iface"), str):
        out["observer.ingress.interface.name"] = ev["in_iface"]
    if ev.get("flow_id") is not None:
        out["suricata.flow_id"] = str(ev["flow_id"])

    alert = _d(ev.get("alert"))
    if etype == "alert" or alert:
        action = alert.get("action")
        if isinstance(action, str):
            out["event.action"] = action
            out["event.type"] = "denied" if action == "blocked" else "allowed"
        if alert.get("signature_id") is not None:
            out["rule.id"] = str(alert["signature_id"])
        if isinstance(alert.get("signature"), str):
            out["rule.name"] = alert["signature"]
            out["message"] = alert["signature"]
        if isinstance(alert.get("category"), str):
            out["rule.category"] = alert["category"]
        sev = to_int(alert.get("severity"))
        if sev is not None:
            out["event.severity"] = ALERT_SEVERITY.get(sev, 15 if sev > 3 else 80)
        meta = _d(alert.get("metadata"))
        out["threat.technique.id"] = _strs(meta.get("mitre_technique_id"))
        out["threat.tactic.id"] = _strs(meta.get("mitre_tactic_id"))
        if etype == "alert":
            out["event.category"] = "intrusion_detection"

    http = _d(ev.get("http"))
    if http:
        if isinstance(http.get("hostname"), str):
            out["url.domain"] = http["hostname"]
        if isinstance(http.get("url"), str):
            set_url(out, http["url"])
        if isinstance(http.get("http_user_agent"), str):
            out["user_agent.original"] = http["http_user_agent"]
        if isinstance(http.get("http_method"), str):
            out["http.request.method"] = http["http_method"].upper()[:16]
        status = to_int(http.get("status"))
        if status is not None and 0 <= status <= 999:
            out["http.response.status_code"] = status
        out["http.response.body.bytes"] = to_count(http.get("length"))
        if etype == "http":
            out["event.category"] = "web"
    dns = _d(ev.get("dns"))
    if dns:
        _dns(out, dns)
    tls = _d(ev.get("tls"))
    if tls:
        if isinstance(tls.get("sni"), str):
            out["tls.server.name"] = tls["sni"]
        if isinstance(tls.get("version"), str):
            out["tls.version"] = tls["version"]
        ja3 = _d(tls.get("ja3")).get("hash")
        if isinstance(ja3, str):
            out["tls.client.ja3"] = ja3
        ja3s = _d(tls.get("ja3s")).get("hash")
        if isinstance(ja3s, str):
            out["tls.server.ja3s"] = ja3s
    flow = _d(ev.get("flow"))
    if flow:
        _flow(out, flow)
    fileinfo = _d(ev.get("fileinfo"))
    if fileinfo:
        if isinstance(fileinfo.get("filename"), str):
            out["file.name"] = fileinfo["filename"]
        sha = fileinfo.get("sha256")
        if isinstance(sha, str) and len(sha) == 64:
            out["file.hash.sha256"] = sha.lower()
        out["file.size"] = to_count(fileinfo.get("size"))
        out["event.category"] = "file"
    out = compact(out)
    out["_ns"] = "suricata"
    out["_original"] = ev
    return out


parse = parse_suricata
