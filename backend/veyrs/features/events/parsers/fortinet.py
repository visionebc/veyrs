"""Fortinet FortiWeb, FortiGate (FortiOS) and FortiADC key=value logs.

Written from the Fortinet log reference guides. All three are ``key=value``
lines (tokenized by :mod:`.kv`), often behind a syslog header the registry
strips first. ``_original`` is the kv dict; ``event.code`` is the log id.

Timestamp: ``eventtime`` (epoch s/ms/us/ns, FortiOS 6.2+) when present, else
``date`` + ``time`` in the zone of ``tz`` (``+0100``) / ``timezone``
(FortiWeb ``(GMT+1:00)Brussels,...``) when parseable, else ``ctx`` timezone.

Severity: the attack severity when the log has one (FortiWeb
``severity_level``, FortiGate UTM ``severity`` then ``crlevel``, FortiADC
``severity``), else the log level (FortiGate ``level``, FortiWeb/FortiADC
``pri``): emergency 100, alert 85, critical 90, error 60, warning 45,
notice/notification 30, information 15, debug 5; FortiWeb threat words
moderate 50 / substantial 70 / severe 85.

Countries: FortiOS writes country NAMES (``United States``, ``Reserved``);
only a 2-letter code goes to ``*.geo.country_iso_code``, a name goes to
``*.geo.country_name`` (doc only).

FortiGate (dataset ``fortigate.<type>``):

* ``traffic``: 5-tuple, ``proto`` number -> network.transport, ``service`` ->
  network.protocol (lower, only word-like values), ``action`` -> event.action
  and event.type/outcome (deny -> denied/failure; accept/close/server-rst/
  client-rst -> allowed/success; timeout -> allowed/unknown), sent/rcvd
  byte/pkt -> source/destination.bytes/packets and network.* sums,
  ``policyid``/``policyname`` -> rule.id/rule.name, ``app`` ->
  network.application, ``user`` -> user.name.
* ``utm``: rule.category = the subtype (ips, virus, webfilter, app-ctrl,
  dns, anomaly, ...), event.action = the log's action (dropped, blocked,
  passthrough ...); rule.id/name from attackid/attack (ips, anomaly),
  virusid/virus, cat/catdesc (webfilter, dns), appid/app (app-ctrl); event.kind is
  ``alert`` for ips/virus/anomaly, ``event`` otherwise. ``dns``: qname/qtype ->
  dns.question.*, ipaddr -> dns.answers, eventtype -> dns.type (one line for the
  query and one for the answer), botnetdomain/botnetip -> dns.threat.
* ``event``: logdesc -> rule.name, msg -> message, user/action/status
  (success/failure outcome), an address inside ``ui=https(192.0.2.1)`` ->
  source.ip when there is no srcip; login/logout -> category authentication.

FortiWeb (``fortiweb.attack`` / ``fortiweb.traffic`` / ``fortiweb.event``):
attack -> event.kind alert, category intrusion_detection, rule.category =
main_type, rule.name = sub_type (else signature_subclass/main_type), rule.id =
signature_id, rule.ruleset = policy, event.action = action lower-cased
(``alert`` -> type allowed; deny/block/erase/redirect/403 -> denied).

FortiADC (``fortiadc.attack`` / ``fortiadc.traffic`` / ``fortiadc.event``):
attack subtypes (waf, ip_reputation, geo, synflood/dos ...) -> rule.category,
kind alert; traffic ``ibytes``/``obytes`` -> source/destination.bytes; ``slb_dns``
``dns_req=Request domain www.example.com. type 1`` -> dns.question.*;
``policy`` (virtual server) -> rule.name.

Placeholder values (``none``, ``N/A``, ``-``, ``Unknown`` user) are dropped.
"""
from __future__ import annotations

import datetime as dt
import re
from typing import Any

from .base import (
    ParseContext, ParseError, Record, UTC, blank, compact, dataset_name, epoch_to_utc, first, json_of,
    guarded, put_ip, severity_word, text_of, to_count, to_port, valid_ip,
)
from .cef import set_url
from .dns import _RCODES, rr_type
from .kv import parse_kv

PROTO_NUMBERS = {"1": "icmp", "2": "igmp", "6": "tcp", "17": "udp", "41": "ipv6", "47": "gre",
                 "50": "esp", "51": "ah", "58": "ipv6-icmp", "89": "ospf", "132": "sctp"}

_LEVELS = {"notification": 30, "information": 15, "moderate": 50, "substantial": 70,
           "severe": 85, "informational": 15}
_OFFSET_RE = re.compile(r"(?:GMT|UTC)?\s*([+-])(\d{1,2})(?::?(\d{2}))?")
_DATE_RE = re.compile(r"(\d{4})-(\d{1,2})-(\d{1,2})$")
_TIME_RE = re.compile(r"(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?$")
_WORD_RE = re.compile(r"[a-z][a-z0-9_.\-]{0,31}$")
#: Unquoted with spaces inside, so the key=value reader cannot return it whole.
_DNS_REQ_RE = re.compile(r'dns_req="?Request domain (\S+) type (\w+)')
_PAREN_IP_RE = re.compile(r"\(([0-9A-Fa-f:.]{2,45})\)")
_DENY_WORDS = ("deny", "block", "drop", "reset", "erase", "redirect", "403", "reject", "quarantine")


def _level(value: Any) -> int | None:
    if blank(value):
        return None
    v = str(value).strip().lower()
    return _LEVELS.get(v, severity_word(v))


def _tz(kv: dict, ctx: ParseContext) -> dt.tzinfo:
    for key in ("tz", "timezone"):
        raw = kv.get(key)
        if blank(raw):
            continue
        s = str(raw).strip()
        if s.upper().startswith(("(GMT)", "GMT ", "UTC")) and not _OFFSET_RE.search(s):
            return UTC
        m = _OFFSET_RE.search(s)
        if m:
            hours, minutes = int(m.group(2)), int(m.group(3) or 0)
            if hours <= 14 and minutes <= 59:
                delta = dt.timedelta(hours=hours, minutes=minutes)
                return dt.timezone(-delta if m.group(1) == "-" else delta)
    return ctx.tzinfo()


def forti_time(kv: dict, ctx: ParseContext) -> dt.datetime | None:
    """eventtime epoch, else date + time (+ tz/timezone, else ctx zone)."""
    et = kv.get("eventtime") or kv.get("event_time")
    if et and str(et).isdigit():
        stamp = epoch_to_utc(int(et))
        if stamp is not None:
            return stamp
    d, t = _DATE_RE.match(kv.get("date") or ""), _TIME_RE.match(kv.get("time") or "")
    if not d or not t:
        return None
    try:
        local = dt.datetime(int(d.group(1)), int(d.group(2)), int(d.group(3)), int(t.group(1)),
                            int(t.group(2)), int(t.group(3)),
                            int((t.group(4) or "0").ljust(6, "0")), tzinfo=_tz(kv, ctx))
    except ValueError:
        return None
    return local.astimezone(UTC)


def _country(out: dict, prefix: str, value: Any) -> None:
    if blank(value) or str(value).strip().lower() == "reserved":
        return
    v = str(value).strip()
    if len(v) == 2 and v.isalpha():
        out[f"{prefix}.geo.country_iso_code"] = v.upper()
    else:
        out[f"{prefix}.geo.country_name"] = v[:64]


def _transport(value: Any) -> str | None:
    if blank(value):
        return None
    v = str(value).strip().lower()
    return PROTO_NUMBERS.get(v) or (v if _WORD_RE.match(v) and not v.isdigit() else None)


def _service(value: Any) -> str | None:
    if blank(value):
        return None
    v = str(value).strip().lower().split("/", 1)[0]
    return v if _WORD_RE.match(v) and v not in ("tcp", "udp", "all") else None


def _user(value: Any) -> str | None:
    if blank(value) or str(value).strip().lower() in ("unknown", "n/a"):
        return None
    return str(value).strip()


def _outcome(status: Any) -> str | None:
    if blank(status):
        return None
    s = str(status).strip().lower()
    if s in ("success", "succeeded", "successful", "ok", "pass"):
        return "success"
    if s in ("failed", "failure", "fail", "error", "denied"):
        return "failure"
    return None


def _denied(action: str) -> bool:
    a = action.lower()
    return any(w in a for w in _DENY_WORDS)


def _common(kv: dict, ctx: ParseContext, product: str, log_id_key: str) -> dict:
    out: dict[str, Any] = {
        "observer.vendor": "Fortinet",
        "observer.product": product,
        "observer.name": first(kv, "devname", "device_name", "dev_name", "hostname"),
        "observer.serial_number": first(kv, "devid", "device_id", "dev_id", "serial", "sn"),
        "event.code": first(kv, log_id_key),
        "message": first(kv, "msg", "logdesc"),
    }
    ts = forti_time(kv, ctx)
    if ts is not None:
        out["ts"] = ts
    return out


def _ports_ips(out: dict, kv: dict, src: str, dst: str, sport: str, dport: str) -> None:
    put_ip(out, "source.ip", kv.get(src))
    put_ip(out, "destination.ip", kv.get(dst))
    out["source.port"] = to_port(kv.get(sport))
    out["destination.port"] = to_port(kv.get(dport))


def _http(out: dict, kv: dict) -> None:
    method = first(kv, "http_method", "method")
    if method:
        out["http.request.method"] = str(method).upper()[:16]
    url = first(kv, "http_url", "url")
    if url:
        set_url(out, url)
    host = first(kv, "http_host", "hostname")
    if host:
        out["url.domain"] = str(host).split(":", 1)[0][:255] if not str(host).startswith("[") else host
    agent = first(kv, "http_agent", "agent", "user_agent")
    if agent:
        out["user_agent.original"] = agent
    status = to_port(first(kv, "http_retcode", "http_status", "status_code"))
    if status is not None and 100 <= status <= 999:
        out["http.response.status_code"] = status


def _bytes(out: dict, sent: Any, rcvd: Any, sent_pkt: Any = None, rcvd_pkt: Any = None) -> None:
    sb, db = to_count(sent), to_count(rcvd)
    sp, dp = to_count(sent_pkt), to_count(rcvd_pkt)
    out["source.bytes"], out["destination.bytes"] = sb, db
    out["source.packets"], out["destination.packets"] = sp, dp
    if sb is not None or db is not None:
        out["network.bytes"] = (sb or 0) + (db or 0)
    if sp is not None or dp is not None:
        out["network.packets"] = (sp or 0) + (dp or 0)


def _ui_ip(out: dict, kv: dict) -> None:
    if "source.ip" in out:
        return
    m = _PAREN_IP_RE.search(str(kv.get("ui") or ""))
    if m:
        put_ip(out, "source.ip", m.group(1))


def _event_log(out: dict, kv: dict) -> None:
    out["event.kind"] = "event"
    out["user.name"] = _user(first(kv, "user", "user_name", "admin"))
    action = first(kv, "action")
    out["event.action"] = str(action).lower() if action else None
    out["event.outcome"] = _outcome(first(kv, "status", "result"))
    desc = (first(kv, "logdesc") or "").lower()
    if (action and str(action).lower() in ("login", "logout", "logon", "logoff")) or "login" in desc:
        out["event.category"] = "authentication"
        out["event.type"] = "start" if "logout" not in str(action).lower() else "end"
    else:
        out["event.category"] = "configuration" if (first(kv, "cfgpath", "cfgobj")) else None
        out["event.type"] = "info"
    out["event.reason"] = first(kv, "reason")


def _finish(out: dict, kv: dict, ns: str) -> dict:
    out = compact(out)
    out["_ns"] = ns
    out["_original"] = kv
    return out


def _kv_of(record: Record) -> dict:
    kv = record if isinstance(record, dict) else parse_kv(text_of(record))
    if len(kv) < 2 or "type" not in kv and "logid" not in kv and "log_id" not in kv:
        raise ParseError("not a Fortinet key=value log")
    return kv


# --- FortiGate ---------------------------------------------------------------

_ALERT_UTM = frozenset({"ips", "virus", "anomaly", "botnet"})
_UTM_CATEGORY = {"ips": "intrusion_detection", "anomaly": "intrusion_detection",
                 "virus": "malware", "webfilter": "web", "waf": "web", "dns": "network",
                 "app-ctrl": "network", "ssl": "network", "emailfilter": "email",
                 "dlp": "file", "file-filter": "file", "botnet": "intrusion_detection"}


@guarded
def parse_fortigate(record: Record, ctx: ParseContext) -> dict:
    kv = _kv_of(record)
    typ = (kv.get("type") or "").strip().lower() or "log"
    sub = (kv.get("subtype") or "").strip().lower()
    out = _common(kv, ctx, "FortiGate", "logid")
    out["event.dataset"] = dataset_name("fortigate", typ)
    _ports_ips(out, kv, "srcip", "dstip", "srcport", "dstport")
    out["network.transport"] = _transport(kv.get("proto"))
    out["network.protocol"] = _service(kv.get("service"))
    out["network.application"] = first(kv, "app")
    out["user.name"] = _user(first(kv, "user", "unauthuser"))
    _country(out, "source", kv.get("srccountry"))
    _country(out, "destination", kv.get("dstcountry"))
    out["source.domain"] = first(kv, "srcname")
    level = _level(kv.get("level"))
    action = (first(kv, "action") or "")
    if typ == "traffic":
        out["event.kind"] = "event"
        out["event.category"] = "network"
        out["event.action"] = action.lower() or None
        a = action.lower()
        if a == "deny" or a == "block" or a == "drop":
            out["event.type"], out["event.outcome"] = "denied", "failure"
        elif a in ("accept", "close", "server-rst", "client-rst", "allow", "pass"):
            out["event.type"], out["event.outcome"] = "allowed", "success"
        elif a == "timeout":
            out["event.type"], out["event.outcome"] = "allowed", "unknown"
        elif a:
            out["event.type"] = "info"
        out["rule.id"] = first(kv, "policyid")
        out["rule.name"] = first(kv, "policyname")
        _bytes(out, kv.get("sentbyte"), kv.get("rcvdbyte"), kv.get("sentpkt"), kv.get("rcvdpkt"))
        out["event.severity"] = level
    elif typ == "utm":
        out["event.kind"] = "alert" if sub in _ALERT_UTM else "event"
        out["event.category"] = _UTM_CATEGORY.get(sub, "network")
        out["rule.category"] = sub or None
        out["event.action"] = action.lower() or first(kv, "eventtype")
        if action:
            out["event.type"] = "denied" if _denied(action) else "allowed"
        if sub in ("ips", "anomaly", "botnet"):
            out["rule.id"], out["rule.name"] = first(kv, "attackid"), first(kv, "attack")
        elif sub == "virus":
            out["rule.id"], out["rule.name"] = first(kv, "virusid"), first(kv, "virus")
            out["file.name"] = first(kv, "filename")
            sha = first(kv, "analyticscksum", "filehash")
            if sha and len(str(sha)) == 64:
                out["file.hash.sha256"] = str(sha).lower()
        elif sub == "webfilter":
            out["rule.id"], out["rule.name"] = first(kv, "cat"), first(kv, "catdesc")
        elif sub == "app-ctrl":
            out["rule.id"], out["rule.name"] = first(kv, "appid"), first(kv, "app")
        elif sub == "dns":
            out["dns.question.name"] = first(kv, "qname")
            out["dns.question.type"] = first(kv, "qtype")
            out["dns.type"] = {"dns-query": "query", "dns-response": "answer"}.get(str(kv.get("eventtype")))
            out["dns.answers"] = [a for a in re.split(r"[,\s]+", str(first(kv, "ipaddr") or "")) if valid_ip(a)][:64]
            out["rule.id"], out["rule.name"] = first(kv, "catid", "cat"), first(kv, "catdesc")
            out["dns.response_code"] = _RCODES.get(int(kv["rcode"]), kv["rcode"]) if (
                kv.get("rcode") or "").isdigit() else None
            out["network.protocol"] = "dns"
            if first(kv, "botnetdomain", "botnetip"):
                out["event.kind"], out["dns.threat"] = "alert", "FortiGate: botnet command and control"
        else:
            out["rule.id"] = first(kv, "attackid", "policyid")
            out["rule.name"] = first(kv, "attack", "policyname")
        out["rule.reference"] = first(kv, "ref")
        _http(out, kv)
        out["event.severity"] = _level(kv.get("severity")) or _level(kv.get("crlevel")) or level
        _bytes(out, kv.get("sentbyte"), kv.get("rcvdbyte"))
    elif typ == "event":
        _event_log(out, kv)
        out["rule.name"] = first(kv, "logdesc")
        out["rule.category"] = sub or None
        _ui_ip(out, kv)
        out["event.severity"] = level
    else:
        out["event.kind"] = "event"
        out["event.action"] = action.lower() or None
        out["rule.category"] = sub or None
        out["event.severity"] = level
    return _finish(out, kv, "fortinet.fortigate")


# --- FortiWeb ----------------------------------------------------------------

@guarded
def parse_fortiweb(record: Record, ctx: ParseContext) -> dict:
    kv = _kv_of(record)
    typ = (kv.get("type") or "").strip().lower() or "log"
    out = _common(kv, ctx, "FortiWeb", "log_id")
    out["event.dataset"] = dataset_name("fortiweb", typ)
    _ports_ips(out, kv, "src", "dst", "src_port", "dst_port")
    out["network.transport"] = _transport(kv.get("proto"))
    out["network.protocol"] = _service(kv.get("service"))
    _country(out, "source", kv.get("srccountry"))
    pri = _level(kv.get("pri"))
    action = first(kv, "action") or ""
    if typ == "attack":
        out["event.kind"] = "alert"
        out["event.category"] = "intrusion_detection"
        out["rule.category"] = first(kv, "main_type")
        out["rule.name"] = first(kv, "sub_type", "signature_subclass", "main_type")
        # Machine learning logs one sub_type for every threat; the threat is in msg.
        threat = str(kv.get("msg") or "").partition("Machine Learning Anomaly Detection: ")[2].strip()
        if threat:
            out["rule.name"] = f"Machine Learning: {threat}"[:200]
        sig = first(kv, "signature_id")
        out["rule.id"] = sig if sig and str(sig).strip("0") else None
        out["rule.ruleset"] = first(kv, "policy")
        out["event.action"] = action.lower() or None
        if action:
            out["event.type"] = "denied" if _denied(action) else "allowed"
        out["user.name"] = _user(first(kv, "user_name", "user"))
        out["event.severity"] = _level(kv.get("severity_level")) or pri
        out["threat.level"] = first(kv, "threat_level")
        _http(out, kv)
        if out.get("message") is None:
            out["message"] = out.get("rule.name")
    elif typ == "traffic":
        out["event.kind"] = "event"
        out["event.category"] = "web"
        out["event.action"] = action.lower() or None
        out["rule.ruleset"] = first(kv, "policy")
        out["user.name"] = _user(first(kv, "user_name", "user"))
        _http(out, kv)
        _bytes(out, first(kv, "sent_bytes", "sentbyte", "bytes_sent", "bytes_out", "bytes"),
               first(kv, "received_bytes", "rcvdbyte", "bytes_received", "bytes_in"))
        out["event.severity"] = pri
    elif typ == "event":
        _event_log(out, kv)
        out["rule.category"] = first(kv, "subtype", "sub_type")
        _ui_ip(out, kv)
        out["event.severity"] = pri
    else:
        out["event.kind"] = "event"
        out["event.severity"] = pri
    return _finish(out, kv, "fortinet.fortiweb")


@guarded
def parse_satom(record: Record, ctx: ParseContext) -> dict:
    """One WAF attack SATOM read from an appliance (services/satom_link.py).

    ``{"product", "device", "incident", "fields"}``: ``fields`` is the attack-log
    row; SATOM names a FortiADC row's fields as FortiWeb does.
    """
    rec = json_of(record)
    fields = rec.get("fields")
    if not isinstance(fields, dict):
        raise ParseError("a SATOM record without fields")
    kv = {str(k): str(v) for k, v in fields.items()
          if not blank(v) and not isinstance(v, (dict, list))}
    kv.setdefault("eventtime", kv.get("rel_time", ""))
    kv.update(type="attack", devname=str(rec.get("device") or ""), reported_by="SATOM",
              satom_incident=str(rec.get("incident") or ""))
    out = parse_fortiweb(kv, ctx)
    if rec.get("product") == "fortiadc":
        out["event.dataset"], out["observer.product"] = "fortiadc.attack", "FortiADC"
    return out


# --- FortiADC ----------------------------------------------------------------

@guarded
def parse_fortiadc(record: Record, ctx: ParseContext) -> dict:
    kv = _kv_of(record)
    typ = (kv.get("type") or "").strip().lower() or "log"
    sub = (first(kv, "subtype", "sub_type") or "").lower()
    out = _common(kv, ctx, "FortiADC", "log_id")
    out["event.dataset"] = dataset_name("fortiadc", typ)
    _ports_ips(out, kv, "src", "dst", "src_port", "dst_port")
    out["network.transport"] = _transport(kv.get("proto"))
    out["network.protocol"] = _service(kv.get("service"))
    _country(out, "source", kv.get("srccountry"))
    _country(out, "destination", kv.get("dstcountry"))
    pri = _level(kv.get("pri"))
    action = first(kv, "action") or ""
    if typ == "attack":
        out["event.kind"] = "alert"
        out["event.category"] = "intrusion_detection"
        out["rule.category"] = sub or None
        out["rule.id"] = first(kv, "attack_id", "signature_id", "sig_id")
        out["rule.name"] = first(kv, "attack_name", "signature", "attack_type") or sub or None
        out["rule.ruleset"] = first(kv, "policy")
        out["event.action"] = action.lower() or None
        if action:
            out["event.type"] = "denied" if _denied(action) else "allowed"
        out["event.severity"] = _level(kv.get("severity")) or pri
        _http(out, kv)
    elif typ == "traffic":
        out["event.kind"] = "event"
        out["event.category"] = "web" if sub.startswith("slb_http") else "network"
        out["rule.category"] = sub or None
        out["rule.name"] = first(kv, "policy", "vs")
        out["event.action"] = action.lower() or None
        _http(out, kv)
        _bytes(out, kv.get("ibytes"), kv.get("obytes"))
        out["event.severity"] = pri
        req = _DNS_REQ_RE.search(record) if isinstance(record, str) else None
        if req:
            out["dns.question.name"] = req.group(1).rstrip(".").lower()
            out["dns.question.type"] = rr_type(req.group(2))
    elif typ == "event":
        _event_log(out, kv)
        out["rule.category"] = sub or None
        _ui_ip(out, kv)
        out["event.severity"] = pri
    else:
        out["event.kind"] = "event"
        out["event.severity"] = pri
    return _finish(out, kv, "fortinet.fortiadc")


# --- detection -----------------------------------------------------------------

_FWB_KEYS = ("main_type", "sub_type", "severity_level", "threat_level", "signature_subclass",
             "timezone_dayst", "http_session_id", "threat_weight")
_ADC_KEYS = ("ibytes", "obytes", "trans_src", "trans_dst", "real_server", "vs", "attack_type")


def forti_kind(kv: dict) -> str | None:
    """Which Fortinet product wrote this kv dict (None when not Fortinet).

    * FortiOS (FortiGate) uses keys without underscores: ``logid``, ``devid``,
      ``eventtime``, ``srcip``/``dstip``.
    * FortiWeb and FortiADC both use ``log_id``/``msg_id``/``pri``; FortiWeb
      alone writes ``main_type``/``sub_type``/``severity_level``/
      ``threat_level``/``timezone_dayst``, a ``device_id`` (``FV...``) and a
      ``timezone`` on every line; FortiADC writes ``ibytes``/``obytes``/
      ``trans_*``/``real_server`` and ``subtype`` (no ``device_id``). A
      ``log_id`` line with neither marker is taken as FortiADC.
    """
    if "logid" in kv or "devid" in kv or ("srcip" in kv and "type" in kv and "dstip" in kv):
        return "fortigate"
    if "log_id" not in kv and "msg_id" not in kv:
        return None
    if any(k in kv for k in _FWB_KEYS):
        return "fortiweb"
    dev = str(kv.get("device_id") or kv.get("devname") or "")
    if dev.upper().startswith("FV"):
        return "fortiweb"
    if dev.upper().startswith("FAD") or any(k in kv for k in _ADC_KEYS):
        return "fortiadc"
    if "timezone" in kv or "device_id" in kv:
        return "fortiweb"
    return "fortiadc"
