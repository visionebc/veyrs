"""DNS server logs: BIND, Unbound, dnsmasq / Pi-hole, Windows DNS Server, AdGuard Home.

One kind (``dns``) for all of them: every line says by itself who wrote it.
Written from each product's documentation or source, with the shapes below.

* **BIND** (ARM, category ``queries``, ``responses`` and ``rpz``)::

    client @0x7f91b8005490 192.0.2.5#62536 (www.example.com): query: www.example.com IN AAAA +E(0)K (192.0.2.53)
    client @0x7f91b8005490 192.0.2.5#62536 (bad.example): rpz QNAME NXDOMAIN rewrite bad.example/A/IN via ...

* **Unbound** (``log-queries``, ``log-replies``, ``log-local-actions``; OPNsense, pfSense)::

    [1735552800] unbound[1234:0] info: 192.0.2.5 www.example.com. A IN
    [1735552800] unbound[1234:0] info: 192.0.2.5 www.example.com. A IN NOERROR 0.012345 0 56
    [1735552800] unbound[1234:0] info: bad.example. always_nxdomain 192.0.2.5@62536 bad.example. A IN

* **dnsmasq / Pi-hole** (``log-queries``, also ``=extra``)::

    dnsmasq[123]: query[A] www.example.com from 192.0.2.5
    dnsmasq[123]: 45 192.0.2.5/62536 reply www.example.com is 198.51.100.7
    dnsmasq[123]: gravity blocked bad.example is 0.0.0.0

* **Windows DNS Server** debug log (``dns.log``; "Rcv ... Q" is a client asking,
  "Snd ... R Q" the answer to it; the date is in the server's own language, so a
  time with AM/PM is read month first and any other day first)::

    11/17/2021 6:00:00 AM 0D0C PACKET  00000272D98DD0B0 UDP Rcv 192.0.2.5  0002   Q [0001   D   NOERROR] A      (8)example(3)com(0)

* **AdGuard Home** ``querylog.json`` (one JSON object per line; ``Answer`` is the
  DNS reply as sent on the wire, base64)::

    {"T":"2026-12-30T10:00:00.123+01:00","QH":"www.example.com","QT":"A","QC":"IN","CP":"",
     "Answer":"...","IP":"192.0.2.5","Result":{"IsFiltered":true,"Reason":3},"Elapsed":837429}

Output: ``dns.question.name`` (lower case, no final dot), ``dns.question.type``,
``dns.type`` (``query`` or ``answer``), ``dns.response_code``, ``dns.answers``,
``source.ip`` = who asked, ``destination.ip`` = the server when the line names it,
``event.type`` = ``denied`` when the server refused to answer by a rule or list,
``dns.threat`` = why the server itself calls the name dangerous.
"""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import ipaddress
import re
from typing import Any

from .base import ParseContext, ParseError, Record, compact, guarded, json_of, put_ip, text_of, to_port, to_utc
from .syslog import parse_syslog, split_header

_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
          33: "SRV", 35: "NAPTR", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}

_BIND = re.compile(r"client (?:@0x[0-9a-f]+ )?(?P<ip>[0-9A-Fa-f:.]+)(?:%\w+)?#(?P<port>\d+)(?: \([^)]*\))?: "
                   r"(?:view [^:]+: )?(?P<rest>.*)")
_BIND_Q = re.compile(r"(?P<what>query|response): (?P<name>\S+) (?P<cls>\S+) (?P<type>\S+)(?: (?P<flags>\S+))?"
                     r"(?: \((?P<srv>[0-9A-Fa-f:.]+)\))?")
_BIND_RPZ = re.compile(r"rpz (?P<trigger>\S+) (?P<policy>\S+) rewrite (?P<name>\S+?)/(?P<type>\w+)/\w+ via (?P<via>\S+)")
_BIND_TS = re.compile(r"(\d{1,2})-([A-Z][a-z]{2})-(\d{4}) (\d{2}):(\d{2}):(\d{2})\.(\d{3}) ")
_UNBOUND = re.compile(r"(?:\[\d+:[0-9a-f]+\] )?(?:info|query|reply): (?P<rest>.+)")
_UNBOUND_Q = re.compile(r"(?P<ip>[0-9A-Fa-f:.]+) (?P<name>\S+)\.? (?P<type>[A-Z][A-Z0-9]*) (?P<cls>IN|CH|HS|CLASS\d+)"
                        r"(?: (?P<rcode>[A-Z]+) [\d.]+ [01] \d+.*)?$")
_UNBOUND_ZONE = re.compile(r"(?P<zone>\S+) (?P<action>[a-z_]+) (?P<ip>[0-9A-Fa-f:.]+)@(?P<port>\d+) (?P<name>\S+) "
                           r"(?P<type>[A-Z][A-Z0-9]*) \w+$")
_UNBOUND_TS = re.compile(r"\[(\d{9,11})\] unbound\S* ")
_MASQ = re.compile(r"(?:(?:UDP |TCP )?\d+ (?P<ip>[0-9A-Fa-f:.]+)/(?P<port>\d+) )?"
                   r"(?:query\[(?P<type>[\w=]+)\] (?P<name>\S+) from (?P<from>\S+)"
                   r"|(?P<src>reply|cached|cached-stale|config|exactly denied|regex denied|exactly blacklisted|regex blacklisted"
                   r"|gravity blocked|blocked upstream)(?: \(CNAME\))? (?P<rname>\S+) is (?P<val>\S+))")
_WIN = re.compile(r"(?P<date>\S+) (?P<time>\d{1,2}[:.]\d{2}[:.]\d{2})(?P<half> [AP]M)? +[0-9A-Fa-f]+ PACKET +[0-9A-Fa-f]+ "
                  r"(?P<proto>UDP|TCP) (?P<dir>Rcv|Snd) (?P<ip>\S+) +[0-9A-Fa-f]{4} (?P<reply>[R ]) (?P<op>[QNU?]) "
                  r"\[[0-9A-Fa-f]{4}[ A-Z]* (?P<rcode>[A-Z]+)\] (?P<type>\S+) +(?P<name>\(.*)")
_LABEL = re.compile(r"\((\d+)\)([^(]*)")

#: AdGuard Home `Result.Reason` (internal/filtering/reason.go).
_ADGUARD = {3: "blocked by a list", 4: "blocked as malware or phishing", 5: "blocked by parental control",
            6: "refused as invalid", 7: "safe search", 8: "blocked service", 9: "rewritten", 10: "rewritten",
            11: "rewritten"}


def _name(value: str) -> str:
    return value.rstrip(".").lower() or "."


def _wire_name(msg: bytes, i: int) -> int:
    """The offset after the name at ``i`` (names are not needed, only skipped)."""
    while msg[i]:
        if msg[i] >= 0xC0:
            return i + 2
        i += msg[i] + 1
    return i + 1


def _wire(msg: bytes) -> tuple[str, list[str]]:
    """(response code, addresses) of a DNS reply as sent on the wire (RFC 1035 4.1)."""
    rcode = _RCODES.get(msg[3] & 15, str(msg[3] & 15))
    i = 12
    for _ in range(int.from_bytes(msg[4:6], "big")):
        i = _wire_name(msg, i) + 4
    answers: list[str] = []
    for _ in range(min(int.from_bytes(msg[6:8], "big"), 64)):
        i = _wire_name(msg, i)
        rtype, size = int.from_bytes(msg[i:i + 2], "big"), int.from_bytes(msg[i + 8:i + 10], "big")
        data = msg[i + 10:i + 10 + size]
        i += 10 + size
        if rtype in (1, 28) and len(data) in (4, 16):
            answers.append(str(ipaddress.ip_address(data)))
    return rcode, answers


def rr_type(value: Any) -> str | None:
    """``28`` / ``"28"`` -> ``AAAA``; a name stays as it is."""
    t = str(value or "").strip()
    return (_TYPES.get(int(t), "TYPE" + t) if t.isdigit() else t.upper()) or None


def is_adguard(d: dict) -> bool:
    return "QH" in d and "QT" in d and "IP" in d and "T" in d


def _adguard(rec: dict, ctx: ParseContext) -> dict:
    res = rec.get("Result") if isinstance(rec.get("Result"), dict) else {}
    reason = res.get("Reason") if isinstance(res.get("Reason"), int) else 0
    out: dict[str, Any] = {"event.dataset": "adguard.query", "observer.vendor": "AdGuard",
                           "observer.product": "AdGuard Home", "ts": to_utc(rec.get("T"), ctx.tzinfo()),
                           "dns.question.name": _name(str(rec["QH"])), "dns.question.type": str(rec["QT"]),
                           "dns.type": "answer", "event.reason": _ADGUARD.get(reason),
                           "source.domain": rec.get("CID") or None}
    put_ip(out, "source.ip", rec.get("IP"))
    try:
        out["dns.response_code"], out["dns.answers"] = _wire(base64.b64decode(rec.get("Answer") or ""))
    except (binascii.Error, IndexError, ValueError, TypeError):
        pass                                   # a query with no reply, or a reply cut short
    if res.get("IsFiltered") and reason in (3, 4, 5, 6, 8):
        out["event.type"], out["event.action"] = "denied", "blocked"
        out["dns.answers"] = None              # the block page or 0.0.0.0, not where the name lives
    if reason == 4:
        out["dns.threat"] = "AdGuard Home: malware or phishing"
    rules = res.get("Rules")
    if isinstance(rules, list) and rules and isinstance(rules[0], dict):
        out["rule.name"] = str(rules[0].get("Text") or "")[:300] or None
    out["rule.name"] = out.get("rule.name") or res.get("ServiceName") or None
    return out


def _bind(m: re.Match) -> dict | None:
    out: dict[str, Any] = {"event.dataset": "bind.query", "observer.vendor": "ISC", "observer.product": "BIND"}
    put_ip(out, "source.ip", m["ip"])
    out["source.port"] = to_port(m["port"])
    q = _BIND_Q.match(m["rest"])
    if q:
        out.update({"dns.question.name": _name(q["name"]), "dns.question.type": q["type"],
                    "dns.type": "query" if q["what"] == "query" else "answer"})
        if q["what"] == "response":
            out["dns.response_code"] = q["flags"]
        elif q["srv"]:
            put_ip(out, "destination.ip", q["srv"])
        return out
    q = _BIND_RPZ.match(m["rest"])
    if not q:
        return None
    out.update({"dns.question.name": _name(q["name"]), "dns.question.type": q["type"], "dns.type": "answer",
                "rule.name": q["via"][:300]})
    if q["policy"].upper() != "PASSTHRU":
        out.update({"event.type": "denied", "event.action": "blocked"})
        if q["policy"].upper() == "NXDOMAIN":
            out["dns.response_code"] = "NXDOMAIN"
    return out


def _unbound(text: str) -> dict | None:
    out: dict[str, Any] = {"event.dataset": "unbound.query", "observer.vendor": "NLnet Labs",
                           "observer.product": "Unbound"}
    q = _UNBOUND_ZONE.match(text)
    if q:
        out["event.action"] = q["action"]
        out["source.port"] = to_port(q["port"])
        out["dns.type"] = "answer"
        out["rule.name"] = q["zone"]
        # inform and transparent only write the line; the others answer in place of the real server.
        if q["action"].startswith(("deny", "refuse", "always_", "inform_deny", "block", "static")) \
                and q["action"] != "always_transparent":
            out["event.type"], out["event.action"] = "denied", "blocked"
    else:
        q = _UNBOUND_Q.match(text)
        if not q:
            return None
        out["dns.type"] = "answer" if q["rcode"] else "query"
        out["dns.response_code"] = q["rcode"]
    put_ip(out, "source.ip", q["ip"])
    out["dns.question.name"], out["dns.question.type"] = _name(q["name"]), q["type"]
    return out if "source.ip" in out else None


def _dnsmasq(m: re.Match) -> dict:
    out: dict[str, Any] = {"event.dataset": "dnsmasq.query", "observer.product": "dnsmasq"}
    put_ip(out, "source.ip", m["ip"] or m["from"])
    out["source.port"] = to_port(m["port"])
    if m["name"]:
        t = m["type"].partition("=")[2] or m["type"]          # type=65 is a type dnsmasq has no name for
        out.update({"dns.question.name": _name(m["name"]), "dns.type": "query",
                    "dns.question.type": rr_type(t)})
        return out
    val = m["val"]
    out.update({"dns.question.name": _name(m["rname"]), "dns.type": "answer"})
    if val == "NXDOMAIN" or val in _RCODES.values():
        out["dns.response_code"] = val
    elif not val.startswith("<"):
        out["dns.response_code"] = "NOERROR"
        out["dns.answers"] = [val]
    if m["src"].startswith(("exactly", "regex", "gravity", "blocked")):
        out.update({"event.type": "denied", "event.action": "blocked", "rule.name": m["src"], "dns.answers": None})
    return out


def _windows(m: re.Match, ctx: ParseContext) -> dict:
    out: dict[str, Any] = {"event.dataset": "windows.dns", "observer.vendor": "Microsoft",
                           "observer.product": "Windows DNS Server", "ts": _win_time(m, ctx),
                           "network.transport": m["proto"].lower(),
                           "dns.question.name": _name(".".join(x for _n, x in _LABEL.findall(m["name"]) if x.strip())),
                           "dns.question.type": m["type"]}
    reply = m["reply"] == "R"
    out["dns.type"] = "answer" if reply else "query"
    if reply:
        out["dns.response_code"] = m["rcode"]
    # Received question / sent answer = a client. The other two are this server asking the next one.
    put_ip(out, "source.ip" if (m["dir"] == "Snd") == reply else "destination.ip", m["ip"])
    return out


def _win_time(m: re.Match, ctx: ParseContext) -> dt.datetime | None:
    nums = [int(x) for x in re.findall(r"\d+", m["date"])]
    if len(nums) != 3:
        return None
    if nums[0] > 31:
        year, month, day = nums
    else:
        month_first = nums[1] > 12 or (bool(m["half"]) and nums[0] <= 12)
        (month, day), year = (nums[:2] if month_first else nums[1::-1]), nums[2]
    hour, minute, second = (int(x) for x in re.split(r"[:.]", m["time"]))
    if m["half"]:
        hour = hour % 12 + (12 if m["half"] == " PM" else 0)
    try:
        return dt.datetime(year, month, day, hour, minute, second, tzinfo=ctx.tzinfo()).astimezone(dt.timezone.utc)
    except ValueError:
        return None


def _line(text: str, ctx: ParseContext) -> dict | None:
    """The parsed line, or None when it is not about a question or an answer."""
    s = text.strip()
    m = _WIN.match(s)
    if m:
        return _windows(m, ctx)
    hdr: dict = {}
    m = _BIND_TS.match(s)
    if m:
        day, mon, year, hh, mm, ss, ms = m.groups()
        if mon in _MONTHS:
            hdr["ts"] = dt.datetime(int(year), _MONTHS[mon], int(day), int(hh), int(mm), int(ss), int(ms) * 1000,
                                    tzinfo=ctx.tzinfo()).astimezone(dt.timezone.utc)
        msg = s[m.end():]
    elif (m := _UNBOUND_TS.match(s)):
        hdr["ts"] = to_utc(int(m[1]))
        msg = s[m.end():]
    else:
        got = split_header(s, ctx)
        hdr, msg = got if got else ({}, s)
        # "unbound[1234:0] info: ..." after a date: the process name is not a syslog tag.
        msg = re.sub(r"^unbound\S* ", "", msg)
    out = None
    if (at := msg.find("client ")) >= 0 and (m := _BIND.match(msg, at)):
        out = _bind(m)
    elif (m := _UNBOUND.match(msg)):
        out = _unbound(m["rest"].strip())
    elif (m := _MASQ.match(msg.removeprefix("dnsmasq: "))):
        out = _dnsmasq(m)
    if out is None:
        return None
    out.setdefault("ts", hdr.get("ts"))
    out["observer.name"] = hdr.get("host.name")
    return out


def looks_like_dns(text: str) -> bool:
    """A DNS server line (cheap test first: this runs for every line of a source that detects)."""
    if not ("query" in text or " PACKET " in text or "unbound" in text or "dnsmasq" in text or ": rpz " in text
            or "response: " in text):
        return False
    try:
        return _line(text, ParseContext()) is not None
    except (ValueError, IndexError):
        return False


@guarded
def parse_dns(record: Record, ctx: ParseContext) -> dict:
    if isinstance(record, dict) or record.lstrip().startswith("{"):
        rec = json_of(record)
        if not is_adguard(rec):
            raise ParseError("not a DNS query log")
        out, original = _adguard(rec, ctx), {k: v for k, v in rec.items() if k not in ("Answer", "OrigAnswer")}
    else:
        line = _line(text_of(record), ctx)
        if line is None:                       # what else the server says (forwarded, started...): plain syslog
            return parse_syslog(record, ctx)
        out, original = line, {}
    out.setdefault("event.type", "allowed")
    out.setdefault("event.action", out["dns.type"])
    out.update({"event.kind": "event", "event.category": "network", "network.protocol": "dns"})
    out["message"] = f"{out['dns.question.name']} {out.get('dns.question.type') or ''}".strip()
    out = compact(out)
    out["_ns"], out["_original"] = "dns.log", original
    return out


parse = parse_dns
