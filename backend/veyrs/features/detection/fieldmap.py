"""Sigma logsources and field names -> the events module's normalized fields.

Each supported logsource names (a) the VQL search that selects its events and
(b) the field taxonomy used for its Sigma field names. A Sigma field maps to
one or more VEYRS fields; several targets are tried in order (``coalesce``),
which is how one rule reads both Winlogbeat (``winlog.event_data.X``) and
NXLog (``winlog.X``) events, and the normalized field the parser filled.

Rules whose logsource is not listed here, or that use a field the taxonomy
does not know, are refused on import with the reason; nothing is silently
widened. Any field may also be written with its VEYRS name (``source.ip``,
``event.action``...), which passes through unchanged.
"""
from __future__ import annotations

import re

from ..events.fields import ALIASES, BY_NAME, DOC_FIELDS, DOC_PATH_RE

#: VEYRS document paths that exist without a column, plus a few the parsers fill.
_DOC_ONLY = frozenset(name for name, _t, _d in DOC_FIELDS) | frozenset({
    "process.parent.executable", "winlog.channel", "http.request.referrer", "url.query",
    "threat.tactic.id",
})


def _raw_windows(name: str) -> list[str]:
    return [f"winlog.event_data.{name}", f"winlog.{name}"]


_WINDOWS_COMMON: dict[str, list[str]] = {
    "EventID": ["winlog.event_id"],
    "Channel": ["winlog.channel"],
    "Provider_Name": ["event.provider"],
    "Computer": ["host.name"],
    "ComputerName": ["host.name"],
    "Hostname": ["host.name"],
    "Message": ["message"],
}

_PROCESS: dict[str, list[str]] = {
    "Image": ["process.executable", *_raw_windows("Image"), *_raw_windows("NewProcessName")],
    "CommandLine": ["process.command_line", *_raw_windows("CommandLine")],
    "ParentImage": ["process.parent.executable", *_raw_windows("ParentImage"),
                    *_raw_windows("ParentProcessName")],
    "ParentCommandLine": _raw_windows("ParentCommandLine"),
    "User": ["user.name", *_raw_windows("User"), *_raw_windows("SubjectUserName")],
    "ProcessId": ["process.pid", *_raw_windows("ProcessId")],
    "ParentProcessId": ["process.parent.pid", *_raw_windows("ParentProcessId")],
    "OriginalFileName": _raw_windows("OriginalFileName"),
    "IntegrityLevel": _raw_windows("IntegrityLevel"),
    "CurrentDirectory": _raw_windows("CurrentDirectory"),
    "Hashes": _raw_windows("Hashes"),
    "Product": _raw_windows("Product"),
    "Company": _raw_windows("Company"),
    "Description": _raw_windows("Description"),
}

_NETWORK: dict[str, list[str]] = {
    "SourceIp": ["source.ip"], "SourcePort": ["source.port"],
    "DestinationIp": ["destination.ip"], "DestinationPort": ["destination.port"],
    "DestinationHostname": ["destination.domain", "url.domain"],
    "Protocol": ["network.transport"], "Image": ["process.executable", *_raw_windows("Image")],
    "User": ["user.name"], "Initiated": _raw_windows("Initiated"),
    "src_ip": ["source.ip"], "dst_ip": ["destination.ip"], "src_port": ["source.port"],
    "dst_port": ["destination.port"], "action": ["event.action"], "protocol": ["network.transport"],
}

_WEB: dict[str, list[str]] = {
    "c-ip": ["source.ip"], "s-ip": ["destination.ip"], "src_ip": ["source.ip"],
    "dst_ip": ["destination.ip"],
    "cs-method": ["http.request.method"], "c-uri": ["url.full", "url.path"],
    "cs-uri-stem": ["url.path"], "cs-uri-query": ["url.query"], "c-uri-query": ["url.query"],
    "c-uri-stem": ["url.path"], "sc-status": ["http.response.status_code"],
    "c-useragent": ["user_agent.original"], "cs-user-agent": ["user_agent.original"],
    "cs-host": ["url.domain"], "r-dns": ["url.domain"], "cs-referrer": ["http.request.referrer"],
    "cs-cookie": ["http.request.cookie"], "cs-username": ["user.name"], "user": ["user.name"],
}

_DNS: dict[str, list[str]] = {
    "query": ["dns.question.name"], "QueryName": ["dns.question.name"],
    "record_type": ["dns.question.type"], "answer": ["dns.answers"],
    "QueryResults": ["dns.answers"], "src_ip": ["source.ip"], "Image": ["process.executable"],
}

_LINUX: dict[str, list[str]] = {
    "Image": ["process.executable", "process.name"], "CommandLine": ["process.command_line"],
    "User": ["user.name"], "user": ["user.name"], "ParentImage": ["process.parent.executable"],
    "host": ["host.name"], "pam_user": ["user.name"], "src_ip": ["source.ip"],
    "appname": ["syslog.appname"],
}

_IDS: dict[str, list[str]] = {
    "src_ip": ["source.ip"], "dest_ip": ["destination.ip"], "dst_ip": ["destination.ip"],
    "src_port": ["source.port"], "dest_port": ["destination.port"], "dst_port": ["destination.port"],
    "proto": ["network.transport"], "signature": ["rule.name"], "signature_id": ["rule.id"],
    "alert.signature": ["rule.name"], "alert.signature_id": ["rule.id"],
    "alert.category": ["rule.category"], "category": ["rule.category"],
    "severity": ["event.severity"], "action": ["event.action"],
}

#: (product, category, service) -> spec. ``None`` = the key must be absent.
LOGSOURCES: list[dict] = [
    {"product": "windows", "service": "security", "search": "event.dataset=windows.security",
     "fields": _WINDOWS_COMMON, "raw": "windows"},
    {"product": "windows", "service": "system", "search": "event.dataset=windows.system",
     "fields": _WINDOWS_COMMON, "raw": "windows"},
    {"product": "windows", "service": "sysmon",
     "search": "event.dataset=windows.microsoft_windows_sysmon_operational",
     "fields": {**_WINDOWS_COMMON, **_PROCESS}, "raw": "windows"},
    {"product": "windows", "service": "powershell",
     "search": "event.dataset=windows.microsoft_windows_powershell_operational",
     "fields": _WINDOWS_COMMON, "raw": "windows"},
    {"product": "windows", "service": "application", "search": "event.dataset=windows.application",
     "fields": _WINDOWS_COMMON, "raw": "windows"},
    {"product": "windows", "category": "process_creation",
     "search": "event.category=process event.type=start event.dataset=windows*",
     "fields": {**_WINDOWS_COMMON, **_PROCESS}, "raw": "windows"},
    {"product": "windows", "category": "network_connection",
     "search": "event.category=network event.dataset=windows*",
     "fields": {**_WINDOWS_COMMON, **_NETWORK}, "raw": "windows"},
    {"product": "windows", "search": "event.dataset=windows*", "fields": _WINDOWS_COMMON,
     "raw": "windows"},
    {"product": "linux", "category": "process_creation",
     "search": "event.category=process event.type=start", "fields": _LINUX},
    {"product": "linux", "service": "auth", "search": "event.dataset=syslog",
     "fields": _LINUX},
    {"product": "linux", "service": "sshd", "search": "event.dataset=syslog syslog.appname=sshd",
     "fields": _LINUX},
    {"product": "linux", "search": "event.dataset=syslog", "fields": _LINUX},
    {"category": "webserver", "search": "event.category=web", "fields": _WEB},
    {"category": "proxy", "search": "event.category=web", "fields": _WEB},
    {"category": "firewall", "search": "event.category=network", "fields": _NETWORK},
    {"category": "network_connection", "search": "event.category=network", "fields": _NETWORK},
    {"category": "dns", "search": "dns.question.name=*", "fields": _DNS},
    {"category": "dns_query", "search": "dns.question.name=*", "fields": _DNS},
    {"category": "ids", "search": "event.category=intrusion_detection", "fields": _IDS},
    {"product": "suricata", "search": "event.dataset=suricata.*", "fields": _IDS, "raw": "suricata"},
    {"product": "suricata", "category": "ids", "search": "event.dataset=suricata.alert",
     "fields": _IDS, "raw": "suricata"},
    {"product": "zeek", "search": "event.dataset=zeek.*", "fields": _NETWORK, "raw": "zeek"},
    {"product": "fortiweb", "search": "event.dataset=fortiweb.*", "fields": {**_WEB, **_IDS}},
    {"product": "fortiweb", "category": "waf", "search": "event.dataset=fortiweb.attack",
     "fields": {**_WEB, **_IDS}},
    {"category": "waf", "search": "event.category=intrusion_detection event.dataset=fortiweb.attack",
     "fields": {**_WEB, **_IDS}},
]

_KEYS = ("product", "category", "service")
_RAW_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]{0,63}$")


class MappingError(ValueError):
    pass


def resolve_logsource(logsource: dict) -> dict:
    if not isinstance(logsource, dict):
        raise MappingError("logsource must be a mapping (product / category / service)")
    want = {k: str(logsource[k]).strip().lower() for k in _KEYS if logsource.get(k) not in (None, "")}
    if not want:
        raise MappingError("logsource names no product, category or service")
    zeek_service = None
    if want.get("product") == "zeek" and "service" in want:
        zeek_service = want.pop("service")
    for spec in LOGSOURCES:
        have = {k: spec[k] for k in _KEYS if k in spec}
        if have == want:
            if zeek_service:
                if not _RAW_NAME.match(zeek_service):
                    raise MappingError(f"zeek service {zeek_service!r} is not a log name")
                return {**spec, "search": f"event.dataset=zeek.{zeek_service.lower()}",
                        "service": zeek_service}
            return spec
    label = "/".join(f"{k}:{v}" for k, v in want.items())
    raise MappingError(f"logsource {label} is not supported; supported: " + ", ".join(
        "/".join(f"{k}:{s[k]}" for k in _KEYS if k in s) for s in LOGSOURCES))


def is_veyrs_field(name: str) -> bool:
    canonical = ALIASES.get(name, name)
    return canonical in BY_NAME or canonical in _DOC_ONLY


def map_field(spec: dict, name: str) -> list[str]:
    """VEYRS field names (tried in order) for a Sigma field of this logsource."""
    fields = spec.get("fields") or {}
    if name in fields:
        return list(fields[name])
    if is_veyrs_field(name):
        return [ALIASES.get(name, name)]
    raw = spec.get("raw")
    if raw and _RAW_NAME.match(name):
        if raw == "windows":
            return _raw_windows(name)
        return [f"{raw}.{name}"]
    if raw and "." in name and DOC_PATH_RE.match(f"{raw}.{name}"):
        return [f"{raw}.{name}"]
    raise MappingError(f"field {name!r} is not mapped for this logsource; use a VEYRS field "
                       "name (e.g. source.ip) or one of: " + ", ".join(sorted(fields)))


def supported() -> list[dict]:
    return [{k: s[k] for k in _KEYS if k in s} | {"search": s["search"],
                                                  "fields": sorted(s.get("fields") or {}),
                                                  "raw_fallback": s.get("raw")}
            for s in LOGSOURCES]
