"""The normalized security-event field catalogue (ECS-aligned subset).

One list drives four things: the columns of `security_events` (the "hot"
fields every SOC query filters on), the normalizer that validates what a parser
produced, the VQL field whitelist, and the fields catalogue the console shows.

Names follow the Elastic Common Schema where ECS has a name for the concept
(`source.ip`, `event.outcome`, `process.command_line`). VEYRS does not claim
ECS conformance: only the subset below is typed and indexed, and
`event.severity` is VEYRS's 0-100 scale, not a vendor number.

Everything a parser emits that is not in the catalogue is kept, under its own
dotted name, in the `doc` JSONB column and is queryable in VQL as that dotted
name (resolved to a JSON path, see `vql.compiler`).
"""
from __future__ import annotations

import dataclasses
import re

#: Field types. `keyword` = exact string, `text` = free text (message),
#: `ip` = inet, `long` = integer, `date` = timestamptz, `bool`, `keywords` =
#: array of strings, `object` = JSON object.
TYPES = ("keyword", "text", "ip", "long", "date", "bool", "keywords", "object")


@dataclasses.dataclass(frozen=True)
class Field:
    name: str          # VQL / normalized-document name
    column: str        # column in security_events (and the ClickHouse table)
    type: str
    description: str
    #: Written by the pipeline, never taken from a parser.
    system: bool = False
    #: Bounds for `long` fields (values outside are moved to doc as invalid).
    min_value: int | None = None
    max_value: int | None = None


_F = Field
FIELDS: tuple[Field, ...] = (
    _F("ts", "ts", "date", "When the event happened (the source's timestamp, UTC). ECS @timestamp."),
    _F("ingested_at", "ingested_at", "date", "When VEYRS stored the event.", system=True),
    _F("id", "id", "keyword", "Event identifier (UUID).", system=True),
    _F("source_id", "source_id", "keyword", "The event source (`event_sources.id`) it arrived through.",
       system=True),
    _F("event.kind", "event_kind", "keyword", "ECS event.kind: alert, event, metric, state, pipeline_error."),
    _F("event.category", "event_category", "keyword",
       "ECS event.category: authentication, network, process, file, web, intrusion_detection, iam, ..."),
    _F("event.type", "event_type", "keyword", "ECS event.type: start, end, info, denied, allowed, creation, ..."),
    _F("event.action", "event_action", "keyword", "What happened, as the source names it (e.g. `logon-failed`)."),
    _F("event.outcome", "event_outcome", "keyword", "success, failure or unknown."),
    _F("event.severity", "severity", "long", "VEYRS severity 0-100 (0 = informational, 100 = critical).",
       min_value=0, max_value=100),
    _F("event.dataset", "dataset", "keyword", "Source and log type, e.g. `fortiweb.attack`, `suricata.alert`, "
       "`unparsed`."),
    _F("event.count", "event_count", "long", "How many identical events this row stands for (dedupe).",
       system=True, min_value=1),
    _F("source.ip", "src_ip", "ip", "Source address."),
    _F("source.port", "src_port", "long", "Source port.", min_value=0, max_value=65535),
    _F("source.geo.country_iso_code", "src_geo_country", "keyword",
       "Source country (ISO 3166-1 alpha-2) when the source states it."),
    _F("destination.ip", "dst_ip", "ip", "Destination address."),
    _F("destination.port", "dst_port", "long", "Destination port.", min_value=0, max_value=65535),
    _F("host.name", "host_name", "keyword", "Host the event is about (or was logged on)."),
    _F("host.ip", "host_ip", "ip", "Address of that host."),
    _F("asset.id", "asset_id", "keyword", "Asset-inventory id resolved from host/IP at ingestion.", system=True),
    _F("user.name", "user_name", "keyword", "User the event is about."),
    _F("user.domain", "user_domain", "keyword", "That user's domain or realm."),
    _F("process.name", "process_name", "keyword", "Process name (image file name)."),
    _F("process.command_line", "process_command_line", "text", "Full command line."),
    _F("process.pid", "process_pid", "long", "Process id.", min_value=0, max_value=2**31 - 1),
    _F("process.parent.name", "parent_process_name", "keyword", "Parent process name."),
    _F("process.parent.pid", "parent_process_pid", "long", "Parent process id.", min_value=0,
       max_value=2**31 - 1),
    _F("file.path", "file_path", "keyword", "File path."),
    _F("file.hash.sha256", "file_sha256", "keyword", "SHA-256 of the file (lower-case hex)."),
    _F("url.full", "url_full", "keyword", "Full URL (or request target) of a web event."),
    _F("url.domain", "url_domain", "keyword", "Host part of the URL / HTTP Host header."),
    _F("url.path", "url_path", "keyword", "Path part of the URL."),
    _F("http.request.method", "http_method", "keyword", "HTTP method, upper-case."),
    _F("http.response.status_code", "http_status_code", "long", "HTTP status code.", min_value=0,
       max_value=999),
    _F("user_agent.original", "user_agent", "keyword", "HTTP User-Agent."),
    _F("network.protocol", "network_protocol", "keyword", "Application or transport protocol, lower-case."),
    _F("network.bytes", "network_bytes", "long", "Bytes in both directions.", min_value=0),
    _F("network.packets", "network_packets", "long", "Packets in both directions.", min_value=0),
    _F("network.direction", "network_direction", "keyword",
       "inbound, outbound, internal, external or unknown."),
    _F("rule.id", "rule_id", "keyword", "Id of the rule/signature that produced the event."),
    _F("rule.name", "rule_name", "keyword", "Name of that rule/signature."),
    _F("threat.technique.id", "threat_technique_ids", "keywords", "MITRE ATT&CK technique ids, e.g. T1110."),
    _F("observer.vendor", "observer_vendor", "keyword", "Vendor of the device that logged the event."),
    _F("observer.product", "observer_product", "keyword", "Product of that device."),
    _F("observer.name", "observer_name", "keyword", "Device name."),
    _F("observer.serial_number", "observer_serial", "keyword", "Device serial number."),
    _F("message", "message", "text", "Human-readable message. Free-text search terms match here."),
    _F("labels", "labels", "object", "Free key/value labels (strings)."),
    _F("veyrs.in_maintenance", "in_maintenance", "bool",
       "The asset/host was inside a maintenance window when the event happened.", system=True),
    _F("veyrs.trusted_source", "trusted_source", "bool",
       "source.ip is inside one of the tenant's trusted networks.", system=True),
    _F("fingerprint", "fingerprint", "keyword", "SHA-256 of source + payload; the dedupe key.", system=True),
)

BY_NAME: dict[str, Field] = {f.name: f for f in FIELDS}
BY_COLUMN: dict[str, Field] = {f.column: f for f in FIELDS}

#: Convenience aliases accepted in VQL (never stored under these names).
ALIASES = {
    "_time": "ts", "@timestamp": "ts", "timestamp": "ts",
    "dataset": "event.dataset", "severity": "event.severity",
    "src": "source.ip", "src_ip": "source.ip", "dst": "destination.ip", "dest": "destination.ip",
    "dst_ip": "destination.ip", "src_port": "source.port", "dst_port": "destination.port",
    "host": "host.name", "user": "user.name", "action": "event.action", "outcome": "event.outcome",
}

#: Doc-only fields (no column) that parsers commonly emit. Listed for the
#: catalogue and the docs; any other identifier-safe dotted name also resolves.
DOC_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("event.code", "keyword", "Vendor event code (e.g. Windows event id 4625)."),
    ("event.provider", "keyword", "Log provider / channel."),
    ("event.reason", "keyword", "Why the outcome happened, when stated."),
    ("event.original_ts", "keyword", "Original timestamp when it was clamped (clock skew)."),
    ("event.start", "keyword", "Start of the activity (flows, sessions), ISO-8601."),
    ("event.end", "keyword", "End of the activity, ISO-8601."),
    ("event.duration", "long", "Duration in nanoseconds, when stated."),
    ("file.name", "keyword", "File name without directory."),
    ("process.executable", "keyword", "Full path of the process image."),
    ("observer.ip", "keyword", "Address of the device that logged the event."),
    ("source.domain", "keyword", "Source host name."),
    ("source.bytes", "long", "Bytes sent by the source."),
    ("source.packets", "long", "Packets sent by the source."),
    ("destination.domain", "keyword", "Destination host name."),
    ("destination.bytes", "long", "Bytes sent by the destination."),
    ("destination.packets", "long", "Packets sent by the destination."),
    ("destination.geo.country_iso_code", "keyword", "Destination country, when stated."),
    ("network.transport", "keyword", "tcp, udp, icmp, ..."),
    ("network.application", "keyword", "Application name as the device classified it."),
    ("dns.question.name", "keyword", "DNS query name."),
    ("dns.question.type", "keyword", "DNS query type (A, AAAA, TXT, ...)."),
    ("dns.response_code", "keyword", "DNS response code (NOERROR, NXDOMAIN, ...)."),
    ("dns.answers", "keywords", "DNS answers."),
    ("dns.type", "keyword", "query or answer: which half of the exchange the line describes."),
    ("dns.threat", "keyword", "Why the DNS server itself calls the name dangerous."),
    ("tls.server.name", "keyword", "TLS SNI."),
    ("tls.version", "keyword", "TLS version."),
    ("tls.client.ja3", "keyword", "JA3 fingerprint."),
    ("user.target.name", "keyword", "User acted upon (created, added to a group, ...)."),
    ("user.target.domain", "keyword", "Domain of that user."),
    ("group.name", "keyword", "Group acted upon."),
    ("service.name", "keyword", "Service acted upon (e.g. installed service)."),
    ("winlog.logon.type", "keyword", "Windows logon type."),
    ("winlog.event_id", "long", "Windows event id."),
    ("agent.name", "keyword", "Collecting agent name (Wazuh, Winlogbeat, ...)."),
    ("agent.id", "keyword", "Collecting agent id."),
    ("rule.category", "keyword", "Rule category / group."),
    ("rule.ruleset", "keyword", "Ruleset name."),
    ("syslog.facility", "long", "Syslog facility number."),
    ("syslog.severity", "long", "Syslog severity number (0 emergency .. 7 debug)."),
    ("syslog.appname", "keyword", "Syslog APP-NAME / TAG."),
)

#: A dotted field name VQL accepts as a document path.
DOC_PATH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_@\-]*(\.[A-Za-z0-9_@\-]+){0,15}$")

#: Columns of security_events in insert order (also the ClickHouse order).
COLUMNS: tuple[str, ...] = (
    "id", "ts", "ingested_at", "organization_id", "source_id", "dataset",
    "event_kind", "event_category", "event_type", "event_action", "event_outcome", "severity",
    "event_count", "src_ip", "src_port", "src_geo_country", "dst_ip", "dst_port",
    "host_name", "host_ip", "asset_id", "user_name", "user_domain",
    "process_name", "process_command_line", "process_pid", "parent_process_name",
    "parent_process_pid", "file_path", "file_sha256", "url_full", "url_domain", "url_path",
    "http_method", "http_status_code", "user_agent", "network_protocol", "network_bytes",
    "network_packets", "network_direction", "rule_id", "rule_name", "threat_technique_ids",
    "observer_vendor", "observer_product", "observer_name", "observer_serial", "message",
    "labels", "in_maintenance", "trusted_source", "fingerprint", "doc", "raw",
)


def resolve_name(name: str) -> str:
    """Alias -> canonical field name (unchanged when not an alias)."""
    return ALIASES.get(name, name)


def catalogue() -> list[dict]:
    """The fields catalogue (API + console + docs)."""
    out = [{"name": f.name, "type": f.type, "description": f.description, "indexed": True,
            "column": True, "system": f.system} for f in FIELDS]
    out.extend({"name": n, "type": t, "description": d, "indexed": False, "column": False,
                "system": False} for n, t, d in DOC_FIELDS)
    out.append({"name": "doc.<path>", "type": "keyword",
                "description": "Any other field of the normalized document, by dotted path "
                               "(vendor fields live under their namespace, e.g. "
                               "doc.suricata.alert.signature or suricata.alert.signature).",
                "indexed": False, "column": False, "system": False})
    return out
