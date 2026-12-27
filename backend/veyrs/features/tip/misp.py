"""MISP connector: ``events/restSearch`` (or ``attributes/restSearch``), JSON format.

Written from MISP's documented REST API (the automation key goes in the
``Authorization`` header; ``Accept: application/json``). Nothing from MISP's
code base is used.

Mapping:

* an event -> a ``report`` object (``report--<event uuid>``, name = ``info``,
  published = ``date``), its ``object_refs`` = the indicators it produced;
* an attribute (also inside MISP objects) with ``to_ids`` -> an indicator
  (attribute types below); composite types (``ip-dst|port``,
  ``filename|sha256``, ``domain|ip``) yield their indicator part(s);
* tags: ``tlp:*`` -> TLP (attribute tag, else event tag, else the feed's
  default); MITRE ATT&CK galaxy tags -> technique ids; other tags -> labels.

Feed options: ``mode`` events|attributes (default events), ``tags`` (list),
``last`` (first sync window, default ``30d``), ``published_only`` (default
true), ``to_ids_only`` (default true), ``page_size`` (default 100),
``max_pages`` (default 20). The cursor is the newest event/attribute
``timestamp`` seen; the next run asks for ``timestamp`` >= cursor.
"""
from __future__ import annotations

import re
import uuid
from typing import Any, Iterable

from . import normalize as nz
from .http import FeedHttpError, FeedSpec, get_json

TYPE_MAP = {
    "ip-src": ["ip"], "ip-dst": ["ip"], "ip-src|port": ["ip"], "ip-dst|port": ["ip"],
    "domain": ["domain"], "hostname": ["domain"], "domain|ip": ["domain", "ip"],
    "hostname|port": ["domain"], "url": ["url"], "link": [],
    "md5": ["md5"], "sha1": ["sha1"], "sha256": ["sha256"], "sha512": ["sha512"],
    "filename|md5": ["filename", "md5"], "filename|sha1": ["filename", "sha1"],
    "filename|sha256": ["filename", "sha256"], "filename": ["filename"],
    "email": ["email"], "email-src": ["email"], "email-dst": ["email"],
    "ja3-fingerprint-md5": ["ja3"], "user-agent": ["user-agent"], "vulnerability": ["cve"],
}
_TECHNIQUE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")


def _tags(obj: dict) -> list[str]:
    out = []
    for t in obj.get("Tag") or []:
        if isinstance(t, dict) and t.get("name"):
            out.append(str(t["name"]))
    return out


def _split_tags(tags: Iterable[str]) -> tuple[str | None, list[str], list[str]]:
    tlp, labels, techniques = None, [], []
    for t in tags:
        low = t.lower()
        if low.startswith("tlp:"):
            tlp = nz.normalize_tlp(low, "") or tlp
            continue
        if "mitre-attack" in low:
            techniques += _TECHNIQUE.findall(t)
            continue
        labels.append(t[:120])
    return tlp, labels[:20], techniques


def _values(attr_type: str, value: str) -> list[tuple[str, str]]:
    kinds = TYPE_MAP.get(attr_type)
    if not kinds:
        return []
    parts = str(value).split("|") if "|" in attr_type else [str(value)]
    out = []
    for i, kind in enumerate(kinds):
        part = parts[i] if i < len(parts) else parts[-1]
        out.append((kind, part.strip()))
    return out


def attribute_items(attr: dict, *, event_tlp: str | None, event_labels: list[str],
                    event_techniques: list[str], to_ids_only: bool) -> list[dict]:
    if to_ids_only and not attr.get("to_ids"):
        return []
    if attr.get("deleted"):
        return []
    tlp, labels, techniques = _split_tags(_tags(attr))
    out = []
    for kind, value in _values(str(attr.get("type") or ""), str(attr.get("value") or "")):
        out.append({"type": kind, "value": value, "tlp": tlp or event_tlp,
                    "labels": list(dict.fromkeys(labels + event_labels + ([attr["category"]] if attr.get("category") else []))),
                    "technique_ids": list(dict.fromkeys(techniques + event_techniques)),
                    "description": attr.get("comment") or None,
                    "first_seen": attr.get("first_seen") or attr.get("timestamp"),
                    "last_seen": attr.get("last_seen") or attr.get("timestamp"),
                    "misp_uuid": attr.get("uuid")})
    return out


def map_event(event: dict, *, to_ids_only: bool = True) -> tuple[dict | None, list[dict]]:
    """(report object data, indicator item dicts) for one MISP event."""
    tlp, labels, techniques = _split_tags(_tags(event))
    if event.get("threat_level_id"):
        labels.append(f"misp:threat-level={event['threat_level_id']}")
    attrs = list(event.get("Attribute") or [])
    for obj in event.get("Object") or []:
        if isinstance(obj, dict):
            attrs.extend(obj.get("Attribute") or [])
    items: list[dict] = []
    for a in attrs:
        if isinstance(a, dict):
            items.extend(attribute_items(a, event_tlp=tlp, event_labels=labels,
                                         event_techniques=techniques, to_ids_only=to_ids_only))
    report = None
    ev_uuid = event.get("uuid")
    try:
        sid = f"report--{uuid.UUID(str(ev_uuid))}" if ev_uuid else None
    except ValueError:
        sid = None
    if event.get("info"):
        report = {"type": "report", "stix_id": sid, "name": str(event["info"])[:400],
                  "description": None, "labels": labels, "tlp": tlp, "published": event.get("date"),
                  "technique_ids": techniques,
                  "external_references": [{"source_name": "misp", "external_id": str(event.get("id") or ev_uuid)}],
                  "properties": {"report_types": ["threat-report"], "misp_event_id": event.get("id"),
                                 "misp_uuid": ev_uuid}}
    return report, items


def _max_ts(current: str | None, candidate: Any) -> str | None:
    try:
        c = int(str(candidate))
    except (TypeError, ValueError):
        return current
    try:
        cur = int(str(current)) if current else None
    except ValueError:
        cur = None
    return str(c if cur is None else max(c, cur))


def fetch(spec: FeedSpec) -> dict:
    o = spec.options or {}
    mode = o.get("mode") or "events"
    if mode not in ("events", "attributes"):
        raise FeedHttpError("mode must be events or attributes", retryable=False)
    size = max(1, min(int(o.get("page_size") or 100), 1000))
    max_pages = max(1, min(int(o.get("max_pages") or 20), 500))
    to_ids_only = o.get("to_ids_only", True) is not False
    base = spec.url.rstrip("/")
    url = f"{base}/events/restSearch" if mode == "events" else f"{base}/attributes/restSearch"
    body: dict[str, Any] = {"returnFormat": "json", "limit": size}
    if o.get("published_only", True) is not False:
        body["published"] = True
    if o.get("tags"):
        body["tags"] = [str(t) for t in o["tags"]][:50]
    if spec.cursor:
        body["timestamp"] = spec.cursor
    else:
        body["last"] = str(o.get("last") or "30d")
    if mode == "attributes" and to_ids_only:
        body["to_ids"] = True
    reports: list[dict] = []
    items: list[dict] = []
    cursor = spec.cursor
    received = 0
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    for page in range(1, max_pages + 1):
        doc, _ = get_json(spec, "POST", url, headers=headers, json_body={**body, "page": page})
        resp = doc.get("response") if isinstance(doc, dict) else doc
        if mode == "events":
            events = resp if isinstance(resp, list) else []
            for wrapper in events:
                ev = wrapper.get("Event") if isinstance(wrapper, dict) else None
                if not isinstance(ev, dict):
                    continue
                received += 1
                report, its = map_event(ev, to_ids_only=to_ids_only)
                if report is not None:
                    report["_items"] = len(its)
                    reports.append({"report": report, "items": its})
                else:
                    items.extend(its)
                cursor = _max_ts(cursor, ev.get("timestamp"))
            if len(events) < size:
                break
        else:
            attrs = (resp or {}).get("Attribute") if isinstance(resp, dict) else None
            attrs = attrs if isinstance(attrs, list) else []
            for a in attrs:
                if not isinstance(a, dict):
                    continue
                received += 1
                items.extend(attribute_items(a, event_tlp=None, event_labels=[], event_techniques=[],
                                             to_ids_only=to_ids_only))
                cursor = _max_ts(cursor, a.get("timestamp"))
            if len(attrs) < size:
                break
    # A timestamp filter is inclusive: ask from the next second on the next run.
    if cursor and cursor != spec.cursor:
        cursor = str(int(cursor) + 1)
    return {"reports": reports, "items": items, "cursor": cursor, "received": received}
