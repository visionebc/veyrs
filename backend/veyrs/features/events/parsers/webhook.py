"""Generic webhook JSON (alerts POSTed by monitoring / SaaS tools).

``ctx.field_map`` (JSONPath-lite, see :mod:`.jsonmap`) is applied first;
heuristics then fill only what is still missing. Keys are looked up in the
object itself, then in the first element of an ``alerts`` list (Alertmanager
/ Grafana shape) and its ``labels`` / ``annotations``, then in nested
``alert`` / ``event`` / ``data`` / ``payload`` / ``incident`` objects.

* message: title / summary / subject / text / message / description; the
  title (title / alertname / summary / subject / name) is also rule.name.
* severity: severity / priority / level / urgency. Words via severity_word
  plus P1..P5 / SEV1..SEV5 (90/75/50/25/10). Numbers: ``priority`` 1-5 is
  inverted (1 = highest -> 90/75/50/25/10); ``severity``/``level`` 0-5 ->
  x20, 6-10 -> x10, 11-100 as is.
* ts: timestamp / created_at / occurred_at / time / startsAt / date /
  @timestamp / event_time.
* status / state -> event.action (lower-case); firing/triggered/open/problem
  -> event.type start, resolved/ok/closed/recovered -> end.
* host / hostname / device / instance (``host:port`` -> host) -> host.name.
* src_ip / source_ip / client_ip / ip / ip_address / remote_addr -> source.ip
  (valid addresses only).
* url / link / html_url / generatorURL -> url.full.
* user / actor / username (an object: its login/name/username/email) ->
  user.name.

event.kind ``alert`` when the record has a severity or a title, else
``event``; dataset ``ctx.dataset`` or ``webhook``; ``_ns`` ``webhook``;
``_original`` = the object.
"""
from __future__ import annotations

import re
from typing import Any

from .base import (
    ParseContext, Record, blank, compact, guarded, json_of, scale, severity_word, to_int, to_utc,
    valid_ip,
)
from .jsonmap import apply_field_map

_P_RE = re.compile(r"(?:p|sev|sev-|severity)\s*([0-5])$", re.I)
_INVERTED = {0: 100, 1: 90, 2: 75, 3: 50, 4: 25, 5: 10}
_START = frozenset({"firing", "triggered", "open", "opened", "problem", "alerting", "active", "new"})
_END = frozenset({"resolved", "ok", "closed", "recovered", "recovery", "normal", "inactive"})
_NESTED = ("alert", "event", "data", "payload", "incident")


def _views(obj: dict) -> list[dict]:
    views = [obj]
    alerts = obj.get("alerts")
    if isinstance(alerts, list) and alerts and isinstance(alerts[0], dict):
        a = alerts[0]
        views.append(a)
        for k in ("labels", "annotations"):
            if isinstance(a.get(k), dict):
                views.append(a[k])
    for k in _NESTED:
        if isinstance(obj.get(k), dict):
            views.append(obj[k])
    if isinstance(obj.get("labels"), dict):
        views.append(obj["labels"])
    return views


def _find(views: list[dict], keys: tuple[str, ...], scalar: bool = True) -> tuple[str, Any] | None:
    for v in views:
        for k in keys:
            val = v.get(k)
            if val is None or blank(val):
                continue
            if scalar and isinstance(val, (dict, list)):
                continue
            return k, val
    return None


def webhook_severity(key: str, value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        s = value.strip()
        m = _P_RE.match(s)
        if m:
            return _INVERTED[int(m.group(1))]
        if not s.replace(".", "", 1).isdigit():
            return severity_word(s.replace("_", "-"))
    n = to_int(value)
    if n is None or n < 0:
        return None
    if key == "priority" or key == "urgency":
        return _INVERTED.get(n) if n <= 5 else None
    if n <= 5:
        return scale(n, 5)
    if n <= 10:
        return scale(n, 10)
    return n if n <= 100 else None


@guarded
def parse_webhook(record: Record, ctx: ParseContext) -> dict:
    obj = json_of(record)
    out: dict[str, Any] = apply_field_map(obj, ctx.field_map, ctx) if ctx.field_map else {}
    views = _views(obj)

    title = _find(views, ("title", "alertname", "summary", "subject", "name"))
    if "message" not in out:
        msg = _find(views, ("title", "summary", "subject", "text", "message", "description"))
        if msg:
            out["message"] = str(msg[1])[:32768]
    if title and "rule.name" not in out:
        out["rule.name"] = str(title[1])[:1024]
    if "event.severity" not in out:
        sev = _find(views, ("severity", "priority", "level", "urgency"))
        if sev:
            n = webhook_severity(*sev)
            if n is not None:
                out["event.severity"] = n
    if "ts" not in out:
        t = _find(views, ("timestamp", "created_at", "occurred_at", "time", "startsAt", "date",
                          "@timestamp", "event_time"))
        stamp = to_utc(t[1], ctx.tzinfo()) if t else None
        if stamp is not None:
            out["ts"] = stamp
    if "event.action" not in out:
        st = _find(views, ("status", "state"))
        if st and isinstance(st[1], str):
            s = st[1].strip().lower()[:64]
            out["event.action"] = s
            if s in _START:
                out.setdefault("event.type", "start")
            elif s in _END:
                out.setdefault("event.type", "end")
    if "host.name" not in out:
        h = _find(views, ("host", "hostname", "device", "instance"))
        if h:
            host = str(h[1]).strip()
            if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
                host = host.rsplit(":", 1)[0]
            out["host.name"] = host[:255]
    if "source.ip" not in out:
        for v in views:
            for k in ("src_ip", "source_ip", "client_ip", "ip", "ip_address", "remote_addr"):
                ip = valid_ip(v.get(k)) if isinstance(v.get(k), str) else None
                if ip:
                    out["source.ip"] = ip
                    break
            if "source.ip" in out:
                break
    if "url.full" not in out:
        u = _find(views, ("url", "link", "html_url", "generatorURL"))
        if u and isinstance(u[1], str):
            out["url.full"] = u[1][:8192]
    if "user.name" not in out:
        u = _find(views, ("user", "actor", "username"), scalar=False)
        if u:
            val = u[1]
            if isinstance(val, dict):
                val = next((val[k] for k in ("login", "name", "username", "email")
                            if isinstance(val.get(k), str) and val[k]), None)
            if isinstance(val, (str, int)) and not isinstance(val, bool):
                out["user.name"] = str(val)[:255]
    out["event.kind"] = out.get("event.kind") or (
        "alert" if ("event.severity" in out or title) else "event")
    out["event.dataset"] = ctx.dataset or "webhook"
    out = compact(out)
    out["_ns"] = "webhook"
    out["_original"] = obj
    return out


parse = parse_webhook
