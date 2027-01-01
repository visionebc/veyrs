"""Reading the events, storing what the review finds and handing it on."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import logging
import re
import uuid
from typing import Any, Iterable

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ... import modules
from ...db import set_tenant
from ...i18n import N_, gettext
from ...models import Asset
from ..events import rba, vql
from ..events.normalize import get_path
from ..events.pipeline import SourceConfig, parse_one
from ..events.service import get_settings as events_settings
from . import engine, lists
from .models import DnsDomain, DnsFinding, DnsRule, DnsState

log = logging.getLogger("veyrs.dns_review")
UTC = dt.timezone.utc
EVERY = dt.timedelta(hours=1)
#: a domain is "new" only once the organization has been watched this long
LEARNING_DAYS = 7
PAGE = 10000
#: shortcut: the whole day is read again every hour (about 1 minute per million questions). Above this many
#: the oldest hours of the day are left out and the page says so; keep a running fold if somebody gets there.
MAX_QUESTIONS = 1_000_000
MAX_FILE_LINES = 300_000
MAX_THREAT_ADDRESSES = 3000

DNS_FIELDS = ("id", "ts", "event.dataset", "source.ip", "host.name", "destination.ip", "event.type",
              "dns.question.name", "dns.question.type", "dns.type", "dns.response_code", "dns.answers", "dns.threat")
DNS_QUERY = "* | where isnotnull(dns.question.name) | sort -ts | fields " + ", ".join(DNS_FIELDS)
#: Seen on the wire (not written by the DNS server itself), so the server in them is where the question really went.
ON_THE_WIRE = ("fortigate.", "suricata.", "zeek.", "fortiadc.")
CONN_BY = ("source.ip", "destination.ip", "destination.port", "event.type", "event.category", "event.outcome",
           "user.name", "host.name")
CONN_QUERY = ("* | where isnotnull(source.ip) AND isnull(dns.question.name) AND (isnotnull(destination.ip) OR "
              "event.category = \"authentication\") | stats count() as n, min(ts) as first, max(ts) as last by "
              + ", ".join(CONN_BY))


class DnsReviewError(ValueError):
    """A request that cannot be done, with the reason a person can act on."""


# --------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------
def _epoch(value: Any) -> float:
    return value.timestamp() if isinstance(value, dt.datetime) else dt.datetime.fromisoformat(str(value)).timestamp()


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            value = value.split(",")
    return [str(v).strip() for v in value] if isinstance(value, list) else []


def feed_dns(fold: engine.Fold, e: dict) -> None:
    fold.query(ts=_epoch(e["ts"]), device=e.get("source.ip") or (e.get("host.name") or "").lower() or None,
               name=e.get("dns.question.name"), qtype=e.get("dns.question.type"),
               answer=str(e.get("dns.type") or "").lower() in ("answer", "response"),
               rcode=e.get("dns.response_code"), blocked=e.get("event.type") == "denied",
               answers=_strings(e.get("dns.answers")), threat=e.get("dns.threat"), server=e.get("destination.ip"),
               on_the_wire=str(e.get("event.dataset") or "").startswith(ON_THE_WIRE))


def feed_connection(fold: engine.Fold, e: dict, count: int, first: Any, last: Any) -> None:
    signin = e.get("event.category") == "authentication"
    port = e.get("destination.port")
    ok = e.get("event.outcome") == "success" if signin else (
        e.get("event.type") != "denied" and e.get("event.outcome") != "failure")
    fold.connection(first=_epoch(first), last=_epoch(last), count=count, src=e.get("source.ip"),
                    dst=e.get("destination.ip"), port=int(port) if port not in (None, "") else None, allowed=ok,
                    signin=signin, user=e.get("user.name"), host=(e.get("host.name") or "").lower() or None)


def _ask(session: Session, org_id: uuid.UUID, query: str, start: dt.datetime, end: dt.datetime) -> tuple[list[dict], bool]:
    res = vql.run(session, org_id, query, earliest=start, latest=end, limit=PAGE, is_admin=True)
    return [dict(zip(res.columns, r)) for r in res.rows], bool(res.stats["truncated"])


def read_day(session: Session, org_id: uuid.UUID, start: dt.datetime, end: dt.datetime) -> tuple[engine.Fold, dict]:
    """The questions and connections between two moments. The note says what was left out."""
    fold = engine.Fold()
    note: dict[str, Any] = {"questions_from": None, "connections_cut": False}
    latest, seen = end, set()
    while latest > start:
        page, more = _ask(session, org_id, DNS_QUERY, start, latest)
        fresh = [e for e in page if e["id"] not in seen]
        for e in fresh:
            feed_dns(fold, e)
        if not more:
            break
        oldest = dt.datetime.fromisoformat(str(page[-1]["ts"]))
        if fold.queries >= MAX_QUESTIONS:
            note["questions_from"] = oldest.isoformat()
            break
        # The next page starts at the last moment read, included: others may share it.
        seen = {e["id"] for e in page if e["ts"] == page[-1]["ts"]} | (set() if fresh else seen)
        latest = oldest + dt.timedelta(microseconds=1) if fresh else oldest

    windows = [(start, end)]
    while windows:
        a, b = windows.pop()
        page, more = _ask(session, org_id, CONN_QUERY, a, b)
        if more and b - a > dt.timedelta(minutes=10):
            middle = a + (b - a) / 2
            windows += [(a, middle), (middle, b)]
            continue
        note["connections_cut"] |= more
        for e in page:
            feed_connection(fold, e, int(e["n"]), e["first"], e["last"])
    return fold, note


# --------------------------------------------------------------------------
# judging
# --------------------------------------------------------------------------
def active_rules(session: Session, org_id: uuid.UUID, now: dt.datetime) -> list[DnsRule]:
    return list(session.execute(select(DnsRule).where(
        DnsRule.organization_id == org_id, or_(DnsRule.expires_at.is_(None), DnsRule.expires_at > now))).scalars())


def _threats(session: Session, org_id: uuid.UUID, names: list[str], ips: list[str]) -> dict[str, tuple[str, str]]:
    if not modules.is_enabled("tip"):
        return {}
    from ..tip import service as tip

    values = names + ips[:MAX_THREAT_ADDRESSES]
    out: dict[str, tuple[str, str]] = {}
    for i in range(0, len(values), tip.MAX_LOOKUP_VALUES):
        for value, hits in tip.lookup(session, org_id, values[i:i + tip.MAX_LOOKUP_VALUES]).items():
            hit = hits[0]
            out[value] = (value if value in ips else hit["value"], hit.get("source") or "threat intelligence")
    return out


def judge(session: Session, org_id: uuid.UUID, fold: engine.Fold, day: dt.date, now: dt.datetime,
          *, new_domains: set[str] | None = None) -> list[engine.Finding]:
    rules = active_rules(session, org_id, now)
    names, ends, answers = fold.lookups()
    return engine.analyze(fold, engine.Context(
        day=day.isoformat(),
        rules=[engine.Rule(r.kind, r.value, r.device, r.reason) for r in rules if r.kind in ("allow", "deny")],
        resolvers={r.value for r in rules if r.kind == "resolver"},
        countries={r.value: r.reason for r in rules if r.kind == "country"},
        threats=_threats(session, org_id, names, ends),
        addresses=lists.lookup(session, list(dict.fromkeys(ends + answers))),
        new_domains=new_domains or set()))


def _note_domains(session: Session, org_id: uuid.UUID, state: DnsState, fold: engine.Fold, day: dt.date) -> set[str]:
    """Remember the domains of the day; returns the ones nobody asked for before it."""
    first: dict[str, tuple[float, str]] = {}
    for (device, name), p in fold.pairs.items():
        if not engine.is_local(name):
            base = engine.registrable(name)
            first[base] = min(first.get(base, (p.first, device)), (p.first, device))
    if not first:
        return set()
    state.first_day = min(state.first_day or day, day)
    values = [{"organization_id": org_id, "domain": d, "first_day": day, "last_day": day, "first_device": dev}
              for d, (_, dev) in sorted(first.items())]
    for i in range(0, len(values), 5000):
        ins = pg_insert(DnsDomain).values(values[i:i + 5000])
        session.execute(ins.on_conflict_do_update(
            index_elements=["organization_id", "domain"],
            set_={"last_day": func.greatest(DnsDomain.last_day, ins.excluded.last_day)}))
    if (day - state.first_day).days < LEARNING_DAYS:
        return set()
    return set(session.execute(select(DnsDomain.domain).where(
        DnsDomain.organization_id == org_id, DnsDomain.first_day == day)).scalars())


def _assets(session: Session, org_id: uuid.UUID, devices: Iterable[str]) -> dict[str, uuid.UUID]:
    from ..events.enrich import _asset_index

    ips = {d for d in devices if _is_ip(d)}
    by_ip, by_name = _asset_index(session, org_id, ips, set(devices) - ips)
    return {**by_name, **by_ip}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _at(epoch: float) -> dt.datetime:
    return dt.datetime.fromtimestamp(epoch, UTC)


def review_day(session: Session, org_id: uuid.UUID, state: DnsState, day: dt.date, now: dt.datetime) -> dict:
    """Review one UTC day and replace its open findings."""
    start = dt.datetime.combine(day, dt.time(), UTC)
    fold, note = read_day(session, org_id, start, min(start + dt.timedelta(days=1), now))
    set_tenant(session, org_id)
    found = judge(session, org_id, fold, day, now, new_domains=_note_domains(session, org_id, state, fold, day))
    assets = _assets(session, org_id, {f.device for f in found})
    old = {(f.device, f.subject): f for f in session.execute(select(DnsFinding).where(
        DnsFinding.organization_id == org_id, DnsFinding.day == day)).scalars()}
    for f in found:
        row = old.pop((f.device, f.subject[:300]), None)
        if row is None:
            row = DnsFinding(organization_id=org_id, day=day, device=f.device, subject=f.subject[:300])
            session.add(row)
        row.kind, row.direction, row.asset_id = f.kind, f.direction, assets.get(f.device)
        row.reasons, row.score, row.severity, row.examples = f.reasons, f.score, f.severity, f.examples
        row.count, row.blocked = f.count, f.blocked
        row.first_seen, row.last_seen, row.status = _at(f.first), _at(f.last), "open"
        if f.score >= engine.MEDIUM and not row.risk_recorded:
            row.risk_recorded = _risk(session, org_id, f)
    if not note["questions_from"]:          # a day read in part proves nothing about what it left out
        for row in old.values():
            if row.status == "open" and not (row.alert_id or row.case_id):
                session.delete(row)
    return {"queries": fold.queries, "connections": len(fold.conns), "devices": len({d for d, _ in fold.pairs}),
            "findings": len(found), **{k: v for k, v in note.items() if v}}


def _risk(session: Session, org_id: uuid.UUID, f: engine.Finding) -> bool:
    """One risk observation per device, subject and day. Never an alert by itself: a person decides that."""
    try:
        with session.begin_nested():
            rba.add_observation(session, org_id, entity_type="ip" if _is_ip(f.device) else "host", entity_value=f.device,
                                score=f.score / 2, reason=f"DNS review: {title_of(f.subject)}. {why(f.reasons)}"[:2000],
                                source_kind="events", source_id=f"dns_review:{f.subject}"[:200], ts=_at(f.last))
        return True
    except rba.RbaError:
        log.warning("RBA refused the observation for %s", f.device, exc_info=True)
        return False


def state_of(session: Session, org_id: uuid.UUID, *, lock: bool = False) -> DnsState:
    set_tenant(session, org_id)
    session.execute(pg_insert(DnsState).values(organization_id=org_id, last_run={}).on_conflict_do_nothing())
    stmt = select(DnsState).where(DnsState.organization_id == org_id)
    return session.execute(stmt.with_for_update() if lock else stmt).scalar_one()


def run_due(session: Session, org_id: uuid.UUID, now: dt.datetime) -> dict | None:
    """Review the organization if an hour passed or somebody asked. Caller commits."""
    state = state_of(session, org_id, lock=True)
    asked = state.requested_at and (state.reviewed_at is None or state.requested_at > state.reviewed_at)
    if not asked and state.reviewed_at and now - state.reviewed_at < EVERY:
        return None
    today = now.astimezone(UTC).date()
    days = [today]
    if state.reviewed_at is None or state.reviewed_at.astimezone(UTC).date() < today:
        days.insert(0, today - dt.timedelta(days=1))        # what arrived after yesterday's last run
    runs = [review_day(session, org_id, state, day, now) for day in days]
    keep = today - dt.timedelta(days=int(events_settings(session, org_id)["retention_days"]))
    session.execute(delete(DnsFinding).where(DnsFinding.organization_id == org_id, DnsFinding.day < keep))
    session.execute(delete(DnsDomain).where(
        DnsDomain.organization_id == org_id, DnsDomain.last_day < min(keep, today - dt.timedelta(days=90))))
    state.reviewed_at, state.last_run = now, runs[-1]
    return {k: sum(r[k] for r in runs) for k in ("queries", "findings")}


# --------------------------------------------------------------------------
# one file, once, without storing anything
# --------------------------------------------------------------------------
def review_file(session: Session, org_id: uuid.UUID, body: bytes, now: dt.datetime) -> dict:
    lines = [ln for ln in body.decode("utf-8", "replace").splitlines() if ln.strip()]
    fold, unread, example = engine.Fold(), 0, None
    for line in lines[:MAX_FILE_LINES]:
        parsed, _, error = parse_one(line, SourceConfig(), received_at=now)
        if error:
            unread += 1
            example = example or line[:200]
            continue
        e = {k: parsed[k] if k in parsed else get_path(parsed, k) for k in (*DNS_FIELDS, *CONN_BY)}
        e["ts"] = e["ts"] or now
        if e["dns.question.name"]:
            feed_dns(fold, e)
        elif e["source.ip"] and e["destination.ip"]:
            feed_connection(fold, e, 1, e["ts"], e["ts"])
    if not fold.queries and not fold.conns:
        raise DnsReviewError(N_("No DNS question and no connection was found in this file. The page lists the logs it can read."))
    found = judge(session, org_id, fold, now.date(), now)
    return {"lines": len(lines), "read": min(len(lines), MAX_FILE_LINES), "not_understood": unread,
            "not_understood_example": example, "queries": fold.queries, "connections": len(fold.conns),
            "devices": len({d for d, _ in fold.pairs} | {f.device for f in found}),
            "findings": [{"device": f.device, "kind": f.kind, "subject": f.subject, "reasons": f.reasons,
                          "score": f.score, "severity": f.severity, "count": f.count, "blocked": f.blocked,
                          "first_seen": _at(f.first).isoformat(), "last_seen": _at(f.last).isoformat(),
                          "examples": f.examples} for f in found[:1000]]}


# --------------------------------------------------------------------------
# words
# --------------------------------------------------------------------------
_SUBJECTS = {
    "dga": N_("Names made by a machine"),
    "nxdomain": N_("Many names that do not exist"),
    "out:dns": N_("DNS servers on the Internet, asked directly"),
    "out:doh": N_("Encrypted DNS outside the company"),
    "out:tor": N_("Connections to Tor exits"),
    "out:vpn": N_("Connections to VPN providers"),
    "in:tor": N_("Connections from Tor"),
    "in:vpn": N_("Connections from VPN providers"),
    "signin:tor": N_("Sign-in from Tor"),
    "signin:vpn": N_("Sign-in from a VPN provider"),
}
_GROUPS = {"tunnel": N_("Possible hidden tunnel through {what}"), "out": N_("Connections to addresses registered in {what}"),
           "in": N_("Connections from addresses registered in {what}"),
           "signin": N_("Sign-in from an address registered in {what}")}


def title_of(subject: str, locale: str | None = None) -> str:
    if subject in _SUBJECTS:
        return gettext(_SUBJECTS[subject], locale)
    group, _, what = subject.partition(":")
    return gettext(_GROUPS[group], locale, what=what) if what and group in _GROUPS else subject


def why(reasons: list[dict], locale: str | None = None) -> str:
    return " ".join(engine.reason_text(r, locale) for r in reasons)


# --------------------------------------------------------------------------
# evidence and handing on
# --------------------------------------------------------------------------
def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


_PLAIN = re.compile(r"^[a-z0-9_.-]+$")


def _inbound(f: DnsFinding) -> bool:
    return f.kind == "network" and (f.subject.startswith(("in:", "signin:")) or f.direction == "in")


def _what(f: DnsFinding) -> str:
    """The VQL terms for what was asked or contacted."""
    if f.kind == "domain" or f.subject.startswith("tunnel:"):
        base = f.subject.removeprefix("tunnel:")
        below = f" OR dns.question.name=*.{base}" if _PLAIN.match(base) else ""
        return f"(dns.question.name={_quote(base)}{below})"
    field = "dns.question.name" if f.kind == "pattern" else "source.ip" if _inbound(f) else "destination.ip"
    return "(" + " OR ".join(f"{field}={_quote(str(e['value']))}" for e in f.examples[:10]) + ")"


def evidence_query(f: DnsFinding) -> str:
    """The VQL search that shows the events behind a finding. Also what a person can open and change."""
    if not _is_ip(f.device):
        who = f"host.name={_quote(f.device)}"
    elif _inbound(f):
        who = f"(destination.ip={f.device} OR host.ip={f.device})"
    else:
        who = f"source.ip={f.device}"
    return f"{who} {_what(f)}"


def evidence(session: Session, org_id: uuid.UUID, f: DnsFinding, limit: int = 20) -> dict:
    start = dt.datetime.combine(f.day, dt.time(), UTC)
    query = evidence_query(f)
    fields = ("id", "ts", "source.ip", "destination.ip", "destination.port", "dns.question.name", "dns.question.type",
              "dns.response_code", "event.type", "event.dataset", "user.name", "message")
    res = vql.run(session, org_id, f"{query} | sort -ts | fields {', '.join(fields)}", earliest=start,
                  latest=start + dt.timedelta(days=1), limit=limit, is_admin=True)
    set_tenant(session, org_id)
    return {"query": query, "earliest": start.isoformat(), "latest": (start + dt.timedelta(days=1)).isoformat(),
            "items": [dict(zip(res.columns, r)) for r in res.rows], "more": bool(res.stats["truncated"])}


def _entities(f: DnsFinding) -> list[dict]:
    out = [{"type": "ip" if _is_ip(f.device) else "host", "value": f.device}]
    if f.asset_id:
        out.append({"type": "asset", "value": str(f.asset_id)})
    return out


def _words(session: Session, org_id: uuid.UUID, f: DnsFinding) -> tuple[str, str, dict]:
    ev = evidence(session, org_id, f)
    names = ", ".join(str(e["value"]) for e in f.examples)
    text = (f"{f.device} did this {f.count} times on {f.day} (UTC), {f.blocked} of them blocked.\n\n{why(f.reasons)}\n\n"
            f"Examples: {names}")
    if any("country" in r["code"] for r in f.reasons):
        text += "\n\nThe country of an address is where it is registered, not where the machine is."
    return f"{title_of(f.subject)} ({f.device})"[:500], text, {
        "query": ev["query"], "events": [{"id": e["id"], "ts": e["ts"]} for e in ev["items"]], "score": f.score, "reasons": f.reasons}


def open_alert(session: Session, org_id: uuid.UUID, f: DnsFinding) -> uuid.UUID:
    from ..detection import alerts

    title, text, ev = _words(session, org_id, f)
    severity = f.severity if f.severity != "info" else "low"
    alert_id, _ = alerts.raise_alert(
        session, org_id, source_kind="dns_review", source_id=str(f.id), title=title, severity=severity,
        entities=_entities(f), evidence=ev, dedupe_key=f"dns_review:{f.device}:{f.subject}", description=text,
        event_count=f.count)
    if alert_id is None:
        raise DnsReviewError(N_("A suppression of the alerts module keeps this one quiet: no alert was opened."))
    _mark(session, org_id, f, alert_id=alert_id)
    return alert_id


def open_case(session: Session, org_id: uuid.UUID, f: DnsFinding, *, actor_id: uuid.UUID | None,
              actor_label: str) -> uuid.UUID:
    from ..cases import service as cases

    title, text, ev = _words(session, org_id, f)
    case = cases.create_case(session, org_id, title=title, severity=f.severity if f.severity != "info" else "low",
                             description=text, source_kind="dns_review", source_id=str(f.id), entities=_entities(f),
                             evidence=ev, actor_id=actor_id, actor_label=actor_label)
    _mark(session, org_id, f, case_id=case.id)
    return case.id


def _mark(session: Session, org_id: uuid.UUID, f: DnsFinding, **values: Any) -> None:
    session.execute(update(DnsFinding).where(DnsFinding.organization_id == org_id, DnsFinding.device == f.device,
                                             DnsFinding.subject == f.subject).values(**values))


def rule_definition(f: DnsFinding) -> dict:
    """The same search for every device, as a draft of the detection module."""
    query, threshold, window = _what(f), {"func": "count", "op": ">=", "value": 1}, 900
    if f.kind == "pattern":     # the names of today are not the names of tomorrow; how many there are is
        query = query if f.subject.startswith("tunnel:") else "dns.response_code=NXDOMAIN"
        threshold, window = {"func": "dc", "field": "dns.question.name", "op": ">=", "value": 50}, 3600
    elif f.subject.startswith("signin:"):
        query = "event.category=authentication event.outcome=success " + query
    entity = {"type": "ip", "field": "destination.ip" if _inbound(f) else "source.ip"}
    if not _is_ip(f.device):
        entity = {"type": "host", "field": "host.name"}
    severity = f.severity if f.severity != "info" else "low"
    return {"name": f"DNS review: {title_of(f.subject)}"[:200], "rule_type": "vql", "severity": severity,
            "risk_score": max(1, f.score),
            "description": "Made from a finding of the DNS and connections review. " + why(f.reasons),
            "definition": {"query": query, "group_by": [entity["field"]], "threshold": threshold},
            "entity_mapping": [entity], "lookback_seconds": window, "interval_seconds": window,
            "false_positive_notes": "What your organization accepts is in the own list of the DNS review, not here.",
            "title_template": f"{title_of(f.subject)[:120]} ({{{entity['field']}}})"}


# --------------------------------------------------------------------------
# the organization's own list
# --------------------------------------------------------------------------
def clean_value(kind: str, value: str) -> str:
    """The value as the review compares it, or DnsReviewError."""
    v = value.strip().rstrip(".")
    if kind == "country":
        v = v.upper()
        if len(v) != 2 or not v.isascii() or not v.isalpha():
            raise DnsReviewError(N_("A country is a code of two letters, for example CH."))
        return v
    v = v.lower().removeprefix("*.")
    try:
        net = ipaddress.ip_network(v, strict=False)
        if kind == "resolver" and net.num_addresses != 1:
            raise DnsReviewError(N_("A DNS server is one address, for example 192.0.2.53."))
        if net.prefixlen == 0:
            raise DnsReviewError(N_("This would cover the whole Internet."))
        return str(net.network_address) if net.num_addresses == 1 else str(net)
    except ValueError as exc:
        if isinstance(exc, DnsReviewError):
            raise
    if kind == "resolver":
        raise DnsReviewError(N_("A DNS server is one address, for example 192.0.2.53."))
    if kind == "allow" and (v in _SUBJECTS or v.partition(":")[0] in _GROUPS and v.partition(":")[2]):
        group, sep, what = v.partition(":")
        return f"{group}:{what.upper()}" if len(what) == 2 and sep else v
    labels = v.split(".")
    if len(labels) < 2 or len(v) > 253 or any(
            not lb or len(lb) > 63 or not all(c.isalnum() or c in "-_" for c in lb) for lb in labels):
        raise DnsReviewError(N_("Write a domain (example.com), an address or a network (192.0.2.0/24)."))
    return v


def _fine(rule: DnsRule, f: DnsFinding) -> bool:
    r = engine.Rule("allow", rule.value, rule.device)
    return r.covers(f.subject, f.device) or r.covers(f.subject.removeprefix("tunnel:"), f.device) or (
        f.kind != "pattern" and bool(f.examples) and all(r.covers(str(e["value"]), f.device) for e in f.examples))


def _with_status(session: Session, org_id: uuid.UUID, status: str) -> Iterable[DnsFinding]:
    return session.execute(select(DnsFinding).where(DnsFinding.organization_id == org_id,
                                                    DnsFinding.status == status)).scalars()


def apply_allow(session: Session, org_id: uuid.UUID, rule: DnsRule) -> int:
    """Take what a new "it is fine" covers off the page at once, not at the next run."""
    hit = [f for f in _with_status(session, org_id, "open") if _fine(rule, f)]
    for f in hit:
        f.status = "allowed"
    return len(hit)


def undo_allow(session: Session, org_id: uuid.UUID, rule: DnsRule) -> None:
    """Show again what only this entry hid."""
    others = [r for r in session.execute(select(DnsRule).where(
        DnsRule.organization_id == org_id, DnsRule.kind == "allow", DnsRule.id != rule.id)).scalars()]
    for f in _with_status(session, org_id, "allowed"):
        if _fine(rule, f) and not any(_fine(o, f) for o in others):
            f.status = "open"


def device_names(session: Session, org_id: uuid.UUID, ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, str]:
    ids = [i for i in set(ids) if i]
    if not ids:
        return {}
    return dict(session.execute(select(Asset.id, func.coalesce(Asset.hostname, Asset.name)).where(
        Asset.organization_id == org_id, Asset.id.in_(ids))).tuples().all())
