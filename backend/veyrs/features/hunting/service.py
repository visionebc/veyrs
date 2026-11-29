"""Threat hunting: hunts, queries, evidence, pivots, saved queries, templates, coverage.

Every query is VQL run through ``events.vql.run`` for the caller's tenant
(the only tenant it can read). The caller commits.

Cross-module calls (CONTRACTS.md), each tolerant of the owner being off or
absent:

* conclusion "true positive" -> ``cases.service.open_case`` + ``link(..., "hunt", id)``;
* coverage -> the detection module's deployed rules per technique, read only
  through ``detection_coverage()`` below (guarded by ``is_enabled("detection")``).
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import logging
import re
import uuid
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ...db import set_tenant
from . import attack, templates
from .models import (
    Hunt, HuntEvidence, HuntNote, HuntQuery, HuntSavedQuery, HuntTemplate, HuntTimelineEntry,
)

log = logging.getLogger("veyrs.hunting")
UTC = dt.timezone.utc
STATUSES = ("draft", "active", "concluded")
OUTCOMES = ("true_positive", "no_finding", "inconclusive")
PRIORITIES = ("low", "medium", "high", "critical")
PIVOT_KINDS = ("ioc", "ip", "domain", "url", "hash", "user", "email", "asset")
MAX_EVIDENCE_ROWS = 500
_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")
_HEX = re.compile(r"^[0-9a-fA-F]+$")


class HuntError(ValueError):
    pass


def now_utc() -> dt.datetime:
    return dt.datetime.now(UTC)


def _iso(v: dt.datetime | None) -> str | None:
    if v is None:
        return None
    return (v if v.tzinfo else v.replace(tzinfo=UTC)).isoformat()


def _owner_on(key: str) -> bool:
    from ... import modules

    try:
        return modules.is_enabled(key)
    except KeyError:
        return False


def techniques(values: list[str]) -> list[str]:
    out = []
    for v in values or []:
        t = str(v).strip().upper()
        if not _TECH.match(t):
            raise HuntError(f"{v!r} is not an ATT&CK technique id (T1234 or T1234.001)")
        if t not in out:
            out.append(t)
    return out[:64]


def clean_list(values: list[str], limit: int = 32) -> list[str]:
    out = []
    for v in values or []:
        s = str(v).strip()[:120]
        if s and s not in out:
            out.append(s)
    return out[:limit]


# --------------------------------------------------------------------------
# hunts
# --------------------------------------------------------------------------
def timeline(session: Session, org_id: uuid.UUID, hunt: Hunt, kind: str, summary: str,
             actor_label: str | None, ref_id: Any = None) -> None:
    session.add(HuntTimelineEntry(organization_id=org_id, hunt_id=hunt.id, ts=now_utc(), kind=kind,
                                  summary=summary[:2000], ref_id=str(ref_id) if ref_id else None,
                                  actor_label=actor_label))


def hunt_as_dict(h: Hunt, counts: dict | None = None) -> dict:
    out = {"id": str(h.id), "title": h.title, "hypothesis": h.hypothesis, "status": h.status,
           "priority": h.priority, "technique_ids": list(h.technique_ids or []),
           "tactics": sorted({t for x in (h.technique_ids or []) for t in attack.tactics_of(x)}),
           "data_sources": list(h.data_sources or []), "tags": list(h.tags or []),
           "owner_user_id": str(h.owner_user_id) if h.owner_user_id else None, "owner_label": h.owner_label,
           "template_id": h.template_id, "started_at": _iso(h.started_at), "concluded_at": _iso(h.concluded_at),
           "outcome": h.outcome, "conclusion": h.conclusion, "case_id": h.case_id,
           "created_at": _iso(h.created_at), "updated_at": _iso(h.updated_at),
           "created_by_label": h.created_by_label}
    if counts is not None:
        out["counts"] = counts
    return out


def get_hunt(session: Session, org_id: uuid.UUID, hunt_id: uuid.UUID) -> Hunt | None:
    set_tenant(session, org_id)
    return session.execute(select(Hunt).where(Hunt.organization_id == org_id, Hunt.id == hunt_id)) \
        .scalar_one_or_none()


def list_hunts(session: Session, org_id: uuid.UUID, *, status: str | None = None, q: str | None = None,
               technique: str | None = None, limit: int = 100, offset: int = 0) -> tuple[int, list[Hunt]]:
    set_tenant(session, org_id)
    stmt = select(Hunt).where(Hunt.organization_id == org_id)
    if status:
        stmt = stmt.where(Hunt.status == status)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(or_(Hunt.title.ilike(like), Hunt.hypothesis.ilike(like)))
    if technique:
        stmt = stmt.where(Hunt.technique_ids.contains([technique.upper()]))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(session.execute(stmt.order_by(Hunt.updated_at.desc(), Hunt.id).limit(max(1, min(limit, 500)))
                                .offset(max(0, offset))).scalars())
    return total, rows


def create_hunt(session: Session, org_id: uuid.UUID, *, title: str, hypothesis: str,
                technique_ids: list[str] = (), data_sources: list[str] = (), tags: list[str] = (),
                priority: str = "medium", owner_user_id: uuid.UUID | None = None,
                owner_label: str | None = None, template_id: str | None = None,
                actor_label: str | None = None) -> Hunt:
    if priority not in PRIORITIES:
        raise HuntError(f"priority must be one of {', '.join(PRIORITIES)}")
    tpl = None
    if template_id:
        tpl = template(session, org_id, template_id)
        if tpl is None:
            raise HuntError("no such template")
    h = Hunt(organization_id=org_id, title=title.strip()[:300], hypothesis=hypothesis.strip(),
             status="draft", priority=priority,
             technique_ids=techniques(list(technique_ids) or (tpl["technique_ids"] if tpl else [])),
             data_sources=clean_list(list(data_sources) or (tpl["data_sources"] if tpl else [])),
             tags=clean_list(tags), owner_user_id=owner_user_id, owner_label=owner_label,
             template_id=template_id, created_by_label=actor_label)
    set_tenant(session, org_id)
    session.add(h)
    session.flush()
    timeline(session, org_id, h, "created", f"Hunt created: {h.title}", actor_label)
    if tpl is not None:
        add_query(session, org_id, h, title=tpl["name"], query=tpl["query"], actor_label=actor_label)
    session.flush()
    return h


def set_status(session: Session, org_id: uuid.UUID, h: Hunt, status: str, actor_label: str | None) -> None:
    if status not in ("draft", "active"):
        raise HuntError("status can be set to draft or active; conclude a hunt with /conclude")
    if status == h.status:
        return
    previous = h.status
    h.status = status
    if status == "active" and h.started_at is None:
        h.started_at = now_utc()
    if previous == "concluded":
        h.concluded_at = None
        h.outcome = None
    timeline(session, org_id, h, "status", f"Status {previous} -> {status}", actor_label)


def counts_for(session: Session, org_id: uuid.UUID, hunt_id: uuid.UUID) -> dict:
    out = {}
    for name, model in (("queries", HuntQuery), ("notes", HuntNote), ("evidence", HuntEvidence)):
        out[name] = session.execute(select(func.count()).select_from(model).where(
            model.organization_id == org_id, model.hunt_id == hunt_id)).scalar_one()
    return out


# --------------------------------------------------------------------------
# queries, notes, evidence
# --------------------------------------------------------------------------
def validate_query(org_id: uuid.UUID, query: str) -> None:
    from ..events.vql import VQLError, compile_query

    try:
        compile_query(org_id, query, max_rows=10)
    except VQLError as exc:
        raise HuntError(f"query error: {exc.message}") from None


def add_query(session: Session, org_id: uuid.UUID, h: Hunt, *, title: str, query: str,
              earliest: str | None = None, latest: str | None = None,
              saved_query_id: uuid.UUID | None = None, actor_label: str | None = None) -> HuntQuery:
    query = query.strip()
    if not query:
        raise HuntError("the query is empty")
    q = HuntQuery(organization_id=org_id, hunt_id=h.id, title=title.strip()[:300] or "Query", query=query,
                  earliest=earliest, latest=latest, saved_query_id=saved_query_id, created_by_label=actor_label)
    session.add(q)
    session.flush()
    timeline(session, org_id, h, "query", f"Query linked: {q.title}", actor_label, q.id)
    return q


def query_as_dict(q: HuntQuery) -> dict:
    return {"id": str(q.id), "hunt_id": str(q.hunt_id), "title": q.title, "query": q.query,
            "earliest": q.earliest, "latest": q.latest,
            "saved_query_id": str(q.saved_query_id) if q.saved_query_id else None,
            "last_run_at": _iso(q.last_run_at), "last_row_count": q.last_row_count,
            "created_by_label": q.created_by_label, "created_at": _iso(q.created_at)}


def add_note(session: Session, org_id: uuid.UUID, h: Hunt, body: str, kind: str, actor_label: str | None) -> HuntNote:
    if kind not in ("note", "finding"):
        raise HuntError("kind must be note or finding")
    n = HuntNote(organization_id=org_id, hunt_id=h.id, kind=kind, body=body.strip(), created_by_label=actor_label)
    session.add(n)
    session.flush()
    timeline(session, org_id, h, kind, (body.strip()[:200] + ("…" if len(body.strip()) > 200 else "")),
             actor_label, n.id)
    return n


def note_as_dict(n: HuntNote) -> dict:
    return {"id": str(n.id), "kind": n.kind, "body": n.body, "created_by_label": n.created_by_label,
            "created_at": _iso(n.created_at)}


def run_query(session: Session, org_id: uuid.UUID, query: str, *, earliest: Any = None, latest: Any = None,
              limit: int | None = None, is_admin: bool = False):  # noqa: ANN201 - vql.Result
    from ..events.vql import VQLError, run

    try:
        return run(session, org_id, query, earliest=earliest, latest=latest, limit=limit, is_admin=is_admin)
    except VQLError as exc:
        raise HuntError(f"query error: {exc.message}") from None


def _digest(payload: Any) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
                          .encode()).hexdigest()


def snapshot_query(session: Session, org_id: uuid.UUID, h: Hunt, *, title: str, query: str,
                   earliest: Any = None, latest: Any = None, note: str | None = None,
                   is_admin: bool = False, actor_label: str | None = None) -> HuntEvidence:
    from ..events.store import jsonable_rows

    res = run_query(session, org_id, query, earliest=earliest, latest=latest, limit=MAX_EVIDENCE_ROWS,
                    is_admin=is_admin)
    set_tenant(session, org_id)
    rows = jsonable_rows(res.rows)[:MAX_EVIDENCE_ROWS]
    stats = res.stats or {}
    payload = {"query": query, "earliest": str(stats.get("earliest") or earliest or ""),
               "latest": str(stats.get("latest") or latest or ""), "columns": list(res.columns), "rows": rows}
    e = HuntEvidence(organization_id=org_id, hunt_id=h.id, title=title.strip()[:300] or "Query result",
                     kind="query_result", query=query, earliest=payload["earliest"][:60] or None,
                     latest=payload["latest"][:60] or None, columns=list(res.columns), rows=rows,
                     row_count=len(rows), truncated=bool(stats.get("truncated")), sha256=_digest(payload),
                     note=note, pinned_by_label=actor_label)
    session.add(e)
    session.flush()
    timeline(session, org_id, h, "evidence", f"Evidence pinned: {e.title} ({e.row_count} rows)", actor_label, e.id)
    return e


def snapshot_events(session: Session, org_id: uuid.UUID, h: Hunt, *, title: str, refs: list[dict],
                    note: str | None = None, actor_label: str | None = None) -> HuntEvidence:
    from ..events.store import get_store, jsonable

    store = get_store()
    rows, missing = [], 0
    for r in refs[:MAX_EVIDENCE_ROWS]:
        try:
            eid = uuid.UUID(str(r.get("id")))
        except (ValueError, AttributeError):
            missing += 1
            continue
        ts = r.get("ts")
        if isinstance(ts, str):
            try:
                ts = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                ts = None
        ev = store.get(session, org_id, eid, ts)
        if ev is None:
            missing += 1
            continue
        rows.append([jsonable(ev.get("id")), jsonable(ev.get("ts")), jsonable(ev)])
    if not rows:
        raise HuntError("none of the referenced events exists in this tenant")
    set_tenant(session, org_id)
    payload = {"events": rows}
    e = HuntEvidence(organization_id=org_id, hunt_id=h.id, title=title.strip()[:300] or "Pinned events",
                     kind="events", columns=["id", "ts", "event"], rows=rows, row_count=len(rows),
                     truncated=missing > 0, sha256=_digest(payload),
                     note=(note or "") + (f" ({missing} reference(s) not found)" if missing else "") or None,
                     pinned_by_label=actor_label)
    session.add(e)
    session.flush()
    timeline(session, org_id, h, "evidence", f"Events pinned: {e.title} ({e.row_count})", actor_label, e.id)
    return e


def evidence_as_dict(e: HuntEvidence, with_rows: bool = False) -> dict:
    out = {"id": str(e.id), "hunt_id": str(e.hunt_id), "title": e.title, "kind": e.kind, "query": e.query,
           "earliest": e.earliest, "latest": e.latest, "row_count": e.row_count, "truncated": e.truncated,
           "sha256": e.sha256, "note": e.note, "pinned_by_label": e.pinned_by_label,
           "created_at": _iso(e.created_at), "columns": list(e.columns or [])}
    if with_rows:
        out["rows"] = list(e.rows or [])
        payload = ({"events": out["rows"]} if e.kind == "events" else
                   {"query": e.query, "earliest": e.earliest or "", "latest": e.latest or "",
                    "columns": out["columns"], "rows": out["rows"]})
        out["intact"] = _digest(payload) == e.sha256
    return out


# --------------------------------------------------------------------------
# conclusion
# --------------------------------------------------------------------------
def conclude(session: Session, org_id: uuid.UUID, h: Hunt, *, outcome: str, summary: str,
             open_case: bool = False, severity: str = "medium", entities: list[dict] = (),
             actor_label: str | None = None) -> dict:
    if outcome not in OUTCOMES:
        raise HuntError(f"outcome must be one of {', '.join(OUTCOMES)}")
    if not summary.strip():
        raise HuntError("a conclusion needs a summary")
    h.status = "concluded"
    h.outcome = outcome
    h.conclusion = summary.strip()
    h.concluded_at = now_utc()
    h.started_at = h.started_at or h.concluded_at
    case = {"requested": bool(open_case and outcome == "true_positive"), "opened": False, "case_id": None,
            "reason": None}
    if case["requested"]:
        if h.case_id:
            case.update(opened=False, case_id=h.case_id, reason="a case is already linked to this hunt")
        elif not _owner_on("cases"):
            case["reason"] = "the cases module is off; no case was opened"
        else:
            try:
                from ..cases import service as cases  # type: ignore[attr-defined]

                evidence = [evidence_as_dict(e) for e in session.execute(select(HuntEvidence).where(
                    HuntEvidence.organization_id == org_id, HuntEvidence.hunt_id == h.id)).scalars()]
                case_id = cases.open_case(
                    session, org_id, title=f"Hunt: {h.title}", severity=severity, source_kind="hunt",
                    source_id=str(h.id), entities=list(entities),
                    evidence={"hypothesis": h.hypothesis, "conclusion": h.conclusion,
                              "technique_ids": list(h.technique_ids or []), "evidence": evidence[:50]})
                if case_id:
                    try:
                        cases.link(session, org_id, case_id, "hunt", str(h.id), note="opened from the hunt conclusion")
                    except (AttributeError, TypeError):
                        log.warning("cases.link is not available with the expected signature")
                    h.case_id = str(case_id)[:80]
                    case.update(opened=True, case_id=h.case_id)
                else:
                    case["reason"] = "the cases module did not open a case"
            except (ImportError, AttributeError, TypeError):
                case["reason"] = "the cases module is not available on this installation"
    timeline(session, org_id, h, "conclusion",
             f"Concluded: {outcome.replace('_', ' ')}" + (f"; case {h.case_id}" if case["opened"] else ""),
             actor_label, h.case_id)
    session.flush()
    return case


# --------------------------------------------------------------------------
# pivots
# --------------------------------------------------------------------------
def _q(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _clean_value(value: str) -> str:
    v = str(value or "").strip()
    if not v or len(v) > 500 or any(c in v for c in "\r\n\0"):
        raise HuntError("the pivot value must be one line of at most 500 characters")
    return v


def detect_kind(value: str) -> str:
    v = value.strip()
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if "://" in v:
        return "url"
    if "@" in v:
        return "email"
    if _HEX.match(v) and len(v) in (32, 40, 64):
        return "hash"
    if "." in v and " " not in v and not v.endswith("."):
        return "domain"
    return "user"


def pivot_query(kind: str, value: str) -> tuple[str, str]:
    """(resolved kind, VQL search) for a pivot; values are quoted, never spliced raw."""
    if kind not in PIVOT_KINDS:
        raise HuntError(f"kind must be one of {', '.join(PIVOT_KINDS)}")
    v = _clean_value(value)
    if kind == "ioc":
        kind = detect_kind(v)
    if kind == "ip":
        try:
            ip = str(ipaddress.ip_address(v))
        except ValueError:
            raise HuntError(f"{v!r} is not an IP address") from None
        return kind, f"source.ip={ip} OR destination.ip={ip} OR host.ip={ip}"
    if kind == "domain":
        d = _q(v.lower().rstrip("."))
        return kind, (f"url.domain={d} OR dns.question.name={d} OR tls.server.name={d} "
                      f"OR destination.domain={d} OR source.domain={d}")
    if kind == "url":
        return kind, f"url.full={_q(v)}"
    if kind == "hash":
        h = v.lower()
        if not _HEX.match(h):
            raise HuntError("a hash is hexadecimal")
        field = {32: "file.hash.md5", 40: "file.hash.sha1", 64: "file.hash.sha256"}.get(len(h))
        if field is None:
            raise HuntError("a hash is an MD5 (32), SHA-1 (40) or SHA-256 (64) hex string")
        extra = " OR tls.client.ja3=" + _q(h) if len(h) == 32 else ""
        return kind, f"{field}={_q(h)}{extra}"
    if kind in ("user", "email"):
        return kind, f"user.name={_q(v)} OR user.target.name={_q(v)}"
    # asset: a host name, an address or an asset id
    try:
        ip = str(ipaddress.ip_address(v))
        return kind, f"host.ip={ip} OR source.ip={ip} OR destination.ip={ip}"
    except ValueError:
        pass
    try:
        return kind, f"asset.id={_q(str(uuid.UUID(v)))}"
    except ValueError:
        return kind, f"host.name={_q(v)} OR observer.name={_q(v)}"


def pivot(session: Session, org_id: uuid.UUID, kind: str, value: str, *, earliest: Any = None,
          latest: Any = None, limit: int = 200, is_admin: bool = False) -> dict:
    resolved, search = pivot_query(kind, value)
    events_q = f"{search} | sort -ts | head {max(1, min(limit, 1000))}"
    summary_q = (f"{search} | stats count() as events, dc(host.name) as hosts, dc(user.name) as users, "
                 f"min(ts) as first_seen, max(ts) as last_seen by event.dataset | sort -events")
    events = run_query(session, org_id, events_q, earliest=earliest, latest=latest, limit=limit, is_admin=is_admin)
    summary = run_query(session, org_id, summary_q, earliest=earliest, latest=latest, limit=100, is_admin=is_admin)
    intel = None
    if _owner_on("tip"):
        try:
            from ..tip import service as tip

            intel = tip.lookup(session, org_id, [value]).get(value, [])
        except ImportError:
            intel = None
    return {"kind": resolved, "value": value, "query": events_q, "summary_query": summary_q,
            "events": events.as_dict(), "summary": summary.as_dict(), "intel": intel}


# --------------------------------------------------------------------------
# export
# --------------------------------------------------------------------------
def export(session: Session, org_id: uuid.UUID, query: str, fmt: str, *, earliest: Any = None,
           latest: Any = None, limit: int = 10000, is_admin: bool = False) -> tuple[str, str, str]:
    """(body, media type, file extension)."""
    if fmt == "vql":
        validate_query(org_id, query)
        header = (f"# VEYRS hunting query, exported {now_utc().isoformat()}\n"
                  f"# earliest={earliest or ''} latest={latest or ''}\n")
        return header + query.strip() + "\n", "text/plain; charset=utf-8", "vql"
    from ..events.store import jsonable_rows

    res = run_query(session, org_id, query, earliest=earliest, latest=latest, limit=limit, is_admin=is_admin)
    rows = jsonable_rows(res.rows)
    if fmt == "json":
        return json.dumps({"query": query, "columns": res.columns, "rows": rows, "stats": res.stats},
                          default=str), "application/json", "json"
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(res.columns)
        for r in rows:
            w.writerow([_csv_cell(x) for x in r])
        return buf.getvalue(), "text/csv; charset=utf-8", "csv"
    raise HuntError("format must be vql, csv or json")


def _csv_cell(x: Any) -> str:
    s = json.dumps(x, default=str) if isinstance(x, (dict, list)) else ("" if x is None else str(x))
    # Spreadsheet formula injection: a cell starting with = + - @ is data, not a formula.
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


# --------------------------------------------------------------------------
# saved queries and templates
# --------------------------------------------------------------------------
def saved_as_dict(s: HuntSavedQuery) -> dict:
    return {"id": str(s.id), "name": s.name, "description": s.description, "query": s.query,
            "visibility": s.visibility, "technique_ids": list(s.technique_ids or []), "tags": list(s.tags or []),
            "owner_user_id": str(s.owner_user_id) if s.owner_user_id else None, "owner_label": s.owner_label,
            "created_at": _iso(s.created_at), "updated_at": _iso(s.updated_at)}


def visible_saved(session: Session, org_id: uuid.UUID, user_id: uuid.UUID | None, *, q: str | None = None):  # noqa: ANN201
    set_tenant(session, org_id)
    stmt = select(HuntSavedQuery).where(HuntSavedQuery.organization_id == org_id, or_(
        HuntSavedQuery.visibility == "shared",
        HuntSavedQuery.owner_user_id == user_id if user_id else HuntSavedQuery.id.is_(None)))
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        stmt = stmt.where(or_(HuntSavedQuery.name.ilike(like), HuntSavedQuery.query.ilike(like)))
    return list(session.execute(stmt.order_by(HuntSavedQuery.name)).scalars())


def template_as_dict(t: HuntTemplate) -> dict:
    return {"id": str(t.id), "builtin": False, "name": t.name, "tactic": t.tactic,
            "technique_ids": list(t.technique_ids or []), "hypothesis": t.hypothesis, "query": t.query,
            "data_sources": list(t.data_sources or []), "description": t.description, "requires": [],
            "available": True}


def all_templates(session: Session, org_id: uuid.UUID) -> list[dict]:
    out = []
    for t in templates.BUILTIN:
        req = list(t.get("requires") or [])
        out.append({**t, "builtin": True, "requires": req, "available": all(_owner_on(r) for r in req),
                    "description": t.get("description")})
    set_tenant(session, org_id)
    out += [template_as_dict(t) for t in session.execute(select(HuntTemplate).where(
        HuntTemplate.organization_id == org_id).order_by(HuntTemplate.name)).scalars()]
    order = {t[1]: i for i, t in enumerate(attack.TACTICS)}
    out.sort(key=lambda t: (order.get(t["tactic"], 99), not t["builtin"], t["name"]))
    return out


def template(session: Session, org_id: uuid.UUID, template_id: str) -> dict | None:
    if template_id in templates.BY_ID:
        t = templates.BY_ID[template_id]
        return {**t, "builtin": True}
    try:
        tid = uuid.UUID(template_id)
    except ValueError:
        return None
    set_tenant(session, org_id)
    row = session.execute(select(HuntTemplate).where(HuntTemplate.organization_id == org_id,
                                                     HuntTemplate.id == tid)).scalar_one_or_none()
    return template_as_dict(row) if row else None


# --------------------------------------------------------------------------
# ATT&CK coverage + detection gaps
# --------------------------------------------------------------------------
def detection_coverage(session: Session, org_id: uuid.UUID) -> dict[str, int] | None:
    """{technique_id: live rule count} from the detection module, or None while it is off.

    The ONLY place this module reads detection data: the detection contract
    ``service.technique_coverage(session, org_id)``.
    """
    if not _owner_on("detection"):
        return None
    try:
        from ..detection import service as det  # type: ignore[attr-defined]

        fn = det.technique_coverage
    except (ImportError, AttributeError):
        return None
    try:
        return {str(k).upper(): int(v) for k, v in (fn(session, org_id) or {}).items()}
    except Exception:  # noqa: BLE001 - another module's failure must not break this view
        log.exception("detection.technique_coverage failed")
        return None


def coverage(session: Session, org_id: uuid.UUID) -> dict:
    set_tenant(session, org_id)
    hunts = session.execute(select(Hunt.technique_ids, Hunt.status, Hunt.outcome).where(
        Hunt.organization_id == org_id)).all()
    per: dict[str, dict] = {}

    def slot(tid: str) -> dict:
        return per.setdefault(tid, {"hunts": 0, "active": 0, "concluded": 0, "true_positive": 0,
                                    "rules": 0, "templates": 0})

    for tids, status, outcome in hunts:
        for t in tids or []:
            s = slot(str(t).upper())
            s["hunts"] += 1
            if status == "active":
                s["active"] += 1
            if status == "concluded":
                s["concluded"] += 1
                if outcome == "true_positive":
                    s["true_positive"] += 1
    for t in all_templates(session, org_id):
        for tid in t["technique_ids"]:
            slot(tid)["templates"] += 1
    rules = detection_coverage(session, org_id)
    for tid, n in (rules or {}).items():
        slot(tid)["rules"] += n
    tactics = []
    for tac_id, short, name in attack.TACTICS:
        techs = []
        # Every top-level technique of the tactic, plus any sub-technique (or
        # id inheriting a parent's tactics) a hunt, template or rule names.
        ids = sorted({t for t in attack.TOP_LEVEL if short in attack.TECHNIQUES[t][1]}
                     | {t for t in per if short in attack.tactics_of(t)})
        for tid in ids:
            s = per.get(tid) or {"hunts": 0, "active": 0, "concluded": 0, "true_positive": 0, "rules": 0,
                                 "templates": 0}
            if s["rules"]:
                state = "detected"
            elif s["concluded"]:
                state = "hunted"
            elif s["active"] or s["hunts"]:
                state = "in_progress"
            else:
                state = "gap"
            techs.append({"id": tid, "name": attack.name_of(tid), "state": state, **s})
        tactics.append({"id": tac_id, "short": short, "name": name, "techniques": techs,
                        "gaps": sum(1 for t in techs if t["state"] == "gap")})
    unmapped = sorted(t for t in per if not attack.tactics_of(t))
    total = sum(len(t["techniques"]) for t in tactics)
    return {"tactics": tactics, "detection_module": rules is not None,
            "unmapped_techniques": [{"id": t, **per[t]} for t in unmapped],
            "summary": {"techniques": total,
                        "detected": sum(1 for t in tactics for x in t["techniques"] if x["state"] == "detected"),
                        "hunted": sum(1 for t in tactics for x in t["techniques"] if x["state"] == "hunted"),
                        "gaps": sum(t["gaps"] for t in tactics)}}
