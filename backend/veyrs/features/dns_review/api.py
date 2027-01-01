"""DNS and connections review API (`/dns-review`). Mounted behind the module guard.

What people look up is private: ``dnsreview:read`` sees the findings and every
look is audited (once an hour per person and device), ``dnsreview:write`` also
decides what is fine or forbidden and hands findings on, ``dnsreview:admin`` sets
the countries and the company's DNS servers. The address lists belong to the
whole installation: platform administrators change them.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import AwareDatetime, BaseModel, Field, StringConstraints
from sqlalchemy import func, or_, select
from starlette.concurrency import run_in_threadpool

from ... import modules
from ...api.v1.updates import platform_admin
from ...api.v1.uploads import read_body_capped
from ...i18n import gettext, request_locale
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...security.platform import is_platform_admin
from ...services import audit
from ..events import buffer, vql
from . import engine, lists, service
from .models import DnsDomain, DnsFinding, DnsRule

router = APIRouter(prefix="/dns-review", tags=["dns review"])

Read = Annotated[Principal, Depends(require("dnsreview:read"))]
Write = Annotated[Principal, Depends(require("dnsreview:write"))]
Platform = Annotated[Principal, Depends(platform_admin)]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=600)]
ListKey = Literal["country", "tor", "vpn", "hosting"]
MAX_FILE = 50 * 1024 * 1024
MAX_LIST = 64 * 1024 * 1024
SEVERITIES = ("info", "low", "medium", "high")


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=f"dns_review.{action}", object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _looked(session, request: Request, principal: Principal, what: str) -> None:  # noqa: ANN001
    """Write down who looked at whose names: once an hour per person and device, or it would drown the log."""
    key = f"{buffer.PREFIX}dnslook:{principal.organization_id}:{principal.api_key_id or principal.user_id}:{what}"
    try:
        if not buffer.redis_client().set(key, "1", nx=True, ex=3600):
            return
    except Exception:  # noqa: BLE001, S110 - no Redis: write every look rather than none
        pass
    _audit(session, request, principal, "look", "dns_finding", None, what)
    session.commit()


def _422(exc: Exception, locale: str | None) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, gettext(str(exc), locale))


def _finding(session, principal: Principal, finding_id: uuid.UUID) -> DnsFinding:  # noqa: ANN001
    row = session.get(DnsFinding, finding_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such finding")
    return row


def _need(principal: Principal, module: str, permission: str) -> None:
    if not modules.is_enabled(module):
        raise HTTPException(status.HTTP_409_CONFLICT, f"the module {module!r} is off")
    principal.require(permission)


def _say(f: dict, locale: str | None) -> dict:
    """The finding with its title and reasons in the reader's language."""
    return {**f, "title": service.title_of(f["subject"], locale),
            "reasons": [{"code": r["code"], "points": r["points"], "text": engine.reason_text(r, locale)}
                        for r in f["reasons"]]}


# ==========================================================================
# findings
# ==========================================================================
@router.get("/findings", summary="What needs attention, grouped by device")
def list_findings(request: Request, session: TenantSession, principal: Read,
                  days: int = Query(1, ge=1, le=90), severity: Literal["info", "low", "medium", "high"] = "low",
                  state: Literal["open", "allowed"] = "open", q: str | None = Query(None, max_length=200),
                  limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0)) -> dict:
    """``severity`` is the lowest one shown. The same device and subject on several days is one line."""
    org, locale = principal.organization_id, request_locale(request, session, principal)
    _looked(session, request, principal, "list")
    since = dt.datetime.now(service.UTC).date() - dt.timedelta(days=days - 1)
    where = [DnsFinding.organization_id == org, DnsFinding.day >= since, DnsFinding.status == state]
    if q:
        like = "%" + q.strip().lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append(or_(func.lower(DnsFinding.device).like(like), func.lower(DnsFinding.subject).like(like)))
    # The newest day speaks for the line, the counts are of all days.
    lines: dict[tuple[str, str], dict] = {}
    for f in session.execute(select(DnsFinding).where(*where).order_by(DnsFinding.day.desc())).scalars():
        line = lines.get((f.device, f.subject))
        if line is None:
            lines[f.device, f.subject] = {
                "id": str(f.id), "device": f.device, "asset_id": f.asset_id, "kind": f.kind, "subject": f.subject,
                "reasons": f.reasons, "score": f.score, "severity": f.severity, "count": f.count, "blocked": f.blocked,
                "days": 1, "first_seen": f.first_seen, "last_seen": f.last_seen, "examples": f.examples,
                "alert_id": f.alert_id, "case_id": f.case_id}
            continue
        line["count"] += f.count
        line["blocked"] += f.blocked
        line["days"] += 1
        line["first_seen"] = min(line["first_seen"], f.first_seen)
        line["alert_id"], line["case_id"] = line["alert_id"] or f.alert_id, line["case_id"] or f.case_id
    totals = {s: sum(x["severity"] == s for x in lines.values()) for s in SEVERITIES}
    shown = [x for x in lines.values() if SEVERITIES.index(x["severity"]) >= SEVERITIES.index(severity)]
    devices: dict[str, dict] = {}
    for x in sorted(shown, key=lambda x: (-x["score"], -x["count"], x["subject"])):
        d = devices.setdefault(x["device"], {"device": x["device"], "asset_id": x["asset_id"], "score": x["score"],
                                             "severity": x["severity"], "findings": []})
        d["findings"].append(x)
    page = sorted(devices.values(), key=lambda d: (-d["score"], -len(d["findings"]), d["device"]))[offset:offset + limit]
    names = service.device_names(session, org, [d["asset_id"] for d in page])
    st = service.state_of(session, org)
    session.commit()
    return {"items": [{**d, "name": names.get(d["asset_id"]), "findings": [_say(f, locale) for f in d["findings"]]}
                      for d in page],
            "total": len(devices), "totals": totals, "days": days,
            "state": {"reviewed_at": st.reviewed_at, "last_run": st.last_run,
                      "requested": bool(st.requested_at and (not st.reviewed_at or st.requested_at > st.reviewed_at)),
                      "learning_until": st.first_day + dt.timedelta(days=service.LEARNING_DAYS) if st.first_day else None},
            "can": {"alert": modules.is_enabled("detection") and principal.can("dnsreview:write"),
                    "case": modules.is_enabled("cases") and principal.can("case:write"),
                    "detection": modules.is_enabled("detection") and principal.can("detection:write"),
                    "threats": modules.is_enabled("tip")}}


@router.get("/findings/{finding_id}/events", summary="The events behind a finding")
def finding_events(finding_id: uuid.UUID, request: Request, session: TenantSession, principal: Read) -> dict:
    f = _finding(session, principal, finding_id)
    _looked(session, request, principal, f.device)
    f = _finding(session, principal, finding_id)
    try:
        return service.evidence(session, principal.organization_id, f)
    except vql.VQLError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, exc.message) from None


@router.post("/findings/{finding_id}/alert", summary="Open an alert from a finding")
def finding_alert(finding_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> dict:
    _need(principal, "detection", "dnsreview:write")
    f = _finding(session, principal, finding_id)
    try:
        alert_id = service.open_alert(session, principal.organization_id, f)
    except service.DnsReviewError as exc:
        raise _422(exc, request_locale(request, session, principal)) from None
    _audit(session, request, principal, "alert", "dns_finding", finding_id, f"{f.device} {f.subject}",
           {"alert_id": str(alert_id)})
    session.commit()
    return {"alert_id": str(alert_id)}


@router.post("/findings/{finding_id}/case", summary="Open a case from a finding")
def finding_case(finding_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> dict:
    _need(principal, "cases", "case:write")
    f = _finding(session, principal, finding_id)
    case_id = service.open_case(session, principal.organization_id, f, actor_id=principal.user_id,
                                actor_label=principal.label)
    _audit(session, request, principal, "case", "dns_finding", finding_id, f"{f.device} {f.subject}",
           {"case_id": str(case_id)})
    session.commit()
    return {"case_id": str(case_id)}


@router.post("/findings/{finding_id}/detection", status_code=status.HTTP_201_CREATED,
             summary="Draft a detection rule that finds the same on every device")
def finding_detection(finding_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> dict:
    _need(principal, "detection", "detection:write")
    from ..detection import rules

    f = _finding(session, principal, finding_id)
    try:
        rule = rules.create(session, principal.organization_id, service.rule_definition(f),
                            actor_id=principal.user_id, actor_label=principal.label)
    except rules.RuleError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    _audit(session, request, principal, "detection", "dns_finding", finding_id, f"{f.device} {f.subject}",
           {"rule_id": str(rule.id)})
    session.commit()
    return {"rule_id": str(rule.id), "name": rule.name}


@router.post("/review", status_code=status.HTTP_202_ACCEPTED, summary="Ask for a review now (done within five minutes)")
def review_now(request: Request, session: TenantSession, principal: Write) -> dict:
    st = service.state_of(session, principal.organization_id, lock=True)
    st.requested_at = dt.datetime.now(service.UTC)
    _audit(session, request, principal, "review", "dns_state", st.id)
    session.commit()
    return {"requested": True}


@router.post("/review-file", summary="Review one log file, once, without storing it")
async def review_file(request: Request, session: TenantSession, principal: Write) -> dict:
    """The body is the file itself (up to 50 MB). Nothing of it is kept, the result neither."""
    body = await read_body_capped(request, MAX_FILE, detail="the file is larger than 50 MB")

    def work() -> dict:
        locale = request_locale(request, session, principal)
        try:
            out = service.review_file(session, principal.organization_id, body, dt.datetime.now(service.UTC))
        except service.DnsReviewError as exc:
            raise _422(exc, locale) from None
        session.rollback()
        _audit(session, request, principal, "file", "dns_finding", None, None,
               {"lines": out["lines"], "findings": len(out["findings"])})
        session.commit()
        return {**out, "findings": [_say(f, locale) for f in out["findings"]]}

    return await run_in_threadpool(work)


@router.get("/new-domains", summary="Domains nobody in the organization had asked for before")
def new_domains(request: Request, session: TenantSession, principal: Read, days: int = Query(7, ge=1, le=90),
                q: str | None = Query(None, max_length=200), limit: int = Query(50, ge=1, le=200),
                offset: int = Query(0, ge=0)) -> dict:
    org = principal.organization_id
    _looked(session, request, principal, "new domains")
    st = service.state_of(session, org)
    since = dt.datetime.now(service.UTC).date() - dt.timedelta(days=days - 1)
    where = [DnsDomain.organization_id == org, DnsDomain.first_day >= since]
    if st.first_day:        # while it learns, everything is new
        where.append(DnsDomain.first_day >= st.first_day + dt.timedelta(days=service.LEARNING_DAYS))
    if q:
        where.append(func.strpos(DnsDomain.domain, q.strip().lower()) > 0)
    total = session.execute(select(func.count()).select_from(DnsDomain).where(*where)).scalar_one()
    found = session.execute(select(DnsDomain).where(*where).order_by(DnsDomain.first_day.desc(), DnsDomain.domain)
                            .limit(limit).offset(offset)).scalars()
    out = {"items": [{"domain": d.domain, "first_day": d.first_day, "last_day": d.last_day, "device": d.first_device}
                     for d in found], "total": total,
           "learning_until": st.first_day + dt.timedelta(days=service.LEARNING_DAYS) if st.first_day else None}
    session.commit()
    return out


# ==========================================================================
# the organization's own list
# ==========================================================================
class DnsRuleIn(BaseModel):
    kind: Literal["allow", "deny", "country", "resolver"] = Field(
        description="allow: it is fine. deny: never allowed. country: a country to mark. resolver: a DNS server of the company")
    value: str = Field(min_length=2, max_length=300,
                       description="A domain (it covers everything below), an address, a network, or a country code")
    device: str | None = Field(None, min_length=1, max_length=255, description="Only for this device; empty: for all")
    reason: Reason
    expires_at: AwareDatetime | None = Field(None, description="Empty: no end")


class DnsAllowIn(BaseModel):
    value: str | None = Field(None, min_length=2, max_length=300, description="Empty: what the finding is about")
    all_devices: bool = False
    reason: Reason
    expires_at: AwareDatetime | None = Field(None, description="Empty: no end")


def _add_rule(session, request: Request, principal: Principal, body: DnsRuleIn) -> tuple[DnsRule, int]:  # noqa: ANN001
    now = dt.datetime.now(service.UTC)
    try:
        value = service.clean_value(body.kind, body.value)
    except service.DnsReviewError as exc:
        raise _422(exc, request_locale(request, session, principal)) from None
    if body.expires_at and body.expires_at <= now:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "the end has to be in the future")
    device = body.device.strip().lower() if body.device and body.kind in ("allow", "deny") else None
    row = session.execute(select(DnsRule).where(
        DnsRule.organization_id == principal.organization_id, DnsRule.kind == body.kind, DnsRule.value == value,
        DnsRule.device.is_not_distinct_from(device))).scalars().first()
    if row is None:
        row = DnsRule(organization_id=principal.organization_id, kind=body.kind, value=value, device=device)
        session.add(row)
    row.reason, row.expires_at, row.created_by_label = body.reason, body.expires_at, principal.label
    session.flush()
    hidden = service.apply_allow(session, principal.organization_id, row) if body.kind == "allow" else 0
    _audit(session, request, principal, "rule.set", "dns_rule", row.id, f"{body.kind} {value}",
           {"device": device, "reason": body.reason,
            "expires_at": body.expires_at.isoformat() if body.expires_at else None})
    session.commit()
    return row, hidden


def _rule_out(r: DnsRule, now: dt.datetime) -> dict:
    return {"id": str(r.id), "kind": r.kind, "value": r.value, "device": r.device, "reason": r.reason,
            "expires_at": r.expires_at, "expired": bool(r.expires_at and r.expires_at <= now),
            "created_by": r.created_by_label, "created_at": r.created_at}


@router.post("/findings/{finding_id}/allow", summary="It is fine: accept a finding, with a reason and an optional end")
def finding_allow(finding_id: uuid.UUID, body: DnsAllowIn, request: Request, session: TenantSession,
                  principal: Write) -> dict:
    f = _finding(session, principal, finding_id)
    row, hidden = _add_rule(session, request, principal, DnsRuleIn(
        kind="allow", value=body.value or f.subject.removeprefix("tunnel:"),
        device=None if body.all_devices else f.device, reason=body.reason, expires_at=body.expires_at))
    return {"rule": _rule_out(row, dt.datetime.now(service.UTC)), "accepted": hidden}


@router.get("/rules", summary="The organization's own list: fine, never allowed, marked countries, own DNS servers")
def list_rules(session: TenantSession, principal: Read) -> dict:
    now = dt.datetime.now(service.UTC)
    found = session.execute(select(DnsRule).where(DnsRule.organization_id == principal.organization_id)
                            .order_by(DnsRule.kind, DnsRule.value)).scalars()
    return {"items": [_rule_out(r, now) for r in found]}


@router.post("/rules", status_code=status.HTTP_201_CREATED, summary="Add to the own list, or change the entry")
def add_rule(body: DnsRuleIn, request: Request, session: TenantSession, principal: Write) -> dict:
    if body.kind in ("country", "resolver"):
        principal.require("dnsreview:admin")
    row, _ = _add_rule(session, request, principal, body)
    return _rule_out(row, dt.datetime.now(service.UTC))


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Remove from the own list")
def delete_rule(rule_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> Response:
    """What only this entry hid is shown again."""
    row = session.get(DnsRule, rule_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such entry")
    if row.kind in ("country", "resolver"):
        principal.require("dnsreview:admin")
    _audit(session, request, principal, "rule.delete", "dns_rule", rule_id, f"{row.kind} {row.value}")
    if row.kind == "allow":
        service.undo_allow(session, principal.organization_id, row)
    session.delete(row)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# the address lists of the installation
# ==========================================================================
class DnsListIn(BaseModel):
    enabled: bool


def _list_out(session, key: str, locale: str | None) -> dict:  # noqa: ANN001
    out = lists.as_dict(lists.rows(session)[key])
    return {**out, "name": gettext(out["name"], locale), "licence": gettext(out["licence"], locale)}


@router.get("/lists", summary="The public address lists: country, Tor, VPN, hosting")
def get_lists(request: Request, session: TenantSession, principal: Read) -> dict:
    locale = request_locale(request, session, principal)
    return {"items": [_list_out(session, key, locale) for key in lists.LISTS],
            "can_change": is_platform_admin(principal)}


@router.put("/lists/{key}", summary="Use a list or not")
def set_list(key: ListKey, body: DnsListIn, request: Request, session: TenantSession, principal: Platform) -> dict:
    lists.row_for(session, key).enabled = body.enabled
    _audit(session, request, principal, "list.set", "ip_list", None, key, {"enabled": body.enabled})
    session.commit()
    return _list_out(session, key, request_locale(request, session, principal))


@router.post("/lists/{key}/download", summary="Download a list now")
def download_list(key: ListKey, request: Request, session: TenantSession, principal: Platform) -> dict:
    session.commit()            # no transaction stays open while a remote server answers
    error = lists.download(key)
    _audit(session, request, principal, "list.download", "ip_list", None, key, {"error": error})
    session.commit()
    return _list_out(session, key, request_locale(request, session, principal))


@router.post("/lists/{key}/upload", summary="Load a list from a file (an installation without Internet)")
async def upload_list(key: ListKey, request: Request, session: TenantSession, principal: Platform,
                      name: str = Query("file", max_length=200)) -> dict:
    """The body is the file itself: the published format, or for countries also `network,CC` and `first,last,CC`."""
    body = await read_body_capped(request, MAX_LIST, detail="the file is larger than 64 MB")

    def work() -> dict:
        try:
            n = lists.store(session, key, body, name)
        except lists.ListError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
        _audit(session, request, principal, "list.upload", "ip_list", None, key, {"file": name, "ranges": n})
        session.commit()
        return _list_out(session, key, request_locale(request, session, principal))

    return await run_in_threadpool(work)
