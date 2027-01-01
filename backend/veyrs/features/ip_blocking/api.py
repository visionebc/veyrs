"""IP blocking API (`/ip-blocking`). Mounted behind the module guard.

``ipblock:read`` sees the blocks and where they are enforced, ``ipblock:write``
blocks and unblocks, ``ipblock:admin`` sets the firewalls, the Cloudflare zones,
the never-block list and the WAF rules of a zone. Every write is audited; a token is never returned.
"""
from __future__ import annotations

import datetime as dt
import re
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status
from pydantic import AwareDatetime, BaseModel, Field, StringConstraints, model_validator
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError

from ...models import Organization
from ...models.audit import AuditLog
from ...security import secrets
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit, net_guard
from . import places, service
from .models import IpBlock, IpBlockPoint, IpBlockPush

router = APIRouter(prefix="/ip-blocking", tags=["ip blocking"])

Read = Annotated[Principal, Depends(require("ipblock:read"))]
Write = Annotated[Principal, Depends(require("ipblock:write"))]
Admin = Annotated[Principal, Depends(require("ipblock:admin"))]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=600)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
Person = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=f"ip_blocking.{action}", object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _422(message: str) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, message)


def _get(session, model, row_id: uuid.UUID, principal: Principal, what: str):  # noqa: ANN001, ANN202
    row = session.get(model, row_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no such {what}")
    return row


# ==========================================================================
# blocks
# ==========================================================================
class IpBlockEnd(BaseModel):
    hours: int | None = Field(None, ge=1, le=service.MAX_HOURS, description="From now; null: no end")
    until: AwareDatetime | None = Field(None, description="A date instead of `hours`")

    @model_validator(mode="after")
    def _one_end(self):  # noqa: ANN202
        if self.hours is not None and self.until is not None:
            raise ValueError("give hours or until, not both")
        if self.until is not None and self.until <= service.now():
            raise ValueError("the end has to be in the future")
        return self

    def says_end(self) -> bool:
        return bool(self.model_fields_set & {"hours", "until"})

    def end(self) -> dt.datetime | None:
        return service.now() + dt.timedelta(hours=self.hours) if self.hours else self.until


class IpBlockIn(IpBlockEnd):
    ip: str = Field(min_length=2, max_length=300,
                    description="An address or, as a destination, a site (`blog.example.com`), which only the "
                                "Cloudflare zone it belongs to can block")
    direction: Literal["source", "destination"]
    name: Name = Field(description="What it is about. In a Cloudflare account, the entries with the same name "
                                   "share one firewall policy")
    requested_by: Person = Field(description="Who asked for it; who adds it is recorded apart")
    reason: Reason
    #: Empty only while nothing connected can enforce it.
    point_ids: list[uuid.UUID] = Field(max_length=100)

    @model_validator(mode="after")
    def _end_is_said(self):  # noqa: ANN202
        if not self.says_end():
            raise ValueError("hours or until is required; hours null means no end")
        return self


class IpBlockEditIn(IpBlockEnd):
    """What is left out stays as it is."""
    name: Name | None = None
    requested_by: Person | None = None
    reason: Reason | None = None
    enabled: bool | None = Field(None, description="false: it stays in the list and no device enforces it")


class IpBlockPreviewIn(IpBlockEnd):
    ips: list[Annotated[str, StringConstraints(max_length=300)]] = Field(max_length=100)
    direction: Literal["source", "destination"]
    name: str = Field("", max_length=120)
    point_ids: list[uuid.UUID] = Field(max_length=100)


class IpBlockReleaseIn(BaseModel):
    reason: Reason


class IpBlockQuarantineReleaseIn(IpBlockReleaseIn):
    point_id: uuid.UUID
    ip: str = Field(min_length=2, max_length=60)


def _block_out(b: IpBlock, pushes: list[IpBlockPush]) -> dict:
    live, over = b.live(service.now()), b.over(service.now())
    return {"id": str(b.id), "ip": b.ip, "direction": b.direction,
            "status": "expired" if b.status == "active" and over else b.status, "enabled": b.enabled,
            "name": b.name, "requested_by": b.requested_by, "reason": b.reason, "created_at": b.created_at.isoformat(), "created_by": b.created_by_label,
            "expires_at": b.expires_at.isoformat() if b.expires_at else None,
            "edited_at": b.edited_at.isoformat() if b.edited_at else None, "edited_by": b.edited_by_label,
            "released_at": b.released_at.isoformat() if b.released_at else None,
            "released_by": b.released_by_label, "release_reason": b.release_reason,
            "places": [{"name": p.point_name, "detail": p.detail, "rule_id": p.rule_id, "hits": p.hits,
                        "status": "removing" if not live and p.status != "removed"
                        else "queued" if p.status == "changed" else p.status}
                       for p in pushes]}


@router.get("/blocks", summary="Blocked addresses: the current ones or the past ones")
def list_blocks(session: TenantSession, principal: Read,
                state: Literal["current", "past"] = "current",
                direction: Literal["source", "destination"] | None = None,
                q: str | None = Query(None, max_length=100),
                limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)) -> dict:
    org_id = principal.organization_id
    # Current also holds what is over but not lifted from a device yet.
    pending = select(IpBlockPush.block_id).where(
        IpBlockPush.organization_id == org_id, IpBlockPush.status != "removed", IpBlockPush.point_id.is_not(None))
    current = or_((IpBlock.status == "active") & service.unexpired(), IpBlock.id.in_(pending))
    where = [IpBlock.organization_id == org_id, current if state == "current" else ~current]
    if direction:
        where.append(IpBlock.direction == direction)
    if q:
        where.append(or_(IpBlock.ip.contains(q.strip(), autoescape=True),
                         IpBlock.reason.icontains(q.strip(), autoescape=True),
                         IpBlock.name.icontains(q.strip(), autoescape=True),
                         IpBlock.requested_by.icontains(q.strip(), autoescape=True),
                         IpBlock.created_by_label.icontains(q.strip(), autoescape=True)))
    total = session.scalar(select(func.count()).select_from(IpBlock).where(*where))
    rows = list(session.scalars(select(IpBlock).where(*where).order_by(
        IpBlock.created_at.desc(), IpBlock.id).limit(limit).offset(offset)))
    pushes: dict = {}
    for p in service.pushes_of(session, org_id, [r.id for r in rows]):
        pushes.setdefault(p.block_id, []).append(p)
    return {"items": [_block_out(r, pushes.get(r.id, [])) for r in rows], "total": total,
            "limit": limit, "offset": offset}


@router.post("/blocks", status_code=status.HTTP_201_CREATED,
             summary="Block an address (in force within a minute)")
def create_block(payload: IpBlockIn, request: Request, session: TenantSession, principal: Write) -> dict:
    org_id = principal.organization_id
    try:
        row, new = service.block(
            session, org_id, ip=payload.ip, direction=payload.direction, name=payload.name,
            requested_by=payload.requested_by, expires=payload.end(),
            reason=payload.reason, point_ids=payload.point_ids, actor=principal.label,
            caller=request.client.host if request.client else None, host=request.url.hostname)
    except ValueError as exc:
        raise _422(str(exc)) from None
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "somebody else is blocking this address now") from None
    pushes = service.pushes_of(session, org_id, [row.id])
    _audit(session, request, principal, "block" if new else "extend", "ip_block", row.id,
           f"{row.ip} ({row.direction})",
           {"name": row.name, "requested_by": payload.requested_by, "reason": payload.reason,
            "expires_at": row.expires_at, "where": [p.point_name for p in pushes]})
    session.commit()
    return _block_out(row, pushes)


@router.post("/preview", summary="The expression Cloudflare would get for these entries (writes nothing)")
def preview_blocks(payload: IpBlockPreviewIn, session: TenantSession, principal: Write) -> dict:
    return service.preview(session, principal.organization_id, targets=payload.ips, direction=payload.direction,
                           name=payload.name.strip(), expires=payload.end(), point_ids=payload.point_ids)


@router.patch("/blocks/{block_id}", summary="Change a block, or switch it off and on")
def edit_block(block_id: uuid.UUID, payload: IpBlockEditIn, request: Request, session: TenantSession,
               principal: Write) -> dict:
    row = _get(session, IpBlock, block_id, principal, "block")
    changes = payload.model_dump(include={"name", "requested_by", "reason", "enabled"}, exclude_none=True) \
        | ({"expires_at": payload.end()} if payload.says_end() else {})
    before = {k: getattr(row, k) for k in changes}
    try:
        service.edit(session, row, changes=changes, actor=principal.label)
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    diff = {k: {"from": v, "to": getattr(row, k)} for k, v in before.items() if v != getattr(row, k)}
    if diff:
        action = "edit" if "enabled" not in diff else "enable" if row.enabled else "disable"
        _audit(session, request, principal, action, "ip_block", row.id, f"{row.ip} ({row.direction})",
               {"name": row.name, "requested_by": row.requested_by} | diff)
    session.commit()
    return _block_out(row, service.pushes_of(session, principal.organization_id, [row.id]))


@router.post("/blocks/{block_id}/release", summary="Unblock an address (lifted within a minute)")
def release_block(block_id: uuid.UUID, payload: IpBlockReleaseIn, request: Request, session: TenantSession,
                  principal: Write) -> dict:
    row = _get(session, IpBlock, block_id, principal, "block")
    try:
        service.release(session, row, reason=payload.reason, actor=principal.label)
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    _audit(session, request, principal, "release", "ip_block", row.id, f"{row.ip} ({row.direction})",
           {"name": row.name, "requested_by": row.requested_by, "reason": payload.reason})
    session.commit()
    return _block_out(row, service.pushes_of(session, principal.organization_id, [row.id]))


@router.get("/quarantine", summary="Addresses a FortiGate quarantines that were not blocked from here")
def list_quarantine(session: TenantSession, principal: Read) -> dict:
    items = []
    for p in session.scalars(select(IpBlockPoint).where(
            IpBlockPoint.organization_id == principal.organization_id, IpBlockPoint.kind == "fortigate")
            .order_by(IpBlockPoint.name)):
        ours = {b.ip for _p, b in service.open_pushes(session, p) if b.direction == "source"}
        items += [{**r, "point_id": str(p.id), "point": p.name,
                   "read_at": p.checked_at.isoformat() if p.checked_at else None}
                  for r in (p.state or {}).get("quarantined") or [] if r["ip"] not in ours]
    return {"items": items}


@router.post("/quarantine/release", summary="Lift an address a FortiGate quarantined")
def release_quarantine(payload: IpBlockQuarantineReleaseIn, request: Request, session: TenantSession,
                       principal: Write) -> dict:
    point = _get(session, IpBlockPoint, payload.point_id, principal, "enforcement point")
    try:
        row = service.release_quarantined(session, point, ip=payload.ip, reason=payload.reason,
                                          actor=principal.label)
    except ValueError as exc:
        raise _422(str(exc)) from None
    _audit(session, request, principal, "release", "ip_block", row.id, f"{row.ip} (source)",
           {"reason": payload.reason, "where": point.name, "blocked_by": "the FortiGate"})
    session.commit()
    return _block_out(row, service.pushes_of(session, principal.organization_id, [row.id]))


# ==========================================================================
# where it is enforced
# ==========================================================================
class IpBlockPointIn(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
    kind: Literal["fortigate", "opnsense", "cloudflare", "cf_network"] = Field(
        description="`cloudflare`: the custom rules of a zone. `cf_network`: the firewall policies of an account")
    base_url: str | None = Field(default=None, max_length=500)
    vdom: str | None = Field(default=None, max_length=64, pattern=r"^[\w.-]*$")
    zone: str | None = Field(default=None, max_length=253, pattern=r"^[\w.-]*$")
    account_id: str | None = Field(default=None, max_length=64, description="cf_network")
    condition: str | None = Field(default=None, max_length=500,
                                  description='cf_network: also in every policy, for example `cf.colo.name ne "test"`')
    read_only: bool = Field(default=False, description="Queries only: VEYRS reads it and never changes it")
    verify_tls: bool = True
    #: Empty on an update keeps the stored one.
    api_token: str | None = Field(default=None, max_length=4000, description="For OPNsense, `key:secret`")


def _point_out(p: IpBlockPoint) -> dict:
    return {"id": str(p.id), "name": p.name, "kind": p.kind, "base_url": p.base_url,
            "vdom": p.vdom, "zone": p.zone, "account_id": p.account_id, "condition": p.condition,
            "read_only": p.read_only, "verify_tls": p.verify_tls, "activity": (p.state or {}).get("activity"),
            "has_token": bool(p.credentials_enc), "last_error": p.last_error,
            "checked_at": p.checked_at.isoformat() if p.checked_at else None,
            "source": (p.state or {}).get("source"), "destination": (p.state or {}).get("destination")}


def _fill(row: IpBlockPoint, payload: IpBlockPointIn) -> None:
    firewall = payload.kind in ("fortigate", "opnsense")
    network = payload.kind == "cf_network"
    account, condition = (payload.account_id or "").strip().lower(), (payload.condition or "").strip()
    url, zone = (payload.base_url or "").strip().rstrip("/"), (payload.zone or "").strip().lower().rstrip(".")
    token = (payload.api_token or "").strip()
    if firewall:
        if not url.startswith("https://"):
            raise _422("the management address must start with https://")
        try:
            net_guard.check_url(url)
        except net_guard.OutboundBlocked as exc:
            raise _422(f"refused by the outbound policy: {exc}") from None
    elif network:
        if not re.fullmatch(r"[0-9a-f]{32}", account):
            raise _422("the Cloudflare account ID is required: 32 characters, 0-9 and a-f")
        if condition and not places.CONDITION.fullmatch(condition):
            raise _422('the extra condition has to look like cf.colo.name ne "test", more than one joined with "and"')
    elif not zone:
        raise _422("the Cloudflare zone is required")
    # A stored token must not follow the connection to another address.
    if row.credentials_enc and not token and (payload.kind != row.kind or firewall and url != row.base_url):
        raise _422("enter the API token again: the address changed")
    if firewall:
        net_guard.keep_credential(row.credentials_enc, token, [row.base_url], [url],
                                  verify=(row.verify_tls, payload.verify_tls))
    if token and payload.kind == "opnsense" and not all(token.partition(":")):
        raise _422("the API key and its secret are both required")
    row.name, row.kind = payload.name, payload.kind
    row.base_url = url if firewall else None
    row.vdom = (payload.vdom or "").strip() or None if payload.kind == "fortigate" else None
    row.zone, row.verify_tls = zone if payload.kind == "cloudflare" else None, payload.verify_tls if firewall else True
    row.account_id, row.condition = (account, condition or None) if network else (None, None)
    row.read_only = payload.read_only
    if token:
        row.credentials_enc = secrets.encrypt(token)
    if not row.credentials_enc:
        raise _422("the API token is required")


def _save(session, request: Request, principal: Principal, row: IpBlockPoint, action: str,  # noqa: ANN001
          payload: IpBlockPointIn) -> dict:
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "that name is already used") from None
    # The lists show the name a block was sent under: it follows the connection.
    session.execute(update(IpBlockPush).where(IpBlockPush.point_id == row.id).values(point_name=row.name))
    service.adopt(session, row)
    _audit(session, request, principal, f"point.{action}", "ip_block_point", row.id, row.name,
           {"kind": row.kind, "base_url": row.base_url, "vdom": row.vdom, "zone": row.zone,
            "account_id": row.account_id, "condition": row.condition, "read_only": row.read_only,
            "verify_tls": row.verify_tls, "credential_changed": bool(payload.api_token)})
    session.commit()
    return _point_out(row)


@router.get("/points", summary="The firewalls and Cloudflare zones that enforce the blocks")
def list_points(session: TenantSession, principal: Read) -> dict:
    return {"items": [_point_out(p) for p in session.scalars(select(IpBlockPoint).where(
        IpBlockPoint.organization_id == principal.organization_id).order_by(IpBlockPoint.name))],
        "group": places.GROUP, "aliases": [alias for alias, _word in places.ALIASES.values()]}


@router.post("/refresh", summary="Do what the job does, now: carry out what is pending and read every device")
def refresh(session: TenantSession, principal: Read) -> dict:
    # Read is enough: it only carries out what somebody with ipblock:write decided.
    service.run_org(session, principal.organization_id, service.REFRESH)
    return list_points(session, principal)


@router.post("/points", status_code=status.HTTP_201_CREATED, summary="Add a firewall or a Cloudflare zone")
def create_point(payload: IpBlockPointIn, request: Request, session: TenantSession, principal: Admin) -> dict:
    row = IpBlockPoint(organization_id=principal.organization_id, state={})
    _fill(row, payload)
    session.add(row)
    return _save(session, request, principal, row, "create", payload)


@router.put("/points/{point_id}", summary="Change a firewall or a Cloudflare zone")
def update_point(point_id: uuid.UUID, payload: IpBlockPointIn, request: Request, session: TenantSession,
                 principal: Admin) -> dict:
    row = _get(session, IpBlockPoint, point_id, principal, "enforcement point")
    moved = (payload.kind, (payload.base_url or "").strip().rstrip("/") or None, (payload.vdom or "").strip() or None,
             (payload.zone or "").strip().lower().rstrip(".") or None,
             (payload.account_id or "").strip().lower() or None) \
        != (row.kind, row.base_url, row.vdom, row.zone, row.account_id)
    if moved and service.open_pushes(session, row):
        raise HTTPException(status.HTTP_409_CONFLICT,
                            "it still holds blocked addresses: unblock them before pointing it elsewhere")
    _fill(row, payload)
    row.checked_at = None               # the job reads it again on its next run
    return _save(session, request, principal, row, "update", payload)


@router.post("/points/{point_id}/check", summary="Read the device now (changes nothing on it)")
def check_point(point_id: uuid.UUID, request: Request, session: TenantSession, principal: Admin) -> dict:
    row = _get(session, IpBlockPoint, point_id, principal, "enforcement point")
    service.check(row)
    _audit(session, request, principal, "point.check", "ip_block_point", row.id, row.name,
           {"result": row.last_error or "ok"})
    session.commit()
    return _point_out(row) | {"rules": (row.state or {}).get("rules")}


@router.delete("/points/{point_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Remove a firewall or a Cloudflare zone")
def delete_point(point_id: uuid.UUID, request: Request, session: TenantSession, principal: Admin,
                 force: bool = Query(False, description="Remove it although it still holds blocks; "
                                                        "they stay on the device")) -> Response:
    row = _get(session, IpBlockPoint, point_id, principal, "enforcement point")
    left = sorted({b.ip for _p, b in service.open_pushes(session, row)})
    if left and not force:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            f"it still holds {len(left)} blocked addresses: unblock them first")
    _audit(session, request, principal, "point.delete", "ip_block_point", row.id, row.name,
           {"kind": row.kind, "left_on_the_device": left})
    session.delete(row)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# the WAF rules of a Cloudflare zone
# ==========================================================================
class IpBlockWafRuleIn(BaseModel):
    name: Name
    expression: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4096)] = Field(
        description='In the rule language of Cloudflare: `http.request.uri.path eq "/wp-login.php"`')
    action: Literal[places.WAF_ACTIONS]
    enabled: bool = True


RuleId = Annotated[str, Path(pattern=r"^[0-9A-Za-z]{1,64}$")]


def _waf_out(p: IpBlockPoint) -> dict:
    state = p.state or {}
    return {"id": str(p.id), "name": p.name, "kind": p.kind, "zone": p.zone, "account_id": p.account_id,
            "read_only": p.read_only, "last_error": p.last_error,
            "checked_at": p.checked_at.isoformat() if p.checked_at else None, "activity": state.get("activity"),
            "rules": [{"editable": False, **r} for r in state.get("rules") or []]}


def _write_waf(session, request: Request, principal: Principal, point_id: uuid.UUID,  # noqa: ANN001
               rule_id: str | None, payload: IpBlockWafRuleIn | None) -> dict:
    # The lock: it takes turns with the job, which writes in the same ruleset.
    point = session.get(IpBlockPoint, point_id, with_for_update={"key_share": True})
    if point is None or point.organization_id != principal.organization_id or point.kind != "cloudflare":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such Cloudflare zone")
    if point.read_only:
        raise HTTPException(status.HTTP_409_CONFLICT, places.READ_ONLY)
    want = payload and {"description": payload.name, "expression": payload.expression, "action": payload.action,
                        "enabled": payload.enabled}
    old, error = None, None
    try:
        old = service.client(point).write_rule(rule_id, want)
    except (places.PlaceError, secrets.SecretError) as exc:
        error = exc
    service.check(point)        # also after a failure: what the zone has now
    was = {k: (old or {}).get(k) for k in ("description", "expression", "action", "enabled")}
    changes = {k: {"from": was[k], "to": v} for k, v in want.items() if v != was[k]} if want and old else want or was
    _audit(session, request, principal, "waf." + ("delete" if want is None else "update" if rule_id else "create"),
           "ip_block_waf_rule", rule_id, (want or was)["description"] or rule_id,
           {**changes, "where": point.name, "result": str(error) if error else "ok"})
    session.commit()
    if error:
        code = getattr(error, "status", 0)
        # 401 and 403 are about the token of the connection, not about the person who asks.
        raise HTTPException(code if code == 404 else 422 if 400 <= code < 500 and code not in (401, 403)
                            else status.HTTP_502_BAD_GATEWAY, str(error))
    return _waf_out(point)


@router.get("/waf", summary="The WAF rules of each connected Cloudflare zone, or the firewall policies of each account")
def list_waf(session: TenantSession, principal: Read,
             kind: Annotated[Literal["cloudflare", "cf_network"], Query(
                 description="`cloudflare`: zones. `cf_network`: accounts. As of the last read")] = "cloudflare") -> dict:
    return {"items": [_waf_out(p) for p in session.scalars(select(IpBlockPoint).where(
        IpBlockPoint.organization_id == principal.organization_id, IpBlockPoint.kind == kind)
        .order_by(IpBlockPoint.name))]}


@router.post("/waf/{point_id}/rules", status_code=status.HTTP_201_CREATED,
             summary="Add a WAF rule to a Cloudflare zone (in force at once)")
def create_waf_rule(point_id: uuid.UUID, payload: IpBlockWafRuleIn, request: Request, session: TenantSession,
                    principal: Admin) -> dict:
    return _write_waf(session, request, principal, point_id, None, payload)


@router.put("/waf/{point_id}/rules/{rule_id}", summary="Change a WAF rule made in VEYRS, or switch it off and on")
def update_waf_rule(point_id: uuid.UUID, rule_id: RuleId, payload: IpBlockWafRuleIn, request: Request,
                    session: TenantSession, principal: Admin) -> dict:
    return _write_waf(session, request, principal, point_id, rule_id, payload)


@router.delete("/waf/{point_id}/rules/{rule_id}", summary="Delete a WAF rule made in VEYRS")
def delete_waf_rule(point_id: uuid.UUID, rule_id: RuleId, request: Request, session: TenantSession,
                    principal: Admin) -> dict:
    return _write_waf(session, request, principal, point_id, rule_id, None)


# ==========================================================================
# the log
# ==========================================================================
@router.get("/log", summary="Everything done here: by whom, asked by whom, and what each device did with it")
def list_log(session: TenantSession, principal: Read, q: str | None = Query(None, max_length=100),
             limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)) -> dict:
    # The audit log itself: there is no second record to disagree with it.
    where = [AuditLog.organization_id == principal.organization_id, AuditLog.action.startswith("ip_blocking.")]
    if q:
        where.append(or_(*(c.icontains(q.strip(), autoescape=True) for c in (
            AuditLog.object_label, AuditLog.actor_label, AuditLog.action,
            AuditLog.changes["name"].astext, AuditLog.changes["requested_by"].astext))))
    total = session.scalar(select(func.count()).select_from(AuditLog).where(*where))
    items = []
    for r in session.scalars(select(AuditLog).where(*where).order_by(
            AuditLog.created_at.desc(), AuditLog.id).limit(limit).offset(offset)):
        changes = dict(r.changes or {})
        name, asked = (v.get("to") if isinstance(v, dict) else v
                       for v in (changes.get("name"), changes.get("requested_by")))
        items.append({"id": str(r.id), "at": r.created_at.isoformat(), "by": r.actor_label,
                      "action": r.action.removeprefix("ip_blocking."), "what": r.object_label, "name": name,
                      "requested_by": asked, "changes": changes})
    return {"items": items, "total": total, "limit": limit, "offset": offset}


# ==========================================================================
# the never-block list
# ==========================================================================
class IpBlockSettingsIn(BaseModel):
    never_block: list[Annotated[str, StringConstraints(max_length=253)]] = Field(max_length=1000)


@router.get("/settings", summary="The never-block list")
def get_settings(session: TenantSession, principal: Read) -> dict:
    return {"never_block": service.never_block(session, principal.organization_id)}


@router.put("/settings", summary="Change the never-block list")
def put_settings(payload: IpBlockSettingsIn, request: Request, session: TenantSession, principal: Admin) -> dict:
    try:
        nets = service.parse_protected(payload.never_block)
    except ValueError as exc:
        raise _422(str(exc)) from None
    org = session.get(Organization, principal.organization_id)
    before = service.never_block(session, org.id)
    org.settings = {**(org.settings or {}), service.SETTINGS_KEY: {"never_block": nets}}
    _audit(session, request, principal, "settings", "organization", org.id, org.name,
           {"never_block": {"from": before, "to": nets}})
    session.commit()
    return {"never_block": nets}
