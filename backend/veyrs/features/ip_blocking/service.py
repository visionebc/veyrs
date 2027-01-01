"""IP blocking: the rules of a block, and the job that carries it out.

:func:`block` and :func:`release` write the database only. :func:`run_org` is the
only code that changes a device: the ``ip_blocking.apply`` job calls it, and so
does "Update" in the console. It works towards the desired state: whatever could
not be done is tried again on its own.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import uuid
from urllib.parse import urlsplit

from sqlalchemy import or_, select
from sqlalchemy.orm import Session, object_session

from ...config import settings
from ...db import SessionLocal, set_tenant
from ...models import Organization
from ...security import secrets
from ...services import audit
from . import places
from .models import IpBlock, IpBlockPoint, IpBlockPush
from .places import PlaceError

log = logging.getLogger("veyrs.ip_blocking")
UTC = dt.timezone.utc
ACTOR = "ip_blocking:job"
SETTINGS_KEY = "ip_blocking"
#: Same ceiling as SATOM: long enough for a campaign, short enough that a
#: forgotten block ends by itself.
MAX_HOURS = 720
#: A device is read again this often: a FortiGate that restarted or failed over
#: may have lost its quarantine.
RECHECK = dt.timedelta(minutes=5)
#: "Update" reads a device again unless it was read this recently.
REFRESH = dt.timedelta(seconds=10)


def unexpired():  # noqa: ANN201 - a SQL condition
    return or_(IpBlock.expires_at.is_(None), IpBlock.expires_at > now())


def now() -> dt.datetime:
    return dt.datetime.now(UTC)


# ---------------------------------------------------------------------------
# rules
# ---------------------------------------------------------------------------
def never_block(session: Session, org_id: uuid.UUID) -> list[str]:
    org = session.get(Organization, org_id)
    return list(((org.settings or {}).get(SETTINGS_KEY) or {}).get("never_block") or [])


def parse_protected(lines: list[str]) -> list[str]:
    """Normalised networks and sites; ValueError names the line that does not parse."""
    out = []
    for line in (x.strip() for x in lines):
        if not line:
            continue
        try:
            out.append(str(ipaddress.ip_network(line, strict=False)))
        except ValueError:
            try:
                out.append(places.parse_target(line))
            except ValueError:
                raise ValueError(f"'{line[:60]}' is not an address, a network or a site") from None
    return list(dict.fromkeys(out))


def refusal(ip: str, *, protected: list[str], points: list[IpBlockPoint], caller: str | None,
            host: str | None = None) -> str:
    """Why this address or site may not be blocked, or ''. ``host``: the name the
    caller opened VEYRS with."""
    manages = next((p for p in points if p.base_url and urlsplit(p.base_url).hostname == ip), None)
    if manages is not None:
        return f"{ip} is the management address of '{manages.name}'"
    if places.is_site(ip):
        if ip in (host, urlsplit(settings.public_base_url).hostname):
            return f"{ip} is VEYRS itself: blocking it would leave you outside"
        hit = next((n for n in protected if places.is_site(n) and f".{ip}".endswith(f".{n}")), None)
        return f"{ip} is in the never-block list ({hit})" if hit else ""
    addr = ipaddress.ip_address(ip)
    # is_global alone is not enough: it is True for multicast.
    if not addr.is_global or addr.is_multicast or addr.is_reserved:
        return (f"{ip} is not a public address. Only public addresses are blocked here, so that nobody "
                "cuts off the internal network by mistake")
    if caller and ip == caller:
        return f"{ip} is the address you are connected from"
    for p in points:
        if any(addr in ipaddress.ip_network(n) for n in (p.state or {}).get("ranges") or []):
            return f"{ip} belongs to Cloudflare: blocking it cuts every visitor who comes through Cloudflare"
    hit = next((n for n in protected if not places.is_site(n) and addr in ipaddress.ip_network(n)), None)
    return f"{ip} is in the never-block list ({hit})" if hit else ""


# ---------------------------------------------------------------------------
# decisions (API)
# ---------------------------------------------------------------------------
def block(session: Session, org_id: uuid.UUID, *, ip: str, direction: str, name: str, requested_by: str,
          expires: dt.datetime | None, reason: str, point_ids: list[uuid.UUID], actor: str, caller: str | None,
          host: str | None = None) -> tuple[IpBlock, bool]:
    """``(block, is it new)``. ValueError says why not. ``ip`` is an address or, as a
    destination, a site. One that is already blocked gets the longer of the two expiries (``expires`` None: no end) and the
    extra places. With nothing connected that can enforce it, it is kept and
    :func:`adopt` takes it up later."""
    try:
        ip = places.parse_target(ip)
    except ValueError:
        raise ValueError(f"'{ip[:60]}' is not an IP address (one address, not a network)"
                         + (" or a site (its name, not one page)" if direction == "destination" else "")) from None
    points = list(session.scalars(select(IpBlockPoint).where(IpBlockPoint.organization_id == org_id)))
    chosen = [p for p in points if p.id in set(point_ids)]
    able = [p for p in points if places.can(p, direction, ip)]
    if places.is_site(ip):
        if direction == "source":
            raise ValueError(f"{ip} is a site: a site can only be blocked as a destination")
        zones = [p.zone for p in points if p.kind == "cloudflare" and not p.read_only]
        fit = [p for p in chosen if p in able]
        if not fit and (chosen or zones):
            raise ValueError(f"{ip} is a site: only the Cloudflare zone it belongs to can block it"
                             + (f" (connected: {', '.join(zones)})" if zones else ", and none is connected"))
        chosen, point_ids = fit, [p.id for p in fit]
    if len(chosen) != len(set(point_ids)) or (able and not chosen):
        raise ValueError("choose where to block it")
    wrong = next((p for p in chosen if p not in able), None)
    if wrong is not None:
        raise ValueError(f"'{wrong.name}' " + (
            "only allows queries" if wrong.read_only else "only takes IPv4 addresses" if wrong.kind == "cf_network" else
            "cannot block the address of a destination, Cloudflare only knows the name of the site: block the site, "
            "or choose a firewall"))
    why = refusal(ip, protected=never_block(session, org_id), points=points, caller=caller, host=host)
    if why:
        raise ValueError(why)
    t = now()
    row = session.scalars(select(IpBlock).where(
        IpBlock.organization_id == org_id, IpBlock.ip == ip, IpBlock.direction == direction,
        IpBlock.status == "active").with_for_update()).one_or_none()
    if row is not None and row.over(t):
        row.status, row = "expired", None
        session.flush()
    if row is not None and not row.enabled:
        raise ValueError(f"{ip} is already in the list, inactive: activate it there")
    if row is not None and row.name not in (None, name):
        raise ValueError(f"{ip} is already in the list as '{row.name}': edit it there")
    new = row is None
    if row is None:
        row = IpBlock(organization_id=org_id, ip=ip, direction=direction, status="active", enabled=True, name=name,
                      requested_by=requested_by, reason=reason, expires_at=expires, created_by_label=actor)
        session.add(row)
        session.flush()
    else:
        row.expires_at = max(row.expires_at, expires) if row.expires_at and expires else None
        row.name, row.requested_by = name, row.requested_by or requested_by
    have = {p.point_id: p for p in pushes_of(session, org_id, [row.id])}
    for p in chosen:
        push = have.get(p.id)
        if push is None:
            push = IpBlockPush(organization_id=org_id, block_id=row.id, point_id=p.id, point_name=p.name)
            session.add(push)
        push.status, push.detail, push.changed_at = "queued", "", t
    session.flush()
    _fits(session, row)
    return row, new


def _entries(session: Session, point: IpBlockPoint) -> list[IpBlock]:
    """What this device has to hold, oldest first; an inactive entry too."""
    return list(session.scalars(select(IpBlock).join(IpBlockPush, IpBlockPush.block_id == IpBlock.id).where(
        IpBlock.organization_id == point.organization_id, IpBlockPush.point_id == point.id,
        IpBlock.status == "active", unexpired()).order_by(IpBlock.created_at, IpBlock.id)))


def policy_name(row: IpBlock) -> str:
    return row.name or "IP blocking"


def expression_of(point: IpBlockPoint, rows: list[IpBlock], row: IpBlock) -> tuple[str, list[str]]:
    """``(expression, what did not fit)`` of the Cloudflare rule that holds *row* among *rows*."""
    if point.kind == "cf_network":
        return places.render_policy([r.ip for r in rows if r.enabled and r.direction == row.direction
                                     and policy_name(r) == policy_name(row)], row.direction, point.condition)
    return places.render([(r.ip, r.expires_at) for r in rows if r.enabled])


def _fits(session: Session, row: IpBlock) -> None:
    for point in session.scalars(select(IpBlockPoint).join(IpBlockPush, IpBlockPush.point_id == IpBlockPoint.id).where(
            IpBlockPush.block_id == row.id, IpBlockPoint.kind.in_(("cloudflare", "cf_network")))):
        if row.enabled and expression_of(point, _entries(session, point), row)[1]:
            raise ValueError(f"{row.ip} does not fit: the expression at '{point.name}' would have more than "
                             f"{places.MAX_EXPR} characters" + (". Use another name, which makes another policy"
                                                               if point.kind == "cf_network" else ""))


def preview(session: Session, org_id: uuid.UUID, *, targets: list[str], direction: str, name: str,
            expires: dt.datetime | None, point_ids: list[uuid.UUID]) -> dict:
    """The expression each Cloudflare connection would have with these entries. Writes nothing."""
    new, invalid = {}, []
    for x in targets:
        try:
            ip = places.parse_target(x)
            new[ip] = IpBlock(ip=ip, direction=direction, name=name, expires_at=expires, enabled=True)
        except ValueError:
            invalid.append(x[:60])
    points = list(session.scalars(select(IpBlockPoint).where(
        IpBlockPoint.organization_id == org_id, IpBlockPoint.id.in_(point_ids)).order_by(IpBlockPoint.name)))
    if not points:          # nothing connected takes it: show what Cloudflare would get
        points = [IpBlockPoint(name="", kind=kind) for kind, some in (
            ("cloudflare", any(map(places.is_site, new))),
            ("cf_network", any(not places.is_site(ip) for ip in new))) if some]
    items = []
    for p in points:
        rows = [r for ip, r in new.items() if not p.id or places.can(p, direction, ip)]
        rows = [r for r in rows if places.is_site(r.ip) == (p.kind == "cloudflare")] if not p.id else rows
        if not rows or p.kind not in ("cloudflare", "cf_network"):
            continue
        kept = [r for r in _entries(session, p) if (r.ip, r.direction) not in {(x.ip, direction) for x in rows}] \
            if p.id else []
        expression, left_out = expression_of(p, kept + rows, rows[0])
        items.append({"point": p.name, "kind": p.kind, "connected": bool(p.id), "expression": expression,
                      "length": len(expression), "max": places.MAX_EXPR,
                      "left_out": [ip for ip in left_out if ip in new]})
    return {"items": items, "invalid": invalid}


def edit(session: Session, row: IpBlock, *, changes: dict, actor: str) -> None:
    """``changes``: new values of ``name``, ``requested_by``, ``reason``, ``enabled`` and
    ``expires_at`` (None: no end). Unlike :func:`block`, the new end may be earlier."""
    t = now()
    sends = changes.keys() & {"expires_at", "enabled", "name"}      # a device has to hear of it
    if sends:
        # Wait for a run that is on one of its devices: it would write its own outcome
        # over ``changed``, and a shorter end would never reach the device.
        session.execute(select(IpBlockPoint.id).where(IpBlockPoint.id.in_(
            select(IpBlockPush.point_id).where(IpBlockPush.block_id == row.id)))
            .order_by(IpBlockPoint.id).with_for_update(key_share=True))
        session.refresh(row)
    if row.over(t):
        raise ValueError("this block is already over")
    changes = {k: v for k, v in changes.items() if v != getattr(row, k)}
    if not changes:
        return
    was_on, sends = row.enabled, sends & changes.keys()
    for field, value in changes.items():
        setattr(row, field, value)
    pushes = [p for p in pushes_of(session, row.organization_id, [row.id]) if p.point_id is not None]
    if sends and row.enabled:
        for push in pushes:
            # The name is only on the policies of a Cloudflare account.
            if sends != {"name"} or session.get(IpBlockPoint, push.point_id).kind == "cf_network":
                push.status, push.detail, push.changed_at = "changed" if was_on else "queued", "", t
    row.edited_at, row.edited_by_label = t, actor
    session.flush()
    if row.enabled and not pushes:          # a device may have been connected while it was off
        for point in session.scalars(select(IpBlockPoint).where(
                IpBlockPoint.organization_id == row.organization_id).order_by(IpBlockPoint.name)):
            adopt(session, point)
    if sends:
        _fits(session, row)


def adopt(session: Session, point: IpBlockPoint) -> None:
    """A connection takes up the live blocks that no other one enforces."""
    held = select(IpBlockPush.block_id).where(IpBlockPush.organization_id == point.organization_id,
                                              IpBlockPush.point_id.is_not(None))
    protected = never_block(session, point.organization_id)
    for row in session.scalars(select(IpBlock).where(
            IpBlock.organization_id == point.organization_id, IpBlock.status == "active", IpBlock.enabled,
            unexpired(), IpBlock.id.not_in(held))):
        if places.can(point, row.direction, row.ip) and not refusal(row.ip, protected=protected, points=[point], caller=None):
            session.add(IpBlockPush(organization_id=point.organization_id, block_id=row.id, point_id=point.id,
                                    point_name=point.name, changed_at=now()))
    session.flush()


def release(session: Session, row: IpBlock, *, reason: str, actor: str) -> None:
    if row.over(now()):
        raise ValueError("this block is already over")
    row.status, row.released_at = "released", now()
    row.released_by_label, row.release_reason = actor, reason
    session.flush()


def release_quarantined(session: Session, point: IpBlockPoint, *, ip: str, reason: str, actor: str) -> IpBlock:
    """Lift an address that the FortiGate, or somebody on it, quarantined. It is kept
    as a block that is already released, so the job lifts it and the history shows it."""
    if ip not in {r["ip"] for r in (point.state or {}).get("quarantined") or []}:
        raise ValueError(f"{ip} was not in the quarantine of '{point.name}' at the last read")
    t = now()
    row = IpBlock(organization_id=point.organization_id, ip=ip, direction="source", status="released",
                  reason=f"Quarantined on {point.name}, not by VEYRS", expires_at=t,
                  released_at=t, released_by_label=actor, release_reason=reason)
    session.add(row)
    session.flush()
    session.add(IpBlockPush(organization_id=point.organization_id, block_id=row.id, point_id=point.id,
                            point_name=point.name, status="applied", changed_at=t))
    session.flush()
    return row


def pushes_of(session: Session, org_id: uuid.UUID, block_ids: list[uuid.UUID]) -> list[IpBlockPush]:
    return list(session.scalars(select(IpBlockPush).where(
        IpBlockPush.organization_id == org_id, IpBlockPush.block_id.in_(block_ids))
        .order_by(IpBlockPush.point_name)))


def open_pushes(session: Session, point: IpBlockPoint) -> list[tuple[IpBlockPush, IpBlock]]:
    return [(p, b) for p, b in session.execute(
        select(IpBlockPush, IpBlock).join(IpBlock, IpBlock.id == IpBlockPush.block_id)
        .where(IpBlockPush.organization_id == point.organization_id, IpBlockPush.point_id == point.id,
               IpBlockPush.status != "removed")
        .order_by(IpBlock.created_at)).all()]


# ---------------------------------------------------------------------------
# the devices (job, and the administrator's "Check now")
# ---------------------------------------------------------------------------
def client(point: IpBlockPoint):  # noqa: ANN201
    token = secrets.decrypt(point.credentials_enc)
    if not token:
        raise PlaceError("no API token is stored")
    if point.kind == "cloudflare":
        device = places.Cloudflare(point.zone or "", token)
    elif point.kind == "cf_network":
        device = places.CloudflareNetwork(point.account_id or "", token, condition=point.condition)
    elif point.kind == "opnsense":
        device = places.OPNsense(point.base_url or "", token, verify=point.verify_tls)
    else:
        device = places.FortiGate(point.base_url or "", token, vdom=point.vdom, verify=point.verify_tls)
    device.read_only = point.read_only
    return device


def _iso(epoch) -> str | None:  # noqa: ANN001
    return dt.datetime.fromtimestamp(int(epoch), UTC).isoformat() if epoch else None


def _policy_note(policy: dict) -> str:
    return f"denied by policy {policy['id']}" + (
        f"; allow policies evaluated before it, which may let the traffic through: {policy['above']}"
        if policy["above"] else "")


def look(point: IpBlockPoint, device) -> None:  # noqa: ANN001
    """Read-only: what this device can do now, and what it quarantines by itself."""
    if point.kind in ("cloudflare", "cf_network"):
        rules = device.rules()
        what = ("IP addresses, for every site", f"sites, by name: {point.zone} and the ones under it") \
            if point.kind == "cloudflare" else ("IPv4 addresses, for the whole account",) * 2
        if point.kind == "cf_network" and not rules:
            what = (f"{what[0]}. There is no policy yet; an account without Cloudflare Network Firewall "
                    "answers the same",) * 2
        point.state = {"ranges": device.ranges(), "source": {"ok": True, "detail": what[0]},
                       "destination": {"ok": True, "detail": what[1]}, **_activity(point, device, rules)}
        return
    if point.kind == "opnsense":
        point.state = {}
        for direction, (alias, _word) in places.ALIASES.items():
            if device.members(direction) is None:
                ok, detail = False, f"the alias '{alias}' does not exist"
            else:
                rule = device.rule(direction, 4)
                ok, detail = rule is not None, rule or f"no block rule with 'quick' uses '{alias}' as its {direction}"
            point.state[direction] = {"ok": ok, "detail": detail}
        return
    state: dict = {"source": {"ok": True, "detail": "its quarantine"}, "quarantined": [{"ip": ip, "expires_at": _iso(r["expires"]), "by": r["by"]}
                                   for ip, r in sorted(device.banned().items())]}
    if device.members(4) is None:
        state["destination"] = {"ok": False, "detail": f"the address group '{places.GROUP}' does not exist"}
    else:
        policy = device.deny_policy(4)
        state["destination"] = {"ok": policy["id"] is not None and not policy["above"],
                                "detail": _policy_note(policy) if policy["id"] is not None else
                                f"no enabled deny policy uses '{places.GROUP}' as its destination"}
    point.state = state


def _activity(point: IpBlockPoint, device, rules: list[dict]) -> dict:  # noqa: ANN001
    """What each rule stopped, hour by hour, in the last 24. Without it the blocks work the same.
    ``series`` has a rule's id and, for a zone, also each blocked address or site."""
    session = object_session(point)
    held = [(p, b) for p, b in open_pushes(session, point) if b.live(now()) and p.rule_id]
    since = now().replace(minute=0, second=0, microsecond=0) - dt.timedelta(hours=23)
    try:
        by_rule, by_target = device.activity(since, held[0][0].rule_id if held else None, [b.ip for _p, b in held])
        note = {"ok": True, "detail": "what each rule stopped, in " + ("requests" if point.kind == "cloudflare" else "packets"),
                "since": since.isoformat(), "series": by_rule | by_target}
    except PlaceError as exc:
        by_rule = None
        note = {"ok": False, "detail": str(exc)}
    for p, b in held:
        p.hits = None if by_rule is None else \
            sum(by_target.get(b.ip, []) if point.kind == "cloudflare" else by_rule.get(p.rule_id, []))
    return {"activity": note, "rules": [{**r, "hits": None if by_rule is None else sum(by_rule.get(r["id"], []))}
                                        for r in rules[:200]]}


def check(point: IpBlockPoint) -> None:
    """Read the device now. The outcome is stored on the point, never raised."""
    try:
        look(point, client(point))
        point.last_error = None
    except (PlaceError, secrets.SecretError) as exc:
        point.last_error = str(exc)
    point.checked_at = now()


def _set(session: Session, push: IpBlockPush, row: IpBlock, status: str, detail: str) -> None:
    changed, push.detail = push.status != status, detail[:1000]
    if not changed:
        return
    push.status, push.changed_at = status, now()
    if status == "removed":
        push.rule_id = push.hits = None
    audit.record(session, action=f"ip_blocking.{status}", object_type="ip_block", object_id=row.id,
                 object_label=f"{row.ip} ({row.direction})", organization_id=row.organization_id,
                 actor_label=ACTOR, changes={"where": push.point_name, "detail": detail[:500],
                                             "name": row.name, "requested_by": row.requested_by})


def _quarantine(session: Session, device: places.FortiGate, live: list, gone: list, t: dt.datetime) -> None:
    if not live and not gone:
        return
    listed, errors, wanted = device.banned(), {}, {b.ip for _p, b in live}
    for _p, b in gone:
        if b.ip in listed and b.ip not in wanted:       # blocked again since: stays
            try:
                device.unban(b.ip)
            except PlaceError as exc:
                errors[b.ip] = str(exc)
    for p, b in live:
        has, end = listed.get(b.ip), b.expires_at.timestamp() if b.expires_at else float("inf")
        held = (has["expires"] or float("inf")) if has else 0
        # A ban replaces the expiry of the one before: never shorten somebody else's,
        # unless a person just set this end.
        if held >= end - places.SKEW and not (p.status == "changed" and held > end + places.SKEW):
            continue
        try:
            if held > end:
                device.unban(b.ip)
            device.ban(b.ip, (b.expires_at - t).total_seconds() if b.expires_at else None)
        except PlaceError as exc:
            errors[b.ip] = str(exc)
    after = device.banned()
    for p, b in gone:
        if b.ip in wanted or b.ip not in after:
            _set(session, p, b, "removed", "read back: no longer in quarantine" if b.ip not in wanted
                 else "a newer block of the same address took over")
        else:
            p.detail = "not lifted yet: " + errors.get(b.ip, "still in quarantine")
    for p, b in live:
        if b.ip in after and b.ip in errors and p.status == "changed":
            p.detail = f"still blocked with its earlier end: {errors[b.ip]}"[:1000]
        elif b.ip in after:
            _set(session, p, b, "applied", "read back: in quarantine; the FortiGate lifts it at the expiry"
                 if b.expires_at else "read back: in quarantine, with no end")
        else:
            _set(session, p, b, "failed", errors.get(b.ip) or "the FortiGate accepted it but does not list it")


def _destinations(session: Session, device: places.FortiGate, live: list, gone: list) -> None:
    for version in (4, 6):
        mine, over = ([(p, b) for p, b in rows if ipaddress.ip_address(b.ip).version == version]
                      for rows in (live, gone))
        if not mine and not over:
            continue
        try:
            device.set_destinations(version, sorted({b.ip for _p, b in mine}))
            for p, b in over:
                _set(session, p, b, "removed", f"read back: no longer in {places.GROUP}")
            policy = device.deny_policy(version) if mine else {}
        except PlaceError as exc:
            _failed(session, mine, over, str(exc))
            continue
        for p, b in mine:
            if policy["id"] is None:
                _set(session, p, b, "failed", f"it is in {places.GROUP}, but no enabled deny policy uses that "
                                              "group as its destination, so nothing is blocked")
            else:
                _set(session, p, b, "applied", f"read back: in {places.GROUP}, {_policy_note(policy)}")


def _aliases(session: Session, device: places.OPNsense, live: list, gone: list) -> None:
    for direction, (alias, _word) in places.ALIASES.items():
        mine, over = ([(p, b) for p, b in rows if b.direction == direction] for rows in (live, gone))
        if not mine and not over:
            continue
        wanted = {b.ip for _p, b in mine}
        try:
            held = device.sync(direction, wanted, {b.ip for _p, b in over})
            rules = {v: device.rule(direction, v) for v in {ipaddress.ip_address(ip).version for ip in wanted}}
        except PlaceError as exc:
            _failed(session, mine, over, str(exc))
            continue
        for p, b in over:
            if b.ip in wanted or b.ip not in held:
                _set(session, p, b, "removed", f"read back: no longer in {alias}" if b.ip not in wanted
                     else "a newer block of the same address took over")
            else:
                p.detail = f"not lifted yet: still in {alias}, maybe as part of a network"
        for p, b in mine:
            rule = rules[ipaddress.ip_address(b.ip).version]
            if b.ip not in held:
                _set(session, p, b, "failed", f"OPNsense accepted it but {alias} does not show it")
            elif rule is None:
                _set(session, p, b, "failed", f"it is in {alias}, but no block rule with 'quick' uses that alias as "
                                              f"its {direction}, so nothing is blocked")
            else:
                _set(session, p, b, "applied", f"read back: in {alias}, used by: {rule}")


def _zone_rule(session: Session, device: places.Cloudflare, live: list, gone: list) -> None:
    rule_id, left_out = device.sync([(b.ip, b.expires_at) for _p, b in live])
    for p, b in gone:
        _set(session, p, b, "removed", "read back: no longer in the rule")
    sites = [b.ip for _p, b in live if places.is_site(b.ip)]
    ranges, unseen = device.ranges() if sites else [], ""
    for p, b in live:
        why, note = "", ""
        p.rule_id = None if b.ip in left_out else rule_id
        if b.ip in left_out:
            why = f"the rule of this zone is full ({places.MAX_EXPR} characters): unblock something first"
        elif b.ip in sites:
            try:
                # Once public DNS failed, the rest of the list does not wait for it too.
                why = "" if unseen else places.bypassed(b.ip, ranges)
            except PlaceError as exc:
                unseen = str(exc)
            why, note = (f"it is in the rule, but {why}" if why else ""), \
                f"; not checked whether it goes through Cloudflare: {unseen}" if unseen else ""
        _set(session, p, b, "failed" if why else "applied", why or (
            "read back: in the rule, " + ("which stops matching it at the expiry" if b.expires_at else "with no end")
            + note))


def _policies(session: Session, device: places.CloudflareNetwork, live: list, gone: list,
              entries: list[IpBlock]) -> None:
    """One policy per direction and name. With every entry of it inactive, the policy
    stays, switched off."""
    groups: dict[tuple[str, str], tuple[bool, list[str]]] = {}
    for b in sorted(entries, key=lambda b: not b.enabled):
        on, ips = groups.setdefault((b.direction, policy_name(b)), (b.enabled, []))
        if b.enabled == on:
            ips.append(b.ip)
    ids, left_out = device.sync_policies(groups)
    for p, b in gone:
        _set(session, p, b, "removed", "read back: no longer in the policy" if b.enabled or b.status != "active"
             else "read back: inactive")
    for p, b in live:
        key = b.direction, policy_name(b)
        full = (*key, b.ip) in left_out
        p.rule_id = None if full else ids[key]
        _set(session, p, b, "failed" if full else "applied",
             f"this policy is full ({places.MAX_EXPR} characters): use another name" if full else
             f"read back: in the policy '{key[1]}'" + ("; VEYRS removes it at the expiry" if b.expires_at else ", with no end"))


def _failed(session: Session, live: list, gone: list, why: str) -> None:
    for p, _b in gone:
        p.detail = f"not lifted yet: {why}"[:1000]
    for p, b in live:
        if p.status == "applied":       # it was in force at the last read: say what is known
            p.detail = f"could not be checked again: {why}"[:1000]
        elif p.status == "changed":     # stays due: the device has the earlier end
            p.detail = f"the new end is not there yet: {why}"[:1000]
        else:
            _set(session, p, b, "failed", why)


def run_point(session: Session, point: IpBlockPoint, recheck: dt.timedelta = RECHECK) -> bool:
    """One device. False when there was nothing to do yet."""
    t, live, gone = now(), [], []
    for p, b in open_pushes(session, point):
        if b.live(t):
            live.append((p, b))
        elif b.status != "released" and b.enabled and b.direction == "source" and p.status != "changed" \
                and point.kind in ("fortigate", "cloudflare"):      # the others have no expiry
            _set(session, p, b, "removed", "expired: it ends there by itself")
        else:
            gone.append((p, b))
    if not gone and point.checked_at and t - point.checked_at < recheck and \
            all(p.status not in ("queued", "changed") for p, _b in live):
        return False
    try:
        device = client(point)
        if point.read_only:
            _failed(session, live, gone, places.READ_ONLY)
        elif point.kind == "cf_network":
            _policies(session, device, live, gone, _entries(session, point))
        elif point.kind == "cloudflare":
            _zone_rule(session, device, live, gone)
        elif point.kind == "opnsense":
            _aliases(session, device, live, gone)
        else:
            _quarantine(session, device, *([x for x in rows if x[1].direction == "source"]
                                           for rows in (live, gone)), t)
            _destinations(session, device, *([x for x in rows if x[1].direction == "destination"]
                                             for rows in (live, gone)))
        look(point, device)
        point.last_error = None
    except (PlaceError, secrets.SecretError) as exc:
        _failed(session, live, gone, str(exc))
        point.last_error = str(exc)
    point.checked_at = now()
    return True


def run_org(session: Session, org_id: uuid.UUID, recheck: dt.timedelta = RECHECK) -> tuple[int, int]:
    """Every enforcement point of one organization: ``(read, failed)``. One that
    fails never holds back another."""
    read = failed = 0
    for row in session.scalars(select(IpBlock).where(
            IpBlock.organization_id == org_id, IpBlock.status == "active", IpBlock.expires_at <= now())):
        row.status = "expired"
    session.commit()
    for point_id in list(session.scalars(select(IpBlockPoint.id).where(IpBlockPoint.organization_id == org_id))):
        try:
            # The job and "Update" take turns on a device. key_share: a new block may
            # still reference the point meanwhile.
            point = session.get(IpBlockPoint, point_id, with_for_update={"key_share": True})
            if point is not None and run_point(session, point, recheck):
                read += 1
                failed += bool(point.last_error)
            session.commit()
        except Exception:  # noqa: BLE001 - the other devices still run
            session.rollback()
            failed += 1
            log.exception("ip blocking failed on point %s", point_id)
    return read, failed


def run_all() -> str:
    """The job: every active organization."""
    read = failed = 0
    with SessionLocal() as session:
        orgs = list(session.scalars(select(Organization.id).where(Organization.is_active.is_(True))))
    for org_id in orgs:
        with SessionLocal() as session:
            set_tenant(session, org_id)
            r, f = run_org(session, org_id)
            read, failed = read + r, failed + f
    return f"{read} enforcement points read, {failed} failed"
