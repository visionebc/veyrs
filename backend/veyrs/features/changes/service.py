"""Change management: CAB approval, scheduling in windows, verification.

    from veyrs.features.changes import service as changes
    changes.window_for(session, org_id, asset_ids, after)   # next approved change window

**Windows are the shared maintenance windows** (`features.events.maintenance`,
table `maintenance_windows`). That table and its functions exist whether or
not the `events` module is switched on (a module's tables are always created;
`maintenance` is a plain library over them), so this module works with
`events` off: it manages windows through its own `/changes/windows` routes,
over the same rows the events module shows. Hence `depends=()`.

Lifecycle (`TRANSITIONS`): draft -> submitted -> approved -> scheduled ->
implementing -> implemented -> verifying -> verified -> closed, with rejected
(back to draft), failed (backed out, or verification failed) and cancelled.
Every request drives an ITIL change ticket (`services.ticketing`, ticket type
"change") through its own state machine, so ITSM sync, SLA views and the
ticket queue see changes without a second change model.

Approval: the policy of the change type names approvers (roles or users) and
how many approvals are needed; one rejection rejects; the requester cannot
approve their own change; a critical-risk change needs at least two.
Standard changes may be pre-approved. Emergency changes may be scheduled
outside a window with a justification and are flagged for post-implementation
review.

Verification: a rescan per asset through the scanning agents (`services.agents.
queue_job`), evaluated by the `changes.verification` job; or a manual result.
A pass moves the linked findings to `verified` along the legal lifecycle.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...db import set_tenant
from ...models import Asset, Finding, Ticket
from .models import CHANGE_TYPES, ChangeApproval, ChangeEvent, ChangePolicy, ChangeRequest

log = logging.getLogger("veyrs.changes")
UTC = dt.timezone.utc

TRANSITIONS: dict[str, set[str]] = {
    "draft": {"submitted", "cancelled"},
    "submitted": {"approved", "rejected", "cancelled"},
    "rejected": {"draft", "cancelled"},
    "approved": {"scheduled", "cancelled"},
    "scheduled": {"implementing", "approved", "cancelled"},
    "implementing": {"implemented", "failed"},
    "implemented": {"verifying", "failed", "closed"},
    "verifying": {"verified", "failed", "implemented"},
    "verified": {"closed"},
    "failed": {"closed", "draft"},
    "closed": set(),
    "cancelled": set(),
}
#: change state -> the change ticket state it implies (TICKET_TRANSITIONS["change"])
TICKET_STATE = {"submitted": "awaiting_approval", "approved": "approved", "rejected": "rejected",
                "draft": "open", "scheduled": "scheduled", "implemented": "implemented",
                "verifying": "verifying", "verified": "resolved", "closed": "closed", "cancelled": "cancelled"}
DEFAULT_POLICIES = {
    "standard": {"approvers": [], "min_approvals": 0, "auto_approve": True, "require_window": True,
                 "require_approved_scripts": True},
    "normal": {"approvers": [{"kind": "role", "value": "security-manager"}], "min_approvals": 1,
               "auto_approve": False, "require_window": True, "require_approved_scripts": True},
    "emergency": {"approvers": [{"kind": "role", "value": "security-manager"}], "min_approvals": 1,
                  "auto_approve": False, "require_window": False, "require_approved_scripts": False},
}
MAX_DURATION = dt.timedelta(days=7)
CRIT_POINTS = {"critical": 30, "high": 20, "medium": 10, "low": 5}


class ChangeError(ValueError):
    pass


# --------------------------------------------------------------------------
# policies
# --------------------------------------------------------------------------
def policy_for(session: Session, org_id: uuid.UUID, change_type: str) -> dict:
    set_tenant(session, org_id)
    row = session.execute(select(ChangePolicy).where(
        ChangePolicy.organization_id == org_id, ChangePolicy.change_type == change_type)).scalars().first()
    base = dict(DEFAULT_POLICIES[change_type])
    if row is not None:
        base.update({"approvers": list(row.approvers or []), "min_approvals": row.min_approvals,
                     "auto_approve": row.auto_approve, "require_window": row.require_window,
                     "require_approved_scripts": row.require_approved_scripts, "id": str(row.id)})
    base["change_type"] = change_type
    return base


# --------------------------------------------------------------------------
# windows (the shared maintenance windows)
# --------------------------------------------------------------------------
def _maintenance():
    from ..events import maintenance

    return maintenance


def _windows(session: Session, org_id: uuid.UUID):
    return _maintenance().windows(session, org_id, enabled_only=True)


def occurrences(w, frm: dt.datetime, to: dt.datetime) -> list[tuple[dt.datetime, dt.datetime]]:  # noqa: ANN001
    """Every occurrence of a window that overlaps [frm, to)."""
    def aware(t):  # noqa: ANN001, ANN202
        return None if t is None else (t if t.tzinfo else t.replace(tzinfo=UTC))

    lo, hi = aware(w.starts_at), aware(w.ends_at)
    if w.kind == "one_off":
        return [(lo, hi)] if lo and hi and lo < to and hi > frm else []
    try:
        tz = ZoneInfo(w.timezone or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        tz = UTC
    hh, mm = (int(x) for x in (w.start_time or "00:00").split(":"))
    duration = dt.timedelta(minutes=int(w.duration_minutes or 0))
    days = {int(d) for d in (w.weekdays or [])}
    out = []
    day = (frm - dt.timedelta(days=8)).astimezone(tz).date()
    last = to.astimezone(tz).date()
    while day <= last:
        if day.weekday() in days:
            start = dt.datetime(day.year, day.month, day.day, hh, mm, tzinfo=tz).astimezone(UTC)
            end = start + duration
            if hi is not None:
                end = min(end, hi)
            if lo is not None:
                start = max(start, lo)
            if start < end and start < to and end > frm:
                out.append((start, end))
        day += dt.timedelta(days=1)
    return out


def _asset_rows(session: Session, org_id: uuid.UUID, asset_ids: list) -> list[Asset]:
    ids = [uuid.UUID(str(a)) for a in asset_ids or []]
    if not ids:
        return []
    rows = list(session.execute(select(Asset).where(Asset.organization_id == org_id, Asset.id.in_(ids))).scalars())
    if len(rows) != len(set(ids)):
        raise ChangeError("an asset of this change does not exist")
    return rows


def _covers(w, assets: list[Asset]) -> bool:  # noqa: ANN001
    m = _maintenance()
    if not assets:
        return m.matches_scope(w)
    return all(m.matches_scope(w, asset_id=a.id, host=a.hostname, ips=list(a.ip_addresses or []))
               for a in assets)


def window_for(session: Session, organization_id: uuid.UUID, asset_ids: list, after: dt.datetime
               ) -> dict | None:
    """The next approved change window covering ALL these assets, starting at or after `after`
    (or already open at `after`). None if there is none in the next 60 days."""
    after = after if after.tzinfo else after.replace(tzinfo=UTC)
    set_tenant(session, organization_id)
    try:
        assets = _asset_rows(session, organization_id, asset_ids)
    except ChangeError:
        return None
    best = None
    horizon = after + dt.timedelta(days=60)
    for w in _windows(session, organization_id):
        if not _covers(w, assets):
            continue
        for start, end in occurrences(w, after, horizon):
            if end <= after:
                continue
            if best is None or start < best[0]:
                best = (start, end, w)
            break
    if best is None:
        return None
    start, end, w = best
    return {"window_id": str(w.id), "name": w.name, "kind": w.kind, "starts_at": start.isoformat(),
            "ends_at": end.isoformat(), "open_now": start <= after < end, "source": "maintenance_window"}


def fitting_window(session: Session, org_id: uuid.UUID, assets: list[Asset], start: dt.datetime,
                   end: dt.datetime):  # noqa: ANN201
    for w in _windows(session, org_id):
        if not _covers(w, assets):
            continue
        for ws, we in occurrences(w, start, end):
            if ws <= start and end <= we:
                return w, ws, we
    return None


# --------------------------------------------------------------------------
# risk and impact
# --------------------------------------------------------------------------
def _owner(module_key: str, dotted: str, attr: str):  # noqa: ANN202
    """A public function of another module, or None while it is off or absent."""
    import importlib

    from ... import modules

    try:
        if not modules.is_enabled(module_key):
            return None
        return getattr(importlib.import_module(dotted), attr)
    except (KeyError, ImportError, AttributeError):
        return None


def assess(session: Session, change: ChangeRequest) -> None:
    assets = _asset_rows(session, change.organization_id, change.asset_ids)
    factors: list[dict] = []

    def add(name: str, points: int, detail: str) -> None:
        if points:
            factors.append({"factor": name, "points": points, "detail": detail})

    crit = max((CRIT_POINTS.get(a.criticality, 10) for a in assets), default=0)
    add("asset_criticality", crit, f"most critical asset: {max((a.criticality for a in assets), default='-')}")
    prod = [a for a in assets if a.environment == "production"]
    add("production", 15 if prod else 0, f"{len(prod)} production asset(s)")
    exposed = [a for a in assets if a.exposure == "internet"]
    add("internet_facing", 10 if exposed else 0, f"{len(exposed)} internet-facing asset(s)")
    add("blast_radius", 15 if len(assets) > 10 else 8 if len(assets) > 3 else 0, f"{len(assets)} asset(s)")
    add("emergency", 10 if change.change_type == "emergency" else 0, "emergency change")
    add("no_backout_plan", 0 if (change.backout_plan or "").strip() else 15, "no backout plan")
    add("no_verification", 0 if (change.verification_plan or {}).get("method") else 5, "no verification plan")
    services: list = []
    services_for = _owner("bizservices", "veyrs.features.bizservices.service", "services_for_assets")
    if services_for is not None and assets:
        try:
            per = services_for(session, change.organization_id, [a.id for a in assets]) or {}
            services = sorted({(s.get("name"), s.get("criticality")) for v in per.values() for s in v or []},
                              key=lambda x: str(x))
        except Exception:  # noqa: BLE001 - another module failing is not this change's problem
            log.warning("services_for_assets failed", exc_info=True)
    critical_services = [s for s in services if s[1] in ("critical", "high")]
    add("business_services", 15 if critical_services else 0,
        f"{len(critical_services)} critical/high business service(s)")
    downtime = _script_downtime(session, change)
    add("downtime", 10 if downtime == "maintenance_window" else 0, f"scripts imply {downtime or 'no'} downtime")
    score = min(100, sum(f["points"] for f in factors))
    level = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    change.risk_score, change.risk_factors = score, factors
    change.risk_level = change.risk_override or level
    findings = _finding_rows(session, change)
    change.impact = {
        "assets": len(assets), "production_assets": len(prod), "internet_facing": len(exposed),
        "services": [{"name": n, "criticality": c} for n, c in services],
        "findings": len(findings), "kev_findings": sum(1 for f in findings if f.kev),
        "max_finding_risk": max((f.risk_score or 0 for f in findings), default=None),
        "summary": (change.impact or {}).get("summary"),
        "users_affected": (change.impact or {}).get("users_affected"),
    }


def _script_downtime(session: Session, change: ChangeRequest) -> str | None:
    if not change.script_ids:
        return None
    try:
        from ..remediation_plus.models import RemediationScript
    except ImportError:
        return None
    rows = session.execute(select(RemediationScript.downtime).where(
        RemediationScript.organization_id == change.organization_id,
        RemediationScript.id.in_([uuid.UUID(str(i)) for i in change.script_ids]))).scalars().all()
    order = ["none", "brief", "maintenance_window"]
    return max((r for r in rows if r in order), key=order.index, default=None)


def _finding_rows(session: Session, change: ChangeRequest) -> list[Finding]:
    ids = [uuid.UUID(str(i)) for i in change.finding_ids or []]
    if not ids:
        return []
    return list(session.execute(select(Finding).where(Finding.organization_id == change.organization_id,
                                                      Finding.id.in_(ids))).scalars())


# --------------------------------------------------------------------------
# lifecycle
# --------------------------------------------------------------------------
def next_reference(session: Session, org_id: uuid.UUID) -> str:
    n = session.execute(select(func.count(ChangeRequest.id)).where(
        ChangeRequest.organization_id == org_id)).scalar_one()
    while True:
        n += 1
        ref = f"CHG-{n:05d}"
        if session.execute(select(ChangeRequest.id).where(ChangeRequest.organization_id == org_id,
                                                          ChangeRequest.reference == ref)).first() is None:
            return ref


def event(session: Session, change: ChangeRequest, name: str, actor: str, *, before: str | None = None,
          details: dict | None = None) -> None:
    session.add(ChangeEvent(organization_id=change.organization_id, change_id=change.id, event=name,
                            from_state=before, to_state=change.state, actor_label=actor[:200],
                            details=details or {}))


def _sync_ticket(session: Session, change: ChangeRequest, actor: str, actor_id=None) -> None:  # noqa: ANN001
    from ...models import can_transition_ticket
    from ...services import ticketing

    target = TICKET_STATE.get(change.state)
    if change.ticket_id is None or target is None:
        return
    ticket = session.get(Ticket, change.ticket_id)
    if ticket is None or ticket.state == target:
        return
    route = {"approved": ["awaiting_approval", "approved"], "scheduled": ["approved", "scheduled"],
             "implemented": ["scheduled", "implemented"], "verifying": ["implemented", "verifying"],
             "resolved": ["verifying", "resolved"], "closed": ["resolved", "closed"]}.get(target, [target])
    for state in route:
        if ticket.state == state or not can_transition_ticket(ticket.ticket_type, ticket.state, state):
            continue
        try:
            ticketing.transition_ticket(session, ticket, state, actor_id=actor_id, actor_label=actor,
                                        note=f"change {change.reference}: {change.state}")
        except ticketing.TicketError as exc:
            log.info("change %s: ticket not moved: %s", change.reference, exc)


def move(session: Session, change: ChangeRequest, target: str, actor: str, *, actor_id=None,  # noqa: ANN001
         details: dict | None = None) -> None:
    if target not in TRANSITIONS.get(change.state, set()):
        raise ChangeError(f"a {change.state} change cannot move to {target}")
    before = change.state
    change.state = target
    now = dt.datetime.now(UTC)
    if target == "implemented":
        change.implemented_at = change.implemented_at or now
    if target == "verified":
        change.verified_at = now
    if target in ("closed", "cancelled"):
        change.closed_at = now
    if target == "draft":
        for a in session.execute(select(ChangeApproval).where(ChangeApproval.change_id == change.id,
                                                              ChangeApproval.decision == "pending")).scalars():
            a.decision = "superseded"
    event(session, change, "state", actor, before=before, details=details)
    _sync_ticket(session, change, actor, actor_id)
    session.flush()


def create(session: Session, org_id: uuid.UUID, *, actor_id, actor_label: str, values: dict) -> ChangeRequest:  # noqa: ANN001
    set_tenant(session, org_id)
    if values.get("change_type", "normal") not in CHANGE_TYPES:
        raise ChangeError("change_type must be standard, normal or emergency")
    _asset_rows(session, org_id, values.get("asset_ids") or [])
    change = ChangeRequest(organization_id=org_id, reference=next_reference(session, org_id), state="draft",
                           requested_by_id=actor_id, requested_by_label=actor_label, **values)
    _link_findings_assets(session, change)
    session.add(change)
    session.flush()
    assess(session, change)
    event(session, change, "created", actor_label)
    session.flush()
    return change


def _link_findings_assets(session: Session, change: ChangeRequest) -> None:
    """Findings bring their asset into scope; scripts bring their finding and asset."""
    assets = {str(a) for a in change.asset_ids or []}
    finding_ids = {str(f) for f in change.finding_ids or []}
    if change.script_ids:
        try:
            from ..remediation_plus.models import RemediationScript

            for s in session.execute(select(RemediationScript).where(
                    RemediationScript.organization_id == change.organization_id,
                    RemediationScript.id.in_([uuid.UUID(str(i)) for i in change.script_ids]))).scalars():
                if s.finding_id:
                    finding_ids.add(str(s.finding_id))
                if s.asset_id:
                    assets.add(str(s.asset_id))
        except ImportError:
            pass
    for f in session.execute(select(Finding).where(
            Finding.organization_id == change.organization_id,
            Finding.id.in_([uuid.UUID(i) for i in finding_ids]))).scalars() if finding_ids else []:
        assets.add(str(f.asset_id))
    change.asset_ids, change.finding_ids = sorted(assets), sorted(finding_ids)


def update(session: Session, change: ChangeRequest, values: dict, actor: str) -> None:
    if change.state not in ("draft", "rejected"):
        editable = {"description", "implementation_plan", "backout_plan", "review_notes", "impact"}
        bad = set(values) - editable
        if bad:
            raise ChangeError(f"only a draft change can change {', '.join(sorted(bad))}")
    for k, v in values.items():
        setattr(change, k, v)
    _link_findings_assets(session, change)
    _asset_rows(session, change.organization_id, change.asset_ids)
    assess(session, change)
    event(session, change, "updated", actor, details={"fields": sorted(values)})
    session.flush()


def submit(session: Session, change: ChangeRequest, *, actor_id, actor_label: str) -> None:  # noqa: ANN001
    from ...services import ticketing

    if change.state not in ("draft", "rejected"):
        raise ChangeError(f"a {change.state} change cannot be submitted")
    if change.state == "rejected":
        move(session, change, "draft", actor_label, actor_id=actor_id)
    if not (change.implementation_plan or "").strip():
        raise ChangeError("an implementation plan is required")
    if change.change_type != "standard" and not (change.backout_plan or "").strip():
        raise ChangeError("a backout plan is required for normal and emergency changes")
    if change.change_type == "emergency" and not (change.emergency_justification or "").strip():
        raise ChangeError("an emergency change needs a justification")
    assess(session, change)
    policy = policy_for(session, change.organization_id, change.change_type)
    if change.ticket_id is None:
        ticket = ticketing.create_ticket(
            session, change.organization_id, ticket_type="change", title=f"{change.reference}: {change.title}"[:500],
            description=change.description, requested_by_id=actor_id,
            priority={"critical": "critical", "high": "high", "medium": "medium"}.get(change.risk_level, "low"),
            attributes={"change_id": str(change.id), "change_type": change.change_type}, actor_label=actor_label)
        change.ticket_id = ticket.id
    move(session, change, "submitted", actor_label, actor_id=actor_id,
         details={"policy": {k: policy[k] for k in ("approvers", "min_approvals", "auto_approve")}})
    # A (re)submission starts a fresh round: earlier decisions no longer count.
    for a in session.execute(select(ChangeApproval).where(ChangeApproval.change_id == change.id,
                                                          ChangeApproval.decision != "superseded")).scalars():
        a.decision = "superseded"
    session.flush()
    if policy["auto_approve"] and change.change_type == "standard":
        event(session, change, "pre_approved", "policy", details={"reason": "standard change"})
        move(session, change, "approved", "policy:standard")
        return
    approvers = list(policy["approvers"]) or [{"kind": "role", "value": "security-manager"}]
    for entry in approvers:
        session.add(ChangeApproval(organization_id=change.organization_id, change_id=change.id,
                                   approver_kind=entry["kind"], approver_value=str(entry["value"]),
                                   decision="pending"))
    session.flush()
    _notify_approvers(session, change, approvers)


def required_approvals(session: Session, change: ChangeRequest) -> int:
    policy = policy_for(session, change.organization_id, change.change_type)
    n = max(1, int(policy["min_approvals"] or 1))
    if change.risk_level == "critical":
        n = max(n, 2)
    return n


def _roles(session: Session, org_id: uuid.UUID, user_id) -> set[str]:  # noqa: ANN001
    from ...models import Role, UserRole

    if user_id is None:
        return set()
    return set(session.execute(select(Role.slug).join(UserRole, UserRole.role_id == Role.id).where(
        UserRole.organization_id == org_id, UserRole.user_id == user_id)).scalars())


def decide(session: Session, change: ChangeRequest, *, actor_id, actor_label: str, decision: str,  # noqa: ANN001
           comment: str | None) -> dict:
    if change.state != "submitted":
        raise ChangeError(f"a {change.state} change is not waiting for approval")
    if decision not in ("approved", "rejected"):
        raise ChangeError("decision must be approved or rejected")
    if actor_id is None:
        raise ChangeError("an approval needs a person")
    if actor_id == change.requested_by_id:
        raise ChangeError("the requester cannot approve their own change")
    rows = list(session.execute(select(ChangeApproval).where(ChangeApproval.change_id == change.id,
                                                             ChangeApproval.decision != "superseded")).scalars())
    if any(r.decided_by_id == actor_id for r in rows):
        raise ChangeError("you have already decided on this change")
    roles = _roles(session, change.organization_id, actor_id)
    mine = next((r for r in rows if r.decision == "pending" and (
        (r.approver_kind == "role" and r.approver_value in roles)
        or (r.approver_kind == "user" and r.approver_value == str(actor_id)))), None)
    if mine is None:
        raise ChangeError("you are not one of the approvers of this change")
    mine.decision, mine.decided_by_id, mine.decided_by_label = decision, actor_id, actor_label
    mine.decided_at, mine.comment = dt.datetime.now(UTC), (comment or "")[:2000] or None
    event(session, change, f"approval_{decision}", actor_label, details={"comment": comment})
    approved = sum(1 for r in rows if r.decision == "approved")
    if decision == "rejected":
        move(session, change, "rejected", actor_label, actor_id=actor_id, details={"by": actor_label})
    elif approved >= required_approvals(session, change):
        move(session, change, "approved", actor_label, actor_id=actor_id, details={"approvals": approved})
    else:
        session.flush()
    return {"approved": approved, "required": required_approvals(session, change), "state": change.state}


def _notify_approvers(session: Session, change: ChangeRequest, approvers: list[dict]) -> None:
    from ...models import User
    from ...services import notifications

    users = []
    for entry in approvers:
        if entry["kind"] == "role":
            from ..soar.steps import users_with_role

            users += users_with_role(session, change.organization_id, entry["value"])
        else:
            u = session.get(User, uuid.UUID(str(entry["value"])))
            if u is not None and u.organization_id == change.organization_id:
                users.append(u)
    users = [u for u in users if u.id != change.requested_by_id]
    if users:
        notifications.queue(session, change.organization_id, "change.approval_requested",
                            {"reference": change.reference, "title": change.title, "risk": change.risk_level or "",
                             "type": change.change_type, "link": f"/changes-requests?change={change.id}"},
                            users=users, channels=("in_app", "email"))


def schedule(session: Session, change: ChangeRequest, *, start: dt.datetime, end: dt.datetime, actor_id,  # noqa: ANN001
             actor_label: str, outside_window_reason: str | None = None) -> None:
    from ... import modules

    if change.state not in ("approved", "scheduled"):
        raise ChangeError("only an approved change can be scheduled")
    start = start if start.tzinfo else start.replace(tzinfo=UTC)
    end = end if end.tzinfo else end.replace(tzinfo=UTC)
    if end <= start or end - start > MAX_DURATION:
        raise ChangeError("the end must be after the start, and a change lasts at most 7 days")
    policy = policy_for(session, change.organization_id, change.change_type)
    if policy["require_approved_scripts"] and change.script_ids and modules.is_enabled("remediation_plus"):
        from ..remediation_plus.service import script_status

        pending = {k: v for k, v in script_status(session, change.organization_id, change.script_ids).items()
                   if v != "approved"}
        if pending:
            raise ChangeError("linked remediation scripts are not approved: " +
                              ", ".join(f"{k[:8]} ({v})" for k, v in pending.items()))
    assets = _asset_rows(session, change.organization_id, change.asset_ids)
    fit = fitting_window(session, change.organization_id, assets, start, end)
    change.outside_window = fit is None
    if fit is None:
        allowed = change.change_type == "emergency" or not policy["require_window"]
        if not allowed:
            nxt = window_for(session, change.organization_id, change.asset_ids, start)
            hint = f"; the next window covering these assets opens {nxt['starts_at']}" if nxt else \
                "; no window covers these assets -- add one under Change windows"
            raise ChangeError("the slot is not inside an approved change window" + hint)
        if change.change_type == "emergency" and not (outside_window_reason or change.emergency_justification):
            raise ChangeError("say why this emergency change runs outside a window")
        change.post_review_required = change.post_review_required or change.change_type == "emergency"
        change.window_id = None
    else:
        change.window_id = fit[0].id
    change.scheduled_start, change.scheduled_end = start, end
    if change.state == "approved":
        move(session, change, "scheduled", actor_label, actor_id=actor_id,
             details={"start": start.isoformat(), "end": end.isoformat(),
                      "window": str(change.window_id) if change.window_id else None,
                      "outside_window": change.outside_window, "reason": outside_window_reason})
    else:
        event(session, change, "rescheduled", actor_label,
              details={"start": start.isoformat(), "end": end.isoformat()})
        session.flush()


def start_implementation(session: Session, change: ChangeRequest, *, actor_id, actor_label: str,  # noqa: ANN001
                         now: dt.datetime | None = None) -> None:
    now = now or dt.datetime.now(UTC)
    if change.state != "scheduled":
        raise ChangeError("only a scheduled change can start")
    if change.scheduled_start and now < change.scheduled_start - dt.timedelta(minutes=15) \
            and change.change_type != "emergency":
        raise ChangeError(f"this change is scheduled for {change.scheduled_start.isoformat()}")
    change.implementer_label = actor_label
    move(session, change, "implementing", actor_label, actor_id=actor_id)


# --------------------------------------------------------------------------
# verification
# --------------------------------------------------------------------------
def request_verification(session: Session, change: ChangeRequest, *, actor_id, actor_label: str) -> dict:  # noqa: ANN001
    from ... import modules

    if change.state != "implemented":
        raise ChangeError("verification starts after the change is implemented")
    method = (change.verification_plan or {}).get("method") or "rescan"
    jobs: list[dict] = []
    if method == "rescan":
        assets = _asset_rows(session, change.organization_id, change.asset_ids)
        tool = (change.verification_plan or {}).get("tool") or "nuclei"
        for a in assets:
            target = a.fqdn or a.hostname or (a.ip_addresses or [None])[0]
            entry: dict[str, Any] = {"asset_id": str(a.id), "job_id": None, "target": target}
            if not modules.is_enabled("agents"):
                entry["reason"] = "the scanning agents module is off; verify manually or by the next import"
            elif not target:
                entry["reason"] = "the asset has no host name or address to scan"
            else:
                from ...services import agents

                try:
                    job = agents.queue_job(session, change.organization_id, tool=tool, target=target,
                                           reason=f"verification of change {change.reference}",
                                           requested_by_id=actor_id)
                    entry["job_id"] = str(job.id)
                except Exception as exc:  # noqa: BLE001 - AgentError, ScanningDisabled, ToolRefused...
                    entry["reason"] = str(exc)[:300]
            jobs.append(entry)
    change.verification_jobs = jobs
    change.verification_result = {"method": method, "status": "pending",
                                  "requested_at": dt.datetime.now(UTC).isoformat()}
    move(session, change, "verifying", actor_label, actor_id=actor_id, details={"method": method, "jobs": jobs})
    return {"method": method, "jobs": jobs}


def _advance_findings(session: Session, change: ChangeRequest, actor: str, evidence: dict) -> dict:
    from ...services import correlation

    out = {"verified": [], "not_advanced": []}
    for f in _finding_rows(session, change):
        if f.state in ("verified", "closed"):
            out["verified"].append(str(f.id))
            continue
        details = {"origin": "change", "change_id": str(change.id), "change_reference": change.reference,
                   **evidence}
        try:
            if correlation.can_observe_fix(f.state):
                correlation.observe_fix(session, f, "change_verified", details=details)
            correlation.advance(session, f, "verified", actor_label=actor,
                                note=f"verified by change {change.reference}", details=details)
            out["verified"].append(str(f.id))
        except correlation.TransitionError as exc:
            out["not_advanced"].append({"finding_id": str(f.id), "state": f.state, "reason": str(exc)})
    return out


def record_verification(session: Session, change: ChangeRequest, *, passed: bool, actor_id, actor_label: str,  # noqa: ANN001
                        evidence: dict | None = None) -> dict:
    if change.state != "verifying":
        raise ChangeError("this change is not being verified")
    if actor_id is not None and actor_label == change.implementer_label and passed:
        # Verification is a separate person's statement (spec: remediation != verification).
        raise ChangeError("the implementer cannot record a passing verification of their own change")
    result = {"method": (change.verification_result or {}).get("method") or "manual",
              "status": "passed" if passed else "failed", "by": actor_label,
              "at": dt.datetime.now(UTC).isoformat(), "evidence": evidence or {}}
    if passed:
        result["findings"] = _advance_findings(session, change, actor_label, {"evidence": evidence or {}})
        change.verification_result = result
        move(session, change, "verified", actor_label, actor_id=actor_id, details={"result": "passed"})
    else:
        change.verification_result = result
        move(session, change, "failed", actor_label, actor_id=actor_id, details={"result": "failed"})
    return result


def evaluate_verifications(session: Session, organization_id: uuid.UUID) -> dict:
    """Job body: decide changes whose verification rescans have finished."""
    from ...models import AgentJob

    set_tenant(session, organization_id)
    out = {"passed": 0, "failed": 0, "waiting": 0, "inconclusive": 0}
    for change in session.execute(select(ChangeRequest).where(
            ChangeRequest.organization_id == organization_id, ChangeRequest.state == "verifying")).scalars():
        jobs = [j for j in change.verification_jobs or [] if j.get("job_id")]
        if not jobs or (change.verification_result or {}).get("status") != "pending":
            continue
        rows = [session.get(AgentJob, uuid.UUID(j["job_id"])) for j in jobs]
        if any(r is None or r.state in ("queued", "leased", "running") for r in rows):
            out["waiting"] += 1
            continue
        if any(r.state != "succeeded" for r in rows):
            change.verification_result = {**(change.verification_result or {}), "status": "inconclusive",
                                          "detail": "a verification scan did not succeed; verify manually"}
            event(session, change, "verification_inconclusive", "changes.verification")
            out["inconclusive"] += 1
            continue
        findings = _finding_rows(session, change)
        still_open = [f for f in findings if f.state not in ("remediated", "verification", "verified", "closed")]
        finished = max((r.finished_at for r in rows if getattr(r, "finished_at", None)), default=None)
        evidence = {"scan_jobs": [j["job_id"] for j in jobs],
                    "scans_finished_at": finished.isoformat() if finished else None}
        if still_open:
            change.verification_result = {**(change.verification_result or {}), "status": "failed",
                                          "still_open": [str(f.id) for f in still_open], **evidence}
            move(session, change, "failed", "changes.verification", details={"result": "failed"})
            out["failed"] += 1
        else:
            result = _advance_findings(session, change, "changes.verification", evidence)
            change.verification_result = {**(change.verification_result or {}), "status": "passed",
                                          "findings": result, **evidence}
            move(session, change, "verified", "changes.verification", details={"result": "passed"})
            out["passed"] += 1
    session.flush()
    return out


# --------------------------------------------------------------------------
# views
# --------------------------------------------------------------------------
def change_dict(session: Session, c: ChangeRequest, *, full: bool = False) -> dict:
    out = {"id": str(c.id), "reference": c.reference, "title": c.title, "change_type": c.change_type,
           "state": c.state, "risk_level": c.risk_level, "risk_score": c.risk_score,
           "scheduled_start": c.scheduled_start.isoformat() if c.scheduled_start else None,
           "scheduled_end": c.scheduled_end.isoformat() if c.scheduled_end else None,
           "window_id": str(c.window_id) if c.window_id else None, "outside_window": c.outside_window,
           "post_review_required": c.post_review_required, "requested_by": c.requested_by_label,
           "asset_count": len(c.asset_ids or []), "finding_count": len(c.finding_ids or []),
           "ticket_id": str(c.ticket_id) if c.ticket_id else None,
           "created_at": c.created_at.isoformat() if c.created_at else None}
    if full:
        approvals = session.execute(select(ChangeApproval).where(ChangeApproval.change_id == c.id)
                                    .order_by(ChangeApproval.created_at)).scalars()
        events = session.execute(select(ChangeEvent).where(ChangeEvent.change_id == c.id)
                                 .order_by(ChangeEvent.created_at)).scalars()
        ticket = session.get(Ticket, c.ticket_id) if c.ticket_id else None
        out.update({
            "description": c.description, "implementation_plan": c.implementation_plan,
            "backout_plan": c.backout_plan, "verification_plan": c.verification_plan,
            "emergency_justification": c.emergency_justification, "risk_factors": c.risk_factors,
            "risk_override": c.risk_override, "impact": c.impact, "asset_ids": c.asset_ids,
            "finding_ids": c.finding_ids, "ticket_ids": c.ticket_ids, "script_ids": c.script_ids,
            "verification_jobs": c.verification_jobs, "verification_result": c.verification_result,
            "implemented_at": c.implemented_at.isoformat() if c.implemented_at else None,
            "implementer": c.implementer_label, "review_notes": c.review_notes,
            "verified_at": c.verified_at.isoformat() if c.verified_at else None,
            "ticket": {"id": str(ticket.id), "reference": ticket.reference, "state": ticket.state} if ticket else None,
            "required_approvals": required_approvals(session, c) if c.change_type != "standard" else 0,
            "approvals": [{"id": str(a.id), "kind": a.approver_kind, "value": a.approver_value,
                           "decision": a.decision, "by": a.decided_by_label, "comment": a.comment,
                           "at": a.decided_at.isoformat() if a.decided_at else None} for a in approvals],
            "events": [{"event": e.event, "from": e.from_state, "to": e.to_state, "actor": e.actor_label,
                        "details": e.details, "at": e.created_at.isoformat()} for e in events],
        })
    return out
