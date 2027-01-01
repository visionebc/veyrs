"""Ticket lifecycle and ITIL mapping (spec sections 14 and 15).

A remediation ticket is created *from* a finding and keeps a hard link to it, so
the ITIL chain the spec asks for is a set of joins rather than a convention:

    Vulnerability -> Risk -> Incident -> Change -> Remediation -> Verification -> Closure

Deliberate behaviours:

* One open remediation ticket per finding. Creating a second is a no-op that
  returns the existing one -- duplicated tickets are the classic way a
  vulnerability programme loses the plot.
* Resolving a remediation ticket advances its finding to `remediated`; it does
  not close it. Verification is a separate step and a separate human.
* Change tickets require approval before they can be scheduled, and the graph
  in `models/ticketing.TICKET_TRANSITIONS` enforces it.
* (0.79.0) A finding's remediation ticket is a SUB-TICKET of one parent per
  (vulnerability, team). The finding closing -- a scan no longer sees it, the
  installed version left the CVE's range, a person closes it -- closes its
  sub-ticket with that reason; the last sub-ticket closing resolves the parent.
* (0.108.0) Accepting a finding's risk parks its ticket in `risk_accepted`
  instead of cancelling it. It resolves when the asset is upgraded or removed,
  and goes back to `open` when the acceptance ends.
"""
from __future__ import annotations

import datetime as dt
import re
import uuid
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from ..models import (
    Asset, Finding, OPEN_TICKET_STATES, Ticket, TicketComment, TicketCounter, TicketEvent,
    User, Vulnerability, can_transition_ticket,
)
from ..models.ticketing import LIVE_TICKET_STATES, RISK_ACCEPTED
from ..models.tenancy import Organization, settings_block
from . import correlation, notifications

REFERENCE_PREFIX = {
    "incident": "INC",
    "problem": "PRB",
    "change": "CHG",
    "service_request": "REQ",
    "remediation": "REM",
    "exception": "EXC",
}

#: Which finding state a ticket resolution implies. Only remediation tickets
#: move the finding; an incident being closed says nothing about the patch.
RESOLUTION_ADVANCES_FINDING = {"remediation"}

PRIORITY_FROM_RISK = ((90.0, "critical"), (70.0, "high"), (40.0, "medium"), (0.0, "low"))


class TicketError(ValueError):
    """Raised for an illegal ticket operation."""


def priority_for(risk_score: float | None, severity: str | None = None) -> str:
    if risk_score is not None:
        for threshold, label in PRIORITY_FROM_RISK:
            if risk_score >= threshold:
                return label
    return severity or "medium"


def next_reference(session: Session, organization_id: uuid.UUID, ticket_type: str) -> str:
    """Per-tenant sequence, so ticket numbers do not leak other tenants' volume.

    The counter row is created with `INSERT ... ON CONFLICT DO NOTHING` and only
    then locked. `SELECT ... FOR UPDATE` cannot lock a row that does not exist
    yet, so two first tickets of a type used to both insert one and the second
    failed on the unique key (TD-52). Now the second insert waits for the first
    transaction, does nothing, and the lock serialises the increment.
    """
    from sqlalchemy.dialects.postgresql import insert

    session.execute(
        insert(TicketCounter)
        .values(id=uuid.uuid4(), organization_id=organization_id,
                ticket_type=ticket_type, last_value=0)
        .on_conflict_do_nothing(index_elements=["organization_id", "ticket_type"])
    )
    counter = session.execute(
        select(TicketCounter).where(
            TicketCounter.organization_id == organization_id,
            TicketCounter.ticket_type == ticket_type,
        ).with_for_update().execution_options(populate_existing=True)
    ).scalars().one()
    counter.last_value += 1
    session.flush()
    prefix = REFERENCE_PREFIX.get(ticket_type, "TCK")
    return f"VEYRS-{prefix}-{counter.last_value:06d}"


def record_event(
    session: Session,
    ticket: Ticket,
    event: str,
    *,
    actor_id: uuid.UUID | None = None,
    actor_label: str = "system",
    details: dict | None = None,
) -> TicketEvent:
    row = TicketEvent(
        organization_id=ticket.organization_id, ticket_id=ticket.id, event=event,
        actor_id=actor_id, actor_label=actor_label, details=details or {},
    )
    session.add(row)
    return row


def open_ticket_for_finding(session: Session, finding_id: uuid.UUID) -> Ticket | None:
    """The finding's current ticket, parked on an accepted risk included."""
    return session.execute(
        select(Ticket).where(
            Ticket.finding_id == finding_id,
            Ticket.ticket_type == "remediation",
            Ticket.state.in_(tuple(LIVE_TICKET_STATES)),
        )
    ).scalars().first()


def create_ticket(
    session: Session,
    organization_id: uuid.UUID,
    *,
    ticket_type: str = "remediation",
    title: str,
    description: str | None = None,
    finding_id: uuid.UUID | None = None,
    vulnerability_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
    business_service_id: uuid.UUID | None = None,
    assigned_team_id: uuid.UUID | None = None,
    assigned_user_id: uuid.UUID | None = None,
    requested_by_id: uuid.UUID | None = None,
    priority: str | None = None,
    due_at: dt.datetime | None = None,
    parent_id: uuid.UUID | None = None,
    labels: list[str] | None = None,
    attributes: dict | None = None,
    actor_label: str = "system",
) -> Ticket:
    ticket = Ticket(
        organization_id=organization_id,
        reference=next_reference(session, organization_id, ticket_type),
        ticket_type=ticket_type,
        state="open",
        priority=priority or "medium",
        title=title[:500],
        description=description,
        finding_id=finding_id,
        vulnerability_id=vulnerability_id,
        asset_id=asset_id,
        business_service_id=business_service_id,
        assigned_team_id=assigned_team_id,
        assigned_user_id=assigned_user_id,
        requested_by_id=requested_by_id,
        due_at=due_at,
        parent_id=parent_id,
        labels=labels or [],
        attributes=attributes or {},
    )
    session.add(ticket)
    session.flush()
    record_event(session, ticket, "created", actor_label=actor_label,
                 details={"type": ticket_type})
    return ticket


def ticket_for_finding(
    session: Session,
    finding: Finding,
    *,
    ticket_type: str = "remediation",
    actor_label: str = "system",
    assigned_team_id: uuid.UUID | None = None,
    assigned_user_id: uuid.UUID | None = None,
) -> tuple[Ticket, bool]:
    """Create (or return) the remediation ticket for a finding."""
    existing = open_ticket_for_finding(session, finding.id)
    if existing is not None:
        return existing, False

    asset = session.get(Asset, finding.asset_id)
    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    cve = vulnerability.cve_id if vulnerability is not None else None
    where = asset.name if asset is not None else "unknown asset"

    description_parts = [
        finding.detail or (vulnerability.description if vulnerability else "") or "",
    ]
    if finding.recommendation:
        description_parts.append(f"\nRecommended action:\n{finding.recommendation}")
    if finding.risk_explanation:
        summary = (finding.risk_explanation or {}).get("summary")
        if summary:
            description_parts.append(f"\nWhy this matters:\n{summary}")

    ticket = create_ticket(
        session, finding.organization_id,
        ticket_type=ticket_type,
        title=f"Remediate {cve or finding.title} on {where}",
        description="\n".join(p for p in description_parts if p).strip() or None,
        finding_id=finding.id,
        vulnerability_id=finding.vulnerability_id,
        asset_id=finding.asset_id,
        business_service_id=asset.business_service_id if asset is not None else None,
        assigned_team_id=assigned_team_id or finding.assigned_team_id,
        assigned_user_id=assigned_user_id or finding.assigned_user_id,
        priority=priority_for(finding.risk_score, finding.severity),
        due_at=finding.sla_due_at,
        labels=[x for x in [cve, "kev" if finding.kev else None] if x],
        attributes={
            "risk_score": finding.risk_score,
            "risk_level": finding.risk_level,
            "cvss_score": finding.cvss_score,
            "epss_score": finding.epss_score,
        },
        actor_label=actor_label,
    )
    attach_to_group(session, ticket, actor_label=actor_label)
    correlation.record_event(
        session, finding, "ticket_created",
        actor_label=actor_label, details={"ticket": ticket.reference},
    )
    session.flush()
    return ticket, True


# --------------------------------------------------------------------------
# Groups: one parent per (vulnerability, team), one sub-ticket per finding
# --------------------------------------------------------------------------

#: `attributes["group"] = true` marks a parent. A parent has no finding of its
#: own; its state follows its sub-tickets (the last one closing resolves it).
GROUP_ATTR = "group"
_PRIORITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
CLOSING_STATES = ("resolved", "closed", "cancelled")


def is_group(ticket: Ticket) -> bool:
    return bool((ticket.attributes or {}).get(GROUP_ATTR))


def subtickets(session: Session, parent: Ticket) -> list[Ticket]:
    return list(session.execute(
        select(Ticket).where(Ticket.parent_id == parent.id).order_by(Ticket.created_at)
    ).scalars().all())


def _open_group(session: Session, organization_id: uuid.UUID,
                vulnerability_id: uuid.UUID, team_id: uuid.UUID | None) -> Ticket | None:
    stmt = select(Ticket).where(
        Ticket.organization_id == organization_id,
        Ticket.ticket_type == "remediation",
        Ticket.finding_id.is_(None),
        Ticket.parent_id.is_(None),
        Ticket.vulnerability_id == vulnerability_id,
        Ticket.state.in_(tuple(LIVE_TICKET_STATES)),
        Ticket.attributes.contains({GROUP_ATTR: True}),
        Ticket.assigned_team_id == team_id if team_id else Ticket.assigned_team_id.is_(None),
    )
    # A group with open work first; one that is all accepted risk is reopened by
    # `attach_to_group` rather than duplicated.
    return session.execute(stmt.order_by(
        (Ticket.state == RISK_ACCEPTED).asc(), Ticket.created_at)).scalars().first()


def _group_title(parent: Ticket, count: int) -> str:
    label = (parent.attributes or {}).get("label") or parent.title
    return f"Remediate {label} on {count} asset{'s' if count != 1 else ''}"[:500]


def _group_stats(session: Session, parent_ids: list[uuid.UUID]) -> dict[uuid.UUID, tuple]:
    """(total, open, best priority rank, nearest due, any breached) per parent, in one query.

    One aggregate over the `parent_id` index rather than loading sub-tickets:
    a FortiOS CVE across a fleet is one group with thousands of them.
    """
    if not parent_ids:
        return {}
    live = Ticket.state.in_(tuple(OPEN_TICKET_STATES))
    rank = case(_PRIORITY_RANK, value=Ticket.priority, else_=0)
    rows = session.execute(
        select(Ticket.parent_id, func.count(), func.count().filter(live),
               func.max(rank).filter(live), func.min(Ticket.due_at).filter(live),
               func.bool_or(Ticket.sla_breached).filter(live))
        .where(Ticket.parent_id.in_(parent_ids)).group_by(Ticket.parent_id)
    ).all()
    return {r[0]: tuple(r[1:]) for r in rows}


def _apply_stats(parent: Ticket, stats: tuple) -> None:
    total, live, rank, due, breached = stats
    parent.title = _group_title(parent, total)
    attrs = dict(parent.attributes or {})
    attrs["subtickets"] = total
    parent.attributes = attrs
    if live:
        by_rank = {v: k for k, v in _PRIORITY_RANK.items()}
        parent.priority = by_rank.get(rank, parent.priority)
        parent.due_at = due
        parent.sla_breached = bool(breached)


def refresh_groups(session: Session, organization_id: uuid.UUID) -> int:
    """Every open group of a tenant, in one aggregate (run by the SLA sweep)."""
    parents = session.execute(
        select(Ticket).where(
            Ticket.organization_id == organization_id,
            Ticket.state.in_(tuple(OPEN_TICKET_STATES)),
            Ticket.attributes.contains({GROUP_ATTR: True}),
        )
    ).scalars().all()
    stats = _group_stats(session, [p.id for p in parents])
    for parent in parents:
        if parent.id in stats:
            _apply_stats(parent, stats[parent.id])
    session.flush()
    return len(parents)


def _has_open_subtickets(session: Session, parent: Ticket) -> bool:
    return session.execute(
        select(Ticket.id).where(Ticket.parent_id == parent.id,
                                Ticket.state.in_(tuple(OPEN_TICKET_STATES))).limit(1)
    ).first() is not None


def attach_to_group(session: Session, ticket: Ticket, *,
                    actor_label: str = "system") -> Ticket | None:
    """Make a finding's remediation ticket a sub-ticket of its group parent."""
    if (ticket.ticket_type != "remediation" or ticket.finding_id is None
            or ticket.parent_id is not None or ticket.vulnerability_id is None):
        return None
    parent = _open_group(session, ticket.organization_id, ticket.vulnerability_id,
                         ticket.assigned_team_id)
    if parent is None:
        vulnerability = session.get(Vulnerability, ticket.vulnerability_id)
        label = (vulnerability.cve_id or vulnerability.title) if vulnerability else "vulnerability"
        parent = create_ticket(
            session, ticket.organization_id,
            ticket_type="remediation",
            title=f"Remediate {label}",
            description=(vulnerability.description if vulnerability else None),
            vulnerability_id=ticket.vulnerability_id,
            assigned_team_id=ticket.assigned_team_id,
            priority=ticket.priority,
            due_at=ticket.due_at,
            labels=[x for x in (ticket.labels or []) if x],
            attributes={GROUP_ATTR: True, "label": label},
            actor_label=actor_label,
        )
    if parent.state == RISK_ACCEPTED:
        transition_ticket(session, parent, "open", actor_label=actor_label,
                          note=f"new sub-ticket {ticket.reference}")
    ticket.parent_id = parent.id
    # Incremental, no query: adding to a group of thousands stays O(1).
    attrs = dict(parent.attributes or {})
    attrs["subtickets"] = int(attrs.get("subtickets", 0)) + 1
    parent.attributes = attrs
    parent.title = _group_title(parent, attrs["subtickets"])
    if _PRIORITY_RANK.get(ticket.priority, 0) > _PRIORITY_RANK.get(parent.priority, 0):
        parent.priority = ticket.priority
    if ticket.due_at and (parent.due_at is None or ticket.due_at < parent.due_at):
        parent.due_at = ticket.due_at
    parent.sla_breached = parent.sla_breached or ticket.sla_breached
    record_event(session, parent, "subticket_added", actor_label=actor_label,
                 details={"ticket": ticket.reference, "asset_id": str(ticket.asset_id)})
    record_event(session, ticket, "grouped", actor_label=actor_label,
                 details={"parent": parent.reference})
    session.flush()
    return parent


def group_existing(session: Session, organization_id: uuid.UUID, *,
                   actor_label: str = "group-tickets") -> int:
    """Put every open, ungrouped finding ticket under its group parent."""
    rows = session.execute(
        select(Ticket).where(
            Ticket.organization_id == organization_id,
            Ticket.ticket_type == "remediation",
            Ticket.finding_id.is_not(None),
            Ticket.parent_id.is_(None),
            Ticket.state.in_(tuple(OPEN_TICKET_STATES)),
        ).order_by(Ticket.created_at)
    ).scalars().all()
    return sum(1 for t in rows if attach_to_group(session, t, actor_label=actor_label))


def _walk(session: Session, ticket: Ticket, target: str, **kwargs: Any) -> bool:
    """Move to `target` directly or through `in_progress`; False if unreachable."""
    if ticket.state == target:
        return True
    if not can_transition_ticket(ticket.ticket_type, ticket.state, target) and (
            not can_transition_ticket(ticket.ticket_type, ticket.state, "in_progress")
            or not can_transition_ticket(ticket.ticket_type, "in_progress", target)):
        record_event(session, ticket, "not_moved", actor_label=kwargs.get("actor_label", "system"),
                     details={"state": ticket.state, "wanted": target, "note": kwargs.get("note")})
        return False
    if not can_transition_ticket(ticket.ticket_type, ticket.state, target):
        transition_ticket(session, ticket, "in_progress", **kwargs)
    transition_ticket(session, ticket, target, **kwargs)
    return True


def close_for_finding(session: Session, finding: Finding, *, fixed: bool, reason: str,
                      actor_id: uuid.UUID | None = None,
                      actor_label: str = "system") -> list[Ticket]:
    """The finding closed: its open remediation ticket closes with the reason.

    `fixed` (a scan no longer sees it, the version left the CVE's range, it was
    verified, the asset is gone) resolves the ticket; an accepted risk parks it
    in `risk_accepted`; anything else (false positive, duplicate) cancels it.
    """
    accepted = finding.state == "accepted_risk"
    target = RISK_ACCEPTED if accepted else "resolved" if fixed else "cancelled"
    rows = session.execute(
        select(Ticket).where(
            Ticket.finding_id == finding.id,
            Ticket.ticket_type == "remediation",
            Ticket.state.in_(tuple(LIVE_TICKET_STATES)),
        )
    ).scalars().all()
    for ticket in rows:
        record_event(session, ticket, "risk_accepted" if accepted else "closed_by_finding",
                     actor_id=actor_id, actor_label=actor_label,
                     details={"finding_state": finding.state, "reason": reason,
                              **({"controls": finding.accepted_controls or []}
                                 if accepted else {})})
        _walk(session, ticket, target, actor_id=actor_id,
              actor_label=actor_label, note=reason, resolution=reason)
    return list(rows)


def resume_for_finding(session: Session, finding: Finding, *, reason: str,
                       actor_id: uuid.UUID | None = None, actor_label: str = "system") -> None:
    """The acceptance of a finding ended: its parked ticket is work again."""
    for ticket in session.execute(select(Ticket).where(
            Ticket.finding_id == finding.id, Ticket.state == RISK_ACCEPTED)).scalars().all():
        ticket.resolution = None
        ticket.due_at = finding.sla_due_at
        ticket.sla_breached = finding.sla_breached
        transition_ticket(session, ticket, "open", actor_id=actor_id,
                          actor_label=actor_label, note=reason)


def _after_transition(session: Session, ticket: Ticket, current: str, target: str,
                      **kwargs: Any) -> None:
    """Keep a group and its sub-tickets consistent after one of them moved."""
    if ticket.parent_id is not None:
        parent = session.get(Ticket, ticket.parent_id)
        if parent is None:
            return
        session.flush()
        if target not in OPEN_TICKET_STATES and parent.state in LIVE_TICKET_STATES \
                and not _has_open_subtickets(session, parent):
            total, done, accepted = session.execute(
                select(func.count(),
                       func.count().filter(Ticket.state.in_(("resolved", "closed"))),
                       func.count().filter(Ticket.state == RISK_ACCEPTED))
                .where(Ticket.parent_id == parent.id)
            ).one()
            final = RISK_ACCEPTED if accepted else "resolved" if done else "cancelled"
            if final == parent.state:
                return
            summary = (f"Risk accepted on {accepted} of {total} sub-tickets" if accepted else
                       f"All {total} sub-tickets closed "
                       f"({done} resolved, {total - done} cancelled)")
            record_event(session, parent, "subtickets_all_closed",
                         actor_label=kwargs.get("actor_label", "system"),
                         details={"total": total, "resolved": done, "risk_accepted": accepted})
            _walk(session, parent, final, actor_label=kwargs.get("actor_label", "system"),
                  actor_id=kwargs.get("actor_id"), note=summary, resolution=summary)
        elif target in OPEN_TICKET_STATES and current not in OPEN_TICKET_STATES \
                and parent.state in ("resolved", RISK_ACCEPTED):
            record_event(session, parent, "reopened_by_subticket",
                         actor_label=kwargs.get("actor_label", "system"),
                         details={"ticket": ticket.reference})
            transition_ticket(session, parent,
                              "open" if parent.state == RISK_ACCEPTED else "in_progress",
                              actor_label=kwargs.get("actor_label", "system"),
                              actor_id=kwargs.get("actor_id"),
                              note=f"sub-ticket {ticket.reference} reopened")
    elif is_group(ticket) and target in ("resolved", "cancelled"):
        # Resolving / cancelling the parent closes what is still live under it.
        for child in subtickets(session, ticket):
            if child.state in LIVE_TICKET_STATES:
                record_event(session, child, "closed_with_parent",
                             actor_label=kwargs.get("actor_label", "system"),
                             details={"parent": ticket.reference, "to": target})
                _walk(session, child, target, actor_id=kwargs.get("actor_id"),
                      actor_label=kwargs.get("actor_label", "system"),
                      note=f"parent {ticket.reference} {target}",
                      resolution=kwargs.get("resolution"))


def transition_ticket(
    session: Session,
    ticket: Ticket,
    target: str,
    *,
    actor_id: uuid.UUID | None = None,
    actor_label: str = "system",
    note: str | None = None,
    resolution: str | None = None,
    origin: dict | None = None,
) -> Ticket:
    """Move a ticket; a resolved remediation ticket advances its finding.

    `origin` describes where the transition came from when that is not a
    VEYRS user -- `itsm_inbound` passes the connector, remote issue and
    remote status -- and is written onto the FINDING's event, so the finding
    can say "Jira issue SEC-42 went to Done" instead of "system".
    """
    current = ticket.state
    if current == target:
        return ticket
    if not can_transition_ticket(ticket.ticket_type, current, target):
        raise TicketError(
            f"{ticket.ticket_type}: {current} -> {target} is not an allowed transition"
        )

    if is_group(ticket) and target in ("resolved", "cancelled") and current != RISK_ACCEPTED:
        children = subtickets(session, ticket)
        if any(c.state == RISK_ACCEPTED for c in children):
            # Closing the open work must not close the accepted risks with it:
            # the last open child parks the group in `risk_accepted`.
            for child in children:
                if child.state in OPEN_TICKET_STATES:
                    _walk(session, child, target, actor_id=actor_id, actor_label=actor_label,
                          note=f"parent {ticket.reference} {target}", resolution=resolution)
            return ticket

    now = dt.datetime.now(dt.timezone.utc)
    ticket.state = target
    if target == "resolved":
        ticket.resolved_at = ticket.resolved_at or now
        if resolution:
            ticket.resolution = resolution
    if target in ("closed", "cancelled", "rejected"):
        ticket.closed_at = ticket.closed_at or now
    if target == "approved":
        ticket.approver_id = actor_id
        ticket.approved_at = now
        ticket.approval_note = note
    if target == RISK_ACCEPTED:
        # No clock runs on an accepted risk; `resume_for_finding` restores it.
        ticket.due_at, ticket.sla_breached = None, False
        ticket.resolution = resolution or ticket.resolution

    record_event(session, ticket, "state_changed", actor_id=actor_id,
                 actor_label=actor_label,
                 details={"from": current, "to": target, "note": note})

    # Close the loop back onto the finding.
    if target == "resolved" and ticket.ticket_type in RESOLUTION_ADVANCES_FINDING \
            and ticket.finding_id:
        finding = session.get(Finding, ticket.finding_id)
        if finding is not None and finding.state not in ("remediated", "verified", "closed"):
            try:
                correlation.advance(
                    session, finding, "remediated",
                    actor_id=actor_id, actor_label=actor_label,
                    note=f"ticket {ticket.reference} resolved",
                    details={
                        "origin": "ticket", "ticket_id": str(ticket.id),
                        "ticket_reference": ticket.reference,
                        "ticket_type": ticket.ticket_type,
                        "ticket_from": current, "ticket_to": target,
                        "resolution": ticket.resolution,
                        "external": bool(origin),
                        **({"external_source": origin} if origin else {}),
                    },
                )
            except correlation.TransitionError:
                # The finding may sit in a terminal state (accepted risk); the
                # ticket still resolves, but we record that the link did not move.
                record_event(session, ticket, "finding_not_advanced",
                             actor_label=actor_label,
                             details={"finding_state": finding.state})
    _after_transition(session, ticket, current, target, actor_id=actor_id,
                      actor_label=actor_label, resolution=resolution)
    session.flush()
    return ticket


def add_comment(
    session: Session,
    ticket: Ticket,
    body: str,
    *,
    author_id: uuid.UUID | None = None,
    author_label: str = "system",
    is_internal: bool = False,
    parent_id: uuid.UUID | None = None,
) -> TicketComment:
    root_id = None
    if parent_id is not None:
        parent = session.get(TicketComment, parent_id)
        if parent is None or parent.ticket_id != ticket.id or parent.deleted_at is not None:
            raise TicketError("the comment you are replying to is not on this ticket")
        root_id = parent.parent_id or parent.id
    row = TicketComment(
        organization_id=ticket.organization_id, ticket_id=ticket.id, body=body,
        author_id=author_id, author_label=author_label, is_internal=is_internal,
        parent_id=root_id,
    )
    session.add(row)
    session.flush()
    details = {"internal": is_internal, "comment_id": str(row.id)}
    if root_id:
        details["reply_to"] = str(root_id)
    record_event(session, ticket, "commented", actor_id=author_id, actor_label=author_label,
                 details=details)
    notify_mentions(session, ticket, row, actor_id=author_id, actor_label=author_label)
    session.flush()
    return row


# --------------------------------------------------------------------------
# Mentions (0.87.0)
# --------------------------------------------------------------------------

#: The console's editor writes a mention into the body as `@[Name](user:<uuid>)`
#: and renders it back as a chip; the name is a snapshot, the uuid decides.
MENTION_RE = re.compile(r"@\[([^\]\n]{1,200})\]\(user:([0-9a-fA-F-]{36})\)")


def mentioned_ids(body: str | None) -> list[uuid.UUID]:
    out: list[uuid.UUID] = []
    for m in MENTION_RE.finditer(body or ""):
        try:
            uid = uuid.UUID(m.group(2))
        except ValueError:
            continue
        if uid not in out:
            out.append(uid)
    return out


def plain_text(body: str | None) -> str:
    """The body with each mention written as `@Name` (notifications, e-mail)."""
    return MENTION_RE.sub(lambda m: "@" + m.group(1), body or "")


def notify_mentions(session: Session, ticket: Ticket, comment: TicketComment, *,
                    before: str = "", actor_id: uuid.UUID | None = None,
                    actor_label: str = "system") -> list[uuid.UUID]:
    """Tell every person NEWLY mentioned in `comment` (an edit re-notifies no one).

    A mention of someone outside the organization is refused, not dropped: the
    body would show a name that nobody was told about.
    """
    seen = set(mentioned_ids(before))
    new = [u for u in mentioned_ids(comment.body) if u not in seen]
    if not new:
        return []
    users = session.execute(select(User).where(
        User.id.in_(new), User.organization_id == ticket.organization_id,
        User.deleted_at.is_(None),
    )).scalars().all()
    if len(users) != len(new):
        raise TicketError("a mentioned person is not a user of this organization")
    targets = [u for u in users if u.is_active and u.id != actor_id]
    if targets:
        text = plain_text(comment.body)
        notifications.queue(
            session, ticket.organization_id, "ticket.mentioned",
            {"reference": ticket.reference, "title": ticket.title, "author": actor_label,
             "excerpt": text[:500] + ("…" if len(text) > 500 else ""),
             "link": notifications.console_link(f"/tickets/{ticket.id}")},
            users=targets, ticket_id=ticket.id,
        )
    record_event(session, ticket, "mentioned", actor_id=actor_id, actor_label=actor_label,
                 details={"comment_id": str(comment.id),
                          "users": [u.full_name or u.email for u in users]})
    return [u.id for u in users]


# --------------------------------------------------------------------------
# Comment editing (0.79.0)
# --------------------------------------------------------------------------

#: Key under ``organizations.settings``. `edit_others` decides who may edit or
#: delete a comment somebody ELSE wrote; your own you can always edit.
COMMENT_POLICY_KEY = "ticket_comments"
COMMENT_EDIT_MODES = ("own", "admins", "everyone")
DEFAULT_COMMENT_EDIT_MODE = "own"


def comment_policy(session: Session, organization_id: uuid.UUID) -> dict[str, Any]:
    block = settings_block(session.get(Organization, organization_id), COMMENT_POLICY_KEY)
    mode = block.get("edit_others")
    return {
        "edit_others": mode if mode in COMMENT_EDIT_MODES else DEFAULT_COMMENT_EDIT_MODE,
        "changed_at": block.get("changed_at"),
        "changed_by_id": block.get("changed_by_id"),
    }


def set_comment_policy(session: Session, organization_id: uuid.UUID, mode: str, *,
                       actor_id: uuid.UUID | None = None) -> dict[str, Any]:
    if mode not in COMMENT_EDIT_MODES:
        raise TicketError(f"edit_others must be one of {', '.join(COMMENT_EDIT_MODES)}")
    organization = session.get(Organization, organization_id)
    settings = dict(organization.settings or {})
    settings[COMMENT_POLICY_KEY] = {
        "edit_others": mode,
        "changed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "changed_by_id": str(actor_id) if actor_id else None,
    }
    organization.settings = settings   # reassigned: JSONB mutation is not tracked
    session.flush()
    return comment_policy(session, organization_id)


def can_edit_comment(mode: str, comment: TicketComment, user_id: uuid.UUID | None,
                     is_admin: bool) -> bool:
    if comment.deleted_at is not None:
        return False
    if user_id is not None and comment.author_id == user_id:
        return True
    return mode == "everyone" or (mode == "admins" and is_admin)


def edit_comment(session: Session, ticket: Ticket, comment: TicketComment, body: str, *,
                 actor_id: uuid.UUID | None = None, actor_label: str = "system") -> TicketComment:
    before = comment.body
    comment.body = body
    comment.updated_at = dt.datetime.now(dt.timezone.utc)
    comment.edited_by_label = actor_label
    record_event(session, ticket, "comment_edited", actor_id=actor_id, actor_label=actor_label,
                 details={"comment_id": str(comment.id), "author": comment.author_label,
                          "before": before, "after": body})
    notify_mentions(session, ticket, comment, before=before, actor_id=actor_id,
                    actor_label=actor_label)
    session.flush()
    return comment


def delete_comment(session: Session, ticket: Ticket, comment: TicketComment, *,
                   actor_id: uuid.UUID | None = None, actor_label: str = "system") -> TicketComment:
    comment.deleted_at = dt.datetime.now(dt.timezone.utc)
    comment.deleted_by_label = actor_label
    record_event(session, ticket, "comment_deleted", actor_id=actor_id, actor_label=actor_label,
                 details={"comment_id": str(comment.id), "author": comment.author_label,
                          "body": comment.body})
    session.flush()
    return comment


def sync_due_dates(session: Session, organization_id: uuid.UUID) -> int:
    """Mirror the finding's authoritative SLA clock onto its open tickets."""
    rows = session.execute(
        select(Ticket, Finding)
        .join(Finding, Finding.id == Ticket.finding_id)
        .where(
            Ticket.organization_id == organization_id,
            Ticket.state.in_(tuple(OPEN_TICKET_STATES)),
        )
    ).all()
    changed = 0
    parents: set[uuid.UUID] = set()
    for ticket, finding in rows:
        if ticket.due_at != finding.sla_due_at or ticket.sla_breached != finding.sla_breached:
            ticket.due_at = finding.sla_due_at
            ticket.sla_breached = finding.sla_breached
            changed += 1
            if ticket.parent_id:
                parents.add(ticket.parent_id)
    session.flush()
    # Always: closures do not recompute a group's priority/deadline (that would
    # be quadratic on a group of thousands), this sweep does, in one aggregate.
    refresh_groups(session, organization_id)
    return changed


def metrics(session: Session, organization_id: uuid.UUID) -> dict[str, Any]:
    """MTTR and queue shape for the dashboard (spec section 27)."""
    rows = session.execute(
        select(Ticket).where(Ticket.organization_id == organization_id)
    ).scalars().all()
    # A group parent is bookkeeping over its sub-tickets; counting it too would
    # count every fix twice in MTTR and the queue.
    rows = [t for t in rows if not is_group(t)]
    open_rows = [t for t in rows if t.is_open]
    resolved = [t for t in rows if t.resolved_at is not None]
    mttr = None
    if resolved:
        mttr = round(
            sum((t.resolved_at - t.created_at).total_seconds() for t in resolved)
            / len(resolved) / 3600.0, 2,
        )
    by_type: dict[str, int] = {}
    for ticket in open_rows:
        by_type[ticket.ticket_type] = by_type.get(ticket.ticket_type, 0) + 1
    return {
        "total": len(rows),
        "open": len(open_rows),
        "resolved": len(resolved),
        "breached": len([t for t in open_rows if t.sla_breached]),
        "mttr_hours": mttr,
        "open_by_type": by_type,
        "open_by_priority": {
            p: len([t for t in open_rows if t.priority == p])
            for p in ("critical", "high", "medium", "low")
        },
    }


__all__ = [
    "TicketError", "priority_for", "next_reference", "create_ticket", "ticket_for_finding",
    "transition_ticket", "add_comment", "record_event", "open_ticket_for_finding",
    "sync_due_dates", "metrics",
]
