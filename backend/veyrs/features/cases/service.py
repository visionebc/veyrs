"""Case management logic and the public contract of the cases module.

    from veyrs.features.cases import service as cases
    case_id = cases.open_case(session, org_id, title="...", severity="high",
                              source_kind="sentinel", source_id=str(incident.id),
                              entities=[{"type": "ip", "value": "203.0.113.9"}],
                              evidence={...})
    cases.link(session, org_id, case_id, "sentinel_incident", str(incident.id), note="...")

Both return ``None`` while the module is off; the caller commits.
Link kinds: alert, finding, asset, ticket (validated against the tenant's
records), sentinel_incident, indicator, hunt, playbook_run, attack_path,
service (references to the other SOC modules, stored as given), case
(a related case).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
import uuid
from typing import Any, Iterable

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from ... import modules
from ...db import SessionLocal, set_tenant
from .config import get_settings
from .models import (
    CASE_STATUSES, LINK_KINDS, OBSERVABLE_TYPES, OPEN_STATUSES, PAP, PRIORITIES, RESOLUTIONS,
    SEVERITIES, TASK_STATUSES, TLP, Case, CaseEvent, CaseEvidence, CaseLink, CaseNote,
    CaseObservable, CaseReview, CaseTask,
)

log = logging.getLogger("veyrs.cases")
UTC = dt.timezone.utc
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
PRIORITY_FOR = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "informational": "P4"}
TRANSITIONS: dict[str, set[str]] = {
    "new": {"in_progress", "on_hold", "resolved", "closed"},
    "in_progress": {"on_hold", "resolved", "closed"},
    "on_hold": {"in_progress", "resolved", "closed"},
    "resolved": {"closed", "in_progress"},
    "closed": {"in_progress"},
}
MAX_EVIDENCE_BYTES = 20 * 1024 * 1024
MAX_CASE_EVIDENCE_BYTES = 200 * 1024 * 1024
REF_KINDS = ("sentinel_incident", "indicator", "hunt", "playbook_run", "attack_path", "service")


class CaseError(ValueError):
    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _iso(t: dt.datetime | None) -> str | None:
    return t.isoformat() if t else None


def _enabled() -> bool:
    try:
        return modules.is_enabled("cases")
    except KeyError:
        return False


def _other_enabled(key: str) -> bool:
    try:
        return modules.is_enabled(key)
    except KeyError:
        return False


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _next_number(session: Session, org_id: uuid.UUID) -> int:
    session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"veyrs-case-number:{org_id}"})
    current = session.execute(select(func.max(Case.number)).where(Case.organization_id == org_id)).scalar()
    return int(current or 0) + 1


def user_label(session: Session, org_id: uuid.UUID, user_id: uuid.UUID) -> str:
    from ...models.tenancy import User

    user = session.get(User, user_id)
    if user is None or user.organization_id != org_id or not user.is_active:
        raise CaseError("unknown user")
    return user.full_name or user.email


def _team_ok(session: Session, org_id: uuid.UUID, team_id: uuid.UUID | None) -> None:
    if team_id is None:
        return
    from ...models.tenancy import Team

    team = session.get(Team, team_id)
    if team is None or team.organization_id != org_id:
        raise CaseError("unknown team")


def event(session: Session, case: Case, kind: str, summary: str, details: dict | None = None, *,
          actor_id: uuid.UUID | None = None, actor_label: str = "system") -> None:
    session.add(CaseEvent(organization_id=case.organization_id, case_id=case.id, kind=kind,
                          summary=summary[:2000], details=details or {}, actor_id=actor_id,
                          actor_label=actor_label))
    case.last_activity_at = _now()


def apply_sla(case: Case, settings: dict) -> None:
    sla = (settings.get("sla") or {}).get(case.severity) or {}
    base = case.created_at or _now()
    if sla:
        case.ack_due_at = base + dt.timedelta(minutes=int(sla["ack_minutes"]))
        case.resolve_due_at = base + dt.timedelta(minutes=int(sla["resolve_minutes"]))


def _clean_entities(entities: Iterable[dict]) -> list[dict]:
    out, seen = [], set()
    for e in entities or []:
        if not isinstance(e, dict):
            continue
        t, v = str(e.get("type") or "").strip().lower(), str(e.get("value") or "").strip()
        if not t or not v:
            continue
        key = (t, v.lower())
        if key not in seen:
            seen.add(key)
            out.append({"type": t[:30], "value": v[:400]})
    return out[:100]


def _merge_entities(case: Case, entities: Iterable[dict]) -> None:
    case.entities = _clean_entities(list(case.entities or []) + list(entities or []))


def _soar(session: Session, org_id: uuid.UUID, event_name: str, case: Case) -> None:
    if not _other_enabled("soar"):
        return
    try:
        from ..soar import service as soar  # type: ignore[attr-defined]

        with session.begin_nested():
            soar.trigger(session, org_id, event_name, {"case_id": str(case.id), "number": case.number,
                                                       "title": case.title, "severity": case.severity,
                                                       "status": case.status})
    except (ImportError, AttributeError):
        return
    except Exception:  # noqa: BLE001
        log.exception("soar trigger %s failed", event_name)


def notify(session: Session, case: Case, event_name: str, *, users: list | None = None,
           team_id: uuid.UUID | None = None, extra: dict | None = None) -> int:
    """Queue in-app + e-mail notifications through the notification service."""
    from ...models.tenancy import User
    from ...services import notifications

    recipients = []
    for uid in users or []:
        if uid is None:
            continue
        u = session.get(User, uid)
        if u is not None and u.organization_id == case.organization_id and u.is_active:
            recipients.append(u)
    if not recipients and team_id is None:
        return 0
    context = {"number": case.number, "title": case.title, "severity": case.severity,
               "priority": case.priority, "status": case.status, "link": f"/cases/{case.id}",
               "assignee": case.assignee_label or "", **(extra or {})}
    try:
        with session.begin_nested():
            rows = notifications.queue(session, case.organization_id, event_name, context,
                                       users=recipients, team_id=team_id)
        return len(rows)
    except Exception:  # noqa: BLE001 - a notification problem never blocks case work
        log.exception("case notification %s failed", event_name)
        return 0


# --------------------------------------------------------------------------
# cases
# --------------------------------------------------------------------------
def create_case(session: Session, org_id: uuid.UUID, *, title: str, severity: str = "medium",
                description: str = "", priority: str | None = None, source_kind: str = "manual",
                source_id: str | None = None, entities: Iterable[dict] = (), evidence: dict | None = None,
                tags: Iterable[str] = (), tlp: str | None = None, pap: str | None = None,
                team_id: uuid.UUID | None = None, assignee_id: uuid.UUID | None = None,
                owner_id: uuid.UUID | None = None, auto_grouped: bool = False,
                actor_id: uuid.UUID | None = None, actor_label: str = "system") -> Case:
    set_tenant(session, org_id)
    title = str(title or "").strip()
    if not title:
        raise CaseError("a case needs a title")
    if severity not in SEV_RANK:
        raise CaseError(f"severity must be one of {', '.join(SEVERITIES)}")
    priority = priority or PRIORITY_FOR[severity]
    if priority not in PRIORITIES:
        raise CaseError(f"priority must be one of {', '.join(PRIORITIES)}")
    tlp = tlp or "TLP:AMBER"
    pap = pap or "PAP:AMBER"
    if tlp not in TLP or pap not in PAP:
        raise CaseError("unknown TLP or PAP value")
    settings = get_settings(session, org_id)
    if team_id is None and settings.get("default_team_id"):
        team_id = uuid.UUID(settings["default_team_id"])
    _team_ok(session, org_id, team_id)
    now = _now()
    case = Case(organization_id=org_id, number=_next_number(session, org_id), title=title[:500],
                description=str(description or "")[:50000], severity=severity, priority=priority,
                status="new", source_kind=str(source_kind or "manual")[:40],
                source_id=str(source_id)[:200] if source_id else None,
                entities=_clean_entities(entities), evidence=dict(evidence or {}),
                tags=[str(t)[:60] for t in tags or []][:30], tlp=tlp, pap=pap, team_id=team_id,
                auto_grouped=auto_grouped, created_by_label=actor_label, last_activity_at=now,
                created_at=now)
    if owner_id:
        case.owner_id, case.owner_label = owner_id, user_label(session, org_id, owner_id)
    elif actor_id:
        case.owner_id, case.owner_label = actor_id, actor_label
    apply_sla(case, settings)
    session.add(case)
    session.flush()
    event(session, case, "created", f"Case created ({source_kind})",
          {"severity": severity, "source_kind": source_kind, "source_id": source_id},
          actor_id=actor_id, actor_label=actor_label)
    if assignee_id:
        assign(session, case, assignee_id, actor_id=actor_id, actor_label=actor_label)
    session.flush()
    _soar(session, org_id, "case.created", case)
    return case


def open_case(session: Session, org_id: uuid.UUID, *, title: str, severity: str, source_kind: str,
              source_id: str, entities: list[dict], evidence: dict) -> uuid.UUID | None:
    """Contract: open a case on behalf of another module. None while the module is off."""
    if not _enabled():
        return None
    return create_case(session, org_id, title=title, severity=severity, source_kind=source_kind,
                       source_id=source_id, entities=entities, evidence=evidence).id


def _as_uuid(value: Any) -> uuid.UUID | None:
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


def _resolve_user(session: Session, org_id: uuid.UUID, value: Any) -> uuid.UUID | None:
    """A user of this tenant by id or e-mail address (CaseError when unknown)."""
    from ...models import User

    if value in (None, ""):
        return None
    uid = _as_uuid(value)
    q = select(User.id).where(User.organization_id == org_id, User.is_active.is_(True))
    q = q.where(User.id == uid) if uid is not None else q.where(func.lower(User.email) == str(value).strip().lower())
    found = session.execute(q).scalar_one_or_none()
    if found is None:
        raise CaseError("unknown assignee")
    return found


#: Fields another module may change through `update` (the SOAR step allow-list
#: plus the case fields an analyst edits). `summary` is the case description.
UPDATE_FIELDS = ("status", "resolution", "resolution_note", "severity", "priority", "title",
                 "summary", "description", "assignee", "tags", "tlp", "pap")


def update(session: Session, org_id: uuid.UUID, case_id: Any, *, actor_label: str = "playbook",
           actor_id: uuid.UUID | None = None, **fields: Any) -> dict | None:
    """Contract (SOAR `update_case`): change a case on behalf of another module.

    Goes through the same rules as the console (status transitions, closing
    needs a resolution and, per policy, a completed review; SLA recomputed on a
    severity change; every change is a case event with `actor_label`). Returns
    `{"case_id", "changed": [field...]}`; None while the module is off. Raises
    CaseError for an unknown case, field or value -- the caller's step fails
    with that message instead of silently doing nothing.
    """
    if not _enabled():
        return None
    unknown = sorted(set(fields) - set(UPDATE_FIELDS))
    if unknown:
        raise CaseError(f"{', '.join(unknown)} cannot be changed by another module")
    case = get_case(session, org_id, _as_uuid(case_id)) if _as_uuid(case_id) else None
    if case is None:
        raise CaseError("unknown case", 404)
    changed: list[str] = []
    plain = {k: fields[k] for k in ("severity", "priority", "title", "tags", "tlp", "pap") if k in fields}
    if "summary" in fields or "description" in fields:
        plain["description"] = fields.get("description", fields.get("summary"))
    if plain:
        changed += sorted(update_fields(session, case, plain, actor_id=actor_id, actor_label=actor_label))
    if "assignee" in fields:
        user_id = _resolve_user(session, org_id, fields["assignee"])
        if case.assignee_id != user_id:
            assign(session, case, user_id, actor_id=actor_id, actor_label=actor_label)
            changed.append("assignee")
    if "status" in fields and fields["status"] != case.status:
        set_status(session, case, str(fields["status"]), actor_id=actor_id, actor_label=actor_label,
                   resolution=fields.get("resolution"), note=str(fields.get("resolution_note") or ""))
        changed.append("status")
    case.last_activity_at = _now()
    session.flush()
    return {"case_id": str(case.id), "changed": changed}


def add_task(session: Session, org_id: uuid.UUID, case_id: Any, *, title: str, description: str = "",
             actor_label: str = "playbook", actor_id: uuid.UUID | None = None) -> uuid.UUID | None:
    """Contract (SOAR `add_case_task`): add a task to a case. Returns the task id.

    None while the module is off; CaseError for an unknown case or an empty title.
    """
    if not _enabled():
        return None
    case = get_case(session, org_id, _as_uuid(case_id)) if _as_uuid(case_id) else None
    if case is None:
        raise CaseError("unknown case", 404)
    if case.merged_into_id:
        raise CaseError("this case was merged into another one", 409)
    return add_case_task(session, case, title=str(title or ""), description=str(description or ""),
                         actor_id=actor_id, actor_label=actor_label).id


def metrics(session: Session, org_id: uuid.UUID, *, days: int = 30) -> dict:
    """Case-handling metrics (contract read by GRC evidence and posture dashboards).

    ``{"days", "opened", "closed", "open", "overdue", "by_severity": {sev: opened},
    "mean_hours_to_acknowledge", "mean_hours_to_close"}`` over cases opened /
    closed in the last `days` (merged cases excluded; `open` and `overdue` are
    current). Means are None when nothing was acknowledged / closed. ``{}``
    while the module is off.
    """
    if not _enabled():
        return {}
    set_tenant(session, org_id)
    days = max(1, int(days or 30))
    now = _now()
    since = now - dt.timedelta(days=days)
    base = (Case.organization_id == org_id, Case.merged_into_id.is_(None))
    by_sev = dict(session.execute(select(Case.severity, func.count()).where(
        *base, Case.created_at >= since).group_by(Case.severity)).all())
    closed = session.execute(select(func.count()).where(
        *base, Case.resolved_at.is_not(None), Case.resolved_at >= since)).scalar_one()
    open_now = session.execute(select(func.count()).where(
        *base, Case.status.in_(OPEN_STATUSES))).scalar_one()
    overdue = session.execute(select(func.count()).where(
        *base, Case.status.in_(OPEN_STATUSES), Case.resolve_due_at < now)).scalar_one()
    mtta = session.execute(select(func.avg(func.extract("epoch", Case.acknowledged_at - Case.created_at)))
                           .where(*base, Case.created_at >= since, Case.acknowledged_at.is_not(None))).scalar()
    mttc = session.execute(select(func.avg(func.extract("epoch", Case.resolved_at - Case.created_at)))
                           .where(*base, Case.resolved_at.is_not(None), Case.resolved_at >= since)).scalar()
    return {"days": days, "opened": int(sum(by_sev.values())), "closed": int(closed),
            "open": int(open_now), "overdue": int(overdue),
            "by_severity": {k: int(v) for k, v in by_sev.items()},
            "mean_hours_to_acknowledge": round(float(mtta) / 3600, 1) if mtta is not None else None,
            "mean_hours_to_close": round(float(mttc) / 3600, 1) if mttc is not None else None}


def get_case(session: Session, org_id: uuid.UUID, case_id: uuid.UUID) -> Case | None:
    set_tenant(session, org_id)
    case = session.get(Case, case_id)
    return case if case is not None and case.organization_id == org_id else None


def update_fields(session: Session, case: Case, changes: dict, *, actor_id, actor_label: str) -> dict:  # noqa: ANN001
    before: dict[str, Any] = {}
    settings = get_settings(session, case.organization_id)
    editable = ("title", "description", "severity", "priority", "tlp", "pap", "tags", "team_id", "owner_id")
    for key, value in changes.items():
        if key not in editable:
            raise CaseError(f"{key} cannot be changed here")
        if key == "title":
            value = str(value or "").strip()[:500]
            if not value:
                raise CaseError("a case needs a title")
        elif key == "description":
            value = str(value or "")[:50000]
        elif key == "severity" and value not in SEV_RANK:
            raise CaseError("unknown severity")
        elif key == "priority" and value not in PRIORITIES:
            raise CaseError("unknown priority")
        elif key == "tlp" and value not in TLP:
            raise CaseError("unknown TLP")
        elif key == "pap" and value not in PAP:
            raise CaseError("unknown PAP")
        elif key == "tags":
            value = [str(t)[:60] for t in value or []][:30]
        elif key == "team_id":
            _team_ok(session, case.organization_id, value)
        elif key == "owner_id":
            if value is not None:
                case.owner_label = user_label(session, case.organization_id, value)
            else:
                case.owner_label = None
        old = getattr(case, key)
        if old != value:
            before[key] = old if not isinstance(old, uuid.UUID) else str(old)
            setattr(case, key, value)
    if "severity" in before:
        apply_sla(case, settings)
    if before:
        event(session, case, "updated", "Case updated: " + ", ".join(sorted(before)),
              {"before": before}, actor_id=actor_id, actor_label=actor_label)
        session.flush()
    return before


def set_status(session: Session, case: Case, status: str, *, actor_id, actor_label: str,  # noqa: ANN001
               resolution: str | None = None, note: str = "") -> None:
    if status not in CASE_STATUSES:
        raise CaseError(f"status must be one of {', '.join(CASE_STATUSES)}")
    if case.merged_into_id:
        raise CaseError("this case was merged into another one", 409)
    if status == case.status:
        return
    if status not in TRANSITIONS[case.status]:
        raise CaseError(f"a case cannot go from {case.status} to {status}", 409)
    now = _now()
    if status in ("resolved", "closed"):
        resolution = resolution or case.resolution
        if resolution not in RESOLUTIONS:
            raise CaseError(f"closing a case needs a resolution: {', '.join(RESOLUTIONS)}")
        if status == "closed":
            needed = get_settings(session, case.organization_id).get("require_review_for") or []
            if case.severity in needed:
                review = session.execute(select(CaseReview).where(CaseReview.case_id == case.id)
                                         ).scalar_one_or_none()
                if review is None or review.completed_at is None:
                    raise CaseError(f"a {case.severity} case is closed after its post-incident "
                                    "review is completed", 409)
            case.closed_at = now
        case.resolution = resolution
        case.resolution_note = note[:5000] or case.resolution_note
        case.resolved_at = case.resolved_at or now
    else:
        if case.status in ("resolved", "closed"):
            case.resolved_at = case.closed_at = None
            case.resolution = None
        if status == "in_progress" and case.acknowledged_at is None:
            case.acknowledged_at = now
    previous = case.status
    case.status = status
    event(session, case, "status", f"Status {previous} -> {status}",
          {"from": previous, "to": status, "resolution": case.resolution, "note": note[:2000]},
          actor_id=actor_id, actor_label=actor_label)
    session.flush()
    _soar(session, case.organization_id, "case.updated", case)


def assign(session: Session, case: Case, user_id: uuid.UUID | None, *, actor_id, actor_label: str) -> None:  # noqa: ANN001
    label = user_label(session, case.organization_id, user_id) if user_id else None
    if case.assignee_id == user_id:
        return
    case.assignee_id, case.assignee_label = user_id, label
    if user_id and case.acknowledged_at is None:
        case.acknowledged_at = _now()
    event(session, case, "assign", f"Assigned to {label}" if label else "Unassigned",
          {"assignee": label}, actor_id=actor_id, actor_label=actor_label)
    session.flush()
    if user_id and user_id != actor_id and get_settings(session, case.organization_id).get("notify_assignee"):
        notify(session, case, "case.assigned", users=[user_id])


def escalate(session: Session, case: Case, *, reason: str, team_id: uuid.UUID | None = None,
             actor_id: uuid.UUID | None = None, actor_label: str = "system", automatic: bool = False) -> None:
    if case.status not in OPEN_STATUSES:
        raise CaseError("only an open case can be escalated", 409)
    if team_id is not None:
        _team_ok(session, case.organization_id, team_id)
        case.team_id = team_id
    case.escalation_level = (case.escalation_level or 0) + 1
    case.escalated_at = _now()
    idx = PRIORITIES.index(case.priority) if case.priority in PRIORITIES else 2
    case.priority = PRIORITIES[max(0, idx - 1)]
    event(session, case, "escalated", f"Escalated to level {case.escalation_level}: {reason}",
          {"level": case.escalation_level, "reason": reason[:2000], "automatic": automatic,
           "team_id": str(team_id) if team_id else None}, actor_id=actor_id, actor_label=actor_label)
    session.flush()
    settings = get_settings(session, case.organization_id)
    notify(session, case, "case.escalated", users=[case.owner_id, case.assignee_id],
           team_id=case.team_id if settings.get("notify_team_on_escalation") else None,
           extra={"level": case.escalation_level, "reason": reason})
    _soar(session, case.organization_id, "case.updated", case)


# --------------------------------------------------------------------------
# links
# --------------------------------------------------------------------------
def _resolve_ref(session: Session, org_id: uuid.UUID, case: Case, kind: str, ref_id: str
                 ) -> tuple[str, str | None, list[dict]]:
    """(canonical ref, label, entities) -- validated for the tenant's own records."""
    if kind in ("alert", "finding", "asset", "ticket", "case"):
        try:
            rid = uuid.UUID(str(ref_id))
        except ValueError:
            raise CaseError(f"a {kind} is linked by its id") from None
        if kind == "alert":
            from ..detection.models import Alert

            a = session.get(Alert, rid)
            if a is None or a.organization_id != org_id:
                raise CaseError("unknown alert")
            return str(rid), f"#{a.number} {a.title}"[:500], list(a.entities or [])
        if kind == "finding":
            from ...models.vulnerability import Finding

            f = session.get(Finding, rid)
            if f is None or f.organization_id != org_id:
                raise CaseError("unknown finding")
            return str(rid), f.title[:500], [{"type": "asset", "value": str(f.asset_id)}]
        if kind == "asset":
            from ...models.assets import Asset

            a = session.get(Asset, rid)
            if a is None or a.organization_id != org_id or a.deleted_at is not None:
                raise CaseError("unknown asset")
            return str(rid), a.name[:500], [{"type": "asset", "value": str(rid)}]
        if kind == "ticket":
            from ...models.ticketing import Ticket

            t = session.get(Ticket, rid)
            if t is None or t.organization_id != org_id:
                raise CaseError("unknown ticket")
            return str(rid), f"{t.reference} {t.title}"[:500], []
        other = session.get(Case, rid)
        if other is None or other.organization_id != org_id or other.id == case.id:
            raise CaseError("unknown case")
        return str(rid), f"Case #{other.number} {other.title}"[:500], []
    ref = str(ref_id or "").strip()
    if not ref or len(ref) > 200:
        raise CaseError("ref_id is required (max 200 characters)")
    return ref, None, []


def add_link(session: Session, case: Case, kind: str, ref_id: str, *, note: str = "",
             label: str | None = None, actor_label: str = "system", actor_id=None) -> CaseLink:  # noqa: ANN001
    if kind not in LINK_KINDS:
        raise CaseError(f"kind must be one of {', '.join(LINK_KINDS)}")
    org_id = case.organization_id
    ref, resolved_label, entities = _resolve_ref(session, org_id, case, kind, ref_id)
    existing = session.execute(select(CaseLink).where(
        CaseLink.case_id == case.id, CaseLink.kind == kind, CaseLink.ref_id == ref)).scalar_one_or_none()
    if existing is not None:
        return existing
    lk = CaseLink(organization_id=org_id, case_id=case.id, kind=kind, ref_id=ref,
                  label=(label or resolved_label), note=str(note or "")[:5000],
                  created_by_label=actor_label)
    session.add(lk)
    if kind == "alert":
        from ..detection.alerts import link_case

        link_case(session, org_id, uuid.UUID(ref), case.id, actor_label=actor_label)
        _merge_entities(case, [e for e in entities if e.get("type") in
                               ("user", "host", "ip", "asset", "domain", "url", "hash", "email")])
    event(session, case, "link", f"Linked {kind} {lk.label or ref}", {"kind": kind, "ref_id": ref},
          actor_id=actor_id, actor_label=actor_label)
    session.flush()
    return lk


def link(session: Session, org_id: uuid.UUID, case_id: uuid.UUID, kind: str, ref_id: str,
         note: str = "") -> uuid.UUID | None:
    """Contract: link a record to a case. None while the module is off."""
    if not _enabled():
        return None
    case = get_case(session, org_id, case_id)
    if case is None:
        raise CaseError("unknown case", 404)
    return add_link(session, case, kind, ref_id, note=note).id


def remove_link(session: Session, case: Case, link_id: uuid.UUID, *, actor_id, actor_label: str) -> None:  # noqa: ANN001
    lk = session.get(CaseLink, link_id)
    if lk is None or lk.case_id != case.id:
        raise CaseError("no such link", 404)
    if lk.kind == "alert":
        from ..detection.models import Alert

        a = session.get(Alert, uuid.UUID(lk.ref_id))
        if a is not None and a.case_id == case.id:
            a.case_id = None
    event(session, case, "unlink", f"Unlinked {lk.kind} {lk.label or lk.ref_id}",
          {"kind": lk.kind, "ref_id": lk.ref_id}, actor_id=actor_id, actor_label=actor_label)
    session.delete(lk)
    session.flush()


def create_ticket(session: Session, case: Case, *, title: str | None, priority: str | None,
                  actor_id, actor_label: str):  # noqa: ANN001, ANN201
    """An incident ticket in the ITSM queue, linked to the case."""
    from ...services import ticketing, ticketing_mode

    try:
        ticketing_mode.require_internal(session, case.organization_id, "opening an incident ticket")
    except ticketing_mode.TicketingModeError as exc:
        raise CaseError(str(exc), 409) from None
    asset_id = next((uuid.UUID(lk.ref_id) for lk in session.execute(select(CaseLink).where(
        CaseLink.case_id == case.id, CaseLink.kind == "asset")).scalars()), None)
    prio = priority or {"P1": "critical", "P2": "high", "P3": "medium", "P4": "low"}[case.priority]
    ticket = ticketing.create_ticket(
        session, case.organization_id, ticket_type="incident",
        title=(title or f"Case #{case.number}: {case.title}")[:500],
        description=f"Security case #{case.number} ({case.severity}).\n\n{case.description}"[:20000],
        asset_id=asset_id, assigned_team_id=case.team_id, assigned_user_id=case.assignee_id,
        requested_by_id=actor_id, priority=prio, labels=["security-case"],
        attributes={"case_id": str(case.id), "case_number": case.number}, actor_label=actor_label)
    add_link(session, case, "ticket", str(ticket.id), actor_label=actor_label, actor_id=actor_id)
    return ticket


# --------------------------------------------------------------------------
# tasks, notes, observables, evidence
# --------------------------------------------------------------------------
def add_case_task(session: Session, case: Case, *, title: str, description: str = "",
                  assignee_id: uuid.UUID | None = None, due_at: dt.datetime | None = None,
                  actor_id=None, actor_label: str = "system") -> CaseTask:  # noqa: ANN001
    if not title.strip():
        raise CaseError("a task needs a title")
    label = user_label(session, case.organization_id, assignee_id) if assignee_id else None
    pos = session.execute(select(func.coalesce(func.max(CaseTask.position), 0)).where(
        CaseTask.case_id == case.id)).scalar_one() + 1
    task = CaseTask(organization_id=case.organization_id, case_id=case.id, title=title.strip()[:300],
                    description=description[:20000], assignee_id=assignee_id, assignee_label=label,
                    due_at=due_at, position=pos)
    session.add(task)
    session.flush()
    event(session, case, "task", f"Task added: {task.title}", {"task_id": str(task.id)},
          actor_id=actor_id, actor_label=actor_label)
    if assignee_id and assignee_id != actor_id:
        notify(session, case, "case.task_assigned", users=[assignee_id], extra={"task": task.title})
    return task


def update_task(session: Session, case: Case, task: CaseTask, changes: dict, *, actor_id,  # noqa: ANN001
                actor_label: str) -> None:
    if "status" in changes:
        if changes["status"] not in TASK_STATUSES:
            raise CaseError(f"task status must be one of {', '.join(TASK_STATUSES)}")
        if changes["status"] != task.status:
            task.completed_at = _now() if changes["status"] == "done" else None
            event(session, case, "task", f"Task '{task.title}': {task.status} -> {changes['status']}",
                  {"task_id": str(task.id), "from": task.status, "to": changes["status"]},
                  actor_id=actor_id, actor_label=actor_label)
            task.status = changes["status"]
    if "assignee_id" in changes:
        uid = changes["assignee_id"]
        task.assignee_label = user_label(session, case.organization_id, uid) if uid else None
        task.assignee_id = uid
    for key in ("title", "description", "due_at"):
        if key in changes and changes[key] is not None:
            setattr(task, key, changes[key][:300] if key == "title" else changes[key])
    case.last_activity_at = _now()
    session.flush()


def add_note(session: Session, case: Case, body: str, *, supersedes_id: uuid.UUID | None = None,
             actor_id=None, actor_label: str = "system") -> CaseNote:  # noqa: ANN001
    body = str(body or "").strip()
    if not body:
        raise CaseError("a note cannot be empty")
    if supersedes_id is not None:
        prev = session.get(CaseNote, supersedes_id)
        if prev is None or prev.case_id != case.id:
            raise CaseError("the note to supersede is not on this case")
        if session.execute(select(CaseNote.id).where(CaseNote.supersedes_id == supersedes_id)).first():
            raise CaseError("that note was already superseded; edit the latest version", 409)
    note = CaseNote(organization_id=case.organization_id, case_id=case.id, body=body[:100000],
                    supersedes_id=supersedes_id, author_id=actor_id, author_label=actor_label)
    session.add(note)
    case.last_activity_at = _now()
    session.flush()
    return note


def tip_lookup(session: Session, org_id: uuid.UUID, values: list[str]) -> dict[str, list] | None:
    """Indicator matches from the TIP module, or None when it is absent/off."""
    if not values or not _other_enabled("tip"):
        return None
    try:
        from ..tip import service as tip  # type: ignore[attr-defined]

        with session.begin_nested():
            return tip.lookup(session, org_id, values)
    except (ImportError, AttributeError):
        return None
    except Exception:  # noqa: BLE001
        log.exception("TIP lookup failed")
        return None


def add_observable(session: Session, case: Case, *, type_: str, value: str, description: str = "",
                   ioc: bool = False, sighted: bool = False, tlp: str | None = None,
                   tags: Iterable[str] = (), source: str = "manual", actor_label: str = "system",
                   actor_id=None) -> CaseObservable:  # noqa: ANN001
    if type_ not in OBSERVABLE_TYPES:
        raise CaseError(f"type must be one of {', '.join(OBSERVABLE_TYPES)}")
    value = str(value or "").strip()
    if not value or len(value) > 2000:
        raise CaseError("an observable needs a value (max 2000 characters)")
    if type_ in ("domain", "fqdn", "email", "hash_md5", "hash_sha1", "hash_sha256", "host", "user"):
        value = value.lower()
    if type_ == "ip":
        import ipaddress

        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            raise CaseError(f"{value!r} is not an IP address") from None
    tlp = tlp or case.tlp
    if tlp not in TLP:
        raise CaseError("unknown TLP")
    obs = session.execute(select(CaseObservable).where(
        CaseObservable.case_id == case.id, CaseObservable.type == type_, CaseObservable.value == value)
    ).scalar_one_or_none()
    if obs is not None:
        obs.ioc = obs.ioc or ioc
        obs.sighted = obs.sighted or sighted
        return obs
    obs = CaseObservable(organization_id=case.organization_id, case_id=case.id, type=type_, value=value,
                         description=description[:5000], ioc=ioc, sighted=sighted, tlp=tlp,
                         tags=[str(t)[:60] for t in tags][:20], source=source[:40],
                         created_by_label=actor_label)
    matches = tip_lookup(session, case.organization_id, [value])
    if matches is not None:
        obs.tip_matches = list(matches.get(value) or [])
        obs.tip_checked_at = _now()
    session.add(obs)
    session.flush()
    event(session, case, "observable", f"Observable {type_} {value[:120]}",
          {"observable_id": str(obs.id), "ioc": ioc, "tip_matches": len(obs.tip_matches or [])},
          actor_id=actor_id, actor_label=actor_label)
    return obs


def refresh_tip(session: Session, case: Case) -> dict:
    rows = list(session.execute(select(CaseObservable).where(CaseObservable.case_id == case.id)).scalars())
    matches = tip_lookup(session, case.organization_id, [o.value for o in rows])
    if matches is None:
        return {"available": False, "checked": 0, "matched": 0}
    now, matched = _now(), 0
    for o in rows:
        o.tip_matches = list(matches.get(o.value) or [])
        o.tip_checked_at = now
        matched += 1 if o.tip_matches else 0
    session.flush()
    return {"available": True, "checked": len(rows), "matched": matched}


def add_evidence(session: Session, case: Case, *, filename: str, content_type: str, data: bytes,
                 description: str = "", actor_id=None, actor_label: str = "system") -> CaseEvidence:  # noqa: ANN001
    if not data:
        raise CaseError("empty file")
    if len(data) > MAX_EVIDENCE_BYTES:
        raise CaseError(f"an evidence file is at most {MAX_EVIDENCE_BYTES // (1024 * 1024)} MB", 413)
    used = session.execute(select(func.coalesce(func.sum(CaseEvidence.size_bytes), 0)).where(
        CaseEvidence.case_id == case.id)).scalar_one()
    if used + len(data) > MAX_CASE_EVIDENCE_BYTES:
        raise CaseError("the case's evidence store is full (200 MB)", 413)
    preview = None
    try:
        from ...services.documents import extract_text

        preview = extract_text(data, content_type or "", filename)[0][:20000] or None
    except Exception:  # noqa: BLE001 - binary evidence has no text preview
        preview = None
    ev = CaseEvidence(organization_id=case.organization_id, case_id=case.id,
                      filename=(filename or "evidence")[:400], content_type=(content_type or "application/octet-stream")[:120],
                      size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), data=data,
                      description=description[:5000], text_preview=preview, uploaded_by_id=actor_id,
                      uploaded_by_label=actor_label)
    session.add(ev)
    session.flush()
    event(session, case, "evidence", f"Evidence added: {ev.filename} ({ev.size_bytes} bytes)",
          {"evidence_id": str(ev.id), "sha256": ev.sha256}, actor_id=actor_id, actor_label=actor_label)
    return ev


def withdraw_evidence(session: Session, case: Case, ev: CaseEvidence, reason: str, *, actor_id,  # noqa: ANN001
                      actor_label: str) -> None:
    if ev.withdrawn_at is not None:
        raise CaseError("already withdrawn", 409)
    if not reason.strip():
        raise CaseError("withdrawing evidence needs a reason")
    ev.withdrawn_at = _now()
    ev.withdrawn_reason = reason[:5000]
    event(session, case, "evidence", f"Evidence withdrawn: {ev.filename}",
          {"evidence_id": str(ev.id), "reason": reason[:500]}, actor_id=actor_id, actor_label=actor_label)
    session.flush()


# --------------------------------------------------------------------------
# merge
# --------------------------------------------------------------------------
def merge(session: Session, target: Case, sources: list[Case], *, actor_id, actor_label: str) -> int:  # noqa: ANN001
    if target.merged_into_id or target.status not in OPEN_STATUSES:
        raise CaseError("merge into an open case", 409)
    merged = 0
    for src in sources:
        if src.id == target.id or src.organization_id != target.organization_id:
            raise CaseError("cannot merge a case into itself")
        if src.merged_into_id:
            raise CaseError(f"case #{src.number} was already merged", 409)
        for lk in list(session.execute(select(CaseLink).where(CaseLink.case_id == src.id)).scalars()):
            if session.execute(select(CaseLink.id).where(
                    CaseLink.case_id == target.id, CaseLink.kind == lk.kind,
                    CaseLink.ref_id == lk.ref_id)).first():
                session.delete(lk)
            else:
                lk.case_id = target.id
                if lk.kind == "alert":
                    from ..detection.models import Alert

                    a = session.get(Alert, uuid.UUID(lk.ref_id))
                    if a is not None:
                        a.case_id = target.id
        for obs in list(session.execute(select(CaseObservable).where(CaseObservable.case_id == src.id)).scalars()):
            dup = session.execute(select(CaseObservable).where(
                CaseObservable.case_id == target.id, CaseObservable.type == obs.type,
                CaseObservable.value == obs.value)).scalar_one_or_none()
            if dup is not None:
                dup.ioc, dup.sighted = dup.ioc or obs.ioc, dup.sighted or obs.sighted
                session.delete(obs)
            else:
                obs.case_id = target.id
        for model in (CaseTask, CaseEvidence):
            for row in session.execute(select(model).where(model.case_id == src.id)).scalars():
                row.case_id = target.id
        _merge_entities(target, src.entities or [])
        if SEV_RANK[src.severity] > SEV_RANK[target.severity]:
            target.severity = src.severity
        session.flush()
        src.status = "closed"
        src.resolution = "duplicate"
        src.resolution_note = f"merged into case #{target.number}"
        src.closed_at = src.resolved_at = _now()
        src.merged_into_id = target.id
        event(session, src, "merged", f"Merged into case #{target.number}", {"into": str(target.id)},
              actor_id=actor_id, actor_label=actor_label)
        event(session, target, "merge", f"Case #{src.number} merged into this case",
              {"from": str(src.id), "number": src.number}, actor_id=actor_id, actor_label=actor_label)
        merged += 1
    apply_sla(target, get_settings(session, target.organization_id))
    session.flush()
    return merged


# --------------------------------------------------------------------------
# reading: related records, vulnerabilities, timeline
# --------------------------------------------------------------------------
def related(session: Session, case: Case) -> dict:
    out: dict[str, list] = {k: [] for k in LINK_KINDS}
    for lk in session.execute(select(CaseLink).where(CaseLink.case_id == case.id)
                              .order_by(CaseLink.created_at)).scalars():
        item = {"id": str(lk.id), "kind": lk.kind, "ref_id": lk.ref_id, "label": lk.label, "note": lk.note,
                "created_at": _iso(lk.created_at), "created_by_label": lk.created_by_label}
        try:
            rid = uuid.UUID(lk.ref_id)
        except ValueError:
            rid = None
        if lk.kind == "alert" and rid:
            from ..detection.models import Alert

            a = session.get(Alert, rid)
            if a is not None:
                item.update({"status": a.status, "severity": a.severity, "number": a.number,
                             "title": a.title, "last_seen_at": _iso(a.last_seen_at)})
        elif lk.kind == "finding" and rid:
            from ...models.vulnerability import Finding

            f = session.get(Finding, rid)
            if f is not None:
                item.update({"status": f.state, "severity": f.severity, "title": f.title, "kev": f.kev})
        elif lk.kind == "ticket" and rid:
            from ...models.ticketing import Ticket

            t = session.get(Ticket, rid)
            if t is not None:
                item.update({"status": t.state, "title": t.title, "reference": t.reference})
        elif lk.kind == "case" and rid:
            c = session.get(Case, rid)
            if c is not None:
                item.update({"status": c.status, "severity": c.severity, "number": c.number, "title": c.title})
        out[lk.kind].append(item)
    out["merged_cases"] = [{"id": str(c.id), "number": c.number, "title": c.title}
                           for c in session.execute(select(Case).where(Case.merged_into_id == case.id)).scalars()]
    return out


def involved_assets(session: Session, case: Case) -> list[uuid.UUID]:
    from ..detection import engine
    from ..detection.models import Alert

    ids: list[uuid.UUID] = []
    entities = list(case.entities or [])
    for lk in session.execute(select(CaseLink).where(CaseLink.case_id == case.id)).scalars():
        if lk.kind == "asset":
            ids.append(uuid.UUID(lk.ref_id))
        elif lk.kind == "finding":
            from ...models.vulnerability import Finding

            f = session.get(Finding, uuid.UUID(lk.ref_id))
            if f is not None:
                ids.append(f.asset_id)
        elif lk.kind == "alert":
            a = session.get(Alert, uuid.UUID(lk.ref_id))
            if a is not None:
                entities += list(a.entities or [])
                ids += [x for x in (((a.evidence or {}).get("context") or {}).get("asset_ids") or [])]
    return engine.resolve_assets(session, case.organization_id, entities, ids)


def vulnerabilities(session: Session, case: Case) -> dict:
    """Open findings on the assets this case involves ("this host also has 3 KEV findings")."""
    from ..detection import engine

    assets = engine.asset_findings(session, case.organization_id, involved_assets(session, case))
    kev = sum(a["kev_findings"] for a in assets)
    total = sum(a["open_findings"] for a in assets)
    sentences = [f"{a['asset_name']} also has {a['kev_findings']} KEV finding"
                 f"{'s' if a['kev_findings'] != 1 else ''}" for a in assets if a["kev_findings"]]
    return {"assets": assets, "open_findings": total, "kev_findings": kev, "summary": sentences}


def timeline(session: Session, case: Case, *, max_events: int = 30) -> list[dict]:
    """Alerts, their evidence events, notes, tasks and the case's own history, in time order."""
    from ..detection.models import Alert, AlertEvent

    case_ids = [case.id] + list(session.execute(select(Case.id).where(Case.merged_into_id == case.id)).scalars())
    items: list[dict] = []
    for ev in session.execute(select(CaseEvent).where(CaseEvent.case_id.in_(case_ids))).scalars():
        items.append({"ts": _iso(ev.created_at), "source": "case", "kind": ev.kind, "title": ev.summary,
                      "actor": ev.actor_label, "details": ev.details,
                      "case_id": str(ev.case_id) if ev.case_id != case.id else None})
    notes = list(session.execute(select(CaseNote).where(CaseNote.case_id.in_(case_ids))).scalars())
    superseded = {n.supersedes_id for n in notes if n.supersedes_id}
    for n in notes:
        items.append({"ts": _iso(n.created_at), "source": "note", "kind": "note",
                      "title": "Note edited" if n.supersedes_id else "Note", "body": n.body,
                      "actor": n.author_label, "id": str(n.id), "superseded": n.id in superseded})
    for t in session.execute(select(CaseTask).where(CaseTask.case_id == case.id)).scalars():
        if t.completed_at:
            items.append({"ts": _iso(t.completed_at), "source": "task", "kind": "task_done",
                          "title": f"Task done: {t.title}", "actor": t.assignee_label})
    alert_ids = []
    for lk in session.execute(select(CaseLink).where(CaseLink.case_id == case.id, CaseLink.kind == "alert")).scalars():
        try:
            alert_ids.append(uuid.UUID(lk.ref_id))
        except ValueError:
            continue
    refs: list[dict] = []
    for a in session.execute(select(Alert).where(Alert.id.in_(alert_ids or [uuid.uuid4()]))).scalars():
        items.append({"ts": _iso(a.first_seen_at), "source": "alert", "kind": "alert",
                      "title": f"Alert #{a.number}: {a.title}", "severity": a.severity,
                      "alert_id": str(a.id), "occurrences": a.occurrence_count})
        if a.occurrence_count > 1 and a.last_seen_at != a.first_seen_at:
            items.append({"ts": _iso(a.last_seen_at), "source": "alert", "kind": "alert_last_seen",
                          "title": f"Alert #{a.number} last seen ({a.occurrence_count} occurrences)",
                          "alert_id": str(a.id)})
        for ae in session.execute(select(AlertEvent).where(AlertEvent.alert_id == a.id,
                                                           AlertEvent.kind.in_(("status", "comment")))).scalars():
            items.append({"ts": _iso(ae.created_at), "source": "alert", "kind": f"alert_{ae.kind}",
                          "title": (f"Alert #{a.number}: {ae.from_status} -> {ae.to_status}" if ae.kind == "status"
                                    else f"Comment on alert #{a.number}"),
                          "body": ae.note or None, "actor": ae.actor_label, "alert_id": str(a.id)})
        for r in list((a.evidence or {}).get("events") or [])[:10]:
            refs.append({**r, "alert_number": a.number})
    if refs and _other_enabled("events"):
        from ..detection.engine import LiveSource

        src = LiveSource(session, case.organization_id)
        seen = set()
        for r in refs:
            if len(seen) >= max_events or r.get("id") in seen:
                continue
            seen.add(r.get("id"))
            try:
                row = src.get(r.get("id"), r.get("ts"))
            except Exception:  # noqa: BLE001 - an unreadable event is skipped, not fatal
                row = None
            if row:
                items.append({"ts": _iso(row.get("ts")), "source": "event", "kind": "event",
                              "title": row.get("message") or row.get("event_action") or row.get("dataset"),
                              "dataset": row.get("dataset"), "host": row.get("host_name"),
                              "user": row.get("user_name"),
                              "src_ip": str(row["src_ip"]) if row.get("src_ip") else None,
                              "event_id": str(row.get("id")), "alert_number": r.get("alert_number")})
    items.sort(key=lambda x: x.get("ts") or "")
    return items


# --------------------------------------------------------------------------
# post-incident review
# --------------------------------------------------------------------------
REVIEW_FIELDS = ("summary", "root_cause", "lessons_learned", "went_well", "went_wrong")


def save_review(session: Session, case: Case, data: dict, *, complete: bool, actor_id,  # noqa: ANN001
                actor_label: str) -> CaseReview:
    review = session.execute(select(CaseReview).where(CaseReview.case_id == case.id)).scalar_one_or_none()
    if review is None:
        review = CaseReview(organization_id=case.organization_id, case_id=case.id, actions=[],
                            **{k: "" for k in REVIEW_FIELDS})
        session.add(review)
    for key in REVIEW_FIELDS:
        if key in data and data[key] is not None:
            setattr(review, key, str(data[key])[:50000])
    if "actions" in data and data["actions"] is not None:
        actions = []
        for a in data["actions"][:50]:
            if not isinstance(a, dict) or not str(a.get("title") or "").strip():
                raise CaseError("each action needs a title")
            actions.append({"title": str(a["title"])[:300], "owner": str(a.get("owner") or "")[:200],
                            "due": str(a.get("due") or "")[:40] or None,
                            "status": a.get("status") if a.get("status") in ("open", "done") else "open",
                            "ticket_id": str(a.get("ticket_id"))[:64] if a.get("ticket_id") else None})
        review.actions = actions
    review.updated_by_label = actor_label
    if complete:
        if not (review.root_cause or "").strip() or not (review.lessons_learned or "").strip():
            raise CaseError("a completed review states the root cause and the lessons learned")
        review.completed_at = review.completed_at or _now()
        review.completed_by_label = review.completed_by_label or actor_label
    event(session, case, "review", "Post-incident review completed" if complete else "Post-incident review updated",
          {}, actor_id=actor_id, actor_label=actor_label)
    session.flush()
    return review


# --------------------------------------------------------------------------
# automatic grouping (detection alert listener) and the SLA job
# --------------------------------------------------------------------------
def group_alert(session: Session, org_id: uuid.UUID, alert) -> uuid.UUID | None:  # noqa: ANN001
    """Put a new alert into an open case about the same entity, or open one."""
    if not _enabled():
        return None
    settings = get_settings(session, org_id)
    g = settings.get("grouping") or {}
    if not g.get("enabled", True) or alert.case_id is not None:
        return None
    if SEV_RANK.get(alert.severity, 0) < SEV_RANK.get(g.get("min_severity") or "medium", 2):
        return None
    types = set(g.get("entity_types") or [])
    keys = {(e["type"], str(e["value"]).lower()) for e in alert.entities or []
            if not types or e.get("type") in types}
    since = _now() - dt.timedelta(seconds=int(g.get("window_seconds") or 3600))
    target = None
    if keys:
        candidates = session.execute(select(Case).where(
            Case.organization_id == org_id, Case.status.in_(OPEN_STATUSES), Case.merged_into_id.is_(None),
            Case.last_activity_at >= since).order_by(Case.last_activity_at.desc()).limit(200)).scalars()
        for c in candidates:
            if keys & {(e["type"], str(e["value"]).lower()) for e in c.entities or []}:
                target = c
                break
    if target is None:
        target = create_case(session, org_id, title=alert.title, severity=alert.severity,
                             description=alert.description or "", source_kind="alert",
                             source_id=str(alert.id), entities=alert.entities,
                             evidence={"first_alert": str(alert.id)}, auto_grouped=True,
                             actor_label="automatic grouping")
        if SEV_RANK[alert.severity] >= SEV_RANK["high"] and target.team_id:
            notify(session, target, "case.created", team_id=target.team_id)
    elif SEV_RANK[alert.severity] > SEV_RANK[target.severity]:
        target.severity = alert.severity
        apply_sla(target, settings)
    add_link(session, target, "alert", str(alert.id), actor_label="automatic grouping")
    return target.id


def sla_scan(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> int:
    now = now or _now()
    set_tenant(session, org_id)
    n = 0
    rows = session.execute(select(Case).where(
        Case.organization_id == org_id, Case.status.in_(OPEN_STATUSES), Case.merged_into_id.is_(None),
        ((Case.acknowledged_at.is_(None)) & (Case.ack_due_at < now) & (Case.sla_ack_breached.is_(False)))
        | ((Case.resolve_due_at < now) & (Case.sla_resolve_breached.is_(False))))).scalars().all()
    for case in rows:
        which = []
        if case.acknowledged_at is None and case.ack_due_at and case.ack_due_at < now and not case.sla_ack_breached:
            case.sla_ack_breached = True
            which.append("acknowledge")
        if case.resolve_due_at and case.resolve_due_at < now and not case.sla_resolve_breached:
            case.sla_resolve_breached = True
            which.append("resolve")
        if not which:
            continue
        event(session, case, "sla_breach", "SLA breached: " + " and ".join(which), {"breached": which})
        notify(session, case, "case.sla_breached", users=[case.owner_id, case.assignee_id],
               extra={"breached": ", ".join(which)})
        escalate(session, case, reason="SLA breached (" + ", ".join(which) + ")", automatic=True)
        n += 1
    session.flush()
    return n


def sla_job() -> str:
    if not _enabled():
        return "cases is off"
    from ..events.service import organization_ids

    with SessionLocal() as session:
        orgs = organization_ids(session)
    total = 0
    for org_id in orgs:
        with SessionLocal() as session:
            try:
                total += sla_scan(session, org_id)
                session.commit()
            except Exception:  # noqa: BLE001 - one tenant never stops the others
                log.exception("case SLA scan failed for %s", org_id)
                session.rollback()
    return f"{total} cases breached their SLA and were escalated"


# --------------------------------------------------------------------------
# serialisation
# --------------------------------------------------------------------------
def serialize(case: Case, *, full: bool = False) -> dict:
    now = _now()
    out = {
        "id": str(case.id), "number": case.number, "title": case.title, "severity": case.severity,
        "priority": case.priority, "status": case.status, "resolution": case.resolution,
        "owner_id": str(case.owner_id) if case.owner_id else None, "owner_label": case.owner_label,
        "assignee_id": str(case.assignee_id) if case.assignee_id else None,
        "assignee_label": case.assignee_label, "team_id": str(case.team_id) if case.team_id else None,
        "tlp": case.tlp, "pap": case.pap, "tags": case.tags, "source_kind": case.source_kind,
        "entities": case.entities, "auto_grouped": case.auto_grouped,
        "ack_due_at": _iso(case.ack_due_at), "resolve_due_at": _iso(case.resolve_due_at),
        "acknowledged_at": _iso(case.acknowledged_at), "resolved_at": _iso(case.resolved_at),
        "sla_ack_breached": case.sla_ack_breached, "sla_resolve_breached": case.sla_resolve_breached,
        "sla_overdue": bool(case.status in OPEN_STATUSES and case.resolve_due_at and case.resolve_due_at < now),
        "escalation_level": case.escalation_level, "merged_into_id": str(case.merged_into_id) if case.merged_into_id else None,
        "created_at": _iso(case.created_at), "updated_at": _iso(case.updated_at),
        "last_activity_at": _iso(case.last_activity_at),
    }
    if full:
        out.update({"description": case.description, "evidence": case.evidence,
                    "source_id": case.source_id, "resolution_note": case.resolution_note,
                    "closed_at": _iso(case.closed_at), "escalated_at": _iso(case.escalated_at),
                    "created_by_label": case.created_by_label,
                    "transitions": sorted(TRANSITIONS.get(case.status, set()))})
    return out
