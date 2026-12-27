"""Policies, risk treatment plans and control exceptions."""
from __future__ import annotations

import datetime as dt
import hashlib
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...models.engagement import RiskAcceptance
from ...models.risk_register import RiskEntry
from .models import (
    EXCEPTION_STATUSES, POLICY_STATUSES, TREATMENT_STATUSES, TREATMENT_STRATEGIES, GrcException,
    GrcPolicy, GrcPolicyVersion, GrcTreatmentPlan,
)
from .service import GrcError, now, resolve_control, visible_control


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------
def _next_code(session: Session, org_id: uuid.UUID) -> str:
    n = int(session.execute(select(func.count(GrcPolicy.id)).where(
        GrcPolicy.organization_id == org_id)).scalar_one() or 0)
    while True:
        n += 1
        code = f"POL-{n:04d}"
        if session.execute(select(GrcPolicy.id).where(
                GrcPolicy.organization_id == org_id, GrcPolicy.code == code)).first() is None:
            return code


def _check_refs(session: Session, org_id: uuid.UUID, refs: list[str]) -> list[str]:
    out = []
    for ref in refs or []:
        if resolve_control(session, org_id, ref) is None:
            raise GrcError(f"unknown control {ref!r} (use '<framework slug>:<control ref>')")
        out.append(ref)
    return sorted(set(out))


def create_policy(session: Session, org_id: uuid.UUID, *, title: str, body: str,
                  category: str | None, owner_id: uuid.UUID | None, owner_label: str | None,
                  review_period_days: int, control_refs: list[str], tags: list[str],
                  actor_label: str) -> GrcPolicy:
    policy = GrcPolicy(organization_id=org_id, code=_next_code(session, org_id), title=title,
                       category=category, owner_id=owner_id, owner_label=owner_label,
                       review_period_days=review_period_days,
                       control_refs=_check_refs(session, org_id, control_refs), tags=tags or [])
    session.add(policy)
    session.flush()
    add_version(session, policy, body=body, change_note="Initial draft", actor_label=actor_label)
    return policy


def add_version(session: Session, policy: GrcPolicy, *, body: str, change_note: str | None,
                actor_label: str) -> GrcPolicyVersion:
    if policy.status == "retired":
        raise GrcError("a retired policy cannot get a new version")
    latest = session.execute(select(func.max(GrcPolicyVersion.version)).where(
        GrcPolicyVersion.policy_id == policy.id)).scalar_one() or 0
    version = GrcPolicyVersion(
        organization_id=policy.organization_id, policy_id=policy.id, version=latest + 1,
        body=body, change_note=change_note, created_by_label=actor_label,
        content_hash=hashlib.sha256(body.encode("utf-8")).hexdigest(), status="draft")
    session.add(version)
    if policy.status == "approved":
        policy.status = "in_review"   # a new draft reopens review; the approved text stays current
    session.flush()
    return version


def submit_policy(session: Session, policy: GrcPolicy) -> GrcPolicy:
    if policy.status not in ("draft", "in_review"):
        raise GrcError(f"cannot submit a {policy.status} policy")
    policy.status = "in_review"
    session.flush()
    return policy


def approve_version(session: Session, policy: GrcPolicy, version_no: int, *,
                    approver_id: uuid.UUID | None, approver_label: str) -> GrcPolicyVersion:
    version = session.execute(select(GrcPolicyVersion).where(
        GrcPolicyVersion.policy_id == policy.id,
        GrcPolicyVersion.version == version_no)).scalar_one_or_none()
    if version is None:
        raise LookupError("version not found")
    if version.status != "draft":
        raise GrcError(f"version {version_no} is {version.status}, not a draft")
    if policy.status != "in_review":
        raise GrcError("submit the policy for review before approving")
    # Four eyes: whoever wrote this text does not approve it.
    if version.created_by_label and version.created_by_label == approver_label:
        raise GrcError("the author of a version cannot approve it")
    for old in session.execute(select(GrcPolicyVersion).where(
            GrcPolicyVersion.policy_id == policy.id,
            GrcPolicyVersion.status == "approved")).scalars():
        old.status = "superseded"
    stamp = now()
    version.status = "approved"
    version.approved_by_id = approver_id
    version.approved_by_label = approver_label
    version.approved_at = stamp
    policy.status = "approved"
    policy.current_version = version.version
    policy.approved_at = stamp
    policy.approved_by_label = approver_label
    policy.next_review_on = (stamp + dt.timedelta(days=policy.review_period_days)).date() \
        if policy.review_period_days else None
    session.flush()
    return version


def retire_policy(session: Session, policy: GrcPolicy) -> GrcPolicy:
    policy.status = "retired"
    session.flush()
    return policy


def policy_dict(session: Session, policy: GrcPolicy, *, with_versions: bool = False) -> dict[str, Any]:
    today = dt.date.today()
    out = {
        "id": str(policy.id), "code": policy.code, "title": policy.title,
        "category": policy.category, "status": policy.status,
        "owner_id": str(policy.owner_id) if policy.owner_id else None,
        "owner_label": policy.owner_label, "review_period_days": policy.review_period_days,
        "current_version": policy.current_version,
        "approved_at": policy.approved_at.isoformat() if policy.approved_at else None,
        "approved_by_label": policy.approved_by_label,
        "next_review_on": policy.next_review_on.isoformat() if policy.next_review_on else None,
        "review_overdue": bool(policy.next_review_on and policy.next_review_on < today
                               and policy.status != "retired"),
        "control_refs": list(policy.control_refs or []), "tags": list(policy.tags or []),
        "updated_at": policy.updated_at.isoformat() if policy.updated_at else None,
    }
    if with_versions:
        out["versions"] = [
            {"version": v.version, "status": v.status, "change_note": v.change_note,
             "content_hash": v.content_hash, "created_by_label": v.created_by_label,
             "created_at": v.created_at.isoformat() if v.created_at else None,
             "approved_by_label": v.approved_by_label,
             "approved_at": v.approved_at.isoformat() if v.approved_at else None,
             "body": v.body}
            for v in session.execute(select(GrcPolicyVersion).where(
                GrcPolicyVersion.policy_id == policy.id)
                .order_by(GrcPolicyVersion.version.desc())).scalars()]
    return out


def policies_for_control(session: Session, org_id: uuid.UUID, control_ref: str) -> list[GrcPolicy]:
    return [p for p in session.execute(select(GrcPolicy).where(
        GrcPolicy.organization_id == org_id, GrcPolicy.status != "retired")).scalars()
        if control_ref in (p.control_refs or [])]


# ---------------------------------------------------------------------------
# Treatment plans
# ---------------------------------------------------------------------------
def _risk(session: Session, org_id: uuid.UUID, risk_id: uuid.UUID) -> RiskEntry:
    risk = session.get(RiskEntry, risk_id)
    if risk is None or risk.organization_id != org_id or risk.deleted_at is not None:
        raise LookupError("risk not found")
    return risk


def _controls(session: Session, org_id: uuid.UUID, ids: list[uuid.UUID]) -> list[str]:
    out = []
    for cid in ids or []:
        if visible_control(session, org_id, cid) is None:
            raise LookupError(f"control {cid} not found")
        out.append(str(cid))
    return sorted(set(out))


def _actions(actions: list[dict]) -> list[dict]:
    out = []
    for a in actions or []:
        title = str(a.get("title") or "").strip()
        if not title:
            raise GrcError("every action needs a title")
        due = a.get("due_on")
        if due:
            dt.date.fromisoformat(str(due))
        out.append({"title": title[:300], "done": bool(a.get("done")), "due_on": due or None})
    return out


def create_plan(session: Session, org_id: uuid.UUID, *, risk_id: uuid.UUID, title: str,
                strategy: str, owner_id: uuid.UUID | None, owner_label: str | None,
                due_on: dt.date | None, control_ids: list[uuid.UUID], actions: list[dict],
                target_residual_score: int | None, notes: str | None) -> GrcTreatmentPlan:
    if strategy not in TREATMENT_STRATEGIES:
        raise GrcError(f"strategy must be one of {list(TREATMENT_STRATEGIES)}")
    _risk(session, org_id, risk_id)
    plan = GrcTreatmentPlan(organization_id=org_id, risk_id=risk_id, title=title,
                            strategy=strategy, owner_id=owner_id, owner_label=owner_label,
                            due_on=due_on, control_ids=_controls(session, org_id, control_ids),
                            actions=_actions(actions), target_residual_score=target_residual_score,
                            notes=notes)
    session.add(plan)
    session.flush()
    return plan


def update_plan(session: Session, org_id: uuid.UUID, plan: GrcTreatmentPlan,
                changes: dict[str, Any]) -> dict[str, Any]:
    before = plan_dict(plan)
    if "strategy" in changes and changes["strategy"] not in TREATMENT_STRATEGIES:
        raise GrcError(f"strategy must be one of {list(TREATMENT_STRATEGIES)}")
    if "status" in changes and changes["status"] not in TREATMENT_STATUSES:
        raise GrcError(f"status must be one of {list(TREATMENT_STATUSES)}")
    if "control_ids" in changes:
        changes["control_ids"] = _controls(session, org_id, changes["control_ids"])
    if "actions" in changes:
        changes["actions"] = _actions(changes["actions"])
    for key, value in changes.items():
        setattr(plan, key, value)
    if plan.status == "done" and plan.completed_at is None:
        plan.completed_at = now()
    elif plan.status != "done":
        plan.completed_at = None
    session.flush()
    after = plan_dict(plan)
    return {k: {"from": before[k], "to": after[k]} for k in after if before.get(k) != after[k]}


def plan_dict(plan: GrcTreatmentPlan) -> dict[str, Any]:
    actions = list(plan.actions or [])
    done = sum(1 for a in actions if a.get("done"))
    today = dt.date.today()
    return {
        "id": str(plan.id), "risk_id": str(plan.risk_id), "title": plan.title,
        "strategy": plan.strategy, "status": plan.status,
        "owner_id": str(plan.owner_id) if plan.owner_id else None, "owner_label": plan.owner_label,
        "due_on": plan.due_on.isoformat() if plan.due_on else None,
        "overdue": bool(plan.due_on and plan.due_on < today and plan.status not in ("done", "cancelled")),
        "control_ids": list(plan.control_ids or []), "actions": actions,
        "progress": round(done / len(actions), 4) if actions else None,
        "target_residual_score": plan.target_residual_score, "notes": plan.notes,
        "completed_at": plan.completed_at.isoformat() if plan.completed_at else None,
    }


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
def create_exception(session: Session, org_id: uuid.UUID, *, control_id: uuid.UUID, title: str,
                     justification: str, compensating_controls: str | None,
                     risk_acceptance_id: uuid.UUID | None, risk_id: uuid.UUID | None,
                     finding_ids: list[uuid.UUID], expires_on: dt.date | None,
                     actor_label: str) -> GrcException:
    if visible_control(session, org_id, control_id) is None:
        raise LookupError("control not found")
    if not justification.strip():
        raise GrcError("an exception needs a justification")
    if risk_acceptance_id is not None:
        _acceptance(session, org_id, risk_acceptance_id)
    if risk_id is not None:
        _risk(session, org_id, risk_id)
    exc = GrcException(organization_id=org_id, control_id=control_id, title=title,
                       justification=justification, compensating_controls=compensating_controls,
                       risk_acceptance_id=risk_acceptance_id, risk_id=risk_id,
                       finding_ids=[str(f) for f in finding_ids or []], expires_on=expires_on,
                       requested_by_label=actor_label, status="requested")
    session.add(exc)
    session.flush()
    return exc


def _acceptance(session: Session, org_id: uuid.UUID, acceptance_id: uuid.UUID) -> RiskAcceptance:
    acc = session.get(RiskAcceptance, acceptance_id)
    if acc is None or acc.organization_id != org_id:
        raise LookupError("risk acceptance not found")
    return acc


def decide_exception(session: Session, org_id: uuid.UUID, exc: GrcException, decision: str, *,
                     actor_label: str, note: str | None,
                     risk_acceptance_id: uuid.UUID | None = None) -> GrcException:
    """approve | reject | revoke. Approval needs an ACTIVE risk acceptance.

    The approval authority for accepting risk already exists (the risk
    acceptance workflow: requester, approver, expiry). An exception does not
    get a second, weaker one: it becomes active only on top of it.
    """
    if decision not in ("approve", "reject", "revoke"):
        raise GrcError("decision must be approve, reject or revoke")
    if decision == "revoke":
        if exc.status != "active":
            raise GrcError("only an active exception can be revoked")
        exc.status = "revoked"
    elif exc.status != "requested":
        raise GrcError(f"the exception is already {exc.status}")
    elif decision == "reject":
        exc.status = "rejected"
    else:
        if risk_acceptance_id is not None:
            exc.risk_acceptance_id = risk_acceptance_id
        if exc.risk_acceptance_id is None:
            raise GrcError("approval requires a linked risk acceptance")
        acc = _acceptance(session, org_id, exc.risk_acceptance_id)
        if acc.state != "active":
            raise GrcError(f"the linked risk acceptance is {acc.state}; it must be active")
        if exc.requested_by_label and exc.requested_by_label == actor_label:
            raise GrcError("the requester of an exception cannot approve it")
        dates = [d for d in (exc.expires_on, acc.expires_on) if d]
        exc.expires_on = min(dates) if dates else None
        if exc.expires_on and exc.expires_on < dt.date.today():
            raise GrcError("the exception would already be expired")
        exc.status = "active"
    exc.decided_by_label = actor_label
    exc.decided_at = now()
    exc.decision_note = note
    session.flush()
    return exc


def expire_exceptions(session: Session, org_id: uuid.UUID) -> int:
    """Active exceptions whose date passed or whose acceptance stopped being active."""
    today = dt.date.today()
    n = 0
    for exc in session.execute(select(GrcException).where(
            GrcException.organization_id == org_id, GrcException.status == "active")).scalars():
        acc = session.get(RiskAcceptance, exc.risk_acceptance_id) if exc.risk_acceptance_id else None
        if (exc.expires_on and exc.expires_on < today) or acc is None or acc.state != "active":
            exc.status = "expired"
            exc.decision_note = ((exc.decision_note or "") + " | expired automatically").strip(" |")
            n += 1
    session.flush()
    return n


def exception_dict(exc: GrcException) -> dict[str, Any]:
    return {
        "id": str(exc.id), "control_id": str(exc.control_id), "title": exc.title,
        "justification": exc.justification, "compensating_controls": exc.compensating_controls,
        "risk_acceptance_id": str(exc.risk_acceptance_id) if exc.risk_acceptance_id else None,
        "risk_id": str(exc.risk_id) if exc.risk_id else None,
        "finding_ids": list(exc.finding_ids or []), "status": exc.status,
        "requested_by_label": exc.requested_by_label, "decided_by_label": exc.decided_by_label,
        "decided_at": exc.decided_at.isoformat() if exc.decided_at else None,
        "decision_note": exc.decision_note,
        "expires_on": exc.expires_on.isoformat() if exc.expires_on else None,
        "created_at": exc.created_at.isoformat() if exc.created_at else None,
    }


__all__ = [
    "EXCEPTION_STATUSES", "POLICY_STATUSES", "add_version", "approve_version", "create_exception",
    "create_plan", "create_policy", "decide_exception", "exception_dict", "expire_exceptions",
    "plan_dict", "policies_for_control", "policy_dict", "retire_policy", "submit_policy",
    "update_plan",
]
