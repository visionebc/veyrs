"""Sentinel public API for other modules, and the proposal / approval workflow.

Contracts (CONTRACTS.md):

* :func:`propose_action` - THE ONLY write path to infrastructure. SOAR, XDR
  and detection call this; they never talk to a device. It records a proposal
  from the closed catalog, evaluates the 13 controls and returns
  ``{"proposal_id", "status", "denied_controls"}``. Approval or autonomous
  queueing still re-runs all 13 controls in the responder before execution.
* :func:`incidents_for_assets` - open incidents touching assets.

Everything is tenant-bound; the caller commits.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ... import modules
from ...db import set_tenant
from ...services import audit
from . import actions
from .incident import timeline_add
from .models import SentinelAction, SentinelIncident, SentinelPolicy

log = logging.getLogger("veyrs.sentinel")
UTC = dt.timezone.utc
MODULE_KEY = "sentinel"


def _audit(session: Session, org_id: uuid.UUID, action: str, object_type: str, object_id: Any,
           label: str | None, changes: dict, actor: str = "sentinel",
           actor_id: uuid.UUID | None = None, correlation_id: str | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, organization_id=org_id, actor_id=actor_id,
                 actor_label=actor, changes=changes, correlation_id=correlation_id)


def _incident(session: Session, org_id: uuid.UUID, ref: Any) -> SentinelIncident | None:
    if not ref:
        return None
    try:
        row = session.get(SentinelIncident, uuid.UUID(str(ref)))
        if row is not None and row.organization_id == org_id:
            return row
    except ValueError:
        pass
    return session.execute(select(SentinelIncident).where(
        SentinelIncident.organization_id == org_id,
        SentinelIncident.ref == str(ref))).scalar_one_or_none()


def _params_for(incident: SentinelIncident | None, action_type: str, target: str,
                extra: dict | None) -> dict:
    p = dict(extra or {})
    if incident is not None:
        p.setdefault("device_id", str(incident.device_id) if incident.device_id else None)
        p.setdefault("policy", incident.policy)
        p.setdefault("product", incident.product)
        p.setdefault("src_ip", incident.src_ip)
        p.setdefault("equipment", incident.equipment)
    if action_type == "block_ip":
        p["ip"] = target
    elif action_type == "block_country":
        p["country"] = target
    elif action_type == "tune_signature" and incident is not None:
        ctx = incident.context or {}
        p["exception_draft"] = {
            "policy": incident.policy, "signature_id": ctx.get("signature_id"),
            "attack_family": incident.attack_family,
            "note": "Drafted from the events as the device reported them. Review before "
                    "creating an exception: an exception stops the WAF from acting."}
    return p


def propose(session: Session, org_id: uuid.UUID, *, action_type: str,
            incident: SentinelIncident | None, target: str, by: str,
            source_kind: str = "sentinel", source_id: str | None = None,
            reason: str = "", evidence: dict | None = None, params: dict | None = None,
            autoqueue: bool = False, actor_id: uuid.UUID | None = None) -> SentinelAction:
    """Record a proposal (or return the live one), with its 13 control verdicts.

    Written whether or not the controls pass: "Sentinel wanted to do X and was
    refused because Y" is the record needed to tune autonomy. Written ONCE per
    live (target, action[, incident]) - the sweep re-proposes every 3 minutes.
    ``autoqueue`` is level 3: queued without a human ONLY when every control
    passes at an effective autonomous level. It never raises a level.
    """
    live = actions.existing_live(session, org_id, action_type=action_type, target=target,
                                 incident_id=incident.id if incident else None)
    if live is not None:
        return live
    if by == "policy_engine" and incident is not None:
        # Never an automatic retry: once this exact decision failed or was judged
        # ineffective, only a person may propose it again.
        prior = session.execute(select(SentinelAction).where(
            SentinelAction.organization_id == org_id, SentinelAction.incident_id == incident.id,
            SentinelAction.action_type == action_type, SentinelAction.target == target,
            (SentinelAction.effect == "ineffective")
            | (SentinelAction.status == SentinelAction.STATUS_FAILED))
            .order_by(SentinelAction.created_at.desc())).scalars().first()
        if prior is not None:
            return prior
    if incident is not None and incident.device_id is None:
        dev = actions.device_for(session, org_id, incident)
        if dev is not None:
            incident.device_id = dev.id
    p = _params_for(incident, action_type, target, params)
    if actor_id is not None:
        p["proposed_by_id"] = str(actor_id)
    verdict = actions.evaluate(session, org_id, action_type=action_type, incident=incident,
                               target=target, params=p, phase="proposal")
    ttl = int(verdict.get("ttl_minutes") or 0)
    now = dt.datetime.now(UTC)
    ev = dict(evidence or {})
    if incident is not None:
        ev.setdefault("incident", {"id": str(incident.id), "ref": incident.ref,
                                   "score": incident.score, "factors": incident.score_factors})
    row = SentinelAction(
        organization_id=org_id, incident_id=incident.id if incident else None,
        correlation_id=f"{incident.ref if incident else source_kind}:{action_type}:{target}"[:80],
        action_type=action_type, target=target or "-",
        device_id=uuid.UUID(p["device_id"]) if p.get("device_id") else None,
        params=p, level=int(verdict.get("level") or 0), status=SentinelAction.STATUS_PROPOSED,
        proposed_by=by[:200], source_kind=source_kind[:40], source_id=(source_id or None),
        reason=reason or (actions.CATALOG[action_type].summary if action_type in actions.CATALOG
                          else ""),
        evidence=ev, policy_snapshot=verdict.get("policy") or {}, checks=verdict["checks"],
        detail=verdict["reason"],
        expires_at=(now + dt.timedelta(minutes=ttl)) if ttl else None)
    session.add(row)
    session.flush()
    _audit(session, org_id, "sentinel.proposal.created", "sentinel_action", row.id,
           f"{action_type} {target}",
           {"action_type": action_type, "target": target, "incident": ev.get("incident"),
            "source_kind": source_kind, "source_id": source_id, "level": row.level,
            "policy": row.policy_snapshot}, actor=by, actor_id=actor_id,
           correlation_id=row.correlation_id)
    _audit(session, org_id, "sentinel.controls.evaluated", "sentinel_action", row.id,
           f"{action_type} {target}", {"phase": "proposal", "allowed": verdict["allowed"],
                                       "checks": verdict["checks"]},
           actor="sentinel:controls", correlation_id=row.correlation_id)
    if not verdict["allowed"]:
        _audit(session, org_id, "sentinel.proposal.denied", "sentinel_action", row.id,
               f"{action_type} {target}", {"denied_controls": verdict["denied_controls"],
                                           "reason": verdict["reason"]},
               actor="sentinel:controls", correlation_id=row.correlation_id)
    elif autoqueue and row.level >= SentinelPolicy.LEVEL_AUTONOMOUS:
        row.status = SentinelAction.STATUS_QUEUED
        row.approved_by_label = "policy_engine:autonomous"
        row.approved_at = now
        row.detail = f"queued autonomously: {verdict['reason']} (level {row.level})"
        _audit(session, org_id, "sentinel.action.authorized", "sentinel_action", row.id,
               f"{action_type} {target}", {"by": "policy_engine:autonomous",
                                           "level": row.level},
               actor="sentinel:policy_engine", correlation_id=row.correlation_id)
    if incident is not None:
        timeline_add(session, incident, "action",
                     f"Proposed {action_type} on {target}: "
                     + ("queued autonomously" if row.status == "queued" else
                        "all controls passed, awaiting approval" if verdict["allowed"] else
                        f"denied ({verdict['reason']})"))
    return row


class SelfApproval(ValueError):
    pass


def _another_approver(session: Session, org_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    from ...models import User
    from ...security.deps import effective_permissions

    others = session.execute(select(User).where(
        User.organization_id == org_id, User.id != user_id, User.is_active.is_(True),
        User.deleted_at.is_(None))).scalars()
    return any(u.is_superuser or "sentinel:write" in effective_permissions(session, u)
               for u in others)


def approve(session: Session, org_id: uuid.UUID, row: SentinelAction, *, actor: str,
            actor_id: uuid.UUID | None = None, note: str = "") -> dict:
    """An operator's consent ENQUEUES; the responder re-checks all 13 controls.

    Whoever proposed an action may approve it only where nobody else could: an
    installation run by one person must still be able to contain an attack.
    """
    if row.status != SentinelAction.STATUS_PROPOSED:
        raise ValueError(f"only a proposed action can be approved (it is {row.status})")
    own = actor_id is not None and (
        (row.params or {}).get("proposed_by_id") == str(actor_id)
        or row.proposed_by == f"user:{actor}")        # proposed before the id was stored
    if own and _another_approver(session, org_id, actor_id):
        raise SelfApproval("the person who proposed this action cannot approve it: "
                           "another Sentinel approver must decide")
    incident = session.get(SentinelIncident, row.incident_id) if row.incident_id else None
    verdict = actions.evaluate(session, org_id, action_type=row.action_type, incident=incident,
                               target=row.target, params=row.params, phase="proposal",
                               exclude_action_id=row.id)
    _audit(session, org_id, "sentinel.controls.evaluated", "sentinel_action", row.id,
           f"{row.action_type} {row.target}", {"phase": "approval", "allowed": verdict["allowed"],
                                               "checks": verdict["checks"]},
           actor="sentinel:controls", correlation_id=row.correlation_id)
    row.checks = verdict["checks"]
    if verdict["allowed"]:
        row.status = SentinelAction.STATUS_QUEUED
        row.approved_by_label, row.approved_at = actor, dt.datetime.now(UTC)
        row.detail = "approved and queued: the responder re-checks every control and the device"
        _audit(session, org_id, "sentinel.action.authorized", "sentinel_action", row.id,
               f"{row.action_type} {row.target}", {"by": actor, "note": note,
                                               "own_proposal": own},
               actor=actor, actor_id=actor_id, correlation_id=row.correlation_id)
    else:
        row.status = SentinelAction.STATUS_REJECTED
        row.detail = f"refused by the controls at approval: {verdict['reason']}"
        _audit(session, org_id, "sentinel.action.denied", "sentinel_action", row.id,
               f"{row.action_type} {row.target}",
               {"by": actor, "denied_controls": verdict["denied_controls"],
                "reason": verdict["reason"]}, actor=actor, actor_id=actor_id,
               correlation_id=row.correlation_id)
    if incident is not None:
        timeline_add(session, incident, "action", f"{row.action_type} {row.target}: {row.detail} "
                                                  f"(decision by {actor})")
    return {"status": row.status, "allowed": verdict["allowed"],
            "denied_controls": verdict["denied_controls"], "reason": verdict["reason"]}


def reject(session: Session, org_id: uuid.UUID, row: SentinelAction, *, actor: str,
           actor_id: uuid.UUID | None = None, note: str = "") -> None:
    if row.status not in (SentinelAction.STATUS_PROPOSED, SentinelAction.STATUS_QUEUED,
                          SentinelAction.STATUS_APPROVED):
        raise ValueError(f"an action that is {row.status} cannot be rejected")
    row.status = SentinelAction.STATUS_REJECTED
    row.detail = f"rejected by {actor}" + (f": {note}" if note else "")
    _audit(session, org_id, "sentinel.action.rejected", "sentinel_action", row.id,
           f"{row.action_type} {row.target}", {"by": actor, "note": note}, actor=actor,
           actor_id=actor_id, correlation_id=row.correlation_id)
    if row.incident_id:
        inc = session.get(SentinelIncident, row.incident_id)
        if inc is not None:
            timeline_add(session, inc, "action", f"{row.action_type} {row.target} rejected by {actor}")


def request_rollback(session: Session, org_id: uuid.UUID, row: SentinelAction, *, actor: str,
                     actor_id: uuid.UUID | None = None, reason: str = "") -> None:
    """Ask the responder to undo an applied action now (the API cannot touch a device)."""
    if row.status != SentinelAction.STATUS_APPLIED:
        raise ValueError("only an applied action can be rolled back")
    p = dict(row.params or {})
    p["rollback_requested"] = {"by": actor, "at": dt.datetime.now(UTC).isoformat(),
                               "reason": reason}
    row.params = p
    _audit(session, org_id, "sentinel.rollback.requested", "sentinel_action", row.id,
           f"{row.action_type} {row.target}", {"by": actor, "reason": reason}, actor=actor,
           actor_id=actor_id, correlation_id=row.correlation_id)


# ---------------------------------------------------------------------------
# cross-module contracts
# ---------------------------------------------------------------------------
def propose_action(session: Session, org_id: uuid.UUID, *, action: str, target: str, reason: str,
                   evidence: dict | None, requested_by_label: str, source_kind: str,
                   source_id: str | None) -> dict:
    """The ONLY write path to infrastructure for other modules (see module docstring)."""
    if not modules.is_enabled(MODULE_KEY):
        return {"proposal_id": None, "status": "module_disabled", "denied_controls": []}
    set_tenant(session, org_id)
    if action not in actions.CATALOG:
        return {"proposal_id": None, "status": "unknown_action", "denied_controls": ["catalog"]}
    actions.ensure_policies(session, org_id)
    incident = None
    if source_kind in ("sentinel", "sentinel_incident"):
        incident = _incident(session, org_id, source_id)
    if incident is None and action == "block_ip":
        incident = session.execute(select(SentinelIncident).where(
            SentinelIncident.organization_id == org_id, SentinelIncident.src_ip == target,
            SentinelIncident.status.in_(SentinelIncident.LIVE))
            .order_by(SentinelIncident.score.desc())).scalars().first()
    row = propose(session, org_id, action_type=action, incident=incident, target=target,
                  by=f"{source_kind}:{requested_by_label}"[:200], source_kind=source_kind,
                  source_id=source_id, reason=reason, evidence=evidence)
    return {"proposal_id": str(row.id), "status": row.status,
            "denied_controls": [c["control"] for c in row.checks or [] if c["status"] != "pass"]}


def incident_summary(inc: SentinelIncident) -> dict:
    return {"id": str(inc.id), "ref": inc.ref, "status": inc.status, "score": inc.score,
            "band": inc.band, "severity": inc.severity, "attack_family": inc.attack_family,
            "src_ip": inc.src_ip, "equipment": inc.equipment,
            "first_seen": inc.first_seen.isoformat(), "last_seen": inc.last_seen.isoformat()}


def incidents_for_assets(session: Session, org_id: uuid.UUID, asset_ids) -> dict:  # noqa: ANN001
    """{asset_id: [open incident summaries]} - empty while the module is off."""
    if not modules.is_enabled(MODULE_KEY) or not asset_ids:
        return {}
    set_tenant(session, org_id)
    wanted = {str(a) for a in asset_ids}
    out: dict = {}
    rows = session.execute(select(SentinelIncident).where(
        SentinelIncident.organization_id == org_id,
        SentinelIncident.status.in_(SentinelIncident.LIVE))
        .order_by(SentinelIncident.score.desc()).limit(1000)).scalars()
    for inc in rows:
        for a in inc.related_assets or []:
            aid = str(a.get("id"))
            if aid in wanted:
                out.setdefault(aid, []).append(incident_summary(inc))
    return out


def active_incident_factor(session: Session, org_id: uuid.UUID, findings: list) -> dict:
    """Priority factor ``active_incident``: a finding on an asset under live attack.

    +15 when an open incident on the asset scores in the recommend band or
    above, +8 in the investigate band; nothing below. Evidence names the
    incidents so an analyst can open them.
    """
    from ...services.priority_factors import Contribution

    by_asset = incidents_for_assets(session, org_id, {f.asset_id for f in findings})
    out = {}
    for f in findings:
        incs = [i for i in by_asset.get(str(f.asset_id), []) if i["score"] >= 40]
        if not incs:
            continue
        top = max(i["score"] for i in incs)
        out[f.id] = Contribution(
            points=15.0 if top >= 70 else 8.0,
            label=f"Active Sentinel incident on this asset (score {top})",
            evidence={"incidents": [{"ref": i["ref"], "score": i["score"],
                                     "attack_family": i["attack_family"]} for i in incs[:5]]},
            confidence="observed")
    return out
