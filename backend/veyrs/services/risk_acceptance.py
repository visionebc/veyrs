"""Accept the risk of a finding, or of every asset of one CVE (0.108.0).

For the asset that cannot be patched because its vendor ships no more updates.
Accepting names the controls that hold the risk down (the catalogue of
`engines.risk.CONTROL_CREDIT`), re-scores the finding with them and moves its
ticket to `risk_accepted`. The formal request/approve record that covers a list
of findings is `services/engagements`; this is the direct decision of whoever
holds `risk:admin`.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..engines import cvss
from ..engines.risk import CONTROL_CREDIT
from ..models import Asset, Finding, Vulnerability
from ..models.engagement import RiskAcceptance, RiskAcceptanceFinding
from ..models.vulnerability import WORK_STATES
from . import correlation, cvss_environmental
from . import risk as risk_service
from . import sla as sla_service

MIN_REASON = 10


class AcceptanceError(ValueError):
    """The finding cannot be accepted, or its acceptance is not ours to end."""


def check(reason: str, controls: list[str], until: dt.date | None) -> tuple[str, list[str]]:
    """Validate what does not depend on the finding, once per request."""
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON:
        raise ValueError(f"explain the decision in at least {MIN_REASON} characters")
    unknown = sorted(set(controls) - set(CONTROL_CREDIT))
    if unknown:
        raise ValueError(f"unknown compensating control: {', '.join(unknown)}")
    if until is not None and until < dt.date.today():
        raise ValueError("the review date is in the past")
    return reason, sorted(set(controls))


def formal_acceptance(session: Session, finding: Finding) -> RiskAcceptance | None:
    """The approved acceptance record that governs this finding, if one does."""
    return session.execute(
        select(RiskAcceptance).join(RiskAcceptanceFinding,
                                    RiskAcceptanceFinding.acceptance_id == RiskAcceptance.id)
        .where(RiskAcceptanceFinding.finding_id == finding.id, RiskAcceptance.state == "active")
    ).scalars().first()


def rescore_with_controls(session: Session, finding: Finding, *, controls: list[str], reason: str,
                          user_id: uuid.UUID | None, user_label: str, profile=None,
                          why: str = "environmental CVSS re-score") -> dict[str, Any]:
    """Environmental re-score from the controls, then the risk engine.

    An analyst's earlier re-score is completed, never overwritten: its metrics,
    its AI record and a KEV-floor exception that still runs are kept. A finding
    with no CVSS vector is only re-scored by the engine.
    """
    before = finding.risk_score
    current = finding.environmental or {}
    offered = cvss_environmental.bases(finding, cvss_environmental._cve(session, finding))
    base = next((b for b in offered if b["vector"] == current.get("base_vector")),
                offered[0] if offered else None)
    if base is not None and controls:
        names = set(cvss_environmental.env_metrics(base["version"]))
        kept = ({k: v for k, v in cvss_environmental._parse(current["vector"]).items()
                 if k in names} if current.get("base_vector") == base["vector"] else {})
        every = sorted(set(controls) | set(current.get("controls") or []))
        suggested, _ = cvss_environmental.suggest(
            session.get(Asset, finding.asset_id), every, base["version"], base["vector"])
        record = cvss_environmental.apply(
            session, finding, base_vector=base["vector"], metrics={**suggested, **kept},
            controls=every, reason=reason, user_id=user_id, user_label=user_label)
        finding.environmental = {**record, "ai": current.get("ai"),
                                 "floor_exception": current.get("floor_exception")}
    risk_service.score_finding(session, finding, profile=profile, reason=why)
    return {"finding_id": str(finding.id), "risk_before": before, "risk_after": finding.risk_score}


def accept(session: Session, finding: Finding, *, reason: str, controls: list[str],
           until: dt.date | None, user_id: uuid.UUID | None, user_label: str,
           profile=None) -> dict[str, Any]:
    """Accept, re-score, park the ticket. On an accepted finding: change the terms."""
    again = finding.state == "accepted_risk"
    if again:
        formal = formal_acceptance(session, finding)
        if formal is not None:
            raise AcceptanceError(f"this finding is covered by the risk acceptance "
                                  f"'{formal.name}'; change it there")
    elif finding.state not in WORK_STATES:
        raise AcceptanceError(f"a finding in state {finding.state} has no open risk to accept")
    details = {"origin": "operator", "via": "accept_risk", "controls": controls,
               "accepted_until": until.isoformat() if until else None}
    # Before the transition: it writes them on the ticket.
    finding.accepted_by_id = user_id
    finding.accepted_reason = reason
    finding.accepted_until = until
    finding.accepted_controls = controls
    if again:
        correlation.record_event(session, finding, "risk_acceptance_changed", actor_id=user_id,
                                 actor_label=user_label, details={**details, "note": reason})
        correlation.close_tickets(session, finding, fixed=False, reason=reason,
                                  actor_id=user_id, actor_label=user_label)
    else:
        correlation.advance(session, finding, "accepted_risk", actor_id=user_id,
                            actor_label=user_label, note=reason, details=details)
    return rescore_with_controls(session, finding, controls=controls, reason=reason,
                                 user_id=user_id, user_label=user_label, profile=profile,
                                 why="risk accepted")


def withdraw(session: Session, finding: Finding, *, reason: str, user_id: uuid.UUID | None,
             user_label: str) -> Finding:
    """End an acceptance early: the finding and its ticket are work again."""
    if finding.state != "accepted_risk":
        raise AcceptanceError("the risk of this finding is not accepted")
    formal = formal_acceptance(session, finding)
    if formal is not None:
        raise AcceptanceError(f"this finding is covered by the risk acceptance "
                              f"'{formal.name}'; revoke it there")
    correlation.transition(session, finding, "triaged", actor_id=user_id, actor_label=user_label,
                           note=reason, details={"origin": "operator", "via": "withdraw_acceptance"})
    finding.accepted_by_id = None
    finding.accepted_reason = None
    finding.accepted_until = None
    finding.accepted_controls = None
    # Counted from the original detection: an acceptance is not a fresh deadline.
    sla_service.apply_sla(session, finding, force=True)
    risk_service.score_finding(
        session, finding, reason="risk acceptance withdrawn",
        profile=risk_service.resolve_profile(session, finding.organization_id))
    session.flush()
    return finding


def rollup(session: Session, vulnerability_id: uuid.UUID) -> None:
    vulnerability = session.get(Vulnerability, vulnerability_id)
    if vulnerability is not None:
        risk_service.rollup_vulnerability(session, vulnerability)
