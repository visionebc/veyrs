"""CVE -> product -> asset correlation, and the finding lifecycle it produces.

This is the module that makes VEYRS a risk platform rather than a CVE viewer:
it turns a global vulnerability record into a per-asset, per-tenant Finding with
an owner, a risk score and a deadline.

The chain implemented here mirrors spec section 41:

    CVE -> CPE match -> Product -> AssetProduct -> Asset
        -> Vulnerability (tenant view of the CVE)
        -> Finding (one per affected asset)
        -> risk score -> assignment -> SLA

Two invariants matter more than anything else:

1. **Idempotence.** Re-running correlation for the same CVE must update existing
   findings, never create a second one. `Finding.dedupe_key` is the identity.
2. **No speculative findings.** An asset is only affected if we know which
   version it runs *and* that version falls inside the CVE's range. Missing
   inventory data produces no finding -- see `versions.in_range`.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import uuid
from typing import Any, Iterable, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import (
    Asset, AssetProduct, AssignmentRule, Cve, CveCpeMatch, Finding, FindingEvent,
    OPEN_STATES, Product, Team, Vendor, Vulnerability, can_transition,
)
from ..models.vulnerability import CLOSED_STATES, EXTENDED_STATES, OBSERVED_FIX_FROM, can_observe_fix
from . import dedupe as dedupe_service
from . import risk as risk_service
from . import sla as sla_service
from .intelligence import severity_for_score
from .versions import in_range, parse_cpe23

#: States that assert "this is fixed". Re-detecting a finding in one of these is
#: a regression and must put it back in the queue.
REOPENABLE_STATES = {"remediated", "verified", "closed"}

# --------------------------------------------------------------------------
# Identity
# --------------------------------------------------------------------------


def dedupe_key(
    *,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
    vuln_ref: str,
    port: int | None = None,
    protocol: str | None = None,
    path: str | None = None,
) -> str:
    """Stable identity for a finding - the `legacy` deduplication algorithm.

    Deliberately includes port/protocol/path: the same CVE on :443 and :8443 of
    one host are two remediation items for the operator, and collapsing them
    would silently close one when the other is fixed.

    The implementation now lives in `services/dedupe.legacy_key` so that the
    configurable algorithms and this one cannot drift apart. This wrapper is
    kept because it is the identity every finding created before the dedupe
    engine existed already carries, and because the CVE correlation path (which
    has no scanner and therefore no registered config) still uses it.
    """
    return dedupe_service.legacy_key(
        organization_id=organization_id, asset_id=asset_id, vuln_ref=vuln_ref,
        port=port, protocol=protocol, path=path,
    )


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------


def match_covers(version: str | None, match: CveCpeMatch) -> bool:
    """Does one CPE applicability row cover `version`?

    The single decision "this range hits this version". It is a function of its
    own so that anything else asking the question -- the fix plan asks it of
    every candidate upgrade target -- uses exactly the rule that produced the
    finding. Two copies of this test would be two answers to "is 7.2.5 still
    vulnerable", and the operator would get the wrong one in a maintenance
    window.

    A CPE that pins an exact version (`...:7.2.4:...`) matches that version
    only; a wildcard version defers to the start/end bounds.
    """
    parsed = parse_cpe23(match.cpe23) or {}
    exact = parsed.get("version")
    return in_range(
        version,
        start_including=match.version_start_including,
        start_excluding=match.version_start_excluding,
        end_including=match.version_end_including,
        end_excluding=match.version_end_excluding,
        exact=exact if exact not in ("*", "-", "", None) else None,
    )


def affected_installations(
    session: Session, organization_id: uuid.UUID, cve: Cve, asset: Asset | None = None
) -> list[tuple[Asset, AssetProduct, CveCpeMatch]]:
    """Which of this tenant's installed products does the CVE actually hit? With
    ``asset``, only what is installed on that one."""
    matches = session.execute(
        select(CveCpeMatch).where(
            CveCpeMatch.cve_id == cve.id, CveCpeMatch.vulnerable.is_(True)
        )
    ).scalars().all()
    if not matches:
        return []

    by_product: dict[uuid.UUID, list[CveCpeMatch]] = {}
    for match in matches:
        if match.product_id is not None:
            by_product.setdefault(match.product_id, []).append(match)
    if not by_product:
        return []

    rows = session.execute(
        select(AssetProduct, Asset)
        .join(Asset, Asset.id == AssetProduct.asset_id)
        .where(
            AssetProduct.organization_id == organization_id,
            AssetProduct.product_id.in_(list(by_product.keys())),
            Asset.is_active.is_(True),
            Asset.deleted_at.is_(None),
            *([Asset.id == asset.id] if asset is not None else []),
        )
    ).all()

    hits: list[tuple[Asset, AssetProduct, CveCpeMatch]] = []
    for installation, asset in rows:
        for match in by_product.get(installation.product_id, []):
            if match_covers(installation.version, match):
                hits.append((asset, installation, match))
                break
    return hits


# --------------------------------------------------------------------------
# Assignment (spec section 10)
# --------------------------------------------------------------------------


def assignment_context(
    session: Session, asset: Asset, installation: AssetProduct | None, cve: Cve | None
) -> dict[str, Any]:
    """Flat dict the declarative assignment rules are evaluated against."""
    product = vendor = None
    if installation is not None:
        product = session.get(Product, installation.product_id)
        if product is not None:
            vendor = session.get(Vendor, product.vendor_id)
    return {
        "asset_type": asset.asset_type,
        "asset_criticality": asset.criticality,
        "asset_environment": asset.environment,
        "asset_exposure": asset.exposure,
        "asset_tags": list(asset.tags or []),
        "asset_location": asset.location,
        "business_service_id": str(asset.business_service_id) if asset.business_service_id else None,
        "product": product.name if product else None,
        "product_normalized": product.normalized_name if product else None,
        "product_type": product.product_type if product else None,
        "vendor": vendor.name if vendor else None,
        "vendor_normalized": vendor.normalized_name if vendor else None,
        "kev": bool(cve.kev) if cve else False,
        "cwe_ids": list(cve.cwe_ids or []) if cve else [],
    }


def rule_matches(conditions: dict, context: dict) -> bool:
    """Flat AND-map evaluation.

    A condition whose field is unknown to the context returns False rather than
    being ignored -- a typo in a rule must not silently widen its scope.
    """
    for field, expected in (conditions or {}).items():
        if field not in context:
            return False
        actual = context[field]
        if isinstance(expected, list):
            if isinstance(actual, list):
                if not set(map(_fold, actual)) & set(map(_fold, expected)):
                    return False
            elif _fold(actual) not in {_fold(v) for v in expected}:
                return False
        elif isinstance(expected, bool):
            if bool(actual) is not expected:
                return False
        elif isinstance(actual, list):
            if _fold(expected) not in set(map(_fold, actual)):
                return False
        elif _fold(actual) != _fold(expected):
            return False
    return True


def _fold(value: Any) -> Any:
    return value.strip().lower() if isinstance(value, str) else value


def resolve_assignment(
    session: Session,
    organization_id: uuid.UUID,
    context: dict,
) -> tuple[uuid.UUID | None, uuid.UUID | None, str | None]:
    """First matching rule wins. Returns (team_id, user_id, reason)."""
    rules = session.execute(
        select(AssignmentRule)
        .where(
            AssignmentRule.organization_id == organization_id,
            AssignmentRule.is_enabled.is_(True),
        )
        .order_by(AssignmentRule.priority, AssignmentRule.created_at)
    ).scalars().all()
    for rule in rules:
        if rule_matches(rule.conditions, context):
            rule.match_count += 1
            rule.last_matched_at = dt.datetime.now(dt.timezone.utc)
            return rule.team_id, rule.user_id, f"rule:{rule.name}"

    # Fall back to the asset's own ownership before giving up: an unassigned
    # critical finding is worse than one routed to a plausible owner.
    return None, None, None


#: What `apply_assignment` records when the team came from the asset itself.
ASSET_OWNER_REASON = "asset owner"


def apply_assignment(session: Session, finding: Finding, *, actor: str = "system") -> bool:
    """Assign a finding to a team/user. Returns True if anything changed."""
    asset = session.get(Asset, finding.asset_id)
    if asset is None:
        return False
    installation = (
        session.get(AssetProduct, finding.asset_product_id)
        if finding.asset_product_id else None
    )
    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    cve = (
        session.get(Cve, vulnerability.cve_id)
        if vulnerability is not None and vulnerability.cve_id else None
    )

    context = assignment_context(session, asset, installation, cve)
    team_id, user_id, reason = resolve_assignment(session, finding.organization_id, context)

    if team_id is None and user_id is None and reason is None:
        # Code ownership (CODEOWNERS semantics) before the asset's
        # owner: the team that owns the file fixes the file, not whoever owns
        # the repository asset as a whole.
        from . import appsec as appsec_service

        owner = appsec_service.owner_for_finding(session, finding)
        if owner is not None and owner[0] is not None:
            team_id, reason = owner[0], f"codeowners:{owner[1]}"
    if team_id is None and user_id is None:
        team_id, user_id = asset.team_id, asset.owner_id
        reason = ASSET_OWNER_REASON if (team_id or user_id) else None
    if team_id is None and user_id is None:
        return False

    changed = (finding.assigned_team_id != team_id) or (finding.assigned_user_id != user_id)
    if not changed:
        return False

    finding.assigned_team_id = team_id
    finding.assigned_user_id = user_id
    finding.assignment_reason = reason
    finding.assigned_at = dt.datetime.now(dt.timezone.utc)
    if finding.state in ("new", "triaged", "risk_assessed"):
        # Walks new -> triaged -> risk_assessed -> assigned so the event log
        # shows the full lifecycle rather than an unexplained jump.
        advance(session, finding, "assigned", actor_label=actor, note=reason,
                details={"origin": "assignment", "reason": reason})
    else:
        record_event(session, finding, "assigned", actor_label=actor, details={"reason": reason})
    return True


#: Assets whose findings `reassign_asset_findings` holds in memory at once.
REASSIGN_BATCH = 500


def reassign_asset_findings(
    session: Session, asset_ids: Iterable[uuid.UUID] | None = None, *,
    organization_id: uuid.UUID | None = None, actor: str = "system",
) -> int:
    """Re-run the assignment on the open findings that follow their asset.

    A finding takes its asset's team only when it is processed (import,
    advisory), so an asset given a team afterwards left its findings on no team
    or the old one -- and SLA escalation, workflow "assignee" notifications, the
    ITSM ticket's team, Top teams and the compliance owner signal read
    `assigned_team_id` alone (0.77.0). Touched: findings assigned from the asset,
    and unassigned ones with no reason. A rule, CODEOWNERS, a playbook or a
    person's assignment is kept. Returns how many findings changed.
    """
    from . import autoticket as autoticket_service  # late: autoticket -> ticketing -> here
    from .background_jobs import checkpoint

    stmt = select(Finding).where(
        Finding.state.in_(list(OPEN_STATES)),
        (Finding.assignment_reason == ASSET_OWNER_REASON)
        | (Finding.assignment_reason.is_(None) & Finding.assigned_team_id.is_(None)
           & Finding.assigned_user_id.is_(None)),
    )
    if organization_id is not None:
        stmt = stmt.where(Finding.organization_id == organization_id)
    if asset_ids is None:
        batches = [stmt]
    else:
        # In batches, each flushed (0.110.1): every open finding of a whole estate in
        # memory at once is what a small server cannot give.
        ids = list(asset_ids)
        batches = [stmt.where(Finding.asset_id.in_(ids[i:i + REASSIGN_BATCH]))
                   for i in range(0, len(ids), REASSIGN_BATCH)]

    changed = 0
    for position, batch in enumerate(batches):
        if len(batches) > 1:
            checkpoint(f"giving findings the team of their asset: {position * REASSIGN_BATCH:,} "
                       f"of {len(ids):,} assets")
        for finding in session.execute(batch).scalars().all():
            if apply_assignment(session, finding, actor=actor):
                changed += 1
                # A finding that just gained an owner may now meet the ticket policy.
                autoticket_service.consider(session, finding)
        session.flush()
    return changed


# --------------------------------------------------------------------------
# Lifecycle
# --------------------------------------------------------------------------

_TIMESTAMP_FOR_STATE = {
    "triaged": "triaged_at",
    "assigned": "assigned_at",
    "remediated": "remediated_at",
    "verified": "verified_at",
    "closed": "closed_at",
    # Extended lifecycle (intel_plus): confirming a finding IS its triage.
    "confirmed": "triaged_at",
}


class TransitionError(ValueError):
    """Raised when a lifecycle transition is not permitted."""


def extended_lifecycle_enabled() -> bool:
    """May a finding ENTER one of `EXTENDED_STATES`? Only while `intel_plus` is on.

    Leaving them is always allowed, so switching the module off never strands a
    finding; it only stops new moves into the extended states.
    """
    from .. import modules

    try:
        return modules.is_enabled("intel_plus")
    except KeyError:  # module not installed
        return False


def transition(
    session: Session,
    finding: Finding,
    target: str,
    *,
    actor_id: uuid.UUID | None = None,
    actor_label: str = "system",
    note: str | None = None,
    details: dict | None = None,
) -> Finding:
    """Move a finding through the lifecycle, enforcing the allowed graph.

    `details` is merged into the event so the caller can say WHY the finding
    moved -- which ticket, which workflow, which operator action. The keys
    `from`, `to` and `note` are always this function's own and cannot be
    overridden by a caller. See services/attribution.py for the reader.
    """
    current = finding.state
    if current == target:
        return finding
    if not can_transition(current, target):
        raise TransitionError(f"{current} -> {target} is not an allowed transition")
    if target in EXTENDED_STATES and not extended_lifecycle_enabled():
        raise TransitionError(
            f"{current} -> {target}: the {target!r} state belongs to the extended "
            "lifecycle, which needs the intel_plus module switched on")

    finding.state = target
    stamp = _TIMESTAMP_FOR_STATE.get(target)
    now = dt.datetime.now(dt.timezone.utc)
    if stamp and getattr(finding, stamp, None) is None:
        setattr(finding, stamp, now)
    if target in ("closed", "false_positive", "duplicate") and finding.closed_at is None:
        finding.closed_at = now

    record_event(
        session, finding, "state_changed", actor_id=actor_id, actor_label=actor_label,
        details={**(details or {}), "from": current, "to": target, "note": note},
        from_state=current, to_state=target,
    )
    if target == "remediated":
        sla_service.close_sla(session, finding, met=not finding.sla_breached)
    if current == "accepted_risk":
        from . import ticketing

        ticketing.resume_for_finding(session, finding, actor_id=actor_id, actor_label=actor_label,
                                     reason=note or "the risk acceptance ended")
    if target in CLOSED_STATES:
        close_tickets(session, finding, fixed=target in ("verified", "closed"),
                       reason=note or f"finding {target.replace('_', ' ')}",
                       actor_id=actor_id, actor_label=actor_label)
    session.flush()
    # `finding.state_changed` workflows. Moves made BY a workflow do not fire it
    # (a rule whose step moves a finding would otherwise re-trigger itself
    # forever), nor do the intermediate hops of automatic assignment.
    if (details or {}).get("origin") not in ("workflow", "assignment"):
        from . import workflow as workflow_service  # late: workflow imports this module

        workflow_service.trigger(
            session, finding.organization_id, "finding.state_changed", finding=finding,
            extra={"previous_state": current, "state": target},
        )
    return finding


def path_to(current: str, target: str) -> list[str] | None:
    """Shortest legal sequence of states from `current` to `target`.

    The automated pipeline (score -> assign) must not teleport a finding from
    `new` to `assigned`: the lifecycle in spec section 9 has triage and risk
    assessment in between, and an auditor reading the event log is entitled to
    see them. Rather than weakening the transition graph, automation walks it.
    """
    from ..models import ALLOWED_TRANSITIONS

    if current == target:
        return []
    seen = {current}
    queue: list[tuple[str, list[str]]] = [(current, [])]
    while queue:
        state, trail = queue.pop(0)
        for nxt in sorted(ALLOWED_TRANSITIONS.get(state, set())):
            if nxt in seen:
                continue
            # Never route automation THROUGH a judgement state (confirmed,
            # exploitable, mitigated, reopened): those are claims a person
            # makes, and they must not change the classic automatic paths.
            if nxt in EXTENDED_STATES and nxt != target:
                continue
            route = trail + [nxt]
            if nxt == target:
                return route
            seen.add(nxt)
            queue.append((nxt, route))
    return None


def advance(
    session: Session,
    finding: Finding,
    target: str,
    *,
    actor_id: uuid.UUID | None = None,
    actor_label: str = "system",
    note: str | None = None,
    details: dict | None = None,
) -> Finding:
    """Move to `target` through every intermediate state, or raise."""
    route = path_to(finding.state, target)
    if route is None:
        raise TransitionError(f"{finding.state} -> {target} is unreachable")
    for step in route:
        transition(session, finding, step, actor_id=actor_id,
                   actor_label=actor_label, note=note, details=details)
    return finding


def observe_fix(
    session: Session, finding: Finding, event: str, *, details: dict | None = None,
    now: dt.datetime | None = None,
) -> bool:
    """Record that EVIDENCE says this finding is fixed; move it to `remediated`.

    The single path for automation's closures (re-import absence, correlation
    "no longer applicable"), validated against `models.can_observe_fix` rather
    than `ALLOWED_TRANSITIONS`, which describes what a person may do. Returns
    False, and changes nothing, when the finding is not in a state an observed
    fix may leave -- in particular when it already claims a fix, so a later run
    cannot re-fire the closure. The event keeps its caller's name and wording
    (reports match on it); `from`/`to` are always this function's own.
    """
    current = finding.state
    if not can_observe_fix(current):
        return False
    record_event(session, finding, event,
                 details={**(details or {}), "from": current, "to": "remediated"},
                 from_state=current, to_state="remediated")
    finding.state = "remediated"
    finding.remediated_at = now or dt.datetime.now(dt.timezone.utc)
    close_tickets(session, finding, fixed=True, reason=fix_reason(event, details or {}),
                   actor_label=f"automation: {event}")
    return True


#: What a removed asset may not leave behind: open work and standing exceptions to it.
UNRETIRED_STATES = OPEN_STATES | {"accepted_risk", "exception"}


def retire_asset(session: Session, asset: Asset, *, actor_id: uuid.UUID | None = None,
                 actor_label: str = "system") -> int:
    """The asset was removed: close its live findings, and with them their tickets.

    `closed`, not `remediated`: nobody fixed anything and there is nothing left
    to verify, so `remediated_at` stays empty and MTTR does not count it. The
    finding, its acceptance and its ticket stay as the record.
    """
    rows = session.execute(select(Finding).where(
        Finding.organization_id == asset.organization_id, Finding.asset_id == asset.id,
        Finding.state.in_(tuple(UNRETIRED_STATES)),
    )).scalars().all()
    now = dt.datetime.now(dt.timezone.utc)
    for finding in rows:
        current = finding.state
        record_event(session, finding, "asset_removed", actor_id=actor_id, actor_label=actor_label,
                     details={"origin": "asset_removed", "asset": asset.name,
                              "asset_id": str(asset.id), "from": current, "to": "closed"},
                     from_state=current, to_state="closed")
        finding.state = "closed"
        finding.closed_at = now
        close_tickets(session, finding, fixed=True, reason=f"asset {asset.name} was removed",
                      actor_id=actor_id, actor_label=actor_label)
    session.flush()
    for vulnerability in session.execute(select(Vulnerability).where(
            Vulnerability.id.in_({f.vulnerability_id for f in rows}))).scalars().all():
        risk_service.rollup_vulnerability(session, vulnerability)
    return len(rows)


def retire_deleted_assets(session: Session, organization_id: uuid.UUID) -> int:
    """Assets deleted before 0.108.0, or by a path that did not retire them."""
    left = session.execute(select(Asset).where(
        Asset.organization_id == organization_id, Asset.deleted_at.is_not(None),
        Asset.id.in_(select(Finding.asset_id).where(
            Finding.organization_id == organization_id,
            Finding.state.in_(tuple(UNRETIRED_STATES)))),
    )).scalars().all()
    return sum(retire_asset(session, asset, actor_label="maintenance") for asset in left)


def fix_reason(event: str, details: dict) -> str:
    """One readable line for the ticket: why the evidence says this is fixed."""
    parts = [str(details.get("reason") or event.replace("_", " "))]
    if details.get("cve"):
        parts.append(str(details["cve"]))
    if "installed_version" in details:
        parts.append(f"installed version now {details['installed_version']}"
                     if details["installed_version"] else "product no longer installed")
    if details.get("scanner"):
        parts.append(f"scanner {details['scanner']}"
                     + (f" ({details['test_title']})" if details.get("test_title") else ""))
    if details.get("consecutive_absences"):
        parts.append(f"{details['consecutive_absences']} consecutive scans without it")
    return "; ".join(parts)


def close_tickets(session: Session, finding: Finding, *, fixed: bool, reason: str,
                   actor_id: uuid.UUID | None = None, actor_label: str = "system") -> None:
    # Imported late: ticketing imports this module.
    from . import ticketing

    ticketing.close_for_finding(session, finding, fixed=fixed, reason=reason,
                                actor_id=actor_id, actor_label=actor_label)


def record_event(
    session: Session,
    finding: Finding,
    event: str,
    *,
    actor_id: uuid.UUID | None = None,
    actor_label: str = "system",
    details: dict | None = None,
    from_state: str | None = None,
    to_state: str | None = None,
) -> FindingEvent:
    # `from_state`/`to_state` existed on the model from the start and were
    # never written, so "which events changed the state" had to be inferred
    # from per-event JSON. Writing them makes the transition queryable.
    row = FindingEvent(
        organization_id=finding.organization_id, finding_id=finding.id, event=event,
        actor_id=actor_id, actor_label=actor_label, details=details or {},
        from_state=from_state, to_state=to_state,
    )
    session.add(row)
    return row


# --------------------------------------------------------------------------
# Correlation entry points
# --------------------------------------------------------------------------


def insert_vulnerability(session: Session, row: Vulnerability) -> Vulnerability:
    """Insert a new tenant vulnerability, or return the one a concurrent writer
    inserted first.

    The unique key (organization, cve_id, internal_ref) is NULLS NOT DISTINCT
    since 0.41.0, so the loser of a race between two correlators now gets a
    unique violation instead of a silent duplicate row. Inside a savepoint, so
    that violation costs this statement and not the caller's transaction.
    """
    from sqlalchemy.exc import IntegrityError

    try:
        with session.begin_nested():
            session.add(row)
            session.flush()
        return row
    except IntegrityError:
        existing = session.execute(
            select(Vulnerability).where(
                Vulnerability.organization_id == row.organization_id,
                Vulnerability.cve_id.is_(None) if row.cve_id is None
                else Vulnerability.cve_id == row.cve_id,
                Vulnerability.internal_ref.is_(None) if row.internal_ref is None
                else Vulnerability.internal_ref == row.internal_ref,
            )
        ).scalars().first()
        if existing is None:
            raise
        return existing


def ensure_vulnerability(
    session: Session, organization_id: uuid.UUID, cve: Cve
) -> Vulnerability:
    """The tenant's view of a global CVE. One row per (org, cve)."""
    row = session.execute(
        select(Vulnerability).where(
            Vulnerability.organization_id == organization_id,
            Vulnerability.cve_id == cve.id,
        )
    ).scalars().first()
    score = cve.best_cvss_score
    vector = cve.cvss4_vector or cve.cvss3_vector or cve.cvss2_vector
    version = "4.0" if cve.cvss4_vector else ("3.1" if cve.cvss3_vector else
                                              ("2.0" if cve.cvss2_vector else None))
    if row is None:
        row = insert_vulnerability(session, Vulnerability(
            organization_id=organization_id, cve_id=cve.id,
            title=cve.title or cve.id,
            description=cve.description, source=cve.source, state="new",
        ))
    row.severity = cve.cvss4_severity or cve.cvss3_severity or severity_for_score(score)
    row.cvss_score = score
    row.cvss_vector = vector
    row.cvss_version = version
    row.epss_score = cve.epss_score
    row.epss_percentile = cve.epss_percentile
    row.kev = bool(cve.kev)
    if not row.description and cve.description:
        row.description = cve.description
    session.flush()
    return row


def ensure_finding(
    session: Session,
    *,
    organization_id: uuid.UUID,
    vulnerability: Vulnerability,
    asset: Asset,
    installation: AssetProduct | None = None,
    title: str | None = None,
    detail: str | None = None,
    recommendation: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    path: str | None = None,
    scanner: str | None = None,
    scanner_plugin_id: str | None = None,
    evidence: dict | None = None,
    import_run_id: uuid.UUID | None = None,
    identity: "dedupe_service.Identity | None" = None,
) -> tuple[Finding, bool]:
    """Create or refresh the finding for (asset, vulnerability, location).

    `identity` lets an importer supply a deduplication identity computed under
    the scanner's registered algorithm. Omitted (the CVE correlation path, and
    every pre-existing caller) it falls back to the legacy key, so behaviour is
    unchanged for anything that does not opt in.
    """
    if identity is None:
        identity = dedupe_service.Identity(
            algorithm=dedupe_service.LEGACY,
            dedupe_key=dedupe_key(
                organization_id=organization_id, asset_id=asset.id,
                vuln_ref=vulnerability.cve_id or str(vulnerability.id),
                port=port, protocol=protocol, path=path,
            ),
        )
    now = dt.datetime.now(dt.timezone.utc)
    row = dedupe_service.find_existing(
        session, organization_id=organization_id, identity=identity, scanner=scanner,
        vulnerability_id=vulnerability.id,
    )

    created = row is None
    if created:
        row = Finding(
            organization_id=organization_id, vulnerability_id=vulnerability.id,
            asset_id=asset.id,
            asset_product_id=installation.id if installation else None,
            dedupe_key=identity.dedupe_key,
            dedupe_algorithm=identity.algorithm,
            dedupe_revision=identity.revision,
            unique_id_from_tool=identity.unique_id,
            state="new",
            title=title or vulnerability.title,
            detected_at=now, first_seen_at=now,
            port=port, protocol=protocol, path=path,
        )
        session.add(row)
        session.flush()
        record_event(session, row, "detected", details={"scanner": scanner})
    elif row.state in REOPENABLE_STATES:
        # Seen again after we believed it fixed: a regression, not a duplicate.
        # Keyed on the *state*, not on `closed_at` -- `remediated` never sets
        # closed_at, so checking that column meant remediated findings could
        # never reopen and a failed patch would silently vanish from the queue.
        # The detail is what lets attribution answer "seen again by WHAT":
        # the import run (-> file, scan test, uploader), and for the
        # correlation path the installed version that matched again.
        record_event(session, row, "reopened", details={
            "origin": "correlation" if scanner == "veyrs-correlation" else "rescan",
            "from": row.state, "to": "new",
            "previous_state": row.state, "scanner": scanner,
            "previously_remediated_at":
                row.remediated_at.isoformat() if row.remediated_at else None,
            "previously_closed_at": row.closed_at.isoformat() if row.closed_at else None,
            "import_run_id": str(import_run_id) if import_run_id else None,
            "asset_product_id": (
                str(installation.id) if installation is not None
                else (str(row.asset_product_id) if row.asset_product_id else None)
            ),
            "installed_version": installation.version if installation is not None else None,
            "cpe23": (evidence or {}).get("cpe23"),
        }, from_state=row.state, to_state="new")
        row.state = "new"
        row.closed_at = None
        row.remediated_at = None
        row.verified_at = None
        row.sla_breached = False
        row.sla_breached_at = None
        row.escalation_level = 0
        row.detected_at = now  # the SLA clock restarts for the regression

    row.last_seen_at = now
    # Keep the stored identity current. A tool that starts emitting stable ids
    # mid-life, or a title edit that shifts the hash, must not fork the finding
    # on the NEXT import because the row still carries the old key. Guarded:
    # if another finding already holds the new key this row stays as it is,
    # since a duplicate here is worse than a stale key.
    if row.dedupe_key != identity.dedupe_key:
        clash = session.execute(
            select(Finding.id).where(
                Finding.organization_id == organization_id,
                Finding.dedupe_key == identity.dedupe_key,
                Finding.id != row.id,
            )
        ).scalars().first()
        if clash is None:
            row.dedupe_key = identity.dedupe_key
            row.dedupe_algorithm = identity.algorithm
            row.dedupe_revision = identity.revision
    if identity.unique_id and row.unique_id_from_tool != identity.unique_id:
        row.unique_id_from_tool = identity.unique_id
    if not created and row.vulnerability_id != vulnerability.id and vulnerability.cve_id:
        # The finding was created while its CVE was unknown and hangs off a
        # provisional vulnerability; now the CVE exists, it follows the CVE so
        # it gets NVD/EPSS/KEV. Only from a provisional one: a finding already
        # on a CVE is never moved to another by a scanner's say-so.
        previous = session.get(Vulnerability, row.vulnerability_id)
        if previous is not None and previous.cve_id is None:
            record_event(session, row, "relinked", details={
                "from_vulnerability_id": str(previous.id), "cve": vulnerability.cve_id,
                "import_run_id": str(import_run_id) if import_run_id else None})
            row.vulnerability_id = vulnerability.id
    row.severity = vulnerability.severity
    row.cvss_vector = vulnerability.cvss_vector
    row.cvss_score = vulnerability.cvss_score
    row.epss_score = vulnerability.epss_score
    row.kev = vulnerability.kev
    if detail:
        row.detail = detail
    if recommendation:
        row.recommendation = recommendation
    if evidence:
        row.evidence = {**(row.evidence or {}), **evidence}
    if (not created and row.scanner == "veyrs-correlation" and scanner
            and scanner != row.scanner):
        # (0.77.0) a scanner adopted the inventory's finding: its location now.
        row.port, row.protocol, row.path = port, protocol, path
    if scanner:
        row.scanner = scanner
    if scanner_plugin_id:
        row.scanner_plugin_id = scanner_plugin_id
    if import_run_id:
        row.import_run_id = import_run_id
    if installation is not None and row.asset_product_id is None:
        row.asset_product_id = installation.id
    session.flush()
    return row, created


def process_finding(
    session: Session,
    finding: Finding,
    *,
    profile=None,
    actor: str = "system",
    fire_workflows: bool = True,
    is_new: bool = False,
) -> Finding:
    """Score -> assign -> SLA -> auto-ticket -> workflows. Spec section 13."""
    risk_service.score_finding(session, finding, profile=profile, reason="correlation")
    apply_assignment(session, finding, actor=actor)
    sla_service.apply_sla(session, finding)
    session.flush()

    # After scoring, assignment and SLA, never before: the ticket policy reads
    # `risk_score`, `assigned_team_id` and `sla_due_at`, and evaluating it any
    # earlier would judge every finding on values that are still None -- which
    # reads as "nothing qualifies" rather than as a bug.
    #
    # Imported late for the same reason workflows are: autoticket -> ticketing
    # -> correlation would be an import cycle.
    from . import autoticket as autoticket_service

    autoticket_service.consider(session, finding, fire_workflows=fire_workflows)

    if fire_workflows and is_new:
        # Imported late: workflow -> ticketing -> correlation would be a cycle.
        from . import workflow as workflow_service

        workflow_service.trigger(
            session, finding.organization_id, "finding.created", finding=finding
        )
    return finding


def _held_by_scanner(session: Session, organization_id: uuid.UUID, asset: Asset,
                     vulnerability: Vulnerability) -> bool:
    """(0.77.0) A scanner already reports this CVE on this asset, and the
    inventory has no finding of its own for it yet: the scanner's finding IS the
    remediation item (Nessus keys by port, correlation does not, so creating
    ours would be a duplicate of the same work)."""
    own = dedupe_key(organization_id=organization_id, asset_id=asset.id,
                     vuln_ref=vulnerability.cve_id or str(vulnerability.id))
    base = select(Finding.id).where(Finding.organization_id == organization_id)
    if session.execute(base.where(Finding.dedupe_key == own)).first() is not None:
        return False
    return session.execute(base.where(
        Finding.asset_id == asset.id, Finding.vulnerability_id == vulnerability.id,
        Finding.scanner.is_(None) | (Finding.scanner != "veyrs-correlation"),
    )).first() is not None


def correlate_cve(
    session: Session,
    organization_id: uuid.UUID,
    cve: Cve,
    *,
    profile=None,
    close_missing: bool = False,
    only_asset: Asset | None = None,
) -> dict[str, Any]:
    """Full pipeline for one CVE against one tenant's inventory, or against
    ``only_asset``."""
    hits = affected_installations(session, organization_id, cve, only_asset)
    stats = {"assets": len(hits), "created": 0, "updated": 0, "closed": 0,
             "held_by_scanner": 0}
    if hits:
        vulnerability = ensure_vulnerability(session, organization_id, cve)
    else:
        # (0.77.0) nothing hit any more still closes what used to be hit: the
        # early return skipped `close_missing`, so upgrading the last affected
        # install left its finding open. No tenant row is created for a CVE
        # that never hit.
        vulnerability = None if not close_missing else session.execute(
            select(Vulnerability).where(Vulnerability.organization_id == organization_id,
                                        Vulnerability.cve_id == cve.id)).scalars().first()
        if vulnerability is None:
            return stats
    profile = profile or risk_service.resolve_profile(session, organization_id)

    seen_ids: set[uuid.UUID] = set()
    for asset, installation, match in hits:
        if _held_by_scanner(session, organization_id, asset, vulnerability):
            stats["held_by_scanner"] += 1
            continue
        finding, created = ensure_finding(
            organization_id=organization_id, session=session,
            vulnerability=vulnerability, asset=asset, installation=installation,
            title=f"{cve.id} affects {asset.name}",
            detail=cve.description,
            evidence={"cpe23": match.cpe23, "installed_version": installation.version},
            scanner="veyrs-correlation",
        )
        process_finding(session, finding, profile=profile, is_new=created)
        seen_ids.add(finding.id)
        stats["created" if created else "updated"] += 1

    if close_missing:
        # Only states an observed fix may leave (OBSERVED_FIX_FROM): a finding
        # already `remediated` or in `verification` was re-closed on every run
        # before 0.41.0, re-firing the event and the SLA close each time.
        stale = session.execute(
            select(Finding).where(
                Finding.organization_id == organization_id,
                Finding.vulnerability_id == vulnerability.id,
                Finding.state.in_(tuple(OBSERVED_FIX_FROM)),
                Finding.scanner == "veyrs-correlation",
                *([Finding.asset_id == only_asset.id] if only_asset is not None else []),
            )
        ).scalars().all()
        for finding in stale:
            if finding.id in seen_ids:
                continue
            installed = (
                session.get(AssetProduct, finding.asset_product_id)
                if finding.asset_product_id else None
            )
            if not observe_fix(session, finding, "no_longer_applicable", details={
                "origin": "correlation",
                "cve": cve.id,
                "reason": "the installed version is no longer in the CVE's vulnerable range",
                "asset_product_id": str(installed.id) if installed is not None else None,
                "installed_version": installed.version if installed is not None else None,
            }):
                continue
            sla_service.close_sla(session, finding, met=not finding.sla_breached)
            stats["closed"] += 1

    risk_service.rollup_vulnerability(session, vulnerability)
    session.flush()
    return stats


def correlate_asset(
    session: Session, organization_id: uuid.UUID, asset: Asset, *, profile=None,
    commit_every: int = 0,
) -> dict[str, Any]:
    """Reverse direction: a newly-inventoried asset against known CVEs.

    Only this asset is looked at: one report used to recalculate every asset that has
    the same CVEs. ``commit_every`` saves after that many CVEs, for a caller that has
    nothing else open: two servers with the same system report the same CVEs, and the
    second waited for the rows of the first until its statement was cancelled (0.131.0).

    Runs when an importer or CMDB sync adds software to an asset -- without it,
    a freshly-onboarded host would stay invisible until the next feed refresh.
    An upgrade arrives the same way, so the CVEs this asset already has a
    finding for are re-matched too, and close when its version left their range.
    """
    installations = session.execute(
        select(AssetProduct).where(
            AssetProduct.organization_id == organization_id,
            AssetProduct.asset_id == asset.id,
        )
    ).scalars().all()
    product_ids = [i.product_id for i in installations]
    candidate_ids = session.execute(
        select(CveCpeMatch.cve_id).where(
            CveCpeMatch.product_id.in_(product_ids), CveCpeMatch.vulnerable.is_(True)
        ).distinct()
    ).scalars().all()
    known_ids = session.execute(
        select(Vulnerability.cve_id).join(Finding, Finding.vulnerability_id == Vulnerability.id)
        .where(Finding.organization_id == organization_id, Finding.asset_id == asset.id,
               Finding.scanner == "veyrs-correlation",
               Finding.state.in_(tuple(OBSERVED_FIX_FROM)), Vulnerability.cve_id.is_not(None))
    ).scalars().all()

    profile = profile or risk_service.resolve_profile(session, organization_id)
    stats = {"cves": 0, "created": 0, "updated": 0, "closed": 0}
    # Sorted: two reports at the same time take the rows in the same order.
    for n, cve_id in enumerate(sorted({*candidate_ids, *known_ids}), 1):
        if commit_every and n % commit_every == 0:
            session.commit()
        cve = session.get(Cve, cve_id)
        if cve is None:
            continue
        result = correlate_cve(session, organization_id, cve, profile=profile,
                               close_missing=True, only_asset=asset)
        stats["closed"] += result["closed"]
        if result["assets"]:
            stats["cves"] += 1
            stats["created"] += result["created"]
            stats["updated"] += result["updated"]
    return stats


def correlate_batch(
    session: Session, organization_id: uuid.UUID, cve_ids: Sequence[str], *, profile=None
) -> dict[str, Any]:
    profile = profile or risk_service.resolve_profile(session, organization_id)
    totals = {"cves": 0, "assets": 0, "created": 0, "updated": 0}
    for cve_id in cve_ids:
        cve = session.get(Cve, cve_id)
        if cve is None:
            continue
        result = correlate_cve(session, organization_id, cve, profile=profile)
        if result["assets"]:
            totals["cves"] += 1
            totals["assets"] += result["assets"]
            totals["created"] += result["created"]
            totals["updated"] += result["updated"]
    return totals


__all__ = [
    "dedupe_key", "match_covers", "affected_installations", "assignment_context", "rule_matches",
    "resolve_assignment", "apply_assignment", "transition", "TransitionError",
    "record_event", "observe_fix", "ensure_vulnerability", "ensure_finding", "process_finding",
    "correlate_cve", "correlate_asset", "correlate_batch",
]
