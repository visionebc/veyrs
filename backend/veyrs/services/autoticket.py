"""Open remediation tickets without a human clicking, and refuse to do it badly.

Phase 29 wired the console to `POST /tickets` so a finding could become a
ticket. It was still a person, one finding at a time -- which is why the
production estate reached 407 findings and 0 tickets: the capability existed
and nothing exercised it.

**ON by default since 0.112.0, for every open finding.** It shipped off, then
with a risk threshold of 70 and "only findings that have an owner", and none of
that was visible from the ticket list: installations ran for months with CVE
findings and no tickets, and the owner asked for every CVE finding to have one.
Volume is handled by grouping, not by leaving findings out (0.79.0: one parent
per vulnerability and team, one sub-ticket per finding,
services/ticketing.attach_to_group; no cap). What stays careful:

* a policy somebody saved is never widened by an upgrade;
* with an external ticketing system (Jira, ServiceNow) it stays OFF until
  somebody turns it on: hundreds of issues in a queue that is not ours cannot
  be taken back;
* `preview()` answers *how many tickets this would create* from the same
  predicate the automation uses -- not a similar one;
* `backfill()` is the same work on demand, whatever the switch says.

**What decides whether a finding earns a ticket** is a conjunction, evaluated
in `matches()`, and it is the single place that answers the question -- the
preview, the backfill and the live hook all call it. Two implementations of
"which findings matter" is how a preview promises 12 and the automation
produces 300.

Deliberately NOT configurable, because each would be a way to make the feature
quietly wrong:

* **Ticket type is always `remediation`.** It is the only type that dedupes per
  finding, carries the REM prefix, and advances its finding on resolution. The
  backend accepts any string and silently creates a dead-end type (the console
  bug found in phase 29).
* **Dedupe is not optional.** `ticketing.ticket_for_finding` returns the
  existing open ticket rather than a second one; a "create anyway" mode is how
  a vulnerability programme loses the plot.
* **Closed and remediated findings never get one.** A ticket for work that is
  already done is an inbox item whose only possible outcome is being closed
  again.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import exists, func, select
from sqlalchemy.orm import Session

from ..models import Asset, Finding, Ticket, TicketEvent
from ..models.integration import ExternalLink
from ..models.ticketing import LIVE_TICKET_STATES
from ..models.vulnerability import WORK_STATES
from ..models.tenancy import Organization, settings_block
from . import remediation, ticketing_mode
from .background_jobs import checkpoint

#: The label every automatic creation is stamped with. It is what makes the
#: budget below countable, and what lets an operator tell in the ticket's own
#: history whether a person or the platform opened it.
ACTOR_LABEL = "auto-ticket"

#: The window `recent_auto_created` reports over (information only since
#: 0.79.0: nothing is capped).
BUDGET_WINDOW_MINUTES = 60

#: Key under ``organizations.settings``.
SETTINGS_KEY = "auto_ticket"

#: Result of the last hourly pass, beside the policy and not in it: the policy
#: block is what shared settings copy between organizations.
SWEEP_KEY = "auto_ticket_sweep"

#: What an organization that never saved a policy gets: every open finding, in
#: internal ticketing mode only (`state`). See the module docstring.
DEFAULT_MIN_RISK_SCORE = 0.0
DEFAULT_REQUIRE_OWNER = False

#: Findings handled per transaction by `backfill`: a large estate must not be
#: held in memory, nor lock the ticket counter, until the last one.
BATCH = 500

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info", "none")


class AutoTicketError(ValueError):
    """Raised for a configuration the automation will not accept."""


def _block(organization: Organization | None) -> dict[str, Any]:
    return settings_block(organization, SETTINGS_KEY)


def state(session: Session, organization_id: uuid.UUID) -> dict[str, Any]:
    """The policy as the console and the automation both read it."""
    organization = session.get(Organization, organization_id)
    block = _block(organization)
    severities = block.get("severities")
    if not isinstance(severities, list):
        severities = []
    return {
        "enabled": (bool(block["enabled"]) if "enabled" in block
                    else not ticketing_mode.is_external(session, organization_id)),
        "min_risk_score": (
            None if block.get("min_risk_score", DEFAULT_MIN_RISK_SCORE) is None
            else float(block.get("min_risk_score", DEFAULT_MIN_RISK_SCORE))
        ),
        "severities": [s for s in severities if s in VALID_SEVERITIES],
        "require_kev": bool(block.get("require_kev", False)),
        "internet_exposed_only": bool(block.get("internet_exposed_only", False)),
        "require_owner": bool(block.get("require_owner", DEFAULT_REQUIRE_OWNER)),
        # Never defaulted away: "disabled" as a decision and "disabled" as the
        # shipped default are different facts, and only one of them means
        # somebody has thought about it.
        "explicit": "enabled" in block,
        "changed_at": block.get("changed_at"),
        "changed_by_id": block.get("changed_by_id"),
        "last_sweep": settings_block(organization, SWEEP_KEY) or None,
    }


def is_enabled(session: Session, organization_id: uuid.UUID) -> bool:
    return bool(state(session, organization_id)["enabled"])


def _has_owner(finding: Finding, asset: Asset | None) -> bool:
    """The EFFECTIVE owner, not the explicit one.

    This read `finding.assigned_team_id` alone until v0.22.0, which is the
    phase-26 defect in its most expensive form. Ownership in VEYRS is an
    explicit assignment *or*, failing that, the team that owns the asset --
    that is what `services.teams.owning_team()` computes and what every queue
    filters on. Almost no finding carries an explicit assignment: production
    had 408 findings over 14 fully-owned assets, 5 of them above the risk
    threshold, and `require_owner` (which defaults ON) rejected every one.
    Automatic ticketing could be switched on, report success, and create
    nothing, forever, on an estate that is completely owned -- and the operator
    would read that as "no findings qualify".

    Resolved from the `asset` every caller already loads rather than with a
    query: `owning_team()` is a correlated subquery built for a SELECT, and
    this is a predicate over a row already in memory.
    """
    if finding.assigned_team_id or finding.assigned_user_id:
        return True
    return asset is not None and getattr(asset, "team_id", None) is not None


def matches(finding: Finding, policy: dict[str, Any], *, asset: Asset | None = None) -> bool:
    """The one predicate. Preview, backfill and the live hook all come here.

    An empty `severities` list means "do not filter by severity", NOT "match
    nothing": an omitted optional and a deliberate empty set are the same JSON,
    and reading it as an exclusion would make a policy that names only a risk
    threshold silently ticket nothing at all.
    """
    # WORK_STATES, not OPEN_STATES: `remediated` is open until it is verified,
    # but its work is done and its ticket already resolved.
    if finding.state not in WORK_STATES or getattr(asset, "deleted_at", None) is not None:
        return False

    threshold = policy.get("min_risk_score")
    if threshold is not None:
        # A finding with no risk score yet has not been through the engine.
        # Treating "unknown" as "above the bar" would ticket every row the
        # moment it is created, before anything is known about it.
        if finding.risk_score is None or finding.risk_score < threshold:
            return False

    severities = policy.get("severities") or []
    if severities and (finding.severity or "").lower() not in severities:
        return False

    if policy.get("require_kev") and not finding.kev:
        return False

    if policy.get("internet_exposed_only"):
        if asset is None or asset.exposure != "internet":
            return False

    if policy.get("require_owner") and not _has_owner(finding, asset):
        # For who does not want tickets without an assignee. Off by default: an
        # estate without teams would get no ticket at all, and nothing said so.
        return False

    return True


def recent_auto_created(
    session: Session,
    organization_id: uuid.UUID,
    *,
    window_minutes: int = BUDGET_WINDOW_MINUTES,
    now: dt.datetime | None = None,
) -> int:
    """How many tickets the automation has opened in the last window.

    Counted from `ticket_events`, not from a process-local variable: the API
    runs several workers and a batch can span more than one of them, so an
    in-memory counter would give each worker its own full budget and the real
    cap would be `max_per_run x workers`.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    since = now - dt.timedelta(minutes=window_minutes)

    # In external ticketing mode there are no `ticket_events` to count, so this
    # query would return 0 forever and the cap would be silently OFF -- the
    # automation would be free to open an unbounded number of Jira issues,
    # which is the single worst thing a vulnerability platform can do to
    # somebody else's queue. External links created in the window are counted
    # instead. That over-counts slightly (a hand-raised issue also lands in the
    # window), and over-counting is the safe direction: it throttles the
    # automation early rather than flooding a queue nobody can unsend.
    if ticketing_mode.is_external(session, organization_id):
        return len(session.execute(
            select(ExternalLink.id).where(
                ExternalLink.organization_id == organization_id,
                ExternalLink.object_type == "finding",
                ExternalLink.created_at >= since,
            )
        ).scalars().all())

    return len(session.execute(
        select(TicketEvent.id)
        .join(Ticket, Ticket.id == TicketEvent.ticket_id)
        .where(
            Ticket.organization_id == organization_id,
            # Finding tickets only: a group parent is bookkeeping, not work.
            Ticket.finding_id.is_not(None),
            TicketEvent.event == "created",
            TicketEvent.actor_label == ACTOR_LABEL,
            TicketEvent.created_at >= since,
        )
    ).scalars().all())


def _declined(session: Session, finding: Finding) -> bool:
    """Somebody cancelled this finding's ticket: do not open it again.

    Not when the finding itself closed it (a false positive that was later
    reopened), nor when it was seen again after a fix (`detected_at` restarts).
    """
    return session.execute(select(Ticket.id).where(
        Ticket.finding_id == finding.id, Ticket.state == "cancelled",
        Ticket.created_at >= finding.detected_at,
        ~exists().where(TicketEvent.ticket_id == Ticket.id,
                        TicketEvent.event == "closed_by_finding"),
    ).limit(1)).first() is not None


def consider(
    session: Session,
    finding: Finding,
    *,
    policy: dict[str, Any] | None = None,
    actor_label: str = ACTOR_LABEL,
    fire_workflows: bool = True,
) -> Any:
    """Open a ticket for ONE finding if the policy says so. Returns it or None.

    Called from `correlation.process_finding`, after scoring, assignment and
    SLA. The order is load-bearing: the policy reads `risk_score`,
    `assigned_team_id` and `sla_due_at`, and evaluating it earlier would judge
    every finding on values that are still None.

    It never raises into the correlation path. A ticketing failure must not
    lose the finding that caused it -- the finding is the record of the
    vulnerability, the ticket is only how somebody is asked to fix it.
    """
    policy = policy if policy is not None else state(session, finding.organization_id)
    if not policy.get("enabled"):
        return None

    asset = session.get(Asset, finding.asset_id) if finding.asset_id else None
    if not matches(finding, policy, asset=asset) or _declined(session, finding):
        return None

    try:
        record, created = remediation.open_for_finding(
            session, finding, actor_label=actor_label,
        )
        if created and fire_workflows:
            _fire_ticket_created(session, record, finding)
    except Exception:  # noqa: BLE001 - see the docstring
        import logging

        logging.getLogger("veyrs.autoticket").exception(
            "auto-ticket failed for finding %s", finding.id
        )
        return None
    return record if created else None


def _fire_ticket_created(session: Session, record: Any, finding: Finding) -> None:
    """`ticket.created` for a ticket automatic ticketing opened (internal mode
    only: an external issue is not a VEYRS ticket). Tickets a workflow's own
    `create_ticket` step opens do not fire it, so a rule cannot re-trigger
    itself -- the same rule as `finding.state_changed`."""
    if getattr(record, "ticket", None) is None:
        return
    from . import workflow as workflow_service  # late: workflow -> ticketing -> here

    workflow_service.trigger(session, finding.organization_id, "ticket.created",
                             ticket=record.ticket, finding=finding)


def _candidate_query(organization_id: uuid.UUID, policy: dict[str, Any]):
    """Narrow in SQL what can be narrowed, then let `matches()` have the last word.

    The predicate is duplicated here ONLY as an optimisation over an estate of
    hundreds of thousands of rows; `matches()` still runs on every row that
    survives, so a divergence between the two makes the query slower, never
    wrong. Anything that cannot be expressed identically in SQL (the ownership
    and exposure rules) is left out of this half on purpose.
    """
    stmt = select(Finding).where(
        Finding.organization_id == organization_id,
        Finding.state.in_(tuple(WORK_STATES)),
    )
    threshold = policy.get("min_risk_score")
    if threshold is not None:
        stmt = stmt.where(Finding.risk_score.is_not(None), Finding.risk_score >= threshold)
    severities = policy.get("severities") or []
    if severities:
        stmt = stmt.where(Finding.severity.in_(severities))
    if policy.get("require_kev"):
        stmt = stmt.where(Finding.kev.is_(True))
    return stmt.order_by(Finding.risk_score.desc().nullslast(), Finding.created_at.asc())


def _batches(session: Session, organization_id: uuid.UUID, policy: dict[str, Any], stmt,
             *, write: bool = False):
    """Walk what `stmt` found, a batch at a time: the findings that need a ticket,
    how many of the batch already have one, and its size.

    With `write`, one backfill at a time per organization: the button and the
    hourly pass would otherwise both see a finding without a ticket. The lock
    ends with the caller's commit, so it is taken again for every batch.
    """
    external = ticketing_mode.is_external(session, organization_id)
    ids = session.execute(stmt.with_only_columns(Finding.id)).scalars().all()
    for start in range(0, len(ids), BATCH):
        checkpoint(f"{start} of {len(ids)} findings checked")
        if write:
            session.execute(select(func.pg_advisory_xact_lock(
                func.hashtextextended(f"auto-ticket:{organization_id}", 0))))
        chunk = ids[start:start + BATCH]
        found = {f.id: f for f in session.execute(
            select(Finding).where(Finding.id.in_(chunk))).scalars()}
        assets = {a.id: a for a in session.execute(select(Asset).where(
            Asset.id.in_({f.asset_id for f in found.values()}))).scalars()}
        if external:
            ticketed = {uuid.UUID(i) for i in session.execute(select(ExternalLink.object_id).where(
                ExternalLink.organization_id == organization_id,
                ExternalLink.object_type == "finding", ExternalLink.is_active.is_(True),
                ExternalLink.object_id.in_([str(i) for i in chunk]))).scalars()}
        else:
            ticketed = set(session.execute(select(Ticket.finding_id).where(
                Ticket.finding_id.in_(chunk), Ticket.ticket_type == "remediation",
                Ticket.state.in_(tuple(LIVE_TICKET_STATES)))).scalars())
        cancelled = set(session.execute(select(Ticket.finding_id).where(
            Ticket.finding_id.in_(chunk), Ticket.state == "cancelled")).scalars())
        due, have = [], 0
        for finding in (found[i] for i in chunk if i in found):
            if not matches(finding, policy, asset=assets.get(finding.asset_id)):
                continue
            if finding.id in ticketed:
                have += 1
            elif finding.id not in cancelled or not _declined(session, finding):
                due.append(finding)
        yield due, have, len(chunk)


def preview(
    session: Session,
    organization_id: uuid.UUID,
    *,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """How many tickets this policy would open right now, and on what.

    Computed from the automation's own predicate rather than a hand-written
    approximation of it.
    """
    policy = policy if policy is not None else state(session, organization_id)
    would_create = already = scanned = 0
    by_severity: dict[str, int] = {}
    sample: list[dict[str, Any]] = []
    for due, have, size in _batches(session, organization_id, policy,
                                    _candidate_query(organization_id, policy)):
        scanned += size
        already += have
        would_create += len(due)
        for f in due:
            key = (f.severity or "unknown").lower()
            by_severity[key] = by_severity.get(key, 0) + 1
            if len(sample) < 20:
                sample.append({"finding_id": str(f.id), "title": f.title, "severity": f.severity,
                               "risk_score": f.risk_score, "kev": bool(f.kev)})
    return {
        "policy": policy,
        "would_create": would_create,
        "already_ticketed": already,
        "by_severity": by_severity,
        "scanned": scanned,
        "sample": sample,
    }


def backfill(
    session: Session,
    organization_id: uuid.UUID,
    *,
    dry_run: bool = True,
    limit: int | None = None,
    actor_label: str = "auto-ticket backfill",
    only_missing: bool = False,
) -> dict[str, Any]:
    """Ticket the existing backlog, once, on purpose.

    `dry_run` defaults to True: the destructive direction of a mistake here is
    hundreds of tickets and hundreds of notifications, and undoing that is
    manual. The caller has to ask for the real thing.

    It ignores `enabled`: a backfill is the operator saying "do this now",
    which is a different decision from "keep doing this from now on".

    More than one batch is more than one transaction: what a stopped or failed
    run already opened stays, and the next one continues.
    """
    # No ceiling (0.79.0). `limit` stays for a caller that wants a slice.
    limit = max(1, int(limit)) if limit else None
    policy = state(session, organization_id)
    stmt = _candidate_query(organization_id, policy)
    if only_missing:
        # The scheduled pass: skip in SQL what already has its ticket.
        stmt = stmt.where(~exists().where(
            Ticket.finding_id == Finding.id, Ticket.ticket_type == "remediation",
            Ticket.state.in_(tuple(LIVE_TICKET_STATES))))

    references: list[str] = []
    created = skipped_existing = eligible = uncommitted = 0
    for due, have, _ in _batches(session, organization_id, policy, stmt, write=not dry_run):
        skipped_existing += have
        for finding in due:
            eligible += 1
            if limit is not None and created >= limit:
                continue
            reference = str(finding.id)
            if not dry_run:
                record, was_created = remediation.open_for_finding(
                    session, finding, actor_label=actor_label)
                if not was_created:
                    continue
                reference = record.reference
                _fire_ticket_created(session, record, finding)
                uncommitted += 1
            created += 1
            if len(references) < 100:
                references.append(reference)
        if uncommitted >= BATCH:
            session.commit()
            uncommitted = 0

    if not dry_run:
        session.flush()

    return {
        "dry_run": dry_run,
        "created": created,
        "references": references,
        "skipped_existing": skipped_existing,
        "eligible": eligible,
        # `capped` is the honest name for "there was more work than the limit".
        # Reporting a clean count while quietly dropping the tail is how a
        # backfill gets believed and re-run forever.
        "capped": eligible > created,
        "remaining": max(0, eligible - created),
    }


def sweep(session: Session, organization_id: uuid.UUID) -> dict[str, Any] | None:
    """The scheduled pass, after every CVE refresh: ticket what has none.

    It runs in the hourly tick, after the feeds that were due, and at the end of
    a refresh asked for in the console (`intel_refresh.run_requested`).

    `consider` opens a ticket when a finding is processed; this catches what no
    processing touched since: a policy just switched on or widened, a risk score
    that rose, an acceptance that ended, a creation that failed. Safe to repeat.
    """
    if not is_enabled(session, organization_id):
        return None
    result: dict[str, Any] = {"at": dt.datetime.now(dt.timezone.utc).isoformat(), "created": 0,
                              "error": None}
    try:
        result["created"] = backfill(
            session, organization_id, dry_run=False, actor_label=ACTOR_LABEL,
            only_missing=not ticketing_mode.is_external(session, organization_id))["created"]
    except ticketing_mode.TicketingModeError as exc:
        result["error"] = str(exc)      # a setting to fix, not a failed tick
    organization = session.get(Organization, organization_id)
    organization.settings = {**(organization.settings or {}), SWEEP_KEY: result}
    session.flush()
    return result


def set_policy(
    session: Session,
    organization_id: uuid.UUID,
    changes: dict[str, Any],
    *,
    actor_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """Write the policy. Validates hard, because the failure mode is volume."""
    organization = session.get(Organization, organization_id)
    if organization is None:
        raise ValueError("organization not found")

    block = _block(organization)

    if "enabled" in changes:
        block["enabled"] = bool(changes["enabled"])

    if "min_risk_score" in changes:
        value = changes["min_risk_score"]
        if value is None:
            severities = changes.get("severities", block.get("severities")) or []
            if not severities and not changes.get("require_kev", block.get("require_kev")):
                # No threshold, no severity list and no KEV requirement means
                # "every open finding". That is almost certainly a mistake and
                # it is unrecoverable at volume, so it is refused rather than
                # obeyed. An operator who really wants it says so with an
                # explicit `min_risk_score: 0`.
                raise AutoTicketError(
                    "a policy with no risk threshold, no severity list and no KEV "
                    "requirement would ticket every open finding; set "
                    "min_risk_score to 0 if that is genuinely what you want"
                )
            block["min_risk_score"] = None
        else:
            value = float(value)
            if not 0.0 <= value <= 100.0:
                raise AutoTicketError("min_risk_score must be between 0 and 100")
            block["min_risk_score"] = value

    if "severities" in changes:
        severities = changes["severities"] or []
        unknown = sorted(set(severities) - set(VALID_SEVERITIES))
        if unknown:
            raise AutoTicketError(
                f"unknown severity/severities: {', '.join(unknown)}; known values are "
                f"{', '.join(VALID_SEVERITIES)}"
            )
        block["severities"] = list(severities)

    for flag in ("require_kev", "internet_exposed_only", "require_owner"):
        if flag in changes:
            block[flag] = bool(changes[flag])

    # 0.79.0: the per-hour cap is gone; an old stored value is dropped.
    block.pop("max_per_run", None)

    block["changed_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    block["changed_by_id"] = str(actor_id) if actor_id else None

    # Reassign rather than mutate in place: SQLAlchemy does not track mutation
    # of a plain dict inside JSONB. Same trap as services/scanning.py.
    settings = dict(organization.settings or {})
    settings[SETTINGS_KEY] = block
    organization.settings = settings
    session.flush()
    return state(session, organization_id)
