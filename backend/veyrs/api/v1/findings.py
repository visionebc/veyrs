"""Vulnerability and finding API: the operator's daily work queue.

The distinction the whole product rests on:

* **Vulnerability** = "CVE-2026-0001 matters to this organization" (one row per
  tenant per CVE).
* **Finding** = "CVE-2026-0001 is present on fw-edge-01:443" (one row per
  affected place). Findings carry the risk score, the owner, the SLA and the
  lifecycle; vulnerabilities roll up the worst of them.

Everything is filtered on the principal's organization, and RLS backs it up.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, false as sa_false, func, or_, select

from ...models import (
    Asset, CLOSED_STATES, Cve, Finding, FindingEvent, OPEN_STATES, RiskProfile, Vulnerability,
)
from ...models.vulnerability import WORK_STATES
from ...security import scope as team_scope
from ...security.deps import Principal, TenantSession, audit_actor as _actor, require
from ...services import advisories, audit, correlation, intelligence, shared_settings
from ...services import num_filter, remediation, risk_acceptance, search
from ...services import risk as risk_service
from ...services import teams as teams_service
from ...services import sla as sla_service
from .schemas import Page
from .vuln_schemas import (
    AssetOut, FindingBulkAssign, FindingBulkTransition, FindingDetail, FindingOut,
    FindingTransition, RiskAccept, RiskControls, RiskProfileOut, RiskProfileWrite, RiskSimulateRequest,
    VulnerabilityOut,
)

router = APIRouter(tags=["vulnerability management"])


# --------------------------------------------------------------------------
# Vulnerabilities
# --------------------------------------------------------------------------


@router.get("/vulnerabilities", response_model=Page[VulnerabilityOut],
            summary="List vulnerabilities affecting this organization")
def list_vulnerabilities(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("vulnerability:read"))],
    q: str | None = None,
    severity: str | None = None,
    kev: bool | None = None,
    state: str | None = None,
    min_risk: float | None = Query(default=None, ge=0, le=100),
    order: str = Query(default="risk", pattern="^(risk|cvss|epss|severity|id|kev)$",
                       description="0.50.5: the console's sortable columns. "
                                   "Default risk, highest first."),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
) -> Page[VulnerabilityOut]:
    stmt = select(Vulnerability).where(
        Vulnerability.organization_id == principal.organization_id
    )
    if q:
        needle = f"%{q.strip()}%"
        stmt = stmt.where(or_(
            Vulnerability.cve_id.ilike(needle), Vulnerability.title.ilike(needle),
            Vulnerability.description.ilike(needle),
        ))
    if severity:
        stmt = stmt.where(Vulnerability.severity == severity)
    if kev is not None:
        stmt = stmt.where(Vulnerability.kev.is_(kev))
    if state:
        stmt = stmt.where(Vulnerability.state == state)
    if min_risk is not None:
        stmt = stmt.where(Vulnerability.risk_score >= min_risk)
    if principal.scope.restricted:
        # A vulnerability is a roll-up across the estate. Under a team scope it
        # is visible when at least one of its findings is -- listing it with an
        # affected-asset count the caller cannot reach would leak the shape of
        # someone else's estate through a summary row.
        visible = team_scope.findings(
            select(Finding.vulnerability_id).where(
                Finding.organization_id == principal.organization_id
            ),
            principal.scope,
        )
        stmt = stmt.where(Vulnerability.id.in_(visible))

    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(
        stmt.order_by(*_VULN_ORDER[order](), Vulnerability.id)
        .offset((page - 1) * size).limit(size)
    ).scalars().all()
    items = [VulnerabilityOut.model_validate(r) for r in rows]
    counts = {vid: (live, accepted) for vid, live, accepted in session.execute(team_scope.findings(
        select(Finding.vulnerability_id,
               func.count().filter(Finding.state.in_(tuple(OPEN_STATES))),
               func.count().filter(Finding.state == "accepted_risk"))
        .where(Finding.organization_id == principal.organization_id,
               Finding.vulnerability_id.in_([r.id for r in rows])),
        principal.scope).group_by(Finding.vulnerability_id)).all()} if rows else {}
    for item in items:
        item.open_findings, item.accepted_findings = counts.get(item.id, (0, 0))
    return Page.of(items, total, page, size)


# Severity sorts by rank, not alphabetically ("critical" < "high" < "low").
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_VULN_ORDER = {
    "risk": lambda: (Vulnerability.risk_score.desc().nullslast(),),
    "cvss": lambda: (Vulnerability.cvss_score.desc().nullslast(), Vulnerability.risk_score.desc().nullslast()),
    "epss": lambda: (Vulnerability.epss_score.desc().nullslast(), Vulnerability.risk_score.desc().nullslast()),
    "severity": lambda: (case(_SEV_RANK, value=Vulnerability.severity, else_=0).desc(),
                         Vulnerability.risk_score.desc().nullslast()),
    "id": lambda: (Vulnerability.cve_id.asc().nullslast(), Vulnerability.internal_ref.asc()),
    "kev": lambda: (Vulnerability.kev.desc(), Vulnerability.risk_score.desc().nullslast()),
}


def _vulnerability_findings(session, principal: Principal,
                            vulnerability_id: uuid.UUID) -> tuple[Vulnerability, list[Finding]]:
    row = session.get(Vulnerability, vulnerability_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "vulnerability not found")
    findings = list(session.execute(team_scope.findings(
        select(Finding).where(Finding.vulnerability_id == row.id), principal.scope
    ).order_by(Finding.risk_score.desc().nullslast())).scalars().all())
    if principal.scope.restricted and not findings:
        # Nothing of this vulnerability is in scope. Returning the roll-up with
        # an empty list would still disclose that the tenant is affected.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "vulnerability not found")
    return row, findings


@router.get("/vulnerabilities/{vulnerability_id}", summary="Vulnerability detail")
def get_vulnerability(
    vulnerability_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("vulnerability:read"))],
) -> dict:
    row, findings = _vulnerability_findings(session, principal, vulnerability_id)
    payload = VulnerabilityOut.model_validate(row).model_dump()
    payload["findings"] = [
        {**out.model_dump(), "environmental_score": (f.environmental or {}).get("score")}
        for out, f in zip(_label_findings(
            session, [FindingOut.model_validate(f) for f in findings], findings), findings)]
    payload["open_findings"] = len([f for f in findings if f.state in OPEN_STATES])
    payload["accepted_findings"] = len([f for f in findings if f.state == "accepted_risk"])
    # What the inventory already says is in place on every affected asset.
    controls = session.execute(select(Asset.compensating_controls).where(
        Asset.id.in_({f.asset_id for f in findings}))).scalars().all()
    payload["asset_controls"] = sorted(set.intersection(*[set(c or []) for c in controls])
                                       if controls else [])
    payload["advisories"] = advisories.naming(session, principal.organization_id,
                                              cve_id=row.cve_id, vulnerability_id=row.id)
    if row.cve_id:
        payload["intelligence"] = intelligence.intelligence_snapshot(session, row.cve_id)
    return payload


def _checked(payload: RiskControls, until: dt.date | None = None) -> tuple[str, list[str]]:
    try:
        return risk_acceptance.check(payload.reason, payload.controls, until)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc


@router.post("/vulnerabilities/{vulnerability_id}/accept-risk",
             summary="Accept the risk of one vulnerability on every affected asset")
def accept_vulnerability_risk(
    vulnerability_id: uuid.UUID,
    payload: RiskAccept,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("risk:admin"))],
) -> dict:
    """Every finding of it that is still work, each re-scored with the controls.

    Findings already accepted keep their own terms and fixed ones are left
    alone; both are counted in `skipped`. An asset that shows up with this CVE
    later is a new finding: accepting today says nothing about it.
    """
    reason, controls = _checked(payload, payload.until)
    row, findings = _vulnerability_findings(session, principal, vulnerability_id)
    profile = risk_service.resolve_profile(session, principal.organization_id)
    todo = [f for f in findings if f.state in WORK_STATES]
    if not todo:
        raise HTTPException(status.HTTP_409_CONFLICT, "no open finding of this vulnerability to accept")
    results = [risk_acceptance.accept(
        session, f, reason=reason, controls=controls, until=payload.until,
        user_id=principal.user_id, user_label=principal.label, profile=profile) for f in todo]
    risk_service.rollup_vulnerability(session, row)
    audit.record(session, action="vulnerability.accept_risk", object_type="vulnerability",
                 object_id=str(row.id), object_label=row.cve_id or row.title,
                 **_actor(request, principal), changes={
                     "reason": reason, "controls": controls, "findings": len(results),
                     "until": payload.until.isoformat() if payload.until else None})
    session.commit()
    return {"accepted": len(results), "skipped": len(findings) - len(todo), "results": results}


@router.post("/vulnerabilities/{vulnerability_id}/rescore",
             summary="Re-score one vulnerability with its controls on every affected asset")
def rescore_vulnerability(
    vulnerability_id: uuid.UUID,
    payload: RiskControls,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("risk:write"))],
) -> dict:
    """The environmental re-score of `PUT /findings/{id}/environmental`, for all
    its open and accepted findings, with the metrics the controls imply."""
    reason, controls = _checked(payload)
    row, findings = _vulnerability_findings(session, principal, vulnerability_id)
    profile = risk_service.resolve_profile(session, principal.organization_id)
    results = [risk_acceptance.rescore_with_controls(
        session, f, controls=controls, reason=reason, user_id=principal.user_id,
        user_label=principal.label, profile=profile)
        for f in findings if f.state in WORK_STATES or f.state == "accepted_risk"]
    risk_service.rollup_vulnerability(session, row)
    audit.record(session, action="vulnerability.rescore", object_type="vulnerability",
                 object_id=str(row.id), object_label=row.cve_id or row.title,
                 **_actor(request, principal),
                 changes={"reason": reason, "controls": controls, "findings": len(results)})
    session.commit()
    return {"rescored": len(results), "results": results}


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------


def _get_finding(session, organization_id: uuid.UUID, finding_id: uuid.UUID,
                 scope: team_scope.TeamScope = team_scope.UNRESTRICTED) -> Finding:
    row = session.get(Finding, finding_id)
    if row is None or row.organization_id != organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    if not team_scope.finding_visible(session, row, scope):
        # 404, not 403: see `_get_asset` in assets.py -- a 403 would confirm the
        # finding exists, which is the one thing segregation must not leak.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    return row


def _label_findings(session, rows: list[FindingOut], sources: list) -> list[FindingOut]:
    """Resolve assignment labels and the *effective* owning team for a page.

    `owning_team_id` is computed here rather than read from a column because it
    does not exist as one: a finding with no explicit assignment is still owned,
    by whoever owns its asset. Showing an empty owner for those rows is what
    made ownership look unpopulated when it was merely implicit.
    """
    asset_ids = [f.asset_id for f in sources]
    asset_teams = dict(session.execute(
        select(Asset.id, Asset.team_id).where(Asset.id.in_(asset_ids or [uuid.uuid4()]))
    ).all())
    for row, source in zip(rows, sources):
        row.owning_team_id = row.assigned_team_id or asset_teams.get(source.asset_id)
    names = teams_service.resolve_names(
        session,
        team_ids=[r.assigned_team_id for r in rows] + [r.owning_team_id for r in rows],
        user_ids=[r.assigned_user_id for r in rows],
    )
    for row in rows:
        row.assigned_team_name = names["teams"].get(row.assigned_team_id)
        row.owning_team_name = names["teams"].get(row.owning_team_id)
        row.assigned_user_name = names["users"].get(row.assigned_user_id)
    assets = {row.id: row for row in session.execute(
        select(Asset.id, Asset.name, Asset.aliases).where(Asset.id.in_(asset_ids or [uuid.uuid4()]))
    ).all()}
    vuln_ids = [f.vulnerability_id for f in sources]
    cve_ids = dict(session.execute(
        select(Vulnerability.id, Vulnerability.cve_id)
        .where(Vulnerability.id.in_(vuln_ids or [uuid.uuid4()]))
    ).all())
    for row, source in zip(rows, sources):
        if source.asset_id in assets:
            row.asset_name = assets[source.asset_id].name
            row.asset_aliases = assets[source.asset_id].aliases
        row.cve_id = cve_ids.get(source.vulnerability_id)
    return rows


def _filtered_findings(
    session, principal: Principal, *, q=None, state=None, open_only=True, severity=None,
    risk_level=None, min_risk=None, kev=None, min_epss=None, exposure=None, asset_id=None,
    vulnerability_id=None, assigned_team_id=None, assigned_user_id=None, owning_team_id=None,
    my_teams=False, mine=False, unowned=False, sla_breached=None,
    risk_score=None, cvss_score=None, epss_score=None, age_days=None, scanner=None,
):
    """The work queue's WHERE clause, once: `GET /findings` and
    `GET /findings/groups` must never disagree about which findings a filter
    selects, or a group would promise rows its list does not show."""
    stmt = select(Finding).where(Finding.organization_id == principal.organization_id)
    if state:
        stmt = stmt.where(Finding.state == state)
    elif open_only:
        stmt = stmt.where(Finding.state.in_(tuple(OPEN_STATES)))
    if q:
        stmt = stmt.where(or_(Finding.title.ilike(f"%{q.strip()}%"),
                              Finding.asset_id.in_(search.asset_ids(principal.organization_id, q))))
    for column, value in (
        (Finding.severity, severity), (Finding.risk_level, risk_level),
        (Finding.asset_id, asset_id), (Finding.vulnerability_id, vulnerability_id),
        (Finding.assigned_team_id, assigned_team_id),
        (Finding.assigned_user_id, assigned_user_id), (Finding.scanner, scanner),
    ):
        if value is not None:
            stmt = stmt.where(column == value)
    if min_risk is not None:
        stmt = stmt.where(Finding.risk_score >= min_risk)
    if kev is not None:
        stmt = stmt.where(Finding.kev.is_(kev))
    if min_epss is not None:
        stmt = stmt.where(Finding.epss_score >= min_epss)
    if sla_breached is not None:
        stmt = stmt.where(Finding.sla_breached.is_(sla_breached))
    if exposure:
        stmt = stmt.join(Asset, Asset.id == Finding.asset_id).where(Asset.exposure == exposure)
    # 0.78.0 (SI-0043): one typed expression per numeric column (>=7, <5, 7-9).
    # Age is whole days, as FindingOut.age_days counts them.
    age = func.floor(func.extract("epoch", func.now() - Finding.detected_at) / 86400)
    for column, expr, scale, label in (
        (Finding.risk_score, risk_score, 1.0, "risk_score"),
        (Finding.cvss_score, cvss_score, 1.0, "cvss_score"),
        (Finding.epss_score, epss_score, 0.01, "epss_score"),   # typed as the percent shown
        (age, age_days, 1.0, "age_days"),
    ):
        if expr:
            try:
                stmt = stmt.where(num_filter.condition(column, expr, scale=scale, label=label))
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from exc

    stmt = team_scope.findings(stmt, principal.scope)
    owner = teams_service.owning_team()
    if owning_team_id is not None:
        stmt = stmt.where(owner == owning_team_id)
    if unowned:
        stmt = stmt.where(owner.is_(None))
    if mine:
        stmt = stmt.where(Finding.assigned_user_id == principal.user_id)
    if my_teams:
        # An API key has no memberships. Rather than quietly returning the whole
        # estate, an empty membership set returns nothing: "my queue" for a
        # machine identity is a question with no answer, not "everything".
        member_of = teams_service.member_team_ids(session, principal.user_id)
        stmt = stmt.where(owner.in_(tuple(member_of)) if member_of else sa_false())
    return stmt


@router.get("/findings", response_model=Page[FindingOut], summary="The work queue")
def list_findings(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("finding:read"))],
    q: str | None = None,
    state: str | None = None,
    open_only: bool = True,
    severity: str | None = None,
    risk_level: str | None = None,
    min_risk: float | None = Query(default=None, ge=0, le=100),
    kev: bool | None = None,
    min_epss: float | None = Query(default=None, ge=0, le=1),
    exposure: str | None = None,
    asset_id: uuid.UUID | None = None,
    assigned_team_id: uuid.UUID | None = None,
    assigned_user_id: uuid.UUID | None = None,
    owning_team_id: uuid.UUID | None = Query(
        default=None,
        description="Effective owner: explicit assignment, else the asset's team. "
                    "Prefer this over assigned_team_id for a team queue.",
    ),
    my_teams: bool = Query(default=False, description="Owned by any team I belong to."),
    mine: bool = Query(default=False, description="Assigned to me personally."),
    unowned: bool = Query(default=False, description="No owning team at all."),
    sla_breached: bool | None = None,
    risk_score: str | None = Query(default=None, max_length=40, description="Risk 0-100: 70, >=70, <40, 60-80."),
    cvss_score: str | None = Query(default=None, max_length=40, description="CVSS: 9.8, >=7, <4, 7-9."),
    epss_score: str | None = Query(default=None, max_length=40, description="EPSS in percent: >=10, <1, 5-20."),
    age_days: str | None = Query(default=None, max_length=40, description="Days since detected: >30, <=7, 30-90."),
    scanner: str | None = Query(default=None, max_length=60, description="Only what one source reported, e.g. nessus or art-import."),
    vulnerability_id: uuid.UUID | None = Query(
        default=None, description="Only the findings of one vulnerability (one CVE)."),
    order: str = Query(default="risk", pattern="^(risk|sla|detected|severity|epss|cvss|oldest)$"),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
) -> Page[FindingOut]:
    stmt = _filtered_findings(
        session, principal, q=q, state=state, open_only=open_only, severity=severity,
        risk_level=risk_level, min_risk=min_risk, kev=kev, min_epss=min_epss, exposure=exposure,
        asset_id=asset_id, vulnerability_id=vulnerability_id, assigned_team_id=assigned_team_id,
        assigned_user_id=assigned_user_id, owning_team_id=owning_team_id, my_teams=my_teams,
        mine=mine, unowned=unowned, sla_breached=sla_breached,
        risk_score=risk_score, cvss_score=cvss_score, epss_score=epss_score, age_days=age_days, scanner=scanner,
    )

    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    ordering = {
        "risk": (Finding.risk_score.desc().nullslast(),),
        "sla": (Finding.sla_breached.desc(), Finding.sla_due_at.asc().nullslast()),
        "detected": (Finding.detected_at.desc(),),
        "severity": (Finding.severity.asc(), Finding.risk_score.desc().nullslast()),
        "epss": (Finding.epss_score.desc().nullslast(), Finding.risk_score.desc().nullslast()),
        "cvss": (Finding.cvss_score.desc().nullslast(), Finding.risk_score.desc().nullslast()),
        "oldest": (Finding.detected_at.asc(),),
    }[order]
    rows = session.execute(
        stmt.order_by(*ordering).offset((page - 1) * size).limit(size)
    ).scalars().all()
    items = _label_findings(session, [FindingOut.model_validate(r) for r in rows], rows)
    return Page.of(items, total, page, size)


#: `GET /findings/groups?by=` (0.48.0): what one group is.
GROUP_BY = ("cve", "asset", "team", "severity")
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
_RANK_SEV = {v: k for k, v in _SEV_RANK.items()}
_LEVEL_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
_RANK_LEVEL = {v: k for k, v in _LEVEL_RANK.items()}


@router.get("/findings/sources", summary="The sources that reported findings")
def finding_sources(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("finding:read"))],
) -> list[str]:
    """The values `scanner` can take on the findings the caller may see."""
    stmt = _filtered_findings(session, principal, open_only=False)
    return list(session.scalars(
        stmt.with_only_columns(Finding.scanner).where(Finding.scanner.is_not(None))
        .distinct().order_by(Finding.scanner)))


def _rank(column, ranks: dict[str, int]):
    return case(*[(column == name, rank) for name, rank in ranks.items()], else_=0)


@router.get("/findings/groups", summary="The work queue, grouped by CVE, asset, team or severity")
def group_findings(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("finding:read"))],
    by: str = Query(default="cve", pattern="^(cve|asset|team|severity)$"),
    order: str = Query(default="risk", pattern="^(risk|epss|cvss|sla|oldest|count)$"),
    q: str | None = None,
    state: str | None = None,
    open_only: bool = True,
    severity: str | None = None,
    risk_level: str | None = None,
    min_risk: float | None = Query(default=None, ge=0, le=100),
    kev: bool | None = None,
    min_epss: float | None = Query(default=None, ge=0, le=1),
    exposure: str | None = None,
    asset_id: uuid.UUID | None = None,
    vulnerability_id: uuid.UUID | None = None,
    assigned_team_id: uuid.UUID | None = None,
    assigned_user_id: uuid.UUID | None = None,
    owning_team_id: uuid.UUID | None = None,
    my_teams: bool = False,
    mine: bool = False,
    unowned: bool = False,
    sla_breached: bool | None = None,
    risk_score: str | None = Query(default=None, max_length=40, description="Risk 0-100: 70, >=70, <40, 60-80."),
    cvss_score: str | None = Query(default=None, max_length=40, description="CVSS: 9.8, >=7, <4, 7-9."),
    epss_score: str | None = Query(default=None, max_length=40, description="EPSS in percent: >=10, <1, 5-20."),
    age_days: str | None = Query(default=None, max_length=40, description="Days since detected: >30, <=7, 30-90."),
    scanner: str | None = Query(default=None, max_length=60, description="Only what one source reported, e.g. nessus or art-import."),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
) -> dict:
    """One row per group, with the roll-up a reader needs to decide whether to
    open it: how many findings, the worst severity, risk, EPSS and CVSS, whether
    any is known exploited, how many are past their SLA, the oldest, and who
    owns them. The rows of a group come from `GET /findings` with the group's
    own filter (`vulnerability_id`, `asset_id`, `owning_team_id` or `unowned`,
    `severity`) added to the same filters sent here -- the WHERE clause is
    shared (`_filtered_findings`), so the two can never disagree.

    The SLA count is `sla_due_at` in the past, the same clock the row chips
    show; `sla_breached` is the escalation engine's flag and lags it by up to
    one tick.
    """
    base = _filtered_findings(
        session, principal, q=q, state=state, open_only=open_only, severity=severity,
        risk_level=risk_level, min_risk=min_risk, kev=kev, min_epss=min_epss, exposure=exposure,
        asset_id=asset_id, vulnerability_id=vulnerability_id, assigned_team_id=assigned_team_id,
        assigned_user_id=assigned_user_id, owning_team_id=owning_team_id, my_teams=my_teams,
        mine=mine, unowned=unowned, sla_breached=sla_breached,
        risk_score=risk_score, cvss_score=cvss_score, epss_score=epss_score, age_days=age_days, scanner=scanner,
    )
    ids = base.with_only_columns(Finding.id).scalar_subquery()
    owner = teams_service.owning_team()
    key = {"cve": Finding.vulnerability_id, "asset": Finding.asset_id,
           "team": owner, "severity": Finding.severity}[by]
    sev_rank = _rank(Finding.severity, _SEV_RANK)
    now = func.now()
    k = key.label("k")
    agg = (
        select(
            k,
            func.count().label("count"),
            func.max(sev_rank).label("sev"),
            func.max(Finding.risk_score).label("risk"),
            func.max(_rank(Finding.risk_level, _LEVEL_RANK)).label("level"),
            func.max(Finding.epss_score).label("epss"),
            func.max(Finding.cvss_score).label("cvss"),
            func.bool_or(Finding.kev).label("kev"),
            func.sum(case((Finding.sla_due_at < now, 1), else_=0)).label("overdue"),
            func.min(Finding.detected_at).label("oldest"),
            func.count(func.distinct(Finding.vulnerability_id)).label("cves"),
            func.count(func.distinct(Finding.asset_id)).label("assets"),
            *[func.sum(case((Finding.severity == s, 1), else_=0)).label("n_" + s)
              for s in _SEV_RANK],
        )
        .where(Finding.id.in_(ids))
        .group_by(key)
    ).subquery()
    total = session.execute(select(func.count()).select_from(agg)).scalar_one()
    findings = session.execute(
        select(func.coalesce(func.sum(agg.c["count"]), 0))).scalar_one()
    if by == "severity":
        ordering = (agg.c.sev.desc(),)
    else:
        ordering = {
            "risk": (agg.c.risk.desc().nullslast(), agg.c["count"].desc()),
            "epss": (agg.c.epss.desc().nullslast(), agg.c.risk.desc().nullslast()),
            "cvss": (agg.c.cvss.desc().nullslast(), agg.c.risk.desc().nullslast()),
            "sla": (agg.c.overdue.desc(), agg.c.risk.desc().nullslast()),
            "oldest": (agg.c.oldest.asc(),),
            "count": (agg.c["count"].desc(), agg.c.risk.desc().nullslast()),
        }[order]
    rows = session.execute(
        select(agg).order_by(*ordering, agg.c.k).offset((page - 1) * size).limit(size)
    ).mappings().all()
    keys = [r["k"] for r in rows]

    # Labels and the owners of each group, for this page only.
    labels: dict[Any, str | None] = {}
    aliases: dict[Any, list[str]] = {}
    if by == "cve" and keys:
        labels = dict(session.execute(
            select(Vulnerability.id, func.coalesce(Vulnerability.cve_id, Vulnerability.title))
            .where(Vulnerability.id.in_(keys))).all())
    elif by == "asset" and keys:
        for asset_id, name, other in session.execute(
                select(Asset.id, Asset.name, Asset.aliases).where(Asset.id.in_(keys))):
            labels[asset_id], aliases[asset_id] = name, other
    elif by == "team":
        labels = teams_service.resolve_names(session, team_ids=keys)["teams"]
    teams_of: dict[Any, list] = {}
    samples: dict[Any, dict[str, list[str]]] = {}      # asset name -> its aliases
    if keys:
        present = [x for x in keys if x is not None]
        on_page = key.in_(present) if present else sa_false()
        if None in keys:                      # "no owning team" / no severity
            on_page = or_(on_page, key.is_(None))
        page_ids = base.with_only_columns(Finding.id).where(on_page).scalar_subquery()
        detail = session.execute(
            select(key, owner, Asset.name, Asset.aliases)
            .select_from(Finding)
            .join(Asset, Asset.id == Finding.asset_id)
            .where(Finding.id.in_(page_ids))
            .order_by(Finding.risk_score.desc().nullslast())
        ).all()
        for group_key, team_id, asset_name, other in detail:
            t = teams_of.setdefault(group_key, [])
            if team_id not in t:
                t.append(team_id)
            s = samples.setdefault(group_key, {})
            if by == "cve" and asset_name not in s and len(s) < 4:
                s[asset_name] = other
    team_names = teams_service.resolve_names(
        session, team_ids=[t for ts in teams_of.values() for t in ts])["teams"]
    today = dt.datetime.now(dt.timezone.utc)
    items = []
    for r in rows:
        gk = r["k"]
        owners = teams_of.get(gk, [])
        items.append({
            "key": str(gk) if gk is not None else None,
            "label": (gk if by == "severity" else labels.get(gk)),
            "aliases": aliases.get(gk, []),
            "count": r["count"],
            "severity": _RANK_SEV.get(r["sev"] or 0),
            "risk_score": r["risk"],
            "risk_level": _RANK_LEVEL.get(r["level"] or 0) if r["risk"] is not None else None,
            "epss_score": r["epss"],
            "cvss_score": r["cvss"],
            "kev": bool(r["kev"]),
            "overdue": int(r["overdue"] or 0),
            "oldest_detected_at": r["oldest"].isoformat() if r["oldest"] else None,
            "age_days": (today - r["oldest"]).days if r["oldest"] else None,
            "cves": r["cves"],
            "assets": r["assets"],
            "severity_counts": {s: int(r["n_" + s] or 0) for s in _SEV_RANK},
            "teams": [{"id": str(t) if t else None, "name": team_names.get(t) if t else None}
                      for t in owners[:3]],
            "team_count": len(owners),
            "sample_assets": list(samples.get(gk, {})),
            "sample_aliases": list(samples.get(gk, {}).values()),
        })
    return {"by": by, "items": items, "total": total, "findings": int(findings),
            "page": page, "size": size, "limit": size, "offset": (page - 1) * size}


@router.get("/findings/{finding_id}", response_model=FindingDetail, summary="Finding detail")
def get_finding(
    finding_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("finding:read"))],
) -> FindingDetail:
    finding = _get_finding(session, principal.organization_id, finding_id, principal.scope)
    detail = FindingDetail.model_validate(finding)
    _label_findings(session, [detail], [finding])
    detail.sla = sla_service.sla_status(finding)
    if finding.accepted_by_id:
        detail.accepted_by_name = teams_service.resolve_names(
            session, user_ids=[finding.accepted_by_id])["users"].get(finding.accepted_by_id)
    if principal.can("ticket:read"):
        record = remediation.existing_for_finding(session, finding.organization_id, finding.id)
        detail.ticket = record.as_dict() if record is not None else None
    asset = session.get(Asset, finding.asset_id)
    if asset is not None:
        detail.asset = AssetOut.model_validate(asset)
    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    if vulnerability is not None and vulnerability.cve_id:
        detail.cve = intelligence.intelligence_snapshot(session, vulnerability.cve_id)
    events = session.execute(
        select(FindingEvent).where(FindingEvent.finding_id == finding.id)
        .order_by(FindingEvent.created_at)
    ).scalars().all()
    detail.events = [{
        "at": e.created_at.isoformat(), "event": e.event, "actor": e.actor_label,
        "details": e.details,
    } for e in events]
    return detail


@router.post("/findings/{finding_id}/transition", response_model=FindingOut,
             summary="Move a finding through the lifecycle")
def transition_finding(
    finding_id: uuid.UUID,
    payload: FindingTransition,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("finding:write"))],
) -> FindingOut:
    finding = _get_finding(session, principal.organization_id, finding_id, principal.scope)
    before = finding.state
    try:
        correlation.transition(
            session, finding, payload.state,
            actor_id=principal.user_id, actor_label=principal.label, note=payload.note,
            details={"origin": "operator", "via": "api"},
        )
    except correlation.TransitionError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc

    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    if vulnerability is not None:
        risk_service.rollup_vulnerability(session, vulnerability)
    audit.record(session, action="finding.transition", object_type="finding",
                 object_id=str(finding.id), **_actor(request, principal), changes=audit.diff({"state": before}, {"state": finding.state}))
    session.commit()
    session.refresh(finding)
    return FindingOut.model_validate(finding)


@router.post("/findings/bulk-transition", summary="Bulk lifecycle change")
def bulk_transition(
    payload: FindingBulkTransition,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("finding:write"))],
) -> dict:
    """Partial success is reported per id rather than failing the whole batch.

    An operator closing 200 false positives should not lose 199 successes
    because one of them was already closed.
    """
    results: dict[str, list[str]] = {"changed": [], "rejected": []}
    for finding_id in payload.finding_ids:
        finding = session.get(Finding, finding_id)
        if (finding is None or finding.organization_id != principal.organization_id
                or not team_scope.finding_visible(session, finding, principal.scope)):
            results["rejected"].append(str(finding_id))
            continue
        try:
            correlation.transition(
                session, finding, payload.state,
                actor_id=principal.user_id, actor_label=principal.label, note=payload.note,
                details={"origin": "operator", "via": "api_bulk"},
            )
            results["changed"].append(str(finding_id))
        except correlation.TransitionError:
            results["rejected"].append(str(finding_id))
    audit.record(session, action="finding.bulk_transition", object_type="finding",
                 object_id=None,
                 **_actor(request, principal), changes=audit.diff(None, {"state": payload.state,
                                          "changed": len(results["changed"])}))
    session.commit()
    return {"state": payload.state, **results,
            "changed_count": len(results["changed"]),
            "rejected_count": len(results["rejected"])}


@router.post("/findings/bulk-assign", summary="Assign many findings to a team or person")
def bulk_assign_findings(
    payload: FindingBulkAssign,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("finding:write"))],
) -> dict:
    """Route up to 500 findings to a team and/or a person.

    Every change writes a `FindingEvent`, not just an audit row: the finding's
    own history is what an auditor reads when asking *why* a breached SLA sat
    with the wrong team for a week, and a reassignment is the most common
    answer. `reason` lands in `assignment_reason`, the same column the
    AssignmentRule engine writes, so manual and automatic ownership are read
    the same way instead of one of them looking unexplained.
    """
    try:
        changes = payload.assignments(("assigned_team_id", "assigned_user_id"))
        teams_service.validate_team(
            session, principal.organization_id, changes.get("assigned_team_id")
        )
        teams_service.validate_user(
            session, principal.organization_id, changes.get("assigned_user_id")
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    if not changes:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "nothing to assign: set a field or list it in `clear`")

    target = changes.get("assigned_team_id")
    if (principal.scope.restricted and "assigned_team_id" in changes
            and (target is None or target not in principal.scope.team_ids)):
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "cannot assign work outside your own team scope")

    results: dict[str, list[str]] = {"changed": [], "rejected": []}
    for finding_id in payload.finding_ids:
        finding = session.get(Finding, finding_id)
        if (finding is None or finding.organization_id != principal.organization_id
                or not team_scope.finding_visible(session, finding, principal.scope)):
            results["rejected"].append(str(finding_id))
            continue
        before = {"assigned_team_id": finding.assigned_team_id,
                  "assigned_user_id": finding.assigned_user_id}
        for field, value in changes.items():
            setattr(finding, field, value)
        finding.assignment_reason = payload.reason or f"manual assignment by {principal.label}"
        session.add(FindingEvent(
            organization_id=principal.organization_id, finding_id=finding.id,
            actor_id=principal.user_id, actor_label=principal.label, event="assigned",
            note=payload.reason,
            details={"from": {k: str(v) if v else None for k, v in before.items()},
                     "to": {k: str(v) if v else None for k, v in changes.items()}},
        ))
        results["changed"].append(str(finding_id))

    audit.record(session, action="finding.bulk_assign", object_type="finding", object_id=None,
                 **_actor(request, principal),
                 changes=audit.diff(None, {**{k: str(v) for k, v in changes.items()},
                                           "changed": len(results["changed"])}))
    session.commit()
    return {**results, "changed_count": len(results["changed"]),
            "rejected_count": len(results["rejected"])}


@router.post("/findings/{finding_id}/accept-risk", response_model=FindingOut,
             summary="Formally accept a risk")
def accept_risk(
    finding_id: uuid.UUID,
    reason: Annotated[str, Query(min_length=10, max_length=2000)],
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("risk:admin"))],
    until: dt.date | None = None,
    controls: Annotated[list[str], Query(description="Compensating controls in place "
                        "(GET /findings/{id}/environmental lists them)")] = [],  # noqa: B006
) -> FindingOut:
    """Risk acceptance needs `risk:admin`, not `finding:write`.

    Accepting a risk is a business decision with audit consequences; an analyst
    who can triage findings must not be able to silently make one disappear.
    On a finding already accepted it changes the reason, controls and date.
    """
    finding = _get_finding(session, principal.organization_id, finding_id, principal.scope)
    reason, controls = _checked(RiskControls(reason=reason, controls=controls), until)
    try:
        risk_acceptance.accept(
            session, finding, reason=reason, controls=controls, until=until,
            user_id=principal.user_id, user_label=principal.label,
            profile=risk_service.resolve_profile(session, principal.organization_id))
    except (risk_acceptance.AcceptanceError, correlation.TransitionError) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    risk_acceptance.rollup(session, finding.vulnerability_id)
    audit.record(session, action="finding.accept_risk", object_type="finding",
                 object_id=str(finding.id),
                 **_actor(request, principal), changes=audit.diff(None, {
                     "reason": reason, "controls": controls,
                     "until": until.isoformat() if until else None}))
    session.commit()
    session.refresh(finding)
    return FindingOut.model_validate(finding)


@router.delete("/findings/{finding_id}/accept-risk", response_model=FindingOut,
               summary="End a risk acceptance before its date")
def withdraw_risk(
    finding_id: uuid.UUID,
    reason: Annotated[str, Query(min_length=10, max_length=2000)],
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("risk:admin"))],
) -> FindingOut:
    """Back to `triaged`, and its ticket back to `open`. The environmental
    re-score stays: it describes the asset, not the decision."""
    finding = _get_finding(session, principal.organization_id, finding_id, principal.scope)
    try:
        risk_acceptance.withdraw(session, finding, reason=reason.strip(),
                                 user_id=principal.user_id, user_label=principal.label)
    except risk_acceptance.AcceptanceError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    risk_acceptance.rollup(session, finding.vulnerability_id)
    audit.record(session, action="finding.accept_risk_withdrawn", object_type="finding",
                 object_id=str(finding.id), **_actor(request, principal),
                 changes={"reason": reason.strip()})
    session.commit()
    session.refresh(finding)
    return FindingOut.model_validate(finding)


@router.post("/findings/{finding_id}/rescore", response_model=FindingOut,
             summary="Re-run the risk engine for one finding")
def rescore_finding(
    finding_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("risk:write"))],
    profile_id: uuid.UUID | None = None,
) -> FindingOut:
    finding = _get_finding(session, principal.organization_id, finding_id, principal.scope)
    profile = risk_service.resolve_profile(session, principal.organization_id, profile_id)
    risk_service.score_finding(session, finding, profile=profile, reason="manual rescore")
    session.commit()
    session.refresh(finding)
    return FindingOut.model_validate(finding)


# --------------------------------------------------------------------------
# Risk profiles + simulator
# --------------------------------------------------------------------------


@router.get("/risk/profiles", response_model=list[RiskProfileOut], summary="Risk profiles")
def list_profiles(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("riskprofile:read"))],
) -> list[RiskProfileOut]:
    rows = session.execute(
        select(RiskProfile).where(RiskProfile.organization_id == principal.organization_id,
                                  shared_settings.in_use(session, principal.organization_id, RiskProfile))
        .order_by(RiskProfile.is_default.desc(), RiskProfile.name)
    ).scalars().all()
    return [RiskProfileOut.model_validate(r) for r in rows]


@router.post("/risk/profiles", response_model=RiskProfileOut,
             status_code=status.HTTP_201_CREATED, summary="Create a custom risk profile")
def create_profile(
    payload: RiskProfileWrite,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("riskprofile:write"))],
) -> RiskProfileOut:
    existing = session.execute(
        select(RiskProfile).where(
            RiskProfile.organization_id == principal.organization_id,
            RiskProfile.slug == payload.slug,
        )
    ).scalars().first()
    if existing is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "profile slug already exists")
    if payload.is_default:
        for row in session.execute(
            select(RiskProfile).where(
                RiskProfile.organization_id == principal.organization_id,
                RiskProfile.is_default.is_(True),
            )
        ).scalars().all():
            row.is_default = False
    row = RiskProfile(organization_id=principal.organization_id, is_builtin=False,
                      **payload.model_dump())
    session.add(row)
    audit.record(session, action="risk_profile.create", object_type="risk_profile",
                 object_id=payload.slug, object_label=payload.name, **_actor(request, principal),
                 changes=audit.diff(None, payload.model_dump(mode="json")))
    session.commit()
    session.refresh(row)
    return RiskProfileOut.model_validate(row)


@router.post("/risk/simulate", summary="What-if risk calculation (no persistence)")
def simulate_risk(
    payload: RiskSimulateRequest,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("risk:read"))],
) -> dict:
    from ...engines import risk as engine

    profile = None
    if payload.profile:
        profile = session.execute(
            select(RiskProfile).where(
                RiskProfile.organization_id == principal.organization_id,
                RiskProfile.slug == payload.profile,
            )
        ).scalars().first()

    data = engine.RiskInput(
        cvss_score=payload.cvss_score,
        cvss_vector=payload.cvss_vector,
        epss_score=payload.epss_score,
        epss_percentile=payload.epss_percentile,
        kev=payload.kev,
        exploit_known=payload.exploit_known,
        exploit_maturity=payload.exploit_maturity,
        asset_criticality=payload.asset_criticality,
        data_classification=payload.data_classification,
        exposure=payload.exposure,
        environment=payload.environment,
        vulnerability_age_days=payload.age_days,
        compensating_controls=payload.compensating_controls,
        revenue_per_hour=payload.revenue_per_hour,
    )
    result = engine.evaluate(
        data,
        weights=(profile.weights if profile else None),
        options=(profile.options if profile else None),
        profile_slug=(profile.slug if profile else "balanced"),
    )
    return result.as_dict()


@router.post("/risk/rescore", summary="Re-score every open finding")
def rescore_all(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("risk:admin"))],
    profile_id: uuid.UUID | None = None,
) -> dict:
    if principal.scope.restricted:
        # A partial rescore followed by a whole-tenant vulnerability roll-up
        # would produce roll-ups computed from a mix of old and new scores.
        # There is no correct narrowed answer here, so there is no answer.
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "re-scoring is an estate-wide operation and cannot be "
                            "narrowed to a team")
    profile = risk_service.resolve_profile(session, principal.organization_id, profile_id)
    findings = session.execute(
        select(Finding).where(
            Finding.organization_id == principal.organization_id,
            Finding.state.in_(tuple(OPEN_STATES)),
        )
    ).scalars().all()
    changed = risk_service.rescore_findings(
        session, principal.organization_id, findings,
        profile=profile, reason="bulk rescore",
    )
    for vulnerability in session.execute(
        select(Vulnerability).where(
            Vulnerability.organization_id == principal.organization_id
        )
    ).scalars().all():
        risk_service.rollup_vulnerability(session, vulnerability)
    session.commit()
    return {"findings": len(findings), "changed": changed,
            "profile": profile.slug if profile else "engine-default"}
