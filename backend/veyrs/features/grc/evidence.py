"""Automatic evidence collectors: measurements from data VEYRS actually holds.

Rules every collector follows (tests/test_mod_grc_evidence.py enforces them):

1. **Positive coverage first.** Absence of findings proves nothing unless the
   estate was demonstrably looked at. A collector that measures an outcome
   ("no overdue KEV") first establishes coverage ("90 % of active assets were
   scanned in the last 30 days"); without it the result is
   `insufficient_coverage`, never `supporting`.
2. **Small samples are not evidence.** Below `MIN_SAMPLE` a ratio is reported
   as `insufficient_coverage`.
3. **Re-derivable.** Every result carries the query (in words and filters) and
   the raw numbers, so an auditor can reproduce it.
4. **No verdicts.** Outcomes are `supporting`, `contradicting`,
   `insufficient_coverage` or `informational` (service.OUTCOMES). Nothing ever
   says compliant. Recording evidence never changes a control's status.
5. **Unavailable is not evidence.** A source VEYRS does not have (backup
   verification: there is no backup data in VEYRS) or a module that is off
   produces status `unavailable` and writes nothing.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import uuid
from typing import Any, Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ... import modules
from ...models import Asset, Finding, OPEN_STATES, User
from ...models.audit import AuditLog
from ...models.risk_register import OPEN_RISK_STATUSES, RiskEntry
from .catalog import mapping

UTC = dt.timezone.utc
COVERAGE_TARGET = 0.9
MIN_SAMPLE = 10
SCAN_WINDOW_DAYS = 30

#: Modules a collector reads from. When one is off the collector is
#: `unavailable`, writes nothing, and its earlier evidence stops counting
#: (service.evidence_status / posture): the posture follows the modules that
#: are switched on now. Collectors not listed read core data only.
REQUIRES: dict[str, tuple[str, ...]] = {
    "log_collection": ("events",),
    "incident_response": ("cases",),
    "risk_register_currency": ("risk_register",),
    "policy_currency": ("grc",),
}
#: Sources VEYRS never holds: always unavailable, the evidence is manual.
MANUAL_ONLY = frozenset({"backup_verification"})


def modules_off(collector: str) -> list[str]:
    return [m for m in REQUIRES.get(collector, ())
            if m not in modules.registry() or not modules.is_enabled(m)]


def blocked_collectors() -> dict[str, list[str]]:
    """Collector -> the switched-off modules that keep it from measuring."""
    return {name: off for name in REQUIRES if (off := modules_off(name))}


@dataclasses.dataclass
class Result:
    collector: str
    status: str                     # measured | unavailable
    outcome: str | None             # one of service.OUTCOMES when measured
    summary: str
    query: str
    measurement: dict[str, Any]
    coverage: dict[str, Any] | None = None
    freshness_days: int = 7

    def payload(self) -> dict[str, Any]:
        return {"assessment": self.outcome, "query": self.query,
                "measurement": self.measurement, "coverage": self.coverage,
                "freshness_days": self.freshness_days, "collector": self.collector}

    def as_dict(self) -> dict[str, Any]:
        return {"collector": self.collector, "status": self.status, "outcome": self.outcome,
                "summary": self.summary, "query": self.query, "measurement": self.measurement,
                "coverage": self.coverage, "controls": len(mapping.controls_for_collector(self.collector)),
                "requires": list(REQUIRES.get(self.collector, ())),
                "modules_off": modules_off(self.collector)}


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _ratio(n: int, d: int) -> float | None:
    return round(n / d, 4) if d else None


def _active_assets(session: Session, org_id: uuid.UUID) -> int:
    return int(session.execute(select(func.count(Asset.id)).where(
        Asset.organization_id == org_id, Asset.deleted_at.is_(None),
        Asset.is_active.is_(True))).scalar_one() or 0)


def scan_coverage(session: Session, org_id: uuid.UUID, days: int = SCAN_WINDOW_DAYS) -> dict:
    """Assets POSITIVELY observed by a scan in the window -- the core rule
    (services.compliance.scan_coverage), shared with the core `no_overdue_kev`
    signal so both say the same thing about the same estate."""
    from ...services.compliance import scan_coverage as core_scan_coverage

    cov = core_scan_coverage(session, org_id, days)
    return {k: cov[k] for k in ("measured", "total", "ratio", "window_days", "target", "basis")}


def _covered(cov: dict) -> bool:
    return bool(cov["total"]) and (cov["ratio"] or 0) >= COVERAGE_TARGET


# ---------------------------------------------------------------------------
# Collectors
# ---------------------------------------------------------------------------
def c_vulnerability_scan_coverage(session: Session, org_id: uuid.UUID) -> Result:
    cov = scan_coverage(session, org_id)
    if not cov["total"]:
        outcome, summary = "insufficient_coverage", "no active assets in the inventory"
    elif _covered(cov):
        outcome = "supporting"
        summary = f"{cov['measured']} of {cov['total']} active assets scanned in {cov['window_days']} days"
    else:
        outcome = "contradicting"
        summary = (f"only {cov['measured']} of {cov['total']} active assets scanned in "
                   f"{cov['window_days']} days (target {int(COVERAGE_TARGET * 100)} %)")
    return Result("vulnerability_scan_coverage", "measured", outcome, summary,
                  "active assets (not deleted) with a succeeded agent scan job or a scanner "
                  f"sighting (finding.last_seen_at) in the last {SCAN_WINDOW_DAYS} days / "
                  "all active assets", {"scanned": cov["measured"], "assets": cov["total"]}, cov)


def c_kev_exposure(session: Session, org_id: uuid.UUID) -> Result:
    cov = scan_coverage(session, org_id)
    overdue = int(session.execute(select(func.count(Finding.id)).where(
        Finding.organization_id == org_id, Finding.kev.is_(True),
        Finding.state.in_(list(OPEN_STATES)), Finding.sla_breached.is_(True))).scalar_one() or 0)
    open_kev = int(session.execute(select(func.count(Finding.id)).where(
        Finding.organization_id == org_id, Finding.kev.is_(True),
        Finding.state.in_(list(OPEN_STATES)))).scalar_one() or 0)
    measurement = {"kev_open": open_kev, "kev_open_past_sla": overdue}
    if overdue:
        outcome = "contradicting"
        summary = f"{overdue} known-exploited finding(s) open past their SLA"
    elif not _covered(cov):
        # Zero overdue KEV on an estate nobody scanned is not good news.
        outcome = "insufficient_coverage"
        summary = (f"no overdue KEV findings, but only {cov['measured']} of {cov['total']} "
                   "active assets were scanned -- absence is not evidence")
    else:
        outcome = "supporting"
        summary = (f"no KEV finding past SLA across {cov['measured']} scanned assets "
                   f"({open_kev} KEV open within SLA)")
    return Result("kev_exposure", "measured", outcome, summary,
                  "open findings with kev=true and sla_breached=true, qualified by scan "
                  "coverage", measurement, cov)


def c_sla_compliance(session: Session, org_id: uuid.UUID, days: int = 90) -> Result:
    since = _now() - dt.timedelta(days=days)
    rows = session.execute(select(Finding.sla_due_at, Finding.remediated_at,
                                  Finding.sla_breached).where(
        Finding.organization_id == org_id, Finding.sla_due_at.isnot(None),
        Finding.detected_at >= since)).all()
    total = len(rows)
    within = sum(1 for due, rem, breached in rows
                 if not breached and (rem is None or rem <= due))
    ratio = _ratio(within, total)
    cov = {"measured": total, "total": total, "ratio": 1.0 if total else None,
           "basis": f"findings with an SLA deadline detected in the last {days} days",
           "minimum_sample": MIN_SAMPLE}
    if total < MIN_SAMPLE:
        outcome, summary = "insufficient_coverage", (f"{total} finding(s) with an SLA -- too few to "
                                                     f"measure (at least {MIN_SAMPLE} needed)")
    elif (ratio or 0) >= COVERAGE_TARGET:
        outcome, summary = "supporting", f"{within} of {total} findings inside SLA ({ratio:.0%})"
    else:
        outcome, summary = "contradicting", f"only {within} of {total} findings inside SLA ({ratio:.0%})"
    return Result("sla_compliance", "measured", outcome, summary,
                  f"findings detected in the last {days} days with sla_due_at set: "
                  "not breached and (open or remediated by the deadline) / all",
                  {"within_sla": within, "with_sla": total, "ratio": ratio}, cov)


def c_patch_latency(session: Session, org_id: uuid.UUID, days: int = 90) -> Result:
    since = _now() - dt.timedelta(days=days)
    rows = session.execute(select(Finding.detected_at, Finding.remediated_at,
                                  Finding.severity, Finding.sla_due_at).where(
        Finding.organization_id == org_id, Finding.remediated_at.isnot(None),
        Finding.remediated_at >= since)).all()
    by_sev: dict[str, list[float]] = {}
    on_time = with_due = 0
    for detected, remediated, severity, due in rows:
        by_sev.setdefault(severity or "unknown", []).append(
            max(0.0, (remediated - detected).total_seconds() / 3600))
        if due is not None:
            with_due += 1
            on_time += int(remediated <= due)

    def median(v: list[float]) -> float:
        s = sorted(v)
        return round(s[len(s) // 2], 1)

    measurement = {"remediated": len(rows),
                   "median_hours_by_severity": {k: median(v) for k, v in sorted(by_sev.items())},
                   "remediated_by_deadline": on_time, "with_deadline": with_due}
    cov = {"measured": len(rows), "total": len(rows), "ratio": 1.0 if rows else None,
           "basis": f"findings remediated in the last {days} days", "minimum_sample": MIN_SAMPLE}
    if with_due < MIN_SAMPLE:
        outcome = "insufficient_coverage" if len(rows) < MIN_SAMPLE else "informational"
        summary = (f"{len(rows)} remediation(s) in {days} days; {with_due} had a deadline "
                   f"(at least {MIN_SAMPLE} needed)")
    elif on_time / with_due >= COVERAGE_TARGET:
        outcome, summary = "supporting", f"{on_time} of {with_due} remediations met their deadline"
    else:
        outcome, summary = "contradicting", f"only {on_time} of {with_due} remediations met their deadline"
    return Result("patch_latency", "measured", outcome, summary,
                  "detected_at -> remediated_at per finding remediated in the window; "
                  "median by severity; remediated_at <= sla_due_at", measurement, cov)


def c_asset_inventory_quality(session: Session, org_id: uuid.UUID) -> Result:
    total = _active_assets(session, org_id)
    owned = int(session.execute(select(func.count(Asset.id)).where(
        Asset.organization_id == org_id, Asset.deleted_at.is_(None), Asset.is_active.is_(True),
        (Asset.owner_id.isnot(None)) | (Asset.team_id.isnot(None)))).scalar_one() or 0)
    seen = int(session.execute(select(func.count(Asset.id)).where(
        Asset.organization_id == org_id, Asset.deleted_at.is_(None), Asset.is_active.is_(True),
        Asset.last_seen_at >= _now() - dt.timedelta(days=SCAN_WINDOW_DAYS))).scalar_one() or 0)
    ratio = _ratio(owned, total)
    cov = {"measured": owned, "total": total, "ratio": ratio, "basis": "active assets with an owner or team"}
    if not total:
        outcome, summary = "insufficient_coverage", "the asset inventory is empty"
    elif (ratio or 0) >= COVERAGE_TARGET:
        outcome, summary = "supporting", f"{owned} of {total} active assets have an owner"
    else:
        outcome, summary = "contradicting", f"only {owned} of {total} active assets have an owner"
    return Result("asset_inventory_quality", "measured", outcome, summary,
                  "active assets with owner_id or team_id / active assets; last_seen_at "
                  f"within {SCAN_WINDOW_DAYS} days reported alongside",
                  {"assets": total, "owned": owned, "seen_recently": seen}, cov)


def c_mfa_policy(session: Session, org_id: uuid.UUID) -> Result:
    from ...services import mfa_policy

    state = mfa_policy.state(session, org_id)
    users = int(session.execute(select(func.count(User.id)).where(
        User.organization_id == org_id, User.deleted_at.is_(None),
        User.is_active.is_(True))).scalar_one() or 0)
    without = int(state.get("users_without_mfa") or 0)
    with_mfa = users - without
    cov = {"measured": with_mfa, "total": users, "ratio": _ratio(with_mfa, users),
           "basis": "active local accounts of this organization in VEYRS"}
    if not users:
        outcome, summary = "insufficient_coverage", "no active accounts"
    elif state["require_mfa"] and without == 0:
        outcome, summary = "supporting", f"MFA required; all {users} active VEYRS accounts enrolled"
    elif not state["require_mfa"]:
        outcome, summary = "contradicting", f"MFA not required; {without} of {users} accounts without MFA"
    else:
        outcome, summary = "contradicting", f"MFA required but {without} of {users} accounts not yet enrolled"
    return Result("mfa_policy", "measured", outcome, summary,
                  "organization MFA policy (require_mfa) and active users with mfa_enabled. "
                  "Scope: the VEYRS console only -- not the organization's other systems",
                  {"require_mfa": bool(state["require_mfa"]), "users": users,
                   "users_without_mfa": without}, cov)


def c_access_review(session: Session, org_id: uuid.UUID, days: int = 90) -> Result:
    cutoff = _now() - dt.timedelta(days=days)
    users = session.execute(select(User.id, User.last_login_at).where(
        User.organization_id == org_id, User.deleted_at.is_(None),
        User.is_active.is_(True))).all()
    total = len(users)
    dormant = sum(1 for _, last in users if last is None or last < cutoff)
    reviewed = int(session.execute(select(func.count(AuditLog.id)).where(
        AuditLog.organization_id == org_id, AuditLog.created_at >= cutoff,
        AuditLog.action.in_(("user.update", "user.delete", "user.scope", "role.update",
                             "role.create")))).scalar_one() or 0)
    cov = {"measured": total - dormant, "total": total, "ratio": _ratio(total - dormant, total),
           "basis": f"active VEYRS accounts that signed in within {days} days"}
    if not total:
        outcome, summary = "insufficient_coverage", "no active accounts"
    elif dormant:
        outcome, summary = "contradicting", f"{dormant} active account(s) unused for {days}+ days"
    else:
        outcome, summary = "informational", f"all {total} active accounts used within {days} days"
    return Result("access_review", "measured", outcome, summary,
                  f"active users with last_login_at older than {days} days (dormant); account "
                  "and role changes in the audit log in the same window",
                  {"active_accounts": total, "dormant": dormant,
                   "account_changes_in_window": reviewed}, cov)


def c_log_collection(session: Session, org_id: uuid.UUID) -> Result:
    from ..events.models import EventSource

    rows = session.execute(select(EventSource).where(EventSource.organization_id == org_id)).scalars().all()
    total = len(rows)
    healthy = sum(1 for src in rows if src.health_status == "healthy")
    cov = {"measured": healthy, "total": total, "ratio": _ratio(healthy, total),
           "basis": "configured event sources reporting healthy"}
    if not total:
        outcome, summary = "insufficient_coverage", "no event sources configured"
    elif (cov["ratio"] or 0) >= COVERAGE_TARGET:
        outcome, summary = "supporting", f"{healthy} of {total} event sources healthy"
    else:
        outcome, summary = "contradicting", f"only {healthy} of {total} event sources healthy"
    return Result("log_collection", "measured", outcome, summary,
                  "event sources of this organization with health_status healthy / all sources",
                  {"sources": total, "healthy": healthy}, cov)


def c_incident_response(session: Session, org_id: uuid.UUID, days: int = 90) -> Result:
    """Case handling metrics from the cases module, when it is on and exposes
    `veyrs.features.cases.service.metrics(session, org_id, days=)`."""
    try:
        from ..cases import service as cases_service  # type: ignore[attr-defined]

        metrics = cases_service.metrics(session, org_id, days=days)
    except (ImportError, AttributeError):
        return Result("incident_response", "unavailable", None,
                      "the Cases module does not expose metrics", "cases.service.metrics", {})
    opened = int(metrics.get("opened") or 0)
    closed = int(metrics.get("closed") or 0)
    cov = {"measured": opened, "total": opened, "ratio": 1.0 if opened else None,
           "basis": f"cases opened in the last {days} days", "minimum_sample": 1}
    outcome = "informational" if opened else "insufficient_coverage"
    summary = (f"{opened} case(s) opened, {closed} closed in {days} days; mean time to close "
               f"{metrics.get('mean_hours_to_close')} h") if opened else f"no cases in {days} days"
    return Result("incident_response", "measured", outcome, summary,
                  f"cases.service.metrics(days={days})", dict(metrics), cov)


def c_backup_verification(session: Session, org_id: uuid.UUID) -> Result:
    return Result("backup_verification", "unavailable", None,
                  "VEYRS holds no backup or restore-test data; record backup evidence manually",
                  "none", {})


def c_threat_intel_feeds(session: Session, org_id: uuid.UUID) -> Result:
    from ...services.compliance import intel_feed_currency

    cur = intel_feed_currency(session, org_id)
    cov = {"measured": cur["measured"], "total": cur["total"],
           "ratio": _ratio(cur["measured"], cur["total"]),
           "basis": f"core intelligence feeds that succeeded, and enabled threat sources polled, "
                    f"within {cur['window_days']} days"}
    if not cur["ever_ran"]:
        outcome, summary = "insufficient_coverage", "no intelligence feed has run yet"
    elif not cur["stale"]:
        outcome = "supporting"
        summary = (f"{', '.join(cur['feeds'])} refreshed within {cur['window_days']} days"
                   + (f"; {cur['sources']} threat source(s) polled" if cur["sources"] else ""))
    else:
        outcome = "contradicting"
        summary = f"not refreshed for {cur['window_days']} days: {', '.join(cur['stale'])}"
    return Result("threat_intel_feeds", "measured", outcome, summary,
                  "feed_runs: last succeeded run of each core feed (nvd, kev, epss); enabled "
                  "ThreatSource rows with last_polled_at in the window",
                  {k: cur[k] for k in ("last_success", "sources", "sources_polled", "stale")}, cov)


def c_risk_register_currency(session: Session, org_id: uuid.UUID) -> Result:
    today = dt.date.today()
    open_q = select(func.count(RiskEntry.id)).where(
        RiskEntry.organization_id == org_id, RiskEntry.deleted_at.is_(None),
        RiskEntry.status.in_(list(OPEN_RISK_STATUSES)))
    total = int(session.execute(open_q).scalar_one() or 0)
    overdue = int(session.execute(open_q.where(RiskEntry.review_due_at < today)).scalar_one() or 0)
    untreated = int(session.execute(open_q.where(RiskEntry.treatment == "pending")).scalar_one() or 0)
    cov = {"measured": total - overdue, "total": total, "ratio": _ratio(total - overdue, total),
           "basis": "open register risks whose review date has not passed"}
    if not total:
        outcome, summary = "insufficient_coverage", "the risk register has no open risks"
    elif overdue:
        outcome, summary = "contradicting", f"{overdue} of {total} open risks are past their review date"
    else:
        outcome, summary = "supporting", f"all {total} open risks reviewed on time ({untreated} without treatment)"
    return Result("risk_register_currency", "measured", outcome, summary,
                  "open risk_register entries: review_due_at < today (overdue); treatment = pending",
                  {"open": total, "review_overdue": overdue, "untreated": untreated}, cov)


def c_policy_currency(session: Session, org_id: uuid.UUID) -> Result:
    from .models import GrcPolicy

    today = dt.date.today()
    rows = session.execute(select(GrcPolicy).where(
        GrcPolicy.organization_id == org_id, GrcPolicy.status != "retired")).scalars().all()
    total = len(rows)
    approved = [p for p in rows if p.current_version is not None]
    current = [p for p in approved if p.next_review_on is None or p.next_review_on >= today]
    cov = {"measured": len(current), "total": total, "ratio": _ratio(len(current), total),
           "basis": "non-retired policies with an approved version not past review"}
    if not total:
        outcome, summary = "insufficient_coverage", "no policies recorded"
    elif len(current) == total:
        outcome, summary = "supporting", f"all {total} policies approved and within review"
    else:
        outcome, summary = "contradicting", f"{total - len(current)} of {total} policies unapproved or overdue"
    return Result("policy_currency", "measured", outcome, summary,
                  "grc_policies not retired: current_version set and next_review_on >= today",
                  {"policies": total, "approved": len(approved), "current": len(current)}, cov)


COLLECTORS: dict[str, Callable[[Session, uuid.UUID], Result]] = {
    "vulnerability_scan_coverage": c_vulnerability_scan_coverage,
    "kev_exposure": c_kev_exposure,
    "sla_compliance": c_sla_compliance,
    "patch_latency": c_patch_latency,
    "asset_inventory_quality": c_asset_inventory_quality,
    "mfa_policy": c_mfa_policy,
    "access_review": c_access_review,
    "log_collection": c_log_collection,
    "incident_response": c_incident_response,
    "backup_verification": c_backup_verification,
    "threat_intel_feeds": c_threat_intel_feeds,
    "risk_register_currency": c_risk_register_currency,
    "policy_currency": c_policy_currency,
}


def evaluate(session: Session, org_id: uuid.UUID, names: list[str] | None = None) -> list[Result]:
    out = []
    for name, fn in COLLECTORS.items():
        if names and name not in names:
            continue
        off = modules_off(name)
        if off:
            out.append(Result(name, "unavailable", None,
                              f"module switched off: {', '.join(off)} -- nothing to measure, and "
                              "earlier evidence from this collector no longer counts",
                              f"requires module(s) {', '.join(REQUIRES[name])}", {}))
            continue
        try:
            with session.begin_nested():
                out.append(fn(session, org_id))
        except Exception as exc:  # noqa: BLE001 - one broken source must not stop the rest
            out.append(Result(name, "unavailable", None, f"collector failed: {type(exc).__name__}",
                              "", {"error": str(exc)[:300]}))
    return out


def collect(session: Session, org_id: uuid.UUID, names: list[str] | None = None) -> dict[str, Any]:
    """Evaluate and record evidence on every mapped control. Caller commits."""
    from . import service

    results = evaluate(session, org_id, names)
    written = 0
    for result in results:
        if result.status != "measured" or result.outcome is None:
            continue
        for slug, ref in mapping.controls_for_collector(result.collector):
            if service.record_evidence(session, org_id, f"{slug}:{ref}",
                                       source=f"veyrs:{result.collector}", summary=result.summary,
                                       payload=result.payload()):
                written += 1
    return {"collectors": [r.as_dict() for r in results], "evidence_written": written}
