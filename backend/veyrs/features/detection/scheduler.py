"""The detection scheduler and the retention job (``ModuleSpec.jobs``).

``run_due`` runs every minute (one runner, under the jobs advisory lock).
Per tenant, every live rule whose ``next_run_at`` has come is evaluated from
its **watermark**:

* window = ``[watermark, now - lag)``; on the first run the watermark is the
  deployment time, so a rule never back-fills history by surprise;
* the watermark only advances when the run succeeded, so an error or a
  timeout is retried from the same point (nothing is missed) and a success
  never re-reads what it already processed (nothing is counted twice: event
  rules select by ingestion time ``[watermark, end)``, half-open);
* a rule that fell behind processes at most ``max_catchup_seconds`` per run
  and is scheduled again immediately until it has caught up.

Every run is recorded (``detection_rule_runs``: runtime, rows read, hits,
alerts, errors). ``auto_disable_timeouts`` consecutive timeouts (or
``auto_disable_errors`` errors) disable the rule and raise an alert about it.
Correlation rules run after the other rules of the tenant in the same pass.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ... import modules
from ...db import SessionLocal, set_tenant
from ...services import audit
from . import engine, rules as rules_mod, runner
from .alerts import raise_alert
from .config import get_settings
from .models import DetectionHit, DetectionRule, DetectionRuleRun, DetectionRuleTest, RuleException

log = logging.getLogger("veyrs.detection.scheduler")
UTC = dt.timezone.utc
EMA = 0.2


def _org_ids(session: Session) -> list[uuid.UUID]:
    from ..events.service import organization_ids

    return organization_ids(session)


def due_rules(session: Session, org_id: uuid.UUID, now: dt.datetime) -> list[DetectionRule]:
    set_tenant(session, org_id)
    rows = session.execute(select(DetectionRule).where(
        DetectionRule.organization_id == org_id, DetectionRule.enabled.is_(True),
        DetectionRule.deployed_version.is_not(None), DetectionRule.status != "retired",
        DetectionRule.auto_disabled_at.is_(None),
        (DetectionRule.next_run_at.is_(None)) | (DetectionRule.next_run_at <= now))).scalars().all()
    return sorted(rows, key=lambda r: (r.rule_type == "correlation", r.next_run_at or now, r.key))


def run_rule(session: Session, rule: DetectionRule, *, now: dt.datetime | None = None,
             settings: dict | None = None) -> DetectionRuleRun:
    """Evaluate one live rule from its watermark; persist hits, risk, alerts, the run."""
    now = (now or dt.datetime.now(UTC)).astimezone(UTC)
    org_id = rule.organization_id
    rule_id = rule.id
    set_tenant(session, org_id)
    settings = settings or get_settings(session, org_id)
    snap = rules_mod.deployed_snapshot(session, rule)
    version = rule.deployed_version
    # Correlation reads rule hits, which have no ingestion lag.
    lag = 0 if rule.rule_type == "correlation" else int((snap or {}).get("lag_seconds", rule.lag_seconds) or 0)
    end = now - dt.timedelta(seconds=lag)
    interval = int((snap or {}).get("interval_seconds") or rule.interval_seconds)
    start = rule.watermark or (end - dt.timedelta(seconds=interval))
    run = DetectionRuleRun(organization_id=org_id, rule_id=rule_id, version=version, started_at=now,
                           window_start=start, window_end=end, status="ok")
    caught_up = True
    max_catchup = dt.timedelta(seconds=int(settings["max_catchup_seconds"]))
    if end - start > max_catchup:
        end = start + max_catchup
        run.window_end = end
        caught_up = False
    if snap is None:
        run.status, run.error = "error", "the deployed version is missing"
    elif end <= start:
        run.status = "skipped"
    if run.status != "ok":
        session.add(run)
        rule.next_run_at = now + dt.timedelta(seconds=interval)
        session.flush()
        return run
    try:
        result = engine.evaluate(session, org_id, snap, engine.Window("scheduled", start, end, now),
                                 settings, rule_id=rule_id)
        set_tenant(session, org_id)
        outcome = runner.process(session, rule, snap, result, version=version, window_end=end, now=now)
    except engine.EngineError as exc:
        session.rollback()
        set_tenant(session, org_id)
        rule = session.get(DetectionRule, rule_id)
        run = DetectionRuleRun(organization_id=org_id, rule_id=rule_id, version=version,
                               started_at=now, window_start=start, window_end=end,
                               status="timeout" if exc.kind == "vql_timeout" else "error",
                               error=str(exc)[:2000])
        _failed(session, rule, run, settings, now, interval)
        return run
    except Exception as exc:  # noqa: BLE001 - one rule never stops the others
        log.exception("detection rule %s failed", rule_id)
        session.rollback()
        set_tenant(session, org_id)
        rule = session.get(DetectionRule, rule_id)
        run = DetectionRuleRun(organization_id=org_id, rule_id=rule_id, version=version,
                               started_at=now, window_start=start, window_end=end, status="error",
                               error=f"{type(exc).__name__}: {exc}"[:2000])
        _failed(session, rule, run, settings, now, interval)
        return run
    run.runtime_ms = result.runtime_ms
    run.rows_scanned = result.rows_scanned
    run.hits = outcome.hits
    run.alerts = outcome.alerts
    run.suppressed = outcome.suppressed + outcome.excepted
    run.truncated = result.truncated
    if result.warnings:
        run.error = "; ".join(result.warnings)[:2000]
    session.add(run)
    rule.watermark = result.watermark or end
    rule.last_run_at = now
    rule.last_status = "ok"
    rule.last_error = None
    rule.consecutive_errors = rule.consecutive_timeouts = 0
    rule.runs_total = (rule.runs_total or 0) + 1
    rule.hits_total = (rule.hits_total or 0) + outcome.hits
    rule.alerts_total = (rule.alerts_total or 0) + outcome.alerts
    rule.last_runtime_ms = result.runtime_ms
    rule.last_rows_scanned = result.rows_scanned
    rule.avg_runtime_ms = result.runtime_ms if not rule.avg_runtime_ms else (
        (1 - EMA) * rule.avg_runtime_ms + EMA * result.runtime_ms)
    rule.next_run_at = now if not caught_up else now + dt.timedelta(seconds=interval)
    session.flush()
    return run


def _failed(session: Session, rule: DetectionRule, run: DetectionRuleRun, settings: dict,
            now: dt.datetime, interval: int) -> None:
    session.add(run)
    rule.last_run_at = now
    rule.last_status = run.status
    rule.last_error = run.error
    rule.runs_total = (rule.runs_total or 0) + 1
    rule.errors_total = (rule.errors_total or 0) + 1
    rule.consecutive_errors = (rule.consecutive_errors or 0) + 1
    rule.consecutive_timeouts = (rule.consecutive_timeouts or 0) + 1 if run.status == "timeout" else 0
    rule.next_run_at = now + dt.timedelta(seconds=interval)
    reason = None
    if rule.consecutive_timeouts >= int(settings["auto_disable_timeouts"]):
        reason = f"{rule.consecutive_timeouts} consecutive timeouts"
    elif rule.consecutive_errors >= int(settings["auto_disable_errors"]):
        reason = f"{rule.consecutive_errors} consecutive errors"
    if reason:
        rule.enabled = False
        rule.auto_disabled_at = now
        rule.auto_disabled_reason = f"{reason}; last: {run.error or run.status}"[:2000]
        rules_mod.event(session, rule, "auto_disabled", version=rule.deployed_version,
                        note=rule.auto_disabled_reason)
        audit.record(session, action="detection.rule.auto_disabled", object_type="detection_rule",
                     object_id=rule.id, object_label=rule.name, organization_id=rule.organization_id,
                     changes={"reason": rule.auto_disabled_reason})
        raise_alert(session, rule.organization_id, source_kind="detection",
                    source_id=f"rule-health:{rule.id}", title=f"Detection rule disabled: {rule.name}",
                    severity="medium", entities=[], dedupe_key=f"rule-health:{rule.id}",
                    description=("The rule was switched off automatically after repeated failures. "
                                 "Until it is fixed and re-enabled, it detects nothing."),
                    evidence={"rule": {"id": str(rule.id), "key": rule.key, "name": rule.name},
                              "reason": rule.auto_disabled_reason, "last_error": run.error},
                    now=now, check_suppressions=False)
    session.flush()


def ensure_starter(session: Session, org_id: uuid.UUID, settings: dict) -> int:
    if not settings.get("starter_rules", True):
        return 0
    from . import starter

    return starter.install(session, org_id)


def run_tenant(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(UTC)
    set_tenant(session, org_id)
    settings = get_settings(session, org_id)
    installed = ensure_starter(session, org_id, settings)
    if installed:
        session.commit()
    stats = {"rules": 0, "hits": 0, "alerts": 0, "errors": 0}
    for rule in due_rules(session, org_id, now):
        run = run_rule(session, rule, now=now, settings=settings)
        session.commit()
        stats["rules"] += 1
        stats["hits"] += run.hits
        stats["alerts"] += run.alerts
        stats["errors"] += run.status in ("error", "timeout")
    return stats


def run_due() -> str:
    if not modules.is_enabled("detection"):
        return "detection is off"
    now = dt.datetime.now(UTC)
    total = {"tenants": 0, "rules": 0, "hits": 0, "alerts": 0, "errors": 0}
    with SessionLocal() as session:
        orgs = _org_ids(session)
    for org_id in orgs:
        with SessionLocal() as session:
            try:
                s = run_tenant(session, org_id, now)
            except Exception:  # noqa: BLE001 - one tenant never stops the others
                log.exception("detection scheduler failed for tenant %s", org_id)
                session.rollback()
                total["errors"] += 1
                continue
        total["tenants"] += 1
        for k in ("rules", "hits", "alerts", "errors"):
            total[k] += s[k]
    return (f"{total['rules']} rules over {total['tenants']} tenants: {total['hits']} hits, "
            f"{total['alerts']} new alerts, {total['errors']} errors")


def retention() -> str:
    now = dt.datetime.now(UTC)
    counts = {"runs": 0, "hits": 0, "tests": 0, "exceptions": 0}
    with SessionLocal() as session:
        orgs = _org_ids(session)
    for org_id in orgs:
        with SessionLocal() as session:
            set_tenant(session, org_id)
            s = get_settings(session, org_id)
            counts["runs"] += session.execute(delete(DetectionRuleRun).where(
                DetectionRuleRun.organization_id == org_id,
                DetectionRuleRun.started_at < now - dt.timedelta(days=int(s["run_retention_days"])))).rowcount or 0
            counts["hits"] += session.execute(delete(DetectionHit).where(
                DetectionHit.organization_id == org_id,
                DetectionHit.created_at < now - dt.timedelta(days=int(s["hit_retention_days"])))).rowcount or 0
            counts["tests"] += session.execute(delete(DetectionRuleTest).where(
                DetectionRuleTest.organization_id == org_id,
                DetectionRuleTest.created_at < now - dt.timedelta(days=int(s["test_retention_days"])))).rowcount or 0
            # Expired exceptions stop applying at once; the record stays 30 days for review.
            counts["exceptions"] += session.execute(delete(RuleException).where(
                RuleException.organization_id == org_id,
                RuleException.expires_at < now - dt.timedelta(days=30))).rowcount or 0
            session.commit()
    return (f"pruned {counts['runs']} runs, {counts['hits']} hits, {counts['tests']} tests, "
            f"{counts['exceptions']} expired exceptions")
