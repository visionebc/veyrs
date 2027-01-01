"""The playbook executor: durable, one step at a time, refusing what it must.

A run is a row (`soar_runs`) with a cursor. A worker CLAIMS due runs of one
tenant with `FOR UPDATE SKIP LOCKED` (several workers and the fallback job can
run at once without executing a run twice), marks them `running`, commits, and
advances each one step at a time, committing after every step. Each step:

1. is looked up in the PUBLISHED version, whose digest is re-checked and whose
   definition is re-validated (class enforcement included) before the run
   starts -- a row edited behind the API's back is refused, not executed;
2. is skipped if it already succeeded in this run (a crash between "step done"
   and "cursor moved" replays nothing: idempotent resume);
3. passes the run-time half of class enforcement (a requires-approval step
   needs an approval granted IN THIS RUN; no infrastructure effect, ever);
4. executes inside a SAVEPOINT, so a failing step leaves no partial write;
5. ends as ok (cursor follows `next` or the named branch), wait (the run sleeps
   until `resume_at`), approval (sleeps until a human decides), retry (a
   TransientError with attempts left: back-off `backoff_seconds * factor^n`),
   or error (`on_error`: a step id, "continue", or "stop" = run failed, with
   compensation of internal changes when the playbook asks for it).

The tenant kill switch is read at every step boundary: active runs become
`killed`, pending approvals `cancelled`, and `trigger()` creates nothing.
"""
from __future__ import annotations

import datetime as dt
import logging
import os
import socket
import uuid
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from ...db import set_tenant
from . import dag, expr
from .models import (ACTIVE_RUN_STATES, SoarApproval, SoarCompensation, SoarPlaybook,
                     SoarPlaybookVersion, SoarRun, SoarSettings, SoarStepRun)
from .steps import (REGISTRY, Refused, StepContext, StepError, StepResult, TransientError, clip,
                    users_with_role)

log = logging.getLogger("veyrs.soar.engine")
UTC = dt.timezone.utc
WORKER_ID = f"{socket.gethostname()}:{os.getpid()}"[:120]
STEPS_PER_TICK = 50
STALE_CLAIM = dt.timedelta(minutes=10)
CONTEXT_LIMIT = 200_000


def organization_ids(session: Session) -> list[uuid.UUID]:
    from ...models import Organization

    return list(session.execute(
        select(Organization.id).where(Organization.is_active.is_(True)).order_by(Organization.id)
    ).scalars())


# --------------------------------------------------------------------------
# settings
# --------------------------------------------------------------------------
def settings_for(session: Session, organization_id: uuid.UUID, *, create: bool = False) -> SoarSettings:
    set_tenant(session, organization_id)
    row = session.execute(select(SoarSettings).where(
        SoarSettings.organization_id == organization_id)).scalars().first()
    if row is None:
        row = SoarSettings(organization_id=organization_id, kill_switch=False, max_concurrent_runs=10,
                           max_runs_per_hour=500, allowed_integration_ops=[],
                           approval_for_automated=False, retention_days=180, suppressed_total=0)
        if create:
            session.add(row)
            session.flush()
    return row


# --------------------------------------------------------------------------
# expression data for one run
# --------------------------------------------------------------------------
def run_data(run: SoarRun, playbook: SoarPlaybook) -> dict:
    ctx = run.context or {}
    return {
        "trigger": {"event": run.trigger_event, "payload": run.trigger_payload or {}},
        "inputs": dict(run.inputs or {}),
        "steps": dict(ctx.get("steps") or {}),
        "vars": dict(ctx.get("vars") or {}),
        "error": ctx.get("error"),
        "run": {"id": str(run.id), "playbook": playbook.slug, "version": run.version,
                "approved_by": list(ctx.get("approved_by") or [])},
    }


def _store(run: SoarRun, data: dict, **extra: Any) -> None:
    ctx = dict(run.context or {})
    ctx["steps"] = data.get("steps") or {}
    ctx["vars"] = clip(data.get("vars") or {}, 20000)
    ctx["error"] = data.get("error")
    ctx.update(extra)
    run.context = clip(ctx, CONTEXT_LIMIT)


def _path(run: SoarRun, sid: str) -> None:
    ctx = dict(run.context or {})
    path = list(ctx.get("path") or [])
    if not path or path[-1] != sid:
        path.append(sid)
    ctx["path"] = path[-200:]
    run.context = ctx


# --------------------------------------------------------------------------
# claiming
# --------------------------------------------------------------------------
def _reap(session: Session, organization_id: uuid.UUID, now: dt.datetime) -> int:
    res = session.execute(update(SoarRun).where(
        SoarRun.organization_id == organization_id, SoarRun.state == "running",
        SoarRun.claimed_at < now - STALE_CLAIM,
    ).values(state="queued", claimed_by=None))
    return res.rowcount or 0


def kill_active(session: Session, organization_id: uuid.UUID, reason: str, now: dt.datetime | None = None) -> int:
    now = now or dt.datetime.now(UTC)
    set_tenant(session, organization_id)
    n = session.execute(update(SoarRun).where(
        SoarRun.organization_id == organization_id,
        SoarRun.state.in_(("queued", "waiting", "waiting_approval")),
    ).values(state="killed", finished_at=now, error=f"kill switch: {reason}"[:2000],
             cursor=None)).rowcount or 0
    session.execute(update(SoarApproval).where(
        SoarApproval.organization_id == organization_id, SoarApproval.state == "pending",
    ).values(state="cancelled", decided_at=now, comment="kill switch"))
    return n


def _claim(session: Session, organization_id: uuid.UUID, now: dt.datetime, capacity: int) -> list[SoarRun]:
    if capacity <= 0:
        return []
    rows = list(session.execute(
        select(SoarRun).where(
            SoarRun.organization_id == organization_id,
            SoarRun.state.in_(("queued", "waiting")),
            (SoarRun.resume_at.is_(None)) | (SoarRun.resume_at <= now),
        ).order_by(SoarRun.created_at).limit(capacity * 3).with_for_update(skip_locked=True)
    ).scalars())
    claimed: list[SoarRun] = []
    per_playbook: dict[uuid.UUID, int] = {}
    for run in rows:
        if len(claimed) >= capacity:
            break
        if run.playbook_id not in per_playbook:
            per_playbook[run.playbook_id] = session.execute(select(func.count(SoarRun.id)).where(
                SoarRun.organization_id == organization_id, SoarRun.playbook_id == run.playbook_id,
                SoarRun.state == "running")).scalar_one()
        version = session.get(SoarPlaybookVersion, run.version_id)
        limit = int(((version.definition or {}).get("settings") or {}).get("max_concurrent", 5)) if version else 5
        if per_playbook[run.playbook_id] >= limit:
            continue
        per_playbook[run.playbook_id] += 1
        run.state, run.claimed_by, run.claimed_at = "running", WORKER_ID, now
        claimed.append(run)
    return claimed


def execute_due(session: Session, organization_id: uuid.UUID, *, now: dt.datetime | None = None,
                limit: int = 25) -> dict[str, int]:
    """Claim and advance this tenant's due runs. Commits."""
    now = now or dt.datetime.now(UTC)
    settings = settings_for(session, organization_id)
    counts = {"advanced": 0, "killed": 0, "reaped": 0}
    if settings.kill_switch:
        counts["killed"] = kill_active(session, organization_id, settings.kill_reason or "on", now)
        session.commit()
        return counts
    counts["reaped"] = _reap(session, organization_id, now)
    running = session.execute(select(func.count(SoarRun.id)).where(
        SoarRun.organization_id == organization_id, SoarRun.state == "running")).scalar_one()
    claimed = _claim(session, organization_id, now, min(limit, settings.max_concurrent_runs - running))
    ids = [r.id for r in claimed]
    session.commit()
    for rid in ids:
        set_tenant(session, organization_id)
        run = session.get(SoarRun, rid)
        if run is None or run.state != "running":
            continue
        try:
            advance(session, run, now=now)
        except Exception:  # noqa: BLE001 - one broken run must not stop the tenant's others
            log.exception("soar run %s crashed", rid)
            session.rollback()
            set_tenant(session, organization_id)
            run = session.get(SoarRun, rid)
            if run is not None:
                _finish(session, run, "failed", "internal error while executing the run")
        session.commit()
        counts["advanced"] += 1
    return counts


# --------------------------------------------------------------------------
# advancing one run
# --------------------------------------------------------------------------
def _finish(session: Session, run: SoarRun, state: str, error: str | None = None,
            now: dt.datetime | None = None) -> None:
    now = now or dt.datetime.now(UTC)
    run.state, run.finished_at, run.cursor, run.resume_at = state, now, None, None
    run.claimed_by = None
    if error:
        run.error = error[:4000]
    playbook = session.get(SoarPlaybook, run.playbook_id)
    if playbook is not None:
        playbook.run_count = (playbook.run_count or 0) + 1
        playbook.last_run_at = now
    if state == "failed":
        version = session.get(SoarPlaybookVersion, run.version_id)
        if version is not None and ((version.definition or {}).get("settings") or {}).get("compensate_on_failure"):
            compensate(session, run, actor_label="soar:compensate_on_failure")
    session.flush()


def _pause(run: SoarRun, state: str, resume_at: dt.datetime | None) -> None:
    run.state, run.resume_at, run.claimed_by = state, resume_at, None


def advance(session: Session, run: SoarRun, *, now: dt.datetime | None = None) -> None:
    now = now or dt.datetime.now(UTC)
    org_id = run.organization_id
    playbook = session.get(SoarPlaybook, run.playbook_id)
    version = session.get(SoarPlaybookVersion, run.version_id)
    settings = settings_for(session, org_id)
    if playbook is None or version is None:
        return _finish(session, run, "failed", "the playbook or its version no longer exists", now)
    definition = version.definition or {}
    if dag.digest(definition) != version.digest:
        return _finish(session, run, "failed",
                       "refused: the published definition does not match its digest (edited outside VEYRS)", now)
    report = dag.validate(definition, approval_for_automated=settings.approval_for_automated)
    if not report.ok:
        return _finish(session, run, "failed", "refused: " + "; ".join(
            f"{e['step'] or 'playbook'}: {e['message']}" for e in report.errors[:5]), now)
    if run.started_at is None:
        run.started_at = now
        run.cursor = run.cursor or definition.get("start") or definition["steps"][0]["id"]
    timeout = int((definition.get("settings") or {}).get("timeout_minutes", 1440))
    if now - run.started_at > dt.timedelta(minutes=timeout):
        return _finish(session, run, "failed", f"timed out after {timeout} minutes", now)
    by_id = {s["id"]: s for s in definition.get("steps") or []}
    data = run_data(run, playbook)
    budget = STEPS_PER_TICK
    while run.cursor:
        session.refresh(settings) if settings in session else None
        if settings.kill_switch:
            run.state = "killed"
            run.finished_at, run.cursor = now, None
            run.error = f"kill switch: {settings.kill_reason or 'on'}"
            session.flush()
            return None
        if budget <= 0:
            _pause(run, "queued", None)
            return None
        budget -= 1
        step = by_id.get(run.cursor)
        if step is None:
            return _finish(session, run, "failed", f"step {run.cursor!r} does not exist", now)
        run.claimed_at = now
        verdict, value = _step(session, run, playbook, step, data, settings, now)
        _store(run, data)
        session.commit()
        set_tenant(session, org_id)
        # Somebody may have cancelled the run (or the kill switch killed it)
        # while this step executed: re-read before going on.
        current = session.execute(select(SoarRun.state).where(SoarRun.id == run.id)).scalar_one_or_none()
        if current not in (None, "running", "queued", "waiting", "waiting_approval"):
            session.refresh(run)
            return None
        if verdict == "next":
            run.cursor = value
            continue
        if verdict == "pause":
            return None
        if verdict == "fail":
            return _finish(session, run, "failed", value, now)
    _complete(session, run, definition, data, now)
    return None


def _complete(session: Session, run: SoarRun, definition: dict, data: dict, now: dt.datetime) -> None:
    outputs: dict[str, Any] = {}
    for name, template in (definition.get("outputs") or {}).items():
        try:
            outputs[name] = expr.render(template, data)
        except expr.ExprError as exc:
            outputs[name] = {"error": str(exc)}
    recs = (data.get("vars") or {}).get("recommendations")
    if recs:
        outputs.setdefault("recommendations", recs)
    run.outputs = clip(outputs, 20000)
    _finish(session, run, "succeeded", None, now)


def _edge(step: dict, result: StepResult) -> str | None:
    if result.branch is not None:
        return (step.get("branches") or {}).get(result.branch) or None
    return step.get("next") or None


def _done_before(session: Session, run: SoarRun, sid: str, iteration: int = -1) -> SoarStepRun | None:
    return session.execute(select(SoarStepRun).where(
        SoarStepRun.run_id == run.id, SoarStepRun.step_id == sid, SoarStepRun.iteration == iteration,
        SoarStepRun.status.in_(("succeeded", "skipped")),
    ).order_by(SoarStepRun.attempt.desc())).scalars().first()


def _attempts(session: Session, run: SoarRun, sid: str, iteration: int = -1) -> list[SoarStepRun]:
    return list(session.execute(select(SoarStepRun).where(
        SoarStepRun.run_id == run.id, SoarStepRun.step_id == sid, SoarStepRun.iteration == iteration,
    ).order_by(SoarStepRun.attempt)).scalars())


def _safe_render(params: dict, data: dict) -> dict:
    try:
        return clip(expr.render(params, data), 8000)
    except expr.ExprError as exc:
        return {"_render_error": str(exc)}


def _enforce(step: dict, data: dict, settings: SoarSettings) -> None:
    """Run-time class enforcement (publish-time validation already passed)."""
    kind = REGISTRY.get(step.get("type"))
    if kind is None:
        raise Refused(f"unknown step type {step.get('type')!r}")
    if kind.effect == "infrastructure":
        raise Refused("this step would change infrastructure directly; refused")
    cls = dag.effective_class(step)
    gated = cls == "requires-approval" or (settings.approval_for_automated and cls == "authorized-automated")
    if step.get("type") == "loop":
        nested = (step.get("params") or {}).get("step") or {}
        ncls = dag.effective_class(nested)
        if REGISTRY.get(nested.get("type")) is None:
            raise Refused(f"unknown nested step type {nested.get('type')!r}")
        gated = gated or ncls == "requires-approval" or (
            settings.approval_for_automated and ncls == "authorized-automated")
    if gated and not (data.get("run") or {}).get("approved_by"):
        raise Refused(f"a {cls} step needs an approval granted in this run")


def _step(session: Session, run: SoarRun, playbook: SoarPlaybook, step: dict, data: dict,
          settings: SoarSettings, now: dt.datetime) -> tuple[str, Any]:
    sid, stype = step["id"], step.get("type")
    kind = REGISTRY.get(stype)
    done = _done_before(session, run, sid)
    if done is not None:
        data.setdefault("steps", {})[sid] = done.output or {}
        return "next", done.next_step
    _path(run, sid)
    try:
        _enforce(step, data, settings)
    except Refused as exc:
        session.add(SoarStepRun(organization_id=run.organization_id, run_id=run.id, step_id=sid,
                                step_type=str(stype)[:40], step_class=dag.effective_class(step) or "unknown",
                                status="refused", error=str(exc)[:2000], finished_at=now))
        return "fail", f"refused at step {sid}: {exc}"
    previous = _attempts(session, run, sid)
    last = previous[-1] if previous else None
    if stype == "approval":
        return _approval_step(session, run, playbook, step, data, last, now)
    if last is not None and last.status == "waiting":
        if last.resume_at and last.resume_at > now:
            _pause(run, "waiting", last.resume_at)
            return "pause", None
        last.status, last.finished_at = "succeeded", now
        last.next_step = step.get("next") or None
        data.setdefault("steps", {})[sid] = last.output or {}
        return "next", last.next_step
    attempt = (last.attempt + 1) if last is not None else 1
    params = step.get("params") or {}
    record = SoarStepRun(organization_id=run.organization_id, run_id=run.id, step_id=sid,
                         step_type=stype, step_class=dag.effective_class(step), attempt=attempt,
                         status="running", input=_safe_render(params, data), started_at=now)
    session.add(record)
    session.flush()
    actor = f"soar:{playbook.slug}"
    ctx = StepContext(session=session, organization_id=run.organization_id, run=run, playbook=playbook,
                      step=step, data=data, now=now, actor_label=actor)
    run.steps_executed = (run.steps_executed or 0) + 1

    def _keep_compensations() -> None:
        for comp in ctx.compensations:
            session.add(SoarCompensation(organization_id=run.organization_id, run_id=run.id,
                                         step_id=sid, **comp))
        session.flush()

    try:
        if stype == "loop":
            # Each item runs in its own savepoint and keeps its own step run, so
            # a retry of the loop re-executes only the items that did not finish.
            result = _run_loop(ctx, step, params)
            _keep_compensations()
        else:
            with session.begin_nested():
                result = kind.run(ctx, params)
                _keep_compensations()
    except Refused as exc:
        record.status, record.error, record.finished_at = "refused", str(exc)[:2000], now
        return "fail", f"refused at step {sid}: {exc}"
    except TransientError as exc:
        return _retry_or_fail(run, step, record, str(exc), attempt, data, now)
    except (StepError, expr.ExprError) as exc:
        return _on_error(run, step, record, str(exc), data, now)
    except Exception as exc:  # noqa: BLE001 - recorded on the step, never re-raised
        log.exception("soar step %s/%s failed", playbook.slug, sid)
        return _on_error(run, step, record, f"{exc.__class__.__name__}: {str(exc)[:300]}", data, now)
    record.output = clip(result.output)
    data.setdefault("steps", {})[sid] = record.output
    if result.status == "wait":
        record.status, record.resume_at = "waiting", result.resume_at
        _pause(run, "waiting", result.resume_at)
        return "pause", None
    if result.status == "error":
        return _on_error(run, step, record, result.error or "step failed", data, now)
    record.status = "skipped" if result.status == "skipped" else "succeeded"
    record.finished_at = now
    record.next_step = _edge(step, result)
    return "next", record.next_step


def _retry_or_fail(run: SoarRun, step: dict, record: SoarStepRun, message: str, attempt: int,
                   data: dict, now: dt.datetime) -> tuple[str, Any]:
    retry = step.get("retry") or {}
    max_attempts = int(retry.get("max_attempts", 1))
    if attempt < max_attempts:
        delay = float(retry.get("backoff_seconds", 30)) * float(retry.get("factor", 2)) ** (attempt - 1)
        resume = now + dt.timedelta(seconds=min(delay, 6 * 3600))
        record.status, record.error, record.finished_at = "retrying", message[:2000], now
        record.resume_at = resume
        _pause(run, "waiting", resume)
        return "pause", None
    return _on_error(run, step, record, f"{message} (after {attempt} attempt(s))", data, now)


def _on_error(run: SoarRun, step: dict, record: SoarStepRun, message: str, data: dict,
              now: dt.datetime) -> tuple[str, Any]:
    record.status, record.error, record.finished_at = "failed", message[:2000], now
    data["error"] = {"step": step["id"], "message": message[:1000]}
    on_error = step.get("on_error") or "stop"
    if on_error == "continue":
        record.next_step = step.get("next") or None
        return "next", record.next_step
    if on_error != "stop":
        record.next_step = on_error
        return "next", on_error
    return "fail", f"step {step['id']} failed: {message}"


def _run_loop(ctx: StepContext, step: dict, params: dict) -> StepResult:
    try:
        items = expr.render(params.get("items"), ctx.data)
    except expr.ExprError as exc:
        raise StepError(f"loop items: {exc}") from None
    if items is None:
        items = []
    if not isinstance(items, list):
        items = [items]
    cap = min(int(params.get("max_items") or 25), 100)
    truncated = len(items) > cap
    nested = params.get("step") or {}
    kind = REGISTRY[nested["type"]]
    results, errors = [], []
    run = ctx.run
    for i, item in enumerate(items[:cap]):
        prior = _done_before(ctx.session, run, step["id"], i)
        if prior is not None:
            results.append(prior.output)
            continue
        ctx.data["item"], ctx.data["index"] = item, i
        sub = StepContext(session=ctx.session, organization_id=ctx.organization_id, run=run,
                          playbook=ctx.playbook, step={**nested, "id": step["id"]}, data=ctx.data,
                          now=ctx.now, actor_label=ctx.actor_label, iteration=i,
                          compensations=ctx.compensations)
        rec = SoarStepRun(organization_id=run.organization_id, run_id=run.id, step_id=step["id"],
                          step_type=nested["type"], step_class=kind.step_class, iteration=i,
                          attempt=len(_attempts(ctx.session, run, step["id"], i)) + 1,
                          status="running", input=_safe_render(nested.get("params") or {}, ctx.data),
                          started_at=ctx.now)
        ctx.session.add(rec)
        ctx.session.flush()
        mark = len(ctx.compensations)
        try:
            with ctx.session.begin_nested():
                out = kind.run(sub, nested.get("params") or {})
        except TransientError as exc:
            del ctx.compensations[mark:]
            rec.status, rec.error, rec.finished_at = "retrying", str(exc)[:2000], ctx.now
            raise
        except (StepError, expr.ExprError, Refused) as exc:
            del ctx.compensations[mark:]
            if isinstance(exc, Refused):
                rec.status, rec.error, rec.finished_at = "refused", str(exc)[:2000], ctx.now
                raise
            rec.status, rec.error, rec.finished_at = "failed", str(exc)[:2000], ctx.now
            errors.append({"index": i, "error": str(exc)[:500]})
            continue
        rec.status, rec.output, rec.finished_at = "succeeded", clip(out.output, 6000), ctx.now
        results.append(rec.output)
    ctx.data.pop("item", None)
    ctx.data.pop("index", None)
    if errors and params.get("fail_on_error"):
        raise StepError(f"{len(errors)} of {min(len(items), cap)} items failed")
    return StepResult(output={"count": len(results), "results": results, "errors": errors,
                              "truncated": truncated, "total": len(items)})


# --------------------------------------------------------------------------
# approvals
# --------------------------------------------------------------------------
def _approval_step(session: Session, run: SoarRun, playbook: SoarPlaybook, step: dict, data: dict,
                   last: SoarStepRun | None, now: dt.datetime) -> tuple[str, Any]:
    sid = step["id"]
    approval = session.execute(select(SoarApproval).where(
        SoarApproval.run_id == run.id, SoarApproval.step_id == sid)).scalars().first()
    if approval is None:
        params = step.get("params") or {}
        rendered = REGISTRY["approval"].run(StepContext(
            session=session, organization_id=run.organization_id, run=run, playbook=playbook, step=step,
            data=data, now=now, actor_label=f"soar:{playbook.slug}"), params)
        approval = SoarApproval(
            organization_id=run.organization_id, run_id=run.id, playbook_id=playbook.id, step_id=sid,
            state="pending", approver_role=str(params.get("approver_role")),
            escalate_to_role=params.get("escalate_to_role") or None,
            escalation_minutes=params.get("escalation_minutes") or None,
            prompt=rendered.output.get("prompt") or f"Approve the next step of {playbook.name}?",
            summary=rendered.output.get("summary") or {}, requested_at=now,
            due_at=now + dt.timedelta(minutes=int(params.get("timeout_minutes") or 60)))
        session.add(approval)
        session.add(SoarStepRun(organization_id=run.organization_id, run_id=run.id, step_id=sid,
                                step_type="approval", step_class="analytical", status="waiting",
                                input=_safe_render(params, data), output={"approval": "pending"},
                                started_at=now))
        session.flush()
        notify_approvers(session, approval, playbook, approval.approver_role, escalated=False)
        _pause(run, "waiting_approval", None)
        return "pause", None
    if approval.state == "pending":
        _pause(run, "waiting_approval", None)
        return "pause", None
    if approval.state == "cancelled":
        return "fail", "the approval was cancelled"
    branch = {"approved": "approved", "rejected": "rejected"}.get(approval.state, "timeout")
    target = (step.get("branches") or {}).get(branch)
    if branch == "timeout" and not target:
        target = (step.get("branches") or {}).get("rejected")
    output = {"decision": approval.state, "decided_by": approval.decided_by_label,
              "comment": approval.comment, "approval_id": str(approval.id)}
    if last is not None and last.status == "waiting":
        last.status, last.output, last.finished_at, last.next_step = "succeeded", output, now, target or None
    data.setdefault("steps", {})[sid] = output
    return "next", target or None


def notify_approvers(session: Session, approval: SoarApproval, playbook: SoarPlaybook, role: str,
                     *, escalated: bool) -> int:
    from ...services import notifications

    users = users_with_role(session, approval.organization_id, role)
    if not users:
        log.warning("soar approval %s: no active user holds role %s", approval.id, role)
        return 0
    rows = notifications.queue(
        session, approval.organization_id,
        "soar.approval_escalated" if escalated else "soar.approval_requested",
        {"playbook": playbook.name, "prompt": approval.prompt, "role": role,
         "due_at": approval.due_at.isoformat(), "link": f"/soar-approvals?approval={approval.id}"},
        users=users, channels=("in_app", "email"))
    return len(rows)


def principal_roles(session: Session, organization_id: uuid.UUID, user_id: uuid.UUID | None) -> set[str]:
    if user_id is None:
        return set()
    from ...models import Role, UserRole

    return set(session.execute(select(Role.slug).join(UserRole, UserRole.role_id == Role.id).where(
        UserRole.organization_id == organization_id, UserRole.user_id == user_id)).scalars())


class ApprovalError(ValueError):
    pass


def _wrote_version(session: Session, run: SoarRun, user_id: uuid.UUID | None, label: str) -> bool:
    """Did this person edit or publish the playbook version the run executes?

    The rows keep only labels; the audit trail has who, by id.
    """
    from ...models.audit import AuditLog

    version = session.get(SoarPlaybookVersion, run.version_id)
    if version is None or user_id is None:
        return False
    if version.published_by_label == label:
        return True
    since = session.execute(select(func.max(SoarPlaybookVersion.published_at)).where(
        SoarPlaybookVersion.playbook_id == run.playbook_id,
        SoarPlaybookVersion.version < version.version)).scalar_one()
    stmt = select(AuditLog.id).where(
        AuditLog.organization_id == run.organization_id, AuditLog.object_type == "soar_playbook",
        AuditLog.object_id == str(run.playbook_id), AuditLog.actor_id == user_id,
        AuditLog.action.in_(("soar.playbook.create", "soar.playbook.draft",
                             "soar.playbook.revert", "soar.playbook.publish")),
        AuditLog.created_at <= version.published_at)
    if since is not None:
        stmt = stmt.where(AuditLog.created_at > since)
    return session.execute(stmt.limit(1)).first() is not None


def decide(session: Session, approval: SoarApproval, *, user_id: uuid.UUID | None, label: str,
           decision: str, comment: str | None, now: dt.datetime | None = None) -> SoarApproval:
    now = now or dt.datetime.now(UTC)
    if decision not in ("approved", "rejected"):
        raise ApprovalError("decision must be approved or rejected")
    if approval.state != "pending":
        raise ApprovalError(f"this approval is already {approval.state}")
    roles = principal_roles(session, approval.organization_id, user_id)
    allowed = {approval.approver_role}
    if approval.escalated_at is not None and approval.escalate_to_role:
        allowed.add(approval.escalate_to_role)
    if not roles & allowed:
        raise ApprovalError(f"only a holder of the {' or '.join(sorted(allowed))} role may decide")
    run = session.get(SoarRun, approval.run_id)
    if run is not None and run.initiated_by_id is not None and run.initiated_by_id == user_id:
        raise ApprovalError("the person who started this run cannot approve it")
    # A one-person installation must still be able to decide, so only where
    # somebody else holds the role.
    if (decision == "approved" and run is not None and _wrote_version(session, run, user_id, label)
            and any(u.id != user_id for role in allowed
                    for u in users_with_role(session, approval.organization_id, role))):
        raise ApprovalError("the author of this playbook version cannot approve its runs: "
                            "another holder of the role must decide")
    approval.state, approval.decided_at = decision, now
    approval.decided_by_id, approval.decided_by_label = user_id, label
    approval.comment = (comment or "")[:2000] or None
    if run is not None and run.state == "waiting_approval":
        if decision == "approved":
            ctx = dict(run.context or {})
            ctx["approved_by"] = list(ctx.get("approved_by") or []) + [label]
            run.context = ctx
        run.state, run.resume_at = "queued", None
    session.flush()
    return approval


def expire_approvals(session: Session, organization_id: uuid.UUID, now: dt.datetime | None = None) -> dict:
    """Escalate, then time out, pending approvals past their deadline."""
    now = now or dt.datetime.now(UTC)
    set_tenant(session, organization_id)
    out = {"escalated": 0, "timed_out": 0}
    due = list(session.execute(select(SoarApproval).where(
        SoarApproval.organization_id == organization_id, SoarApproval.state == "pending",
        SoarApproval.due_at <= now)).scalars())
    for approval in due:
        playbook = session.get(SoarPlaybook, approval.playbook_id)
        if approval.escalate_to_role and approval.escalated_at is None:
            approval.escalated_at = now
            approval.due_at = now + dt.timedelta(minutes=int(approval.escalation_minutes or 60))
            if playbook is not None:
                notify_approvers(session, approval, playbook, approval.escalate_to_role, escalated=True)
            out["escalated"] += 1
            continue
        approval.state, approval.decided_at, approval.decided_by_label = "timed_out", now, "timeout"
        run = session.get(SoarRun, approval.run_id)
        if run is not None and run.state == "waiting_approval":
            run.state, run.resume_at = "queued", None
        out["timed_out"] += 1
    session.flush()
    return out


# --------------------------------------------------------------------------
# compensation
# --------------------------------------------------------------------------
def compensate(session: Session, run: SoarRun, *, actor_label: str) -> dict:
    """Undo the internal changes a run recorded, newest first. Idempotent."""
    from ...models import Asset, Finding, Ticket
    from ...services import ticketing

    rows = list(session.execute(select(SoarCompensation).where(
        SoarCompensation.run_id == run.id, SoarCompensation.state == "pending",
    ).order_by(SoarCompensation.created_at.desc(), SoarCompensation.id.desc())).scalars())
    out = {"reverted": 0, "skipped": 0, "failed": 0}
    models = {"ticket": Ticket, "asset": Asset, "finding": Finding}
    now = dt.datetime.now(UTC)
    for comp in rows:
        model = models.get(comp.target_type)
        target = session.get(model, uuid.UUID(comp.target_id)) if model else None
        try:
            with session.begin_nested():
                if target is None or target.organization_id != run.organization_id:
                    comp.state, comp.detail = "skipped", "the record no longer exists"
                elif comp.kind == "field_set":
                    current = getattr(target, comp.field)
                    current = str(current) if isinstance(current, uuid.UUID) else current
                    if current != (comp.after or {}).get("value"):
                        comp.state, comp.detail = "skipped", "changed again since; left as is"
                    else:
                        before = (comp.before or {}).get("value")
                        if comp.field.endswith("_id") and before:
                            before = uuid.UUID(before)
                        setattr(target, comp.field, before)
                        comp.state = "reverted"
                elif comp.kind == "tags_added":
                    added = set((comp.after or {}).get("value") or [])
                    current = list(getattr(target, comp.field) or [])
                    setattr(target, comp.field, [t for t in current if t not in added])
                    comp.state = "reverted"
                elif comp.kind == "ticket_created":
                    if target.state in ("cancelled", "closed"):
                        comp.state = "skipped"
                    else:
                        ticketing.transition_ticket(session, target, "cancelled", actor_label=actor_label,
                                                    note=f"compensation of playbook run {run.id}")
                        comp.state = "reverted"
                else:
                    comp.state, comp.detail = "skipped", f"no compensation for {comp.kind}"
                session.flush()
        except Exception as exc:  # noqa: BLE001 - reported per row
            comp.state, comp.detail = "failed", f"{exc.__class__.__name__}: {str(exc)[:200]}"
        if comp.state == "reverted":
            comp.reverted_at = now
            out["reverted"] += 1
        elif comp.state == "failed":
            out["failed"] += 1
        else:
            out["skipped"] += 1
    run.compensated = True
    session.flush()
    return out
