"""SOAR service layer and the public contract other modules call.

    from veyrs.features.soar import service as soar
    run_ids = soar.trigger(session, org_id, "alert.created", {"alert_id": ..., ...})

`trigger()` is cheap and never executes a step: it matches the tenant's
enabled, published playbooks against the event (and each trigger's optional
`when` condition), resolves inputs, and inserts one queued run per matching
playbook under an idempotency key -- the same event delivered twice creates
one run. The worker (`veyrs soar-worker`, every 15 s) executes them. The caller
commits. While the module is off, or the tenant's kill switch is on, it
returns [] and writes nothing.

Events: alert.created, case.created, case.updated, sentinel.incident,
sentinel.action_ineffective, finding.kev, schedule, manual, webhook.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
import secrets as pysecrets
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ...db import set_tenant
from . import cron, dag, expr
from .engine import settings_for
from .models import (SoarPlaybook, SoarPlaybookVersion, SoarRun, SoarWebhook)
from .steps import clip, role_exists

log = logging.getLogger("veyrs.soar")
UTC = dt.timezone.utc
EVENTS = dag.TRIGGER_EVENTS
#: Events whose payload id identifies the thing that happened once.
_ONCE_EVENTS = {"alert.created", "case.created", "finding.kev", "sentinel.incident",
                "sentinel.action_ineffective"}
_ID_KEYS = ("alert_id", "case_id", "incident_id", "finding_id", "proposal_id", "event_id", "id")
_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,78}[a-z0-9]$|^[a-z0-9]$")


class SoarError(ValueError):
    pass


def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")[:80].strip("-")
    return s or f"playbook-{uuid.uuid4().hex[:6]}"


# --------------------------------------------------------------------------
# trigger (public contract)
# --------------------------------------------------------------------------
def _dedupe(event: str, payload: dict) -> str:
    if payload.get("idempotency_key"):
        return f"key:{payload['idempotency_key']}"
    if event in _ONCE_EVENTS:
        for k in _ID_KEYS:
            if payload.get(k):
                return f"{k}:{payload[k]}"
    if event == "schedule" and payload.get("scheduled_for"):
        return f"schedule:{payload['scheduled_for']}"
    if event == "manual":
        return f"manual:{uuid.uuid4()}"
    return "payload:" + hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()


def _inputs(definition: dict, data: dict, given: dict | None) -> tuple[dict, list[str]]:
    out, missing = {}, []
    given = given or {}
    for item in definition.get("inputs") or []:
        name = item["name"]
        if name in given:
            value = given[name]
        else:
            try:
                value = expr.evaluate(item.get("from") or f"trigger.payload.{name}", data)
            except expr.ExprError:
                value = None
        if value is None:
            value = item.get("default")
        if value is None and item.get("required"):
            missing.append(name)
        out[name] = clip(value, 4000)
    return out, missing


def _matches(trig: dict, event: str, data: dict, *, webhook: str | None) -> bool:
    if trig.get("event") != event:
        return False
    if event == "webhook" and trig.get("webhook") != webhook:
        return False
    if trig.get("when"):
        try:
            return expr.truth(trig["when"], data)
        except expr.ExprError as exc:
            log.warning("soar trigger condition failed: %s", exc)
            return False
    return True


def _insert_run(session: Session, run: SoarRun) -> tuple[SoarRun, bool]:
    try:
        with session.begin_nested():
            session.add(run)
            session.flush()
        return run, True
    except IntegrityError:
        existing = session.execute(select(SoarRun).where(
            SoarRun.organization_id == run.organization_id,
            SoarRun.idempotency_key == run.idempotency_key)).scalars().first()
        return existing, False


def _recent_runs(session: Session, organization_id: uuid.UUID, now: dt.datetime) -> int:
    return session.execute(select(func.count(SoarRun.id)).where(
        SoarRun.organization_id == organization_id,
        SoarRun.created_at >= now - dt.timedelta(hours=1))).scalar_one()


def trigger(session: Session, organization_id: uuid.UUID, event: str, payload: dict | None = None, *,
            playbook_id: uuid.UUID | None = None, webhook: str | None = None,
            inputs: dict | None = None, actor_label: str = "trigger",
            actor_id: uuid.UUID | None = None, now: dt.datetime | None = None) -> list[str]:
    """Queue a run of every enabled playbook listening to `event`. Returns run ids."""
    return [str(r.id) for r, _ in trigger_runs(
        session, organization_id, event, payload, playbook_id=playbook_id, webhook=webhook,
        inputs=inputs, actor_label=actor_label, actor_id=actor_id, now=now)]


def trigger_runs(session: Session, organization_id: uuid.UUID, event: str, payload: dict | None = None, *,
                 playbook_id: uuid.UUID | None = None, webhook: str | None = None,
                 inputs: dict | None = None, actor_label: str = "trigger",
                 actor_id: uuid.UUID | None = None, now: dt.datetime | None = None
                 ) -> list[tuple[SoarRun, bool]]:
    from ... import modules

    if not modules.is_enabled("soar"):
        return []
    if event not in EVENTS:
        log.warning("soar.trigger: unknown event %r ignored", event)
        return []
    now = now or dt.datetime.now(UTC)
    payload = clip(dict(payload or {}), 32000)
    set_tenant(session, organization_id)
    settings = settings_for(session, organization_id)
    if settings.kill_switch:
        return []
    q = select(SoarPlaybook).where(SoarPlaybook.organization_id == organization_id,
                                   SoarPlaybook.current_version_id.is_not(None))
    if playbook_id is not None:
        q = q.where(SoarPlaybook.id == playbook_id)
    else:
        q = q.where(SoarPlaybook.enabled.is_(True))
    out: list[tuple[SoarRun, bool]] = []
    data = {"trigger": {"event": event, "payload": payload}}
    budget = settings.max_runs_per_hour - _recent_runs(session, organization_id, now)
    for pb in session.execute(q.order_by(SoarPlaybook.slug)).scalars():
        version = session.get(SoarPlaybookVersion, pb.current_version_id)
        if version is None:
            continue
        definition = version.definition or {}
        if playbook_id is None and not any(_matches(t, event, data, webhook=webhook)
                                           for t in dag.triggers_of(definition)):
            continue
        if budget <= 0:
            settings_row = settings_for(session, organization_id, create=True)
            settings_row.suppressed_total = (settings_row.suppressed_total or 0) + 1
            log.warning("soar: tenant %s over %s runs/hour, %s not started", organization_id,
                        settings.max_runs_per_hour, pb.slug)
            continue
        resolved, missing = _inputs(definition, data, inputs)
        key = hashlib.sha256(f"{pb.id}:{version.id}:{event}:{_dedupe(event, payload)}".encode()).hexdigest()
        run = SoarRun(organization_id=organization_id, playbook_id=pb.id, version_id=version.id,
                      version=version.version, trigger_event=event, trigger_payload=payload,
                      inputs=resolved, state="queued", cursor=None, context={}, outputs={},
                      idempotency_key=key, initiated_by_id=actor_id, initiated_by_label=actor_label[:200],
                      steps_executed=0, compensated=False)
        if missing:
            run.state, run.finished_at = "failed", now
            run.error = "missing required input(s): " + ", ".join(missing)
        run, created = _insert_run(session, run)
        if run is not None:
            out.append((run, created))
            if created:
                budget -= 1
    return out


# --------------------------------------------------------------------------
# playbooks
# --------------------------------------------------------------------------
def validate_definition(session: Session, organization_id: uuid.UUID, definition: dict) -> dag.Report:
    settings = settings_for(session, organization_id)
    report = dag.validate(definition, approval_for_automated=settings.approval_for_automated)
    # Things only the database can answer: do the approver roles exist?
    for step in (definition.get("steps") or []) if isinstance(definition, dict) else []:
        if not isinstance(step, dict) or step.get("type") != "approval":
            continue
        params = step.get("params") or {}
        for key in ("approver_role", "escalate_to_role"):
            slug = params.get(key)
            if slug and not role_exists(session, organization_id, str(slug)):
                report.error(f"role {slug!r} does not exist", step.get("id"), "params")
    webhooks = {t.get("webhook") for t in dag.triggers_of(definition) if t.get("event") == "webhook"} \
        if isinstance(definition, dict) else set()
    for slug in sorted(w for w in webhooks if w):
        exists = session.execute(select(SoarWebhook.id).where(
            SoarWebhook.organization_id == organization_id, SoarWebhook.slug == slug)).first()
        if exists is None:
            report.warn(f"webhook {slug!r} does not exist yet; create it before pointing a sender at it")
    return report


def create_playbook(session: Session, organization_id: uuid.UUID, *, name: str, slug: str | None,
                    description: str | None, definition: dict | None, tags: list[str] | None,
                    actor_label: str, starter: str | None = None) -> SoarPlaybook:
    set_tenant(session, organization_id)
    slug = slug or slugify(name)
    if not _SLUG.match(slug):
        raise SoarError("slug must be lower-case letters, digits and dashes")
    if session.execute(select(SoarPlaybook.id).where(
            SoarPlaybook.organization_id == organization_id, SoarPlaybook.slug == slug)).first():
        raise SoarError(f"a playbook {slug!r} already exists")
    pb = SoarPlaybook(organization_id=organization_id, slug=slug, name=name[:200],
                      description=description, enabled=False,
                      draft=definition if isinstance(definition, dict) else dag.empty_definition(),
                      draft_updated_at=dt.datetime.now(UTC), draft_updated_by_label=actor_label,
                      tags=[str(t)[:40] for t in (tags or [])][:20], created_by_label=actor_label,
                      starter=starter, schedule_state={}, run_count=0, current_version=0)
    session.add(pb)
    session.flush()
    return pb


def publish(session: Session, playbook: SoarPlaybook, *, actor_label: str, notes: str | None = None
            ) -> tuple[SoarPlaybookVersion | None, dag.Report]:
    """Freeze the draft into a new immutable version, or refuse with the report."""
    definition = json.loads(dag.canonical(playbook.draft or {}))
    report = validate_definition(session, playbook.organization_id, definition)
    if not report.ok:
        return None, report
    if not definition.get("start"):
        definition["start"] = definition["steps"][0]["id"]
    current = session.get(SoarPlaybookVersion, playbook.current_version_id) if playbook.current_version_id else None
    if current is not None and current.digest == dag.digest(definition):
        return current, report
    number = (session.execute(select(func.max(SoarPlaybookVersion.version)).where(
        SoarPlaybookVersion.playbook_id == playbook.id)).scalar_one() or 0) + 1
    version = SoarPlaybookVersion(organization_id=playbook.organization_id, playbook_id=playbook.id,
                                  version=number, definition=definition, digest=dag.digest(definition),
                                  step_classes=report.step_classes, notes=(notes or "")[:2000] or None,
                                  published_by_label=actor_label)
    session.add(version)
    session.flush()
    playbook.current_version_id, playbook.current_version = version.id, number
    # A new schedule starts counting from now, not from the last version's fires.
    playbook.schedule_state = {}
    session.flush()
    return version, report


def versions(session: Session, playbook: SoarPlaybook) -> list[SoarPlaybookVersion]:
    return list(session.execute(select(SoarPlaybookVersion).where(
        SoarPlaybookVersion.playbook_id == playbook.id).order_by(SoarPlaybookVersion.version.desc())).scalars())


def playbook_dict(session: Session, pb: SoarPlaybook, *, full: bool = False) -> dict:
    out = {
        "id": str(pb.id), "slug": pb.slug, "name": pb.name, "description": pb.description,
        "enabled": pb.enabled, "current_version": pb.current_version,
        "current_version_id": str(pb.current_version_id) if pb.current_version_id else None,
        "tags": list(pb.tags or []), "starter": pb.starter, "run_count": pb.run_count,
        "last_run_at": pb.last_run_at.isoformat() if pb.last_run_at else None,
        "draft_updated_at": pb.draft_updated_at.isoformat() if pb.draft_updated_at else None,
        "draft_updated_by": pb.draft_updated_by_label,
        "triggers": [t.get("event") for t in dag.triggers_of(pb.draft or {})],
    }
    if pb.current_version_id:
        v = session.get(SoarPlaybookVersion, pb.current_version_id)
        out["published_digest"] = v.digest if v else None
        out["draft_differs"] = bool(v) and v.digest != dag.digest({**(pb.draft or {}), "start": (
            pb.draft or {}).get("start") or ((pb.draft or {}).get("steps") or [{}])[0].get("id")})
    else:
        out["draft_differs"] = True
    if full:
        out["draft"] = pb.draft
    return out


def version_dict(v: SoarPlaybookVersion, *, full: bool = False) -> dict:
    out = {"id": str(v.id), "version": v.version, "digest": v.digest, "notes": v.notes,
           "published_by": v.published_by_label, "published_at": v.published_at.isoformat() if v.published_at else None,
           "step_classes": v.step_classes}
    if full:
        out["definition"] = v.definition
    return out


# --------------------------------------------------------------------------
# schedules (run by the housekeeping job)
# --------------------------------------------------------------------------
def fire_schedules(session: Session, organization_id: uuid.UUID, now: dt.datetime | None = None) -> int:
    now = now or dt.datetime.now(UTC)
    set_tenant(session, organization_id)
    fired = 0
    for pb in session.execute(select(SoarPlaybook).where(
            SoarPlaybook.organization_id == organization_id, SoarPlaybook.enabled.is_(True),
            SoarPlaybook.current_version_id.is_not(None))).scalars():
        version = session.get(SoarPlaybookVersion, pb.current_version_id)
        if version is None:
            continue
        state = dict(pb.schedule_state or {})
        for i, trig in enumerate(dag.triggers_of(version.definition or {})):
            if trig.get("event") != "schedule":
                continue
            try:
                spec = cron.parse(str(trig.get("cron")), trig.get("timezone") or "UTC")
            except cron.CronError:
                continue
            last = state.get(str(i))
            since = dt.datetime.fromisoformat(last) if last else (version.published_at or now) - dt.timedelta(seconds=1)
            due = cron.next_after(spec, since)
            if due is None or due > now:
                continue
            # Only the latest missed occurrence fires: a worker that was down
            # for a day does not replay 96 quarter-hours at once.
            latest = due
            while True:
                nxt = cron.next_after(spec, latest)
                if nxt is None or nxt > now:
                    break
                latest = nxt
            state[str(i)] = latest.isoformat()
            payload = {"scheduled_for": latest.isoformat(), "trigger_index": i}
            fired += len(trigger_runs(session, organization_id, "schedule", payload, playbook_id=pb.id,
                                      actor_label="schedule", now=now))
        pb.schedule_state = state
    session.flush()
    return fired


# --------------------------------------------------------------------------
# webhooks
# --------------------------------------------------------------------------
def new_webhook_secret() -> str:
    return pysecrets.token_urlsafe(32)


def webhook_dict(w: SoarWebhook, org_slug: str, base: str = "") -> dict:
    return {"id": str(w.id), "slug": w.slug, "name": w.name, "enabled": w.enabled,
            "secret_set": bool(w.secret_enc), "received_count": w.received_count,
            "last_received_at": w.last_received_at.isoformat() if w.last_received_at else None,
            "url": f"{base}/api/v1/soar/webhooks/{org_slug}/{w.slug}",
            "signature_header": "X-VEYRS-Signature", "timestamp_header": "X-VEYRS-Timestamp",
            "algorithm": "hmac-sha256 over '<timestamp>.' + raw body, hex, prefixed 'sha256='"}


# --------------------------------------------------------------------------
# starters
# --------------------------------------------------------------------------
def seed_starters(session: Session, organization_id: uuid.UUID, *, actor_label: str,
                  publish_them: bool = True) -> list[SoarPlaybook]:
    """Create the starter playbooks this tenant does not have yet (disabled)."""
    from .starters import STARTERS

    set_tenant(session, organization_id)
    have = {s for (s,) in session.execute(select(SoarPlaybook.starter).where(
        SoarPlaybook.organization_id == organization_id, SoarPlaybook.starter.is_not(None)))}
    taken = {s for (s,) in session.execute(select(SoarPlaybook.slug).where(
        SoarPlaybook.organization_id == organization_id))}
    created = []
    for spec in STARTERS:
        if spec["starter"] in have or spec["slug"] in taken:
            continue
        pb = create_playbook(session, organization_id, name=spec["name"], slug=spec["slug"],
                             description=spec["description"], definition=json.loads(json.dumps(spec["definition"])),
                             tags=spec.get("tags"), actor_label=actor_label, starter=spec["starter"])
        if publish_them:
            version, report = publish(session, pb, actor_label=actor_label, notes="starter playbook")
            if version is None:
                raise SoarError(f"starter {spec['slug']} does not validate: {report.errors}")
        created.append(pb)
    session.flush()
    return created


# --------------------------------------------------------------------------
# views
# --------------------------------------------------------------------------
def run_dict(run: SoarRun, playbook: SoarPlaybook | None = None, *, full: bool = False) -> dict:
    out = {
        "id": str(run.id), "playbook_id": str(run.playbook_id),
        "playbook": playbook.name if playbook else None, "playbook_slug": playbook.slug if playbook else None,
        "version": run.version, "trigger_event": run.trigger_event, "state": run.state,
        "cursor": run.cursor, "error": run.error, "steps_executed": run.steps_executed,
        "initiated_by": run.initiated_by_label, "compensated": run.compensated,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "resume_at": run.resume_at.isoformat() if run.resume_at else None,
    }
    if full:
        ctx = run.context or {}
        out.update({"trigger_payload": run.trigger_payload, "inputs": run.inputs, "outputs": run.outputs,
                    "path": ctx.get("path") or [], "approved_by": ctx.get("approved_by") or [],
                    "vars": ctx.get("vars") or {}})
    return out
