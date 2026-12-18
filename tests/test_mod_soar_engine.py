"""SOAR executor: trigger dispatch, idempotency, approvals, retries, compensation,
run-time refusal, kill switch, concurrency, schedules and tenant isolation."""
from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from _module_helpers import restore_module_state
from soar_support import asset, finding, switch, user
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.soar import dag, engine, hooks, service, steps
from veyrs.features.soar.models import (SoarApproval, SoarCompensation, SoarPlaybook, SoarPlaybookVersion,
                                        SoarRun, SoarSettings, SoarStepRun)
from veyrs.models import Asset, Notification, Ticket
from veyrs.services import ticketing, workflow

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _soar_on():
    with restore_module_state():
        switch(soar=True)
        yield


def _definition(*step_list, triggers=None, settings=None, inputs=None):
    return {"schema": 1, "start": step_list[0]["id"], "triggers": triggers or [{"event": "manual"}],
            "inputs": inputs or [], "outputs": {}, "settings": settings or {}, "steps": list(step_list)}


def _publish(org_id, definition, *, enabled=True, slug=None) -> uuid.UUID:
    with SessionLocal() as s:
        slug = slug or f"pb-{uuid.uuid4().hex[:8]}"
        pb = service.create_playbook(s, org_id, name=slug, slug=slug, description=None, definition=definition,
                                     tags=[], actor_label="test")
        version, report = service.publish(s, pb, actor_label="test")
        assert version is not None, report.errors
        pb.enabled = enabled
        s.commit()
        return pb.id


def _trigger(org_id, event, payload, **kw) -> list[str]:
    with SessionLocal() as s:
        ids = service.trigger(s, org_id, event, payload, **kw)
        s.commit()
        return ids


def _tick(org_id, now=None, rounds=3):
    with SessionLocal() as s:
        for _ in range(rounds):
            engine.execute_due(s, org_id, now=now)


def _run(org_id, rid):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        run = s.get(SoarRun, uuid.UUID(str(rid)))
        stepruns = list(s.execute(select(SoarStepRun).where(SoarStepRun.run_id == run.id)
                                  .order_by(SoarStepRun.started_at, SoarStepRun.attempt)).scalars())
        return run, stepruns


def _fake(monkeypatch, table):
    real = steps.owner

    def owner(module_key, dotted, attr):
        if (module_key, attr) in table:
            return table[(module_key, attr)]
        return real(module_key, dotted, attr)

    monkeypatch.setattr(steps, "owner", owner)


# --------------------------------------------------------------------------
def test_kev_starter_end_to_end_through_the_workflow_seam(org_a):
    org_id = org_a[0]
    owner_id, _ = user(org_id, ["asset-owner"])
    with SessionLocal() as s:
        service.seed_starters(s, org_id, actor_label="test")
        pb = s.execute(select(SoarPlaybook).where(SoarPlaybook.organization_id == org_id,
                                                  SoarPlaybook.slug == "kev-internet-facing")).scalar_one()
        pb.enabled = True
        a = asset(s, org_id, exposure="internet", owner_id=owner_id)
        inside = asset(s, org_id, exposure="internal")
        f = finding(s, org_id, a, cve_id=None, kev=True)
        g = finding(s, org_id, inside, kev=True)
        s.commit()
        # The real seam: the workflow engine's trigger() notifies SOAR.
        workflow.trigger(s, org_id, "intel.kev_added", finding=f)
        workflow.trigger(s, org_id, "intel.kev_added", finding=f)       # delivered twice
        workflow.trigger(s, org_id, "intel.kev_added", finding=g)       # internal asset: condition false
        s.commit()
        runs = list(s.execute(select(SoarRun).where(SoarRun.organization_id == org_id)).scalars())
        assert len(runs) == 1 and runs[0].trigger_event == "finding.kev"
        rid, fid, aid = runs[0].id, f.id, a.id
    _tick(org_id)
    run, stepruns = _run(org_id, rid)
    assert run.state == "succeeded", (run.error, [(r.step_id, r.status, r.error) for r in stepruns])
    assert [r.step_id for r in stepruns] == ["lookup", "ticket", "tag", "owner"]
    with SessionLocal() as s:
        set_tenant(s, org_id)
        ticket = s.execute(select(Ticket).where(Ticket.finding_id == fid)).scalar_one()
        assert ticket.priority == "critical" and ticket.ticket_type == "remediation"
        assert "kev-exposed" in s.get(Asset, aid).tags
        notes = s.execute(select(Notification).where(Notification.event == "soar.notify",
                                                     Notification.recipient_user_id == owner_id)).scalars().all()
        assert notes and "internet-facing" in notes[0].subject
    assert run.outputs["ticket"] == ticket.reference


def test_trigger_matching_idempotency_and_switches(org_a, org_b):
    org_id = org_a[0]
    pid = _publish(org_id, _definition({"id": "r", "type": "recommend", "params": {"title": "{{ inputs.title }}"}},
                                       triggers=[{"event": "alert.created", "when": "trigger.payload.severity == 'high'"}],
                                       inputs=[{"name": "title", "type": "string", "required": True}]))
    _publish(org_b[0], _definition({"id": "r", "type": "recommend", "params": {"title": "b"}},
                                   triggers=[{"event": "alert.created"}]))
    first = _trigger(org_id, "alert.created", {"alert_id": "A1", "severity": "high", "title": "t1"})
    again = _trigger(org_id, "alert.created", {"alert_id": "A1", "severity": "high", "title": "t1"})
    other = _trigger(org_id, "alert.created", {"alert_id": "A2", "severity": "high", "title": "t2"})
    low = _trigger(org_id, "alert.created", {"alert_id": "A3", "severity": "low", "title": "t3"})
    assert len(first) == 1 and first == again and other != first and low == []
    missing = _trigger(org_id, "alert.created", {"alert_id": "A4", "severity": "high"})
    run, _ = _run(org_id, missing[0])
    assert run.state == "failed" and "missing required input" in run.error
    assert _trigger(org_id, "no.such.event", {"x": 1}) == []
    with SessionLocal() as s:                         # disabled playbook: not triggered
        set_tenant(s, org_id)
        s.get(SoarPlaybook, pid).enabled = False
        s.commit()
    assert _trigger(org_id, "alert.created", {"alert_id": "A5", "severity": "high", "title": "x"}) == []
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.get(SoarPlaybook, pid).enabled = True
        s.commit()
    switch(soar=False)
    assert _trigger(org_id, "alert.created", {"alert_id": "A6", "severity": "high", "title": "x"}) == []
    switch(soar=True)
    _tick(org_id)
    run, _ = _run(org_id, first[0])
    assert run.state == "succeeded" and run.outputs["recommendations"][0]["title"] == "t1"
    # Tenant isolation: org_a's event never starts org_b's playbook, nor the reverse.
    with SessionLocal() as s:
        set_tenant(s, org_b[0])
        assert s.execute(select(SoarRun).where(SoarRun.organization_id == org_b[0])).scalars().all() == []
        assert s.get(SoarRun, run.id) is None


def _brute_force(org_id):
    with SessionLocal() as s:
        service.seed_starters(s, org_id, actor_label="test")
        pb = s.execute(select(SoarPlaybook).where(SoarPlaybook.organization_id == org_id,
                                                  SoarPlaybook.slug == "brute-force-block")).scalar_one()
        pb.enabled = True
        s.commit()


def test_brute_force_approval_then_sentinel_proposal(org_a, monkeypatch):
    org_id = org_a[0]
    proposals = []

    def propose_action(session, organization_id, **kw):
        proposals.append((organization_id, kw))
        return {"proposal_id": "P-1", "status": "pending_approval", "denied_controls": []}

    _fake(monkeypatch, {("sentinel", "propose_action"): propose_action})
    approver_id, approver_email = user(org_id, ["sentinel-approver"])
    bystander_id, _ = user(org_id, ["soc-analyst"])
    _brute_force(org_id)
    internal = _trigger(org_id, "alert.created", {"alert_id": "B0", "category": "brute_force",
                                                  "source_ip": "198.19.14.40"})
    rid = _trigger(org_id, "alert.created", {"alert_id": "B1", "category": "brute_force",
                                             "source_ip": "203.0.113.50", "title": "SSH brute force"})[0]
    _tick(org_id)
    run, _ = _run(org_id, internal[0])
    assert run.state == "succeeded" and run.outputs["recommendations"][0]["suggested_action"] == "investigate_host"
    run, stepruns = _run(org_id, rid)
    assert run.state == "waiting_approval" and proposals == []
    with SessionLocal() as s:
        set_tenant(s, org_id)
        approval = s.execute(select(SoarApproval).where(SoarApproval.run_id == run.id)).scalar_one()
        assert approval.approver_role == "sentinel-approver" and "203.0.113.50" in approval.prompt
        asked = s.execute(select(Notification).where(Notification.event == "soar.approval_requested",
                                                     Notification.recipient_user_id == approver_id)).scalars().all()
        assert asked
        with pytest.raises(engine.ApprovalError, match="role"):
            engine.decide(s, approval, user_id=bystander_id, label="soc", decision="approved", comment=None)
        engine.decide(s, approval, user_id=approver_id, label=approver_email, decision="approved", comment="ok")
        s.commit()
        with pytest.raises(engine.ApprovalError, match="already"):
            engine.decide(s, approval, user_id=approver_id, label=approver_email, decision="rejected", comment=None)
    _tick(org_id)
    run, stepruns = _run(org_id, rid)
    assert run.state == "succeeded", run.error
    assert len(proposals) == 1
    org, kw = proposals[0]
    assert org == org_id and kw["action"] == "block_ip" and kw["target"] == "203.0.113.50"
    assert kw["source_kind"] == "playbook_run" and kw["source_id"].startswith(str(run.id))
    assert approver_email in kw["requested_by_label"]
    assert run.outputs["decision"] == "approved" and run.outputs["proposal"] == "P-1"


def test_approval_escalates_then_times_out_without_proposing(org_a, monkeypatch):
    org_id = org_a[0]
    proposals = []
    _fake(monkeypatch, {("sentinel", "propose_action"): lambda *a, **k: proposals.append(k) or {}})
    manager_id, _ = user(org_id, ["security-manager"])
    _brute_force(org_id)
    rid = _trigger(org_id, "alert.created", {"alert_id": "T1", "category": "brute_force", "source_ip": "198.51.100.23"})[0]
    _tick(org_id)
    with SessionLocal() as s:
        set_tenant(s, org_id)
        approval = s.execute(select(SoarApproval).where(SoarApproval.run_id == uuid.UUID(rid))).scalar_one()
        due = approval.due_at
    later = due + dt.timedelta(minutes=1)
    with SessionLocal() as s:
        assert engine.expire_approvals(s, org_id, later) == {"escalated": 1, "timed_out": 0}
        s.commit()
        set_tenant(s, org_id)
        approval = s.execute(select(SoarApproval).where(SoarApproval.run_id == uuid.UUID(rid))).scalar_one()
        assert approval.escalated_at is not None and approval.state == "pending" and approval.due_at > later
        escalated = s.execute(select(Notification).where(Notification.event == "soar.approval_escalated",
                                                         Notification.recipient_user_id == manager_id)).scalars().all()
        assert escalated
        final = approval.due_at + dt.timedelta(minutes=1)
    with SessionLocal() as s:
        assert engine.expire_approvals(s, org_id, final) == {"escalated": 0, "timed_out": 1}
        s.commit()
    _tick(org_id, now=final)
    run, _ = _run(org_id, rid)
    assert run.state == "succeeded" and run.outputs["decision"] == "timed_out"
    assert proposals == []


def test_manual_starter_cannot_approve_own_run(org_a):
    org_id = org_a[0]
    uid, email = user(org_id, ["sentinel-approver", "detection-engineer"])
    appr = {"id": "a", "type": "approval", "params": {"approver_role": "sentinel-approver", "timeout_minutes": 30},
            "branches": {"approved": "r"}}
    rec = {"id": "r", "type": "recommend", "params": {"title": "done"}}
    pid = _publish(org_id, _definition(appr, rec))
    rid = _trigger(org_id, "manual", {}, playbook_id=pid, actor_id=uid, actor_label=email)[0]
    _tick(org_id)
    with SessionLocal() as s:
        set_tenant(s, org_id)
        approval = s.execute(select(SoarApproval).where(SoarApproval.run_id == uuid.UUID(rid))).scalar_one()
        with pytest.raises(engine.ApprovalError, match="started this run"):
            engine.decide(s, approval, user_id=uid, label=email, decision="approved", comment=None)


def test_transient_failures_retry_with_backoff(org_a, monkeypatch):
    org_id = org_a[0]
    calls = []

    def lookup(session, organization_id, values):
        calls.append(values)
        if len(calls) < 3:
            raise ConnectionError("TIP unavailable")
        return {"203.0.113.77": [{"type": "ipv4", "confidence": 90}]}

    _fake(monkeypatch, {("tip", "lookup"): lookup})
    step = {"id": "tip", "type": "enrich", "params": {"kind": "indicator", "values": ["203.0.113.77"]},
            "retry": {"max_attempts": 3, "backoff_seconds": 10, "factor": 2}}
    pid = _publish(org_id, _definition(step))
    rid = _trigger(org_id, "manual", {}, playbook_id=pid)[0]
    t0 = dt.datetime.now(UTC)
    _tick(org_id, now=t0, rounds=1)
    run, stepruns = _run(org_id, rid)
    assert run.state == "waiting" and run.resume_at == t0 + dt.timedelta(seconds=10)
    _tick(org_id, now=t0 + dt.timedelta(seconds=5), rounds=1)       # not due yet
    assert len(calls) == 1
    _tick(org_id, now=t0 + dt.timedelta(seconds=11), rounds=1)
    run, _ = _run(org_id, rid)
    assert len(calls) == 2 and run.resume_at == t0 + dt.timedelta(seconds=31)   # 10 * 2^1 later
    _tick(org_id, now=t0 + dt.timedelta(seconds=40), rounds=1)
    run, stepruns = _run(org_id, rid)
    assert run.state == "succeeded" and len(calls) == 3
    assert [(r.attempt, r.status) for r in stepruns] == [(1, "retrying"), (2, "retrying"), (3, "succeeded")]
    assert run.context["steps"]["tip"]["matched"] == 1
    # Exhausted: on_error decides.
    calls.clear()
    monkeypatch.setattr(steps, "owner", lambda *a: (lambda *x: (_ for _ in ()).throw(ConnectionError("down"))))
    step2 = dict(step, retry={"max_attempts": 2, "backoff_seconds": 1, "factor": 1}, on_error="fallback")
    fallback = {"id": "fallback", "type": "recommend", "params": {"title": "TIP down: {{ error.message }}"}}
    pid2 = _publish(org_id, _definition(step2, fallback))
    rid2 = _trigger(org_id, "manual", {}, playbook_id=pid2)[0]
    for k in range(3):
        _tick(org_id, now=t0 + dt.timedelta(seconds=5 * k), rounds=1)
    run, stepruns = _run(org_id, rid2)
    assert run.state == "succeeded" and "after 2 attempt" in run.outputs["recommendations"][0]["title"]


def test_completed_steps_are_not_replayed(org_a):
    """Idempotent resume: a run put back to queued re-executes nothing that succeeded."""
    org_id = org_a[0]
    with SessionLocal() as s:
        a = asset(s, org_id)
        s.commit()
        aid = a.id
    tag = {"id": "tag", "type": "set_field", "params": {"target": "asset.tags", "id": str(aid), "value": ["x1"]},
           "next": "wait"}
    wait = {"id": "wait", "type": "wait", "params": {"seconds": 60}, "next": "tag2"}
    tag2 = {"id": "tag2", "type": "set_field", "params": {"target": "asset.tags", "id": str(aid), "value": ["x2"]}}
    pid = _publish(org_id, _definition(tag, wait, tag2))
    rid = _trigger(org_id, "manual", {}, playbook_id=pid)[0]
    t0 = dt.datetime.now(UTC)
    _tick(org_id, now=t0, rounds=1)
    with SessionLocal() as s:                       # simulate a crash: cursor back at the start
        set_tenant(s, org_id)
        run = s.get(SoarRun, uuid.UUID(rid))
        run.cursor, run.state, run.resume_at = "tag", "queued", None
        s.commit()
    _tick(org_id, now=t0 + dt.timedelta(seconds=61), rounds=2)
    run, stepruns = _run(org_id, rid)
    assert run.state == "succeeded"
    assert [r.step_id for r in stepruns if r.step_id == "tag"] == ["tag"]
    with SessionLocal() as s:
        set_tenant(s, org_id)
        assert sorted(s.get(Asset, aid).tags) == ["x1", "x2"]


def test_failure_compensates_internal_changes(org_a):
    org_id = org_a[0]
    with SessionLocal() as s:
        a = asset(s, org_id, tags=["keep"])
        t = ticketing.create_ticket(s, org_id, ticket_type="incident", title="t", priority="low")
        s.commit()
        aid, tid = a.id, t.id
    prio = {"id": "prio", "type": "set_field", "params": {"target": "ticket.priority", "id": str(tid), "value": "critical"},
            "next": "tags"}
    tags = {"id": "tags", "type": "set_field", "params": {"target": "asset.tags", "id": str(aid), "value": ["soar-x"]},
            "next": "new"}
    new = {"id": "new", "type": "create_ticket", "params": {"title": "made by the run"}, "next": "boom"}
    boom = {"id": "boom", "type": "update_ticket", "params": {"ticket_id": str(tid), "state": "closed"}}
    pid = _publish(org_id, _definition(prio, tags, new, boom, settings={"compensate_on_failure": True}))
    rid = _trigger(org_id, "manual", {}, playbook_id=pid)[0]
    _tick(org_id)
    run, stepruns = _run(org_id, rid)
    assert run.state == "failed" and "boom" in run.error and run.compensated
    with SessionLocal() as s:
        set_tenant(s, org_id)
        assert s.get(Ticket, tid).priority == "low"
        assert s.get(Asset, aid).tags == ["keep"]
        made = s.execute(select(Ticket).where(Ticket.title == "made by the run",
                                              Ticket.organization_id == org_id)).scalar_one()
        assert made.state == "cancelled"
        comps = s.execute(select(SoarCompensation).where(SoarCompensation.run_id == run.id)).scalars().all()
        assert {c.kind for c in comps} == {"field_set", "tags_added", "ticket_created"}
        assert all(c.state == "reverted" for c in comps)


def test_tampered_versions_are_refused_at_run(org_a):
    org_id = org_a[0]
    pid = _publish(org_id, _definition({"id": "r", "type": "recommend", "params": {"title": "x"}}))
    evil = _definition({"id": "x", "type": "shell", "params": {"command": "iptables -F"}})
    with SessionLocal() as s:
        set_tenant(s, org_id)
        # Written straight into the table, bypassing publish -- with a correct digest.
        v = SoarPlaybookVersion(organization_id=org_id, playbook_id=pid, version=99, definition=evil,
                                digest=dag.digest(evil), step_classes={})
        s.add(v)
        s.flush()
        s.get(SoarPlaybook, pid).current_version_id = v.id
        s.commit()
    rid = _trigger(org_id, "manual", {}, playbook_id=pid)[0]
    _tick(org_id)
    run, stepruns = _run(org_id, rid)
    assert run.state == "failed" and run.error.startswith("refused") and "shell" in run.error and stepruns == []
    good = _definition({"id": "r", "type": "recommend", "params": {"title": "y"}})
    with SessionLocal() as s:
        set_tenant(s, org_id)
        v = SoarPlaybookVersion(organization_id=org_id, playbook_id=pid, version=100, definition=good,
                                digest="0" * 64, step_classes={})
        s.add(v)
        s.flush()
        s.get(SoarPlaybook, pid).current_version_id = v.id
        s.commit()
    rid = _trigger(org_id, "manual", {}, playbook_id=pid)[0]
    _tick(org_id)
    run, _ = _run(org_id, rid)
    assert run.state == "failed" and "digest" in run.error
    with SessionLocal() as s:                       # and published rows cannot be edited at all
        set_tenant(s, org_id)
        with pytest.raises(DBAPIError, match="immutable"):
            s.execute(text("UPDATE soar_playbook_versions SET notes = 'edited' WHERE playbook_id = :p"),
                      {"p": pid})
        s.rollback()


def test_a_propose_step_without_approval_is_refused_at_run(org_a, monkeypatch):
    """Defence in depth: even a version that skipped publish cannot reach Sentinel ungated."""
    org_id = org_a[0]
    called = []
    _fake(monkeypatch, {("sentinel", "propose_action"): lambda *a, **k: called.append(k) or {}})
    pid = _publish(org_id, _definition({"id": "r", "type": "recommend", "params": {"title": "x"}}))
    ungated = _definition({"id": "p", "type": "propose_sentinel_action",
                           "params": {"action": "block_ip", "target": "203.0.113.9", "reason": "x"}})
    real_validate = dag.validate
    # Pretend the static check had a hole: the run-time check must still refuse.
    monkeypatch.setattr(dag, "validate", lambda d, **k: dag.Report() if d == ungated else real_validate(d, **k))
    with SessionLocal() as s:
        set_tenant(s, org_id)
        v = SoarPlaybookVersion(organization_id=org_id, playbook_id=pid, version=7, definition=ungated,
                                digest=dag.digest(ungated), step_classes={})
        s.add(v)
        s.flush()
        s.get(SoarPlaybook, pid).current_version_id = v.id
        s.commit()
    rid = _trigger(org_id, "manual", {}, playbook_id=pid)[0]
    _tick(org_id)
    run, stepruns = _run(org_id, rid)
    assert run.state == "failed" and "refused" in run.error and called == []
    assert stepruns[0].status == "refused"


def test_kill_switch_and_concurrency_limit(org_a):
    org_id = org_a[0]
    wait = {"id": "w", "type": "wait", "params": {"seconds": 600}}
    pid = _publish(org_id, _definition(wait, settings={"max_concurrent": 1}))
    rids = [_trigger(org_id, "manual", {}, playbook_id=pid)[0] for _ in range(3)]
    with SessionLocal() as s:
        engine.execute_due(s, org_id)               # one claim per tick for this playbook
    states = sorted(_run(org_id, r)[0].state for r in rids)
    assert states == ["queued", "queued", "waiting"]
    with SessionLocal() as s:
        settings = engine.settings_for(s, org_id, create=True)
        settings.kill_switch, settings.kill_reason = True, "incident drill"
        s.commit()
    assert _trigger(org_id, "manual", {}, playbook_id=pid) == []
    with SessionLocal() as s:
        engine.execute_due(s, org_id)
    assert {_run(org_id, r)[0].state for r in rids} == {"killed"}
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.execute(select(SoarSettings).where(SoarSettings.organization_id == org_id)).scalar_one().kill_switch = False
        s.commit()
    assert len(_trigger(org_id, "manual", {}, playbook_id=pid)) == 1


def test_loops_are_bounded_and_collect_results(org_a):
    org_id = org_a[0]
    loop = {"id": "each", "type": "loop", "params": {
        "items": "{{ inputs.ips }}", "max_items": 3,
        "step": {"type": "enrich", "params": {"kind": "network", "values": "{{ item }}"}}}, "next": "sum"}
    total = {"id": "sum", "type": "set_variable", "params": {"name": "n", "value": "{{ steps.each.count }}"}}
    pid = _publish(org_id, _definition(loop, total, inputs=[{"name": "ips", "type": "list"}]))
    ips = ["203.0.113.1", "203.0.113.2", "198.19.14.40", "198.51.100.4", "192.0.2.9"]
    rid = _trigger(org_id, "manual", {}, playbook_id=pid, inputs={"ips": ips})[0]
    _tick(org_id)
    run, stepruns = _run(org_id, rid)
    assert run.state == "succeeded"
    out = run.context["steps"]["each"]
    assert out["count"] == 3 and out["truncated"] and out["total"] == 5
    assert out["results"][2]["results"]["198.19.14.40"]["internal"] is True
    assert run.context["vars"]["n"] == 3
    assert sorted(r.iteration for r in stepruns if r.step_id == "each") == [-1, 0, 1, 2]


def test_scheduled_trigger_fires_once_per_slot(org_a):
    org_id = org_a[0]
    pid = _publish(org_id, _definition({"id": "r", "type": "recommend", "params": {"title": "tick"}},
                                       triggers=[{"event": "schedule", "cron": "*/5 * * * *"}]))
    base = dt.datetime.now(UTC).replace(second=0, microsecond=0) + dt.timedelta(minutes=10)
    with SessionLocal() as s:
        assert service.fire_schedules(s, org_id, base) == 1
        s.commit()
        assert service.fire_schedules(s, org_id, base + dt.timedelta(seconds=30)) == 0
        s.commit()
        assert service.fire_schedules(s, org_id, base + dt.timedelta(minutes=5)) == 1
        s.commit()
        set_tenant(s, org_id)
        runs = s.execute(select(SoarRun).where(SoarRun.playbook_id == pid)).scalars().all()
        assert len(runs) == 2 and {r.trigger_event for r in runs} == {"schedule"}


def test_hooks_template_registration_and_payload(org_a):
    from veyrs.services import notifications

    assert "soar.approval_requested" in notifications.BUILTIN_TEMPLATES
    assert hooks.on_workflow_event in workflow.LISTENERS
    with SessionLocal() as s:
        a = asset(s, org_a[0], exposure="internet")
        f = finding(s, org_a[0], a, kev=True)
        payload = hooks.finding_payload(s, f)
        s.rollback()
    assert payload["exposure"] == "internet" and payload["kev"] is True and payload["finding_id"]
