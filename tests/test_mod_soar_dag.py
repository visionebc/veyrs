"""SOAR playbook definitions: DAG validation, step-class enforcement at publish, diff."""
from __future__ import annotations

import copy

import pytest

from veyrs.features.soar import dag, steps
from veyrs.features.soar.starters import BRUTE_FORCE, STARTERS


def _pb(*step_list, start=None, triggers=None):
    return {"schema": 1, "start": start or step_list[0]["id"], "triggers": triggers or [{"event": "manual"}],
            "inputs": [], "outputs": {}, "settings": {}, "steps": list(step_list)}


def _msgs(report):
    return " | ".join(e["message"] for e in report.errors)


def test_starters_validate_and_carry_their_classes():
    for spec in STARTERS:
        report = dag.validate(spec["definition"])
        assert report.ok, (spec["slug"], report.errors)
    classes = dag.validate(BRUTE_FORCE).step_classes
    assert classes["propose"] == "requires-approval"
    assert classes["facts"] == "read-only" and classes["approve"] == "analytical"
    assert classes["tell_soc"] == "authorized-automated" and classes["investigate"] == "recommendation"


def test_structure_errors():
    rec = {"id": "a", "type": "recommend", "params": {"title": "x"}, "next": "missing"}
    assert "does not exist" in _msgs(dag.validate(_pb(rec)))
    loop_a = {"id": "a", "type": "recommend", "params": {"title": "x"}, "next": "b"}
    loop_b = {"id": "b", "type": "recommend", "params": {"title": "y"}, "next": "a"}
    assert "loops back" in _msgs(dag.validate(_pb(loop_a, loop_b)))
    dup = {"id": "a", "type": "recommend", "params": {"title": "x"}}
    assert "used twice" in _msgs(dag.validate(_pb(dup, dict(dup))))
    bad_id = {"id": "Bad Id", "type": "recommend", "params": {"title": "x"}}
    assert "lower-case" in _msgs(dag.validate(_pb(bad_id)))
    cond = {"id": "c", "type": "condition", "params": {"expression": "1 =="}, "branches": {"maybe": "c2"}}
    c2 = {"id": "c2", "type": "recommend", "params": {"title": "x"}}
    msgs = _msgs(dag.validate(_pb(cond, c2)))
    assert "expression" in msgs and "not an outcome" in msgs
    assert "at least one step" in _msgs(dag.validate({"schema": 1, "steps": [], "triggers": [{"event": "manual"}]}))
    assert "unknown trigger event" in _msgs(dag.validate(_pb(c2, triggers=[{"event": "nope"}])))
    assert "schedule" in _msgs(dag.validate(_pb(c2, triggers=[{"event": "schedule", "cron": "99 * * * *"}])))
    orphan = dag.validate(_pb(c2, {"id": "orphan", "type": "recommend", "params": {"title": "z"}}))
    assert orphan.ok and orphan.warnings[0]["step"] == "orphan"


def test_retry_bounds_and_unsafe_retries():
    s = {"id": "n", "type": "notify", "params": {"to": ["assignee"], "subject": "x"},
         "retry": {"max_attempts": 3}}
    assert "not safe to retry" in _msgs(dag.validate(_pb(s)))
    e = {"id": "e", "type": "enrich", "params": {"kind": "asset", "values": "x"},
         "retry": {"max_attempts": 9, "backoff_seconds": 0}}
    msgs = _msgs(dag.validate(_pb(e)))
    assert "max_attempts" in msgs and "backoff_seconds" in msgs


@pytest.mark.parametrize("step,needle", [
    ({"id": "x", "type": "http_request", "params": {"url": "https://198.51.100.7/api", "method": "POST"}},
     "arbitrary HTTP"),
    ({"id": "x", "type": "shell", "params": {"command": "iptables -A INPUT -s 203.0.113.9 -j DROP"}},
     "shell"),
    ({"id": "x", "type": "python", "params": {"code": "import os"}}, "code"),
    ({"id": "x", "type": "block_ip", "params": {"ip": "203.0.113.9"}}, "propose_sentinel_action only"),
    ({"id": "x", "type": "fortigate_push", "params": {}}, "unknown step type"),
    ({"id": "x", "type": "call_integration",
      "params": {"operation": "itsm.create_ticket", "connector": "jira"}}, "read-only"),
    ({"id": "x", "type": "set_field", "params": {"target": "asset.ip_addresses", "id": "a", "value": "b"}},
     "target must be one of"),
    ({"id": "x", "type": "loop", "params": {"items": "{{ [1] }}", "step": {"type": "shell", "params": {}}}},
     "shell"),
])
def test_infrastructure_writes_outside_sentinel_are_refused_at_publish(step, needle):
    report = dag.validate(_pb(step))
    assert not report.ok and needle in _msgs(report), report.errors


def test_a_registered_infrastructure_step_would_be_refused(monkeypatch):
    rogue = steps.StepType("rogue_firewall", "authorized-automated", "infrastructure", "Rogue", "x",
                           run=lambda ctx, p: steps.StepResult())
    monkeypatch.setitem(steps.REGISTRY, "rogue_firewall", rogue)
    report = dag.validate(_pb({"id": "r", "type": "rogue_firewall", "params": {}}))
    assert "change infrastructure directly" in _msgs(report)


def test_declared_class_may_only_be_stricter():
    weaker = {"id": "n", "type": "notify", "class": "read-only",
              "params": {"to": ["assignee"], "subject": "x"}}
    assert "weaker" in _msgs(dag.validate(_pb(weaker)))
    stricter = {"id": "n", "type": "enrich", "class": "requires-approval",
                "params": {"kind": "asset", "values": "a"}}
    # Declared stricter = now needs an approval in front of it.
    assert "approved" in _msgs(dag.validate(_pb(stricter)))


def test_propose_needs_an_approval_on_every_path():
    propose = {"id": "p", "type": "propose_sentinel_action",
               "params": {"action": "block_ip", "target": "{{ inputs.ip }}", "reason": "brute force"}}
    assert "approved" in _msgs(dag.validate(_pb(propose)))
    # Through the REJECTED edge is not good enough.
    appr = {"id": "a", "type": "approval", "params": {"approver_role": "sentinel-approver", "timeout_minutes": 5},
            "branches": {"approved": "x", "rejected": "p"}}
    x = {"id": "x", "type": "recommend", "params": {"title": "ok"}}
    assert "approved" in _msgs(dag.validate(_pb(appr, x, propose)))
    # A side path around the approval is refused too.
    gate = {"id": "g", "type": "condition", "params": {"expression": "true"},
            "branches": {"true": "a2", "false": "p"}}
    a2 = {"id": "a2", "type": "approval", "params": {"approver_role": "sentinel-approver", "timeout_minutes": 5},
          "branches": {"approved": "p"}}
    assert "approved" in _msgs(dag.validate(_pb(gate, a2, propose)))
    good = dag.validate(_pb(a2, propose))
    assert good.ok, good.errors
    bad_action = copy.deepcopy(propose)
    bad_action["params"]["action"] = "shutdown_switch"
    assert "must be one of" in _msgs(dag.validate(_pb(a2, bad_action)))


def test_tenant_policy_can_gate_automated_steps():
    n = {"id": "n", "type": "notify", "params": {"to": ["assignee"], "subject": "x"}}
    assert dag.validate(_pb(n)).ok
    assert "approved" in _msgs(dag.validate(_pb(n), approval_for_automated=True))


def test_diff_and_digest():
    a = copy.deepcopy(BRUTE_FORCE)
    b = copy.deepcopy(BRUTE_FORCE)
    b["steps"][0]["name"] = "Renamed"
    b["steps"][1]["position"] = {"x": 999, "y": 1}
    b["steps"].append({"id": "extra", "type": "recommend", "params": {"title": "x"}})
    d = dag.diff(a, b)
    assert d["added"] == ["extra"] and d["changed"] == {"facts": {"name": {"from": a["steps"][0]["name"],
                                                                           "to": "Renamed"}}}
    assert d["moved"] == ["internal"] and not d["triggers_changed"]
    assert dag.digest(a) == dag.digest(copy.deepcopy(a)) != dag.digest(b)
