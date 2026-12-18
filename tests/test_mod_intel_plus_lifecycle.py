"""Extended finding lifecycle: Detected/Confirmed/Exploitable/Mitigated/
Remediated/Verified/Accepted risk/False positive/Reopened over the existing
state machine; module off = the classic lifecycle."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from intel_plus_support import API, enable, make_finding, reset
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.intel_plus import service
from veyrs.models import (
    ALLOWED_TRANSITIONS, CLOSED_STATES, OPEN_STATES, AuditLog, Finding, FindingEvent,
    FindingState,
)
from veyrs.models.vulnerability import EXTENDED_STATES, OBSERVED_FIX_FROM
from veyrs.services import correlation


@pytest.fixture(autouse=True)
def _state():
    with restore_module_state():
        enable(True)
        reset()
        yield
        reset()


def _move(org_id, finding_id, target):  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org_id)
        f = s.get(Finding, finding_id)
        correlation.transition(s, f, target, actor_label="tester")
        s.commit()
        return f.state


def test_extended_states_are_open_valid_and_never_strand_a_finding():
    values = {s.value for s in FindingState}
    assert EXTENDED_STATES <= values and EXTENDED_STATES <= OPEN_STATES
    assert not (EXTENDED_STATES & CLOSED_STATES)
    classic = values - EXTENDED_STATES
    for state in EXTENDED_STATES:
        assert ALLOWED_TRANSITIONS[state] & classic, state      # always an exit to a classic state
    # pre-existing guarantees untouched
    assert "accepted_risk" not in ALLOWED_TRANSITIONS["new"]
    assert {"mitigated", "reopened", "confirmed"} <= OBSERVED_FIX_FROM   # reimport may close them


def test_full_extended_path_is_recorded_and_audited_through_the_api(client, org_a, admin_a):
    org_id = org_a[0]
    fid = make_finding(org_id, "CVE-2099-2001")
    for target in ("confirmed", "exploitable", "mitigated", "remediated", "verification",
                   "verified", "reopened", "in_progress"):
        r = client.post(f"{API}/findings/{fid}/transition", headers=admin_a,
                        json={"state": target, "note": f"to {target}"})
        assert r.status_code == 200, (target, r.text)
    with SessionLocal() as s:
        set_tenant(s, org_id)
        events = s.execute(select(FindingEvent.from_state, FindingEvent.to_state)
                           .where(FindingEvent.finding_id == fid)
                           .order_by(FindingEvent.created_at)).all()
        audits = s.execute(select(AuditLog.action).where(
            AuditLog.object_id == str(fid), AuditLog.action == "finding.transition")).all()
        f = s.get(Finding, fid)
    assert [tuple(e) for e in events][:3] == [("new", "confirmed"), ("confirmed", "exploitable"),
                                              ("exploitable", "mitigated")]
    assert len(audits) == 8                                          # every transition audited
    assert f.triaged_at is not None                                  # confirming is triage
    timeline = client.get(f"{API}/findings/{fid}/timeline", headers=admin_a).json()
    kinds = [e["kind"] for e in timeline["events"]]
    for kind in ("detected", "confirmed", "exploitable", "mitigated", "remediation",
                 "verification", "reopened"):
        assert kind in kinds, kind
    assert timeline["phase"] == "confirmed"                         # in_progress


def test_module_off_refuses_entering_but_allows_leaving(client, org_a, admin_a):
    org_id = org_a[0]
    fid = make_finding(org_id, "CVE-2099-2002")
    assert _move(org_id, fid, "confirmed") == "confirmed"
    enable(False)
    other = make_finding(org_id, "CVE-2099-2003")
    r = client.post(f"{API}/findings/{other}/transition", headers=admin_a,
                    json={"state": "confirmed"})
    assert r.status_code == 409 and "intel_plus" in r.json()["detail"]
    with pytest.raises(correlation.TransitionError):
        _move(org_id, fid, "exploitable")                            # extended -> extended: no
    assert _move(org_id, fid, "risk_assessed") == "risk_assessed"    # extended -> classic: yes
    # the classic lifecycle is exactly as before
    assert _move(org_id, other, "triaged") == "triaged"
    assert client.get(f"{API}/intel/lifecycle", headers=admin_a).status_code == 404


def _classic_path(current, target):  # noqa: ANN001
    """The BFS of correlation.path_to over the graph WITHOUT the extended states."""
    graph = {k: {t for t in v if t not in EXTENDED_STATES}
             for k, v in ALLOWED_TRANSITIONS.items() if k not in EXTENDED_STATES}
    if current == target:
        return []
    seen, queue = {current}, [(current, [])]
    while queue:
        state, trail = queue.pop(0)
        for nxt in sorted(graph.get(state, set())):
            if nxt in seen:
                continue
            if nxt == target:
                return trail + [nxt]
            seen.add(nxt)
            queue.append((nxt, trail + [nxt]))
    return None


def test_automation_never_routes_through_extended_states():
    classic = sorted({s.value for s in FindingState} - EXTENDED_STATES)
    for current in classic:
        for target in classic:
            assert correlation.path_to(current, target) == _classic_path(current, target), (
                current, target)
    assert correlation.path_to("new", "confirmed") == ["confirmed"]  # only as the target


def test_reimport_closure_still_applies_to_extended_states(org_a):
    org_id = org_a[0]
    fid = make_finding(org_id, "CVE-2099-2004")
    _move(org_id, fid, "confirmed")
    _move(org_id, fid, "mitigated")
    with SessionLocal() as s:
        set_tenant(s, org_id)
        f = s.get(Finding, fid)
        assert correlation.observe_fix(s, f, "remediated", details={"origin": "rescan"})
        s.commit()
        assert f.state == "remediated" and f.remediated_at is not None


def test_lifecycle_endpoint_and_phase_mapping(client, admin_a):
    body = client.get(f"{API}/intel/lifecycle", headers=admin_a).json()
    assert body["extended_enabled"] is True
    assert [p["key"] for p in body["phases"]] == [
        "detected", "confirmed", "exploitable", "mitigated", "remediated", "verified",
        "accepted_risk", "false_positive", "reopened"]
    covered = {s for p in body["phases"] for s in p["states"]}
    assert covered == {s.value for s in FindingState}                # every state has a phase
    assert "confirmed" in body["transitions"]["new"]
    assert service.lifecycle_phase("new") == "detected"
    assert service.lifecycle_phase("new", reopened=True) == "reopened"
    assert service.lifecycle_phase("exception") == "accepted_risk"
