"""The 13 controls: order, double evaluation, and deny on any failed OR unknown control.

Ported intent of SATOM tests/test_sentinel_response.py (gate order, kill
switch, protected network before trust, TTL, circuit breaker, mechanism
verification), plus the VEYRS inputs of control 13 (device verification,
product coverage, SATOM peer).
"""
from __future__ import annotations

import datetime as dt
import uuid

import pytest

from _module_helpers import restore_module_state
from sqlalchemy import delete

from sentinel_support import arm, enable, make_device, reset, settings
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events.models import MaintenanceWindow, TrustedNetwork
from veyrs.features.sentinel import actions, service
from veyrs.features.sentinel import config as cfgmod
from veyrs.features.sentinel.models import (
    SentinelAction, SentinelDevice, SentinelIncident, SentinelPeer, SentinelPolicy,
)

UTC = dt.timezone.utc
EXPECTED_ORDER = ("catalog", "kill_switch", "protected_network", "trusted_source",
                  "maintenance_window", "policy_exists", "policy_enabled", "executable_mechanism",
                  "level", "confidence", "ttl", "circuit_breaker", "mechanism_verified")


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():
        enable(True)
        reset()
        yield
        reset()


def _incident(org, *, src="203.0.113.9", score=90, device_id=None, product="fortiweb"):  # noqa: ANN001, ANN202
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        set_tenant(s, org)
        inc = SentinelIncident(organization_id=org, ref=f"SNT-T-{uuid.uuid4().hex[:6]}",
                               first_seen=now, last_seen=now, equipment="fw-lab", product=product,
                               policy="pol-web", src_ip=src, attack_family="sqli", score=score,
                               device_id=device_id, severity="high")
        s.add(inc)
        s.commit()
        return inc.id


def _base(org):  # noqa: ANN001, ANN202
    dev = make_device(org)
    arm(org, level=2, min_confidence=50, ttl=30)
    return _incident(org, device_id=dev), dev


def _eval(org, inc_id, action="block_ip", target=None, **kw):  # noqa: ANN001, ANN003, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        inc = s.get(SentinelIncident, inc_id) if inc_id else None
        tgt = target if target is not None else (inc.src_ip if inc else "203.0.113.9")
        return actions.evaluate(s, org, action_type=action, incident=inc, target=tgt, **kw)


def _status(v: dict, key: str) -> str:
    return next(c["status"] for c in v["checks"] if c["control"] == key)


def test_thirteen_controls_in_order_and_all_pass(org_a):
    org = org_a[0]
    assert tuple(c[0] for c in actions.CONTROLS) == EXPECTED_ORDER
    inc, _dev = _base(org)
    v = _eval(org, inc)
    assert [c["control"] for c in v["checks"]] == list(EXPECTED_ORDER)
    assert v["allowed"], v["reason"]
    assert all(c["status"] == "pass" for c in v["checks"]) and v["denied_controls"] == []


def _set_policy(org, **values):  # noqa: ANN001, ANN003
    with SessionLocal() as s:
        set_tenant(s, org)
        p = actions.policy(s, org, "block_ip")
        for k, val in values.items():
            setattr(p, k, val)
        s.commit()


def _fail_catalog(org, inc):  # noqa: ANN001, ANN202
    return {"action": "rate_limit_ip"}


def _fail_kill(org, inc):  # noqa: ANN001, ANN202
    settings(org, response_enabled=False)


def _fail_protected(org, inc):  # noqa: ANN001, ANN202
    return {"target": "198.19.4.40"}


def _fail_trusted(org, inc):  # noqa: ANN001, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        s.add(TrustedNetwork(organization_id=org, cidr="203.0.113.0/24", reason="scanner"))
        s.commit()


def _fail_maintenance(org, inc):  # noqa: ANN001, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        s.add(MaintenanceWindow(organization_id=org, name="w", kind="one_off",
                                starts_at=dt.datetime.now(UTC) - dt.timedelta(minutes=5),
                                ends_at=dt.datetime.now(UTC) + dt.timedelta(minutes=5),
                                hostnames=["fw-lab"]))
        s.commit()


def _fail_policy_exists(org, inc):  # noqa: ANN001, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        s.execute(delete(SentinelPolicy).where(SentinelPolicy.organization_id == org,
                                               SentinelPolicy.action_type == "block_ip"))
        s.commit()


def _fail_policy_enabled(org, inc):  # noqa: ANN001, ANN202
    _set_policy(org, enabled=False)


def _fail_executable(org, inc):  # noqa: ANN001, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        actions.ensure_policies(s, org)
        p = actions.policy(s, org, "tune_signature")
        p.enabled, p.level = True, 1
        s.commit()
    return {"action": "tune_signature", "target": "pol-web:030000001"}


def _fail_level(org, inc):  # noqa: ANN001, ANN202
    _set_policy(org, level=1)


def _fail_confidence(org, inc):  # noqa: ANN001, ANN202
    _set_policy(org, min_confidence=99)


def _fail_ttl(org, inc):  # noqa: ANN001, ANN202
    _set_policy(org, ttl_minutes=0)


def _fail_budget(org, inc):  # noqa: ANN001, ANN202
    settings(org, max_actions_per_hour=1)
    with SessionLocal() as s:
        set_tenant(s, org)
        s.add(SentinelAction(organization_id=org, correlation_id="x", action_type="block_ip",
                             target="203.0.113.200", proposed_by="t", status="applied",
                             applied_at=dt.datetime.now(UTC)))
        s.commit()


def _fail_mechanism(org, inc):  # noqa: ANN001, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        for d in s.query(SentinelDevice).filter_by(organization_id=org):
            d.capability = {"policies": {"pol-web": {"block_ip": {"ok": False,
                                                                  "reason": "list not referenced"}}}}
        s.commit()


FAILS = {"catalog": _fail_catalog, "kill_switch": _fail_kill, "protected_network": _fail_protected,
         "trusted_source": _fail_trusted, "maintenance_window": _fail_maintenance,
         "policy_exists": _fail_policy_exists, "policy_enabled": _fail_policy_enabled,
         "executable_mechanism": _fail_executable, "level": _fail_level,
         "confidence": _fail_confidence, "ttl": _fail_ttl, "circuit_breaker": _fail_budget,
         "mechanism_verified": _fail_mechanism}


@pytest.mark.parametrize("control", EXPECTED_ORDER)
def test_each_control_failing_denies(org_a, control):
    org = org_a[0]
    inc, _dev = _base(org)
    kw = FAILS[control](org, inc) or {}
    v = _eval(org, inc, action=kw.get("action", "block_ip"), target=kw.get("target"))
    assert _status(v, control) == "fail", v["checks"]
    assert not v["allowed"] and control in v["denied_controls"]
    assert len(v["checks"]) == 13                    # every control still evaluated and recorded


def _unknown_kill(org, inc, mp):  # noqa: ANN001, ANN202
    orig = cfgmod.values

    def broken(session, org_id):  # noqa: ANN001, ANN202
        raise RuntimeError("settings table unreadable")

    mp.setattr(cfgmod, "values", broken)
    return {"restore": lambda: mp.setattr(cfgmod, "values", orig)}


def _unknown_protected(org, inc, mp):  # noqa: ANN001, ANN202
    settings(org, protect_cidrs="10.0.0.0/8\nnot-a-network")


def _unknown_trusted(org, inc, mp):  # noqa: ANN001, ANN202
    from veyrs.features.events import service as evs

    mp.setattr(evs, "is_trusted", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down")))


def _unknown_maintenance(org, inc, mp):  # noqa: ANN001, ANN202
    from veyrs.features.events import maintenance

    mp.setattr(maintenance, "windows", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down")))


def _unknown_policy(org, inc, mp):  # noqa: ANN001, ANN202
    _fail_policy_exists(org, inc)


def _unknown_executable(org, inc, mp):  # noqa: ANN001, ANN202
    return {"action": "rate_limit_ip"}


def _unknown_confidence(org, inc, mp):  # noqa: ANN001, ANN202
    return {"no_incident": True}


def _unknown_mechanism(org, inc, mp):  # noqa: ANN001, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        for d in s.query(SentinelDevice).filter_by(organization_id=org):
            d.capability_checked_at = None
        s.commit()


UNKNOWNS = {"kill_switch": _unknown_kill, "protected_network": _unknown_protected,
            "trusted_source": _unknown_trusted, "maintenance_window": _unknown_maintenance,
            "policy_enabled": _unknown_policy, "executable_mechanism": _unknown_executable,
            "level": _unknown_policy, "confidence": _unknown_confidence, "ttl": _unknown_policy,
            "circuit_breaker": _unknown_kill, "mechanism_verified": _unknown_mechanism}


@pytest.mark.parametrize("control", sorted(UNKNOWNS))
def test_each_control_unknown_denies(org_a, control, monkeypatch):
    org = org_a[0]
    inc, _dev = _base(org)
    kw = UNKNOWNS[control](org, inc, monkeypatch) or {}
    v = _eval(org, None if kw.get("no_incident") else inc, action=kw.get("action", "block_ip"),
              target="203.0.113.9")
    assert _status(v, control) == "unknown", v["checks"]
    assert not v["allowed"] and control in v["denied_controls"]


def test_catalog_and_policy_exists_have_no_unknown_state_but_any_unknown_denies(org_a, monkeypatch):
    """`catalog` and `policy_exists` are lookups (present or not). The decision rule is
    shown on its own: a single unknown anywhere denies even when all else passes."""
    org = org_a[0]
    inc, _dev = _base(org)
    real = actions._mechanism
    monkeypatch.setattr(actions, "_mechanism", lambda *a, **k: (actions.UNKNOWN, "no answer"))
    v = _eval(org, inc)
    monkeypatch.setattr(actions, "_mechanism", real)
    assert [c["status"] for c in v["checks"]].count("pass") == 12
    assert not v["allowed"] and v["denied_controls"] == ["mechanism_verified"]


def test_protected_network_is_checked_before_trust_and_parses_strictly(org_a):
    org = org_a[0]
    inc, _dev = _base(org)
    for bad in ("198.19.2.3", "127.0.0.1", "224.0.0.1", "not-an-ip", "0.0.0.0", "169.254.1.1"):
        v = _eval(org, inc, target=bad)
        assert _status(v, "protected_network") == "fail", bad
        assert v["reason"].startswith("protected_network")


def test_block_country_never_executes_and_tune_signature_writes_nothing(org_a):
    org = org_a[0]
    inc, _dev = _base(org)
    with SessionLocal() as s:
        set_tenant(s, org)
        p = actions.policy(s, org, "block_country")
        p.level, p.enabled = 3, True                   # an operator asks for autonomy...
        s.commit()
    v = _eval(org, inc, action="block_country", target="United States")
    assert not v["allowed"] and v["level"] == 1        # ...the catalog caps it at recommend
    assert _status(v, "level") == "fail" and _status(v, "mechanism_verified") == "fail"
    from veyrs.features.sentinel import fortiweb

    assert fortiweb.transport_for("block_country", {}) is None
    assert fortiweb.transport_for("tune_signature", {}) is None


def test_product_and_peer_are_inputs_of_control_13(org_a):
    org = org_a[0]
    dev = make_device(org)
    arm(org, min_confidence=0)
    adc = _incident(org, device_id=dev, product="fortiadc")
    v = _eval(org, adc)
    assert _status(v, "mechanism_verified") == "fail" and "fortiweb" in v["checks"][-1]["detail"]
    inc = _incident(org, device_id=dev)
    with SessionLocal() as s:
        set_tenant(s, org)
        s.add(SentinelPeer(organization_id=org, url="https://198.51.100.9", state="active",
                           responder_active=True, last_checked_at=dt.datetime.now(UTC)))
        s.commit()
    v = _eval(org, inc)
    assert _status(v, "mechanism_verified") == "fail" and "ACTIVE" in v["checks"][-1]["detail"]
    with SessionLocal() as s:
        set_tenant(s, org)
        p = s.query(SentinelPeer).filter_by(organization_id=org).one()
        p.state, p.responder_active = "delegated", False
        p.last_checked_at = dt.datetime.now(UTC) - dt.timedelta(hours=1)     # stale read-back
        s.commit()
    assert _status(_eval(org, inc), "mechanism_verified") == "unknown"
    with SessionLocal() as s:
        set_tenant(s, org)
        p = s.query(SentinelPeer).filter_by(organization_id=org).one()
        p.last_checked_at = dt.datetime.now(UTC)
        s.commit()
    assert _eval(org, inc)["allowed"]


def test_execution_phase_uses_the_live_device_check(org_a):
    org = org_a[0]
    inc, _dev = _base(org)
    assert _status(_eval(org, inc, phase="execution"), "mechanism_verified") == "unknown"
    v = _eval(org, inc, phase="execution", device_check={"ok": False, "reason": "list not referenced"})
    assert _status(v, "mechanism_verified") == "fail"
    assert _eval(org, inc, phase="execution", device_check={"ok": True, "reason": "ok"})["allowed"]


def test_proposal_records_controls_and_audits_and_is_deduplicated(org_a):
    from events_support import audit_actions

    org = org_a[0]
    inc_id, _dev = _base(org)
    with SessionLocal() as s:
        set_tenant(s, org)
        inc = s.get(SentinelIncident, inc_id)
        a1 = service.propose(s, org, action_type="block_ip", incident=inc, target=inc.src_ip,
                             by="policy_engine")
        a2 = service.propose(s, org, action_type="block_ip", incident=inc, target=inc.src_ip,
                             by="policy_engine")
        s.commit()
        assert a1.id == a2.id and len(a1.checks) == 13 and a1.status == "proposed"
        assert a1.policy_snapshot["level"] == 2 and a1.evidence["incident"]["ref"] == inc.ref
    acts = audit_actions(org, "sentinel.")
    assert "sentinel.proposal.created" in acts and "sentinel.controls.evaluated" in acts


def test_autonomous_level_queues_only_when_every_control_passes(org_a):
    org = org_a[0]
    inc_id, _dev = _base(org)
    _set_policy(org, level=3)
    with SessionLocal() as s:
        set_tenant(s, org)
        inc = s.get(SentinelIncident, inc_id)
        a = service.propose(s, org, action_type="block_ip", incident=inc, target=inc.src_ip,
                            by="policy_engine", autoqueue=True)
        s.commit()
        assert a.status == "queued" and a.approved_by_label == "policy_engine:autonomous"
    settings(org, response_enabled=False)
    inc2 = _incident(org, src="203.0.113.10", device_id=_dev)
    with SessionLocal() as s:
        set_tenant(s, org)
        inc = s.get(SentinelIncident, inc2)
        b = service.propose(s, org, action_type="block_ip", incident=inc, target=inc.src_ip,
                            by="policy_engine", autoqueue=True)
        s.commit()
        assert b.status == "proposed" and "kill_switch" in [c["control"] for c in b.checks
                                                             if c["status"] != "pass"]


def test_approval_re_evaluates_and_external_proposal_without_incident_is_denied(org_a):
    org = org_a[0]
    inc_id, _dev = _base(org)
    with SessionLocal() as s:
        set_tenant(s, org)
        inc = s.get(SentinelIncident, inc_id)
        a = service.propose(s, org, action_type="block_ip", incident=inc, target=inc.src_ip,
                            by="user:x")
        s.commit()
        aid = a.id
    settings(org, response_enabled=False)              # the world changed after the proposal
    with SessionLocal() as s:
        set_tenant(s, org)
        out = service.approve(s, org, s.get(SentinelAction, aid), actor="approver")
        s.commit()
    assert out["status"] == "rejected" and "kill_switch" in out["denied_controls"]
    with SessionLocal() as s:
        out = service.propose_action(s, org, action="block_ip", target="203.0.113.250",
                                     reason="xdr", evidence={"x": 1}, requested_by_label="xdr",
                                     source_kind="xdr", source_id="d1")
        s.commit()
    assert out["proposal_id"] and "confidence" in out["denied_controls"]
