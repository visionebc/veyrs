"""Alerts: deduplication and storm aggregation, suppressions, exceptions and their
expiry, risk notables from the RBA threshold, the raise_alert contract while off."""
from __future__ import annotations

import datetime as dt

import pytest

from _module_helpers import restore_module_state
from detection_support import alerts, enable, hits, ingest, make_rule, minute, no_starter, reset, run, switch, win
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.detection import alerts as alerts_mod, service
from veyrs.features.detection.models import RuleException, Suppression

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():  # do not leak the switches into later files
        enable(True)
        reset()
        yield
        reset()


def _raise(org, key="k1", sev="medium", now=None, entities=None, **kw):  # noqa: ANN001, ANN003
    with SessionLocal() as s:
        aid, created = alerts_mod.raise_alert(
            s, org, source_kind="sentinel", source_id="inc-1", title="Blocked attack burst",
            severity=sev, entities=entities or [{"type": "ip", "value": "203.0.113.9"}],
            evidence={"events": [{"id": "e1"}], "value": 1}, technique_ids=["t1190", "bogus"],
            dedupe_key=key, now=now, event_count=10, **kw)
        s.commit()
        return aid, created


def test_storm_is_one_alert_with_a_count(org_a):
    org = org_a[0]
    t = dt.datetime.now(UTC)
    first, created = _raise(org, now=t)
    assert created
    for i in range(1, 5):
        aid, created = _raise(org, now=t + dt.timedelta(minutes=i), sev="high" if i == 3 else "low",
                              entities=[{"type": "ip", "value": f"203.0.113.{10 + i}"}])
        assert aid == first and not created
    [a] = alerts(org)
    assert a.occurrence_count == 5 and a.event_count == 50 and a.severity == "high"
    assert a.technique_ids == ["T1190"] and len(a.entities) == 5
    assert len(a.evidence["occurrences"]) == 4
    # outside the dedupe window, or once resolved: a new alert
    late, created = _raise(org, now=t + dt.timedelta(hours=2))
    assert created and late != first
    with SessionLocal() as s:
        set_tenant(s, org)
        a2 = s.get(alerts_mod.Alert, late)
        alerts_mod.transition(s, a2, "resolved", actor_id=None, actor_label="t", resolution="false_positive")
        s.commit()
    again, created = _raise(org, now=t + dt.timedelta(hours=2, minutes=1))
    assert created and again != late
    assert [x.number for x in alerts(org)] == [1, 2, 3]


def test_triage_transitions_are_checked(org_a):
    org = org_a[0]
    aid, _ = _raise(org)
    with SessionLocal() as s:
        set_tenant(s, org)
        a = s.get(alerts_mod.Alert, aid)
        with pytest.raises(alerts_mod.AlertError):
            alerts_mod.transition(s, a, "resolved", actor_id=None, actor_label="t")   # no resolution
        alerts_mod.transition(s, a, "investigating", actor_id=None, actor_label="t")
        alerts_mod.transition(s, a, "closed", actor_id=None, actor_label="t", resolution="true_positive")
        with pytest.raises(alerts_mod.AlertError):
            alerts_mod.transition(s, a, "new", actor_id=None, actor_label="t")
        alerts_mod.transition(s, a, "investigating", actor_id=None, actor_label="t")   # reopen
        assert a.resolution is None and a.acknowledged_at is not None
        s.commit()


def test_suppression_window_and_scope(org_a):
    org = org_a[0]
    no_starter(org)
    t = minute(dt.datetime.now(UTC) - dt.timedelta(hours=1))
    rid = make_rule(org, {"name": "Special logon", "rule_type": "vql",
                          "definition": {"query": "event.dataset=windows.security winlog.event_id=4672"},
                          "entity_mapping": [{"type": "user", "field": "user.name"}],
                          "interval_seconds": 60}, deploy_at=t)
    with SessionLocal() as s:
        set_tenant(s, org)
        s.add(Suppression(organization_id=org, name="backup job", rule_id=rid, reason="nightly backups",
                          conditions=alerts_mod.validate_conditions([{"field": "user.name", "op": "prefix",
                                                                      "value": "svc_"}]),
                          starts_at=t, ends_at=t + dt.timedelta(minutes=30)))
        s.commit()
    ingest(org, [win(4672, t + dt.timedelta(seconds=5), SubjectUserName="svc_backup"),
                 win(4672, t + dt.timedelta(seconds=6), SubjectUserName="olga")],
           received_at=t + dt.timedelta(seconds=10))
    out = run(org, rid, t + dt.timedelta(minutes=2))
    assert out["hits"] == 2 and out["alerts"] == 1 and out["suppressed"] == 1
    by_user = {h.group_values["user.name"]: h for h in hits(org, rid)}
    assert by_user["svc_backup"].suppressed_by.startswith("suppression:")
    # suppressed hits still add risk
    from veyrs.features.events import rba
    with SessionLocal() as s:
        assert rba.observations(s, org, entity_type="user", entity_value="svc_backup")
    # after the window ends the same activity alerts again
    ingest(org, [win(4672, t + dt.timedelta(minutes=40), SubjectUserName="svc_backup")],
           received_at=t + dt.timedelta(minutes=40, seconds=5))
    out = run(org, rid, t + dt.timedelta(minutes=42))
    assert out["alerts"] == 1 and out["suppressed"] == 0
    with SessionLocal() as s:
        set_tenant(s, org)
        sup = s.query(Suppression).filter_by(organization_id=org).one()
        assert sup.hit_count == 1


def test_exception_drops_the_hit_until_it_expires(org_a):
    org = org_a[0]
    no_starter(org)
    t = minute(dt.datetime.now(UTC) - dt.timedelta(hours=1))
    rid = make_rule(org, {"name": "Special logon", "rule_type": "vql",
                          "definition": {"query": "event.dataset=windows.security winlog.event_id=4672"},
                          "entity_mapping": [{"type": "user", "field": "user.name"}],
                          "interval_seconds": 60}, deploy_at=t)
    real_now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        set_tenant(s, org)
        x = RuleException(organization_id=org, rule_id=rid, reason="known admin tooling",
                          conditions=[{"field": "entity.user", "op": "equals", "value": "PAM"}],
                          expires_at=t + dt.timedelta(minutes=10))
        s.add(x)
        s.commit()
        xid = x.id
    ingest(org, [win(4672, t + dt.timedelta(seconds=5), SubjectUserName="pam")],
           received_at=t + dt.timedelta(seconds=10))
    out = run(org, rid, t + dt.timedelta(minutes=2))
    assert out["hits"] == 1 and out["alerts"] == 0
    [h] = hits(org, rid)
    assert h.suppressed_by == f"exception:{xid}"
    from veyrs.features.events import rba
    with SessionLocal() as s:
        assert not rba.observations(s, org, entity_type="user", entity_value="pam")     # no risk either
    # expired: it no longer applies
    ingest(org, [win(4672, t + dt.timedelta(minutes=20), SubjectUserName="pam")],
           received_at=t + dt.timedelta(minutes=20, seconds=5))
    out = run(org, rid, t + dt.timedelta(minutes=22))
    assert out["alerts"] == 1
    assert real_now > t  # the scheduler's clock, not the wall clock, decides expiry


def test_rba_threshold_raises_one_risk_notable(org_a):
    from veyrs.features.events import rba

    org = org_a[0]
    with SessionLocal() as s:
        for src, score in (("rule:a", 40), ("rule:b", 40), ("rule:c", 30)):
            rba.add_observation(s, org, entity_type="user", entity_value="Mallory", score=score,
                                reason="test", source_kind="rule", source_id=src, technique_ids=["T1078"])
        s.commit()
    [notable] = alerts(org, source_kind="rba")
    assert notable.source_id == "user:mallory" and notable.severity == "high"
    assert notable.entities == [{"type": "user", "value": "mallory"}]
    assert notable.technique_ids == ["T1078"] and len(notable.evidence["contributions"]) == 3
    # a setting switches notables off
    from veyrs.features.detection.config import put_settings
    with SessionLocal() as s:
        put_settings(s, org, {"rba_notables": False})
        s.commit()
        for src in ("rule:x", "rule:y", "rule:z"):
            rba.add_observation(s, org, entity_type="host", entity_value="db01", score=50,
                                reason="test", source_kind="rule", source_id=src)
        s.commit()
    assert len(alerts(org, source_kind="rba")) == 1


def test_raise_alert_contract_is_a_noop_while_off(org_a):
    org = org_a[0]
    switch(detection=False)
    try:
        with SessionLocal() as s:
            assert service.raise_alert(s, org, source_kind="xdr", source_id="1", title="x",
                                       severity="high", entities=[], evidence={}) is None
    finally:
        switch(detection=True)
    with SessionLocal() as s:
        aid = service.raise_alert(s, org, source_kind="xdr", source_id="1", title="x", severity="high",
                                  entities=[{"type": "host", "value": "ws1"}], evidence={},
                                  dedupe_key="xdr:1")
        s.commit()
    assert aid is not None
    with SessionLocal() as s:
        assert [a.id for a in service.alerts_for_entities(s, org, [{"type": "host", "value": "ws1"}])] == [aid]


def test_listener_errors_never_lose_the_alert(org_a):
    org = org_a[0]
    seen = []

    def good(session, org_id, alert):  # noqa: ANN001
        seen.append(alert.title)

    def bad(session, org_id, alert):  # noqa: ANN001
        raise RuntimeError("listener bug")

    service.on_alert(bad)
    service.on_alert(good)
    try:
        aid, created = _raise(org, key="listener")
    finally:
        service.remove_listener(bad)
        service.remove_listener(good)
    assert created and seen == ["Blocked attack burst"] and alerts(org)[0].id == aid
