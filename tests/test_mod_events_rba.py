"""Risk-based alerting: observations, decay, once-per-window, thresholds, API, isolation."""
from __future__ import annotations

import datetime as dt
import uuid

import pytest

from events_support import API, audit_actions, enable_events, reset, user_headers
from veyrs.db import SessionLocal
from veyrs.features.events import jobs, rba, service

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _events():
    enable_events(True)
    reset()
    yield
    reset()


def _obs(org, value="alice", score=40.0, source="rule:a", ts=None, kind="rule", etype="user", **kw):  # noqa: ANN001, ANN003
    with SessionLocal() as s:
        o = rba.add_observation(s, org, entity_type=etype, entity_value=value, score=score,
                                reason=kw.pop("reason", "suspicious"), source_kind=kind,
                                source_id=source, ts=ts, **kw)
        s.commit()
        return o


def test_contributions_decay_and_count_once_per_window():
    now = dt.datetime(2026, 11, 29, 12, tzinfo=UTC)

    class O:  # minimal stand-in for RiskObservation
        def __init__(self, score, ts, src="r1", kind="rule"):
            self.score, self.ts, self.source_id, self.source_kind = score, ts, src, kind
            self.reason, self.technique_ids, self.id = "x", [], uuid.uuid4()

    same_window = [O(30, now - dt.timedelta(minutes=m)) for m in range(0, 50, 5)] + [O(50, now)]
    score, contrib = rba.contributions(same_window, now, half_life_hours=24, window_hours=24)
    assert len(contrib) == 1 and score == pytest.approx(50.0)          # once, the max
    day_old = [O(80, now - dt.timedelta(hours=24), src="r2")]
    score, _ = rba.contributions(day_old, now, 24, 1)
    assert score == pytest.approx(40.0)                                  # one half-life
    two = [O(10, now, "a"), O(10, now, "b"), O(10, now - dt.timedelta(hours=2), "a")]
    score, contrib = rba.contributions(two, now, 24, 1)
    assert len(contrib) == 3                                             # different windows count


def test_add_observation_rolls_up_and_fires_threshold_once(org_a):
    a = org_a[0]
    fired = []

    @rba.on_threshold
    def cb(session, org_id, entity, previous):  # noqa: ANN001
        fired.append((org_id, entity.entity_type, entity.entity_value, round(entity.score), previous))

    def broken(session, org_id, entity, previous):  # noqa: ANN001
        raise RuntimeError("consumer bug")

    rba.on_threshold(broken)
    try:
        _obs(a, "ALICE ", 60, "rule:brute", technique_ids=["t1110"],
             evidence=[{"id": str(uuid.uuid4()), "ts": dt.datetime.now(UTC)}])
        _obs(a, "alice", 60, "rule:brute")             # same source, same window: not added
        assert fired == []
        _obs(a, "alice", 50, "ueba:travel", kind="ueba")
        _obs(a, "alice", 10, "ueba:other", kind="ueba")  # already above: no second call
    finally:
        rba.remove_threshold_callback(cb)
        rba.remove_threshold_callback(broken)
    assert len(fired) == 1 and fired[0][:3] == (a, "user", "alice") and fired[0][4] < 100
    with SessionLocal() as s:
        detail = rba.entity_detail(s, a, "user", "Alice")
    e = detail["entity"]
    assert e["above_threshold"] and e["source_count"] == 3 and e["technique_ids"] == ["T1110"]
    assert {c["source_id"] for c in detail["contributions"]} == {"rule:brute", "ueba:travel", "ueba:other"}
    assert len(detail["observations"]) == 4


def test_threshold_rearms_after_decay(org_a):
    a = org_a[0]
    old = dt.datetime.now(UTC) - dt.timedelta(hours=5)
    with SessionLocal() as s:
        service.put_settings(s, a, {"rba_half_life_hours": 1, "rba_thresholds": {"host": 50}})
        s.commit()
    _obs(a, "web01", 80, "rule:x", etype="host", ts=old)
    with SessionLocal() as s:
        e = rba.recompute_entity(s, a, "host", "web01")
        s.commit()
        assert e.score == pytest.approx(2.5, rel=0.01) and not e.above_threshold
    _obs(a, "web01", 80, "rule:x", etype="host")
    with SessionLocal() as s:
        e = rba.ranking(s, a, entity_type="host")[0]
        assert e.above_threshold and e.crossed_at is not None


def test_decay_job_recomputes_and_removes_empty_entities(org_a):
    a = org_a[0]
    _obs(a, "192.0.2.5", 30, "rule:scan", etype="ip")
    out = jobs.rba_decay()
    assert "recomputed" in out
    with SessionLocal() as s:
        assert rba.ranking(s, a, entity_type="ip")[0].entity_value == "192.0.2.5"


def test_validation_errors():
    org = uuid.uuid4()
    with SessionLocal() as s:
        for kwargs in ({"entity_type": "planet"}, {"score": 0}, {"score": 5000}, {"source_kind": "magic"},
                       {"entity_type": "ip", "entity_value": "not-an-ip"}, {"reason": " "}):
            base = dict(entity_type="user", entity_value="x", score=1, reason="r", source_kind="rule",
                        source_id="s")
            base.update(kwargs)
            with pytest.raises(rba.RbaError):
                rba.add_observation(s, org, **base)


def test_rba_api_and_isolation(client, org_a, org_b, admin_a, admin_b):
    body = {"entity_type": "host", "entity_value": "web01", "score": 70, "reason": "Beaconing",
            "source_kind": "rule", "source_id": "rule:beacon", "technique_ids": ["T1071"]}
    r = client.post(f"{API}/risk/observations", headers=admin_a, json=body)
    assert r.status_code == 201, r.text
    assert client.post(f"{API}/risk/observations", headers=admin_a,
                       json={**body, "score": -1}).status_code == 422
    ranking = client.get(f"{API}/risk/entities", headers=admin_a).json()["items"]
    assert ranking[0]["entity_value"] == "web01" and ranking[0]["score"] == pytest.approx(70, rel=1e-3)
    detail = client.get(f"{API}/risk/entities/host/web01", headers=admin_a).json()
    assert detail["contributions"][0]["source_id"] == "rule:beacon"
    obs = client.get(f"{API}/risk/observations", headers=admin_a,
                     params={"entity_type": "host", "entity_value": "WEB01"}).json()["items"]
    assert len(obs) == 1
    assert client.get(f"{API}/risk/entities", headers=admin_b).json()["items"] == []
    assert client.get(f"{API}/risk/entities/host/web01", headers=admin_b).status_code == 404
    assert "events.risk_observation.create" in audit_actions(org_a[0])
    reader = user_headers(client, admin_a, org_a[1], ["detection-engineer"])  # event:read only
    assert client.get(f"{API}/risk/entities", headers=reader).status_code == 200
    assert client.post(f"{API}/risk/observations", headers=reader, json=body).status_code == 403
