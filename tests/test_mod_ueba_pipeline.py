"""UEBA end to end on a deterministic synthetic history ingested into the event store:
features, baselines, detectors, corroboration, RBA, suppression, API, isolation, switch."""
from __future__ import annotations

import datetime as dt
import json

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from events_support import audit_actions, ingest, reset
from tip_support import enable, reset_tip
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events import rba
from veyrs.features.ueba import jobs
from veyrs.features.ueba import service as svc
from veyrs.features.ueba.models import UebaAnomaly, UebaBaseline, UebaEntity

API = "/api/v1/ueba"
UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _mods():
    with restore_module_state():
        enable(events=True, ueba=True, tip=False)
        reset()
        reset_tip()
        yield
        reset()


def last_sunday_3am() -> dt.datetime:
    now = dt.datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    t = now - dt.timedelta(days=(now.weekday() + 1) % 7 or 7)
    return t.replace(hour=3)


def history(org, target: dt.datetime, *, attacker_ip="203.0.113.99", with_attack=True):  # noqa: ANN001
    """Four weeks of office-hours behaviour, then a Sunday-night burst at `target`."""
    recs = []
    seq = 0

    def rec(ts, **f):  # noqa: ANN001, ANN003
        nonlocal seq
        seq += 1
        recs.append(json.dumps({"timestamp": ts.isoformat(), "message": f"synthetic {seq}", **f}))

    start = target - dt.timedelta(days=27, hours=3)
    t = start.replace(hour=0)
    while t < target - dt.timedelta(hours=3):
        if t.weekday() < 5 and 9 <= t.hour < 17:
            for m in (5, 35):
                rec(t + dt.timedelta(minutes=m), **{"event.category": "authentication", "event.outcome": "success",
                                                     "user.name": "Alice", "source.ip": "192.0.2.10",
                                                     "source.geo.country_iso_code": "CH", "host.name": "ws-alice"})
            rec(t + dt.timedelta(minutes=10), **{"event.category": "authentication", "event.outcome": "success",
                                                  "user.name": "svc_backup", "source.ip": "192.0.2.11",
                                                  "host.name": "backup01"})
            rec(t + dt.timedelta(minutes=20), **{"network.direction": "outbound", "host.name": "web01",
                                                  "destination.ip": "198.51.100.20", "destination.port": 443,
                                                  "network.bytes": 1_000_000})
        t += dt.timedelta(hours=1)
    for d in range(3):   # carol only exists for three days
        rec(target - dt.timedelta(days=d, hours=1), **{"event.category": "authentication", "event.outcome": "success",
                                                        "user.name": "carol", "source.ip": "192.0.2.12"})
    if with_attack:
        for i in range(12):
            rec(target + dt.timedelta(minutes=i * 4), **{
                "event.category": "authentication", "event.outcome": "success", "user.name": "alice",
                "source.ip": attacker_ip, "source.geo.country_iso_code": "SE",
                "host.name": "pay-db01" if i == 0 else "ws-alice"})
        rec(target + dt.timedelta(minutes=50), **{"network.direction": "outbound", "host.name": "web01",
                                                   "destination.ip": attacker_ip, "destination.port": 8443,
                                                   "network.bytes": 5_000_000_000})
    # Received just after the target hour: the store's retention is counted from reception.
    res = ingest(org, recs, kind="json", received_at=target + dt.timedelta(hours=1))
    assert res.stored == len(recs), res
    return len(recs)


def _setup_asset(org):  # noqa: ANN001
    from veyrs.models import Asset

    with SessionLocal() as s:
        set_tenant(s, org)
        s.add(Asset(organization_id=org, name="Payments DB", hostname="pay-db01", tags=["pci"], criticality="high"))
        s.commit()


def _run(org, target):  # noqa: ANN001
    with SessionLocal() as s:
        out = svc.process_tenant(s, org, target + dt.timedelta(hours=1, minutes=5))
        s.commit()
        return out


def _anomalies(org) -> dict:  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org)
        rows = s.execute(select(UebaAnomaly, UebaEntity).join(UebaEntity, UebaEntity.id == UebaAnomaly.entity_id)
                         .where(UebaAnomaly.organization_id == org)).all()
        return {(e.name, a.detector, a.feature): a for a, e in rows}


def test_pipeline_detects_explains_and_attributes_risk(org_a):
    a = org_a[0]
    target = last_sunday_3am()
    _setup_asset(a)
    history(a, target)
    out = _run(a, target)
    assert out["entities"] >= 4 and out["anomalies"] >= 4
    with SessionLocal() as s:
        set_tenant(s, a)
        ents = {(e.entity_type, e.name): e for e in s.execute(select(UebaEntity).where(
            UebaEntity.organization_id == a)).scalars()}
    assert ("user", "alice") in ents and ("service_account", "svc_backup") in ents and ("host", "web01") in ents
    assert ents[("user", "carol")].baseline_state == "insufficient_baseline"
    assert ents[("user", "alice")].baseline_state == "baselined"
    assert ents[("user", "alice")].profile["countries"]["CH"] > 50
    an = _anomalies(a)
    auth = an[("alice", "unusual_auth_time", "logins")]
    assert auth.observed == 12 and auth.baseline_median == 0 and auth.z_score == 12.0
    assert auth.classification == "suspicious"                      # z >= 6, no corroboration (TIP off)
    assert "12 successful logins at Sun 03:00 UTC" in auth.explanation and "robust z 12.0" in auth.explanation
    geo = an[("alice", "new_geography", "countries")]
    assert geo.details["values"] == ["SE"]
    sens = an[("alice", "sensitive_access", "sensitive_hosts")]
    assert sens.details["values"] == ["pay-db01"] and "asset tagged pci" in sens.explanation
    traffic = an[("web01", "abnormal_traffic", "bytes_out")]
    assert traffic.observed == 5e9 and "5000.0 M bytes sent out" in traffic.explanation
    assert not any(k[0] == "carol" for k in an)                     # insufficient baseline: never judged
    assert not any(k[0] == "svc_backup" for k in an)                # regular behaviour
    with SessionLocal() as s:
        obs = rba.observations(s, a, source_kind="ueba")
    assert {(o.entity_type, o.entity_value) for o in obs} >= {("user", "alice"), ("host", "web01")}
    assert all(o.source_id.startswith("ueba:") for o in obs)
    assert auth.rba_observation_id and auth.alert_id is None        # risk, not an alert, by default
    # Re-running the same hour adds nothing.
    assert _run(a, target)["anomalies"] == 0


def test_tip_corroboration_confirms(org_a):
    a = org_a[0]
    enable(tip=True)
    reset_tip()
    with SessionLocal() as s:
        from veyrs.features.tip import service as tip

        tip.upsert_many(s, a, [tip.IndicatorInput(type="ip", value="203.0.113.99", confidence=90)])
        s.commit()
    target = last_sunday_3am()
    history(a, target)
    _run(a, target)
    auth = _anomalies(a)[("alice", "unusual_auth_time", "logins")]
    assert auth.classification == "confirmed_malicious"
    assert auth.details["corroboration"]["tip"][0]["value"] == "203.0.113.99"
    assert "Corroborated" in auth.explanation and auth.score == 100.0


def test_suppression_of_known_good(org_a, client, admin_a):
    a = org_a[0]
    r = client.post(f"{API}/suppressions", headers=admin_a, json={
        "entity_type": "user", "entity_pattern": "alice", "detector": "new_geography", "value": "SE",
        "reason": "Alice works from the Stockholm office on call."})
    assert r.status_code == 201
    assert client.post(f"{API}/suppressions", headers=admin_a, json={"reason": "everything"}).status_code == 422
    target = last_sunday_3am()
    history(a, target)
    _run(a, target)
    an = _anomalies(a)
    geo = an[("alice", "new_geography", "countries")]
    assert geo.status == "suppressed" and geo.rba_observation_id is None and geo.suppressed_by == r.json()["id"]
    assert an[("alice", "unusual_auth_time", "logins")].status == "open"
    assert client.get(f"{API}/suppressions", headers=admin_a).json()["items"][0]["hits"] == 1


def test_nightly_baselines_series_and_api(org_a, client, admin_a):
    a = org_a[0]
    target = last_sunday_3am()
    history(a, target)
    _run(a, target)
    with SessionLocal() as s:
        svc.nightly_tenant(s, a, target + dt.timedelta(hours=2))
        s.commit()
        set_tenant(s, a)
        base = s.execute(select(UebaBaseline).join(UebaEntity, UebaEntity.id == UebaBaseline.entity_id).where(
            UebaEntity.organization_id == a, UebaEntity.name == "alice", UebaBaseline.feature == "logins")).scalar_one()
    tuesday_10 = 24 + 10
    assert base.medians[tuesday_10] == 2 and base.medians[24 * 6 + 3] == 0 and base.samples[tuesday_10] >= 3
    lst = client.get(f"{API}/entities", headers=admin_a).json()
    alice = next(e for e in lst["items"] if e["name"] == "alice")
    assert lst["items"][0]["risk_score"] >= alice["risk_score"] > 0 and alice["geography_available"] is True
    detail = client.get(f"{API}/entities/{alice['id']}", headers=admin_a).json()
    assert "logins" in detail["features"] and detail["anomalies"]
    series = client.get(f"{API}/entities/{alice['id']}/series", headers=admin_a,
                        params={"feature": "logins", "days": 3}).json()
    assert series["points"] and any(p["median"] is not None for p in series["points"])
    assert client.get(f"{API}/entities/{alice['id']}/series", headers=admin_a,
                      params={"feature": "bytes_out"}).status_code == 422
    an = client.get(f"{API}/anomalies", headers=admin_a, params={"entity_id": alice["id"]}).json()["items"]
    auth = next(x for x in an if x["detector"] == "unusual_auth_time")
    refused = client.patch(f"{API}/anomalies/{auth['id']}", headers=admin_a, json={"classification": "confirmed_malicious"})
    assert refused.status_code == 422 and "corroborating" in refused.json()["detail"]
    ok = client.patch(f"{API}/anomalies/{auth['id']}", headers=admin_a, json={"status": "dismissed", "note": "pen test"})
    assert ok.status_code == 200 and ok.json()["status"] == "dismissed"
    p = client.patch(f"{API}/entities/{alice['id']}", headers=admin_a, json={"peer_group": "finance"})
    assert p.json()["attributes"]["peer_group"] == "finance"
    s = client.put(f"{API}/settings", headers=admin_a, json={"z_threshold": 5, "detectors": {"new_geography": False}})
    assert s.status_code == 200 and s.json()["values"]["detectors"]["new_geography"] is False
    assert client.put(f"{API}/settings", headers=admin_a, json={"alert_on": "always"}).status_code == 422
    assert {"ueba.anomaly.review", "ueba.entity.update", "ueba.settings.update"} <= set(audit_actions(a, "ueba."))
    ov = client.get(f"{API}/overview", headers=admin_a).json()
    assert ov["entities_by_type"]["user"] >= 2


def test_peer_group_statistics_enter_the_explanation(org_a):
    a = org_a[0]
    target = last_sunday_3am()
    history(a, target, with_attack=False)
    _run(a, target - dt.timedelta(hours=2))
    with SessionLocal() as s:
        set_tenant(s, a)
        for name in ("alice", "svc_backup", "carol"):
            e = s.execute(select(UebaEntity).where(UebaEntity.organization_id == a, UebaEntity.name == name)).scalar_one()
            e.attributes = {"peer_group": "ops"}
        s.commit()
        svc.nightly_tenant(s, a, target)
        s.commit()
        state = svc.state_row(s, a)
        assert state.peers["ops"]["logins"]["members"] == 3
        s.commit()


def test_permissions_isolation_and_switch(org_a, org_b, client, admin_a, admin_b):
    from events_support import user_headers

    a = org_a[0]
    target = last_sunday_3am()
    history(a, target)
    _run(a, target)
    analyst = user_headers(client, admin_a, org_a[1], ["soc-analyst"])     # ueba:read only
    assert client.get(f"{API}/entities", headers=analyst).status_code == 200
    eid = client.get(f"{API}/entities", headers=admin_a).json()["items"][0]["id"]
    assert client.patch(f"{API}/entities/{eid}", headers=analyst, json={"peer_group": "x"}).status_code == 403
    assert client.post(f"{API}/run", headers=analyst).status_code == 403
    assert client.get(f"{API}/entities", headers=admin_b).json()["total"] == 0
    assert client.get(f"{API}/entities/{eid}", headers=admin_b).status_code == 404
    assert client.get(f"{API}/anomalies", headers=admin_b).json()["items"] == []
    with SessionLocal() as s:
        assert svc.process_tenant(s, org_b[0], target + dt.timedelta(hours=1))["entities"] == 0
        s.commit()
    assert "tenant(s) processed" in jobs.hourly()
    enable(ueba=False)
    assert client.get(f"{API}/entities", headers=admin_a).status_code == 404
