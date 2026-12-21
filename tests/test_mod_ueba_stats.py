"""UEBA statistics on deterministic synthetic histories (pure: no database)."""
from __future__ import annotations

import datetime as dt
import types

import pytest

from veyrs.features.ueba import service as svc
from veyrs.features.ueba import stats as st

UTC = dt.timezone.utc
MON = dt.datetime(2026, 10, 5, 0, tzinfo=UTC)        # a Monday 00:00 UTC


def test_hour_of_week_and_labels():
    assert st.hour_of_week(MON) == 0
    assert st.hour_of_week(MON + dt.timedelta(days=6, hours=23, minutes=59)) == 167
    assert st.how_label(3 + 24 * 6) == "Sun 03:00 UTC"
    assert st.hour_floor(dt.datetime(2026, 10, 5, 7, 42, 13)) == dt.datetime(2026, 10, 5, 7, tzinfo=UTC)


def test_median_mad_and_robust_z():
    assert st.median([1, 3, 2, 100]) == 2.5
    assert st.mad([1, 2, 3, 4, 100]) == 1.0                # the outlier does not move the spread
    z, sigma = st.robust_z(10, 2, 1)
    assert sigma == pytest.approx(1.4826) and z == pytest.approx(8 / 1.4826)
    z, sigma = st.robust_z(1, 0, 0, abs_floor=1.0)          # MAD 0: the floor, not infinity
    assert (z, sigma) == (1.0, 1.0)
    z, sigma = st.robust_z(1100, 1000, 0, abs_floor=1.0, rel_floor=0.1)
    assert sigma == 100 and z == 1.0                         # 10 % of a busy median


def _weekly(weeks: int, per_hour: dict[int, float]) -> dict[dt.datetime, float]:
    """`weeks` weeks of the same hour-of-week pattern starting MON."""
    out = {}
    for w in range(weeks):
        for how, v in per_hour.items():
            out[MON + dt.timedelta(days=7 * w, hours=how)] = v
    return out


OFFICE = {d * 24 + h: 2.0 for d in range(5) for h in range(9, 17)}   # weekdays 09-16, 2/h


def test_evaluate_insufficient_normal_and_anomalous():
    hist = _weekly(4, OFFICE)
    first = MON + dt.timedelta(hours=9)
    target_office = MON + dt.timedelta(days=28, hours=10)               # Monday 10:00, week 5
    target_night = MON + dt.timedelta(days=34, hours=3)                 # Sunday 03:00, week 5
    kw = dict(first_seen=first, weeks=8, min_history_days=21, min_samples=3, z_threshold=3.5)
    normal = st.evaluate(2, hist, target_office, **kw)
    assert normal.state == "normal" and normal.median == 2 and normal.samples == 4 and normal.z == 0
    night = st.evaluate(12, hist, target_night, **kw)
    assert night.state == "anomalous" and night.median == 0 and night.mad == 0 and night.z == 12.0
    # Fewer than 21 days of history: never "normal", always insufficient.
    early = st.evaluate(0, hist, MON + dt.timedelta(days=14, hours=3), **kw)
    assert early.state == "insufficient_baseline" and early.z is None
    # Samples before the entity existed are not zeros, they are absent.
    late_joiner = st.evaluate(5, hist, target_night, **{**kw, "first_seen": MON + dt.timedelta(days=20)})
    assert late_joiner.state == "insufficient_baseline" and late_joiner.samples == 2
    # A drop is not an anomaly (only more than usual is).
    assert st.evaluate(0, hist, target_office, **kw).state == "normal"


def test_hour_of_week_baseline_table():
    hist = _weekly(4, OFFICE)
    med, mads, counts = st.hour_of_week_baseline(hist, until=MON + dt.timedelta(days=28) - dt.timedelta(hours=1),
                                                 weeks=8, first_seen=MON)
    assert med[10] == 2 and med[24 * 6 + 3] == 0 and counts[10] == 4 and mads[10] == 0
    assert len(med) == len(mads) == len(counts) == 168


def _entity(etype="user", name="alice", first=MON, profile=None):  # noqa: ANN001
    return types.SimpleNamespace(entity_type=etype, name=name, first_seen=first, profile=profile or {},
                                 attributes={}, id=None)


def _hist(weeks, per_hour, metric, sets=None, extra=None):  # noqa: ANN001
    h = {k: {"metrics": {metric: v}, "sets": dict(sets or {})} for k, v in _weekly(weeks, per_hour).items()}
    for k, v in (extra or {}).items():
        h[k] = v
    return h


def test_candidates_explain_with_numbers_and_respect_geography_availability():
    cfg = svc.settings_of(None)
    target = MON + dt.timedelta(days=34, hours=3)
    hist = _hist(4, OFFICE, "logins", {"countries": ["CH"]},
                 {target: {"metrics": {"logins": 12.0}, "sets": {"countries": ["SE"], "hosts": ["ws-alice"]}}})
    e = _entity(profile={"countries": {"CH": 160}, "hosts": {"ws-alice": 160}})
    c = {x["detector"]: x for x in svc.candidates(e, target, hist, cfg, sensitive={})}
    auth = c["unusual_auth_time"]
    assert auth["observed"] == 12 and auth["median"] == 0 and auth["z"] == 12.0
    assert auth["explanation"] == ("12 successful logins at Sun 03:00 UTC; baseline for this hour of week: "
                                   "median 0, MAD 0 over 4 week(s); robust z 12.0.")
    assert c["new_geography"]["values"] == ["SE"] and "never seen" in c["new_geography"]["explanation"]
    # No country on the events (no GeoIP): the geography detector stays silent.
    e2 = _entity(profile={"hosts": {"ws-alice": 160}})
    hist2 = {k: {"metrics": v["metrics"], "sets": {}} for k, v in hist.items()}
    assert "new_geography" not in {x["detector"] for x in svc.candidates(e2, target, hist2, cfg, sensitive={})}
    # Sensitive system access: only a NEW host that is sensitive.
    hist[target]["sets"]["hosts"] = ["ws-alice", "pay-db01"]
    c3 = {x["detector"]: x for x in svc.candidates(e, target, hist, cfg, sensitive={"pay-db01": "asset tagged pci"})}
    assert c3["sensitive_access"]["values"] == ["pay-db01"] and "asset tagged pci" in c3["sensitive_access"]["explanation"]


def test_insufficient_history_yields_no_candidates():
    cfg = svc.settings_of(None)
    target = MON + dt.timedelta(days=13, hours=3)
    hist = _hist(2, OFFICE, "logins", extra={target: {"metrics": {"logins": 40.0}, "sets": {"countries": ["SE"]}}})
    e = _entity(profile={"countries": {"CH": 3}})
    assert svc.candidates(e, target, hist, cfg, sensitive={}) == []


def test_classification_and_score():
    cfg = svc.settings_of(None)
    base = {"z": 4.0, "detector": "unexpected_admin"}
    assert svc.classify(base, 1, {}, cfg) == "statistical_anomaly"
    assert svc.classify({**base, "z": 7.0}, 1, {}, cfg) == "suspicious"
    assert svc.classify(base, 2, {}, cfg) == "suspicious"                       # two detectors, same hour
    assert svc.classify({**base, "detector": "sensitive_access"}, 1, {}, cfg) == "suspicious"
    assert svc.classify(base, 1, {"tip": [{"value": "203.0.113.9"}]}, cfg) == "confirmed_malicious"
    assert svc.classify(base, 1, {"detection": [{"source_kind": "rule"}]}, cfg) == "confirmed_malicious"
    assert st.score(4.0, "statistical_anomaly") == 40.0 and st.score(4.0, "confirmed_malicious") == 80.0
    assert st.score(50, "suspicious") == 100.0


def test_service_account_classification():
    cfg = svc.settings_of(None)
    assert svc.classify_name("user", "svc_backup", cfg) == "service_account"
    assert svc.classify_name("user", "web01$", cfg) == "service_account"
    assert svc.classify_name("user", "alice", cfg) == "user"
    assert svc.classify_name("host", "svc_box", cfg) == "host"


def test_settings_validation():
    with pytest.raises(svc.UebaError):
        svc.validate_settings({"z_threshold": -1})
    with pytest.raises(svc.UebaError):
        svc.validate_settings({"detectors": {"telepathy": True}})
    with pytest.raises(svc.UebaError):
        svc.validate_settings({"alert_on": "always"})
    with pytest.raises(svc.UebaError):
        svc.validate_settings({"nope": 1})
    assert svc.validate_settings({"z_threshold": 4, "detectors": {"new_geography": False}})
