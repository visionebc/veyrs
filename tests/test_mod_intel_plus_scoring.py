"""Explainable prioritization: slots counted once, factor weights, provider
contributions (incl. a failing provider), the breakdown, determinism, the
recompute job, CVSS history, timelines -- and module off = the old engine."""
from __future__ import annotations

import datetime as dt
import json

import pytest
from sqlalchemy import select, text

from _module_helpers import restore_module_state
from intel_plus_support import API, enable, make_finding, reset
from veyrs.db import SessionLocal, set_tenant
from veyrs.engines import risk as engine
from veyrs.features.intel_plus import service, store
from veyrs.features.intel_plus.models import IntelCveHistory
from veyrs.models import Cve, Finding, KevEntry
from veyrs.services import intelligence, priority_factors, risk as risk_service
from veyrs.services.priority_factors import Contribution

UTC = dt.timezone.utc
NOW = dt.datetime(2099, 3, 1, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _state():
    with restore_module_state():
        enable(True)
        reset()
        yield
        reset()


def _data(**kw) -> engine.RiskInput:  # noqa: ANN003
    base = dict(cvss_score=8.1, cvss_attack_vector="N", cvss_privileges_required="N",
                cvss_user_interaction="N", epss_score=0.2, asset_criticality="high",
                exposure="internal", now=NOW)
    base.update(kw)
    return engine.RiskInput(**base)


# ------------------------------------------------------------------ the pure engine
def test_without_contributions_the_engine_is_unchanged():
    plain = engine.evaluate(_data(kev=True, exploit_known=True))
    empty = engine.evaluate(_data(kev=True, exploit_known=True), contributions={})
    unit = engine.evaluate(_data(kev=True, exploit_known=True),
                           options={"factor_weights": {"cvss": 1.0, "epss": 1.0}})
    assert plain.as_dict() == empty.as_dict()
    assert plain.score == unit.score
    assert "breakdown" not in plain.explanation and "context" not in plain.explanation


def test_known_exploitation_and_exploit_slots_count_once():
    contributions = {
        "exploited_in_the_wild": Contribution(30.0, "VulnCheck", {"sources": ["vulncheck_kev"]}),
        "weaponized_exploit": Contribution(12.0, "msf", {"modules": ["m"]}, "confirmed"),
        "public_exploit": Contribution(10.0, "edb", {"exploits": ["EDB-1"]}),
    }
    result = engine.evaluate(_data(kev=True, exploit_known=True), contributions=contributions,
                             breakdown=True)
    counted = [f["factor"] for f in result.explanation["exploitability"]]
    assert counted == ["epss", "cisa_kev", "weaponized_exploit"]
    rows = {r["key"]: r for r in result.explanation["breakdown"]["factors"]}
    assert rows["exploited_in_the_wild"]["counted"] is False
    assert rows["exploited_in_the_wild"]["counted_under"] == "cisa_kev"
    assert rows["public_exploit"]["counted"] is False and rows["exploit_available"]["counted"] is False
    epss = rows["epss"]["raw_points"]
    assert result.exploitability == pytest.approx(min(100.0, epss + 30 + 12), abs=0.1)
    # without CISA KEV the in-the-wild report takes the slot
    no_kev = engine.evaluate(_data(), contributions=contributions)
    assert [f["factor"] for f in no_kev.explanation["exploitability"]][1] == "exploited_in_the_wild"


def test_factor_weights_from_the_profile_scale_one_factor():
    contributions = {"public_exploit": Contribution(10.0, "edb", {})}
    base = engine.evaluate(_data(), contributions=contributions)
    double = engine.evaluate(_data(), contributions=contributions,
                             options={"factor_weights": {"public_exploit": 2.0}})
    muted = engine.evaluate(_data(), options={"factor_weights": {"cvss": 0}})
    assert double.exploitability == pytest.approx(base.exploitability + 10.0, abs=0.01)
    assert muted.technical == 0.0
    capped = engine.evaluate(_data(), options={"factor_weights": {"cvss": 99}})
    assert capped.explanation["technical"][0]["points"] == pytest.approx(8.1 * 10 * 5)


def test_context_providers_adjust_once_and_are_capped():
    plain = engine.evaluate(_data(exposure="internal"))
    path = engine.evaluate(_data(exposure="internal"),
                           contributions={"attack_path": Contribution(8.0, "on 2 paths", {})},
                           breakdown=True)
    assert path.explanation["base_score"] == plain.explanation["base_score"]
    assert path.score == pytest.approx(min(100, plain.score + 8.0), abs=0.11)
    # a provider named like a built-in factor only adds what exceeds it
    builtin = next(f for f in plain.explanation["exposure"] if f["factor"] == "exposure")
    share = 0.15
    same = engine.evaluate(_data(exposure="internal"), contributions={
        "exposure": Contribution(builtin["points"] * share, "easm agrees", {})})
    assert same.score == plain.score
    huge = engine.evaluate(_data(exposure="internal"), contributions={
        "attack_path": Contribution(80.0, "x", {}), "incidents": Contribution(80.0, "y", {})},
        options={"provider_points_cap": 10})
    assert huge.explanation["context_points"] == 10.0
    assert huge.explanation["context_capped_from"] == 160.0


def test_breakdown_is_complete_and_deterministic():
    contributions = {"attack_path": Contribution(5.0, "p", {"paths": 2}),
                     "public_exploit": Contribution(10.0, "e", {"exploits": ["EDB-1"]})}
    runs = [engine.evaluate(_data(compensating_controls=["waf"]), contributions=contributions,
                            breakdown=True, provider_status={"z": "ok", "a": "failed"})
            for _ in range(3)]
    dumps = {json.dumps(r.explanation, sort_keys=True, default=str) for r in runs}
    assert len(dumps) == 1
    b = runs[0].explanation["breakdown"]
    assert list(b["providers"]) == ["a", "z"]
    keys = {r["key"] for r in b["factors"]}
    for key in ("cvss", "epss", "public_exploit", "asset_criticality", "exposure",
                "attack_vector", "compensating_controls", "attack_path"):
        assert key in keys, key
    groups = sum(g["points"] for g in b["groups"].values())
    assert groups == pytest.approx(b["base_score"], abs=0.05)
    assert all(r["label"] for r in b["factors"])


# ------------------------------------------------------------------ scoring path (DB)
def _score(org_id, fid):  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org_id)
        f = s.get(Finding, fid)
        result = risk_service.score_finding(s, f, fire_workflows=False)
        s.commit()
        return result


def test_intel_providers_reach_the_score_and_a_failing_provider_is_isolated(org_a):
    org_id = org_a[0]
    fid = make_finding(org_id, "CVE-2099-3001", epss=0.05)
    before = _score(org_id, fid)
    with SessionLocal() as s:
        store.upsert_exploit_refs(s, "metasploit", [{
            "ref_id": "exploit/multi/http/x", "cve_id": "CVE-2099-3001", "kind": "module",
            "title": "x", "url": None, "published_on": dt.date(2099, 2, 1), "verified": False,
            "rank": "excellent", "platform": "python", "exploit_type": "exploit", "details": {}}])

    def broken(session, organization_id, findings):  # noqa: ANN001
        session.execute(text("SELECT 1/0"))                            # a real SQL error
        return {}

    priority_factors.register("zz_broken", "intel_plus", broken)
    try:
        after = _score(org_id, fid)
    finally:
        priority_factors.unregister("zz_broken")
    b = after.explanation["breakdown"]
    assert b["providers"]["zz_broken"] == "failed"
    assert b["providers"]["weaponized_exploit"] == "ok"
    assert b["providers"].get("active_incident") == "off"           # sentinel off
    row = next(r for r in b["factors"] if r["key"] == "weaponized_exploit")
    assert row["counted"] and row["evidence"]["modules"][0]["ref_id"] == "exploit/multi/http/x"
    assert after.score > before.score
    with SessionLocal() as s:
        set_tenant(s, org_id)
        stored = s.get(Finding, fid).risk_explanation
    assert stored["breakdown"]["final_score"] == after.score


def test_module_off_scores_with_the_classic_engine(org_a):
    org_id = org_a[0]
    fid = make_finding(org_id, "CVE-2099-3002", epss=0.05)
    with SessionLocal() as s:
        store.upsert_exploit_refs(s, "exploitdb", [{
            "ref_id": "EDB-1", "cve_id": "CVE-2099-3002", "kind": "exploit", "title": "e",
            "url": None, "published_on": None, "verified": True, "rank": None,
            "platform": None, "exploit_type": "remote", "details": {}}])
    on = _score(org_id, fid)
    enable(False)
    off = _score(org_id, fid)
    with SessionLocal() as s:
        set_tenant(s, org_id)
        f = s.get(Finding, fid)
        from veyrs.models import Asset, Vulnerability
        classic = engine.evaluate(engine.input_from_rows(
            f, s.get(Asset, f.asset_id), s.get(Cve, "CVE-2099-3002")),
            weights=None, options=None)
        stored = f.risk_explanation
    assert "breakdown" not in off.explanation and "breakdown" not in stored
    assert off.score == classic.score and on.score > off.score


def test_priority_and_timeline_api_isolation_and_module_guard(client, org_a, admin_a, admin_b):
    org_id = org_a[0]
    fid = make_finding(org_id, "CVE-2099-3003", epss=0.3)
    _score(org_id, fid)
    r = client.get(f"{API}/findings/{fid}/priority", headers=admin_a)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["live"]["final_score"] == body["stored"]["risk_score"] and not body["stale"]
    assert {f["key"] for f in body["live"]["factors"]} >= {"cvss", "epss", "exposure"}
    assert client.get(f"{API}/findings/{fid}/priority", headers=admin_b).status_code == 404
    assert client.get(f"{API}/findings/{fid}/timeline", headers=admin_b).status_code == 404
    t = client.get(f"{API}/findings/{fid}/timeline", headers=admin_a).json()
    assert t["cve_id"] == "CVE-2099-3003" and t["milestones"]["published"]["at"].startswith("2099-01-09")
    enable(False)
    off = client.get(f"{API}/findings/{fid}/priority", headers=admin_a)
    assert off.status_code == 404 and off.json()["detail"] == "module_disabled"


def test_cve_timeline_orders_milestones_and_computes_intervals(client, admin_a, org_a):
    make_finding(org_a[0], "CVE-2099-3004")
    with SessionLocal() as s:
        store.upsert_advisories(s, "ghsa", [{
            "advisory_id": "GHSA-x", "kind": "advisory", "title": "adv", "severity": "high",
            "url": None, "published_at": dt.datetime(2099, 1, 12, tzinfo=UTC),
            "updated_at": dt.datetime(2099, 1, 12, tzinfo=UTC), "withdrawn_at": None,
            "cve_ids": ["CVE-2099-3004"], "aliases": [], "packages": [{"fixed": ["1.1"]}],
            "patch_available": True, "patched_at": dt.datetime(2099, 1, 20, tzinfo=UTC),
            "exploited": False, "cvss_vector": None, "cvss_score": None, "details": {}}])
        store.upsert_exploit_refs(s, "exploitdb", [{
            "ref_id": "EDB-7", "cve_id": "CVE-2099-3004", "kind": "exploit", "title": "poc",
            "url": None, "published_on": dt.date(2099, 1, 15), "verified": True, "rank": None,
            "platform": None, "exploit_type": None, "details": {}}])
        s.add(KevEntry(cve_id="CVE-2099-3004", date_added=dt.date(2099, 1, 18),
                       due_date=dt.date(2099, 2, 8)))
        s.commit()
    t = client.get(f"{API}/intel/cves/cve-2099-3004/timeline", headers=admin_a).json()
    m = t["milestones"]
    assert m["first_advisory"]["at"].startswith("2099-01-12")
    assert m["first_exploit"]["at"].startswith("2099-01-15")
    assert m["kev_added"]["at"].startswith("2099-01-18")
    assert m["patch_available"]["at"].startswith("2099-01-20")
    assert t["intervals"]["published_to_first_exploit_days"] == 6
    assert t["intervals"]["exploit_before_patch"] is True
    ats = [e["at"] for e in t["events"] if e["at"]]
    assert ats == sorted(ats)
    hist = client.get(f"{API}/intel/cves/CVE-2099-3004/history", headers=admin_a).json()
    assert {"advisory_published", "patch_available", "exploit_published"} <= {
        i["kind"] for i in hist["items"]}
    assert client.get(f"{API}/intel/cves/not-a-cve/timeline", headers=admin_a).status_code == 422


def test_recompute_job_rescores_findings_when_intel_arrives(org_a):
    org_id = org_a[0]
    fid = make_finding(org_id, "CVE-2099-3005", epss=0.01)
    with SessionLocal() as s:
        service.recompute_pending(s)                                   # drain older history
    first = _score(org_id, fid).score
    with SessionLocal() as s:
        store.upsert_exploit_refs(s, "vulncheck_kev", [{
            "ref_id": "vulncheck-kev:CVE-2099-3005", "cve_id": "CVE-2099-3005",
            "kind": "exploitation", "title": "x", "url": None,
            "published_on": dt.date(2099, 2, 1), "verified": True, "rank": None,
            "platform": None, "exploit_type": None, "details": {}}])
        out = service.recompute_pending(s)
        again = service.recompute_pending(s)
    assert out["cve_ids"] >= 1 and out["findings"] >= 1 and again["cve_ids"] == 0
    with SessionLocal() as s:
        set_tenant(s, org_id)
        f = s.get(Finding, fid)
    assert f.risk_score > first
    assert any(r["key"] == "exploited_in_the_wild" and r["counted"]
               for r in f.risk_explanation["breakdown"]["factors"])


def test_cvss_changes_are_recorded_by_the_cve_listener():
    import veyrs.features.intel_plus.hooks  # noqa: F401 - registers the listener

    payload = {"id": "CVE-2099-3006", "cvss3_base_score": 5.3,
               "cvss3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}
    with SessionLocal() as s:
        intelligence.upsert_cve(s, dict(payload))
        intelligence.upsert_cve(s, dict(payload))                     # unchanged: nothing
        intelligence.upsert_cve(s, {**payload, "cvss3_base_score": 9.1,
                                    "cvss3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"})
        s.commit()
        rows = s.execute(select(IntelCveHistory).where(
            IntelCveHistory.cve_id == "CVE-2099-3006")).scalars().all()
    assert [(r.kind, r.old_value.get("cvss3_base_score"), r.new_value.get("cvss3_base_score"))
            for r in rows] == [("cvss_changed", 5.3, 9.1)]
    enable(False)
    with SessionLocal() as s:
        intelligence.upsert_cve(s, {**payload, "cvss3_base_score": 4.0})
        s.commit()
        assert len(s.execute(select(IntelCveHistory).where(
            IntelCveHistory.cve_id == "CVE-2099-3006")).scalars().all()) == 1
        s.delete(s.get(Cve, "CVE-2099-3006"))
        s.commit()
