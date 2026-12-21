"""Automatic evidence never claims compliance; coverage before conclusions."""
from __future__ import annotations

import datetime as dt
import json
import uuid

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from grc_support import GRC, control_id, make_assets, make_finding, scan_job, seed_library, switch
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.grc import evidence, service
from veyrs.models import ControlImplementation, Evidence

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _grc():
    with restore_module_state():
        switch(grc=True)
        seed_library()
        yield


def _eval(org_id, name):  # noqa: ANN001, ANN202
    with SessionLocal() as session:
        set_tenant(session, org_id)
        return {r.collector: r for r in evidence.evaluate(session, org_id)}[name]


def test_empty_estate_is_insufficient_never_supporting(org_a):
    org_id = org_a[0]
    # threat_intel_feeds reads the global feed_runs since 0.90.0: see test_grc_modules_0900
    for name in ("vulnerability_scan_coverage", "kev_exposure", "sla_compliance",
                 "patch_latency", "asset_inventory_quality", "risk_register_currency",
                 "policy_currency"):
        r = _eval(org_id, name)
        assert r.outcome == "insufficient_coverage", (name, r.outcome, r.summary)


def test_zero_findings_on_unscanned_assets_is_not_evidence(org_a):
    """The scanner found nothing because nothing was scanned: no supporting evidence."""
    org_id = org_a[0]
    make_assets(org_id, 10)
    kev = _eval(org_id, "kev_exposure")
    assert kev.measurement["kev_open_past_sla"] == 0
    assert kev.outcome == "insufficient_coverage"
    assert "absence is not evidence" in kev.summary
    cov = _eval(org_id, "vulnerability_scan_coverage")
    assert cov.outcome == "contradicting" and cov.coverage["measured"] == 0


def test_positive_coverage_makes_the_same_zero_supporting(org_a):
    org_id = org_a[0]
    assets = make_assets(org_id, 10)
    for a in assets:
        scan_job(org_id, a)
    assert _eval(org_id, "vulnerability_scan_coverage").outcome == "supporting"
    assert _eval(org_id, "kev_exposure").outcome == "supporting"
    # A failed or expired scan is not coverage.
    org2 = make_assets(org_id, 3)
    for a in org2:
        scan_job(org_id, a, state="expired")
    assert _eval(org_id, "vulnerability_scan_coverage").coverage["measured"] == 10


def test_overdue_kev_contradicts_even_with_coverage(org_a):
    org_id = org_a[0]
    assets = make_assets(org_id, 2)
    for a in assets:
        scan_job(org_id, a)
    make_finding(org_id, assets[0], kev=True, sla_breached=True,
                 last_seen_at=dt.datetime.now(UTC))
    assert _eval(org_id, "kev_exposure").outcome == "contradicting"


def test_record_evidence_refuses_compliance_verdicts_and_keeps_status(org_a):
    org_id = org_a[0]
    with SessionLocal() as session:
        set_tenant(session, org_id)
        for bad in ("compliant", "pass", "certified", "great"):
            with pytest.raises(service.GrcError):
                service.record_evidence(session, org_id, "iso-27001:A.8.8", source="test",
                                        summary="x", payload={"assessment": bad})
        eid = service.record_evidence(session, org_id, "iso-27001:A.8.8", source="sentinel",
                                      summary="blocked 3 scanners",
                                      payload={"assessment": "supporting", "query": "q"})
        again = service.record_evidence(session, org_id, "iso-27001:A.8.8", source="sentinel",
                                        summary="blocked 3 scanners",
                                        payload={"assessment": "supporting", "query": "q"})
        assert eid and eid == again                     # identical fresh evidence is deduplicated
        assert service.record_evidence(session, org_id, "iso-27001:Z.9.9", source="x",
                                       summary="x", payload={}) is None
        assert service.record_evidence(session, org_id, "garbage", source="x",
                                       summary="x", payload={}) is None
        session.commit()
        ev = session.get(Evidence, uuid.UUID(eid))
        assert ev.is_automated and ev.valid_until and ev.payload["source"] == "sentinel"
        impl = session.execute(select(ControlImplementation).where(
            ControlImplementation.organization_id == org_id,
            ControlImplementation.id == ev.implementation_id)).scalar_one()
        assert impl.status == "not_assessed"            # evidence never changes the status


def test_collectors_api_and_run_record_evidence_without_verdicts(client, admin_a, org_a):
    org_id = org_a[0]
    assets = make_assets(org_id, 10)
    for a in assets:
        scan_job(org_id, a)
    r = client.get(f"{GRC}/collectors", headers=admin_a)
    assert r.status_code == 200, r.text
    body = r.json()
    assert "compliant" not in body["outcomes"]
    by = {c["collector"]: c for c in body["collectors"]}
    assert by["backup_verification"]["status"] == "unavailable"
    assert by["vulnerability_scan_coverage"]["outcome"] == "supporting"
    run = client.post(f"{GRC}/collectors/run", headers=admin_a,
                      json={"collectors": ["vulnerability_scan_coverage", "kev_exposure"]})
    assert run.status_code == 200, run.text
    assert run.json()["evidence_written"] > 5
    # Shows up on the mapped controls, direct and inherited.
    d = client.get(f"{GRC}/controls/{control_id('nist-800-53', 'RA-5')}", headers=admin_a).json()
    assert any(e["source"] == "veyrs:vulnerability_scan_coverage" for e in d["evidence"])
    assert d["evidence_status"]["automatic"]["supporting"] >= 1
    assert d["implementation"]["status"] == "not_assessed"
    text = json.dumps(d).lower()
    assert '"assessment": "compliant"' not in text and '"status": "compliant"' not in text
    assert client.post(f"{GRC}/collectors/run", headers=admin_a,
                       json={"collectors": ["nope"]}).status_code == 422


def test_unavailable_sources_write_nothing(org_a):
    switch(cases=False)          # a real module since the 0.46 integration
    org_id = org_a[0]
    with SessionLocal() as session:
        set_tenant(session, org_id)
        out = evidence.collect(session, org_id, ["backup_verification", "incident_response"])
        session.commit()
    assert out["evidence_written"] == 0
    assert {c["status"] for c in out["collectors"]} == {"unavailable"}


def test_incident_metrics_use_the_cases_contract_when_present(org_a, monkeypatch):
    import sys
    import types

    from veyrs import modules

    fake = types.ModuleType("veyrs.features.cases.service")
    fake.metrics = lambda session, org_id, days=90: {"opened": 4, "closed": 3, "mean_hours_to_close": 5.5}
    pkg = types.ModuleType("veyrs.features.cases")
    pkg.service = fake
    monkeypatch.setitem(sys.modules, "veyrs.features.cases", pkg)
    monkeypatch.setitem(sys.modules, "veyrs.features.cases.service", fake)
    reg = dict(modules.registry())
    reg["cases"] = modules.ModuleSpec("cases", "Cases", "SOC", "test", default_enabled=True)
    monkeypatch.setattr(modules, "_specs", reg)
    modules.invalidate()
    # A stored cases=false (from an earlier file) beats default_enabled; the fixture restores it.
    switch(cases=True)
    r = _eval(org_a[0], "incident_response")
    assert r.status == "measured" and r.outcome == "informational" and r.measurement["opened"] == 4


def test_evidence_is_tenant_isolated(client, admin_a, admin_b, org_a):
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        service.record_evidence(session, org_a[0], "iso-27001:A.5.7", source="tip",
                                summary="feeds active", payload={"assessment": "informational"})
        session.commit()
    cid = control_id("iso-27001", "A.5.7")
    a = client.get(f"{GRC}/controls/{cid}", headers=admin_a).json()
    b = client.get(f"{GRC}/controls/{cid}", headers=admin_b).json()
    assert any(e["source"] == "tip" for e in a["evidence"])
    assert not any(e["source"] == "tip" for e in b["evidence"])
