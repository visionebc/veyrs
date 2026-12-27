"""Compliance follows the modules that are switched on (0.90.0).

A collector that reads a switched-off module is unavailable, its earlier
evidence stops counting, and the posture says which controls VEYRS can
measure now and which would need a module. Also: the intelligence-feed
collector reads the core feeds, automatic signals never change a status,
and a tenant cannot touch another tenant's private framework through the
compliance API.
"""
from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from grc_support import control_id, seed_library, switch
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.grc import evidence, service
from veyrs.features.grc.catalog import mapping
from veyrs.models import (
    ComplianceControl, ComplianceFramework, ControlImplementation, Evidence, FeedRun,
)
from veyrs.services import compliance as core

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _grc():
    with restore_module_state():
        switch(grc=True, events=True)
        seed_library()
        yield


def _posture(org_id, slug="iso-27001"):  # noqa: ANN001, ANN202
    with SessionLocal() as session:
        set_tenant(session, org_id)
        return {p["slug"]: p for p in service.posture(session, org_id)}[slug]


def test_a_switched_off_module_takes_its_collector_and_controls_out(org_a):
    org_id = org_a[0]
    gated_refs = {ref for slug, ref in mapping.controls_for_collector("log_collection")
                  if slug == "iso-27001"}
    assert gated_refs, "the mapping must give log_collection ISO controls to measure"
    on = _posture(org_id)
    assert "events" not in on["needs_modules"]

    switch(events=False)
    assert evidence.blocked_collectors()["log_collection"] == ["events"]
    with SessionLocal() as session:
        set_tenant(session, org_id)
        r = {x.collector: x for x in evidence.evaluate(session, org_id)}["log_collection"]
    assert r.status == "unavailable" and "events" in r.summary
    assert r.as_dict()["modules_off"] == ["events"]
    off = _posture(org_id)
    assert off["needs_modules"].get("events", 0) > 0
    assert off["measurable_controls"] < on["measurable_controls"]
    # gated controls move from "measured" to "needs a module", never to "manual only"
    assert off["manual_only_controls"] == on["manual_only_controls"]


def test_evidence_of_a_switched_off_module_no_longer_counts(org_a):
    org_id = org_a[0]
    slug, ref = next(iter(mapping.controls_for_collector("log_collection")))
    with SessionLocal() as session:
        set_tenant(session, org_id)
        service.record_evidence(session, org_id, f"{slug}:{ref}", source="veyrs:log_collection",
                                summary="3 of 3 event sources healthy",
                                payload={"assessment": "supporting", "collector": "log_collection",
                                         "query": "test"})
        session.commit()
    cid = uuid.UUID(control_id(slug, ref))
    fresh_before = _posture(org_id, slug)["controls_with_fresh_evidence"]

    def status():  # noqa: ANN202
        with SessionLocal() as session:
            set_tenant(session, org_id)
            c = session.get(ComplianceControl, cid)
            rows = service.evidence_for_control(session, org_id, c, include_mapped=False)
            return rows, service.evidence_status(rows)

    rows, st = status()
    assert st["automatic"]["supporting"] >= 1 and st["module_off"] == 0
    switch(events=False)
    rows, st = status()
    assert any(r["module_off"] == ["events"] for r in rows)
    assert st["automatic"]["supporting"] == 0 and st["module_off"] >= 1
    assert _posture(org_id, slug)["controls_with_fresh_evidence"] < fresh_before


def test_core_intelligence_feeds_count(org_a, monkeypatch):
    """feed_runs is global; unique feed names keep other tests' runs out."""
    org_id = org_a[0]
    names = tuple(f"t{uuid.uuid4().hex[:6]}" for _ in range(2))
    monkeypatch.setattr(core, "CORE_FEEDS", names)

    def run():  # noqa: ANN202
        with SessionLocal() as session:
            set_tenant(session, org_id)
            return {x.collector: x for x in evidence.evaluate(session, org_id)}["threat_intel_feeds"]

    assert run().outcome == "insufficient_coverage"
    now = dt.datetime.now(UTC)
    with SessionLocal() as session:
        session.add_all([FeedRun(feed=names[0], status="succeeded", started_at=now, finished_at=now),
                         FeedRun(feed=names[1], status="succeeded", started_at=now - dt.timedelta(days=9),
                                 finished_at=now - dt.timedelta(days=9))])
        session.commit()
    r = run()
    assert r.outcome == "contradicting" and names[1] in r.summary
    with SessionLocal() as session:
        session.add(FeedRun(feed=names[1], status="succeeded", started_at=now, finished_at=now))
        session.commit()
    assert run().outcome == "supporting"
    with SessionLocal() as session:
        session.query(FeedRun).filter(FeedRun.feed.in_(names)).delete()
        session.commit()


def test_automatic_signals_never_change_a_status_and_expire(org_a):
    org_id = org_a[0]
    with SessionLocal() as session:
        set_tenant(session, org_id)
        core.refresh_automated_evidence(session, org_id)
        session.commit()
        statuses = set(session.execute(select(ControlImplementation.status).where(
            ControlImplementation.organization_id == org_id)).scalars())
        expiries = set(session.execute(select(Evidence.valid_until).where(
            Evidence.organization_id == org_id, Evidence.is_automated.is_(True))).scalars())
    assert statuses == {"not_assessed"}
    assert None not in expiries


def test_a_tenant_cannot_write_to_another_tenants_framework(client, org_a, admin_b):
    with SessionLocal() as session:
        fw = ComplianceFramework(slug=f"p-{uuid.uuid4().hex[:6]}", name="Private", version="1",
                                 publisher="A", organization_id=org_a[0])
        session.add(fw)
        session.flush()
        c = ComplianceControl(framework_id=fw.id, ref="P.1", title="Private control")
        session.add(c)
        session.commit()
        cid = c.id
    base = f"/api/v1/compliance/controls/{cid}"
    assert client.post(f"{base}/evidence", headers=admin_b,
                       json={"kind": "document", "title": "x"}).status_code == 404
    assert client.put(f"{base}/implementation", headers=admin_b,
                      json={"status": "implemented"}).status_code == 404
    assert client.get(f"{base}/chain", headers=admin_b).status_code == 404
