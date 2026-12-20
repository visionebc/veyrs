"""Report types in every format, provenance, gating, cron, schedules, history, delivery."""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import uuid

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from grc_support import framework_id, make_assets, make_finding, seed_library, switch
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.dashboards import jobs, reports
from veyrs.features.dashboards.models import ReportSchedule
from veyrs.models import Notification, User

UTC = dt.timezone.utc
R = "/api/v1/dashboards-reports"
CORE_TYPES = ("executive", "vulnerability", "asset_exposure", "attack_surface",
              "threat_intelligence", "remediation_sla", "compliance", "risk_register")
MAGIC = {"pdf": b"%PDF", "xlsx": b"PK", "csv": b"\xef\xbb\xbf", "docx": b"PK"}


@pytest.fixture(autouse=True)
def _mods():
    with restore_module_state():
        switch(dashboards=True, reports=True, grc=True, compliance=True, risk_register=True)
        seed_library()
        yield


@pytest.fixture()
def estate(org_a):
    org = org_a[0]
    a = make_assets(org, 2, exposure="internet", criticality="high")
    now = dt.datetime.now(UTC)
    make_finding(org, a[0], severity="critical", kev=True, risk_score=90, cvss_score=9.8,
                 epss_score=0.7, port=443, protocol="tcp", sla_breached=True,
                 sla_due_at=now - dt.timedelta(days=1), detected_at=now - dt.timedelta(days=3))
    make_finding(org, a[1], severity="medium", risk_score=45, port=22, protocol="tcp",
                 detected_at=now - dt.timedelta(days=8))
    return org


def test_catalogue_offers_only_types_whose_module_is_on(client, admin_a):
    switch(attack_paths=False, cases=False, sentinel=False)
    r = client.get(f"{R}/types", headers=admin_a)
    assert r.status_code == 200, r.text
    keys = {t["key"] for t in r.json()["types"]}
    assert set(CORE_TYPES) <= keys
    # attack paths / cases / sentinel are other modules, switched off here.
    assert not keys & {"attack_path", "incident", "sentinel_response"}
    assert all(t["data_sources"] for t in r.json()["types"])
    switch(risk_register=False)
    keys = {t["key"] for t in client.get(f"{R}/types", headers=admin_a).json()["types"]}
    assert "risk_register" not in keys
    assert client.get(f"{R}/run/risk_register", headers=admin_a).status_code == 404
    assert client.get(f"{R}/run/attack_path", headers=admin_a).status_code == 404


@pytest.mark.parametrize("key", CORE_TYPES)
def test_every_core_report_in_every_format(client, admin_a, estate, key):
    params = {"framework_id": framework_id("iso-27001")} if key == "compliance" else {}
    j = client.get(f"{R}/run/{key}", headers=admin_a, params={**params, "format": "json"})
    assert j.status_code == 200, j.text
    prov = j.json()["provenance"]
    for field in ("generated_at", "data_sources", "scope", "filters", "title", "organization"):
        assert prov.get(field), (key, field)
    for fmt, magic in MAGIC.items():
        r = client.get(f"{R}/run/{key}", headers=admin_a, params={**params, "format": fmt})
        assert r.status_code == 200, (key, fmt, r.text[:300])
        assert r.content.startswith(magic), (key, fmt)
        assert "attachment" in r.headers["content-disposition"]


def test_report_content_and_filters(client, admin_a, estate):
    v = client.get(f"{R}/run/vulnerability", headers=admin_a,
                   params={"severity": "critical", "format": "json"}).json()
    assert [f["severity"] for f in v["data"]["findings"]] == ["critical"]
    assert "severity=critical" in v["provenance"]["filters"]
    s = client.get(f"{R}/run/attack_surface", headers=admin_a).json()["data"]
    assert {x["port"] for x in s["exposed_services"]} == {443, 22}
    t = client.get(f"{R}/run/threat_intelligence", headers=admin_a).json()["data"]
    assert t["summary"]["kev_open"] == 1 and t["summary"]["epss_50_open"] == 1
    assert client.get(f"{R}/run/vulnerability", headers=admin_a,
                      params={"nonsense": "1"}).status_code == 422
    assert client.get(f"{R}/run/executive", headers=admin_a,
                      params={"days": "9999"}).status_code == 422


def test_compliance_report_attaches_evidence(client, admin_a, estate):
    with SessionLocal() as s:
        from veyrs.features.grc import service as grc

        set_tenant(s, estate)
        grc.record_evidence(s, estate, "iso-27001:A.8.8", source="unit", summary="scan coverage",
                            payload={"assessment": "informational", "query": "q",
                                     "measurement": {"n": 1}})
        s.commit()
    fw = framework_id("iso-27001")
    j = client.get(f"{R}/run/compliance", headers=admin_a,
                   params={"framework_id": fw, "include_evidence": "true"}).json()
    ev = j["data"]["evidence"]
    assert ev and ev[0]["control"] == "A.8.8" and ev[0]["content_hash"] and ev[0]["measurement"]
    assert "does not state conformance" in j["data"]["note"]
    assert j["data"]["soa"]["summary"]["controls"] == 93


def test_labels_are_localised_through_gettext():
    en = reports.titles("en")
    assert en["executive"][0] == "Executive security report"
    assert reports.titles("de")["executive"][0]           # falls back to English, never empty
    assert set(en) == set(reports.TYPES)


def test_permissions_and_reports_section_switch(client, admin_a, org_a):
    from grc_support import user_headers

    _, slug, _ = org_a
    lead = user_headers(client, admin_a, slug, ["team-lead"])         # report:read, no compliance
    assert client.get(f"{R}/run/executive", headers=lead).status_code == 200
    assert client.get(f"{R}/run/compliance", headers=lead,
                      params={"framework_id": framework_id("iso-27001")}).status_code == 403
    # 0.86.0: report:read schedules a report for itself; a type it cannot read stays refused.
    mine = client.post(f"{R}/schedules", headers=lead, json={
        "name": "x", "report_type": "executive", "cron": "0 7 * * 1"})
    assert mine.status_code == 201 and len(mine.json()["recipient_user_ids"]) == 1, mine.text
    assert client.post(f"{R}/schedules", headers=lead, json={
        "name": "y", "report_type": "compliance", "cron": "0 7 * * 1"}).status_code == 403
    switch(reports=False)
    assert client.get(f"{R}/types", headers=admin_a).status_code == 404


@pytest.mark.parametrize("expr,after,expected", [
    ("0 7 * * 1", "2026-11-29T10:00:00+00:00", "2026-11-30T07:00:00+00:00"),     # Sunday -> Monday
    ("*/15 * * * *", "2026-11-29T10:07:30+00:00", "2026-11-29T10:15:00+00:00"),
    ("30 6 1 * *", "2026-11-29T10:00:00+00:00", "2026-12-01T06:30:00+00:00"),
    ("0 0 29 2 *", "2026-11-29T10:00:00+00:00", "2028-02-29T00:00:00+00:00"),
    ("0 9 1-7 * 1", "2026-11-29T10:00:00+00:00", "2026-11-30T09:00:00+00:00"),  # DOM or DOW
])
def test_cron_next_run(expr, after, expected):
    assert reports.next_run(expr, dt.datetime.fromisoformat(after)).isoformat() == expected


@pytest.mark.parametrize("bad", ["", "* * * *", "61 * * * *", "* 24 * * *", "*/0 * * * *",
                                 "a b c d e", "0 0 31 2 *"])
def test_cron_rejects_invalid(bad):
    with pytest.raises(ValueError):
        reports.next_run(bad, dt.datetime.now(UTC))


def test_schedules_store_history_and_notify(client, admin_a, admin_b, org_a, estate):
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        me = s.execute(select(User.id).where(User.organization_id == org_a[0])).scalars().first()
    body = {"name": "Weekly exec", "report_type": "executive", "format": "pdf",
            "cron": "0 7 * * 1", "recipient_user_ids": [str(me)], "params": {"days": 30}}
    assert client.post(f"{R}/schedules", headers=admin_a, json={**body, "cron": "bad"}).status_code == 422
    assert client.post(f"{R}/schedules", headers=admin_a,
                       json={**body, "recipient_user_ids": [str(uuid.uuid4())]}).status_code == 422
    r = client.post(f"{R}/schedules", headers=admin_a, json=body)
    assert r.status_code == 201, r.text
    sched = r.json()
    assert sched["next_run_at"]
    run = client.post(f"{R}/schedules/{sched['id']}/run", headers=admin_a)
    assert run.status_code == 200, run.text
    snap = run.json()
    assert snap["status"] == "ok" and snap["delivered"] >= 1 and snap["sha256"]
    dl = client.get(f"{R}/history/{snap['id']}/download", headers=admin_a)
    assert dl.content.startswith(b"%PDF") and hashlib.sha256(dl.content).hexdigest() == snap["sha256"]
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        notes = s.execute(select(Notification).where(
            Notification.organization_id == org_a[0], Notification.event == "report.scheduled")).scalars().all()
        assert notes and "Scheduled report" in notes[0].subject and snap["id"] in notes[0].body
        # Due schedule -> the job runs it once and moves next_run_at forward.
        row = s.get(ReportSchedule, uuid.UUID(sched["id"]))
        row.next_run_at = dt.datetime.now(UTC) - dt.timedelta(minutes=1)
        s.commit()
    assert "1 scheduled report" in jobs.report_schedules()
    hist = client.get(f"{R}/history", headers=admin_a).json()["items"]
    assert len([h for h in hist if h["schedule_id"] == sched["id"]]) == 2
    assert client.get(f"{R}/history", headers=admin_b).json()["items"] == []
    assert client.get(f"{R}/history/{snap['id']}/download", headers=admin_b).status_code == 404
    assert client.patch(f"{R}/schedules/{sched['id']}", headers=admin_a,
                        json={"enabled": False}).json()["enabled"] is False
    assert client.delete(f"{R}/schedules/{sched['id']}", headers=admin_b).status_code == 404
    assert client.delete(f"{R}/schedules/{sched['id']}", headers=admin_a).status_code == 204


def test_failed_scheduled_run_is_recorded(client, admin_a, org_a):
    r = client.post(f"{R}/schedules", headers=admin_a, json={
        "name": "comp", "report_type": "compliance", "format": "json", "cron": "0 7 * * *",
        "params": {"framework_id": str(uuid.uuid4())}})
    assert r.status_code == 201, r.text
    snap = client.post(f"{R}/schedules/{r.json()['id']}/run", headers=admin_a).json()
    assert snap["status"] == "failed" and "framework not found" in snap["error"]
    s = client.get(f"{R}/schedules", headers=admin_a).json()["items"][0]
    assert s["last_status"] == "failed"


def test_on_demand_store_keeps_a_snapshot(client, admin_a, estate):
    r = client.get(f"{R}/run/remediation_sla", headers=admin_a, params={"format": "csv", "store": "true"})
    assert r.status_code == 200
    hist = client.get(f"{R}/history", headers=admin_a).json()["items"]
    assert hist[0]["report_type"] == "remediation_sla" and hist[0]["format"] == "csv"
    assert hist[0]["sha256"] == hashlib.sha256(r.content).hexdigest()
    assert json.loads(json.dumps(hist[0]))      # serialisable
    assert io.BytesIO(r.content).read(3) == b"\xef\xbb\xbf"
