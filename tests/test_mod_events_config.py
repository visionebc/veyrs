"""Sources, test-parse, trusted networks, maintenance windows, settings, health, permissions, audit."""
from __future__ import annotations

import datetime as dt
import uuid

import pytest

from events_support import API, audit_actions, enable_events, ingest, reset, user_headers
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events import health, jobs, maintenance
from veyrs.features.events.models import EventSource, MaintenanceWindow

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _events():
    enable_events(True)
    reset()
    yield
    reset()


def _ip() -> str:
    # A sender range unique to this test run (sources persist across tests).
    return f"198.51.100.{uuid.uuid4().int % 250 + 1}/32"


def test_source_crud_validation_and_audit(client, org_a, admin_a):
    r = client.post(f"{API}/sources", headers=admin_a, json={
        "name": "Web firewall", "kind": "fortiweb", "sender_ips": [], "timezone": "Europe/Zurich"})
    assert r.status_code == 201, r.text
    src = r.json()
    assert src["slug"] == "web-firewall" and src["health"]["status"] == "never"
    assert client.post(f"{API}/sources", headers=admin_a,
                       json={"name": "Web firewall"}).status_code == 409
    for bad in ({"name": "x", "kind": "nonsense"}, {"name": "x", "sender_ips": ["999.1.1.1"]},
                {"name": "x", "sender_ips": ["203.0.113.0/8"]}, {"name": "x", "timezone": "Mars/Base"},
                {"name": "x", "kind": "json", "field_map": {"source.ip": "$.a[b"}},
                {"name": "x", "slug": "Bad Slug"}):
        assert client.post(f"{API}/sources", headers=admin_a, json=bad).status_code == 422, bad
    p = client.patch(f"{API}/sources/{src['id']}", headers=admin_a,
                     json={"description": "edge", "expected_interval_minutes": 15})
    assert p.status_code == 200 and p.json()["expected_interval_minutes"] == 15
    kinds = client.get(f"{API}/sources/kinds", headers=admin_a).json()["kinds"]
    assert {"auto", "cef", "fortiweb", "windows"} <= set(kinds)
    assert client.delete(f"{API}/sources/{src['id']}", headers=admin_a).status_code == 204
    assert client.get(f"{API}/sources", headers=admin_a).json()["items"] == []
    actions = audit_actions(org_a[0])
    assert {"events.source.create", "events.source.update", "events.source.delete"} <= set(actions)


def test_sender_ranges_cannot_overlap_across_tenants(client, admin_a, admin_b):
    net = _ip()
    assert client.post(f"{API}/sources", headers=admin_a,
                       json={"name": "a-fw", "sender_ips": [net]}).status_code == 201
    r = client.post(f"{API}/sources", headers=admin_b, json={"name": "b-fw", "sender_ips": [net]})
    assert r.status_code == 422 and "another organization" in r.json()["detail"]
    r2 = client.post(f"{API}/sources", headers=admin_a, json={"name": "a-fw-2", "sender_ips": [net]})
    assert r2.status_code == 422 and "another source" in r2.json()["detail"]


def test_sources_are_tenant_isolated(client, admin_a, admin_b):
    src = client.post(f"{API}/sources", headers=admin_a, json={"name": "only-a"}).json()
    assert client.get(f"{API}/sources", headers=admin_b).json()["items"] == []
    assert client.patch(f"{API}/sources/{src['id']}", headers=admin_b, json={"name": "x"}).status_code == 404
    assert client.delete(f"{API}/sources/{src['id']}", headers=admin_b).status_code == 404


def test_test_parse(client, admin_a):
    sample = ("CEF:0|Example|IDS|2.0|42|Bad thing|9|src=192.0.2.1 dst=198.51.100.2\n"
              "complete garbage\n")
    r = client.post(f"{API}/sources/test-parse", headers=admin_a, json={"sample": sample})
    assert r.status_code == 200
    ok, bad = r.json()["results"]
    assert ok["ok"] and ok["kind"] == "cef" and ok["doc"]["source"]["ip"] == "192.0.2.1"
    assert ok["doc"]["event"]["severity"] == 90
    assert not bad["ok"] and bad["dataset"] == "unparsed" and bad["error"]
    fm = client.post(f"{API}/sources/test-parse", headers=admin_a, json={
        "sample": '{"who": {"ip": "203.0.113.4"}, "what": "x"}', "kind": "json",
        "field_map": {"source.ip": "$.who.ip", "event.action": "what"}, "dataset": "custom.app"})
    res = fm.json()["results"][0]
    assert res["doc"]["source"]["ip"] == "203.0.113.4" and res["dataset"] == "custom.app"


def test_trusted_networks_crud(client, org_a, admin_a, admin_b):
    r = client.post(f"{API}/trusted-networks", headers=admin_a,
                    json={"cidr": "192.0.2.7", "reason": "jump host"})
    assert r.status_code == 201 and r.json()["cidr"] == "192.0.2.7/32"
    tid = r.json()["id"]
    assert client.post(f"{API}/trusted-networks", headers=admin_a,
                       json={"cidr": "192.0.2.7/32", "reason": "again"}).status_code == 409
    assert client.post(f"{API}/trusted-networks", headers=admin_a,
                       json={"cidr": "nope", "reason": "bad cidr"}).status_code == 422
    assert client.patch(f"{API}/trusted-networks/{tid}", headers=admin_a,
                        json={"cidr": "192.0.2.0/28"}).json()["cidr"] == "192.0.2.0/28"
    assert client.get(f"{API}/trusted-networks", headers=admin_b).json()["items"] == []
    assert client.delete(f"{API}/trusted-networks/{tid}", headers=admin_b).status_code == 404
    assert client.delete(f"{API}/trusted-networks/{tid}", headers=admin_a).status_code == 204
    assert "events.trusted_network.update" in audit_actions(org_a[0])


def test_maintenance_window_recurrence():
    w = MaintenanceWindow(kind="weekly", weekdays=[5], start_time="22:00", duration_minutes=240,
                          timezone="Europe/Zurich", enabled=True, asset_ids=[], hostnames=["db01"], cidrs=[])
    # Saturday 2026-11-28 22:00 Zurich = 21:00 UTC; the window runs past midnight.
    assert maintenance.is_active(w, dt.datetime(2026, 11, 28, 21, 30, tzinfo=UTC))
    assert maintenance.is_active(w, dt.datetime(2026, 11, 29, 0, 59, tzinfo=UTC))
    assert not maintenance.is_active(w, dt.datetime(2026, 11, 29, 1, 1, tzinfo=UTC))
    assert not maintenance.is_active(w, dt.datetime(2026, 11, 27, 21, 30, tzinfo=UTC))
    assert maintenance.next_start(w, dt.datetime(2026, 11, 29, 2, tzinfo=UTC)) == dt.datetime(
        2026, 12, 5, 21, tzinfo=UTC)
    assert maintenance.matches_scope(w, host="DB01") and not maintenance.matches_scope(w, host="web01")
    w.ends_at = dt.datetime(2026, 11, 28, tzinfo=UTC)          # bounded: over before that Saturday
    assert not maintenance.is_active(w, dt.datetime(2026, 11, 28, 21, 30, tzinfo=UTC))
    one = MaintenanceWindow(kind="one_off", enabled=False, starts_at=dt.datetime(2026, 1, 1, tzinfo=UTC),
                            ends_at=dt.datetime(2027, 1, 1, tzinfo=UTC))
    assert not maintenance.is_active(one, dt.datetime(2026, 6, 1, tzinfo=UTC))   # disabled


def test_maintenance_windows_api(client, org_a, admin_a, admin_b):
    now = dt.datetime.now(UTC)
    body = {"name": "Weekly patching", "kind": "weekly", "weekdays": [now.weekday()],
            "start_time": "00:00", "duration_minutes": 1439, "timezone": "UTC", "cidrs": ["192.0.2.0/24"]}
    r = client.post(f"{API}/maintenance-windows", headers=admin_a, json=body)
    assert r.status_code == 201, r.text
    w = r.json()
    assert w["active_now"] in (True, False) and w["next_start"]
    for bad in ({**body, "weekdays": [9]}, {**body, "start_time": "25:00"}, {**body, "duration_minutes": 0},
                {"name": "x", "kind": "one_off"}, {**body, "cidrs": ["bad"]}, {**body, "asset_ids": ["x"]}):
        assert client.post(f"{API}/maintenance-windows", headers=admin_a, json=bad).status_code == 422, bad
    p = client.patch(f"{API}/maintenance-windows/{w['id']}", headers=admin_a, json={"enabled": False})
    assert p.status_code == 200 and p.json()["enabled"] is False and p.json()["active_now"] is False
    assert client.get(f"{API}/maintenance-windows", headers=admin_b).json()["items"] == []
    assert client.delete(f"{API}/maintenance-windows/{w['id']}", headers=admin_a).status_code == 204
    assert {"events.maintenance_window.create", "events.maintenance_window.update",
            "events.maintenance_window.delete"} <= set(audit_actions(org_a[0]))
    with SessionLocal() as s:
        assert maintenance.in_maintenance(s, org_a[0], ip="192.0.2.1") is False


def test_settings_validation_and_caps(client, org_a, admin_a):
    got = client.get(f"{API}/settings", headers=admin_a).json()
    assert got["values"]["rba_half_life_hours"] == 24 and got["limits"]["max_retention_days"] >= 1
    r = client.put(f"{API}/settings", headers=admin_a,
                   json={"values": {"retention_days": 7, "rba_thresholds": {"user": 150}}})
    assert r.status_code == 200 and r.json()["values"]["retention_days"] == 7
    assert r.json()["values"]["rba_thresholds"]["user"] == 150
    assert r.json()["values"]["rba_thresholds"]["host"] == 100
    for bad in ({"retention_days": 100000}, {"nonsense": 1}, {"query_max_rows": 0},
                {"rba_thresholds": {"planet": 1}}, {"dedupe_window_seconds": "x"}):
        assert client.put(f"{API}/settings", headers=admin_a, json={"values": bad}).status_code == 422, bad
    assert "events.settings.update" in audit_actions(org_a[0])


def test_permissions_read_vs_admin(client, org_a, admin_a):
    analyst = user_headers(client, admin_a, org_a[1], ["soc-analyst"])        # event read+write
    engineer = user_headers(client, admin_a, org_a[1], ["detection-engineer"])  # event read
    nobody = user_headers(client, admin_a, org_a[1], ["read-only"])
    assert client.get(f"{API}/sources", headers=engineer).status_code == 200
    assert client.post(f"{API}/search", headers=engineer, json={"query": "*"}).status_code == 200
    for h in (analyst, engineer):
        assert client.post(f"{API}/sources", headers=h, json={"name": "nope"}).status_code == 403
        assert client.put(f"{API}/settings", headers=h, json={"values": {}}).status_code == 403
        assert client.post(f"{API}/trusted-networks", headers=h,
                           json={"cidr": "192.0.2.1", "reason": "nope"}).status_code == 403
    assert client.get(f"{API}/sources", headers=nobody).status_code == 403
    assert client.post(f"{API}/search", headers=nobody, json={"query": "*"}).status_code == 403


def test_source_health_job_flags_silent_sources(client, org_a, admin_a):
    a = org_a[0]
    src = client.post(f"{API}/sources", headers=admin_a,
                      json={"name": "quiet", "expected_interval_minutes": 5}).json()
    sid = uuid.UUID(src["id"])
    ingest(a, ['{"message": "hello"}'], kind="json", source_id=sid,
           received_at=dt.datetime.now(UTC) - dt.timedelta(minutes=30))
    ingest(a, ["garbage"], source_id=sid, received_at=dt.datetime.now(UTC) - dt.timedelta(minutes=30))
    out = jobs.source_health()
    assert "silent" in out
    with SessionLocal() as s:
        set_tenant(s, a)
        row = s.get(EventSource, sid)
        assert row.health_status == "silent" and row.silent_since is not None
        rates = health.rates(s, a)
    assert rates[sid]["parse_error_rate"] == 0.5
    listed = client.get(f"{API}/sources/health", headers=admin_a).json()
    item = next(i for i in listed["items"] if i["source_id"] == src["id"])
    assert item["status"] == "silent" and item["parse_error_rate"] == 0.5
    assert "unknown_senders" not in listed           # platform administrators only
    ingest(a, ['{"message": "back"}'], kind="json", source_id=sid)
    jobs.source_health()
    with SessionLocal() as s:
        set_tenant(s, a)
        row = s.get(EventSource, sid)
        assert row.health_status in ("healthy", "degraded") and row.silent_since is None


def test_console_gates_configuration_controls_on_the_permission_the_api_checks():
    """0.92: the add/edit/delete/save controls were shown to `event:write` holders
    while every one of those routes requires `event:admin` -- a 403 on click
    (the API half is test_permissions_read_vs_admin above)."""
    from pathlib import Path

    js = (Path(__file__).resolve().parents[1] / "frontend/console/modules/events.js").read_text()
    assert "can('event:admin')" in js and "can('event:write')" not in js
    assert js.count("const write = canAdmin();") == 4
