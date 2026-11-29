"""TIP feeds against local fake servers: TAXII 2.1, MISP, CSV, plain list, STIX URL.

Never the internet: every server here is `tip_support.FakeServer` on 127.0.0.1.
"""
from __future__ import annotations

import base64
import json

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from tip_support import FakeServer, allow_loopback, enable, fixture, reset_tip
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.tip import feeds
from veyrs.features.tip.models import TipFeed, TipIndicator, TipObject

API = "/api/v1/tip"


@pytest.fixture(autouse=True)
def _tip(monkeypatch):
    with restore_module_state():
        enable(tip=True)
        reset_tip()
        monkeypatch.setattr(feeds, "SLEEP", lambda s: None)
        yield


@pytest.fixture()
def server(monkeypatch):
    with allow_loopback(monkeypatch), FakeServer() as srv:
        yield srv


def _feed(org, **values):  # noqa: ANN001, ANN003
    creds = values.pop("credentials", None)
    with SessionLocal() as s:
        set_tenant(s, org)
        f = TipFeed(organization_id=org, **{"name": f"feed-{values['kind']}", **values})
        feeds.set_credentials(f, creds)
        s.add(f)
        s.commit()
        return f.id


def _indicators(org) -> dict:  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org)
        return {(i.type, i.value_norm): i for i in s.execute(
            select(TipIndicator).where(TipIndicator.organization_id == org)).scalars()}


def _feed_row(org, fid):  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org)
        return s.get(TipFeed, fid)


# --------------------------------------------------------------------- TAXII
def _taxii_routes(srv: FakeServer, objects_pages: list[dict]) -> None:
    srv.route("GET", "/taxii2/", {"title": "Test TAXII", "default": "/api1/", "api_roots": ["/api1/", "/api2/"]})
    srv.route("GET", "/api1/", {"title": "Root one", "versions": ["application/taxii+json;version=2.1"],
                                "max_content_length": 1048576})
    srv.route("GET", "/api1/collections/", {"collections": [
        {"id": "91a7b528-80eb-42ed-a74d-c6fbd5a26116", "title": "Indicators", "can_read": True, "can_write": False}]})

    def objects(req):  # noqa: ANN001
        auth = req["headers"].get("authorization", "")
        if auth != "Basic " + base64.b64encode(b"taxii-user:taxii-pass").decode():
            return 401, {}, {"title": "unauthorized"}
        token = req["query"].get("next")
        page = objects_pages[int(token)] if token else objects_pages[0]
        return 200, {"Content-Type": "application/taxii+json;version=2.1",
                     "X-TAXII-Date-Added-Last": page["last"]}, page["envelope"]

    srv.route("GET", "/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/objects/", objects)


def test_taxii_discovery_paging_cursor_and_auth(org_a, server, client, admin_a):
    a = org_a[0]
    objs = fixture("stix_bundle.json")["objects"]
    pages = [{"envelope": {"more": True, "next": "1", "objects": objs[:12]}, "last": "2026-11-01T00:00:00.000Z"},
             {"envelope": {"more": False, "objects": objs[12:] + [{"type": "indicator", "id": "broken"}]},
              "last": "2026-11-02T00:00:00.000Z"}]
    _taxii_routes(server, pages)
    fid = _feed(a, kind="taxii", url=server.base + "/taxii2/", auth_kind="basic",
                credentials={"username": "taxii-user", "password": "taxii-pass"},
                options={"collection_id": "91a7b528-80eb-42ed-a74d-c6fbd5a26116", "page_size": 12},
                reliability="B", credibility=2)
    # discovery through the API (tip:admin)
    d = client.post(f"{API}/feeds/{fid}/discover", headers=admin_a)
    assert d.status_code == 200, d.text
    body = d.json()
    assert body["api_root"].endswith("/api1/") and body["collections"][0]["can_read"] is True
    assert len(body["discovery"]["api_roots"]) == 2
    run = feeds.sync_feed(a, fid)
    assert run["status"] == "partial", run          # one broken object counted, the rest applied
    assert run["counts"]["indicators_created"] == 5 and run["counts"]["invalid"] == 1
    obj_req = [r for r in server.requests if r["path"].endswith("/objects/")]
    assert obj_req[0]["query"]["limit"] == "12" and "added_after" not in obj_req[0]["query"]
    assert obj_req[1]["query"]["next"] == "1"
    assert obj_req[0]["headers"]["accept"].startswith("application/taxii+json;version=2.1")
    f = _feed_row(a, fid)
    assert f.cursor == "2026-11-02T00:00:00.000Z" and f.last_status == "partial"
    assert f.next_run_at is not None and f.consecutive_failures == 0
    ind = _indicators(a)
    # Admiralty B/2 weighs the asserted 90 down: (0.9 + 0.9) / 2 * 90 = 81.
    assert ind[("ip", "203.0.113.66")].base_confidence == 81
    assert ind[("ip", "203.0.113.66")].sources[0]["reliability"] == "B"
    feeds.sync_feed(a, fid)
    assert [r for r in server.requests if r["path"].endswith("/objects/")][-1]["query"]["added_after"] \
        == "2026-11-02T00:00:00.000Z"


def test_taxii_bad_credentials_are_not_retried_and_back_off(org_a, server):
    a = org_a[0]
    _taxii_routes(server, [])
    fid = _feed(a, kind="taxii", url=server.base + "/taxii2/", auth_kind="basic",
                credentials={"username": "taxii-user", "password": "wrong"}, interval_minutes=60,
                options={"collection_id": "91a7b528-80eb-42ed-a74d-c6fbd5a26116", "api_root": "/api1/"},
                max_retries=3)
    run = feeds.sync_feed(a, fid)
    assert run["status"] == "failed" and run["attempts"] == 1 and "refused the credentials" in run["error"]
    assert "wrong" not in run["error"]
    f = _feed_row(a, fid)
    assert f.consecutive_failures == 1 and f.last_error and f.cursor is None
    first_next = f.next_run_at
    feeds.sync_feed(a, fid)
    f = _feed_row(a, fid)
    assert f.consecutive_failures == 2
    assert (f.next_run_at - f.last_sync_at).total_seconds() == pytest.approx(120 * 60, abs=5)
    assert first_next is not None


# --------------------------------------------------------------------- MISP
def test_misp_restsearch_maps_events_and_uses_the_key(org_a, server):
    a = org_a[0]
    calls = []

    def search(req):  # noqa: ANN001
        calls.append(json.loads(req["body"]))
        if req["headers"].get("authorization") != "misp-automation-key":
            return 403, {}, {"message": "Authentication failed"}
        return (200, {}, fixture("misp_events.json")) if calls[-1]["page"] == 1 else (200, {}, {"response": []})

    server.route("POST", "/events/restSearch", search)
    fid = _feed(a, kind="misp", url=server.base, auth_kind="misp_key",
                credentials={"api_key": "misp-automation-key"}, options={"tags": ["tlp:amber"], "page_size": 1},
                reliability="A", credibility=1)
    run = feeds.sync_feed(a, fid)
    assert run["status"] == "ok", run
    assert calls[0]["returnFormat"] == "json" and calls[0]["last"] == "30d" and calls[0]["tags"] == ["tlp:amber"]
    assert calls[0]["published"] is True and calls[1]["page"] == 2
    ind = _indicators(a)
    assert {("ip", "203.0.113.50"), ("domain", "mail-login.example"), ("filename", "invoice.exe"),
            ("sha256", "1" * 64), ("url", "https://mail-login.example/owa/auth.php")} <= set(ind)
    assert ("md5", "0123456789abcdef0123456789abcdef") not in ind
    assert ind[("ip", "203.0.113.50")].tlp == "amber" and ind[("domain", "mail-login.example")].tlp == "green"
    assert ind[("ip", "203.0.113.50")].technique_ids == ["T1566"]
    with SessionLocal() as s:
        set_tenant(s, a)
        rep = s.execute(select(TipObject).where(TipObject.organization_id == a, TipObject.type == "report")).scalar_one()
    assert rep.stix_id == "report--5a0e7c2b-3f1d-4e8a-9b6c-0d1e2f3a4b5c"
    assert ind[("ip", "203.0.113.50")].stix_id in rep.properties["object_refs"]
    f = _feed_row(a, fid)
    assert f.cursor == "1764000001"
    feeds.sync_feed(a, fid)
    assert calls[-1]["timestamp"] == "1764000001" and "last" not in calls[-1]


# --------------------------------------------------------------------- CSV / plain / STIX URL
def test_csv_feed_with_mapping_and_retry_after_503(org_a, server):
    a = org_a[0]
    hits = {"n": 0}

    def csv(req):  # noqa: ANN001
        hits["n"] += 1
        if hits["n"] == 1:
            return 503, {}, {"error": "busy"}
        return 200, {"Content-Type": "text/csv"}, fixture("urlhaus_style.csv")

    server.route("GET", "/recent.csv", csv)
    fid = _feed(a, kind="csv", url=server.base + "/recent.csv", default_type="url", default_confidence=70,
                default_labels=["urlhaus"], options={"header_in_comment": True, "columns": {
                    "value": "url", "first_seen": "dateadded", "labels": "tags"}})
    run = feeds.sync_feed(a, fid)
    assert run["attempts"] == 2 and run["status"] == "partial", run
    assert run["counts"]["indicators_created"] == 2 and run["counts"]["indicators_invalid"] == 1
    ind = _indicators(a)
    u = ind[("url", "http://bad-one.example/payload.exe")]
    assert set(u.labels) == {"exe", "loader", "urlhaus"} and u.source == "feed-csv"
    assert u.base_confidence == round(70 * 0.75)          # default Admiralty C/3


def test_plain_list_and_stix_url_feeds(org_a, server):
    a = org_a[0]
    server.route("GET", "/ips.txt", lambda r: (200, {"Content-Type": "text/plain"},
                                               "# block list\n198.51.100.10\n198.51.100.11:443\n203.0.113.0/24\n"))
    server.route("GET", "/bundle.json", fixture("stix_bundle.json"))
    p = _feed(a, kind="plain", url=server.base + "/ips.txt")
    s = _feed(a, kind="stix", url=server.base + "/bundle.json")
    assert feeds.sync_feed(a, p)["counts"]["indicators_created"] == 3
    assert feeds.sync_feed(a, s)["counts"]["indicators_created"] == 5
    ind = _indicators(a)
    assert ("cidr", "203.0.113.0/24") in ind and ("ip", "198.51.100.11") in ind


def test_loopback_is_refused_unless_allowed(org_a):
    a = org_a[0]
    fid = _feed(a, kind="plain", url="http://127.0.0.1:9/x.txt", max_retries=2)
    run = feeds.sync_feed(a, fid)
    assert run["status"] == "failed" and "outbound connection refused" in run["error"] and run["attempts"] == 1


def test_due_feeds_job_runs_only_due_enabled_feeds(org_a, server):
    from veyrs.features.tip import jobs

    a = org_a[0]
    server.route("GET", "/ips.txt", lambda r: (200, {}, "198.51.100.10\n"))
    due = _feed(a, kind="plain", url=server.base + "/ips.txt", name="due")
    _feed(a, kind="plain", url=server.base + "/ips.txt", name="off", enabled=False)
    out = jobs.sync_feeds()
    assert "synchronised" in out
    assert _feed_row(a, due).last_status == "ok"
    assert len([r for r in server.requests if r["path"] == "/ips.txt"]) == 1
    jobs.sync_feeds()                                     # not due again for an hour
    assert len([r for r in server.requests if r["path"] == "/ips.txt"]) == 1


def test_feed_api_never_returns_credentials(client, admin_a, org_a):
    r = client.post(f"{API}/feeds", headers=admin_a, json={
        "name": "MISP community", "kind": "misp", "url": "https://misp.example", "auth_kind": "misp_key",
        "credentials": {"api_key": "super-secret-misp-key"}, "reliability": "b", "credibility": 2})
    assert r.status_code == 201, r.text
    assert "super-secret-misp-key" not in r.text and r.json()["has_credentials"] is True
    fid = r.json()["id"]
    listed = client.get(f"{API}/feeds", headers=admin_a)
    assert "super-secret-misp-key" not in listed.text and listed.json()["items"][0]["reliability"] == "B"
    p = client.patch(f"{API}/feeds/{fid}", headers=admin_a, json={"credentials": {}})
    assert p.status_code == 200 and p.json()["has_credentials"] is False
    from events_support import audit_actions

    acts = audit_actions(org_a[0], "tip.feed")
    assert acts == ["tip.feed.create", "tip.feed.update"]
    with SessionLocal() as s:
        from veyrs.models.audit import AuditLog

        set_tenant(s, org_a[0])
        rows = s.execute(select(AuditLog.changes).where(AuditLog.organization_id == org_a[0],
                                                        AuditLog.action.like("tip.feed%"))).scalars().all()
    assert "super-secret-misp-key" not in json.dumps(rows)
    bad = client.post(f"{API}/feeds", headers=admin_a, json={"name": "x", "kind": "csv", "url": "ftp://x.example/a",
                                                              "reliability": "Z"})
    assert bad.status_code == 422
