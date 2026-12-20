"""0.68.0 -- every console write is a background job; the NetBox source form
browses NetBox with the connection it is typing and syncs straight into the
asset register.

Owner's request: (1) every action generates a job, (2) a page lists them with
their state, (3) everything runs in the background so nginx is never held,
(4) every job can be stopped, (5) the NetBox form: Connection -> Credentials ->
template or API selection with a filtered preview; no value translation, no
promotion step.
"""
from __future__ import annotations

import time
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.main import app
from veyrs.models.assets import Asset
from veyrs.models.background_jobs import BackgroundJob
from veyrs.models.cmdb import AssetSource
from veyrs.services import background_jobs, cmdb, netbox_reader, netbox_template

from conftest import auth_headers

API = "/api/v1"
ASYNC = {"Prefer": "respond-async"}
BASE = "https://netbox.example"


@pytest.fixture
def c():
    # A live portal: background jobs keep running between requests.
    with TestClient(app) as client:
        yield client


def _wait(c, headers, job_id, timeout=15.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        job = c.get(f"{API}/background-jobs/{job_id}", headers=headers).json()
        if job["status"] not in ("queued", "running"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} still {job['status']}")


def _source_body(slug):
    return {"slug": slug, "name": slug, "driver": "file"}


def test_a_write_with_the_preference_answers_202_and_replays_its_response(c, org_a):
    _, slug, email = org_a
    h = auth_headers(c, email, slug)
    r = c.post(f"{API}/asset-sources", json=_source_body("job-src"), headers={**h, **ASYNC})
    assert r.status_code == 202, r.text
    assert r.headers["preference-applied"] == "respond-async"
    job = _wait(c, h, r.json()["job_id"])
    assert (job["status"], job["http_status"], job["method"]) == ("succeeded", 201, "POST")
    assert job["title"] == "Register an asset source"          # the route summary
    replay = c.get(f"{API}/background-jobs/{job['id']}/result", headers=h)
    assert replay.status_code == 201 and replay.json()["slug"] == "job-src"
    listed = c.get(f"{API}/background-jobs", headers=h).json()
    assert job["id"] in [j["id"] for j in listed["items"]]


def test_without_the_preference_nothing_changes(c, org_a):
    _, slug, email = org_a
    h = auth_headers(c, email, slug)
    r = c.post(f"{API}/asset-sources", json=_source_body("plain-src"), headers=h)
    assert r.status_code == 201


def test_a_logged_out_token_queues_nothing(c, org_a):
    """SEC-07: the signature alone is not enough to create a job row."""
    org_id, slug, email = org_a
    h = auth_headers(c, email, slug)
    assert c.post(f"{API}/auth/logout", headers=h).status_code in (200, 204)
    r = c.post(f"{API}/asset-sources", json=_source_body("revoked-src"), headers={**h, **ASYNC})
    assert r.status_code == 401, r.text
    with SessionLocal() as s:
        set_tenant(s, org_id)
        assert s.execute(select(BackgroundJob).where(
            BackgroundJob.organization_id == org_id)).first() is None


def test_sign_in_is_never_a_job(c, org_a):
    _, slug, email = org_a
    from conftest import ADMIN_PASSWORD, _flush_rate_limits

    _flush_rate_limits()
    r = c.post(f"{API}/auth/login", json={"email": email, "password": ADMIN_PASSWORD,
                                         "organization": slug}, headers=ASYNC)
    assert r.status_code == 200 and "access_token" in r.json()


def test_a_refused_write_is_a_failed_job_that_replays_the_refusal(c, org_a):
    _, slug, email = org_a
    h = auth_headers(c, email, slug)
    r = c.post(f"{API}/asset-sources", json={"slug": "x"}, headers={**h, **ASYNC})
    job = _wait(c, h, r.json()["job_id"])
    assert (job["status"], job["http_status"]) == ("failed", 422)
    assert job["error"]
    assert c.get(f"{API}/background-jobs/{job['id']}/result", headers=h).status_code == 422


def test_a_job_is_stopped_at_its_next_checkpoint_and_saves_nothing(c, org_a):
    _, slug, email = org_a
    h = auth_headers(c, email, slug)
    reached = []

    def slow() -> dict:
        for i in range(400):
            reached.append(i)
            background_jobs.checkpoint(f"step {i}")
            time.sleep(0.02)
        return {"done": True}

    app.add_api_route(f"{API}/zz-test-slow", slow, methods=["POST"], summary="Slow test job")
    try:
        r = c.post(f"{API}/zz-test-slow", headers={**h, **ASYNC})
        job_id = r.json()["job_id"]
        while not reached:
            time.sleep(0.02)
        stop = c.post(f"{API}/background-jobs/{job_id}/cancel", headers=h)
        assert stop.status_code == 200 and stop.json()["cancel_requested"] is True
        job = _wait(c, h, job_id)
        assert job["status"] == "cancelled"
        assert len(reached) < 400
        assert c.get(f"{API}/background-jobs/{job_id}/result", headers=h).status_code == 409
        # Ended jobs cannot be stopped again.
        assert c.post(f"{API}/background-jobs/{job_id}/cancel", headers=h).status_code == 409
    finally:
        app.router.routes[:] = [rt for rt in app.router.routes
                                if getattr(rt, "path", "") != f"{API}/zz-test-slow"]


def test_another_tenant_cannot_see_stop_or_collect_a_job(c, org_a, org_b):
    _, slug, email = org_a
    h = auth_headers(c, email, slug)
    r = c.post(f"{API}/asset-sources", json=_source_body("mine"), headers={**h, **ASYNC})
    job_id = _wait(c, h, r.json()["job_id"])["id"]
    _, slug_b, email_b = org_b
    hb = auth_headers(c, email_b, slug_b)
    assert c.get(f"{API}/background-jobs/{job_id}", headers=hb).status_code == 404
    assert c.get(f"{API}/background-jobs/{job_id}/result", headers=hb).status_code == 404
    assert c.post(f"{API}/background-jobs/{job_id}/cancel", headers=hb).status_code == 404
    assert job_id not in [j["id"] for j in c.get(f"{API}/background-jobs?scope=all",
                                                   headers=hb).json()["items"]]


def test_a_job_whose_process_died_reads_interrupted(c, org_a):
    org_id, slug, email = org_a
    h = auth_headers(c, email, slug)
    import datetime as dt

    with SessionLocal() as session:
        set_tenant(session, org_id)
        job = BackgroundJob(organization_id=org_id, method="POST", path="/x", title="old",
                            status="running", heartbeat_at=dt.datetime.now(dt.timezone.utc)
                            - dt.timedelta(minutes=5))
        session.add(job)
        session.commit()
        job_id = str(job.id)
    rows = c.get(f"{API}/background-jobs?scope=all", headers=h).json()["items"]
    assert next(j for j in rows if j["id"] == job_id)["status"] == "interrupted"


# --------------------------------------------------------------------------
# NetBox
# --------------------------------------------------------------------------
class FakeNetBox:
    def __init__(self):
        self.calls = []

    def __call__(self, request):
        self.calls.append((request.url.path, dict(request.url.params),
                           request.headers.get("authorization")))
        if request.url.path == "/api/":
            return httpx.Response(200, json={"dcim": f"{BASE}/api/dcim/",
                                             "tenancy": f"{BASE}/api/tenancy/"},
                                  headers={"API-Version": "4.6"})
        if request.url.path == "/api/status/":
            return httpx.Response(200, json={"netbox-version": "4.6.7"})
        rows = [{"id": i, "name": f"sw{i}", "serial": f"S{i}", "display": f"sw{i}",
                 "tags": [{"name": "core"}], "site": {"name": "zrh"}} for i in (1, 2, 3)]
        return httpx.Response(200, json={"count": 3, "next": None, "results": rows})


@pytest.fixture
def netbox(monkeypatch):
    fake = FakeNetBox()
    monkeypatch.setattr(netbox_reader, "_sleep", lambda s: None)
    monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
        base_url=BASE, transport=httpx.MockTransport(fake)))
    return fake


def test_browse_works_with_the_typed_connection_before_the_source_exists(c, org_a, netbox):
    _, slug, email = org_a
    h = auth_headers(c, email, slug)
    root = c.post(f"{API}/asset-sources/netbox-browse", headers=h,
                  json={"base_url": BASE, "credentials": {"token": "nbt_abc.def"}, "path": ""})
    assert root.status_code == 200, root.text
    assert root.json()["kind"] == "index" and {x["path"] for x in root.json()["children"]} == {"dcim", "tenancy"}
    assert root.json()["netbox_version"] == "4.6.7"  # Connect names the NetBox, as the explorer does
    lst = c.post(f"{API}/asset-sources/netbox-browse", headers=h,
                 json={"base_url": BASE, "credentials": {"token": "nbt_abc.def"},
                       "path": "dcim/devices", "filter": "status=active", "limit": 2}).json()
    assert lst["kind"] == "list" and lst["count"] == 3 and len(lst["rows"]) == 2
    assert lst["asset_collection"] == "dcim.devices"
    paths = {f["path"]: f for f in lst["fields"]}
    assert paths["site.name"]["examples"] == ["zrh"] and paths["tags[0].name"]["filled"] == 2
    # The explorer's request: the filter as typed plus limit, nothing else; a v2 token as Bearer.
    path, params, authz = netbox.calls[-1]
    assert (path, params, authz) == ("/api/dcim/devices/", {"status": "active", "limit": "2"},
                                     "Bearer nbt_abc.def")


def test_browse_refuses_a_path_or_filter_it_would_have_to_rewrite(c, org_a, netbox):
    _, slug, email = org_a
    h = auth_headers(c, email, slug)
    body = {"base_url": BASE, "credentials": {"token": "t" * 40}}
    assert c.post(f"{API}/asset-sources/netbox-browse", headers=h,
                  json={**body, "path": "../etc"}).status_code == 502
    assert c.post(f"{API}/asset-sources/netbox-browse", headers=h,
                  json={**body, "path": "dcim/devices", "filter": "limit=5"}).status_code == 502
    assert c.post(f"{API}/asset-sources/netbox-browse", headers=h,
                  json={"path": ""}).status_code == 422          # no URL typed, no source


def test_a_netbox_sync_writes_the_asset_register_with_no_promotion_step(org_a, netbox, monkeypatch):
    org_id, _, _ = org_a
    with SessionLocal() as session:
        set_tenant(session, org_id)
        source = AssetSource(organization_id=org_id, slug=f"nb-{uuid.uuid4().hex[:8]}",
                             name="NetBox", driver="netbox", base_url=BASE, is_enabled=True,
                             collections=[], auto_promote=False, promote_creates_assets=False)
        session.add(source)
        session.flush()
        netbox_template.apply(session, source, {
            "kind": "veyrs.netbox-template/1",
            "assets": {"dcim.devices": {"filter": "", "fields": {"hostname": "name",
                                                                  "serial": "serial"}}}},
            actor_id=None)
        monkeypatch.setattr(cmdb, "credentials_of", lambda s: {"token": "t" * 40})
        run = cmdb.sync(session, source)
        assert (run.records_seen, run.assets_promoted, run.assets_created) == (3, 3, 3)
        names = set(session.execute(select(Asset.hostname).where(
            Asset.organization_id == org_id)).scalars())
        assert {"sw1", "sw2", "sw3"} <= names
        session.rollback()


def test_a_netbox_source_saves_without_value_translation_or_promotion_switches(c, org_a):
    _, slug, email = org_a
    h = auth_headers(c, email, slug)
    r = c.post(f"{API}/asset-sources", headers=h, json={
        "slug": "nb-form", "name": "NetBox", "driver": "netbox", "base_url": BASE,
        "value_maps": {"asset_type": {"hypervisor": "server"}}, "auto_promote": False})
    assert r.status_code == 201, r.text
    out = r.json()
    assert (out["auto_promote"], out["promote_creates_assets"], out["value_maps"]) == (True, True, {})
