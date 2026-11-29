"""Sources API: health for readers, configuration for platform administrators
only, every write audited, credentials never returned."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from intel_plus_support import API, enable, platform_admin, reset
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.intel_plus import sources
from veyrs.models import AuditLog


@pytest.fixture(autouse=True)
def _state():
    with restore_module_state():
        enable(True)
        reset()
        yield
        reset()


def test_readers_see_health_admins_configure_and_everything_is_audited(client, org_a, admin_b):
    padmin = platform_admin(client, org_a)
    listed = client.get(f"{API}/intel/feed-sources", headers=admin_b)
    assert listed.status_code == 200
    keys = [s["key"] for s in listed.json()["sources"]]
    assert keys == list(sources.REGISTRY)
    assert {s["key"]: s["status"] for s in listed.json()["sources"]}["vulncheck_kev"] == \
        "not_configured"
    # a tenant admin is not a platform admin
    assert client.put(f"{API}/intel/feed-sources/ghsa", headers=admin_b,
                      json={"interval_minutes": 120}).status_code == 403
    r = client.put(f"{API}/intel/feed-sources/ghsa", headers=padmin,
                   json={"interval_minutes": 120, "options": {"backfill_days": 7}})
    assert r.status_code == 200 and r.json()["interval_minutes"] == 120
    assert r.json()["options"]["backfill_days"] == 7
    bad = client.put(f"{API}/intel/feed-sources/ghsa", headers=padmin, json={"options": {"nope": 1}})
    assert bad.status_code == 422
    assert client.put(f"{API}/intel/feed-sources/ghsa", headers=padmin,
                      json={"options": {"api_url": "ftp://x"}}).status_code == 422
    cred = client.put(f"{API}/intel/feed-sources/vulncheck_kev/credential", headers=padmin,
                      json={"value": "secret-key-123"})
    assert cred.status_code == 200 and cred.json()["configured"] is True
    assert "secret-key-123" not in cred.text
    detail = client.get(f"{API}/intel/feed-sources/vulncheck_kev", headers=admin_b)
    assert detail.json()["status"] == "never_run" and "secret-key-123" not in detail.text
    assert client.put(f"{API}/intel/feed-sources/osv/credential", headers=padmin,
                      json={"value": "x"}).status_code == 422
    sync = client.post(f"{API}/intel/feed-sources/exploitdb/sync", headers=padmin)
    assert sync.status_code == 202
    with SessionLocal() as s:
        assert "exploitdb" in sources.settings_block(s)["requested"]
    client.put(f"{API}/intel/feed-sources/cisa_ics", headers=padmin, json={"enabled": False})
    assert client.post(f"{API}/intel/feed-sources/cisa_ics/sync", headers=padmin).status_code == 409
    assert client.get(f"{API}/intel/feed-sources/nope", headers=admin_b).status_code == 404
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        actions = [a for (a,) in s.execute(select(AuditLog.action).where(
            AuditLog.object_type == "intel_source")).all()]
    assert {"intel.source.updated", "intel.source.credential_set",
            "intel.source.sync_requested"} <= set(actions)


def test_requested_job_takes_the_request_once():
    with SessionLocal() as s:
        sources.request_sync(s, "redhat")
        s.commit()
        assert sources.take_requests(s) == ["redhat"]
        assert sources.take_requests(s) == []


def test_module_off_answers_404(client, admin_a):
    enable(False)
    r = client.get(f"{API}/intel/feed-sources", headers=admin_a)
    assert r.status_code == 404 and r.json()["detail"] == "module_disabled"
