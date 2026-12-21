"""0.93.6 -- NVD API key set in the console.

The key is installation-wide, platform-admin only, stored sealed, never
returned, audited without its value, and the console key wins over
VEYRS_NVD_API_KEY (which still works when the console has none).
"""
from __future__ import annotations

import pytest
from sqlalchemy import delete, select

from tests.conftest import auth_headers
from veyrs.config import settings
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import User
from veyrs.models.audit import AuditLog
from veyrs.models.web_tls import InstallationSetting
from veyrs.services import nvd_api_key as nk

BASE = "/api/v1/admin/nvd-api-key"
KEY = "0d6e2c4a-1b2c-4d5e-8f90-a1b2c3d4e5f6"


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(settings, "nvd_api_key", "")

    def wipe():
        with SessionLocal() as s:
            s.execute(delete(InstallationSetting).where(InstallationSetting.key == nk.SETTINGS_KEY))
            s.commit()
    wipe()
    yield
    wipe()


def _platform_admin(client, org):
    org_id, slug, email = org
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.execute(select(User).where(User.email == email)).scalar_one().is_superuser = True
        s.commit()
    return auth_headers(client, email, slug)


@pytest.mark.parametrize("bad", ["abc", KEY.replace("-", ""), KEY + "x", "zzzzzzzz-1b2c-4d5e-8f90-a1b2c3d4e5f6"])
def test_only_the_uuid_shape_nvd_issues_is_accepted(bad):
    with SessionLocal() as s, pytest.raises(nk.NvdKeyError):
        nk.save(s, bad, actor_label="t")


def test_console_key_wins_over_env_and_clearing_falls_back(monkeypatch):
    assert nk.current() == ""
    monkeypatch.setattr(settings, "nvd_api_key", "from-env")
    assert nk.current() == "from-env"
    with SessionLocal() as s:
        assert nk.save(s, KEY, actor_label="t") == "set"
        s.commit()
        assert KEY not in str(s.get(InstallationSetting, nk.SETTINGS_KEY).value)  # sealed
        assert nk.overview(s)["source"] == "console"
    assert nk.current() == KEY
    with SessionLocal() as s:
        assert nk.save(s, "", actor_label="t") == "cleared"
        s.commit()
        assert nk.overview(s)["source"] == "environment"
        assert nk.save(s, "", actor_label="t") is None  # nothing to clear
    assert nk.current() == "from-env"


def test_the_api_is_platform_admin_only(client, org_a):
    _, slug, email = org_a
    org_admin = auth_headers(client, email, slug)
    assert client.get(BASE).status_code == 401
    assert client.get(BASE, headers=org_admin).status_code == 403
    assert client.put(BASE, headers=org_admin, json={"key": KEY}).status_code == 403


def test_set_and_remove_through_the_api_never_returns_the_key_and_is_audited(client, org_a):
    h = _platform_admin(client, org_a)
    assert client.get(BASE, headers=h).json()["source"] == "none"
    assert client.put(BASE, headers=h, json={"key": "nope"}).status_code == 422
    r = client.put(BASE, headers=h, json={"key": KEY})
    assert r.status_code == 200, r.text
    assert r.json()["source"] == "console" and r.json()["requests_per_30s"] == 50 and KEY not in r.text
    assert client.put(BASE, headers=h, json={"key": ""}).json()["source"] == "none"
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        rows = s.execute(select(AuditLog.changes).where(AuditLog.action == "nvd_api_key.update")).scalars().all()
    assert [c["key"] for c in rows] == ["set", "cleared"] or sorted(c["key"] for c in rows) == ["cleared", "set"]
    assert all(KEY not in str(c) for c in rows)


def test_the_nvd_sync_reads_the_key_through_the_resolver():
    from pathlib import Path
    src = (Path(nk.__file__).parents[1] / "intel" / "feeds.py").read_text()
    assert "api_key=nvd_api_key.current()" in src and "api_key=settings.nvd_api_key" not in src
