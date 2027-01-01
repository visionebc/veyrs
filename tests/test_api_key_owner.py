"""SEC-03 -- an API key acts for its creator, never beyond them.

* a key of a deactivated or deleted creator is refused;
* a key's effective permissions are its scopes intersected with what the
  creator holds NOW (a role taken away narrows the key on the next request);
* "no expiry" only when the organization's API key policy allows it; without
  it a key lives at most 365 days and `expires_in_days: null` gets the maximum.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import delete, select

from tests.conftest import auth_headers
from veyrs.db import SessionLocal, set_tenant
from veyrs.models.tenancy import ApiKey, User, UserRole


def _key(client, headers, scopes=("asset:read",), **extra) -> dict:
    r = client.post("/api/v1/api-keys", headers=headers,
                    json={"name": f"k-{uuid.uuid4().hex[:6]}", "scopes": list(scopes), **extra})
    assert r.status_code == 201, r.text
    return r.json()


def _creator(org_id, email):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        return s.execute(select(User).where(User.email == email)).scalar_one().id


def test_a_key_dies_with_its_creator(client, org_a):
    org_id, slug, email = org_a
    key = _key(client, auth_headers(client, email, slug))
    h = {"X-API-Key": key["api_key"]}
    assert client.get("/api/v1/assets", headers=h).status_code == 200
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.get(User, _creator(org_id, email)).is_active = False
        s.commit()
    assert client.get("/api/v1/assets", headers=h).status_code == 401
    with SessionLocal() as s:
        set_tenant(s, org_id)
        user = s.get(User, _creator(org_id, email))
        user.is_active = True
        user.deleted_at = dt.datetime.now(dt.timezone.utc)
        s.commit()
    assert client.get("/api/v1/assets", headers=h).status_code == 401


def test_a_key_never_holds_more_than_its_creator_now(client, org_a):
    org_id, slug, email = org_a
    key = _key(client, auth_headers(client, email, slug), scopes=("asset:read", "finding:read"))
    h = {"X-API-Key": key["api_key"]}
    assert client.get("/api/v1/assets", headers=h).status_code == 200
    user_id = _creator(org_id, email)
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.execute(delete(UserRole).where(UserRole.user_id == user_id))
        s.commit()
    # No role left: the key holds nothing, whatever its stored scopes say.
    assert client.get("/api/v1/assets", headers=h).status_code == 403
    assert client.get("/api/v1/findings", headers=h).status_code == 403


def test_no_expiry_needs_the_organization_policy(client, org_a):
    org_id, slug, email = org_a
    h = auth_headers(client, email, slug)
    assert client.get("/api/v1/api-key-policy", headers=h).json() == {
        "allow_no_expiry": False, "max_days": 365}
    key = _key(client, h, expires_in_days=None)
    expires = dt.datetime.fromisoformat(key["expires_at"])
    left = expires - dt.datetime.now(dt.timezone.utc)
    assert dt.timedelta(days=364) < left <= dt.timedelta(days=365)
    r = client.post("/api/v1/api-keys", headers=h, json={"name": "long", "expires_in_days": 730})
    assert r.status_code == 422 and "365" in r.text

    assert client.put("/api/v1/api-key-policy", headers=h,
                      json={"allow_no_expiry": True}).status_code == 200
    assert _key(client, h, expires_in_days=None)["expires_at"] is None
    assert _key(client, h, expires_in_days=730)["expires_at"] is not None


def test_an_existing_key_without_expiry_keeps_working(client, org_a):
    """Decision: keys issued without expiry before the policy are not cut off."""
    org_id, slug, email = org_a
    key = _key(client, auth_headers(client, email, slug))
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.execute(select(ApiKey).where(ApiKey.id == uuid.UUID(key["id"]))).scalar_one().expires_at = None
        s.commit()
    assert client.get("/api/v1/assets", headers={"X-API-Key": key["api_key"]}).status_code == 200
