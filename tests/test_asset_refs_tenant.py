"""An asset can only point at owners, teams, departments and business services
of its own tenant. A foreign-key check ignores RLS, so tenant A could otherwise
write tenant B's ids onto its assets (POST and PATCH /assets)."""
from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models.assets import BusinessService
from veyrs.models.tenancy import Department, Team, User


def _foreign_ids(org_id) -> dict[str, str]:
    with SessionLocal() as s:
        set_tenant(s, org_id)
        team = Team(organization_id=org_id, name=f"t-{uuid.uuid4().hex[:6]}", slug=f"t-{uuid.uuid4().hex[:6]}")
        dept = Department(organization_id=org_id, name=f"d-{uuid.uuid4().hex[:6]}")
        svc = BusinessService(organization_id=org_id, name=f"s-{uuid.uuid4().hex[:6]}")
        s.add_all([team, dept, svc])
        s.flush()
        user = s.execute(select(User).where(User.organization_id == org_id)).scalars().first()
        out = {"team_id": str(team.id), "department_id": str(dept.id),
               "business_service_id": str(svc.id), "owner_id": str(user.id)}
        s.commit()
        return out


@pytest.mark.parametrize("field", ["team_id", "owner_id", "department_id", "business_service_id"])
def test_another_tenants_id_is_refused(client, admin_a, org_b, field):
    foreign = _foreign_ids(org_b[0])[field]
    r = client.post("/api/v1/assets", headers=admin_a, json={"name": "a1", field: foreign})
    assert r.status_code == 422, r.text
    asset = client.post("/api/v1/assets", headers=admin_a, json={"name": "a2"}).json()
    r = client.patch(f"/api/v1/assets/{asset['id']}", headers=admin_a, json={field: foreign})
    assert r.status_code == 422, r.text
    assert client.get(f"/api/v1/assets/{asset['id']}", headers=admin_a).json()[field] is None


def test_own_ids_are_accepted(client, admin_a, org_a):
    own = _foreign_ids(org_a[0])
    asset = client.post("/api/v1/assets", headers=admin_a, json={"name": "a3"}).json()
    r = client.patch(f"/api/v1/assets/{asset['id']}", headers=admin_a, json=own)
    assert r.status_code == 200, r.text
    assert {k: r.json()[k] for k in own} == own
