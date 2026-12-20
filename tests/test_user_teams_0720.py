"""0.72.0: a user's teams on the user list/detail, and the Users screen writes them."""
from __future__ import annotations

import uuid
from pathlib import Path

from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import User

API = "/api/v1"


def test_the_user_list_and_detail_carry_the_teams(client, admin_a, org_a):
    org_id, _, admin_email = org_a
    team = client.post(f"{API}/teams", headers=admin_a, json={
        "name": "Imported tenant", "slug": f"imp-{uuid.uuid4().hex[:6]}"}).json()
    with SessionLocal() as s:
        set_tenant(s, org_id)
        uid = s.execute(select(User.id).where(User.email == admin_email)).scalar_one()
    client.post(f"{API}/teams/{team['id']}/members/{uid}", headers=admin_a)
    client.patch(f"{API}/teams/{team['id']}/members/{uid}", headers=admin_a,
                 json={"role_in_team": "lead", "emails": ["oncall@example.com"]})
    want = [{"team_id": team["id"], "name": "Imported tenant",
             "role_in_team": "lead", "emails": ["oncall@example.com"]}]
    me = next(u for u in client.get(f"{API}/users", headers=admin_a).json()["items"] if u["email"] == admin_email)
    assert me["teams"] == want
    assert client.get(f"{API}/users/{uid}", headers=admin_a).json()["teams"] == want
    client.delete(f"{API}/teams/{team['id']}/members/{uid}", headers=admin_a)
    assert client.get(f"{API}/users/{uid}", headers=admin_a).json()["teams"] == []


def test_the_users_screen_writes_memberships():
    js = (Path(__file__).resolve().parents[1] / "frontend/console/app.js").read_text()
    assert "async function saveUserTeams(dlg, uid, mine)" in js
    assert "await saveUserTeams(dlg, made.id, [])" in js           # Add user
    assert "await saveUserTeams(dlg, u.id, u.teams || [])" in js  # Edit user
    assert "userTeamsHtml(allTeams, u.teams || [])" in js
