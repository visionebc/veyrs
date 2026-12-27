"""0.114.0 (owner request) -- the board and the list of tickets filter by one device,
together with the team, and the device box offers only that team's devices."""
from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_asset_aliases_01130 import _items
from tests.test_ticket_cve_sync_01120 import _estate
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, Team
from veyrs.services import autoticket

API = "/api/v1"
SRC = (Path(__file__).resolve().parents[1] / "frontend/console/app.js").read_text()


@pytest.fixture()
def estate(org_a):
    """Two devices with the same CVE, one per team."""
    _estate(org_a[0], 2)
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        teams = [Team(organization_id=org_a[0], name=n, slug=n.lower()) for n in ("North", "South")]
        s.add_all(teams)
        s.flush()
        assets = s.query(Asset).filter(Asset.organization_id == org_a[0]).order_by(Asset.id).all()
        for asset, team in zip(assets, teams, strict=True):
            asset.team_id = team.id
        s.commit()      # the findings follow their device's team here, and may be ticketed already
        set_tenant(s, org_a[0])
        autoticket.sweep(s, org_a[0])
        s.commit()
        return [(str(a.id), str(a.team_id)) for a in assets]


def test_one_device_with_and_without_its_team(client, admin_a, admin_b, estate):
    (north, north_team), (south, south_team) = estate
    # `top_level` is what the board sends: the device's own ticket must still show.
    for extra in ({}, {"top_level": True}):
        rows = _items(client, admin_a, "/tickets", asset_id=north, **extra)
        assert [t["asset_id"] for t in rows] == [north]
        assert len(_items(client, admin_a, "/tickets", asset_id=north, assigned_team_id=north_team, **extra)) == 1
        assert _items(client, admin_a, "/tickets", asset_id=north, assigned_team_id=south_team, **extra) == []
    assert _items(client, admin_b, "/tickets", asset_id=north) == []
    # What the box asks for once a team is picked.
    assert [a["id"] for a in _items(client, admin_a, "/assets", team_id=south_team, size=20)] == [south]


def test_a_ticket_view_with_a_device_can_be_saved(client, admin_a, estate):
    r = client.post(f"{API}/saved-views", headers=admin_a, json={
        "name": "One device", "entity": "tickets", "filters": {"asset_id": estate[0][0], "top_level": "true"}})
    assert r.status_code == 201, r.text


def test_the_console_drops_a_device_of_another_team_before_it_searches():
    for start in ("  const form = $('#kb-filters');", "    const f = $('#filters', view);"):
        body = SRC[SRC.index(start):][:2500]
        # Listeners run in registration order: the box must be wired first.
        assert body.index("wireDeviceBox(") < body.index("onchange = () =>")
    box = SRC[SRC.index("function wireDeviceBox"):][:4500]
    assert "team_id: team ? team.value : ''" in box
    assert "if (team.value && val.dataset.team !== team.value) val.value = '';" in box
