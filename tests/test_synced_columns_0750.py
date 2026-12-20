"""0.75.0: synced fields as Assets columns and filters; assets matched to teams
by a synced field, with a rule re-applied after every sync (owner request).
"""
from __future__ import annotations

import pathlib
import uuid

from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset
from veyrs.models import Team
from veyrs.models.cmdb import AssetSource, AssetSourceRecord, MatchStatus
from veyrs.services import synced_fields

APP_JS = pathlib.Path(__file__).resolve().parents[1] / "frontend" / "console" / "app.js"


def _session(org_id):
    session = SessionLocal()
    set_tenant(session, org_id)
    return session


def _estate(org_id):
    """Two NetBox devices carrying a tenant in `extra`, one team named like it."""
    tag = uuid.uuid4().hex[:6]
    session = _session(org_id)
    try:
        source = AssetSource(organization_id=org_id, slug=f"nb-{tag}", name="NetBox",
                             driver="netbox", base_url="http://netbox.test")
        team = Team(organization_id=org_id, slug=f"ops-{tag}", name=f"Ops {tag}",
                    escalation_chain={})
        a1 = Asset(organization_id=org_id, name=f"web-{tag}", hostname=f"web-{tag}")
        a2 = Asset(organization_id=org_id, name=f"db-{tag}", hostname=f"db-{tag}")
        session.add_all([source, team, a1, a2])
        session.flush()
        for asset, tenant, rack in ((a1, f"ops {tag}".upper(), "R1"), (a2, f"Other {tag}", "R2")):
            session.add(AssetSourceRecord(
                organization_id=org_id, source_id=source.id,
                external_key=f"dcim.device:{uuid.uuid4().hex[:8]}", asset_id=asset.id,
                match_status=MatchStatus.MATCHED.value, name=asset.name,
                serial=f"SN-{asset.name}", extra={"tenant": tenant, "rack": rack},
                raw={"id": 1, "tenant": {"name": tenant}}))
        session.commit()
        return source.id, team.id, a1.id, a2.id, tag
    finally:
        session.close()


def test_a_synced_field_is_a_column_and_a_filter(client, admin_a, org_a):
    source_id, _, a1, a2, tag = _estate(org_a[0])
    keys = {f["key"] for f in client.get("/api/v1/assets/synced-fields", headers=admin_a).json()}
    assert {"extra.tenant", "extra.rack", "serial"} <= keys
    r = client.get("/api/v1/assets", headers=admin_a,
                   params={"q": tag, "fields": "extra.rack,serial", "sf.extra.rack": "r2"})
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert [i["id"] for i in items] == [str(a2)]
    assert items[0]["synced"] == {"extra.rack": "R2", "serial": f"SN-db-{tag}"}
    assert client.get("/api/v1/assets", headers=admin_a,
                      params={"sf.extra.unmapped": "x"}).status_code == 422


def test_the_detail_shows_everything_a_source_synced(client, admin_a, org_a):
    _, _, a1, _, tag = _estate(org_a[0])
    recs = client.get(f"/api/v1/assets/{a1}/synced", headers=admin_a).json()
    assert len(recs) == 1
    assert recs[0]["fields"]["extra.rack"] == "R1"
    assert recs[0]["raw"]["tenant"]["name"] == f"ops {tag}".upper()


def test_match_pairs_by_name_takes_a_chosen_team_and_keeps_its_rule(client, admin_a, org_a):
    org_id = org_a[0]
    source_id, team_id, a1, a2, tag = _estate(org_id)
    body = {"source_id": str(source_id), "field": "extra.tenant"}
    plan = client.post("/api/v1/teams/import/match-assets", headers=admin_a, json=body).json()
    assert plan["dry_run"] and plan["assigned"] == 1 and plan["unmatched_assets"] == 1
    # The second value has no team of its name: the operator picks one.
    applied = client.post("/api/v1/teams/import/match-assets", headers=admin_a, json={
        **body, "dry_run": False, "keep": True,
        "value_map": {f"Other {tag}": str(team_id)}}).json()
    assert applied["assigned"] == 2 and applied["rule_saved"]
    session = _session(org_id)
    try:
        owners = dict(session.execute(select(Asset.id, Asset.team_id).where(
            Asset.id.in_([a1, a2]))).all())
        assert owners == {a1: team_id, a2: team_id}, "the route answered and rolled back"
        source = session.get(AssetSource, source_id)
        assert source.team_match["field"] == "extra.tenant"
        # A sync re-applies the rule: an asset un-assigned meanwhile gets it back.
        session.get(Asset, a2).team_id = None
        session.flush()
        assert synced_fields.reapply(session, source)["assigned"] == 1
        assert session.get(Asset, a2).team_id == team_id
        session.rollback()
    finally:
        session.close()


def test_a_hand_assignment_survives_unless_overwrite(org_a):
    org_id = org_a[0]
    source_id, team_id, a1, _, tag = _estate(org_id)
    session = _session(org_id)
    try:
        other = Team(organization_id=org_id, slug=f"hand-{tag}", name=f"Hand {tag}",
                     escalation_chain={})
        session.add(other)
        session.flush()
        session.get(Asset, a1).team_id = other.id
        source = session.get(AssetSource, source_id)
        kept = synced_fields.match_teams(session, org_id, source, field="extra.tenant",
                                         dry_run=False)
        assert kept["kept"] == 1 and session.get(Asset, a1).team_id == other.id
        forced = synced_fields.match_teams(session, org_id, source, field="extra.tenant",
                                           dry_run=False, overwrite=True)
        assert forced["assigned"] == 1 and session.get(Asset, a1).team_id == team_id
        session.rollback()
    finally:
        session.close()


def test_the_console_wires_header_filters_columns_and_the_matcher():
    js = APP_JS.read_text(encoding="utf-8")
    assert "form=\"filters\"" in js and "[...f.elements]" in js  # header filters join the form
    assert "keepHead" in js
    assert "'/assets/synced-fields'" in js and "q.fields = k.join(',')" in js
    assert "/teams/import/match-assets" in js and "id === 'team-match'" in js
    assert "`/assets/${id}/synced`" in js
