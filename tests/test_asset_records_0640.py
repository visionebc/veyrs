"""0.64.0 -- the staged records of an asset source can be read and promoted.

Until 0.64.0 a sync told the operator to "promote from the records view", and
no such view existed: `/asset-sources/records` and `/asset-sources/promote`
were never called by the console, so a 22,746-record NetBox import sat in
staging with no way to reach the asset register from the UI. These tests pin
the server half of the fix (filters, facets, batch promotion) and the console
half (the Records screen exists and calls them).
"""
from __future__ import annotations

import pathlib
import uuid

from sqlalchemy import func, select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset
from veyrs.models.cmdb import AssetSource, AssetSourceRecord
from veyrs.services import cmdb

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP_JS = (ROOT / "frontend" / "console" / "app.js").read_text()


def _staged(org_id, records):
    with SessionLocal() as session:
        set_tenant(session, org_id)
        source = AssetSource(
            organization_id=org_id, slug=f"nb-{uuid.uuid4().hex[:8]}", name="NetBox",
            driver="file", is_enabled=True,
            field_map={"hostname": "host"},
        )
        session.add(source)
        session.flush()
        cmdb.sync(session, source, records=[
            cmdb.SourceRecord(external_key=k, fields=f, raw=dict(f)) for k, f in records])
        session.commit()
        return source.id, source.slug


def _fleet(n_zrh=6, n_gva=3):
    rows = []
    for i in range(n_zrh):
        rows.append((f"dcim.devices:{i}", {
            "name": f"zrh-sw{i:02d}", "hostname": f"zrh-sw{i:02d}", "location": "Zurich",
            "owner_label": "Acme", "asset_type": "network", "status_label": "active",
            "ip_addresses": [f"192.0.2.{i + 1}"]}))
    for i in range(n_gva):
        rows.append((f"dcim.devices:{100 + i}", {
            "name": f"gva-srv{i:02d}", "hostname": f"gva-srv{i:02d}", "location": "Geneva",
            "owner_label": "Globex", "asset_type": "server", "status_label": "planned",
            "ip_addresses": [f"198.51.100.{i + 1}"]}))
    return rows


def test_facets_give_the_total_and_the_drill_down(client, admin_a, org_a):
    source_id, _ = _staged(org_a[0], _fleet())
    body = client.get(f"/api/v1/asset-sources/records/facets?source_id={source_id}",
                      headers=admin_a).json()
    assert body["total"] == 9 and body["promotable"] == 9 and body["promoted"] == 0
    sites = {v["value"]: v["count"] for v in body["facets"]["location"]["values"]}
    assert sites == {"Zurich": 6, "Geneva": 3}
    narrowed = client.get(
        f"/api/v1/asset-sources/records/facets?source_id={source_id}&location=Geneva",
        headers=admin_a).json()
    assert narrowed["total"] == 3
    assert [v["value"] for v in narrowed["facets"]["owner_label"]["values"]] == ["Globex"]


def test_the_search_reads_site_tenant_and_ip_not_only_the_name(client, admin_a, org_a):
    source_id, _ = _staged(org_a[0], _fleet())
    base = f"/api/v1/asset-sources/records?source_id={source_id}"
    assert len(client.get(base + "&q=globex", headers=admin_a).json()) == 3
    assert len(client.get(base + "&q=zurich", headers=admin_a).json()) == 6
    hit = client.get(base + "&q=198.51.100.2", headers=admin_a).json()
    assert [r["name"] for r in hit] == ["gva-srv01"]
    assert len(client.get(base + "&status_label=planned", headers=admin_a).json()) == 3


def test_promote_batch_walks_a_filter_in_pages_and_creates_assets(client, admin_a, org_a):
    org_id = org_a[0]
    source_id, slug = _staged(org_id, _fleet())
    after, seen, rounds = None, 0, 0
    while True:
        r = client.post(f"/api/v1/asset-sources/{source_id}/promote-batch", headers=admin_a,
                        json={"location": "Zurich", "create_assets": True,
                              "after_id": after, "limit": 4}).json()
        seen += r["promoted"]
        rounds += 1
        if r["done"]:
            break
        assert r["remaining"] > 0
        after = r["next_after"]
    assert (seen, rounds) == (6, 2)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        made = session.execute(select(func.count()).select_from(Asset).where(
            Asset.organization_id == org_id, Asset.source == slug)).scalar_one()
        left = session.execute(select(func.count()).select_from(AssetSourceRecord).where(
            AssetSourceRecord.source_id == source_id,
            AssetSourceRecord.promoted_at.is_(None))).scalar_one()
    assert made == 6 and left == 3          # Geneva untouched: outside the filter
    facets = client.get(f"/api/v1/asset-sources/records/facets?source_id={source_id}",
                        headers=admin_a).json()
    assert facets["promoted"] == 6 and facets["promotable"] == 3


def test_declined_records_are_stepped_over_not_retried_forever(client, admin_a, org_a):
    source_id, _ = _staged(org_a[0], _fleet(n_zrh=5, n_gva=0))
    r = client.post(f"/api/v1/asset-sources/{source_id}/promote-batch", headers=admin_a,
                    json={"create_assets": False, "limit": 3}).json()
    assert (r["promoted"], r["declined"], r["remaining"], r["done"]) == (0, 3, 2, False)
    r2 = client.post(f"/api/v1/asset-sources/{source_id}/promote-batch", headers=admin_a,
                     json={"create_assets": False, "limit": 3,
                           "after_id": r["next_after"]}).json()
    assert (r2["declined"], r2["done"]) == (2, True)


def test_another_tenant_cannot_promote_this_ones_records(client, admin_a, admin_b, org_a):
    source_id, _ = _staged(org_a[0], _fleet(n_zrh=2, n_gva=0))
    r = client.post(f"/api/v1/asset-sources/{source_id}/promote-batch", headers=admin_b,
                    json={"create_assets": True})
    assert r.status_code == 404
    other = client.get(f"/api/v1/asset-sources/records/facets?source_id={source_id}",
                       headers=admin_b).json()
    assert other["total"] == 0


def test_the_console_has_the_records_screen_the_sync_points_to():
    assert "data-records=" in APP_JS and "const openRecords" in APP_JS
    assert "/asset-sources/records/facets?" in APP_JS
    assert "/promote-batch" in APP_JS
    assert "Promote from the records view" not in APP_JS
