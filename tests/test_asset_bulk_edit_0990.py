"""0.99.0 (owner request) -- edit the business context of many assets at once.

One request sets exposure, classification, tags, controls... on every selected
asset; the open findings are re-scored, and the audit log keeps one entry per
asset with the old and the new value.
"""
from __future__ import annotations

from sqlalchemy import select

from tests.test_phase26_team_ownership import estate  # noqa: F401 - fixture
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import AuditLog, Finding

URL = "/api/v1/assets/bulk-assign"


def _asset(client, headers, name, **extra):
    r = client.post("/api/v1/assets", headers=headers, json={"name": name, **extra})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _edit(client, headers, ids, **body):
    return client.post(URL, headers=headers, json={"asset_ids": ids, **body})


def _updates(org_id, asset_id):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        return [row.changes for row in s.execute(select(AuditLog).where(
            AuditLog.action == "asset.update", AuditLog.object_id == asset_id)).scalars()]


def test_each_changed_asset_is_audited_with_old_and_new(client, admin_a, org_a):
    one = _asset(client, admin_a, "bulk-1", exposure="internet", tags=["keep", "Old"])
    two = _asset(client, admin_a, "bulk-2", exposure="internal")
    r = _edit(client, admin_a, [one, two, one], exposure="internal", add_tags=["pci", " "], remove_tags=["old"])
    assert r.status_code == 200, r.text
    assert (r.json()["changed_count"], r.json()["unchanged_count"]) == (2, 0)
    assert _updates(org_a[0], one) == [{"exposure": {"from": "internet", "to": "internal"},
                                        "tags": {"from": ["keep", "Old"], "to": ["keep", "pci"]}}]
    assert _updates(org_a[0], two) == [{"tags": {"from": [], "to": ["pci"]}}]  # exposure did not move
    again = _edit(client, admin_a, [one, two], exposure="internal", add_tags=["PCI"]).json()
    assert (again["changed_count"], again["unchanged_count"]) == (0, 2)
    assert len(_updates(org_a[0], one)) == 1


def test_controls_are_added_and_removed_never_replaced(client, admin_a):
    a = _asset(client, admin_a, "bulk-ctl", compensating_controls=["Network-Segmentation", "edr"])
    assert _edit(client, admin_a, [a], add_controls=["waf", "network_segmentation"],
                 remove_controls=["edr"]).status_code == 200
    got = client.get(f"/api/v1/assets/{a}", headers=admin_a).json()["compensating_controls"]
    assert got == ["Network-Segmentation", "waf"]


def test_an_edit_keeps_the_tags_it_does_not_name(client, admin_a):
    a = _asset(client, admin_a, "bulk-tags", tags=["a-b", "a b"])
    assert _edit(client, admin_a, [a], add_tags=["c"]).status_code == 200
    assert client.get(f"/api/v1/assets/{a}", headers=admin_a).json()["tags"] == ["a-b", "a b", "c"]


def test_a_risk_input_rescores_the_open_findings(client, admin_a, estate):  # noqa: F811
    def score():
        with SessionLocal() as s:
            set_tenant(s, estate["org_id"])
            return s.get(Finding, estate["net"]["finding"]).risk_score

    asset = str(estate["net"]["asset"])
    scores = []
    for body in ({"exposure": "internet", "criticality": "critical"}, {"exposure": "isolated", "criticality": "low"}):
        assert _edit(client, admin_a, [asset], **body).status_code == 200
        scores.append(score())
    assert scores[0] > scores[1]


def test_bad_values_are_refused_before_anything_is_written(client, admin_a, admin_b):
    a = _asset(client, admin_a, "bulk-bad")
    foreign = client.post("/api/v1/assets/services", headers=admin_b, json={"name": "Theirs"}).json()["id"]
    for body in ({"exposure": "cloud"}, {"clear": ["criticality"]}, {"business_service_id": foreign},
                 {"exposure": None}, {"add_tags": [" "]}):
        assert _edit(client, admin_a, [a], **{"location": "x", **body} if "business_service_id" in body else body).status_code == 422, body
    assert client.get(f"/api/v1/assets/{a}", headers=admin_a).json()["location"] is None
    assert _edit(client, admin_b, [a], exposure="internet").json()["rejected"] == [a]  # another tenant
