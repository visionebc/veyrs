"""0.92: asset groups get a writer, engagements an update and a delete, scan
tests a dedupe override, and imports `dedupe_config`, `allow_empty` and a
warning on an identical re-upload."""
from __future__ import annotations

import io
import uuid

import pytest

from conftest import ADMIN_PASSWORD, auth_headers
from test_phase15_api import NESSUS, _seed

ENG = "/api/v1/engagements"
GROUPS = "/api/v1/assets/groups"
IMPORTS = "/api/v1/integrations/imports"


def _user(client, admin, slug, roles):
    email = f"u-{uuid.uuid4().hex[:8]}@example.net"
    assert client.post("/api/v1/users", headers=admin, json={
        "email": email, "full_name": "Some Person", "password": ADMIN_PASSWORD,
        "role_slugs": roles}).status_code == 201
    return auth_headers(client, email, slug)


# --- asset groups ----------------------------------------------------------------------
def test_asset_group_crud_and_an_engagement_that_names_one(client, admin_a, admin_b):
    name = f"PCI internet {uuid.uuid4().hex[:6]}"
    g = client.post(GROUPS, headers=admin_a, json={
        "name": name, "criteria": {"exposure": ["internet"], "tags": ["pci"]}})
    assert g.status_code == 201, g.text
    group = g.json()
    assert client.post(GROUPS, headers=admin_a, json={"name": name}).status_code == 409
    assert any(x["id"] == group["id"] for x in client.get(GROUPS, headers=admin_a).json())
    assert all(x["id"] != group["id"] for x in client.get(GROUPS, headers=admin_b).json())

    eng = client.post(ENG, headers=admin_a, json={"name": "PCI sweep", "asset_group_id": group["id"]})
    assert eng.status_code == 201, eng.text
    assert eng.json()["asset_group_id"] == group["id"]
    # another tenant's group, or none at all, was a foreign-key 500
    assert client.post(ENG, headers=admin_b, json={
        "name": "x", "asset_group_id": group["id"]}).status_code == 422
    assert client.post(ENG, headers=admin_a, json={
        "name": "x", "asset_group_id": str(uuid.uuid4())}).status_code == 422

    r = client.put(f"{GROUPS}/{group['id']}", headers=admin_a,
                   json={"name": name, "criteria": {"criticality": ["critical"]}})
    assert r.status_code == 200 and r.json()["criteria"] == {"criticality": ["critical"]}
    assert client.delete(f"{GROUPS}/{group['id']}", headers=admin_a).status_code == 204
    assert client.get(f"{ENG}/{eng.json()['id']}", headers=admin_a).json()["asset_group_id"] is None


@pytest.mark.parametrize("criteria", [{"colour": ["red"]}, {"exposure": ["everywhere"]},
                                      {"tags": "pci"}])
def test_asset_group_criteria_are_validated(client, admin_a, criteria):
    r = client.post(GROUPS, headers=admin_a, json={"name": f"g-{uuid.uuid4().hex[:6]}",
                                                   "criteria": criteria})
    assert r.status_code == 422, r.text


def test_asset_group_writes_need_asset_admin(client, admin_a, org_a):
    engineer = _user(client, admin_a, org_a[1], ["security-engineer"])   # asset read/write
    assert client.get(GROUPS, headers=engineer).status_code == 200
    assert client.post(GROUPS, headers=engineer, json={"name": "nope"}).status_code == 403


# --- engagement update / delete ------------------------------------------------------------
def test_engagement_update_and_delete(client, admin_a, org_a):
    eng = client.post(ENG, headers=admin_a, json={"name": "Q4 pentest"}).json()
    r = client.patch(f"{ENG}/{eng['id']}", headers=admin_a,
                     json={"name": "Q4 external pentest", "status": "completed",
                           "target_end": "2027-01-31", "description": None})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["name"] == "Q4 external pentest" and body["status"] == "completed"
    assert body["completed_at"] and body["target_end"] == "2027-01-31"
    for bad in ({"status": "done"}, {"name": None}, {"asset_group_id": str(uuid.uuid4())}):
        assert client.patch(f"{ENG}/{eng['id']}", headers=admin_a, json=bad).status_code == 422

    manager = _user(client, admin_a, org_a[1], ["security-manager"])     # importer read/write
    assert client.patch(f"{ENG}/{eng['id']}", headers=manager, json={"tags": ["q4"]}).status_code == 200
    assert client.delete(f"{ENG}/{eng['id']}", headers=manager).status_code == 403
    assert client.delete(f"{ENG}/{eng['id']}", headers=admin_a).status_code == 204
    assert client.get(f"{ENG}/{eng['id']}", headers=admin_a).status_code == 404


def test_the_default_engagement_cannot_be_deleted(client, admin_a, org_a):
    org_id = org_a[0]
    _seed(org_id)
    run = client.post(IMPORTS, headers=admin_a, data={"source": "nessus"},
                      files={"file": ("scan.nessus", io.BytesIO(NESSUS), "application/xml")}).json()
    assert client.delete(f"{ENG}/{run['engagement_id']}", headers=admin_a).status_code == 409


# --- scan test dedupe override, import options, duplicate warning ------------------------
def test_scan_test_dedupe_override_is_validated(client, admin_a, org_a):
    _seed(org_a[0])
    run = client.post(IMPORTS, headers=admin_a, data={"source": "nessus"},
                      files={"file": ("scan.nessus", io.BytesIO(NESSUS), "application/xml")}).json()
    test_id = run["test_id"]
    r = client.patch(f"{ENG}/tests/{test_id}", headers=admin_a, json={
        "dedupe_config": {"algorithm": "hash_code", "fields": ["title", "asset"]}})
    assert r.status_code == 200, r.text
    detail = client.get(f"{ENG}/tests/{test_id}", headers=admin_a).json()
    assert detail["effective_dedupe"]["algorithm"] == "hash_code"
    for bad in ({"algorithm": "magic"}, {"algorithm": "hash_code", "fields": []},
                {"algorithm": "hash_code", "fields": ["shoe_size"]}):
        assert client.patch(f"{ENG}/tests/{test_id}", headers=admin_a,
                            json={"dedupe_config": bad}).status_code == 422
    r = client.patch(f"{ENG}/tests/{test_id}", headers=admin_a, json={"dedupe_config": None})
    assert r.status_code == 200 and r.json()["dedupe_config"] == {}


def test_import_options_and_the_duplicate_upload_warning(client, admin_a, org_a):
    _seed(org_a[0])
    upload = lambda data, content=NESSUS: client.post(  # noqa: E731
        IMPORTS, headers=admin_a, data={"source": "nessus", **data},
        files={"file": ("scan.nessus", io.BytesIO(content), "application/xml")})

    assert upload({"dedupe_config": '{"algorithm": "magic"}'}).status_code == 422
    assert upload({"dedupe_config": "not json"}).status_code == 422
    first = upload({"dedupe_config": '{"algorithm": "hash_code", "fields": ["title", "asset"]}'})
    assert first.status_code == 201, first.text
    assert first.json()["dedupe_algorithm"] == "hash_code" and first.json()["warnings"] == []

    again = upload({})
    assert again.status_code == 201, again.text
    assert again.json()["duplicate_of"] == first.json()["id"]
    assert again.json()["warnings"] and "already imported" in again.json()["warnings"][0]

    assert upload({}, content=b"").status_code == 422
    empty = upload({"allow_empty": "true"}, content=b"")
    assert empty.status_code == 201, empty.text
    assert empty.json()["status"] == "complete" and empty.json()["records_seen"] == 0
