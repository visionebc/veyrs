"""0.79.0 - Administration -> SATOM: switch + addresses + one-time pairing code.

What must hold:
* turning it on with scanning OFF still works (inventory is not scanning) and
  returns the code once; a later save does not mint another;
* the code reports inventory for the listed addresses only;
* turning it off makes the code answer 403; back on, the same code works;
* the last report is actually persisted (the old `last_seen_at` assignment
  wrote to an attribute that is not a column).
"""
from __future__ import annotations

from veyrs.db import SessionLocal
from veyrs.services import scanning

ITEMS = [{"product": "openssl", "version": "3.0.15", "raw_version": "3.0.15-1~deb12u1"}]


def _report(client, code, target):
    return client.post("/api/v1/agents/self/inventory", headers={"X-Agent-Token": code},
                       json={"target": target, "items": ITEMS, "operating_system": "Debian",
                             "os_version": "12"})


def test_pairing_code_reports_only_the_listed_addresses(client, org_a, admin_a):
    org_id = org_a[0]
    with SessionLocal() as session:
        scanning.set_enabled(session, org_id, False, reason="ingest only")
        session.commit()

    r = client.put("/api/v1/satom-link", headers=admin_a,
                   json={"enabled": True, "addresses": ["198.19.9.248", "198.19.9.249"]})
    assert r.status_code == 200, r.text
    code = r.json()["pairing_code"]
    assert code and r.json()["enabled"] is True

    again = client.put("/api/v1/satom-link", headers=admin_a,
                       json={"enabled": True, "addresses": ["198.19.9.248", "198.19.9.249"]})
    assert again.json()["pairing_code"] is None, "a plain save must not replace SATOM's code"

    ok = _report(client, code, "198.19.9.248")
    assert ok.status_code == 200, ok.text
    assert _report(client, code, "198.19.9.77").status_code == 422, "an unlisted address was accepted"

    last = client.get("/api/v1/satom-link", headers=admin_a).json()["last_report"]
    assert last and last["target"] == "198.19.9.248" and last["items"] == 1


def test_off_refuses_the_code_and_on_restores_it(client, org_a, admin_a):
    code = client.put("/api/v1/satom-link", headers=admin_a,
                      json={"enabled": True, "addresses": ["198.19.10.10"]}).json()["pairing_code"]
    client.put("/api/v1/satom-link", headers=admin_a, json={"enabled": False, "addresses": ["198.19.10.10"]})
    assert _report(client, code, "198.19.10.10").status_code == 403

    back = client.put("/api/v1/satom-link", headers=admin_a,
                      json={"enabled": True, "addresses": ["198.19.10.10"]})
    assert back.json()["pairing_code"] is None
    assert _report(client, code, "198.19.10.10").status_code == 200


def test_new_code_retires_the_old_one(client, org_a, admin_a):
    old = client.put("/api/v1/satom-link", headers=admin_a,
                     json={"enabled": True, "addresses": ["198.19.11.10"]}).json()["pairing_code"]
    new = client.post("/api/v1/satom-link/code", headers=admin_a).json()["pairing_code"]
    assert new and new != old
    assert _report(client, old, "198.19.11.10").status_code == 401
    assert _report(client, new, "198.19.11.10").status_code == 200


def test_addresses_must_be_ip_literals(client, org_a, admin_a):
    r = client.put("/api/v1/satom-link", headers=admin_a,
                   json={"enabled": True, "addresses": ["*.example.com"]})
    assert r.status_code == 422
    r = client.put("/api/v1/satom-link", headers=admin_a, json={"enabled": True, "addresses": []})
    assert r.status_code == 422
