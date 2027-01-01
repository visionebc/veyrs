"""0.127.0 - Administration -> FORGE, and the protection FORGE proved.

What must hold: only a FORGE that answers is saved; the key is sealed and never given back; a stored key is
never sent to another address; a FORGE that does not answer is an error, not "nothing proven".
"""
from __future__ import annotations

import json

import httpx
import pytest

from veyrs.db import SessionLocal
from veyrs.models import Organization
from veyrs.services import forge_client

PROOF = {"device": "waf1", "asset": "shop", "policy": "p1", "check": "Bot mitigation", "verdict": "failed",
         "stale": "the firmware changed", "at": "2026-12-29T02:00:00Z", "run_id": "r1", "internal": "x"}
URL = "https://forge.example.com"


@pytest.fixture()
def forge(monkeypatch):
    """FORGE answers here; `state["status"]` breaks it."""
    state, real = {"status": 200, "asked": []}, forge_client._call

    def answer(request):
        state["asked"].append((str(request.url), request.headers["authorization"]))
        return httpx.Response(state["status"], json={"items": [PROOF]})

    monkeypatch.setattr(forge_client, "_call",
                        lambda *a, **k: real(*a, **{**k, "transport": httpx.MockTransport(answer)}))
    return state


def test_connect_read_and_disconnect(client, org_a, admin_a, forge):
    assert client.get("/api/v1/forge-link/protection", headers=admin_a).json()["connected"] is False
    r = client.put("/api/v1/forge-link", headers=admin_a, json={"base_url": URL + "/", "api_key": "forge_k1"})
    assert r.status_code == 200 and r.json()["proofs"] == 1, r.text
    assert "forge_k1" not in r.text + client.get("/api/v1/forge-link", headers=admin_a).text
    with SessionLocal() as session:
        assert "forge_k1" not in json.dumps(session.get(Organization, org_a[0]).settings)

    p = client.get("/api/v1/forge-link/protection", headers=admin_a).json()
    assert p["items"][0]["check"] == "Bot mitigation" and p["items"][0]["stale"] and "internal" not in p["items"][0]
    assert forge["asked"][-1] == (URL + "/api/v1/range/coverage", "Bearer forge_k1")

    forge["status"] = 503
    p = client.get("/api/v1/forge-link/protection", headers=admin_a).json()
    assert p["connected"] and "503" in p["error"], "a FORGE that is down is not an empty list"

    assert client.delete("/api/v1/forge-link", headers=admin_a).json()["connected"] is False


def test_a_stored_key_never_goes_to_another_address(client, admin_a, forge):
    client.put("/api/v1/forge-link", headers=admin_a, json={"base_url": URL, "api_key": "forge_k1"})
    asked = len(forge["asked"])
    r = client.put("/api/v1/forge-link", headers=admin_a, json={"base_url": "https://other.example.com"})
    assert r.status_code == 422 and len(forge["asked"]) == asked
    assert client.put("/api/v1/forge-link", headers=admin_a, json={"base_url": URL}).status_code == 200
    forge["status"] = 401
    r = client.put("/api/v1/forge-link", headers=admin_a, json={"base_url": URL, "api_key": "bad"})
    assert r.status_code == 422 and "rejected the API key" in r.text
    assert client.put("/api/v1/forge-link", headers=admin_a, json={"base_url": "http://x"}).status_code == 422
