"""0.61.0 -- any NetBox list may stand for a team, found by searching NetBox.

The importer offered four fixed lists (tenants, sites, contact groups, device
roles). An estate whose teams live in another list -- contacts, contact roles,
regions, a plugin -- could not import them. Pinned here:

* the search reads NetBox's OWN API root (apps, then plugins one level deeper),
  so it offers only lists this NetBox has, and never `users.tokens` or `core`;
* any list key is readable, a row without `name` falls back to `display`, and a
  contact's `email` and `title` reach the team;
* a key that cannot be a list, or a list this NetBox lacks, is a 422 naming the
  list -- never a 502 that reads as "NetBox is down";
* a source signed in with username + password works here too (the reader only
  took a token before 0.61.0).
"""
from __future__ import annotations

import json
import types

import httpx
import pytest

from veyrs.services import cmdb, team_import

BASE = "https://netbox.example"


def _api(path):
    return f"{BASE}{path}"


ROOT = {"dcim": _api("/api/dcim/"), "tenancy": _api("/api/tenancy/"),
        "users": _api("/api/users/"), "core": _api("/api/core/"),
        "plugins": _api("/api/plugins/"), "status": _api("/api/status/")}
INDEX = {
    "/api/dcim/": {"sites": _api("/api/dcim/sites/"), "regions": _api("/api/dcim/regions/"),
                   "device-roles": _api("/api/dcim/device-roles/")},
    "/api/tenancy/": {"tenants": _api("/api/tenancy/tenants/"),
                      "contacts": _api("/api/tenancy/contacts/"),
                      "contact-groups": _api("/api/tenancy/contact-groups/"),
                      "contact-roles": _api("/api/tenancy/contact-roles/")},
    "/api/users/": {"users": _api("/api/users/users/"), "tokens": _api("/api/users/tokens/"),
                    "config": _api("/api/users/config/")},
    "/api/core/": {"jobs": _api("/api/core/jobs/")},
    "/api/plugins/": {"oncall": _api("/api/plugins/oncall/")},
    "/api/plugins/oncall/": {"rotas": _api("/api/plugins/oncall/rotas/")},
}
CONTACTS = [
    {"id": 1, "name": "SOC Analysts", "email": "soc@example.com", "title": "24x7 desk",
     "display": "SOC Analysts"},
    {"id": 2, "name": "Network Team", "email": "", "description": "WAN and LAN"},
]


class FakeNetBox:
    def __init__(self, provision=False):
        self.calls = []
        self.provision = provision

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append((request.method, path, request.headers.get("authorization")))
        if path == cmdb.NETBOX_PROVISION_PATH:
            return httpx.Response(201, json={"id": 5, "version": 2, "key": "k" * 12,
                                             "token": "s" * 40})
        if request.method == "DELETE":
            return httpx.Response(204)
        if path == "/api/":
            return httpx.Response(200, json=ROOT)
        if path in INDEX:
            return httpx.Response(200, json=INDEX[path])
        if path == "/api/tenancy/contacts/":
            offset = int(request.url.params.get("offset", 0))
            page = CONTACTS[offset:offset + 1]
            more = _api("/api/tenancy/contacts/?offset=1") if offset == 0 else None
            return httpx.Response(200, json={"count": 2, "next": more, "results": page})
        if path == "/api/plugins/oncall/rotas/":
            return httpx.Response(200, json={"count": 1, "next": None,
                                             "results": [{"id": 3, "display": "Weekend rota"}]})
        return httpx.Response(404, json={"detail": "Not found."})


@pytest.fixture
def netbox(monkeypatch):
    def install(fake, credentials=None):
        monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
            base_url=BASE, transport=httpx.MockTransport(fake)))
        monkeypatch.setattr(cmdb, "spec_for", lambda source: None)
        monkeypatch.setattr(team_import, "credentials_of",
                            lambda source: credentials or {"token": "t" * 40})
        return fake
    return install


SOURCE = types.SimpleNamespace(driver="netbox", slug="nb")


def test_the_search_finds_every_contact_list_netbox_publishes(netbox):
    netbox(FakeNetBox())
    found = team_import.netbox_lists(SOURCE, "contact")
    keys = [l["key"] for l in found["lists"]]
    assert keys == ["tenancy.contact-groups", "tenancy.contact-roles", "tenancy.contacts"]
    by_key = {l["key"]: l for l in found["lists"]}
    assert by_key["tenancy.contacts"]["path"] == "/api/tenancy/contacts/"
    assert by_key["tenancy.contacts"]["label"] == "Tenancy \u00b7 Contacts"
    assert by_key["tenancy.contact-groups"]["common"] is True
    assert by_key["tenancy.contacts"]["common"] is False


def test_the_search_reaches_plugins_and_hides_tokens_and_machinery(netbox):
    netbox(FakeNetBox())
    keys = {l["key"] for l in team_import.netbox_lists(SOURCE, "")["lists"]}
    assert "plugins.oncall.rotas" in keys
    assert "users.users" in keys and "dcim.regions" in keys
    assert not {"users.tokens", "users.config", "core.jobs"} & keys
    assert not any(k.startswith("status") for k in keys)


def test_every_word_of_the_query_must_match(netbox):
    netbox(FakeNetBox())
    keys = [l["key"] for l in team_import.netbox_lists(SOURCE, "contact roles")["lists"]]
    assert keys == ["tenancy.contact-roles"]


def test_contacts_become_teams_with_their_address_across_pages(netbox):
    netbox(FakeNetBox())
    teams = team_import.from_netbox(SOURCE, "tenancy.contacts")
    assert [(c.slug, c.name, c.email, c.description) for c in teams] == [
        ("soc-analysts", "SOC Analysts", "soc@example.com", "24x7 desk"),
        ("network-team", "Network Team", None, "WAN and LAN"),
    ]
    assert teams[0].external_ref == "netbox:tenancy.contacts:1"


def test_a_list_without_a_name_field_uses_display(netbox):
    netbox(FakeNetBox())
    teams = team_import.from_netbox(SOURCE, "plugins.oncall.rotas")
    assert [(c.slug, c.name) for c in teams] == [("weekend-rota", "Weekend rota")]


@pytest.mark.parametrize("key", ["users.tokens", "core.jobs", "../etc", "tenancy",
                                 "a.b.c.d", "tenancy/contacts", ""])
def test_a_key_that_cannot_be_a_team_list_is_refused_before_any_request(netbox, key):
    fake = netbox(FakeNetBox())
    with pytest.raises(team_import.TeamImportInvalid):
        team_import.from_netbox(SOURCE, key)
    assert fake.calls == []


def test_a_list_this_netbox_lacks_is_named_not_reported_as_an_outage(netbox):
    netbox(FakeNetBox())
    with pytest.raises(team_import.TeamImportInvalid) as exc:
        team_import.from_netbox(SOURCE, "ipam.vlan-groups")
    assert "/api/ipam/vlan-groups/" in str(exc.value)


def test_a_username_and_password_source_can_import_teams(netbox):
    fake = netbox(FakeNetBox(), credentials={"username": "svc", "password": "pw"})
    teams = team_import.from_netbox(SOURCE, "tenancy.contacts")
    assert len(teams) == 2
    assert fake.calls[0][:2] == ("POST", cmdb.NETBOX_PROVISION_PATH)
    reads = [c for c in fake.calls if c[0] == "GET"]
    assert reads and all(c[2] == f"Bearer nbt_{'k' * 12}.{'s' * 40}" for c in reads)
    assert fake.calls[-1][0] == "DELETE", "the issued token is cleaned up"


def test_a_source_without_any_credential_says_so(netbox, monkeypatch):
    netbox(FakeNetBox())
    monkeypatch.setattr(team_import, "credentials_of", lambda source: {})
    with pytest.raises(team_import.TeamImportError, match="username and password"):
        team_import.from_netbox(SOURCE, "tenancy.contacts")


def test_an_unreachable_netbox_is_a_team_import_error_not_a_crash(netbox):
    def down(request):
        raise httpx.ConnectError("[Errno 113] No route to host")
    netbox(down)
    with pytest.raises(team_import.TeamImportError, match="could not reach"):
        team_import.netbox_lists(SOURCE, "contact")
    with pytest.raises(team_import.TeamImportError, match="could not reach"):
        team_import.from_netbox(SOURCE, "tenancy.contacts")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
def _create(client, headers):
    import uuid
    response = client.post("/api/v1/asset-sources", headers=headers, json={
        "slug": f"s-{uuid.uuid4().hex[:8]}", "name": "NetBox", "driver": "netbox",
        "base_url": BASE, "collections": ["dcim.devices"],
        "credentials": {"token": "n" * 40}})
    assert response.status_code in (200, 201), response.text
    return response.json()["id"]


@pytest.fixture
def routed(monkeypatch):
    monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
        base_url=BASE, transport=httpx.MockTransport(FakeNetBox())))


def test_the_search_route_answers_for_the_tenants_own_source(client, admin_a, admin_b, routed):
    source_id = _create(client, admin_a)
    response = client.get("/api/v1/teams/import/netbox-lists", headers=admin_a,
                          params={"source_id": source_id, "q": "contact"})
    assert response.status_code == 200, response.text
    assert response.json()["total"] == 3
    other = client.get("/api/v1/teams/import/netbox-lists", headers=admin_b,
                       params={"source_id": source_id, "q": "contact"})
    assert other.status_code == 404


def test_previewing_a_found_list_works_and_a_bad_key_is_a_422(client, admin_a, routed):
    source_id = _create(client, admin_a)
    ok = client.post("/api/v1/teams/import/preview", headers=admin_a,
                     json={"provider": "netbox", "source_id": source_id,
                           "collection": "tenancy.contacts"})
    assert ok.status_code == 200, ok.text
    assert {r["slug"] for r in ok.json()["rows"] if r["action"] == "create"} == {
        "soc-analysts", "network-team"}
    for key in ("users.tokens", "ipam.vlan-groups"):
        bad = client.post("/api/v1/teams/import/preview", headers=admin_a,
                          json={"provider": "netbox", "source_id": source_id,
                                "collection": key})
        assert bad.status_code == 422, (key, bad.text)


def test_an_unreachable_netbox_answers_502_naming_the_host(client, admin_a, monkeypatch):
    def down(request):
        raise httpx.ConnectError("[Errno 113] No route to host")
    monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
        base_url=BASE, transport=httpx.MockTransport(down)))
    source_id = _create(client, admin_a)
    found = client.get("/api/v1/teams/import/netbox-lists", headers=admin_a,
                       params={"source_id": source_id, "q": "contact"})
    preview = client.post("/api/v1/teams/import/preview", headers=admin_a,
                          json={"provider": "netbox", "source_id": source_id,
                                "collection": "tenancy.tenants"})
    for response in (found, preview):
        assert response.status_code == 502, response.text
        assert "could not reach netbox.example" in response.text
