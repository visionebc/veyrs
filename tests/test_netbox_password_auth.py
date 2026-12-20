"""NetBox asset source: a username and password instead of an API token.

NetBox has no per-request password auth, so the pair is exchanged at
`/api/users/tokens/provision/` for a read-only token that expires on its own.
These tests pin the exchange against NetBox 4.6 (v2 tokens), older releases
(v1, plaintext in `key`) and an installation without API_TOKEN_PEPPERS.
"""
from __future__ import annotations

import datetime as dt
import json

import httpx
import pytest

from veyrs.services import cmdb

BASE = "https://netbox.example"
DEVICE = {"id": 42, "name": "fw01", "serial": "FGT-9001", "role": {"slug": "firewall"}}


def _spec(**credentials):
    return cmdb.SourceSpec(driver="netbox", base_url=BASE, credentials=credentials,
                           collections=["dcim.devices"], field_map={}, value_maps={},
                           template={"dcim.devices": {"filter": "", "fields": {"hostname": "name"}}})


class FakeNetBox:
    def __init__(self, provision=None, delete_status=204, read_status=200):
        self.calls = []
        self.provision = provision or (lambda body: (201, {
            "id": 9, "version": 2, "key": "abcdefghijkl", "token": "s" * 40}))
        self.delete_status = delete_status
        self.read_status = read_status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, request.url.path,
                           request.headers.get("authorization"), body))
        if request.url.path == cmdb.NETBOX_PROVISION_PATH:
            status, payload = self.provision(body)
            return httpx.Response(status, json=payload)
        if request.method == "DELETE":
            return httpx.Response(self.delete_status)
        if self.read_status != 200:
            return httpx.Response(self.read_status, json={"detail": "nope"})
        return httpx.Response(200, json={"count": 1, "next": None, "results": [DEVICE]})

    def paths(self):
        return [(m, p) for m, p, _, _ in self.calls]


@pytest.fixture
def netbox(monkeypatch):
    holder = {}

    def install(fake):
        holder["fake"] = fake
        monkeypatch.setattr(cmdb, "_client", lambda spec: httpx.Client(
            base_url=BASE, transport=httpx.MockTransport(fake)))
        return fake
    return install


def test_the_driver_offers_a_token_or_a_username_and_password():
    netbox_driver = {d["driver"]: d for d in cmdb.describe_drivers()}["netbox"]
    assert netbox_driver["credential_fields"] == ["token", "username", "password"]
    assert "username and password" in netbox_driver["credential_hint"]


def test_a_v2_token_is_provisioned_read_only_used_and_deleted(netbox):
    fake = netbox(FakeNetBox())
    records = cmdb.NetBoxDriver().fetch(_spec(username="svc-veyrs", password="pw-123"))
    assert [r.external_key for r in records] == ["dcim.device:42"]
    method, path, auth, body = fake.calls[0]
    assert (method, path, auth) == ("POST", cmdb.NETBOX_PROVISION_PATH, None)
    assert body["username"] == "svc-veyrs" and body["password"] == "pw-123"
    assert body["write_enabled"] is False
    expires = dt.datetime.fromisoformat(body["expires"])
    assert dt.timedelta(0) < expires - dt.datetime.now(dt.timezone.utc) <= cmdb.NETBOX_ISSUED_TOKEN_TTL
    reads = [c for c in fake.calls if c[0] == "GET"]
    assert reads and all(c[2] == "Bearer nbt_abcdefghijkl." + "s" * 40 for c in reads)
    assert fake.paths()[-1] == ("DELETE", "/api/users/tokens/9/")


def test_an_older_netbox_returns_a_v1_plaintext_in_key(netbox):
    fake = netbox(FakeNetBox(provision=lambda body: (201, {"id": 3, "key": "k" * 40})))
    cmdb.NetBoxDriver().fetch(_spec(username="u", password="p"))
    assert {c[2] for c in fake.calls if c[0] == "GET"} == {"Token " + "k" * 40}


def test_without_api_token_peppers_it_falls_back_to_a_v1_token(netbox):
    def provision(body):
        if body.get("version") == 1:
            return 201, {"id": 5, "version": 1, "key": None, "token": "v" * 40}
        return 400, {"__all__": ["Unable to save v2 tokens: API_TOKEN_PEPPERS is not defined."]}
    fake = netbox(FakeNetBox(provision=provision))
    cmdb.NetBoxDriver().fetch(_spec(username="u", password="p"))
    provisions = [c for c in fake.calls if c[1] == cmdb.NETBOX_PROVISION_PATH]
    assert len(provisions) == 2 and provisions[1][3]["version"] == 1
    assert {c[2] for c in fake.calls if c[0] == "GET"} == {"Token " + "v" * 40}


def test_a_wrong_password_names_sso_and_never_echoes_the_password(netbox):
    fake = netbox(FakeNetBox(provision=lambda body: (403, {"detail": "Invalid username/password"})))
    with pytest.raises(cmdb.CmdbError) as exc:
        cmdb.NetBoxDriver().fetch(_spec(username="u", password="hunter2-secret"))
    assert "SSO" in str(exc.value)
    assert "hunter2-secret" not in str(exc.value)
    assert [c[0] for c in fake.calls] == ["POST"]


def test_a_stored_token_wins_and_nothing_is_provisioned(netbox):
    fake = netbox(FakeNetBox())
    cmdb.NetBoxDriver().fetch(_spec(token="t" * 40, username="u", password="p"))
    assert all(c[1] != cmdb.NETBOX_PROVISION_PATH for c in fake.calls)
    assert {c[2] for c in fake.calls} == {"Token " + "t" * 40}
    assert not [c for c in fake.calls if c[0] == "DELETE"]


@pytest.mark.parametrize("credentials", [{}, {"username": "u"}, {"password": "p"}])
def test_neither_a_token_nor_a_full_pair_is_refused_before_any_request(netbox, credentials):
    fake = netbox(FakeNetBox())
    with pytest.raises(cmdb.CmdbError) as exc:
        cmdb.NetBoxDriver().fetch(_spec(**credentials))
    assert "username and password" in str(exc.value)
    assert fake.calls == []


def test_a_refused_delete_does_not_fail_the_sync(netbox):
    netbox(FakeNetBox(delete_status=403))
    assert len(cmdb.NetBoxDriver().fetch(_spec(username="u", password="p"))) == 1


def test_the_issued_token_is_deleted_even_when_the_read_fails(netbox):
    fake = netbox(FakeNetBox(read_status=403))
    with pytest.raises(cmdb.CmdbError):
        cmdb.NetBoxDriver().fetch(_spec(username="u", password="p"))
    assert fake.paths()[-1] == ("DELETE", "/api/users/tokens/9/")
