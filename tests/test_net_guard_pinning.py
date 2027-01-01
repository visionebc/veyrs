"""SEC-16 -- outbound guard gaps.

* DNS rebinding: a guarded client connects to the address judged AT CONNECT
  TIME, so a name that resolved to a public address for `check_url` and to the
  metadata address a moment later is still refused;
* the trust-store probe (platform administrators) goes through the guard;
* LDAP certificate verification cannot be switched off in production.
"""
from __future__ import annotations

import socket

import httpx
import pytest

from veyrs.services import ldap_auth, net_guard, outbound_proxy, trust_store


def _rebinding(monkeypatch, *answers):
    """getaddrinfo that answers each address in turn (the rebinding resolver)."""
    seq = list(answers)

    def resolver(host, port, *a, **k):
        addr = seq.pop(0) if len(seq) > 1 else seq[0]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, port))]
    monkeypatch.setattr(net_guard.socket, "getaddrinfo", resolver)


def test_a_rebinding_name_is_refused_at_connect_time(monkeypatch):
    _rebinding(monkeypatch, "203.0.113.7", "169.254.169.254")
    net_guard.check_url("https://rebind.example.com/api")       # first answer: fine
    with httpx.Client(**outbound_proxy.client_kwargs(True, guard=True, cfg=None)) as client:
        with pytest.raises(httpx.ConnectError, match="link-local"):
            client.get("https://rebind.example.com/api")


def test_the_guarded_transport_still_replaces_the_pool_backend():
    """The shortcut in `guarded_transport` relies on an httpcore attribute."""
    transport = net_guard.guarded_transport(True)
    assert type(transport._pool._network_backend).__name__ == "_Backend"


def test_an_unguarded_client_keeps_its_old_behaviour():
    assert outbound_proxy.client_kwargs(True, cfg=None) == {"verify": True}


def test_the_trust_store_probe_goes_through_the_guard(monkeypatch):
    connected = []
    monkeypatch.setattr(trust_store.socket, "create_connection",
                        lambda *a, **k: connected.append(a) or (_ for _ in ()).throw(OSError("x")))
    _rebinding(monkeypatch, "169.254.169.254")
    res = trust_store.probe("metadata.example.com", 443, timeout=1)
    assert res["reachable"] is False and "link-local" in res["reason"]
    assert connected == []


def test_the_trust_store_probe_connects_to_the_judged_address(monkeypatch):
    connected = []

    def fake(addr, timeout=None):
        connected.append(addr)
        raise OSError("refused")
    monkeypatch.setattr(trust_store.socket, "create_connection", fake)
    _rebinding(monkeypatch, "203.0.113.9", "169.254.169.254")
    trust_store.probe("ldap.example.com", 636, timeout=1)
    assert connected and all(a == ("203.0.113.9", 636) for a in connected)


def test_ldap_certificate_verification_cannot_be_turned_off_in_production(monkeypatch):
    cfg = {"enabled": True, "host": "ldap.example.com", "port": 636, "use_ssl": True,
           "base_dn": "dc=example,dc=com", "verify_certificate": False}
    monkeypatch.setattr(ldap_auth.app_settings, "environment", "production")
    assert any("certificate verification" in p for p in ldap_auth.validate(cfg))
    monkeypatch.setattr(ldap_auth.app_settings, "environment", "development")
    assert not any("certificate verification" in p for p in ldap_auth.validate(cfg))
