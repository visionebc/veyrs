"""0.58.0 -- outbound HTTP(S) proxy set in the console.

Covers validation, the routing rules (CIDR, domains, private addresses), the
helpers every outbound client uses, a real request routed through a local
stand-in proxy and a real direct one, the platform-admin API (password never
returned, every change and test audited), and a static guard that no module
opens an HTTP connection without going through services/outbound_proxy.py.
"""
from __future__ import annotations

import http.server
import ipaddress
import re
import threading
from pathlib import Path

import httpx
import pytest
from sqlalchemy import delete, select

from tests.conftest import auth_headers
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import User
from veyrs.models.audit import AuditLog
from veyrs.models.web_tls import InstallationSetting
from veyrs.services import outbound_proxy as op

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "backend" / "veyrs"
BASE = "/api/v1/admin/outbound-proxy"


def _in(block: str, n: int = 7) -> str:
    """An address inside a private block, built from the block definition: the
    public export renumbers bare private literals (no internal address leaves)."""
    return str(ipaddress.ip_network(block)[n])


@pytest.fixture(autouse=True)
def _clean_setting():
    """Installation-wide: every test starts and ends with no proxy."""
    def wipe():
        with SessionLocal() as s:
            s.execute(delete(InstallationSetting).where(InstallationSetting.key == op.SETTINGS_KEY))
            s.commit()
        op.invalidate()
    wipe()
    yield
    wipe()


def _cfg(url="http://proxy.example.net:3128", bypass=(), private=True):
    return op.build({"enabled": True, "url": url, "bypass": list(bypass), "bypass_private": private})


# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("raw,want", [
    ("proxy.example.net:8080", "http://proxy.example.net:8080"),
    ("http://proxy.example.net:3128/", "http://proxy.example.net:3128"),
    ("https://192.0.2.10:8443", "https://192.0.2.10:8443"),
])
def test_addresses_are_normalised(raw, want):
    assert op.normalise_url(raw) == want


@pytest.mark.parametrize("raw,fragment", [
    ("", "required"),
    ("socks5://proxy.example.net:1080", "SOCKS"),
    ("http://user:pw@proxy.example.net:8080", "own fields"),
    ("http://proxy.example.net", "port"),
    ("http://proxy.example.net:8080/path", "no path"),
])
def test_unusable_addresses_are_refused_with_the_reason(raw, fragment):
    with pytest.raises(op.ProxyConfigError, match=fragment):
        op.normalise_url(raw)


def test_bypass_entries_accept_hosts_domains_ips_and_ranges_only():
    got = op.normalise_bypass(["corp.example.com, 192.0.2.0/24", "*.lab.example", "198.51.100.7", "jira"])
    assert got == ["corp.example.com", "192.0.2.0/24", ".lab.example", "198.51.100.7", "jira"]
    with pytest.raises(op.ProxyConfigError, match="switch the proxy off"):
        op.normalise_bypass(["*"])
    with pytest.raises(op.ProxyConfigError, match="not a host name"):
        op.normalise_bypass(["exa!mple"])


# ---------------------------------------------------------------------------
# the routing decision
# ---------------------------------------------------------------------------

def test_public_hosts_go_through_the_proxy_and_private_ones_stay_direct():
    cfg = _cfg()
    assert not op.bypasses(cfg, "epss.empiricalsecurity.com")
    assert not op.bypasses(cfg, "203.0.113.5")
    for host in (_in("10.0.0.0/8"), _in("172.16.0.0/12"), _in("192.168.0.0/16"), _in("100.64.0.0/10"),
                 "127.0.0.1", "::1",
                 _in("fc00::/7"), "169.254.169.254", "localhost", "postgres", "redis"):
        assert op.bypasses(cfg, host), host


def test_cidr_and_domain_entries_are_honoured_which_no_proxy_cannot_do():
    cfg = _cfg(bypass=["203.0.113.0/24", "corp.example.com"], private=False)
    assert op.bypasses(cfg, "203.0.113.77")
    assert not op.bypasses(cfg, "198.51.100.1")
    assert op.bypasses(cfg, "corp.example.com")
    assert op.bypasses(cfg, "jira.corp.example.com")
    assert not op.bypasses(cfg, "notcorp.example.com")
    # private addresses follow the switch
    assert not op.bypasses(cfg, _in("10.0.0.0/8"))
    assert not op.bypasses(cfg, "postgres")


def test_off_means_nothing_from_here():
    assert op.build({"enabled": False, "url": "http://proxy.example.net:3128"}) is None
    assert op.current() is None
    assert op.client_kwargs(True) == {"verify": True}
    assert op.proxy_for("https://epss.empiricalsecurity.com/x") is None


def test_helpers_route_by_host_and_keep_a_test_transport():
    cfg = _cfg()
    kw = op.client_kwargs(True, cfg=cfg)
    assert isinstance(kw["transport"], op.RoutingTransport)
    assert kw["transport"].route("nvd.nist.gov") == "proxy"
    assert kw["transport"].route(_in("10.0.0.0/8")) == "direct"
    mock = httpx.MockTransport(lambda r: httpx.Response(200))
    assert op.client_kwargs(True, mock, cfg=cfg)["transport"] is mock
    assert op.proxy_for("https://www.cisa.gov/feed.json", cfg=cfg) is not None
    assert op.proxy_for(f"http://{_in('10.0.0.0/8')}:11434/api/chat", cfg=cfg) is None


def test_the_stored_setting_reaches_current_and_invalidate_refreshes_it():
    with SessionLocal() as s:
        op.save(s, {"enabled": True, "url": "proxy.example.net:3128", "bypass": [], "bypass_private": True},
                actor_label="test")
        s.commit()
    op.invalidate()
    cfg = op.current()
    assert cfg is not None and cfg.url == "http://proxy.example.net:3128"


def test_an_unreadable_setting_never_breaks_an_outbound_call(monkeypatch):
    def boom():
        raise RuntimeError("database down")
    monkeypatch.setattr(op, "_read", boom)
    op.invalidate()
    assert op.current() is None
    assert op.client_kwargs(True) == {"verify": True}


# ---------------------------------------------------------------------------
# real requests: through a local stand-in proxy, and direct
# ---------------------------------------------------------------------------

class _Recorder(http.server.BaseHTTPRequestHandler):
    seen: list[str] = []

    def do_GET(self):  # noqa: N802
        type(self).seen.append(self.requestline)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _server():
    handler = type("H", (_Recorder,), {"seen": []})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, handler


def test_a_public_host_is_fetched_through_the_proxy_and_a_private_one_directly():
    proxy, proxy_seen = _server()
    direct, direct_seen = _server()
    try:
        cfg = _cfg(url=f"http://127.0.0.1:{proxy.server_address[1]}")
        with httpx.Client(timeout=5, **op.client_kwargs(True, cfg=cfg)) as c:
            assert c.get("http://feeds.example.org/data.json").status_code == 200
            assert c.get(f"http://127.0.0.1:{direct.server_address[1]}/here").status_code == 200
        # an HTTP proxy receives the absolute URL; a direct server the path only
        assert proxy_seen.seen == ["GET http://feeds.example.org/data.json HTTP/1.1"]
        assert direct_seen.seen == ["GET /here HTTP/1.1"]
    finally:
        proxy.shutdown()
        direct.shutdown()


def test_one_shot_calls_take_the_proxy_too():
    proxy, seen = _server()
    try:
        cfg = _cfg(url=f"http://127.0.0.1:{proxy.server_address[1]}")
        url = "http://updates.example.org/latest"
        assert httpx.get(url, timeout=5, **op.call_kwargs(url, cfg=cfg)).status_code == 200
        assert seen.seen == [f"GET {url} HTTP/1.1"]
    finally:
        proxy.shutdown()


def test_a_bypassed_one_shot_call_ignores_the_proxy_of_the_environment(monkeypatch):
    """httpx takes HTTPS_PROXY from the environment when it is told ``proxy=None``, so an
    internal host in the bypass list still went to the proxy, which answered 504."""
    proxy, proxy_seen = _server()
    direct, direct_seen = _server()
    try:
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy.server_address[1]}")
        monkeypatch.delenv("NO_PROXY", raising=False)
        monkeypatch.delenv("no_proxy", raising=False)
        url = f"http://127.0.0.1:{direct.server_address[1]}/here"
        assert httpx.get(url, timeout=5, **op.call_kwargs(url, cfg=_cfg())).status_code == 200
        assert httpx.get(url, timeout=5, **op.call_kwargs(url, direct=True, cfg=_cfg(private=False))).status_code == 200
        assert (len(direct_seen.seen), proxy_seen.seen) == (2, [])
    finally:
        proxy.shutdown()
        direct.shutdown()


def test_the_test_function_reports_route_status_and_a_dead_proxy():
    proxy, _ = _server()
    try:
        cfg = _cfg(url=f"http://127.0.0.1:{proxy.server_address[1]}")
        r = op.test("http://feeds.example.org/x", cfg)
        assert (r["route"], r["reachable"], r["status"]) == ("proxy", True, 200)
    finally:
        proxy.shutdown()
    r = op.test("http://feeds.example.org/x", _cfg(url="http://127.0.0.1:9"))
    assert r["reachable"] is False and "proxy" in r["error"]


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

def _platform_admin(client, org):
    org_id, slug, email = org
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.execute(select(User).where(User.email == email)).scalar_one().is_superuser = True
        s.commit()
    return auth_headers(client, email, slug)


def test_the_api_is_platform_admin_only(client, org_a):
    _, slug, email = org_a
    org_admin = auth_headers(client, email, slug)
    assert client.get(BASE).status_code == 401
    assert client.get(BASE, headers=org_admin).status_code == 403
    assert client.put(BASE, headers=org_admin, json={"enabled": False}).status_code == 403
    assert client.post(BASE + "/test", headers=org_admin, json={}).status_code == 403


def test_set_read_test_and_switch_off_through_the_api_is_audited(client, org_a):
    org_id = org_a[0]
    h = _platform_admin(client, org_a)
    assert client.get(BASE, headers=h).json()["enabled"] is False
    bad = client.put(BASE, headers=h, json={"enabled": True, "url": "proxy.example.net"})
    assert bad.status_code == 422 and "port" in bad.json()["detail"]
    r = client.put(BASE, headers=h, json={"enabled": True, "url": "proxy.example.net:3128",
                                          "username": "svc", "password": "s3cret-pw",
                                          "bypass": ["corp.example.com", "192.0.2.0/24"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] and body["url"] == "http://proxy.example.net:3128" and body["has_password"]
    assert "s3cret-pw" not in r.text and "password" not in body
    with SessionLocal() as s:
        stored = s.get(InstallationSetting, op.SETTINGS_KEY).value
    assert stored["password"] and "s3cret-pw" not in stored["password"]
    form = {k: body[k] for k in ("enabled", "url", "username", "bypass", "bypass_private")}
    assert client.put(BASE, headers=h, json=form).json()["has_password"]          # omitted: kept
    assert client.put(BASE, headers=h, json={**form, "password": ""}).json()["has_password"] is False
    t = client.post(BASE + "/test", headers=h, json={
        "url": "http://feeds.example.org/x",
        "settings": {"enabled": True, "url": "http://127.0.0.1:9", "bypass_private": False}})
    assert t.status_code == 200 and t.json()["route"] == "proxy" and t.json()["reachable"] is False
    assert client.put(BASE, headers=h, json={"enabled": False}).json()["enabled"] is False
    with SessionLocal() as s:
        set_tenant(s, org_id)
        actions = s.execute(select(AuditLog.action, AuditLog.changes)
                            .where(AuditLog.action.like("outbound_proxy.%"))).all()
    assert {a for a, _ in actions} == {"outbound_proxy.update", "outbound_proxy.test"}
    assert all("s3cret-pw" not in str(c) for _, c in actions)


# ---------------------------------------------------------------------------
# guard: no HTTP connection bypasses the proxy setting
# ---------------------------------------------------------------------------

CALL = re.compile(r"\bhttpx\.(Client|AsyncClient|get|post|put|patch|delete|request|stream)\(")


def test_every_module_that_opens_an_http_connection_goes_through_outbound_proxy():
    """Behind a proxy-only firewall a new client built on bare httpx fails with
    "Network is unreachable" although the proxy is set in the console. Every
    module that opens an HTTP connection must use outbound_proxy (client_kwargs
    for a Client, call_kwargs for a one-shot call)."""
    offenders = []
    for path in PKG.rglob("*.py"):
        if path.name == "outbound_proxy.py" and path.parent.name == "services":
            continue
        src = path.read_text(encoding="utf-8")
        if CALL.search(src) and "outbound_proxy" not in src:
            offenders.append(str(path.relative_to(ROOT)))
    assert not offenders, f"HTTP without the outbound proxy setting: {offenders}"
