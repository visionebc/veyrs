"""Outbound HTTP(S) proxy: how VEYRS reaches the Internet from a network that
only lets traffic out through a proxy (0.58.0).

Set in the console (Settings -> Administration -> Platform -> Outbound proxy),
stored installation-wide in ``installation_settings["outbound_proxy"]`` and read
by every process -- API workers, the intel / digest / jobs workers, a Docker
container or a host unit -- with a RESOLVE_TTL_S cache. Same model as the trust
store: nothing is written to disk, no restart, every node agrees within the TTL.

Why not HTTPS_PROXY in the environment:
  * a Docker container sees only the variables its compose file passes, so a
    proxy exported on the host never reached the intel worker (feeds failed
    with "Network is unreachable" while curl on the same host worked);
  * the NO_PROXY handling of httpx knows host names, domain suffixes and single
    addresses but not CIDR ranges, so "keep 10.0.0.0/8 direct" was impossible.
The decision is therefore made here, per request, by RoutingTransport.

Rules, in order (``bypasses``):
  1. not enabled           -> nothing from here: the process environment, if it
                              defines a proxy, still applies exactly as before;
  2. host in the bypass list -> direct. Entries: an exact host name, a domain
     (``example.com`` or ``.example.com``: the domain and its subdomains), an
     IP address, or a CIDR range;
  3. ``bypass_private`` and the host is loopback, private, link-local, unique-
     local, or a single-label name (``postgres``, ``redis``, an intranet short
     name) -> direct;
  4. everything else       -> through the proxy.
No DNS lookup is made: a public-looking name that resolves to an internal
address goes through the proxy unless its domain is listed.

When the setting is on, it wins over HTTPS_PROXY / NO_PROXY in the environment
for every client built here (one source of truth, the one the console shows).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import net_guard

log = logging.getLogger(__name__)

SETTINGS_KEY = "outbound_proxy"
RESOLVE_TTL_S = 30.0
MAX_BYPASS = 200
#: What the console offers to test when the operator has not typed a URL: one
#: of the feeds that fails first behind a closed firewall.
DEFAULT_TEST_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

_HOST_RE = re.compile(r"^\.?(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?)(\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?)*\.?$")

_lock = threading.Lock()
_resolved: tuple[float, "ProxyConfig | None"] | None = None


class ProxyConfigError(ValueError):
    """The submitted setting cannot be used; the message says why."""


@dataclass(frozen=True)
class ProxyConfig:
    url: str
    username: str = ""
    password: str = ""
    bypass: tuple[str, ...] = ()
    bypass_private: bool = True
    _nets: tuple = field(default=(), compare=False, repr=False)
    _names: tuple = field(default=(), compare=False, repr=False)

    def proxy(self) -> httpx.Proxy:
        auth = (self.username, self.password) if self.username else None
        return httpx.Proxy(self.url, auth=auth)


# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------

def normalise_url(raw: str | None) -> str:
    value = (raw or "").strip()
    if not value:
        raise ProxyConfigError("the proxy address is required, e.g. http://proxy.example.com:8080")
    if "://" not in value:
        value = "http://" + value
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise ProxyConfigError(f"not a valid proxy address: {exc}") from None
    if parts.scheme not in ("http", "https"):
        raise ProxyConfigError("the proxy address must start with http:// or https:// "
                               "(SOCKS proxies are not supported)")
    if parts.username or parts.password:
        raise ProxyConfigError("put the user name and password in their own fields, not in the address")
    if not parts.hostname:
        raise ProxyConfigError("the proxy address has no host name")
    if not port:
        raise ProxyConfigError("the proxy address needs a port, e.g. :8080 or :3128")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ProxyConfigError("the proxy address takes no path: scheme, host and port only")
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme}://{host}:{port}"


def normalise_bypass(entries: list[str] | None) -> list[str]:
    out: list[str] = []
    for raw in entries or []:
        for item in re.split(r"[\s,;]+", raw or ""):
            item = item.strip().lower()
            if not item:
                continue
            if item == "*":
                raise ProxyConfigError("\"*\" would send nothing through the proxy: switch the proxy off instead")
            if "://" in item:
                item = urlsplit(item).hostname or ""
            if item.startswith("*."):
                item = item[1:]
            try:
                ipaddress.ip_network(item, strict=False)
                ok = True
            except ValueError:
                ok = bool(_HOST_RE.match(item))
            if not ok:
                raise ProxyConfigError(f"not a host name, domain, IP address or CIDR range: {item!r}")
            if item not in out:
                out.append(item)
    if len(out) > MAX_BYPASS:
        raise ProxyConfigError(f"at most {MAX_BYPASS} bypass entries")
    return out


def _compile(cfg: ProxyConfig) -> ProxyConfig:
    nets, names = [], []
    for item in cfg.bypass:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            names.append(item.strip(".").lower())
    object.__setattr__(cfg, "_nets", tuple(nets))
    object.__setattr__(cfg, "_names", tuple(names))
    return cfg


# ---------------------------------------------------------------------------
# the decision
# ---------------------------------------------------------------------------

#: What "private" means for routing. Explicit on purpose: ``is_private`` of the
#: ipaddress module also covers the documentation and benchmarking ranges.
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",   # RFC 1918
    "100.64.0.0/10",                                    # carrier-grade NAT
    "127.0.0.0/8", "169.254.0.0/16",                    # loopback, link-local
    "::1/128", "fc00::/7", "fe80::/10",                 # loopback, unique-local, link-local
))


def _private(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr.version == n.version and addr in n for n in _PRIVATE_NETS)


def bypasses(cfg: ProxyConfig, host: str) -> bool:
    """True when ``host`` must be reached directly, not through the proxy."""
    h = (host or "").strip("[]").rstrip(".").lower()
    if not h:
        return True
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        addr = None
    if addr is not None:
        if any(addr in net for net in cfg._nets):
            return True
        return cfg.bypass_private and _private(addr)
    if any(h == n or h.endswith("." + n) for n in cfg._names):
        return True
    return cfg.bypass_private and "." not in h


def build(value: dict | None) -> ProxyConfig | None:
    """The stored JSON as a usable config, or None when the proxy is off."""
    from ..security import secrets

    value = value or {}
    if not value.get("enabled") or not value.get("url"):
        return None
    password = ""
    if value.get("password"):
        password = secrets.decrypt(value["password"]) or ""
    return _compile(ProxyConfig(
        url=value["url"], username=value.get("username") or "", password=password,
        bypass=tuple(value.get("bypass") or ()), bypass_private=bool(value.get("bypass_private", True))))


def _read() -> ProxyConfig | None:
    from ..db import SessionLocal  # local: keep model imports cheap for the CLI
    from ..models.web_tls import InstallationSetting

    with SessionLocal() as session:
        row = session.get(InstallationSetting, SETTINGS_KEY)
        return build(row.value if row is not None else None)


def current() -> ProxyConfig | None:
    """The proxy in force on this node, or None. Never raises: a setting that
    cannot be read means "no proxy from here" (and is not cached)."""
    global _resolved
    now = time.monotonic()
    cached = _resolved
    if cached is not None and (now - cached[0]) < RESOLVE_TTL_S:
        return cached[1]
    try:
        value = _read()
    except Exception as exc:  # noqa: BLE001 - must never break an outbound call
        log.warning("outbound proxy setting unreadable, connecting without it: %s", exc)
        return None
    with _lock:
        _resolved = (now, value)
    return value


def invalidate() -> None:
    """Make the next client on THIS node re-read the setting; the other nodes
    and containers pick a change up within RESOLVE_TTL_S."""
    global _resolved
    with _lock:
        _resolved = None


class RoutingTransport(httpx.BaseTransport):
    """Sends each request through the proxy or directly, per ``bypasses``.
    Redirects are new requests, so every hop is decided again."""

    def __init__(self, cfg: ProxyConfig, verify: Any = True, guard: bool = False) -> None:
        self.cfg = cfg
        self._direct = (net_guard.guarded_transport(verify) if guard
                        else httpx.HTTPTransport(verify=verify))
        self._via = httpx.HTTPTransport(verify=verify, proxy=cfg.proxy())

    def route(self, host: str) -> str:
        return "direct" if bypasses(self.cfg, host) else "proxy"

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        t = self._direct if bypasses(self.cfg, request.url.host) else self._via
        return t.handle_request(request)

    def close(self) -> None:
        self._direct.close()
        self._via.close()


def client_kwargs(verify: Any = True, transport: Any = None, *,
                  cfg: ProxyConfig | None = None, guard: bool = False) -> dict:
    """What every ``httpx.Client(...)`` in VEYRS adds, in place of ``verify=``.

    ``guard=True`` (callers that ``net_guard.check_url`` an administrator's URL):
    direct connections go to the address judged at connect time
    (``net_guard.guarded_transport``, DNS rebinding). A transport handed in by
    the caller (tests, a mock) is kept untouched."""
    if transport is not None:
        return {"transport": transport, "verify": verify}
    cfg = cfg if cfg is not None else current()
    if cfg is None:
        return {"transport": net_guard.guarded_transport(verify)} if guard else {"verify": verify}
    return {"transport": RoutingTransport(cfg, verify, guard)}


def proxy_for(url: str, *, cfg: ProxyConfig | None = None) -> httpx.Proxy | None:
    """``proxy=`` for one-shot calls (``httpx.get/post/request``): the proxy
    when ``url`` must go through it, else None (environment behaviour)."""
    cfg = cfg if cfg is not None else current()
    if cfg is None:
        return None
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return None
    return None if bypasses(cfg, host) else cfg.proxy()


def call_kwargs(url: str, *, direct: bool = False, cfg: ProxyConfig | None = None) -> dict:
    """What a one-shot call (``httpx.get/post/request/stream``) adds. A host that is
    reached directly ignores HTTPS_PROXY too: httpx reads it when ``proxy`` is None.
    ``direct``: whoever set up this endpoint said that no proxy reaches it."""
    if direct:
        return {"trust_env": False}
    cfg = cfg if cfg is not None else current()
    if cfg is None:
        return {}
    proxy = proxy_for(url, cfg=cfg)
    return {"proxy": proxy} if proxy else {"trust_env": False}


def guarded_client(verify: Any = True, *, direct: bool = False) -> httpx.Client:
    """A client for one-shot calls to an administrator's URL: the way out of
    `call_kwargs`, and a connection made without a proxy goes to the address judged
    at connect time (``net_guard.guarded_transport``, DNS rebinding)."""
    if direct:
        return httpx.Client(transport=net_guard.guarded_transport(verify), trust_env=False)
    if current() is not None:
        return httpx.Client(trust_env=False, **client_kwargs(verify, guard=True))
    client = httpx.Client(verify=verify)
    # shortcut: httpx ignores HTTPS_PROXY when it is given a transport, so the direct one is
    # replaced afterwards; tests/test_audit_0122_b1.py fails if that attribute moves.
    client._transport = net_guard.guarded_transport(verify)
    return client


def proxied(url: str) -> bool:
    """Whether a call to ``url`` leaves through a proxy, this setting's or the environment's."""
    return bool(_env_proxy() if current() is None else proxy_for(url))


# ---------------------------------------------------------------------------
# the console page
# ---------------------------------------------------------------------------

def _row(session):
    from ..models.web_tls import InstallationSetting
    return session.get(InstallationSetting, SETTINGS_KEY)


def _env_proxy() -> list[str]:
    import os
    names = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
    return sorted({n.upper() for n in names if os.environ.get(n)})


def overview(session) -> dict:
    row = _row(session)
    value = dict(row.value) if row is not None else {}
    return {
        "enabled": bool(value.get("enabled")),
        "url": value.get("url") or "",
        "username": value.get("username") or "",
        "has_password": bool(value.get("password")),
        "bypass": list(value.get("bypass") or []),
        "bypass_private": bool(value.get("bypass_private", True)),
        "updated_at": row.updated_at.isoformat() if row is not None and row.updated_at else None,
        "updated_by": row.updated_by_label if row is not None else None,
        "refresh_seconds": int(RESOLVE_TTL_S),
        "environment_proxy": _env_proxy(),
        "default_test_url": DEFAULT_TEST_URL,
    }


def candidate(session, payload: dict) -> dict:
    """Validate a submitted form into the JSON that would be stored. A password
    left out (None) keeps the stored one; an empty string clears it."""
    from ..security import secrets

    row = _row(session)
    old = dict(row.value) if row is not None else {}
    enabled = bool(payload.get("enabled"))
    raw_url = payload.get("url")
    url = normalise_url(raw_url) if (enabled or (raw_url or "").strip()) else ""
    username = (payload.get("username") or "").strip()
    if len(username) > 255:
        raise ProxyConfigError("the user name is too long")
    pw = payload.get("password")
    if pw is None:
        sealed = old.get("password") if username else None
        net_guard.keep_credential(sealed, None, [old.get("url")], [url])
    elif pw == "":
        sealed = None
    else:
        if not username:
            raise ProxyConfigError("a password needs a user name")
        # Sealed locally on purpose, whatever the secret-storage mode: reading
        # a vault-held value would itself need an outbound call, i.e. this proxy.
        sealed = secrets.seal_as(pw, "local")
    return {"enabled": enabled, "url": url, "username": username, "password": sealed,
            "bypass": normalise_bypass(payload.get("bypass")),
            "bypass_private": bool(payload.get("bypass_private", True))}


def save(session, payload: dict, *, actor_label: str | None) -> dict:
    """Store the setting; returns the audit ``changes`` (never a password)."""
    from ..models.web_tls import InstallationSetting

    new = candidate(session, payload)
    row = _row(session)
    old = dict(row.value) if row is not None else {}
    changes: dict = {}
    for key in ("enabled", "url", "username", "bypass", "bypass_private"):
        if old.get(key, None if key != "bypass_private" else True) != new[key]:
            changes[key] = [old.get(key), new[key]]
    if bool(old.get("password")) != bool(new["password"]) or (
            new["password"] and old.get("password") != new["password"]):
        changes["password"] = "set" if new["password"] else "cleared"
    if row is None:
        row = InstallationSetting(key=SETTINGS_KEY, value={})
        session.add(row)
    row.value = new
    row.updated_at = dt.datetime.now(dt.timezone.utc)
    row.updated_by_label = (actor_label or "")[:255] or None
    return changes


def test(url: str, cfg: ProxyConfig | None) -> dict:
    """One GET from this node to ``url`` the way a feed would make it: through
    the proxy described by ``cfg`` (or directly, if the rules say so). Any HTTP
    answer -- even 403 or a redirect -- proves the path works."""
    from . import trust_store

    url = (url or "").strip() or DEFAULT_TEST_URL
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ProxyConfigError("test an http:// or https:// address")
    route = "direct" if cfg is None or bypasses(cfg, parts.hostname) else "proxy"
    out: dict = {"url": url, "route": route, "proxy": cfg.url if cfg and route == "proxy" else None,
                 "reachable": False, "status": None, "elapsed_ms": None, "error": None}
    start = time.monotonic()
    try:
        with httpx.Client(timeout=15.0, follow_redirects=False,
                          **client_kwargs(trust_store.httpx_verify(), cfg=cfg) if cfg
                          else {"verify": trust_store.httpx_verify(), "trust_env": False}) as client:
            with client.stream("GET", url, headers={"User-Agent": "VEYRS proxy test"}) as resp:
                out["status"] = resp.status_code
        out["reachable"] = out["status"] != 407
        if out["status"] == 407:
            out["error"] = "the proxy asks for authentication (HTTP 407): set the user name and password"
    except httpx.ProxyError as exc:
        out["error"] = f"the proxy refused or could not complete the connection: {str(exc)[:200]}"
    except httpx.ConnectError as exc:
        where = "the proxy" if route == "proxy" else "the destination"
        out["error"] = f"could not connect to {where}: {str(exc)[:200]}"
    except httpx.TimeoutException:
        out["error"] = "timed out after 15 s" + (
            "" if route == "proxy" else ": direct traffic to the Internet is probably blocked -- set a proxy")
    except httpx.HTTPError as exc:
        out["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
    out["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    return out


def current_from(session) -> ProxyConfig | None:
    """The stored setting read through ``session`` (no cache): what a test of
    "the setting as saved" must use, even within RESOLVE_TTL_S of a change."""
    row = _row(session)
    return build(row.value if row is not None else None)
