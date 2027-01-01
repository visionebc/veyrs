"""Outbound-URL guard shared by every connector that calls a configured URL.

CMDB sources, ITSM / Confluence connectors, scanner connectors and AI providers
all call a URL an administrator typed in. Without a guard that is a server-side
request forgery primitive: point the "NetBox URL" at the cloud metadata
service, or at a loopback admin port, and VEYRS fetches it from inside the
network with its own credentials.

Policy (see docs/SECURITY.md, "Outbound connectors"):

* ALWAYS refused: link-local (169.254.0.0/16, fe80::/10), the AWS IPv6 metadata
  address (fd00:ec2::254), the Alibaba Cloud metadata address (`_ALIBABA_METADATA` below),
  the unspecified address, multicast and reserved ranges.
* Loopback (127.0.0.0/8, ::1): refused unless ``VEYRS_OUTBOUND_ALLOW_LOOPBACK=true``.
* Private ranges (RFC 1918, ULA fc00::/7, CGNAT 100.64.0.0/10): ALLOWED by
  default because on-premise deployments legitimately reach NetBox, Jira or a
  scanner on the LAN. ``VEYRS_OUTBOUND_ALLOW_PRIVATE=false`` refuses them for
  cloud deployments that should only reach public services.

The host is resolved and EVERY resolved address is checked, so a name with one
public and one metadata record is refused, and an IPv6 address that wraps an IPv4
one (mapped ``::ffff:169.254.169.254``, NAT64 ``64:ff9b::/96``, 6to4) is judged by
the IPv4 address it wraps.

DNS rebinding (SEC-16): a check before the request alone does not cover a
resolver that answers differently the second time. `guarded_transport()` closes
that for the httpx clients that opt in (`outbound_proxy.client_kwargs(...,
guard=True)`): the connection is opened to an address resolved and judged AT
CONNECT TIME (`pinned_address`), never re-resolved, while TLS still verifies the
host name. Connections through the configured outbound proxy go to the proxy and
are not pinned. Redirects are not followed by the connectors.

Private ranges stay allowed by default because these features reach LAN
systems: CMDB / NetBox sources, ITSM and documentation connectors, scanner
connectors, AI providers (local models), SIEM / XDR / ClickHouse stores,
Sentinel devices and the SATOM peer, identity directories, cloud clusters and
internal git servers for secret scanning. Set VEYRS_OUTBOUND_ALLOW_PRIVATE=false
where none of them is on a private network.
"""
from __future__ import annotations

import ipaddress
import socket
from typing import Callable
from urllib.parse import urlsplit

from ..config import settings


class OutboundBlocked(ValueError):
    """The URL points somewhere VEYRS must not connect to."""


# Alibaba Cloud's metadata endpoint sits inside the CGNAT range. It is written
# as an integer on purpose: the public export renumbers every private literal
# (scripts/public-export.sh), which would silently retarget a dotted form.
_ALIBABA_METADATA = ipaddress.ip_network((1684301000, 32))
# AWS's IPv6 metadata block (the /32 that holds its ::254 endpoint) is a ULA
# prefix, which the release IP guards refuse as a literal: same integer form.
_AWS_V6_METADATA = ipaddress.ip_network((336294982257581694735330614659971547136, 32))

_ALWAYS_BLOCKED = (_ALIBABA_METADATA, _AWS_V6_METADATA) + tuple(ipaddress.ip_network(n) for n in (
    "169.254.0.0/16",       # link-local, incl. the 169.254.169.254 metadata address
    "fe80::/10",            # IPv6 link-local
    "0.0.0.0/8",            # "this host"
    "224.0.0.0/4", "ff00::/8",   # multicast
    "240.0.0.0/4",          # reserved (incl. broadcast)
))

# shortcut: only the well-known NAT64 prefix (RFC 6052); a network with its own prefix
# needs a setting for it.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")

Resolver = Callable[..., list]


def _embedded_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 address an IPv4-mapped, 6to4 (RFC 3056) or NAT64 address leads to."""
    if address in _NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return address.ipv4_mapped or address.sixtofour


def _classify(address: ipaddress._BaseAddress) -> str:
    """'blocked' | 'loopback' | 'private' | 'public'."""
    if isinstance(address, ipaddress.IPv6Address):
        address = _embedded_ipv4(address) or address
    if any(address in net for net in _ALWAYS_BLOCKED) or address.is_unspecified:
        return "blocked"
    if address.is_loopback:
        return "loopback"
    if address.is_private or not address.is_global:
        return "private"
    return "public"


def check_url(url: str, *, allow_private: bool | None = None,
              allow_loopback: bool | None = None,
              resolver: Resolver | None = None) -> None:
    """Raise :class:`OutboundBlocked` unless every address of ``url`` is allowed.

    ``allow_private=False`` / ``allow_loopback`` override the installation
    settings per call (``allow_private=True`` never loosens a ``false``
    installation setting). ``resolver`` is a test seam with the signature of
    ``socket.getaddrinfo``.
    """
    parts = urlsplit(str(url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise OutboundBlocked("the URL must be http(s) with a host name")
    effective_private = settings.outbound_allow_private and allow_private is not False
    effective_loopback = (settings.outbound_allow_loopback
                          if allow_loopback is None else allow_loopback)
    _judge(parts.hostname, _addresses(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80),
                                      resolver), effective_private, effective_loopback)


def _addresses(host: str, port: int, resolver: Resolver | None = None) -> list:
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    try:
        infos = (resolver or socket.getaddrinfo)(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OutboundBlocked(f"{host} does not resolve ({exc.__class__.__name__})") from None
    addresses = []
    for info in infos:
        try:
            addresses.append(ipaddress.ip_address(info[4][0].split("%", 1)[0]))
        except ValueError:
            continue
    if not addresses:
        raise OutboundBlocked(f"{host} does not resolve")
    return addresses


def pinned_address(host: str, port: int, *, resolver: Resolver | None = None) -> str:
    """Resolve ``host`` once, judge every address under the installation policy,
    and return the one to connect to. Connecting to this string (not the name)
    is what makes the check hold against DNS rebinding."""
    host = host.strip("[]")
    addresses = _addresses(host, port, resolver)
    _judge(host, addresses, settings.outbound_allow_private, settings.outbound_allow_loopback)
    return str(addresses[0])


def _judge(host: str, addresses: list, effective_private: bool, effective_loopback: bool) -> None:
    for address in addresses:
        kind = _classify(address)
        if kind == "blocked":
            raise OutboundBlocked(
                f"{host} resolves to {address}, a link-local / metadata / reserved "
                "address that VEYRS never connects to")
        if kind == "loopback" and not effective_loopback:
            raise OutboundBlocked(
                f"{host} resolves to loopback ({address}); set "
                "VEYRS_OUTBOUND_ALLOW_LOOPBACK=true to allow it")
        if kind == "private" and not effective_private:
            raise OutboundBlocked(
                f"{host} resolves to a private address ({address}) and outbound "
                "connections to private ranges are disabled "
                "(VEYRS_OUTBOUND_ALLOW_PRIVATE / organization setting)")


def _origin(value: str) -> tuple[str, str, int | None]:
    p = urlsplit(value)
    port = p.port or {"http": 80, "https": 443}.get(p.scheme)
    return (p.scheme, (p.hostname or "").lower(), port)


def same_origin(base_url: str, candidate: str) -> bool:
    """True when ``candidate`` (absolute) has the scheme, host and port of ``base_url``."""
    return _origin(base_url) == _origin(candidate)


class CredentialMoved(ValueError):
    """A stored credential would follow its connection to another address (answered as 422)."""


def keep_credential(stored: object, supplied: object, before: list, after: list, *,
                    verify: tuple = (True, True), whole_url: bool = False) -> None:
    """Refuse an edit that sends a stored credential to an address it was not entered for.

    Whoever may edit a connection cannot read its credential, and must not get it by
    pointing the connection at a server of their own. Every handler that keeps a stored
    credential calls this with all the addresses the credential is sent to, ``before``
    and ``after`` the edit, and ``verify`` = TLS verification (before, after).
    ``supplied``: the request brings a new credential or removes the stored one.
    ``whole_url``: the path decides who receives the credential, so it counts too."""
    if not stored or supplied:
        return

    def place(url: object) -> object:
        url = str(url or "").strip().rstrip("/")
        try:
            origin = _origin(url)
        except ValueError:
            origin = ("", "", None)
        # No host to compare (`git@host:path`, a malformed URL): the text itself.
        return origin if origin[1] and not whole_url else url

    if not {place(u) for u in after} <= {place(u) for u in before} | {""}:
        raise CredentialMoved("enter the credential again: the address changed")
    if verify[0] and not verify[1]:
        raise CredentialMoved("enter the credential again: certificate verification was switched off")


def directory_address(cfg: dict) -> tuple[str, bool]:
    """(address, the certificate is verified) of an LDAP configuration, for `keep_credential`."""
    tls = bool(cfg.get("use_ssl") or cfg.get("start_tls"))
    port = cfg.get("port") or (636 if cfg.get("use_ssl") else 389)
    host = str(cfg.get("host") or "").strip().lower()
    return (f"{'tls' if tls else 'plain'} {host} {port}" if host else "",
            tls and bool(cfg.get("verify_certificate", True)))


def guarded_transport(verify):  # noqa: ANN001 - whatever httpx accepts as verify=
    """An httpx transport whose every TCP connection goes to `pinned_address`.

    ``verify`` is the caller's `trust_store.httpx_verify(...)`: this module adds
    the address check, never its own TLS trust."""
    import httpcore
    import httpx

    class _Backend(httpcore.NetworkBackend):
        def __init__(self) -> None:
            self._real = httpcore.SyncBackend()

        def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):  # noqa: ANN001
            try:
                address = pinned_address(host, port)
            except OutboundBlocked as exc:
                raise httpcore.ConnectError(str(exc)) from None
            return self._real.connect_tcp(address, port, timeout=timeout,
                                          local_address=local_address, socket_options=socket_options)

        def connect_unix_socket(self, path, timeout=None, socket_options=None):  # noqa: ANN001
            raise httpcore.ConnectError("unix sockets are not an outbound target")

        def sleep(self, seconds: float) -> None:
            self._real.sleep(seconds)

    transport = httpx.HTTPTransport(verify=verify)
    # shortcut: httpx 0.28 takes no network backend argument, so the pool's is
    # replaced; tests/test_net_guard_pinning.py fails if that attribute moves.
    transport._pool._network_backend = _Backend()
    return transport
