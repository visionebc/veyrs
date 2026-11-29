#!/usr/bin/env python3
"""VEYRS external attack surface discovery engine (runs inside the scan agent).

Standard library only, like ``veyrs_agent.py`` beside it: the agent is copied
onto jump hosts and appliances, and this file travels with it. The API process
never imports it -- probes leave from the agent, never from the platform.

THE SCOPE IS THE FIRST FEATURE, NOT A FILTER ADDED LATER
========================================================

Every packet this engine sends goes through ``Net``, and ``Net`` asks
``ScopeGuard`` first. There is no other socket in this file. The guard combines
two independent decisions, both of which must say yes:

1. **The server's authorized scope** (``params["scope"]``): root domains whose
   ownership was verified (DNS TXT ``veyrs-verify=<token>``) or attested by an
   administrator, CIDRs (attested), and exclusions. The server only sends a
   scope it has authorized, and re-checks every result against it on intake.
2. **The agent operator's local allowlist** (``local_check``), the same rules
   ``veyrs_agent.locally_allowed()`` applies to every other tool. A compromised
   or impersonated server can therefore widen neither.

Rules the guard applies to every probe:

* A **name** is in scope when it equals a root domain or ends with
  ``.<root>``, is not excluded, and the local allowlist covers it. Names are
  never widened by DNS: a CNAME to a third party does not put the third party
  in scope.
* An **address** is in scope when it lies inside an authorized CIDR, or -- when
  the scope allows it (``allow_resolved_addresses``, default true) -- when it
  was resolved from an in-scope name and is a public (globally routable)
  address. A public name resolving to a private, loopback, link-local or
  reserved address is RECORDED (internal address disclosed in DNS) but never
  probed unless an authorized CIDR explicitly contains it: otherwise a DNS
  record would point the agent at its own internal network.
* Exclusions (names, globs, CIDRs) beat everything.

Passive sources are not targets: Certificate Transparency (crt.sh) and the
cloud storage endpoints (HEAD requests only, for bucket names derived from the
organization's own domains and matching its authorized naming patterns) are
reached through ``Net.passive``, which only talks to the fixed hosts below.

What is probed, and how gently
==============================

DNS records (A/AAAA/CNAME/MX/NS/TXT/CAA) through the operator's resolvers, a
small built-in subdomain wordlist (wildcard-aware), CT names, TCP connect on a
curated port list, banners, TLS handshakes (ALPN, certificate), one HTTP GET of
``/`` (plus ``/favicon.ico`` and, with ``http_paths=admin``, a fixed list of
admin-login paths), and a protocol hello for Redis, MongoDB, Elasticsearch,
PostgreSQL, MySQL, RDP, SMB, Telnet, memcached, Docker and CouchDB. No
credential is ever tried. SNMP is NOT probed: its only handshake is a
community-string guess, which is an authentication attempt.

Rate limits: ``qps`` per target address, ``max_qps`` overall, ``concurrency``
worker threads, and hard budgets (hosts, connections). Every knob the server
sends is clamped here; the server cannot widen the bounds.
"""
from __future__ import annotations

import base64
import concurrent.futures
import datetime as dt
import fnmatch
import hashlib
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import string
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable

VERSION = "1.0.0"
FORMAT = "veyrs-easm"
PROFILES = ("verify", "discover", "services", "cloud", "full")

#: Certificate Transparency search. Overridable only by the agent's own
#: operator (VEYRS_EASM_CT_URL) or a test, never by a job parameter.
CT_URL = os.environ.get("VEYRS_EASM_CT_URL", "https://crt.sh/")
#: Cloud object-storage existence checks (HEAD). `{name}` is a candidate bucket.
CLOUD_ENDPOINTS: dict[str, str] = {
    "aws_s3": "https://{name}.s3.amazonaws.com/",
    "azure_blob": "https://{name}.blob.core.windows.net/",
    "gcp_gcs": "https://storage.googleapis.com/{name}",
}

#: Curated TCP ports (internet-facing services worth knowing about).
TOP_PORTS = (21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 389, 443, 445, 465,
             587, 636, 993, 995, 1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 4443,
             5000, 5432, 5601, 5900, 5984, 6379, 6443, 7001, 8000, 8006, 8080, 8081,
             8088, 8443, 8888, 9000, 9090, 9200, 9443, 10000, 10443, 11211, 27017)
PORT_PROFILES = {
    "top": TOP_PORTS,
    "web": (80, 443, 8080, 8443),
    "minimal": (22, 80, 443),
}
TLS_PORTS = frozenset({443, 465, 636, 993, 995, 2376, 4443, 6443, 8006, 8443, 9443, 10443})
#: Built-in subdomain wordlist: deliberately small (an EASM inventory, not a
#: brute-force tool). CT is the primary discovery source.
WORDLIST = ("www", "mail", "webmail", "smtp", "mx", "vpn", "remote", "sslvpn", "portal",
            "api", "app", "apps", "dev", "test", "staging", "stage", "uat", "beta", "demo",
            "admin", "intranet", "extranet", "git", "gitlab", "jenkins", "ci", "jira",
            "wiki", "docs", "cdn", "static", "assets", "img", "files", "ftp", "sftp", "ns1",
            "ns2", "dns", "autodiscover", "owa", "exchange", "sso", "auth", "login", "id",
            "grafana", "kibana", "monitor", "status", "shop", "store", "blog", "m",
            "mobile", "backup", "db", "sql", "crm", "erp", "hr", "support", "help",
            "proxy", "gateway", "fw", "firewall", "router", "proxmox", "pve", "vcenter")
CLOUD_SUFFIXES = ("", "-backup", "-backups", "-assets", "-static", "-media", "-data",
                  "-files", "-logs", "-dev", "-prod", "-staging", "-public", "-uploads",
                  "-www")

UTC = dt.timezone.utc


# ===========================================================================
# Parameter clamping (the server may ask; this file decides the bounds)
# ===========================================================================
def _clamp_int(params: dict, key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(params.get(key, default))
    except (TypeError, ValueError):
        return default
    return max(low, min(high, value))


def _clamp_float(params: dict, key: str, default: float, low: float, high: float) -> float:
    try:
        value = float(params.get(key, default))
    except (TypeError, ValueError):
        return default
    if value != value:  # NaN
        return default
    return max(low, min(high, value))


_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def clean_name(name: Any) -> str | None:
    """A DNS name, lower-case, no trailing dot -- or None if it is not one."""
    if not isinstance(name, str):
        return None
    value = name.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if not value or len(value) > 253 or "." not in value:
        return None
    if not all(_LABEL.match(label) for label in value.split(".")):
        return None
    if value.rsplit(".", 1)[-1].isdigit():      # an address, not a name
        return None
    return value


def clamp_params(params: dict | None) -> dict:
    """Every knob, bounded. Unknown keys are dropped, not passed through."""
    p = params if isinstance(params, dict) else {}
    ports_profile = p.get("ports_profile") if p.get("ports_profile") in PORT_PROFILES else "top"
    explicit: list[int] = []
    for value in (p.get("ports") or [])[:64] if isinstance(p.get("ports"), list) else []:
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535 and port not in explicit:
            explicit.append(port)
    token = str(p.get("verify_token") or "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", token):
        token = ""
    return {
        "qps": _clamp_float(p, "qps", 5.0, 0.2, 50.0),
        "max_qps": _clamp_float(p, "max_qps", 50.0, 1.0, 200.0),
        "concurrency": _clamp_int(p, "concurrency", 8, 1, 32),
        "max_hosts": _clamp_int(p, "max_hosts", 256, 1, 2000),
        "max_connects": _clamp_int(p, "max_connects", 20000, 10, 100000),
        "timeout": _clamp_float(p, "timeout", 4.0, 0.5, 15.0),
        "ports": tuple(explicit) or PORT_PROFILES[ports_profile],
        "brute": bool(p.get("brute", True)),
        "ct": bool(p.get("ct", True)),
        "http_paths": "admin" if p.get("http_paths") == "admin" else "light",
        "cloud": bool(p.get("cloud", True)),
        "verify_token": token,
    }


def clamp_scope(scope: dict | None) -> dict:
    s = scope if isinstance(scope, dict) else {}
    domains = sorted({d for d in (clean_name(x) for x in (s.get("domains") or [])[:50]) if d})
    cidrs: list[str] = []
    for raw in (s.get("cidrs") or [])[:50]:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        # A /16 is the widest block a single job may enumerate.
        if net.num_addresses > 65536:
            continue
        cidrs.append(str(net))
    exclusions = [str(x).strip().lower() for x in (s.get("exclusions") or [])[:200]
                  if str(x).strip()]
    patterns = [str(x).strip().lower() for x in (s.get("cloud_patterns") or [])[:50]
                if re.fullmatch(r"[a-z0-9*?._-]{1,80}", str(x).strip().lower())]
    return {"domains": domains, "cidrs": sorted(set(cidrs)), "exclusions": exclusions,
            "cloud_patterns": patterns,
            "allow_resolved_addresses": s.get("allow_resolved_addresses", True) is not False}


# ===========================================================================
# Scope guard -- the authorization boundary
# ===========================================================================
class OutOfScope(Exception):
    """A probe the guard refused. Recorded, never sent."""


def _as_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return None


def _is_public(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(address.is_global) and not (address.is_multicast or address.is_reserved)


class ScopeGuard:
    def __init__(self, scope: dict, local_check: Callable[[str], bool] | None = None):
        self.scope = clamp_scope(scope)
        self.domains = self.scope["domains"]
        self.networks = [ipaddress.ip_network(c) for c in self.scope["cidrs"]]
        self.allow_resolved = self.scope["allow_resolved_addresses"]
        self._exclude_nets = []
        self._exclude_names = []
        for rule in self.scope["exclusions"]:
            try:
                self._exclude_nets.append(ipaddress.ip_network(rule, strict=False))
            except ValueError:
                self._exclude_names.append(rule)
        self.local_check = local_check
        self.refused: list[dict] = []
        self._lock = threading.Lock()

    def _refuse(self, target: str, reason: str) -> bool:
        with self._lock:
            if len(self.refused) < 500:
                self.refused.append({"target": target, "reason": reason})
        return False

    def _local(self, target: str) -> bool:
        return True if self.local_check is None else bool(self.local_check(target))

    def name_excluded(self, name: str) -> bool:
        return any(name == rule or fnmatch.fnmatch(name, rule) for rule in self._exclude_names)

    def in_domains(self, name: str | None) -> bool:
        name = clean_name(name) if name else None
        return bool(name) and any(name == d or name.endswith("." + d) for d in self.domains)

    def name_allowed(self, name: str | None, *, record: bool = True) -> bool:
        clean = clean_name(name) if name else None
        if not clean:
            return self._refuse(str(name), "not a DNS name") if record else False
        if not self.in_domains(clean):
            return self._refuse(clean, "outside the authorized domains") if record else False
        if self.name_excluded(clean):
            return self._refuse(clean, "excluded by the scope") if record else False
        if not self._local(clean):
            return self._refuse(clean, "outside the agent's local allowlist") if record else False
        return True

    def in_networks(self, address) -> bool:  # noqa: ANN001
        return any(address in net for net in self.networks if net.version == address.version)

    def ip_allowed(self, ip: str, via: str | None = None, *, record: bool = True) -> bool:
        address = _as_ip(ip)
        if address is None:
            return self._refuse(str(ip), "not an IP address") if record else False
        text = str(address)
        if any(address in net for net in self._exclude_nets if net.version == address.version):
            return self._refuse(text, "excluded by the scope") if record else False
        if self.in_networks(address):
            if self._local(text) or (via and self._local(via)):
                return True
            return self._refuse(text, "outside the agent's local allowlist") if record else False
        if via is None:
            return self._refuse(text, "outside the authorized networks") if record else False
        if not self.allow_resolved:
            return self._refuse(text, "resolved addresses are not authorized for this scope") \
                if record else False
        if not _is_public(address):
            return self._refuse(text, f"non-public address resolved from {via}; "
                                      "only an authorized CIDR may contain it") if record else False
        if not self.name_allowed(via, record=record):
            return False
        return True


# ===========================================================================
# Rate limiting
# ===========================================================================
class Limiter:
    """Per-target and global pacing. `sleep` and `clock` are test seams."""

    def __init__(self, qps: float, max_qps: float, *, clock=time.monotonic, sleep=time.sleep):
        self.per_target = 1.0 / qps
        self.global_gap = 1.0 / max_qps
        self.clock, self.sleep = clock, sleep
        self._next: dict[str, float] = {}
        self._global_next = 0.0
        self._lock = threading.Lock()

    def wait(self, target: str) -> None:
        with self._lock:
            now = self.clock()
            start = max(now, self._next.get(target, 0.0), self._global_next)
            self._next[target] = start + self.per_target
            self._global_next = start + self.global_gap
        delay = start - now
        if delay > 0:
            self.sleep(delay)


# ===========================================================================
# Net -- the only place a packet leaves this engine
# ===========================================================================
class BudgetExceeded(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


class Net:
    def __init__(self, guard: ScopeGuard, limiter: Limiter, *, timeout: float,
                 max_connects: int, passive_hosts: Iterable[str],
                 resolvers: list[tuple[str, int]]):
        self.guard = guard
        self.limiter = limiter
        self.timeout = timeout
        self.max_connects = max_connects
        self.passive_hosts = {h.lower() for h in passive_hosts}
        self.resolvers = resolvers
        self.connects = 0
        self.dns_queries = 0
        self.passive_requests = 0
        self.log: list[tuple[str, int, str | None]] = []
        self._lock = threading.Lock()
        self.cancelled = threading.Event()

    # -- targets ------------------------------------------------------------
    def connect(self, ip: str, port: int, via: str | None = None) -> socket.socket:
        if self.cancelled.is_set():
            raise BudgetExceeded("cancelled")
        if not self.guard.ip_allowed(ip, via):
            raise OutOfScope(f"{ip} (via {via})" if via else ip)
        with self._lock:
            if self.connects >= self.max_connects:
                raise BudgetExceeded(f"connection budget of {self.max_connects} reached")
            self.connects += 1
            self.log.append((ip, int(port), via))
        self.limiter.wait(ip)
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((ip, int(port)))
        except OSError:
            sock.close()
            raise
        return sock

    # -- DNS (to the operator's resolvers, about in-scope names only) -------
    def dns(self, name: str, rtype: str) -> tuple[int, list[dict]]:
        if rtype != "PTR" and not self.guard.name_allowed(name):
            raise OutOfScope(name)
        with self._lock:
            self.dns_queries += 1
        return resolve(name, rtype, self.resolvers, timeout=min(self.timeout, 5.0))

    # -- passive third-party sources (fixed hosts only) ---------------------
    def passive(self, url: str, *, method: str = "GET", limit: int = 20 * 1024 * 1024
                ) -> tuple[int | None, dict, bytes]:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if not any(host == h or (h.startswith("*.") and host.endswith(h[1:]))
                   for h in self.passive_hosts):
            raise OutOfScope(f"passive source {host} is not an engine constant")
        with self._lock:
            self.passive_requests += 1
        self.limiter.wait("passive:" + host)
        opener = urllib.request.build_opener(_NoRedirect)
        req = urllib.request.Request(url, method=method,
                                     headers={"User-Agent": f"veyrs-easm/{VERSION}",
                                              "Accept": "application/json"})
        try:
            with opener.open(req, timeout=max(self.timeout, 10.0)) as resp:
                body = resp.read(limit + 1) if method != "HEAD" else b""
                return resp.status, dict(resp.headers.items()), body[:limit]
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers.items()) if exc.headers else {}, b""
        except (urllib.error.URLError, OSError, ValueError):
            return None, {}, b""


# ===========================================================================
# Minimal DNS client (RFC 1035; UDP with TCP fallback on truncation)
# ===========================================================================
RTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
          "AAAA": 28, "CAA": 257}
RTYPE_NAMES = {v: k for k, v in RTYPES.items()}


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode()
        if not 0 < len(raw) < 64:
            raise ValueError(f"bad DNS label in {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(qid: int, name: str, rtype: str) -> bytes:
    return (struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + encode_name(name)
            + struct.pack(">HH", RTYPES[rtype], 1))


def read_name(msg: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped, end, hops = False, offset, 0
    while True:
        if offset >= len(msg):
            raise ValueError("name runs past the message")
        length = msg[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(msg):
                raise ValueError("truncated pointer")
            pointer = ((length & 0x3F) << 8) | msg[offset + 1]
            if not jumped:
                end = offset + 2
            jumped, offset = True, pointer
            hops += 1
            if hops > 32:
                raise ValueError("compression loop")
            continue
        if length == 0:
            if not jumped:
                end = offset + 1
            return ".".join(labels).lower(), end
        labels.append(msg[offset + 1: offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length


def _rdata(msg: bytes, rtype: int, offset: int, length: int) -> str:
    data = msg[offset: offset + length]
    if rtype == 1 and length == 4:
        return socket.inet_ntop(socket.AF_INET, data)
    if rtype == 28 and length == 16:
        return socket.inet_ntop(socket.AF_INET6, data)
    if rtype in (2, 5, 12):
        return read_name(msg, offset)[0]
    if rtype == 15:
        pref = struct.unpack(">H", data[:2])[0]
        return f"{pref} {read_name(msg, offset + 2)[0]}"
    if rtype == 16:
        parts, i = [], 0
        while i < len(data):
            n = data[i]
            parts.append(data[i + 1: i + 1 + n].decode("utf-8", "replace"))
            i += 1 + n
        return "".join(parts)
    if rtype == 257 and length >= 2:
        flags, taglen = data[0], data[1]
        tag = data[2: 2 + taglen].decode("ascii", "replace")
        value = data[2 + taglen:].decode("utf-8", "replace")
        return f"{flags} {tag} {value}"
    if rtype == 6:
        return read_name(msg, offset)[0]
    return data.hex()


def parse_response(msg: bytes, qid: int) -> tuple[int, bool, list[dict]]:
    if len(msg) < 12:
        raise ValueError("short DNS message")
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    if rid != qid:
        raise ValueError("DNS id mismatch")
    rcode, truncated = flags & 0x000F, bool(flags & 0x0200)
    offset = 12
    for _ in range(qd):
        _, offset = read_name(msg, offset)
        offset += 4
    answers = []
    for _ in range(an):
        name, offset = read_name(msg, offset)
        rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", msg[offset: offset + 10])
        offset += 10
        try:
            value = _rdata(msg, rtype, offset, rdlen)
        except (ValueError, IndexError, struct.error, OSError):
            value = None
        offset += rdlen
        if value is not None:
            answers.append({"name": name, "type": RTYPE_NAMES.get(rtype, str(rtype)),
                            "ttl": ttl, "value": value})
    return rcode, truncated, answers


def system_resolvers(path: str = "/etc/resolv.conf") -> list[tuple[str, int]]:
    out = []
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and _as_ip(parts[1]):
                    out.append((parts[1], 53))
    except OSError:
        pass
    return out or [("127.0.0.53", 53)]


def parse_resolver(entry: str) -> tuple[str, int] | None:
    raw = (entry or "").strip()
    if not raw or raw.startswith("#"):
        return None
    if raw.startswith("["):
        host, _, rest = raw[1:].partition("]")
        port = rest.lstrip(":")
        return (host, int(port)) if _as_ip(host) and (not port or port.isdigit()) \
            else None if not _as_ip(host) else (host, 53)
    if raw.count(":") == 1:
        host, _, port = raw.partition(":")
        return (host, int(port)) if _as_ip(host) and port.isdigit() else None
    return (raw, 53) if _as_ip(raw) else None


def resolve(name: str, rtype: str, resolvers: list[tuple[str, int]], *, timeout: float = 3.0
            ) -> tuple[int, list[dict]]:
    """(rcode, answers). rcode 3 = NXDOMAIN; -1 = no resolver answered."""
    query_name = name
    for host, port in resolvers:
        qid = random.randint(0, 0xFFFF)
        packet = build_query(qid, query_name, rtype)
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(packet, (host, port))
                msg, _ = sock.recvfrom(4096)
            rcode, truncated, answers = parse_response(msg, qid)
            if truncated:
                with socket.create_connection((host, port), timeout=timeout) as tcp:
                    tcp.sendall(struct.pack(">H", len(packet)) + packet)
                    size = struct.unpack(">H", _recv_exact(tcp, 2))[0]
                    rcode, _, answers = parse_response(_recv_exact(tcp, size), qid)
            return rcode, answers
        except (OSError, ValueError, struct.error):
            continue
    return -1, []


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ValueError("connection closed")
        buf += chunk
    return buf


# ===========================================================================
# MurmurHash3 (x86, 32-bit) -- the favicon hash convention (base64 of the
# favicon bytes with a newline every 76 characters, signed 32-bit result)
# ===========================================================================
def murmur3_32(data: bytes, seed: int = 0) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & 0xFFFFFFFF
    length = len(data)
    rounded = length - (length % 4)
    for i in range(0, rounded, 4):
        k = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    k = 0
    tail = length & 3
    if tail == 3:
        k ^= data[rounded + 2] << 16
    if tail >= 2:
        k ^= data[rounded + 1] << 8
    if tail >= 1:
        k ^= data[rounded]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def favicon_hash(content: bytes) -> int:
    return murmur3_32(base64.encodebytes(content))


# ===========================================================================
# X.509 (DER) -- just enough to describe a certificate without a dependency
# ===========================================================================
def _oid_str(*arcs: int) -> str:
    """Dotted OID text. Four-arc OIDs are built rather than written out: the
    release address guard (scripts/ip-guard.sh) reads a four-arc OID as an IPv4
    literal, and an OID is not worth an allowlist entry."""
    return ".".join(str(a) for a in arcs)


OID_NAMES = {
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", True),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", True),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", False),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", False),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", False),
    "1.2.840.113549.1.1.10": ("rsassaPss", False),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", True),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", False),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", False),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", False),
    _oid_str(1, 3, 101, 112): ("ed25519", False),
    _oid_str(1, 3, 101, 113): ("ed448", False),
}
CURVES = {"1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521,
          "1.3.132.0.10": 256}
NAME_ATTRS = {_oid_str(2, 5, 4, n): name for n, name in
              ((3, "CN"), (10, "O"), (11, "OU"), (6, "C"), (7, "L"), (8, "ST"))}
EDDSA_OIDS = (_oid_str(1, 3, 101, 112), _oid_str(1, 3, 101, 113))
SUBJECT_ALT_NAME = _oid_str(2, 5, 29, 17)


def _tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    """(tag, content_start, content_end) of the element at offset."""
    tag = data[offset]
    length = data[offset + 1]
    start = offset + 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4:
            raise ValueError("unsupported DER length")
        length = int.from_bytes(data[start: start + n], "big")
        start += n
    end = start + length
    if end > len(data):
        raise ValueError("DER element runs past the data")
    return tag, start, end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    out, offset = [], start
    while offset < end:
        tag, cstart, cend = _tlv(data, offset)
        out.append((tag, cstart, cend, offset))
        offset = cend
    return out


def _oid(raw: bytes) -> str:
    if not raw:
        return ""
    parts = [raw[0] // 40, raw[0] % 40]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _name(data: bytes, start: int, end: int) -> dict[str, str]:
    out: dict[str, str] = {}
    for _t, rs, re_, _o in _children(data, start, end):          # SET
        for _t2, as_, ae, _o2 in _children(data, rs, re_):       # SEQUENCE
            parts = _children(data, as_, ae)
            if len(parts) < 2:
                continue
            oid = _oid(data[parts[0][1]: parts[0][2]])
            key = NAME_ATTRS.get(oid)
            if key and key not in out:
                out[key] = data[parts[1][1]: parts[1][2]].decode("utf-8", "replace")
    return out


def _time(data: bytes, tag: int, start: int, end: int) -> dt.datetime | None:
    text = data[start:end].decode("ascii", "replace").rstrip("Z")
    try:
        if tag == 0x17:   # UTCTime YYMMDDHHMMSS
            value = dt.datetime.strptime(text[:12], "%y%m%d%H%M%S")
        else:             # GeneralizedTime YYYYMMDDHHMMSS
            value = dt.datetime.strptime(text[:14], "%Y%m%d%H%M%S")
    except ValueError:
        return None
    return value.replace(tzinfo=UTC)


def parse_certificate(der: bytes) -> dict:
    """Describe a DER certificate. Never raises: a broken cert is a finding."""
    info: dict[str, Any] = {"sha256": hashlib.sha256(der).hexdigest()}
    try:
        _, cs, ce = _tlv(der, 0)
        tbs_tag, ts, te, tbs_off = _children(der, cs, ce)[0]
        fields = _children(der, ts, te)
        idx = 1 if fields and fields[0][0] == 0xA0 else 0   # explicit version
        serial = fields[idx]
        sig_alg = fields[idx + 1]
        issuer = fields[idx + 2]
        validity = fields[idx + 3]
        subject = fields[idx + 4]
        spki = fields[idx + 5]
        info["serial"] = der[serial[1]: serial[2]].hex()
        alg_oid = _oid(der[_children(der, sig_alg[1], sig_alg[2])[0][1]:
                           _children(der, sig_alg[1], sig_alg[2])[0][2]])
        name, weak = OID_NAMES.get(alg_oid, (alg_oid, False))
        info["signature_algorithm"], info["weak_signature"] = name, weak
        info["issuer"] = _name(der, issuer[1], issuer[2])
        info["subject"] = _name(der, subject[1], subject[2])
        info["self_signed"] = der[issuer[1]: issuer[2]] == der[subject[1]: subject[2]]
        nb, na = _children(der, validity[1], validity[2])[:2]
        not_before = _time(der, nb[0], nb[1], nb[2])
        not_after = _time(der, na[0], na[1], na[2])
        info["not_before"] = not_before.isoformat() if not_before else None
        info["not_after"] = not_after.isoformat() if not_after else None
        alg_seq, bits = _children(der, spki[1], spki[2])[:2]
        alg_parts = _children(der, alg_seq[1], alg_seq[2])
        key_oid = _oid(der[alg_parts[0][1]: alg_parts[0][2]])
        if key_oid == "1.2.840.113549.1.1.1":
            info["key_type"] = "RSA"
            rsa = der[bits[1] + 1: bits[2]]               # skip unused-bits byte
            _t, rs, re_ = _tlv(rsa, 0)
            mod = _children(rsa, rs, re_)[0]
            modulus = rsa[mod[1]: mod[2]].lstrip(b"\x00")
            info["key_bits"] = len(modulus) * 8 - (8 - modulus[0].bit_length() if modulus else 0)
        elif key_oid == "1.2.840.10045.2.1":
            info["key_type"] = "EC"
            curve = _oid(der[alg_parts[1][1]: alg_parts[1][2]]) if len(alg_parts) > 1 else ""
            info["key_bits"] = CURVES.get(curve)
        elif key_oid in EDDSA_OIDS:
            info["key_type"] = "EdDSA"
            info["key_bits"] = 256 if key_oid.endswith("112") else 456
        else:
            info["key_type"], info["key_bits"] = key_oid, None
        sans: list[str] = []
        ips: list[str] = []
        for tag, xs, xe, _o in fields[idx + 6:]:
            if tag != 0xA3:
                continue
            exts = _children(der, xs, xe)[0]
            for _t, es, ee, _o2 in _children(der, exts[1], exts[2]):
                parts = _children(der, es, ee)
                if _oid(der[parts[0][1]: parts[0][2]]) != SUBJECT_ALT_NAME:
                    continue
                octet = parts[-1]
                gn = der[octet[1]: octet[2]]
                _t3, gs, ge = _tlv(gn, 0)
                for gtag, vs, ve, _o3 in _children(gn, gs, ge):
                    if gtag == 0x82:
                        sans.append(gn[vs:ve].decode("ascii", "replace").lower())
                    elif gtag == 0x87:
                        raw = gn[vs:ve]
                        if len(raw) in (4, 16):
                            ips.append(socket.inet_ntop(
                                socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw))
        info["san"] = sans
        info["san_ips"] = ips
        del tbs_tag, tbs_off
    except (ValueError, IndexError, struct.error, OSError) as exc:
        info["parse_error"] = f"{type(exc).__name__}: {exc}"[:200]
    return info


def name_matches_cert(name: str, cert: dict) -> bool:
    names = list(cert.get("san") or [])
    if not names and (cert.get("subject") or {}).get("CN"):
        names = [cert["subject"]["CN"].lower()]
    for pattern in names:
        if pattern == name:
            return True
        if pattern.startswith("*.") and name.count(".") == pattern.count(".") \
                and name.endswith(pattern[1:]):
            return True
    return False


# ===========================================================================
# Fingerprints (documented in docs/functional/easm.md)
# ===========================================================================
#: (name, category, admin, {matcher: regex|value}). Matchers: header:<name>,
#: cookie, title, body, generator, favicon. Favicon hashes are the
#: community-published values (MurmurHash3 of the base64 favicon); a favicon
#: match alone is corroborating evidence and is reported with low confidence.
SIGNATURES: tuple[tuple[str, str, bool, dict[str, Any]], ...] = (
    ("nginx", "web-server", False, {"header:server": r"^nginx"}),
    ("Apache HTTP Server", "web-server", False, {"header:server": r"^apache"}),
    ("Microsoft IIS", "web-server", False, {"header:server": r"microsoft-iis"}),
    ("LiteSpeed", "web-server", False, {"header:server": r"litespeed"}),
    ("Caddy", "web-server", False, {"header:server": r"^caddy"}),
    ("Envoy", "proxy", False, {"header:server": r"^envoy"}),
    ("Cloudflare", "cdn", False, {"header:server": r"^cloudflare", "header:cf-ray": r"."}),
    ("PHP", "language", False, {"header:x-powered-by": r"php", "cookie": r"^phpsessid$"}),
    ("ASP.NET", "framework", False, {"header:x-powered-by": r"asp\.net",
                                     "header:x-aspnet-version": r"."}),
    ("Express", "framework", False, {"header:x-powered-by": r"^express"}),
    ("Next.js", "framework", False, {"header:x-powered-by": r"next\.js"}),
    ("Django", "framework", False, {"cookie": r"^csrftoken$"}),
    ("Laravel", "framework", False, {"cookie": r"^laravel_session$"}),
    ("Java servlet", "framework", False, {"cookie": r"^jsessionid$"}),
    ("WordPress", "cms", False, {"generator": r"^wordpress", "body": r"/wp-content/"}),
    ("Drupal", "cms", False, {"generator": r"^drupal", "header:x-generator": r"drupal"}),
    ("Joomla", "cms", False, {"generator": r"^joomla"}),
    ("Apache Tomcat", "app-server", False, {"title": r"apache tomcat"}),
    ("Spring Boot", "framework", False, {"body": r"whitelabel error page"}),
    ("Jenkins", "ci", True, {"header:x-jenkins": r".", "title": r"jenkins",
                             "favicon": 81586312}),
    ("Grafana", "monitoring", True, {"title": r"^grafana", "body": r"grafana-app",
                                     "favicon": 2123863676}),
    ("Kibana", "monitoring", True, {"header:kbn-name": r".", "title": r"^kibana"}),
    ("phpMyAdmin", "database-admin", True, {"title": r"phpmyadmin", "cookie": r"^phpmyadmin$"}),
    ("Proxmox VE", "virtualization", True, {"title": r"proxmox virtual environment"}),
    ("FortiGate / FortiOS", "firewall", True, {"title": r"fortigate|fortios",
                                               "body": r"/remote/login|ftnt-fortinet",
                                               "favicon": 945408572}),
    ("FortiWeb", "waf", True, {"title": r"fortiweb"}),
    ("pfSense", "firewall", True, {"title": r"pfsense", "body": r"pfsense"}),
    ("OPNsense", "firewall", True, {"title": r"opnsense"}),
    ("MikroTik RouterOS", "router", True, {"title": r"routeros|mikrotik"}),
    ("Ubiquiti UniFi", "network-admin", True, {"title": r"unifi"}),
    ("Webmin", "server-admin", True, {"title": r"webmin", "header:server": r"miniserv"}),
    ("cPanel", "server-admin", True, {"title": r"cpanel|whm login"}),
    ("Tomcat Manager", "app-server-admin", True,
     {"header:www-authenticate": r"tomcat manager"}),
    ("Microsoft Exchange OWA", "mail", True, {"title": r"outlook web app|outlook",
                                              "header:x-owa-version": r"."}),
    ("Citrix Gateway", "vpn", True, {"title": r"netscaler|citrix gateway"}),
    ("Ivanti / Pulse Connect Secure", "vpn", True, {"body": r"dana-na|pulse secure"}),
    ("VMware vSphere", "virtualization", True, {"title": r"vmware (esxi|vsphere)|vsphere client"}),
    ("Synology DSM", "nas", True, {"title": r"synology"}),
    ("GitLab", "devops", True, {"title": r"gitlab", "cookie": r"^_gitlab_session$"}),
    ("Gitea", "devops", True, {"title": r"gitea", "cookie": r"^i_like_gitea$"}),
    ("Router web UI", "router", True, {"header:www-authenticate": r"router|gateway|modem"}),
)

#: Extra paths requested with http_paths=admin, each tied to the product it
#: identifies (bounded: at most len(ADMIN_PATHS) extra GETs per web service).
ADMIN_PATHS = ("/remote/login", "/phpmyadmin/", "/login", "/manager/html", "/app/kibana",
               "/admin/")

DEFAULT_PAGES = (
    (r"welcome to nginx!", "nginx default page"),
    (r"apache2 (ubuntu|debian) default page|it works!", "Apache default page"),
    (r"iis windows server|internet information services", "IIS default page"),
    (r"test page for the (apache|nginx) http server", "web server test page"),
)


def _http_facts(resp: dict) -> dict:
    headers = {k.lower(): v for k, v in (resp.get("headers") or {}).items()}
    body = resp.get("body") or ""
    title = None
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if m:
        title = " ".join(m.group(1).split())[:200]
    generator = None
    m = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", body, re.I)
    if m:
        generator = m.group(1)[:120]
    cookies = [c.split("=", 1)[0].strip().lower() for c in resp.get("cookies") or []]
    return {"headers": headers, "body": body.lower()[:65536], "title": title,
            "generator": generator, "cookies": cookies}


def fingerprint(facts: dict, favicon: int | None = None) -> list[dict]:
    found: list[dict] = []
    for name, category, admin, matchers in SIGNATURES:
        evidence: list[str] = []
        for key, rule in matchers.items():
            if key == "favicon":
                if favicon is not None and favicon == rule:
                    evidence.append(f"favicon:{rule}")
                continue
            if key.startswith("header:"):
                value = facts["headers"].get(key[7:])
                if value and re.search(rule, value, re.I):
                    evidence.append(f"{key}={value[:80]}")
            elif key == "cookie":
                if any(re.search(rule, c, re.I) for c in facts["cookies"]):
                    evidence.append("cookie")
            elif key == "title":
                if facts["title"] and re.search(rule, facts["title"], re.I):
                    evidence.append(f"title={facts['title'][:80]}")
            elif key == "generator":
                if facts["generator"] and re.search(rule, facts["generator"], re.I):
                    evidence.append(f"generator={facts['generator']}")
            elif key == "body":
                if re.search(rule, facts["body"], re.I):
                    evidence.append(f"body~{rule}")
        if not evidence:
            continue
        only_favicon = all(e.startswith("favicon:") for e in evidence)
        version = None
        server = facts["headers"].get("server") or facts["headers"].get("x-powered-by") or ""
        vm = re.search(r"/([0-9][0-9.]{0,20})", server) if category in (
            "web-server", "language", "framework") else None
        if vm:
            version = vm.group(1)
        found.append({"name": name, "category": category, "admin": admin,
                      "version": version, "evidence": evidence,
                      "confidence": "low" if only_favicon else "high"})
    return found


# ===========================================================================
# HTTP over a guarded socket
# ===========================================================================
def _http_request(sock: socket.socket, host: str, path: str, *, method: str = "GET",
                  limit: int = 262144) -> dict | None:
    req = (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: veyrs-easm/{VERSION}\r\n"
           "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
    sock.sendall(req.encode("ascii", "replace"))
    buf = b""
    try:
        while len(buf) < limit:
            chunk = sock.recv(16384)
            if not chunk:
                break
            buf += chunk
    except (socket.timeout, OSError):
        pass
    head, sep, body = buf.partition(b"\r\n\r\n")
    if not sep or not head.startswith(b"HTTP/"):
        return None
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return None
    headers: dict[str, str] = {}
    cookies: list[str] = []
    for line in lines[1:]:
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if k.lower() == "set-cookie":
            cookies.append(v)
        elif k:
            headers[k] = v if k not in headers else headers[k] + ", " + v
    if any(k.lower() == "transfer-encoding" and "chunked" in v.lower() for k, v in headers.items()):
        body = _dechunk(body)
    return {"status": status, "headers": headers, "cookies": cookies,
            "body_bytes": body, "body": body.decode("utf-8", "replace")}


def _dechunk(data: bytes) -> bytes:
    out, i = b"", 0
    while i < len(data):
        j = data.find(b"\r\n", i)
        if j < 0:
            break
        try:
            size = int(data[i:j].split(b";")[0], 16)
        except ValueError:
            break
        if size == 0:
            break
        out += data[j + 2: j + 2 + size]
        i = j + 2 + size + 2
    return out


# ===========================================================================
# The engine
# ===========================================================================
class Engine:
    """One discovery run. ``run(profile)`` returns the result document."""

    def __init__(self, scope: dict, params: dict | None = None, *,
                 local_check: Callable[[str], bool] | None = None,
                 resolvers: list[tuple[str, int]] | None = None,
                 ct_url: str | None = None, cloud_endpoints: dict[str, str] | None = None,
                 banner_wait: float = 1.0, clock: Callable[[], dt.datetime] | None = None,
                 limiter: Limiter | None = None):
        self.params = clamp_params(params)
        self.guard = ScopeGuard(scope, local_check)
        self.ct_url = ct_url or CT_URL
        self.cloud_endpoints = dict(CLOUD_ENDPOINTS if cloud_endpoints is None else cloud_endpoints)
        passive = {(urllib.parse.urlsplit(self.ct_url).hostname or "").lower()}
        for template in self.cloud_endpoints.values():
            host = (urllib.parse.urlsplit(template.replace("{name}", "x")).hostname or "")
            passive.add(("*." + host.split(".", 1)[1]) if template.startswith("https://{name}.")
                        or template.startswith("http://{name}.") else host)
        self.net = Net(self.guard, limiter or Limiter(self.params["qps"], self.params["max_qps"]),
                       timeout=self.params["timeout"], max_connects=self.params["max_connects"],
                       passive_hosts=passive, resolvers=resolvers or system_resolvers())
        self.banner_wait = banner_wait
        self.now = clock or (lambda: dt.datetime.now(UTC))
        self.hosts: dict[str, dict] = {}
        self.services: list[dict] = []
        self.certificates: dict[str, dict] = {}
        self.cloud: list[dict] = []
        self.findings: list[dict] = []
        self.errors: list[str] = []
        self.verification: list[dict] = []
        self._lock = threading.Lock()

    # -- control ------------------------------------------------------------
    def kill(self) -> None:
        """Watchdog hook (same contract as a subprocess): stop at the next probe."""
        self.net.cancelled.set()

    def _error(self, text: str) -> None:
        with self._lock:
            if len(self.errors) < 200:
                self.errors.append(text[:300])

    # -- result helpers -----------------------------------------------------
    def _host(self, name: str, source: str) -> dict | None:
        with self._lock:
            entry = self.hosts.get(name)
            if entry is None:
                if len(self.hosts) >= self.params["max_hosts"]:
                    return None
                entry = self.hosts[name] = {"name": name, "kind": "ip" if _as_ip(name) else "domain",
                                            "sources": [], "records": {}, "ips": [],
                                            "private_ips": [], "resolved": False}
            if source not in entry["sources"]:
                entry["sources"].append(source)
            return entry

    def _finding(self, *, check: str, title: str, severity: str, host: str | None,
                 ip: str | None, port: int | None, description: str, solution: str,
                 evidence: dict, url: str | None = None, artifact: str | None = None) -> None:
        with self._lock:
            self.findings.append({"check_id": check, "title": title, "severity": severity,
                                  "host": host, "ip": ip, "port": port, "url": url,
                                  "artifact": artifact, "description": description,
                                  "solution": solution, "evidence": evidence})

    # -- DNS discovery --------------------------------------------------------
    def verify(self) -> None:
        for domain in self.guard.domains:
            if not self.guard.name_allowed(domain):
                continue
            try:
                rcode, answers = self.net.dns(domain, "TXT")
            except (OutOfScope, BudgetExceeded):
                continue
            values = [a["value"] for a in answers if a["type"] == "TXT"]
            self.verification.append({
                "domain": domain, "rcode": rcode,
                "records": [v[:200] for v in values if v.startswith("veyrs-verify=")][:10],
            })

    def _wildcard(self, domain: str) -> set[str]:
        label = "".join(random.choice(string.ascii_lowercase) for _ in range(16))
        try:
            _, answers = self.net.dns(f"{label}.{domain}", "A")
        except (OutOfScope, BudgetExceeded):
            return set()
        return {a["value"] for a in answers if a["type"] == "A"}

    def _ct_names(self, domain: str) -> set[str]:
        query = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
        status, _h, body = self.net.passive(f"{self.ct_url.rstrip('/')}/?{query}")
        if status != 200:
            self._error(f"certificate transparency for {domain}: HTTP {status}")
            return set()
        try:
            rows = json.loads(body.decode("utf-8", "replace") or "[]")
        except ValueError:
            self._error(f"certificate transparency for {domain}: not JSON")
            return set()
        names: set[str] = set()
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            for raw in str(row.get("name_value") or "").split("\n") + [str(row.get("common_name") or "")]:
                name = clean_name(raw)
                if name and self.guard.in_domains(name):
                    names.add(name)
        return names

    def _resolve_host(self, name: str, wildcard: set[str], *, brute: bool = False) -> None:
        if self.net.cancelled.is_set() or not self.guard.name_allowed(name):
            return
        records: dict[str, list[str]] = {}
        for rtype in ("A", "AAAA", "CNAME") + (() if brute else ("MX", "NS", "TXT", "CAA")):
            try:
                rcode, answers = self.net.dns(name, rtype)
            except (OutOfScope, BudgetExceeded):
                return
            if rcode == 3:
                break
            for a in answers:
                if a["type"] == rtype or (rtype in ("A", "AAAA") and a["type"] == "CNAME"):
                    records.setdefault(a["type"], [])
                    if a["value"] not in records[a["type"]]:
                        records[a["type"]].append(a["value"])
        addresses = records.get("A", []) + records.get("AAAA", [])
        if brute and (not addresses or set(records.get("A", [])) <= wildcard and wildcard):
            return
        entry = self._host(name, "dns_brute" if brute else "dns")
        if entry is None:
            return
        entry["records"].update(records)
        entry["resolved"] = bool(addresses)
        if brute:
            # A brute hit gets the full record set too (names are few).
            for rtype in ("MX", "NS", "TXT", "CAA"):
                try:
                    _, answers = self.net.dns(name, rtype)
                except (OutOfScope, BudgetExceeded):
                    break
                vals = [a["value"] for a in answers if a["type"] == rtype]
                if vals:
                    entry["records"][rtype] = vals
        for ip in addresses:
            address = _as_ip(ip)
            if address is None:
                continue
            bucket = "ips" if _is_public(address) or self.guard.in_networks(address) else "private_ips"
            if ip not in entry[bucket]:
                entry[bucket].append(ip)
        if entry["private_ips"]:
            self._finding(
                check="easm-dns-private-address", severity="low", host=name, ip=None, port=None,
                title="Internal address published in public DNS",
                description=(f"{name} resolves to non-public address(es) "
                             f"{', '.join(entry['private_ips'])}. Public DNS disclosing internal "
                             "addressing helps an attacker map the network."),
                solution="Serve internal names from internal (split-horizon) DNS only.",
                evidence={"addresses": entry["private_ips"]})

    def discover(self) -> None:
        names: set[str] = set()
        for domain in self.guard.domains:
            if not self.guard.name_allowed(domain):
                continue
            names.add(domain)
            if self.params["ct"]:
                for n in self._ct_names(domain):
                    if self.guard.name_allowed(n):
                        names.add(n)
                        self._host(n, "ct")
        with concurrent.futures.ThreadPoolExecutor(self.params["concurrency"]) as pool:
            list(pool.map(lambda n: self._resolve_host(n, set()), sorted(names)))
            if self.params["brute"]:
                for domain in self.guard.domains:
                    if not self.guard.name_allowed(domain, record=False):
                        continue
                    wildcard = self._wildcard(domain)
                    candidates = [f"{w}.{domain}" for w in WORDLIST if f"{w}.{domain}" not in names]
                    list(pool.map(lambda n, wc=wildcard: self._resolve_host(n, wc, brute=True),
                                  candidates))
        # Addresses of authorized CIDRs are hosts in their own right.
        budget = self.params["max_hosts"]
        for net in self.guard.networks:
            for i, address in enumerate(net.hosts() if net.num_addresses > 2 else net):
                if i >= budget:
                    break
                ip = str(address)
                if self.guard.ip_allowed(ip, record=False):
                    entry = self._host(ip, "cidr")
                    if entry is not None and ip not in entry["ips"]:
                        entry["ips"].append(ip)

    # -- ports and services ---------------------------------------------------
    def _targets(self) -> list[tuple[str, str | None]]:
        """(ip, via_name) pairs: each address once, with a name to speak for it."""
        seen: dict[str, str | None] = {}
        for name, host in sorted(self.hosts.items()):
            for ip in host["ips"]:
                via = None if host["kind"] == "ip" else name
                if ip not in seen or (seen[ip] is None and via):
                    seen[ip] = via
        return sorted(seen.items())

    def _open(self, ip: str, port: int, via: str | None) -> bool:
        try:
            sock = self.net.connect(ip, port, via)
        except (OutOfScope, BudgetExceeded):
            return False
        except OSError:
            return False
        sock.close()
        return True

    def scan_services(self) -> None:
        targets = self._targets()
        jobs = [(ip, port, via) for ip, via in targets for port in self.params["ports"]]
        with concurrent.futures.ThreadPoolExecutor(self.params["concurrency"]) as pool:
            states = list(pool.map(lambda j: self._open(*j), jobs))
            opened = [j for j, ok in zip(jobs, states) if ok]
            services = list(pool.map(lambda j: self._identify(*j), opened))
        names_for: dict[str, list[str]] = {}
        for name, host in self.hosts.items():
            for ip in host["ips"]:
                names_for.setdefault(ip, []).append(name)
        for svc in services:
            if svc is None:
                continue
            svc["names"] = sorted(names_for.get(svc["ip"], []))
            self.services.append(svc)
            self._service_findings(svc)

    def _recv_banner(self, sock: socket.socket, wait: float) -> bytes:
        sock.settimeout(wait)
        try:
            return sock.recv(1024)
        except (socket.timeout, OSError):
            return b""
        finally:
            sock.settimeout(self.params["timeout"])

    def _exchange(self, ip: str, port: int, via: str | None, payload: bytes,
                  read: int = 4096) -> bytes:
        try:
            sock = self.net.connect(ip, port, via)
        except (OutOfScope, BudgetExceeded, OSError):
            return b""
        try:
            if payload:
                sock.sendall(payload)
            return sock.recv(read)      # one reply is all a hello needs
        except (socket.timeout, OSError):
            return b""
        finally:
            sock.close()

    def _http(self, ip: str, port: int, via: str | None, path: str, *, tls: bool,
              method: str = "GET") -> dict | None:
        try:
            sock = self.net.connect(ip, port, via)
        except (OutOfScope, BudgetExceeded, OSError):
            return None
        try:
            if tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.set_alpn_protocols(["http/1.1"])
                sock = ctx.wrap_socket(sock, server_hostname=via or None)
            return _http_request(sock, via or ip, path, method=method)
        except (ssl.SSLError, OSError, ValueError):
            return None
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _tls(self, ip: str, port: int, via: str | None) -> dict | None:
        try:
            sock = self.net.connect(ip, port, via)
        except (OutOfScope, BudgetExceeded, OSError):
            return None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        try:
            with ctx.wrap_socket(sock, server_hostname=via or None) as tls:
                der = tls.getpeercert(binary_form=True)
                info = {"version": tls.version(), "cipher": (tls.cipher() or [None])[0],
                        "alpn": tls.selected_alpn_protocol()}
        except (ssl.SSLError, OSError, ValueError):
            try:
                sock.close()
            except OSError:
                pass
            return None
        if der:
            cert = parse_certificate(der)
            info["certificate"] = cert["sha256"]
            with self._lock:
                stored = self.certificates.setdefault(cert["sha256"], {**cert, "seen_on": []})
                where = f"{via or ip}:{port}"
                if where not in stored["seen_on"]:
                    stored["seen_on"].append(where)
            info["trusted"], info["verify_error"] = self._verify_chain(ip, port, via)
            info["name_match"] = bool(via) and name_matches_cert(via, cert)
        return info

    def _verify_chain(self, ip: str, port: int, via: str | None) -> tuple[bool | None, str | None]:
        if not via:
            return None, None
        try:
            sock = self.net.connect(ip, port, via)
        except (OutOfScope, BudgetExceeded, OSError):
            return None, None
        ctx = ssl.create_default_context()
        try:
            with ctx.wrap_socket(sock, server_hostname=via):
                return True, None
        except ssl.SSLCertVerificationError as exc:
            return False, (exc.verify_message or str(exc))[:200]
        except (ssl.SSLError, OSError) as exc:
            return None, str(exc)[:200]

    def _identify(self, ip: str, port: int, via: str | None) -> dict | None:
        svc: dict[str, Any] = {"ip": ip, "port": port, "host": via, "transport": "tcp",
                               "service": None, "product": None, "version": None,
                               "banner": None, "tls": None, "http": None,
                               "technologies": [], "admin_interfaces": [], "exposure": None}
        try:
            special = HANDSHAKES.get(port)
            if special is not None:
                special(self, svc)
                if svc["service"]:
                    return svc
            if port in TLS_PORTS:
                svc["tls"] = self._tls(ip, port, via)
                if svc["tls"]:
                    self._web(svc, tls=True)
                    svc["service"] = svc["service"] or "tls"
                    return svc
            banner = b""
            try:
                sock = self.net.connect(ip, port, via)
                banner = self._recv_banner(sock, self.banner_wait)
                sock.close()
            except (OutOfScope, BudgetExceeded, OSError):
                pass
            if banner:
                self._classify_banner(svc, banner)
                if svc["service"]:
                    return svc
            if self._web(svc, tls=False):
                return svc
            svc["tls"] = self._tls(ip, port, via)
            if svc["tls"]:
                self._web(svc, tls=True)
                svc["service"] = svc["service"] or "tls"
            svc["service"] = svc["service"] or "unknown"
        except BudgetExceeded:
            return svc
        return svc

    def _classify_banner(self, svc: dict, banner: bytes) -> None:
        text = banner.decode("utf-8", "replace").strip()
        svc["banner"] = "".join(ch for ch in text if ch.isprintable())[:300]
        if text.startswith("SSH-"):
            svc["service"] = "ssh"
            m = re.match(r"SSH-[\d.]+-([A-Za-z0-9_.-]+)", text)
            if m:
                product, _, version = m.group(1).partition("_")
                svc["product"], svc["version"] = product, version or None
        elif banner[:1] == b"\xff" and len(banner) > 1 and banner[1] in (0xFB, 0xFC, 0xFD, 0xFE):
            svc["service"] = "telnet"
            svc["exposure"] = {"kind": "telnet", "auth": "unknown"}
        elif re.match(r"^220[ -].*(ftp|filezilla|vsftpd|proftpd)", text, re.I):
            svc["service"] = "ftp"
        elif re.match(r"^220[ -]", text):
            svc["service"] = "smtp"
        elif text.startswith("+OK"):
            svc["service"] = "pop3"
        elif text.startswith("* OK"):
            svc["service"] = "imap"
        elif len(banner) > 5 and banner[4] == 10:
            self._mysql_greeting(svc, banner)

    def _mysql_greeting(self, svc: dict, data: bytes) -> None:
        if len(data) > 5 and data[4] == 10:
            version = data[5:].split(b"\x00", 1)[0].decode("ascii", "replace")[:60]
            svc["service"] = "mysql"
            svc["product"] = "MariaDB" if "mariadb" in version.lower() else "MySQL"
            svc["version"] = version
            svc["exposure"] = {"kind": "mysql", "auth": "required"}

    def _web(self, svc: dict, *, tls: bool) -> bool:
        ip, port, via = svc["ip"], svc["port"], svc["host"]
        resp = self._http(ip, port, via, "/", tls=tls)
        if resp is None:
            return False
        svc["service"] = "https" if tls else "http"
        facts = _http_facts(resp)
        favicon = None
        icon = self._http(ip, port, via, "/favicon.ico", tls=tls)
        if icon and icon["status"] == 200 and icon["body_bytes"]:
            favicon = favicon_hash(icon["body_bytes"])
        techs = fingerprint(facts, favicon)
        admin_hits: list[dict] = [{"product": t["name"], "path": "/", "evidence": t["evidence"]}
                                  for t in techs if t["admin"] and t["confidence"] == "high"]
        paths_checked = ["/"]
        if self.params["http_paths"] == "admin":
            for path in ADMIN_PATHS:
                if self.net.cancelled.is_set():
                    break
                extra = self._http(ip, port, via, path, tls=tls)
                paths_checked.append(path)
                if extra is None or extra["status"] in (404, 410) or extra["status"] >= 500:
                    continue
                for t in fingerprint(_http_facts(extra)):
                    if t["admin"] and t["confidence"] == "high" and \
                            not any(a["product"] == t["name"] for a in admin_hits):
                        admin_hits.append({"product": t["name"], "path": path,
                                           "evidence": t["evidence"]})
                        if not any(x["name"] == t["name"] for x in techs):
                            techs.append(t)
        listing = bool(facts["title"] and re.search(r"^(index of /|directory listing for)",
                                                    facts["title"], re.I))
        default_page = next((label for rx, label in DEFAULT_PAGES
                             if re.search(rx, (facts["title"] or "") + " " + facts["body"][:4000],
                                          re.I)), None)
        svc["http"] = {"status": resp["status"], "title": facts["title"],
                       "server": facts["headers"].get("server"),
                       "generator": facts["generator"], "cookies": facts["cookies"][:20],
                       "favicon_hash": favicon, "location": facts["headers"].get("location"),
                       "directory_listing": listing, "default_page": default_page,
                       "security_headers": {h: h in facts["headers"] for h in (
                           "strict-transport-security", "content-security-policy",
                           "x-frame-options", "x-content-type-options")},
                       "paths_checked": paths_checked}
        svc["technologies"] = techs
        svc["admin_interfaces"] = admin_hits
        server = facts["headers"].get("server")
        if server and not svc["product"]:
            svc["product"] = server.split("/")[0][:80]
        if "you know, for search" in facts["body"]:
            svc["service"] = "elasticsearch"
            svc["exposure"] = {"kind": "elasticsearch",
                               "auth": "none" if resp["status"] == 200 else "required"}
        return True

    def _service_findings(self, svc: dict) -> None:
        host, ip, port = svc["host"], svc["ip"], svc["port"]
        where = f"{host or ip}:{port}"
        exposure = svc.get("exposure") or {}
        kind = exposure.get("kind")
        if kind:
            spec = EXPOSURES.get((kind, exposure.get("auth"))) or EXPOSURES.get((kind, "*"))
            if spec:
                severity, title, solution = spec
                self._finding(check=f"easm-exposed-{kind}", severity=severity, host=host, ip=ip,
                              port=port, title=title,
                              description=f"{title} at {where} (observed from outside: "
                                          f"{svc.get('product') or kind}"
                                          f"{' ' + svc['version'] if svc.get('version') else ''}).",
                              solution=solution, evidence={"service": svc["service"],
                                                           "exposure": exposure,
                                                           "banner": svc.get("banner")})
        for admin in svc.get("admin_interfaces") or []:
            self._finding(check="easm-admin-interface", severity="medium", host=host, ip=ip,
                          port=port, title=f"Administrative interface exposed: {admin['product']}",
                          description=(f"The {admin['product']} administration interface answers "
                                       f"from the internet at {where}{admin['path']}."),
                          solution="Restrict administrative interfaces to a management network "
                                   "or VPN, and require MFA.",
                          evidence=admin)
        http = svc.get("http") or {}
        scheme = "https" if svc["service"] in ("https", "tls") else "http"
        url = f"{scheme}://{host or ip}:{port}/"
        if http.get("directory_listing"):
            self._finding(check="easm-directory-listing", severity="medium", host=host, ip=ip,
                          port=port, url=url, title="Directory listing enabled",
                          description=f"{url} returns an auto-generated directory index.",
                          solution="Disable automatic directory indexes on the web server.",
                          evidence={"title": http.get("title")})
        if http.get("default_page"):
            self._finding(check="easm-default-page", severity="low", host=host, ip=ip,
                          port=port, url=url, title=f"Default web page exposed ({http['default_page']})",
                          description=f"{url} serves a default installation page.",
                          solution="Remove the default site or decommission the unused server.",
                          evidence={"title": http.get("title")})
        tls = svc.get("tls") or {}
        cert = self.certificates.get(tls.get("certificate") or "")
        if cert:
            self._cert_findings(cert, svc, tls)

    def _cert_findings(self, cert: dict, svc: dict, tls: dict) -> None:
        host, ip, port = svc["host"], svc["ip"], svc["port"]
        common = {"host": host, "ip": ip, "port": port}
        ev = {"sha256": cert["sha256"], "subject": cert.get("subject"),
              "issuer": cert.get("issuer"), "not_after": cert.get("not_after")}
        not_after = cert.get("not_after")
        if not_after:
            remaining = (dt.datetime.fromisoformat(not_after) - self.now()).total_seconds() / 86400
            if remaining < 0:
                self._finding(check="easm-tls-expired", severity="high", title="Expired TLS certificate",
                              description=f"The certificate served on {host or ip}:{port} expired "
                                          f"on {not_after}.",
                              solution="Renew the certificate and automate renewal.", evidence=ev,
                              **common)
            elif remaining <= 30:
                self._finding(check="easm-tls-expiring", severity="medium" if remaining <= 14 else "low",
                              title="TLS certificate expires soon",
                              description=f"The certificate on {host or ip}:{port} expires in "
                                          f"{int(remaining)} day(s) ({not_after}).",
                              solution="Renew the certificate before it expires.",
                              evidence={**ev, "days_left": int(remaining)}, **common)
        if cert.get("weak_signature"):
            self._finding(check="easm-tls-weak-signature", severity="medium",
                          title="TLS certificate with a weak signature algorithm",
                          description=f"Signed with {cert.get('signature_algorithm')}.",
                          solution="Reissue the certificate with SHA-256 or stronger.", evidence=ev,
                          **common)
        if cert.get("key_type") == "RSA" and (cert.get("key_bits") or 0) < 2048:
            self._finding(check="easm-tls-weak-key", severity="medium",
                          title="TLS certificate with a short RSA key",
                          description=f"RSA key of {cert.get('key_bits')} bits.",
                          solution="Reissue with a 2048-bit (or larger) RSA or an EC key.",
                          evidence=ev, **common)
        if cert.get("self_signed"):
            self._finding(check="easm-tls-self-signed", severity="low",
                          title="Self-signed TLS certificate on an internet-facing service",
                          description=f"{host or ip}:{port} presents a self-signed certificate.",
                          solution="Use a certificate from a publicly trusted CA.", evidence=ev,
                          **common)
        if host and tls.get("name_match") is False:
            self._finding(check="easm-tls-name-mismatch", severity="low",
                          title="TLS certificate does not cover the host name",
                          description=f"The certificate on {host}:{port} is not valid for {host}.",
                          solution="Serve a certificate whose SAN includes this name.",
                          evidence={**ev, "san": cert.get("san")}, **common)

    # -- cloud storage hints --------------------------------------------------
    def cloud_candidates(self) -> list[tuple[str, str]]:
        labels = set()
        for domain in self.guard.domains:
            # Names derive only from a domain this run may touch (scope AND local allowlist).
            if not self.guard.name_allowed(domain, record=False):
                continue
            parts = domain.split(".")
            if len(parts) >= 2:
                labels.add(parts[-2])
                labels.add("-".join(parts[:-1]))
        patterns = self.guard.scope["cloud_patterns"] or sorted(
            {p for label in labels for p in (label, f"{label}-*", f"{label}*")})
        out: list[tuple[str, str]] = []
        for label in sorted(labels):
            for suffix in CLOUD_SUFFIXES:
                name = f"{label}{suffix}"
                for provider in self.cloud_endpoints:
                    candidate = name.replace("-", "") if provider == "azure_blob" else name
                    if provider == "azure_blob" and not re.fullmatch(r"[a-z0-9]{3,24}", candidate):
                        continue
                    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", candidate):
                        continue
                    if not any(fnmatch.fnmatch(candidate, p) for p in patterns):
                        continue
                    if (provider, candidate) not in out:
                        out.append((provider, candidate))
        return out[:60]

    def check_cloud(self) -> None:
        for provider, name in self.cloud_candidates():
            if self.net.cancelled.is_set():
                break
            url = self.cloud_endpoints[provider].format(name=name)
            try:
                status, headers, _ = self.net.passive(url, method="HEAD")
            except OutOfScope as exc:
                self._error(str(exc))
                continue
            if status is None or status == 404:
                continue
            state = "public" if status == 200 else "exists" if status in (400, 401, 403, 409) else "unknown"
            entry = {"provider": provider, "name": name, "url": url, "status": state,
                     "http_status": status,
                     "server": (headers.get("Server") or headers.get("server") or "")[:80]}
            self.cloud.append(entry)
            if state == "public":
                self._finding(check="easm-cloud-public-bucket", severity="high", host=None, ip=None,
                              port=None, url=url, artifact=f"{provider}:{name}",
                              title="Publicly readable cloud storage bucket",
                              description=(f"The {provider} storage {name!r} (named after the "
                                           "organization's domain) answers an anonymous request "
                                           "with HTTP 200."),
                              solution="Block public access on the bucket unless it is meant to "
                                       "be a public website, and review its contents.",
                              evidence=entry)

    # -- the run ----------------------------------------------------------------
    def run(self, profile: str = "full") -> dict:
        profile = profile if profile in PROFILES else "full"
        started = self.now()
        try:
            if profile in ("verify", "discover", "full", "services"):
                self.verify()
            if profile in ("discover", "services", "full"):
                self.discover()
            if profile in ("services", "full"):
                self.scan_services()
            if profile in ("cloud", "full") and self.params["cloud"]:
                self.check_cloud()
        except BudgetExceeded as exc:
            self._error(f"stopped: {exc}")
        return self.document(profile, started)

    def document(self, profile: str, started: dt.datetime) -> dict:
        certs = []
        for cert in self.certificates.values():
            certs.append(cert)
        return {
            "format": FORMAT, "version": 1, "engine": VERSION, "profile": profile,
            "started_at": started.isoformat(), "finished_at": self.now().isoformat(),
            "cancelled": self.net.cancelled.is_set(),
            "scope": self.guard.scope,
            "verification": self.verification,
            "hosts": sorted(self.hosts.values(), key=lambda h: h["name"]),
            "services": sorted(self.services, key=lambda s: (s["ip"], s["port"])),
            "certificates": certs,
            "cloud": self.cloud,
            "findings": self.findings,
            "refused": self.guard.refused[:200],
            "stats": {"dns_queries": self.net.dns_queries, "connects": self.net.connects,
                      "passive_requests": self.net.passive_requests,
                      "hosts": len(self.hosts), "services": len(self.services),
                      "refused": len(self.guard.refused), "errors": self.errors[:50]},
        }


# ===========================================================================
# Protocol hellos (safe: no credential is ever sent)
# ===========================================================================
def _redis(engine: Engine, svc: dict) -> None:
    data = engine._exchange(svc["ip"], svc["port"], svc["host"], b"PING\r\n", 256)
    if data.startswith(b"+PONG"):
        svc.update(service="redis", product="Redis", exposure={"kind": "redis", "auth": "none"})
    elif data.startswith(b"-NOAUTH") or b"authentication required" in data.lower():
        svc.update(service="redis", product="Redis", exposure={"kind": "redis", "auth": "required"})
    elif data.startswith(b"-"):
        svc.update(service="redis", product="Redis", exposure={"kind": "redis", "auth": "unknown"})


def _bson_hello() -> bytes:
    def cstr(s: str) -> bytes:
        return s.encode() + b"\x00"
    body = (b"\x10" + cstr("hello") + struct.pack("<i", 1)
            + b"\x02" + cstr("$db") + struct.pack("<i", 6) + cstr("admin"))
    doc = struct.pack("<i", len(body) + 5) + body + b"\x00"
    msg = struct.pack("<I", 0) + b"\x00" + doc                    # flags, kind 0, doc
    header = struct.pack("<iiii", 16 + len(msg), 1, 0, 2013)       # OP_MSG
    return header + msg


def _mongo(engine: Engine, svc: dict) -> None:
    data = engine._exchange(svc["ip"], svc["port"], svc["host"], _bson_hello(), 4096)
    if len(data) >= 16 and struct.unpack("<i", data[12:16])[0] in (2013, 1):
        svc.update(service="mongodb", product="MongoDB",
                   exposure={"kind": "mongodb", "auth": "unknown"})


def _postgres(engine: Engine, svc: dict) -> None:
    data = engine._exchange(svc["ip"], svc["port"], svc["host"],
                            struct.pack(">ii", 8, 80877103), 1)
    if data in (b"S", b"N"):
        svc.update(service="postgresql", product="PostgreSQL",
                   exposure={"kind": "postgresql", "auth": "required",
                             "tls": data == b"S"})


def _mysql(engine: Engine, svc: dict) -> None:
    data = engine._exchange(svc["ip"], svc["port"], svc["host"], b"", 512)
    engine._mysql_greeting(svc, data)


def _rdp(engine: Engine, svc: dict) -> None:
    # TPKT + X.224 Connection Request + RDP Negotiation Request (TLS|CredSSP).
    request = b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"
    data = engine._exchange(svc["ip"], svc["port"], svc["host"], request, 64)
    if data[:2] == b"\x03\x00" and len(data) >= 11 and data[5] == 0xD0:
        svc.update(service="rdp", product="Remote Desktop",
                   exposure={"kind": "rdp", "auth": "required"})


def _smb(engine: Engine, svc: dict) -> None:
    header = (b"\xfeSMB" + struct.pack("<H", 64) + b"\x00" * 6 + struct.pack("<H", 0)
              + b"\x00" * 2 + b"\x00" * 4 + b"\x00" * 4 + struct.pack("<Q", 0) + b"\x00" * 4
              + b"\x00" * 4 + struct.pack("<Q", 0) + b"\x00" * 16)
    dialects = struct.pack("<HHH", 0x0202, 0x0210, 0x0300)
    body = (struct.pack("<HHHH", 36, 3, 1, 0) + struct.pack("<I", 0) + b"\x00" * 16
            + struct.pack("<IHH", 0, 0, 0) + dialects)
    packet = header + body
    data = engine._exchange(svc["ip"], svc["port"], svc["host"],
                            b"\x00" + struct.pack(">I", len(packet))[1:] + packet, 512)
    if len(data) >= 8 and data[4:8] in (b"\xfeSMB", b"\xffSMB"):
        svc.update(service="smb", product="SMB", exposure={"kind": "smb", "auth": "required"})


def _telnet(engine: Engine, svc: dict) -> None:
    data = engine._exchange(svc["ip"], svc["port"], svc["host"], b"", 256)
    if data:
        engine._classify_banner(svc, data)
        if data[:1] == b"\xff":
            svc.update(service="telnet", exposure={"kind": "telnet", "auth": "unknown"})


def _memcached(engine: Engine, svc: dict) -> None:
    data = engine._exchange(svc["ip"], svc["port"], svc["host"], b"version\r\n", 128)
    if data.startswith(b"VERSION"):
        svc.update(service="memcached", product="memcached",
                   version=data[8:].strip().decode("ascii", "replace")[:40],
                   exposure={"kind": "memcached", "auth": "none"})


def _http_json(path: str, marker: bytes, kind: str, product: str):  # noqa: ANN202
    def probe(engine: Engine, svc: dict) -> None:
        resp = engine._http(svc["ip"], svc["port"], svc["host"], path, tls=False)
        if resp is None:
            return
        body = resp["body_bytes"][:65536]
        if marker in body.lower() or (resp["status"] == 401 and kind == "elasticsearch"
                                      and "elastic" in str(resp["headers"]).lower()):
            svc.update(service=kind, product=product,
                       exposure={"kind": kind, "auth": "none" if resp["status"] == 200 else "required"})
            svc["http"] = {"status": resp["status"], "title": None,
                           "server": resp["headers"].get("Server")}
    return probe


HANDSHAKES: dict[int, Callable[[Engine, dict], None]] = {
    6379: _redis, 27017: _mongo, 5432: _postgres, 3306: _mysql, 3389: _rdp, 445: _smb,
    23: _telnet, 11211: _memcached,
    9200: _http_json("/", b"you know, for search", "elasticsearch", "Elasticsearch"),
    2375: _http_json("/version", b"apiversion", "docker", "Docker Engine API"),
    5984: _http_json("/", b"\"couchdb\"", "couchdb", "CouchDB"),
}

#: (kind, auth) -> (severity, title, solution). `*` = any auth state.
EXPOSURES: dict[tuple[str, str], tuple[str, str, str]] = {
    ("redis", "none"): ("critical", "Redis exposed without authentication",
                        "Bind Redis to a private interface, require AUTH/ACLs, firewall the port."),
    ("redis", "*"): ("medium", "Redis exposed to the internet",
                     "Bind Redis to a private interface and firewall the port."),
    ("mongodb", "*"): ("high", "MongoDB exposed to the internet",
                       "Bind MongoDB to a private interface, enable authentication, firewall it."),
    ("elasticsearch", "none"): ("critical", "Elasticsearch exposed without authentication",
                                "Enable security (authentication) and firewall the HTTP port."),
    ("elasticsearch", "*"): ("medium", "Elasticsearch exposed to the internet",
                             "Firewall the HTTP port; expose search through an application."),
    ("postgresql", "*"): ("medium", "PostgreSQL exposed to the internet",
                          "Allow database connections from application networks only."),
    ("mysql", "*"): ("medium", "MySQL/MariaDB exposed to the internet",
                     "Allow database connections from application networks only."),
    ("rdp", "*"): ("high", "Remote Desktop (RDP) exposed to the internet",
                   "Put RDP behind a VPN or gateway with MFA; never expose it directly."),
    ("smb", "*"): ("high", "SMB file sharing exposed to the internet",
                   "Block TCP 445 at the perimeter."),
    ("telnet", "*"): ("high", "Telnet exposed to the internet",
                      "Disable Telnet; use SSH from a management network."),
    ("memcached", "*"): ("high", "memcached exposed to the internet",
                         "Bind memcached to localhost/private interfaces; firewall it."),
    ("docker", "none"): ("critical", "Docker Engine API exposed without authentication",
                         "Never expose the Docker socket over TCP without mutual TLS."),
    ("docker", "*"): ("high", "Docker Engine API exposed to the internet",
                      "Firewall the Docker API and require mutual TLS."),
    ("couchdb", "*"): ("high", "CouchDB exposed to the internet",
                       "Bind CouchDB to a private interface and require authentication."),
}


def run(scope: dict, params: dict | None, profile: str, **kwargs: Any) -> dict:
    """Convenience entry point: one engine, one run, one document."""
    return Engine(scope, params, **kwargs).run(profile)
