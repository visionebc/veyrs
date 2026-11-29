"""Indicator types, value normalization, type detection and STIX patterns.

One canonical form per value is what makes matching a set lookup: the feed
that writes ``HXXP://Evil[.]Example/a`` and the proxy log that writes
``http://evil.example/a`` must produce the same key.

Rules (also in docs/functional/threat-intelligence-platform.md):

* every value is refanged first (``hxxp`` -> ``http``, ``[.]`` / ``(.)`` /
  ``[dot]`` -> ``.``, ``[@]`` -> ``@``, ``[:]`` -> ``:``);
* ip: compressed form; a value with a prefix is a cidr;
* cidr: network address + prefix; prefixes broader than /8 (IPv4) or /16
  (IPv6) are refused -- a feed line ``0.0.0.0/0`` would mark every event;
* domain: lower case, trailing dot removed, IDNA (punycode);
* url: scheme and host lower case, default port and fragment removed, path
  and query kept as written;
* hashes / ja3: lower-case hex of the exact length;
* email, filename, user-agent: trimmed, lower case (user-agent whitespace
  collapsed);
* cve: upper case ``CVE-YYYY-NNNN``.

STIX patterns: indicators are written as a single comparison
(``[ipv4-addr:value = '192.0.2.1']``). Imported patterns are accepted when
they are one or more ``=`` comparisons joined by ``OR`` (each becomes an
indicator); anything with AND, FOLLOWEDBY, qualifiers or other operators is
kept out (counted as ``unsupported_pattern``): a compound observation cannot
be matched value-by-value without lying about what it means.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

TYPES = ("ip", "cidr", "domain", "url", "md5", "sha1", "sha256", "sha512", "email",
         "filename", "ja3", "user-agent", "cve")
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128, "ja3": 32}
TLP_LEVELS = ("clear", "green", "amber", "amber+strict", "red")
TLP_RANK = {t: i for i, t in enumerate(TLP_LEVELS)}
#: Accepted spellings (TLP 1.0 "white" is TLP 2.0 "clear").
TLP_ALIASES = {"white": "clear", "tlp:white": "clear", "amber-strict": "amber+strict",
               "amber_strict": "amber+strict"}

_HEX = re.compile(r"^[0-9a-f]+$")
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_EMAIL = re.compile(r"^[^@\s]{1,200}@[^@\s]{1,253}$")


class IndicatorError(ValueError):
    pass


def refang(value: str) -> str:
    v = str(value or "").strip()
    v = re.sub(r"^hxxp(s?)", r"http\1", v, flags=re.I)
    v = re.sub(r"^fxp", "ftp", v, flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."),
                 ("[@]", "@"), ("(@)", "@"), ("[at]", "@"), ("[:]", ":"), ("[://]", "://")):
        v = v.replace(a, b).replace(a.upper(), b)
    return v


def normalize_tlp(value: str | None, default: str = "green") -> str:
    v = str(value or "").strip().lower()
    if v.startswith("tlp:"):
        v = v[4:]
    v = TLP_ALIASES.get(v, TLP_ALIASES.get("tlp:" + v, v))
    return v if v in TLP_RANK else default


def _domain(v: str) -> str:
    d = v.strip().rstrip(".").lower()
    if d.startswith("*."):
        d = d[2:]
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        raise IndicatorError(f"{v!r} is not a valid domain name") from None
    labels = d.split(".")
    if len(d) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels) \
            or labels[-1].isdigit():
        raise IndicatorError(f"{v!r} is not a valid domain name")
    return d


def _url(v: str) -> str:
    parts = urlsplit(v.strip())
    if not parts.scheme or not parts.netloc:
        raise IndicatorError(f"{v!r} is not an absolute URL")
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not host:
        raise IndicatorError(f"{v!r} has no host")
    port = parts.port if parts.port is not None else None
    if (scheme, port) in (("http", 80), ("https", 443)):
        port = None
    netloc = host if ":" not in host else f"[{host}]"
    if port is not None:
        netloc += f":{port}"
    if parts.username:
        netloc = f"{parts.username}@{netloc}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def normalize(type_: str, value: str) -> tuple[str, str | None]:
    """(normalized value, network for ip/cidr or None). Raises IndicatorError."""
    if type_ not in TYPES:
        raise IndicatorError(f"type must be one of {', '.join(TYPES)}")
    v = refang(value)
    if not v:
        raise IndicatorError("the value is empty")
    if len(v) > 4000:
        raise IndicatorError("the value is longer than 4000 characters")
    if type_ == "ip":
        if "/" in v:
            return normalize("cidr", v)
        try:
            ip = ipaddress.ip_address(v.strip("[]"))
        except ValueError:
            raise IndicatorError(f"{v!r} is not an IP address") from None
        return str(ip), f"{ip}/{ip.max_prefixlen}"
    if type_ == "cidr":
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise IndicatorError(f"{v!r} is not a network (CIDR)") from None
        floor = 8 if net.version == 4 else 16
        if net.prefixlen < floor:
            raise IndicatorError(f"{v!r} is broader than /{floor}; refused")
        return str(net), str(net)
    if type_ == "domain":
        return _domain(v), None
    if type_ == "url":
        return _url(v), None
    if type_ in HASH_LENGTHS:
        h = v.lower()
        if len(h) != HASH_LENGTHS[type_] or not _HEX.match(h):
            raise IndicatorError(f"{v!r} is not a {type_} value")
        return h, None
    if type_ == "email":
        e = v.lower()
        if not _EMAIL.match(e):
            raise IndicatorError(f"{v!r} is not an e-mail address")
        local, _, dom = e.partition("@")
        return f"{local}@{_domain(dom)}", None
    if type_ == "cve":
        c = v.upper()
        if not _CVE.match(c):
            raise IndicatorError(f"{v!r} is not a CVE id")
        return c, None
    if type_ == "user-agent":
        return re.sub(r"\s+", " ", v).lower(), None
    return v.lower(), None  # filename


def detect_type(value: str) -> str | None:
    """Best guess of an indicator type, or None. md5 wins over ja3 (same shape)."""
    v = refang(value)
    if not v:
        return None
    for t in ("ip", "cidr"):
        try:
            normalize(t, v)
            return "cidr" if "/" in v else "ip"
        except IndicatorError:
            pass
    if "://" in v:
        return "url"
    if _CVE.match(v.upper()):
        return "cve"
    if "@" in v and _EMAIL.match(v):
        return "email"
    h = v.lower()
    if _HEX.match(h):
        for t, n in (("md5", 32), ("sha1", 40), ("sha256", 64), ("sha512", 128)):
            if len(h) == n:
                return t
    try:
        _domain(v)
        return "domain"
    except IndicatorError:
        pass
    return None


# --------------------------------------------------------------------------
# STIX patterns
# --------------------------------------------------------------------------
def _quote(v: str) -> str:
    return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"


def build_pattern(type_: str, value_norm: str) -> str:
    if type_ in ("ip", "cidr"):
        version = ipaddress.ip_network(value_norm, strict=False).version
        path = "ipv4-addr:value" if version == 4 else "ipv6-addr:value"
    else:
        path = {
            "domain": "domain-name:value", "url": "url:value", "email": "email-addr:value",
            "md5": "file:hashes.MD5", "sha1": "file:hashes.'SHA-1'",
            "sha256": "file:hashes.'SHA-256'", "sha512": "file:hashes.'SHA-512'",
            "filename": "file:name", "ja3": "x-ja3-fingerprint:value",
            "user-agent": "network-traffic:extensions.'http-request-ext'.request_header.'User-Agent'",
            "cve": "vulnerability:name",
        }[type_]
    return f"[{path} = {_quote(value_norm)}]"


_PATH_TYPES = {
    "ipv4-addr:value": "ip", "ipv6-addr:value": "ip", "domain-name:value": "domain",
    "url:value": "url", "email-addr:value": "email", "email-message:from_ref.value": "email",
    "email-message:sender_ref.value": "email",
    "file:hashes.md5": "md5", "file:hashes.'md5'": "md5",
    "file:hashes.'sha-1'": "sha1", "file:hashes.sha1": "sha1", "file:hashes.'sha1'": "sha1",
    "file:hashes.'sha-256'": "sha256", "file:hashes.sha256": "sha256", "file:hashes.'sha256'": "sha256",
    "file:hashes.'sha-512'": "sha512", "file:hashes.sha512": "sha512",
    "file:name": "filename", "x-ja3-fingerprint:value": "ja3",
    "network-traffic:extensions.'http-request-ext'.request_header.'user-agent'": "user-agent",
    "vulnerability:name": "cve",
}
_COMPARISON = re.compile(
    r"([a-z0-9][a-z0-9\-]*:[A-Za-z0-9_\.'\-]+)\s*(=|!=|>=|<=|>|<|LIKE|MATCHES|IN|ISSUBSET|ISSUPERSET)"
    r"\s*'((?:[^'\\]|\\.)*)'")


class UnsupportedPattern(ValueError):
    pass


def parse_pattern(pattern: str) -> list[tuple[str, str]]:
    """[(type, raw value)] of a STIX pattern made of `=` comparisons joined by OR."""
    text = str(pattern or "").strip()
    if not text:
        raise UnsupportedPattern("empty pattern")
    found: list[tuple[str, str]] = []
    rest = []
    pos = 0
    for m in _COMPARISON.finditer(text):
        rest.append(text[pos:m.start()])
        pos = m.end()
        path, op, raw = m.group(1), m.group(2), m.group(3)
        if op != "=":
            raise UnsupportedPattern(f"operator {op} is not supported")
        type_ = _PATH_TYPES.get(path.lower())
        if type_ is None:
            raise UnsupportedPattern(f"object path {path} is not supported")
        value = re.sub(r"\\(.)", r"\1", raw)
        if type_ == "ip" and "/" in value:
            type_ = "cidr"
        found.append((type_, value))
    rest.append(text[pos:])
    glue = re.sub(r"[\[\]()\s]|\bOR\b", "", "".join(rest))
    if glue:
        raise UnsupportedPattern(f"unsupported pattern syntax near {glue[:40]!r}")
    if not found:
        raise UnsupportedPattern("no comparison found")
    return found


def parent_domains(domain: str) -> list[str]:
    """`a.b.example.com` -> [`a.b.example.com`, `b.example.com`, `example.com`]."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(0, max(1, len(labels) - 1))]


__all__ = ["TYPES", "TLP_LEVELS", "TLP_RANK", "IndicatorError", "UnsupportedPattern", "refang",
           "normalize", "normalize_tlp", "detect_type", "build_pattern", "parse_pattern",
           "parent_domains"]
