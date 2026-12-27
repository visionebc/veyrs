"""TIP: value normalization, type detection, STIX patterns, CSV and MISP mapping (pure)."""
from __future__ import annotations

import pytest

from tip_support import fixture
from veyrs.features.tip import csvfeed, misp
from veyrs.features.tip import normalize as nz


@pytest.mark.parametrize("type_,raw,expected", [
    ("ip", " 203.0.113.5 ", "203.0.113.5"),
    ("ip", "2001:DB8:0:0::1", "2001:db8::1"),
    ("cidr", "198.51.100.77/24", "198.51.100.0/24"),
    ("domain", "WWW.Evil-Site[.]Example.", "www.evil-site.example"),
    ("domain", "*.bücher.example", "xn--bcher-kva.example"),
    ("url", "HXXPS://Evil[.]Example:443/Path?Q=1#frag", "https://evil.example/Path?Q=1"),
    ("url", "http://evil.example:8080", "http://evil.example:8080/"),
    ("sha256", "AA" * 32, "aa" * 32),
    ("email", "Bad.Actor[@]Example.NET", "bad.actor@example.net"),
    ("cve", "cve-2024-3400", "CVE-2024-3400"),
    ("user-agent", "  Evil   Agent/1.0 ", "evil agent/1.0"),
    ("filename", "Invoice.EXE", "invoice.exe"),
])
def test_normalize(type_, raw, expected):
    assert nz.normalize(type_, raw)[0] == expected


@pytest.mark.parametrize("type_,raw", [
    ("ip", "not-an-ip"), ("cidr", "198.19.1.0/4"), ("cidr", "2001:db8::/8"), ("domain", "localhost"),
    ("domain", "1.2.3.4"), ("url", "evil.example/path"), ("md5", "abc"), ("sha1", "z" * 40),
    ("cve", "CVE-24-1"), ("email", "nobody"), ("planet", "x"),
])
def test_normalize_refuses(type_, raw):
    with pytest.raises(nz.IndicatorError):
        nz.normalize(type_, raw)


def test_ip_network_column_and_detection():
    assert nz.normalize("ip", "192.0.2.1") == ("192.0.2.1", "192.0.2.1/32")
    assert nz.normalize("ip", "192.0.2.0/25")[0] == "192.0.2.0/25"   # an ip with a prefix is a cidr
    assert [nz.detect_type(v) for v in ("192.0.2.9", "192.0.2.0/24", "https://x.example/", "CVE-2023-1234",
                                       "a@b.example", "d41d8cd98f00b204e9800998ecf8427e", "a" * 40, "a" * 64,
                                       "evil.example", "just words")] == [
        "ip", "cidr", "url", "cve", "email", "md5", "sha1", "sha256", "domain", None]


def test_tlp_normalization():
    assert [nz.normalize_tlp(x) for x in ("TLP:WHITE", "clear", "Amber+Strict", "amber_strict", "RED", "?")] == [
        "clear", "clear", "amber+strict", "amber+strict", "red", "green"]


def test_patterns_round_trip_and_unsupported():
    for t, v in (("ip", "203.0.113.1"), ("cidr", "203.0.113.0/24"), ("domain", "evil.example"),
                 ("url", "http://evil.example/a'b"), ("sha256", "ab" * 32), ("md5", "ab" * 16),
                 ("email", "x@evil.example"), ("filename", "a.exe"), ("ja3", "cd" * 16),
                 ("user-agent", "evil/1.0"), ("cve", "CVE-2024-3400"), ("sha1", "ef" * 20)):
        p = nz.build_pattern(t, v)
        parsed = nz.parse_pattern(p)
        assert parsed == [(t if t != "ip" else "ip", v)], p
    assert nz.parse_pattern("[domain-name:value = 'a.example'] OR [ipv4-addr:value = '192.0.2.1']") == [
        ("domain", "a.example"), ("ip", "192.0.2.1")]
    for bad in ("[ipv4-addr:value = '192.0.2.1' AND network-traffic:dst_port = 80]",
                "[ipv4-addr:value = '192.0.2.1'] FOLLOWEDBY [domain-name:value = 'x.example']",
                "[domain-name:value LIKE '%.example']", "[process:name = 'x.exe']",
                "[ipv4-addr:value = '192.0.2.1'] WITHIN 5 SECONDS", ""):
        with pytest.raises(nz.UnsupportedPattern):
            nz.parse_pattern(bad)


def test_parent_domains():
    assert nz.parent_domains("a.b.example.net") == ["a.b.example.net", "b.example.net", "example.net"]
    assert nz.parent_domains("example.net") == ["example.net"]


def test_csv_urlhaus_layout_with_header_in_comment():
    out = csvfeed.parse(fixture("urlhaus_style.csv"),
                        {"header_in_comment": True,
                         "columns": {"value": "url", "first_seen": "dateadded", "last_seen": "last_online",
                                     "labels": "tags", "description": "threat"}},
                        kind="csv", default_type="url")
    assert out["lines"] == 3
    first = out["items"][0]
    assert first == {"type": "url", "value": "http://bad-one.example/payload.exe",
                     "first_seen": "2026-11-28 09:00:00", "last_seen": "2026-11-28 09:30:00",
                     "labels": ["exe", "loader"], "description": "malware_download"}
    assert out["items"][1]["value"] == "http://198.51.100.23:8080/bins/x86"   # ports kept inside URLs


def test_plain_list_strips_ports_and_comments():
    out = csvfeed.parse("# list\n198.51.100.10\n198.51.100.11:443\n\n203.0.113.0/24 ; comment\n",
                        {}, kind="plain", default_type="auto")
    assert [i["value"] for i in out["items"]] == ["198.51.100.10", "198.51.100.11", "203.0.113.0/24"]


def test_csv_type_column_and_index_columns():
    text = "value;kind;conf\nevil.example;dom;80\n192.0.2.1;ip;x\n"
    out = csvfeed.parse(text, {"delimiter": ";", "has_header": True, "type_map": {"dom": "domain"},
                               "columns": {"value": 0, "type": "kind", "confidence": "2"}})
    assert out["items"] == [{"type": "domain", "value": "evil.example", "confidence": 80},
                            {"type": "ip", "value": "192.0.2.1"}]


def test_misp_event_mapping():
    ev = fixture("misp_events.json")["response"][0]["Event"]
    report, items = misp.map_event(ev)
    assert report["stix_id"] == "report--5a0e7c2b-3f1d-4e8a-9b6c-0d1e2f3a4b5c"
    assert report["name"] == "Phishing wave against test sector" and report["tlp"] == "amber"
    assert "T1566" in report["technique_ids"]
    pairs = [(i["type"], i["value"]) for i in items]
    assert ("ip", "203.0.113.50") in pairs and ("domain", "Mail-Login.Example") in pairs
    assert ("md5", "0123456789abcdef0123456789abcdef") not in pairs          # to_ids false
    assert ("filename", "invoice.exe") in pairs and ("sha256", "1" * 64) in pairs
    assert ("url", "https://mail-login.example/owa/auth.php") in pairs       # inside a MISP object
    dom = next(i for i in items if i["type"] == "domain")
    assert dom["tlp"] == "green" and "T1566" in dom["technique_ids"]        # attribute tag wins
    ip = next(i for i in items if i["type"] == "ip")
    assert ip["tlp"] == "amber" and ip["description"] == "C2" and "type:OSINT" in ip["labels"]
    _r, all_items = misp.map_event(ev, to_ids_only=False)
    assert len(all_items) == len(items) + 1
