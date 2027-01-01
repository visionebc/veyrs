"""Security-events parsers: every format parser and the registry.

Pure tests (no database, no network, no conftest fixtures). Every sample is
written for these tests from the public format documentation; addresses are
documentation ranges (RFC 5737 / RFC 3849), names are example.* domains.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import pathlib
import time

import pytest

from veyrs.features.events import fields
from veyrs.features.events.parsers import KINDS, PARSERS, detect, parse
from veyrs.features.events.parsers.base import ParseContext, ParseError
from veyrs.features.events.parsers.cef import parse_extension
from veyrs.features.events.parsers.fortinet import forti_kind
from veyrs.features.events.parsers.jsonmap import compile_path, extract
from veyrs.features.events.parsers.kv import parse_kv
from veyrs.features.events.parsers.syslog import split_header

FIX = pathlib.Path(__file__).parent / "fixtures" / "events"
UTC = dt.timezone.utc
NOW = dt.datetime(2024, 1, 16, 12, 0, 0, tzinfo=UTC)


def ctx(kind: str = "auto", **kw) -> ParseContext:
    kw.setdefault("received_at", NOW)
    return ParseContext(kind=kind, **kw)


def ndjson(name: str) -> list[dict]:
    return [json.loads(line) for line in (FIX / name).read_text().splitlines() if line.strip()]


def check_types(out: dict) -> None:
    """The contract every parser result must satisfy."""
    assert isinstance(out.get("event.dataset"), str) and out["event.dataset"]
    for name, value in out.items():
        f = fields.BY_NAME.get(name)
        if f is None:
            continue
        assert not f.system or name == "ts", f"parser set system field {name}"
        if f.type == "date":
            assert isinstance(value, dt.datetime) and value.tzinfo is not None
            assert value.utcoffset() == dt.timedelta(0)
        elif f.type == "long":
            assert isinstance(value, int) and not isinstance(value, bool), name
            if f.min_value is not None:
                assert value >= f.min_value, name
            if f.max_value is not None:
                assert value <= f.max_value, name
        elif f.type == "ip":
            ipaddress.ip_address(value)
        elif f.type in ("keyword", "text"):
            assert isinstance(value, str), name
        elif f.type == "keywords":
            assert isinstance(value, list) and all(isinstance(v, str) for v in value), name
        elif f.type == "object":
            assert isinstance(value, dict) and all(isinstance(v, str) for v in value.values())
    assert "_ns" in out and isinstance(out.get("_original"), dict)


def run(record, kind="auto", **kw) -> dict:
    out = parse(record, ctx(kind, **kw))
    check_types(out)
    return out


# --- registry ------------------------------------------------------------------

def test_registry_keys_and_kinds():
    assert set(PARSERS) == {"cef", "syslog", "json", "fortiweb", "fortigate", "fortiadc",
                            "suricata", "zeek", "wazuh", "windows", "webhook", "satom", "dns"}
    assert KINDS[0] == "auto" and set(KINDS[1:]) == set(PARSERS)


FGT_TRAFFIC = (
    'date=2024-01-15 time=10:20:30 devname="FGT-HQ" devid="FGT60FTK00000000" '
    'eventtime=1705314030123456789 tz="+0100" logid="0000000013" type="traffic" '
    'subtype="forward" level="notice" vd="root" srcip=192.0.2.10 srcport=51234 '
    'srcintf="port1" dstip=203.0.113.20 dstport=443 dstintf="wan1" srccountry="Reserved" '
    'dstcountry="United States" sessionid=4711 proto=6 action="deny" policyid=7 '
    'policyname="Block outbound" service="HTTPS" sentbyte=1200 rcvdbyte=5400 sentpkt=10 '
    'rcvdpkt=12 app="HTTPS.BROWSER" user="bob"'
)
FWB_ATTACK = (
    'date=2024-01-15 time=10:20:30 log_id=20000008 msg_id=000000001234 device_id=FV-1KD0000000000 '
    'vd="root" timezone="(GMT+1:00)Brussels,Copenhagen,Madrid,Paris" type=attack '
    'main_type="Signature Detection" sub_type="SQL Injection" severity_level=High proto=tcp '
    'service=https/tls1.2 action=Alert_Deny policy="web-policy" src=203.0.113.5 src_port=55555 '
    'dst=192.0.2.10 dst_port=443 http_method=get http_url="/index.php?id=1%27%20or%201=1" '
    'http_host="www.example.com" http_agent="Mozilla/5.0 (X11; Linux)" '
    'msg="[Signatures name: web-sig] [main class: SQL Injection]: 030000136" '
    'signature_subclass="SQL Injection" signature_id="030000136" srccountry="US" '
    'user_name="Unknown" threat_level=Moderate http_retcode=403'
)
FAD_ATTACK = (
    'date=2024-01-15 time=10:20:30 log_id=0202008074 type=attack subtype=waf pri=alert vd=root '
    'msg_id=1001 src=203.0.113.9 src_port=40404 dst=192.0.2.80 dst_port=80 proto=6 service=http '
    'policy="vs-web" action=deny severity=high attack_id=1010000001 '
    'attack_name="SQL injection attempt" http_method=POST http_host=shop.example.com '
    'http_url="/cart" msg="waf signature matched"'
)
CEF_LINE = (
    'CEF:0|Example Corp|Threat Gate|5.1|4001|Suspicious login|8|src=203.0.113.5 spt=4444 '
    'dst=192.0.2.10 dpt=22 suser=alice msg=Login from an unusual place act=blocked'
)


@pytest.mark.parametrize("record,kind", [
    ({"event_type": "alert", "src_ip": "192.0.2.1"}, "suricata"),
    ({"event_type": "flow", "flow_id": 1}, "suricata"),
    ({"uid": "C1", "id.orig_h": "192.0.2.1"}, "zeek"),
    ({"_path": "conn"}, "zeek"),
    ({"rule": {"level": 5, "id": "1"}, "agent": {"name": "a"}}, "wazuh"),
    ({"rule": {"level": 5}, "manager": {"name": "m"}}, "wazuh"),
    ({"winlog": {"event_id": 4624}}, "windows"),
    ({"EventID": 4624, "Channel": "Security"}, "windows"),
    ({"event_id": 4624, "computer_name": "ws01"}, "windows"),
    ({"message": "hello", "level": "info"}, "json"),
    ({"rule": "not a dict", "agent": {}}, "json"),
    ('{"event_type":"dns","dest_ip":"192.0.2.53"}', "suricata"),
    ('{"anything": 1}', "json"),
    (CEF_LINE, "cef"),
    ("<134>Jan 15 10:20:30 fw01 " + CEF_LINE, "cef"),
    ("<134>1 2024-01-15T10:20:30Z fw01 app - - - " + CEF_LINE, "cef"),
    (FGT_TRAFFIC, "fortigate"),
    ("<189>" + FGT_TRAFFIC, "fortigate"),
    ("<189>Jan 15 10:20:30 FGT-HQ " + FGT_TRAFFIC, "fortigate"),
    (FWB_ATTACK, "fortiweb"),
    ("<14>" + FWB_ATTACK, "fortiweb"),
    (FAD_ATTACK, "fortiadc"),
    ('<14>Jan 15 10:20:30 ids01 suricata[99]: {"event_type":"alert","src_ip":"192.0.2.1"}',
     "suricata"),
    ("<13>Jan 15 10:20:30 host1 sshd[1]: hello", "syslog"),
    ("Jan 15 10:20:30 host1 sshd[1]: hello", "syslog"),
    ("<13>plain message", "syslog"),
    ("just some words", None),
    ("", None),
    ("{not json", None),
    (12345, None),
])
def test_detect(record, kind):
    assert detect(record) == kind


def test_detect_bytes():
    assert detect(CEF_LINE.encode()) == "cef"


def test_explicit_kind_wins_over_detection():
    # A CEF line parsed as plain syslog keeps CEF as the message.
    out = run("<134>Jan 15 10:20:30 fw01 " + CEF_LINE, kind="syslog")
    assert out["event.dataset"] == "syslog"
    assert out["message"].startswith("CEF:0|")
    # A Suricata-looking object forced to generic JSON stays generic.
    out = run({"event_type": "alert", "src_ip": "192.0.2.1"}, kind="json")
    assert out["event.dataset"] == "json" and out["source.ip"] == "192.0.2.1"


def test_unknown_kind_and_unrecognised_record():
    with pytest.raises(ParseError):
        parse("anything", ctx("leef"))
    with pytest.raises(ParseError):
        parse("just some words", ctx())
    with pytest.raises(ParseError):
        parse(CEF_LINE, ctx("fortigate"))
    with pytest.raises(ParseError):
        parse("not json", ctx("suricata"))


def test_syslog_wrapped_cef_merge():
    line = "<134>Jan 15 10:20:30 fw01 " + CEF_LINE
    out = run(line)
    assert out["event.dataset"] == "cef.example_corp.threat_gate"
    assert out["_ns"] == "cef"
    # No rt in the CEF payload: the syslog header supplies ts and observer.name.
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, tzinfo=UTC)
    assert out["observer.name"] == "fw01"
    assert out["syslog.facility"] == 16 and out["syslog.severity"] == 6
    assert out["syslog.hostname"] == "fw01"
    assert out["event.severity"] == 80  # inner CEF severity wins over syslog's
    assert out["message"] == "Login from an unusual place"


def test_syslog_wrapped_cef_inner_fields_win():
    line = ("<134>Jan 15 10:20:30 relay01 " + CEF_LINE
            + " dvchost=gate01.example.com rt=1705314000000")
    out = run(line)
    assert out["observer.name"] == "gate01.example.com"
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, tzinfo=UTC)
    assert out["syslog.hostname"] == "relay01"


def test_syslog_wrapped_fortigate_auto_and_explicit():
    line = "<189>Jan 15 10:20:30 FGT-EDGE " + FGT_TRAFFIC
    for kind in ("auto", "fortigate"):
        out = run(line, kind=kind)
        assert out["event.dataset"] == "fortigate.traffic"
        assert out["observer.name"] == "FGT-HQ"  # devname wins over the syslog host
        assert out["syslog.hostname"] == "FGT-EDGE"
        assert out["syslog.facility"] == 23
        assert out["source.ip"] == "192.0.2.10"


def test_syslog_wrapped_json_kind():
    line = ('<14>1 2024-01-15T10:20:30Z ids01 suricata 99 - - '
            '{"event_type":"http","src_ip":"192.0.2.1","dest_ip":"198.51.100.2",'
            '"http":{"hostname":"www.example.com","url":"/","status":200}}')
    out = run(line)
    assert out["event.dataset"] == "suricata.http"
    assert out["host.name"] == "ids01"
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, tzinfo=UTC)
    assert out["syslog.appname"] == "suricata"


# --- syslog --------------------------------------------------------------------

def test_syslog_5424_full():
    line = ('<165>1 2024-01-15T10:20:30.123+01:00 host01.example.com sshd 1234 ID47 '
            '[exampleSDID@32473 iut="3" eventSource="App\\"lication\\]"][meta@1 seq="7"] '
            '\ufeffFailed password for root')
    out = run(line, kind="syslog")
    assert out["ts"] == dt.datetime(2024, 1, 15, 9, 20, 30, 123000, tzinfo=UTC)
    assert out["host.name"] == "host01.example.com"
    assert out["syslog.facility"] == 20 and out["syslog.severity"] == 5
    assert out["event.severity"] == 30
    assert out["process.name"] == "sshd" and out["syslog.appname"] == "sshd"
    assert out["process.pid"] == 1234 and out["syslog.msgid"] == "ID47"
    assert out["message"] == "Failed password for root"
    assert out["labels"]["exampleSDID@32473.eventSource"] == 'App"lication]'
    assert out["labels"]["meta@1.seq"] == "7"
    assert out["_original"]["structured_data"]["exampleSDID@32473"]["iut"] == "3"


def test_syslog_5424_nil_values():
    out = run("<14>1 - - - - - - only a message", kind="syslog")
    assert "ts" not in out and "host.name" not in out and "process.name" not in out
    assert out["message"] == "only a message"
    assert out["event.severity"] == 15


def test_syslog_3164_year_rollover_and_zone():
    # Received 2024-01-02: a "Dec 31" line belongs to 2023.
    c = ctx("syslog", received_at=dt.datetime(2024, 1, 2, 0, 30, tzinfo=UTC),
            timezone="Europe/Zurich")
    out = parse("<38>Dec 31 23:59:59 host2 login: bye", c)
    assert out["ts"] == dt.datetime(2023, 12, 31, 22, 59, 59, tzinfo=UTC)
    # Same day tomorrow (within one day) stays in the current year.
    out = parse("<38>Jan  3 00:10:00 host2 login: early clock", c)
    assert out["ts"].year == 2024


def test_syslog_3164_variants():
    out = run("<13>Jan  5 10:00:00 sshd[42]: no hostname here", kind="syslog")
    assert "host.name" not in out and out["process.name"] == "sshd" and out["process.pid"] == 42
    out = run("<13>2024-01-15T10:20:30.5Z host9 cron: iso stamp", kind="syslog")
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, 500000, tzinfo=UTC)
    assert out["host.name"] == "host9" and out["process.name"] == "cron"
    out = run("<13>Jan 15 2023 10:20:30 host9 kernel: with year", kind="syslog")
    assert out["ts"].year == 2023
    out = run("<0>Jan 15 10:20:30 host9 panic", kind="syslog")
    assert out["event.severity"] == 100 and out["message"] == "panic"
    out = run("<191>Jan 15 10:20:30.250 host9 app: debug", kind="syslog")
    assert out["event.severity"] == 5 and out["ts"].microsecond == 250000
    with pytest.raises(ParseError):
        parse("<999>Jan 15 10:20:30 host9 app: x", ctx("syslog"))
    with pytest.raises(ParseError):
        parse("no header at all", ctx("syslog"))


def test_split_header_without_ctx():
    hdr, msg = split_header("<34>Oct 11 22:14:15 mymachine su: 'su root' failed")
    assert hdr["host.name"] == "mymachine" and hdr["syslog.appname"] == "su"
    assert msg == "'su root' failed" and "ts" not in hdr  # no ctx -> no year
    assert split_header("date=2024-01-15 time=10:20:30") is None
    hdr, msg = split_header("<189>date=2024-01-15 time=10:20:30")
    assert msg.startswith("date=") and hdr["syslog.severity"] == 5


# --- CEF -----------------------------------------------------------------------

def test_cef_full():
    line = (r'CEF:0|Example\|Vendor|Prod\\uct|2.0|sig-42|Bad \| thing|Very-High|'
            r'src=203.0.113.5 spt=1234 dst=192.0.2.10 dpt=443 shost=attacker.example.net '
            r'dhost=web.example.com suser=mallory duser=root sproc=nc spid=4321 act=deny '
            r'app=HTTPS proto=TCP request=https://web.example.com/a/b?x\=1 requestMethod=post '
            r'requestClientApplication=Mozilla/5.0 (X11; Linux) '
            r'rt=Jan 15 2024 10:20:30.250 UTC start=1705314000000 end=1705314030000 '
            r'msg=Line one\nline two with \= and \\ outcome=Failed cat=/Attack/Web '
            r'fname=evil.exe filePath=C:\\Temp\\evil.exe '
            r'fileHash=E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855 '
            r'in=100 out=250 cnt=3 deviceExternalId=SN-EXAMPLE-1 dvchost=gw.example.org '
            r'dvc=192.0.2.1 deviceDirection=0 cs1Label=Policy Name cs1=Block all cs2=unlabelled '
            r'cn1Label=Risk cn1=87')
    out = run(line, kind="cef")
    assert out["observer.vendor"] == "Example|Vendor" and out["observer.product"] == "Prod\\uct"
    assert out["event.dataset"] == "cef.example_vendor.prod_uct"
    assert out["rule.id"] == "sig-42" and out["rule.name"] == "Bad | thing"
    assert out["event.severity"] == 90
    assert out["source.ip"] == "203.0.113.5" and out["source.port"] == 1234
    assert out["destination.ip"] == "192.0.2.10" and out["destination.port"] == 443
    assert out["source.domain"] == "attacker.example.net"
    assert out["destination.domain"] == "web.example.com"
    assert out["user.name"] == "mallory" and out["destination.user.name"] == "root"
    assert out["process.name"] == "nc" and out["process.pid"] == 4321
    assert out["event.action"] == "deny"
    assert out["network.protocol"] == "https" and out["network.transport"] == "tcp"
    assert out["url.full"] == "https://web.example.com/a/b?x=1"
    assert out["url.domain"] == "web.example.com" and out["url.path"] == "/a/b"
    assert out["http.request.method"] == "POST"
    assert out["user_agent.original"] == "Mozilla/5.0 (X11; Linux)"
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, 250000, tzinfo=UTC)
    assert out["event.start"].startswith("2024-01-15T10:20:00")
    assert out["message"] == "Line one\nline two with = and \\"
    assert out["event.outcome"] == "failure"
    assert out["rule.category"] == "/Attack/Web"
    assert out["file.name"] == "evil.exe" and out["file.path"] == "C:\\Temp\\evil.exe"
    assert out["file.hash.sha256"] == ("e3b0c44298fc1c149afbf4c8996fb924"
                                       "27ae41e4649b934ca495991b7852b855")
    assert out["source.bytes"] == 100 and out["destination.bytes"] == 250
    assert out["network.bytes"] == 350
    assert out["event.repeat_count"] == 3
    assert out["observer.serial_number"] == "SN-EXAMPLE-1"
    assert out["observer.name"] == "gw.example.org" and out["observer.ip"] == "192.0.2.1"
    assert out["network.direction"] == "inbound"
    assert out["labels"] == {"Policy Name": "Block all", "cs2": "unlabelled", "Risk": "87"}
    assert out["_ns"] == "cef" and out["_original"]["device_vendor"] == "Example|Vendor"
    assert out["_original"]["cs1Label"] == "Policy Name"


def test_cef_minimal_and_words():
    out = run("CEF:1|V|P|1|id|Name only|Low|", kind="cef")
    assert out["event.severity"] == 25 and out["message"] == "Name only"
    out = run("CEF:0|V|P|1|id|No extension|5", kind="cef")
    assert out["event.severity"] == 50
    out = run("CEF:0|V|P|1|id|n|3|src=not-an-ip dst=2001:db8::1 spt=99999", kind="cef")
    assert "source.ip" not in out and out["source.address"] == "not-an-ip"
    assert out["destination.ip"] == "2001:db8::1" and "source.port" not in out


def test_cef_full_names_and_time_formats():
    out = run("CEF:0|V|P|1|id|n|1|sourceAddress=192.0.2.3 destinationPort=53 "
              "deviceCustomString1Label=Zone deviceCustomString1=lan rt=Jan 15 10:20:30 +0200",
              kind="cef")
    assert out["source.ip"] == "192.0.2.3" and out["destination.port"] == 53
    assert out["labels"] == {"Zone": "lan"}
    assert out["ts"] == dt.datetime(2024, 1, 15, 8, 20, 30, tzinfo=UTC)
    out = run("CEF:0|V|P|1|id|n|1|rt=Jan 15 2024 10:20:30 Europe/Zurich", kind="cef")
    assert out["ts"] == dt.datetime(2024, 1, 15, 9, 20, 30, tzinfo=UTC)
    out = run("CEF:0|V|P|1|id|n|1|rt=2024-01-15T10:20:30Z", kind="cef")
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, tzinfo=UTC)


def test_cef_extension_tokenizer():
    assert parse_extension("a=1 b=two words c=x\\=y") == {"a": "1", "b": "two words", "c": "x=y"}
    assert parse_extension("request=http://e.example.com/?q=1&r=2 x=1") == {
        "request": "http://e.example.com/?q=1&r=2", "x": "1"}
    assert parse_extension("") == {}
    assert parse_extension("garbage without pairs") == {}


def test_cef_rejects_non_cef():
    for bad in ("CEF:x|a|b|c|d|e|f|", "CEF:0|only|three", "LEEF:1.0|a|b|c|d|", "hello"):
        with pytest.raises(ParseError):
            parse(bad, ctx("cef"))


# --- key=value -------------------------------------------------------------------

def test_kv_tokenizer():
    kv = parse_kv('a=1 b="two words" c="say \\"hi\\"" d= e="" f=x=y  g="back\\\\slash" bare h=9')
    assert kv == {"a": "1", "b": "two words", "c": 'say "hi"', "d": "", "e": "", "f": "x=y",
                  "g": "back\\slash", "h": "9"}
    assert list(kv)[:3] == ["a", "b", "c"]
    # An unterminated quote does not swallow the rest of the line.
    kv = parse_kv('a="open b=2 c=3')
    assert kv["a"] == "open" and kv["b"] == "2" and kv["c"] == "3"
    assert parse_kv("") == {} and parse_kv("no pairs here") == {}
    assert parse_kv('dup=1 dup=2') == {"dup": "1"}


# --- Fortinet --------------------------------------------------------------------

def test_fortigate_traffic():
    out = run(FGT_TRAFFIC, kind="fortigate")
    assert out["event.dataset"] == "fortigate.traffic" and out["_ns"] == "fortinet.fortigate"
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, 123457, tzinfo=UTC)
    assert out["source.ip"] == "192.0.2.10" and out["source.port"] == 51234
    assert out["destination.ip"] == "203.0.113.20" and out["destination.port"] == 443
    assert out["network.transport"] == "tcp" and out["network.protocol"] == "https"
    assert out["event.action"] == "deny" and out["event.type"] == "denied"
    assert out["event.outcome"] == "failure"
    assert out["source.bytes"] == 1200 and out["destination.bytes"] == 5400
    assert out["network.bytes"] == 6600 and out["network.packets"] == 22
    assert out["rule.id"] == "7" and out["rule.name"] == "Block outbound"
    assert "source.geo.country_iso_code" not in out
    assert "destination.geo.country_iso_code" not in out
    assert out["destination.geo.country_name"] == "United States"
    assert out["user.name"] == "bob" and out["network.application"] == "HTTPS.BROWSER"
    assert out["observer.name"] == "FGT-HQ" and out["observer.serial_number"] == "FGT60FTK00000000"
    assert out["observer.vendor"] == "Fortinet" and out["observer.product"] == "FortiGate"
    assert out["event.severity"] == 30 and out["event.code"] == "0000000013"
    assert out["_original"]["policyname"] == "Block outbound"


def test_fortigate_date_time_tz_and_actions():
    base = ('date=2024-01-15 time=10:20:30 devname="FGT" devid="FGTX" logid="0000000013" '
            'type="traffic" subtype="forward" level="notice" srcip=192.0.2.1 dstip=192.0.2.2 '
            'proto=17 srccountry="DE" ')
    out = run(base + 'tz="-0500" action="accept"', kind="fortigate")
    assert out["ts"] == dt.datetime(2024, 1, 15, 15, 20, 30, tzinfo=UTC)
    assert out["event.type"] == "allowed" and out["event.outcome"] == "success"
    assert out["network.transport"] == "udp" and out["source.geo.country_iso_code"] == "DE"
    out = run(base + 'action="timeout"', kind="fortigate", timezone="Asia/Tokyo")
    assert out["ts"] == dt.datetime(2024, 1, 15, 1, 20, 30, tzinfo=UTC)
    assert out["event.outcome"] == "unknown"
    for action in ("close", "server-rst", "client-rst"):
        assert run(base + f'action="{action}"', kind="fortigate")["event.type"] == "allowed"


def test_fortigate_utm_ips_and_webfilter():
    ips = ('date=2024-01-15 time=10:20:30 devname="FGT-HQ" devid="FGTX" eventtime=1705314030 '
           'logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" '
           'severity="critical" srcip=203.0.113.5 srcport=40000 dstip=192.0.2.10 dstport=80 '
           'proto=6 service="HTTP" action="dropped" attack="Example.Web.Server.RCE" '
           'attackid=51006 ref="http://www.example.com/ids/VID51006" '
           'msg="web_server: Example.Web.Server.RCE" crlevel="critical" crscore=50')
    out = run(ips)
    assert out["event.dataset"] == "fortigate.utm" and out["event.kind"] == "alert"
    assert out["rule.category"] == "ips" and out["event.action"] == "dropped"
    assert out["event.type"] == "denied" and out["event.category"] == "intrusion_detection"
    assert out["rule.id"] == "51006" and out["rule.name"] == "Example.Web.Server.RCE"
    assert out["event.severity"] == 90
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, tzinfo=UTC)
    web = ('date=2024-01-15 time=10:20:30 devname="FGT-HQ" devid="FGTX" logid="0316013056" '
           'type="utm" subtype="webfilter" eventtype="ftgd_blk" level="warning" '
           'srcip=192.0.2.10 dstip=203.0.113.80 hostname="bad.example.net" url="/payload" '
           'action="blocked" cat=26 catdesc="Malicious Websites" '
           'msg="URL belongs to a denied category in policy"')
    out = run(web)
    assert out["event.kind"] == "event" and out["rule.category"] == "webfilter"
    assert out["rule.name"] == "Malicious Websites" and out["url.domain"] == "bad.example.net"
    assert out["url.path"] == "/payload" and out["event.severity"] == 45


def test_fortigate_event_login_failed():
    line = ('date=2024-01-15 time=10:20:30 devname="FGT-HQ" devid="FGTX" logid="0100032002" '
            'type="event" subtype="system" level="alert" vd="root" logdesc="Admin login failed" '
            'sn="0" user="admin" ui="https(198.51.100.9)" method="https" srcip=198.51.100.9 '
            'dstip=192.0.2.1 action="login" status="failed" reason="passwd_invalid" '
            'msg="Administrator admin login failed from https(198.51.100.9) because of invalid password"')
    out = run(line)
    assert out["event.dataset"] == "fortigate.event"
    assert out["event.category"] == "authentication" and out["event.outcome"] == "failure"
    assert out["user.name"] == "admin" and out["source.ip"] == "198.51.100.9"
    assert out["rule.name"] == "Admin login failed" and out["event.severity"] == 85
    assert out["message"].startswith("Administrator admin login failed")


def test_fortiweb_attack():
    out = run(FWB_ATTACK)
    assert out["event.dataset"] == "fortiweb.attack" and out["_ns"] == "fortinet.fortiweb"
    assert out["event.kind"] == "alert" and out["event.category"] == "intrusion_detection"
    assert out["ts"] == dt.datetime(2024, 1, 15, 9, 20, 30, tzinfo=UTC)
    assert out["rule.category"] == "Signature Detection" and out["rule.name"] == "SQL Injection"
    assert out["rule.id"] == "030000136" and out["rule.ruleset"] == "web-policy"
    assert out["event.action"] == "alert_deny" and out["event.type"] == "denied"
    assert out["event.severity"] == 75
    assert out["http.request.method"] == "GET" and out["url.domain"] == "www.example.com"
    assert out["url.path"] == "/index.php" and out["http.response.status_code"] == 403
    assert out["user_agent.original"] == "Mozilla/5.0 (X11; Linux)"
    assert out["source.geo.country_iso_code"] == "US" and "user.name" not in out
    assert out["observer.product"] == "FortiWeb"
    assert out["observer.serial_number"] == "FV-1KD0000000000"


def test_fortiweb_traffic_and_event():
    traffic = ('date=2024-01-15 time=10:20:30 log_id=10000001 msg_id=000000002 '
               'device_id=FV-1KD0000000000 timezone="(GMT)Monrovia,Reykjavik" type=traffic '
               'subtype="https" pri=notice proto=tcp service=https src=198.51.100.4 '
               'src_port=50000 dst=192.0.2.10 dst_port=443 http_method=get http_url="/home" '
               'http_host="www.example.com" http_retcode=200 policy="web-policy" '
               'sent_bytes=900 received_bytes=12000 msg="HTTP get request"')
    out = run(traffic)
    assert out["event.dataset"] == "fortiweb.traffic" and out["event.category"] == "web"
    assert out["http.response.status_code"] == 200 and out["network.bytes"] == 12900
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, tzinfo=UTC)
    event = ('date=2024-01-15 time=10:20:30 log_id=00002000 msg_id=000000003 '
             'device_id=FV-1KD0000000000 vd="root" timezone="(GMT-8:00)Pacific Time(US&Canada)" '
             'type=event subtype="system" pri=information user=admin ui=GUI(192.0.2.50) '
             'action=login status=success msg="User admin login successfully from GUI(192.0.2.50)"')
    out = run(event)
    assert out["event.dataset"] == "fortiweb.event"
    assert out["event.category"] == "authentication" and out["event.outcome"] == "success"
    assert out["source.ip"] == "192.0.2.50" and out["user.name"] == "admin"
    assert out["ts"] == dt.datetime(2024, 1, 15, 18, 20, 30, tzinfo=UTC)


def test_fortiadc_attack_traffic_event():
    out = run(FAD_ATTACK)
    assert out["event.dataset"] == "fortiadc.attack" and out["_ns"] == "fortinet.fortiadc"
    assert out["event.kind"] == "alert" and out["rule.category"] == "waf"
    assert out["rule.id"] == "1010000001" and out["rule.name"] == "SQL injection attempt"
    assert out["event.type"] == "denied" and out["event.severity"] == 75
    assert out["url.domain"] == "shop.example.com" and out["http.request.method"] == "POST"
    traffic = ('date=2024-01-15 time=10:20:30 log_id=0102007810 type=traffic subtype=slb_http '
               'pri=information vd=root msg_id=2002 duration=12 ibytes=700 obytes=9000 proto=6 '
               'service=http src=198.51.100.20 src_port=41000 dst=192.0.2.80 dst_port=80 '
               'trans_src=192.0.2.1 trans_dst=192.0.2.81 policy=vs-web action=none '
               'http_method=GET http_host=shop.example.com http_url=/ http_retcode=200')
    out = run(traffic)
    assert out["event.dataset"] == "fortiadc.traffic" and out["event.category"] == "web"
    assert out["source.bytes"] == 700 and out["destination.bytes"] == 9000
    assert out["rule.name"] == "vs-web" and out["http.response.status_code"] == 200
    assert out["event.severity"] == 15
    geo = ('date=2024-01-15 time=10:20:30 log_id=0203000001 type=attack subtype=geo pri=warning '
           'vd=root msg_id=3003 src=203.0.113.77 dst=192.0.2.80 dst_port=443 action=deny '
           'srccountry=XX policy=vs-web msg="geo blocked"')
    out = run(geo, kind="fortiadc")
    assert out["rule.category"] == "geo" and out["rule.name"] == "geo"
    assert out["event.severity"] == 45 and out["source.geo.country_iso_code"] == "XX"
    event = ('date=2024-01-15 time=10:20:30 log_id=0100015503 type=event subtype=config '
             'pri=information vd=root msg_id=4004 user=admin ui=GUI(192.0.2.60) action=edit '
             'cfgpath=load-balance.virtual-server cfgobj=vs-web msg="changed virtual server"')
    out = run(event)
    assert out["event.dataset"] == "fortiadc.event" and out["event.category"] == "configuration"
    assert out["source.ip"] == "192.0.2.60" and out["event.action"] == "edit"


def test_forti_kind_heuristic():
    assert forti_kind(parse_kv(FGT_TRAFFIC)) == "fortigate"
    assert forti_kind(parse_kv(FWB_ATTACK)) == "fortiweb"
    assert forti_kind(parse_kv(FAD_ATTACK)) == "fortiadc"
    assert forti_kind({"log_id": "1", "type": "event", "timezone": "(GMT)"}) == "fortiweb"
    assert forti_kind({"log_id": "1", "type": "event", "ibytes": "1"}) == "fortiadc"
    assert forti_kind({"a": "1", "b": "2"}) is None


# --- Suricata ----------------------------------------------------------------------

def test_suricata_fixture():
    recs = ndjson("suricata.ndjson")
    outs = [run(r) for r in recs]
    alert, http, dns1, dns2, dns3, tls, flow, anomaly = outs
    assert alert["event.dataset"] == "suricata.alert" and alert["event.kind"] == "alert"
    assert alert["event.type"] == "denied" and alert["event.action"] == "blocked"
    assert alert["rule.id"] == "2024001" and alert["rule.name"] == "EXAMPLE Web attack attempt"
    assert alert["event.severity"] == 80 and alert["threat.technique.id"] == ["T1190"]
    assert alert["rule.category"] == "Web Application Attack"
    assert alert["network.transport"] == "tcp" and alert["observer.name"] == "ids01"
    assert alert["http.request.method"] == "POST" and alert["url.path"] == "/login.php"
    assert alert["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, 123456, tzinfo=UTC)
    assert http["event.dataset"] == "suricata.http" and http["event.kind"] == "event"
    assert http["url.domain"] == "api.example.org" and http["http.response.status_code"] == 200
    assert http["user_agent.original"] == "client/1.0"
    assert dns1["dns.question.name"] == "www.example.net" and dns1["dns.answers"] == ["198.51.100.80"]
    assert dns2["dns.answers"] == ["mx.example.net", "198.51.100.25"]
    assert dns2["dns.response_code"] == "NOERROR" and dns2["dns.question.type"] == "A"
    assert dns3["dns.answers"] == ["2001:db8::10"]
    assert tls["tls.server.name"] == "www.example.com" and tls["tls.version"] == "TLS 1.3"
    assert tls["tls.client.ja3"] == "0123456789abcdef0123456789abcdef"
    assert flow["source.packets"] == 20 and flow["destination.bytes"] == 4500
    assert flow["network.bytes"] == 7500 and flow["network.packets"] == 38
    assert flow["event.end"].startswith("2024-01-15T10:23:59")
    assert flow["network.protocol"] == "ssh"
    assert anomaly["event.dataset"] == "suricata.anomaly" and anomaly["source.port"] == 1


def test_suricata_alert_severity_scale():
    for sev, want in ((1, 80), (2, 55), (3, 30)):
        out = run({"event_type": "alert", "src_ip": "192.0.2.1", "alert": {"severity": sev}})
        assert out["event.severity"] == want
    out = run({"event_type": "alert", "src_ip": "192.0.2.1", "alert": {"action": "allowed"}})
    assert out["event.type"] == "allowed"
    with pytest.raises(ParseError):
        parse({"no": "event_type"}, ctx("suricata"))


# --- Zeek --------------------------------------------------------------------------

def test_zeek_fixture():
    conn, http, dns, ssl, notice, weird = [run(r) for r in ndjson("zeek.ndjson")]
    assert conn["event.dataset"] == "zeek.conn" and conn["network.direction"] == "outbound"
    assert conn["source.ip"] == "192.0.2.10" and conn["destination.port"] == 443
    assert conn["network.bytes"] == 6600 and conn["network.packets"] == 22
    assert conn["network.protocol"] == "ssl" and conn["event.duration"] == 1_500_000_000
    assert conn["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, 123456, tzinfo=UTC)
    assert http["event.dataset"] == "zeek.http" and http["http.request.method"] == "GET"
    assert http["url.domain"] == "www.example.org" and http["url.path"] == "/index.html"
    assert http["http.response.status_code"] == 200
    assert http["ts"] == dt.datetime(2024, 1, 15, 10, 20, 31, tzinfo=UTC)
    assert dns["event.dataset"] == "zeek.dns"  # no _path: key heuristics
    assert dns["dns.question.name"] == "www.example.com"
    assert dns["dns.answers"] == ["198.51.100.80", "198.51.100.81"]
    assert ssl["tls.server.name"] == "secure.example.net" and ssl["tls.established"] is True
    assert notice["event.kind"] == "alert" and notice["rule.name"] == "SSH::Password_Guessing"
    assert notice["source.ip"] == "203.0.113.66" and notice["destination.port"] == 22
    assert weird["event.dataset"] == "zeek.weird"


def test_zeek_log_type_from_options_and_nested_id():
    rec = {"ts": 1705314030, "uid": "C1", "id": {"orig_h": "192.0.2.1", "orig_p": 1,
                                                  "resp_h": "192.0.2.2", "resp_p": 2}}
    out = run(rec, kind="zeek", options={"zeek_log": "files"})
    assert out["event.dataset"] == "zeek.files" and out["source.ip"] == "192.0.2.1"
    with pytest.raises(ParseError):
        parse({"hello": "world"}, ctx("zeek"))


# --- Wazuh -------------------------------------------------------------------------

WAZUH_SSH = {
    "timestamp": "2024-01-15T10:20:30.123+0000",
    "rule": {"level": 10, "description": "sshd: brute force trying to get access to the system.",
             "id": "5763", "frequency": 8, "firedtimes": 1,
             "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
             "groups": ["syslog", "sshd", "authentication_failures"]},
    "agent": {"id": "001", "name": "web01", "ip": "192.0.2.15"},
    "manager": {"name": "wazuh-manager"},
    "id": "1705314030.123456",
    "full_log": "Jan 15 10:20:30 web01 sshd[1234]: Failed password for invalid user admin "
                "from 203.0.113.5 port 55555 ssh2",
    "decoder": {"parent": "sshd", "name": "sshd"},
    "data": {"srcip": "203.0.113.5", "srcport": "55555", "srcuser": "admin"},
    "location": "/var/log/auth.log",
}


def test_wazuh_alert():
    out = run(dict(WAZUH_SSH))
    assert out["event.dataset"] == "wazuh.alerts" and out["event.kind"] == "alert"
    assert out["event.severity"] == 67 and out["rule.id"] == "5763"
    assert out["message"].startswith("sshd: brute force") and out["rule.name"] == out["message"]
    assert out["rule.category"] == "authentication_failures"
    assert out["event.category"] == "authentication" and out["event.outcome"] == "failure"
    assert out["threat.technique.id"] == ["T1110"]
    assert out["host.name"] == "web01" and out["host.ip"] == "192.0.2.15"
    assert out["observer.name"] == "wazuh-manager" and out["agent.id"] == "001"
    assert out["source.ip"] == "203.0.113.5" and out["source.port"] == 55555
    assert out["user.name"] == "admin" and out["_ns"] == "wazuh"
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, 123000, tzinfo=UTC)


def test_wazuh_syscheck_and_web():
    fim = {"timestamp": "2024-01-15T10:20:30+0000",
           "rule": {"level": 7, "id": "550", "description": "Integrity checksum changed.",
                    "groups": ["ossec", "syscheck", "syscheck_entry_modified"]},
           "agent": {"id": "002", "name": "db01"},
           "syscheck": {"path": "/etc/passwd", "event": "modified", "size_after": "1234",
                        "sha256_after": "A" * 64, "md5_after": "b" * 32, "uname_after": "root"}}
    out = run(fim)
    assert out["file.path"] == "/etc/passwd" and out["file.hash.sha256"] == "a" * 64
    assert out["file.hash.md5"] == "b" * 32 and out["event.action"] == "modified"
    assert out["event.category"] == "file" and out["event.severity"] == 47
    web = {"timestamp": "2024-01-15T10:20:30+0000",
           "rule": {"level": 6, "id": "31101", "description": "Web server 400 error code.",
                    "groups": ["web", "accesslog", "attack"]},
           "agent": {"id": "003", "name": "web02", "ip": "not-an-address"},
           "data": {"protocol": "GET", "srcip": "198.51.100.9", "id": "404",
                    "url": "/admin/config.php"}}
    out = run(web)
    assert out["http.request.method"] == "GET" and out["http.response.status_code"] == 404
    assert out["url.path"] == "/admin/config.php" and "host.ip" not in out
    assert out["host.address"] == "not-an-address"
    with pytest.raises(ParseError):
        parse({"agent": {}}, ctx("wazuh"))


# --- Windows -----------------------------------------------------------------------

def test_windows_winlogbeat_fixture():
    f4625, f4624, f4688, f4672, f4720, f4728, f7045, sysmon = [
        run(r) for r in ndjson("windows_winlogbeat.ndjson")]
    assert f4625["event.dataset"] == "windows.security" and f4625["event.code"] == "4625"
    assert f4625["winlog.event_id"] == 4625 and f4625["event.outcome"] == "failure"
    assert f4625["event.category"] == "authentication" and f4625["event.action"] == "logon-failed"
    assert f4625["event.type"] == "start" and f4625["event.severity"] == 30
    assert f4625["user.name"] == "bob" and f4625["user.domain"] == "EXAMPLE"
    assert f4625["source.ip"] == "203.0.113.5" and f4625["source.port"] == 55555
    assert f4625["winlog.logon.type"] == "3" and f4625["event.reason"] == "wrong password"
    assert "process.name" not in f4625 and f4625["host.name"] == "ws01.example.com"
    assert f4625["observer.vendor"] == "Microsoft" and f4625["_ns"] == "winlog"
    assert f4625["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, tzinfo=UTC)
    assert f4624["event.outcome"] == "success" and "source.ip" not in f4624
    assert f4624["process.name"] == "svchost.exe" and f4624["process.pid"] == 0x3E4
    assert f4624["winlog.logon.type"] == "10" and f4624["event.severity"] == 10
    assert f4688["process.name"] == "cmd.exe"
    assert f4688["process.executable"] == "C:\\Windows\\System32\\cmd.exe"
    assert f4688["process.pid"] == 0x1A2B and f4688["process.parent.pid"] == 0x3E8
    assert f4688["process.parent.name"] == "explorer.exe"
    assert f4688["process.command_line"] == "cmd.exe /c whoami"
    assert f4688["event.category"] == "process" and f4688["user.name"] == "alice"
    assert f4672["winlog.privileges"] == ["SeSecurityPrivilege", "SeBackupPrivilege",
                                          "SeDebugPrivilege"]
    assert f4672["user.name"] == "admin" and f4672["event.severity"] == 20
    assert f4672["host.name"] == "dc01.example.com"
    assert f4720["user.target.name"] == "newuser" and f4720["user.name"] == "admin"
    assert f4720["event.type"] == "creation" and f4720["event.severity"] == 50
    assert f4728["user.target.name"] == "New User" and f4728["group.name"] == "Domain Admins"
    assert f4728["user.target.distinguished_name"].startswith("CN=New User,")
    assert f7045["event.dataset"] == "windows.system" and f7045["service.name"] == "ExampleSvc"
    assert f7045["file.path"] == "C:\\Temp\\svc.exe" and f7045["service.account"] == "LocalSystem"
    assert f7045["event.action"] == "service-installed"
    assert sysmon["event.dataset"] == "windows.microsoft_windows_sysmon_operational"
    assert sysmon["message"] == "Network connection detected" and sysmon["event.severity"] == 15


def test_windows_nxlog_fixture():
    f4625, f4688 = [run(r, timezone="Europe/Zurich") for r in ndjson("windows_nxlog.ndjson")]
    assert f4625["event.dataset"] == "windows.security" and f4625["host.name"] == "ws03.example.com"
    assert f4625["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, tzinfo=UTC)
    assert f4625["source.ip"] == "2001:db8::5" and "source.port" not in f4625
    assert f4625["event.reason"] == "user name does not exist"
    assert f4625["event.provider"] == "Microsoft-Windows-Security-Auditing"
    assert f4688["process.name"] == "powershell.exe" and f4688["process.pid"] == 0x2B3C
    assert f4688["process.parent.pid"] == 0x1A2B and f4688["process.parent.name"] == "cmd.exe"
    with pytest.raises(ParseError):
        parse({"Channel": "Security"}, ctx("windows"))


# --- generic JSON + JSONPath-lite ---------------------------------------------------

def test_jsonpath_lite_compile_and_extract():
    assert compile_path("a.b.c") == ("a", "b", "c")
    assert compile_path("$.a[0]") == ("a", 0)
    assert compile_path("$['x.y'][-1]") == ("x.y", -1)
    assert compile_path('a["key.with.dots"].z') == ("a", "key.with.dots", "z")
    assert compile_path("$") == ()
    doc = {"a": {"b": [{"c": 1}, {"c": 2}]}, "k.dot": "v", "q": 'x"y'}
    assert extract(doc, "a.b[1].c") == 2
    assert extract(doc, "$.a.b[-1].c") == 2
    assert extract(doc, '["k.dot"]') == "v"
    assert extract(doc, "a.b[5].c") is None
    assert extract(doc, "a.missing") is None
    assert extract(doc, "a.b.c") is None  # key step on a list
    assert extract(doc, "bad..path") is None


@pytest.mark.parametrize("expr,pos", [
    ("", 0), ("a..b", 2), (".a", 0), ("a.", 2), ("a[", 1), ("a[x]", 2), ('a["x', 2),
    ("a[0]b", 4), ("a b", 1), ("$x", 1), ("a.[0]", 2), ("a['x'", 5), ("a[-]", 2), ("a[*]", 2),
])
def test_jsonpath_lite_errors_name_position(expr, pos):
    with pytest.raises(ValueError, match=f"position {pos}"):
        compile_path(expr)


def test_json_default_mapping_and_passthrough():
    rec = {"timestamp": "2024-01-15T10:20:30Z", "msg": "user logged in", "level": "warning",
           "src_ip": "192.0.2.5", "src_port": "4444", "dst_ip": "bogus", "hostname": "app01",
           "user": "dave", "action": "login", "outcome": "success",
           "source.geo.country_iso_code": "CH", "destination": {"port": 8443},
           "event": {"category": "authentication", "dataset": "ignored"},
           "labels": {"team": "blue", "n": 1}}
    out = run(rec, kind="json")
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, tzinfo=UTC)
    assert out["message"] == "user logged in" and out["event.severity"] == 45
    assert out["source.ip"] == "192.0.2.5" and out["source.port"] == 4444
    assert "destination.ip" not in out and out["destination.address"] == "bogus"
    assert out["host.name"] == "app01" and out["user.name"] == "dave"
    assert out["event.action"] == "login" and out["event.outcome"] == "success"
    assert out["source.geo.country_iso_code"] == "CH" and out["destination.port"] == 8443
    assert out["event.category"] == "authentication"
    assert out["event.dataset"] == "json" and out["labels"] == {"team": "blue", "n": "1"}
    assert out["_ns"] == "json" and out["_original"] is rec
    assert run(rec, kind="json", dataset="app.audit")["event.dataset"] == "app.audit"


def test_json_field_map():
    rec = {"when": 1705314030, "detail": {"src": ["198.51.100.1", "198.51.100.2"]},
           "who": {"name": "erin"}, "sev": 9, "tags": ["a", "b"], "custom": {"x": 1}}
    fmap = {"ts": "when", "source.ip": "$.detail.src[-1]", "user.name": "who.name",
            "event.severity": "sev", "threat.technique.id": "tags", "message": "missing.path",
            "app.custom": "custom", "_ns": "who", "event.dataset": "who.name"}
    out = run(rec, kind="json", field_map=fmap)
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, tzinfo=UTC)
    assert out["source.ip"] == "198.51.100.2" and out["user.name"] == "erin"
    assert out["event.severity"] == 90 and out["threat.technique.id"] == ["a", "b"]
    assert "message" not in out and out["app.custom"] == {"x": 1}
    assert out["_ns"] == "json" and out["event.dataset"] == "json"


# --- webhook -------------------------------------------------------------------------

def test_webhook_alertmanager_shape():
    rec = {"version": "4", "status": "firing", "receiver": "veyrs",
           "alerts": [{"status": "firing",
                       "labels": {"alertname": "HostDown", "severity": "critical",
                                  "instance": "db01.example.com:9100"},
                       "annotations": {"summary": "Host db01 is down"},
                       "startsAt": "2024-01-15T10:20:30Z",
                       "generatorURL": "https://prom.example.com/graph"}]}
    out = run(rec, kind="webhook")
    assert out["event.kind"] == "alert" and out["event.dataset"] == "webhook"
    assert out["event.severity"] == 90 and out["rule.name"] == "HostDown"
    assert out["message"] == "Host db01 is down" and out["host.name"] == "db01.example.com"
    assert out["ts"] == dt.datetime(2024, 1, 15, 10, 20, 30, tzinfo=UTC)
    assert out["event.action"] == "firing" and out["event.type"] == "start"
    assert out["url.full"] == "https://prom.example.com/graph" and out["_ns"] == "webhook"


def test_webhook_heuristics_and_field_map():
    out = run({"title": "Login anomaly", "priority": 1, "created_at": "2024-01-15T10:20:30Z",
               "actor": {"login": "frank"}, "client_ip": "203.0.113.7", "state": "resolved"},
              kind="webhook", dataset="saas.audit")
    assert out["event.severity"] == 90 and out["user.name"] == "frank"
    assert out["source.ip"] == "203.0.113.7" and out["event.type"] == "end"
    assert out["event.dataset"] == "saas.audit"
    assert run({"severity": "P3"}, kind="webhook")["event.severity"] == 50
    assert run({"severity": 4}, kind="webhook")["event.severity"] == 80
    assert run({"level": 7}, kind="webhook")["event.severity"] == 70
    plain = run({"text": "deploy finished", "ip": "not-an-ip"}, kind="webhook")
    assert plain["event.kind"] == "event" and "source.ip" not in plain
    mapped = run({"x": {"y": "custom message"}, "title": "T"}, kind="webhook",
                 field_map={"message": "x.y"})
    assert mapped["message"] == "custom message" and mapped["rule.name"] == "T"


# --- hostile input -------------------------------------------------------------------

HOSTILE = [
    "A" * 300_000,
    "CEF:0|" + "|" * 10 + "=" * 100_000,
    "CEF:0|a|b|c|d|e|5|" + "k=" * 50_000,
    "CEF:0|a|b|c|d|e|5|" + "\\" * 70_001,
    "<13>" + '"' * 100_000,
    'a="' * 30_000,
    "date=2024-01-15 " + 'x="unterminated ' * 5000,
    "<134>1 2024-01-15T10:20:30Z h a p m [" + "x" * 70_000,
    "<134>1 2024-01-15T10:20:30Z h a p m " + '[id k="' * 10_000,
    "\x00\xff\xfe binary \x1b[31m garbage \udcff",
    b"\x00\x01\x02\xff\xfe\xfd" * 10_000,
    "{" * 200_000,
    "[" * 50_000,
    '{"a":' * 100_000 + "1" + "}" * 100_000,
    "Jan 15 10:20:30 " + "h" * 70_000,
    "<191>Feb 30 25:61:61 host app: impossible date",
    "type=traffic logid=1 srcip=" + "9" * 70_000,
    "",
    "   ",
]


@pytest.mark.parametrize("kind", list(KINDS))
def test_hostile_input_only_parse_error(kind):
    for record in HOSTILE:
        started = time.monotonic()
        try:
            out = parse(record, ctx(kind))
        except ParseError:
            pass
        else:
            check_types(out)
        assert time.monotonic() - started < 2.0, (kind, repr(record)[:60])


@pytest.mark.parametrize("kind", ["json", "suricata", "zeek", "wazuh", "windows", "webhook"])
def test_hostile_json_objects(kind):
    weird = [
        {"event_type": ["x"], "src_ip": {"a": 1}, "alert": "str", "dns": [1], "flow": 3},
        {"_path": 5, "uid": [], "id.orig_h": 12, "ts": "yesterday", "answers": "x"},
        {"rule": {"level": "high", "groups": "one", "mitre": []}, "agent": "x", "data": [1]},
        {"winlog": {"event_id": "4625", "event_data": "x"}, "@timestamp": 10 ** 30},
        {"EventID": 10 ** 12, "Channel": "Security"},
        {"title": {"a": 1}, "severity": True, "alerts": [1, 2], "timestamp": -5},
        {"source": {"ip": {"deep": {"er": 1}}}, "labels": [1], "event": {"severity": "x"}},
        {"a" * 1000: "b" * 100_000},
    ]
    weird.append({"source.port": 99999, "source.ip": 5, "host": {"ip": "nope"}, "ts": True})
    for rec in weird:
        for fmap in ({}, {"source.ip": "source.ip", "ts": "timestamp", "source.port": "a"}):
            try:
                out = parse(rec, ctx(kind, field_map=fmap))
            except ParseError:
                continue
            check_types(out)


def test_long_line_is_truncated_not_rejected():
    line = "<13>Jan 15 10:20:30 host app: " + "x" * 200_000
    out = run(line, kind="syslog")
    assert len(out["message"]) < 70_000
    cef = "CEF:0|V|P|1|id|n|1|msg=" + "y" * 200_000
    out = run(cef, kind="cef")
    assert 60_000 < len(out["message"]) <= 64 * 1024


def test_parsers_never_mutate_input():
    rec = json.loads(json.dumps(WAZUH_SSH))
    before = json.dumps(rec, sort_keys=True)
    run(rec)
    assert json.dumps(rec, sort_keys=True) == before


# --- DNS servers ---------------------------------------------------------------

def test_dns_server_logs():
    lines = [ln for ln in (FIX / "dns_servers.log").read_text().splitlines() if not ln.startswith("# ")]
    now = dt.datetime(2026, 12, 30, 12, tzinfo=UTC)
    rows = []
    for line in lines:
        assert detect(line) == "dns", line
        out = run(line, received_at=now)
        assert out["event.category"] == "network" and out["network.protocol"] == "dns"
        rows.append((out["event.dataset"], out.get("source.ip"), out["dns.question.name"],
                     out.get("dns.question.type"), out["dns.type"], out.get("dns.response_code"),
                     out["event.type"], out.get("dns.answers")))
    assert rows == [
        ("bind.query", "192.0.2.5", "www.example.com", "AAAA", "query", None, "allowed", None),
        ("bind.query", "2001:db8::5", "www.example.net", "TXT", "query", None, "allowed", None),
        ("bind.query", "192.0.2.5", "bad.example.org", "A", "answer", "NXDOMAIN", "denied", None),
        ("unbound.query", "192.0.2.6", "www.example.com", "A", "query", None, "allowed", None),
        ("unbound.query", "192.0.2.6", "nothere.example.com", "A", "answer", "NXDOMAIN", "allowed", None),
        ("unbound.query", "192.0.2.6", "bad.example.org", "A", "answer", None, "denied", None),
        ("dnsmasq.query", "192.0.2.7", "www.example.com", "A", "query", None, "allowed", None),
        ("dnsmasq.query", "192.0.2.7", "www.example.com", "HTTPS", "query", None, "allowed", None),
        ("dnsmasq.query", "192.0.2.7", "www.example.com", None, "answer", "NOERROR", "allowed", ["198.51.100.7"]),
        ("dnsmasq.query", None, "bad.example.org", None, "answer", "NOERROR", "denied", None),
        ("dnsmasq.query", None, "nothere.example.com", None, "answer", "NXDOMAIN", "allowed", None),
        ("windows.dns", "192.0.2.8", "www.example.com", "A", "query", None, "allowed", None),
        ("windows.dns", "192.0.2.8", "nothere.example.com", "A", "answer", "NXDOMAIN", "allowed", None),
        ("windows.dns", None, "www.example.com", "A", "query", None, "allowed", None),
        ("adguard.query", "192.0.2.9", "www.example.com", "A", "answer", "NOERROR", "allowed", ["198.51.100.7"]),
        ("adguard.query", "192.0.2.9", "ads.example.org", "A", "answer", "NOERROR", "denied", None),
        ("adguard.query", "192.0.2.9", "phish.example.org", "A", "answer", None, "denied", None),
    ]
    assert run(lines[0])["ts"] == dt.datetime(2026, 12, 30, 10, 0, 0, 123000, tzinfo=UTC)
    assert run(lines[0])["destination.ip"] == "192.0.2.53"
    assert run(lines[11])["ts"] == dt.datetime(2026, 11, 17, 6, tzinfo=UTC)
    assert run(lines[12])["ts"] == dt.datetime(2026, 11, 17, 18, 0, 1, tzinfo=UTC)
    assert run(lines[13])["destination.ip"] == "198.51.100.53"          # this server asking the next one
    assert run(lines[16])["dns.threat"].startswith("AdGuard Home")
    # What else a DNS server writes stays a syslog line, also with the kind set by hand.
    other = "Dec 30 10:00:04 dnsmasq[123]: forwarded www.example.com to 192.0.2.53"
    assert detect(other) == "syslog" and run(other, "dns")["event.dataset"] == "syslog"
    with pytest.raises(ParseError):
        run("Message logging key (for packets - other items use a subset of these fields):", "dns")


def test_dns_of_fortinet_and_windows():
    # FortiOS administration guide, "Sample logs by log type" (DNS filter), answer and query lines
    base = ('date=2026-05-15 time=15:05:49 logid="1501054802" type="utm" subtype="dns" eventtype="dns-response" '
            'level="notice" vd="vdom1" eventtime=1778857549740931155 policyid=1 srcip=192.0.2.22 srcport=50002 '
            'dstip=198.51.100.100 dstport=53 proto=17 profile="default" xid=57945 qname="www.example.com" qtype="AAAA" '
            'qtypeval=28 qclass="IN" ipaddr="2001:db8::11" msg="Domain is monitored" action="pass" cat=52 '
            'catdesc="Information Technology"')
    out = run(base)
    assert out["event.dataset"] == "fortigate.utm" and out["dns.answers"] == ["2001:db8::11"]
    assert (out["dns.type"], out["rule.name"], out["event.type"]) == ("answer", "Information Technology", "allowed")
    bot = run(base.replace('action="pass"', 'action="block" botnetdomain="www.example.com" rcode=3'))
    assert bot["event.type"] == "denied" and "botnet" in bot["dns.threat"] and bot["dns.response_code"] == "NXDOMAIN"
    # FortiADC log reference, 0108008006 (traffic: SLB DNS)
    adc = run("date=2026-08-19 time=19:17:57 log_id=0108008006 type=traffic subtype=slb_dns pri=information vd=root "
              "ibytes=34 obytes=83 proto=17 service=dns src=192.0.2.1 src_port=35648 dst=192.0.2.100 dst_port=53 "
              "policy=VS1 action=accept dns_req=Request domain www.example.com. type 1 dns_resp=Get response "
              "srccountry=United States")
    assert adc["event.dataset"] == "fortiadc.traffic"
    assert (adc["dns.question.name"], adc["dns.question.type"]) == ("www.example.com", "A")
    # Microsoft-Windows-DNSServer/Analytical 256 and 257, Sysmon 22
    srv = {"EventID": 256, "Channel": "Microsoft-Windows-DNSServer/Analytical", "Hostname": "dc1.example.com",
           "Source": "192.0.2.30", "InterfaceIP": "192.0.2.53", "QNAME": "www.Example.com.", "QTYPE": "28"}
    q = run(srv)
    assert (q["source.ip"], q["dns.question.name"], q["dns.question.type"], q["dns.type"]) == (
        "192.0.2.30", "www.example.com", "AAAA", "query")
    a = run({**srv, "EventID": 257, "Destination": "192.0.2.30", "RCODE": "3"})
    assert (a["source.ip"], a["dns.response_code"], a["dns.type"]) == ("192.0.2.30", "NXDOMAIN", "answer")
    sysmon = run({"@timestamp": "2026-12-30T10:00:00Z", "winlog": {
        "event_id": 22, "channel": "Microsoft-Windows-Sysmon/Operational", "computer_name": "pc7.example.com",
        "event_data": {"QueryName": "www.example.com", "QueryStatus": "0", "Image": "C:\\Tools\\a.exe",
                       "QueryResults": "type:  5 x.example.net;::ffff:198.51.100.7;"}}})
    assert sysmon["host.name"] == "pc7.example.com" and sysmon["dns.answers"] == ["198.51.100.7"]
    assert sysmon["process.name"] == "a.exe" and sysmon["dns.response_code"] == "NOERROR"
