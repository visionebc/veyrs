"""Sigma compiler: YAML subset, modifiers, conditions, aggregations, field mapping,
the VQL it emits (compiled by the real VQL compiler) and the constructs it refuses."""
from __future__ import annotations

import base64
import uuid

import pytest

from veyrs.features.detection import logic, sigma, yamlsafe
from veyrs.features.events import vql

ORG = uuid.UUID("00000000-0000-0000-0000-000000000001")


def rule(detection: str, logsource: str = "{product: windows, service: security}", extra: str = "") -> sigma.SigmaRule:
    return sigma.compile_one(f"title: t\nlogsource: {logsource}\n{extra}detection:\n{detection}")


def compiles(r: sigma.SigmaRule) -> None:
    """The emitted VQL goes through the events compiler (fields, functions, types)."""
    vql.compile_query(ORG, r.vql, earliest="-1h", latest="now")


def matches(r: sigma.SigmaRule, row: dict) -> bool:
    return logic.evaluate(r.logic, row.get)


W = "winlog.event_data."


# --------------------------------------------------------------------------
# YAML reader
# --------------------------------------------------------------------------
def test_yaml_subset_reads_what_sigma_uses():
    doc = yamlsafe.load(r"""
title: x   # comment
description: one
    two
list: [a, 'b c', 3, null]
map: {k: v, n: 1.5}
block: |
  first
    indented
folded: >-
  a
  b
quoted: "tab\there \u00e9"
single: 'it''s'
hex: 0x10
seq:
- a: 1
  b: 2
- - x
""")
    assert doc["description"] == "one two" and doc["list"] == ["a", "b c", 3, None]
    assert doc["map"] == {"k": "v", "n": 1.5} and doc["block"] == "first\n  indented\n"
    assert doc["folded"] == "a b" and doc["quoted"] == "tab\there \u00e9" and doc["single"] == "it's"
    assert doc["hex"] == "0x10" and doc["seq"] == [{"a": 1, "b": 2}, ["x"]]
    assert yamlsafe.load_all("a: 1\n---\nb: 2\n") == [{"a": 1}, {"b": 2}]


@pytest.mark.parametrize("text", ["a: &anchor 1", "a: *alias", "a: !tag 1", "a: 1\na: 2",
                                  "a:\n\t- 1", "a: 'open", "a: [1, 2", "%YAML 1.2\n---\na: 1"])
def test_yaml_refuses(text):
    with pytest.raises(yamlsafe.YamlError):
        yamlsafe.load(text)


# --------------------------------------------------------------------------
# matching semantics
# --------------------------------------------------------------------------
def test_plain_values_are_case_insensitive_with_wildcards():
    r = rule("  sel:\n    EventID: 4625\n    TargetUserName: 'Adm*'\n  condition: sel")
    compiles(r)
    assert matches(r, {"winlog.event_id": "4625", W + "TargetUserName": "administrator"})
    assert matches(r, {"winlog.event_id": 4625, "winlog.TargetUserName": "ADMIN"})        # NXLog path
    assert not matches(r, {"winlog.event_id": "4624", W + "TargetUserName": "admin"})
    assert not matches(r, {"winlog.event_id": "4625", W + "TargetUserName": "xadmin"})
    assert "lower(winlog.event_id) = \"4625\"" in r.where


def test_modifiers_contains_startswith_endswith_all_cased():
    r = rule("  a:\n    CommandLine|contains|all: [' -nop', 'hidden']\n"
             "  b:\n    ParentImage|endswith: '\\winword.exe'\n"
             "  c:\n    Image|startswith|cased: 'C:\\Users'\n"
             "  condition: a and (b or c)", "{product: windows, category: process_creation}")
    compiles(r)
    base = {"process.command_line": "powershell -NoP -w HIDDEN -nop"}
    assert matches(r, {**base, "process.parent.executable": "C:\\Office\\WINWORD.EXE"})
    assert matches(r, {**base, "process.executable": "C:\\Users\\x\\a.exe"})
    assert not matches(r, {**base, "process.executable": "c:\\users\\x\\a.exe"})          # cased
    assert not matches(r, {"process.command_line": "-nop only", "process.executable": "C:\\Users\\a"})


def test_escaped_wildcards_are_literals():
    r = rule(r"  sel:" "\n" r"    Message|contains: 'a\*b'" "\n  condition: sel")
    assert matches(r, {"message": "xx a*b yy"}) and not matches(r, {"message": "aXXb"})
    compiles(r)


def test_null_exists_numeric_cidr_fieldref():
    r = rule("  n:\n    SubjectUserName: null\n"
             "  e:\n    LogonType|exists: true\n"
             "  g:\n    LogonType|gte: 10\n"
             "  ip:\n    IpAddress|cidr: ['192.0.2.0/24', '2001:db8::/32']\n"
             "  same:\n    TargetUserName|fieldref: SubjectUserName\n"
             "  condition: (n and e) or (g and ip) or same")
    compiles(r)
    assert matches(r, {W + "LogonType": "3"})                                        # null + exists
    assert matches(r, {W + "LogonType": "10", W + "IpAddress": "192.0.2.44", W + "SubjectUserName": "x"})
    assert matches(r, {W + "LogonType": "2", W + "IpAddress": "2001:db8::1", "winlog.SubjectUserName": "x"}) is False
    assert matches(r, {W + "TargetUserName": "Bob", W + "SubjectUserName": "bob"})   # fieldref
    assert not matches(r, {W + "LogonType": "11", W + "IpAddress": "198.51.100.1", W + "SubjectUserName": "x"})


def test_base64_base64offset_utf16_windash():
    r = rule("  a:\n    CommandLine|base64: 'whoami'\n  condition: a",
             "{product: windows, category: process_creation}")
    assert matches(r, {"process.command_line": "x " + base64.b64encode(b"whoami").decode() + " y"}) is False
    r = rule("  a:\n    CommandLine|base64|contains: 'whoami'\n  condition: a",
             "{product: windows, category: process_creation}")
    assert matches(r, {"process.command_line": "x " + base64.b64encode(b"whoami").decode() + " y"})
    r = rule("  a:\n    CommandLine|base64offset|contains: 'http://'\n  condition: a",
             "{product: windows, category: process_creation}")
    compiles(r)
    for prefix in (b"", b"a", b"ab"):
        blob = base64.b64encode(prefix + b"http://evil").decode()
        assert matches(r, {"process.command_line": blob}), prefix
    r = rule("  a:\n    CommandLine|utf16le|base64offset|contains: 'IEX'\n  condition: a",
             "{product: windows, category: process_creation}")
    assert matches(r, {"process.command_line": base64.b64encode("x IEX (".encode("utf-16-le")).decode()})
    r = rule("  a:\n    CommandLine|windash|contains: ' -encodedcommand '\n  condition: a",
             "{product: windows, category: process_creation}")
    compiles(r)
    for dash in ("-", "/", "\u2013", "\u2014", "\u2015"):
        assert matches(r, {"process.command_line": f"powershell {dash}EncodedCommand abc"}), dash


def test_regex_is_relaxed_in_sql_and_checked_in_python():
    r = rule("  a:\n    CommandLine|re|i: 'evil[0-9]+\\.exe'\n  b:\n    CommandLine|re: '^safe'\n"
             "  condition: a and not b", "{product: windows, category: process_creation}")
    compiles(r)
    assert r.needs_python
    assert "true" in r.where and "false" in r.where          # positive / negated relaxation
    assert matches(r, {"process.command_line": "run EVIL42.EXE now"})
    assert not matches(r, {"process.command_line": "safe evil1.exe"})


def test_keywords_and_condition_forms():
    r = rule("  kw:\n    - 'failed password'\n    - 'invalid user'\n"
             "  sel_a:\n    User: root\n  sel_b:\n    User: admin\n  _helper:\n    User: x\n"
             "  condition: kw and 1 of sel_* and not all of them",
             "{product: linux, service: sshd}")
    compiles(r)
    assert matches(r, {"message": "Failed password for root", "user.name": "root"})
    assert not matches(r, {"message": "accepted for root", "user.name": "root"})
    two = rule("  a:\n    EventID: 1\n  b:\n    EventID: 2\n  c:\n    Channel: Security\n"
               "  condition: 2 of them")
    compiles(two)
    assert "if(" in two.where
    assert matches(two, {"winlog.event_id": "1", "winlog.channel": "security"})
    assert not matches(two, {"winlog.event_id": "1"})
    lst = sigma.compile_one("title: t\nlogsource: {product: windows}\ndetection:\n"
                            "  a: {EventID: 1}\n  b: {EventID: 2}\n  condition: [a, b]\n")
    assert matches(lst, {"winlog.event_id": "2"})


def test_list_of_maps_is_or_and_map_is_and():
    r = rule("  sel:\n    - EventID: 4624\n      LogonType: 10\n    - EventID: 4625\n  condition: sel")
    assert matches(r, {"winlog.event_id": "4625"})
    assert matches(r, {"winlog.event_id": "4624", W + "LogonType": "10"})
    assert not matches(r, {"winlog.event_id": "4624", W + "LogonType": "2"})


def test_aggregation_becomes_a_threshold():
    r = rule("  sel:\n    EventID: 4625\n  timeframe: 10m\n  condition: sel | count(TargetUserName) by IpAddress >= 20")
    compiles(r)
    assert r.threshold == {"func": "dc", "op": ">=", "value": 20, "field": "sigma_TargetUserName"}
    assert r.group_by == ["sigma_IpAddress"] and r.window_seconds == 600
    assert any(e.startswith("sigma_IpAddress = coalesce(") for e in r.evals)
    web = rule("  sel:\n    sc-status: 500\n  timeframe: 1h\n  condition: sel | count() by cs-host > 50",
               "{category: webserver}")
    compiles(web)
    assert web.group_by == ["url.domain"] and web.threshold["func"] == "count"


def test_metadata_tags_level_and_mapping():
    r = sigma.compile_one("""
title: Meta
id: 0f9a8b7c-0000-4000-8000-000000000000
status: test
author: Someone
references: [https://example.org/x]
tags: [attack.credential_access, attack.t1110.003, attack.g0016, car.2013-01-002]
falsepositives: [Admins]
level: critical
logsource: {category: firewall}
detection:
  sel: {dst_port: 3389, src_ip|cidr: 203.0.113.0/24}
  condition: sel
""")
    compiles(r)
    assert r.severity == "critical" and r.technique_ids == ["T1110.003"]
    assert r.tactics == ["credential-access"] and r.falsepositives == ["Admins"]
    assert r.mapping == {"dst_port": ["destination.port"], "src_ip": ["source.ip"]}
    assert r.search == "event.category=network"


# --------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------
@pytest.mark.parametrize("text, message", [
    ("title: t\nlogsource: {product: macos}\ndetection: {a: {x: 1}, condition: a}", "not supported"),
    ("title: t\nlogsource: {product: windows, service: nosuch}\ndetection: {a: {x: 1}, condition: a}", "not supported"),
    ("title: t\nlogsource: {category: webserver}\ndetection: {a: {nosuchfield: 1}, condition: a}", "not mapped"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x|expand: '%p%'}, condition: a}", "placeholders"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x|bogus: 1}, condition: a}", "unknown modifier"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x|base64: 'a*b'}, condition: a}", "wildcards"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x|utf16le: 'a'}, condition: a}", "utf16"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x|re: '(unclosed'}, condition: a}", "regular expression"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x|contains|startswith: 'a'}, condition: a}", "only one"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x|cidr: 'nope'}, condition: a}", "CIDR"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x: 1}, condition: a | near b}", "near"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x: 1}, condition: a and b}", "unknown search identifier"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x: 1}, condition: sel*}", "1 of"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x: 1}, condition: a | count() > 5}", "timeframe"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x: 1}, condition: [a | count() > 1, a]}", "list of conditions"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x: 1}, condition: 'a and (a'}", "condition"),
    ("title: t\ncorrelation: {type: event_count, rules: [x]}", "correlation"),
    ("title: t\naction: global\nlogsource: {product: windows}", "collections"),
    ("logsource: {product: windows}\ndetection: {a: {x: 1}, condition: a}", "no title"),
    ("title: t\nlogsource: {product: windows}\ndetection: {a: {x: 1}}", "condition"),
    ("title: t\nlevel: severe\nlogsource: {product: windows}\ndetection: {a: {x: 1}, condition: a}", "level"),
])
def test_unsupported_constructs_are_refused_clearly(text, message):
    with pytest.raises(sigma.SigmaError) as exc:
        sigma.compile_one(text)
    assert message.lower() in str(exc.value).lower()


def test_multi_document_import_names_the_failing_document():
    good = "title: a\nlogsource: {product: windows}\ndetection: {s: {EventID: 1}, condition: s}\n"
    assert len(sigma.compile_text(good + "---\n" + good.replace("title: a", "title: b"))) == 2
    with pytest.raises(sigma.SigmaError) as exc:
        sigma.compile_text(good + "---\ntitle: c\nlogsource: {product: macos}\ndetection: {s: {x: 1}, condition: s}\n")
    assert "document 2" in str(exc.value)


def test_logic_round_trips_through_json():
    r = rule("  a:\n    CommandLine|re|i: 'x+'\n  b:\n    EventID: [1, 2]\n  c:\n    IpAddress|cidr: 192.0.2.0/24\n"
             "  condition: (a or b) and not c")
    again = logic.from_json(logic.to_json(r.logic))
    assert logic.to_vql(again) == r.where
