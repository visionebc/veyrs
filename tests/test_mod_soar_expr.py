"""SOAR expression language and cron: semantics, budgets, and attempted injection."""
from __future__ import annotations

import datetime as dt

import pytest

from veyrs.features.soar import cron, expr

UTC = dt.timezone.utc
DATA = {
    "trigger": {"event": "alert.created",
                "payload": {"severity": "high", "source_ip": "203.0.113.9", "count": 7,
                            "entities": [{"type": "ip", "value": "203.0.113.9"},
                                         {"type": "url", "value": "https://phish.example.net/x"}],
                            "tags": ["phishing", "mail"]}},
    "steps": {"tip": {"matched": 2, "results": {"203.0.113.9": [{"confidence": 80}]}}},
    "vars": {},
}


@pytest.mark.parametrize("source,expected", [
    ("1 + 2 * 3", 7),
    ("(1 + 2) * 3", 9),
    ("trigger.payload.severity == 'high'", True),
    ("trigger.payload.count >= 5 and trigger.payload.count < 10", True),
    ("not (trigger.payload.count > 100)", True),
    ("'phishing' in trigger.payload.tags", True),
    ("'spam' not in trigger.payload.tags", True),
    ("trigger.payload.tags contains 'mail'", True),
    ("trigger.payload.source_ip startswith '203.'", True),
    ("steps.tip.results['203.0.113.9'][0].confidence", 80),
    ("steps.tip.results[trigger.payload.source_ip][0].confidence > 50", True),
    ("trigger.payload.missing.deeper", None),
    ("exists(trigger.payload.missing)", False),
    ("default(trigger.payload.missing, 'n/a')", "n/a"),
    ("len(trigger.payload.entities)", 2),
    ("pluck(where(trigger.payload.entities, 'type', 'url'), 'value')", ["https://phish.example.net/x"]),
    ("domain_of('Alice <alice@Example.ORG>')", "example.org"),
    ("domain_of('https://user@phish.example.net:8443/a?b')", "phish.example.net"),
    ("in_cidr(trigger.payload.source_ip, '203.0.113.0/24')", True),
    ("is_private_ip('198.19.14.40')", True),
    ("is_private_ip('192.0.2.1')", False),        # documentation range: not internal
    ("is_private_ip('203.0.113.5')", False),
    ("join(['a', 'b'], '-')", "a-b"),
    ("max([3, 9, 1])", 9),
    ("'a' + 'b'", "ab"),
    ("[1, 2] + [3]", [1, 2, 3]),
    ("trigger.payload.count > 'x'", False),       # mixed types order as false, never raise
    ("null == null", True),
])
def test_semantics(source, expected):
    assert expr.evaluate(source, DATA) == expected


def test_templates_keep_types_or_interpolate():
    assert expr.render("{{ trigger.payload.entities }}", DATA) == DATA["trigger"]["payload"]["entities"]
    assert expr.render("IP {{ trigger.payload.source_ip }} x{{ trigger.payload.count }}", DATA) == "IP 203.0.113.9 x7"
    assert expr.render({"a": ["{{ 1 + 1 }}", "plain"]}, DATA) == {"a": [2, "plain"]}
    assert expr.check_template({"x": "{{ broken( }}"})


@pytest.mark.parametrize("attack", [
    "__import__('os').system('id')",            # unknown function
    "eval('1')",
    "exec('x')",
    "open('/etc/passwd')",
    "getattr(trigger, '__class__')",
    "lambda: 1",
    "trigger.__class__.__mro__",                # resolves to null, never a Python attribute
    "().__class__",
    "[x for x in trigger]",
    "trigger.payload; 1",
    "a = 1",
    "`id`",
    "trigger.payload.severity.upper()",          # no method calls
    "{{ 1 }}",
    "1 ** 100000",
])
def test_injection_is_refused_or_harmless(attack):
    try:
        value = expr.evaluate(attack, DATA)
    except expr.ExprError:
        return
    # The only attacks allowed to evaluate are those that walk JSON and find nothing.
    assert value is None, (attack, value)


def test_dunder_keys_are_plain_dictionary_lookups():
    data = {"x": {"__class__": "just a key"}}
    assert expr.evaluate("x.__class__", data) == "just a key"
    assert expr.evaluate("x.__dict__", data) is None


def test_python_objects_in_context_are_never_traversed():
    class Secret:
        token = "s3cret"

    assert expr.evaluate("obj.token", {"obj": Secret()}) is None
    assert expr.evaluate("obj['token']", {"obj": Secret()}) is None


@pytest.mark.parametrize("bomb", [
    "'a' * 1000000000",                         # strings do not multiply
    "'x' * 3",
    "(" * 60 + "1" + ")" * 60,                  # nesting depth
    " + ".join(["1"] * 300),                    # token budget
])
def test_resource_budgets(bomb):
    with pytest.raises(expr.ExprError):
        expr.evaluate(bomb, DATA)


def test_size_limits_hold():
    big = {"s": "x" * 60_000}
    with pytest.raises(expr.ExprError):
        expr.evaluate("s + s", big)
    many = {"l": ["y" * 100] * 9_000}
    with pytest.raises(expr.ExprError):
        expr.evaluate("join(l, '" + "z" * 200 + "')", many)
    with pytest.raises(expr.ExprError):
        expr.evaluate("x" * 3000, {})


def test_parse_errors_carry_a_position():
    with pytest.raises(expr.ExprError) as exc:
        expr.parse("severity == ")
    assert exc.value.position is not None
    with pytest.raises(expr.ExprError, match="unknown function"):
        expr.parse("system('id')")
    with pytest.raises(expr.ExprError, match="arguments"):
        expr.parse("len(1, 2)")


def test_cron_parsing_and_next_fire():
    c = cron.parse("*/15 * * * *")
    t = dt.datetime(2026, 11, 29, 10, 7, tzinfo=UTC)
    assert cron.next_after(c, t) == dt.datetime(2026, 11, 29, 10, 15, tzinfo=UTC)
    weekly = cron.parse("30 2 * * mon", "Europe/Zurich")
    # Monday 2026-11-30 02:30 Zurich = 01:30 UTC
    assert cron.next_after(weekly, t) == dt.datetime(2026, 11, 30, 1, 30, tzinfo=UTC)
    dom_or_dow = cron.parse("0 0 1 * sun")
    assert cron.next_after(dom_or_dow, dt.datetime(2026, 11, 29, 1, tzinfo=UTC)) == \
        dt.datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
    for bad in ("* * *", "61 * * * *", "* * * * mon-sun/x", "5-1 * * * *", "0 0 30 2 *"):
        with pytest.raises(cron.CronError):
            cron.validate(bad)
