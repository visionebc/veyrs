"""VQL: lexer/parser errors with positions, compiler safety, end-to-end queries on real rows."""
from __future__ import annotations

import datetime as dt
import json
import uuid

import pytest

from events_support import enable_events, ingest, reset
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events import hooks
from veyrs.features.events.store.postgres import PostgresStore
from veyrs.features.events.vql import VQLError, ast, compile_query, parse, run
from veyrs.features.events.vql.lexer import tokenize
from veyrs.features.events.vql.timeparse import parse_time
from veyrs.models import Asset

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
ORG = uuid.UUID("00000000-0000-4000-8000-000000000001")


def compiled(q: str, **kw):  # noqa: ANN003
    kw.setdefault("now", NOW)
    kw.setdefault("max_rows", 100)
    return compile_query(ORG, q, store=PostgresStore(), **kw)


# ---------------------------------------------------------------- parser
def test_lexer_positions_and_strings():
    toks = tokenize('user.name="a \\"b\\"" | head 5')
    assert [t.kind for t in toks] == ["WORD", "OP", "STRING", "PIPE", "WORD", "WORD", "EOF"]
    assert toks[2].value == 'a "b"' and toks[3].pos == 20


@pytest.mark.parametrize("query,pos,fragment", [
    ('a="x', 2, "unterminated"),
    ("| bogus", 2, "unknown command"),
    ("x | stats", 9, "aggregation"),
    ("x | stats sum()", 10, "needs a field"),
    ("x | where a +", 13, "expected a value"),
    ("x | head 0", 9, "between"),
    ("source.ip=nope", 0, "not an IP"),
    ("(a=1", 4, "')'"),
    ("a ! b", 2, "'!'"),
    ("x | timechart span=7x count", 19, "bad span"),
    ("x | eval y", 10, "'='"),
    ("NOT earliest=-1h", 13, "top level"),
    ("x | join type=outer [ y ] on a", 14, "inner or left"),
    ("x | join [ y ]", 4, "ON"),
    ("x | rename a b", 13, "AS"),
    ("x | lookup", 10, "table name"),
])
def test_syntax_errors_point_at_the_problem(query, pos, fragment):
    with pytest.raises(VQLError) as e:
        compiled(query)
    assert e.value.position == pos, e.value.message
    assert fragment.lower() in e.value.message.lower()


def test_grammar_shapes():
    q = parse('dataset=fortiweb.attack (src=192.0.2.1 OR NOT user=adm*) "sql inj" earliest=-4h latest=now'
              ' | where severity >= 70 AND isnotnull(url.path) | eval s = round(severity / 10, 1)'
              ' | stats count() as n, dc(user.name) by host.name | sort -n | head 3')
    assert q.earliest == ("-4h", 76) and q.latest[0] == "now"
    assert isinstance(q.search, ast.SAnd)
    assert [c.name for c in q.commands] == ["where", "eval", "stats", "sort", "head"]
    stats = q.commands[2]
    assert [a.alias for a in stats.aggs] == ["n", "dc(user.name)"] and stats.by == ["host.name"]
    assert q.commands[3].keys == [("n", True)]


def test_aliases_resolve_to_canonical_fields():
    q = parse("src=192.0.2.1 dst=198.51.100.2 user=bob host=web01 severity>50")
    fields = [i.field for i in q.search.items]
    assert fields == ["source.ip", "destination.ip", "user.name", "host.name", "event.severity"]


def test_relative_times():
    assert parse_time("-24h", NOW) == NOW - dt.timedelta(hours=24)
    assert parse_time("-1d@d", NOW) == dt.datetime(2026, 11, 28, tzinfo=UTC)
    assert parse_time("@h", NOW) == NOW
    assert parse_time("-1mon", NOW) == dt.datetime(2026, 10, 29, 12, tzinfo=UTC)
    assert parse_time("2026-11-01T00:00:00Z", NOW) == dt.datetime(2026, 11, 1, tzinfo=UTC)
    with pytest.raises(VQLError):
        parse_time("yesterday-ish", NOW)


# ---------------------------------------------------------------- compiler safety
HOSTILE = ["x'; DROP TABLE security_events; --", 'a" OR 1=1 --', "$$; SELECT 1; $$", "\\'; --"]


@pytest.mark.parametrize("value", HOSTILE)
def test_values_are_always_parameters(value):
    quoted = json.dumps(value)
    for q in (f"user.name={quoted}", f"{quoted}", f"x | where lower(user.name) = {quoted}",
              f"x | eval y = coalesce(user.name, {quoted})", f"user.name in ({quoted}, b)",
              f"suricata.alert.signature={quoted}"):
        c = compiled(q)
        assert value not in c.sql, q
        assert any("DROP TABLE" in str(v) or value in str(v) or value.replace("_", "\\_") in str(v)
                   for v in c.params.values()) or "DROP" not in value


def test_tenant_and_time_bounds_are_injected_once_and_parameterized():
    c = compiled("* | stats count() as n", earliest="-1h")
    assert "organization_id = CAST(:__org AS uuid)" in c.sql
    assert c.params["__org"] == ORG
    assert c.earliest == NOW - dt.timedelta(hours=1) and c.latest == NOW
    assert str(ORG) not in c.sql


def test_doc_paths_become_json_path_parameters():
    c = compiled("suricata.alert.signature=ET*")
    assert "doc #>> CAST(:" in c.sql
    assert ["suricata", "alert", "signature"] in c.params.values()


def test_field_whitelist_rejects_odd_names():
    for bad in ('x | fields "a b"', "x | stats count() by a;b", 'x | eval "x y" = 1'):
        with pytest.raises(VQLError):
            compiled(bad)


def test_unknown_field_after_stats_is_an_error_with_position():
    with pytest.raises(VQLError) as e:
        compiled("x | stats count() as n by host.name | where user.name = \"a\"")
    assert e.value.kind == "vql_field" and e.value.position is not None


def test_time_range_limit_per_role():
    with pytest.raises(VQLError) as e:
        compiled("x earliest=-40d", max_days=31)
    assert e.value.kind == "vql_limit"
    assert compiled("x earliest=-40d", max_days=400).kind == "events"
    with pytest.raises(VQLError):   # a subsearch cannot widen it either
        compiled("x earliest=-1d | join [ y earliest=-90d ] on user.name", max_days=31)


def test_lookup_indicators_without_tip_is_a_clean_error():
    with pytest.raises(VQLError) as e:
        compiled("x | lookup indicators on source.ip")
    assert e.value.kind == "vql_lookup" and "not available" in e.value.message


def test_clickhouse_dialect_requires_trailing_lookup():
    from veyrs.features.events.store.clickhouse import ClickHouseStore

    store = ClickHouseStore("http://127.0.0.1:9", check_url=False)
    c = compile_query(ORG, "x | lookup assets on host.name", store=store, now=NOW, max_rows=10)
    assert c.post_lookups and "asset.name" in c.columns
    with pytest.raises(VQLError):
        compile_query(ORG, "x | lookup assets on host.name | stats count() by asset.name",
                      store=store, now=NOW, max_rows=10)


# ---------------------------------------------------------------- end to end
@pytest.fixture()
def corpus(org_a, org_b):
    enable_events(True)
    reset()
    a, b = org_a[0], org_b[0]
    now = dt.datetime.now(UTC).replace(microsecond=0)
    lines = []
    for i in range(30):
        lines.append({
            "timestamp": (now - dt.timedelta(minutes=i)).isoformat(),
            "message": "SQL injection blocked" if i % 3 == 0 else f"login ok for user{i % 4}",
            "source.ip": f"192.0.2.{i % 5 + 1}", "destination.ip": "198.51.100.10",
            "destination.port": 443 if i % 2 else 80, "user.name": f"user{i % 4}",
            "host.name": "web01" if i < 20 else "db01", "event.severity": (i * 7) % 100,
            "event.action": "blocked" if i % 3 == 0 else "allowed", "network.bytes": i * 100,
            "threat.technique.id": ["T1190"] if i % 3 == 0 else [], "app": {"tier": "gold" if i % 2 else "bronze"},
            "seq": i})
    with SessionLocal() as s:
        set_tenant(s, a)
        s.add(Asset(organization_id=a, name="Web server", hostname="web01", ip_addresses=["198.51.100.10"],
                    criticality="high"))
        s.commit()
    res = ingest(a, [json.dumps(x) for x in lines], kind="json", dataset="app.web")
    assert res.stored == 30, res
    ingest(b, [json.dumps({"timestamp": now.isoformat(), "message": "SQL injection elsewhere",
                           "user.name": "user0"})], kind="json")
    yield a, b
    reset()


def q(org, text, **kw):  # noqa: ANN001, ANN003
    with SessionLocal() as s:
        return run(s, org, text, **kw)


def test_search_terms_and_free_text(corpus):
    a, _ = corpus
    assert q(a, '"sql injection" | stats count() as n').rows == [[10]]
    assert q(a, "sql* | stats count() as n").rows == [[10]]
    assert q(a, "source.ip=192.0.2.1 | stats count() as n").rows == [[6]]
    assert q(a, "source.ip=192.0.2.0/30 | stats count() as n").rows == [[18]]
    assert q(a, 'cidrmatch("192.0.2.4/31", source.ip) | stats count() as n').rows == [[12]]
    assert q(a, "destination.port=443 AND host.name=web01 | stats count() as n").rows == [[10]]
    assert q(a, "user.name in (user1, user2) | stats count() as n").rows == [[15]]
    assert q(a, "NOT user.name=user0 | stats count() as n").rows == [[22]]
    assert q(a, "user.name!=user0 | stats count() as n").rows == [[22]]
    assert q(a, "event.severity>=70 | stats count() as n").rows[0][0] == sum(
        1 for i in range(30) if (i * 7) % 100 >= 70)
    assert q(a, "threat.technique.id=T1190 | stats count() as n").rows == [[10]]
    assert q(a, "json.app.tier=gold | stats count() as n").rows == [[15]]
    assert q(a, "doc.json.app.tier=bronze | stats count() as n").rows == [[15]]
    assert q(a, "json.seq>25 | stats count() as n").rows == [[4]]
    assert q(a, "(user.name=user1 OR user.name=user2) host.name=db01 | stats count() as n").rows == [[5]]


def test_events_result_shape_and_default_order(corpus):
    a, _ = corpus
    r = q(a, "host.name=web01", limit=5)
    assert r.kind == "events" and r.columns[:2] == ["id", "ts"]
    assert len(r.rows) == 5 and r.stats["truncated"] is True
    ts = [row[1] for row in r.rows]
    assert ts == sorted(ts, reverse=True)


def test_where_eval_fields_rename(corpus):
    a, _ = corpus
    r = q(a, "* | where event.severity > 50 AND like(user.name, \"user%\") "
             "| eval sev10 = round(event.severity / 10, 0), who = upper(user.name), "
             "lvl = case(event.severity >= 90, \"crit\", event.severity >= 70, \"high\", \"other\") "
             "| fields sev10, who, lvl | rename who as account | sort -sev10 | head 3")
    assert r.columns == ["id", "ts", "sev10", "account", "lvl"]
    assert len(r.rows) == 3 and r.rows[0][3].startswith("USER")
    assert r.rows[0][2] >= r.rows[1][2] >= r.rows[2][2]
    r2 = q(a, '* | eval t = strftime(ts, "%Y-%m-%d"), l = len(message), c = coalesce(nothing.here, "dflt"),'
              ' x = if(destination.port = 443, "tls", "plain"), n = now() | fields t, l, c, x | head 1')
    row = dict(zip(r2.columns, r2.rows[0]))
    assert len(row["t"]) == 10 and row["c"] == "dflt" and row["x"] in ("tls", "plain")


def test_stats_aggregations(corpus):
    a, _ = corpus
    r = q(a, "* | stats count() as n, dc(user.name) as users, sum(network.bytes) as bytes, "
             "avg(network.bytes) as avg_b, min(event.severity) as lo, max(event.severity) as hi, "
             "p50(network.bytes) as med, p99(network.bytes) as p99, values(host.name) as hosts by host.name "
             "| sort host.name")
    rows = {row[0]: dict(zip(r.columns, row)) for row in r.rows}
    assert r.kind == "table" and set(rows) == {"web01", "db01"}
    web = rows["web01"]
    assert web["n"] == 20 and web["users"] == 4 and web["bytes"] == sum(i * 100 for i in range(20))
    assert web["hosts"] == ["web01"] and web["med"] == pytest.approx(950.0)
    assert web["lo"] == 0


def test_top_rare_dedup_tail(corpus):
    a, _ = corpus
    top = q(a, "* | top 2 user.name")
    assert top.columns == ["user.name", "count", "percent"] and len(top.rows) == 2
    assert top.rows[0][1] >= top.rows[1][1]
    rare = q(a, "* | rare 1 host.name")
    assert rare.rows[0][0] == "db01" and rare.rows[0][1] == 10
    d = q(a, "* | dedup user.name | stats count() as n")
    assert d.rows == [[4]]
    t = q(a, "* | eval s = tonumber(json.seq) | sort s | tail 2 | fields s")
    assert [row[-1] for row in t.rows] == [28, 29]


def test_timechart_and_bin(corpus):
    a, _ = corpus
    r = q(a, "* | timechart span=10m count() by host.name", earliest="-1h")
    assert r.kind == "timechart" and r.timechart["span_seconds"] == 600
    names = {s["name"] for s in r.timechart["series"]}
    assert names == {"web01", "db01"}
    total = sum(sum(v for v in s["values"]) for s in r.timechart["series"])
    assert total == 30
    assert len(r.timechart["buckets"]) == len(r.rows) and r.columns[0] == "_time"
    r2 = q(a, "* | timechart span=30m count() as n, avg(network.bytes) as b", earliest="-1h")
    assert [s["name"] for s in r2.timechart["series"]] == ["n", "b"]
    b = q(a, "* | bin ts span=10m | stats count() as n by ts")
    assert sum(row[1] for row in b.rows) == 30
    nb = q(a, "* | bin network.bytes span=1000 as kb | stats count() as n by kb | sort kb")
    assert [row[1] for row in nb.rows] == [10, 10, 10]


def test_join_and_lookup(corpus):
    a, _ = corpus
    r = q(a, "host.name=web01 | join type=left [ * | stats count() as per_user by user.name ] on user.name "
             "| dedup user.name | fields user.name, per_user | sort user.name")
    assert [row[-1] for row in r.rows] == [8, 8, 7, 7]
    inner = q(a, "* | join type=inner [ user.name=user1 | stats count() as k by user.name ] on user.name "
                 "| stats count() as n")
    assert inner.rows == [[8]]
    lk = q(a, "* | lookup assets on destination.ip | stats count() as n by asset.name, asset.criticality")
    assert lk.rows == [["Web server", "high", 30]]
    lk2 = q(a, "host.name=db01 | lookup assets on host.name | stats count() as n by asset.name")
    assert lk2.rows == [[None, 10]]


def test_registered_lookup_provider_is_used(corpus):
    a, _ = corpus

    class Fake:
        columns = [("tip.verdict", "keyword")]

        def resolve(self, session, org_id, values):  # noqa: ANN001
            return {v: {"tip.verdict": "malicious"} for v in values if v == "192.0.2.1"}

    hooks.register_lookup("indicators", Fake())
    try:
        r = q(a, "source.ip=192.0.2.1 | lookup indicators on source.ip", limit=3)
        assert r.columns[-1] == "tip.verdict" and {row[-1] for row in r.rows} == {"malicious"}
    finally:
        hooks._lookups.pop("indicators", None)


def test_isolation_and_errors_end_to_end(corpus):
    a, b = corpus
    assert q(b, '"sql injection" | stats count() as n').rows == [[1]]
    with pytest.raises(VQLError) as e:
        q(a, "* earliest=-100d")
    assert e.value.kind == "vql_limit"
    assert q(a, "* earliest=-100d | stats count() as n", is_admin=True).rows == [[30]]
    with pytest.raises(VQLError):
        q(a, "* | tail 2 | stats count() as n | tail 1")


def test_search_api(client, corpus, admin_a, org_a):
    r = client.post("/api/v1/events/search", headers=admin_a,
                    json={"query": "* | stats count() as n by host.name | sort -n", "earliest": "-2h"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "table" and body["rows"][0] == ["web01", 20]
    assert body["plan"]["backend"] == "postgres" and "sql" in body["plan"]
    bad = client.post("/api/v1/events/search", headers=admin_a, json={"query": "x | stats"})
    assert bad.status_code == 422 and bad.json()["detail"]["position"] == 9
    ev = client.post("/api/v1/events/search", headers=admin_a, json={"query": "host.name=db01", "limit": 1}).json()
    event_id, ts = ev["rows"][0][0], ev["rows"][0][1]
    one = client.get(f"/api/v1/events/{event_id}", headers=admin_a, params={"ts": ts})
    assert one.status_code == 200 and one.json()["doc"]["host"]["name"] == "db01"
    assert client.get(f"/api/v1/events/{uuid.uuid4()}", headers=admin_a).status_code == 404
    fields = client.get("/api/v1/events/fields", headers=admin_a).json()["items"]
    assert any(f["name"] == "source.ip" and f["type"] == "ip" for f in fields)


def test_search_api_tenant_isolation(client, corpus, admin_b):
    r = client.post("/api/v1/events/search", headers=admin_b, json={"query": "* | stats count() as n"})
    assert r.json()["rows"] == [[1]]
    ev = client.post("/api/v1/events/search", headers=admin_b, json={"query": "*", "limit": 1}).json()
    assert len(ev["rows"]) == 1
