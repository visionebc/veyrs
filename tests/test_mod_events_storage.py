"""security_events storage: partitioning, RLS on partitions, retention, ClickHouse backend."""
from __future__ import annotations

import datetime as dt
import http.server
import json
import threading
import urllib.parse
import uuid

import pytest
from sqlalchemy import text

from events_support import count_events, enable_events, ingest, reset
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events import partitions
from veyrs.features.events.models import security_events
from veyrs.features.events.store import StoreError
from veyrs.features.events.store.clickhouse import ClickHouseStore
from veyrs.features.events.store.postgres import PostgresStore
from veyrs.features.events.vql import run as vql_run
from veyrs.models import Base

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _events():
    enable_events(True)
    reset()
    yield
    reset()


def _line(i: int, ip: str = "192.0.2.10") -> str:
    return json.dumps({"timestamp": dt.datetime.now(UTC).isoformat(), "message": f"event {i}",
                       "src_ip": ip, "user": f"user{i % 3}", "uniq": str(uuid.uuid4())})


def test_security_events_is_not_on_the_orm_metadata():
    # create_all must never see it: it would create an ordinary heap table.
    assert "security_events" not in Base.metadata.tables
    assert security_events.metadata is not Base.metadata


def test_parent_is_range_partitioned_with_rls_forced():
    with SessionLocal() as s:
        kind, rls, force = s.execute(text(
            "SELECT c.relkind, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c "
            "WHERE c.relname = 'security_events'")).one()
        assert kind == "p" and rls and force
        strategy = s.execute(text(
            "SELECT partstrat FROM pg_partitioned_table p JOIN pg_class c ON c.oid = p.partrelid "
            "WHERE c.relname = 'security_events'")).scalar_one()
        assert strategy == "r"
        idx = set(s.execute(text("SELECT indexname FROM pg_indexes WHERE tablename = 'security_events'"))
                  .scalars())
        assert {"ix_security_events_ts_brin", "ix_security_events_org_ts", "ix_security_events_src_ip",
                "ix_security_events_dst_ip", "ix_security_events_host", "ix_security_events_user",
                "ix_security_events_dataset"} <= idx
        method = s.execute(text("SELECT am.amname FROM pg_class c JOIN pg_am am ON am.oid = c.relam "
                                "WHERE c.relname = 'ix_security_events_ts_brin'")).scalar_one()
        assert method == "brin"


def test_every_partition_carries_the_forced_tenant_policy():
    with SessionLocal() as s:
        names = partitions.ensure(s, 7)
        s.commit()
        assert len(names) == 9
        for name, day in partitions.existing(s):
            rls, force = s.execute(text(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = :n"),
                {"n": name}).one()
            assert rls and force, name
            qual = s.execute(text("SELECT qual FROM pg_policies WHERE tablename = :n "
                                  "AND policyname = 'veyrs_tenant_isolation'"), {"n": name}).scalar_one()
            assert "veyrs.current_org" in qual


def test_init_db_twice_is_idempotent():
    from veyrs.cli import init_db

    assert init_db(None) == 0
    with SessionLocal() as s:
        assert s.execute(text("SELECT relkind FROM pg_class WHERE relname = 'security_events'")
                         ).scalar_one() == "p"


def test_unpartitioned_table_is_refused():
    # The guard step refuses a stray heap table instead of silently using it.
    from veyrs.features.events.schema import STEPS

    guard = dict(STEPS)["refuse_unpartitioned"]
    with SessionLocal() as s:
        s.execute(text("CREATE SCHEMA IF NOT EXISTS events_guard_probe"))
        s.execute(text("SET LOCAL search_path TO events_guard_probe"))
        s.execute(text("CREATE TABLE security_events (id int)"))
        with pytest.raises(Exception, match="not partitioned"):
            s.execute(text(guard))
        s.rollback()
        s.execute(text("DROP SCHEMA IF EXISTS events_guard_probe CASCADE"))
        s.commit()


def test_cross_tenant_isolation_through_parent_and_partition(org_a, org_b):
    a, b = org_a[0], org_b[0]
    ingest(a, [_line(i) for i in range(5)])
    ingest(b, [_line(i, "198.51.100.7") for i in range(3)])
    assert count_events(a) == 5
    assert count_events(b) == 3
    part = "security_events_p" + dt.datetime.now(UTC).strftime("%Y%m%d")
    with SessionLocal() as s:
        # A partition queried BY NAME is still isolated.
        set_tenant(s, a)
        assert s.execute(text(f'SELECT count(*) FROM "{part}"')).scalar_one() == 5
        set_tenant(s, b)
        assert s.execute(text(f'SELECT count(*) FROM "{part}"')).scalar_one() == 3
        # No tenant bound: nothing at all (strict policy), parent or partition.
        set_tenant(s, None)
        assert s.execute(text("SELECT count(*) FROM security_events")).scalar_one() == 0
        assert s.execute(text(f'SELECT count(*) FROM "{part}"')).scalar_one() == 0
        # WITH CHECK: tenant A cannot write a row stamped with tenant B.
        set_tenant(s, a)
        with pytest.raises(Exception):
            s.execute(text(
                f"INSERT INTO \"{part}\" (id, ts, organization_id, dataset, fingerprint) "
                "VALUES (gen_random_uuid(), now(), :b, 'x', 'f')"), {"b": b})
        s.rollback()


def test_vql_never_reads_another_tenant(org_a, org_b):
    a, b = org_a[0], org_b[0]
    ingest(a, [_line(i) for i in range(4)])
    ingest(b, [_line(i, "198.51.100.7") for i in range(6)])
    with SessionLocal() as s:
        ra = vql_run(s, a, "* | stats count() as n")
        rb = vql_run(s, b, "* | stats count() as n")
        # A search that tries to name the tenant is just a document path that matches nothing.
        rc = vql_run(s, a, f"organization_id={b} | stats count() as n")
    assert ra.rows == [[4]] and rb.rows == [[6]] and rc.rows == [[0]]


def test_store_rejects_rows_of_another_tenant_via_with_check(org_a, org_b):
    from veyrs.features.events.normalize import normalize

    a, b = org_a[0], org_b[0]
    row = normalize({"event.dataset": "x", "message": "m"}, organization_id=b, source_id=None,
                    raw="m", received_at=dt.datetime.now(UTC))
    with SessionLocal() as s:
        with pytest.raises(Exception):
            PostgresStore().insert(s, a, [row])   # bound to A, row says B
        s.rollback()


def test_partition_on_demand_for_an_old_event_and_drop_expired(org_a):
    a = org_a[0]
    old = dt.datetime.now(UTC) - dt.timedelta(days=20)
    line = json.dumps({"timestamp": old.isoformat(), "message": "old one"})
    ingest(a, [line])
    day = old.date()
    with SessionLocal() as s:
        names = dict(partitions.existing(s))
        assert f"security_events_p{day:%Y%m%d}" in names
        dropped = partitions.drop_expired(s, 10)
        s.commit()
        assert f"security_events_p{day:%Y%m%d}" in dropped
        # Today's partition survives.
        assert f"security_events_p{dt.datetime.now(UTC):%Y%m%d}" in dict(partitions.existing(s))
    assert count_events(a, "message = 'old one'") == 0


def test_events_older_than_the_tenant_retention_are_dropped_at_ingest(org_a):
    a = org_a[0]
    from veyrs.features.events import service

    with SessionLocal() as s:
        service.put_settings(s, a, {"retention_days": 3})
        s.commit()
    old = (dt.datetime.now(UTC) - dt.timedelta(days=5)).isoformat()
    res = ingest(a, [json.dumps({"timestamp": old, "message": "too old"}),
                     json.dumps({"timestamp": dt.datetime.now(UTC).isoformat(), "message": "fresh"})])
    assert res.dropped == 1 and res.stored == 1


def test_tenant_retention_shorter_than_the_cap_deletes_rows(org_a, org_b):
    from veyrs.features.events import jobs, service

    a, b = org_a[0], org_b[0]
    ts = (dt.datetime.now(UTC) - dt.timedelta(days=4)).isoformat()
    for org in (a, b):
        ingest(org, [json.dumps({"timestamp": ts, "message": "four days old", "n": str(uuid.uuid4())})])
    with SessionLocal() as s:
        service.put_settings(s, a, {"retention_days": 2})
        s.commit()
    summary = jobs.retention()
    assert "deleted" in summary
    assert count_events(a, "message = 'four days old'") == 0
    assert count_events(b, "message = 'four days old'") == 1


def test_partition_job_reports_and_creates_ahead():
    from veyrs.features.events import jobs

    out = jobs.partition_maintenance()
    assert "partitions ensured" in out
    ahead = dt.datetime.now(UTC).date() + dt.timedelta(days=7)
    with SessionLocal() as s:
        assert f"security_events_p{ahead:%Y%m%d}" in dict(partitions.existing(s))


# --------------------------------------------------------------------------
# ClickHouse backend against a fake HTTP server
# --------------------------------------------------------------------------
class _FakeClickHouse(http.server.BaseHTTPRequestHandler):
    requests: list = []
    reply: dict = {"meta": [{"name": "n", "type": "UInt64"}], "data": [[7]], "rows": 1}

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
        _FakeClickHouse.requests.append({"query": query, "body": body, "headers": dict(self.headers)})
        out = json.dumps(_FakeClickHouse.reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):  # noqa: ANN002
        return


@pytest.fixture()
def fake_ch():
    _FakeClickHouse.requests = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeClickHouse)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    store = ClickHouseStore(f"http://127.0.0.1:{server.server_address[1]}", database="veyrs",
                            user="ingest", password="pw-not-logged", check_url=False)
    yield store, _FakeClickHouse
    server.shutdown()


def test_clickhouse_query_has_injected_tenant_and_parameters(fake_ch, org_a):
    store, fake = fake_ch
    a = org_a[0]
    from veyrs.features.events.vql import compile_query

    c = compile_query(a, 'user.name="alice" source.ip=192.0.2.0/24 | stats count() as n by host.name',
                      store=store, max_rows=100)
    assert "organization_id = {__org:UUID}" in c.sql
    assert "alice" not in c.sql and "192.0.2.0" not in c.sql          # values are parameters
    assert "isIPAddressInRange" in c.sql and "veyrs.security_events" in c.sql
    columns, rows = store.execute(None, a, c.sql, c.params, timeout_seconds=5, max_rows=10)
    assert rows == [[7]]
    sent = fake.requests[-1]
    assert sent["query"]["param___org"] == str(a)
    assert "alice" in sent["query"].values()
    assert sent["query"]["readonly"] == "2"
    assert sent["body"].rstrip().endswith("FORMAT JSONCompact")
    assert sent["headers"]["X-ClickHouse-Key"] == "pw-not-logged"


def test_clickhouse_refuses_a_caller_supplied_tenant(fake_ch, org_a, org_b):
    store, _ = fake_ch
    with pytest.raises(StoreError):
        store.execute(None, org_a[0], "SELECT 1", {"__org": org_b[0]}, timeout_seconds=1, max_rows=1)


def test_clickhouse_insert_is_one_batched_request(fake_ch, org_a, org_b):
    from veyrs.features.events.normalize import normalize

    store, fake = fake_ch
    a = org_a[0]
    rows = [normalize({"event.dataset": "x", "message": f"m{i}", "source.ip": "192.0.2.1"},
                      organization_id=a, source_id=None, raw=f"m{i}", received_at=dt.datetime.now(UTC))
            for i in range(25)]
    assert store.insert(None, a, rows) == 25
    req = fake.requests[-1]
    assert req["query"]["query"] == "INSERT INTO veyrs.security_events FORMAT JSONEachRow"
    lines = req["body"].strip().split("\n")
    assert len(lines) == 25 and json.loads(lines[0])["organization_id"] == str(a)
    with pytest.raises(StoreError):
        store.insert(None, org_b[0], rows)       # rows of A under B's name


def test_clickhouse_vql_run_end_to_end(fake_ch, org_a):
    store, fake = fake_ch
    fake.reply = {"meta": [{"name": "host.name", "type": "String"}, {"name": "n", "type": "UInt64"}],
                  "data": [["web01", 3]], "rows": 1}
    with SessionLocal() as s:
        result = vql_run(s, org_a[0], "* | stats count() as n by host.name", store=store)
    assert result.columns == ["host.name", "n"] and result.rows == [["web01", 3]]
    assert result.plan["backend"] == "clickhouse"
    _FakeClickHouse.reply = {"meta": [{"name": "n", "type": "UInt64"}], "data": [[7]], "rows": 1}


def test_clickhouse_ddl_is_documented():
    from veyrs.features.events.schema import CLICKHOUSE_DDL

    ddl = CLICKHOUSE_DDL.format(db="veyrs", retention_days=30)
    assert "PARTITION BY toYYYYMMDD(ts)" in ddl and "ORDER BY (organization_id, ts)" in ddl
    assert "INTERVAL 30 DAY" in ddl
