"""Ingestion: HTTP endpoint, Redis Streams worker, syslog receiver, dedupe, enrichment, hooks."""
from __future__ import annotations

import asyncio
import datetime as dt
import gzip
import json
import random
import socket
import threading
import time
import uuid

import pytest
from sqlalchemy import select, text

from events_support import (API, api_key_headers, audit_actions, count_events, enable_events, ingest,
                            make_source, reset, user_headers)
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events import buffer, hooks, jobs, normalize
from veyrs.features.events.config import events_settings
from veyrs.features.events.models import EventSource, EventSourceStat
from veyrs.features.events.syslog_receiver import Receiver
from veyrs.features.events.worker import Worker
from veyrs.models import Asset

UTC = dt.timezone.utc
CEF = ("CEF:0|Example|Gateway|1.0|100|Port scan detected|7|src=192.0.2.44 dst=198.51.100.5 "
       "spt=51000 dpt=22 suser=mallory act=blocked msg=Repeated SYN to many ports")
#: Relative, or the records fall out of the tenants' 30-day retention and are dropped.
RECENT = dt.datetime.now(UTC) - dt.timedelta(days=1)
BSD = f"{RECENT:%b %e %H:%M:%S}"
FGT = (f'date={RECENT:%Y-%m-%d} time=10:00:00 devname="fw01" devid="FGT60F0000000000" logid="0000000013" '
       'type="traffic" subtype="forward" level="notice" srcip=192.0.2.10 srcport=50000 '
       'dstip=198.51.100.20 dstport=443 proto=6 action="deny" policyid=7 sentbyte=100 rcvdbyte=0')


@pytest.fixture(autouse=True)
def _events():
    enable_events(True)
    reset()
    yield
    reset()


def drain() -> int:
    return Worker(client=buffer.redis_client()).drain().stored


def _now_json(**extra) -> str:  # noqa: ANN003
    return json.dumps({"timestamp": dt.datetime.now(UTC).isoformat(), "n": str(uuid.uuid4()), **extra})


# ---------------------------------------------------------------- HTTP endpoint
def test_ingest_all_formats_through_the_worker(client, org_a, admin_a):
    a = org_a[0]
    src = client.post(f"{API}/sources", headers=admin_a,
                      json={"name": "Edge firewall", "kind": "auto"}).json()
    r = client.post(f"{API}/ingest?format=json&source={src['slug']}", headers=admin_a,
                    content=json.dumps([json.loads(_now_json(message="one")),
                                        json.loads(_now_json(message="two"))]))
    assert r.status_code == 202 and r.json()["accepted"] == 2
    nd = "\n".join([_now_json(message="three"), "not json at all", _now_json(message="four")])
    assert client.post(f"{API}/ingest?format=ndjson&source={src['id']}", headers=admin_a,
                       content=nd).json()["accepted"] == 3
    assert client.post(f"{API}/ingest?format=cef", headers=admin_a, content=CEF + "\n").status_code == 202
    syslog = f"<134>1 {RECENT:%Y-%m-%dT%H:%M:%SZ} fw01 - - - - " + FGT
    assert client.post(f"{API}/ingest?format=syslog", headers=admin_a,
                       content=syslog + f"\n<13>{BSD} web01 sshd[42]: Accepted publickey\n"
                       ).json()["accepted"] == 2
    assert drain() == 8
    assert count_events(a) == 8
    assert count_events(a, "dataset = 'unparsed'") == 1
    assert count_events(a, "dataset LIKE 'cef.%' AND src_ip = '192.0.2.44'") == 1
    assert count_events(a, "dataset = 'fortigate.traffic' AND dst_port = 443") == 1
    with SessionLocal() as s:
        set_tenant(s, a)
        source = s.get(EventSource, uuid.UUID(src["id"]))
        assert source.events_total == 5 and source.parse_errors_total == 1
        assert source.last_event_at is not None and source.last_error
        stats = s.execute(select(EventSourceStat).where(EventSourceStat.source_id == source.id)).scalars().all()
        assert sum(x.received for x in stats) == 5 and sum(x.parse_errors for x in stats) == 1


def test_gzip_body_and_limits(client, org_a, admin_a, monkeypatch):
    body = json.dumps([json.loads(_now_json(message="zipped"))]).encode()
    r = client.post(f"{API}/ingest?format=json", headers={**admin_a, "Content-Encoding": "gzip"},
                    content=gzip.compress(body))
    assert r.status_code == 202
    cfg = events_settings()
    monkeypatch.setattr(cfg, "events_ingest_max_bytes", 2048)
    big = client.post(f"{API}/ingest?format=ndjson", headers=admin_a, content="x" * 5000)
    assert big.status_code == 413
    bomb = gzip.compress(b"a" * 100000)
    assert client.post(f"{API}/ingest?format=ndjson", headers={**admin_a, "Content-Encoding": "gzip"},
                       content=bomb).status_code == 413
    monkeypatch.setattr(cfg, "events_ingest_max_bytes", 10 * 1024 * 1024)
    monkeypatch.setattr(cfg, "events_ingest_max_records", 3)
    assert client.post(f"{API}/ingest?format=ndjson", headers=admin_a,
                       content="\n".join(_now_json() for _ in range(4))).status_code == 413
    assert client.post(f"{API}/ingest?format=json", headers=admin_a, content="{oops").status_code == 400
    assert client.post(f"{API}/ingest?format=xml", headers=admin_a, content="<a/>").status_code == 422


def test_backpressure_returns_429_with_retry_after(client, org_a, admin_a, monkeypatch):
    cfg = events_settings()
    monkeypatch.setattr(cfg, "events_stream_maxlen", 2)
    for _ in range(2):
        assert client.post(f"{API}/ingest?format=ndjson", headers=admin_a, content=_now_json()).status_code == 202
    r = client.post(f"{API}/ingest?format=ndjson", headers=admin_a, content=_now_json())
    assert r.status_code == 429 and r.headers["Retry-After"] == str(cfg.events_retry_after_seconds)
    drain()
    assert client.post(f"{API}/ingest?format=ndjson", headers=admin_a, content=_now_json()).status_code == 202


def test_ingest_permissions_and_api_key(client, org_a, admin_a):
    _, slug, _ = org_a
    reader = user_headers(client, admin_a, slug, ["read-only"])
    assert client.post(f"{API}/ingest?format=ndjson", headers=reader, content=_now_json()).status_code == 403
    shipper = user_headers(client, admin_a, slug, ["service-account"])
    assert client.post(f"{API}/ingest?format=ndjson", headers=shipper, content=_now_json()).status_code == 202
    key = api_key_headers(client, admin_a, ["event:write"])
    assert client.post(f"{API}/ingest?format=ndjson", headers=key, content=_now_json()).status_code == 202
    # event:write alone can not read events back.
    assert client.post(f"{API}/search", headers=key, json={"query": "*"}).status_code == 403
    assert client.post(f"{API}/ingest?format=ndjson", content=_now_json()).status_code == 401
    assert client.post(f"{API}/ingest?format=ndjson&source=nope", headers=key,
                       content=_now_json()).status_code == 404
    assert "events.ingest" in audit_actions(org_a[0])


def test_module_off_answers_404(client, org_a, admin_a):
    enable_events(False)
    try:
        assert client.post(f"{API}/ingest?format=ndjson", headers=admin_a,
                           content=_now_json()).status_code == 404
        r = client.post(f"{API}/search", headers=admin_a, json={"query": "*"})
        assert r.status_code == 404 and r.json()["detail"] == "module_disabled"
    finally:
        enable_events(True)


def test_ingested_events_are_tenant_isolated(client, org_a, org_b, admin_a, admin_b):
    client.post(f"{API}/ingest?format=ndjson", headers=admin_a, content=_now_json(message="for A"))
    client.post(f"{API}/ingest?format=ndjson", headers=admin_b, content=_now_json(message="for B"))
    drain()
    assert count_events(org_a[0], "message = 'for A'") == 1
    assert count_events(org_a[0], "message = 'for B'") == 0
    assert count_events(org_b[0], "message = 'for B'") == 1


# ---------------------------------------------------------------- worker behaviour
def test_dedupe_within_batch_and_across_batches(org_a):
    a = org_a[0]
    line = _now_json(message="same")
    first = ingest(a, [line, line, line])
    assert first.stored == 1 and first.duplicates == 2
    second = ingest(a, [line])
    assert second.stored == 0 and second.duplicates == 1
    with SessionLocal() as s:
        set_tenant(s, a)
        assert s.execute(text("SELECT event_count FROM security_events WHERE message = 'same'")).scalar_one() == 4
    from veyrs.features.events import service

    with SessionLocal() as s:
        service.put_settings(s, a, {"dedupe_window_seconds": 0})
        s.commit()
    assert ingest(a, [line, line]).stored == 2


def test_worker_leaves_failed_batches_pending_and_reclaims(org_a, monkeypatch):
    a = org_a[0]
    buffer.enqueue(a, [_now_json(message="retry me")], kind="auto", encoding="lines")
    w = Worker(client=buffer.redis_client(), consumer="w1")
    from veyrs.features.events import worker as worker_mod

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise RuntimeError("database down")

    monkeypatch.setattr(worker_mod, "ingest_batch", boom)
    assert w.run_once().stored == 0
    key = buffer.stream_key(a)
    assert buffer.redis_client().xpending(key, buffer.GROUP)["pending"] == 1
    monkeypatch.undo()
    w2 = Worker(client=buffer.redis_client(), consumer="w2")
    monkeypatch.setattr(w2.cfg, "events_worker_reclaim_ms", 1000)
    time.sleep(1.1)
    w2._last_reclaim = 0
    w2.reclaim(w2.streams())
    assert count_events(a, "message = 'retry me'") == 1
    assert buffer.redis_client().xlen(key) == 0


def test_secrets_are_masked_in_raw_and_doc(org_a):
    a = org_a[0]
    line = _now_json(message="login password=Hunter2xyz token: abcdefgh12345678",
                     password="Hunter2xyz", url="https://bob:s3cret@example.com/x")
    ingest(a, [line], kind="json")
    with SessionLocal() as s:
        set_tenant(s, a)
        raw, doc = s.execute(text("SELECT raw, doc::text FROM security_events")).one()
    assert "Hunter2xyz" not in raw and "s3cret" not in raw and "abcdefgh12345678" not in raw
    assert "Hunter2xyz" not in doc and "s3cret" not in doc
    assert normalize.MASK in raw


def test_future_timestamps_are_clamped(org_a):
    a = org_a[0]
    future = (dt.datetime.now(UTC) + dt.timedelta(days=5)).isoformat()
    ingest(a, [json.dumps({"timestamp": future, "message": "from the future"})], kind="json")
    with SessionLocal() as s:
        set_tenant(s, a)
        ts, doc = s.execute(text("SELECT ts, doc FROM security_events")).one()
    assert ts <= dt.datetime.now(UTC) and doc["event"]["original_ts"].startswith(future[:16])


def test_enrichment_asset_maintenance_trusted(client, org_a, admin_a):
    a = org_a[0]
    with SessionLocal() as s:
        set_tenant(s, a)
        asset = Asset(organization_id=a, name="db01", hostname="db01", ip_addresses=["198.51.100.30"])
        s.add(asset)
        s.commit()
        asset_id = asset.id
    now = dt.datetime.now(UTC)
    assert client.post(f"{API}/trusted-networks", headers=admin_a,
                       json={"cidr": "203.0.113.0/24", "reason": "vulnerability scanner"}).status_code == 201
    assert client.post(f"{API}/maintenance-windows", headers=admin_a, json={
        "name": "patching", "kind": "one_off", "starts_at": (now - dt.timedelta(hours=1)).isoformat(),
        "ends_at": (now + dt.timedelta(hours=1)).isoformat(), "asset_ids": [str(asset_id)]}).status_code == 201
    lines = [json.dumps({"timestamp": now.isoformat(), "message": "scan", "src_ip": "203.0.113.9",
                         "dst_ip": "198.51.100.30"}),
             json.dumps({"timestamp": now.isoformat(), "message": "other", "src_ip": "192.0.2.9",
                         "host": "unknown-host"})]
    ingest(a, lines, kind="json")
    with SessionLocal() as s:
        set_tenant(s, a)
        rows = {r.message: r for r in s.execute(text(
            "SELECT message, asset_id, in_maintenance, trusted_source, doc FROM security_events"))}
    assert rows["scan"].asset_id == asset_id and rows["scan"].in_maintenance and rows["scan"].trusted_source
    assert rows["scan"].doc["veyrs"]["trusted_source"] is True
    assert rows["other"].asset_id is None and not rows["other"].in_maintenance
    assert not rows["other"].trusted_source


def test_post_store_hooks_and_indicator_matcher(org_a):
    a = org_a[0]
    seen = []

    def on_store(batch):  # noqa: ANN001
        seen.append((batch.organization_id, len(batch.rows), len(batch.indicator_matches)))

    def matcher(ctx, rows):  # noqa: ANN001
        return [hooks.IndicatorMatch(i, "source.ip", str(r["src_ip"]), "ind-1", "ip", 90, "test-feed")
                for i, r in enumerate(rows) if str(r.get("src_ip")) == "192.0.2.66"]

    def broken(batch):  # noqa: ANN001
        raise RuntimeError("a consumer bug")

    hooks.post_store(broken)
    hooks.post_store(on_store)
    hooks.register_indicator_matcher(matcher)
    try:
        ingest(a, [_now_json(src_ip="192.0.2.66"), _now_json(src_ip="192.0.2.67")], kind="json")
    finally:
        for fn in (on_store, matcher, broken):
            hooks.unregister(fn)
    assert seen == [(a, 2, 1)]
    with SessionLocal() as s:
        set_tenant(s, a)
        doc = s.execute(text("SELECT doc FROM security_events WHERE src_ip = '192.0.2.66'")).scalar_one()
    assert doc["threat"]["indicator"]["matched"][0]["id"] == "ind-1"


# ---------------------------------------------------------------- syslog receiver
def _loopback() -> str:
    return f"127.{random.randint(1, 250)}.{random.randint(1, 250)}.{random.randint(2, 250)}"


def test_syslog_receiver_udp_tcp_and_unknown_senders(org_a):
    a = org_a[0]
    sender, stranger = _loopback(), _loopback()
    source_id = make_source(a, name=f"syslog-{uuid.uuid4().hex[:6]}", kind="auto",
                            sender_ips=[f"{sender}/32"])
    receiver = Receiver(client=buffer.redis_client())
    loop = asyncio.new_event_loop()
    ready, stop = asyncio.Event(), asyncio.Event()

    def serve():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(receiver.run(port=0, bind="0.0.0.0", ready=ready, stop=stop))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    # It reads the senders of every tenant first, and the test database keeps those of past runs.
    for _ in range(1200):
        if ready.is_set():
            break
        time.sleep(0.05)
    assert ready.is_set()
    # The receiver picks the port itself: one probed beforehand can be taken again before it binds.
    port = receiver.bound_port
    try:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind((sender, 0))
        udp.sendto(f"<13>{BSD} web01 app[1]: udp line one\n".encode(), ("127.0.0.1", port))
        udp.sendto(CEF.encode(), ("127.0.0.1", port))
        udp.close()
        tcp = socket.create_connection(("127.0.0.1", port), source_address=(sender, 0))
        framed = f"<13>{BSD} web01 app[1]: octet counted".encode()
        tcp.sendall(str(len(framed)).encode() + b" " + framed)
        tcp.sendall(f"<13>{BSD} web01 app[1]: newline framed\n".encode())
        tcp.close()
        rogue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rogue.bind((stranger, 0))
        rogue.sendto(f"<13>{BSD} evil app: not yours".encode(), ("127.0.0.1", port))
        rogue.close()
        deadline = time.time() + 5
        while time.time() < deadline and receiver.counts["queued"] < 4:
            time.sleep(0.1)
    finally:
        loop.call_soon_threadsafe(stop.set)
        thread.join(5)
    assert receiver.counts["queued"] == 4 and receiver.counts["unknown"] == 1
    assert int(buffer.redis_client().hget(buffer.UNKNOWN_KEY, stranger) or 0) == 1
    assert drain() == 4
    assert count_events(a, "source_id = :s", {"s": source_id}) == 4
    assert count_events(a, "message LIKE '%octet counted%'") == 1


def test_sender_claimed_by_two_tenants_is_dropped(org_a, org_b):
    from veyrs.features.events.syslog_receiver import SenderMap
    import ipaddress

    a, b = org_a[0], org_b[0]
    m = SenderMap()
    net = ipaddress.ip_network("192.0.2.0/24")
    m.load([(net, a, uuid.uuid4()), (ipaddress.ip_network("192.0.2.5/32"), b, uuid.uuid4())])
    assert m.lookup("192.0.2.9")[0] == a
    assert m.lookup("192.0.2.5") is None          # ambiguous across tenants: never guessed
    assert m.lookup("198.51.100.1") is None


def test_full_stream_counts_receiver_drops(org_a, monkeypatch):
    a = org_a[0]
    source_id = make_source(a, name=f"drop-{uuid.uuid4().hex[:6]}", sender_ips=["192.0.2.200/32"])
    monkeypatch.setattr(events_settings(), "events_stream_maxlen", 1)
    from veyrs.features.events.syslog_receiver import SenderMap
    import ipaddress

    m = SenderMap()
    m.load([(ipaddress.ip_network("192.0.2.200/32"), a, source_id)])
    r = Receiver(sender_map=m, client=buffer.redis_client())
    r.accept("192.0.2.200", f"<13>{BSD} h a: one")
    r.flush_all()
    r.accept("192.0.2.200", f"<13>{BSD} h a: two")
    r.flush_all()
    assert r.counts["dropped"] == 1
    jobs.source_health()
    with SessionLocal() as s:
        set_tenant(s, a)
        assert s.get(EventSource, source_id).dropped_total == 1


def test_best_effort_counter_failures_are_logged_rate_limited(monkeypatch, caplog):
    """AUD-18: a failing counter or fingerprint call never raises, and never goes unlogged."""
    class Down:
        def __getattr__(self, name):  # noqa: ANN001, ANN204
            def fail(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
                raise ConnectionError("redis down")
            return fail

    monkeypatch.setattr(buffer, "_last_warning", {})
    with caplog.at_level("DEBUG", logger="veyrs.events.buffer"):
        buffer.count_drop(uuid.uuid4(), client=Down())
        buffer.count_drop(uuid.uuid4(), client=Down())
        buffer.count_unknown({"192.0.2.1": 1}, client=Down())
        buffer.release_fingerprints(uuid.uuid4(), ["fp"], client=Down())
    recs = [(r.levelname, r.getMessage().split(" failed")[0]) for r in caplog.records
            if r.name == "veyrs.events.buffer"]
    assert recs == [("WARNING", "events: drop counter"), ("DEBUG", "events: drop counter"),
                    ("WARNING", "events: unknown-sender counter"),
                    ("WARNING", "events: fingerprint release")]
    assert all(r.exc_info for r in caplog.records if r.name == "veyrs.events.buffer")
