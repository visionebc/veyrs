"""Performance: synthetic events through the real path (Redis stream -> worker -> PostgreSQL).

Default size 50,000 events (``VEYRS_EVENTS_PERF_N`` overrides; set it lower for
a quick run). The bounds are deliberately loose - a regression that halves
throughput fails, ordinary noise does not - and the measured numbers are
printed (``-s``) for the record.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import random
import time

import pytest

from events_support import enable_events, reset
from veyrs.db import SessionLocal
from veyrs.features.events import buffer
from veyrs.features.events.vql import run
from veyrs.features.events.worker import Worker

UTC = dt.timezone.utc
N = int(os.environ.get("VEYRS_EVENTS_PERF_N", "50000"))
MIN_EVENTS_PER_SECOND = 1000
MAX_QUERY_SECONDS = 5.0


def _records(n: int) -> list[str]:
    now = dt.datetime.now(UTC)
    rng = random.Random(42)
    out = []
    for i in range(n):
        ts = (now - dt.timedelta(seconds=rng.randint(0, 3600))).isoformat()
        kind = i % 4
        src = f"192.0.2.{rng.randint(1, 254)}"
        if kind == 0:
            out.append(json.dumps({"timestamp": ts, "message": f"login failed for user{i % 50}",
                                   "src_ip": src, "user": f"user{i % 50}", "host": f"web{i % 8:02d}",
                                   "action": "logon-failed", "seq": i}))
        elif kind == 1:
            out.append(f"CEF:0|Example|IDS|1.0|{1000 + i % 20}|Signature {i % 20}|{i % 10}|"
                       f"src={src} dst=198.51.100.{i % 200 + 1} dpt={[22, 80, 443][i % 3]} "
                       f"cnt={i} msg=probe {i}")
        elif kind == 2:
            out.append(f'date=2026-11-29 time=10:{i % 60:02d}:00 devname="fw01" devid="FGT0000" '
                       f'logid="0000000013" type="traffic" subtype="forward" level="notice" '
                       f'srcip={src} srcport={10000 + i % 50000} dstip=198.51.100.9 dstport=443 '
                       f'proto=6 action="accept" policyid=1 sentbyte={i} rcvdbyte={i * 2} eventtime={int(now.timestamp() * 1e9) - i}')
        else:
            out.append(f"<134>1 {ts} host{i % 8} app 1234 - - request {i} from {src}")
    return out


@pytest.mark.integration
def test_ingest_throughput_and_query_latency(org_a):
    enable_events(True)
    reset()
    org = org_a[0]
    records = _records(N)
    t0 = time.monotonic()
    for i in range(0, N, 5000):
        buffer.enqueue(org, records[i:i + 5000], kind="auto", encoding="lines")
    t_enqueue = time.monotonic() - t0
    t1 = time.monotonic()
    result = Worker(client=buffer.redis_client()).drain()
    t_worker = time.monotonic() - t1
    assert result.received == N and result.stored + result.duplicates == N, result
    eps = N / t_worker
    with SessionLocal() as s:
        q0 = time.monotonic()
        stats = run(s, org, "* | stats count() as n, dc(source.ip) as sources by event.dataset | sort -n",
                    earliest="-2h", latest="+1h")
        t_stats = time.monotonic() - q0
        q1 = time.monotonic()
        tc = run(s, org, "* | timechart span=5m count() by event.dataset", earliest="-2h", latest="+1h")
        t_tc = time.monotonic() - q1
        q2 = time.monotonic()
        point = run(s, org, "source.ip=192.0.2.77 | stats count() as n")
        t_point = time.monotonic() - q2
    assert sum(r[1] for r in stats.rows) == result.stored
    assert tc.kind == "timechart"
    print(f"\nPERF events={N} enqueue={t_enqueue:.2f}s worker={t_worker:.2f}s ({eps:,.0f} events/s) "
          f"stats={t_stats * 1000:.0f}ms timechart={t_tc * 1000:.0f}ms point={t_point * 1000:.0f}ms "
          f"datasets={[(r[0], r[1]) for r in stats.rows]} point_hits={point.rows[0][0]}")
    assert eps >= MIN_EVENTS_PER_SECOND, f"{eps:.0f} events/s"
    assert t_stats < MAX_QUERY_SECONDS and t_tc < MAX_QUERY_SECONDS and t_point < MAX_QUERY_SECONDS
    reset()
