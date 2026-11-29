"""TIP matcher performance: 100 000 indicators, 10 000 events.

Documentation ranges only: the bulk addresses are IPv6 in 2001:db8::/32, the
domains are `.example`; IPv4 hits use 192.0.2.0/24 and 198.51.100.0/24.
Bounds are generous (a loaded CI node), the measured numbers are printed.
"""
from __future__ import annotations

import time

import pytest

from _module_helpers import restore_module_state
from tip_support import enable, reset_tip
from veyrs.db import SessionLocal
from veyrs.features.tip import matcher
from veyrs.features.tip import service as svc


@pytest.fixture(autouse=True)
def _tip():
    with restore_module_state():
        enable(tip=True)
        reset_tip()
        yield
        matcher.reset()


def v6(i: int) -> str:
    return f"2001:db8::{i >> 16:x}:{i & 0xffff:x}"


def test_100k_indicators_10k_events(org_a, capsys):
    a = org_a[0]
    items = [svc.IndicatorInput(type="ip", value=v6(i), confidence=80) for i in range(80000)]
    items += [svc.IndicatorInput(type="cidr", value=f"2001:db8:{i:x}::/48", confidence=70) for i in range(1, 9985)]
    items += [svc.IndicatorInput(type="cidr", value=f"192.0.2.{i * 16}/28", confidence=70) for i in range(16)]
    items += [svc.IndicatorInput(type="domain", value=f"host{i}.bad{i % 97}.example", confidence=80)
              for i in range(10000)]
    assert len(items) == 100000
    t0 = time.perf_counter()
    with SessionLocal() as s:
        res = svc.upsert_many(s, a, items, source_label="perf")
        s.commit()
    t_import = time.perf_counter() - t0
    assert res["counts"]["created"] == 100000
    t0 = time.perf_counter()
    with SessionLocal() as s:
        idx = matcher.index_for(s, a, force=True)
    t_index = time.perf_counter() - t0
    assert idx.size == 100000
    rows = []
    for i in range(10000):
        r = {"doc": {}}
        k = i % 5
        if k == 0:
            r["src_ip"] = v6((i * 7) % 90000)        # mostly exact hits, some misses
        elif k == 1:
            r["dst_ip"] = f"2001:db8:{(i % 9000) + 1:x}::1234"   # cidr containment
        elif k == 2:
            r["url_domain"] = f"www.host{i}.bad{i % 97}.example"  # parent-domain hit
        elif k == 3:
            r["src_ip"] = f"192.0.2.{i % 256}"                     # IPv4 /28 hits
            r["dst_ip"] = "198.51.100.1"                           # miss
        else:
            r["url_domain"] = f"clean{i}.example"
            r["user_agent"] = "Mozilla/5.0"
        rows.append(r)
    t0 = time.perf_counter()
    found = matcher.match(idx, rows, min_conf=30, parent_domains=True)
    t_match = time.perf_counter() - t0
    hit_rows = {i for i, *_ in found}
    assert len(hit_rows) > 7000
    assert all(i % 5 != 4 for i in hit_rows)
    with capsys.disabled():
        print(f"\n[tip perf] import 100k: {t_import:.1f} s; index build: {t_index:.2f} s; "
              f"match 10k events: {t_match * 1000:.0f} ms ({len(found)} matches)")
    assert t_index < 30
    assert t_match < 3.0
