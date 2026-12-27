"""Everything Sentinel reads from the events platform, through VQL only.

Each call opens its OWN short session: the event store rolls a session back
when a query fails, and that must never take the sweep's uncommitted incident
writes with it. A failed read is reported as data (``ok: False``); the caller
turns it into an ``unknown`` layer, never into a zero.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Any

from ...db import SessionLocal
from . import normalize

log = logging.getLogger("veyrs.sentinel.sources")
UTC = dt.timezone.utc


def _q(value: str) -> str:
    """A VQL double-quoted literal."""
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _iso(when: dt.datetime) -> str:
    return when.astimezone(UTC).isoformat()


def run(org_id: uuid.UUID, text: str, *, earliest: Any, latest: Any,
        limit: int | None = None) -> tuple[bool, list[str], list[list], str]:
    """(ok, columns, rows, error). Admin range so a 21-day baseline is allowed."""
    from ..events import vql

    try:
        with SessionLocal() as session:
            res = vql.run(session, org_id, text, earliest=earliest, latest=latest, limit=limit,
                          is_admin=True)
            return True, list(res.columns), list(res.rows), ""
    except Exception as exc:  # noqa: BLE001 - a failed read is data
        log.warning("sentinel VQL read failed: %s", exc)
        return False, [], [], str(exc)[:300]


def _dicts(columns: list[str], rows: list[list]) -> list[dict]:
    return [dict(zip(columns, r)) for r in rows]


def _datasets(names: tuple[str, ...]) -> str:
    return "(" + " OR ".join(f"event.dataset={n}" for n in names) + ")"


def new_waf_events(org_id: uuid.UUID, cursor: dt.datetime | None, seen_ids: list[str],
                   limit: int) -> tuple[bool, list[normalize.WafEvent], dt.datetime | None,
                                        list[str], str]:
    """WAF attack events ingested since the cursor (inclusive, minus the ids already read).

    Returns (ok, events, new_cursor, ids_at_cursor, error). Events whose own
    timestamp is older than the 2-day read horizon are not reconsidered.
    """
    now = dt.datetime.now(UTC)
    since = cursor or (now - dt.timedelta(minutes=15))
    text = (f"{_datasets(normalize.ATTACK_DATASETS)} ingested_at>={_q(_iso(since))} "
            f"| fields {', '.join(normalize.FIELDS)} | sort ingested_at | head {int(limit)}")
    ok, cols, rows, err = run(org_id, text, earliest=since - dt.timedelta(days=2),
                              latest=now + dt.timedelta(minutes=5), limit=limit)
    if not ok:
        return False, [], cursor, list(seen_ids), err
    seen = set(seen_ids or [])
    out: list[normalize.WafEvent] = []
    new_cursor, at_cursor = cursor, list(seen_ids or [])
    for row in _dicts(cols, rows):
        rid = str(row.get("id") or "")
        ing = normalize._ts(row.get("ingested_at"))
        if new_cursor is None or ing > new_cursor:
            new_cursor, at_cursor = ing, []
        if ing == new_cursor:
            at_cursor.append(rid)
        if rid in seen and cursor is not None and ing == cursor:
            continue
        out.append(normalize.from_row(row))
    return True, out, new_cursor, at_cursor[-500:], ""


def window_events(org_id: uuid.UUID, equipment: str, src_ip: str, start: dt.datetime,
                  end: dt.datetime, limit: int = 2000) -> tuple[bool, list[normalize.WafEvent], str]:
    """Attack AND traffic events of one source on one appliance in a window."""
    names = normalize.ATTACK_DATASETS + normalize.TRAFFIC_DATASETS
    text = (f"{_datasets(names)} observer.name={_q(equipment)} source.ip={_q(src_ip)} "
            f"| fields {', '.join(normalize.FIELDS)} | sort ts | head {int(limit)}")
    ok, cols, rows, err = run(org_id, text, earliest=start, latest=end, limit=limit)
    if not ok:
        return False, [], err
    return True, [normalize.from_row(r) for r in _dicts(cols, rows)], ""


def attack_volume(org_id: uuid.UUID, src_ip: str, start: dt.datetime, end: dt.datetime,
                  equipment: str | None = None) -> int | None:
    """Sum of attack events (event.count) from one source; ``None`` = could not read."""
    where = f"observer.name={_q(equipment)} " if equipment else ""
    text = (f"{_datasets(normalize.ATTACK_DATASETS)} {where}source.ip={_q(src_ip)} "
            "| stats sum(event.count) as n, count() as rows")
    ok, cols, rows, _err = run(org_id, text, earliest=start, latest=end)
    if not ok:
        return None
    if not rows:
        return 0
    d = dict(zip(cols, rows[0]))
    try:
        return int(d.get("n") or d.get("rows") or 0)
    except (TypeError, ValueError):
        return 0


def request_series(org_id: uuid.UUID, equipment: str, start: dt.datetime, end: dt.datetime,
                   span: str = "5m") -> tuple[bool, list[tuple[float, float]], str]:
    """Requests the WAF logged per 5-minute bin (traffic + attack), as metric points."""
    names = normalize.ATTACK_DATASETS + normalize.TRAFFIC_DATASETS
    text = (f"{_datasets(names)} observer.name={_q(equipment)} "
            f"| bin ts span={span} | stats sum(event.count) as n by ts | sort ts")
    ok, cols, rows, err = run(org_id, text, earliest=start, latest=end)
    if not ok:
        return False, [], err
    pts = []
    for d in _dicts(cols, rows):
        try:
            pts.append((normalize._ts(d.get("ts")).timestamp(), float(d.get("n") or 0)))
        except (TypeError, ValueError):
            continue
    return True, pts, ""


def edge_summary(org_id: uuid.UUID, src_ip: str, start: dt.datetime, end: dt.datetime,
                 scan_floor: int) -> dict:
    """Border corroboration from FortiGate events (SATOM read a FortiAnalyzer).

    ``checked`` is False when the border is SILENT in the window for everyone:
    a missing collector and a source the border never saw must not look alike.
    """
    out = {"enabled": True, "mapped": True, "checked": False, "corroborated": False,
           "hits": 0, "distinct_dst": 0, "multi_target": False, "error": "",
           "scope": "FortiGate events in the event store"}
    ok, cols, rows, err = run(org_id, "event.dataset=fortigate.* | stats count() as n",
                              earliest=start, latest=end)
    if not ok:
        out["error"] = err
        return out
    total = int(dict(zip(cols, rows[0])).get("n") or 0) if rows else 0
    if total == 0:
        out["reason"] = "no FortiGate events in the window"
        return out
    out["checked"] = True
    ok, cols, rows, err = run(org_id, f"event.dataset=fortigate.* source.ip={_q(src_ip)} "
                                      "| stats count() as hits, dc(destination.ip) as dst",
                              earliest=start, latest=end)
    if not ok:
        out.update(checked=False, error=err)
        return out
    d = dict(zip(cols, rows[0])) if rows else {}
    hits, dst = int(d.get("hits") or 0), int(d.get("dst") or 0)
    out.update(hits=hits, distinct_dst=dst, corroborated=hits > 0,
               multi_target=hits > 0 and dst >= int(scan_floor))
    return out
