"""PostgreSQL backend: `security_events`, RANGE-partitioned by day.

Insert path: one ``INSERT ... SELECT FROM unnest(text[] x N)`` per batch, each
array cast to its column type in SQL. ``COPY FROM`` would be faster but
PostgreSQL refuses it on tables with row-level security, and RLS is the
tenant boundary here (the WITH CHECK half of the policy rejects a row whose
organization_id is not the bound tenant).

Partitions: the day partition an event needs is created on demand
(`veyrs_security_events_partition(date)`, idempotent and lock-protected) and
remembered per process; the partition job creates the next days ahead so the
on-demand path is the exception.
"""
from __future__ import annotations

import datetime as dt
import json
import threading
import uuid
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from ....db import set_tenant
from ..fields import COLUMNS
from . import EventStore, StoreError

UTC = dt.timezone.utc

#: SQL type of each column for the unnest casts.
_CAST: dict[str, str] = {
    "id": "uuid", "ts": "timestamptz", "ingested_at": "timestamptz", "organization_id": "uuid",
    "source_id": "uuid", "severity": "smallint", "event_count": "integer", "src_ip": "inet",
    "src_port": "integer", "dst_ip": "inet", "dst_port": "integer", "host_ip": "inet",
    "asset_id": "uuid", "process_pid": "bigint", "parent_process_pid": "bigint",
    "http_status_code": "smallint", "network_bytes": "bigint", "network_packets": "bigint",
    "labels": "jsonb", "in_maintenance": "boolean", "trusted_source": "boolean", "doc": "jsonb",
}
_ARRAY_COLUMNS = {"threat_technique_ids"}


def _select_expr(i: int, col: str) -> str:
    if col in _ARRAY_COLUMNS:
        return f"string_to_array(u.c{i}, ',')"
    cast = _CAST.get(col)
    return f"u.c{i}::{cast}" if cast else f"u.c{i}"


_INSERT_SQL = text(
    "INSERT INTO security_events (" + ", ".join(COLUMNS) + ") SELECT "
    + ", ".join(_select_expr(i, c) for i, c in enumerate(COLUMNS))
    + " FROM unnest(" + ", ".join(f"CAST(:c{i} AS text[])" for i in range(len(COLUMNS)))
    + ") AS u(" + ", ".join(f"c{i}" for i in range(len(COLUMNS))) + ")"
)

_ADD_COUNTS_SQL = text(
    "UPDATE security_events e SET event_count = e.event_count + u.n "
    "FROM unnest(CAST(:ids AS uuid[]), CAST(:tss AS timestamptz[]), CAST(:ns AS integer[])) "
    "AS u(id, ts, n) "
    "WHERE e.organization_id = :org AND e.id = u.id AND e.ts = u.ts"
)


def _text(value: Any, col: str) -> str | None:
    if value is None:
        return None
    if col in _ARRAY_COLUMNS:
        items = [str(v).replace(",", "") for v in value if v]
        return ",".join(items) if items else None
    if col in ("labels", "doc"):
        return json.dumps(value, separators=(",", ":"), default=str)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dt.datetime):
        return value.isoformat()
    return str(value)


class PostgresStore(EventStore):
    name = "postgres"

    def __init__(self) -> None:
        self._known_days: set[dt.date] = set()
        self._lock = threading.Lock()

    # --- partitions ---------------------------------------------------------
    def ensure_day(self, session: Session, day: dt.date) -> None:
        if day in self._known_days:
            return
        session.execute(text("SELECT veyrs_security_events_partition(:d)"), {"d": day})
        with self._lock:
            self._known_days.add(day)

    def forget_days(self) -> None:
        """After partitions were dropped (retention job), stop trusting the cache."""
        with self._lock:
            self._known_days.clear()

    # --- write --------------------------------------------------------------
    def insert(self, session: Session | None, organization_id: uuid.UUID, rows: list[dict]) -> int:
        if not rows:
            return 0
        if session is None:
            raise StoreError("the PostgreSQL store needs a session")
        set_tenant(session, organization_id)
        for day in sorted({r["ts"].astimezone(UTC).date() for r in rows}):
            self.ensure_day(session, day)
        params = {f"c{i}": [_text(r.get(c), c) for r in rows] for i, c in enumerate(COLUMNS)}
        session.execute(_INSERT_SQL, params)
        return len(rows)

    def add_counts(self, session: Session | None, organization_id: uuid.UUID,
                   counts: dict[tuple[uuid.UUID, dt.datetime], int]) -> int:
        if not counts or session is None:
            return 0
        set_tenant(session, organization_id)
        keys = list(counts)
        result = session.execute(_ADD_COUNTS_SQL, {
            "ids": [k[0] for k in keys], "tss": [k[1] for k in keys],
            "ns": [counts[k] for k in keys], "org": organization_id})
        return result.rowcount or 0

    def delete_before(self, session: Session | None, organization_id: uuid.UUID,
                      before: dt.datetime, *, batch: int = 50000) -> int:
        if session is None:
            raise StoreError("the PostgreSQL store needs a session")
        set_tenant(session, organization_id)
        total = 0
        while True:
            result = session.execute(text(
                "DELETE FROM security_events WHERE ctid = ANY(ARRAY("
                "SELECT ctid FROM security_events WHERE organization_id = :org AND ts < :before "
                "LIMIT :n))"), {"org": organization_id, "before": before, "n": batch})
            n = result.rowcount or 0
            total += n
            session.commit()
            if n < batch:
                return total

    # --- read ---------------------------------------------------------------
    def get(self, session: Session | None, organization_id: uuid.UUID, event_id: uuid.UUID,
            ts: dt.datetime | None = None) -> dict | None:
        if session is None:
            raise StoreError("the PostgreSQL store needs a session")
        set_tenant(session, organization_id)
        sql = "SELECT * FROM security_events WHERE organization_id = :org AND id = :id"
        params: dict[str, Any] = {"org": organization_id, "id": event_id}
        if ts is not None:
            # The partition key prunes the scan to one day.
            sql += " AND ts = :ts"
            params["ts"] = ts
        row = session.execute(text(sql + " LIMIT 1"), params).mappings().first()
        return dict(row) if row else None

    def execute(self, session: Session | None, organization_id: uuid.UUID, sql: str,
                params: dict[str, Any], *, timeout_seconds: float, max_rows: int,
                param_types: dict[str, str] | None = None) -> tuple[list[str], list[list]]:
        if session is None:
            raise StoreError("the PostgreSQL store needs a session")
        set_tenant(session, organization_id)
        session.execute(text("SELECT set_config('statement_timeout', :v, true)"),
                        {"v": f"{max(1, int(timeout_seconds * 1000))}"})
        result = session.execute(text(sql), params)
        columns = list(result.keys())
        rows = [list(r) for r in result.fetchmany(max_rows)]
        return columns, rows
