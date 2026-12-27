"""Event storage backends behind one interface.

``get_store()`` returns the backend selected by ``VEYRS_EVENT_STORE``:

* ``postgres`` (default) - `security_events`, partitioned by day, in the
  platform database (store/postgres.py);
* ``clickhouse`` - the same columns in a ClickHouse MergeTree table over the
  HTTP interface (store/clickhouse.py), for installations beyond a few
  million events per day.

Every method takes the tenant explicitly. The PostgreSQL backend also runs
under a tenant-bound session (RLS); the ClickHouse backend has no RLS, so the
tenant filter is injected by the VQL compiler and by every method here, from
the ``organization_id`` argument - never from caller-supplied SQL.
"""
from __future__ import annotations

import abc
import datetime as dt
import decimal
import ipaddress
import threading
import uuid
from typing import Any, Sequence

from sqlalchemy.orm import Session


class StoreError(RuntimeError):
    """The backend refused or failed a request."""


class EventStore(abc.ABC):
    #: "postgres" | "clickhouse" (also the VQL dialect name).
    name: str = ""

    @abc.abstractmethod
    def insert(self, session: Session | None, organization_id: uuid.UUID, rows: list[dict]) -> int:
        """Store normalized rows (normalize.normalize output). Returns rows written."""

    @abc.abstractmethod
    def add_counts(self, session: Session | None, organization_id: uuid.UUID,
                   counts: dict[tuple[uuid.UUID, dt.datetime], int]) -> int:
        """Add suppressed duplicates to the stored rows' `event_count`."""

    @abc.abstractmethod
    def get(self, session: Session | None, organization_id: uuid.UUID, event_id: uuid.UUID,
            ts: dt.datetime | None = None) -> dict | None:
        """One stored event (column -> value) or None."""

    @abc.abstractmethod
    def execute(self, session: Session | None, organization_id: uuid.UUID, sql: str,
                params: dict[str, Any], *, timeout_seconds: float, max_rows: int,
                param_types: dict[str, str] | None = None) -> tuple[list[str], list[list]]:
        """Run one compiled (parameterized) VQL statement; at most ``max_rows`` rows."""

    def delete_before(self, session: Session | None, organization_id: uuid.UUID,
                      before: dt.datetime, *, batch: int = 50000) -> int:
        """Tenant retention shorter than the installation's. Default: unsupported."""
        return 0


_lock = threading.Lock()
_store: EventStore | None = None


def get_store() -> EventStore:
    global _store
    if _store is None:
        with _lock:
            if _store is None:
                from ..config import events_settings

                cfg = events_settings()
                if cfg.event_store == "clickhouse":
                    from .clickhouse import ClickHouseStore

                    _store = ClickHouseStore.from_settings(cfg)
                else:
                    from .postgres import PostgresStore

                    _store = PostgresStore()
    return _store


def set_store(store: EventStore | None) -> None:
    """Test seam / reconfiguration: replace (or reset with None) the cached backend."""
    global _store
    _store = store


def jsonable(value: Any) -> Any:
    """A DB value as JSON for the API."""
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return None if value != value else value
    if isinstance(value, decimal.Decimal):
        f = float(value)
        return int(f) if f.is_integer() and abs(f) < 2**53 else f
    if isinstance(value, (dt.datetime, dt.date)):
        return value.isoformat()
    if isinstance(value, (uuid.UUID, ipaddress.IPv4Address, ipaddress.IPv6Address,
                          ipaddress.IPv4Network, ipaddress.IPv6Network,
                          ipaddress.IPv4Interface, ipaddress.IPv6Interface)):
        s = str(value)
        return s[:-3] if s.endswith("/32") and "." in s else s
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    return str(value)


def jsonable_rows(rows: Sequence[Sequence[Any]]) -> list[list]:
    return [[jsonable(v) for v in r] for r in rows]
