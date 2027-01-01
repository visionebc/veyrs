"""parse -> normalize -> enrich -> dedupe -> store -> post-store hooks, for one tenant batch.

Used by the ingest worker (records from the Redis stream), by the test-parse
endpoint (``store=False``) and by the performance test. The tenant is always
explicit and the session is bound to it before anything is read or written.

Dedupe: the fingerprint is SHA-256(source id + record as received). Within a
batch, identical records collapse into one row whose ``event_count`` is the
number of copies. Across batches, a fingerprint seen within the tenant's
``dedupe_window_seconds`` (Redis marker) is not stored again; its copies are
added to the stored row's ``event_count`` (PostgreSQL backend) and counted
as ``duplicates`` for the source. A window of 0 disables both.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import logging
import uuid
from typing import Any

from sqlalchemy import update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ...db import set_tenant
from . import buffer, hooks
from .config import events_settings
from .enrich import enrich
from .models import EventSource, EventSourceStat
from .normalize import fingerprint, normalize, unparsed
from .parsers import ParseContext, ParseError, parse
from .service import get_settings
from .store import EventStore, get_store

log = logging.getLogger("veyrs.events.pipeline")
UTC = dt.timezone.utc

#: Parser hint per HTTP ingest format (used when the source's kind is `auto`).
FORMAT_KIND = {"json": "auto", "ndjson": "auto", "cef": "cef", "syslog": "auto"}


@dataclasses.dataclass(frozen=True)
class SourceConfig:
    id: uuid.UUID | None = None
    kind: str = "auto"
    field_map: dict = dataclasses.field(default_factory=dict)
    timezone: str = "UTC"
    dataset: str | None = None
    options: dict = dataclasses.field(default_factory=dict)
    enabled: bool = True

    @classmethod
    def of(cls, src: EventSource | None) -> "SourceConfig":
        if src is None:
            return cls()
        return cls(id=src.id, kind=src.kind or "auto", field_map=dict(src.field_map or {}),
                   timezone=src.timezone or "UTC", dataset=src.dataset,
                   options=dict(src.options or {}), enabled=bool(src.enabled))


@dataclasses.dataclass
class BatchResult:
    received: int = 0
    stored: int = 0
    parse_errors: int = 0
    duplicates: int = 0
    dropped: int = 0
    rows: list[dict] = dataclasses.field(default_factory=list)
    last_error: str | None = None
    indicator_matches: list = dataclasses.field(default_factory=list)

    def add(self, other: "BatchResult") -> None:
        for f in ("received", "stored", "parse_errors", "duplicates", "dropped"):
            setattr(self, f, getattr(self, f) + getattr(other, f))
        if other.last_error:
            self.last_error = other.last_error


def parse_one(record: Any, src: SourceConfig, *, kind_hint: str = "auto", sender: str | None = None,
              received_at: dt.datetime | None = None) -> tuple[dict, str | None, str | None]:
    """(parser output, detected kind or None, error or None) for one record."""
    kind = src.kind if src.kind and src.kind != "auto" else (kind_hint or "auto")
    ctx = ParseContext(kind=kind, field_map=src.field_map, timezone=src.timezone,
                       received_at=received_at or dt.datetime.now(UTC), sender_ip=sender,
                       dataset=src.dataset, options=src.options)
    if kind == "auto":
        from .parsers import detect

        try:
            kind = detect(record) or kind
        except Exception:  # noqa: BLE001 - undetected stays "auto": the parser then reports the record
            buffer.best_effort_failed("format detection")
    try:
        out = parse(record, ctx)
    except ParseError as exc:
        return unparsed(str(exc), record), None, str(exc)
    if not isinstance(out, dict) or not out.get("event.dataset"):
        return unparsed("parser returned no dataset", record), None, "parser returned no dataset"
    if src.dataset and kind in ("json", "webhook"):
        out["event.dataset"] = src.dataset
    return out, kind, None


def build_rows(org_id: uuid.UUID, src: SourceConfig, records: list[Any], *, kind_hint: str = "auto",
               sender: str | None = None, received_at: dt.datetime | None = None
               ) -> tuple[list[dict], BatchResult]:
    cfg = events_settings()
    received_at = received_at or dt.datetime.now(UTC)
    result = BatchResult(received=len(records))
    rows: list[dict] = []
    for record in records:
        parsed, _kind, error = parse_one(record, src, kind_hint=kind_hint, sender=sender,
                                         received_at=received_at)
        if error:
            result.parse_errors += 1
            result.last_error = error.replace("\x00", "").encode("utf-8", "replace").decode()[:500]
        rows.append(normalize(parsed, organization_id=org_id, source_id=src.id, raw=record,
                              received_at=received_at, raw_max_bytes=cfg.events_raw_max_bytes,
                              max_future_skew=cfg.events_max_future_skew_seconds,
                              fp=fingerprint(src.id, record)))
    return rows, result


def _dedupe(org_id: uuid.UUID, rows: list[dict], window: int, result: BatchResult
            ) -> tuple[list[dict], dict, list[str]]:
    if window <= 0:
        return rows, {}, []
    first: dict[str, dict] = {}
    unique: list[dict] = []
    for r in rows:
        fp = r["fingerprint"]
        if fp in first:
            first[fp]["event_count"] += 1
            first[fp]["doc"].setdefault("event", {})["count"] = first[fp]["event_count"]
            result.duplicates += 1
        else:
            first[fp] = r
            unique.append(r)
    seen = buffer.claim_fingerprints(org_id, [(r["fingerprint"], r["id"], r["ts"]) for r in unique],
                                     window)
    counts: dict[tuple[uuid.UUID, dt.datetime], int] = {}
    fresh: list[dict] = []
    for r in unique:
        hit = seen.get(r["fingerprint"])
        if hit is None:
            fresh.append(r)
        else:
            counts[hit] = counts.get(hit, 0) + r["event_count"]
            result.duplicates += r["event_count"]
    return fresh, counts, [r["fingerprint"] for r in fresh]


def _record_stats(session: Session, org_id: uuid.UUID, source_id: uuid.UUID | None,
                  result: BatchResult, received_at: dt.datetime) -> None:
    if source_id is None:
        return
    minute = received_at.astimezone(UTC).replace(second=0, microsecond=0)
    stmt = pg_insert(EventSourceStat).values(
        id=uuid.uuid4(), organization_id=org_id, source_id=source_id, minute=minute,
        received=result.received, stored=result.stored, parse_errors=result.parse_errors,
        duplicates=result.duplicates, dropped=result.dropped)
    stmt = stmt.on_conflict_do_update(
        constraint="uq_event_source_stats_source_minute",
        set_={c: getattr(EventSourceStat.__table__.c, c) + getattr(stmt.excluded, c)
              for c in ("received", "stored", "parse_errors", "duplicates", "dropped")})
    session.execute(stmt)
    values: dict[str, Any] = {
        "events_total": EventSource.events_total + result.stored,
        "parse_errors_total": EventSource.parse_errors_total + result.parse_errors,
        "duplicates_total": EventSource.duplicates_total + result.duplicates,
        "dropped_total": EventSource.dropped_total + result.dropped,
    }
    if result.stored or result.duplicates:
        values["last_event_at"] = received_at
        values["silent_since"] = None
        values["health_status"] = "healthy"
    if result.last_error:
        values["last_error"] = result.last_error
        values["last_error_at"] = received_at
    session.execute(update(EventSource).where(EventSource.organization_id == org_id,
                                              EventSource.id == source_id).values(**values))


def ingest_batch(session: Session, org_id: uuid.UUID, src: SourceConfig, records: list[Any], *,
                 kind_hint: str = "auto", sender: str | None = None,
                 received_at: dt.datetime | None = None, store: EventStore | None = None,
                 commit: bool = True) -> BatchResult:
    """Store one batch for one tenant and source; commit; run post-store hooks."""
    received_at = (received_at or dt.datetime.now(UTC)).astimezone(UTC)
    store = store or get_store()
    set_tenant(session, org_id)
    tenant = get_settings(session, org_id)
    rows, result = build_rows(org_id, src, records, kind_hint=kind_hint, sender=sender,
                              received_at=received_at)
    oldest = received_at - dt.timedelta(days=int(tenant["retention_days"]))
    kept = [r for r in rows if r["ts"] >= oldest]
    result.dropped += len(rows) - len(kept)
    fresh, counts, claimed = _dedupe(org_id, kept, int(tenant["dedupe_window_seconds"]), result)
    try:
        result.indicator_matches = enrich(session, org_id, fresh, src.id)
        result.stored = store.insert(session, org_id, fresh)
        if counts:
            store.add_counts(session, org_id, counts)
        _record_stats(session, org_id, src.id, result, received_at)
        if commit:
            session.commit()
    except Exception:
        session.rollback()
        buffer.release_fingerprints(org_id, claimed)
        raise
    result.rows = fresh
    if fresh:
        hooks.run_post_store(hooks.StoredBatch(org_id, src.id, fresh, result.indicator_matches))
    return result
