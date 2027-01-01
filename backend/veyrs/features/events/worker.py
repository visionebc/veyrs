"""`python -m veyrs ingest-worker`: drain the tenant streams into the event store.

One consumer group (``ingest``) over every ``veyrs:ev:<org>`` stream, so
several worker processes share the load and an entry is processed by exactly
one of them. The unit runs on the primary node (``VEYRS_NODE_ROLE``; on a
secondary it stays stopped until promotion, and Diagnostics flags it there). An entry is acknowledged and deleted only after its
batch is committed; a worker that dies leaves its entries pending and another
worker reclaims them after ``VEYRS_EVENTS_WORKER_RECLAIM_MS``. An entry that
keeps failing (delivered more than ``MAX_DELIVERIES`` times) is moved to the
dead-letter stream ``veyrs:ev:dead:<org>`` so one poison record cannot stall a
tenant.

The worker exits when the module is switched off (checked every 30 s); the
units reconciler (`veyrs modules sync-units`) keeps it stopped while off.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import signal
import socket
import time
import uuid
from typing import Any

from ... import modules
from ...db import SessionLocal, set_tenant
from . import buffer
from .config import events_settings
from .models import EventSource
from .pipeline import BatchResult, SourceConfig, ingest_batch
from .store import get_store

log = logging.getLogger("veyrs.events.worker")
UTC = dt.timezone.utc
MAX_DELIVERIES = 5
SOURCE_TTL = 30.0


class Worker:
    def __init__(self, consumer: str | None = None, client=None, store=None) -> None:
        self.consumer = consumer or f"{socket.gethostname()}-{os.getpid()}"
        self.r = client or buffer.redis_client()
        self.store = store or get_store()
        self.cfg = events_settings()
        self._groups: set[str] = set()
        self._sources: dict[uuid.UUID, tuple[float, SourceConfig | None]] = {}
        self._last_reclaim = 0.0
        self.stop = False
        self.totals = BatchResult()

    # --- plumbing -----------------------------------------------------------
    def _ensure_group(self, key: str) -> None:
        if key in self._groups:
            return
        try:
            self.r.xgroup_create(key, buffer.GROUP, id="0", mkstream=True)
        except Exception as exc:  # noqa: BLE001 - BUSYGROUP = already there
            if "BUSYGROUP" not in str(exc):
                raise
        self._groups.add(key)

    def streams(self) -> list[str]:
        keys = [buffer.stream_key(org) for org in sorted(self.r.smembers(buffer.STREAMS_KEY) or [])]
        for key in keys:
            self._ensure_group(key)
        return keys

    def _source(self, session, org_id: uuid.UUID, source_id: uuid.UUID | None) -> SourceConfig | None:
        if source_id is None:
            return SourceConfig()
        hit = self._sources.get(source_id)
        now = time.monotonic()
        if hit and now - hit[0] < SOURCE_TTL:
            return hit[1]
        set_tenant(session, org_id)
        src = session.get(EventSource, source_id)
        cfg = SourceConfig.of(src) if src is not None and src.organization_id == org_id else None
        self._sources[source_id] = (now, cfg)
        return cfg

    # --- one pass -------------------------------------------------------------
    def process_entries(self, key: str, entries: list[tuple[str, dict]]) -> BatchResult:
        """Process the entries of one tenant stream; ack+delete what was stored."""
        org_id = uuid.UUID(key[len(buffer.PREFIX):])
        total = BatchResult()
        groups: dict[tuple, list[tuple[str, dict]]] = {}
        for entry_id, fields in entries:
            src = fields.get("src") or ""
            groups.setdefault((src, fields.get("kind") or "auto", fields.get("sender") or ""),
                              []).append((entry_id, fields))
        alone: list[tuple[str, dict]] = []
        with SessionLocal() as session:
            for (src_ref, kind, sender), items in groups.items():
                ids = [i for i, _ in items]
                try:
                    source_id = uuid.UUID(src_ref) if src_ref else None
                except ValueError:
                    source_id = None
                src = self._source(session, org_id, source_id)
                if src is None:
                    # The source was deleted while its events were in flight:
                    # keep them, unattributed, rather than drop data.
                    src = SourceConfig()
                records: list[Any] = []
                received_at = None
                for _, fields in items:
                    try:
                        records.extend(json.loads(fields.get("recs") or "[]"))
                    except ValueError:
                        continue
                    try:
                        rcv = dt.datetime.fromtimestamp(float(fields.get("rcv")), UTC)
                        received_at = max(received_at, rcv) if received_at else rcv
                    except (TypeError, ValueError):
                        pass
                try:
                    result = ingest_batch(session, org_id, src, records, kind_hint=kind,
                                          sender=sender or None, received_at=received_at,
                                          store=self.store)
                except Exception:  # noqa: BLE001 - left pending; reclaimed and retried later
                    log.exception("ingest batch failed for %s (%d entries)", key, len(ids))
                    if len(items) > 1:
                        alone += items
                    continue
                total.add(result)
                pipe = self.r.pipeline(transaction=False)
                pipe.xack(key, buffer.GROUP, *ids)
                pipe.xdel(key, *ids)
                pipe.execute()
        # One bad entry must not hold back the others of its group (audit B-H3).
        for item in alone:
            total.add(self.process_entries(key, [item]))
        return total

    def reclaim(self, keys: list[str]) -> None:
        """Take over entries a dead consumer left pending; dead-letter poison entries."""
        idle = self.cfg.events_worker_reclaim_ms
        for key in keys:
            try:
                pending = self.r.xpending_range(key, buffer.GROUP, min="-", max="+", count=100,
                                                idle=idle)
            except Exception:  # noqa: BLE001
                continue
            poison = [p["message_id"] for p in pending if p.get("times_delivered", 0) > MAX_DELIVERIES]
            retry = [p["message_id"] for p in pending if p["message_id"] not in poison]
            if poison:
                for entry_id, fields in self.r.xclaim(key, buffer.GROUP, self.consumer, idle, poison):
                    self.r.xadd(buffer.dead_key(key[len(buffer.PREFIX):]), fields)
                self.r.xack(key, buffer.GROUP, *poison)
                self.r.xdel(key, *poison)
                log.error("moved %d poison entries of %s to the dead-letter stream", len(poison), key)
            if retry:
                claimed = self.r.xclaim(key, buffer.GROUP, self.consumer, idle, retry)
                if claimed:
                    self.totals.add(self.process_entries(key, [(i, f) for i, f in claimed if f]))

    def run_once(self, block_ms: int | None = None) -> BatchResult:
        keys = self.streams()
        if not keys:
            if block_ms:
                time.sleep(min(block_ms, 1000) / 1000)
            return BatchResult()
        now = time.monotonic()
        if now - self._last_reclaim > self.cfg.events_worker_reclaim_ms / 1000:
            self._last_reclaim = now
            self.reclaim(keys)
        response = self.r.xreadgroup(buffer.GROUP, self.consumer, {k: ">" for k in keys},
                                     count=max(1, self.cfg.events_worker_batch // self.cfg.events_entry_records),
                                     block=block_ms)
        result = BatchResult()
        for key, entries in response or []:
            result.add(self.process_entries(key, entries))
        self.totals.add(result)
        return result

    def drain(self, max_passes: int = 100000) -> BatchResult:
        """Process until every stream is empty (tests, one-shot catch-up)."""
        total = BatchResult()
        for _ in range(max_passes):
            result = self.run_once(block_ms=None)
            total.add(result)
            if result.received == 0:
                break
        return total

    def run_forever(self) -> int:
        last_check = 0.0
        while not self.stop:
            now = time.monotonic()
            if now - last_check > 30:
                last_check = now
                modules.invalidate()
                if not modules.is_enabled("events"):
                    log.info("events module is off; worker exiting")
                    return 0
            try:
                self.run_once(block_ms=self.cfg.events_worker_block_ms)
            except Exception:  # noqa: BLE001 - Redis/DB hiccup: back off, keep running
                log.exception("ingest worker pass failed")
                time.sleep(2)
        return 0


def run_cli(_args=None) -> int:  # noqa: ANN001
    from ...observability import setup_cli_logging

    setup_cli_logging()
    if not modules.is_enabled("events"):
        log.info("events module is off; nothing to do")
        return 0
    worker = Worker()

    def _stop(*_):  # noqa: ANN002
        worker.stop = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    log.info("ingest worker %s started (store=%s)", worker.consumer, worker.store.name)
    return worker.run_forever()
