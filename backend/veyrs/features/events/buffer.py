"""Redis Streams buffer between the receivers (HTTP, syslog) and the ingest worker.

Keys (all under ``veyrs:ev:``):

* ``veyrs:ev:<org>`` - one stream per tenant. Entry fields: ``src`` (source
  id or empty), ``kind`` (parser hint), ``enc`` (``lines`` | ``json``),
  ``sender`` (address or empty), ``rcv`` (receive time, epoch seconds) and
  ``recs`` (JSON array of up to ``VEYRS_EVENTS_ENTRY_RECORDS`` records).
* ``veyrs:ev:streams`` - set of tenant ids that have a stream.
* ``veyrs:ev:cnt:<source>`` - hash of receiver-side counters (``dropped``)
  folded into source health by the worker / health job.
* ``veyrs:ev:unknown`` - hash sender address -> datagrams and TCP connections
  dropped because no source claims the sender; ``veyrs:ev:unknown_total`` the overall count.
* ``veyrs:ev:fp:<org>:<fingerprint>`` - dedupe marker ``<id>|<ts>`` with the
  tenant's dedupe window as TTL.

**Backpressure.** A stream is "full" at ``VEYRS_EVENTS_STREAM_MAXLEN``
entries or at ``VEYRS_EVENTS_STREAM_MAX_BYTES`` of Redis memory (entries differ
in size by orders of magnitude, and this Redis also holds the rate limiter and
sign-in state). Writers check both first and refuse (:class:`StreamFull`):
the HTTP endpoint answers 429 with ``Retry-After``; the syslog receiver
counts a drop for the source. Nothing is trimmed: trimming would silently
discard the oldest *unprocessed* events, which is the one thing a buffer
must not do. The worker deletes entries once they are stored (XACK + XDEL),
so the length is the backlog.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import socket
import threading
import time
import uuid
from typing import Any, Iterable

from ...config import settings
from .config import events_settings

PREFIX = "veyrs:ev:"
STREAMS_KEY = PREFIX + "streams"
UNKNOWN_KEY = PREFIX + "unknown"
UNKNOWN_TOTAL_KEY = PREFIX + "unknown_total"
GROUP = "ingest"
UNKNOWN_MAX_SENDERS = 1000


log = logging.getLogger("veyrs.events.buffer")
#: A failing best-effort call logs one WARNING per call site per interval, DEBUG otherwise.
WARN_INTERVAL_SECONDS = 60.0
_last_warning: dict[str, float] = {}


def best_effort_failed(what: str) -> None:
    """Record a swallowed failure of a best-effort call (counter, dedupe marker).

    The caller carries on (a counter must never break the receiver); the
    failure is logged, rate-limited so a Redis outage does not flood the log.
    Call from inside the ``except`` block: the traceback is attached.
    """
    now = time.monotonic()
    last = _last_warning.get(what)
    if last is None or now - last >= WARN_INTERVAL_SECONDS:
        _last_warning[what] = now
        log.warning("events: %s failed (best effort; repeats within %.0fs are logged at DEBUG)",
                    what, WARN_INTERVAL_SECONDS, exc_info=True)
    else:
        log.debug("events: %s failed", what, exc_info=True)


class StreamFull(RuntimeError):
    def __init__(self, retry_after: int) -> None:
        super().__init__("event buffer full")
        self.retry_after = retry_after


class BufferUnavailable(RuntimeError):
    pass


_client = None
_lock = threading.Lock()


def redis_client():
    """A shared client on the installation's Redis (VEYRS_REDIS_URL)."""
    global _client
    if _client is None:
        with _lock:
            if _client is None:
                import redis

                _client = redis.Redis.from_url(settings.redis_url, socket_timeout=5,
                                               socket_connect_timeout=3, decode_responses=True,
                                               health_check_interval=30)
    return _client


def stream_key(org_id: uuid.UUID | str) -> str:
    return f"{PREFIX}{org_id}"


def counter_key(source_id: uuid.UUID | str) -> str:
    return f"{PREFIX}cnt:{source_id}"


def fp_key(org_id: uuid.UUID | str, fp: str) -> str:
    return f"{PREFIX}fp:{org_id}:{fp}"


def _chunks(items: list, n: int) -> Iterable[list]:
    for i in range(0, len(items), n):
        yield items[i:i + n]


def enqueue(org_id: uuid.UUID, records: list[Any], *, source_id: uuid.UUID | None = None,
            kind: str = "auto", encoding: str = "lines", sender: str | None = None,
            received_at: dt.datetime | None = None, client=None) -> int:
    """Append records to the tenant's stream. Returns the number of entries written.

    Raises :class:`StreamFull` when the backlog is at the bound, and
    :class:`BufferUnavailable` when Redis cannot be reached.
    """
    if not records:
        return 0
    cfg = events_settings()
    r = client or redis_client()
    chunks = list(_chunks(records, cfg.events_entry_records))
    key = stream_key(org_id)
    rcv = (received_at or dt.datetime.now(dt.timezone.utc)).timestamp()
    try:
        # MEMORY USAGE samples the stream, so its cost does not grow with the backlog.
        backlog, used = r.pipeline(transaction=False).xlen(key).memory_usage(key).execute()
        if backlog + len(chunks) > cfg.events_stream_maxlen or (used or 0) >= cfg.events_stream_max_bytes:
            raise StreamFull(cfg.events_retry_after_seconds)
        pipe = r.pipeline(transaction=False)
        for chunk in chunks:
            pipe.xadd(key, {"src": str(source_id or ""), "kind": kind, "enc": encoding,
                            "sender": sender or "", "rcv": f"{rcv:.6f}",
                            "recs": json.dumps(chunk, separators=(",", ":"), default=str)})
        pipe.sadd(STREAMS_KEY, str(org_id))
        pipe.execute()
    except StreamFull:
        raise
    except (OSError, socket.error) as exc:
        raise BufferUnavailable(str(exc)) from None
    except Exception as exc:  # noqa: BLE001 - redis.exceptions.* without importing redis here
        if exc.__class__.__module__.startswith("redis"):
            raise BufferUnavailable(exc.__class__.__name__) from None
        raise
    return len(chunks)


def dead_key(org_id: uuid.UUID | str) -> str:
    """Entries that failed too often (``worker.reclaim``); nothing replays them."""
    return f"{PREFIX}dead:{org_id}"


def dead_letters(org_id: uuid.UUID) -> int:
    try:
        return int(redis_client().xlen(dead_key(org_id)))
    except Exception:  # noqa: BLE001 - a health figure never fails the page
        best_effort_failed("dead-letter read")
        return -1


def backlog(org_id: uuid.UUID, client=None) -> int:
    try:
        return int((client or redis_client()).xlen(stream_key(org_id)))
    except Exception:  # noqa: BLE001
        best_effort_failed("backlog read")
        return -1


def count_drop(source_id: uuid.UUID | str, n: int = 1, client=None) -> None:
    try:
        (client or redis_client()).hincrby(counter_key(source_id), "dropped", n)
    except Exception:  # noqa: BLE001 - a counter must never break the receiver
        best_effort_failed("drop counter")


def count_unknown(counts: dict[str, int], client=None) -> None:
    """Add {sender: n}. The sender "" stands for addresses beyond the bound: total only."""
    try:
        r = client or redis_client()
        listed = set(r.hkeys(UNKNOWN_KEY))
        pipe = r.pipeline(transaction=False)
        pipe.incrby(UNKNOWN_TOTAL_KEY, sum(counts.values()))
        for sender, n in counts.items():
            if sender and (sender in listed or len(listed) < UNKNOWN_MAX_SENDERS):
                listed.add(sender)
                pipe.hincrby(UNKNOWN_KEY, sender, n)
        pipe.execute()
    except Exception:  # noqa: BLE001 - a counter must never break the receiver
        best_effort_failed("unknown-sender counter")


def take_counters(source_id: uuid.UUID | str, client=None) -> dict[str, int]:
    """Read and reset the receiver-side counters of one source."""
    try:
        r = client or redis_client()
        pipe = r.pipeline(transaction=True)
        pipe.hgetall(counter_key(source_id))
        pipe.delete(counter_key(source_id))
        values, _ = pipe.execute()
        return {k: int(v) for k, v in (values or {}).items()}
    except Exception:  # noqa: BLE001
        best_effort_failed("receiver counter read")
        return {}


def unknown_senders(limit: int = 20, client=None) -> dict:
    """Installation-wide counters of dropped unknown senders (platform view only)."""
    try:
        r = client or redis_client()
        total = int(r.get(UNKNOWN_TOTAL_KEY) or 0)
        items = sorted(((k, int(v)) for k, v in (r.hgetall(UNKNOWN_KEY) or {}).items()),
                       key=lambda kv: -kv[1])[:limit]
        return {"total": total, "recent": [{"ip": k, "count": v} for k, v in items]}
    except Exception:  # noqa: BLE001
        best_effort_failed("unknown-sender counter read")
        return {"total": 0, "recent": []}


# --- dedupe markers ----------------------------------------------------------

def claim_fingerprints(org_id: uuid.UUID, items: list[tuple[str, uuid.UUID, dt.datetime]],
                       window_seconds: int, client=None) -> dict[str, tuple[uuid.UUID, dt.datetime]]:
    """Mark fingerprints as seen; return those ALREADY seen -> (stored id, ts).

    ``items`` = [(fingerprint, new row id, row ts)]. Redis unavailable =
    nothing is a duplicate (in-batch dedupe still applies).
    """
    if not items or window_seconds <= 0:
        return {}
    try:
        r = client or redis_client()
        pipe = r.pipeline(transaction=False)
        for fp, rid, ts in items:
            pipe.set(fp_key(org_id, fp), f"{rid}|{ts.isoformat()}", nx=True, ex=int(window_seconds))
        results = pipe.execute()
        dup_fps = [items[i][0] for i, ok in enumerate(results) if not ok]
        if not dup_fps:
            return {}
        pipe = r.pipeline(transaction=False)
        for fp in dup_fps:
            pipe.get(fp_key(org_id, fp))
        values = pipe.execute()
    except Exception:  # noqa: BLE001 - no dedupe for this batch rather than no ingest
        best_effort_failed("fingerprint claim")
        return {}
    out = {}
    for fp, value in zip(dup_fps, values):
        if not value or "|" not in value:
            continue
        rid, _, ts = value.partition("|")
        try:
            out[fp] = (uuid.UUID(rid), dt.datetime.fromisoformat(ts))
        except ValueError:
            continue
    return out


def release_fingerprints(org_id: uuid.UUID, fps: list[str], client=None) -> None:
    """Undo claims of a batch that failed to store (so a retry is not 'a duplicate')."""
    if not fps:
        return
    try:
        r = client or redis_client()
        r.delete(*[fp_key(org_id, fp) for fp in fps])
    except Exception:  # noqa: BLE001 - the markers expire with the dedupe window anyway
        best_effort_failed("fingerprint release")
