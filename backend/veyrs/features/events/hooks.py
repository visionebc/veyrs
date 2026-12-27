"""Extension points other modules register into (detection, TIP, UEBA, XDR...).

All registries are process-local lists filled at import time of the
registering module (put the registration in your feature's ``service.py`` or
``hooks`` module and import it from your router/worker entry point). Every
hook is called defensively: an exception in one hook is logged and counted,
never propagated into ingestion, and never stops the other hooks.

* ``@post_store`` - ``fn(batch: StoredBatch) -> None`` after a batch is
  committed. ``batch.rows`` are the stored rows (column names as in
  ``fields.COLUMNS``; ``doc`` is the normalized document). Runs in the ingest
  worker process, synchronously: keep it fast, or enqueue your own work.
* ``@enricher`` - ``fn(ctx: EnrichContext, rows: list[dict]) -> None`` runs
  after the built-in enrichment and before storage; may modify rows in place
  (add document keys, labels). Use ``normalize.set_system`` for the system
  columns.
* ``register_indicator_matcher(fn)`` - ``fn(ctx: EnrichContext, rows) ->
  list[IndicatorMatch]``; the matches are written into each row's document
  under ``threat.indicator.matched`` and passed to post-store hooks as
  ``batch.indicator_matches``. This is the TIP module's seam.
* ``register_lookup(name, provider)`` - a VQL ``lookup <name> on <field>``
  table (see ``vql.lookups.LookupProvider``). ``assets`` is built in;
  ``indicators`` is reserved for the TIP module (until it registers, the
  command fails with a clear error).
"""
from __future__ import annotations

import dataclasses
import logging
import uuid
from typing import Any, Callable

log = logging.getLogger("veyrs.events.hooks")


@dataclasses.dataclass
class EnrichContext:
    organization_id: uuid.UUID
    #: An open, tenant-bound SQLAlchemy session (read what you need; do not commit).
    session: Any
    source_id: uuid.UUID | None = None


@dataclasses.dataclass(frozen=True)
class IndicatorMatch:
    row_index: int          # index into the batch's rows
    field: str              # normalized field that matched, e.g. "source.ip"
    value: str
    indicator_id: str
    indicator_type: str     # ip, domain, url, sha256, ...
    confidence: int = 50    # 0-100
    source: str = ""        # feed / provider label


@dataclasses.dataclass
class StoredBatch:
    organization_id: uuid.UUID
    source_id: uuid.UUID | None
    rows: list[dict]
    indicator_matches: list[IndicatorMatch] = dataclasses.field(default_factory=list)


_post_store: list[Callable[[StoredBatch], None]] = []
_enrichers: list[Callable[[EnrichContext, list[dict]], None]] = []
_indicator_matchers: list[Callable[[EnrichContext, list[dict]], list[IndicatorMatch]]] = []
_lookups: dict[str, Any] = {}
failures: dict[str, int] = {}


def post_store(fn: Callable[[StoredBatch], None]) -> Callable[[StoredBatch], None]:
    """Decorator / function: run ``fn(batch)`` after every stored batch."""
    if fn not in _post_store:
        _post_store.append(fn)
    return fn


def enricher(fn: Callable[[EnrichContext, list[dict]], None]):
    if fn not in _enrichers:
        _enrichers.append(fn)
    return fn


def register_indicator_matcher(fn: Callable[[EnrichContext, list[dict]], list[IndicatorMatch]]):
    if fn not in _indicator_matchers:
        _indicator_matchers.append(fn)
    return fn


def register_lookup(name: str, provider: Any) -> None:
    if not name.isidentifier():
        raise ValueError(f"lookup name {name!r} must be an identifier")
    _lookups[name] = provider


def lookup_provider(name: str) -> Any | None:
    return _lookups.get(name)


def unregister(fn: Callable) -> None:
    """Test helper: remove ``fn`` from every registry."""
    for registry in (_post_store, _enrichers, _indicator_matchers):
        while fn in registry:
            registry.remove(fn)


def _name(fn: Callable) -> str:
    return f"{getattr(fn, '__module__', '?')}.{getattr(fn, '__qualname__', repr(fn))}"


def _failed(fn: Callable) -> None:
    key = _name(fn)
    failures[key] = failures.get(key, 0) + 1
    log.exception("events hook %s failed", key)


def run_enrichers(ctx: EnrichContext, rows: list[dict]) -> list[IndicatorMatch]:
    for fn in list(_enrichers):
        try:
            fn(ctx, rows)
        except Exception:  # noqa: BLE001 - a hook never breaks ingestion
            _failed(fn)
    matches: list[IndicatorMatch] = []
    for fn in list(_indicator_matchers):
        try:
            found = fn(ctx, rows) or []
        except Exception:  # noqa: BLE001
            _failed(fn)
            continue
        for m in found:
            if not isinstance(m, IndicatorMatch) or not 0 <= m.row_index < len(rows):
                continue
            matches.append(m)
            doc = rows[m.row_index]["doc"]
            threat = doc.setdefault("threat", {})
            indicator = threat.setdefault("indicator", {})
            matched = indicator.setdefault("matched", [])
            if isinstance(matched, list) and len(matched) < 50:
                matched.append({"field": m.field, "value": m.value, "id": m.indicator_id,
                                "type": m.indicator_type, "confidence": m.confidence,
                                "source": m.source})
    return matches


def run_post_store(batch: StoredBatch) -> None:
    for fn in list(_post_store):
        try:
            fn(batch)
        except Exception:  # noqa: BLE001
            _failed(fn)
