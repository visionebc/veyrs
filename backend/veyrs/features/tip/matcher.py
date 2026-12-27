"""The events indicator matcher: an in-memory index per tenant, kept by deltas.

Registered with ``events.hooks.register_indicator_matcher``; runs in the
ingest worker for every batch, so it must be fast and must not query the
database per event.

Index per tenant (process-local):

* ``exact[type][value_norm] -> Entry`` for every non-network type;
* ``nets[version][prefixlen][network_int] -> [Entry]`` for ip and cidr
  indicators (an address is a /32 or /128). An address is matched by masking
  it once per prefix length PRESENT in the index (at most 33 / 129 dict
  lookups, typically a handful), so 100 000 CIDRs cost the same per event as
  ten.

Freshness: at most every ``CHECK_SECONDS`` per tenant the matcher reads the
tenant's index generation and ``max(updated_at)``. A changed generation (an
indicator was deleted) rebuilds the index; otherwise rows updated since the
watermark (minus an overlap window, so a transaction that committed late is
not missed) are applied as a delta. Expiry needs no refresh: every entry
carries ``valid_until`` and the confidence, and the active predicate
(not revoked, inside validity, confidence >= the tenant minimum) is evaluated
at match time.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import threading
import time
import uuid
from typing import Any

from sqlalchemy import func, select

from ...db import set_tenant
from . import normalize as nz
from .models import TipIndicator
from .settings import generation, get_settings

UTC = dt.timezone.utc
CHECK_SECONDS = 5.0
OVERLAP = dt.timedelta(minutes=5)

#: (normalized field, row column or None for a document path, indicator kind)
FIELDS: tuple[tuple[str, str | None, str], ...] = (
    ("source.ip", "src_ip", "ip"), ("destination.ip", "dst_ip", "ip"), ("host.ip", "host_ip", "ip"),
    ("url.domain", "url_domain", "domain"), ("dns.question.name", None, "domain"),
    ("tls.server.name", None, "domain"), ("destination.domain", None, "domain"),
    ("source.domain", None, "domain"), ("url.full", "url_full", "url"),
    ("file.hash.sha256", "file_sha256", "sha256"), ("file.hash.md5", None, "md5"),
    ("file.hash.sha1", None, "sha1"), ("file.hash.sha512", None, "sha512"),
    ("file.name", None, "filename"), ("tls.client.ja3", None, "ja3"),
    ("user_agent.original", "user_agent", "user-agent"), ("user.name", "user_name", "email"),
)


class Entry:
    __slots__ = ("id", "type", "value", "confidence", "valid_from", "valid_until", "revoked", "source")

    def __init__(self, r: Any) -> None:
        self.id = str(r.id)
        self.type = r.type
        self.value = r.value_norm
        self.confidence = int(r.confidence)
        self.valid_from = r.valid_from.timestamp()
        self.valid_until = r.valid_until.timestamp() if r.valid_until is not None else None
        self.revoked = bool(r.revoked)
        self.source = r.source or ""

    def active(self, now: float, min_conf: int) -> bool:
        return (not self.revoked and self.valid_from <= now
                and (self.valid_until is None or self.valid_until > now)
                and self.confidence >= min_conf)


class TenantIndex:
    def __init__(self) -> None:
        self.generation = -1
        self.watermark: dt.datetime | None = None
        self.exact: dict[str, dict[str, Entry]] = {}
        self.nets: dict[int, dict[int, dict[int, list[Entry]]]] = {4: {}, 6: {}}
        self.by_id: dict[str, Entry] = {}
        self.checked = 0.0
        self.lock = threading.Lock()

    @property
    def size(self) -> int:
        return len(self.by_id)

    def _remove(self, e: Entry) -> None:
        self.by_id.pop(e.id, None)
        if e.type in ("ip", "cidr"):
            net = ipaddress.ip_network(e.value, strict=False)
            bucket = self.nets[net.version].get(net.prefixlen, {})
            lst = bucket.get(int(net.network_address))
            if lst:
                lst[:] = [x for x in lst if x.id != e.id]
                if not lst:
                    bucket.pop(int(net.network_address), None)
                if not bucket:
                    self.nets[net.version].pop(net.prefixlen, None)
        else:
            d = self.exact.get(e.type)
            if d and d.get(e.value) is e:
                d.pop(e.value, None)

    def put(self, r: Any) -> None:
        old = self.by_id.get(str(r.id))
        if old is not None:
            self._remove(old)
        if r.revoked:
            return
        e = Entry(r)
        self.by_id[e.id] = e
        if e.type in ("ip", "cidr"):
            net = ipaddress.ip_network(e.value, strict=False)
            self.nets[net.version].setdefault(net.prefixlen, {}).setdefault(
                int(net.network_address), []).append(e)
        else:
            self.exact.setdefault(e.type, {})[e.value] = e

    def ip_hits(self, value: Any) -> list[Entry]:
        try:
            addr = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) \
                else ipaddress.ip_address(str(value).split("/")[0])
        except ValueError:
            return []
        n = int(addr)
        bits = addr.max_prefixlen
        out: list[Entry] = []
        for plen, bucket in self.nets[addr.version].items():
            lst = bucket.get((n >> (bits - plen)) << (bits - plen) if plen else 0)
            if lst:
                out.extend(lst)
        return out


_indexes: dict[uuid.UUID, TenantIndex] = {}
_lock = threading.Lock()

_COLS = (TipIndicator.id, TipIndicator.type, TipIndicator.value_norm, TipIndicator.confidence,
         TipIndicator.valid_from, TipIndicator.valid_until, TipIndicator.revoked, TipIndicator.source,
         TipIndicator.updated_at)


def reset() -> None:
    with _lock:
        _indexes.clear()


def index_for(session: Any, org_id: uuid.UUID, *, force: bool = False) -> TenantIndex:
    with _lock:
        idx = _indexes.setdefault(org_id, TenantIndex())
    mono = time.monotonic()
    if not force and idx.generation >= 0 and mono - idx.checked < CHECK_SECONDS:
        return idx
    with idx.lock:
        if not force and idx.generation >= 0 and time.monotonic() - idx.checked < CHECK_SECONDS:
            return idx
        set_tenant(session, org_id)
        gen = generation(session, org_id)
        top = session.execute(select(func.max(TipIndicator.updated_at)).where(
            TipIndicator.organization_id == org_id)).scalar()
        now = dt.datetime.now(UTC)
        if gen != idx.generation:
            fresh = TenantIndex()
            for r in session.execute(select(*_COLS).where(
                    TipIndicator.organization_id == org_id, TipIndicator.revoked.is_(False),
                    (TipIndicator.valid_until.is_(None)) | (TipIndicator.valid_until > now))):
                fresh.put(r)
            idx.exact, idx.nets, idx.by_id = fresh.exact, fresh.nets, fresh.by_id
            idx.generation = gen
            idx.watermark = top
        elif top is not None and (idx.watermark is None or top > idx.watermark - OVERLAP):
            since = (idx.watermark - OVERLAP) if idx.watermark else None
            stmt = select(*_COLS).where(TipIndicator.organization_id == org_id)
            if since is not None:
                stmt = stmt.where(TipIndicator.updated_at >= since)
            for r in session.execute(stmt):
                idx.put(r)
            idx.watermark = max(top, idx.watermark) if idx.watermark else top
        idx.checked = time.monotonic()
    return idx


def _doc_get(doc: dict, path: str) -> Any:
    cur: Any = doc
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def match(idx: TenantIndex, rows: list[dict], *, min_conf: int, parent_domains: bool,
          now: float | None = None) -> list[tuple[int, str, str, Entry]]:
    """[(row index, field, value, entry)] -- pure (no database)."""
    now = time.time() if now is None else now
    out: list[tuple[int, str, str, Entry]] = []
    has_nets = bool(idx.nets[4] or idx.nets[6])
    exact = idx.exact
    for i, row in enumerate(rows):
        doc = row.get("doc") or {}
        seen: set[str] = set()
        for field, col, kind in FIELDS:
            value = row.get(col) if col else _doc_get(doc, field)
            if value in (None, "") or isinstance(value, (dict, list)):
                continue
            hits: list[Entry]
            if kind == "ip":
                if not has_nets:
                    continue
                hits = idx.ip_hits(value)
                shown = str(value)
            else:
                d = exact.get(kind)
                if not d and not (kind == "md5" and exact.get("ja3")):
                    continue
                s = str(value).strip()
                if kind == "domain":
                    s = s.lower().rstrip(".")
                    keys = nz.parent_domains(s) if parent_domains else [s]
                    hits = [d[k] for k in keys if k in d] if d else []
                elif kind == "url":
                    try:
                        s = nz.normalize("url", s)[0]
                    except nz.IndicatorError:
                        continue
                    hits = [d[s]] if s in d else []
                elif kind == "email":
                    if "@" not in s:
                        continue
                    s = s.lower()
                    hits = [d[s]] if s in d else []
                elif kind == "user-agent":
                    s = " ".join(s.split()).lower()
                    hits = [d[s]] if s in d else []
                else:
                    s = s.lower()
                    hits = [d[s]] if d and s in d else []
                    if kind == "md5" and exact.get("ja3") and s in exact["ja3"]:
                        hits.append(exact["ja3"][s])
                shown = s
            for e in hits:
                if e.id in seen or not e.active(now, min_conf):
                    continue
                seen.add(e.id)
                out.append((i, field, shown, e))
    return out


def match_rows(ctx: Any, rows: list[dict]) -> list:
    """The registered hook: ``fn(EnrichContext, rows) -> [IndicatorMatch]``."""
    from ... import modules
    from ..events.hooks import IndicatorMatch

    if not rows or not modules.is_enabled("tip"):
        return []
    idx = index_for(ctx.session, ctx.organization_id)
    if not idx.size:
        return []
    cfg = get_settings(ctx.session, ctx.organization_id)
    found = match(idx, rows, min_conf=int(cfg["min_active_confidence"]),
                  parent_domains=bool(cfg["match_parent_domains"]))
    return [IndicatorMatch(row_index=i, field=f, value=v, indicator_id=e.id, indicator_type=e.type,
                           confidence=e.confidence, source=e.source) for i, f, v, e in found]
