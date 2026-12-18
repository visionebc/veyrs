"""`python -m veyrs ingest-syslog`: the syslog receiver (UDP + TCP, asyncio).

* Listens on ``VEYRS_SYSLOG_BIND``:``VEYRS_SYSLOG_PORT`` (default 0.0.0.0:5514),
  UDP and TCP. TCP framing per RFC 6587: octet counting (``<len> <msg>``) when
  a frame starts with a digit, otherwise non-transparent framing (newline, or
  NUL). UDP: one message per datagram (RFC 5426); a datagram carrying several
  newline-separated lines is split.
* **Tenant mapping.** The sender's address is looked up in the enabled event
  sources' ``sender_ips`` (all tenants; reloaded every
  ``VEYRS_SYSLOG_REFRESH_SECONDS``). The longest matching prefix within one
  tenant wins. A sender no source claims - or one claimed by sources of two
  different tenants - is DROPPED and counted (``veyrs:ev:unknown``): an event
  is never assigned to a tenant by guess. The API refuses overlapping claims
  across tenants in the first place.
* Lines are batched per source (up to ``VEYRS_EVENTS_ENTRY_RECORDS`` or 200 ms)
  into the tenant's Redis stream. When the stream is full the batch is
  dropped and counted for the source (``veyrs:ev:cnt:<source>`` ``dropped``).
* Exits when the module is switched off.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import signal
import time
import uuid
from typing import Optional

from ... import modules
from ...db import SessionLocal
from . import buffer
from .config import events_settings
from .service import sender_claims

log = logging.getLogger("veyrs.events.syslog")
FLUSH_SECONDS = 0.2


class SenderMap:
    """sender address -> (organization, source), or None (unknown / ambiguous)."""

    def __init__(self, claims=None) -> None:  # noqa: ANN001
        self._claims: list[tuple[ipaddress._BaseNetwork, uuid.UUID, uuid.UUID]] = list(claims or [])
        self._cache: dict[str, Optional[tuple[uuid.UUID, uuid.UUID]]] = {}

    def load(self, claims) -> None:  # noqa: ANN001
        self._claims = sorted(claims, key=lambda c: -c[0].prefixlen)
        self._cache = {}

    def lookup(self, ip: str) -> Optional[tuple[uuid.UUID, uuid.UUID]]:
        if ip in self._cache:
            return self._cache[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        hits = [c for c in self._claims if c[0].version == addr.version and addr in c[0]]
        orgs = {c[1] for c in hits}
        answer = None
        if len(orgs) == 1:
            best = max(hits, key=lambda c: c[0].prefixlen)
            answer = (best[1], best[2])
        if len(self._cache) > 10000:
            self._cache.clear()
        self._cache[ip] = answer
        return answer


class Receiver:
    def __init__(self, sender_map: SenderMap | None = None, client=None) -> None:  # noqa: ANN001
        self.cfg = events_settings()
        self.map = sender_map or SenderMap()
        self.r = client
        self._pending: dict[tuple[uuid.UUID, uuid.UUID, str], list[str]] = {}
        self.counts = {"received": 0, "unknown": 0, "dropped": 0, "queued": 0}
        self._tcp_connections = 0
        self.bound_port = 0

    # --- intake -------------------------------------------------------------
    def accept(self, sender: str, line: str) -> None:
        line = line.rstrip("\r\n\x00")
        if not line.strip():
            return
        self.counts["received"] += 1
        hit = self.map.lookup(sender)
        if hit is None:
            self.counts["unknown"] += 1
            buffer.count_unknown(sender, client=self.r)
            return
        org_id, source_id = hit
        if len(line) > self.cfg.syslog_max_message_bytes:
            line = line[: self.cfg.syslog_max_message_bytes]
        bucket = self._pending.setdefault((org_id, source_id, sender), [])
        bucket.append(line)
        if len(bucket) >= self.cfg.events_entry_records:
            self.flush_key((org_id, source_id, sender))

    def flush_key(self, key) -> None:  # noqa: ANN001
        lines = self._pending.pop(key, None)
        if not lines:
            return
        org_id, source_id, sender = key
        try:
            buffer.enqueue(org_id, lines, source_id=source_id, kind="auto", encoding="lines",
                           sender=sender, client=self.r)
            self.counts["queued"] += len(lines)
        except buffer.StreamFull:
            self.counts["dropped"] += len(lines)
            buffer.count_drop(source_id, len(lines), client=self.r)
        except buffer.BufferUnavailable:
            self.counts["dropped"] += len(lines)
            log.warning("redis unavailable; dropped %d lines from %s", len(lines), sender)

    def flush_all(self) -> None:
        for key in list(self._pending):
            self.flush_key(key)

    def refresh(self) -> None:
        with SessionLocal() as session:
            self.map.load(sender_claims(session))

    # --- framing --------------------------------------------------------------
    @staticmethod
    def split_datagram(data: bytes) -> list[str]:
        text = data.decode("utf-8", "replace")
        return [p for p in text.replace("\r\n", "\n").split("\n") if p.strip()]

    async def handle_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("", 0)
        sender = str(peer[0])
        if self._tcp_connections >= self.cfg.syslog_tcp_max_connections:
            writer.close()
            return
        self._tcp_connections += 1
        limit = self.cfg.syslog_max_message_bytes
        try:
            while True:
                first = await reader.read(1)
                if not first:
                    break
                if first.isdigit():
                    digits = first
                    while len(digits) < 8:
                        ch = await reader.read(1)
                        if not ch:
                            return
                        if ch == b" ":
                            break
                        if not ch.isdigit():
                            # Not octet counting after all: treat as a line.
                            rest = await reader.readuntil(b"\n") if ch != b"\n" else b""
                            self.accept(sender, (digits + ch + rest).decode("utf-8", "replace"))
                            digits = b""
                            break
                        digits += ch
                    if not digits:
                        continue
                    size = int(digits)
                    if size <= 0 or size > limit * 4:
                        break  # garbage framing: drop the connection
                    payload = await reader.readexactly(size)
                    self.accept(sender, payload.decode("utf-8", "replace"))
                else:
                    try:
                        rest = await reader.readuntil(b"\n") if first not in (b"\n", b"\x00") else b""
                    except asyncio.LimitOverrunError:
                        rest = await reader.read(limit)
                    except asyncio.IncompleteReadError as exc:
                        rest = exc.partial
                    for part in (first + rest).split(b"\x00"):
                        if part.strip():
                            self.accept(sender, part.decode("utf-8", "replace"))
        except (asyncio.IncompleteReadError, ConnectionError, ValueError):
            pass
        finally:
            self._tcp_connections -= 1
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    # --- main ------------------------------------------------------------------
    async def run(self, *, port: int | None = None, bind: str | None = None,
                  ready: Optional[asyncio.Event] = None, stop: Optional[asyncio.Event] = None) -> int:
        cfg = self.cfg
        port = port if port is not None else cfg.syslog_port
        bind = bind or cfg.syslog_bind
        loop = asyncio.get_running_loop()
        stop = stop or asyncio.Event()
        receiver = self

        class _Udp(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr) -> None:  # noqa: ANN001
                for line in receiver.split_datagram(data):
                    receiver.accept(str(addr[0]), line)

        await loop.run_in_executor(None, self.refresh)
        transport, _ = await loop.create_datagram_endpoint(_Udp, local_addr=(bind, port))
        server = await asyncio.start_server(self.handle_tcp, host=bind, port=port,
                                            limit=cfg.syslog_max_message_bytes)
        self.bound_port = server.sockets[0].getsockname()[1] if port == 0 else port
        log.info("syslog receiver listening on %s:%s (udp+tcp)", bind, self.bound_port)
        if ready is not None:
            ready.set()
        last_refresh = time.monotonic()
        try:
            while not stop.is_set():
                try:
                    await asyncio.wait_for(stop.wait(), timeout=FLUSH_SECONDS)
                except asyncio.TimeoutError:
                    pass
                await loop.run_in_executor(None, self.flush_all)
                if time.monotonic() - last_refresh > cfg.syslog_refresh_seconds:
                    last_refresh = time.monotonic()
                    try:
                        await loop.run_in_executor(None, self.refresh)
                        modules.invalidate()
                        if not modules.is_enabled("events"):
                            log.info("events module is off; receiver exiting")
                            break
                    except Exception:  # noqa: BLE001 - keep the previous map
                        log.exception("sender map refresh failed")
        finally:
            self.flush_all()
            transport.close()
            server.close()
            await server.wait_closed()
        return 0


def run_cli(_args=None) -> int:  # noqa: ANN001
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if not modules.is_enabled("events"):
        log.info("events module is off; nothing to do")
        return 0
    receiver = Receiver()

    async def main() -> int:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        return await receiver.run(stop=stop)

    return asyncio.run(main())
