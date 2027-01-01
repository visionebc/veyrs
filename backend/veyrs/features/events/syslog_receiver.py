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
  across tenants in the first place. The sender is looked up BEFORE its data is
  read: one lookup per datagram, and an unknown TCP peer is closed at accept.
  Unknown senders are counted in memory and written with the next flush, so
  they cost no Redis call on the event loop.
* TCP: one address may hold a quarter of ``VEYRS_SYSLOG_TCP_MAX_CONNECTIONS``,
  and a connection that completes no message for ``TCP_IDLE_SECONDS`` is closed.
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
from collections import Counter
from typing import Optional

from ... import modules
from ...db import SessionLocal
from . import buffer
from .config import events_settings
from .service import sender_claims

log = logging.getLogger("veyrs.events.syslog")
FLUSH_SECONDS = 0.2
#: Long on purpose: a quiet firewall keeps its connection open between events.
TCP_IDLE_SECONDS = 3600.0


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
        self._unknown: dict[str, int] = {}
        self._tcp_connections: Counter[str] = Counter()
        self.bound_port = 0

    # --- intake -------------------------------------------------------------
    def known(self, sender: str) -> bool:
        """False (and counted, in memory) for a sender no source claims."""
        if self.map.lookup(sender) is not None:
            return True
        self.counts["unknown"] += 1
        # Senders can be forged: beyond the bound they only add to the total ("").
        key = sender if sender in self._unknown or len(self._unknown) < buffer.UNKNOWN_MAX_SENDERS else ""
        self._unknown[key] = self._unknown.get(key, 0) + 1
        return False

    def datagram(self, sender: str, data: bytes) -> None:
        if self.known(sender):
            for line in self.split_datagram(data):
                self.accept(sender, line)

    def accept(self, sender: str, line: str) -> None:
        line = line.rstrip("\r\n\x00")
        if not line.strip():
            return
        self.counts["received"] += 1
        hit = self.map.lookup(sender)
        if hit is None:  # the source was removed while its connection stayed open
            self.known(sender)
            return
        org_id, source_id = hit
        if len(line) > self.cfg.syslog_max_message_bytes:
            line = line[: self.cfg.syslog_max_message_bytes]
        bucket = self._pending.setdefault((org_id, source_id, sender), [])
        bucket.append(line)
        if len(bucket) >= self.cfg.events_entry_records:
            self.flush_key((org_id, source_id, sender))

    def flush_key(self, key) -> None:  # noqa: ANN001
        self._enqueue(key, self._pending.pop(key, None))

    def _enqueue(self, key, lines: list[str] | None) -> None:  # noqa: ANN001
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

    def _take(self) -> tuple[dict, dict]:
        """Detach what is buffered. Runs on the event loop, so no line can be
        appended to a batch that a writer thread is already sending."""
        taken = self._pending, self._unknown
        self._pending, self._unknown = {}, {}
        return taken

    def _write(self, pending: dict, unknown: dict[str, int]) -> None:
        for key, lines in pending.items():
            self._enqueue(key, lines)
        if unknown:
            buffer.count_unknown(unknown, client=self.r)

    def flush_all(self) -> None:
        self._write(*self._take())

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
        most = self.cfg.syslog_tcp_max_connections
        if (not self.known(sender) or self._tcp_connections.total() >= most
                or self._tcp_connections[sender] >= max(1, most // 4)):
            writer.close()
            return
        self._tcp_connections[sender] += 1
        try:
            while True:
                async with asyncio.timeout(TCP_IDLE_SECONDS):
                    if not await self._read_message(reader, sender):
                        break
        except (asyncio.IncompleteReadError, ConnectionError, ValueError, TimeoutError):
            pass
        finally:
            self._tcp_connections[sender] -= 1
            if not self._tcp_connections[sender]:
                del self._tcp_connections[sender]
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    async def _read_message(self, reader: asyncio.StreamReader, sender: str) -> bool:
        """Read one framed message; False ends the connection."""
        limit = self.cfg.syslog_max_message_bytes
        first = await reader.read(1)
        if not first:
            return False
        if first.isdigit():
            digits = first
            while len(digits) < 8:
                ch = await reader.read(1)
                if not ch:
                    return False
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
                return True
            size = int(digits)
            if size <= 0 or size > limit * 4:
                return False  # garbage framing: drop the connection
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
        return True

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
                receiver.datagram(str(addr[0]), data)

        await loop.run_in_executor(None, self.refresh)
        # TCP first: with port 0 the system picks a free port, and UDP takes the same one.
        server = await asyncio.start_server(self.handle_tcp, host=bind, port=port,
                                            limit=cfg.syslog_max_message_bytes)
        self.bound_port = server.sockets[0].getsockname()[1]
        transport, _ = await loop.create_datagram_endpoint(_Udp, local_addr=(bind, self.bound_port))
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
                await loop.run_in_executor(None, self._write, *self._take())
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
    from ...observability import setup_cli_logging

    setup_cli_logging()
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
