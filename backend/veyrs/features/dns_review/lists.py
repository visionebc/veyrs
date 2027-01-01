"""Public address lists: which country an address is registered in, and Tor, VPN and hosting ranges.

Plain files somebody publishes, loaded into ``ip_ranges``. A download that
fails, or a file without one usable line, changes nothing: the last copy stays
in use. An installation without Internet uploads the same files.

* country -- the statistics the five regional registries publish together (NRO).
  It is where the address is REGISTERED, not where the machine is.
* tor -- the bulk exit list of the Tor Project.
* vpn, hosting -- X4BNet lists_vpn (MIT), IPv4 only.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import io
import ipaddress
import logging
import math
import re

from sqlalchemy import delete, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ...db import SessionLocal
from ...i18n import N_
from ..tip.http import FeedHttpError, FeedSpec, request
from .models import IpList, IpRange

log = logging.getLogger("veyrs.dns_review.lists")
UTC = dt.timezone.utc
MAX_BYTES = 120 * 1024 * 1024
RETRY = dt.timedelta(hours=6)


@dataclasses.dataclass(frozen=True)
class ListSpec:
    name: str
    url: str
    licence: str
    days: int        # download again after


LISTS: dict[str, ListSpec] = {
    "country": ListSpec(N_("Country of registration"),
                        "https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats",
                        N_("Published by the five regional Internet registries (NRO) for anybody to use"), 7),
    "tor": ListSpec(N_("Tor exits"), "https://check.torproject.org/torbulkexitlist",
                    N_("Published by the Tor Project for this use"), 1),
    "vpn": ListSpec(N_("VPN providers"),
                    "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
                    N_("X4BNet lists_vpn, MIT licence"), 2),
    "hosting": ListSpec(N_("Hosting providers"),
                        "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
                        N_("X4BNet lists_vpn, MIT licence"), 7),
}
_CC = re.compile(r"^[A-Z]{2}$")


class ListError(ValueError):
    """A file or an answer that is not the list it should be."""


# --------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------
def _line(key: str, line: str) -> tuple[int, int, int, str] | None:
    """(IP version, first, last, label) or None for a line that says nothing."""
    line = line.split("#")[0].strip()
    if not line:
        return None
    if key != "country":
        net = ipaddress.ip_network(re.split(r"[\s,;]", line)[0], strict=False)
        return net.version, int(net.network_address), int(net.broadcast_address), ""
    if "|" in line:          # registry|cc|type|start|value|date|status
        f = line.split("|")
        if len(f) < 7 or f[2] not in ("ipv4", "ipv6") or not _CC.match(f[1]) or f[1] == "ZZ":
            return None
        start = int(ipaddress.ip_address(f[3]))
        size = int(f[4]) if f[2] == "ipv4" else 1 << (128 - int(f[4]))
        return (4 if f[2] == "ipv4" else 6), start, start + size - 1, f[1]
    f = [x.strip().strip('"') for x in line.split(",")]       # network,CC or first,last,CC
    cc = f[-1].upper()
    if not _CC.match(cc) or len(f) not in (2, 3):
        return None
    if len(f) == 2:
        net = ipaddress.ip_network(f[0], strict=False)
        return net.version, int(net.network_address), int(net.broadcast_address), cc
    a, b = ipaddress.ip_address(f[0]), ipaddress.ip_address(f[1])
    return a.version, int(a), int(b), cc


def parse(key: str, body: bytes) -> list[tuple[str, str, str]]:
    """[(first, last, label)], sorted, without overlaps. ListError without one usable line."""
    rows: list[tuple[int, int, int, str]] = []
    for raw in io.BytesIO(body):
        try:
            row = _line(key, raw.decode("ascii", "replace"))
        except ValueError:
            continue
        if row and row[1] <= row[2]:
            rows.append(row)
    if not rows:
        raise ListError(f"no address range found in it: is this the {key} list?")
    rows.sort()
    merged: list[list] = []
    for version, first, last, label in rows:
        top = merged[-1] if merged else None
        if top and top[0] == version and first <= top[2] + 1:
            if label == top[3]:
                top[2] = max(top[2], last)
                continue
            first = max(first, top[2] + 1)       # overlap with another label: the earlier line keeps it
            if first > last:
                continue
        merged.append([version, first, last, label])
    make = {4: ipaddress.IPv4Address, 6: ipaddress.IPv6Address}
    return [(str(make[v](a)), str(make[v](b)), label) for v, a, b, label in merged]


# --------------------------------------------------------------------------
# storing and downloading
# --------------------------------------------------------------------------
def rows(session: Session) -> dict[str, IpList]:
    """Every list, also the ones never loaded (those are not stored yet)."""
    have = {r.key: r for r in session.execute(select(IpList)).scalars()}
    return {key: have.get(key) or IpList(key=key, enabled=True, ranges=0) for key in LISTS}


def row_for(session: Session, key: str) -> IpList:
    """The stored row of one list, to change it."""
    session.execute(pg_insert(IpList).values(key=key, enabled=True, ranges=0).on_conflict_do_nothing())
    return session.execute(select(IpList).where(IpList.key == key).with_for_update()).scalar_one()


def store(session: Session, key: str, body: bytes, origin: str) -> int:
    """Replace the ranges of one list. Caller commits; until then everybody reads the old ones."""
    ranges = parse(key, body)
    row = row_for(session, key)
    session.execute(delete(IpRange).where(IpRange.list_key == key))
    raw = session.connection().connection.driver_connection
    with raw.cursor() as cur, cur.copy("COPY ip_ranges (list_key, first, last, label) FROM STDIN") as copy:
        for first, last, label in ranges:
            copy.write_row((key, first, last, label))
    row.ranges, row.loaded_at, row.origin, row.last_error = len(ranges), dt.datetime.now(UTC), origin[:300], None
    return len(ranges)


def due(row: IpList, now: dt.datetime) -> bool:
    if not row.enabled or (row.tried_at and now - row.tried_at < RETRY and row.last_error):
        return False
    return row.loaded_at is None or now - row.loaded_at >= dt.timedelta(days=LISTS[row.key].days)


def download(key: str) -> str | None:
    """Fetch one list through the guarded client of the threat feeds. Returns the error, or None."""
    spec = LISTS[key]
    error = None
    body = b""
    try:
        _, _, body = request(FeedSpec(id=None, name=key, kind="plain", url=spec.url, auth_kind="none", credentials={},
                                      verify_tls=True, options={"max_bytes": MAX_BYTES}, cursor=None,
                                      default_type="auto", timeout=60.0), "GET", spec.url)
    except FeedHttpError as exc:
        error = str(exc)
    with SessionLocal() as session:
        if error is None:
            try:
                store(session, key, body, "download")
            except ListError as exc:
                session.rollback()
                error = str(exc)
        row = row_for(session, key)
        row.tried_at, row.last_error = dt.datetime.now(UTC), error
        session.commit()
    return error


def refresh(now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(UTC)
    with SessionLocal() as session:
        keys = [k for k, r in rows(session).items() if due(r, now)]
    errors = {k: e for k in keys if (e := download(k))}
    return (f"{len(keys) - len(errors)} list(s) downloaded" + "".join(f"; {k}: {e}" for k, e in errors.items())
            if keys else "nothing due")


# --------------------------------------------------------------------------
# asking
# --------------------------------------------------------------------------
_LOOKUP = text("""
    SELECT host(a.ip) AS ip, l.key, r.label
      FROM unnest(CAST(:ips AS inet[])) AS a(ip)
     CROSS JOIN ip_lists l
     CROSS JOIN LATERAL (SELECT x.last, x.label FROM ip_ranges x
                          WHERE x.list_key = l.key AND x.first <= a.ip
                          ORDER BY x.first DESC LIMIT 1) r
     WHERE l.enabled AND r.last >= a.ip""")


def lookup(session: Session, ips: list[str]) -> dict[str, dict]:
    """{address: {"country": "CH", "tor": True, ...}} for the addresses some list knows."""
    out: dict[str, dict] = {}
    for i in range(0, math.ceil(len(ips) / 5000)):
        for ip, key, label in session.execute(_LOOKUP, {"ips": ips[i * 5000:(i + 1) * 5000]}):
            out.setdefault(ip, {})[key] = label or True
    return out


def as_dict(row: IpList, now: dt.datetime | None = None) -> dict:
    spec = LISTS[row.key]
    now = now or dt.datetime.now(UTC)
    return {"key": row.key, "name": spec.name, "url": spec.url, "licence": spec.licence, "enabled": row.enabled,
            "ranges": row.ranges, "origin": row.origin, "last_error": row.last_error,
            "loaded_at": row.loaded_at.isoformat() if row.loaded_at else None,
            "tried_at": row.tried_at.isoformat() if row.tried_at else None,
            "old": bool(row.loaded_at and now - row.loaded_at > dt.timedelta(days=30))}
