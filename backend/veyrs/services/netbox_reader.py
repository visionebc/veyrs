"""Reading NetBox the way the standalone explorer does (0.67.0).

`tools/netbox_explorer.py` is what the operator uses to look at their NetBox,
and it reads every record of a 22,746-device NetBox correctly. The sync it
replaces did not: it built its own `offset` pages, narrowed them with
`fields=` / `exclude=`, shrank pages on 504 -- and on one estate received the
same ~200 devices on every page (22,545 of 22,746 rows rejected as duplicate
keys). This module is the explorer's `Client.every_row`, on VEYRS's httpx
client (outbound proxy, trust store, net guard):

* the first page is `<list>?<template filter>&limit=100`;
* every later page is the `next` link NetBox itself wrote, unchanged except
  that its scheme and host are put back to the base URL the operator typed
  (behind a proxy NetBox writes its internal name or `http://`);
* nothing else is added: no `fields`, no `exclude`, no `offset` of our own.

Two things the explorer does not need and a sync does: a page that NetBox (or
something between) answers 429/502/503/504 is asked again, same URL, after
2, 5 and 15 s; and a page that brings no record not already read stops the
run with an error instead of piling up duplicates. Nothing is marked absent
after a failed read.
"""
from __future__ import annotations

import time
from typing import Any, Iterator
from urllib.parse import urlsplit, urlunsplit

PAGE = 100
RETRY_STATUS = frozenset({429, 502, 503, 504})
RETRY_WAITS: tuple[int, ...] = (2, 5, 15)
_sleep = time.sleep   # tests replace it


def auth_header(token: str) -> str:
    """The explorer's rule: v2 tokens (`nbt_...`) go as Bearer, v1 as Token,
    and a value already starting with `Token ` / `Bearer ` is sent as typed."""
    t = (token or "").strip()
    if t.lower().startswith(("token ", "bearer ")):
        return t
    return ("Bearer " if t.startswith("nbt_") else "Token ") + t


def same_host(base_url: str, link: str) -> str:
    """NetBox's absolute `next` link, pointed back at the address VEYRS was given."""
    mine, theirs = urlsplit(base_url), urlsplit(link)
    if not theirs.scheme:
        return link
    return urlunsplit((mine.scheme, mine.netloc, theirs.path, theirs.query, ""))


def get_json(client, url: str, headers: dict[str, str], what: str,
             params: list[tuple[str, Any]] | None = None) -> Any:
    """One GET, waited out on 429/502/503/504 (Retry-After when NetBox sends it)."""
    from .cmdb import CmdbError, _json_body

    for attempt in range(len(RETRY_WAITS) + 1):
        response = client.get(url, params=params, headers=headers)
        if response.status_code not in RETRY_STATUS:
            return _json_body(response, what)
        if attempt == len(RETRY_WAITS):
            break
        try:
            wait = min(float(response.headers.get("Retry-After", "")), 60.0)
        except ValueError:
            wait = float(RETRY_WAITS[attempt])
        _sleep(wait)
    raise CmdbError(
        f"{what}: NetBox answered HTTP {response.status_code} {len(RETRY_WAITS) + 1} times "
        f"over {sum(RETRY_WAITS)} s. NetBox, or the proxy in front of it, is overloaded "
        f"or limits requests")


def every_row(client, headers: dict[str, str], base_url: str, path: str,
              filter_params: list[tuple[str, str]] | None = None, *, page: int = PAGE,
              extra: list[tuple[str, str]] | None = None, what: str = "") -> Iterator[dict]:
    """Every row of one NetBox list, following `next` until NetBox says it is done."""
    from .cmdb import CmdbError

    what = what or f"reading NetBox {path}"
    params = [*(filter_params or []), *(extra or []), ("limit", page)]
    from .background_jobs import checkpoint

    body = get_json(client, path, headers, what, params)
    total = body.get("count") if isinstance(body, dict) else None
    seen: set[Any] = set()
    while True:
        # 0.68.0: a stopped background job stops here, once per page.
        checkpoint(f"{what}: {len(seen):,} of {total:,} read" if isinstance(total, int)
                   else f"{what}: {len(seen):,} read")
        rows = [r for r in ((body.get("results") if isinstance(body, dict) else None) or [])
                if isinstance(r, dict)]
        fresh = [r for r in rows if r.get("id") not in seen]
        if rows and not fresh:
            raise CmdbError(
                f"{what}: NetBox sent a page holding only records already read "
                f"({len(seen)} distinct so far). NetBox, or a proxy between it and "
                "VEYRS, is answering the same page again; nothing was marked absent")
        seen.update(r.get("id") for r in rows)
        yield from rows
        following = body.get("next") if isinstance(body, dict) else None
        if not following or not rows:
            return
        body = get_json(client, same_host(base_url, following), headers, what)
