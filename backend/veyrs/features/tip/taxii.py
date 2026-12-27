"""TAXII 2.1 client (OASIS TAXII 2.1, sections 4 and 5), written from the specification.

Endpoints used:

* discovery ``GET <discovery URL>`` -> ``{"title", "default", "api_roots": [...]}``
* API root ``GET <api root>/`` -> ``{"title", "versions", "max_content_length"}``
* collections ``GET <api root>/collections/`` -> ``{"collections": [{id, title, can_read}]}``
* objects ``GET <api root>/collections/<id>/objects/?added_after=&limit=&next=``
  -> envelope ``{"more", "next", "objects"}``; the ``X-TAXII-Date-Added-Last``
  header is kept as the cursor for the next run (``added_after``).

Media type ``application/taxii+json;version=2.1``. Basic or bearer
authentication from the feed's encrypted credentials.

Feed options: ``api_root`` (URL, else the discovery default / first root),
``collection_id`` (required to sync), ``page_size`` (default 500),
``max_pages`` (default 50 per run; the cursor resumes the rest next run).
"""
from __future__ import annotations

from typing import Any, Iterator
from urllib.parse import urljoin

from .http import FeedHttpError, FeedSpec, get_json

MEDIA = "application/taxii+json;version=2.1"
_ACCEPT = {"Accept": f"{MEDIA}, application/json;q=0.5"}


def _dir(url: str) -> str:
    return url if url.endswith("/") else url + "/"


def discover(spec: FeedSpec) -> dict:
    doc, _ = get_json(spec, "GET", spec.url, headers=_ACCEPT)
    if not isinstance(doc, dict) or not isinstance(doc.get("api_roots", []), list):
        raise FeedHttpError("not a TAXII 2.1 discovery document", retryable=False)
    roots = [urljoin(_dir(spec.url), r) for r in doc.get("api_roots") or [] if isinstance(r, str)]
    default = urljoin(_dir(spec.url), doc["default"]) if isinstance(doc.get("default"), str) else None
    return {"title": doc.get("title"), "description": doc.get("description"),
            "default": default, "api_roots": roots}


def api_root(spec: FeedSpec) -> str:
    root = spec.options.get("api_root")
    if root:
        return _dir(urljoin(_dir(spec.url), str(root)))
    d = discover(spec)
    chosen = d["default"] or (d["api_roots"][0] if d["api_roots"] else None)
    if not chosen:
        raise FeedHttpError("the discovery document lists no API root", retryable=False)
    return _dir(chosen)


def root_info(spec: FeedSpec, root: str) -> dict:
    doc, _ = get_json(spec, "GET", _dir(root), headers=_ACCEPT)
    if not isinstance(doc, dict):
        raise FeedHttpError("not a TAXII API root", retryable=False)
    return {"title": doc.get("title"), "versions": doc.get("versions") or [],
            "max_content_length": doc.get("max_content_length")}


def collections(spec: FeedSpec, root: str) -> list[dict]:
    doc, _ = get_json(spec, "GET", _dir(root) + "collections/", headers=_ACCEPT)
    items = (doc or {}).get("collections") or [] if isinstance(doc, dict) else []
    return [{"id": c.get("id"), "title": c.get("title"), "description": c.get("description"),
             "can_read": bool(c.get("can_read")), "can_write": bool(c.get("can_write")),
             "media_types": c.get("media_types") or []}
            for c in items if isinstance(c, dict) and c.get("id")]


def pages(spec: FeedSpec, root: str, collection_id: str, added_after: str | None) -> Iterator[dict]:
    """Pages ``{"objects": [...], "date_added_last": str|None}`` until ``more`` is false."""
    size = max(1, min(int(spec.options.get("page_size") or 500), 10000))
    max_pages = max(1, min(int(spec.options.get("max_pages") or 50), 1000))
    url = f"{_dir(root)}collections/{collection_id}/objects/"
    next_token: str | None = None
    for _ in range(max_pages):
        params: dict[str, Any] = {"limit": size}
        if added_after:
            params["added_after"] = added_after
        if next_token:
            params["next"] = next_token
        doc, headers = get_json(spec, "GET", url, headers=_ACCEPT, params=params)
        if not isinstance(doc, dict):
            raise FeedHttpError("not a TAXII envelope", retryable=False)
        objects = doc.get("objects") or []
        if not isinstance(objects, list):
            raise FeedHttpError("envelope.objects is not a list", retryable=False)
        last = headers.get("x-taxii-date-added-last")
        yield {"objects": [o for o in objects if isinstance(o, dict)], "date_added_last": last}
        if not doc.get("more"):
            return
        next_token = doc.get("next")
        if not next_token:
            # `more` without `next`: page by the date of the last object instead.
            if not last:
                return
            added_after = last


def fetch(spec: FeedSpec) -> dict:
    """Everything new since the cursor, as one synthetic bundle + the new cursor."""
    collection_id = spec.options.get("collection_id")
    if not collection_id:
        raise FeedHttpError("collection_id is not configured (discover the collections first)",
                            retryable=False)
    root = api_root(spec)
    objects: list[dict] = []
    cursor = spec.cursor
    for page in pages(spec, root, str(collection_id), spec.cursor):
        objects.extend(page["objects"])
        if page["date_added_last"]:
            cursor = page["date_added_last"]
    return {"objects": objects, "cursor": cursor, "received": len(objects)}
