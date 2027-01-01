"""Bounded body reading shared by the routes that accept files or raw bodies."""
from __future__ import annotations

from fastapi import HTTPException, Request, UploadFile, status

_CHUNK = 64 * 1024


async def read_capped(file: UploadFile, max_bytes: int, *, detail: str = "file too large") -> bytes:
    """Read an upload without ever holding more than ``max_bytes`` + one chunk.

    ``await file.read()`` materialises the whole body before the size test, so
    the cap protected nothing but the database. This stops at the first chunk
    that crosses the limit and answers 413.
    """
    buf = bytearray()
    while True:
        chunk = await file.read(_CHUNK)
        if not chunk:
            break
        buf += chunk
        if len(buf) > max_bytes:
            raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail)
    return bytes(buf)


async def read_body_capped(request: Request, max_bytes: int, *,
                           detail: str = "request body too large") -> bytes:
    """`await request.body()` with a limit: 413 from Content-Length alone when
    the sender declares too much, else at the first chunk that crosses it."""
    too_large = HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail)
    declared = request.headers.get("content-length") or ""
    if declared.isdecimal() and int(declared) > max_bytes:
        raise too_large
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > max_bytes:
            raise too_large
    return bytes(buf)
