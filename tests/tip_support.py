"""Shared helpers for the TIP / hunting / UEBA module tests (tests/test_mod_{tip,hunting,ueba}_*.py).

`FakeServer` is a local HTTP server with canned routes (TAXII, MISP, CSV feeds):
the tests never reach the internet. It listens on 127.0.0.1, so tests that use
it allow loopback outbound connections for their duration (`allow_loopback`).
"""
from __future__ import annotations

import contextlib
import http.server
import json
import pathlib
import sys
import threading
import types
import urllib.parse
import uuid
from typing import Any, Callable

from veyrs import modules
from veyrs.db import SessionLocal

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "tip"


def fixture(name: str) -> Any:
    text = (FIXTURES / name).read_text(encoding="utf-8")
    return json.loads(text) if name.endswith(".json") else text


def enable(**state: bool) -> None:
    with SessionLocal() as session:
        modules.set_state(session, state)


def reset_tip() -> None:
    from veyrs.features.tip import hooks, matcher, settings

    matcher.reset()
    settings.invalidate()
    hooks.register()


class FakeServer:
    """routes: {(METHOD, path): handler(request_dict) -> (status, headers, body)}."""

    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], Callable[[dict], tuple[int, dict, Any]]] = {}
        self.requests: list[dict] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                parts = urllib.parse.urlsplit(self.path)
                req = {"method": self.command, "path": parts.path,
                       "query": dict(urllib.parse.parse_qsl(parts.query)),
                       "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
                outer.requests.append(req)
                fn = outer.routes.get((self.command, parts.path))
                if fn is None:
                    status, headers, payload = 404, {}, {"error": "not found"}
                else:
                    status, headers, payload = fn(req)
                data = payload if isinstance(payload, bytes) else (
                    payload.encode() if isinstance(payload, str) else json.dumps(payload).encode())
                self.send_response(status)
                for k, v in {"Content-Type": "application/json", **headers}.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = _serve  # noqa: N815
            do_POST = _serve  # noqa: N815

            def log_message(self, *args: Any) -> None:
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def route(self, method: str, path: str, fn: Callable[[dict], tuple[int, dict, Any]] | Any) -> None:
        self.routes[(method, path)] = fn if callable(fn) else (lambda _r, v=fn: (200, {}, v))

    def __enter__(self) -> "FakeServer":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


@contextlib.contextmanager
def allow_loopback(monkeypatch):  # noqa: ANN001
    from veyrs.config import settings

    monkeypatch.setattr(settings, "outbound_allow_loopback", True)
    yield


@contextlib.contextmanager
def fake_owner_module(monkeypatch, key: str, package: str, **functions: Callable):  # noqa: ANN001
    """Pretend another workstream's module exists and is on: a registry entry for
    `key`, and `veyrs.features.<package>.service` with the given functions."""
    from _module_helpers import fake_registry

    fake_registry(monkeypatch, modules.ModuleSpec(key, key.title(), "Test", "fake owner module",
                                                  default_enabled=True))
    pkg = types.ModuleType(f"veyrs.features.{package}")
    pkg.__path__ = []  # type: ignore[attr-defined]
    service = types.ModuleType(f"veyrs.features.{package}.service")
    for name, fn in functions.items():
        setattr(service, name, fn)
    pkg.service = service  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, f"veyrs.features.{package}", pkg)
    monkeypatch.setitem(sys.modules, f"veyrs.features.{package}.service", service)
    yield service


def new_id() -> str:
    return str(uuid.uuid4())
