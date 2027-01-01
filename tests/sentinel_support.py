"""Shared helpers for the Sentinel module tests (tests/test_mod_sentinel_*.py).

``MockFortiWeb`` is a real HTTP server on 127.0.0.1 speaking the FortiWeb REST
shapes Sentinel uses (cmdb ip-list / members / server-policy / web protection
profile). No test ever reaches a real device.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx

from events_support import enable_events, ingest, reset as reset_events
from veyrs import modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.sentinel import config as cfgmod
from veyrs.features.sentinel import fortiweb, metrics, peer
from veyrs.features.sentinel.models import SentinelDevice

UTC = dt.timezone.utc
API = "/api/v1/sentinel"
LIST = fortiweb.SENTINEL_LIST


def enable(on: bool = True) -> None:
    enable_events(True)
    with SessionLocal() as session:
        modules.set_state(session, {"sentinel": on})


def reset() -> None:
    reset_events()
    fortiweb.set_transport(None)
    metrics.set_transport(None)
    peer.set_transport(None)


def settings(org_id: uuid.UUID, **values) -> None:  # noqa: ANN003
    with SessionLocal() as s:
        set_tenant(s, org_id)
        cfgmod.put(s, org_id, values)
        s.commit()


def waf_line(*, src: str = "203.0.113.9", device: str = "fw-lab", policy: str = "pol-web",
             action: str = "Alert", status: int = 200, sub_type: str = "SQL Injection",
             severity: str = "High", ts: float | None = None, url: str = "/login?id=1",
             cve: str = "", dst: str = "198.51.100.20", typ: str = "attack") -> str:
    ts = int(ts if ts is not None else time.time() - 30)
    extra = f' signature_cve_id="{cve}"' if cve else ""
    return (f'eventtime={ts} devname="{device}" device_id=FV1K log_id=20000010 msg_id={uuid.uuid4().int % 10**9} '
            f'type={typ} pri=alert main_type="Signature Detection" sub_type="{sub_type}" '
            f'severity_level={severity} proto=tcp service=https action={action} policy="{policy}" '
            f'src={src} src_port=5555 dst={dst} dst_port=443 http_method=get '
            f'http_url="{url}" http_host="shop.example.com" http_retcode={status} '
            f'signature_subclass="{sub_type}" signature_id=030000001 srccountry="United States" '
            f'threat_level=Critical{extra} msg="[Signatures name: x]"')


def ingest_waf(org_id: uuid.UUID, lines: list[str]):  # noqa: ANN201
    r = ingest(org_id, lines, kind="fortiweb", received_at=dt.datetime.now(UTC))
    assert r.stored == len(lines), (r.stored, r.parse_errors, r.last_error)
    return r


def make_device(org_id: uuid.UUID, *, base_url: str | None = "https://198.51.100.5",
                policies=("pol-web",), name: str = "fw-lab", ref: str = "fw-lab",  # noqa: ANN001
                asset_id=None, capability_ok: bool | None = True) -> uuid.UUID:  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org_id)
        d = SentinelDevice(organization_id=org_id, name=name, product="fortiweb",
                           observer_name=name, base_url=base_url, credential_ref=ref,
                           policies=list(policies), asset_id=asset_id)
        if capability_ok is not None:
            d.capability = {"policies": {p: {"block_ip": {"ok": capability_ok, "reason": "test"},
                                             "raise_protection": {"ok": capability_ok,
                                                                  "reason": "test"}}
                                         for p in policies}}
            d.capability_checked_at = dt.datetime.now(UTC)
        s.add(d)
        s.commit()
        return d.id


def arm(org_id: uuid.UUID, *, level: int = 2, min_confidence: int = 0, ttl: int = 30,
        max_per_hour: int = 10, action: str = "block_ip") -> None:
    from veyrs.features.sentinel import actions

    with SessionLocal() as s:
        set_tenant(s, org_id)
        cfgmod.put(s, org_id, {"response_enabled": True})
        actions.ensure_policies(s, org_id)
        p = actions.policy(s, org_id, action)
        p.level, p.min_confidence, p.ttl_minutes, p.enabled = level, min_confidence, ttl, True
        p.max_per_hour = max_per_hour
        s.commit()


# ---------------------------------------------------------------------------
# mock FortiWeb
# ---------------------------------------------------------------------------
class MockFortiWeb:
    """State + a ThreadingHTTPServer on 127.0.0.1 (``.url``)."""

    def __init__(self) -> None:
        self.lists = {LIST: {"name": LIST, "action": "block-period", "block-period": 600}}
        self.members: dict[str, list] = {LIST: []}
        self.policies = {"pol-web": {"name": "pol-web", "web-protection-profile": "wpp-web"}}
        self.profiles = {"wpp-web": {"name": "wpp-web", "ip-list-policy": LIST},
                         "wpp-hard": {"name": "wpp-hard", "ip-list-policy": LIST}}
        self.requests: list[tuple[str, str]] = []
        self.auth_headers: list[str] = []
        self.accept_but_drop = False      # answers 200 to a POST and stores nothing
        self.fail_writes = False
        self._next = 1
        mock = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # noqa: ANN002, D401
                return

            def _send(self, code: int, body) -> None:  # noqa: ANN001
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _route(self, method: str) -> None:
                u = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                mock.requests.append((method, self.path))
                mock.auth_headers.append(self.headers.get("Authorization") or "")
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}") if n else {}
                self._send(*mock.handle(method, u.path, q, body))

            def do_GET(self):  # noqa: N802
                self._route("GET")

            def do_POST(self):  # noqa: N802
                self._route("POST")

            def do_PUT(self):  # noqa: N802
                self._route("PUT")

            def do_DELETE(self):  # noqa: N802
                self._route("DELETE")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def writes(self) -> list:
        return [r for r in self.requests if r[0] in ("POST", "PUT", "DELETE")]

    def expire_now(self) -> None:
        """What the appliance's block-period does by itself."""
        for k in self.members:
            self.members[k] = []

    def handle(self, method: str, path: str, q: dict, body: dict):  # noqa: ANN201
        base = "/api/v2.0/cmdb"
        mkey = q.get("mkey", "")
        notfound = (200, {"results": {"errcode": -3, "message": "Entry not found."}})
        if path == base + "/waf/ip-list":
            return (200, {"results": self.lists[mkey]}) if mkey in self.lists else notfound
        if path == base + "/waf/ip-list/members":
            rows = self.members.setdefault(mkey, [])
            if method == "GET":
                return 200, {"results": rows}
            if method == "POST":
                if self.fail_writes:
                    return 500, {"results": {"errcode": -1, "message": "internal"}}
                if not self.accept_but_drop:
                    rows.append({"id": str(self._next), "type": body["data"]["type"],
                                 "ip": body["data"]["ip"]})
                    self._next += 1
                return 200, {"results": {"errcode": 0}}
            if method == "DELETE":
                self.members[mkey] = [r for r in rows if r["id"] != q.get("sub_mkey")]
                return 200, {"results": {"errcode": 0}}
        if path == base + "/server-policy/policy":
            if method == "GET":
                return (200, {"results": self.policies[mkey]}) if mkey in self.policies else notfound
            if method == "PUT" and mkey in self.policies:
                self.policies[mkey].update(body["data"])
                return 200, {"results": {"errcode": 0}}
        if path == base + "/waf/web-protection-profile.inline-protection":
            return (200, {"results": self.profiles[mkey]}) if mkey in self.profiles else notfound
        return 404, {"results": {"errcode": -20001, "message": "invalid URL"}}


def allow_loopback(monkeypatch) -> None:  # noqa: ANN001
    from veyrs.services import net_guard

    monkeypatch.setattr(net_guard.settings, "outbound_allow_loopback", True)
    monkeypatch.setattr(net_guard.settings, "outbound_allow_private", True)


def cred_file(tmp_path, org_id: uuid.UUID, base_url: str, refs=("fw-lab",), over=None) -> str:  # noqa: ANN001
    """The responder's file, bound to one organization and address. ``over`` replaces
    fields of every entry; None removes one."""
    entry = {"org": str(org_id), "base_url": base_url, "username": "svc",
             "password": "s3cret-pw", **(over or {})}
    p = tmp_path / "credentials.json"
    p.write_text(json.dumps({"devices": {r: {k: v for k, v in entry.items() if v is not None}
                                         for r in refs}}))
    os.chmod(p, 0o600)
    return str(p)


def metrics_transport(series: dict[str, list[tuple[float, float]]]):  # noqa: ANN201
    """An httpx transport answering query_range by the query text."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/status/buildinfo"):
            return httpx.Response(200, json={"status": "success", "data": {"version": "test"}})
        qtext = request.url.params.get("query")
        pts = series.get(qtext)
        if pts is None:
            return httpx.Response(200, json={"status": "success", "data": {"result": []}})
        return httpx.Response(200, json={"status": "success", "data": {"result": [
            {"metric": {}, "values": [[t, str(v)] for t, v in pts]}]}})
    return httpx.MockTransport(handler)
