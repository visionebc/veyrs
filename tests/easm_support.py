"""Local fake network services for the EASM tests. Nothing here touches the internet.

* `FakeDNS`     -- UDP DNS server answering from a dict zone; records every query.
* `FakeHTTP`    -- threaded HTTP(S) server with fixed routes; records every path.
* `FakeTCP`     -- one-reply TCP service (Redis-style hello).
* `make_cert`   -- a self-signed certificate (cryptography, test-only).
* `load_engine` / `load_agent` -- the agent-side files, imported from integrations/.
"""
from __future__ import annotations

import datetime as dt
import http.server
import importlib.util
import json
import socket
import socketserver
import ssl
import struct
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT_DIR = ROOT / "integrations" / "veyrs-agent"
TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257, "PTR": 12}


def _load(name: str, filename: str):  # noqa: ANN202
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, AGENT_DIR / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_engine():  # noqa: ANN201
    return _load("veyrs_easm", "veyrs_easm.py")


def load_agent():  # noqa: ANN201
    load_engine()
    return _load("veyrs_agent_easm_test", "veyrs_agent.py")


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------
def _name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def _rdata(rtype: str, value: str) -> bytes:
    if rtype == "A":
        return socket.inet_pton(socket.AF_INET, value)
    if rtype == "AAAA":
        return socket.inet_pton(socket.AF_INET6, value)
    if rtype in ("CNAME", "NS", "PTR"):
        return _name(value)
    if rtype == "MX":
        pref, host = value.split(" ", 1)
        return struct.pack(">H", int(pref)) + _name(host)
    if rtype == "TXT":
        raw = value.encode()
        return bytes([len(raw)]) + raw
    if rtype == "CAA":
        flags, tag, val = value.split(" ", 2)
        return bytes([int(flags), len(tag)]) + tag.encode() + val.encode()
    raise ValueError(rtype)


class FakeDNS:
    def __init__(self, zone: dict[str, dict[str, list[str]]]):
        self.zone = {k.lower(): v for k, v in zone.items()}
        self.queries: list[tuple[str, str]] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @property
    def address(self) -> tuple[str, int]:
        return ("127.0.0.1", self.port)

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop:
            try:
                msg, peer = self.sock.recvfrom(4096)
            except OSError:
                continue
            try:
                self.sock.sendto(self._answer(msg), peer)
            except Exception:  # noqa: BLE001
                continue

    def _answer(self, msg: bytes) -> bytes:
        qid = struct.unpack(">H", msg[:2])[0]
        offset, labels = 12, []
        while msg[offset]:
            n = msg[offset]
            labels.append(msg[offset + 1: offset + 1 + n].decode())
            offset += 1 + n
        qtype = struct.unpack(">H", msg[offset + 1: offset + 3])[0]
        question = msg[12: offset + 5]
        name = ".".join(labels).lower()
        rtype = next((k for k, v in TYPES.items() if v == qtype), str(qtype))
        self.queries.append((name, rtype))
        records = self.zone.get(name)
        if records is None:
            return struct.pack(">HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question
        answers = []
        current = name
        if rtype in ("A", "AAAA") and "CNAME" in records:
            for target in records["CNAME"]:
                answers.append((current, "CNAME", target))
                current = target
            records = self.zone.get(current, {})
        for value in records.get(rtype, []):
            answers.append((current, rtype, value))
        body = b""
        for owner, t, value in answers:
            rdata = _rdata(t, value)
            body += _name(owner) + struct.pack(">HHIH", TYPES[t], 1, 60, len(rdata)) + rdata
        return struct.pack(">HHHHHH", qid, 0x8180, 1, len(answers), 0, 0) + question + body

    def close(self) -> None:
        self._stop = True
        self.sock.close()


# --------------------------------------------------------------------------
# HTTP(S)
# --------------------------------------------------------------------------
class FakeHTTP:
    """routes: {path: (status, {header: value}, body_bytes)}; '*' = fallback."""

    def __init__(self, routes: dict, *, tls_context: ssl.SSLContext | None = None,
                 head_status: dict | None = None):
        self.routes = routes
        self.head_status = head_status or {}
        self.paths: list[str] = []
        self.headers: list[dict] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # noqa: ANN002
                return

            def send_response(self, code, message=None):  # noqa: ANN001, ANN201
                # No automatic "Server: BaseHTTP" header: routes set their own.
                self.send_response_only(code, message)
                self.send_header("Date", self.date_time_string())

            def _reply(self, head: bool) -> None:
                outer.paths.append(self.path)
                outer.headers.append(dict(self.headers.items()))
                key = self.path.split("?", 1)[0]
                if head and key in outer.head_status:
                    status, headers, body = outer.head_status[key], {}, b""
                else:
                    status, headers, body = outer.routes.get(key) or outer.routes.get(
                        "*", (404, {}, b"not found"))
                if callable(body):
                    body = body(self.path)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if not head:
                    self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                self._reply(False)

            def do_HEAD(self):  # noqa: N802
                self._reply(True)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *a: None   # a plaintext probe of the TLS port is expected
        if tls_context is not None:
            self.server.socket = tls_context.wrap_socket(self.server.socket, server_side=True,
                                                         do_handshake_on_connect=False)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1},
                                       daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class FakeTCP:
    """Replies `reply` to whatever it receives first (or sends `greeting` on connect)."""

    def __init__(self, reply: bytes = b"", greeting: bytes = b""):
        self.connections = 0
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):  # noqa: ANN201
                outer.connections += 1
                self.request.settimeout(2)
                if greeting:
                    self.request.sendall(greeting)
                try:
                    data = self.request.recv(1024)
                except OSError:
                    return
                if data and reply:
                    self.request.sendall(reply)

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1},
                         daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def make_cert(tmp_path: Path, names: list[str], *, days_valid: int = 90, days_ago: int = 1,
              ec: bool = False):  # noqa: ANN201
    """(cert_pem_path, key_pem_path, der_bytes) of a self-signed certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec as ec_mod, rsa
    from cryptography.x509.oid import NameOID

    key = ec_mod.generate_private_key(ec_mod.SECP256R1()) if ec else \
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0]),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Test CA")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=days_ago))
            .not_valid_after(now - dt.timedelta(days=days_ago) + dt.timedelta(days=days_valid))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]
                                                       + [x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / f"cert-{names[0]}.pem", tmp_path / f"key-{names[0]}.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path, cert.public_bytes(serialization.Encoding.DER)


def tls_server_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def ct_body(names: list[str]) -> bytes:
    return json.dumps([{"name_value": "\n".join(names), "common_name": names[0]}]).encode()
