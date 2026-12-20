"""Shared helpers for the intel_plus tests (tests/test_mod_intel_plus_*.py).

`FakeIntel` is a real HTTP server on 127.0.0.1 serving the recorded fixture
payloads in tests/fixtures/intel_plus: the sources talk HTTP exactly as in
production (trust store client, net guard hook, retries) and never reach the
internet.
"""
from __future__ import annotations

import datetime as dt
import io
import json
import threading
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import delete, select

from conftest import auth_headers
from veyrs import modules
from veyrs.config import settings
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.intel_plus import http as ip_http, sources
from veyrs.features.intel_plus.models import IntelAdvisory, IntelCveHistory, IntelExploitRef
from veyrs.models import (
    Asset, Cve, FeedRun, Finding, KevEntry, User, Vulnerability,
)
from veyrs.models.web_tls import InstallationSetting

FIXTURES = Path(__file__).parent / "fixtures" / "intel_plus"
UTC = dt.timezone.utc
API = "/api/v1"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def osv_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for record in json.loads(fixture("osv_records.json")):
            z.writestr(f"{record['id']}.json", json.dumps(record))
        z.writestr("README.txt", "not a record")
    return buf.getvalue()


class FakeIntel:
    """Route table: path -> list of (status, headers, body) served in turn (last repeats)."""

    def __init__(self) -> None:
        self.routes: dict[str, list[tuple[int, dict, bytes]]] = {}
        self.requests: list[dict] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # noqa: ANN002
                pass

            def do_GET(self):  # noqa: N802
                parts = urlsplit(self.path)
                owner.requests.append({"path": parts.path, "query": parse_qs(parts.query),
                                       "headers": dict(self.headers)})
                queue = owner.routes.get(parts.path)
                if not queue:
                    self.send_response(404)
                    self.end_headers()
                    return
                status, headers, body = queue[0] if len(queue) == 1 else queue.pop(0)
                etag = headers.get("ETag")
                if etag and self.headers.get("If-None-Match") == etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.end_headers()
                    return
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v.replace("{base}", owner.base))
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "FakeIntel":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:  # noqa: ANN002
        self.server.shutdown()
        self.server.server_close()

    def route(self, path: str, body: bytes, status: int = 200, headers: dict | None = None,
              then: list[tuple[int, dict, bytes]] | None = None) -> None:
        self.routes[path] = [(status, headers or {}, body)] + list(then or [])

    def hits(self, path: str) -> list[dict]:
        return [r for r in self.requests if r["path"] == path]

    def serve_all(self) -> None:
        """Every source's recorded payload at a path of this server."""
        self.route("/advisories", fixture("ghsa_page1.json"),
                   headers={"Content-Type": "application/json",
                            "Link": '<{base}/advisories-p2>; rel="next"',
                            "X-RateLimit-Remaining": "55"})
        self.route("/advisories-p2", fixture("ghsa_page2.json"),
                   headers={"Content-Type": "application/json", "X-RateLimit-Remaining": "54"})
        self.route("/osv/PyPI/all.zip", osv_zip(), headers={"ETag": '"osv-1"'})
        self.route("/edb/files_exploits.csv", fixture("files_exploits.csv"),
                   headers={"ETag": '"edb-1"'})
        self.route("/msf/modules_metadata_base.json", fixture("modules_metadata_base.json"))
        self.route("/vulncheck", fixture("vulncheck_kev.json"),
                   headers={"Content-Type": "application/json"})
        self.route("/fortinet.xml", fixture("fortinet_psirt.xml"))
        self.route("/ics.xml", fixture("cisa_ics.xml"))
        self.route("/msrc/updates", fixture("msrc_updates.json"))
        self.route("/msrc/cvrf/2099-Jan", fixture("msrc_cvrf_2099-Jan.json"))
        self.route("/redhat", fixture("redhat_cves.json"))

    def configure(self) -> None:
        b = self.base
        with SessionLocal() as s:
            for key, opts in {
                "ghsa": {"api_url": f"{b}/advisories", "types": ["reviewed"],
                         "backfill_days": 36500},
                "osv": {"base_url": f"{b}/osv", "ecosystems": ["PyPI"]},
                "exploitdb": {"url": f"{b}/edb/files_exploits.csv"},
                "metasploit": {"url": f"{b}/msf/modules_metadata_base.json"},
                "vulncheck_kev": {"url": f"{b}/vulncheck"},
                "fortinet_psirt": {"url": f"{b}/fortinet.xml"},
                "cisa_ics": {"url": f"{b}/ics.xml"},
                "msrc": {"base_url": f"{b}/msrc", "backfill_months": 1300},
                "redhat": {"url": f"{b}/redhat", "backfill_days": 36500},
            }.items():
                sources.set_config(s, key, options=opts,
                                   enabled=True if key == "cisa_ics" else None)
            s.commit()


def allow_loopback(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(settings, "outbound_allow_loopback", True)
    monkeypatch.setattr(ip_http, "BACKOFF_BASE", 0.0)
    monkeypatch.setattr(settings, "github_advisory_token", "")
    monkeypatch.setattr(settings, "vulncheck_api_key", "")


def enable(on: bool = True) -> None:
    with SessionLocal() as session:
        modules.set_state(session, {"intel_plus": on})


def reset() -> None:
    with SessionLocal() as s:
        s.execute(delete(IntelCveHistory))
        s.execute(delete(IntelExploitRef))
        s.execute(delete(IntelAdvisory))
        s.execute(delete(FeedRun).where(FeedRun.feed.in_(list(sources.REGISTRY))))
        row = s.get(InstallationSetting, sources.SETTINGS_KEY)
        if row is not None:
            s.delete(row)
        s.execute(delete(KevEntry).where(KevEntry.cve_id.like("CVE-2099-%")))
        s.commit()


def platform_admin(client, org) -> dict:  # noqa: ANN001
    org_id, slug, email = org
    with SessionLocal() as s:
        set_tenant(s, org_id)
        user = s.execute(select(User).where(User.email == email)).scalar_one()
        user.is_superuser = True
        s.commit()
    return auth_headers(client, email, slug)


def make_finding(org_id: uuid.UUID, cve_id: str, *, state: str = "new", cvss: float = 7.5,
                 exposure: str = "internal", criticality: str = "high",
                 kev: bool = False, epss: float | None = None) -> uuid.UUID:
    with SessionLocal() as s:
        cve = s.get(Cve, cve_id) or Cve(id=cve_id, source="test", title=cve_id)
        cve.cvss3_base_score = cvss
        cve.cvss3_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        cve.published_at = dt.datetime(2099, 1, 9, tzinfo=UTC)
        cve.kev = kev
        cve.epss_score = epss
        s.merge(cve)
        s.commit()
        set_tenant(s, org_id)
        asset = Asset(organization_id=org_id, name=f"host-{uuid.uuid4().hex[:6]}",
                      exposure=exposure, criticality=criticality)
        vuln = s.execute(select(Vulnerability).where(
            Vulnerability.organization_id == org_id, Vulnerability.cve_id == cve_id)
        ).scalar_one_or_none() or Vulnerability(organization_id=org_id, cve_id=cve_id,
                                                 title=cve_id, severity="high")
        s.add_all([asset, vuln])
        s.flush()
        finding = Finding(organization_id=org_id, asset_id=asset.id, vulnerability_id=vuln.id,
                          state=state, dedupe_key=uuid.uuid4().hex, title=f"{cve_id} on host",
                          severity="high", cvss_score=cvss,
                          detected_at=dt.datetime.now(UTC) - dt.timedelta(days=2),
                          first_seen_at=dt.datetime.now(UTC) - dt.timedelta(days=2))
        s.add(finding)
        s.commit()
        return finding.id
