"""The scanner on this server, run from the console (0.111.0).

Settings -> Scanning agents turns it on with one click. Two processes share the
work, and the split is the security boundary:

* The API (this module) enrols the agent and puts the files in ``root()``:
  the nuclei release and the template archive (pinned version and SHA-256), and per
  organization the agent's token and its allowlist. Downloads go through the
  outbound proxy and the trust store of the installation; a host without
  Internet gets the same two files uploaded from the console.
* ``integrations/veyrs-agent/local_scanner.py`` (compose service ``scanner``,
  unit ``veyrs-scanner.service``) only READS that directory: it unpacks the files
  into its own and runs one veyrs-agent per organization. It holds no database
  credential, and the API never executes a scanner.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import platform
import re
import uuid
import zipfile
from pathlib import Path
from typing import Any, Callable, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..models.agent import AgentJob, AgentStatus, AgentTool, ExecAgent, JobState
from . import agents as agent_service, scanning

log = logging.getLogger("veyrs.local_scanner")

LABEL = "local-scanner"
AGENT_NAME = "Scanner on this server"
UNIT_FILE = Path("/etc/systemd/system/veyrs-scanner.service")

#: Same pins as docker/Dockerfile (a test compares them).
NUCLEI_VERSION = "3.11.1"
NUCLEI_SHA256 = {
    "amd64": "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6",
    "arm64": "8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07",
}
NUCLEI_BASE = "https://github.com/projectdiscovery/nuclei/releases/download"
TEMPLATES_LATEST = "https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest"
TEMPLATES_ARCHIVE = "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags"
#: Same pin as docker/agent-entrypoint.sh (a test compares them). Templates decide
#: what the scanner sends, so what VEYRS downloads on its own is one reviewed version.
#: shortcut: the hash is of GitHub's generated archive; if GitHub ever recompresses it
#: the download is refused, and "Update templates" or an upload still work.
TEMPLATES_VERSION = "10.5.5"
TEMPLATES_SHA256 = "626b64bed58004ba2595e140a4aab5f27da2276177afd35382ecedfee2eaf342"
MAX_FILE = 120 * 1024 * 1024
MAX_UNPACKED = 1024 * 1024 * 1024
#: Two missed heartbeats (one a minute) and a margin.
ALIVE = dt.timedelta(minutes=3)


class LocalScannerError(ValueError):
    """Something a person can act on; the text is shown in the console."""


def root() -> Path:
    if settings.local_scanner_dir:
        return Path(settings.local_scanner_dir)
    return Path(__file__).resolve().parents[3] / "var" / "agent" / "local"


def available() -> bool:
    return settings.local_scanner or UNIT_FILE.exists()


def arch() -> str:
    return {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())


def engine_file_name() -> str:
    return f"nuclei_{NUCLEI_VERSION}_linux_{arch()}.zip"


# --------------------------------------------------------------------- files
#: Readable by the group: on a native installation the scanner runs as its own
#: account and var/agent/local gives every new file that account's group.
FILE_MODE = 0o640


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        os.fchmod(fd, FILE_MODE)
        fh.write(data)
    os.replace(tmp, path)


def _meta(kind: str) -> dict[str, Any] | None:
    try:
        meta = json.loads((root() / f"{kind}.json").read_text(encoding="utf-8"))
        return meta if (root() / f"{kind}.zip").exists() else None
    except (OSError, ValueError):
        return None


def _engine_ready() -> bool:
    return (_meta("engine") or {}).get("version") == NUCLEI_VERSION


def _store(kind: str, incoming: Path, version: str, source: str,
           pinned: str = "") -> dict[str, Any]:
    """Check one archive and make it the current one. The scanner reacts to the
    JSON, which is written last, so it never reads half a file."""
    try:
        with zipfile.ZipFile(incoming) as archive:
            names = archive.namelist()
            if sum(i.file_size for i in archive.infolist()) > MAX_UNPACKED:
                raise LocalScannerError("the archive is too large once unpacked")
    except zipfile.BadZipFile:
        raise LocalScannerError("that file is not a ZIP archive") from None
    digest = hashlib.sha256()
    with open(incoming, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    if kind == "engine":
        if digest.hexdigest() != NUCLEI_SHA256.get(arch()):
            raise LocalScannerError(
                f"that is not {engine_file_name()} as published by ProjectDiscovery "
                "(the SHA-256 does not match)")
    elif sum(n.endswith(".yaml") for n in names) < 100:
        # nuclei with no templates does not fail: it reports every host as clean.
        raise LocalScannerError("that archive holds no nuclei templates")
    elif not version:
        # GitHub names the only top directory nuclei-templates-<version>.
        version = names[0].split("/")[0].removeprefix("nuclei-templates-")[:40]
    if pinned and digest.hexdigest() != pinned:
        raise LocalScannerError(
            f"the downloaded {kind} are not the ones this VEYRS release was published with "
            "(the SHA-256 does not match)")
    os.chmod(incoming, FILE_MODE)
    os.replace(incoming, root() / f"{kind}.zip")
    meta = {"version": version, "sha256": digest.hexdigest(), "source": source,
            "at": dt.datetime.now(dt.timezone.utc).isoformat()}
    _write(root() / f"{kind}.json", json.dumps(meta).encode())
    return meta


def _incoming(kind: str) -> Path:
    root().mkdir(parents=True, exist_ok=True)
    return root() / f".{kind}-{uuid.uuid4().hex}.part"


def _save(kind: str, chunks: Iterable[bytes], version: str, source: str,
          note: Callable[[int], None] = lambda _n: None, pinned: str = "") -> dict[str, Any]:
    path, size = _incoming(kind), 0
    try:
        with open(path, "wb") as fh:
            for chunk in chunks:
                size += len(chunk)
                if size > MAX_FILE:
                    raise LocalScannerError("the file is too large")
                fh.write(chunk)
                note(size)
        return _store(kind, path, version, source, pinned)
    finally:
        path.unlink(missing_ok=True)


def store_upload(kind: str, data: bytes) -> dict[str, Any]:
    if kind not in ("engine", "templates"):
        raise LocalScannerError("unknown file")
    return _save(kind, [data], NUCLEI_VERSION if kind == "engine" else "", "upload")


def _download(kind: str, url: str, version: str, what: str, pinned: str = "") -> dict[str, Any]:
    import httpx

    from ..intel.feeds import http_client
    from .background_jobs import checkpoint

    checkpoint(f"Downloading {what}")
    try:
        with http_client() as client, client.stream("GET", url) as response:
            response.raise_for_status()
            return _save(kind, response.iter_bytes(1024 * 1024), version, "download",
                         lambda n: checkpoint(f"Downloading {what}: {n // 2**20} MB"), pinned)
    except httpx.HTTPError as exc:
        raise LocalScannerError(
            f"{what} could not be downloaded from {httpx.URL(url).host} ({exc}). Check "
            "Settings -> Outbound proxy, or upload the file on this page.") from exc


def download_engine() -> dict[str, Any]:
    if arch() not in NUCLEI_SHA256:
        raise LocalScannerError(f"nuclei is not packaged here for {arch()} servers")
    return _download("engine", f"{NUCLEI_BASE}/v{NUCLEI_VERSION}/{engine_file_name()}",
                     NUCLEI_VERSION, "nuclei")


def download_pinned_templates() -> dict[str, Any]:
    return _download("templates", f"{TEMPLATES_ARCHIVE}/v{TEMPLATES_VERSION}.zip",
                     TEMPLATES_VERSION, "nuclei templates", TEMPLATES_SHA256)


def download_templates() -> dict[str, Any]:
    """The newest published templates: only when a person asks for them."""
    import httpx

    from ..intel.feeds import http_client

    try:
        with http_client() as client:
            response = client.get(TEMPLATES_LATEST)
            response.raise_for_status()
            tag = str(response.json().get("tag_name") or "")
    except (httpx.HTTPError, ValueError) as exc:
        raise LocalScannerError(
            f"the latest nuclei templates could not be looked up on api.github.com ({exc}). "
            "Check Settings -> Outbound proxy, or upload the file on this page.") from exc
    if not tag.startswith("v") or not tag[1:].replace(".", "").isdigit():
        raise LocalScannerError("GitHub returned no template release")
    return _download("templates", f"{TEMPLATES_ARCHIVE}/{tag}.zip", tag[1:], "nuclei templates")


def ensure_files() -> None:
    """Whatever is missing. Minutes on a slow line: call it with no transaction open."""
    if not _engine_ready():
        download_engine()
    if _meta("templates") is None:
        download_pinned_templates()


# --------------------------------------------------------------------- agent
def _credential(organization_id: uuid.UUID) -> Path:
    return root() / f"{organization_id}.json"


def is_local(agent: ExecAgent | None) -> bool:
    return agent is not None and LABEL in (agent.labels or [])


def find(session: Session, organization_id: uuid.UUID) -> ExecAgent | None:
    return session.execute(
        select(ExecAgent).where(ExecAgent.organization_id == organization_id,
                                ExecAgent.labels.contains([LABEL]))
        .order_by(ExecAgent.created_at)
    ).scalars().first()


def write_allow(agent: ExecAgent) -> None:
    """The agent's own allowlist follows the console. It re-reads it before every job."""
    if is_local(agent):
        _write(root() / f"{agent.organization_id}.allow",
               "".join(f"{r}\n" for r in agent.allowed_targets or []).encode())


def forget(organization_id: uuid.UUID) -> None:
    """The scanner stops that organization's agent when its files are gone."""
    for path in (_credential(organization_id), root() / f"{organization_id}.allow"):
        path.unlink(missing_ok=True)


def turn_on(session: Session, organization_id: uuid.UUID,
            actor_id: uuid.UUID | None = None) -> ExecAgent:
    """Enrol the agent, or bring the disabled one back with a new token. Commits:
    the token must be valid before the scanner reads it."""
    if not available():
        raise LocalScannerError("this installation has no scanner service")
    agent = find(session, organization_id)
    if agent is None:
        agent, token = agent_service.enroll(
            session, organization_id, name=AGENT_NAME, labels=[LABEL], created_by_id=actor_id)
        # Turning on "the nuclei scanner" is the authorisation to run nuclei. What it
        # may scan is still the allowlist, which starts empty.
        session.add(AgentTool(organization_id=organization_id, agent_id=agent.id,
                              name="nuclei", parser="nuclei", enabled=True))
    else:
        scanning.require_enabled(session, organization_id, "turning the scanner on")
        token = agent_service.rotate_token(session, agent, actor_id=actor_id)
        agent_service.set_status(session, agent, AgentStatus.PENDING.value, actor_id=actor_id)
    session.commit()
    write_allow(agent)
    _write(_credential(organization_id),
           json.dumps({"agent_id": str(agent.id), "token": token}).encode())
    return agent


def turn_off(session: Session, organization_id: uuid.UUID,
             actor_id: uuid.UUID | None = None) -> None:
    agent = find(session, organization_id)
    if agent is not None:
        for job in session.execute(select(AgentJob).where(
                AgentJob.organization_id == organization_id, AgentJob.agent_id == agent.id,
                AgentJob.state.in_((JobState.LEASED.value, JobState.RUNNING.value)))).scalars():
            agent_service.cancel_job(session, job, actor_id=actor_id,
                                     note="the scanner on this server was turned off")
        agent_service.set_status(session, agent, AgentStatus.DISABLED.value, actor_id=actor_id)
    session.commit()
    forget(organization_id)


def state(session: Session, organization_id: uuid.UUID) -> dict[str, Any]:
    agent = find(session, organization_id) if available() else None
    on = agent is not None and agent.status != AgentStatus.DISABLED.value
    phase = "off"
    if on:
        seen = agent.last_heartbeat_at
        now = dt.datetime.now(dt.timezone.utc)
        fresh = bool(seen and now - seen < ALIVE
                     and seen >= (agent.token_issued_at or seen))
        if not _credential(organization_id).exists():
            phase = "lost"
        elif fresh:
            phase = "running"
        else:
            started = max(filter(None, (seen, agent.token_issued_at)), default=now)
            phase = "starting" if now - started < ALIVE else "silent"
    return {
        "available": available(),
        "phase": phase,
        "agent_id": str(agent.id) if agent is not None else None,
        "engine": _meta("engine"),
        "templates": _meta("templates"),
        "engine_version": NUCLEI_VERSION,
        "engine_file": engine_file_name(),
        "engine_url": f"{NUCLEI_BASE}/v{NUCLEI_VERSION}/{engine_file_name()}",
        "templates_url": f"{TEMPLATES_ARCHIVE}/v{TEMPLATES_VERSION}.zip",
    }


def _older(version: str, than: str) -> bool:
    return [int(n) for n in re.findall(r"\d+", version)] < [int(n) for n in than.split(".")]


def refresh_due() -> str:
    """Module job: a new VEYRS release pins a newer nuclei and newer templates. Newer
    templates a person downloaded, and any they uploaded, are left alone."""
    if not available() or not any(root().glob("*.allow")):
        return "the scanner on this server is off"
    done = []
    if not _engine_ready():
        download_engine()
        done.append(f"nuclei {NUCLEI_VERSION}")
    meta = _meta("templates")
    if meta is None or (meta.get("source") != "upload"
                        and _older(str(meta.get("version")), TEMPLATES_VERSION)):
        done.append(f"templates {download_pinned_templates()['version']}")
    return f"updated: {', '.join(done)}" if done else "up to date"
