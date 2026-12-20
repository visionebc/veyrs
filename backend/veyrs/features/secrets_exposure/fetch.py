"""Reading a configured repository: HTTP archive download or a shallow git clone.

Both are read-only and bounded, and both go through the installation's
outbound controls:

* **archive** -- `httpx` with `trust_store.httpx_verify()` (the private CAs of
  the trust store) and `net_guard.check_url()` on the URL and on EVERY redirect
  hop (GitHub archive links redirect to another host). The access token is
  sent only to the origin of the configured URL, never forwarded across a
  redirect to another origin. The body is streamed with a byte cap.
* **git** -- only when a `git` binary exists: ``git clone --depth 1
  --single-branch --no-tags`` over https, ``GIT_TERMINAL_PROMPT=0``, no system
  or global config, protocols limited to https, the token passed as an
  ``http.extraHeader`` through ``GIT_CONFIG_*`` environment variables (never
  argv, which `ps` shows to every user), the trust store bundle as
  ``GIT_SSL_CAINFO``, a timeout, and the temporary directory removed in all
  cases. `net_guard` checks the URL first; git resolves the name again itself,
  which is documented as the residual risk of this mode.

`TRANSPORT` and `GIT_RUNNER` are test seams.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import httpx

from ...services import net_guard, trust_store
from ...services import outbound_proxy
from .scanner import Limits, Outcome, scan_bytes, scan_tree

TRANSPORT: httpx.BaseTransport | None = None
GIT_RUNNER: Callable[..., Any] = subprocess.run
TIMEOUT = 60.0
GIT_TIMEOUT = 300
MAX_REDIRECTS = 5


class FetchError(RuntimeError):
    """The repository could not be read. The message never carries the token."""


def _scrub(text: str, token: str | None) -> str:
    return text.replace(token, "***") if token else text


def download(url: str, *, token: str | None, max_bytes: int) -> bytes:
    if urlsplit(url).scheme != "https":
        raise FetchError("repository archives are downloaded over https only")
    origin = url
    headers = {"Accept": "application/octet-stream, application/zip, application/gzip, */*",
               "User-Agent": "VEYRS-secrets-scanner"}
    current = url
    with httpx.Client(**outbound_proxy.client_kwargs(trust_store.httpx_verify(True), TRANSPORT, guard=True),
                      timeout=TIMEOUT, follow_redirects=False) as client:
        for _hop in range(MAX_REDIRECTS + 1):
            try:
                net_guard.check_url(current)
            except net_guard.OutboundBlocked as exc:
                raise FetchError(f"outbound connection refused: {exc}") from None
            send = dict(headers)
            if token and net_guard.same_origin(origin, current):
                send["Authorization"] = f"Bearer {token}"
            try:
                with client.stream("GET", current, headers=send) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        location = resp.headers.get("location")
                        if not location:
                            raise FetchError("redirect without a location")
                        current = urljoin(current, location)
                        if urlsplit(current).scheme != "https":
                            raise FetchError("redirect to a non-https URL refused")
                        continue
                    if resp.status_code != 200:
                        raise FetchError(f"download failed: HTTP {resp.status_code}")
                    declared = resp.headers.get("content-length")
                    if declared and declared.isdigit() and int(declared) > max_bytes:
                        raise FetchError(f"archive larger than the {max_bytes}-byte limit")
                    chunks, size = [], 0
                    for chunk in resp.iter_bytes():
                        size += len(chunk)
                        if size > max_bytes:
                            raise FetchError(f"archive larger than the {max_bytes}-byte limit")
                        chunks.append(chunk)
                    return b"".join(chunks)
            except httpx.HTTPError as exc:
                raise FetchError(_scrub(f"download failed: {exc.__class__.__name__}", token)) from None
    raise FetchError("too many redirects")


def git_available() -> bool:
    return shutil.which("git") is not None


def clone_and_scan(url: str, *, branch: str | None, token: str | None, max_bytes: int,
                   limits: Limits) -> Outcome:
    if urlsplit(url).scheme != "https":
        raise FetchError("git mode clones over https only")
    if GIT_RUNNER is subprocess.run and not git_available():
        raise FetchError("git is not installed on this node; use the archive mode")
    try:
        net_guard.check_url(url)
    except net_guard.OutboundBlocked as exc:
        raise FetchError(f"outbound connection refused: {exc}") from None
    tmp = tempfile.mkdtemp(prefix="veyrs-sx-")
    try:
        target = os.path.join(tmp, "repo")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp,
               "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_ALLOW_PROTOCOL": "https", "GIT_LFS_SKIP_SMUDGE": "1"}
        n = 0
        if token:
            env[f"GIT_CONFIG_KEY_{n}"] = "http.extraHeader"
            env[f"GIT_CONFIG_VALUE_{n}"] = f"Authorization: Bearer {token}"
            n += 1
        bundle = trust_store.ca_data()
        if bundle:
            ca = os.path.join(tmp, "ca.pem")
            with open(ca, "w", encoding="ascii", errors="ignore") as fh:
                fh.write(bundle)
            env["GIT_SSL_CAINFO"] = ca
        if n:
            env["GIT_CONFIG_COUNT"] = str(n)
        argv = ["git", "clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet"]
        if branch:
            argv += ["--branch", branch]
        argv += ["--", url, target]
        try:
            proc = GIT_RUNNER(argv, env=env, cwd=tmp, capture_output=True, timeout=GIT_TIMEOUT, check=False)
        except subprocess.TimeoutExpired:
            raise FetchError(f"git clone timed out after {GIT_TIMEOUT} s") from None
        if getattr(proc, "returncode", 1) != 0:
            err = (getattr(proc, "stderr", b"") or b"").decode("utf-8", "replace").strip().splitlines()
            raise FetchError(_scrub("git clone failed: " + (err[-1] if err else "unknown error"), token)[:500])
        total = sum(f.stat().st_size for f in _walk(target))
        if total > max_bytes:
            raise FetchError(f"checkout larger than the {max_bytes}-byte limit")
        return scan_tree(target, limits)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _walk(root: str):  # noqa: ANN202
    from pathlib import Path

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            p = Path(dirpath) / name
            if p.is_file() and not p.is_symlink():
                yield p


def scan_archive(url: str, *, token: str | None, max_bytes: int, limits: Limits) -> Outcome:
    data = download(url, token=token, max_bytes=max_bytes)
    name = urlsplit(url).path.rsplit("/", 1)[-1] or "archive"
    return scan_bytes(name, data, limits)
