"""Software update check, and the UNPRIVILEGED half of self-update.

Two halves, in two processes, on purpose:

* This module runs inside the API. It answers "what is installed, what is the
  latest release, is it signed, can THIS installation apply it?" and -- when a
  platform administrator asks -- writes one small request file into a spool
  directory. That is all it can do.
* `scripts/veyrs-updater.sh`, run as root by `veyrs-updater.service` when that
  file appears (`veyrs-updater.path`), downloads the release, verifies its
  signature against the trusted key of the INSTALLED tree, runs the pre-update
  backup hook, installs, checks `/healthz` and `/readyz`, and leaves a status
  JSON with its steps for `recent_status()` to show.

The API never updates itself: a process cannot verify, replace and restart its
own code without trusting the very code it is replacing, and the API runs
sandboxed (`ProtectSystem=strict`) precisely so that it cannot write its tree.

Install modes:

* ``git``    -- a `.git` directory in the install root. That is how the
  operator's own environment is deployed; the git deploy owns it, and
  self-update refuses there, always.
* ``docker`` -- the image sets ``VEYRS_INSTALL_MODE=docker``. A container is
  replaced, not patched: the answer is the host command that re-runs the
  installer.
* ``native`` -- an `install.sh` tree. The only mode the root updater applies.

Sources (0.34.0). The release can come from three places; the request names a
KEYWORD, never a path, and the root updater decides the directory:

* ``release`` -- GitHub (`VEYRS_UPDATE_DOWNLOAD_BASE`), the original path.
* ``upload``  -- files uploaded through the console in chunks into
  `<install>/var/update-uploads/v<X.Y.Z>/`.
* ``local``   -- `VEYRS_UPDATE_LOCAL_DIR`, a directory the operator mounts or
  fills (a USB disk, an NFS share): `<dir>/v<X.Y.Z>/`, `<dir>/veyrs-<X.Y.Z>/`
  or the files directly in `<dir>/`.

* ``git``     -- (0.43.0) the tag ``v<X.Y.Z>`` of a git repository: ours, or
  (the usual case) the customer's own copy, which their pipeline vetted.
  0.44.0 (owner request): the repository is set in the console by a platform
  administrator (`installation_settings` key `update.git`: URL, token sealed
  with `security.secrets`), unless `.env` sets
  `VEYRS_UPDATE_GIT_URL`, which then wins and locks the console field -- the
  host owner's way to pin it. Whoever sets it chooses code that root installs,
  so only https:// and ssh:// URLs are accepted from the console (never
  file://, ext:: or a host starting with "-"), every change is audited, and
  (SEC-01) a console repository is installed only if its tag signature
  verifies against signers the HOST controls: `VEYRS_UPDATE_GIT_ALLOWED_SIGNERS`
  in `.env`, else the installed `release/allowed_signers`. The console can no
  longer set allowed signers. A `.env`-pinned repository follows the same rule
  unless the host also sets `VEYRS_UPDATE_GIT_ALLOW_UNSIGNED=1`.
  The method switch (`update.methods`: packages | git | both) still applies.

Local copies are verified HERE too (scripts/verify-release.sh against the
installed release key) so the console can say "signed, ready" or "bad
signature" before anybody clicks. That check is advisory: the root updater
copies the files into its own work directory and verifies them again, and only
that verification decides anything.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from sqlalchemy.engine import make_url

from ..config import settings
from . import net_guard, versions

log = logging.getLogger("veyrs.updates")

#: backend/veyrs/services/updates.py -> the install root (where install.sh lives).
INSTALL_ROOT = Path(__file__).resolve().parents[3]
CACHE_TTL_SECONDS = 3600
#: A failed check is retried sooner, but not on every page load.
FAILURE_TTL_SECONDS = 300
SIGNATURE_ASSET = "SHA256SUMS.sig"
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
MODES = ("git", "docker", "native")
#: Keys a request file may carry. Nothing else is ever written into the spool:
#: the root process reads it, so it holds a version string and who asked.
REQUEST_KEYS = ("target_version", "from_version", "requested_by", "requested_at", "source")
SOURCES = ("release", "upload", "local", "git")
#: Update methods (0.43.0): signed packages (release / upload / local), the git
#: repository, or both. Stored installation-wide (`installation_settings`).
METHODS_KEY = "update.methods"
M_PACKAGES, M_GIT, M_BOTH = "packages", "git", "both"
METHOD_CHOICES = (M_PACKAGES, M_GIT, M_BOTH)
METHOD_DEFAULT = M_BOTH
METHOD_LABELS = {M_PACKAGES: "Signed packages only", M_GIT: "Git repository only", M_BOTH: "Both"}
GIT_TAG_RE = re.compile(r"^refs/tags/v(\d+\.\d+\.\d+)$")
GIT_KEY = "update.git"
#: What a console-set repository URL may look like: https://host[:port]/path,
#: ssh://[user@]host[:port]/path, or user@host:path. Never file://, ext:: or a
#: host beginning with "-" (an option smuggled into ssh).
GIT_URL_RE = re.compile(
    r"^(?:https://(?:[^@/\s]+@)?[A-Za-z0-9][A-Za-z0-9.-]*(?::\d{1,5})?/[^\s]+"
    r"|ssh://(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9][A-Za-z0-9.-]*(?::\d{1,5})?/[^\s]+"
    r"|[A-Za-z0-9._-]+@[A-Za-z0-9][A-Za-z0-9.-]*:[^\s:][^\s]*)$")
GIT_TIMEOUT_SECONDS = 30
#: Names a local release directory may hold. Uploads are refused under any other.
ASSET_NAME_RE = re.compile(
    r"^(SHA256SUMS|SHA256SUMS\.sig|PATCH_FROM|veyrs-setup\.sh(\.sha256)?|"
    r"veyrs-\d+\.\d+\.\d+-(src|wheels-x86_64)\.tar\.gz(\.sha256)?|"
    r"veyrs-images-\d+\.\d+\.\d+-amd64\.tar\.gz(\.sha256(\.sig)?)?)$")
#: The Docker image bundle and its checksum files (0.56.0). Kept from an upload
#: only on a Docker install: a native one never reads 300 MB of images.
IMAGES_RE = re.compile(r"^veyrs-images-\d+\.\d+\.\d+-amd64\.tar\.gz(\.sha256(\.sig)?)?$")
#: Written by veyrs-setup.sh into the status directory once the host's root
#: updater (veyrs-docker-updater.path) is installed and running.
HOST_UPDATER_MARKER = "host-updater"
SRC_RE = re.compile(r"^veyrs-(\d+\.\d+\.\d+)-src\.tar\.gz$")
#: The offline update package built for `update.sh` (one top directory holding
#: the signed release, update.sh, a README and, for Docker, the image bundle).
#: The console accepts it as well and keeps only the release files inside.
BUNDLE_RE = re.compile(r"^veyrs-(\d+\.\d+\.\d+)-update\.tar$")
CHUNK_MAX_BYTES = 8 * 1024 * 1024
FILE_MAX_BYTES = 1024 * 1024 * 1024
UPLOAD_STALE_SECONDS = 24 * 3600
_STATUS_MAX_BYTES = 256 * 1024

_cache: dict[str, tuple[float, dict]] = {}
_lock = threading.Lock()


class UpdateRefused(Exception):
    """A request the spool cannot take (already pending, no spool, bad version)."""


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def clear_cache() -> None:
    with _lock:
        _cache.clear()


# --------------------------------------------------------------- mode ---
def detect_mode(root: Path | str | None = None, *, configured: str | None = None) -> str:
    """`git` | `docker` | `native` | `unknown` for the tree at `root`."""
    root = Path(root) if root is not None else INSTALL_ROOT
    # First, and not overridable: a git checkout is managed by its git deploy.
    # A VEYRS_INSTALL_MODE=native left in its .env must not talk the console
    # into overwriting a working copy.
    if (root / ".git").exists():
        return "git"
    mode = (settings.install_mode if configured is None else configured or "").strip().lower()
    if mode in MODES:
        return mode
    if Path("/.dockerenv").exists():
        return "docker"
    if (root / "install.sh").is_file():
        return "native"
    return "unknown"


# ------------------------------------------------------- latest release ---
def _safe_url(value: Any) -> str | None:
    """Only an https URL is handed to the console as a link."""
    text = str(value or "")
    return text if text.startswith("https://") and len(text) < 500 else None


def _fetch_latest(url: str, timeout: float) -> dict:
    import httpx  # local: `import veyrs` stays free of network clients

    from . import outbound_proxy, trust_store

    response = httpx.get(
        url,
        timeout=timeout,
        follow_redirects=True,
        verify=trust_store.httpx_verify(),
        **outbound_proxy.call_kwargs(url),
        headers={"Accept": "application/vnd.github+json",
                 "User-Agent": f"veyrs/{settings.version} update-check"},
    )
    response.raise_for_status()
    return parse_release(response.json())


def parse_release(data: Any) -> dict:
    """The fields of a GitHub "release" object this module uses, validated."""
    if not isinstance(data, dict):
        raise ValueError("the release answer is not a JSON object")
    tag = str(data.get("tag_name") or "")
    version = tag[1:] if tag[:1] in ("v", "V") else tag
    if not VERSION_RE.match(version):
        raise ValueError(f"unexpected release tag {tag[:40]!r}")
    names = [str(a.get("name")) for a in (data.get("assets") or []) if isinstance(a, dict)]
    return {
        "version": version,
        "published_at": str(data.get("published_at") or "") or None,
        "notes_url": _safe_url(data.get("html_url")),
        "signed": SIGNATURE_ASSET in names,
        "assets": names[:50],
    }


def latest_release(
    *,
    force: bool = False,
    url: str | None = None,
    fetcher: Callable[[str, float], dict] | None = None,
    now: float | None = None,
) -> dict:
    """The latest published release, cached for an hour. Never raises.

    An empty `VEYRS_UPDATE_URL` disables the check without touching the
    network. A network or parsing failure is REPORTED in the result (and
    cached for five minutes), never raised: a console page must not 500
    because GitHub is unreachable from an air-gapped host.
    """
    url = settings.update_url if url is None else url
    if not (url or "").strip():
        return {"checked": False, "disabled": True, "error": None, "cached": False,
                "reason": "update checks are disabled (VEYRS_UPDATE_URL is empty)"}
    now = time.time() if now is None else now
    with _lock:
        hit = _cache.get(url)
    if hit and not force and hit[0] > now:
        return dict(hit[1], cached=True)
    try:
        info = (fetcher or _fetch_latest)(url, 10.0)
        result = {"checked": True, "disabled": False, "error": None,
                  "checked_at": _now_iso(), **info}
        ttl = CACHE_TTL_SECONDS
    except Exception as exc:  # noqa: BLE001 - reported, never raised
        log.warning("update check against %s failed: %s", url, exc)
        result = {"checked": False, "disabled": False, "checked_at": _now_iso(),
                  "error": f"{type(exc).__name__}: {str(exc)[:200]}"}
        ttl = FAILURE_TTL_SECONDS
    with _lock:
        _cache[url] = (now + ttl, result)
    return dict(result, cached=False)


# ------------------------------------------------------ update methods ---
def _normal_method(value: Any) -> str:
    v = str(value or "").strip().lower()
    return v if v in METHOD_CHOICES else ""


def get_method(session) -> dict:
    """The stored choice; unset means `both` (nothing changes until chosen)."""
    from ..models.web_tls import InstallationSetting

    row = session.get(InstallationSetting, METHODS_KEY) if session is not None else None
    chosen = _normal_method((row.value or {}).get("method")) if row is not None else ""
    method = chosen or METHOD_DEFAULT
    return {"method": method, "label": METHOD_LABELS[method], "explicit": bool(chosen),
            "updated_at": row.updated_at.isoformat() if row is not None and row.updated_at else None,
            "updated_by": row.updated_by_label if row is not None else None,
            "choices": [{"value": k, "label": METHOD_LABELS[k]} for k in METHOD_CHOICES]}


def set_method(session, value: str, by: str) -> dict:
    from ..models.web_tls import InstallationSetting

    method = _normal_method(value)
    if not method:
        raise ValueError("update method must be one of: " + ", ".join(METHOD_CHOICES))
    row = session.get(InstallationSetting, METHODS_KEY)
    if row is None:
        row = InstallationSetting(key=METHODS_KEY, value={})
        session.add(row)
    row.value = {"method": method}
    row.updated_at = dt.datetime.now(dt.timezone.utc)
    row.updated_by_label = (by or "unknown")[:255]
    session.flush()
    return get_method(session)


def method_allows(method: str, source: str) -> bool:
    if source == "git":
        return method in (M_GIT, M_BOTH)
    return method in (M_PACKAGES, M_BOTH)


def _method_refusal(method: str, source: str) -> str:
    if source == "git":
        return (f"updates from the git repository are switched off here (Update method: "
                f"{METHOD_LABELS[method]}); apply a signed package, or allow the repository")
    return (f"signed packages are switched off here (Update method: {METHOD_LABELS[method]}); "
            "update from the git repository, or allow packages")


# ------------------------------------------------------- git repository ---
def redact_url(url: str) -> str:
    """The repository URL without any user:password@ part (it is shown)."""
    return re.sub(r"(?<=://)[^/@]*@", "", url or "")


class GitSourceRefused(ValueError):
    """A repository setting the console may not store."""


def valid_git_url(url: str) -> bool:
    url = (url or "").strip()
    return bool(url) and len(url) <= 500 and "::" not in url and bool(GIT_URL_RE.match(url))


def _git_row(session):
    from ..models.web_tls import InstallationSetting

    return session.get(InstallationSetting, GIT_KEY) if session is not None else None


def _signers_file(*, pinned: bool) -> str | None:
    """The file a tag must verify against, as scripts/veyrs-updater.sh decides it:
    None only for a repository pinned in `.env` whose host accepts unsigned tags."""
    named = (settings.update_git_allowed_signers or "").strip()
    if named or (pinned and settings.update_git_allow_unsigned):
        return named or None
    return str(INSTALL_ROOT / "release" / "allowed_signers")


def git_source(session=None) -> dict:
    """The repository in force: `.env` first (locks the console), else the console's.

    Returns url, token (clear), signers (allowed_signers text or None),
    signers_file, ca_file, origin ("env" | "console" | None) and locked.
    """
    from ..security import secrets as sealed

    env_url = (settings.update_git_url or "").strip()
    if env_url:
        return {"url": env_url, "token": settings.update_git_token or None, "signers": None,
                "signers_file": _signers_file(pinned=True), "ca_file": (settings.update_git_ca_file or "").strip() or None,
                "origin": "env", "locked": True, "updated_at": None, "updated_by": None}
    row = None
    if session is None:
        from ..db import SessionLocal

        with SessionLocal() as s:
            row = _git_row(s)
            value = dict(row.value or {}) if row is not None else {}
            meta = (row.updated_at, row.updated_by_label) if row is not None else (None, None)
    else:
        row = _git_row(session)
        value = dict(row.value or {}) if row is not None else {}
        meta = (row.updated_at, row.updated_by_label) if row is not None else (None, None)
    url = (value.get("url") or "").strip()
    token = None
    if value.get("token"):
        try:
            token = sealed.decrypt(value["token"])
        except Exception:  # noqa: BLE001 - a key rotated away: no token, said in the error
            token = None
    # A stored `allowed_signers` (older versions) is ignored: signers are host-only.
    return {"url": url or None, "token": token, "signers": None,
            "signers_file": _signers_file(pinned=False),
            "ca_file": (settings.update_git_ca_file or "").strip() or None,
            "origin": "console" if url else None, "locked": False,
            "updated_at": meta[0].isoformat() if meta[0] else None, "updated_by": meta[1]}


def set_git_source(session, *, url: str | None, token: str | None = None, clear_token: bool = False,
                   allowed_signers: str | None = None, by: str) -> dict:
    """Store the console's repository. Refused while `.env` pins one."""
    import datetime as _dt

    from ..models.web_tls import InstallationSetting
    from ..security import secrets as sealed

    if (settings.update_git_url or "").strip():
        raise GitSourceRefused("VEYRS_UPDATE_GIT_URL is set in .env on the host: the repository "
                               "is pinned there and cannot be changed from the console")
    url = (url or "").strip()
    if url and not valid_git_url(url):
        raise GitSourceRefused("the repository must be an https:// or ssh:// URL (or user@host:path); "
                               "file://, ext:: and other transports are not accepted from the console")
    if url.startswith("https://") and "@" in url.split("/", 3)[2]:
        raise GitSourceRefused("put the token in the token field, not in the URL: a URL is shown and logged")
    if (allowed_signers or "").strip():
        raise GitSourceRefused("allowed signers are set on the host only (VEYRS_UPDATE_GIT_ALLOWED_SIGNERS "
                               "in .env): whoever chooses the repository must not also choose who may sign it")
    row = _git_row(session)
    if row is None:
        row = InstallationSetting(key=GIT_KEY, value={})
        session.add(row)
    value = dict(row.value or {})
    net_guard.keep_credential(value.get("token"), token or clear_token, [value.get("url")], [url])
    value["url"] = url or None
    if clear_token or not url:
        value["token"] = None
    elif token:
        value["token"] = sealed.encrypt(token)
    value["allowed_signers"] = None
    row.value = value
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)
    row.updated_by_label = (by or "unknown")[:255]
    session.flush()
    clear_cache()
    return git_public(session)


def git_public(session=None) -> dict:
    """What the console may see: never the token, only whether one is stored."""
    src = git_source(session)
    return {"url": redact_url(src["url"] or "") or None, "origin": src["origin"], "locked": src["locked"],
            "has_token": bool(src["token"]), "allowed_signers": src["signers"] or "",
            "signers_file": src["signers_file"], "updated_at": src["updated_at"],
            "updated_by": src["updated_by"]}


def shell_source(session=None) -> str:
    """For the root updater (`veyrs update-git-source`): NAME=base64 lines."""
    import base64

    src = git_source(session)
    from . import outbound_proxy, trust_store

    ca = None if src["ca_file"] else trust_store.ca_data()
    b64 = lambda v: base64.b64encode((v or "").encode()).decode()  # noqa: E731
    # Base64 only: the root updater reads these names and refuses any other character.
    lines = {
        "GIT_SRC_URL_B64": b64(src["url"]),
        "GIT_SRC_TOKEN_B64": b64(src["token"]),
        "GIT_SRC_CA_B64": b64(ca),
    }
    return "".join(f"{k}={v}\n" for k, v in lines.items())


def git_env(token: str | None = None) -> dict:
    """Environment for a non-interactive git that leaves no credential behind.

    The token travels as an HTTP header through GIT_CONFIG_* variables: not in
    the URL (logged, shown), not on the command line (readable in /proc).
    """
    import base64

    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "http_proxy",
                                                           "https_proxy", "no_proxy", "HTTPS_PROXY", "NO_PROXY")}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_ASKPASS": "/bin/true",
                "HOME": "/nonexistent", "GIT_CONFIG_GLOBAL": "/dev/null"})
    pairs: list[tuple[str, str]] = []
    env["GIT_ALLOW_PROTOCOL"] = "https:ssh:file:http"
    token = settings.update_git_token if token is None else token
    if token:
        basic = base64.b64encode(f"veyrs:{token}".encode()).decode()
        pairs.append(("http.extraHeader", f"Authorization: Basic {basic}"))
    ca = (settings.update_git_ca_file or "").strip()
    if ca:
        pairs.append(("http.sslCAInfo", ca))
    env["GIT_CONFIG_COUNT"] = str(len(pairs))
    for i, (k, v) in enumerate(pairs):
        env[f"GIT_CONFIG_KEY_{i}"] = k
        env[f"GIT_CONFIG_VALUE_{i}"] = v
    return env


def parse_tags(ls_remote: str) -> list[str]:
    """Release versions (vX.Y.Z tags) in `git ls-remote --tags --refs` output, newest first."""
    found = set()
    for line in (ls_remote or "").splitlines():
        parts = line.split()
        if len(parts) == 2:
            m = GIT_TAG_RE.match(parts[1])
            if m:
                found.add(m.group(1))
    return sorted(found, key=versions.version_key, reverse=True)


def _ls_remote(url: str, timeout: float, token: str | None = None) -> str:
    import tempfile

    from . import outbound_proxy, trust_store

    env = git_env(token)
    ca = None if settings.update_git_ca_file else trust_store.ca_data()
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=True) as fh:
        if ca:
            fh.write(ca)
            fh.flush()
            n = int(env["GIT_CONFIG_COUNT"])
            env[f"GIT_CONFIG_KEY_{n}"] = "http.sslCAInfo"
            env[f"GIT_CONFIG_VALUE_{n}"] = fh.name
            env["GIT_CONFIG_COUNT"] = str(n + 1)
        out = subprocess.run(["git", "ls-remote", "--tags", "--refs", "--", url, "v*"],
                             capture_output=True, text=True, timeout=timeout, env=env, check=False)
    if out.returncode != 0:
        msg = (out.stderr or out.stdout or "").strip().splitlines()
        raise RuntimeError(redact_url(msg[-1] if msg else f"git ls-remote exited {out.returncode}")[:300])
    return out.stdout


def git_versions(*, force: bool = False, url: str | None = None,
                 lister: Callable[..., str] | None = None, now: float | None = None,
                 session=None) -> dict:
    """What the configured repository offers, cached like the release check. Never raises."""
    if url is None:
        try:
            src = git_source(session)
        except Exception as exc:  # noqa: BLE001 - a status page must not 500
            src = {"url": None, "token": None, "signers": None, "signers_file": None,
                   "origin": None, "locked": False}
            log.warning("could not read the git update source: %s", exc)
    else:
        src = {"url": url, "token": None, "signers": None,
               "signers_file": _signers_file(pinned=True),
               "origin": "env", "locked": True}
    url = (src["url"] or "").strip()
    base = {"configured": bool(url), "url": redact_url(url) or None,
            "origin": src["origin"], "locked": src["locked"],
            "signed_tags_required": bool(src["signers"] or src["signers_file"]),
            "versions": [], "latest": None, "checked": False, "error": None, "cached": False}
    if not url:
        base["error"] = "no repository is configured: set it below, or VEYRS_UPDATE_GIT_URL in .env"
        return base
    if lister is None and shutil.which("git") is None:
        base["error"] = "git is not installed on this host"
        return base
    now = time.time() if now is None else now
    key = "git:" + url
    with _lock:
        hit = _cache.get(key)
    if hit and not force and hit[0] > now:
        return dict(hit[1], cached=True)
    try:
        tags = parse_tags(lister(url, float(GIT_TIMEOUT_SECONDS)) if lister is not None
                          else _ls_remote(url, float(GIT_TIMEOUT_SECONDS), src["token"]))
        result = dict(base, checked=True, versions=tags[:20], latest=tags[0] if tags else None,
                      checked_at=_now_iso())
        if not tags:
            result["error"] = "the repository has no vX.Y.Z tag"
        ttl = CACHE_TTL_SECONDS
    except Exception as exc:  # noqa: BLE001 - reported, never raised
        log.warning("git ls-remote of %s failed: %s", redact_url(url), exc)
        result = dict(base, checked_at=_now_iso(), error=f"{type(exc).__name__}: {str(exc)[:200]}")
        ttl = FAILURE_TTL_SECONDS
    with _lock:
        _cache[key] = (now + ttl, result)
    return dict(result, cached=False)


def _can_apply_git(mode: str, git: dict, current: str, pending: list[str], spool: Path,
                   method: str) -> tuple[bool, str]:
    target = git.get("latest")
    if not method_allows(method, "git"):
        return False, _method_refusal(method, "git")
    if mode == "git":
        return False, "managed by git deploy: this installation is a git checkout"
    if mode == "docker":
        return False, "a Docker installation is updated on the host with images, not from a source tree"
    if mode != "native":
        return False, "the install mode could not be determined"
    if not git.get("configured"):
        return False, git.get("error") or "no repository is configured"
    if not git.get("checked") or not target:
        return False, f"the repository could not be read: {git.get('error') or 'unknown error'}"
    if versions.compare(target, current) <= 0:
        return False, f"the repository's newest tag v{target} is not newer than the installed {current}"
    if not backup_configured():
        return False, ("no pre-update backup is configured and the database is not on this host "
                       "(BACKUP_DSN, VEYRS_UPDATE_PRE_HOOK, or VEYRS_UPDATE_SKIP_BACKUP=1)")
    if pending:
        return False, "an update request is already queued for the updater"
    if not spool.is_dir() or not os.access(spool, os.W_OK):
        return False, f"the update spool {spool} is not writable: the veyrs-updater units are not installed"
    return True, f"tag v{target} can be fetched and applied by the root updater"


# ------------------------------------------------------------- spool ---
def _spool(spool: Path | str | None) -> Path:
    return Path(spool or settings.update_spool)


def pending_requests(spool: Path | str | None = None) -> list[str]:
    d = _spool(spool)
    try:
        return sorted(p.name for p in d.glob("*.json") if p.is_file())
    except OSError:
        return []


#: Hosts scripts/backup.sh treats as "the database is here" (peer-auth dump).
_LOCAL_DB_HOSTS = frozenset({"", "localhost", "127.0.0.1", "::1"})


def default_backup_hook(root: Path | str | None = None) -> Path | None:
    """scripts/backup.sh when the database is on this host, else None.

    The updater (`db_is_local` in scripts/veyrs-updater.sh) makes the same
    choice when no hook, BACKUP_DSN or skip is configured, so a native install
    with a local database can update from the console out of the box.
    """
    hook = (Path(root) if root is not None else INSTALL_ROOT) / "scripts" / "backup.sh"
    try:
        host = make_url(settings.database_url).host or ""
    except Exception:  # noqa: BLE001 - an unparsable URL is simply "not local"
        return None
    if host.strip("[]") in _LOCAL_DB_HOSTS and hook.is_file():
        return hook
    return None


def backup_configured() -> bool:
    # BACKUP_DSN (no VEYRS_ prefix, read by scripts/backup.sh) names a remote dump
    # route; the updater then uses backup.sh as its hook (TD-36).
    return (bool((settings.update_pre_hook or "").strip()) or bool(settings.update_skip_backup)
            or bool((os.environ.get("BACKUP_DSN") or "").strip())
            or default_backup_hook() is not None)


def docker_command(version: str | None) -> str:
    """What a Docker host runs instead: the installer, which knows the stack."""
    v = version if version and VERSION_RE.match(version) else "<X.Y.Z>"
    base = (settings.update_download_base or "").rstrip("/") or \
        "https://github.com/visionebc/veyrs/releases/download"
    return (f"curl -fsSLO {base}/v{v}/veyrs-setup.sh && "
            f"sudo bash veyrs-setup.sh --version {v}")


def _can_apply(mode: str, latest: dict, update_available: bool,
               pending: list[str], spool: Path) -> tuple[bool, str]:
    target = latest.get("version")
    if mode == "git":
        return False, ("managed by git deploy: this installation is a git checkout and is "
                       "updated by its git deploy, never from the console")
    if mode == "docker":
        return False, ("a Docker installation is updated on the host by re-running the "
                       "installer (see the command below); a container is replaced, not patched")
    if mode != "native":
        return False, "the install mode could not be determined (no install.sh in the install root)"
    if latest.get("disabled"):
        return False, latest.get("reason") or "update checks are disabled"
    if not latest.get("checked"):
        return False, f"the latest release could not be determined: {latest.get('error') or 'unknown error'}"
    if not update_available:
        return False, "this installation already runs the latest release"
    if not latest.get("signed"):
        return False, (f"release {target} carries no {SIGNATURE_ASSET}: the updater only "
                       "installs releases whose signature it can verify")
    if not backup_configured():
        return False, ("no pre-update backup is configured and the database is not on this host: "
                       "set BACKUP_DSN (in /etc/veyrs/backup.env), VEYRS_UPDATE_PRE_HOOK (an executable "
                       "of your own) or, deliberately, VEYRS_UPDATE_SKIP_BACKUP=1 in .env -- the "
                       "updater refuses otherwise")
    if pending:
        return False, "an update request is already queued for the updater"
    if not spool.is_dir() or not os.access(spool, os.W_OK):
        return False, (f"the update spool {spool} does not exist or is not writable by the API: "
                       "the veyrs-updater units are not installed (re-run install.sh)")
    return True, f"release {target} can be applied by the root updater"


def status(*, force: bool = False, root: Path | str | None = None,
           spool: Path | str | None = None, mode: str | None = None,
           method: str | None = None, session=None) -> dict:
    """Everything the console's Software update tab shows, in one answer.

    `method` is the installation's update method (`get_method`); None = the
    default, `both`. A method that excludes a source makes that source not
    applicable, with the reason, without hiding what it offers.
    """
    current = settings.version
    mode = mode or detect_mode(root)
    method = _normal_method(method) or METHOD_DEFAULT
    latest = latest_release(force=force)
    target = latest.get("version")
    update_available = bool(target) and versions.compare(target, current) > 0
    spool_path = _spool(spool)
    pending = pending_requests(spool_path)
    can_apply, reason = _can_apply(mode, latest, update_available, pending, spool_path)
    packages_ok = method_allows(method, "release")
    if can_apply and not packages_ok:
        can_apply, reason = False, _method_refusal(method, "release")
    local = local_releases()
    for item in local:
        _host_verified(item, mode)
        item["can_apply"], item["reason"] = _can_apply_local(mode, item, current, pending, spool_path)
        if item["can_apply"] and not packages_ok:
            item["can_apply"], item["reason"] = False, _method_refusal(method, item["origin"])
    git = git_versions(force=force, session=session)
    git["update_available"] = bool(git.get("latest")) and versions.compare(git["latest"], current) > 0
    git["can_apply"], git["reason"] = _can_apply_git(mode, git, current, pending, spool_path, method)
    return {
        "method": method,
        "git": git,
        "current": current,
        "update_available_any": update_available or git["update_available"],
        "latest": target,
        "published_at": latest.get("published_at"),
        "notes_url": latest.get("notes_url"),
        "signed": bool(latest.get("signed")),
        "update_available": update_available,
        "mode": mode,
        "can_apply": can_apply,
        "reason": reason,
        "command": docker_command(target) if mode == "docker" else None,
        "pending": pending,
        "local": local,
        "local_dir": (settings.update_local_dir or "").strip() or None,
        "upload_dir": str(upload_root()),
        "check": {k: latest.get(k) for k in ("checked", "disabled", "error", "checked_at", "cached")},
    }


def request_apply(*, target_version: str, requested_by: str, from_version: str | None = None,
                  spool: Path | str | None = None, source: str = "release") -> dict:
    """Write exactly ONE request file into the spool, atomically.

    The file holds the target version and who asked -- nothing secret, because
    a root process reads it and a status page echoes it. It is written under a
    dot-name and renamed into place, so `veyrs-updater.path` (PathExistsGlob
    `*.json`) never sees half a file.
    """
    if not VERSION_RE.match(target_version or ""):
        raise UpdateRefused(f"not a release version: {target_version!r}")
    if source not in SOURCES:
        raise UpdateRefused(f"not an update source: {source!r}")
    d = _spool(spool)
    if not d.is_dir():
        raise UpdateRefused(f"the update spool {d} does not exist (the updater units are not installed)")
    if pending_requests(d):
        raise UpdateRefused("an update request is already queued")
    payload = {
        "target_version": target_version,
        "from_version": from_version or settings.version,
        "requested_by": (requested_by or "unknown")[:200],
        "requested_at": _now_iso(),
        "source": source,
    }
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"request-{stamp}-{secrets.token_hex(4)}.json"
    tmp = d / f".{name}.part"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, d / name)
    except OSError as exc:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise UpdateRefused(f"could not write the request into {d}: {exc.strerror or exc}") from exc
    return {"file": name, **payload}


# ------------------------------------------------------- local releases ---
def upload_root() -> Path:
    return Path(settings.update_upload_dir) if settings.update_upload_dir else INSTALL_ROOT / "var" / "update-uploads"


def _release_dirs() -> list[tuple[str, Path]]:
    """(origin, directory) for every place a local release may sit."""
    out: list[tuple[str, Path]] = []
    up = upload_root()
    try:
        out += [("upload", d) for d in sorted(up.glob("v*")) if d.is_dir() and not d.is_symlink()]
    except OSError:
        pass
    local = (settings.update_local_dir or "").strip()
    if local:
        root = Path(local)
        try:
            if root.is_dir():
                out.append(("local", root))
                out += [("local", d) for d in sorted(root.iterdir())
                        if d.is_dir() and not d.is_symlink() and not d.name.startswith(".")]
        except OSError:
            pass
    return out


_verify_cache: dict[tuple, dict] = {}


def verify_dir(directory: Path, tgz: str, wheels: str | None,
               root: Path | str | None = None) -> dict:
    """Advisory verification of a local release with the INSTALLED key."""
    root = Path(root) if root is not None else INSTALL_ROOT
    script = root / "scripts" / "verify-release.sh"
    signers = root / "release" / "allowed_signers"
    names = ["SHA256SUMS", "SHA256SUMS.sig", "veyrs-setup.sh", tgz] + ([wheels] if wheels else [])
    try:
        stamp = tuple((n, (directory / n).stat().st_size, (directory / n).stat().st_mtime_ns)
                      for n in names if (directory / n).exists())
    except OSError:
        stamp = ()
    key = (str(directory), stamp)
    if key in _verify_cache:
        return _verify_cache[key]
    argv = [str(script), "-q", "--ignore-missing", "--require", "veyrs-setup.sh", "--require", tgz]
    if wheels:
        argv += ["--require", wheels]
    argv += ["--allowed-signers", str(signers), str(directory)]
    meaning = {0: ("signed", "signature good; every file matches the signed SHA256SUMS"),
               3: ("unsigned", "no SHA256SUMS.sig: the updater installs signed releases only"),
               4: ("bad_signature", "SHA256SUMS.sig is not by the release key this installation trusts"),
               5: ("hash_mismatch", "a file does not match the signed SHA256SUMS (incomplete copy, or altered)"),
               6: ("cannot_verify", "this host cannot verify signatures (no ssh-keygen, or no release key)")}
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=300,  # noqa: S603
                              stdin=subprocess.DEVNULL, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                                             "LC_ALL": "C"})
        state, detail = meaning.get(proc.returncode, ("error", (proc.stderr or proc.stdout).strip()[-300:]))
    except (OSError, subprocess.SubprocessError) as exc:
        state, detail = "error", f"verification could not run: {type(exc).__name__}"
    result = {"verification": state, "verification_detail": detail}
    if len(_verify_cache) > 64:
        _verify_cache.clear()
    _verify_cache[key] = result
    return result


def describe_dir(origin: str, directory: Path) -> dict | None:
    try:
        names = sorted(p.name for p in directory.iterdir() if p.is_file() and not p.is_symlink())
    except OSError:
        return None
    versions = [m.group(1) for n in names if (m := SRC_RE.match(n))]
    if len(versions) != 1:
        return None
    version = versions[0]
    tgz = f"veyrs-{version}-src.tar.gz"
    wheels = f"veyrs-{version}-wheels-x86_64.tar.gz"
    missing = [n for n in ("SHA256SUMS", "SHA256SUMS.sig", "veyrs-setup.sh") if n not in names]
    images = f"veyrs-images-{version}-amd64.tar.gz"
    item = {"origin": origin, "version": version, "path": str(directory),
            "files": names, "missing": missing, "has_wheels": wheels in names,
            "has_images": all(n in names for n in (images, f"{images}.sha256", f"{images}.sha256.sig")),
            # 0.65.1: the small (code-only) package; the host builds the images from the installed ones.
            "has_patch_from": "PATCH_FROM" in names,
            "bytes": sum((directory / n).stat().st_size for n in names)}
    if "SHA256SUMS" in names and "veyrs-setup.sh" in names:
        item.update(verify_dir(directory, tgz, wheels if wheels in names else None))
    else:
        item.update(verification="incomplete",
                    verification_detail="copy every release file: " + ", ".join(missing))
    return item


def local_releases() -> list[dict]:
    seen: set[tuple[str, str]] = set()
    out = []
    for origin, directory in _release_dirs():
        item = describe_dir(origin, directory)
        if item and (origin, item["version"]) not in seen:
            seen.add((origin, item["version"]))
            out.append(item)
    out.sort(key=lambda i: (versions.version_key(i["version"]), i["origin"]), reverse=True)
    return out


def _host_verified(item: dict, mode: str) -> dict:
    """On Docker the api image cannot check a signature (no ssh-keygen, no key
    file): `cannot_verify` there means "the host verifies it". The root
    veyrs-docker-updater checks with the INSTALLED key before anything runs and
    refuses a bad signature; this label only stops the console from calling a
    good copy unusable. Any other state (unsigned, mismatch) is left as is."""
    if mode == "docker" and item.get("verification") == "cannot_verify":
        item["verification"] = "host"
        item["verification_detail"] = ("checked on the host by veyrs-docker-updater with the installed "
                                       "release key before anything runs")
    return item


def host_updater_installed() -> bool:
    """True when the Docker host runs veyrs-docker-updater (0.56.0+ installs)."""
    return (Path(settings.update_status_dir) / HOST_UPDATER_MARKER).is_file()


def _can_apply_local(mode: str, item: dict, current: str, pending: list[str], spool: Path) -> tuple[bool, str]:
    if mode == "git":
        return False, "managed by git deploy: this installation is a git checkout"
    if mode == "docker" and not host_updater_installed():
        return False, ("a Docker installation is updated on the host: run update.sh from the "
                       f"veyrs-{item['version']}-update.tar package (from 0.56.0 on, the console can do it)")
    if mode not in ("native", "docker"):
        return False, "the install mode could not be determined"
    if versions.compare(item["version"], current) <= 0:
        return False, f"{item['version']} is not newer than the installed {current}"
    if item.get("verification") not in (("signed", "host") if mode == "docker" else ("signed",)):
        return False, item.get("verification_detail") or "not verified"
    if mode == "docker":
        if item.get("missing"):
            return False, "incomplete copy: " + ", ".join(item["missing"])
        # The host updater reads only the console's upload area, and needs the
        # images with a SIGNED checksum: they are not covered by SHA256SUMS.
        if item["origin"] != "upload":
            return False, "on Docker only an uploaded release can be applied from the console"
        if not item.get("has_images") and not item.get("has_patch_from"):
            return False, (f"a Docker update needs veyrs-images-{item['version']}-amd64.tar.gz with its "
                           f".sha256 and .sha256.sig, or the PATCH_FROM of a small package: upload the whole "
                           f"veyrs-{item['version']}-update.tar package")
    if item["origin"] == "local" and not (settings.update_local_dir or "").startswith("/"):
        return False, "VEYRS_UPDATE_LOCAL_DIR is not an absolute path"
    if mode == "native" and not backup_configured():
        return False, ("no pre-update backup is configured and the database is not on this host "
                       "(BACKUP_DSN, VEYRS_UPDATE_PRE_HOOK, or VEYRS_UPDATE_SKIP_BACKUP=1)")
    if pending:
        return False, "an update request is already queued for the updater"
    if not spool.is_dir() or not os.access(spool, os.W_OK):
        return False, f"the update spool {spool} is not writable: the veyrs-updater units are not installed"
    return True, f"{item['version']} ({item['origin']}) can be applied by the root updater"


# --------------------------------------------------------------- uploads ---
class UploadError(Exception):
    """A chunk or a finished upload the staging area refuses."""


def _incoming(upload_id: str) -> Path:
    if not re.fullmatch(r"[a-f0-9]{24}", upload_id or ""):
        raise UploadError("unknown upload")
    return upload_root() / f".incoming-{upload_id}"


def upload_start() -> str:
    root = upload_root()
    root.mkdir(parents=True, exist_ok=True)
    now = time.time()
    for old in root.glob(".incoming-*"):          # abandoned uploads
        try:
            if now - old.stat().st_mtime > UPLOAD_STALE_SECONDS:
                shutil.rmtree(old, ignore_errors=True)
        except OSError:
            pass
    upload_id = secrets.token_hex(12)
    _incoming(upload_id).mkdir(mode=0o700)
    return upload_id


def upload_chunk(upload_id: str, name: str, offset: int, total: int, data: bytes) -> dict:
    """Append one chunk. `offset` must be the bytes already received (resumable)."""
    if not (ASSET_NAME_RE.match(name or "") or BUNDLE_RE.match(name or "")):
        raise UploadError(
            f"{name!r} is not a VEYRS release file name. Upload the "
            f"veyrs-<version>-update.tar package as it was downloaded, or the "
            f"release files: SHA256SUMS, SHA256SUMS.sig, veyrs-setup.sh, "
            f"veyrs-<version>-src.tar.gz (and -wheels-x86_64.tar.gz)")
    if not (0 < total <= FILE_MAX_BYTES):
        raise UploadError("file size out of range")
    if len(data) > CHUNK_MAX_BYTES:
        raise UploadError("chunk too large")
    d = _incoming(upload_id)
    if not d.is_dir():
        raise UploadError("unknown or expired upload")
    path = d / name
    have = path.stat().st_size if path.exists() else 0
    if offset != have:
        raise UploadError(f"expected offset {have}")
    if have + len(data) > total:
        raise UploadError("more bytes than announced")
    with open(path, "ab") as fh:
        fh.write(data)
    sizes_path = d / ".sizes.json"
    sizes = json.loads(sizes_path.read_text()) if sizes_path.exists() else {}
    if sizes.get(name, total) != total:
        raise UploadError("the announced size changed")
    sizes[name] = total
    sizes_path.write_text(json.dumps(sizes))
    return {"name": name, "received": have + len(data), "total": total}


def _expand_bundle(bundle: Path, dest: Path) -> dict[str, int]:
    """Copy the release files of an offline update package into `dest`.

    Only regular files named like a release asset (`ASSET_NAME_RE`) are taken,
    at the top of the archive or under one top-level directory. update.sh and
    README.txt are skipped, and so is the Docker image bundle on a native
    install, where 300 MB of images would only fill the upload directory. A link, device, absolute path or `..` refuses the whole
    package. Nothing is trusted for coming from the package: the signature
    check that follows is the one loose files get.
    """
    import tarfile
    from pathlib import PurePosixPath

    taken: dict[str, int] = {}
    keep_images = detect_mode() == "docker"
    try:
        with tarfile.open(bundle, "r:") as tar:
            for member in tar:
                parts = [x for x in PurePosixPath(member.name).parts if x != "."]
                if member.name.startswith("/") or ".." in parts:
                    raise UploadError(f"unsafe path in {bundle.name}: {member.name!r}")
                if member.isdir():
                    continue
                if not member.isreg():
                    raise UploadError(f"{member.name!r} in {bundle.name} is not a regular file")
                if not parts or len(parts) > 2 or not ASSET_NAME_RE.match(parts[-1]):
                    continue
                name = parts[-1]
                if IMAGES_RE.match(name) and not keep_images:
                    continue
                if name in taken or (dest / name).exists():
                    raise UploadError(f"{name} is in the upload twice")
                if member.size > FILE_MAX_BYTES:
                    raise UploadError(f"{name} in {bundle.name} is too large")
                source = tar.extractfile(member)
                with open(dest / name, "xb") as out:
                    shutil.copyfileobj(source, out, 1024 * 1024)
                taken[name] = member.size
    except tarfile.TarError as exc:
        raise UploadError(f"{bundle.name} is not a readable tar archive: {exc}") from None
    if not taken:
        raise UploadError(f"{bundle.name} holds no VEYRS release file")
    return taken


def upload_finish(upload_id: str) -> dict:
    d = _incoming(upload_id)
    if not d.is_dir():
        raise UploadError("unknown or expired upload")
    sizes = json.loads((d / ".sizes.json").read_text()) if (d / ".sizes.json").exists() else {}
    for name, total in sizes.items():
        if (d / name).stat().st_size != total:
            raise UploadError(f"{name} is incomplete ({(d / name).stat().st_size} of {total} bytes)")
    for bundle in [n for n in sizes if BUNDLE_RE.match(n)]:
        sizes.update(_expand_bundle(d / bundle, d))
        (d / bundle).unlink()
        del sizes[bundle]
    versions_found = [m.group(1) for n in sizes if (m := SRC_RE.match(n))]
    if len(versions_found) != 1:
        raise UploadError("upload exactly one veyrs-<version>-src.tar.gz with its SHA256SUMS and SHA256SUMS.sig")
    version = versions_found[0]
    for n in sizes:
        m = re.match(r"^veyrs-(\d+\.\d+\.\d+)-", n)
        if m and m.group(1) != version:
            raise UploadError(f"{n} belongs to {m.group(1)}, not {version}")
    (d / ".sizes.json").unlink()
    final = upload_root() / f"v{version}"
    if final.exists():
        trash = upload_root() / f".old-{secrets.token_hex(4)}"
        final.rename(trash)
        shutil.rmtree(trash, ignore_errors=True)
    d.rename(final)
    final.chmod(0o755)
    item = describe_dir("upload", final) or {"origin": "upload", "version": version, "path": str(final)}
    return _host_verified(item, detect_mode())


def delete_upload(version: str) -> bool:
    if not VERSION_RE.match(version or ""):
        return False
    d = upload_root() / f"v{version}"
    if d.is_dir() and not d.is_symlink():
        shutil.rmtree(d)
        return True
    return False


def recent_status(limit: int = 10, status_dir: Path | str | None = None) -> list[dict]:
    """The updater's last runs, newest first. Unreadable files are reported, not fatal."""
    d = Path(status_dir or settings.update_status_dir)
    try:
        files = [p for p in d.glob("*.json") if p.is_file()]
    except OSError:
        return []
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    out: list[dict] = []
    for path in files[: max(1, limit)]:
        try:
            if path.stat().st_size > _STATUS_MAX_BYTES:
                raise ValueError("too large")
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("not an object")
        except (OSError, ValueError) as exc:
            out.append({"file": path.name, "ok": False, "error": f"unreadable status file: {exc}",
                        "steps": []})
            continue
        if data.get("kind") == "publish_https":
            continue        # a Publish HTTPS run: shown on Settings -> Web certificate
        steps = data.get("steps") if isinstance(data.get("steps"), list) else []
        out.append({
            "file": path.name,
            "id": data.get("id"),
            "ok": bool(data.get("ok")),
            "state": data.get("state"),
            "target_version": data.get("target_version"),
            "from_version": data.get("from_version"),
            "requested_by": data.get("requested_by"),
            "started_at": data.get("started_at"),
            "finished_at": data.get("finished_at"),
            "steps": [
                {"name": str(s.get("name", "")), "ok": bool(s.get("ok")),
                 "detail": str(s.get("detail", ""))[:2000], "at": s.get("at")}
                for s in steps if isinstance(s, dict)
            ][:50],
        })
    return out
