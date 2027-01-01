"""Device WRITE credentials - outside the database, unreadable by the API.

Only the responder (``python -m veyrs sentinel-responder``, unit
``veyrs-responder.service``, system user ``veyrs-responder``) ever reads them.
Sources, in order:

1. ``$CREDENTIALS_DIRECTORY/devices.json`` - systemd ``LoadCredential=``: the
   unit copies the root-owned file into a private directory only that service
   can read; no other process (the API runs as ``veyrs``) can see it;
2. ``$VEYRS_RESPONDER_CREDENTIALS`` or ``/etc/veyrs-responder/credentials.json``
   (root:root 0600 in a root 0700 directory, created by install.sh).

Format::

    {"devices": {"<credential_ref>": {"org": "<organization uuid>",
                 "base_url": "https://waf.example", "username": "...",
                 "password": "...", "vdom": "root"}}}

``org`` and ``base_url`` BIND the secret to one tenant and one address; the
responder refuses a credential whose binding does not match the device row, so
a tenant admin cannot redirect another tenant's secret. ``base_url`` must be https.

The file is REFUSED (no device is touched) when it is readable by group or
others, owned by the API user, or when the process itself runs as the API user.
Values are never logged, stored, returned by the API, or given to AI: the
responder heartbeat carries only the list of refs and the problems found.
"""
from __future__ import annotations

import json
import os
import pwd
import stat
from typing import Any, Callable

DEFAULT_PATH = "/etc/veyrs-responder/credentials.json"
CRED_NAME = "devices.json"
API_USER = os.environ.get("VEYRS_API_USER", "veyrs")


def _uid_of(user: str) -> int | None:
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError:
        return None


def _groups_of(user: str) -> set[int]:
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return set()
    import grp

    gids = {pw.pw_gid}
    for g in grp.getgrall():
        if user in g.gr_mem:
            gids.add(g.gr_gid)
    return gids


def path() -> str:
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred_dir and os.path.exists(os.path.join(cred_dir, CRED_NAME)):
        return os.path.join(cred_dir, CRED_NAME)
    return os.environ.get("VEYRS_RESPONDER_CREDENTIALS") or DEFAULT_PATH


def readable_by(st: os.stat_result, uid: int | None, gids: set[int]) -> bool:
    """Could a process with this uid / groups read a file with this stat? (root aside)."""
    mode = st.st_mode
    if uid is not None and st.st_uid == uid:
        return bool(mode & stat.S_IRUSR)
    if st.st_gid in gids:
        return bool(mode & stat.S_IRGRP)
    return bool(mode & stat.S_IROTH)


def check_file(p: str, *, api_user: str = API_USER,
               stat_fn: Callable[[str], os.stat_result] = os.stat,
               uid_of: Callable[[str], int | None] = _uid_of,
               groups_of: Callable[[str], set[int]] = _groups_of) -> list[str]:
    """Every reason this file must NOT be used. Empty list = acceptable."""
    try:
        st = stat_fn(p)
    except FileNotFoundError:
        return [f"credentials file {p} does not exist"]
    except PermissionError:
        return [f"credentials file {p} cannot be read by this process"]
    problems = []
    if not stat.S_ISREG(st.st_mode):
        problems.append(f"{p} is not a regular file")
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        problems.append(f"{p} is accessible to group or others (mode "
                        f"{stat.S_IMODE(st.st_mode):04o}; it must be 0600 or 0400)")
    api_uid = uid_of(api_user)
    if api_uid is not None and st.st_uid == api_uid:
        problems.append(f"{p} is owned by the API user '{api_user}'")
    if api_uid is not None and readable_by(st, api_uid, groups_of(api_user)):
        problems.append(f"the API user '{api_user}' could read {p}")
    return problems


def process_problems(*, api_user: str = API_USER, euid: int | None = None,
                     uid_of: Callable[[str], int | None] = _uid_of) -> list[str]:
    """The responder must never run as the API user."""
    euid = os.geteuid() if euid is None else euid
    api_uid = uid_of(api_user)
    if api_uid is not None and euid == api_uid:
        return [f"the responder is running as the API user '{api_user}'; it must run as "
                "'veyrs-responder' (veyrs-responder.service)"]
    return []


def run_as() -> str:
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return str(os.geteuid())


def load(p: str | None = None, **kw: Any) -> tuple[dict, list[str]]:
    """({credential_ref: secret dict}, problems). Nothing is returned if anything is wrong."""
    p = p or path()
    problems = process_problems(**{k: v for k, v in kw.items() if k in ("api_user", "euid",
                                                                         "uid_of")})
    problems += check_file(p, **{k: v for k, v in kw.items() if k in (
        "api_user", "stat_fn", "uid_of", "groups_of")})
    if problems:
        return {}, problems
    try:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        return {}, [f"credentials file {p} could not be parsed ({type(exc).__name__})"]
    devices = (data or {}).get("devices") if isinstance(data, dict) else None
    if not isinstance(devices, dict):
        return {}, [f"credentials file {p} has no 'devices' object"]
    clean = {str(k): v for k, v in devices.items() if isinstance(v, dict)}
    return clean, []
