"""Background jobs (0.68.0): every write the console makes runs as a job.

The console sends each POST / PUT / PATCH / DELETE with
``Prefer: respond-async`` (RFC 7240). `BackgroundJobMiddleware` then:

1. records a ``background_jobs`` row (queued) for the signed-in person;
2. answers **202** at once with the job id -- no request is held open while
   a NetBox of 22,000 devices is read, so neither nginx nor the client waits
   on it;
3. runs the very same request (same route, same permissions, same audit)
   in the background of the same process, and stores the response;
4. the console polls ``GET /background-jobs/{id}`` and, once finished,
   fetches ``GET /background-jobs/{id}/result``: the original response,
   replayed with its status code -- so every screen behaves as before.

A request WITHOUT the preference (agents, API keys, scripts, the installer)
runs exactly as it always did. Never a job: ``/auth/*`` (they create or end
the session a job needs), the jobs API itself, and the routes that answer with
a secret shown once (`SECRET_ROUTES`): a job stores its response.

**Stopping a job** is cooperative. ``POST /background-jobs/{id}/cancel`` sets
``cancel_requested``; the process running it notices within
`HEARTBEAT_SECONDS` and the next `checkpoint()` -- called once per NetBox
page, every few hundred staged records, every imported team -- raises
`JobCancelled`. Nothing the request did is committed: the request's session
is rolled back exactly as for any other error. A step with no checkpoint (one
long HTTP call) finishes first, then the job stops.

A process that dies (restart, update) stops writing the heartbeat; its jobs
read ``interrupted`` after `STALE_SECONDS`.
"""
from __future__ import annotations

import asyncio
import contextvars
import datetime as dt
import json
import logging
import re
import socket
import uuid
from typing import Any, Callable

from starlette.concurrency import run_in_threadpool
from starlette.routing import Match

log = logging.getLogger("veyrs.background_jobs")

ASYNC_PREFERENCE = "respond-async"
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
#: Below the API prefix. These never become jobs.
SYNC_PREFIXES = ("/auth/", "/auth?", "/background-jobs")
#: Below the API prefix: routes whose answer carries a secret shown once (agent
#: and pairing tokens, API keys, webhook and feed secrets). Never jobs either,
#: because a job keeps its response in clear. Also run by PostgreSQL
#: (`forget_secret_results`): only syntax both regex engines share.
SECRET_ROUTES = re.compile(
    r"/(agents(/[^/?]+/rotate-token)?|api-keys|satom-link(/code)?"
    r"|integrations/connectors/[^/?]+/inbound-secret|soar/webhooks(/[^/?]+/rotate)?"
    r"|sentinel/feed/rotate|notifications/webhooks(/[^/?]+/secret)?)/?([?]|$)")
#: A body larger than this (or of unknown length) runs as an ordinary request.
MAX_BODY = 64 * 1024 * 1024
#: A response larger than this is not kept (the job still records its outcome).
MAX_RESULT = 20 * 1024 * 1024
HEARTBEAT_SECONDS = 3
STALE_SECONDS = 60
KEEP_DAYS = 14
NODE = socket.gethostname()[:255]


class JobCancelled(BaseException):
    """Raised by `checkpoint()` in a job somebody stopped.

    BaseException, not Exception: the `except Exception` blocks of the code it
    interrupts must not turn a stop into "failed" and carry on."""


class _Local:
    """What this process knows about a job it is running."""

    __slots__ = ("id", "org", "cancelled", "progress")

    def __init__(self, job_id: uuid.UUID, org: uuid.UUID) -> None:
        self.id, self.org, self.cancelled, self.progress = job_id, org, False, None


_current: contextvars.ContextVar[_Local | None] = contextvars.ContextVar(
    "veyrs_background_job", default=None)
#: Jobs this process runs: what the heartbeat writes and the cancel poll reads.
_RUNNING: dict[uuid.UUID, _Local] = {}
_TASKS: set[asyncio.Task] = set()
_ticker: asyncio.Task | None = None


def checkpoint(progress: str | None = None) -> None:
    """Where a running job may be stopped, and may say how far it got.
    Costs nothing outside a job (CLI, timers, a request without the preference)."""
    job = _current.get()
    if job is None:
        return
    if progress is not None:
        job.progress = progress[:500]
    if job.cancelled:
        raise JobCancelled()


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _is_cancel(exc: BaseException) -> bool:
    if isinstance(exc, (JobCancelled, asyncio.CancelledError)):
        return True
    inner = getattr(exc, "exceptions", None)   # an exception group from a task group
    return bool(inner) and all(_is_cancel(e) for e in inner)


# --------------------------------------------------------------------------
# Database (sync; called through the thread pool)
# --------------------------------------------------------------------------
def _create(org: uuid.UUID, user_id: uuid.UUID, method: str, path: str, title: str) -> uuid.UUID:
    from sqlalchemy import delete

    from ..db import SessionLocal, set_tenant
    from ..models.background_jobs import BACKGROUND_JOB_ACTIVE, BackgroundJob
    from ..models.tenancy import User

    now = _now()
    with SessionLocal() as session:
        set_tenant(session, org)
        user = session.get(User, user_id)
        session.execute(delete(BackgroundJob).where(
            BackgroundJob.created_at < now - dt.timedelta(days=KEEP_DAYS),
            BackgroundJob.status.notin_(BACKGROUND_JOB_ACTIVE)))
        job = BackgroundJob(organization_id=org, requested_by_id=user_id,
                            requested_by_label=user.email if user else None,
                            method=method, path=path[:500], title=title[:255],
                            status="queued", heartbeat_at=now, node=NODE)
        session.add(job)
        session.commit()
        return job.id


def _update(local: _Local, **values: Any) -> None:
    from sqlalchemy import update

    from ..db import SessionLocal, set_tenant
    from ..models.background_jobs import BackgroundJob

    with SessionLocal() as session:
        set_tenant(session, local.org)
        session.execute(update(BackgroundJob).where(BackgroundJob.id == local.id).values(**values))
        session.commit()


def _heartbeat(jobs: list[_Local]) -> set[uuid.UUID]:
    """Write heartbeat + progress of every local job; return the ids somebody stopped."""
    from sqlalchemy import select, update

    from ..db import SessionLocal, set_tenant
    from ..models.background_jobs import BackgroundJob

    stopped: set[uuid.UUID] = set()
    now = _now()
    for org in {j.org for j in jobs}:
        mine = [j for j in jobs if j.org == org]
        with SessionLocal() as session:
            set_tenant(session, org)
            for j in mine:
                session.execute(update(BackgroundJob).where(BackgroundJob.id == j.id)
                                .values(heartbeat_at=now, progress=j.progress))
            stopped.update(session.execute(select(BackgroundJob.id).where(
                BackgroundJob.id.in_([j.id for j in mine]),
                BackgroundJob.cancel_requested.is_(True))).scalars())
            session.commit()
    return stopped


def request_stop(job_id: uuid.UUID) -> None:
    """Same process: stop at the next checkpoint without waiting for the poll."""
    local = _RUNNING.get(job_id)
    if local is not None:
        local.cancelled = True


async def _tick_forever() -> None:
    while True:
        await asyncio.sleep(HEARTBEAT_SECONDS)
        jobs = list(_RUNNING.values())
        if not jobs:
            continue
        try:
            for job_id in await run_in_threadpool(_heartbeat, jobs):
                request_stop(job_id)
        except Exception:  # noqa: BLE001 - a missed heartbeat must not kill the ticker
            log.exception("background job heartbeat failed")


def _ensure_ticker() -> None:
    global _ticker
    if _ticker is None or _ticker.done():
        _ticker = asyncio.get_running_loop().create_task(_tick_forever())


# --------------------------------------------------------------------------
# The middleware
# --------------------------------------------------------------------------
def _header(scope, name: bytes) -> str:
    for key, value in scope.get("headers") or ():
        if key.lower() == name:
            return value.decode("latin-1")
    return ""


def _claims(scope) -> dict[str, Any] | None:
    from ..security.auth import AuthError, decode_access_token

    auth = _header(scope, b"authorization")
    if not auth.lower().startswith("bearer "):
        return None
    try:
        claims = decode_access_token(auth[7:].strip())
        uuid.UUID(str(claims["sub"]))
        uuid.UUID(str(claims["org"]))
    except (AuthError, KeyError, ValueError):
        return None   # the request itself will answer 401
    return None if claims.get("scp") else claims


def _principal_ok(scope) -> bool:
    """The same checks `get_principal` makes (SEC-07): user active, token
    version current (not logged out), organization active.
    A signature alone must not create a job row or buffer a body."""
    from fastapi import HTTPException

    from ..db import SessionLocal
    from ..security.deps import _principal_from_jwt

    with SessionLocal() as session:
        try:
            _principal_from_jwt(session, _header(scope, b"authorization")[7:].strip())
        except HTTPException:
            return False
    return True


def _error_of(status: int, body: bytes) -> str | None:
    if status < 400:
        return None
    try:
        detail = json.loads(body or b"{}").get("detail")
    except (ValueError, AttributeError):
        detail = None
    if isinstance(detail, dict):
        detail = detail.get("message") or json.dumps(detail)[:500]
    elif isinstance(detail, list):
        detail = "; ".join(str(d.get("msg", d)) if isinstance(d, dict) else str(d) for d in detail)
    return (str(detail) if detail else f"HTTP {status}")[:2000]


class BackgroundJobMiddleware:
    """See the module docstring. `routes` lists the app's routes (for the title)."""

    def __init__(self, app, api_prefix: str, routes: Callable[[], list]) -> None:
        self.app, self.prefix, self.routes = app, api_prefix.rstrip("/"), routes

    def _wanted(self, scope) -> bool:
        if scope.get("type") != "http" or scope.get("method") not in WRITE_METHODS:
            return False
        path = scope.get("path", "")
        if not path.startswith(self.prefix + "/"):
            return False
        below = path[len(self.prefix):]
        if below.startswith(SYNC_PREFIXES) or SECRET_ROUTES.match(below):
            return False
        if ASYNC_PREFERENCE not in _header(scope, b"prefer").lower():
            return False
        if _header(scope, b"transfer-encoding"):
            return False
        length = _header(scope, b"content-length") or "0"
        return length.isdigit() and int(length) <= MAX_BODY

    def _title(self, scope) -> str:
        for route in self.routes():
            try:
                match, _ = route.matches(scope)
            except Exception:  # noqa: BLE001 - a route that cannot match is not this one
                continue
            if match == Match.FULL:
                summary = getattr(route, "summary", None)
                if summary:
                    return summary
                name = getattr(route, "name", "") or ""
                if name:
                    return name.replace("_", " ").capitalize()
        return f"{scope['method']} {scope['path'][len(self.prefix):]}"

    async def __call__(self, scope, receive, send) -> None:
        if not self._wanted(scope):
            await self.app(scope, receive, send)
            return
        claims = _claims(scope)
        if claims is None or not await run_in_threadpool(_principal_ok, scope):
            await self.app(scope, receive, send)   # the request itself answers 401
            return
        chunks, more = [], True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunks.append(message.get("body", b""))
            more = message.get("more_body", False)
        body = b"".join(chunks)

        org, user_id = uuid.UUID(str(claims["org"])), uuid.UUID(str(claims["sub"]))
        path = scope["path"] + (("?" + scope["query_string"].decode("latin-1"))
                                if scope.get("query_string") else "")
        title = self._title(scope)
        job_id = await run_in_threadpool(_create, org, user_id, scope["method"], path, title)
        local = _Local(job_id, org)
        _RUNNING[job_id] = local
        task = asyncio.get_running_loop().create_task(self._run(dict(scope), body, local))
        _TASKS.add(task)
        task.add_done_callback(_TASKS.discard)
        _ensure_ticker()

        payload = json.dumps({"job_id": str(job_id), "status": "queued", "title": title}).encode()
        await send({"type": "http.response.start", "status": 202, "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode()),
            (b"preference-applied", ASYNC_PREFERENCE.encode()),
            (b"location", f"{self.prefix}/background-jobs/{job_id}".encode()),
        ]})
        await send({"type": "http.response.body", "body": payload})

    async def _run(self, scope, body: bytes, local: _Local) -> None:
        delivered = False

        async def receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            await asyncio.Event().wait()   # a job has no client connection to lose

        start: dict[str, Any] = {}
        out: list[bytes] = []
        size = 0

        async def send(message):
            nonlocal size
            if message["type"] == "http.response.start":
                start.update(message)
            elif message["type"] == "http.response.body":
                chunk = message.get("body", b"")
                size += len(chunk)
                if size <= MAX_RESULT:
                    out.append(chunk)

        token = _current.set(local)
        values: dict[str, Any]
        try:
            await run_in_threadpool(_update, local, status="running", started_at=_now(),
                                    heartbeat_at=_now(), node=NODE)
            await self.app(scope, receive, send)
            code = int(start.get("status") or 500)
            result = b"".join(out)
            ctype = next((v.decode("latin-1") for k, v in start.get("headers") or ()
                          if k.lower() == b"content-type"), None)
            values = {"status": "succeeded" if code < 400 else "failed", "http_status": code,
                      "result_type": (ctype or "")[:120] or None,
                      "result_body": result if size <= MAX_RESULT else None,
                      "error": _error_of(code, result) if size <= MAX_RESULT
                               else ("the response was too large to keep" if code < 400
                                     else f"HTTP {code}")}
        except BaseException as exc:  # noqa: BLE001 - every outcome is recorded
            if _is_cancel(exc):
                values = {"status": "cancelled", "error": "stopped before it finished; "
                                                          "nothing it did was saved"}
            elif isinstance(exc, Exception):
                log.exception("background job %s failed", local.id)
                values = {"status": "failed", "http_status": 500,
                          "error": f"internal error ({type(exc).__name__})"}
            else:
                raise
        finally:
            _current.reset(token)
            _RUNNING.pop(local.id, None)
        values.update(finished_at=_now(), heartbeat_at=_now(), progress=local.progress)
        try:
            await run_in_threadpool(_update, local, **values)
        except Exception:  # noqa: BLE001 - the outcome is lost, the process is not
            log.exception("could not record the outcome of background job %s", local.id)


def expire_stale(session) -> int:
    """Active jobs whose process stopped writing the heartbeat -> `interrupted`.
    Runs on the caller's (tenant-bound) session; the caller commits."""
    from sqlalchemy import update

    from ..models.background_jobs import BACKGROUND_JOB_ACTIVE, BackgroundJob

    limit = _now() - dt.timedelta(seconds=STALE_SECONDS)
    result = session.execute(update(BackgroundJob).where(
        BackgroundJob.status.in_(BACKGROUND_JOB_ACTIVE),
        BackgroundJob.heartbeat_at < limit,
    ).values(status="interrupted", finished_at=_now(),
             error="the process running it stopped before it finished: "
                   "a restart, an update, or the server ran out of memory"))
    return result.rowcount or 0


def forget_secret_results() -> int:
    """Blank the stored responses of `SECRET_ROUTES`, kept in clear until 0.121.
    Run by `init-db`, so by every update; finds nothing the second time."""
    from sqlalchemy import select, update

    from ..config import settings
    from ..db import SessionLocal, set_tenant
    from ..models.background_jobs import BackgroundJob
    from ..models.tenancy import Organization

    pattern = "^" + re.escape(settings.api_prefix.rstrip("/")) + SECRET_ROUTES.pattern
    blanked = 0
    with SessionLocal() as session:
        for org_id in session.execute(select(Organization.id)).scalars().all():
            set_tenant(session, org_id)
            blanked += session.execute(update(BackgroundJob).where(
                BackgroundJob.organization_id == org_id, BackgroundJob.result_body.is_not(None),
                BackgroundJob.path.regexp_match(pattern),
            ).values(result_body=None).execution_options(synchronize_session=False)).rowcount or 0
            session.commit()
    return blanked
