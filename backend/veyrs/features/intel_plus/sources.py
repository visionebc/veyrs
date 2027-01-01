"""The intel_plus sources: registry, configuration, scheduling, runs, health.

Each source has source attribution (its key is stored on every row it
writes), a schedule (interval, enable switch), in-run retries with backoff
(`http.get`), backoff ACROSS runs after failures (a failing source is retried
at 1 h, 2 h, 4 h ... capped at its interval rather than hammered every tick),
error recording (every run is a `feed_runs` row, failed ones carry the error),
a last-sync status, a freshness indicator and reliability tracking (success
rate and staleness over the last 30 days).

Offline tolerance: a failure records the run and changes nothing else; stored
intelligence is never deleted because a source could not be reached.

Configuration is installation-wide (the corpus is shared by every tenant):
`installation_settings['intel_plus']` = {"sources": {key: {enabled,
interval_minutes, options}}, "credentials": {name: <encrypted>},
"requested": {key: iso}, "recompute_watermark": iso}.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import json
import logging
from typing import Any, Callable
from urllib.parse import quote

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from ...config import settings
from ...models import FeedRun
from ...models.web_tls import InstallationSetting
from ...security import secrets
from ...services import net_guard
from . import http, parsers, store
from .models import IntelAdvisory, IntelExploitRef

log = logging.getLogger("veyrs.intel_plus")
UTC = dt.timezone.utc
SETTINGS_KEY = "intel_plus"
MIN_INTERVAL = 60
MAX_INTERVAL = 43200
RELIABILITY_DAYS = 30
#: A run still "running" after this long died with its process.
STUCK_AFTER = dt.timedelta(hours=6)


class NotConfigured(http.SourceError):
    """The source needs a credential nobody configured. Not a failure."""


@dataclasses.dataclass(frozen=True)
class SourceSpec:
    key: str
    label: str
    publisher: str
    category: str               # advisory | package | exploit | exploitation | vendor
    description: str
    default_interval: int       # minutes
    default_enabled: bool = True
    credential: str | None = None
    credential_required: bool = False
    defaults: dict = dataclasses.field(default_factory=dict)
    sync: Callable | None = None
    table: str = "advisories"   # where its items are counted


@dataclasses.dataclass
class Context:
    session: Session
    http: Any
    spec: SourceSpec
    options: dict
    credential: str | None
    watermark: str | None
    last_details: dict
    now: dt.datetime
    touched: list = dataclasses.field(default_factory=list)
    new_watermark: str | None = None


# --------------------------------------------------------------------------
# installation settings
# --------------------------------------------------------------------------


def _row(session: Session) -> InstallationSetting | None:
    return session.get(InstallationSetting, SETTINGS_KEY)


def settings_block(session: Session) -> dict:
    row = _row(session)
    return dict(row.value or {}) if row is not None else {}


def save_block(session: Session, block: dict, *, actor_label: str | None = None) -> None:
    row = _row(session)
    if row is None:
        row = InstallationSetting(key=SETTINGS_KEY, value={})
        session.add(row)
    row.value = json.loads(json.dumps(block, default=str))  # reassign: JSONB change tracking
    row.updated_at = dt.datetime.now(UTC)
    if actor_label:
        row.updated_by_label = actor_label[:255]
    session.flush()


def config(session: Session, spec: SourceSpec, block: dict | None = None) -> dict:
    block = settings_block(session) if block is None else block
    mine = ((block.get("sources") or {}).get(spec.key) or {})
    options = {**spec.defaults, **(mine.get("options") or {})}
    interval = int(mine.get("interval_minutes") or spec.default_interval)
    return {"enabled": bool(mine.get("enabled", spec.default_enabled)),
            "interval_minutes": max(MIN_INTERVAL, min(MAX_INTERVAL, interval)),
            "options": options, "explicit": bool(mine)}


def set_config(session: Session, key: str, *, enabled: bool | None = None,
               interval_minutes: int | None = None, options: dict | None = None,
               actor_label: str | None = None) -> dict:
    spec = get(key)
    if interval_minutes is not None and not MIN_INTERVAL <= interval_minutes <= MAX_INTERVAL:
        raise ValueError(f"interval must be between {MIN_INTERVAL} and {MAX_INTERVAL} minutes")
    unknown = sorted(set(options or {}) - set(spec.defaults))
    if unknown:
        raise ValueError(f"unknown option(s) for {key}: {', '.join(unknown)}; "
                         f"known: {', '.join(sorted(spec.defaults)) or 'none'}")
    for name, value in (options or {}).items():
        default = spec.defaults[name]
        if isinstance(default, bool) != isinstance(value, bool) or (
                not isinstance(default, bool) and type(default) is not type(value)
                and not (isinstance(default, (int, float)) and isinstance(value, (int, float)))):
            raise ValueError(f"{key}.{name} must be a {type(default).__name__}")
        if isinstance(default, str) and name.endswith("url"):
            if not value.startswith(("https://", "http://")):
                raise ValueError(f"{key}.{name} must be an http(s) URL")
    block = settings_block(session)
    sources = dict(block.get("sources") or {})
    mine = dict(sources.get(key) or {})
    if enabled is not None:
        mine["enabled"] = bool(enabled)
    if interval_minutes is not None:
        mine["interval_minutes"] = int(interval_minutes)
    if options:
        before = {**spec.defaults, **(mine.get("options") or {})}
        # The credential has its own form and endpoint, so it is removed there first.
        _, origin = credential(session, spec.credential, block)
        if origin and any(not net_guard.same_origin(before[k], v) for k, v in options.items()
                          if k.endswith("url")):
            raise ValueError("the credential of this source comes from the server's environment and was "
                             "set for the address it has now: remove it there to use another address"
                             if origin == "environment" else
                             "the address changed: clear the credential, save the address, then enter "
                             "the credential again")
        mine["options"] = {**(mine.get("options") or {}), **options}
    sources[key] = mine
    block["sources"] = sources
    save_block(session, block, actor_label=actor_label)
    return config(session, spec, block)


#: Credentials from the environment win over a stored one (read at call time).
ENV_CREDENTIAL: dict[str, Callable[[], str]] = {
    "github": lambda: settings.github_advisory_token,
    "vulncheck": lambda: settings.vulncheck_api_key,
}


def credential(session: Session, name: str | None, block: dict | None = None) -> tuple[str | None, str | None]:
    """(value, origin) where origin is environment | stored | None. Never logged."""
    if not name:
        return None, None
    env = ENV_CREDENTIAL[name]() or ""
    if env:
        return env, "environment"
    block = settings_block(session) if block is None else block
    stored = (block.get("credentials") or {}).get(name)
    if stored:
        value = secrets.try_decrypt(stored)
        if value:
            return value, "stored"
    return None, None


def set_credential(session: Session, name: str, value: str | None, *,
                   actor_label: str | None = None) -> None:
    if name not in ENV_CREDENTIAL:
        raise ValueError(f"unknown credential {name!r}")
    block = settings_block(session)
    creds = dict(block.get("credentials") or {})
    if value:
        creds[name] = secrets.encrypt(value)
    else:
        creds.pop(name, None)
    block["credentials"] = creds
    save_block(session, block, actor_label=actor_label)


def request_sync(session: Session, key: str, *, actor_label: str | None = None) -> str:
    get(key)
    block = settings_block(session)
    requested = dict(block.get("requested") or {})
    at = dt.datetime.now(UTC).isoformat()
    requested[key] = at
    block["requested"] = requested
    save_block(session, block, actor_label=actor_label)
    return at


def take_requests(session: Session) -> list[str]:
    block = settings_block(session)
    requested = list((block.get("requested") or {}).keys())
    if requested:
        block["requested"] = {}
        save_block(session, block)
        session.commit()
    return [k for k in requested if k in REGISTRY]


# --------------------------------------------------------------------------
# runs and health
# --------------------------------------------------------------------------


def _aware(value: dt.datetime | None) -> dt.datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def runs(session: Session, key: str, *, days: int = RELIABILITY_DAYS,
         now: dt.datetime | None = None, limit: int = 500) -> list[FeedRun]:
    now = now or dt.datetime.now(UTC)
    return list(session.execute(
        select(FeedRun).where(FeedRun.feed == key,
                              FeedRun.started_at >= now - dt.timedelta(days=days))
        .order_by(FeedRun.started_at.desc()).limit(limit)
    ).scalars())


def _summary(session: Session, key: str, now: dt.datetime) -> dict:
    rows = runs(session, key, now=now)
    finished = [r for r in rows if r.status in ("succeeded", "failed")]
    last_success = next((r for r in rows if r.status == "succeeded"), None)
    if last_success is None:  # older than the window
        last_success = session.execute(
            select(FeedRun).where(FeedRun.feed == key, FeedRun.status == "succeeded")
            .order_by(FeedRun.started_at.desc()).limit(1)).scalars().first()
    consecutive = 0
    for r in finished:
        if r.status != "failed":
            break
        consecutive += 1
    return {"runs": rows, "finished": finished, "last": rows[0] if rows else None,
            "last_success": last_success, "consecutive_failures": consecutive}


def decide(session: Session, spec: SourceSpec, *, now: dt.datetime | None = None,
           force: bool = False, block: dict | None = None) -> dict:
    now = now or dt.datetime.now(UTC)
    block = settings_block(session) if block is None else block
    cfg = config(session, spec, block)
    if not cfg["enabled"]:
        return {"source": spec.key, "due": False, "reason": "disabled"}
    if spec.credential_required and credential(session, spec.credential, block)[0] is None:
        return {"source": spec.key, "due": False, "reason": "not configured (needs a credential)"}
    if force:
        return {"source": spec.key, "due": True, "reason": "forced"}
    summary = _summary(session, spec.key, now)
    last_ok = summary["last_success"]
    finished = _aware(last_ok.finished_at or last_ok.started_at) if last_ok else None
    if finished is not None:
        elapsed = (now - finished).total_seconds() / 60.0
        if elapsed < cfg["interval_minutes"]:
            return {"source": spec.key, "due": False,
                    "reason": f"{int(elapsed)} min since last success, interval "
                              f"{cfg['interval_minutes']} min"}
    failures = summary["consecutive_failures"]
    if failures and summary["last"] is not None:
        backoff = min(cfg["interval_minutes"], 60 * 2 ** (failures - 1))
        since = (now - _aware(summary["last"].started_at)).total_seconds() / 60.0
        if since < backoff:
            return {"source": spec.key, "due": False,
                    "reason": f"backing off after {failures} failure(s): next try in "
                              f"{int(backoff - since)} min"}
    return {"source": spec.key, "due": True,
            "reason": "never completed successfully" if finished is None else "interval elapsed"}


def item_counts(session: Session) -> dict[str, int]:
    """Stored items per source: advisories plus exploit/exploitation references."""
    out: dict[str, int] = {}
    for model in (IntelAdvisory, IntelExploitRef):
        for source, count in session.execute(
                select(model.source, func.count()).group_by(model.source)).all():
            out[source] = out.get(source, 0) + int(count)
    return out


def health(session: Session, spec: SourceSpec, *, now: dt.datetime | None = None,
           block: dict | None = None, counts: dict | None = None) -> dict:
    now = now or dt.datetime.now(UTC)
    block = settings_block(session) if block is None else block
    cfg = config(session, spec, block)
    _, origin = credential(session, spec.credential, block)
    summary = _summary(session, spec.key, now)
    finished = summary["finished"]
    succeeded = sum(1 for r in finished if r.status == "succeeded")
    failed = len(finished) - succeeded
    last, last_ok = summary["last"], summary["last_success"]
    last_ok_at = _aware(last_ok.finished_at or last_ok.started_at) if last_ok else None
    age_h = round((now - last_ok_at).total_seconds() / 3600.0, 1) if last_ok_at else None
    interval_h = cfg["interval_minutes"] / 60.0
    if age_h is None:
        freshness = "never"
    elif age_h <= interval_h * 1.5 + 1:
        freshness = "fresh"
    elif age_h <= interval_h * 3 + 1:
        freshness = "aging"
    else:
        freshness = "stale"
    if not cfg["enabled"]:
        status = "disabled"
    elif spec.credential_required and origin is None:
        status = "not_configured"
    elif last is None:
        status = "never_run"
    elif last.status == "running":
        status = "running"
    elif last.status == "failed":
        status = "failing"
    else:
        status = "ok"
    rate = round(succeeded / len(finished), 3) if finished else None
    if rate is None:
        grade = None
    elif rate >= 0.95 and freshness == "fresh":
        grade = "good"
    elif rate >= 0.75 and freshness in ("fresh", "aging"):
        grade = "fair"
    else:
        grade = "poor"
    last_error = next((r for r in summary["runs"] if r.status == "failed"), None)
    counts = item_counts(session) if counts is None else counts
    return {
        "key": spec.key, "label": spec.label, "publisher": spec.publisher,
        "category": spec.category, "description": spec.description,
        "enabled": cfg["enabled"], "interval_minutes": cfg["interval_minutes"],
        "options": cfg["options"], "explicit": cfg["explicit"],
        "credential": {"name": spec.credential, "required": spec.credential_required,
                       "configured": origin is not None, "origin": origin}
        if spec.credential else None,
        "status": status,
        "last_attempt_at": _aware(last.started_at).isoformat() if last else None,
        "last_status": last.status if last else None,
        "last_success_at": last_ok_at.isoformat() if last_ok_at else None,
        "last_records": (last_ok.records_seen if last_ok else None),
        "last_error": last_error.error if last_error else None,
        "last_error_at": _aware(last_error.started_at).isoformat() if last_error else None,
        "freshness": freshness, "age_hours": age_h,
        "reliability": {"window_days": RELIABILITY_DAYS, "attempts": len(finished),
                        "succeeded": succeeded, "failed": failed, "success_rate": rate,
                        "consecutive_failures": summary["consecutive_failures"],
                        "grade": grade},
        "items": counts.get(spec.key, 0),
        "due": decide(session, spec, now=now, block=block),
    }


def all_health(session: Session, *, now: dt.datetime | None = None) -> list[dict]:
    block = settings_block(session)
    counts = item_counts(session)
    return [health(session, spec, now=now, block=block, counts=counts)
            for spec in REGISTRY.values()]


# --------------------------------------------------------------------------
# running one source
# --------------------------------------------------------------------------


def _reap_stuck(session: Session, key: str, now: dt.datetime) -> None:
    for run in session.execute(
            select(FeedRun).where(FeedRun.feed == key, FeedRun.status == "running",
                                  FeedRun.started_at < now - STUCK_AFTER)).scalars():
        run.status, run.finished_at = "failed", now
        run.error = "interrupted: the process running this source ended before it finished"
    session.commit()


def run_source(session: Session, key: str, *, http_client: Any = None,
               now: dt.datetime | None = None) -> dict:
    """Run one source now (whether or not it is due). Returns the run summary.

    Holds `pg_try_advisory_lock` on a dedicated connection: the hourly tick and
    the minute job can both reach a source, only one of them runs it.
    """
    from ...db import engine

    spec = get(key)
    now = now or dt.datetime.now(UTC)
    with engine.connect() as lock_conn:
        got = lock_conn.execute(text("SELECT pg_try_advisory_lock(hashtext(:k))"),
                                {"k": "veyrs-intel-source:" + key}).scalar()
        lock_conn.commit()
        if not got:
            return {"source": key, "status": "skipped", "reason": "already running elsewhere"}
        try:
            return _run_locked(session, spec, http_client, now)
        finally:
            lock_conn.execute(text("SELECT pg_advisory_unlock(hashtext(:k))"),
                              {"k": "veyrs-intel-source:" + key})
            lock_conn.commit()


def _run_locked(session: Session, spec: SourceSpec, http_client: Any,
                now: dt.datetime) -> dict:
    block = settings_block(session)
    cfg = config(session, spec, block)
    secret, _ = credential(session, spec.credential, block)
    if spec.credential_required and not secret:
        return {"source": spec.key, "status": "not_configured",
                "reason": f"{spec.label} needs a {spec.credential} credential"}
    _reap_stuck(session, spec.key, now)
    previous = session.execute(
        select(FeedRun).where(FeedRun.feed == spec.key, FeedRun.status == "succeeded")
        .order_by(FeedRun.started_at.desc()).limit(1)).scalars().first()
    run = FeedRun(feed=spec.key, status="running",
                  watermark=previous.watermark if previous else None)
    session.add(run)
    session.commit()
    run_id = run.id
    owns = http_client is None
    client = http_client or http.client()
    ctx = Context(session=session, http=client, spec=spec, options=cfg["options"],
                  credential=secret, watermark=previous.watermark if previous else None,
                  last_details=dict(previous.details or {}) if previous else {}, now=now)
    try:
        stats = spec.sync(ctx) or {}
    except Exception as exc:  # noqa: BLE001 - recorded on the run, data kept
        session.rollback()
        failed = session.get(FeedRun, run_id)
        failed.status = "failed"
        failed.finished_at = dt.datetime.now(UTC)
        failed.error = f"{type(exc).__name__}: {exc}"[:2000]
        session.commit()
        log.warning("intel source %s failed: %s", spec.key, failed.error)
        return {"source": spec.key, "status": "failed", "error": failed.error}
    finally:
        if owns:
            client.close()
    done = session.get(FeedRun, run_id)
    done.status = "succeeded"
    done.finished_at = dt.datetime.now(UTC)
    done.records_seen = int(stats.get("seen", 0))
    done.records_created = int(stats.get("created", 0))
    done.records_updated = int(stats.get("updated", 0))
    done.watermark = (ctx.new_watermark or ctx.watermark or None)
    if done.watermark:
        done.watermark = done.watermark[:120]
    done.details = json.loads(json.dumps({**stats, "touched_cves": len(set(ctx.touched))},
                                         default=str))
    session.commit()
    return {"source": spec.key, "status": "succeeded", **done.details}


def run_due(session: Session, *, force_all: bool = False, keys: list[str] | None = None,
            http_client: Any = None, now: dt.datetime | None = None) -> list[dict]:
    """Every due source (or the named ones), isolated from each other."""
    out = []
    block = settings_block(session)
    for spec in REGISTRY.values():
        if keys is not None and spec.key not in keys:
            continue
        decision = decide(session, spec, now=now, force=force_all or keys is not None,
                          block=block)
        if not decision["due"]:
            out.append({"source": spec.key, "status": "skipped", "reason": decision["reason"]})
            continue
        try:
            out.append(run_source(session, spec.key, http_client=http_client, now=now))
        except Exception as exc:  # noqa: BLE001 - lock/connection trouble: next source
            session.rollback()
            out.append({"source": spec.key, "status": "failed", "error": str(exc)[:500]})
    return out


# --------------------------------------------------------------------------
# the sources
# --------------------------------------------------------------------------


def _etag_headers(ctx: Context, name: str = "etag") -> dict:
    etag = (ctx.last_details.get("etags") or {}).get(name)
    return {"If-None-Match": etag} if etag else {}


def _merge(total: dict, part: dict) -> dict:
    for k, v in part.items():
        if isinstance(v, int) and not isinstance(v, bool):
            total[k] = total.get(k, 0) + v
    return total


def sync_ghsa(ctx: Context) -> dict:
    opts = ctx.options
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if ctx.credential:
        headers["Authorization"] = f"Bearer {ctx.credential}"
    try:
        marks = json.loads(ctx.watermark) if ctx.watermark else {}
    except ValueError:
        marks = {}
    max_pages = int(opts["max_pages_token"] if ctx.credential else opts["max_pages_anonymous"])
    stats: dict[str, Any] = {"pages": 0, "authenticated": bool(ctx.credential), "partial": False}
    new_marks = dict(marks)
    for kind in opts["types"]:
        since = parsers.parse_time(marks.get(kind)) or (
            ctx.now - dt.timedelta(days=int(opts["backfill_days"])))
        url: str | None = opts["api_url"]
        params: dict | None = {"type": kind, "sort": "updated", "direction": "asc",
                               "per_page": 100,
                               "updated": ">=" + since.strftime("%Y-%m-%dT%H:%M:%SZ")}
        while url:
            if stats["pages"] >= max_pages:
                stats["partial"] = True
                break
            try:
                response = http.get(ctx.http, url, params=params, headers=headers)
            except http.RateLimited:
                stats["partial"] = True
                stats["rate_limited"] = True
                break
            items = parsers.parse_ghsa(http.json_of(response))
            stats["pages"] += 1
            _merge(stats, store.upsert_advisories(ctx.session, "ghsa", items,
                                                  touched=ctx.touched))
            stamps = [i["updated_at"] for i in items if i.get("updated_at")]
            if stamps:
                new_marks[kind] = max(stamps).strftime("%Y-%m-%dT%H:%M:%SZ")
            url, params = parsers.next_link(response.headers.get("link")), None
            if response.headers.get("x-ratelimit-remaining") in ("0", "1") and url:
                stats["partial"] = True
                stats["rate_limited"] = True
                break
        if stats.get("rate_limited"):
            break
    ctx.new_watermark = json.dumps(new_marks, separators=(",", ":"))
    return stats


def sync_osv(ctx: Context) -> dict:
    opts = ctx.options
    stats: dict[str, Any] = {"ecosystems": {}}
    etags = dict(ctx.last_details.get("etags") or {})
    errors = 0
    for ecosystem in opts["ecosystems"]:
        url = f"{opts['base_url'].rstrip('/')}/{quote(ecosystem, safe='')}/all.zip"
        try:
            status, spool, headers = http.download(
                ctx.http, url, max_bytes=int(opts["max_bytes"]),
                headers=_etag_headers(ctx, ecosystem))
        except http.SourceError as exc:
            errors += 1
            stats["ecosystems"][ecosystem] = f"error: {exc}"[:300]
            continue
        if status == 304 or spool is None:
            stats["ecosystems"][ecosystem] = "not modified"
            continue
        with spool:
            part = store.upsert_advisories(ctx.session, "osv",
                                           parsers.iter_osv_zip(spool, ecosystem),
                                           touched=ctx.touched)
        _merge(stats, part)
        stats["ecosystems"][ecosystem] = f"{part['seen']} records, {part['created']} new"
        if headers.get("etag"):
            etags[ecosystem] = headers["etag"]
    if errors and errors == len(opts["ecosystems"]):
        raise http.SourceError("every OSV ecosystem failed: " + "; ".join(
            str(v) for v in stats["ecosystems"].values())[:1500])
    stats["etags"] = etags
    stats["failed_ecosystems"] = errors
    return stats


def _download_text(ctx: Context) -> tuple[str | None, dict]:
    status, spool, headers = http.download(ctx.http, ctx.options["url"],
                                           max_bytes=int(ctx.options["max_bytes"]),
                                           headers=_etag_headers(ctx))
    if status == 304 or spool is None:
        return None, headers
    with spool:
        return spool.read().decode("utf-8", errors="replace"), headers


def _sync_file_of_refs(ctx: Context, parse: Callable[[str], list[dict]]) -> dict:
    body, headers = _download_text(ctx)
    if body is None:
        return {"not_modified": True, "etags": ctx.last_details.get("etags") or {}}
    refs = parse(body)
    if not refs:
        raise http.SourceError(f"{ctx.spec.label} parsed to zero CVE references")
    stats = store.upsert_exploit_refs(ctx.session, ctx.spec.key, refs, touched=ctx.touched)
    stats["etags"] = {"etag": headers.get("etag")} if headers.get("etag") else {}
    return stats


def sync_exploitdb(ctx: Context) -> dict:
    return _sync_file_of_refs(ctx, parsers.parse_exploitdb_csv)


def sync_metasploit(ctx: Context) -> dict:
    return _sync_file_of_refs(ctx, parsers.parse_metasploit)


def sync_vulncheck_kev(ctx: Context) -> dict:
    if not ctx.credential:
        raise NotConfigured("VulnCheck KEV needs an API key")
    headers = {"Authorization": f"Bearer {ctx.credential}", "Accept": "application/json"}
    stats: dict[str, Any] = {"pages": 0}
    page, pages = 1, 1
    while page <= pages and page <= int(ctx.options["max_pages"]):
        response = http.get(ctx.http, ctx.options["url"],
                            params={"page": page, "limit": int(ctx.options["limit"])},
                            headers=headers)
        refs, pages = parsers.parse_vulncheck_kev(http.json_of(response))
        stats["pages"] += 1
        _merge(stats, store.upsert_exploit_refs(ctx.session, "vulncheck_kev", refs,
                                                touched=ctx.touched))
        page += 1
    return stats


def _sync_rss(ctx: Context, pattern, vendor: str) -> dict:  # noqa: ANN001
    response = http.get(ctx.http, ctx.options["url"])
    items = parsers.parse_vendor_rss(response.content, pattern, vendor=vendor)
    return store.upsert_advisories(ctx.session, ctx.spec.key, items, touched=ctx.touched)


def sync_fortinet(ctx: Context) -> dict:
    return _sync_rss(ctx, parsers.FORTINET_ID, "Fortinet")


def sync_cisa_ics(ctx: Context) -> dict:
    return _sync_rss(ctx, parsers.ICS_ID, "CISA ICS")


def sync_msrc(ctx: Context) -> dict:
    base = ctx.options["base_url"].rstrip("/")
    headers = {"Accept": "application/json"}
    docs = parsers.parse_msrc_updates(http.json_of(http.get(ctx.http, f"{base}/updates",
                                                            headers=headers)))
    since = parsers.parse_time(ctx.watermark) or (
        ctx.now - dt.timedelta(days=31 * int(ctx.options["backfill_months"])))
    wanted = sorted((d for d in docs if d["current"] and d["current"] > since),
                    key=lambda d: d["current"])[: int(ctx.options["max_documents"])]
    stats: dict[str, Any] = {"documents": 0}
    mark = since
    for doc in wanted:
        payload = http.json_of(http.get(ctx.http, f"{base}/cvrf/{quote(doc['id'])}",
                                        headers=headers))
        _merge(stats, store.upsert_advisories(
            ctx.session, "msrc", parsers.parse_msrc_cvrf(payload, doc["id"]),
            touched=ctx.touched))
        stats["documents"] += 1
        mark = max(mark, doc["current"])
    ctx.new_watermark = mark.isoformat()
    return stats


def sync_redhat(ctx: Context) -> dict:
    since = parsers.parse_date(ctx.watermark) or (
        ctx.now - dt.timedelta(days=int(ctx.options["backfill_days"]))).date()
    stats: dict[str, Any] = {"pages": 0}
    per_page = int(ctx.options["per_page"])
    for page in range(1, int(ctx.options["max_pages"]) + 1):
        items = http.json_of(http.get(ctx.http, ctx.options["url"], params={
            "after": since.isoformat(), "per_page": per_page, "page": page}))
        parsed = parsers.parse_redhat(items)
        stats["pages"] += 1
        _merge(stats, store.upsert_advisories(ctx.session, "redhat", parsed,
                                              touched=ctx.touched))
        if len(items) < per_page:
            break
    # Re-ask one day back next time: a record published late on the boundary day
    # must not fall between two runs. Ingest is idempotent.
    ctx.new_watermark = (ctx.now.date() - dt.timedelta(days=1)).isoformat()
    return stats


MB = 1024 * 1024
REGISTRY: dict[str, SourceSpec] = {s.key: s for s in (
    SourceSpec("ghsa", "GitHub Security Advisories", "GitHub", "advisory",
               "Reviewed advisories and malware advisories of the GitHub Advisory Database "
               "(REST GET /advisories), incremental by update time. A token raises the "
               "budget from 60 to 5,000 requests per hour; without one a run stops at the "
               "unauthenticated limit and resumes from its watermark.",
               360, credential="github",
               defaults={"api_url": "https://api.github.com/advisories",
                         "types": ["reviewed", "malware"], "backfill_days": 30,
                         "max_pages_anonymous": 40, "max_pages_token": 300},
               sync=sync_ghsa),
    SourceSpec("osv", "OSV", "Open Source Vulnerabilities (Google)", "package",
               "Per-ecosystem all.zip archives from the public OSV bucket (conditional GET "
               "by ETag), including malicious-package (MAL-) records, kept as such.",
               1440,
               defaults={"base_url": "https://osv-vulnerabilities.storage.googleapis.com",
                         "ecosystems": ["PyPI", "Go", "Maven", "NuGet", "RubyGems",
                                        "crates.io", "Packagist"],
                         "max_bytes": 512 * MB},
               sync=sync_osv),
    SourceSpec("exploitdb", "Exploit-DB", "OffSec", "exploit",
               "files_exploits.csv: EDB-ID to CVE mapping, verified flag, type and platform. "
               "References only; no exploit code is downloaded or stored.",
               1440,
               defaults={"url": "https://gitlab.com/exploit-database/exploitdb/-/raw/main/"
                                "files_exploits.csv",
                         "max_bytes": 64 * MB},
               sync=sync_exploitdb, table="exploits"),
    SourceSpec("metasploit", "Metasploit modules", "Rapid7", "exploit",
               "modules_metadata_base.json of the metasploit-framework repository: module "
               "name, CVE references, rank and disclosure date. References only.",
               1440,
               defaults={"url": "https://raw.githubusercontent.com/rapid7/metasploit-framework/"
                                "master/db/modules_metadata_base.json",
                         "max_bytes": 160 * MB},
               sync=sync_metasploit, table="exploits"),
    SourceSpec("vulncheck_kev", "VulnCheck KEV", "VulnCheck", "exploitation",
               "VulnCheck's known-exploited catalogue (broader than CISA KEV). Needs an API "
               "key; reported as not configured without one.",
               1440, credential="vulncheck", credential_required=True,
               defaults={"url": "https://api.vulncheck.com/v3/index/vulncheck-kev",
                         "limit": 2000, "max_pages": 50},
               sync=sync_vulncheck_kev, table="exploits"),
    SourceSpec("fortinet_psirt", "Fortinet PSIRT", "Fortinet", "vendor",
               "FortiGuard PSIRT advisories (RSS).", 360,
               defaults={"url": "https://filestore.fortinet.com/fortiguard/rss/ir.xml"},
               sync=sync_fortinet),
    SourceSpec("msrc", "Microsoft MSRC", "Microsoft", "vendor",
               "Security Update Guide CVRF API v3.0 (public): per-CVE advisories, vendor "
               "fix (KB) availability and Microsoft's 'Exploited' assessment.", 1440,
               defaults={"base_url": "https://api.msrc.microsoft.com/cvrf/v3.0",
                         "backfill_months": 6, "max_documents": 12},
               sync=sync_msrc),
    SourceSpec("redhat", "Red Hat Security Data", "Red Hat", "vendor",
               "Red Hat Security Data API (public): per-CVE severity, RHSA errata and "
               "therefore patch availability.", 720,
               defaults={"url": "https://access.redhat.com/hydra/rest/securitydata/cve.json",
                         "backfill_days": 30, "per_page": 1000, "max_pages": 20},
               sync=sync_redhat),
    SourceSpec("cisa_ics", "CISA ICS advisories", "CISA", "vendor",
               "Industrial control system advisories (RSS). Optional; off by default.",
               1440, default_enabled=False,
               defaults={"url": "https://www.cisa.gov/cybersecurity-advisories/"
                                "ics-advisories.xml"},
               sync=sync_cisa_ics),
)}


def get(key: str) -> SourceSpec:
    try:
        return REGISTRY[key]
    except KeyError:
        raise KeyError(f"unknown intelligence source {key!r}") from None
