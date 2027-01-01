"""Feed configuration and synchronisation (TAXII 2.1, MISP, CSV, plain list, STIX URL).

A sync never holds a database transaction open while a remote server
answers (the connection's idle-in-transaction timeout is 60 s): the feed is
copied into a ``FeedSpec``, the transaction ends, the fetch runs, then a new
transaction applies the result and records the run.

Retries: a retryable failure (timeout, connection error, HTTP 429/5xx) is
retried inside the run up to ``max_retries`` times with exponential back-off
(1, 2, 4 ... s, at most 30 s). A run that still fails leaves the data as it
was, counts ``consecutive_failures`` and pushes ``next_run_at`` out by
``interval * 2^(failures-1)`` (at most 24 h). Credentials and authorization
failures are not retried: they will not fix themselves.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import time
import uuid
from typing import Any, Callable
from urllib.parse import urljoin

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ...db import SessionLocal, set_tenant
from ...security import secrets
from . import csvfeed, misp, stix, taxii
from . import service as svc
from .http import FeedHttpError, FeedSpec, request
from .models import TipFeed, TipFeedRun

log = logging.getLogger("veyrs.tip.feeds")
UTC = dt.timezone.utc
FEED_KINDS = ("taxii", "misp", "csv", "plain", "stix")
AUTH_KINDS = ("none", "basic", "token", "misp_key", "header")
RELIABILITY = ("A", "B", "C", "D", "E", "F")
#: Test seam: the back-off sleep.
SLEEP: Callable[[float], None] = time.sleep


class FeedError(ValueError):
    pass


def addresses(url: str, options: dict | None) -> list[str]:
    """Every address the feed's credential is sent to: a TAXII `api_root` may name another host."""
    return [url, urljoin(url, str((options or {}).get("api_root") or ""))]


def set_credentials(feed: TipFeed, creds: dict | None) -> None:
    clean = {k: str(v) for k, v in (creds or {}).items() if v not in (None, "")}
    feed.credentials_enc = secrets.encrypt(json.dumps(clean)) if clean else None


def _credentials(feed: TipFeed) -> dict:
    if not feed.credentials_enc:
        return {}
    try:
        return json.loads(secrets.decrypt(feed.credentials_enc) or "{}")
    except Exception:  # noqa: BLE001 - an unreadable secret is a configuration error, reported as such
        raise FeedHttpError("the stored credentials cannot be decrypted; enter them again",
                            retryable=False) from None


def spec_of(feed: TipFeed) -> FeedSpec:
    return FeedSpec(id=feed.id, name=feed.name, kind=feed.kind, url=feed.url, auth_kind=feed.auth_kind,
                    credentials=_credentials(feed), verify_tls=feed.verify_tls,
                    options=dict(feed.options or {}), cursor=feed.cursor, default_type=feed.default_type,
                    timeout=float((feed.options or {}).get("timeout_seconds") or 30))


def validate_feed(values: dict) -> None:
    if values.get("kind") is not None and values["kind"] not in FEED_KINDS:
        raise FeedError(f"kind must be one of {', '.join(FEED_KINDS)}")
    if values.get("auth_kind") is not None and values["auth_kind"] not in AUTH_KINDS:
        raise FeedError(f"auth_kind must be one of {', '.join(AUTH_KINDS)}")
    if values.get("reliability") is not None and str(values["reliability"]).upper() not in RELIABILITY:
        raise FeedError("reliability must be A-F (Admiralty code)")
    if values.get("credibility") is not None and not 1 <= int(values["credibility"]) <= 6:
        raise FeedError("credibility must be 1-6 (Admiralty code)")
    if values.get("url") is not None:
        u = str(values["url"]).strip()
        if not (u.startswith("http://") or u.startswith("https://")):
            raise FeedError("url must be http(s)")
    if values.get("default_type") not in (None, "auto") and values["default_type"] not in svc.nz.TYPES:
        raise FeedError(f"default_type must be auto or one of {', '.join(svc.nz.TYPES)}")


def health(feed: TipFeed, now: dt.datetime | None = None) -> str:
    now = now or svc.now_utc()
    if not feed.enabled:
        return "disabled"
    if feed.last_status == "never":
        return "never_run"
    if feed.last_status == "failed":
        return "failing"
    last = svc.aware(feed.last_success_at)
    if last is None or now - last > dt.timedelta(minutes=3 * max(1, feed.interval_minutes)):
        return "stale"
    return "ok"


def feed_as_dict(feed: TipFeed, now: dt.datetime | None = None) -> dict:
    iso = lambda v: svc.aware(v).isoformat() if v else None  # noqa: E731
    return {"id": str(feed.id), "name": feed.name, "kind": feed.kind, "url": feed.url,
            "enabled": feed.enabled, "interval_minutes": feed.interval_minutes,
            "auth_kind": feed.auth_kind, "has_credentials": bool(feed.credentials_enc),
            "verify_tls": feed.verify_tls, "options": dict(feed.options or {}),
            "default_type": feed.default_type, "default_confidence": feed.default_confidence,
            "default_tlp": feed.default_tlp, "default_labels": list(feed.default_labels or []),
            "valid_days": feed.valid_days, "reliability": feed.reliability,
            "credibility": feed.credibility, "max_retries": feed.max_retries, "cursor": feed.cursor,
            "last_sync_at": iso(feed.last_sync_at), "last_success_at": iso(feed.last_success_at),
            "next_run_at": iso(feed.next_run_at), "last_status": feed.last_status,
            "last_error": feed.last_error, "consecutive_failures": feed.consecutive_failures,
            "last_counts": dict(feed.last_counts or {}), "total_items": feed.total_items,
            "health": health(feed, now), "created_by_label": feed.created_by_label}


def run_as_dict(r: TipFeedRun) -> dict:
    return {"id": str(r.id), "feed_id": str(r.feed_id), "started_at": svc.aware(r.started_at).isoformat(),
            "finished_at": svc.aware(r.finished_at).isoformat() if r.finished_at else None,
            "status": r.status, "attempts": r.attempts, "trigger": r.trigger,
            "counts": dict(r.counts or {}), "error": r.error}


# --------------------------------------------------------------------------
# fetching (no database)
# --------------------------------------------------------------------------
def fetch(spec: FeedSpec) -> dict:
    if spec.kind == "taxii":
        return taxii.fetch(spec)
    if spec.kind == "misp":
        return misp.fetch(spec)
    _status, _h, body = request(spec, "GET", spec.url, headers={"Accept": "*/*"})
    text = body.decode("utf-8", "replace")
    if spec.kind == "stix":
        try:
            bundle = json.loads(text)
        except ValueError:
            raise FeedHttpError("the URL did not return JSON (a STIX bundle was expected)",
                                retryable=False) from None
        return {"bundle": bundle, "received": len((bundle or {}).get("objects") or [])
                if isinstance(bundle, dict) else 0}
    parsed = csvfeed.parse(text, spec.options, kind=spec.kind, default_type=spec.default_type or "auto")
    return {"items": parsed["items"], "received": parsed["lines"], "skipped": parsed["skipped"]}


def fetch_with_retries(spec: FeedSpec, max_retries: int) -> tuple[dict | None, str | None, int]:
    attempts = 0
    while True:
        attempts += 1
        try:
            return fetch(spec), None, attempts
        except FeedHttpError as exc:
            if not exc.retryable or attempts > max_retries:
                return None, str(exc), attempts
            SLEEP(min(30.0, 2.0 ** (attempts - 1)))
        except Exception as exc:  # noqa: BLE001 - a parser bug must not kill the job loop
            log.exception("feed %s fetch failed", spec.name)
            return None, f"unexpected error ({exc.__class__.__name__})", attempts


# --------------------------------------------------------------------------
# applying (database)
# --------------------------------------------------------------------------
def _item(d: dict) -> svc.IndicatorInput:
    sid = None
    if d.get("misp_uuid"):
        try:
            sid = f"indicator--{uuid.UUID(str(d['misp_uuid']))}"
        except ValueError:
            sid = None
    return svc.IndicatorInput(
        type=d.get("type"), value=str(d.get("value") or ""), confidence=d.get("confidence"),
        valid_from=d.get("valid_from"), valid_until=d.get("valid_until"), tlp=d.get("tlp"),
        labels=list(d.get("labels") or []), description=d.get("description"),
        technique_ids=list(d.get("technique_ids") or []), first_seen=d.get("first_seen"),
        last_seen=d.get("last_seen"), stix_id=sid)


def apply(session: Session, org_id: uuid.UUID, feed: TipFeed, result: dict) -> dict:
    counts: dict[str, Any] = {"received": int(result.get("received") or 0)}

    def add(c: dict) -> None:
        for k, v in c.items():
            if isinstance(v, int):
                counts[k] = counts.get(k, 0) + v

    errors: list[str] = []
    if feed.kind == "taxii":
        good, bad = [], 0
        for o in result.get("objects") or []:
            try:
                stix.validate_bundle({"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": [o]})
                good.append(o)
            except stix.StixError as exc:
                bad += 1
                if len(errors) < 10:
                    errors.append(str(exc))
        res = stix.import_bundle(session, org_id, {"type": "bundle", "id": f"bundle--{uuid.uuid4()}",
                                                   "objects": good}, feed=feed)
        add({k: v for k, v in res["counts"].items() if k != "objects"})
        counts["invalid"] = counts.get("invalid", 0) + bad
        errors += res["errors"]
    elif feed.kind == "stix":
        res = stix.import_bundle(session, org_id, result.get("bundle"), feed=feed)
        add({k: v for k, v in res["counts"].items() if k != "objects"})
        errors += res["errors"]
    elif feed.kind == "misp":
        for entry in result.get("reports") or []:
            items = [_item(d) for d in entry["items"]]
            res = svc.upsert_many(session, org_id, items, feed=feed)
            add({f"indicators_{k}": v for k, v in res["counts"].items() if k != "received"})
            errors += res["errors"]
            report = dict(entry["report"])
            report.pop("_items", None)
            refs = [res["idmap"][i.stix_id] for i in items if i.stix_id and i.stix_id in res["idmap"]]
            report["properties"] = {**report.get("properties", {}), "object_refs": refs[:5000]}
            _row, created = svc.upsert_object(session, org_id, report, feed=feed)
            add({"objects_created" if created else "objects_updated": 1})
        if result.get("items"):
            res = svc.upsert_many(session, org_id, [_item(d) for d in result["items"]], feed=feed)
            add({f"indicators_{k}": v for k, v in res["counts"].items() if k != "received"})
            errors += res["errors"]
    else:
        res = svc.upsert_many(session, org_id, [_item(d) for d in result.get("items") or []], feed=feed)
        add({f"indicators_{k}": v for k, v in res["counts"].items() if k != "received"})
        counts["skipped_lines"] = int(result.get("skipped") or 0)
        errors += res["errors"]
    counts["errors"] = errors[:10]
    return counts


def _items_total(counts: dict) -> int:
    return sum(v for k, v in counts.items() if isinstance(v, int) and k.endswith("created"))


def sync_feed(org_id: uuid.UUID, feed_id: uuid.UUID, *, trigger: str = "schedule",
              now: dt.datetime | None = None) -> dict:
    """Fetch and apply one feed, in its own sessions. Returns the run as a dict."""
    started = now or svc.now_utc()
    with SessionLocal() as session:
        set_tenant(session, org_id)
        feed = session.execute(select(TipFeed).where(TipFeed.organization_id == org_id,
                                                     TipFeed.id == feed_id)).scalar_one_or_none()
        if feed is None:
            raise FeedError("no such feed")
        try:
            spec = spec_of(feed)
            spec_error = None
        except FeedHttpError as exc:
            spec, spec_error = None, str(exc)
        max_retries = int(feed.max_retries)
        session.commit()
    if spec is not None:
        result, error, attempts = fetch_with_retries(spec, max_retries)
    else:
        result, error, attempts = None, spec_error, 1
    with SessionLocal() as session:
        set_tenant(session, org_id)
        feed = session.execute(select(TipFeed).where(TipFeed.organization_id == org_id,
                                                     TipFeed.id == feed_id).with_for_update()).scalar_one()
        finished = svc.now_utc()
        counts: dict = {}
        status = "failed"
        if result is not None:
            try:
                with session.begin_nested():
                    counts = apply(session, org_id, feed, result)
                status = "partial" if counts.get("invalid") or counts.get("indicators_invalid") else "ok"
            except Exception as exc:  # noqa: BLE001 - recorded on the run, never raised into the job loop
                log.exception("feed %s apply failed", feed.name)
                error = f"the feed content could not be applied ({exc.__class__.__name__}: {str(exc)[:300]})"
        run = TipFeedRun(organization_id=org_id, feed_id=feed.id, started_at=started, finished_at=finished,
                         status=status, attempts=attempts, trigger=trigger, counts=counts, error=error)
        session.add(run)
        feed.last_sync_at = finished
        feed.last_status = status
        if status != "failed":
            feed.last_success_at = finished
            feed.last_error = None
            feed.consecutive_failures = 0
            feed.last_counts = {k: v for k, v in counts.items() if k != "errors"}
            feed.total_items = (feed.total_items or 0) + _items_total(counts)
            if result.get("cursor"):
                feed.cursor = str(result["cursor"])[:200]
            feed.next_run_at = finished + dt.timedelta(minutes=max(1, feed.interval_minutes))
        else:
            feed.last_error = (error or "failed")[:2000]
            feed.consecutive_failures = (feed.consecutive_failures or 0) + 1
            backoff = max(1, feed.interval_minutes) * 2 ** (feed.consecutive_failures - 1)
            feed.next_run_at = finished + dt.timedelta(minutes=min(backoff, 24 * 60))
        session.flush()
        out = run_as_dict(run)
        session.commit()
        return out


def due_feeds(session: Session, org_id: uuid.UUID, now: dt.datetime) -> list[uuid.UUID]:
    set_tenant(session, org_id)
    return list(session.execute(select(TipFeed.id).where(
        TipFeed.organization_id == org_id, TipFeed.enabled.is_(True),
        or_(TipFeed.next_run_at.is_(None), TipFeed.next_run_at <= now))
        .order_by(TipFeed.next_run_at.nullsfirst())).scalars())


def discover(spec: FeedSpec) -> dict:
    """TAXII: the discovery document, API root and readable collections (no database)."""
    if spec.kind != "taxii":
        raise FeedError("discovery is for TAXII feeds")
    out: dict[str, Any] = {}
    if spec.options.get("api_root"):
        root = taxii.api_root(spec)
        out["discovery"] = None
    else:
        out["discovery"] = taxii.discover(spec)
        root = taxii.api_root(spec)
    out["api_root"] = root
    out["api_root_info"] = taxii.root_info(spec, root)
    out["collections"] = taxii.collections(spec, root)
    return out
