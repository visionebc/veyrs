"""Settings -> Schedule: everything VEYRS reads on its own, in one list.

Each connection keeps its own interval, on its own page; this module only reads
them. The status is decided here, once, so a page cannot say "on time" about a
connection that has not been read for days.

It also runs the scheduled reads of the scanner and ITSM connectors
(`veyrs connectors sync-due`, called by the hourly tick), which until 0.107.0
only a person could start. Asset sources have their own (`cmdb.run_due`).
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Any, Callable, Iterator

from sqlalchemy import select
from sqlalchemy.orm import Session

log = logging.getLogger("veyrs.sync_schedule")

#: Ticks are an hour apart, give or take: without it "every day" drifts an hour a day.
SLACK = dt.timedelta(minutes=10)
#: Overdue by this much is a stopped worker, not one that is about to run.
LATE_AFTER = dt.timedelta(hours=2)
#: A feed run still open after this long was killed, not slow.
RUNNING_FOR = dt.timedelta(hours=12)

#: Problems first.
STATUS_ORDER = ("failed", "late", "incomplete", "running", "waiting", "ok", "manual", "off")


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def next_at(last: dt.datetime | None, since: dt.datetime, hours: int,
            last_error: str | None) -> dt.datetime | None:
    """When a connection read every `hours` is due; None when it is only read by hand.

    Counted from the last read that worked, so a failure is tried again on the
    next tick. One that never worked counts from `since` (created or cleared),
    or is due at once when it has already failed.
    """
    if not hours:
        return None
    if last is None and last_error:
        return since
    return (last or since) + dt.timedelta(hours=hours)


# --------------------------------------------------------------------------
# Scanner and ITSM connectors: the scheduled reads
# --------------------------------------------------------------------------


def _read_scanner(session: Session, connector) -> str:
    from . import audit, scanners

    counts: dict[str, int] = {}
    for outcome in scanners.sync(session, connector):
        counts[outcome.status] = counts.get(outcome.status, 0) + 1
    audit.record(session, action="scanner.sync", object_type="scanner_connector",
                 object_id=connector.id, object_label=connector.slug,
                 organization_id=connector.organization_id, actor_label="schedule",
                 changes={**counts, "trigger": "scheduled"})
    return ", ".join(f"{n} {what}" for what, n in sorted(counts.items()))


def _read_itsm(session: Session, connector) -> str:
    from . import itsm

    done = itsm.refresh_links(session, connector, limit=itsm.SCHEDULED_LINKS)
    return (f"{done['refreshed']} refreshed, {len(done['changed'])} changed, "
            f"{done['failed']} failed, {done['not_attempted']} left")


def run_connectors(now: dt.datetime | None = None) -> int:
    """`veyrs connectors sync-due`. A connector that fails is recorded on itself
    and stops neither the others nor the tick."""
    from ..db import SessionLocal, set_tenant
    from ..models import ItsmConnector, Organization, ScannerConnector
    from . import itsm, scanners

    limit = (now or _now()) + SLACK
    with SessionLocal() as session:
        orgs = session.execute(select(Organization.id, Organization.slug).where(
            Organization.is_active.is_(True))).all()
    for org_id, org_slug in orgs:
        for model, due_at, read in ((ScannerConnector, scanners.next_sync_at, _read_scanner),
                                    (ItsmConnector, itsm.next_pull_at, _read_itsm)):
            with SessionLocal() as session:
                set_tenant(session, org_id)
                due = [c.id for c in session.execute(select(model).where(
                    model.organization_id == org_id).order_by(model.slug)).scalars()
                    if (at := due_at(c)) is not None and at <= limit]
            for connector_id in due:
                with SessionLocal() as session:
                    set_tenant(session, org_id)
                    connector = session.get(model, connector_id)
                    if connector is None:
                        continue
                    try:
                        said = read(session, connector)
                        session.commit()
                    except Exception as exc:  # noqa: BLE001 - isolated per connector
                        session.rollback()
                        if isinstance(exc, (scanners.ScannerError, itsm.ItsmError)):
                            why = str(exc)
                        else:
                            log.exception("scheduled read of %s failed", connector_id)
                            why = f"unexpected error ({type(exc).__name__}); the server log has the detail"
                        connector.last_error = why[:2000]
                        session.commit()
                        said = f"failed: {why}"
                    print(f"{org_slug}: {connector.slug}: {said}")
    return 0


# --------------------------------------------------------------------------
# The list
# --------------------------------------------------------------------------


def _when(value: Any) -> dt.datetime | None:
    if isinstance(value, str):
        value = dt.datetime.fromisoformat(value)
    return value if value is None or value.tzinfo else value.replace(tzinfo=dt.timezone.utc)


def _row(kind: str, key: Any, name: str, *, minutes: int, last: Any, due: Any, href: str,
         logs: str | None = None, error: str | None = None, enabled: bool = True,
         ready: bool = True, running: bool = False) -> dict[str, Any]:
    last, due = _when(last), _when(due)
    if not enabled:
        status = "off"
    elif not ready:
        status = "incomplete"
    elif running:
        status = "running"
    elif error:
        status = "failed"
    elif not minutes:
        status = "manual"
    elif due is not None and due < _now() - LATE_AFTER:
        status = "late"
    else:
        status = "waiting" if last is None else "ok"
    return {"kind": kind, "id": str(key), "name": name, "status": status,
            "interval_minutes": minutes, "last_success_at": last,
            "next_at": due if enabled and ready and minutes else None,
            "error": error if enabled and ready else None, "href": href, "logs_href": logs}


def _asset_sources(session: Session, org_id: uuid.UUID) -> Iterator[dict[str, Any]]:
    from ..models import AssetSource
    from . import cmdb

    for s in session.execute(select(AssetSource).where(
            AssetSource.organization_id == org_id, AssetSource.driver != "file")).scalars():
        yield _row("asset_source", s.id, s.name, minutes=s.sync_interval_hours * 60,
                   last=s.last_sync_at, due=cmdb.next_sync_at(s), error=s.last_error,
                   enabled=s.is_enabled, ready=not cmdb.is_inert(s),
                   href=f"#/admin?tab=sources&edit={s.id}", logs=f"#/admin?tab=sources&logs={s.id}")


def _scanners(session: Session, org_id: uuid.UUID) -> Iterator[dict[str, Any]]:
    from ..models import ScannerConnector
    from . import scanners

    for c in session.execute(select(ScannerConnector).where(
            ScannerConnector.organization_id == org_id)).scalars():
        yield _row("scanner", c.id, c.name, minutes=c.sync_interval_hours * 60, last=c.last_sync_at,
                   due=scanners.next_sync_at(c), error=c.last_error, enabled=c.is_enabled,
                   ready=bool(c.allowed_scans), href=f"#/integrations?tab=scanners&edit={c.id}",
                   logs="#/integrations?tab=runs")


def _itsm(session: Session, org_id: uuid.UUID) -> Iterator[dict[str, Any]]:
    from ..models import ItsmConnector
    from . import itsm

    for c in session.execute(select(ItsmConnector).where(
            ItsmConnector.organization_id == org_id,
            ItsmConnector.system.in_(itsm.READABLE))).scalars():
        due = itsm.next_pull_at(c)
        # A few tickets that no longer exist are not a connection that failed:
        # then the last read counted, and the next one is still ahead.
        read = c.last_pull_at is not None and due is not None and due > _now()
        yield _row("itsm", c.id, c.name, minutes=c.sync_interval_hours * 60, last=c.last_pull_at,
                   due=due, error=None if read else c.last_error, enabled=c.is_enabled,
                   href=f"#/integrations?tab=connectors&edit={c.id}")


def _feeds(session: Session, org_id: uuid.UUID) -> Iterator[dict[str, Any]]:
    """NVD, EPSS, KEV and CWE. The interval is the one in force, not the one asked for."""
    from ..models import FeedRun
    from . import intel_schedule

    for f in intel_schedule.state(session, org_id)["feeds"]:
        run = session.execute(select(FeedRun).where(FeedRun.feed == f["feed"])
                              .order_by(FeedRun.started_at.desc()).limit(1)).scalars().first()
        yield _row("feed", f["feed"], f["label"], minutes=f["effective_interval_minutes"],
                   last=f["last_success_at"], due=f["next_due_at"], enabled=f["effective_enabled"],
                   error=(run.error or "failed") if run and run.status == "failed" else None,
                   running=bool(run and run.status == "running"
                                and _when(run.started_at) > _now() - RUNNING_FOR),
                   href="#/feeds?tab=schedule", logs="#/feeds?tab=runs")


def _intel_sources(session: Session, org_id: uuid.UUID) -> Iterator[dict[str, Any]]:
    from ..features.intel_plus import sources

    for s in sources.all_health(session):
        last = _when(s["last_success_at"])
        yield _row("intel_source", s["key"], s["label"], minutes=s["interval_minutes"], last=last,
                   due=last and last + dt.timedelta(minutes=s["interval_minutes"]),
                   error=(s["last_error"] or "failed") if s["status"] == "failing" else None,
                   enabled=s["enabled"], ready=s["status"] != "not_configured",
                   running=s["status"] == "running", href="#/intel_plus")


def _tip_feeds(session: Session, org_id: uuid.UUID) -> Iterator[dict[str, Any]]:
    from ..features.tip.models import TipFeed

    for f in session.execute(select(TipFeed).where(TipFeed.organization_id == org_id)).scalars():
        yield _row("tip_feed", f.id, f.name, minutes=f.interval_minutes, last=f.last_success_at,
                   due=f.next_run_at, enabled=f.enabled,
                   error=f.last_error if f.last_status == "failed" else None, href="#/tip-feeds")


def _xdr(session: Session, org_id: uuid.UUID) -> Iterator[dict[str, Any]]:
    from ..features.xdr import connectors
    from ..features.xdr.models import XdrConnector

    for c in session.execute(select(XdrConnector).where(
            XdrConnector.organization_id == org_id)).scalars():
        yield _row("xdr", c.id, c.name, minutes=c.poll_interval_minutes, last=c.last_success_at,
                   due=c.last_pull_at and c.last_pull_at + dt.timedelta(minutes=c.poll_interval_minutes),
                   error=c.last_error, enabled=c.enabled, ready=connectors.configured(c),
                   href="#/xdr-config")


def _identity(session: Session, org_id: uuid.UUID) -> Iterator[dict[str, Any]]:
    from ..features.identity.models import IdentityDirectory

    for d in session.execute(select(IdentityDirectory).where(
            IdentityDirectory.organization_id == org_id)).scalars():
        yield _row("identity", d.id, d.name, minutes=d.collect_interval_hours * 60,
                   last=d.last_collected_at,
                   due=d.last_attempt_at and d.last_attempt_at + dt.timedelta(hours=d.collect_interval_hours),
                   error=d.last_error if d.last_status == "failed" else None, enabled=d.enabled,
                   href="#/identity-config")


def _cloud(session: Session, org_id: uuid.UUID) -> Iterator[dict[str, Any]]:
    from ..features.cloud.models import CloudCluster

    for c in session.execute(select(CloudCluster).where(
            CloudCluster.organization_id == org_id)).scalars():
        failed = c.last_status == "failed"
        yield _row("cloud", c.id, c.name, minutes=c.collect_interval_hours * 60,
                   # It keeps the last attempt only: after a failure the last success is unknown.
                   last=None if failed else c.last_collected_at,
                   due=c.last_collected_at and c.last_collected_at + dt.timedelta(hours=c.collect_interval_hours),
                   error=(c.last_error or "failed") if failed else None, enabled=c.enabled,
                   href="#/cloud?tab=clusters")


def _articles(session: Session, org_id: uuid.UUID) -> Iterator[dict[str, Any]]:
    """RSS and CERT sources: listed because nothing reads them (articles arrive
    through POST /intel/articles), whatever interval they store."""
    from ..models import ThreatSource

    for s in session.execute(select(ThreatSource).where(
            ThreatSource.organization_id == org_id)).scalars():
        yield _row("articles", s.id, s.name, minutes=0, last=s.last_polled_at, due=None,
                   error=s.last_error, enabled=s.is_enabled, href="#/feeds?tab=sources")


#: (reader, permission of the page it lives on, module it belongs to).
FAMILIES: tuple[tuple[Callable[[Session, uuid.UUID], Iterator[dict[str, Any]]], str, str | None], ...] = (
    (_asset_sources, "importer:read", "cmdb"),
    (_feeds, "intel:read", None),
    (_scanners, "importer:read", None),
    (_itsm, "ticket:read", None),
    (_intel_sources, "intel:read", "intel_plus"),
    (_tip_feeds, "tip:read", "tip"),
    (_xdr, "xdr:read", "xdr"),
    (_identity, "identity:read", "identity"),
    (_cloud, "cloud:read", "cloud"),
    (_articles, "intel:read", None),
)


def listing(session: Session, org_id: uuid.UUID, can: Callable[[str], bool]) -> dict[str, Any]:
    """Every scheduled read of one organization that the caller may see elsewhere."""
    from .. import modules
    from . import tick

    rows = [row for read, permission, module in FAMILIES
            if can(permission) and (module is None or modules.is_enabled(module))
            for row in read(session, org_id)]
    rows.sort(key=lambda r: STATUS_ORDER.index(r["status"]))   # stable: families stay together
    return {"items": rows, "tick": tick.health(session, org_id)}
