"""Writes of the intel_plus sources: idempotent upserts + the CVE history.

Every write is `INSERT ... ON CONFLICT`, set-based per batch, and the history
row of a change is written in the same statement batch as the change itself,
so "the advisory is stored" and "the history says it was published" cannot
disagree. Nothing here ever DELETES: a source that stops listing a record
(or fails) leaves the previous data in place.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import uuid
from typing import Any, Iterable, Iterator

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from .models import IntelAdvisory, IntelCveHistory, IntelExploitRef

BATCH = 500
UTC = dt.timezone.utc


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _batched(rows: Iterable[dict], size: int = BATCH) -> Iterator[list[dict]]:
    batch: list[dict] = []
    for row in rows:
        batch.append(row)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


def dedupe_key(cve_id: str, kind: str, source: str, ref: str | None) -> str:
    return hashlib.sha256(f"{cve_id}|{kind}|{source}|{ref or ''}".encode()).hexdigest()


def _jsonable(value: Any) -> Any:
    if isinstance(value, (dt.datetime, dt.date)):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def history_row(cve_id: str, kind: str, source: str, *, ref: str | None = None,
                occurred_at: dt.datetime | dt.date | None = None, url: str | None = None,
                old: dict | None = None, new: dict | None = None) -> dict[str, Any]:
    if isinstance(occurred_at, dt.date) and not isinstance(occurred_at, dt.datetime):
        occurred_at = dt.datetime(occurred_at.year, occurred_at.month, occurred_at.day,
                                  tzinfo=UTC)
    return {"id": uuid.uuid4(), "cve_id": cve_id.upper()[:30], "kind": kind, "source": source,
            "ref": (ref or "")[:300] or None, "occurred_at": occurred_at, "url": url,
            "old_value": _jsonable(old or {}), "new_value": _jsonable(new or {}),
            "recorded_at": _now(), "dedupe_key": dedupe_key(cve_id.upper(), kind, source, ref)}


def write_history(session: Session, rows: list[dict]) -> int:
    """Insert history rows; an already recorded change is silently skipped."""
    if not rows:
        return 0
    unique = {r["dedupe_key"]: r for r in rows}
    result = session.execute(
        pg_insert(IntelCveHistory).values(list(unique.values()))
        .on_conflict_do_nothing(index_elements=[IntelCveHistory.__table__.c.dedupe_key])
    )
    return int(result.rowcount or 0)


def upsert_advisories(session: Session, source: str, items: Iterable[dict], *,
                      touched: list[str] | None = None, commit: bool = True) -> dict[str, int]:
    """Store advisories of one source; record publication / patch / exploitation."""
    stats = {"seen": 0, "created": 0, "updated": 0, "unchanged": 0, "history": 0}
    for batch in _batched(items):
        by_id = {}
        for item in batch:
            by_id[item["advisory_id"]] = item
        stats["seen"] += len(by_id)
        existing = {
            row.advisory_id: row for row in session.execute(
                select(IntelAdvisory.advisory_id, IntelAdvisory.updated_at,
                       IntelAdvisory.patch_available, IntelAdvisory.exploited)
                .where(IntelAdvisory.source == source,
                       IntelAdvisory.advisory_id.in_(list(by_id)))
            ).all()
        }
        now = _now()
        values, history = [], []
        exploitation: list[dict] = []
        for advisory_id, item in by_id.items():
            before = existing.get(advisory_id)
            if before is not None and before.updated_at is not None \
                    and item.get("updated_at") is not None \
                    and before.updated_at >= item["updated_at"] \
                    and before.patch_available == item["patch_available"] \
                    and before.exploited == item["exploited"]:
                stats["unchanged"] += 1
                continue
            stats["updated" if before is not None else "created"] += 1
            values.append({
                "id": uuid.uuid4(), "source": source, "advisory_id": advisory_id,
                "kind": item["kind"], "title": item["title"],
                "severity": (item.get("severity") or None) and str(item["severity"])[:20],
                "url": item.get("url"), "published_at": item.get("published_at"),
                "updated_at": item.get("updated_at"), "withdrawn_at": item.get("withdrawn_at"),
                "cve_ids": item.get("cve_ids") or [], "aliases": item.get("aliases") or [],
                "packages": _jsonable(item.get("packages") or []),
                "patch_available": bool(item.get("patch_available")),
                "patched_at": item.get("patched_at"), "exploited": bool(item.get("exploited")),
                "cvss_vector": (item.get("cvss_vector") or None)
                and str(item["cvss_vector"])[:400],
                "cvss_score": item.get("cvss_score"), "details": _jsonable(item.get("details") or {}),
                "first_seen_at": now, "last_seen_at": now,
            })
            for cve in item.get("cve_ids") or []:
                if before is None:
                    history.append(history_row(
                        cve, "malicious_package" if item["kind"] == "malicious"
                        else "advisory_published", source, ref=advisory_id,
                        occurred_at=item.get("published_at"), url=item.get("url"),
                        new={"title": item["title"], "severity": item.get("severity")}))
                if item.get("patch_available") and (before is None or not before.patch_available):
                    history.append(history_row(
                        cve, "patch_available", source, ref=advisory_id,
                        occurred_at=item.get("patched_at") or item.get("published_at")
                        or (now if before is not None else None),
                        url=item.get("url"),
                        new={"fixed": sorted({f for p in item.get("packages") or []
                                              for f in p.get("fixed") or []})[:20],
                             "kb": (item.get("details") or {}).get("kb")}))
                if item.get("exploited") and (before is None or not before.exploited):
                    exploitation.append({
                        "ref_id": f"{source}:{cve}", "cve_id": cve, "kind": "exploitation",
                        "title": item["title"], "url": item.get("url"),
                        "published_on": (item.get("updated_at") or item.get("published_at")
                                         or now).date(),
                        "verified": True, "rank": None, "platform": None,
                        "exploit_type": None,
                        "details": {"advisory": advisory_id},
                    })
                if touched is not None:
                    touched.append(cve)
        if values:
            stmt = pg_insert(IntelAdvisory).values(values)
            cols = {c: stmt.excluded[c] for c in (
                "kind", "title", "severity", "url", "published_at", "updated_at", "withdrawn_at",
                "cve_ids", "aliases", "packages", "patch_available", "patched_at", "exploited",
                "cvss_vector", "cvss_score", "details", "last_seen_at")}
            session.execute(stmt.on_conflict_do_update(
                index_elements=[IntelAdvisory.__table__.c.source,
                                IntelAdvisory.__table__.c.advisory_id], set_=cols))
        stats["history"] += write_history(session, history)
        if exploitation:
            stats["history"] += upsert_exploit_refs(session, source, exploitation,
                                                    commit=False)["history"]
        if commit:
            session.commit()
        else:
            session.flush()
    return stats


def upsert_exploit_refs(session: Session, source: str, refs: Iterable[dict], *,
                        touched: list[str] | None = None,
                        commit: bool = True) -> dict[str, int]:
    """Store exploit / module / exploitation references; record first publication."""
    stats = {"seen": 0, "created": 0, "updated": 0, "history": 0}
    for batch in _batched(refs):
        unique = {(r["ref_id"], r["cve_id"]): r for r in batch}
        stats["seen"] += len(unique)
        cves = sorted({c for _, c in unique})
        existing = {(row[0], row[1]) for row in session.execute(
            select(IntelExploitRef.ref_id, IntelExploitRef.cve_id).where(
                IntelExploitRef.source == source, IntelExploitRef.cve_id.in_(cves))
        ).all()}
        now = _now()
        values, history = [], []
        for (ref_id, cve), ref in unique.items():
            new = (ref_id, cve) not in existing
            stats["created" if new else "updated"] += 1
            values.append({
                "id": uuid.uuid4(), "source": source, "ref_id": ref_id[:200], "cve_id": cve[:30],
                "kind": ref["kind"], "title": ref.get("title"), "url": ref.get("url"),
                "published_on": ref.get("published_on"), "verified": bool(ref.get("verified")),
                "rank": ref.get("rank"), "platform": ref.get("platform"),
                "exploit_type": ref.get("exploit_type"),
                "details": _jsonable(ref.get("details") or {}),
                "first_seen_at": now, "last_seen_at": now,
            })
            if new:
                history.append(history_row(
                    cve, "exploitation_reported" if ref["kind"] == "exploitation"
                    else "exploit_published", source, ref=ref_id,
                    occurred_at=ref.get("published_on"), url=ref.get("url"),
                    new={"title": ref.get("title"), "kind": ref["kind"],
                         "verified": bool(ref.get("verified")), "rank": ref.get("rank"),
                         "type": ref.get("exploit_type")}))
            if touched is not None:
                touched.append(cve)
        stmt = pg_insert(IntelExploitRef).values(values)
        session.execute(stmt.on_conflict_do_update(
            index_elements=[IntelExploitRef.__table__.c.source,
                            IntelExploitRef.__table__.c.ref_id,
                            IntelExploitRef.__table__.c.cve_id],
            set_={c: stmt.excluded[c] for c in ("kind", "title", "url", "published_on",
                                                "verified", "rank", "platform", "exploit_type",
                                                "details", "last_seen_at")}))
        stats["history"] += write_history(session, history)
        if commit:
            session.commit()
        else:
            session.flush()
    return stats
