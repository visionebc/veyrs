"""Public functions of the intel_plus module (other modules call these).

* ``exploit_status(session, cve_ids)`` -- the CONTRACTS.md function: global
  intel, no tenant.
* ``cve_history`` / ``cve_timeline`` / ``finding_timeline`` -- what changed
  and the exploitability timeline (tenant-bound where findings are read).
* ``lifecycle()`` / ``lifecycle_phase()`` -- the extended finding lifecycle.
* ``recompute_pending(session)`` -- re-score findings whose CVE gained intel.
* ``osv_lookup(session, packages)`` -- OSV advisories per package for the SBOM
  module (global intel, no tenant).
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Iterable

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy import cast
from sqlalchemy.orm import Session

from ... import modules
from ...models import (
    ALLOWED_TRANSITIONS, Cve, EpssHistory, Finding, FindingEvent, KevEntry, Vulnerability,
)
from ...models.vulnerability import EXTENDED_STATES
from . import sources, store
from .models import IntelAdvisory, IntelCveHistory, IntelExploitRef

UTC = dt.timezone.utc
KEY = "intel_plus"


def enabled() -> bool:
    try:
        return modules.is_enabled(KEY)
    except KeyError:
        return False


def _ids(cve_ids: Iterable[str]) -> list[str]:
    out: list[str] = []
    for value in cve_ids or []:
        key = str(value or "").strip().upper()
        if key and key not in out:
            out.append(key)
    return out


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()
    return value.isoformat()


def _ref_out(ref: IntelExploitRef) -> dict:
    return {"source": ref.source, "ref_id": ref.ref_id, "kind": ref.kind, "title": ref.title,
            "url": ref.url, "published": _iso(ref.published_on), "verified": ref.verified,
            "rank": ref.rank, "type": ref.exploit_type, "platform": ref.platform}


# --------------------------------------------------------------------------
# exploit_status (CONTRACTS.md)
# --------------------------------------------------------------------------

WINDOW = 2000


def exploit_status(session: Session, cve_ids: Iterable[str]) -> dict[str, dict]:
    """{cve_id: {kev, public_exploit, exploit_refs, epss, active_exploitation}}.

    Global intelligence: no tenant, no module check (callers check
    `modules.is_enabled("intel_plus")`). Extra keys: `weaponized` (a framework
    exploit module exists) and `exploitation_sources`.
    """
    ids = _ids(cve_ids)
    out: dict[str, dict] = {i: {"kev": False, "public_exploit": False, "exploit_refs": [],
                                "epss": None, "active_exploitation": False,
                                "weaponized": False, "exploitation_sources": []} for i in ids}
    for start in range(0, len(ids), WINDOW):
        window = ids[start:start + WINDOW]
        for cve_id, kev, epss in session.execute(
                select(Cve.id, Cve.kev, Cve.epss_score).where(Cve.id.in_(window))).all():
            out[cve_id]["kev"] = bool(kev)
            out[cve_id]["epss"] = epss
        for (cve_id,) in session.execute(
                select(KevEntry.cve_id).where(KevEntry.cve_id.in_(window))).all():
            out[cve_id]["kev"] = True
        for ref in session.execute(
                select(IntelExploitRef).where(IntelExploitRef.cve_id.in_(window))
                .order_by(IntelExploitRef.cve_id, IntelExploitRef.published_on.nullslast(),
                          IntelExploitRef.source, IntelExploitRef.ref_id)).scalars():
            entry = out[ref.cve_id]
            entry["exploit_refs"].append(_ref_out(ref))
            if ref.kind in ("exploit", "module"):
                entry["public_exploit"] = True
            if ref.kind == "module" and (ref.exploit_type or "exploit") == "exploit":
                entry["weaponized"] = True
            if ref.kind == "exploitation" and ref.source not in entry["exploitation_sources"]:
                entry["exploitation_sources"].append(ref.source)
    for entry in out.values():
        if entry["kev"] and "cisa_kev" not in entry["exploitation_sources"]:
            entry["exploitation_sources"].insert(0, "cisa_kev")
        entry["active_exploitation"] = bool(entry["exploitation_sources"])
    return out


# --------------------------------------------------------------------------
# history
# --------------------------------------------------------------------------

HISTORY_LABEL = {
    "cvss_changed": "CVSS changed",
    "kev_added": "Added to CISA KEV",
    "exploit_published": "Public exploit published",
    "exploitation_reported": "Exploitation reported",
    "advisory_published": "Advisory published",
    "patch_available": "Patch available",
    "malicious_package": "Malicious package advisory",
    "epss": "EPSS",
}
#: Kinds that can move a finding's priority -> re-score when they arrive.
PRIORITY_KINDS = ("cvss_changed", "kev_added", "exploit_published", "exploitation_reported")


def _history_out(row: IntelCveHistory) -> dict:
    return {"kind": row.kind, "label": HISTORY_LABEL.get(row.kind, row.kind),
            "source": row.source, "occurred_at": _iso(row.occurred_at),
            "recorded_at": _iso(row.recorded_at), "ref": row.ref, "url": row.url,
            "old": row.old_value, "new": row.new_value}


def epss_points(session: Session, cve_id: str, *, min_delta: float = 0.05) -> list[dict]:
    """The EPSS series reduced to its meaningful points.

    First and last snapshot, plus every day the probability moved by at least
    `min_delta` from the last kept point (or doubled). Read from
    `epss_history`, which the core EPSS feed already maintains.
    """
    rows = session.execute(
        select(EpssHistory.scored_on, EpssHistory.score, EpssHistory.percentile)
        .where(EpssHistory.cve_id == cve_id).order_by(EpssHistory.scored_on)).all()
    kept: list[dict] = []
    for index, (day, score, percentile) in enumerate(rows):
        last = kept[-1] if kept else None
        if last is None or index == len(rows) - 1 or abs(score - last["score"]) >= min_delta \
                or (last["score"] > 0 and score >= 2 * last["score"] and score >= 0.01):
            kept.append({"date": day.isoformat(), "score": score, "percentile": percentile})
    return kept


def cve_history(session: Session, cve_id: str, *, limit: int = 500) -> dict:
    cve_id = cve_id.strip().upper()
    rows = session.execute(
        select(IntelCveHistory).where(IntelCveHistory.cve_id == cve_id)
        .order_by(IntelCveHistory.occurred_at.nullsfirst(), IntelCveHistory.recorded_at)
        .limit(limit)).scalars().all()
    items = [_history_out(r) for r in rows]
    for point in epss_points(session, cve_id):
        items.append({"kind": "epss", "label": "EPSS", "source": "epss",
                      "occurred_at": point["date"] + "T00:00:00+00:00", "recorded_at": None,
                      "ref": None, "url": None, "old": {}, "new": point})
    items.sort(key=lambda i: (i["occurred_at"] or i["recorded_at"] or ""))
    return {"cve_id": cve_id, "items": items, "count": len(items)}


def recent_history(session: Session, *, kind: str | None = None,
                   since: dt.datetime | None = None, limit: int = 100) -> list[dict]:
    stmt = select(IntelCveHistory)
    if kind:
        stmt = stmt.where(IntelCveHistory.kind == kind)
    if since:
        stmt = stmt.where(IntelCveHistory.recorded_at >= since)
    rows = session.execute(stmt.order_by(IntelCveHistory.recorded_at.desc())
                           .limit(limit)).scalars().all()
    return [{"cve_id": r.cve_id, **_history_out(r)} for r in rows]


def record_cvss_change(session: Session, cve: Cve, before: dict | None) -> None:
    """CVE listener (services.intelligence.CVE_LISTENERS): one row per CVSS change."""
    if before is None or not enabled():
        return
    fields = ("cvss4_score", "cvss4_vector", "cvss3_base_score", "cvss3_vector",
              "cvss2_base_score", "cvss2_vector")
    after = {f: getattr(cve, f, None) for f in fields}
    old = {f: before.get(f) for f in fields}
    if old == after or not any(v is not None for v in old.values()):
        return
    ref = "|".join(str(after[f]) for f in fields)
    row = store.history_row(cve.id, "cvss_changed", "nvd", ref=ref,
                            occurred_at=cve.modified_at or dt.datetime.now(UTC),
                            old={k: v for k, v in old.items() if v is not None},
                            new={k: v for k, v in after.items() if v is not None})
    with session.begin_nested():
        store.write_history(session, [row])


def sync_kev_history(session: Session) -> int:
    """KEV inclusions into the history (date_added is CISA's own date)."""
    rows = [store.history_row(cve_id, "kev_added", "cisa_kev", occurred_at=added,
                              url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                              new={"date_added": _iso(added), "due_date": _iso(due),
                                   "ransomware": bool(ransom)})
            for cve_id, added, due, ransom in session.execute(
                select(KevEntry.cve_id, KevEntry.date_added, KevEntry.due_date,
                       KevEntry.known_ransomware)).all()]
    written = 0
    for start in range(0, len(rows), store.BATCH):
        written += store.write_history(session, rows[start:start + store.BATCH])
    session.commit()
    return written


# --------------------------------------------------------------------------
# exploitability timeline
# --------------------------------------------------------------------------

#: Milestones in their natural order (the order a defender reads them).
MILESTONES = ("published", "first_advisory", "patch_available", "first_exploit",
              "kev_added", "first_exploitation")


def _moment(value: Any) -> str | None:
    """Every timeline instant as a full UTC ISO datetime, so they sort and subtract."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        from .parsers import parse_time

        value = parse_time(value)
        if value is None:
            return None
    if isinstance(value, dt.date) and not isinstance(value, dt.datetime):
        value = dt.datetime(value.year, value.month, value.day, tzinfo=UTC)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def _event(at: Any, kind: str, label: str, source: str, **extra: Any) -> dict:
    return {"at": _moment(at), "kind": kind, "label": label, "source": source,
            "milestone": False, **extra}


def _advisories_for(session: Session, cve_id: str) -> list[IntelAdvisory]:
    return list(session.execute(
        select(IntelAdvisory).where(IntelAdvisory.cve_ids.op("@>")(cast([cve_id], JSONB)))
        .order_by(IntelAdvisory.published_at.nullslast())).scalars())


def _tip_sightings(session: Session, organization_id: uuid.UUID | None,
                   cve_id: str) -> list[dict]:
    """TIP indicators naming the CVE (tenant), when the tip module exists and is on."""
    if organization_id is None:
        return []
    try:
        if not modules.is_enabled("tip"):
            return []
        from ..tip import service as tip_service  # type: ignore[import-not-found]

        found = tip_service.lookup(session, organization_id, [cve_id]) or {}
    except (KeyError, ImportError, AttributeError):
        return []
    return list(found.get(cve_id) or found.get(cve_id.lower()) or [])


def cve_timeline(session: Session, cve_id: str, *,
                 organization_id: uuid.UUID | None = None) -> dict | None:
    cve_id = cve_id.strip().upper()
    cve = session.get(Cve, cve_id)
    status = exploit_status(session, [cve_id])[cve_id]
    advisories = _advisories_for(session, cve_id)
    refs = session.execute(select(IntelExploitRef).where(IntelExploitRef.cve_id == cve_id)
                           ).scalars().all()
    kev = session.get(KevEntry, cve_id)
    if cve is None and not advisories and not refs:
        return None
    events: list[dict] = []
    if cve is not None and cve.published_at:
        events.append(_event(cve.published_at, "published", "CVE published", cve.source or "nvd"))
    for adv in advisories:
        label = {"malicious": "Malicious package advisory"}.get(adv.kind, "Advisory published")
        events.append(_event(adv.published_at, "advisory", label, adv.source,
                             ref=adv.advisory_id, url=adv.url, title=adv.title))
        if adv.patch_available:
            events.append(_event(adv.patched_at or adv.published_at, "patch",
                                 "Patch available", adv.source, ref=adv.advisory_id,
                                 url=adv.url))
    for ref in refs:
        if ref.kind == "exploitation":
            events.append(_event(ref.published_on, "exploitation", "Exploitation reported",
                                 ref.source, ref=ref.ref_id, url=ref.url, title=ref.title))
        else:
            events.append(_event(ref.published_on, "exploit",
                                 "Exploit module published" if ref.kind == "module"
                                 else "Public exploit published", ref.source,
                                 ref=ref.ref_id, url=ref.url, title=ref.title,
                                 verified=ref.verified, rank=ref.rank))
    if kev is not None:
        events.append(_event(kev.date_added, "kev", "Added to CISA KEV", "cisa_kev",
                             due=_iso(kev.due_date), ransomware=kev.known_ransomware))
    for point in epss_points(session, cve_id):
        events.append(_event(point["date"], "epss", "EPSS", "epss", score=point["score"],
                             percentile=point["percentile"]))
    for row in session.execute(
            select(IntelCveHistory).where(IntelCveHistory.cve_id == cve_id,
                                          IntelCveHistory.kind == "cvss_changed")).scalars():
        events.append(_event(row.occurred_at or row.recorded_at, "cvss", "CVSS changed",
                             row.source, old=row.old_value, new=row.new_value))
    for sighting in _tip_sightings(session, organization_id, cve_id):
        seen = sighting.get("first_seen") or sighting.get("created_at") or sighting.get("seen_at")
        events.append(_event(seen, "sighting", "Threat-intel sighting", "tip",
                             ref=str(sighting.get("id") or ""), title=sighting.get("value")
                             or sighting.get("name")))
    milestones = _milestones(events)
    events.sort(key=lambda e: (e["at"] or "9999", e["kind"]))
    return {"cve_id": cve_id, "events": events, "milestones": milestones,
            "intervals": _intervals(milestones), "exploitability": status}


def _milestones(events: list[dict]) -> dict[str, dict | None]:
    first: dict[str, dict | None] = {m: None for m in MILESTONES}
    mapping = {"published": "published", "advisory": "first_advisory",
               "patch": "patch_available", "exploit": "first_exploit", "kev": "kev_added",
               "exploitation": "first_exploitation", "sighting": "first_exploitation"}
    for event in events:
        name = mapping.get(event["kind"])
        if name is None or event["at"] is None:
            continue
        if first[name] is None or event["at"] < first[name]["at"]:
            first[name] = event
    for event in first.values():
        if event is not None:
            event["milestone"] = True
    if first["kev_added"] and (first["first_exploitation"] is None or
                               first["kev_added"]["at"] < first["first_exploitation"]["at"]):
        first["first_exploitation"] = first["kev_added"]
    return {k: ({"at": v["at"], "source": v["source"], "ref": v.get("ref")} if v else None)
            for k, v in first.items()}


def _days(a: str | None, b: str | None) -> int | None:
    if not a or not b:
        return None
    try:
        return (dt.datetime.fromisoformat(b) - dt.datetime.fromisoformat(a)).days
    except ValueError:
        return None


def _intervals(m: dict[str, dict | None]) -> dict[str, int | None]:
    at = {k: (v or {}).get("at") for k, v in m.items()}
    return {
        "published_to_first_exploit_days": _days(at["published"], at["first_exploit"]),
        "published_to_patch_days": _days(at["published"], at["patch_available"]),
        "published_to_kev_days": _days(at["published"], at["kev_added"]),
        "exploit_before_patch": bool(at["first_exploit"] and at["patch_available"]
                                     and at["first_exploit"] < at["patch_available"]),
    }


# --------------------------------------------------------------------------
# lifecycle
# --------------------------------------------------------------------------

#: The nine lifecycle phases the console shows, over the state machine.
PHASES: dict[str, tuple[str, ...]] = {
    "detected": ("new",),
    "confirmed": ("confirmed", "triaged", "risk_assessed", "assigned", "in_progress",
                  "mitigation", "deferred"),
    "exploitable": ("exploitable",),
    "mitigated": ("mitigated",),
    "remediated": ("remediated", "verification"),
    "verified": ("verified", "closed"),
    "accepted_risk": ("accepted_risk", "exception"),
    "false_positive": ("false_positive", "duplicate"),
    "reopened": ("reopened",),
}
PHASE_LABEL = {"detected": "Detected", "confirmed": "Confirmed", "exploitable": "Exploitable",
               "mitigated": "Mitigated", "remediated": "Remediated", "verified": "Verified",
               "accepted_risk": "Accepted risk", "false_positive": "False positive",
               "reopened": "Reopened"}
PHASE_OF = {state: phase for phase, states in PHASES.items() for state in states}


def lifecycle_phase(state: str, *, reopened: bool = False) -> str:
    """Phase of a state. A `new` finding that was reopened by a rescan is `reopened`."""
    if state == "new" and reopened:
        return "reopened"
    return PHASE_OF.get(state, "confirmed")


def lifecycle() -> dict:
    on = enabled()
    return {
        "extended_enabled": on,
        "extended_states": sorted(EXTENDED_STATES),
        "phases": [{"key": k, "label": PHASE_LABEL[k], "states": list(v)}
                   for k, v in PHASES.items()],
        "transitions": {state: sorted(t for t in targets
                                      if on or t not in EXTENDED_STATES)
                        for state, targets in sorted(ALLOWED_TRANSITIONS.items())},
    }


def finding_timeline(session: Session, finding: Finding) -> dict:
    """The CVE timeline plus this finding's own life on this asset."""
    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    cve_id = vulnerability.cve_id if vulnerability is not None else None
    base = (cve_timeline(session, cve_id, organization_id=finding.organization_id)
            if cve_id else None) or {"cve_id": cve_id, "events": [],
                                     "milestones": {m: None for m in MILESTONES},
                                     "intervals": {}, "exploitability": None}
    events = list(base["events"])
    events.append(_event(finding.first_seen_at or finding.detected_at, "detected",
                         "Detected on this asset", finding.scanner or "veyrs"))
    reopened = False
    for ev in session.execute(
            select(FindingEvent).where(FindingEvent.finding_id == finding.id)
            .order_by(FindingEvent.created_at)).scalars():
        if ev.event == "reopened":
            reopened = True
            events.append(_event(ev.created_at, "reopened", "Reopened", ev.actor_label,
                                 state=ev.to_state))
            continue
        if ev.event == "state_changed" or (ev.to_state and ev.event != "detected"):
            if ev.to_state in ("remediated", "verified", "mitigated", "confirmed",
                               "exploitable", "accepted_risk", "false_positive", "reopened",
                               "closed"):
                kind = {"remediated": "remediation", "verified": "verification",
                        "closed": "verification"}.get(ev.to_state, ev.to_state)
                events.append(_event(ev.created_at, kind,
                                     PHASE_LABEL.get(PHASE_OF.get(ev.to_state, ""),
                                                     ev.to_state.replace("_", " ").title()),
                                     ev.actor_label, state=ev.to_state))
                reopened = reopened if ev.to_state != "new" else reopened
    if finding.remediated_at and not any(e["kind"] == "remediation" for e in events):
        events.append(_event(finding.remediated_at, "remediation", "Remediated", "veyrs"))
    if finding.verified_at and not any(e["kind"] == "verification" for e in events):
        events.append(_event(finding.verified_at, "verification", "Verified", "veyrs"))
    events.sort(key=lambda e: (e["at"] or "9999", e["kind"]))
    detected = _moment(finding.first_seen_at or finding.detected_at)
    first_exploit = (base["milestones"].get("first_exploit") or {}).get("at")
    exploited = (base["milestones"].get("first_exploitation") or {}).get("at")
    remediated = _moment(finding.remediated_at)
    return {
        **base, "events": events, "finding_id": str(finding.id), "state": finding.state,
        "phase": lifecycle_phase(finding.state, reopened=reopened and finding.state == "new"),
        "finding_intervals": {
            "detected_to_remediated_days": _days(detected, remediated),
            "exploit_to_detected_days": _days(first_exploit, detected),
            "exposed_while_exploited_days": _days(
                max(filter(None, [exploited, detected])) if exploited else None,
                remediated or _moment(dt.datetime.now(UTC))) if exploited else None,
        },
    }


# --------------------------------------------------------------------------
# recompute
# --------------------------------------------------------------------------

MAX_RECOMPUTE_IDS = 50_000


def recompute_pending(session: Session, *, now: dt.datetime | None = None) -> dict:
    """Re-score open findings whose CVE gained priority-relevant intel.

    Reads `intel_cve_history` rows recorded after the watermark kept in the
    module's installation setting. Idempotent; a crash re-processes a window,
    never skips one.
    """
    from ...services import intel_pipeline

    now = now or dt.datetime.now(UTC)
    block = sources.settings_block(session)
    mark = block.get("recompute_watermark")
    since = dt.datetime.fromisoformat(mark) if mark else None
    stmt = select(IntelCveHistory.cve_id, IntelCveHistory.recorded_at).where(
        IntelCveHistory.kind.in_(PRIORITY_KINDS))
    if since is not None:
        stmt = stmt.where(IntelCveHistory.recorded_at > since)
    rows = session.execute(stmt.order_by(IntelCveHistory.recorded_at)
                           .limit(MAX_RECOMPUTE_IDS)).all()
    if not rows:
        return {"cve_ids": 0, "findings": 0, "changed": 0}
    ids = sorted({r[0] for r in rows})
    result = intel_pipeline.rescore_for_cves(session, ids, reason="intel_plus refresh")
    block = sources.settings_block(session)
    block["recompute_watermark"] = rows[-1][1].isoformat()
    sources.save_block(session, block)
    session.commit()
    return {"cve_ids": len(ids), "findings": result["findings"], "changed": result["changed"]}


__all__ = ["exploit_status", "cve_history", "cve_timeline", "finding_timeline", "lifecycle",
           "lifecycle_phase", "recompute_pending", "sync_kev_history", "recent_history"]


# --------------------------------------------------------------------------
# OSV advisories for the SBOM module (contract: sbom/osv.local_advisories)
# --------------------------------------------------------------------------
def _osv_covered(session: Session) -> set[str]:
    """Ecosystems this installation's OSV source synchronises and holds data for."""
    spec = sources.get("osv")
    cfg = sources.config(session, spec)
    if not cfg["enabled"]:
        return set()
    covered = set()
    for eco in cfg["options"].get("ecosystems") or []:
        present = session.execute(select(IntelAdvisory.id).where(
            IntelAdvisory.source == "osv",
            IntelAdvisory.packages.contains([{"ecosystem": eco}])).limit(1)).first()
        if present is not None:
            covered.add(eco)
    return covered


def _osv_record(row: IntelAdvisory, eco: str, key: str) -> dict:
    """The stored advisory in OSV schema shape, affected entries of this package only."""
    affected = []
    for p in row.packages or []:
        if p.get("ecosystem") != eco or (p.get("key") or (p.get("name") or "").lower()) != key:
            continue
        ranges = p.get("ranges")
        if ranges is None:  # stored before ranges were kept: rebuild from the summary
            events = [{"introduced": v.lstrip(">=")} for v in (p.get("vulnerable_range") or "").split(",") if v]
            events = (events or [{"introduced": "0"}]) + [{"fixed": f} for f in p.get("fixed") or []]
            ranges = [{"type": "ECOSYSTEM", "events": events}]
        affected.append({"package": {"ecosystem": eco, "name": p.get("name")},
                         "ranges": ranges, "versions": list(p.get("versions") or [])})
    severity = []
    if row.cvss_vector:
        kind = "CVSS_V4" if row.cvss_vector.startswith("CVSS:4") else "CVSS_V3"
        severity.append({"type": kind, "score": row.cvss_vector})
    return {"id": row.advisory_id, "aliases": list(row.aliases or []), "summary": row.title,
            "modified": _iso(row.updated_at), "published": _iso(row.published_at),
            "withdrawn": _iso(row.withdrawn_at), "severity": severity, "affected": affected,
            "database_specific": {"severity": row.severity} if row.severity else {}}


def osv_lookup(session: Session, packages: list[dict]) -> dict[str, list[dict]] | None:
    """OSV advisories per package: ``{"<ecosystem>:<name>": [OSV advisory, ...]}``.

    `packages` = ``[{"ecosystem": "PyPI", "name": "django"}, ...]`` (the SBOM
    module passes its normalised names; matching is case- and, for PyPI,
    separator-insensitive). A key is present only for a package whose
    ecosystem the OSV source covers (enabled, synchronised at least once): an
    absent key means "not covered here", so the caller uses its own store for
    it; a present key with ``[]`` means "covered, no advisory". Withdrawn
    advisories are returned with ``withdrawn`` set (the caller drops them).
    None while the module is off. Global intel: no tenant.
    """
    if not enabled():
        return None
    from .parsers import package_key

    covered = _osv_covered(session)
    wanted: dict[tuple[str, str], str] = {}
    for p in packages or []:
        eco, name = p.get("ecosystem"), p.get("name")
        if eco in covered and name:
            wanted[(eco, package_key(eco, name))] = f"{eco}:{name}"
    out: dict[str, list[dict]] = {v: [] for v in wanted.values()}
    items = list(wanted.items())
    for i in range(0, len(items), 200):
        chunk = items[i:i + 200]
        conds = [IntelAdvisory.packages.contains([{"ecosystem": eco, "key": k}]) for (eco, k), _ in chunk]
        rows = session.execute(select(IntelAdvisory).where(
            IntelAdvisory.source == "osv", or_(*conds))).scalars().all()
        for row in rows:
            for (eco, k), label in chunk:
                if any(pk.get("ecosystem") == eco and pk.get("key") == k for pk in row.packages or []):
                    out[label].append(_osv_record(row, eco, k))
    return out
