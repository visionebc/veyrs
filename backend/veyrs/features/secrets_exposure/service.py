"""Secrets exposure: recording masked sightings, unifying sources, reading back.

Three ways in, one record per secret:

1. **Report import** (`import_report`): a Gitleaks / TruffleHog / Trivy report
   goes through the core importer (`services.importers.run_import`, so it also
   becomes findings like any other scan) and the same bytes are re-read by the
   pure parser for the places each secret was seen.
2. **Findings sync** (`sync_findings`): findings created through the normal
   `/imports` API whose `evidence` carries a `secret` block (any scanner that
   masks at parse time) are folded in -- generic on the evidence shape, never
   on a scanner name.
3. **Native scanner** (`record_outcome`): uploads and repositories.

Deduplication is by fingerprint (`services.secret_mask`): equal values from
any tool are one secret with many sightings. A tool that redacts the value
(Trivy) yields a `loc:` fingerprint; such a sighting is merged into the
value-fingerprinted secret seen at the same asset + path + line when there is
one, in whichever order the two arrive.

Every function binds the tenant (`set_tenant`); the caller commits.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import logging
import uuid
from typing import Any, Iterable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...db import set_tenant
from ...models import Asset, Finding
from ...services import secret_mask
from . import guidance
from .models import SEVERITIES, STATUSES, ExposedSecret, SecretExposureState, SecretScanJob, SecretSighting
from .scanner import Outcome

log = logging.getLogger("veyrs.secrets_exposure")
UTC = dt.timezone.utc
NATIVE_SCANNER = "secrets_exposure"
REPORT_SOURCES = ("gitleaks", "trufflehog", "trivy")


def now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _rank(severity: str | None) -> int:
    try:
        return SEVERITIES.index(severity or "high")
    except ValueError:
        return SEVERITIES.index("high")


def _location_hash(source: str, loc: dict[str, Any], asset_id: uuid.UUID | None) -> str:
    raw = "\x1f".join(str(x if x is not None else "") for x in (
        source, loc.get("repository"), loc.get("path"), loc.get("line"), loc.get("commit"),
        loc.get("archive_member"), asset_id))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _clip(value: Any, n: int) -> str | None:
    if value in (None, ""):
        return None
    return str(value)[:n]


def _int(value: Any) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _valid_masked(masked: Any) -> bool:
    return (isinstance(masked, dict) and isinstance(masked.get("fingerprint"), str)
            and masked["fingerprint"].startswith((secret_mask.FINGERPRINT_PREFIX,
                                                  secret_mask.LOCATION_PREFIX)))


# --------------------------------------------------------------------------
# recording
# --------------------------------------------------------------------------
class Tally:
    def __init__(self) -> None:
        self.hits = self.secrets_new = self.sightings_new = self.findings = 0

    def as_dict(self) -> dict[str, int]:
        return {"hits": self.hits, "secrets_new": self.secrets_new,
                "sightings_new": self.sightings_new, "findings": self.findings}


def _secret_for(session: Session, org_id: uuid.UUID, masked: dict, severity: str,
                at: dt.datetime, tally: Tally) -> ExposedSecret:
    fp = masked["fingerprint"]
    row = session.execute(select(ExposedSecret).where(
        ExposedSecret.organization_id == org_id, ExposedSecret.fingerprint == fp)).scalars().first()
    if row is None:
        stype = _clip(masked.get("type") or "generic", 80) or "generic"
        row = ExposedSecret(
            organization_id=org_id, fingerprint=fp, secret_type=stype,
            preview=_clip(masked.get("preview") or "…", 16) or "…",
            length=_int(masked.get("length")), severity=severity if severity in SEVERITIES else "high",
            status="open", first_seen_at=at, last_seen_at=at, sources=[], sighting_count=0,
            remediation_key=guidance.key_for(stype))
        session.add(row)
        session.flush()
        tally.secrets_new += 1
    else:
        if _rank(severity) > _rank(row.severity):
            row.severity = severity
        row.last_seen_at = max(row.last_seen_at, at)
    return row


def _merge_into(session: Session, target: ExposedSecret, loser: ExposedSecret) -> None:
    """Move every sighting of `loser` (a `loc:` secret) onto `target`, then drop it."""
    for s in session.execute(select(SecretSighting).where(
            SecretSighting.secret_id == loser.id)).scalars().all():
        dup = session.execute(select(SecretSighting).where(
            SecretSighting.secret_id == target.id,
            SecretSighting.location_hash == s.location_hash)).scalars().first()
        if dup is not None:
            dup.seen_count += s.seen_count
            dup.last_seen_at = max(dup.last_seen_at, s.last_seen_at)
            session.delete(s)
        else:
            s.secret_id = target.id
    target.sources = sorted(set(target.sources or []) | set(loser.sources or []))
    target.first_seen_at = min(target.first_seen_at, loser.first_seen_at)
    if _rank(loser.severity) > _rank(target.severity):
        target.severity = loser.severity
    session.flush()
    session.delete(loser)
    session.flush()


def _place_match(session: Session, org_id: uuid.UUID, asset_id, path, line, *, prefix: str):  # noqa: ANN001
    if not path or line is None:
        return None
    return session.execute(
        select(ExposedSecret).join(SecretSighting, SecretSighting.secret_id == ExposedSecret.id)
        .where(ExposedSecret.organization_id == org_id, ExposedSecret.fingerprint.like(prefix + "%"),
               SecretSighting.path == path, SecretSighting.line == line,
               (SecretSighting.asset_id == asset_id) if asset_id is not None
               else SecretSighting.asset_id.is_(None))
    ).scalars().first()


def record_sighting(session: Session, org_id: uuid.UUID, *, masked: dict, severity: str,
                    source: str, location: dict[str, Any], rule_id: str | None = None,
                    asset_id: uuid.UUID | None = None, finding_id: uuid.UUID | None = None,
                    repository_id: uuid.UUID | None = None, scan_job_id: uuid.UUID | None = None,
                    at: dt.datetime | None = None, tally: Tally | None = None) -> ExposedSecret | None:
    """The one write path. `masked` is a `secret_mask.describe*()` dict -- never a value."""
    if not _valid_masked(masked):
        return None
    tally = tally if tally is not None else Tally()
    at = at or now()
    loc = {"repository": _clip(location.get("repository"), 400), "path": _clip(location.get("path"), 2000),
           "line": _int(location.get("line")), "commit": _clip(location.get("commit"), 80),
           "archive_member": _clip(location.get("archive_member"), 2000)}
    tally.hits += 1
    fp = masked["fingerprint"]
    secret: ExposedSecret | None = None
    if fp.startswith(secret_mask.LOCATION_PREFIX):
        # A redacted sighting: the value-fingerprinted secret at this place, if any.
        secret = _place_match(session, org_id, asset_id, loc["path"], loc["line"],
                              prefix=secret_mask.FINGERPRINT_PREFIX)
        if secret is not None:
            secret.last_seen_at = max(secret.last_seen_at, at)
            if _rank(severity) > _rank(secret.severity):
                secret.severity = severity
    if secret is None:
        secret = _secret_for(session, org_id, masked, severity, at, tally)
        if fp.startswith(secret_mask.FINGERPRINT_PREFIX):
            loser = _place_match(session, org_id, asset_id, loc["path"], loc["line"],
                                 prefix=secret_mask.LOCATION_PREFIX)
            if loser is not None and loser.id != secret.id:
                _merge_into(session, secret, loser)

    lhash = _location_hash(source, loc, asset_id)
    sighting = session.execute(select(SecretSighting).where(
        SecretSighting.secret_id == secret.id, SecretSighting.location_hash == lhash)).scalars().first()
    if sighting is None:
        sighting = SecretSighting(
            organization_id=org_id, secret_id=secret.id, source=_clip(source, 40) or "unknown",
            rule_id=_clip(rule_id or masked.get("type"), 120), repository=loc["repository"],
            path=loc["path"], line=loc["line"], commit_sha=loc["commit"],
            archive_member=loc["archive_member"], asset_id=asset_id, finding_id=finding_id,
            repository_id=repository_id, scan_job_id=scan_job_id, location_hash=lhash,
            seen_count=1, first_seen_at=at, last_seen_at=at)
        session.add(sighting)
        tally.sightings_new += 1
    else:
        sighting.seen_count += 1
        sighting.last_seen_at = at
        sighting.finding_id = finding_id or sighting.finding_id
        sighting.scan_job_id = scan_job_id or sighting.scan_job_id
    secret.sources = sorted(set(secret.sources or []) | {sighting.source})
    session.flush()
    secret.sighting_count = session.execute(select(func.count()).select_from(SecretSighting).where(
        SecretSighting.secret_id == secret.id)).scalar_one()
    return secret


# --------------------------------------------------------------------------
# native results -> sightings (+ findings when an asset is linked)
# --------------------------------------------------------------------------
def record_outcome(session: Session, org_id: uuid.UUID, outcome: Outcome, *, source: str,
                   repository: str | None = None, commit: str | None = None,
                   asset: Asset | None = None, repository_id: uuid.UUID | None = None,
                   job: SecretScanJob | None = None) -> Tally:
    set_tenant(session, org_id)
    tally = Tally()
    finding_ids: dict[tuple[str, str, int], uuid.UUID] = {}
    if asset is not None and outcome.hits:
        finding_ids = _native_findings(session, org_id, outcome, asset, repository, commit, tally)
    at = now()
    for item in outcome.hits:
        record_sighting(
            session, org_id, masked=item.hit.masked, severity=item.hit.severity, source=source,
            rule_id=item.hit.rule_id,
            location={"repository": repository, "path": item.path, "line": item.hit.line,
                      "commit": commit, "archive_member": item.archive_member},
            asset_id=asset.id if asset is not None else None,
            finding_id=finding_ids.get((item.hit.masked["fingerprint"], item.path, item.hit.line)),
            repository_id=repository_id, scan_job_id=job.id if job is not None else None,
            at=at, tally=tally)
    if job is not None:
        job.files_scanned = outcome.files_scanned
        job.bytes_scanned = outcome.bytes_scanned
        job.skipped = dict(outcome.skipped)
        job.hits, job.secrets_new = tally.hits, tally.secrets_new
        job.sightings_new, job.findings = tally.sightings_new, tally.findings
    return tally


def _native_findings(session: Session, org_id: uuid.UUID, outcome: Outcome, asset: Asset,
                     repository: str | None, commit: str | None, tally: Tally
                     ) -> dict[tuple[str, str, int], uuid.UUID]:
    """Findings through the unified ingest, on the LINKED asset only (never inferred).

    One finding per secret per asset (`secrets_exposure` dedupe = unique_id +
    asset, unique_id = the fingerprint). Absence never closes one: a secret
    removed from HEAD is still in the history, so `close_absent=False`.
    """
    from ...services.importers.base import ImportOptions, ScanRecord, ingest

    records, keys = [], []
    for item in outcome.hits:
        masked = item.hit.masked
        g = guidance.for_type(item.hit.rule_id)
        records.append(ScanRecord(
            title=f"Exposed secret: {item.hit.title}"[:500], plugin_id=item.hit.rule_id,
            unique_id=masked["fingerprint"], severity=item.hit.severity,
            description=("A credential was found by the VEYRS secrets scanner. Treat it as "
                         "disclosed: revoke it, rotate it, then purge it from history."),
            solution=f"{g['revoke']} {g['rotate']}", file_path=item.path, line=item.hit.line,
            repository=repository, commit_sha=commit,
            evidence={"secret": dict(masked), "rule": item.hit.rule_id,
                      "secret_location": {"repository": repository, "path": item.path,
                                          "line": item.hit.line, "commit": commit,
                                          "archive_member": item.archive_member}},
            hostname=None))
        keys.append((masked["fingerprint"], item.path, item.hit.line))
    result = ingest(session, org_id, records, scanner=NATIVE_SCANNER,
                    options=ImportOptions(target_asset=asset.name, close_absent=False,
                                          repository=repository))
    tally.findings = result.created + result.updated
    out: dict[tuple[str, str, int], uuid.UUID] = {}
    fids = [uuid.UUID(f) for f in result.finding_ids]
    if len(fids) == len(keys):
        out = dict(zip(keys, fids))
    return out


# --------------------------------------------------------------------------
# findings -> sightings (report import and the sync)
# --------------------------------------------------------------------------
def location_of_finding(finding: Finding) -> dict[str, Any]:
    ev = finding.evidence or {}
    loc = ev.get("secret_location") if isinstance(ev.get("secret_location"), dict) else {}
    app = ev.get("appsec") if isinstance(ev.get("appsec"), dict) else {}
    return {
        "repository": loc.get("repository") or app.get("repository"),
        "path": loc.get("path") or app.get("path") or ev.get("file_path") or ev.get("target") or finding.path,
        "line": loc.get("line") or app.get("line") or ev.get("line"),
        "commit": loc.get("commit") or app.get("commit") or ev.get("commit"),
        "archive_member": loc.get("archive_member"),
    }


def fold_finding(session: Session, org_id: uuid.UUID, finding: Finding, tally: Tally,
                 location: dict[str, Any] | None = None) -> bool:
    masked = (finding.evidence or {}).get("secret")
    if not _valid_masked(masked):
        return False
    record_sighting(session, org_id, masked=masked, severity=finding.severity or "high",
                    source=(finding.scanner or "scanner")[:40], location=location or location_of_finding(finding),
                    rule_id=(finding.evidence or {}).get("rule") or finding.scanner_plugin_id,
                    asset_id=finding.asset_id, finding_id=finding.id, tally=tally)
    return True


def _secret_findings(session: Session, org_id: uuid.UUID):  # noqa: ANN202
    return select(Finding).where(Finding.organization_id == org_id,
                                 Finding.evidence.has_key("secret"))  # noqa: W601


def sync_findings(session: Session, org_id: uuid.UUID, *, full: bool = False, limit: int = 20_000) -> dict:
    """Fold secret findings changed since the last sync (or all, `full`)."""
    set_tenant(session, org_id)
    state = session.execute(select(SecretExposureState).where(
        SecretExposureState.organization_id == org_id)).scalars().first()
    if state is None:
        state = SecretExposureState(organization_id=org_id)
        session.add(state)
    started = now()
    stmt = _secret_findings(session, org_id)
    if state.last_sync_at is not None and not full:
        # Five minutes of overlap: a finding written by a transaction that
        # committed just after the previous watermark is still picked up.
        stmt = stmt.where(Finding.updated_at >= state.last_sync_at - dt.timedelta(minutes=5))
    rows = session.execute(stmt.order_by(Finding.updated_at).limit(limit)).scalars().all()
    tally = Tally()
    folded = sum(1 for f in rows if fold_finding(session, org_id, f, tally))
    state.last_sync_at = started
    session.flush()
    return {"findings_examined": len(rows), "findings_folded": folded, **tally.as_dict()}


def import_report(session: Session, org_id: uuid.UUID, payload: bytes, *, source: str | None,
                  filename: str, target_asset: str | None, repository: str | None,
                  actor_id: uuid.UUID | None) -> dict:
    """A secrets report -> core import (findings) + masked sightings of every place."""
    from ...services import importers
    from ...services.importers.base import ImportOptions

    set_tenant(session, org_id)
    run = importers.run_import(
        session, org_id, payload, source=source, filename=filename, actor_id=actor_id,
        options=ImportOptions(target_asset=target_asset, repository=repository, close_absent=False))
    out = {"import_run_id": str(run.id), "source": run.source, "status": run.status,
           "error": run.error, "findings_created": run.findings_created,
           "findings_updated": run.findings_updated, "records_rejected": run.records_rejected,
           "reject_reasons": run.reject_reasons}
    if run.status != "complete":
        return {**out, **Tally().as_dict()}
    findings = session.execute(select(Finding).where(
        Finding.organization_id == org_id, Finding.import_run_id == run.id,
        Finding.evidence.has_key("secret"))).scalars().all()  # noqa: W601
    by_fp: dict[str, Finding] = {}
    for f in findings:
        by_fp.setdefault(f.evidence["secret"]["fingerprint"], f)
    tally = Tally()
    # The pure parser is re-run for the PLACES (file, line, commit), which a
    # finding does not keep in columns. Same bytes, no second ingestion.
    try:
        records = list(importers.get_parser(run.source)(payload))
    except importers.ParserError:
        records = []
    seen_any = False
    for rec in records:
        masked = (rec.evidence or {}).get("secret")
        if not _valid_masked(masked):
            continue
        finding = by_fp.get(masked["fingerprint"])
        if finding is None:
            continue                       # rejected by the importer (unknown asset...)
        seen_any = True
        record_sighting(session, org_id, masked=masked, severity=rec.severity or finding.severity or "high",
                        source=run.source, rule_id=rec.plugin_id,
                        location={"repository": rec.repository or repository,
                                  "path": rec.file_path or (rec.evidence or {}).get("target"),
                                  "line": rec.line, "commit": rec.commit_sha or (rec.evidence or {}).get("commit")},
                        asset_id=finding.asset_id, finding_id=finding.id, tally=tally)
    if not seen_any:
        for f in findings:
            fold_finding(session, org_id, f, tally)
    return {**out, **tally.as_dict()}


# --------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------
def secret_out(row: ExposedSecret) -> dict[str, Any]:
    return {
        "id": str(row.id), "fingerprint": row.fingerprint, "type": row.secret_type,
        "preview": row.preview, "length": row.length, "severity": row.severity,
        "status": row.status, "status_reason": row.status_reason,
        "status_changed_at": row.status_changed_at.isoformat() if row.status_changed_at else None,
        "status_changed_by": row.status_changed_by_label,
        "first_seen_at": row.first_seen_at.isoformat(), "last_seen_at": row.last_seen_at.isoformat(),
        "sources": list(row.sources or []), "sighting_count": row.sighting_count,
        "redacted_by_tool": row.fingerprint.startswith(secret_mask.LOCATION_PREFIX),
        "remediation_key": row.remediation_key,
    }


def sighting_out(row: SecretSighting) -> dict[str, Any]:
    return {
        "id": str(row.id), "secret_id": str(row.secret_id), "source": row.source, "rule_id": row.rule_id,
        "repository": row.repository, "path": row.path, "line": row.line, "commit": row.commit_sha,
        "archive_member": row.archive_member,
        "asset_id": str(row.asset_id) if row.asset_id else None,
        "finding_id": str(row.finding_id) if row.finding_id else None,
        "repository_id": str(row.repository_id) if row.repository_id else None,
        "seen_count": row.seen_count, "first_seen_at": row.first_seen_at.isoformat(),
        "last_seen_at": row.last_seen_at.isoformat(),
    }


def list_secrets(session: Session, org_id: uuid.UUID, *, status: str | None = None,
                 secret_type: str | None = None, severity: str | None = None, q: str | None = None,
                 limit: int = 100, offset: int = 0) -> tuple[list[ExposedSecret], int]:
    set_tenant(session, org_id)
    stmt = select(ExposedSecret).where(ExposedSecret.organization_id == org_id)
    if status:
        stmt = stmt.where(ExposedSecret.status == status)
    if secret_type:
        stmt = stmt.where(ExposedSecret.secret_type == secret_type)
    if severity:
        stmt = stmt.where(ExposedSecret.severity == severity)
    if q:
        like = f"%{q.lower()}%"
        sub = select(SecretSighting.secret_id).where(
            SecretSighting.organization_id == org_id,
            func.lower(func.coalesce(SecretSighting.path, "") + " " +
                       func.coalesce(SecretSighting.repository, "")).like(like))
        stmt = stmt.where((func.lower(ExposedSecret.secret_type).like(like)) | ExposedSecret.id.in_(sub))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(stmt.order_by(ExposedSecret.last_seen_at.desc(), ExposedSecret.id)
                           .limit(limit).offset(offset)).scalars().all()
    return list(rows), int(total)


def get_secret(session: Session, org_id: uuid.UUID, secret_id: uuid.UUID) -> ExposedSecret | None:
    set_tenant(session, org_id)
    row = session.get(ExposedSecret, secret_id)
    return row if row is not None and row.organization_id == org_id else None


def sightings(session: Session, org_id: uuid.UUID, secret_id: uuid.UUID | None = None,
              limit: int = 500) -> list[SecretSighting]:
    set_tenant(session, org_id)
    stmt = select(SecretSighting).where(SecretSighting.organization_id == org_id)
    if secret_id is not None:
        stmt = stmt.where(SecretSighting.secret_id == secret_id)
    return list(session.execute(stmt.order_by(SecretSighting.last_seen_at.desc()).limit(limit)).scalars())


def set_status(row: ExposedSecret, status: str, reason: str | None, actor_label: str) -> dict:
    if status not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    if status in ("false_positive", "accepted") and not (reason or "").strip():
        raise ValueError("a reason is required to mark a secret false positive or accepted")
    before = row.status
    row.status = status
    row.status_reason = (reason or "").strip() or None
    row.status_changed_at = now()
    row.status_changed_by_label = actor_label
    return {"status": [before, status]}


def summary(session: Session, org_id: uuid.UUID) -> dict[str, Any]:
    set_tenant(session, org_id)
    base = select(ExposedSecret).where(ExposedSecret.organization_id == org_id)
    by_status = dict(session.execute(select(ExposedSecret.status, func.count()).where(
        ExposedSecret.organization_id == org_id).group_by(ExposedSecret.status)).all())
    open_q = base.where(ExposedSecret.status == "open").subquery()
    by_sev = dict(session.execute(select(open_q.c.severity, func.count()).group_by(open_q.c.severity)).all())
    by_type = dict(session.execute(select(open_q.c.secret_type, func.count()).group_by(open_q.c.secret_type)
                                   .order_by(func.count().desc()).limit(12)).all())
    by_source = dict(session.execute(select(SecretSighting.source, func.count()).where(
        SecretSighting.organization_id == org_id).group_by(SecretSighting.source)).all())
    return {"total": sum(by_status.values()), "by_status": by_status, "open_by_severity": by_sev,
            "open_by_type": by_type, "sightings_by_source": by_source}


def ai_context(session: Session, org_id: uuid.UUID, secret_id: uuid.UUID) -> dict[str, Any] | None:
    """What may be handed to an AI explanation: masked metadata and places only."""
    row = get_secret(session, org_id, secret_id)
    if row is None:
        return None
    places = [{"source": s.source, "repository": s.repository, "path": s.path, "line": s.line}
              for s in sightings(session, org_id, row.id, limit=20)]
    return {"secret_type": row.secret_type, "preview": row.preview, "length": row.length,
            "severity": row.severity, "status": row.status, "sources": list(row.sources or []),
            "sighting_count": row.sighting_count, "places": places,
            "guidance": guidance.for_type(row.secret_type),
            "note": ("The value of the secret is not known to VEYRS; only its type, a keyed "
                     "fingerprint and its first 4 and last 2 characters are stored.")}


EXPORT_FIELDS = ("id", "type", "preview", "length", "severity", "status", "fingerprint", "sources",
                 "sighting_count", "first_seen_at", "last_seen_at", "repository", "path", "line",
                 "commit")


def export_rows(session: Session, org_id: uuid.UUID, status: str | None = None) -> list[dict[str, Any]]:
    rows, _ = list_secrets(session, org_id, status=status, limit=100_000)
    out: list[dict[str, Any]] = []
    for row in rows:
        base = secret_out(row)
        places = sightings(session, org_id, row.id, limit=1000) or [None]
        for s in places:
            out.append({
                "id": base["id"], "type": base["type"], "preview": base["preview"], "length": base["length"],
                "severity": base["severity"], "status": base["status"], "fingerprint": base["fingerprint"],
                "sources": ";".join(base["sources"]), "sighting_count": base["sighting_count"],
                "first_seen_at": base["first_seen_at"], "last_seen_at": base["last_seen_at"],
                "repository": s.repository if s else None, "path": s.path if s else None,
                "line": s.line if s else None, "commit": s.commit_sha if s else None})
    return out


def export_text(rows: Iterable[dict[str, Any]], fmt: str) -> str:
    rows = list(rows)
    if fmt == "json":
        return json.dumps({"items": rows}, ensure_ascii=False)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(EXPORT_FIELDS))
    writer.writeheader()
    for r in rows:
        # A spreadsheet must never execute a cell: neutralise formula prefixes.
        writer.writerow({k: (("'" + v) if isinstance(v, str) and v[:1] in "=+-@" else v)
                         for k, v in r.items()})
    return buf.getvalue()
