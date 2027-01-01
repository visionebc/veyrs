"""Identity exposure service: configuration, collection, persistence and the public API.

All functions take the tenant explicitly and bind it (`set_tenant`); the
caller commits. Public contract for other modules (CONTRACTS.md):

    privileged_principals(session, org_id) -> list[dict]

returns [] while the module is off.
"""
from __future__ import annotations

import datetime as dt
import logging
import re
import uuid
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ... import modules
from ...db import set_tenant
from ...models import Asset, Organization
from ...security import secrets
from ...services import net_guard
from . import analysis, graph_collector, ldap_collector
from .models import (
    IdentityDetection, IdentityDirectory, IdentityMembership, IdentityPolicy, IdentityPrincipal,
)
from .snapshot import IdentityCollectError, Snapshot

log = logging.getLogger("veyrs.identity")
UTC = dt.timezone.utc
KEY = "identity"
KINDS = ("ad", "ldap", "entra")
STATUSES = ("open", "resolved", "accepted", "auto_resolved")

#: Configuration keys accepted per directory kind (everything else is refused).
CONNECTION_KEYS = {
    "ad": ("host", "port", "use_ssl", "start_tls", "verify_certificate", "base_dn", "bind_dn",
           "timeout_seconds", "page_size", "max_objects"),
    "ldap": ("host", "port", "use_ssl", "start_tls", "verify_certificate", "base_dn", "bind_dn",
             "timeout_seconds", "page_size", "max_objects"),
    "entra": ("tenant_id", "client_id", "cloud", "verify_certificate", "timeout_seconds",
              "max_pages", "max_objects"),
}
ANALYSIS_KEYS = tuple(analysis.DEFAULTS) + ("admin_group_pattern",)
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DOMAIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{1,252}$")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$|^\[?[0-9A-Fa-f:.]+\]?$")


def is_on() -> bool:
    try:
        return modules.is_enabled(KEY)
    except KeyError:
        return False


def organization_ids(session: Session) -> list[uuid.UUID]:
    return list(session.execute(
        select(Organization.id).where(Organization.is_active.is_(True)).order_by(Organization.id)
    ).scalars())


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------
def validate_config(kind: str, config: dict[str, Any]) -> dict[str, Any]:
    """Return the cleaned config or raise ValueError with every problem."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    allowed = set(CONNECTION_KEYS[kind]) | set(ANALYSIS_KEYS)
    unknown = sorted(set(config) - allowed)
    errors: list[str] = []
    if unknown:
        errors.append(f"unknown configuration keys: {', '.join(unknown)}")
    out = {k: v for k, v in config.items() if k in allowed and v is not None}
    if kind in ("ad", "ldap"):
        host = str(out.get("host") or "").strip()
        if not host or "://" in host or not _HOST.match(host):
            errors.append("host must be a host name or address, without a scheme")
        port = out.get("port")
        if port is not None and not (isinstance(port, int) and 1 <= port <= 65535):
            errors.append("port must be between 1 and 65535")
        if not str(out.get("base_dn") or "").strip() or "=" not in str(out.get("base_dn")):
            errors.append("base_dn is required (e.g. DC=example,DC=test)")
        if out.get("use_ssl") and out.get("start_tls"):
            errors.append("use either use_ssl (LDAPS) or start_tls, not both")
    else:
        tenant = str(out.get("tenant_id") or "")
        if not (_GUID.match(tenant) or _DOMAIN.match(tenant)):
            errors.append("tenant_id must be the tenant GUID or its primary domain")
        if not _GUID.match(str(out.get("client_id") or "")):
            errors.append("client_id must be the application (client) GUID")
        if out.get("cloud", "global") not in graph_collector.CLOUDS:
            errors.append(f"cloud must be one of {', '.join(graph_collector.CLOUDS)}")
    for key in ("timeout_seconds", "page_size", "max_objects", "max_pages", "inactive_days",
                "min_password_length", "max_trusts", "global_admin_limit", "credential_warning_days",
                "credential_max_lifetime_days", "deep_nesting_depth", "stale_password_days"):
        if key in out and not (isinstance(out[key], int) and not isinstance(out[key], bool)
                               and 0 < out[key] <= 1_000_000):
            errors.append(f"{key} must be a positive integer")
    if "privileged_groups" in out and not (isinstance(out["privileged_groups"], list)
                                           and all(isinstance(g, str) for g in out["privileged_groups"])):
        errors.append("privileged_groups must be a list of group names")
    pattern = out.get("admin_group_pattern")
    if pattern:
        try:
            compiled = re.compile(str(pattern), re.I)
            if "host" not in compiled.groupindex:
                errors.append("admin_group_pattern needs a named group (?P<host>...)")
        except re.error as exc:
            errors.append(f"admin_group_pattern is not a valid regular expression: {exc}")
    if errors:
        raise ValueError("; ".join(errors))
    return out


def address(kind: str, config: dict) -> tuple[str, bool]:
    """(where the secret is sent, the certificate is verified) of a directory."""
    if kind == "entra":
        return config.get("cloud") or "global", bool(config.get("verify_certificate", True))
    return net_guard.directory_address(config)


def directory_out(d: IdentityDirectory) -> dict[str, Any]:
    return {
        "id": str(d.id), "name": d.name, "kind": d.kind, "enabled": d.enabled,
        "config": dict(d.config or {}), "secret_set": bool(d.secret_enc),
        "collect_interval_hours": d.collect_interval_hours,
        "last_collected_at": d.last_collected_at.isoformat() if d.last_collected_at else None,
        "last_attempt_at": d.last_attempt_at.isoformat() if d.last_attempt_at else None,
        "last_status": d.last_status, "last_error": d.last_error,
        "last_counts": dict(d.last_counts or {}), "availability": dict(d.availability or {}),
        "created_at": d.created_at.isoformat() if d.created_at else None,
    }


def seal(secret: str | None) -> str | None:
    return secrets.encrypt(secret) if secret else None


def _unseal(directory: IdentityDirectory) -> str | None:
    if not directory.secret_enc:
        return None
    try:
        return secrets.decrypt(directory.secret_enc)
    except secrets.SecretError as exc:
        raise IdentityCollectError(f"the stored credential cannot be read: {exc}") from exc


def _safe_error(exc: Exception, secret: str | None) -> str:
    text = str(exc) if isinstance(exc, IdentityCollectError) else f"{exc.__class__.__name__}: {exc}"
    if secret:
        text = text.replace(secret, "[redacted]")
    return text[:1000]


def test_directory(directory: IdentityDirectory) -> dict[str, Any]:
    secret = None
    try:
        secret = _unseal(directory)
        cfg = dict(directory.config or {})
        if directory.kind == "entra":
            return graph_collector.test_connection(cfg, secret)
        return ldap_collector.test_connection(cfg, secret)
    except Exception as exc:  # noqa: BLE001 - reported to the operator, never raised
        return {"ok": False, "error": _safe_error(exc, secret)}


# ---------------------------------------------------------------------------
# collection
# ---------------------------------------------------------------------------
def collect_snapshot(directory: IdentityDirectory) -> Snapshot:
    secret = _unseal(directory)
    cfg = dict(directory.config or {})
    try:
        if directory.kind == "entra":
            return graph_collector.collect(cfg, secret)
        return ldap_collector.collect(cfg, secret, kind=directory.kind)
    except IdentityCollectError:
        raise
    except Exception as exc:  # noqa: BLE001 - normalised so the credential cannot leak
        raise IdentityCollectError(_safe_error(exc, secret)) from None


def collect_directory(session: Session, org_id: uuid.UUID, directory: IdentityDirectory,
                      *, now: dt.datetime | None = None) -> dict[str, Any]:
    """Collect, analyse and store one directory. Never raises for a directory fault."""
    set_tenant(session, org_id)
    now = now or dt.datetime.now(UTC)
    directory.last_attempt_at = now
    try:
        snap = collect_snapshot(directory)
    except IdentityCollectError as exc:
        directory.last_status = "failed"
        directory.last_error = str(exc)[:1000]
        session.flush()
        log.info("identity collection of directory %s failed: %s", directory.id, directory.last_error)
        return {"status": "failed", "error": directory.last_error}
    result = store_snapshot(session, org_id, directory, snap, now=now)
    directory.last_collected_at = now
    directory.last_status = "partial" if snap.warnings else "ok"
    directory.last_error = "; ".join(snap.warnings)[:1000] if snap.warnings else None
    directory.last_counts = {**snap.counts(), "detections_open": result["open"]}
    directory.availability = dict(snap.availability)
    session.flush()
    return {"status": directory.last_status, **result, "counts": directory.last_counts,
            "warnings": snap.warnings}


def store_snapshot(session: Session, org_id: uuid.UUID, directory: IdentityDirectory,
                   snap: Snapshot, *, now: dt.datetime | None = None) -> dict[str, Any]:
    """The snapshot is authoritative for its directory: replace principals, edges, policies."""
    now = now or dt.datetime.now(UTC)
    cfg = dict(directory.config or {})
    result = analysis.analyze(snap, cfg, now)

    existing = {p.external_id: p for p in session.execute(
        select(IdentityPrincipal).where(IdentityPrincipal.directory_id == directory.id)).scalars()}
    rows: dict[str, IdentityPrincipal] = {}
    for ext, rec in snap.principals.items():
        row = existing.pop(ext, None)
        if row is None:
            row = IdentityPrincipal(organization_id=org_id, directory_id=directory.id, external_id=ext,
                                    kind=rec.kind, name=rec.name[:400])
            session.add(row)
        res = result.principals[ext]
        row.kind, row.name = rec.kind, (rec.name or ext)[:400]
        row.upn, row.sam, row.display_name = rec.upn, rec.sam, rec.display_name
        row.dn, row.sid, row.enabled, row.user_type = rec.dn, rec.sid, rec.enabled, rec.user_type
        row.uac, row.flags = rec.uac, list(rec.flags)
        row.last_logon_at, row.pwd_last_set_at = rec.last_logon_at, rec.pwd_last_set_at
        row.created_in_source_at, row.admin_count = rec.created_at, rec.admin_count
        row.spns, row.delegation = list(rec.spns), dict(rec.delegation)
        row.attributes, row.credentials = dict(rec.attributes), list(rec.credentials)
        row.is_service_account, row.privileged, row.tier0 = res.service_account, res.privileged, res.tier0
        row.privileged_reasons = list(res.reasons)
        row.exposure_score, row.exposure_explanation = res.score, list(res.explanation)
        row.asset_ids = []
        row.last_seen_at = now
        rows[ext] = row
    for gone in existing.values():
        session.delete(gone)
    session.flush()

    session.execute(delete(IdentityMembership).where(IdentityMembership.directory_id == directory.id))
    for group, member, kind in sorted(snap.edges):
        g, m = rows.get(group), rows.get(member)
        if g is not None and m is not None:
            session.add(IdentityMembership(organization_id=org_id, directory_id=directory.id,
                                           group_id=g.id, member_id=m.id, kind=kind))
    session.execute(delete(IdentityPolicy).where(IdentityPolicy.directory_id == directory.id))
    seen_policy: set[tuple[str, str]] = set()
    for policy in snap.policies:
        name = str(policy["name"])[:400]
        if (policy["kind"], name) in seen_policy:
            continue
        seen_policy.add((policy["kind"], name))
        session.add(IdentityPolicy(organization_id=org_id, directory_id=directory.id,
                                   kind=policy["kind"], name=name, data=policy.get("data") or {}))

    _link_assets(session, org_id, cfg, snap, result, rows)
    counts = _store_detections(session, org_id, directory, result.detections, rows, now)
    session.flush()
    return counts


def _link_assets(session: Session, org_id: uuid.UUID, cfg: dict, snap: Snapshot,
                 result: analysis.Analysis, rows: dict[str, IdentityPrincipal]) -> None:
    """Who administers which asset, from directory data only (never inferred)."""
    assets = session.execute(select(Asset.id, Asset.fqdn, Asset.hostname, Asset.name).where(
        Asset.organization_id == org_id, Asset.deleted_at.is_(None))).all()
    by_fqdn = {str(a.fqdn).lower(): a.id for a in assets if a.fqdn}
    by_host: dict[str, uuid.UUID] = {}
    for a in assets:
        for key in (a.hostname, a.name):
            if key:
                by_host.setdefault(str(key).lower(), a.id)

    def asset_for(host: str | None) -> uuid.UUID | None:
        if not host:
            return None
        host = host.lower().strip(".")
        return by_fqdn.get(host) or by_host.get(host) or by_host.get(host.split(".")[0])

    links: dict[str, set[str]] = {}
    for ext, rec in snap.principals.items():
        if rec.kind != "computer":
            continue
        asset_id = asset_for(rec.attributes.get("dNSHostName") or rec.sam and rec.sam.rstrip("$"))
        if asset_id is None:
            continue
        rows[ext].attributes = {**rows[ext].attributes, "asset_id": str(asset_id)}
        manager = str(rec.attributes.get("managedBy") or "").lower()
        if manager in rows:
            links.setdefault(manager, set()).add(str(asset_id))
    pattern = cfg.get("admin_group_pattern")
    if pattern:
        compiled = re.compile(str(pattern), re.I)
        members_of: dict[str, set[str]] = {}
        for ext, res in result.principals.items():
            for group in res.ancestors:
                members_of.setdefault(group, set()).add(ext)
        for ext, rec in snap.principals.items():
            if rec.kind != "group":
                continue
            match = compiled.search(rec.sam or rec.name or "")
            asset_id = asset_for(match.group("host")) if match else None
            if asset_id is None:
                continue
            for member in members_of.get(ext, ()):
                if snap.principals[member].kind in ("user", "service_principal"):
                    links.setdefault(member, set()).add(str(asset_id))
    for ext, ids in links.items():
        rows[ext].asset_ids = sorted(ids)


def _store_detections(session: Session, org_id: uuid.UUID, directory: IdentityDirectory,
                      detections: list[analysis.Detection], rows: dict[str, IdentityPrincipal],
                      now: dt.datetime) -> dict[str, int]:
    existing = {d.dedupe_key: d for d in session.execute(
        select(IdentityDetection).where(IdentityDetection.directory_id == directory.id)).scalars()}
    new = reopened = 0
    current: set[str] = set()
    for d in detections:
        key = d.key[:700]
        if key in current:
            continue
        current.add(key)
        row = existing.get(key)
        principal = rows.get(d.principal) if d.principal else None
        if row is None:
            row = IdentityDetection(organization_id=org_id, directory_id=directory.id, dedupe_key=key,
                                    kind=d.kind, severity=d.severity, title=d.title[:500],
                                    first_seen_at=now, last_seen_at=now, status="open")
            session.add(row)
            new += 1
        elif row.status in ("resolved", "auto_resolved"):
            row.status, row.resolved_at = "open", None
            row.note = (row.note or "") + ("\n" if row.note else "") + f"Reopened {now.date().isoformat()}: seen again."
            reopened += 1
        row.kind, row.severity, row.title = d.kind, d.severity, d.title[:500]
        row.detail, row.evidence = d.detail, d.evidence
        row.principal_id = principal.id if principal is not None else None
        row.last_seen_at = now
    auto = 0
    for key, row in existing.items():
        if key not in current and row.status == "open":
            row.status, row.resolved_at, row.status_by_label = "auto_resolved", now, "collection"
            auto += 1
    session.flush()
    open_count = session.execute(select(func.count()).select_from(IdentityDetection).where(
        IdentityDetection.directory_id == directory.id, IdentityDetection.status == "open")).scalar_one()
    return {"new": new, "reopened": reopened, "auto_resolved": auto, "open": int(open_count)}


def due_directories(session: Session, org_id: uuid.UUID, now: dt.datetime) -> list[IdentityDirectory]:
    set_tenant(session, org_id)
    rows = session.execute(select(IdentityDirectory).where(
        IdentityDirectory.organization_id == org_id, IdentityDirectory.enabled.is_(True),
        IdentityDirectory.collect_interval_hours > 0)).scalars().all()
    due = []
    for d in rows:
        last = d.last_attempt_at
        if last is None or now - last >= dt.timedelta(hours=d.collect_interval_hours):
            due.append(d)
    return due


# ---------------------------------------------------------------------------
# reads
# ---------------------------------------------------------------------------
def principal_out(p: IdentityPrincipal, *, full: bool = False) -> dict[str, Any]:
    out = {
        "id": str(p.id), "directory_id": str(p.directory_id), "kind": p.kind, "name": p.name,
        "upn": p.upn, "sam": p.sam, "display_name": p.display_name, "enabled": p.enabled,
        "user_type": p.user_type, "privileged": p.privileged, "tier0": p.tier0,
        "privileged_reasons": list(p.privileged_reasons or []),
        "is_service_account": p.is_service_account, "exposure_score": p.exposure_score,
        "last_logon_at": p.last_logon_at.isoformat() if p.last_logon_at else None,
        "flags": list(p.flags or []), "asset_ids": list(p.asset_ids or []),
    }
    if full:
        out.update({
            "dn": p.dn, "sid": p.sid, "uac": p.uac,
            "pwd_last_set_at": p.pwd_last_set_at.isoformat() if p.pwd_last_set_at else None,
            "created_in_source_at": p.created_in_source_at.isoformat() if p.created_in_source_at else None,
            "admin_count": p.admin_count, "spns": list(p.spns or []), "delegation": dict(p.delegation or {}),
            "attributes": dict(p.attributes or {}), "credentials": list(p.credentials or []),
            "exposure_explanation": list(p.exposure_explanation or []),
            "last_seen_at": p.last_seen_at.isoformat() if p.last_seen_at else None,
        })
    return out


def detection_out(d: IdentityDetection, principal_name: str | None = None) -> dict[str, Any]:
    return {
        "id": str(d.id), "directory_id": str(d.directory_id),
        "principal_id": str(d.principal_id) if d.principal_id else None, "principal_name": principal_name,
        "kind": d.kind, "severity": d.severity, "title": d.title, "detail": d.detail,
        "evidence": d.evidence or {}, "status": d.status, "note": d.note,
        "first_seen_at": d.first_seen_at.isoformat(), "last_seen_at": d.last_seen_at.isoformat(),
        "resolved_at": d.resolved_at.isoformat() if d.resolved_at else None,
        "status_by_label": d.status_by_label,
    }


def principal_detail(session: Session, org_id: uuid.UUID, principal_id: uuid.UUID) -> dict | None:
    set_tenant(session, org_id)
    p = session.get(IdentityPrincipal, principal_id)
    if p is None or p.organization_id != org_id:
        return None
    edges = session.execute(select(IdentityMembership).where(
        IdentityMembership.directory_id == p.directory_id)).scalars().all()
    names = dict(session.execute(select(IdentityPrincipal.id, IdentityPrincipal.name).where(
        IdentityPrincipal.directory_id == p.directory_id)).all())
    parents: dict[uuid.UUID, set[uuid.UUID]] = {}
    for e in edges:
        if e.kind == "member":
            parents.setdefault(e.member_id, set()).add(e.group_id)
    direct = [{"id": str(e.group_id), "name": names.get(e.group_id), "kind": e.kind}
              for e in edges if e.member_id == p.id]
    members = [{"id": str(e.member_id), "name": names.get(e.member_id), "kind": e.kind}
               for e in edges if e.group_id == p.id]
    transitive = []
    frontier, seen, depth = [(p.id, [])], {p.id}, 0
    while frontier and depth < 64:
        depth += 1
        nxt = []
        for node, path in frontier:
            for g in sorted(parents.get(node, ()), key=str):
                if g in seen:
                    continue
                seen.add(g)
                chain = path + [names.get(g)]
                transitive.append({"id": str(g), "name": names.get(g), "depth": depth, "path": chain})
                nxt.append((g, chain))
        frontier = nxt
    dets = session.execute(select(IdentityDetection).where(
        IdentityDetection.principal_id == p.id).order_by(IdentityDetection.last_seen_at.desc())).scalars()
    return {**principal_out(p, full=True), "groups": direct, "transitive_groups": transitive,
            "members": members[:2000], "detections": [detection_out(d, p.name) for d in dets]}


def summary(session: Session, org_id: uuid.UUID) -> dict[str, Any]:
    set_tenant(session, org_id)
    P, D = IdentityPrincipal, IdentityDetection
    by_kind = dict(session.execute(select(P.kind, func.count()).where(P.organization_id == org_id)
                                   .group_by(P.kind)).all())
    privileged = session.execute(select(func.count()).select_from(P).where(
        P.organization_id == org_id, P.privileged.is_(True), P.kind.notin_(("group", "role")))).scalar_one()
    tier0 = session.execute(select(func.count()).select_from(P).where(
        P.organization_id == org_id, P.tier0.is_(True), P.kind.notin_(("group", "role")))).scalar_one()
    service = session.execute(select(func.count()).select_from(P).where(
        P.organization_id == org_id, P.is_service_account.is_(True))).scalar_one()
    by_sev = dict(session.execute(select(D.severity, func.count()).where(
        D.organization_id == org_id, D.status == "open").group_by(D.severity)).all())
    by_det_kind = dict(session.execute(select(D.kind, func.count()).where(
        D.organization_id == org_id, D.status == "open").group_by(D.kind)).all())
    top = session.execute(select(P).where(P.organization_id == org_id, P.exposure_score > 0,
                                          P.kind.notin_(("group", "role")))
                          .order_by(P.exposure_score.desc(), P.name).limit(10)).scalars()
    dirs = session.execute(select(IdentityDirectory).where(IdentityDirectory.organization_id == org_id)
                           .order_by(IdentityDirectory.name)).scalars()
    return {
        "principals": {k: int(v) for k, v in by_kind.items()}, "privileged": int(privileged),
        "tier0": int(tier0), "service_accounts": int(service),
        "open_detections": {k: int(v) for k, v in by_sev.items()},
        "open_detections_by_kind": {k: int(v) for k, v in by_det_kind.items()},
        "top_exposure": [principal_out(p) for p in top],
        "directories": [{"id": str(d.id), "name": d.name, "kind": d.kind, "last_status": d.last_status,
                         "last_collected_at": d.last_collected_at.isoformat() if d.last_collected_at else None}
                        for d in dirs],
    }


def privileged_principals(session: Session, org_id: uuid.UUID) -> list[dict[str, Any]]:
    """CONTRACTS.md: every privileged principal (users, computers, service principals, apps)."""
    if not is_on():
        return []
    set_tenant(session, org_id)
    rows = session.execute(select(IdentityPrincipal).where(
        IdentityPrincipal.organization_id == org_id, IdentityPrincipal.privileged.is_(True),
        IdentityPrincipal.kind.notin_(("group", "role")))
        .order_by(IdentityPrincipal.exposure_score.desc(), IdentityPrincipal.name)).scalars()
    return [{"id": str(p.id), "directory_id": str(p.directory_id), "kind": p.kind, "name": p.name,
             "upn": p.upn, "privileged_reasons": list(p.privileged_reasons or []), "tier0": p.tier0,
             "exposure_score": p.exposure_score, "asset_ids": list(p.asset_ids or []),
             "enabled": p.enabled} for p in rows]
