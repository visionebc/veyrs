"""Cloud-security logic: analyses, findings through the unified ingest, clusters,
posture imports and cloud asset discovery.

All functions take the tenant explicitly, bind it, and leave the commit to
the caller. Nothing here writes to a cloud, a cluster or a Docker host.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...db import set_tenant
from ...models import Asset, Finding, OPEN_STATES
from ...security import secrets
from ...services.importers import ImportOptions, run_import
from ...services.importers.base import ScanRecord, ingest
from . import collector, docker, k8s, posture
from .models import CloudAnalysis, CloudCluster, CloudPostureRun

log = logging.getLogger("veyrs.cloud")
UTC = dt.timezone.utc
SCANNER_FOR_KIND = {"k8s_rbac": "k8s_rbac", "docker_config": "docker_config"}
POSTURE_SCANNERS = ("prowler", "kube_bench", "trivy_k8s", "checkov")
MAX_DETECTIONS_STORED = 5000


class CloudError(ValueError):
    """A request the module refuses (bad input, unknown asset, ...)."""


def organization_ids(session: Session) -> list[uuid.UUID]:
    from ...models import Organization

    return list(session.execute(
        select(Organization.id).where(Organization.is_active.is_(True)).order_by(Organization.id)
    ).scalars())


def tenant_asset(session: Session, org_id: uuid.UUID, asset_id: uuid.UUID | None) -> Asset | None:
    if asset_id is None:
        return None
    asset = session.get(Asset, asset_id)
    if asset is None or asset.organization_id != org_id or asset.deleted_at is not None:
        raise CloudError("asset not found")
    return asset


# --------------------------------------------------------------------------
# analyses -> findings
# --------------------------------------------------------------------------
def _summary(result: dict[str, Any]) -> dict[str, Any]:
    severity: dict[str, int] = {}
    rules: dict[str, int] = {}
    for d in result["detections"]:
        severity[d["severity"]] = severity.get(d["severity"], 0) + 1
        rules[d["rule"]] = rules.get(d["rule"], 0) + 1
    return {"objects": result.get("objects") or {}, "severity": severity, "rules": rules,
            "detections": len(result["detections"])}


def detection_records(detections: list[dict]) -> list[ScanRecord]:
    """One ScanRecord per detection. No host: the caller's target_asset names it."""
    records = []
    for d in detections:
        evidence = {k: v for k, v in d.items() if k not in ("title", "detail", "recommendation")}
        records.append(ScanRecord(
            title=d["title"][:500], plugin_id=d["rule"], unique_id=d["ref"][:255],
            severity=d["severity"], description=d.get("detail"), solution=d.get("recommendation"),
            evidence={"cloud": evidence},
        ))
    return records


def record_analysis(session: Session, org_id: uuid.UUID, *, kind: str, origin: str, label: str,
                    result: dict[str, Any], asset: Asset | None = None,
                    cluster: CloudCluster | None = None, actor_label: str | None = None) -> CloudAnalysis:
    """Store an analysis; when it names an asset, file its detections as findings."""
    set_tenant(session, org_id)
    analysis = CloudAnalysis(
        organization_id=org_id, kind=kind, origin=origin, label=label[:300],
        cluster_id=cluster.id if cluster else None, asset_id=asset.id if asset else None,
        summary=_summary(result), detections=result["detections"][:MAX_DETECTIONS_STORED],
        created_by_label=actor_label,
    )
    session.add(analysis)
    session.flush()
    if asset is not None:
        outcome = ingest(session, org_id, detection_records(result["detections"]),
                         scanner=SCANNER_FOR_KIND[kind],
                         options=ImportOptions(target_asset=asset.name, create_assets=False))
        analysis.findings_created, analysis.findings_updated = outcome.created, outcome.updated
        session.flush()
    return analysis


def analyze_rbac_upload(session: Session, org_id: uuid.UUID, payload: bytes, *, label: str,
                        asset_id: uuid.UUID | None = None, include_system: bool = False,
                        actor_label: str | None = None) -> CloudAnalysis:
    asset = tenant_asset(session, org_id, asset_id)
    try:
        objects = k8s.load_objects(payload)
    except k8s.K8sInputError as exc:
        raise CloudError(str(exc)) from None
    result = k8s.analyze(objects, include_system_namespaces=include_system)
    return record_analysis(session, org_id, kind="k8s_rbac", origin="upload", label=label,
                           result=result, asset=asset, actor_label=actor_label)


def analyze_docker_upload(session: Session, org_id: uuid.UUID, *, inspect: bytes | None,
                          daemon: bytes | None, label: str, asset_id: uuid.UUID | None = None,
                          actor_label: str | None = None) -> CloudAnalysis:
    asset = tenant_asset(session, org_id, asset_id)
    if not inspect and not daemon:
        raise CloudError("upload a docker inspect file, a daemon.json, or both")
    try:
        inspect_doc = daemon_doc = None
        for blob in (inspect, daemon):
            if not blob:
                continue
            doc = docker.load(blob)
            if docker.classify(doc) == "inspect":
                inspect_doc = doc
            else:
                daemon_doc = doc
        result = docker.analyze(inspect=inspect_doc, daemon=daemon_doc)
    except docker.DockerInputError as exc:
        raise CloudError(str(exc)) from None
    return record_analysis(session, org_id, kind="docker_config", origin="upload", label=label,
                           result=result, asset=asset, actor_label=actor_label)


# --------------------------------------------------------------------------
# clusters
# --------------------------------------------------------------------------
def cluster_out(cluster: CloudCluster) -> dict[str, Any]:
    """The public view: the token is reported as present/absent, never returned."""
    return {
        "id": str(cluster.id), "name": cluster.name, "server_url": cluster.server_url,
        "has_token": bool(cluster.token_enc), "has_ca": bool(cluster.ca_pem),
        "verify_tls": cluster.verify_tls,
        "asset_id": str(cluster.asset_id) if cluster.asset_id else None,
        "collect_interval_hours": cluster.collect_interval_hours,
        "include_system_namespaces": cluster.include_system_namespaces,
        "enabled": cluster.enabled,
        "last_collected_at": cluster.last_collected_at.isoformat() if cluster.last_collected_at else None,
        "last_status": cluster.last_status, "last_error": cluster.last_error,
        "last_analysis_id": str(cluster.last_analysis_id) if cluster.last_analysis_id else None,
        "created_at": cluster.created_at.isoformat() if cluster.created_at else None,
    }


def set_token(cluster: CloudCluster, token: str | None) -> None:
    cluster.token_enc = secrets.encrypt(token) if token else None


def collect_cluster(session: Session, org_id: uuid.UUID, cluster: CloudCluster, *,
                    actor_label: str | None = "collector", transport=None,  # noqa: ANN001
                    check_url=None) -> CloudAnalysis | None:  # noqa: ANN001
    """Collect and analyse one cluster. Failures are recorded on the cluster."""
    set_tenant(session, org_id)
    now = dt.datetime.now(UTC)
    cluster.last_collected_at = now
    try:
        if not cluster.token_enc:
            raise collector.CollectError("no token is stored for this cluster")
        try:
            token = secrets.decrypt(cluster.token_enc)
        except secrets.SecretError as exc:
            raise collector.CollectError(f"the stored token cannot be read: {exc}") from None
        objects = collector.collect(cluster.server_url, token or "", verify_tls=cluster.verify_tls,
                                    ca_pem=cluster.ca_pem, transport=transport, check_url=check_url)
    except collector.CollectError as exc:
        cluster.last_status, cluster.last_error = "failed", str(exc)[:2000]
        session.flush()
        log.warning("cloud: collection of cluster %s failed: %s", cluster.id, exc)
        return None
    result = k8s.analyze(objects, include_system_namespaces=cluster.include_system_namespaces)
    asset = None
    if cluster.asset_id:
        asset = session.get(Asset, cluster.asset_id)
        if asset is not None and asset.deleted_at is not None:
            asset = None
    analysis = record_analysis(session, org_id, kind="k8s_rbac", origin="live",
                               label=f"{cluster.name} (live)", result=result, asset=asset,
                               cluster=cluster, actor_label=actor_label)
    cluster.last_status, cluster.last_error, cluster.last_analysis_id = "ok", None, analysis.id
    session.flush()
    return analysis


def due_clusters(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> list[CloudCluster]:
    set_tenant(session, org_id)
    now = now or dt.datetime.now(UTC)
    rows = session.execute(select(CloudCluster).where(
        CloudCluster.organization_id == org_id, CloudCluster.enabled.is_(True),
        CloudCluster.collect_interval_hours > 0)).scalars().all()
    return [c for c in rows if c.last_collected_at is None
            or now - c.last_collected_at >= dt.timedelta(hours=c.collect_interval_hours)]


# --------------------------------------------------------------------------
# posture imports
# --------------------------------------------------------------------------
def import_posture(session: Session, org_id: uuid.UUID, payload: bytes, *, source: str | None,
                   filename: str = "", target_asset: str | None = None,
                   actor_id: uuid.UUID | None = None, actor_label: str | None = None) -> CloudPostureRun:
    from ...services.importers import ParserError, detect_format

    set_tenant(session, org_id)
    if not source:
        try:
            source = detect_format(payload, filename)
        except ParserError as exc:
            raise CloudError(str(exc)) from None
    if source not in POSTURE_SCANNERS:
        raise CloudError(f"not a posture report ({source}); expected one of {', '.join(POSTURE_SCANNERS)}")
    run = run_import(session, org_id, payload, source=source, filename=filename,
                     options=ImportOptions(target_asset=target_asset or None, create_assets=False),
                     actor_id=actor_id)
    try:
        summary = posture.summarize(source, payload)
    except Exception as exc:  # noqa: BLE001 - the summary is extra; the import stands
        log.warning("cloud: posture summary of %s failed: %s", source, exc.__class__.__name__)
        summary = {"error": "summary unavailable"}
    row = CloudPostureRun(
        organization_id=org_id, source=source, filename=(filename or None) and filename[:400],
        import_run_id=run.id, status=run.status, target_asset=target_asset or None,
        summary=summary, findings_created=run.findings_created, findings_updated=run.findings_updated,
        records_rejected=run.records_rejected, error=run.error, created_by_label=actor_label,
    )
    session.add(row)
    session.flush()
    return row


def posture_run_out(row: CloudPostureRun) -> dict[str, Any]:
    return {"id": str(row.id), "source": row.source, "filename": row.filename,
            "import_run_id": str(row.import_run_id) if row.import_run_id else None,
            "status": row.status, "target_asset": row.target_asset, "summary": row.summary,
            "findings_created": row.findings_created, "findings_updated": row.findings_updated,
            "records_rejected": row.records_rejected, "error": row.error,
            "created_by": row.created_by_label,
            "created_at": row.created_at.isoformat() if row.created_at else None}


def posture_overview(session: Session, org_id: uuid.UUID) -> dict[str, Any]:
    """Open findings of the posture scanners and the native analyzers, rolled up."""
    set_tenant(session, org_id)
    scanners = (*POSTURE_SCANNERS, *SCANNER_FOR_KIND.values())
    base = (Finding.organization_id == org_id, Finding.scanner.in_(scanners),
            Finding.state.in_(sorted(OPEN_STATES)))
    by_scanner: dict[str, dict[str, int]] = {}
    for scanner, severity, count in session.execute(
            select(Finding.scanner, Finding.severity, func.count()).where(*base)
            .group_by(Finding.scanner, Finding.severity)):
        by_scanner.setdefault(scanner, {})[severity or "unknown"] = count
    rollups: dict[str, dict[str, int]] = {}
    for key in ("account", "region", "service"):
        expr = Finding.evidence[key].astext
        rows = session.execute(select(expr, func.count()).where(*base, Finding.scanner == "prowler")
                               .group_by(expr).order_by(func.count().desc()).limit(25))
        rollups[key] = {str(k or "unknown"): n for k, n in rows}
    assets = session.execute(
        select(Asset.id, Asset.name, func.count(Finding.id)).join(Finding, Finding.asset_id == Asset.id)
        .where(*base).group_by(Asset.id, Asset.name).order_by(func.count(Finding.id).desc()).limit(10)
    ).all()
    totals: dict[str, int] = {}
    for sev in by_scanner.values():
        for k, v in sev.items():
            totals[k] = totals.get(k, 0) + v
    return {"by_scanner": by_scanner, "by_severity": totals, "open": sum(totals.values()),
            **{f"by_{k}": v for k, v in rollups.items()},
            "top_assets": [{"id": str(a), "name": n, "open": c} for a, n, c in assets]}


# --------------------------------------------------------------------------
# cloud asset discovery
# --------------------------------------------------------------------------
def external_id(provider: str, uid: str) -> str:
    return f"cloud:{provider}:{uid}"[:200]


def discover(session: Session, org_id: uuid.UUID, payload: bytes, *, apply: bool = False
             ) -> dict[str, Any]:
    """Register the resources a Prowler report names as cloud_resource assets.

    Preview unless ``apply``. Creates or refreshes identity and the cloud
    attributes only -- never owner, team, business service, criticality or
    exposure (ownership is not inferred from a cloud inventory). A matching
    asset an operator deleted is reported and left deleted.
    """
    set_tenant(session, org_id)
    try:
        resources = posture.prowler_resources(payload)
    except posture.PostureInputError as exc:
        raise CloudError(str(exc)) from None
    ids = [external_id(r["provider"], r["uid"]) for r in resources]
    existing = {a.external_id: a for a in session.execute(
        select(Asset).where(Asset.organization_id == org_id, Asset.external_id.in_(ids))).scalars()}
    now = dt.datetime.now(UTC)
    items, counts = [], {"create": 0, "update": 0, "unchanged": 0, "deleted": 0}
    for resource, ext in zip(resources, ids):
        cloud_attrs = {"provider": resource["provider"], "account": resource["account"],
                       "region": resource["region"], "resource_type": resource["resource_type"],
                       "uid": resource["uid"]}
        asset = existing.get(ext)
        if asset is not None and asset.deleted_at is not None:
            action = "deleted"
        elif asset is None:
            action = "create"
        else:
            old = (asset.attributes or {}).get("cloud") or {}
            same = all(old.get(k) == v for k, v in cloud_attrs.items()) and \
                set(resource["tags"]) <= set(asset.tags or [])
            action = "unchanged" if same else "update"
        counts[action] += 1
        items.append({**resource, "external_id": ext, "action": action,
                      "asset_id": str(asset.id) if asset is not None else None})
        if not apply or action == "deleted":
            continue
        attrs = {**cloud_attrs, "last_seen": now.isoformat(), "source": "prowler"}
        if asset is None:
            asset = Asset(organization_id=org_id, external_id=ext,
                          name=str(resource["name"] or resource["uid"])[:255],
                          # The resource uid is what posture findings name as their
                          # host; holding it here lets them land on this asset.
                          hostname=resource["uid"][:255] if len(resource["uid"]) <= 255 else None,
                          asset_type="cloud_resource", source="cloud:prowler",
                          tags=resource["tags"], attributes={"cloud": attrs},
                          first_seen_at=now, last_seen_at=now)
            session.add(asset)
            session.flush()
            items[-1]["asset_id"] = str(asset.id)
        else:
            asset.attributes = {**(asset.attributes or {}), "cloud": attrs}
            asset.tags = sorted(set(asset.tags or []) | set(resource["tags"]))
            asset.last_seen_at = now
    if apply:
        session.flush()
    return {"apply": apply, "counts": counts, "resources": items}


def analysis_out(row: CloudAnalysis, *, detail: bool = False) -> dict[str, Any]:
    out = {"id": str(row.id), "kind": row.kind, "origin": row.origin, "label": row.label,
           "cluster_id": str(row.cluster_id) if row.cluster_id else None,
           "asset_id": str(row.asset_id) if row.asset_id else None, "summary": row.summary,
           "findings_created": row.findings_created, "findings_updated": row.findings_updated,
           "created_by": row.created_by_label,
           "created_at": row.created_at.isoformat() if row.created_at else None}
    if detail:
        out["detections"] = row.detections
    return out
