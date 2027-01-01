"""SBOM API (`/sbom`). Mounted behind the module guard (404 while off).

Permissions: ``sbom:read`` (everything that reads), ``sbom:write`` (subjects,
import, re-match), ``sbom:delete`` (subjects and versions), ``sbom:admin``
(settings). Every write is audited. Tag ``sbom`` is refused for team-scoped
principals (``security.scope.REFUSED_TAGS``): an SBOM inventory has no team owner.
"""
from __future__ import annotations

import json
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_, select
from starlette.concurrency import run_in_threadpool

from ...api.v1.uploads import read_capped
from ...models import Asset, BusinessService
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit
from . import service as svc
from .licenses import CLASSES
from .models import SbomComponent, SbomDependency, SbomSubject, SbomVersion, SbomVulnerability
from .parsers import FORMATS, SbomError

router = APIRouter(prefix="/sbom", tags=["sbom"])

Read = Annotated[Principal, Depends(require("sbom:read"))]
Write = Annotated[Principal, Depends(require("sbom:write"))]
Delete = Annotated[Principal, Depends(require("sbom:delete"))]
Admin = Annotated[Principal, Depends(require("sbom:admin"))]
MAX_SBOM_BYTES = 32 * 1024 * 1024


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _subject(session, org_id: uuid.UUID, subject_id: uuid.UUID) -> SbomSubject:  # noqa: ANN001
    row = session.get(SbomSubject, subject_id)
    if row is None or row.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SBOM subject not found")
    return row


def _version(session, org_id: uuid.UUID, version_id: uuid.UUID) -> SbomVersion:  # noqa: ANN001
    row = session.get(SbomVersion, version_id)
    if row is None or row.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SBOM version not found")
    return row


def _check_links(session, org_id: uuid.UUID, asset_id: uuid.UUID | None,  # noqa: ANN001
                 service_id: uuid.UUID | None) -> None:
    if asset_id is not None:
        asset = session.get(Asset, asset_id)
        if asset is None or asset.organization_id != org_id or asset.deleted_at is not None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "asset not found")
    if service_id is not None:
        bs = session.get(BusinessService, service_id)
        if bs is None or bs.organization_id != org_id:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "business service not found")


def _version_out(v: SbomVersion) -> dict:
    return {"id": str(v.id), "subject_id": str(v.subject_id), "version_no": v.version_no, "format": v.format,
            "spec_version": v.spec_version, "serial_number": v.serial_number, "document_name": v.document_name,
            "document_hash": v.document_hash, "filename": v.filename, "metadata": v.doc_metadata,
            "warnings": v.warnings, "component_count": v.component_count,
            "dependency_count": v.dependency_count, "vulnerable_count": v.vulnerable_count,
            "matched_at": v.matched_at.isoformat() if v.matched_at else None,
            "imported_by": v.imported_by_label, "created_at": v.created_at.isoformat() if v.created_at else None}


def _subject_out(session, s: SbomSubject) -> dict:  # noqa: ANN001
    latest = session.get(SbomVersion, s.latest_version_id) if s.latest_version_id else None
    asset = session.get(Asset, s.asset_id) if s.asset_id else None
    bs = session.get(BusinessService, s.business_service_id) if s.business_service_id else None
    count = session.execute(select(func.count()).select_from(SbomVersion).where(
        SbomVersion.subject_id == s.id)).scalar() or 0
    return {"id": str(s.id), "name": s.name, "description": s.description, "application": s.application,
            "asset": {"id": str(asset.id), "name": asset.name} if asset else None,
            "business_service": {"id": str(bs.id), "name": bs.name} if bs else None,
            "versions": count, "latest": _version_out(latest) if latest else None,
            "created_at": s.created_at.isoformat() if s.created_at else None}


def _component_out(c: SbomComponent, vulns: int | None = None) -> dict:
    out = {"id": str(c.id), "bom_ref": c.bom_ref, "type": c.type, "name": c.name, "group": c.group_name,
           "version": c.version, "purl": c.purl, "cpe": c.cpe, "ecosystem": c.ecosystem,
           "package_name": c.package_name, "supplier": c.supplier, "scope": c.scope, "hashes": c.hashes,
           "license": c.license_expression, "license_class": c.license_class, "is_root": c.is_root,
           "direct": c.direct, "depth": c.depth, "flags": c.flags or {}}
    if vulns is not None:
        out["vulnerabilities"] = vulns
    return out


# ==========================================================================
# subjects
# ==========================================================================
class SbomSubjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=4000)
    application: str | None = Field(default=None, max_length=300)
    asset_id: uuid.UUID | None = None
    business_service_id: uuid.UUID | None = None


class SbomSubjectPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=4000)
    application: str | None = Field(default=None, max_length=300)
    asset_id: uuid.UUID | None = None
    business_service_id: uuid.UUID | None = None
    #: explicit unlink (a null in the body above means "unchanged")
    unlink_asset: bool = False
    unlink_business_service: bool = False


@router.get("/summary", summary="SBOM overview counters")
def get_summary(session: TenantSession, principal: Read) -> dict:
    return svc.summary(session, principal.organization_id)


@router.get("/subjects", summary="List SBOM subjects")
def list_subjects(session: TenantSession, principal: Read, q: str | None = Query(None, max_length=200),
                  limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    stmt = select(SbomSubject).where(SbomSubject.organization_id == principal.organization_id)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(SbomSubject.name).like(like),
                              func.lower(func.coalesce(SbomSubject.application, "")).like(like)))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar() or 0
    rows = session.execute(stmt.order_by(SbomSubject.name).limit(limit).offset(offset)).scalars().all()
    return {"total": total, "items": [_subject_out(session, s) for s in rows]}


@router.post("/subjects", status_code=status.HTTP_201_CREATED, summary="Create an SBOM subject")
def create_subject(body: SbomSubjectIn, request: Request, session: TenantSession, principal: Write) -> dict:
    org_id = principal.organization_id
    _check_links(session, org_id, body.asset_id, body.business_service_id)
    if session.execute(select(SbomSubject.id).where(SbomSubject.organization_id == org_id,
                                                    SbomSubject.name == body.name.strip())).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "a subject with this name exists")
    row = SbomSubject(organization_id=org_id, name=body.name.strip(), description=body.description,
                      application=body.application, asset_id=body.asset_id,
                      business_service_id=body.business_service_id, created_by_label=principal.label)
    session.add(row)
    session.flush()
    _audit(session, request, principal, "sbom.subject.create", "sbom_subject", row.id, row.name,
           {"asset_id": str(body.asset_id) if body.asset_id else None})
    session.commit()
    return _subject_out(session, row)


@router.get("/subjects/{subject_id}", summary="One SBOM subject")
def get_subject(subject_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    return _subject_out(session, _subject(session, principal.organization_id, subject_id))


@router.patch("/subjects/{subject_id}", summary="Update or link an SBOM subject")
def patch_subject(subject_id: uuid.UUID, body: SbomSubjectPatch, request: Request, session: TenantSession,
                  principal: Write) -> dict:
    org_id = principal.organization_id
    row = _subject(session, org_id, subject_id)
    _check_links(session, org_id, body.asset_id, body.business_service_id)
    old_asset = row.asset_id
    changes: dict[str, Any] = {}
    for field in ("name", "description", "application"):
        value = getattr(body, field)
        if value is not None and value != getattr(row, field):
            changes[field] = value
            setattr(row, field, value.strip() if field == "name" else value)
    if body.unlink_asset:
        row.asset_id = None
        changes["asset_id"] = None
    elif body.asset_id is not None and body.asset_id != row.asset_id:
        row.asset_id = body.asset_id
        changes["asset_id"] = str(body.asset_id)
    if body.unlink_business_service:
        row.business_service_id = None
        changes["business_service_id"] = None
    elif body.business_service_id is not None:
        row.business_service_id = body.business_service_id
        changes["business_service_id"] = str(body.business_service_id)
    session.flush()
    if "asset_id" in changes:
        # Findings follow the link: the new asset gets them, the old one
        # reconciles them as absent like any other scope change.
        for asset_id in {old_asset, row.asset_id} - {None}:
            svc.sync_findings_for_asset(session, org_id, asset_id)
    _audit(session, request, principal, "sbom.subject.update", "sbom_subject", row.id, row.name, changes)
    session.commit()
    return _subject_out(session, row)


@router.delete("/subjects/{subject_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a subject")
def delete_subject(subject_id: uuid.UUID, request: Request, session: TenantSession, principal: Delete) -> Response:
    row = _subject(session, principal.organization_id, subject_id)
    asset_id = row.asset_id
    _audit(session, request, principal, "sbom.subject.delete", "sbom_subject", row.id, row.name)
    session.delete(row)
    session.flush()
    if asset_id:
        svc.sync_findings_for_asset(session, principal.organization_id, asset_id)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# import + versions
# ==========================================================================
@router.post("/import", status_code=status.HTTP_201_CREATED,
             summary="Import a CycloneDX (JSON/XML) or SPDX (JSON/tag-value) document")
async def import_sbom(request: Request, session: TenantSession, principal: Write,
                      file: UploadFile = File(...),
                      format: Literal["auto", "cyclonedx-json", "cyclonedx-xml", "spdx-json", "spdx-tag"] = Form("auto"),  # noqa: A002
                      subject_id: uuid.UUID | None = Form(None),
                      subject_name: str | None = Form(None),
                      asset_id: uuid.UUID | None = Form(None)) -> dict:
    payload = await read_capped(file, MAX_SBOM_BYTES)

    def _work() -> dict:
        if not payload.strip():
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "file is empty")
        org_id = principal.organization_id
        _check_links(session, org_id, asset_id, None)
        try:
            out = svc.import_document(session, org_id, payload, filename=file.filename or "",
                                      fmt=None if format == "auto" else format, subject_id=subject_id,
                                      subject_name=subject_name, asset_id=asset_id, actor_label=principal.label)
        except SbomError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                {"error": "sbom_invalid", "errors": exc.errors, "warnings": exc.warnings}) from None
        except svc.SbomConflict as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
        except LookupError as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
        version, subject = out["version"], out["subject"]
        _audit(session, request, principal, "sbom.import", "sbom_version", version.id,
               f"{subject.name} v{version.version_no}",
               {"format": version.format, "spec_version": version.spec_version,
                "components": version.component_count, "vulnerable": version.vulnerable_count,
                "subject_created": out["subject_created"]})
        session.commit()
        return {"subject": _subject_out(session, subject), "version": _version_out(version),
                "warnings": out["warnings"], "match": out.get("match")}

    return await run_in_threadpool(_work)


@router.get("/subjects/{subject_id}/versions", summary="Version history of a subject")
def list_versions(subject_id: uuid.UUID, session: TenantSession, principal: Read,
                  limit: int = Query(200, ge=1, le=1000), offset: int = Query(0, ge=0)) -> dict:
    _subject(session, principal.organization_id, subject_id)
    stmt = select(SbomVersion).where(SbomVersion.subject_id == subject_id)
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar() or 0
    rows = session.execute(stmt.order_by(SbomVersion.version_no.desc())
                           .limit(limit).offset(offset)).scalars().all()
    return {"total": total, "items": [_version_out(v) for v in rows]}


@router.get("/versions/{version_id}", summary="One SBOM version")
def get_version(version_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    v = _version(session, principal.organization_id, version_id)
    root = session.execute(select(SbomComponent).where(SbomComponent.version_id == v.id,
                                                       SbomComponent.is_root.is_(True))).scalars().first()
    classes = dict(session.execute(select(SbomComponent.license_class, func.count()).where(
        SbomComponent.version_id == v.id, SbomComponent.is_root.is_(False))
        .group_by(SbomComponent.license_class)).all())
    sev = dict(session.execute(select(SbomVulnerability.severity, func.count()).where(
        SbomVulnerability.version_id == v.id).group_by(SbomVulnerability.severity)).all())
    return {**_version_out(v), "root": _component_out(root) if root else None,
            "license_classes": classes, "vulnerabilities_by_severity": {(k or "unknown"): n for k, n in sev.items()}}


@router.delete("/versions/{version_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a version")
def delete_version(version_id: uuid.UUID, request: Request, session: TenantSession, principal: Delete) -> Response:
    org_id = principal.organization_id
    v = _version(session, org_id, version_id)
    subject = session.get(SbomSubject, v.subject_id)
    _audit(session, request, principal, "sbom.version.delete", "sbom_version", v.id,
           f"{subject.name if subject else ''} v{v.version_no}")
    session.delete(v)
    session.flush()
    if subject is not None and subject.latest_version_id == version_id:
        subject.latest_version_id = session.execute(
            select(SbomVersion.id).where(SbomVersion.subject_id == subject.id)
            .order_by(SbomVersion.version_no.desc())).scalars().first()
        session.flush()
        if subject.asset_id:
            svc.sync_findings_for_asset(session, org_id, subject.asset_id)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/versions/{version_id}/components", summary="Components of a version")
def list_components(version_id: uuid.UUID, session: TenantSession, principal: Read,
                    q: str | None = Query(None, max_length=200), ecosystem: str | None = None,
                    license_class: str | None = None, direct: bool | None = None,
                    vulnerable: bool | None = None, limit: int = Query(200, ge=1, le=2000),
                    offset: int = Query(0, ge=0)) -> dict:
    v = _version(session, principal.organization_id, version_id)
    if license_class and license_class not in CLASSES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"license_class must be one of {list(CLASSES)}")
    counts = select(SbomVulnerability.component_id, func.count().label("n")).where(
        SbomVulnerability.version_id == v.id).group_by(SbomVulnerability.component_id).subquery()
    stmt = (select(SbomComponent, func.coalesce(counts.c.n, 0))
            .outerjoin(counts, counts.c.component_id == SbomComponent.id)
            .where(SbomComponent.version_id == v.id, SbomComponent.is_root.is_(False)))
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(SbomComponent.name).like(like),
                              func.lower(func.coalesce(SbomComponent.purl, "")).like(like)))
    if ecosystem:
        stmt = stmt.where(SbomComponent.ecosystem == ecosystem)
    if license_class:
        stmt = stmt.where(SbomComponent.license_class == license_class)
    if direct is not None:
        stmt = stmt.where(SbomComponent.direct.is_(direct))
    if vulnerable is True:
        stmt = stmt.where(counts.c.n > 0)
    elif vulnerable is False:
        stmt = stmt.where(counts.c.n.is_(None))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar() or 0
    rows = session.execute(stmt.order_by(SbomComponent.name, SbomComponent.version)
                           .limit(limit).offset(offset)).all()
    return {"total": total, "items": [_component_out(c, n) for c, n in rows]}


@router.get("/versions/{version_id}/graph", summary="Dependency graph of a version")
def get_graph(version_id: uuid.UUID, session: TenantSession, principal: Read,
              max_nodes: int = Query(2000, ge=1, le=10000)) -> dict:
    v = _version(session, principal.organization_id, version_id)
    comps = session.execute(select(SbomComponent).where(SbomComponent.version_id == v.id)
                            .order_by(SbomComponent.depth.nulls_last(), SbomComponent.name)
                            .limit(max_nodes)).scalars().all()
    vulnerable = set(session.execute(select(SbomVulnerability.component_id).where(
        SbomVulnerability.version_id == v.id)).scalars())
    refs = {c.bom_ref for c in comps}
    edges = [{"from": p, "to": c} for p, c in session.execute(
        select(SbomDependency.parent_ref, SbomDependency.child_ref).where(SbomDependency.version_id == v.id)).all()
        if p in refs and c in refs]
    return {"root": v.root_ref, "truncated": len(comps) >= max_nodes and v.component_count + 1 > max_nodes,
            "nodes": [{"ref": c.bom_ref, "name": c.name, "version": c.version, "depth": c.depth,
                       "direct": c.direct, "is_root": c.is_root, "vulnerable": c.id in vulnerable} for c in comps],
            "edges": edges}


@router.get("/versions/{version_id}/vulnerabilities", summary="Vulnerable and malicious components")
def list_vulnerabilities(version_id: uuid.UUID, session: TenantSession, principal: Read,
                         inherited: bool | None = None, limit: int = Query(500, ge=1, le=5000),
                         offset: int = Query(0, ge=0)) -> dict:
    v = _version(session, principal.organization_id, version_id)
    stmt = (select(SbomVulnerability, SbomComponent).join(SbomComponent, SbomComponent.id == SbomVulnerability.component_id)
            .where(SbomVulnerability.version_id == v.id))
    if inherited is True:
        stmt = stmt.where(SbomVulnerability.direct.is_(False))
    elif inherited is False:
        stmt = stmt.where(SbomVulnerability.direct.is_(True))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar() or 0
    # Malicious first, then severity, then CVSS (no score counts as 0), then component name.
    severity = case({"critical": 0, "high": 1, "medium": 2, "low": 3},
                    value=SbomVulnerability.severity, else_=4)
    rows = session.execute(stmt.order_by(SbomVulnerability.malicious.desc(), severity,
                                         func.coalesce(SbomVulnerability.cvss_score, 0).desc(),
                                         SbomComponent.name, SbomVulnerability.id)
                           .limit(limit).offset(offset)).all()
    return {"total": total, "items": [{
        "id": str(x.id), "advisory_id": x.advisory_id, "source": x.source, "aliases": x.aliases,
        "summary": x.summary, "severity": x.severity, "cvss_score": x.cvss_score, "cvss_vector": x.cvss_vector,
        "fixed_versions": x.fixed_versions, "malicious": x.malicious, "direct": x.direct,
        "inherited": not x.direct, "chains": x.chains,
        "component": {"id": str(c.id), "name": c.name, "version": c.version, "purl": c.purl,
                      "ecosystem": c.ecosystem, "depth": c.depth}} for x, c in rows]}


@router.get("/versions/{version_id}/licenses", summary="License risk summary of a version")
def get_licenses(version_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    v = _version(session, principal.organization_id, version_id)
    return svc.license_summary(session, principal.organization_id, v)


@router.get("/versions/{version_id}/confusion", summary="Dependency-confusion indicators")
def get_confusion(version_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    v = _version(session, principal.organization_id, version_id)
    rows = session.execute(select(SbomComponent).where(SbomComponent.version_id == v.id)).scalars().all()
    return {"items": [{"component_id": str(c.id), "name": c.name, "package_name": c.package_name,
                       "ecosystem": c.ecosystem, "version": c.version, "purl": c.purl,
                       "indicators": (c.flags or {}).get("confusion")}
                      for c in rows if (c.flags or {}).get("confusion")]}


@router.post("/versions/{version_id}/rescan", summary="Re-match a version against OSV and NVD now")
def rescan(version_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> dict:
    v = _version(session, principal.organization_id, version_id)
    result = svc.match_version(session, principal.organization_id, v)
    _audit(session, request, principal, "sbom.rescan", "sbom_version", v.id, None,
           {"vulnerabilities": result["vulnerabilities"], "findings": result.get("findings")})
    session.commit()
    return {"version": _version_out(v), "match": result}


@router.get("/versions/{version_id}/export", summary="Export a version as CycloneDX 1.5 JSON")
def export(version_id: uuid.UUID, session: TenantSession, principal: Read) -> Response:
    v = _version(session, principal.organization_id, version_id)
    doc = svc.export_cyclonedx(session, v)
    subject = session.get(SbomSubject, v.subject_id)
    safe = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in (subject.name if subject else "sbom"))[:80]
    return Response(content=json.dumps(doc, indent=2), media_type="application/vnd.cyclonedx+json",
                    headers={"Content-Disposition": f'attachment; filename="{safe}-v{v.version_no}.cdx.json"'})


@router.get("/diff", summary="Component changes between two versions of one subject")
def get_diff(session: TenantSession, principal: Read, from_version: uuid.UUID = Query(..., alias="from"),
             to_version: uuid.UUID = Query(..., alias="to")) -> dict:
    a = _version(session, principal.organization_id, from_version)
    b = _version(session, principal.organization_id, to_version)
    if a.subject_id != b.subject_id:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "both versions must belong to one subject")
    return svc.diff(session, a, b)


# ==========================================================================
# settings
# ==========================================================================
class SbomNamespace(BaseModel):
    ecosystem: str = Field(default="*", max_length=40)
    pattern: str = Field(min_length=1, max_length=300)


class SbomSettingsIn(BaseModel):
    license_policy: dict[str, Literal["allow", "warn", "deny"]] | None = None
    internal_namespaces: list[SbomNamespace] | None = Field(default=None, max_length=200)
    osv_online: bool | None = None
    registry_check: bool | None = None
    generate_findings: bool | None = None
    high_version_threshold: int | None = Field(default=None, ge=1, le=100000)


@router.get("/settings", summary="SBOM settings of this organization")
def get_settings(session: TenantSession, principal: Read) -> dict:
    return {"values": svc.get_settings(session, principal.organization_id), "license_classes": list(CLASSES),
            "formats": list(FORMATS)}


@router.put("/settings", summary="Change the SBOM settings")
def put_settings(body: SbomSettingsIn, request: Request, session: TenantSession, principal: Admin) -> dict:
    values = body.model_dump(exclude_none=True)
    if "internal_namespaces" in values:
        values["internal_namespaces"] = [dict(n) for n in values["internal_namespaces"]]
    errors = svc.validate_settings(values)
    if errors:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "; ".join(errors))
    out = svc.put_settings(session, principal.organization_id, values)
    _audit(session, request, principal, "sbom.settings.update", "sbom_settings", None, None, values)
    session.commit()
    return {"values": out, "license_classes": list(CLASSES), "formats": list(FORMATS)}
