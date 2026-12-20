"""Threat hunting API (`/hunting`). Mounted behind the module guard (404 while off).

Permissions: ``hunt:read`` (hunts, templates, coverage, saved queries),
``hunt:write`` (hunts, notes, queries, saved queries, templates, conclusion),
``hunt:delete`` (delete a hunt or a template), ``hunt:admin`` (edit or delete
another user's shared saved query). Running a query, a pivot, pinning
evidence or exporting results reads events and also needs ``event:read``.
Every write is audited; so is every export (data leaving the platform).
"""
from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit
from . import service as svc
from .models import Hunt, HuntEvidence, HuntNote, HuntQuery, HuntSavedQuery, HuntTemplate, HuntTimelineEntry

router = APIRouter(prefix="/hunting", tags=["Threat hunting"])

Read = Annotated[Principal, Depends(require("hunt:read"))]
Write = Annotated[Principal, Depends(require("hunt:write"))]
Delete = Annotated[Principal, Depends(require("hunt:delete"))]
QueryRead = Annotated[Principal, Depends(require("hunt:read", "event:read"))]
QueryWrite = Annotated[Principal, Depends(require("hunt:write", "event:read"))]


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=(label or "")[:200] or None, changes=changes, **audit_actor(request, principal))


def _422(exc: Exception) -> HTTPException:
    return HTTPException(422, str(exc))


def _hunt(session, principal: Principal, hunt_id: uuid.UUID) -> Hunt:  # noqa: ANN001
    h = svc.get_hunt(session, principal.organization_id, hunt_id)
    if h is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such hunt")
    return h


# ==========================================================================
# hunts
# ==========================================================================
class HuntCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=300)
    hypothesis: str = Field(..., min_length=1, max_length=20000)
    technique_ids: list[str] = Field(default_factory=list, max_length=64)
    data_sources: list[str] = Field(default_factory=list, max_length=32)
    tags: list[str] = Field(default_factory=list, max_length=32)
    priority: Literal["low", "medium", "high", "critical"] = "medium"
    template_id: str | None = Field(default=None, max_length=80)
    owner_self: bool = True


class HuntPatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    hypothesis: str | None = Field(default=None, min_length=1, max_length=20000)
    technique_ids: list[str] | None = Field(default=None, max_length=64)
    data_sources: list[str] | None = Field(default=None, max_length=32)
    tags: list[str] | None = Field(default=None, max_length=32)
    priority: Literal["low", "medium", "high", "critical"] | None = None
    status: Literal["draft", "active"] | None = None
    owner_label: str | None = Field(default=None, max_length=200)


@router.get("/hunts", summary="Hunts")
def list_hunts(session: TenantSession, principal: Read, status_: str | None = Query(None, alias="status"),
               q: str | None = Query(None, max_length=200), technique: str | None = Query(None, max_length=20),
               limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    total, rows = svc.list_hunts(session, principal.organization_id, status=status_, q=q, technique=technique,
                                 limit=limit, offset=offset)
    return {"total": total, "items": [svc.hunt_as_dict(h) for h in rows]}


@router.post("/hunts", status_code=status.HTTP_201_CREATED, summary="Start a hunt (optionally from a template)")
def create_hunt(payload: HuntCreate, request: Request, session: TenantSession, principal: Write) -> dict:
    try:
        h = svc.create_hunt(session, principal.organization_id, title=payload.title, hypothesis=payload.hypothesis,
                            technique_ids=payload.technique_ids, data_sources=payload.data_sources,
                            tags=payload.tags, priority=payload.priority,
                            owner_user_id=principal.user_id if payload.owner_self else None,
                            owner_label=principal.label if payload.owner_self else None,
                            template_id=payload.template_id, actor_label=principal.label)
    except svc.HuntError as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "hunting.hunt.create", "hunt", h.id, h.title,
           {"technique_ids": h.technique_ids, "template_id": h.template_id})
    session.commit()
    return svc.hunt_as_dict(h)


@router.get("/hunts/{hunt_id}", summary="A hunt with its queries, notes, evidence and timeline")
def get_hunt(hunt_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    h = _hunt(session, principal, hunt_id)

    def rows(model, order):  # noqa: ANN001, ANN202
        return session.execute(select(model).where(model.organization_id == org, model.hunt_id == h.id)
                               .order_by(order)).scalars().all()

    return {**svc.hunt_as_dict(h),
            "queries": [svc.query_as_dict(q) for q in rows(HuntQuery, HuntQuery.created_at)],
            "notes": [svc.note_as_dict(n) for n in rows(HuntNote, HuntNote.created_at)],
            "evidence": [svc.evidence_as_dict(e) for e in rows(HuntEvidence, HuntEvidence.created_at)],
            "timeline": [{"ts": svc._iso(t.ts), "kind": t.kind, "summary": t.summary, "ref_id": t.ref_id,
                          "actor_label": t.actor_label} for t in rows(HuntTimelineEntry, HuntTimelineEntry.ts)]}


@router.patch("/hunts/{hunt_id}", summary="Change a hunt (status draft/active)")
def patch_hunt(hunt_id: uuid.UUID, payload: HuntPatch, request: Request, session: TenantSession,
               principal: Write) -> dict:
    org = principal.organization_id
    h = _hunt(session, principal, hunt_id)
    data = payload.model_dump(exclude_unset=True)
    try:
        if data.get("technique_ids") is not None:
            h.technique_ids = svc.techniques(data["technique_ids"])
        for k in ("data_sources", "tags"):
            if data.get(k) is not None:
                setattr(h, k, svc.clean_list(data[k]))
        for k in ("title", "hypothesis", "priority", "owner_label"):
            if data.get(k) is not None:
                setattr(h, k, data[k].strip() if isinstance(data[k], str) else data[k])
        if data.get("status") is not None:
            svc.set_status(session, org, h, data["status"], principal.label)
    except svc.HuntError as exc:
        raise _422(exc) from None
    changed = sorted(k for k in data if k != "status")
    if changed:
        svc.timeline(session, org, h, "updated", "Changed: " + ", ".join(changed), principal.label)
    session.flush()
    _audit(session, request, principal, "hunting.hunt.update", "hunt", h.id, h.title,
           {k: v for k, v in data.items() if k != "hypothesis"})
    session.commit()
    return svc.hunt_as_dict(h)


@router.delete("/hunts/{hunt_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a hunt")
def delete_hunt(hunt_id: uuid.UUID, request: Request, session: TenantSession, principal: Delete) -> Response:
    h = _hunt(session, principal, hunt_id)
    title = h.title
    session.delete(h)
    _audit(session, request, principal, "hunting.hunt.delete", "hunt", hunt_id, title)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


class HuntNoteCreate(BaseModel):
    body: str = Field(..., min_length=1, max_length=20000)
    kind: Literal["note", "finding"] = "note"


@router.post("/hunts/{hunt_id}/notes", status_code=status.HTTP_201_CREATED, summary="Add a note or a finding")
def add_note(hunt_id: uuid.UUID, payload: HuntNoteCreate, request: Request, session: TenantSession,
             principal: Write) -> dict:
    h = _hunt(session, principal, hunt_id)
    n = svc.add_note(session, principal.organization_id, h, payload.body, payload.kind, principal.label)
    _audit(session, request, principal, f"hunting.{payload.kind}.create", "hunt", h.id, h.title,
           {"note_id": str(n.id)})
    session.commit()
    return svc.note_as_dict(n)


class HuntQueryCreate(BaseModel):
    title: str = Field("Query", max_length=300)
    query: str | None = Field(default=None, max_length=20000)
    saved_query_id: uuid.UUID | None = None
    earliest: str | None = Field(default=None, max_length=60)
    latest: str | None = Field(default=None, max_length=60)


@router.post("/hunts/{hunt_id}/queries", status_code=status.HTTP_201_CREATED,
             summary="Link a query (inline or a saved query) to a hunt")
def add_query(hunt_id: uuid.UUID, payload: HuntQueryCreate, request: Request, session: TenantSession,
              principal: Write) -> dict:
    org = principal.organization_id
    h = _hunt(session, principal, hunt_id)
    text, title = payload.query, payload.title
    if payload.saved_query_id:
        saved = [s for s in svc.visible_saved(session, org, principal.user_id) if s.id == payload.saved_query_id]
        if not saved:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such saved query")
        text = text or saved[0].query
        title = title if title != "Query" else saved[0].name
    if not text:
        raise HTTPException(422, "give a query or a saved_query_id")
    try:
        svc.validate_query(org, text)
        q = svc.add_query(session, org, h, title=title, query=text, earliest=payload.earliest,
                          latest=payload.latest, saved_query_id=payload.saved_query_id, actor_label=principal.label)
    except svc.HuntError as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "hunting.query.link", "hunt", h.id, h.title, {"query_id": str(q.id)})
    session.commit()
    return svc.query_as_dict(q)


@router.delete("/hunts/{hunt_id}/queries/{query_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Unlink a query")
def remove_query(hunt_id: uuid.UUID, query_id: uuid.UUID, request: Request, session: TenantSession,
                 principal: Write) -> Response:
    org = principal.organization_id
    h = _hunt(session, principal, hunt_id)
    q = session.execute(select(HuntQuery).where(HuntQuery.organization_id == org, HuntQuery.hunt_id == h.id,
                                                HuntQuery.id == query_id)).scalar_one_or_none()
    if q is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such query on this hunt")
    session.delete(q)
    svc.timeline(session, org, h, "query", f"Query unlinked: {q.title}", principal.label, q.id)
    _audit(session, request, principal, "hunting.query.unlink", "hunt", h.id, h.title, {"query_id": str(query_id)})
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/hunts/{hunt_id}/queries/{query_id}/run", summary="Run a linked query")
def run_linked(hunt_id: uuid.UUID, query_id: uuid.UUID, session: TenantSession, principal: QueryRead,
               limit: int = Query(500, ge=1, le=10000)) -> dict:
    org = principal.organization_id
    h = _hunt(session, principal, hunt_id)
    q = session.execute(select(HuntQuery).where(HuntQuery.organization_id == org, HuntQuery.hunt_id == h.id,
                                                HuntQuery.id == query_id)).scalar_one_or_none()
    if q is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such query on this hunt")
    try:
        res = svc.run_query(session, org, q.query, earliest=q.earliest, latest=q.latest, limit=limit,
                            is_admin=principal.can("event:admin"))
    except svc.HuntError as exc:
        raise _422(exc) from None
    q.last_run_at = svc.now_utc()
    q.last_row_count = len(res.rows)
    session.commit()
    return res.as_dict()


class HuntEvidenceCreate(BaseModel):
    title: str = Field("Evidence", max_length=300)
    query: str | None = Field(default=None, max_length=20000)
    earliest: str | None = Field(default=None, max_length=60)
    latest: str | None = Field(default=None, max_length=60)
    events: list[dict[str, Any]] = Field(default_factory=list, max_length=svc.MAX_EVIDENCE_ROWS)
    note: str | None = Field(default=None, max_length=5000)


@router.post("/hunts/{hunt_id}/evidence", status_code=status.HTTP_201_CREATED,
             summary="Pin evidence: a query result snapshot or a list of events")
def pin_evidence(hunt_id: uuid.UUID, payload: HuntEvidenceCreate, request: Request, session: TenantSession,
                 principal: QueryWrite) -> dict:
    org = principal.organization_id
    h = _hunt(session, principal, hunt_id)
    try:
        if payload.query:
            e = svc.snapshot_query(session, org, h, title=payload.title, query=payload.query,
                                   earliest=payload.earliest, latest=payload.latest, note=payload.note,
                                   is_admin=principal.can("event:admin"), actor_label=principal.label)
        elif payload.events:
            e = svc.snapshot_events(session, org, h, title=payload.title, refs=payload.events, note=payload.note,
                                    actor_label=principal.label)
        else:
            raise HTTPException(422, "give a query or a list of events")
    except svc.HuntError as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "hunting.evidence.pin", "hunt", h.id, h.title,
           {"evidence_id": str(e.id), "kind": e.kind, "rows": e.row_count, "sha256": e.sha256})
    session.commit()
    return svc.evidence_as_dict(e)


@router.get("/hunts/{hunt_id}/evidence/{evidence_id}", summary="One evidence snapshot with its rows")
def get_evidence(hunt_id: uuid.UUID, evidence_id: uuid.UUID, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    h = _hunt(session, principal, hunt_id)
    e = session.execute(select(HuntEvidence).where(HuntEvidence.organization_id == org,
                                                   HuntEvidence.hunt_id == h.id,
                                                   HuntEvidence.id == evidence_id)).scalar_one_or_none()
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such evidence")
    return svc.evidence_as_dict(e, with_rows=True)


class HuntConclusion(BaseModel):
    outcome: Literal["true_positive", "no_finding", "inconclusive"]
    summary: str = Field(..., min_length=1, max_length=20000)
    open_case: bool = False
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    entities: list[dict[str, str]] = Field(default_factory=list, max_length=50)


@router.post("/hunts/{hunt_id}/conclude", summary="Conclude a hunt (a true positive can open a case)")
def conclude(hunt_id: uuid.UUID, payload: HuntConclusion, request: Request, session: TenantSession,
             principal: Write) -> dict:
    h = _hunt(session, principal, hunt_id)
    try:
        case = svc.conclude(session, principal.organization_id, h, outcome=payload.outcome, summary=payload.summary,
                            open_case=payload.open_case, severity=payload.severity, entities=payload.entities,
                            actor_label=principal.label)
    except svc.HuntError as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "hunting.hunt.conclude", "hunt", h.id, h.title,
           {"outcome": payload.outcome, "case": case})
    session.commit()
    return {**svc.hunt_as_dict(h), "case": case}


# ==========================================================================
# pivots, export
# ==========================================================================
class HuntPivot(BaseModel):
    kind: Literal["ioc", "ip", "domain", "url", "hash", "user", "email", "asset"] = "ioc"
    value: str = Field(..., min_length=1, max_length=500)
    earliest: str | None = Field(default="-7d", max_length=60)
    latest: str | None = Field(default=None, max_length=60)
    limit: int = Field(200, ge=1, le=1000)


@router.post("/pivot", summary="Quick pivot: search an IOC / IP / domain / hash / user / asset")
def pivot(payload: HuntPivot, session: TenantSession, principal: QueryRead) -> dict:
    try:
        return svc.pivot(session, principal.organization_id, payload.kind, payload.value,
                         earliest=payload.earliest, latest=payload.latest, limit=payload.limit,
                         is_admin=principal.can("event:admin"))
    except svc.HuntError as exc:
        raise _422(exc) from None


class HuntExport(BaseModel):
    query: str = Field(..., min_length=1, max_length=20000)
    format: Literal["vql", "csv", "json"] = "csv"
    earliest: str | None = Field(default=None, max_length=60)
    latest: str | None = Field(default=None, max_length=60)
    limit: int = Field(10000, ge=1, le=100000)


@router.post("/export", summary="Export a query (VQL text) or its results (CSV / JSON)")
def export(payload: HuntExport, request: Request, session: TenantSession, principal: QueryRead) -> Response:
    try:
        body, media, ext = svc.export(session, principal.organization_id, payload.query, payload.format,
                                      earliest=payload.earliest, latest=payload.latest, limit=payload.limit,
                                      is_admin=principal.can("event:admin"))
    except svc.HuntError as exc:
        raise _422(exc) from None
    _audit(session, request, principal, "hunting.export", "hunt_query", None, payload.format,
           {"format": payload.format, "bytes": len(body), "query": payload.query[:500]})
    session.commit()
    return Response(body, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="hunt-query.{ext}"'})


# ==========================================================================
# saved queries
# ==========================================================================
class HuntSavedWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    query: str = Field(..., min_length=1, max_length=20000)
    description: str | None = Field(default=None, max_length=5000)
    visibility: Literal["private", "shared"] = "private"
    technique_ids: list[str] = Field(default_factory=list, max_length=64)
    tags: list[str] = Field(default_factory=list, max_length=32)


class HuntSavedPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    query: str | None = Field(default=None, min_length=1, max_length=20000)
    description: str | None = Field(default=None, max_length=5000)
    visibility: Literal["private", "shared"] | None = None
    technique_ids: list[str] | None = Field(default=None, max_length=64)
    tags: list[str] | None = Field(default=None, max_length=32)


def _saved_for_change(session, principal: Principal, saved_id: uuid.UUID) -> HuntSavedQuery:  # noqa: ANN001
    rows = [s for s in svc.visible_saved(session, principal.organization_id, principal.user_id) if s.id == saved_id]
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such saved query")
    s = rows[0]
    mine = principal.user_id is not None and s.owner_user_id == principal.user_id
    if not mine and not principal.can("hunt:admin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only the owner (or hunt:admin) may change a shared query")
    return s


@router.get("/saved-queries", summary="Saved queries: mine and shared")
def list_saved(session: TenantSession, principal: Read, q: str | None = Query(None, max_length=200)) -> dict:
    return {"items": [svc.saved_as_dict(s) for s in svc.visible_saved(session, principal.organization_id,
                                                                       principal.user_id, q=q)]}


@router.post("/saved-queries", status_code=status.HTTP_201_CREATED, summary="Save a query")
def create_saved(payload: HuntSavedWrite, request: Request, session: TenantSession, principal: Write) -> dict:
    org = principal.organization_id
    try:
        svc.validate_query(org, payload.query)
        tids = svc.techniques(payload.technique_ids)
    except svc.HuntError as exc:
        raise _422(exc) from None
    s = HuntSavedQuery(organization_id=org, name=payload.name.strip(), query=payload.query.strip(),
                       description=payload.description, visibility=payload.visibility, technique_ids=tids,
                       tags=svc.clean_list(payload.tags), owner_user_id=principal.user_id,
                       owner_label=principal.label)
    session.add(s)
    session.flush()
    _audit(session, request, principal, "hunting.saved_query.create", "hunt_saved_query", s.id, s.name,
           {"visibility": s.visibility})
    session.commit()
    return svc.saved_as_dict(s)


@router.patch("/saved-queries/{saved_id}", summary="Change a saved query")
def patch_saved(saved_id: uuid.UUID, payload: HuntSavedPatch, request: Request, session: TenantSession,
                principal: Write) -> dict:
    s = _saved_for_change(session, principal, saved_id)
    data = payload.model_dump(exclude_unset=True)
    try:
        if data.get("query"):
            svc.validate_query(principal.organization_id, data["query"])
            s.query = data["query"].strip()
        if data.get("technique_ids") is not None:
            s.technique_ids = svc.techniques(data["technique_ids"])
    except svc.HuntError as exc:
        raise _422(exc) from None
    if data.get("tags") is not None:
        s.tags = svc.clean_list(data["tags"])
    for k in ("name", "description", "visibility"):
        if k in data and data[k] is not None:
            setattr(s, k, data[k])
    session.flush()
    _audit(session, request, principal, "hunting.saved_query.update", "hunt_saved_query", s.id, s.name,
           {k: v for k, v in data.items() if k != "query"})
    session.commit()
    return svc.saved_as_dict(s)


@router.delete("/saved-queries/{saved_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a saved query")
def delete_saved(saved_id: uuid.UUID, request: Request, session: TenantSession, principal: Write) -> Response:
    s = _saved_for_change(session, principal, saved_id)
    name = s.name
    session.delete(s)
    _audit(session, request, principal, "hunting.saved_query.delete", "hunt_saved_query", saved_id, name)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==========================================================================
# templates + coverage
# ==========================================================================
class HuntTemplateWrite(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    tactic: str = Field(..., max_length=40)
    technique_ids: list[str] = Field(default_factory=list, max_length=64)
    hypothesis: str = Field(..., min_length=1, max_length=20000)
    query: str = Field(..., min_length=1, max_length=20000)
    data_sources: list[str] = Field(default_factory=list, max_length=32)
    description: str | None = Field(default=None, max_length=5000)


@router.get("/templates", summary="Hunting templates (built-in starter set + this tenant's)")
def list_templates(session: TenantSession, principal: Read, tactic: str | None = None) -> dict:
    items = svc.all_templates(session, principal.organization_id)
    if tactic:
        items = [t for t in items if t["tactic"] == tactic]
    from .attack import TACTICS

    return {"items": items, "tactics": [{"id": i, "short": s, "name": n} for i, s, n in TACTICS]}


@router.post("/templates", status_code=status.HTTP_201_CREATED, summary="Add a hunting template")
def create_template(payload: HuntTemplateWrite, request: Request, session: TenantSession, principal: Write) -> dict:
    from .attack import TACTIC_SHORT

    org = principal.organization_id
    if payload.tactic not in TACTIC_SHORT:
        raise HTTPException(422, f"tactic must be one of {', '.join(sorted(TACTIC_SHORT))}")
    try:
        svc.validate_query(org, payload.query)
        tids = svc.techniques(payload.technique_ids)
    except svc.HuntError as exc:
        raise _422(exc) from None
    t = HuntTemplate(organization_id=org, name=payload.name.strip(), tactic=payload.tactic, technique_ids=tids,
                     hypothesis=payload.hypothesis.strip(), query=payload.query.strip(),
                     data_sources=svc.clean_list(payload.data_sources), description=payload.description,
                     created_by_label=principal.label)
    session.add(t)
    session.flush()
    _audit(session, request, principal, "hunting.template.create", "hunt_template", t.id, t.name, {"tactic": t.tactic})
    session.commit()
    return svc.template_as_dict(t)


@router.delete("/templates/{template_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a template")
def delete_template(template_id: uuid.UUID, request: Request, session: TenantSession, principal: Delete) -> Response:
    org = principal.organization_id
    t = session.execute(select(HuntTemplate).where(HuntTemplate.organization_id == org,
                                                   HuntTemplate.id == template_id)).scalar_one_or_none()
    if t is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such template (built-in templates cannot be deleted)")
    name = t.name
    session.delete(t)
    _audit(session, request, principal, "hunting.template.delete", "hunt_template", template_id, name)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/coverage", summary="ATT&CK coverage: hunts, templates and (if on) deployed detection rules")
def coverage(session: TenantSession, principal: Read) -> dict:
    return svc.coverage(session, principal.organization_id)
