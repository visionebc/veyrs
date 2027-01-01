"""Dashboards and reports API (`/dashboards`). Behind the module guard.

Permissions: ``dashboard:read`` (widgets, data, layouts), ``dashboard:write``
(personal layouts), ``dashboard:admin`` (shared layouts), plus each widget's
own data permission (finding:read, event:read, grc:read, ...). Reports need
``report:read`` to list and run, the report type's own permission; the
built-in `reports` section must be on. Since 0.86.0 ``report:read`` also
schedules a report delivered to the caller alone and manages the caller's own
schedules; ``report:write`` names other recipients and manages every schedule.

Tag "posture dashboards" is SCOPED (security/scope.py): team-scoped widgets
narrow every finding/asset predicate to the caller's teams; estate-only
widgets answer `restricted`; report generation refuses a restricted caller.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select

from ... import modules
from ...i18n import N_, gettext, request_locale
from ...models import User
from ...security import scope as team_scope
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit
from . import layouts, reports
from .models import DashboardLayout, ReportSchedule, ReportSnapshot
from .widgets import REGISTRY, available, public_widget, run as run_widget

router = APIRouter(prefix="/dashboards", tags=["posture dashboards"])

Read = Annotated[Principal, Depends(require("dashboard:read"))]
Write = Annotated[Principal, Depends(require("dashboard:write"))]
Admin = Annotated[Principal, Depends(require("dashboard:admin"))]
ReportRead = Annotated[Principal, Depends(require("report:read"))]


def _audit(session, request: Request, principal: Principal, action: str, object_type: str,  # noqa: ANN001
           object_id: Any = None, label: str | None = None, changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _reports_on() -> None:
    if not modules.is_enabled("reports"):
        raise HTTPException(404, "module_disabled")


def _not_restricted(principal: Principal) -> None:
    team_scope.refuse_if_restricted(
        principal.scope, "reports cover the whole estate and are not narrowed to a team; "
                         "use the dashboards, which state their scope")


# ==========================================================================
# Widgets
# ==========================================================================
@router.get("/widgets")
def list_widgets(request: Request, session: TenantSession, principal: Read) -> dict[str, Any]:
    locale = request_locale(request, session, principal)
    return {"widgets": [public_widget(w, locale) for w in REGISTRY.values() if available(w, principal)],
            "sizes": list(layouts.SIZES)}


class DashWidgetRequest(BaseModel):
    id: str = Field(min_length=1, max_length=40)
    widget: str = Field(min_length=1, max_length=60)
    params: dict[str, Any] = Field(default_factory=dict)


class DashDataRequest(BaseModel):
    widgets: list[DashWidgetRequest] = Field(min_length=1, max_length=layouts.MAX_WIDGETS)
    days: int = Field(default=30, ge=1, le=365)
    compare: bool = False
    #: Accepted risk: true counts it as open, false leaves it out, null as the reports do.
    accepted: bool | None = None
    team_id: uuid.UUID | None = None


def _view(session, principal: Principal, team_id: uuid.UUID | None):  # noqa: ANN001, ANN202
    return team_scope.resolve_view(session, principal.scope, principal.organization_id, team_id)


@router.get("/widgets/{key}/data")
def widget_data(key: str, request: Request, session: TenantSession, principal: Read,
                days: int = Query(default=30, ge=1, le=365), compare: bool = Query(default=False),
                team_id: uuid.UUID | None = Query(default=None),
                accepted: bool | None = Query(default=None)) -> dict[str, Any]:
    if key not in REGISTRY:
        raise HTTPException(404, f"unknown widget {key!r}")
    params = {k: v for k, v in request.query_params.items()
              if k not in ("days", "compare", "team_id", "accepted")}
    try:
        return run_widget(session, principal, key, days=days, compare=compare, params=params,
                          accepted=accepted,
                          scope=_view(session, principal, team_id),
                          locale=request_locale(request, session, principal))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/data")
def batch_data(payload: DashDataRequest, request: Request, session: TenantSession,
               principal: Read) -> dict[str, Any]:
    """Every widget of one dashboard in one request (read-only)."""
    view = _view(session, principal, payload.team_id)
    locale = request_locale(request, session, principal)
    out: dict[str, Any] = {}
    for item in payload.widgets:
        if item.widget not in REGISTRY:
            out[item.id] = {"widget": item.widget, "status": "unavailable",
                            "reason": gettext(N_("unknown widget"), locale)}
            continue
        try:
            out[item.id] = run_widget(session, principal, item.widget, days=payload.days,
                                      compare=payload.compare, params=item.params, scope=view,
                                      accepted=payload.accepted,
                                      locale=locale)
        except ValueError as exc:
            out[item.id] = {"widget": item.widget, "status": "error", "reason": str(exc)}
    return {"days": payload.days, "compare": payload.compare, "widgets": out}


# ==========================================================================
# Layouts
# ==========================================================================
class DashLayoutItem(BaseModel):
    id: str | None = Field(default=None, max_length=40)
    widget: str = Field(min_length=1, max_length=60)
    size: str = Field(default="M", pattern="^(S|M|L)$")
    params: dict[str, Any] = Field(default_factory=dict)


class DashLayoutIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    base: str | None = Field(default=None, max_length=40)
    shared: bool = False
    widgets: list[DashLayoutItem] | None = None


class DashLayoutPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    widgets: list[DashLayoutItem] | None = None


@router.get("")
def list_dashboards(request: Request, session: TenantSession, principal: Read) -> dict[str, Any]:
    locale = request_locale(request, session, principal)
    builtin = [layouts.builtin_dict(k, principal, locale) for k in layouts.BUILTIN]
    custom = [layouts.layout_dict(x, principal) for x in
              layouts.visible_layouts(session, principal.organization_id, principal.user_id)]
    for d in builtin + custom:
        d["widget_count"] = len(d.pop("widgets"))
        d.pop("hidden", None)
    return {"builtin": builtin, "custom": custom}


@router.get("/{key}")
def get_dashboard(key: str, request: Request, session: TenantSession, principal: Read) -> dict[str, Any]:
    locale = request_locale(request, session, principal)
    if key in layouts.BUILTIN:
        return layouts.builtin_dict(key, principal, locale)
    try:
        lid = uuid.UUID(key)
    except ValueError:
        raise HTTPException(404, "dashboard not found") from None
    layout = _layout(session, principal, lid)
    return layouts.layout_dict(layout, principal, locale)


def _layout(session, principal: Principal, lid: uuid.UUID, *, write: bool = False) -> DashboardLayout:  # noqa: ANN001
    layout = session.get(DashboardLayout, lid)
    if layout is None or layout.organization_id != principal.organization_id or (
            layout.owner_id is not None and layout.owner_id != principal.user_id):
        raise HTTPException(404, "dashboard not found")
    if write and layout.owner_id is None and not principal.can("dashboard:admin"):
        raise HTTPException(403, "changing a shared dashboard requires dashboard:admin")
    return layout


@router.post("", status_code=201)
def create_dashboard(payload: DashLayoutIn, request: Request, session: TenantSession,
                     principal: Write) -> dict[str, Any]:
    locale = request_locale(request, session, principal)
    if payload.shared and not principal.can("dashboard:admin"):
        raise HTTPException(403, "a shared dashboard requires dashboard:admin")
    if payload.widgets is None:
        if payload.base not in layouts.BUILTIN:
            raise HTTPException(422, "give widgets or a built-in base")
        items = layouts.BUILTIN[payload.base]["widgets"]
    else:
        items = [w.model_dump() for w in payload.widgets]
    try:
        widgets = layouts.validate_widgets(items)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    layout = DashboardLayout(organization_id=principal.organization_id,
                             owner_id=None if payload.shared else principal.user_id,
                             name=payload.name, description=payload.description,
                             base=payload.base if payload.base in layouts.BUILTIN else None,
                             widgets=widgets, created_by_label=principal.label)
    session.add(layout)
    session.flush()
    _audit(session, request, principal, "dashboard.layout.created", "dashboard_layout", layout.id,
           layout.name, {"shared": payload.shared, "widgets": len(widgets)})
    session.commit()
    return layouts.layout_dict(layout, principal, locale)


@router.put("/{layout_id}")
def update_dashboard(layout_id: uuid.UUID, payload: DashLayoutPatch, request: Request,
                     session: TenantSession, principal: Write) -> dict[str, Any]:
    """Rename, reorder (the list order is the grid order) and resize widgets."""
    locale = request_locale(request, session, principal)
    layout = _layout(session, principal, layout_id, write=True)
    changes: dict[str, Any] = {}
    if payload.name is not None:
        changes["name"] = {"from": layout.name, "to": payload.name}
        layout.name = payload.name
    if payload.description is not None:
        layout.description = payload.description
    if payload.widgets is not None:
        try:
            layout.widgets = layouts.validate_widgets([w.model_dump() for w in payload.widgets])
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        changes["widgets"] = [f"{w['widget']}:{w['size']}" for w in layout.widgets]
    session.flush()
    _audit(session, request, principal, "dashboard.layout.updated", "dashboard_layout", layout.id,
           layout.name, changes)
    session.commit()
    return layouts.layout_dict(layout, principal, locale)


@router.delete("/{layout_id}", status_code=204)
def delete_dashboard(layout_id: uuid.UUID, request: Request, session: TenantSession,
                     principal: Write) -> Response:
    layout = _layout(session, principal, layout_id, write=True)
    _audit(session, request, principal, "dashboard.layout.deleted", "dashboard_layout", layout.id,
           layout.name)
    session.delete(layout)
    session.commit()
    return Response(status_code=204)


# ==========================================================================
# Reports
# ==========================================================================
reports_router = APIRouter(prefix="/dashboards-reports", tags=["posture dashboards"])


@reports_router.get("/types")
def report_types(request: Request, session: TenantSession, principal: ReportRead) -> dict[str, Any]:
    _reports_on()
    return {"formats": list(reports.FORMATS),
            "types": reports.offered(principal, request_locale(request, session, principal))}


def _type(principal: Principal, key: str) -> reports.ReportType:
    _reports_on()
    if not reports.is_offered(key):
        raise HTTPException(404, f"report {key!r} is not offered (unknown, or its module is off)")
    t = reports.TYPES[key]
    principal.require(t.permission)
    _not_restricted(principal)
    return t


@reports_router.get("/run/{key}", response_model=None)
def run_report(key: str, request: Request, session: TenantSession, principal: ReportRead,
               format: str = Query(default="json", pattern="^(json|csv|xlsx|pdf|docx)$"),
               store: bool = Query(default=False)) -> Any:
    _type(principal, key)
    params = {k: v for k, v in request.query_params.items() if k not in ("format", "store")}
    locale = request_locale(request, session, principal)
    try:
        payload, ctype, filename, report = reports.render(
            session, principal.organization_id, key, format, params, locale=locale,
            actor_label=principal.label)
    except reports.ReportUnavailable as exc:
        raise HTTPException(404, str(exc)) from exc
    except (ValueError, reports.reporting.ReportError) as exc:
        raise HTTPException(422, str(exc)) from exc
    snap = None
    if store:
        snap = reports.store_snapshot(session, principal.organization_id, key=key, fmt=format,
                                      params=reports.clean(reports.TYPES[key], params),
                                      payload=payload, title=report["provenance"]["title"],
                                      actor_label=principal.label)
    _audit(session, request, principal, "report.generated", "report", key,
           report["provenance"]["title"], {"format": format, "bytes": len(payload),
                                           "snapshot": str(snap.id) if snap else None})
    session.commit()
    if format == "json":
        return report
    return Response(content=payload, media_type=ctype,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


class DashScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    report_type: str = Field(min_length=1, max_length=60)
    format: str = Field(default="pdf", pattern="^(json|csv|xlsx|pdf|docx)$")
    params: dict[str, Any] = Field(default_factory=dict)
    cron: str = Field(min_length=9, max_length=120)
    recipient_user_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    enabled: bool = True


class DashSchedulePatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    format: str | None = Field(default=None, pattern="^(json|csv|xlsx|pdf|docx)$")
    params: dict[str, Any] | None = None
    cron: str | None = Field(default=None, min_length=9, max_length=120)
    recipient_user_ids: list[uuid.UUID] | None = Field(default=None, max_length=50)
    enabled: bool | None = None


def _recipients(session, principal: Principal, ids: list[uuid.UUID]) -> list[str]:  # noqa: ANN001
    """(0.86.0) Without `report:write` a person schedules reports for
    themselves only: the recipient list is their own account, whatever was
    sent. Mailing the estate to colleagues stays an editorial act."""
    if not principal.can("report:write"):
        if principal.user_id is None:
            raise HTTPException(403, "missing permission: report:write")
        if any(i != principal.user_id for i in ids):
            raise HTTPException(403, "without report:write a schedule is delivered to you only")
        return [str(principal.user_id)]
    found = set(session.execute(select(User.id).where(
        User.organization_id == principal.organization_id, User.id.in_(ids),
        User.deleted_at.is_(None))).scalars())
    missing = [str(i) for i in ids if i not in found]
    if missing:
        raise HTTPException(422, f"unknown recipient(s) {missing}: recipients are users of this "
                                 "organization")
    return [str(i) for i in ids]


def _schedule(session, principal: Principal, sid: uuid.UUID) -> ReportSchedule:  # noqa: ANN001
    s = session.get(ReportSchedule, sid)
    if s is None or s.organization_id != principal.organization_id or not _mine(principal, s.owner_id):
        raise HTTPException(404, "schedule not found")
    return s


def _mine(principal: Principal, owner_id: uuid.UUID | None) -> bool:
    """`report:write` manages every schedule; anyone else only their own."""
    return principal.can("report:write") or (owner_id is not None and owner_id == principal.user_id)


@reports_router.get("/schedules")
def list_schedules(session: TenantSession, principal: ReportRead) -> dict[str, Any]:
    _reports_on()
    stmt = select(ReportSchedule).where(ReportSchedule.organization_id == principal.organization_id)
    if not principal.can("report:write"):
        stmt = stmt.where(ReportSchedule.owner_id == principal.user_id)
    rows = session.execute(stmt.order_by(ReportSchedule.name)).scalars().all()
    return {"items": [reports.schedule_dict(s) for s in rows]}


@reports_router.post("/schedules", status_code=201)
def create_schedule(payload: DashScheduleIn, request: Request, session: TenantSession,
                    principal: ReportRead) -> dict[str, Any]:
    t = _type(principal, payload.report_type)
    try:
        params = reports.clean(t, payload.params)
        nxt = reports.next_run(payload.cron, dt.datetime.now(dt.timezone.utc))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    s = ReportSchedule(organization_id=principal.organization_id, name=payload.name,
                       report_type=payload.report_type, format=payload.format, params=params,
                       cron=payload.cron, enabled=payload.enabled, next_run_at=nxt,
                       recipient_user_ids=_recipients(session, principal, payload.recipient_user_ids),
                       owner_id=principal.user_id, created_by_label=principal.label)
    session.add(s)
    session.flush()
    _audit(session, request, principal, "report.schedule.created", "report_schedule", s.id, s.name,
           {"report": s.report_type, "cron": s.cron, "recipients": len(s.recipient_user_ids)})
    session.commit()
    return reports.schedule_dict(s)


@reports_router.patch("/schedules/{schedule_id}")
def patch_schedule(schedule_id: uuid.UUID, payload: DashSchedulePatch, request: Request,
                   session: TenantSession, principal: ReportRead) -> dict[str, Any]:
    s = _schedule(session, principal, schedule_id)
    t = _type(principal, s.report_type)
    changes = payload.model_dump(exclude_unset=True)
    try:
        if "params" in changes:
            changes["params"] = reports.clean(t, changes["params"] or {})
        if "cron" in changes:
            s.next_run_at = reports.next_run(changes["cron"], dt.datetime.now(dt.timezone.utc))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if "recipient_user_ids" in changes:
        changes["recipient_user_ids"] = _recipients(session, principal, changes["recipient_user_ids"] or [])
    for k, v in changes.items():
        setattr(s, k, v)
    session.flush()
    _audit(session, request, principal, "report.schedule.updated", "report_schedule", s.id, s.name,
           {k: str(v) for k, v in changes.items()})
    session.commit()
    return reports.schedule_dict(s)


@reports_router.delete("/schedules/{schedule_id}", status_code=204)
def delete_schedule(schedule_id: uuid.UUID, request: Request, session: TenantSession,
                    principal: ReportRead) -> Response:
    _reports_on()
    s = _schedule(session, principal, schedule_id)
    _audit(session, request, principal, "report.schedule.deleted", "report_schedule", s.id, s.name)
    session.delete(s)
    session.commit()
    return Response(status_code=204)


@reports_router.post("/schedules/{schedule_id}/run")
def run_schedule_now(schedule_id: uuid.UUID, request: Request, session: TenantSession,
                     principal: ReportRead) -> dict[str, Any]:
    s = _schedule(session, principal, schedule_id)
    _type(principal, s.report_type)
    snap = reports.run_schedule(session, s)
    _audit(session, request, principal, "report.schedule.run", "report_schedule", s.id, s.name,
           {"status": snap.status, "snapshot": str(snap.id)})
    session.commit()
    return reports.snapshot_dict(snap)


@reports_router.get("/history")
def history(session: TenantSession, principal: ReportRead,
            report_type: str | None = Query(default=None, max_length=60),
            limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    _reports_on()
    stmt = select(ReportSnapshot).where(ReportSnapshot.organization_id == principal.organization_id)
    if not principal.can("report:write"):
        stmt = stmt.join(ReportSchedule, ReportSchedule.id == ReportSnapshot.schedule_id).where(
            ReportSchedule.owner_id == principal.user_id)
    if report_type:
        stmt = stmt.where(ReportSnapshot.report_type == report_type)
    rows = session.execute(stmt.order_by(ReportSnapshot.generated_at.desc()).limit(limit)).scalars()
    return {"items": [reports.snapshot_dict(s) for s in rows]}


@reports_router.get("/history/{snapshot_id}/download")
def download(snapshot_id: uuid.UUID, request: Request, session: TenantSession,
             principal: ReportRead) -> Response:
    _reports_on()
    s = session.get(ReportSnapshot, snapshot_id)
    if s is None or s.organization_id != principal.organization_id or s.content is None:
        raise HTTPException(404, "report file not found")
    if not principal.can("report:write"):
        owner = session.get(ReportSchedule, s.schedule_id) if s.schedule_id else None
        if owner is None or owner.owner_id != principal.user_id:
            raise HTTPException(404, "report file not found")
    t = reports.TYPES.get(s.report_type)
    if t is not None:
        principal.require(t.permission)
    _audit(session, request, principal, "report.downloaded", "report_snapshot", s.id, s.title,
           {"sha256": s.sha256})
    session.commit()
    ctype = {"pdf": "application/pdf", "csv": "text/csv", "json": "application/json",
             "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
             "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}[s.format]
    stamp = s.generated_at.strftime("%Y%m%d-%H%M%S")
    return Response(content=s.content, media_type=ctype, headers={
        "Content-Disposition": f'attachment; filename="veyrs-report-{s.report_type}-{stamp}.{s.format}"',
        "X-Content-SHA256": s.sha256 or ""})
