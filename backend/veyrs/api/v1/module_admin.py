"""Optional modules: the switches, their jobs, and what the console loads.

* ``GET /admin/modules`` and ``PUT /admin/modules/{key}`` -- platform
  administrators only (`updates.platform_admin`): a module switch changes the
  installation for every organization on it. Every change is audited and
  dependency-checked: enabling needs the module's dependencies on, disabling
  needs its dependents off; either refusal is a 409 whose message names what to
  switch first. Switching off keeps every row of the module's data.
* ``GET /system/jobs`` -- platform administrators: the health of every module
  job (`services/jobs.health`) and the latest runs.
* ``GET /system/schedule`` -- everything read on its own and when
  (`services/sync_schedule`): each caller sees the rows of the pages it may open.
* ``GET /system/modules`` -- any signed-in identity: only what the console
  needs to boot (the enabled keys, their console assets, the version used as
  the assets' cache-buster, the language list). No descriptions, jobs or units:
  those are platform administration.
"""
from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict

from ... import i18n, modules
from ...config import settings
from ...security.deps import CurrentPrincipal, Principal, TenantSession
from ...security.scope import refuse_if_restricted
from ...services import jobs as jobs_service, sync_schedule
from .updates import platform_admin

router = APIRouter(tags=["administration"])


class ModuleSwitch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


def _entry(item: dict[str, Any], health: list[dict[str, Any]]) -> dict[str, Any]:
    spec = modules.get(item["key"])
    by_name = {h["name"]: h for h in health}
    item["jobs"] = [
        {**by_name.get(j.name, {}), "name": j.name, "interval_seconds": j.interval_seconds,
         "description": j.description}
        for j in spec.jobs
    ]
    return item


@router.get("/admin/modules", summary="Every optional module: switch, effective state, jobs")
def list_modules(
    request: Request,
    principal: Annotated[Principal, Depends(platform_admin)],
    session: TenantSession,
) -> dict:
    locale = i18n.request_locale(request, session, principal)
    health = jobs_service.health(session)
    return {"modules": [modules.localized(_entry(m, health), locale) for m in modules.overview()]}


@router.put("/admin/modules/{key}", summary="Switch a module on or off (dependency-checked, audited)")
def switch_module(
    key: str,
    payload: ModuleSwitch,
    request: Request,
    principal: Annotated[Principal, Depends(platform_admin)],
    session: TenantSession,
) -> dict:
    try:
        spec = modules.get(key)
    except KeyError:
        raise HTTPException(status_code=404, detail="unknown module") from None
    locale = i18n.request_locale(request, session, principal)
    # Read fresh, not from the per-process cache: the check must see what
    # another node switched a second ago.
    modules.invalidate()
    state = modules.load_state_strict()
    try:
        modules.check_change(key, payload.enabled, state)
    except modules.DependencyConflict as exc:
        names = ", ".join(modules.display_name(k, locale) for k in exc.blockers)
        raise HTTPException(status_code=409, detail={
            "error": "module_dependency",
            "message": i18n.gettext(exc.source, locale, modules=names,
                                    module=modules.display_name(spec.key, locale)),
            "blockers": exc.blockers,
        }) from None
    before = modules.switch(key, state)
    org_id = principal.organization_id
    modules.set_state(session, {key: payload.enabled}, actor_label=principal.label)
    if before != payload.enabled:
        jobs_service.record_switch(
            session, key, before, payload.enabled, actor_label=principal.label,
            organization_id=org_id, actor_id=principal.user_id,
            ip_address=request.client.host if request.client else None,
            user_agent=(request.headers.get("user-agent") or "")[:500] or None,
            correlation_id=request.headers.get("x-correlation-id"),
        )
        session.commit()
    health = jobs_service.health(session)
    item = next(m for m in modules.overview() if m["key"] == key)
    return modules.localized(_entry(item, health), locale)


@router.get("/system/jobs", summary="Health of every module job, and the latest runs")
def job_health(
    request: Request,
    principal: Annotated[Principal, Depends(platform_admin)],
    session: TenantSession,
    job: Annotated[str | None, Query(max_length=120, description="only this job's runs")] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> dict:
    locale = i18n.request_locale(request, session, principal)
    # The description is display text; name, module, status, result and error
    # are identifiers or machine output and stay as recorded.
    jobs = [{**h, "description": i18n.gettext(h["description"], locale)} if h.get("description") else h
            for h in jobs_service.health(session)]
    return {"jobs": jobs, "runs": jobs_service.recent_runs(session, job, limit)}


@router.get("/system/schedule", summary="Everything VEYRS reads on its own: how often, last, next, status")
def schedule(principal: CurrentPrincipal, session: TenantSession) -> dict:
    refuse_if_restricted(principal.scope, "the schedule covers the whole organization")
    return sync_schedule.listing(session, principal.organization_id, principal.can)


@router.get("/system/modules", summary="What the console loads: enabled modules, assets, languages")
def console_modules(request: Request, principal: CurrentPrincipal, session: TenantSession) -> dict:
    enabled = modules.enabled_keys()
    from ...models.tenancy import User

    user = session.get(User, principal.user_id) if principal.user_id else None
    locale = i18n.request_locale(request, session, principal)
    return {
        "version": settings.version,
        "enabled": enabled,
        "modules": [{"key": k, "name": modules.display_name(k, locale),
                     "console": list(modules.get(k).console)} for k in enabled],
        # Keys and names only: the console shows "this module is turned off"
        # on a disabled module's page instead of "no view is registered".
        "disabled": [{"key": k, "name": modules.display_name(k, locale)}
                     for k in modules.registry() if k not in enabled],
        "languages": [{"code": c, "name": n} for c, n in i18n.LANGUAGES],
        "locale": i18n.normalize(getattr(user, "locale", None)) or i18n.DEFAULT,
    }

