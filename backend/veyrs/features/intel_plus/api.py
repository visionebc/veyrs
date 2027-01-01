"""Intelligence+ API. Mounted behind the module guard (404 `module_disabled` while off).

Two routers because the OpenAPI tag is a claim about every route beneath it
(security/scope.py): `router` serves global intelligence ("threat
intelligence", exempt from team scope), `findings_router` serves tenant
findings ("vulnerability management", scoped: a team-restricted identity only
reaches findings it can see, and gets 404 otherwise).

Reads: `intel:read` (sources), `cve:read` (CVE history/timeline),
`finding:read` (finding timeline, priority, lifecycle). Writes (source
configuration, credentials, sync requests) concern the corpus shared by every
tenant: platform administrators only, every one audited.
"""
from __future__ import annotations

import datetime as dt
import re
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from ...models import Finding, FeedRun
from ...security import platform
from ...security import scope as team_scope
from ...security.deps import CurrentPrincipal, Principal, TenantSession, audit_actor, require
from ...services import audit
from . import priority, service, sources

router = APIRouter(prefix="/intel", tags=["threat intelligence"])
findings_router = APIRouter(tags=["vulnerability management"])

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _platform_admin(principal: CurrentPrincipal) -> Principal:
    if not platform.is_platform_admin(principal):
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "intelligence sources serve every organization on this "
                            "installation: platform administrators only")
    return principal


Admin = Annotated[Principal, Depends(_platform_admin)]


class IntelPlusSourceUpdate(BaseModel):
    enabled: bool | None = None
    interval_minutes: int | None = Field(default=None, ge=sources.MIN_INTERVAL,
                                         le=sources.MAX_INTERVAL)
    options: dict[str, Any] | None = None


class IntelPlusCredential(BaseModel):
    #: Empty or null clears the stored credential.
    value: str | None = Field(default=None, max_length=500)


def _spec(key: str) -> sources.SourceSpec:
    try:
        return sources.get(key)
    except KeyError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown intelligence source") from None


def _cve(cve_id: str) -> str:
    if not CVE_ID.match(cve_id or ""):
        raise HTTPException(422, "not a CVE identifier")
    return cve_id.upper()


def _audit(session, request: Request, principal: Principal, action: str, key: str,  # noqa: ANN001
           changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type="intel_source", object_id=key,
                 object_label=sources.get(key).label, changes=changes,
                 **audit_actor(request, principal))


def _run_out(run: FeedRun) -> dict:
    details = dict(run.details or {})
    details.pop("etags", None)
    return {"id": str(run.id), "started_at": run.started_at.isoformat(),
            "finished_at": run.finished_at.isoformat() if run.finished_at else None,
            "status": run.status, "records_seen": run.records_seen,
            "records_created": run.records_created, "records_updated": run.records_updated,
            "error": run.error, "details": details}


# ---------------------------------------------------------------- sources
@router.get("/feed-sources", summary="Health of every intelligence source")
def list_sources(session: TenantSession,
                 principal: Annotated[Principal, Depends(require("intel:read"))]) -> dict:
    items = sources.all_health(session)
    counts: dict[str, int] = {}
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return {"sources": items, "by_status": counts,
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat()}


@router.get("/feed-sources/{key}", summary="One intelligence source with its recent runs")
def get_source(key: str, session: TenantSession,
               principal: Annotated[Principal, Depends(require("intel:read"))],
               limit: int = Query(default=30, ge=1, le=200)) -> dict:
    spec = _spec(key)
    return {**sources.health(session, spec),
            "runs": [_run_out(r) for r in sources.runs(session, key, limit=limit)]}


@router.put("/feed-sources/{key}", summary="Configure an intelligence source (platform administrators)")
def update_source(key: str, payload: IntelPlusSourceUpdate, request: Request,
                  session: TenantSession, principal: Admin) -> dict:
    spec = _spec(key)
    before = sources.config(session, spec)
    try:
        after = sources.set_config(session, key, enabled=payload.enabled,
                                   interval_minutes=payload.interval_minutes,
                                   options=payload.options, actor_label=principal.label)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    _audit(session, request, principal, "intel.source.updated", key, audit.diff(
        {k: before[k] for k in ("enabled", "interval_minutes", "options")},
        {k: after[k] for k in ("enabled", "interval_minutes", "options")}))
    session.commit()
    return sources.health(session, spec)


@router.put("/feed-sources/{key}/credential",
            summary="Store or clear the credential of a source (never returned)")
def set_source_credential(key: str, payload: IntelPlusCredential, request: Request,
                          session: TenantSession, principal: Admin) -> dict:
    spec = _spec(key)
    if not spec.credential:
        raise HTTPException(422,
                            f"{spec.label} takes no credential")
    value = (payload.value or "").strip() or None
    sources.set_credential(session, spec.credential, value, actor_label=principal.label)
    _audit(session, request, principal,
           "intel.source.credential_set" if value else "intel.source.credential_cleared", key,
           {"credential": spec.credential})
    session.commit()
    _, origin = sources.credential(session, spec.credential)
    return {"source": key, "credential": spec.credential, "configured": origin is not None,
            "origin": origin}


@router.post("/feed-sources/{key}/sync", status_code=status.HTTP_202_ACCEPTED,
             summary="Ask for a sync now (run by the jobs runner within a minute)")
def request_source_sync(key: str, request: Request, session: TenantSession,
                        principal: Admin) -> dict:
    spec = _spec(key)
    decision = sources.decide(session, spec, force=True)
    if not decision["due"]:
        raise HTTPException(status.HTTP_409_CONFLICT, f"{spec.label}: {decision['reason']}")
    at = sources.request_sync(session, key, actor_label=principal.label)
    _audit(session, request, principal, "intel.source.sync_requested", key)
    session.commit()
    return {"source": key, "requested_at": at,
            "note": "the intel_plus.requested job runs it within about a minute"}


@router.get("/due", summary="Which intelligence sources the next tick would run, and why")
def due(session: TenantSession,
        principal: Annotated[Principal, Depends(require("intel:read"))]) -> dict:
    return {"decisions": [sources.decide(session, spec) for spec in sources.REGISTRY.values()]}


# ---------------------------------------------------------------- CVEs
@router.get("/cves/{cve_id}/timeline", summary="Exploitability timeline of a CVE")
def cve_timeline(cve_id: str, session: TenantSession,
                 principal: Annotated[Principal, Depends(require("cve:read"))]) -> dict:
    out = service.cve_timeline(session, _cve(cve_id), organization_id=principal.organization_id)
    if out is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no intelligence about this CVE")
    return out


@router.get("/cves/{cve_id}/history", summary="Change history of a CVE")
def cve_history(cve_id: str, session: TenantSession,
                principal: Annotated[Principal, Depends(require("cve:read"))]) -> dict:
    return service.cve_history(session, _cve(cve_id))


@router.get("/cves/{cve_id}/exploitability",
            summary="Exploit, exploitation and advisory references of a CVE")
def cve_exploitability(cve_id: str, session: TenantSession,
                       principal: Annotated[Principal, Depends(require("cve:read"))]) -> dict:
    cve = _cve(cve_id)
    advisories = service._advisories_for(session, cve)
    return {"cve_id": cve, **service.exploit_status(session, [cve])[cve],
            "advisories": [{"source": a.source, "advisory_id": a.advisory_id, "kind": a.kind,
                            "title": a.title, "severity": a.severity, "url": a.url,
                            "published_at": service._iso(a.published_at),
                            "patch_available": a.patch_available, "exploited": a.exploited,
                            "packages": a.packages[:20]} for a in advisories]}


@router.get("/history", summary="Recent intelligence changes across the corpus")
def recent_history(session: TenantSession,
                   principal: Annotated[Principal, Depends(require("cve:read"))],
                   kind: str | None = Query(default=None, max_length=40),
                   since: dt.datetime | None = None,
                   limit: int = Query(default=100, ge=1, le=500)) -> dict:
    return {"items": service.recent_history(session, kind=kind, since=since, limit=limit)}


@router.get("/lifecycle", summary="Finding lifecycle: phases, states and allowed transitions")
def lifecycle(principal: Annotated[Principal, Depends(require("finding:read"))]) -> dict:
    return service.lifecycle()


# ---------------------------------------------------------------- findings
def _finding(session, principal: Principal, finding_id: uuid.UUID) -> Finding:  # noqa: ANN001
    row = session.get(Finding, finding_id)
    if row is None or row.organization_id != principal.organization_id \
            or not team_scope.finding_visible(session, row, principal.scope):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    return row


@findings_router.get("/findings/{finding_id}/timeline",
                     summary="Exploitability timeline of a finding")
def finding_timeline(finding_id: uuid.UUID, session: TenantSession,
                     principal: Annotated[Principal, Depends(require("finding:read"))]) -> dict:
    return service.finding_timeline(session, _finding(session, principal, finding_id))


@findings_router.get("/findings/{finding_id}/priority",
                     summary="Priority breakdown of a finding: every factor and its effect")
def finding_priority(finding_id: uuid.UUID, session: TenantSession,
                     principal: Annotated[Principal, Depends(require("finding:read"))]) -> dict:
    finding = _finding(session, principal, finding_id)
    return priority.live_breakdown(session, finding)
