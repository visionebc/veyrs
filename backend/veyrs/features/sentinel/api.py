"""Sentinel API (``/sentinel``). Mounted behind the module guard (404 while off).

Permissions: ``sentinel:read`` (console, incidents, evidence, settings read),
``sentinel:write`` (incident decisions, proposals, approve / reject /
rollback - the ``sentinel-approver`` role), ``sentinel:admin`` (settings,
mode, policies, devices, metric queries, peer, feed token). Every write is
audited. The API never reaches a device and never holds a device credential:
it moves rows; the responder (another process, another system user) acts.

One unauthenticated route: the FortiGate external list, authenticated by its
token in the path (SIGNED path; identical 404 for every refusal).
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ... import i18n, i18n_catalogs
from ...db import get_session, set_tenant
from ...i18n import request_locale
from ...models import Organization
from ...models.assets import Asset
from ...models.audit import AuditLog
from ...security import secrets as sec
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit, net_guard, search
from . import actions, baseline, feed, modes, peer, scoring
from . import config as cfgmod
from . import incident as incmod
from . import service as svc
from .correlate import KINDS, LAYER_LABELS
from .models import (
    SentinelAction, SentinelActionResult, SentinelDevice, SentinelEvidence, SentinelIncident,
    SentinelIncidentEvent, SentinelMetricQuery, SentinelPolicy, SentinelResponderStatus,
)

router = APIRouter(prefix="/sentinel", tags=["Sentinel"])

Read = Annotated[Principal, Depends(require("sentinel:read"))]
Write = Annotated[Principal, Depends(require("sentinel:write"))]
Admin = Annotated[Principal, Depends(require("sentinel:admin"))]
UTC = dt.timezone.utc


def _audit(session: Session, request: Request, principal: Principal, action: str,
           object_type: str, object_id: Any = None, label: str | None = None,
           changes: dict | None = None) -> None:
    audit.record(session, action=action, object_type=object_type, object_id=object_id,
                 object_label=label, changes=changes, **audit_actor(request, principal))


def _iso(v: dt.datetime | None) -> str | None:
    return v.isoformat() if v else None


def _uuid(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        raise HTTPException(404, "not found") from None


def _get(session: Session, model, org_id: uuid.UUID, ident: str):  # noqa: ANN001, ANN202
    row = session.get(model, _uuid(ident))
    if row is None or row.organization_id != org_id:
        raise HTTPException(404, "not found")
    return row


# ---------------------------------------------------------------------------
# serialisation
# ---------------------------------------------------------------------------
def incident_out(i: SentinelIncident, full: bool = False) -> dict:
    out = {"id": str(i.id), "ref": i.ref, "status": i.status, "score": i.score, "band": i.band,
           "confidence": i.confidence, "severity": i.severity, "attack_family": i.attack_family,
           "equipment": i.equipment, "product": i.product, "policy": i.policy,
           "src_ip": i.src_ip, "src_country": i.src_country, "src_trusted": i.src_trusted,
           "event_count": i.event_count, "blocked_count": i.blocked_count,
           "passed_count": i.passed_count, "waf_blocked": i.waf_blocked,
           "exploit_available": i.exploit_available, "target_vulnerable": i.target_vulnerable,
           "impact": i.impact, "layers_unknown": i.layers_unknown,
           "first_seen": _iso(i.first_seen), "last_seen": _iso(i.last_seen),
           "closed_at": _iso(i.closed_at), "recommendation": i.recommendation,
           "related_assets": i.related_assets,
           "device_id": str(i.device_id) if i.device_id else None}
    if full:
        out.update({"score_factors": i.score_factors, "notes": i.notes, "cves": i.cves,
                    "severity_history": i.severity_history, "context": i.context, "ai": i.ai,
                    "ai_disagreement": __import__(
                        "veyrs.features.sentinel.ai", fromlist=["disagreement"]).disagreement(i),
                    "similar": i.similar, "fp_reason": i.fp_reason,
                    "resolution_note": i.resolution_note, "closed_by_label": i.closed_by_label,
                    "window_start": _iso(i.window_start), "window_end": _iso(i.window_end)})
    return out


def _checks(rows: list | None, locale: str | None) -> list | None:
    """Recorded control checks with the control's label in ``locale`` (the
    label is the catalog's text; the detail is what was measured, as is)."""
    if not rows or i18n.normalize(locale) in (None, "en"):
        return rows
    return [{**c, "label": i18n.gettext(c["label"], locale)}
            if isinstance(c, dict) and isinstance(c.get("label"), str) else c for c in rows]


def action_out(a: SentinelAction, results: list | None = None, locale: str | None = None) -> dict:
    params = {k: v for k, v in (a.params or {}).items() if k not in ("handle",)}
    out = {"id": str(a.id), "incident_id": str(a.incident_id) if a.incident_id else None,
           "correlation_id": a.correlation_id, "action_type": a.action_type, "target": a.target,
           "device_id": str(a.device_id) if a.device_id else None, "params": params,
           "level": a.level, "status": a.status, "proposed_by": a.proposed_by,
           "source_kind": a.source_kind, "source_id": a.source_id, "reason": a.reason,
           "evidence": a.evidence, "policy_snapshot": a.policy_snapshot,
           "checks": _checks(a.checks, locale), "exec_checks": _checks(a.exec_checks, locale),
           "detail": a.detail,
           "denied_controls": [c["control"] for c in (a.checks or []) if c.get("status") != "pass"],
           "approved_by_label": a.approved_by_label, "approved_at": _iso(a.approved_at),
           "applied_at": _iso(a.applied_at), "expires_at": _iso(a.expires_at),
           "rolled_back_at": _iso(a.rolled_back_at), "effect": a.effect, "attempts": a.attempts,
           "escalated": a.escalated, "created_at": _iso(a.created_at)}
    if results is not None:
        out["results"] = [{"at": _iso(r.at), "phase": r.phase, "verdict": r.verdict,
                           "applied_ok": r.applied_ok, "effective": r.effective,
                           "expected": r.expected, "observed": r.observed, "detail": r.detail}
                          for r in results]
    return out


def device_out(d: SentinelDevice, refs: set[str] | None = None) -> dict:
    return {"id": str(d.id), "name": d.name, "product": d.product,
            "observer_name": d.observer_name, "base_url": d.base_url, "verify_tls": d.verify_tls,
            "vdom": d.vdom, "asset_id": str(d.asset_id) if d.asset_id else None,
            "credential_ref": d.credential_ref, "enabled": d.enabled, "policies": d.policies,
            "credential_present": (f"{d.organization_id}/{d.credential_ref}" in refs)
            if (refs is not None and d.credential_ref) else None,
            "capability": d.capability, "capability_checked_at": _iso(d.capability_checked_at),
            "capability_requested_at": _iso(d.capability_requested_at)}


def _responder(session: Session) -> list[dict]:
    rows = session.execute(select(SentinelResponderStatus)).scalars()
    return [{"node": r.node, "last_tick_at": _iso(r.last_tick_at), "ok": r.ok, "run_as": r.run_as,
             "credentials_ok": r.credentials_ok, "credential_problems": r.credential_problems,
             "credential_refs_count": len(r.credential_refs or []), "summary": r.summary}
            for r in rows]


def _refs(session: Session) -> set[str]:
    refs: set[str] = set()
    for (r,) in session.execute(select(SentinelResponderStatus.credential_refs)).all():
        refs.update(r or [])
    return refs


# ---------------------------------------------------------------------------
# console reads
# ---------------------------------------------------------------------------
@router.get("/status", summary="Sentinel posture, pipeline and responder health")
def status(request: Request, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    locale = request_locale(request, session, principal)
    cfg = cfgmod.values(session, org)
    actions.ensure_policies(session, org)
    row = cfgmod._row(session, org)
    mode = modes.current(session, org)
    p = peer.get_peer(session, org)
    verified = sum(1 for s in actions.CATALOG.values() if s.verified and not s.handoff)
    open_n = session.execute(select(SentinelIncident).where(
        SentinelIncident.organization_id == org,
        SentinelIncident.status.in_(SentinelIncident.LIVE))).scalars().all()
    return {
        "enabled": cfg["enabled"], "armed": cfg["response_enabled"],
        "mode": {"key": mode["key"], "label": i18n.gettext(mode["label"], locale)},
        "last_sweep_at": _iso(row.last_sweep_at) if row else None,
        "last_sweep": (row.last_sweep if row else {}) or {},
        "open_incidents": len(open_n),
        "by_band": {b: sum(1 for i in open_n if i.band == b)
                    for b in ("observe", "investigate", "recommend", "semi_auto")},
        "stats": incmod.stats(session, org),
        "baseline": baseline.coverage(session, org),
        "catalog": {"executable_verified": verified,
                    "total": len(actions.CATALOG)},
        "responder": _responder(session),
        "peer": peer.as_dict(p),
        "queued": session.execute(select(SentinelAction).where(
            SentinelAction.organization_id == org,
            SentinelAction.status == SentinelAction.STATUS_QUEUED)).scalars().all().__len__(),
        "applied": session.execute(select(SentinelAction).where(
            SentinelAction.organization_id == org,
            SentinelAction.status == SentinelAction.STATUS_APPLIED)).scalars().all().__len__(),
        "metrics_configured": bool(cfg["metrics_url"]),
        "feed_enabled": cfg["feed_enabled"],
    }


@router.get("/metrics/health", summary="Probe the tenant's metrics endpoint")
def metrics_health(session: TenantSession, principal: Read) -> dict:
    from . import metrics

    cfg = cfgmod.values(session, principal.organization_id)
    return metrics.client_for(session, principal.organization_id, cfg).health()


@router.get("/incidents", summary="Incidents, newest first")
def list_incidents(session: TenantSession, principal: Read,
                   status: str | None = None, min_score: int = 0, q: str | None = None,
                   limit: Annotated[int, Query(ge=1, le=500)] = 100) -> dict:
    org = principal.organization_id
    stmt = select(SentinelIncident).where(SentinelIncident.organization_id == org,
                                          SentinelIncident.score >= min_score)
    if status == "open":
        stmt = stmt.where(SentinelIncident.status.in_(SentinelIncident.LIVE))
    elif status:
        stmt = stmt.where(SentinelIncident.status == status)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(SentinelIncident.ref.ilike(like), SentinelIncident.src_ip.ilike(like),
                              SentinelIncident.equipment.ilike(like),
                              SentinelIncident.attack_family.ilike(like),
                              SentinelIncident.device_id.in_(select(SentinelDevice.id).where(
                                  SentinelDevice.organization_id == org,
                                  SentinelDevice.asset_id.in_(search.asset_ids(org, q))))))
    rows = session.execute(stmt.order_by(SentinelIncident.last_seen.desc()).limit(limit)).scalars()
    aliases = dict(session.execute(select(SentinelDevice.id, Asset.aliases).join(
        Asset, Asset.id == SentinelDevice.asset_id).where(SentinelDevice.organization_id == org)).all())
    return {"items": [{**incident_out(i), "equipment_aliases": aliases.get(i.device_id, [])}
                      for i in rows]}


@router.get("/incidents/{incident_id}", summary="One incident with evidence, timeline, actions, audit")
def get_incident(incident_id: str, request: Request, session: TenantSession, principal: Read) -> dict:
    locale = request_locale(request, session, principal)
    org = principal.organization_id
    inc = _get(session, SentinelIncident, org, incident_id)
    evidence = session.execute(select(SentinelEvidence).where(
        SentinelEvidence.organization_id == org, SentinelEvidence.incident_id == inc.id)
        .order_by(SentinelEvidence.layer)).scalars()
    timeline = session.execute(select(SentinelIncidentEvent).where(
        SentinelIncidentEvent.organization_id == org,
        SentinelIncidentEvent.incident_id == inc.id)
        .order_by(SentinelIncidentEvent.ts.desc()).limit(500)).scalars()
    acts = list(session.execute(select(SentinelAction).where(
        SentinelAction.organization_id == org, SentinelAction.incident_id == inc.id)
        .order_by(SentinelAction.created_at.desc())).scalars())
    results: dict = {a.id: [] for a in acts}
    if acts:
        for r in session.execute(select(SentinelActionResult).where(
                SentinelActionResult.organization_id == org,
                SentinelActionResult.action_id.in_(list(results)))
                .order_by(SentinelActionResult.at)).scalars():
            results[r.action_id].append(r)
    ids = [str(inc.id)] + [str(a.id) for a in acts]
    trail = session.execute(select(AuditLog).where(
        AuditLog.organization_id == org, AuditLog.action.like("sentinel.%"),
        or_(AuditLog.object_id.in_(ids), AuditLog.correlation_id == inc.ref))
        .order_by(AuditLog.created_at.desc()).limit(300)).scalars()
    out = incident_out(inc, full=True)
    out["evidence"] = [{"id": str(e.id), "layer": e.layer, "claim": e.claim,
                        "observed": e.observed, "baseline": e.baseline, "deviation": e.deviation,
                        "unit": e.unit, "ts": _iso(e.ts), "source": e.source,
                        "confidence": e.confidence,
                        "asset_id": str(e.asset_id) if e.asset_id else None,
                        "correlation": e.correlation, "weight_hint": e.weight_hint,
                        "detail": e.detail} for e in evidence]
    out["timeline"] = [{"ts": _iso(t.ts), "kind": t.kind, "layer": t.layer, "text": t.text,
                        "event_ref": t.event_ref} for t in timeline]
    out["actions"] = [action_out(a, results[a.id], locale) for a in acts]
    out["audit"] = [{"at": _iso(r.created_at), "action": r.action, "actor": r.actor_label,
                     "object_id": r.object_id, "changes": r.changes} for r in trail]
    out["fp_reasons"] = [{"key": k, "label": i18n.gettext(v, locale)} for k, v in incmod.FP_REASONS]
    return out


class SentinelIncidentStatusIn(BaseModel):
    status: Literal["open", "verifying", "mitigated", "closed", "false_positive"]
    note: str = Field("", max_length=4000)
    fp_reason: str = Field("", max_length=60)


@router.post("/incidents/{incident_id}/status", summary="Operator decision on an incident")
def set_incident_status(incident_id: str, body: SentinelIncidentStatusIn, request: Request,
                        session: TenantSession, principal: Write) -> dict:
    inc = _get(session, SentinelIncident, principal.organization_id, incident_id)
    before = inc.status
    try:
        incmod.close(session, inc, body.status, by=principal.label, note=body.note,
                     fp_reason=body.fp_reason)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    _audit(session, request, principal, "sentinel.incident.decision", "sentinel_incident",
           inc.id, inc.ref, {"status": [before, inc.status], "fp_reason": body.fp_reason,
                             "note": body.note})
    session.commit()
    return incident_out(inc)


@router.post("/incidents/{incident_id}/rescore", summary="Re-correlate and re-score now")
def rescore(incident_id: str, request: Request, session: TenantSession, principal: Write) -> dict:
    org = principal.organization_id
    inc = _get(session, SentinelIncident, org, incident_id)
    cfg = cfgmod.values(session, org)
    incmod.rescore(session, org, inc, cfg)
    inc.recommendation = actions.recommend(inc)
    _audit(session, request, principal, "sentinel.incident.scored", "sentinel_incident", inc.id,
           inc.ref, {"score": inc.score, "factors": inc.score_factors, "manual": True})
    session.commit()
    return incident_out(inc, full=True)


@router.post("/incidents/{incident_id}/explain", summary="Ask the local model for an explanation")
def explain(incident_id: str, request: Request, session: TenantSession, principal: Write) -> dict:
    from . import ai

    org = principal.organization_id
    inc = _get(session, SentinelIncident, org, incident_id)
    evidence = list(session.execute(select(SentinelEvidence).where(
        SentinelEvidence.organization_id == org,
        SentinelEvidence.incident_id == inc.id)).scalars())
    opinion = ai.explain(session, org, inc, evidence)
    opinion["scored_at"] = inc.score
    inc.ai = opinion
    incmod.timeline_add(session, inc, "decision", "AI explanation requested by "
                        f"{principal.label}: {opinion.get('assessment') or opinion.get('error')}")
    _audit(session, request, principal, "sentinel.ai.explained", "sentinel_incident", inc.id,
           inc.ref, {"ok": opinion.get("ok"), "prompt_hash": opinion.get("prompt_hash")})
    session.commit()
    return opinion


class SentinelProposeIn(BaseModel):
    action_type: str = Field(..., max_length=40)
    note: str = Field("", max_length=2000)


@router.post("/incidents/{incident_id}/propose", summary="Propose a catalog action for an incident")
def propose(incident_id: str, body: SentinelProposeIn, request: Request, session: TenantSession,
            principal: Write) -> dict:
    org = principal.organization_id
    inc = _get(session, SentinelIncident, org, incident_id)
    if body.action_type not in actions.CATALOG:
        raise HTTPException(422, "unknown action")
    target = actions.target_for(inc, body.action_type)
    if not target:
        raise HTTPException(422, "the incident carries no target for this action")
    actions.ensure_policies(session, org)
    row = svc.propose(session, org, action_type=body.action_type, incident=inc, target=target,
                      by=f"user:{principal.label}", source_kind="sentinel_incident",
                      source_id=inc.ref, reason=body.note, actor_id=principal.user_id)
    _audit(session, request, principal, "sentinel.operator.proposed", "sentinel_action", row.id,
           f"{row.action_type} {row.target}", {"incident": inc.ref})
    session.commit()
    return action_out(row)


@router.get("/actions", summary="Proposals and executions")
def list_actions(session: TenantSession, principal: Read, status: str | None = None,
                 limit: Annotated[int, Query(ge=1, le=500)] = 100) -> dict:
    stmt = select(SentinelAction).where(SentinelAction.organization_id == principal.organization_id)
    if status:
        stmt = stmt.where(SentinelAction.status == status)
    rows = session.execute(stmt.order_by(SentinelAction.created_at.desc()).limit(limit)).scalars()
    return {"items": [action_out(a) for a in rows]}


@router.get("/actions/{action_id}", summary="One action with its verification steps")
def get_action(action_id: str, request: Request, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    a = _get(session, SentinelAction, org, action_id)
    res = list(session.execute(select(SentinelActionResult).where(
        SentinelActionResult.organization_id == org, SentinelActionResult.action_id == a.id)
        .order_by(SentinelActionResult.at)).scalars())
    return action_out(a, res, request_locale(request, session, principal))


class SentinelDecisionIn(BaseModel):
    note: str = Field("", max_length=2000)


@router.post("/actions/{action_id}/approve", summary="Approve a proposal (re-checks the 13 controls)")
def approve(action_id: str, body: SentinelDecisionIn, request: Request, session: TenantSession,
            principal: Write) -> dict:
    if principal.kind != "user":
        raise HTTPException(403, "only a person can approve an action (not an API key)")
    org = principal.organization_id
    a = _get(session, SentinelAction, org, action_id)
    try:
        out = svc.approve(session, org, a, actor=principal.label, actor_id=principal.user_id,
                          note=body.note)
    except svc.SelfApproval as exc:
        raise HTTPException(403, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    session.commit()
    return dict(out, action=action_out(a))


@router.post("/actions/{action_id}/reject", summary="Reject a proposal")
def reject(action_id: str, body: SentinelDecisionIn, request: Request, session: TenantSession,
           principal: Write) -> dict:
    org = principal.organization_id
    a = _get(session, SentinelAction, org, action_id)
    try:
        svc.reject(session, org, a, actor=principal.label, actor_id=principal.user_id, note=body.note)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    session.commit()
    return action_out(a)


class SentinelRollbackIn(BaseModel):
    reason: str = Field(..., min_length=3, max_length=2000)


@router.post("/actions/{action_id}/rollback", summary="Ask the responder to roll back now")
def rollback(action_id: str, body: SentinelRollbackIn, request: Request, session: TenantSession,
             principal: Write) -> dict:
    org = principal.organization_id
    a = _get(session, SentinelAction, org, action_id)
    try:
        svc.request_rollback(session, org, a, actor=principal.label, actor_id=principal.user_id,
                             reason=body.reason)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    session.commit()
    return action_out(a)


@router.get("/catalog", summary="Action catalog, the 13 controls, scoring weights, modes")
def catalog(request: Request, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    actions.ensure_policies(session, org)
    pols = session.execute(select(SentinelPolicy).where(
        SentinelPolicy.organization_id == org).order_by(SentinelPolicy.action_type)).scalars()
    # Labels, summaries, blast radius, the controls' reasons, the modes' risk
    # and the layer names in the caller's language. NOT ack_text: an
    # administrator types that sentence verbatim to arm Ultra high, and the
    # check compares it with the English source (modes.ACK_TEXT).
    shown = i18n_catalogs.localize("sentinel", {
        "actions": actions.catalog_rows(), "controls": actions.control_rows(),
        "weights": scoring.explain(), "modes": modes.rows(session, org),
        "layers": dict(LAYER_LABELS)}, request_locale(request, session, principal))
    return {**shown,
            "mode": modes.current(session, org)["key"], "ack_text": modes.ACK_TEXT,
            "metric_kinds": list(KINDS),
            "policies": [{"action_type": p.action_type, "level": p.level,
                          "min_confidence": p.min_confidence, "ttl_minutes": p.ttl_minutes,
                          "max_ttl_minutes": p.max_ttl_minutes, "max_per_hour": p.max_per_hour,
                          "enabled": p.enabled,
                          "max_level": actions.CATALOG[p.action_type].max_level
                          if p.action_type in actions.CATALOG else 0}
                         for p in pols]}


# ---------------------------------------------------------------------------
# configuration (admin)
# ---------------------------------------------------------------------------
@router.get("/settings", summary="Sentinel settings (no secret values)")
def get_settings(request: Request, session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    vals = cfgmod.values(session, org)
    row = cfgmod._row(session, org)
    _nets, bad = cfgmod.protected_networks(vals["protect_cidrs"])
    # Group headings, labels and help in the caller's language; the values
    # (`value`, `default`) are the tenant's settings and stay as stored.
    groups = i18n.localize(cfgmod.form_groups(vals), request_locale(request, session, principal),
                           frozenset({"label", "help"}))
    return {"groups": groups, "values": vals, "protect_errors": bad,
            "metrics_token_set": bool(row and row.metrics_token_enc),
            "risk_ack": {"by": row.risk_ack_label, "at": _iso(row.risk_ack_at)} if row else None}


class SentinelSettingsIn(BaseModel):
    values: dict[str, Any]
    #: A new metrics token (write-only). Required to change the address of `metrics_url`
    #: or to switch `metrics_verify_tls` off while a token is stored.
    metrics_token: str | None = Field(None, max_length=4000)


def _arming_gate(session: Session, org: uuid.UUID, actor: str) -> None:
    """Refuse to arm while the SATOM peer reports an active responder."""
    p = peer.get_peer(session, org)
    if p is None or not p.enabled:
        return
    peer.sync(session, org, armed=True, actor=actor)
    if p.state == "active" or p.responder_active:
        peer._record(session, org, "refused_enable", p,
                     f"{p.name} still reports an active responder; VEYRS stays disarmed", actor)
        session.commit()
        raise HTTPException(409, {"error": "peer_responder_active",
                                  "message": f"{p.name} reports that its responder is active; "
                                             "VEYRS will not arm while two responders could act"})


@router.put("/settings", summary="Change Sentinel settings")
def put_settings(body: SentinelSettingsIn, request: Request, session: TenantSession,
                 principal: Admin) -> dict:
    org = principal.organization_id
    current = cfgmod.values(session, org)
    if body.values.get("response_enabled") is True and not current["response_enabled"]:
        _arming_gate(session, org, principal.label)
    try:
        before, after = cfgmod.put(session, org, body.values)
    except cfgmod.ConfigError as exc:
        raise HTTPException(422, str(exc)) from None
    row, new = cfgmod.ensure_row(session, org), cfgmod.values(session, org)
    net_guard.keep_credential(row.metrics_token_enc, body.metrics_token,
                              [current["metrics_url"]], [new["metrics_url"]],
                              verify=(current["metrics_verify_tls"], new["metrics_verify_tls"]))
    if body.metrics_token:
        row.metrics_token_enc = sec.encrypt(body.metrics_token)
        _audit(session, request, principal, "sentinel.config.metrics_token", "sentinel_settings",
               org, "metrics token", {"set": True})
    if after:
        _audit(session, request, principal, "sentinel.config.changed", "sentinel_settings", org,
               "settings", {"before": before, "after": after})
    session.commit()
    return get_settings(request, session, principal)


class SentinelModeIn(BaseModel):
    mode: str
    acknowledge: str | None = None


@router.post("/mode", summary="Apply an operating mode (a preset over real settings)")
def apply_mode(body: SentinelModeIn, request: Request, session: TenantSession,
               principal: Admin) -> dict:
    org = principal.organization_id
    target = modes.by_key(body.mode)
    if target is None:
        raise HTTPException(422, "unknown mode")
    if target["settings"].get("response_enabled") and not cfgmod.values(session, org)["response_enabled"]:
        _arming_gate(session, org, principal.label)
    try:
        out = modes.apply(session, org, body.mode, actor=principal.label,
                          acknowledge=body.acknowledge)
    except PermissionError as exc:
        raise HTTPException(422, str(exc)) from None
    _audit(session, request, principal, "sentinel.mode.applied", "sentinel_settings", org,
           out["label"], {"mode": out["mode"], "changed": out["changed"],
                          "acknowledged": bool(target["requires_ack"])})
    session.commit()
    return out


class SentinelPolicyIn(BaseModel):
    level: int = Field(..., ge=0, le=3)
    min_confidence: int = Field(..., ge=0, le=100)
    ttl_minutes: int = Field(..., ge=0, le=10080)
    max_ttl_minutes: int = Field(..., ge=1, le=10080)
    max_per_hour: int = Field(..., ge=0, le=100)
    enabled: bool


@router.put("/policies/{action_type}", summary="Change one action's policy")
def put_policy(action_type: str, body: SentinelPolicyIn, request: Request, session: TenantSession,
               principal: Admin) -> dict:
    org = principal.organization_id
    if action_type not in actions.CATALOG:
        raise HTTPException(404, "unknown action")
    actions.ensure_policies(session, org)
    row = actions.policy(session, org, action_type)
    before = {k: getattr(row, k) for k in body.model_dump()}
    values = body.model_dump()
    values["level"] = min(values["level"], actions.CATALOG[action_type].max_level)
    for k, v in values.items():
        setattr(row, k, v)
    _audit(session, request, principal, "sentinel.policy.changed", "sentinel_policy", row.id,
           action_type, {"before": before, "after": values})
    session.commit()
    return dict(values, action_type=action_type)


class SentinelSecretIn(BaseModel):
    token: str | None = Field(None, max_length=4000)


@router.put("/metrics-token", summary="Set or clear the metrics endpoint bearer token")
def put_metrics_token(body: SentinelSecretIn, request: Request, session: TenantSession,
                      principal: Admin) -> dict:
    row = cfgmod.ensure_row(session, principal.organization_id)
    row.metrics_token_enc = sec.encrypt(body.token) if body.token else None
    _audit(session, request, principal, "sentinel.config.metrics_token", "sentinel_settings",
           principal.organization_id, "metrics token", {"set": bool(body.token)})
    session.commit()
    return {"metrics_token_set": bool(row.metrics_token_enc)}


# --- devices ------------------------------------------------------------------
class SentinelDeviceIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    product: Literal["fortiweb", "fortiadc"] = "fortiweb"
    observer_name: str = Field(..., min_length=1, max_length=255)
    base_url: str | None = Field(None, max_length=500)
    verify_tls: bool = True
    vdom: str | None = Field(None, max_length=64)
    asset_id: str | None = None
    credential_ref: str | None = Field(None, max_length=120, pattern=r"^[A-Za-z0-9_.:-]*$")
    enabled: bool = True
    policies: list[str] = Field(default_factory=list, max_length=50)


def _device_values(session: Session, org: uuid.UUID, body: SentinelDeviceIn) -> dict:
    values = body.model_dump()
    if values["base_url"]:
        try:
            net_guard.check_url(values["base_url"])
        except net_guard.OutboundBlocked as exc:
            raise HTTPException(422, f"base_url refused by the outbound policy: {exc}") from None
    if values["asset_id"]:
        asset = session.get(Asset, _uuid(values["asset_id"]))
        if asset is None or asset.organization_id != org:
            raise HTTPException(422, "unknown asset")
        values["asset_id"] = asset.id
    values["policies"] = [p.strip() for p in values["policies"] if p.strip()][:50]
    return values


@router.get("/devices", summary="Managed WAF devices and their capability check")
def list_devices(session: TenantSession, principal: Read) -> dict:
    refs = _refs(session)
    rows = session.execute(select(SentinelDevice).where(
        SentinelDevice.organization_id == principal.organization_id)
        .order_by(SentinelDevice.name)).scalars()
    return {"items": [device_out(d, refs) for d in rows], "responder": _responder(session)}


@router.post("/devices", status_code=201, summary="Add a device")
def create_device(body: SentinelDeviceIn, request: Request, session: TenantSession,
                  principal: Admin) -> dict:
    org = principal.organization_id
    d = SentinelDevice(organization_id=org, **_device_values(session, org, body))
    session.add(d)
    session.flush()
    _audit(session, request, principal, "sentinel.device.created", "sentinel_device", d.id, d.name,
           {k: v for k, v in body.model_dump().items()})
    session.commit()
    return device_out(d)


@router.put("/devices/{device_id}", summary="Change a device")
def update_device(device_id: str, body: SentinelDeviceIn, request: Request, session: TenantSession,
                  principal: Admin) -> dict:
    org = principal.organization_id
    d = _get(session, SentinelDevice, org, device_id)
    values = _device_values(session, org, body)
    before = {k: getattr(d, k) for k in values}
    for k, v in values.items():
        setattr(d, k, v)
    d.capability, d.capability_checked_at = {}, None      # a changed device is unverified
    _audit(session, request, principal, "sentinel.device.updated", "sentinel_device", d.id, d.name,
           audit.diff(before, values))
    session.commit()
    return device_out(d)


@router.delete("/devices/{device_id}", status_code=204, summary="Remove a device")
def delete_device(device_id: str, request: Request, session: TenantSession,
                  principal: Admin) -> Response:
    d = _get(session, SentinelDevice, principal.organization_id, device_id)
    _audit(session, request, principal, "sentinel.device.deleted", "sentinel_device", d.id, d.name, {})
    session.delete(d)
    session.commit()
    return Response(status_code=204)


@router.post("/devices/{device_id}/check", summary="Request a capability check by the responder")
def request_check(device_id: str, request: Request, session: TenantSession,
                  principal: Admin) -> dict:
    d = _get(session, SentinelDevice, principal.organization_id, device_id)
    d.capability_requested_at = dt.datetime.now(UTC)
    _audit(session, request, principal, "sentinel.device.check_requested", "sentinel_device", d.id,
           d.name, {})
    session.commit()
    return device_out(d)


# --- metric queries -------------------------------------------------------------
class SentinelMetricQueryIn(BaseModel):
    asset_id: str
    kind: Literal["proxmox", "esxi", "host", "vm", "backend", "traffic"]
    label: str = Field(..., min_length=1, max_length=120)
    unit: str = Field("", max_length=20)
    query: str = Field(..., min_length=1, max_length=4000)
    enabled: bool = True


def _mq_out(m: SentinelMetricQuery) -> dict:
    return {"id": str(m.id), "asset_id": str(m.asset_id), "kind": m.kind, "label": m.label,
            "unit": m.unit, "query": m.query, "enabled": m.enabled}


@router.get("/metric-queries", summary="Metric queries per asset")
def list_metric_queries(session: TenantSession, principal: Read) -> dict:
    rows = session.execute(select(SentinelMetricQuery).where(
        SentinelMetricQuery.organization_id == principal.organization_id)
        .order_by(SentinelMetricQuery.asset_id, SentinelMetricQuery.kind)).scalars()
    return {"items": [_mq_out(m) for m in rows]}


def _mq_values(session: Session, org: uuid.UUID, body: SentinelMetricQueryIn) -> dict:
    asset = session.get(Asset, _uuid(body.asset_id))
    if asset is None or asset.organization_id != org:
        raise HTTPException(422, "unknown asset")
    return dict(body.model_dump(), asset_id=asset.id)


@router.post("/metric-queries", status_code=201, summary="Add a metric query")
def create_metric_query(body: SentinelMetricQueryIn, request: Request, session: TenantSession,
                        principal: Admin) -> dict:
    org = principal.organization_id
    m = SentinelMetricQuery(organization_id=org, **_mq_values(session, org, body))
    session.add(m)
    session.flush()
    _audit(session, request, principal, "sentinel.metric_query.created", "sentinel_metric_query",
           m.id, m.label, body.model_dump())
    session.commit()
    return _mq_out(m)


@router.put("/metric-queries/{query_id}", summary="Change a metric query")
def update_metric_query(query_id: str, body: SentinelMetricQueryIn, request: Request,
                        session: TenantSession, principal: Admin) -> dict:
    org = principal.organization_id
    m = _get(session, SentinelMetricQuery, org, query_id)
    values = _mq_values(session, org, body)
    before = {k: getattr(m, k) for k in values}
    for k, v in values.items():
        setattr(m, k, v)
    _audit(session, request, principal, "sentinel.metric_query.updated", "sentinel_metric_query",
           m.id, m.label, audit.diff(before, values))
    session.commit()
    return _mq_out(m)


@router.delete("/metric-queries/{query_id}", status_code=204, summary="Remove a metric query")
def delete_metric_query(query_id: str, request: Request, session: TenantSession,
                        principal: Admin) -> Response:
    m = _get(session, SentinelMetricQuery, principal.organization_id, query_id)
    _audit(session, request, principal, "sentinel.metric_query.deleted", "sentinel_metric_query",
           m.id, m.label, {})
    session.delete(m)
    session.commit()
    return Response(status_code=204)


# --- SATOM peer ------------------------------------------------------------------
class SentinelPeerIn(BaseModel):
    name: str = Field("SATOM", min_length=1, max_length=120)
    url: str = Field(..., min_length=8, max_length=500)
    token: str | None = Field(None, max_length=4000)
    verify_tls: bool = True
    enabled: bool = True


@router.get("/peer", summary="SATOM peer and coordination record (no token)")
def get_peer(session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    return {"peer": peer.as_dict(peer.get_peer(session, org)),
            "history": peer.history(session, org)}


@router.put("/peer", summary="Configure the SATOM peer")
def put_peer(body: SentinelPeerIn, request: Request, session: TenantSession,
             principal: Admin) -> dict:
    from .models import SentinelPeer

    org = principal.organization_id
    try:
        net_guard.check_url(body.url)
    except net_guard.OutboundBlocked as exc:
        raise HTTPException(422, f"url refused by the outbound policy: {exc}") from None
    p = peer.get_peer(session, org)
    if p is None:
        p = SentinelPeer(organization_id=org, url=body.url)
        session.add(p)
    else:
        net_guard.keep_credential(p.token_enc, body.token, [p.url], [body.url],
                                  verify=(p.verify_tls, body.verify_tls))
    p.name, p.url, p.verify_tls, p.enabled = body.name, body.url, body.verify_tls, body.enabled
    if body.token:
        p.token_enc = sec.encrypt(body.token)
    if p.state != "reverted":
        p.state = "unknown"
    session.flush()
    peer._record(session, org, "config", p, f"peer configured ({body.url})", principal.label)
    _audit(session, request, principal, "sentinel.peer.configured", "sentinel_peer", p.id, p.name,
           {"url": body.url, "enabled": body.enabled, "token_changed": bool(body.token)})
    session.commit()
    return get_peer(session, principal)


@router.delete("/peer", status_code=204, summary="Remove the SATOM peer")
def delete_peer(request: Request, session: TenantSession, principal: Admin) -> Response:
    org = principal.organization_id
    p = peer.get_peer(session, org)
    if p is not None:
        _audit(session, request, principal, "sentinel.peer.removed", "sentinel_peer", p.id, p.name, {})
        session.delete(p)
        session.commit()
    return Response(status_code=204)


@router.post("/peer/sync", summary="Read the peer now (and request delegation while armed)")
def sync_peer(request: Request, session: TenantSession, principal: Admin) -> dict:
    org = principal.organization_id
    armed = bool(cfgmod.values(session, org)["response_enabled"])
    p = peer.sync(session, org, armed=armed, actor=principal.label)
    if p is None:
        raise HTTPException(404, "no peer configured")
    _audit(session, request, principal, "sentinel.peer.synced", "sentinel_peer", p.id, p.name,
           {"state": p.state, "responder_active": p.responder_active})
    session.commit()
    return get_peer(session, principal)


class SentinelRevertIn(BaseModel):
    reason: str = Field(..., min_length=3, max_length=2000)


@router.post("/peer/revert", summary="Manually return response to SATOM (disarms VEYRS)")
def revert_peer(body: SentinelRevertIn, request: Request, session: TenantSession,
                principal: Admin) -> dict:
    org = principal.organization_id
    try:
        p = peer.revert(session, org, actor=principal.label, reason=body.reason)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    _audit(session, request, principal, "sentinel.peer.reverted", "sentinel_peer", p.id, p.name,
           {"reason": body.reason, "response_enabled": False})
    session.commit()
    return get_peer(session, principal)


@router.post("/peer/redelegate", summary="Clear a revert (VEYRS may respond again once re-armed)")
def redelegate_peer(request: Request, session: TenantSession, principal: Admin) -> dict:
    org = principal.organization_id
    try:
        p = peer.redelegate(session, org, actor=principal.label)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    _audit(session, request, principal, "sentinel.peer.redelegated", "sentinel_peer", p.id,
           p.name, {})
    session.commit()
    return get_peer(session, principal)


# --- FortiGate external list -----------------------------------------------------
@router.get("/feed", summary="FortiGate external list status and preview")
def feed_status(session: TenantSession, principal: Read) -> dict:
    org = principal.organization_id
    cfg = cfgmod.values(session, org)
    row = cfgmod._row(session, org)
    listed, notes = feed.entries(session, org, cfg)
    slug = session.get(Organization, org).slug
    return {"enabled": cfg["feed_enabled"], "token_set": bool(row and row.feed_token_hash),
            "rotated_at": _iso(row.feed_token_rotated_at) if row else None,
            "path": f"/api/v1/sentinel/feed/{slug}/<token>/blocklist.txt",
            # Preferred: this URL with the token as the HTTP Basic password (or Bearer).
            "header_path": f"/api/v1/sentinel/feed/{slug}/blocklist.txt",
            "entries": listed, "notes": notes, "preview": feed.render(session, org, cfg)}


@router.post("/feed/rotate", summary="Rotate the feed token (shown once)")
def feed_rotate(request: Request, session: TenantSession, principal: Admin) -> dict:
    org = principal.organization_id
    token = feed.rotate(session, org)
    _audit(session, request, principal, "sentinel.feed.token_rotated", "sentinel_settings", org,
           "feed token", {})
    session.commit()
    slug = session.get(Organization, org).slug
    return {"token": token, "path": f"/api/v1/sentinel/feed/{slug}/{token}/blocklist.txt",
            "header_path": f"/api/v1/sentinel/feed/{slug}/blocklist.txt"}


def _header_token(authorization: str | None) -> str:
    """`Bearer <token>`, or HTTP Basic with the token as the password (the
    FortiGate external connector's username/password fields)."""
    import base64
    import binascii

    scheme, _, value = (authorization or "").partition(" ")
    if scheme.lower() == "bearer":
        return value.strip()
    if scheme.lower() == "basic":
        try:
            return base64.b64decode(value.strip(), validate=True).decode("utf-8").partition(":")[2]
        except (binascii.Error, UnicodeDecodeError):
            return ""
    return ""


@router.get("/feed/{org_slug}/blocklist.txt", include_in_schema=False)
def feed_public_header(org_slug: str, session: Annotated[Session, Depends(get_session)],
                       authorization: Annotated[str | None, Header()] = None) -> Response:
    """The same list, the token in `Authorization` (SEC-11): no secret in the URL,
    so none in any access log on the way."""
    return feed_public(org_slug, _header_token(authorization), session)


@router.get("/feed/{org_slug}/{token}/blocklist.txt", include_in_schema=False)
def feed_public(org_slug: str, token: str, session: Annotated[Session, Depends(get_session)]) -> Response:
    """The read-only list a FortiGate connector fetches. 404 for every refusal.

    The token-in-path form stays for FortiGates already configured with it; the
    shipped nginx vhosts do not write this path to their access logs.
    """
    from ... import modules

    missing = Response("not found\n", status_code=404, media_type="text/plain")
    if not modules.is_enabled("sentinel"):
        return missing
    # A previous slug keeps serving: a FortiGate keeps the URL it was given (0.52.0).
    from ...services import org_slug as org_slug_service
    org = org_slug_service.find(session, org_slug)
    if org is None or not org.is_active:
        return missing
    set_tenant(session, org.id)
    cfg = cfgmod.values(session, org.id)
    if not cfg["feed_enabled"] or not feed.token_ok(session, org.id, token):
        return missing
    body = feed.render(session, org.id, cfg)
    return Response(body, media_type="text/plain",
                    headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@router.post("/sweep", summary="Run the sweep now for this tenant")
def sweep_now(request: Request, session: TenantSession, principal: Admin) -> dict:
    from . import pipeline

    session.commit()
    result = pipeline.sweep_tenant(principal.organization_id)
    _audit(session, request, principal, "sentinel.sweep.manual", "sentinel_settings",
           principal.organization_id, "sweep", {"result": result})
    session.commit()
    return result
