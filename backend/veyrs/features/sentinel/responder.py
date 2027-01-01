"""The response runner - the only component that changes an appliance (SATOM port).

``python -m veyrs sentinel-responder``, run every 60 s by
``veyrs-responder.timer`` as the system user ``veyrs-responder`` - the only
holder of device write credentials (see ``credentials.py`` and
docs/security/sentinel-isolation.md). The API only ever moves a row to
``queued``; a bug in a view can at worst enqueue something this process
refuses on its own merits.

One tick, per tenant, in this order:

1. **capability checks** operators requested (read-only device verification);
2. **expiry / rollback first** - freeing precedes acting. Runs even with the
   kill switch OFF: disarming stops NEW blocks; it must not strand live ones;
3. **drain** the queue (only while armed): live device pre-flight, then all 13
   controls again under this moment's state, then apply, then RE-READ;
4. **judge effectiveness** - attack volume from the source before vs after,
   from the events platform: ``effective`` / ``partial`` / ``unknown`` /
   ``ineffective``. Ineffective escalates (alert + notification) and is NEVER
   retried.

It acts from the primary database node only, and refuses to run as the API
user or with a credentials file the API user could read.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import socket
import uuid

import httpx
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ...config import settings
from ...db import SessionLocal, set_tenant
from . import actions, credentials, fortiweb, sources
from . import config as cfgmod
from .incident import soar_trigger, timeline_add
from .models import (
    SentinelAction, SentinelActionResult, SentinelDevice, SentinelIncident,
    SentinelResponderStatus,
)
from .service import _audit

log = logging.getLogger("veyrs.sentinel.responder")
UTC = dt.timezone.utc
ACTOR = "sentinel:responder"


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _record(session: Session, a: SentinelAction, phase: str, verdict: str, *, applied_ok=None,  # noqa: ANN001
            effective=None, expected: str = "", observed: str = "",  # noqa: ANN001
            detail: dict | None = None) -> None:
    session.add(SentinelActionResult(
        organization_id=a.organization_id, action_id=a.id, at=_now(), phase=phase,
        applied_ok=applied_ok, effective=effective, expected=expected[:300] or None,
        observed=observed[:500] or None, verdict=verdict, detail=detail or {}))


def _origin(url: str) -> tuple | None:
    """(scheme, host, port) as the HTTP client reads it, or None if it may not
    carry a credential. Plain http only for a loopback test device, and only
    with ``outbound_allow_loopback``, which production leaves off."""
    try:
        u = httpx.URL(url)
    except (httpx.InvalidURL, TypeError):
        return None
    if not u.host or not (u.scheme == "https" or (
            u.scheme == "http" and u.host == "127.0.0.1" and settings.outbound_allow_loopback)):
        return None
    return u.scheme, u.host, u.port


def _client(device: SentinelDevice | None, creds: dict) -> tuple[fortiweb.FortiWebClient | None, str]:
    if device is None:
        return None, "no managed device for this action"
    if not device.enabled:
        return None, f"device '{device.name}' is disabled"
    secret = creds.get(device.credential_ref or "")
    if not secret:
        return None, (f"no credentials for '{device.credential_ref}' in the responder "
                      "credentials file")
    # The device row (org, base_url, credential_ref) is written by a tenant's
    # sentinel:admin. The credential must not follow it to another tenant or
    # address: the binding lives in the root-owned credentials file, which a
    # tenant admin cannot write, and we fail closed if it is absent (audit B-H2).
    bound_org, bound_url = str(secret.get("org") or ""), str(secret.get("base_url") or "")
    if not bound_org or not bound_url:
        return None, (f"credential '{device.credential_ref}' is not bound to a device: add "
                      f"\"org\": \"{device.organization_id}\" and the device's https "
                      "\"base_url\" to its entry in the responder credentials file")
    if bound_org != str(device.organization_id):
        return None, f"credential '{device.credential_ref}' is bound to another organization"
    if _origin(bound_url) is None or _origin(bound_url) != _origin(device.base_url or ""):
        return None, (f"credential '{device.credential_ref}' is bound to a different or "
                      "non-https address than this device")
    try:
        return fortiweb.FortiWebClient(device.base_url or "", secret, verify=device.verify_tls), ""
    except fortiweb.DeviceError as exc:
        return None, str(exc)


def _device(session: Session, a: SentinelAction) -> SentinelDevice | None:
    if not a.device_id:
        return None
    d = session.get(SentinelDevice, a.device_id)
    return d if d is not None and d.organization_id == a.organization_id else None


# ---------------------------------------------------------------------------
# 1. capability checks
# ---------------------------------------------------------------------------
def capability_checks(session: Session, org_id: uuid.UUID, cfg: dict, creds: dict) -> list:
    out = []
    rows = session.execute(select(SentinelDevice).where(
        SentinelDevice.organization_id == org_id, SentinelDevice.enabled.is_(True),
        SentinelDevice.capability_requested_at.is_not(None))).scalars()
    for d in rows:
        if d.capability_checked_at and d.capability_checked_at >= d.capability_requested_at:
            continue
        client, why = _client(d, creds)
        if client is None:
            result = {"list": {"ok": False, "reason": why}, "policies": {
                p: {k: {"ok": False, "reason": why} for k in ("block_ip", "raise_protection")}
                for p in d.policies or []}, "error": why}
        else:
            try:
                result = fortiweb.capability_check(client, list(d.policies or []), cfg)
            except fortiweb.DeviceError as exc:
                result = {"list": {"ok": False, "reason": str(exc)}, "policies": {}, "error": str(exc)}
        result["checked_by"] = credentials.run_as()
        d.capability = result
        d.capability_checked_at = _now()
        _audit(session, org_id, "sentinel.device.verified", "sentinel_device", d.id, d.name,
               {"result": result}, actor=ACTOR)
        out.append(d.name)
    return out


# ---------------------------------------------------------------------------
# 2. expiry and rollback (runs unconditionally)
# ---------------------------------------------------------------------------
def expire_due(session: Session, org_id: uuid.UUID, cfg: dict, creds: dict,
               cred_problems: list) -> list:
    now = _now()
    rows = list(session.execute(select(SentinelAction).where(
        SentinelAction.organization_id == org_id,
        SentinelAction.status == SentinelAction.STATUS_APPLIED)).scalars())
    done = []
    for a in rows:
        requested = (a.params or {}).get("rollback_requested")
        due = a.expires_at is not None and a.expires_at <= now
        if not requested and not due:
            continue
        transport = fortiweb.transport_for(a.action_type, cfg)
        device = _device(session, a)
        client, why = (None, "; ".join(cred_problems)) if cred_problems else _client(device, creds)
        if transport is None or client is None:
            a.detail = f"rollback could not run: {why or 'no transport'} (the appliance's own " \
                       "block-period still lifts an address block)"
            _record(session, a, "rollback", "rollback_blocked", observed=a.detail)
            _audit(session, org_id, "sentinel.rollback.blocked", "sentinel_action", a.id,
                   f"{a.action_type} {a.target}", {"reason": a.detail}, actor=ACTOR,
                   correlation_id=a.correlation_id)
            done.append((str(a.id), "blocked"))
            continue
        try:
            res = transport.rollback(client, (a.params or {}).get("handle") or {})
        except fortiweb.DeviceError as exc:
            res = fortiweb.TransportResult(False, f"device error: {exc}")
        if res.ok:
            a.status = (SentinelAction.STATUS_ROLLED_BACK if requested
                        else SentinelAction.STATUS_EXPIRED)
            a.rolled_back_at = now
        else:
            a.status = SentinelAction.STATUS_FAILED
        a.detail = res.detail
        _record(session, a, "rollback", "rolled_back" if res.ok else "rollback_failed",
                expected="the rule is gone from the appliance",
                observed=res.detail, detail={"requested": requested or None, "ttl_due": due})
        _audit(session, org_id, "sentinel.action.rolled_back" if res.ok
               else "sentinel.rollback.failed", "sentinel_action", a.id,
               f"{a.action_type} {a.target}", {"reason": "operator" if requested else "ttl",
                                               "detail": res.detail}, actor=ACTOR,
               correlation_id=a.correlation_id)
        if a.incident_id:
            inc = session.get(SentinelIncident, a.incident_id)
            if inc is not None:
                timeline_add(session, inc, "action", f"{a.action_type} {a.target}: {res.detail}")
        done.append((str(a.id), a.status))
    return done


# ---------------------------------------------------------------------------
# 3. execute
# ---------------------------------------------------------------------------
def _execute(session: Session, org_id: uuid.UUID, a: SentinelAction, cfg: dict,
             creds: dict, cred_problems: list) -> str:
    if a.attempts:
        a.status = SentinelAction.STATUS_FAILED
        a.detail = "already attempted once - Sentinel never retries a device write automatically"
        _record(session, a, "apply", "no_retry", observed=a.detail)
        return a.status
    a.attempts = 1
    session.commit()                                   # the attempt is recorded before the write
    incident = session.get(SentinelIncident, a.incident_id) if a.incident_id else None
    device = _device(session, a)
    transport = fortiweb.transport_for(a.action_type, cfg)
    client, why = (None, "; ".join(cred_problems)) if cred_problems else _client(device, creds)
    if transport is None:
        device_check = {"ok": False, "reason": f"no VEYRS transport executes '{a.action_type}'"}
    elif client is None:
        device_check = {"ok": False, "reason": why}
    else:
        try:
            ok, reason = transport.preflight(client, dict(a.params or {}))
        except fortiweb.DeviceError as exc:
            ok, reason = False, f"device error: {exc}"
        device_check = {"ok": ok, "reason": reason}
    _record(session, a, "preflight", "ok" if device_check["ok"] else "preflight_failed",
            expected="the appliance can enforce this action", observed=device_check["reason"])
    verdict = actions.evaluate(session, org_id, action_type=a.action_type, incident=incident,
                               target=a.target, params=a.params, phase="execution",
                               device_check=device_check, exclude_action_id=a.id, cfg=cfg)
    a.exec_checks = verdict["checks"]
    _audit(session, org_id, "sentinel.controls.evaluated", "sentinel_action", a.id,
           f"{a.action_type} {a.target}", {"phase": "execution", "allowed": verdict["allowed"],
                                           "checks": verdict["checks"]}, actor=ACTOR,
           correlation_id=a.correlation_id)
    if not verdict["allowed"]:
        a.status = SentinelAction.STATUS_REJECTED
        a.detail = f"refused at execution time: {verdict['reason']}"
        _record(session, a, "apply", "refused", applied_ok=False,
                expected="all 13 controls pass at execution time", observed=verdict["reason"],
                detail={"denied_controls": verdict["denied_controls"]})
        _audit(session, org_id, "sentinel.action.denied", "sentinel_action", a.id,
               f"{a.action_type} {a.target}", {"phase": "execution",
                                               "denied_controls": verdict["denied_controls"],
                                               "reason": verdict["reason"]},
               actor=ACTOR, correlation_id=a.correlation_id)
        return a.status
    try:
        res = transport.apply(client, dict(a.params or {}))
    except fortiweb.DeviceError as exc:
        res = fortiweb.TransportResult(False, f"device error: {exc}")
    if not res.ok:
        a.status = SentinelAction.STATUS_FAILED
        a.detail = res.detail
        _record(session, a, "apply", "apply_failed", applied_ok=False, observed=res.detail)
        _audit(session, org_id, "sentinel.action.failed", "sentinel_action", a.id,
               f"{a.action_type} {a.target}", {"detail": res.detail}, actor=ACTOR,
               correlation_id=a.correlation_id)
        return a.status
    try:
        present, detail = transport.verify_applied(client, res.handle)
    except fortiweb.DeviceError as exc:
        present, detail = False, f"re-read failed: {exc}"
    now = _now()
    params = dict(a.params or {})
    params["handle"] = res.handle
    window = max(1, int(cfg.get("effect_window_minutes") or 5))
    src = params.get("src_ip") or (a.target if a.action_type == "block_ip" else "")
    params["baseline_events"] = sources.attack_volume(org_id, src, now - dt.timedelta(minutes=window),
                                                      now) if src else None
    a.params = params
    a.status = SentinelAction.STATUS_APPLIED if present else SentinelAction.STATUS_FAILED
    a.applied_at = now if present else None
    ttl = int(verdict.get("ttl_minutes") or 0)
    a.expires_at = now + dt.timedelta(minutes=ttl) if (present and ttl) else a.expires_at
    a.detail = detail
    _record(session, a, "verify", "applied" if present else "not_applied", applied_ok=present,
            expected="the rule is present on the appliance (re-read)", observed=detail,
            detail=res.evidence)
    _audit(session, org_id, "sentinel.action.executed" if present else "sentinel.action.failed",
           "sentinel_action", a.id, f"{a.action_type} {a.target}",
           {"applied": present, "detail": detail, "handle": res.handle,
            "expires_at": a.expires_at, "evidence": res.evidence}, actor=ACTOR,
           correlation_id=a.correlation_id)
    if incident is not None:
        if present and incident.status == SentinelIncident.STATUS_OPEN:
            incident.status = SentinelIncident.STATUS_VERIFYING
        timeline_add(session, incident, "action", f"{a.action_type} {a.target}: {detail}")
    return a.status


def drain(session: Session, org_id: uuid.UUID, cfg: dict, creds: dict, cred_problems: list,
          limit: int = 10) -> list:
    """Execute queued actions. A silent no-op while the kill switch is off."""
    if not cfg.get("response_enabled"):
        return []
    rows = list(session.execute(select(SentinelAction).where(
        SentinelAction.organization_id == org_id,
        SentinelAction.status == SentinelAction.STATUS_QUEUED)
        .order_by(SentinelAction.created_at).limit(limit)).scalars())
    out = []
    for a in rows:
        out.append((str(a.id), _execute(session, org_id, a, cfg, creds, cred_problems)))
        session.commit()
    return out


# ---------------------------------------------------------------------------
# 4. effectiveness
# ---------------------------------------------------------------------------
def classify(before: int | None, after: int | None) -> tuple[str, bool | None, str]:
    if before is None or after is None:
        return "unknown", None, "the event store could not be read"
    if before == 0:
        return "unknown", None, "no attack events in the window before the action - nothing to compare"
    if after == 0:
        return "effective", True, f"{before} events before, 0 after"
    if after >= before * 0.5:
        return "ineffective", False, f"{before} events before, {after} after - barely changed"
    return "partial", True, f"{before} events before, {after} after"


def verify_effect(session: Session, org_id: uuid.UUID, cfg: dict) -> list:
    window = max(1, int(cfg.get("effect_window_minutes") or 5))
    cutoff = _now() - dt.timedelta(minutes=window)
    rows = list(session.execute(select(SentinelAction).where(
        SentinelAction.organization_id == org_id,
        SentinelAction.status.in_([SentinelAction.STATUS_APPLIED, SentinelAction.STATUS_EXPIRED,
                                   SentinelAction.STATUS_ROLLED_BACK]),
        SentinelAction.applied_at.is_not(None), SentinelAction.applied_at <= cutoff,
        SentinelAction.effect.is_(None))).scalars())
    out = []
    for a in rows:
        params = dict(a.params or {})
        src = params.get("src_ip") or (a.target if a.action_type == "block_ip" else "")
        before = params.get("baseline_events")
        after = sources.attack_volume(org_id, src, a.applied_at,
                                      a.applied_at + dt.timedelta(minutes=window)) if src else None
        verdict, effective, observed = classify(before, after)
        a.effect = verdict
        _record(session, a, "effect", verdict, applied_ok=True, effective=effective,
                expected=f"attack volume from {src} falls after the action", observed=observed,
                detail={"before": before, "after": after, "window_min": window})
        _audit(session, org_id, "sentinel.action.verified", "sentinel_action", a.id,
               f"{a.action_type} {a.target}", {"effect": verdict, "before": before,
                                               "after": after}, actor=ACTOR,
               correlation_id=a.correlation_id)
        inc = session.get(SentinelIncident, a.incident_id) if a.incident_id else None
        if verdict == "ineffective":
            escalate(session, org_id, a, inc, observed)
        elif verdict in ("effective", "partial") and inc is not None and inc.is_open:
            inc.status = SentinelIncident.STATUS_MITIGATED
            timeline_add(session, inc, "verify", f"{a.action_type} {a.target} {verdict}: {observed}")
        elif inc is not None:
            timeline_add(session, inc, "verify", f"{a.action_type} {a.target}: {observed}")
        out.append((str(a.id), verdict))
    return out


def escalate(session: Session, org_id: uuid.UUID, a: SentinelAction,
             inc: SentinelIncident | None, observed: str) -> None:
    """An action that changed nothing is a finding for a human, never a retry trigger."""
    a.escalated = True
    if inc is not None:
        if inc.status in (SentinelIncident.STATUS_MITIGATED, SentinelIncident.STATUS_VERIFYING):
            inc.status = SentinelIncident.STATUS_OPEN
        stamp = _now().strftime("%Y-%m-%d %H:%M")
        inc.resolution_note = ((inc.resolution_note or "") + f"\n[{stamp}] {a.action_type} applied "
                               f"but INEFFECTIVE: {observed}. Escalated; Sentinel does not retry.").strip()
        timeline_add(session, inc, "verify", f"{a.action_type} {a.target} INEFFECTIVE ({observed}) "
                                             "- escalated for a human decision")
    _audit(session, org_id, "sentinel.action.ineffective", "sentinel_action", a.id,
           f"{a.action_type} {a.target}", {"observed": observed}, actor=ACTOR,
           correlation_id=a.correlation_id)
    _raise_alert(session, org_id, a, inc, observed)
    _notify(session, org_id, a, inc, observed)
    # SOAR event (contract): the starter "ineffective Sentinel action -> escalate"
    # listens to it. Keyed by the action, so a re-judged action never runs twice.
    soar_trigger(session, org_id, "sentinel.action_ineffective", {
        "idempotency_key": f"sentinel.action_ineffective:{a.id}",
        "action": a.action_type, "target": a.target, "action_id": str(a.id),
        "proposal_id": str(a.id), "incident_id": str(inc.id) if inc is not None else None,
        "incident_ref": inc.ref if inc is not None else None,
        "src_ip": (a.params or {}).get("src_ip") or a.target, "observed": observed,
        "effective": False})


def _raise_alert(session: Session, org_id: uuid.UUID, a: SentinelAction,
                 inc: SentinelIncident | None, observed: str) -> None:
    from ... import modules

    try:
        if "detection" not in modules.registry() or not modules.is_enabled("detection"):
            return
        from ..detection import service as detection  # type: ignore[import-not-found]

        with session.begin_nested():
            detection.raise_alert(
                session, org_id, source_kind="sentinel", source_id=str(a.id),
                title=f"Sentinel action ineffective: {a.action_type} {a.target}",
                severity="high",
                entities=[{"type": "ip", "value": (a.params or {}).get("src_ip") or a.target}],
                evidence={"action_id": str(a.id), "incident": inc.ref if inc else None,
                          "observed": observed}, technique_ids=[],
                dedupe_key=f"sentinel:ineffective:{a.id}",
                description="An applied response did not reduce the attack volume.")
    except (ImportError, AttributeError):
        return
    except Exception:  # noqa: BLE001
        log.exception("raise_alert failed for sentinel action %s", a.id)


def _notify(session: Session, org_id: uuid.UUID, a: SentinelAction,
            inc: SentinelIncident | None, observed: str) -> None:
    try:
        from ...models import Role, User, UserRole
        from ...services import notifications

        users = list(session.execute(
            select(User).join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(User.organization_id == org_id, User.is_active.is_(True),
                   Role.slug.in_(["org-admin", "sentinel-approver"]))).scalars().unique())
        with session.begin_nested():
            notifications.queue(session, org_id, "sentinel.action_ineffective",
                                {"action": a.action_type, "target": a.target,
                                 "incident": inc.ref if inc else "", "observed": observed},
                                users=users, channels=("in_app",))
    except Exception:  # noqa: BLE001 - a notification failure never blocks the responder
        log.exception("ineffective-action notification failed")


# ---------------------------------------------------------------------------
# the tick
# ---------------------------------------------------------------------------
def node_role(session: Session) -> str:
    try:
        recovery = session.execute(text("SELECT pg_is_in_recovery()")).scalar_one()
        return "standby" if recovery else "primary"
    except Exception:  # noqa: BLE001
        return "unknown"


def tick_tenant(org_id: uuid.UUID, creds: dict, problems: list, summary: dict | None = None) -> dict:
    """One tenant's pass: verify devices, expire first, execute, judge."""
    summary = summary if summary is not None else {"tenants": 0, "expired": [], "applied": [],
                                                   "judged": [], "verified": []}
    with SessionLocal() as session:
        set_tenant(session, org_id)
        try:
            cfg = cfgmod.values(session, org_id)
            summary["tenants"] += 1
            summary["verified"] += capability_checks(session, org_id, cfg, creds)
            session.commit()
            summary["expired"] += expire_due(session, org_id, cfg, creds, problems)
            session.commit()
            summary["applied"] += drain(session, org_id, cfg, creds, problems)
            session.commit()
            summary["judged"] += verify_effect(session, org_id, cfg)
            session.commit()
        except Exception:  # noqa: BLE001 - one tenant never stops the others
            session.rollback()
            log.exception("responder tick failed for tenant %s", org_id)
            summary.setdefault("errors", []).append(str(org_id))
    return summary


def tick(*, cred_path: str | None = None, cred_kw: dict | None = None) -> dict:
    from .pipeline import organization_ids

    creds, problems = credentials.load(cred_path, **(cred_kw or {}))
    unbound = sorted(k for k, v in creds.items() if not (v.get("org") and v.get("base_url")))
    if unbound:
        log.warning("credentials without 'org' and 'base_url' are not used: %s "
                    "(docs/security/sentinel-isolation.md)", ", ".join(unbound))
    summary: dict = {"tenants": 0, "expired": [], "applied": [], "judged": [], "verified": [],
                     "credentials_ok": not problems, "problems": problems}
    with SessionLocal() as s:
        role = node_role(s)
    if role != "primary":
        summary.update(skipped=role, reason="the responder acts from the primary database node "
                                            "only (unknown counts as not primary)")
        _heartbeat(False, creds, problems, summary)
        return summary
    from ... import modules

    if not modules.is_enabled("sentinel"):
        summary["skipped"] = "module_disabled"
        _heartbeat(True, creds, problems, summary)
        return summary
    for org_id in organization_ids():
        tick_tenant(org_id, creds, problems, summary)
    _heartbeat(not summary.get("errors"), creds, problems, summary)
    return summary


def _heartbeat(ok: bool, creds: dict, problems: list, summary: dict) -> None:
    try:
        with SessionLocal() as s:
            node = socket.gethostname()[:120]
            row = s.get(SentinelResponderStatus, node) or SentinelResponderStatus(node=node)
            row.last_tick_at = _now()
            row.ok = bool(ok)
            row.run_as = credentials.run_as()
            row.credentials_ok = not problems
            row.credential_problems = list(problems)
            # "<org>/<ref>": the API tells a tenant only about its own. An entry
            # without a binding stays a bare name: counted, never "present".
            row.credential_refs = sorted(
                f"{v['org']}/{k}" if v.get("org") and v.get("base_url") else k
                for k, v in creds.items())
            row.summary = json.loads(json.dumps({k: v for k, v in summary.items()
                                                 if k != "problems"}, default=str))
            s.merge(row)
            s.commit()
    except Exception:  # noqa: BLE001
        log.exception("responder heartbeat failed")


def run_cli(args) -> int:  # noqa: ANN001
    out = tick()
    print(json.dumps(out, default=str))
    return 0 if not out.get("errors") else 1
