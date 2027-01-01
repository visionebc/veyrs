"""Business service intelligence: composition, KPIs, health, correlation, exposure.

Correlation rule (explicit, and every verdict lists the evidence it used):

=============================  ==========================================
anomaly (a non-security KPI    attack signals (security KPI over threshold,
warning/critical)               RBA entity risk above threshold on a
                                component, an active Sentinel incident)
=============================  ==========================================
anomaly + attack signals    -> ``security_impact``
anomaly, no attack signals  -> ``infrastructure_failure``
attack signals, no anomaly  -> ``under_attack`` (pressure, no impact yet)
only a dependency degraded  -> ``dependency_impact``
nothing wrong               -> ``healthy``;  no KPI data -> ``unknown``

Cross-module reads are optional and guarded (events: VQL KPIs and RBA;
sentinel: incidents; easm: exposure; attack_paths: participation).
"""
from __future__ import annotations

import datetime as dt
import logging
import math
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ... import modules
from ...db import set_tenant
from ...models import Asset, BusinessService, Finding, OPEN_STATES
from ...models.assets import CRITICALITY_WEIGHT
from ...security import secrets as secret_box
from ...services import net_guard
from .models import (
    BizHealth, BizKpi, BizKpiSample, BizServiceComponent, BizServiceDependency, BizServiceProfile,
    BizSettings,
)

log = logging.getLogger("veyrs.bizservices")
UTC = dt.timezone.utc
MODULE_KEY = "bizservices"
STATE_SCORE = {"ok": 100.0, "warning": 50.0, "critical": 0.0}
DEFAULT_SETTINGS: dict[str, Any] = {
    "metrics_url": None,          # Prometheus / VictoriaMetrics base URL
    "metrics_verify_tls": True,
    "metrics_timeout": 10.0,
    "warning_below": 80.0,        # health score thresholds
    "critical_below": 50.0,
    "signal_window_minutes": 60,
    "retention_days": 90,
}


class BizError(ValueError):
    pass


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _aware(v: dt.datetime | None) -> dt.datetime | None:
    return None if v is None else (v if v.tzinfo else v.replace(tzinfo=UTC))


# ==========================================================================
# settings (the metrics token is write-only)
# ==========================================================================
def _settings_row(session: Session, org_id: uuid.UUID) -> BizSettings | None:
    set_tenant(session, org_id)
    return session.execute(select(BizSettings).where(
        BizSettings.organization_id == org_id)).scalar_one_or_none()


def get_settings(session: Session, org_id: uuid.UUID) -> dict:
    row = _settings_row(session, org_id)
    out = {**DEFAULT_SETTINGS, **((row.values or {}) if row else {})}
    out["metrics_token_set"] = bool(row and row.metrics_token_enc)
    return out


def put_settings(session: Session, org_id: uuid.UUID, values: dict, *,
                 token: str | None = None, clear_token: bool = False) -> dict:
    clean: dict[str, Any] = {}
    if "metrics_url" in values:
        url = (values["metrics_url"] or "").strip().rstrip("/") or None
        if url:
            try:
                net_guard.check_url(url)
            except net_guard.OutboundBlocked as exc:
                raise BizError(str(exc)) from None
        clean["metrics_url"] = url
    if "metrics_verify_tls" in values:
        clean["metrics_verify_tls"] = bool(values["metrics_verify_tls"])
    if "metrics_timeout" in values:
        clean["metrics_timeout"] = max(1.0, min(60.0, float(values["metrics_timeout"])))
    for key in ("warning_below", "critical_below"):
        if key in values:
            clean[key] = max(0.0, min(100.0, float(values[key])))
    if "signal_window_minutes" in values:
        clean["signal_window_minutes"] = max(5, min(1440, int(values["signal_window_minutes"])))
    if "retention_days" in values:
        clean["retention_days"] = max(7, min(3650, int(values["retention_days"])))
    row = _settings_row(session, org_id)
    if row is None:
        row = BizSettings(organization_id=org_id, values={})
        session.add(row)
    merged = {**(row.values or {}), **clean}
    was = {**DEFAULT_SETTINGS, **(row.values or {})}
    net_guard.keep_credential(row.metrics_token_enc, token or clear_token,
                              [was["metrics_url"]], [merged.get("metrics_url")],
                              verify=(was["metrics_verify_tls"], merged.get("metrics_verify_tls", True)))
    if merged.get("critical_below", 50.0) > merged.get("warning_below", 80.0):
        raise BizError("critical_below must not exceed warning_below")
    row.values = merged
    if clear_token:
        row.metrics_token_enc = None
    elif token:
        row.metrics_token_enc = secret_box.encrypt(token)
    session.flush()
    return get_settings(session, org_id)


# ==========================================================================
# composition
# ==========================================================================
def get_service(session: Session, org_id: uuid.UUID, service_id: uuid.UUID) -> BusinessService:
    set_tenant(session, org_id)
    svc = session.get(BusinessService, service_id)
    if svc is None or svc.organization_id != org_id:
        raise LookupError("no such business service")
    return svc


def profile(session: Session, org_id: uuid.UUID, service_id: uuid.UUID) -> BizServiceProfile:
    row = session.execute(select(BizServiceProfile).where(
        BizServiceProfile.organization_id == org_id,
        BizServiceProfile.service_id == service_id)).scalar_one_or_none()
    if row is None:
        row = BizServiceProfile(organization_id=org_id, service_id=service_id)
        session.add(row)
        session.flush()
    return row


def dependency_cycle(session: Session, org_id: uuid.UUID, service_id: uuid.UUID,
                     depends_on: uuid.UUID) -> bool:
    """Would service -> depends_on close a cycle?"""
    edges: dict[uuid.UUID, list[uuid.UUID]] = {}
    for d in session.execute(select(BizServiceDependency).where(
            BizServiceDependency.organization_id == org_id)).scalars():
        edges.setdefault(d.service_id, []).append(d.depends_on_id)
    stack, seen = [depends_on], set()
    while stack:
        node = stack.pop()
        if node == service_id:
            return True
        if node in seen:
            continue
        seen.add(node)
        stack.extend(edges.get(node, []))
    return False


def services_for_assets(session: Session, org_id: uuid.UUID, asset_ids) -> dict:  # noqa: ANN001
    """CONTRACT: {asset_id: [{"id", "name", "criticality"}]} from components and the
    asset's own `business_service_id`."""
    ids = [a if isinstance(a, uuid.UUID) else uuid.UUID(str(a)) for a in asset_ids or []]
    if not ids:
        return {}
    set_tenant(session, org_id)
    pairs: set[tuple[uuid.UUID, uuid.UUID]] = set()
    for comp in session.execute(select(BizServiceComponent).where(
            BizServiceComponent.organization_id == org_id,
            BizServiceComponent.asset_id.in_(ids))).scalars():
        pairs.add((comp.asset_id, comp.service_id))
    for aid, sid in session.execute(select(Asset.id, Asset.business_service_id).where(
            Asset.organization_id == org_id, Asset.id.in_(ids),
            Asset.business_service_id.is_not(None))).all():
        pairs.add((aid, sid))
    if not pairs:
        return {}
    services = {s.id: s for s in session.execute(select(BusinessService).where(
        BusinessService.organization_id == org_id,
        BusinessService.id.in_({sid for _, sid in pairs}))).scalars()}
    out: dict[uuid.UUID, list[dict]] = {}
    for aid, sid in sorted(pairs, key=lambda p: (str(p[0]), str(p[1]))):
        s = services.get(sid)
        if s is not None:
            out.setdefault(aid, []).append({"id": str(s.id), "name": s.name,
                                            "criticality": s.criticality})
    return out


def components(session: Session, org_id: uuid.UUID, service_id: uuid.UUID) -> list[dict]:
    rows = session.execute(select(BizServiceComponent, Asset).join(
        Asset, Asset.id == BizServiceComponent.asset_id).where(
        BizServiceComponent.organization_id == org_id,
        BizServiceComponent.service_id == service_id)).all()
    out = [{"asset_id": str(a.id), "name": a.name, "hostname": a.hostname, "fqdn": a.fqdn,
            "ips": a.ip_addresses, "asset_type": a.asset_type, "criticality": a.criticality,
            "role": c.role, "note": c.note, "linked": "component"} for c, a in rows]
    seen = {o["asset_id"] for o in out}
    for a in session.execute(select(Asset).where(
            Asset.organization_id == org_id, Asset.business_service_id == service_id,
            Asset.deleted_at.is_(None))).scalars():
        if str(a.id) not in seen:
            out.append({"asset_id": str(a.id), "name": a.name, "hostname": a.hostname,
                        "fqdn": a.fqdn, "ips": a.ip_addresses, "asset_type": a.asset_type,
                        "criticality": a.criticality, "role": "supporting", "note": None,
                        "linked": "asset.business_service"})
    return out


# ==========================================================================
# KPI evaluation
# ==========================================================================
def kpi_state(kpi: BizKpi, value: float | None) -> str:
    if value is None or (isinstance(value, float) and (math.isnan(value) or math.isinf(value))):
        return "unknown"
    if kpi.direction == "below":
        if value <= kpi.critical:
            return "critical"
        return "warning" if value <= kpi.warning else "ok"
    if value >= kpi.critical:
        return "critical"
    return "warning" if value >= kpi.warning else "ok"


def validate_thresholds(direction: str, warning: float, critical: float) -> None:
    if direction == "above" and critical < warning:
        raise BizError("for 'above' KPIs the critical threshold must be >= the warning one")
    if direction == "below" and critical > warning:
        raise BizError("for 'below' KPIs the critical threshold must be <= the warning one")


def prometheus_query(settings: dict, token: str | None, query: str) -> float | None:
    """One instant query against Prometheus / VictoriaMetrics (same HTTP API)."""
    from ...services import outbound_proxy, trust_store

    base = settings.get("metrics_url")
    if not base:
        raise BizError("no metrics URL configured (Business services settings)")
    url = f"{base}/api/v1/query"
    net_guard.check_url(url)
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    verify = trust_store.httpx_verify(bool(settings.get("metrics_verify_tls", True)))
    with outbound_proxy.guarded_client(verify) as client:
        response = client.get(url, params={"query": query}, headers=headers, follow_redirects=False,
                              timeout=float(settings.get("metrics_timeout") or 10.0))
    if response.status_code != 200:
        raise BizError(f"metrics query answered HTTP {response.status_code}")
    try:
        body = response.json()
    except ValueError:
        raise BizError("metrics query did not answer JSON") from None
    if body.get("status") != "success":
        raise BizError(f"metrics query failed: {str(body.get('error') or '')[:200]}")
    data = body.get("data") or {}
    result = data.get("result")
    if data.get("resultType") == "scalar" and isinstance(result, list) and len(result) == 2:
        return float(result[1])
    if isinstance(result, list) and result:
        value = (result[0] or {}).get("value")
        if isinstance(value, list) and len(value) == 2:
            return float(value[1])
    return None


def vql_value(session: Session, org_id: uuid.UUID, query: str, minutes: int,
              now: dt.datetime) -> float | None:
    if not modules.is_enabled("events"):
        raise BizError("the security events module is off; VQL KPIs cannot be evaluated")
    from ..events import vql

    try:
        result = vql.run(session, org_id, query, earliest=now - dt.timedelta(minutes=minutes),
                         latest=now, limit=10, now=now)
    except vql.VQLError as exc:
        raise BizError(f"VQL: {exc}") from None
    if not result.rows:
        return 0.0 if result.kind == "table" else None
    row = result.rows[0]
    values = row.values() if isinstance(row, dict) else row
    for v in values:
        if isinstance(v, bool):
            continue
        if isinstance(v, (int, float)):
            return float(v)
        try:
            return float(v)
        except (TypeError, ValueError):
            continue
    return None


def evaluate_kpi(session: Session, org_id: uuid.UUID, kpi: BizKpi, *, now: dt.datetime | None = None,
                 settings: dict | None = None, store: bool = True) -> dict:
    now = now or _now()
    settings = settings or get_settings(session, org_id)
    value, error = None, None
    try:
        if kpi.source == "prometheus":
            row = _settings_row(session, org_id)
            token = secret_box.decrypt(row.metrics_token_enc) if row and row.metrics_token_enc else None
            value = prometheus_query(settings, token, kpi.query)
        elif kpi.source == "vql":
            value = vql_value(session, org_id, kpi.query, kpi.window_minutes, now)
        else:
            raise BizError(f"unknown KPI source {kpi.source!r}")
    except Exception as exc:  # noqa: BLE001 - a failing source is an `unknown` sample, with why
        error = f"{type(exc).__name__}: {exc}"[:500]
        # Never echo a credential back: the token only ever lives in a header.
    state = kpi_state(kpi, value)
    if store:
        kpi.last_value, kpi.last_state, kpi.last_evaluated_at, kpi.last_error = value, state, now, error
        session.add(BizKpiSample(organization_id=org_id, kpi_id=kpi.id, ts=now, value=value,
                                 state=state, error=error))
    return {"kpi_id": str(kpi.id), "name": kpi.name, "value": value, "state": state, "error": error,
            "category": kpi.category, "unit": kpi.unit, "warning": kpi.warning,
            "critical": kpi.critical, "direction": kpi.direction, "weight": kpi.weight}


# ==========================================================================
# signals from other modules (all optional)
# ==========================================================================
def _component_entities(comps: list[dict]) -> list[tuple[str, str]]:
    out = []
    for c in comps:
        for key in ("fqdn", "hostname"):
            if c.get(key):
                out.append(("host", str(c[key]).lower()))
        for ip in c.get("ips") or []:
            out.append(("ip", str(ip)))
        out.append(("asset", c["asset_id"]))
    return out


def rba_signals(session: Session, org_id: uuid.UUID, comps: list[dict]) -> list[dict]:
    try:
        if not modules.is_enabled("events"):
            return []
        from ..events import rba
    except (ImportError, KeyError):
        return []
    out = []
    for etype, value in _component_entities(comps)[:200]:
        try:
            detail = rba.entity_detail(session, org_id, etype, value)
        except Exception:  # noqa: BLE001
            continue
        entity = (detail or {}).get("entity")
        if entity is None:
            continue
        above = getattr(entity, "above_threshold", None)
        score = getattr(entity, "score", None)
        threshold = getattr(entity, "threshold", None)
        if isinstance(entity, dict):
            above, score, threshold = entity.get("above_threshold"), entity.get("score"), entity.get("threshold")
        if above:
            out.append({"type": "rba", "entity_type": etype, "entity": value,
                        "score": round(float(score or 0), 1), "threshold": threshold})
    return out


def incident_signals(session: Session, org_id: uuid.UUID, asset_ids: list[uuid.UUID]) -> list[dict]:
    try:
        if not modules.is_enabled("sentinel"):
            return []
        from ..sentinel import service as sentinel  # type: ignore[import-not-found]
        found = sentinel.incidents_for_assets(session, org_id, asset_ids) or {}
    except (ImportError, KeyError, AttributeError, TypeError):
        return []
    out = []
    for aid, incidents in found.items():
        for inc in incidents or []:
            if isinstance(inc, dict) and str(inc.get("status", "open")).lower() not in (
                    "closed", "resolved", "false_positive"):
                out.append({"type": "incident", "asset_id": str(aid), **{
                    k: inc.get(k) for k in ("id", "title", "severity", "status") if k in inc}})
    return out


def exposure_summary(session: Session, org_id: uuid.UUID, asset_ids: list[uuid.UUID]) -> dict:
    out: dict[str, Any] = {"findings": {}, "kev": 0, "internet_exposed": [], "attack_paths": None}
    if asset_ids:
        for sev, kev, n in session.execute(select(Finding.severity, Finding.kev, func.count()).where(
                Finding.organization_id == org_id, Finding.asset_id.in_(asset_ids),
                Finding.state.in_(tuple(OPEN_STATES))).group_by(Finding.severity, Finding.kev)).all():
            out["findings"][sev or "unknown"] = out["findings"].get(sev or "unknown", 0) + n
            if kev:
                out["kev"] += n
    try:
        if modules.is_enabled("easm"):
            from ..easm import service as easm
            exposed = easm.exposed_assets(session, org_id)
            out["internet_exposed"] = [{"asset_id": str(a), "hosts": v["hosts"], "ports": v["ports"]}
                                       for a, v in exposed.items() if a in set(asset_ids)]
    except (ImportError, KeyError):
        pass
    try:
        if modules.is_enabled("attack_paths"):
            from ..attack_paths import service as ap
            part = ap.participation(session, org_id, asset_ids)
            out["attack_paths"] = {"assets_on_paths": len(part),
                                   "paths": sum(v["paths"] for v in part.values()),
                                   "max_score": max((v["max_score"] for v in part.values()), default=0.0)}
    except (ImportError, KeyError):
        pass
    return out


# ==========================================================================
# health + correlation
# ==========================================================================
def classify(kpis: list[dict], signals: list[dict], dependency_states: list[dict]) -> tuple[str, str]:
    anomalies = [k for k in kpis if k["category"] != "security" and k["state"] in ("warning", "critical")]
    attack = [k for k in kpis if k["category"] == "security" and k["state"] in ("warning", "critical")]
    attack_signals = attack + signals
    degraded_deps = [d for d in dependency_states if d["state"] in ("warning", "critical")]
    if anomalies and attack_signals:
        return "security_impact", (
            f"{len(anomalies)} service KPI(s) out of range while {len(attack_signals)} attack "
            "signal(s) are present on the same service: treat as a security incident affecting "
            "the business service.")
    if anomalies:
        return "infrastructure_failure", (
            f"{len(anomalies)} service KPI(s) out of range and no attack signal on the service's "
            "KPIs, components' entity risk or incidents: an infrastructure or application failure.")
    if attack_signals:
        return "under_attack", (
            f"{len(attack_signals)} attack signal(s) but the service KPIs are within range: "
            "security pressure without business impact yet.")
    if degraded_deps:
        return "dependency_impact", (
            f"Own KPIs within range; {len(degraded_deps)} dependency(ies) degraded.")
    if not any(k["state"] != "unknown" for k in kpis):
        return "unknown", "No KPI produced a value; health cannot be assessed."
    return "healthy", "All KPIs within range and no attack signal."


def compute_health(session: Session, org_id: uuid.UUID, service: BusinessService, *,
                   now: dt.datetime | None = None, evaluate: bool = True,
                   latest_cache: dict | None = None, store: bool = True) -> dict:
    now = now or _now()
    settings = get_settings(session, org_id)
    kpi_rows = session.execute(select(BizKpi).where(
        BizKpi.organization_id == org_id, BizKpi.service_id == service.id,
        BizKpi.enabled.is_(True)).order_by(BizKpi.name)).scalars().all()
    kpis = []
    for k in kpi_rows:
        due = k.last_evaluated_at is None or \
            (now - _aware(k.last_evaluated_at)).total_seconds() >= k.interval_seconds
        if evaluate and due:
            kpis.append(evaluate_kpi(session, org_id, k, now=now, settings=settings, store=store))
        else:
            kpis.append({"kpi_id": str(k.id), "name": k.name, "value": k.last_value,
                         "state": k.last_state, "error": k.last_error, "category": k.category,
                         "unit": k.unit, "warning": k.warning, "critical": k.critical,
                         "direction": k.direction, "weight": k.weight})
    weighted = [(STATE_SCORE[k["state"]], k["weight"]) for k in kpis
                if k["state"] in STATE_SCORE and k["category"] != "security" and k["weight"] > 0]
    score = round(sum(s * w for s, w in weighted) / sum(w for _, w in weighted), 1) if weighted else None
    comps = components(session, org_id, service.id)
    asset_ids = [uuid.UUID(c["asset_id"]) for c in comps]
    signals = rba_signals(session, org_id, comps) + incident_signals(session, org_id, asset_ids)
    deps = []
    for d in session.execute(select(BizServiceDependency).where(
            BizServiceDependency.organization_id == org_id,
            BizServiceDependency.service_id == service.id)).scalars():
        state = (latest_cache or {}).get(d.depends_on_id)
        if state is None:
            last = latest_health(session, org_id, d.depends_on_id)
            state = last.state if last else "unknown"
        deps.append({"service_id": str(d.depends_on_id), "kind": d.kind, "state": state})
    if score is None:
        state = "unknown"
    elif score < settings["critical_below"]:
        state = "critical"
    elif score < settings["warning_below"]:
        state = "warning"
    else:
        state = "ok"
    hard_down = [d for d in deps if d["kind"] == "hard" and d["state"] == "critical"]
    if hard_down and state in ("ok", "unknown"):
        state = "critical" if state == "ok" else state
    elif [d for d in deps if d["state"] in ("warning", "critical")] and state == "ok":
        state = "warning"
    classification, reasoning = classify(kpis, signals, deps)
    availability_kpis = [k for k in kpis if k["category"] == "availability" and k["state"] != "unknown"]
    available = None
    if availability_kpis:
        available = all(k["state"] != "critical" for k in availability_kpis)
    elif state != "unknown":
        available = state != "critical"
    evidence = ([{"type": "kpi", **{k2: k[k2] for k2 in ("kpi_id", "name", "value", "state", "category",
                                                         "warning", "critical", "direction")}}
                 for k in kpis if k["state"] != "ok"]
                + signals + [{"type": "dependency", **d} for d in deps if d["state"] != "ok"])
    out = {"service_id": str(service.id), "ts": now, "score": score, "state": state,
           "classification": classification, "reasoning": reasoning, "available": available,
           "kpis": kpis, "evidence": evidence[:200], "dependencies": deps}
    if store:
        session.add(BizHealth(organization_id=org_id, service_id=service.id, ts=now, score=score,
                              state=state, classification=classification, available=available,
                              kpis=_jsonable(kpis), evidence=_jsonable(evidence[:200]),
                              reasoning=reasoning))
        session.flush()
    return out


def _jsonable(value: Any) -> Any:
    import json

    return json.loads(json.dumps(value, default=str))


def latest_health(session: Session, org_id: uuid.UUID, service_id: uuid.UUID) -> BizHealth | None:
    return session.execute(select(BizHealth).where(
        BizHealth.organization_id == org_id, BizHealth.service_id == service_id)
        .order_by(BizHealth.ts.desc()).limit(1)).scalar_one_or_none()


def evaluation_order(session: Session, org_id: uuid.UUID) -> list[BusinessService]:
    """Dependencies first (Kahn), so dependents see this round's state."""
    services = {s.id: s for s in session.execute(select(BusinessService).where(
        BusinessService.organization_id == org_id)).scalars()}
    needs: dict[uuid.UUID, set[uuid.UUID]] = {sid: set() for sid in services}
    for d in session.execute(select(BizServiceDependency).where(
            BizServiceDependency.organization_id == org_id)).scalars():
        if d.service_id in needs and d.depends_on_id in services:
            needs[d.service_id].add(d.depends_on_id)
    order, ready = [], sorted([s for s, n in needs.items() if not n], key=str)
    while ready:
        sid = ready.pop(0)
        order.append(services[sid])
        for other, n in needs.items():
            if sid in n:
                n.discard(sid)
                if not n and services[other] not in order and other not in ready:
                    ready.append(other)
    order += [s for s in services.values() if s not in order]   # cycles: whatever is left
    return order


def evaluate_all(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> int:
    now = now or _now()
    set_tenant(session, org_id)
    cache: dict[uuid.UUID, str] = {}
    n = 0
    for service in evaluation_order(session, org_id):
        if not session.execute(select(BizKpi.id).where(
                BizKpi.organization_id == org_id, BizKpi.service_id == service.id)).first():
            continue
        h = compute_health(session, org_id, service, now=now, latest_cache=cache)
        cache[service.id] = h["state"]
        n += 1
    return n


def availability(session: Session, org_id: uuid.UUID, service_id: uuid.UUID,
                 now: dt.datetime | None = None) -> dict:
    now = now or _now()
    out = {}
    for label, days in (("24h", 1), ("7d", 7), ("30d", 30)):
        rows = session.execute(select(BizHealth.available, func.count()).where(
            BizHealth.organization_id == org_id, BizHealth.service_id == service_id,
            BizHealth.ts >= now - dt.timedelta(days=days),
            BizHealth.available.is_not(None)).group_by(BizHealth.available)).all()
        total = sum(n for _, n in rows)
        up = sum(n for a, n in rows if a)
        out[label] = round(100.0 * up / total, 3) if total else None
    return out


def business_impact(service: BusinessService, prof: BizServiceProfile | None, health: dict | None,
                    exposure: dict) -> dict:
    crit = CRITICALITY_WEIGHT.get(service.criticality, 0.5)
    down = bool(health and health.get("state") == "critical")
    degraded = bool(health and health.get("state") == "warning")
    revenue = service.revenue_per_hour
    sensitivity = (prof.data_sensitivity if prof else "internal")
    serious = sum(exposure.get("findings", {}).get(s, 0) for s in ("critical", "high"))
    return {"criticality_weight": crit, "data_sensitivity": sensitivity,
            "revenue_at_risk_per_hour": revenue if (down or degraded) and revenue else None,
            "currency": service.currency,
            "security_exposure": {"critical_high_findings": serious, "kev": exposure.get("kev", 0),
                                  "internet_exposed_components": len(exposure.get("internet_exposed") or []),
                                  "attack_paths": exposure.get("attack_paths")}}


def service_map(session: Session, org_id: uuid.UUID) -> dict:
    set_tenant(session, org_id)
    services = list(session.execute(select(BusinessService).where(
        BusinessService.organization_id == org_id).order_by(BusinessService.name)).scalars())
    nodes = []
    for s in services:
        h = latest_health(session, org_id, s.id)
        count = session.execute(select(func.count()).where(
            BizServiceComponent.organization_id == org_id,
            BizServiceComponent.service_id == s.id)).scalar_one()
        nodes.append({"id": str(s.id), "name": s.name, "criticality": s.criticality,
                      "state": h.state if h else "unknown",
                      "classification": h.classification if h else "unknown",
                      "score": h.score if h else None, "components": count})
    edges = [{"src": str(d.service_id), "dst": str(d.depends_on_id), "kind": d.kind}
             for d in session.execute(select(BizServiceDependency).where(
                 BizServiceDependency.organization_id == org_id)).scalars()]
    return {"nodes": nodes, "edges": edges}


def kpi_dict(k: BizKpi) -> dict:
    return {"id": str(k.id), "service_id": str(k.service_id), "name": k.name, "source": k.source,
            "query": k.query, "unit": k.unit, "category": k.category, "direction": k.direction,
            "warning": k.warning, "critical": k.critical, "weight": k.weight,
            "window_minutes": k.window_minutes, "interval_seconds": k.interval_seconds,
            "enabled": k.enabled, "last_value": k.last_value, "last_state": k.last_state,
            "last_evaluated_at": k.last_evaluated_at, "last_error": k.last_error}


def health_dict(h: BizHealth) -> dict:
    return {"ts": h.ts, "score": h.score, "state": h.state, "classification": h.classification,
            "available": h.available, "kpis": h.kpis, "evidence": h.evidence,
            "reasoning": h.reasoning}


def service_dict(session: Session, org_id: uuid.UUID, s: BusinessService,
                 prof: BizServiceProfile | None = None) -> dict:
    prof = prof or session.execute(select(BizServiceProfile).where(
        BizServiceProfile.organization_id == org_id,
        BizServiceProfile.service_id == s.id)).scalar_one_or_none()
    h = latest_health(session, org_id, s.id)
    return {"id": str(s.id), "name": s.name, "description": s.description,
            "criticality": s.criticality, "owner_id": str(s.owner_id) if s.owner_id else None,
            "team_id": str(s.team_id) if s.team_id else None,
            "revenue_per_hour": s.revenue_per_hour, "currency": s.currency, "sla_tier": s.sla_tier,
            "data_sensitivity": prof.data_sensitivity if prof else "internal",
            "owner_label": prof.owner_label if prof else None,
            "availability_target": prof.availability_target if prof else None,
            "tags": prof.tags if prof else [],
            "health": health_dict(h) if h else None}


