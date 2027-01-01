"""Report types, rendering, schedules and history.

Built on the core reporting engine (`services.reporting`): the provenance
header, the formula-injection guard and the PDF/CSV/XLSX/JSON renderers are
the core's, so every report here carries the same header as the fixed core
reports. What this adds:

* eleven report types, each declaring its data sources, the modules it needs
  (a report whose module is off is not offered) and its permission;
* every report states its generation time, data sources, scope and filters;
* labels resolved through `veyrs.i18n.gettext` (English catalog entries in
  backend/veyrs/i18n/en.json);
* scheduled generation from a five-field cron expression (UTC), stored as
  history (`report_snapshots`, bytes + sha256) and delivered to named users
  through the notification service (in-app + e-mail);
* evidence attachments: the compliance report lists every evidence item it
  relied on (id, control, source, collected_at, sha256) and the JSON format
  carries their payloads when `include_evidence=true`.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import importlib
import uuid
from typing import Any, Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ... import modules
from ...config import settings
from ...i18n import gettext
from ...models import Asset, ComplianceFramework, Finding, OPEN_STATES, ThreatSource, User
from ...security import scope as team_scope
from ...security.deps import effective_permissions
from ...services import analytics, reporting
from .models import ReportSchedule, ReportSnapshot

UTC = dt.timezone.utc
FORMATS = ("pdf", "csv", "xlsx", "json", "docx")
MAX_SNAPSHOT_BYTES = 20 * 1024 * 1024


class ReportUnavailable(RuntimeError):
    """The report's data source is not available on this installation."""


class OwnerLostAccess(RuntimeError):
    """The schedule's owner may no longer read what it sends."""


@dataclasses.dataclass(frozen=True)
class ReportType:
    key: str
    permission: str
    modules: tuple[str, ...]
    data_sources: tuple[str, ...]
    build: Callable[[Session, uuid.UUID, dict], dict]
    tabulate: Callable[[dict], list[tuple[str, list[dict]]]]
    filters: tuple[str, ...] = ("days",)


def titles(locale: str | None) -> dict[str, tuple[str, str]]:
    """key -> (title, description), translated. Literals on purpose: the
    i18n test collects every gettext() source from the code."""
    return {
        "executive": (gettext("Executive security report", locale),
                      gettext("Exposure, top business risks, risk reduction, trends and compliance posture.", locale)),
        "vulnerability": (gettext("Vulnerability report", locale),
                          gettext("CVSS and EPSS distributions, KEV, weaknesses and the open findings.", locale)),
        "asset_exposure": (gettext("Asset exposure report", locale),
                           gettext("Every asset with its exposure, criticality and open risk.", locale)),
        "attack_surface": (gettext("Attack surface report", locale),
                           gettext("Internet-facing assets and the services and ports seen on them.", locale)),
        "attack_path": (gettext("Attack path report", locale),
                        gettext("Assets on attack paths, and which reach a crown jewel.", locale)),
        "threat_intelligence": (gettext("Threat intelligence report", locale),
                                gettext("Known-exploited and likely-exploited vulnerabilities in the estate and feed health.", locale)),
        "incident": (gettext("Incident report", locale),
                     gettext("Cases opened and closed, and time to close.", locale)),
        "sentinel_response": (gettext("Sentinel response report", locale),
                              gettext("Sentinel incidents and responses on the organization's assets.", locale)),
        "remediation_sla": (gettext("Remediation SLA report", locale),
                            gettext("SLA attainment by severity, breaches and time to remediate.", locale)),
        "compliance": (gettext("Compliance report", locale),
                       gettext("Assessed control positions, statement of applicability and the evidence relied on.", locale)),
        "risk_register": (gettext("Risk register report", locale),
                          gettext("Open business risks, treatment plans and accepted risks.", locale)),
    }


def section_labels(locale: str | None) -> dict[str, str]:
    return {
        "report": gettext("Report", locale), "generated_at": gettext("Generated at", locale),
        "data_sources": gettext("Data sources", locale), "scope": gettext("Scope", locale),
        "filters": gettext("Filters", locale),
        "whole_estate": gettext("Whole estate of the organization", locale),
    }


def _days(params: dict) -> int:
    return int(params.get("days") or 90)


def _since(params: dict) -> dt.datetime:
    return dt.datetime.now(UTC) - dt.timedelta(days=_days(params))


def _provider(module_key: str, path: str, fn: str):  # noqa: ANN202
    if module_key not in modules.registry() or not modules.is_enabled(module_key):
        return None
    try:
        return getattr(importlib.import_module(path), fn)
    except (ImportError, AttributeError):
        return None


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------
def b_executive(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    d = analytics.executive_dashboard(session, org_id, days=_days(params))
    out = {"executive": d, "top_risks": [], "compliance": []}
    if modules.is_enabled("risk_register"):
        from ...models.risk_register import OPEN_RISK_STATUSES, RiskEntry

        out["top_risks"] = [{"code": r.code, "title": r.title, "score": r.score, "band": r.band,
                             "treatment": r.treatment, "residual_score": r.residual_score}
                            for r in session.execute(select(RiskEntry).where(
                                RiskEntry.organization_id == org_id, RiskEntry.deleted_at.is_(None),
                                RiskEntry.status.in_(list(OPEN_RISK_STATUSES)))
                                .order_by(RiskEntry.score.desc().nullslast()).limit(10)).scalars()]
    if modules.is_enabled("grc"):
        from ..grc import service as grc

        out["compliance"] = [{k: r[k] for k in ("name", "version", "controls", "assessed",
                                                "claimed_implemented", "implemented_ratio",
                                                "controls_with_fresh_evidence")}
                             for r in grc.posture(session, org_id) if r["assessed"]]
    removed = session.execute(select(func.coalesce(func.sum(Finding.risk_score), 0)).where(
        Finding.organization_id == org_id, Finding.remediated_at >= _since(params))).scalar_one()
    out["risk_reduction"] = {"risk_points_remediated": round(float(removed or 0), 1),
                             "window_days": _days(params)}
    return out


def t_executive(data: dict) -> list[tuple[str, list[dict]]]:
    tabs = reporting.REPORTS["executive"].tabulate(data["executive"])
    tabs.insert(1, ("risk_reduction", [data["risk_reduction"]]))
    if data["top_risks"]:
        tabs.append(("top_business_risks", data["top_risks"]))
    if data["compliance"]:
        tabs.append(("compliance_posture", data["compliance"]))
    return tabs


def b_vulnerability(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    tech = analytics.technical_dashboard(session, org_id)
    reg = reporting.REPORTS["vulnerability-register"].build(session, org_id,
                                                            limit=int(params.get("limit") or 2000))
    rows = reg["findings"]
    if params.get("severity"):
        rows = [r for r in rows if r["severity"] == params["severity"]]
    if params.get("kev"):
        rows = [r for r in rows if r["kev"]]
    if params.get("environment"):
        rows = [r for r in rows if r["environment"] == params["environment"]]
    return {"technical": tech, "findings": rows, "truncated_at": reg.get("truncated_at")}


def t_vulnerability(data: dict) -> list[tuple[str, list[dict]]]:
    return reporting.REPORTS["technical"].tabulate(data["technical"]) + [("open_findings", data["findings"])]


def b_asset_exposure(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    reg = reporting.REPORTS["asset-register"].build(session, org_id)
    rows = reg["assets"]
    if params.get("exposure"):
        rows = [r for r in rows if r["exposure"] == params["exposure"]]
    rows.sort(key=lambda r: (r["max_risk_score"] or 0), reverse=True)
    by = {}
    for r in rows:
        by.setdefault(r["exposure"], {"exposure": r["exposure"], "assets": 0, "with_open_findings": 0})
        by[r["exposure"]]["assets"] += 1
        by[r["exposure"]]["with_open_findings"] += int(r["open_findings"] > 0)
    return {"by_exposure": list(by.values()), "assets": rows}


def t_asset_exposure(data: dict) -> list[tuple[str, list[dict]]]:
    return [("by_exposure", data["by_exposure"]), ("assets", data["assets"])]


def b_attack_surface(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    assets = session.execute(select(Asset).where(
        Asset.organization_id == org_id, Asset.deleted_at.is_(None), Asset.is_active.is_(True),
        Asset.exposure == "internet").order_by(Asset.name)).scalars().all()
    ids = [a.id for a in assets]
    services = session.execute(
        select(Finding.asset_id, Finding.port, Finding.protocol, func.count(Finding.id),
               func.max(Finding.risk_score))
        .where(Finding.organization_id == org_id, Finding.asset_id.in_(ids) if ids else False,
               Finding.state.in_(list(OPEN_STATES)), Finding.port.isnot(None))
        .group_by(Finding.asset_id, Finding.port, Finding.protocol)).all() if ids else []
    names = {a.id: a.name for a in assets}
    out = {"internet_facing_assets": [
        {"asset_id": str(a.id), "name": a.name, "hostname": a.hostname, "fqdn": a.fqdn,
         "ip_addresses": ", ".join(a.ip_addresses or []), "criticality": a.criticality}
        for a in assets],
        "exposed_services": [{"asset": names.get(aid), "port": port, "protocol": proto,
                              "open_findings": int(n), "max_risk_score": m}
                             for aid, port, proto, n, m in services]}
    fn = _provider("easm", "veyrs.features.easm.service", "surface_summary")
    if fn is not None:
        out["external_discovery"] = fn(session, org_id)
    return out


def t_attack_surface(data: dict) -> list[tuple[str, list[dict]]]:
    tabs = [("internet_facing_assets", data["internet_facing_assets"]),
            ("exposed_services", data["exposed_services"])]
    ext = data.get("external_discovery")
    if isinstance(ext, dict):
        tabs.append(("external_discovery", [{k: v for k, v in ext.items()
                                             if not isinstance(v, (list, dict))}]))
    return tabs


def b_attack_path(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    fn = _provider("attack_paths", "veyrs.features.attack_paths.service", "participation")
    if fn is None:
        raise ReportUnavailable("the Attack paths module is off or not available")
    assets = session.execute(select(Asset.id, Asset.name, Asset.criticality, Asset.exposure).where(
        Asset.organization_id == org_id, Asset.deleted_at.is_(None)).limit(5000)).all()
    part = fn(session, org_id, [a[0] for a in assets]) or {}
    rows = []
    for aid, name, crit, exp in assets:
        p = part.get(aid) or part.get(str(aid))
        if p and p.get("paths"):
            rows.append({"asset": name, "criticality": crit, "exposure": exp,
                         "paths": p.get("paths"), "to_crown_jewel": bool(p.get("to_crown_jewel")),
                         "max_score": p.get("max_score")})
    rows.sort(key=lambda r: (r["to_crown_jewel"], r["max_score"] or 0), reverse=True)
    return {"assets_on_paths": rows,
            "summary": {"assets_on_paths": len(rows),
                        "reaching_crown_jewel": sum(1 for r in rows if r["to_crown_jewel"])}}


def t_attack_path(data: dict) -> list[tuple[str, list[dict]]]:
    return [("summary", [data["summary"]]), ("assets_on_paths", data["assets_on_paths"])]


def b_threat_intel(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    since = _since(params)
    kev = session.execute(
        select(Finding.title, Finding.severity, Finding.state, Finding.detected_at, Asset.name)
        .join(Asset, Finding.asset_id == Asset.id)
        .where(Finding.organization_id == org_id, Finding.kev.is_(True),
               Finding.state.in_(list(OPEN_STATES))).order_by(Finding.detected_at.desc()).limit(500)).all()
    epss = session.execute(
        select(Finding.title, Finding.epss_score, Asset.name).join(Asset, Finding.asset_id == Asset.id)
        .where(Finding.organization_id == org_id, Finding.state.in_(list(OPEN_STATES)),
               Finding.epss_score >= 0.5).order_by(Finding.epss_score.desc()).limit(500)).all()
    sources = session.execute(select(ThreatSource).where(
        ThreatSource.organization_id == org_id)).scalars().all()
    new_kev = int(session.execute(select(func.count(Finding.id)).where(
        Finding.organization_id == org_id, Finding.kev.is_(True),
        Finding.detected_at >= since)).scalar_one() or 0)
    return {"summary": {"kev_open": len(kev), "kev_detected_in_window": new_kev,
                        "epss_50_open": len(epss), "threat_sources": len(sources)},
            "kev_open": [{"title": t, "severity": s, "state": st,
                          "detected_at": d.isoformat() if d else None, "asset": a}
                         for t, s, st, d, a in kev],
            "likely_exploited": [{"title": t, "epss": e, "asset": a} for t, e, a in epss],
            "sources": [{"name": getattr(s, "name", None), "enabled": s.is_enabled,
                         "last_polled_at": s.last_polled_at.isoformat() if s.last_polled_at else None}
                        for s in sources]}


def t_threat_intel(data: dict) -> list[tuple[str, list[dict]]]:
    return [("summary", [data["summary"]]), ("kev_open", data["kev_open"]),
            ("likely_exploited", data["likely_exploited"]), ("threat_sources", data["sources"])]


def b_incident(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    fn = _provider("cases", "veyrs.features.cases.service", "metrics")
    if fn is None:
        raise ReportUnavailable("the Cases module is off or does not expose metrics()")
    m = fn(session, org_id, days=_days(params))
    return {"metrics": {k: v for k, v in m.items() if not isinstance(v, (list, dict))},
            "by_severity": [{"severity": k, "cases": v} for k, v in (m.get("by_severity") or {}).items()]}


def t_incident(data: dict) -> list[tuple[str, list[dict]]]:
    return [("metrics", [data["metrics"]]), ("by_severity", data["by_severity"])]


def b_sentinel(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    fn = _provider("sentinel", "veyrs.features.sentinel.service", "incidents_for_assets")
    if fn is None:
        raise ReportUnavailable("the Sentinel module is off")
    assets = dict(session.execute(select(Asset.id, Asset.name).where(
        Asset.organization_id == org_id, Asset.deleted_at.is_(None)).limit(5000)).all())
    by = fn(session, org_id, list(assets)) or {}
    rows = [{"asset": assets.get(aid if not isinstance(aid, str) else uuid.UUID(aid)),
             **{k: v for k, v in inc.items() if not isinstance(v, (list, dict))}}
            for aid, incs in by.items() for inc in incs or []]
    return {"incidents": rows, "summary": {"incidents": len(rows), "assets_affected": len(by)}}


def t_sentinel(data: dict) -> list[tuple[str, list[dict]]]:
    return [("summary", [data["summary"]]), ("incidents", data["incidents"])]


def b_sla(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    sla = analytics.sla_report(session, org_id, days=_days(params))
    mttr = analytics.mttr(session, org_id, days=_days(params))
    breached = session.execute(
        select(Finding.title, Finding.severity, Finding.sla_due_at, Finding.state, Asset.name)
        .join(Asset, Finding.asset_id == Asset.id)
        .where(Finding.organization_id == org_id, Finding.sla_breached.is_(True),
               Finding.state.in_(list(OPEN_STATES))).order_by(Finding.sla_due_at).limit(1000)).all()
    return {"sla": sla, "mttr": mttr,
            "breached_open": [{"title": t, "severity": s, "due": d.isoformat() if d else None,
                               "state": st, "asset": a} for t, s, d, st, a in breached]}


def t_sla(data: dict) -> list[tuple[str, list[dict]]]:
    return reporting.REPORTS["sla"].tabulate(data["sla"]) + [
        ("mttr_by_severity", [{"severity": k, **v} for k, v in data["mttr"]["by_severity"].items()]),
        ("breached_open", data["breached_open"])]


def b_compliance(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    fid = params.get("framework_id")
    framework = None
    if fid:
        framework = session.get(ComplianceFramework, uuid.UUID(str(fid)))
        if framework is None or framework.organization_id not in (None, org_id):
            raise ValueError("framework not found")
    if not modules.is_enabled("grc"):
        if framework is None:
            raise ValueError("the compliance report needs framework_id while the GRC module is off")
        from ...services import compliance as core

        return {"coverage": core.coverage(session, org_id, framework), "mode": "core"}
    from ..grc import assessments, service as grc

    out: dict[str, Any] = {"mode": "grc", "posture": grc.posture(session, org_id,
                                                                [framework.id] if framework else None)}
    evidence_rows: list[dict] = []
    if framework is not None:
        aid = params.get("assessment_id")
        assessment = assessments.get_assessment(session, org_id, uuid.UUID(str(aid))) if aid else None
        out["soa"] = assessments.statement_of_applicability(session, org_id, framework, assessment,
                                                            with_evidence=False)
        from ...models import ComplianceControl

        for c in session.execute(select(ComplianceControl).where(
                ComplianceControl.framework_id == framework.id)).scalars():
            for e in grc.evidence_for_control(session, org_id, c, include_mapped=False, limit=20):
                row = {"control": c.ref, **{k: e[k] for k in ("id", "kind", "title", "source", "assessment",
                                                             "collected_at", "valid_until", "fresh",
                                                             "content_hash")}}
                if params.get("include_evidence"):
                    row["measurement"] = e["measurement"]
                    row["query"] = e["query"]
                evidence_rows.append(row)
    out["evidence"] = evidence_rows
    out["note"] = ("Statuses are the organization's own assessed claims; automatic evidence is a "
                   "measurement. VEYRS does not state conformance.")
    return out


def t_compliance(data: dict) -> list[tuple[str, list[dict]]]:
    if data.get("mode") == "core":
        return reporting.REPORTS["compliance"].tabulate(data["coverage"])
    tabs = [("posture", [{k: v for k, v in r.items() if k not in ("counts", "disclaimer")}
                         for r in data["posture"]])]
    if data.get("soa"):
        tabs.append(("statement_of_applicability", data["soa"]["controls"]))
    tabs.append(("evidence_attachments", [{k: v for k, v in r.items() if k not in ("measurement",)}
                                          for r in data["evidence"]]))
    return tabs


def b_risk_register(session: Session, org_id: uuid.UUID, params: dict) -> dict:
    from ...models.engagement import RiskAcceptance
    from ...models.risk_register import RiskEntry
    from ...services import risk_register

    risks = session.execute(select(RiskEntry).where(
        RiskEntry.organization_id == org_id, RiskEntry.deleted_at.is_(None))
        .order_by(RiskEntry.score.desc().nullslast())).scalars().all()
    out = {"summary": {k: v for k, v in risk_register.summary(session, org_id).items()
                       if not isinstance(v, (dict, list))},
           "risks": [{"code": r.code, "title": r.title, "status": r.status, "category": r.category,
                      "treatment": r.treatment, "score": r.score, "band": r.band,
                      "residual_score": r.residual_score,
                      "review_due_at": r.review_due_at.isoformat() if r.review_due_at else None}
                     for r in risks],
           "acceptances": [{"name": a.name, "decision": a.decision, "state": a.state,
                            "expires_on": a.expires_on.isoformat() if a.expires_on else None}
                           for a in session.execute(select(RiskAcceptance).where(
                               RiskAcceptance.organization_id == org_id)).scalars()],
           "treatment_plans": []}
    if modules.is_enabled("grc"):
        from ..grc import governance
        from ..grc.models import GrcTreatmentPlan

        codes = {r.id: r.code for r in risks}
        out["treatment_plans"] = [{**{k: v for k, v in governance.plan_dict(p).items()
                                      if k not in ("actions", "control_ids")},
                                   "risk": codes.get(p.risk_id)}
                                  for p in session.execute(select(GrcTreatmentPlan).where(
                                      GrcTreatmentPlan.organization_id == org_id)).scalars()]
    return out


def t_risk_register(data: dict) -> list[tuple[str, list[dict]]]:
    tabs = [("summary", [data["summary"]]), ("risks", data["risks"]),
            ("acceptances", data["acceptances"])]
    if data["treatment_plans"]:
        tabs.append(("treatment_plans", data["treatment_plans"]))
    return tabs


TYPES: dict[str, ReportType] = {t.key: t for t in (
    ReportType("executive", "report:read", (), ("findings", "assets", "risk score history",
               "risk register", "grc posture"), b_executive, t_executive),
    ReportType("vulnerability", "finding:read", (), ("findings", "assets", "CVE catalogue"),
               b_vulnerability, t_vulnerability, ("days", "severity", "kev", "environment", "limit")),
    ReportType("asset_exposure", "asset:read", (), ("assets", "findings"), b_asset_exposure,
               t_asset_exposure, ("exposure",)),
    ReportType("attack_surface", "asset:read", (), ("assets (exposure=internet)",
               "findings (port/protocol)", "EASM discovery when on"), b_attack_surface, t_attack_surface),
    ReportType("attack_path", "attackpath:read", ("attack_paths",), ("assets",
               "attack_paths.participation()"), b_attack_path, t_attack_path),
    ReportType("threat_intelligence", "intel:read", (), ("findings (KEV, EPSS)", "threat sources"),
               b_threat_intel, t_threat_intel),
    ReportType("incident", "case:read", ("cases",), ("cases.metrics()",), b_incident, t_incident),
    ReportType("sentinel_response", "sentinel:read", ("sentinel",),
               ("assets", "sentinel.incidents_for_assets()"), b_sentinel, t_sentinel),
    ReportType("remediation_sla", "sla:read", (), ("findings", "SLA policies"), b_sla, t_sla),
    ReportType("compliance", "compliance:read", ("compliance",), ("compliance frameworks and "
               "controls", "implementations", "grc assessments and evidence"), b_compliance,
               t_compliance, ("framework_id", "assessment_id", "include_evidence")),
    ReportType("risk_register", "riskregister:read", ("risk_register",), ("risk register",
               "risk acceptances", "grc treatment plans"), b_risk_register, t_risk_register),
)}


def offered(principal, locale: str | None) -> list[dict]:  # noqa: ANN001
    labels = titles(locale)
    out = []
    for t in TYPES.values():
        if not all(m in modules.registry() and modules.is_enabled(m) for m in t.modules):
            continue
        title, desc = labels[t.key]
        out.append({"key": t.key, "title": title, "description": desc, "formats": list(FORMATS),
                    "filters": list(t.filters), "data_sources": list(t.data_sources),
                    "available": principal.can(t.permission), "permission": t.permission})
    return out


def is_offered(key: str) -> bool:
    t = TYPES.get(key)
    return t is not None and all(m in modules.registry() and modules.is_enabled(m) for m in t.modules)


def clean(t: ReportType, params: dict[str, Any]) -> dict[str, Any]:
    allowed = set(t.filters) | {"days"}
    unknown = set(params) - allowed
    if unknown:
        raise ValueError(f"unknown filter(s) {sorted(unknown)} for {t.key}; allowed {sorted(allowed)}")
    out = {k: v for k, v in params.items() if v not in (None, "")}
    if "days" in out:
        out["days"] = int(out["days"])
        if not 1 <= out["days"] <= 730:
            raise ValueError("days must be between 1 and 730")
    if "limit" in out:
        out["limit"] = max(1, min(20000, int(out["limit"])))
    for flag in ("kev", "include_evidence"):
        if flag in out:
            out[flag] = str(out[flag]).lower() in ("1", "true", "yes", "on")
    return out


def build(session: Session, org_id: uuid.UUID, key: str, params: dict, *, locale: str | None,
          actor_label: str) -> dict:
    t = TYPES[key]
    params = clean(t, params)
    data = t.build(session, org_id, params)
    title, description = titles(locale)[key]
    labels = section_labels(locale)
    prov = reporting.provenance_for(session, org_id, f"report-{key}", title, params)
    prov.update({"description": description, "data_sources": ", ".join(t.data_sources),
                 "scope": labels["whole_estate"],
                 "filters": ", ".join(f"{k}={v}" for k, v in sorted(params.items())) or "-",
                 "requested_by": actor_label})
    return {"provenance": prov, "data": data, "labels": labels}


def render(session: Session, org_id: uuid.UUID, key: str, fmt: str, params: dict, *,
           locale: str | None, actor_label: str) -> tuple[bytes, str, str, dict]:
    if fmt not in FORMATS:
        raise ValueError(f"format must be one of {list(FORMATS)}")
    report = build(session, org_id, key, params, locale=locale, actor_label=actor_label)
    tables = [] if fmt == "json" else TYPES[key].tabulate(report["data"])
    payload, ctype, filename = reporting.render_document(
        report, tables, fmt, slug=f"report-{key}", title=report["provenance"]["title"])
    return payload, ctype, filename, report


# ---------------------------------------------------------------------------
# Cron (five fields, UTC)
# ---------------------------------------------------------------------------
_BOUNDS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))


def _field(text: str, lo: int, hi: int) -> set[int]:
    out: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            raise ValueError("empty cron field")
        rng, _, step_s = part.partition("/")
        step = int(step_s) if step_s else 1
        if step < 1:
            raise ValueError("cron step must be >= 1")
        if rng == "*":
            a, b = lo, hi
        elif "-" in rng:
            a, b = (int(x) for x in rng.split("-", 1))
        else:
            a = b = int(rng)
        if a < lo or b > hi or a > b:
            raise ValueError(f"cron value {part!r} outside {lo}-{hi}")
        out.update(range(a, b + 1, step))
    return out


def parse_cron(expr: str) -> tuple[set[int], ...]:
    fields = expr.split()
    if len(fields) != 5:
        raise ValueError("cron needs five fields: minute hour day-of-month month day-of-week")
    try:
        parsed = tuple(_field(f, lo, hi) for f, (lo, hi) in zip(fields, _BOUNDS))
    except ValueError as exc:
        raise ValueError(f"invalid cron expression: {exc}") from None
    dow = {0 if d == 7 else d for d in parsed[4]}
    return parsed[0], parsed[1], parsed[2], parsed[3], dow, (fields[2] != "*", fields[4] != "*")


def next_run(expr: str, after: dt.datetime) -> dt.datetime:
    minutes, hours, doms, months, dows, (dom_set, dow_set) = parse_cron(expr)
    t = (after.astimezone(UTC) + dt.timedelta(minutes=1)).replace(second=0, microsecond=0)
    for _ in range(366 * 5):
        day_ok = t.month in months and (
            (t.day in doms or t.isoweekday() % 7 in dows) if dom_set and dow_set
            else (t.day in doms if dom_set else True) and (t.isoweekday() % 7 in dows if dow_set else True))
        if day_ok:
            for h in sorted(hours):
                if h < t.hour:
                    continue
                for m in sorted(minutes):
                    if h == t.hour and m < t.minute:
                        continue
                    return t.replace(hour=h, minute=m)
        t = (t + dt.timedelta(days=1)).replace(hour=0, minute=0)
    raise ValueError("the cron expression never fires")


# ---------------------------------------------------------------------------
# Schedules and history
# ---------------------------------------------------------------------------
def store_snapshot(session: Session, org_id: uuid.UUID, *, key: str, fmt: str, params: dict,
                   payload: bytes | None, title: str, actor_label: str,
                   schedule_id: uuid.UUID | None = None, status: str = "ok",
                   error: str | None = None) -> ReportSnapshot:
    too_big = payload is not None and len(payload) > MAX_SNAPSHOT_BYTES
    snap = ReportSnapshot(
        organization_id=org_id, schedule_id=schedule_id, report_type=key, title=title[:300],
        format=fmt, params=params, data_sources=list(TYPES[key].data_sources),
        generated_by_label=actor_label, status="too_large" if too_big else status, error=error,
        sha256=hashlib.sha256(payload).hexdigest() if payload else None,
        size_bytes=len(payload) if payload else 0, content=None if too_big else payload)
    session.add(snap)
    session.flush()
    return snap


def _check_owner(session: Session, owner: User, key: str) -> None:
    """The route checks this when a schedule is created; roles change afterwards."""
    if owner.is_superuser:
        return
    held = effective_permissions(session, owner)
    missing = sorted({"report:read", TYPES[key].permission} - held)
    if missing:
        raise OwnerLostAccess(f"paused: {owner.email} no longer holds {', '.join(missing)}. Give it back "
                              "and resume the schedule, or create it again from another account.")
    if team_scope.resolve_for_user(session, owner.id, owner.organization_id).restricted:
        raise OwnerLostAccess(f"paused: {owner.email} is limited to some teams now, and a report covers "
                              "the whole estate. Create the schedule again from another account.")


def run_schedule(session: Session, schedule: ReportSchedule, *, now: dt.datetime | None = None) -> ReportSnapshot:
    from ...services import notifications

    org_id = schedule.organization_id
    now = now or dt.datetime.now(UTC)
    owner = session.get(User, schedule.owner_id) if schedule.owner_id else None
    locale = getattr(owner, "locale", None)
    try:
        if not is_offered(schedule.report_type):
            raise ReportUnavailable("the report's module is off")
        if owner is not None:
            _check_owner(session, owner, schedule.report_type)
        payload, _, _, report = render(session, org_id, schedule.report_type, schedule.format,
                                       schedule.params or {}, locale=locale,
                                       actor_label=f"schedule {schedule.name}")
        snap = store_snapshot(session, org_id, key=schedule.report_type, fmt=schedule.format,
                              params=schedule.params or {}, payload=payload,
                              title=report["provenance"]["title"], actor_label=f"schedule {schedule.name}",
                              schedule_id=schedule.id)
        users = [u for u in session.execute(select(User).where(
            User.organization_id == org_id, User.is_active.is_(True), User.deleted_at.is_(None),
            User.id.in_([uuid.UUID(x) for x in schedule.recipient_user_ids or []]))).scalars()]
        # `snapshot_id` is what the e-mail transport attaches (0.86.0): the
        # recipient gets the file itself, not only a link behind a login.
        created = notifications.queue(session, org_id, "report.scheduled", {
            "title": report["provenance"]["title"], "schedule": schedule.name,
            "format": schedule.format, "generated_at": report["provenance"]["generated_at"],
            "sha256": snap.sha256, "snapshot_id": str(snap.id),
            "link": f"/#/report-schedule?snapshot={snap.id}"},
            users=users)
        snap.delivered = len(created)
        if settings.smtp_host and settings.notify_email_enabled:
            # Sent now rather than at the next hourly tick: a report scheduled
            # for 07:00 that arrives at 07:55 is a schedule nobody trusts.
            notifications.dispatch(session, org_id)
        schedule.last_status, schedule.last_error = "ok", None
    except Exception as exc:  # noqa: BLE001 - recorded, the next run still happens
        session.rollback()
        snap = store_snapshot(session, org_id, key=schedule.report_type, fmt=schedule.format,
                              params=schedule.params or {}, payload=None, title=schedule.name,
                              actor_label=f"schedule {schedule.name}", schedule_id=schedule.id,
                              status="failed", error=(str(exc) if isinstance(exc, OwnerLostAccess)
                                                      else f"{type(exc).__name__}: {exc}")[:2000])
        schedule = session.get(ReportSchedule, schedule.id)
        if isinstance(exc, OwnerLostAccess):
            schedule.enabled = False
        schedule.last_status, schedule.last_error = "failed", snap.error
    schedule.last_run_at = now
    schedule.next_run_at = next_run(schedule.cron, now)
    session.flush()
    return snap


def snapshot_dict(s: ReportSnapshot) -> dict[str, Any]:
    return {"id": str(s.id), "schedule_id": str(s.schedule_id) if s.schedule_id else None,
            "report_type": s.report_type, "title": s.title, "format": s.format, "params": s.params,
            "data_sources": s.data_sources, "generated_at": s.generated_at.isoformat(),
            "generated_by_label": s.generated_by_label, "status": s.status, "error": s.error,
            "delivered": s.delivered, "sha256": s.sha256, "size_bytes": s.size_bytes,
            "downloadable": s.content is not None}


def schedule_dict(s: ReportSchedule) -> dict[str, Any]:
    return {"id": str(s.id), "name": s.name, "report_type": s.report_type, "format": s.format,
            "params": s.params, "cron": s.cron, "recipient_user_ids": list(s.recipient_user_ids or []),
            "enabled": s.enabled, "next_run_at": s.next_run_at.isoformat() if s.next_run_at else None,
            "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None,
            "last_status": s.last_status, "last_error": s.last_error,
            "created_by_label": s.created_by_label}
