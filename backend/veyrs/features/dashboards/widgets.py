"""The widget registry: every widget is a server-side query plus a renderer type.

A widget declares what it needs (permission, modules that must be on) and
whether its data has a team dimension. Its query returns plain JSON for one
of a closed set of renderers the console draws with the existing chart
helpers (kpi, donut, histogram, bars, trend, flow, ranked, table, meter).

Rules:

* **Real data only.** Every figure is computed from VEYRS tables (or a
  module's public function) at request time; nothing is sampled or invented.
* **Team scope.** `team_scoped=True` widgets apply the caller's TeamScope to
  every finding/asset predicate. A widget whose data has no team dimension
  answers `status: restricted` to a team-restricted caller instead of an
  estate figure.
* **Module off = hidden.** A widget whose module is off is not offered and
  its data endpoint answers `status: unavailable`.
* **Period over period.** Widgets with `compare=True` return `previous`,
  computed over the window of the same length immediately before.
* **Drill-down.** `drill` is a console route with filters (`#/findings?...`)
  that lists the records behind the number.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import uuid
from typing import Any, Callable

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from ... import modules
from ...i18n import N_, gettext, normalize
from ...models import Asset, Finding
from ...security import scope as team_scope
from ...services import analytics

UTC = dt.timezone.utc
RENDERERS = ("kpi", "donut", "histogram", "bars", "trend", "flow", "ranked", "table", "meter")
SEVERITIES = ("critical", "high", "medium", "low", "informational")


@dataclasses.dataclass(frozen=True)
class Param:
    name: str
    kind: str                       # int | choice
    default: Any
    choices: tuple = ()
    minimum: int | None = None
    maximum: int | None = None


@dataclasses.dataclass(frozen=True)
class Window:
    start: dt.datetime
    end: dt.datetime

    @property
    def days(self) -> int:
        return max(1, round((self.end - self.start).total_seconds() / 86400))

    def previous(self) -> "Window":
        span = self.end - self.start
        return Window(self.start - span, self.start)


@dataclasses.dataclass(frozen=True)
class Ctx:
    session: Session
    org_id: uuid.UUID
    scope: Any                      # security.scope.TeamScope
    window: Window
    params: dict[str, Any]


@dataclasses.dataclass(frozen=True)
class WidgetSpec:
    key: str
    title: str
    description: str
    renderer: str
    category: str                   # posture | secops | vulnerability | risk | executive | compliance
    query: Callable[[Ctx], dict]
    permission: str = "dashboard:read"
    modules: tuple[str, ...] = ()
    team_scoped: bool = True
    compare: bool = False
    params: tuple[Param, ...] = ()
    drill: str | None = None
    #: Data permission the figures come from, in addition to dashboard:read.
    data_permission: str | None = "finding:read"

    def public(self) -> dict[str, Any]:
        return {"key": self.key, "title": self.title, "description": self.description,
                "renderer": self.renderer, "category": self.category,
                "modules": list(self.modules), "team_scoped": self.team_scoped,
                "compare": self.compare, "drill": self.drill,
                "params": [dataclasses.asdict(p) | {"choices": list(p.choices)} for p in self.params]}


def _f(ctx: Ctx, stmt):  # noqa: ANN001, ANN202
    """Tenant + team scope on a Finding select."""
    return team_scope.findings(stmt.where(analytics.without_accepted(
        Finding.organization_id == ctx.org_id)), ctx.scope)


def _a(ctx: Ctx, stmt):  # noqa: ANN001, ANN202
    return team_scope.assets(stmt.where(Asset.organization_id == ctx.org_id,
                                        Asset.deleted_at.is_(None)), ctx.scope)


def _n(session: Session, stmt) -> int:  # noqa: ANN001
    return int(session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one() or 0)


def _open(stmt):  # noqa: ANN001, ANN202
    return stmt.where(Finding.state.in_(analytics.open_states()))


# ---------------------------------------------------------------------------
# Vulnerability management
# ---------------------------------------------------------------------------
def _open_at(ctx: Ctx, stmt, at: dt.datetime):  # noqa: ANN001, ANN202
    """Findings that were open at moment `at` (reconstructed from the lifecycle
    timestamps, so a previous window is measured, not guessed)."""
    # Same meaning as the core's OPEN_STATES (a remediated finding stays open
    # until verified), reconstructed at `at` from detected_at / closed_at.
    return _f(ctx, stmt).where(
        Finding.detected_at < at,
        (Finding.closed_at.is_(None)) | (Finding.closed_at >= at),
        (Finding.state.in_(analytics.open_states())) | (Finding.closed_at.isnot(None)))


def q_open_findings(ctx: Ctx) -> dict:
    now = _n(ctx.session, _open_at(ctx, select(Finding.id), ctx.window.end))
    detected = _n(ctx.session, _f(ctx, select(Finding.id)).where(
        Finding.detected_at >= ctx.window.start, Finding.detected_at < ctx.window.end))
    remediated = _n(ctx.session, _f(ctx, select(Finding.id)).where(
        Finding.remediated_at >= ctx.window.start, Finding.remediated_at < ctx.window.end))
    accepted = analytics.accepted_in_view(ctx.session, ctx.org_id, scope=ctx.scope)
    return {"value": now, "good_when": "down", "basis": "open at the end of the window",
            "hint": f"{detected} detected, {remediated} remediated in {ctx.window.days} days"
                    + (f"; {accepted} with accepted risk" if accepted else ""),
            "window": {"detected": detected, "remediated": remediated}}


def q_detected_in_window(ctx: Ctx) -> dict:
    n = _n(ctx.session, _f(ctx, select(Finding.id)).where(
        Finding.detected_at >= ctx.window.start, Finding.detected_at < ctx.window.end))
    return {"value": n, "good_when": "down", "hint": f"new findings in {ctx.window.days} days"}


def q_severity(ctx: Ctx) -> dict:
    rows = ctx.session.execute(_open(_f(ctx, select(Finding.severity, func.count(Finding.id))))
                               .group_by(Finding.severity)).all()
    got = {(s or "informational"): n for s, n in rows}
    return {"series": {s: int(got.get(s, 0)) for s in SEVERITIES}, "order": list(SEVERITIES),
            "drill_param": "severity"}


def _bands(ctx: Ctx, column, bands: list[tuple[str, float, float]]) -> dict:  # noqa: ANN001
    values = [v for (v,) in ctx.session.execute(_open(_f(ctx, select(column)))
                                                .where(column.isnot(None))).all()]
    out = {label: 0 for label, _, _ in bands}
    for v in values:
        for label, lo, hi in bands:
            if lo <= float(v) < hi or (hi >= 10 and float(v) == hi):
                out[label] += 1
                break
    return {"series": out, "sample": len(values), "unscored": _n(
        ctx.session, _open(_f(ctx, select(Finding.id))).where(column.is_(None)))}


def q_cvss(ctx: Ctx) -> dict:
    return _bands(ctx, Finding.cvss_score, [(f"{i}-{i + 1}", i, i + 1) for i in range(10)])


def q_epss(ctx: Ctx) -> dict:
    return _bands(ctx, Finding.epss_score, [("<1%", 0, 0.01), ("1-10%", 0.01, 0.1),
                                            ("10-50%", 0.1, 0.5), ("50-90%", 0.5, 0.9),
                                            (">=90%", 0.9, 1.0001)])


def q_kev_open(ctx: Ctx) -> dict:
    n = _n(ctx.session, _open_at(ctx, select(Finding.id), ctx.window.end).where(Finding.kev.is_(True)))
    overdue = _n(ctx.session, _open(_f(ctx, select(Finding.id))).where(
        Finding.kev.is_(True), Finding.sla_breached.is_(True)))
    new = _n(ctx.session, _f(ctx, select(Finding.id)).where(
        Finding.kev.is_(True), Finding.detected_at >= ctx.window.start,
        Finding.detected_at < ctx.window.end))
    return {"value": n, "good_when": "down", "tone": "crit" if overdue else ("warn" if n else ""),
            "hint": f"{overdue} past SLA; {new} new in {ctx.window.days} days", "window": {"new": new}}


def q_flow(ctx: Ctx) -> dict:
    buckets = int(ctx.params.get("buckets") or 12)
    return {"points": analytics.finding_trend(ctx.session, ctx.org_id, days=ctx.window.days,
                                              buckets=buckets, scope=ctx.scope)}


def q_risk_trend(ctx: Ctx) -> dict:
    buckets = int(ctx.params.get("buckets") or 12)
    return {"points": analytics.risk_trend(ctx.session, ctx.org_id, days=ctx.window.days,
                                           buckets=buckets, scope=ctx.scope)}


def q_sla(ctx: Ctx) -> dict:
    # (0.85.2) per severity: the SLA clock depends on it, and so does where the
    # late findings sit; the overall figures are the sum of the rows.
    rows = ctx.session.execute(_f(ctx, select(
        Finding.severity, func.count(), func.count().filter(Finding.sla_breached.is_(True))
    )).where(Finding.sla_due_at.isnot(None), Finding.detected_at >= ctx.window.start,
             Finding.detected_at < ctx.window.end).group_by(Finding.severity)).all()
    by: dict[str, list[int]] = {}
    for sev, n, late in rows:
        acc = by.setdefault(sev if sev in SEVERITIES else "unrated", [0, 0])
        acc[0] += int(n)
        acc[1] += int(late or 0)
    total = sum(t for t, _ in by.values())
    breached = sum(b for _, b in by.values())
    return {"ratio": round((total - breached) / total, 4) if total else None, "target": 0.9,
            "value": total - breached, "total": total, "breached": breached,
            "by_severity": [{"severity": k, "total": by[k][0], "breached": by[k][1]}
                            for k in (*SEVERITIES, "unrated") if k in by],
            "hint": f"{total - breached} of {total} findings with an SLA inside it"}


def q_mttr(ctx: Ctx) -> dict:
    rows = ctx.session.execute(_f(ctx, select(Finding.detected_at, Finding.remediated_at)).where(
        Finding.remediated_at >= ctx.window.start, Finding.remediated_at < ctx.window.end,
        Finding.detected_at.isnot(None))).all()
    hours = [max(0.0, (r - d).total_seconds() / 3600) for d, r in rows]
    return {"value": round(sum(hours) / len(hours), 1) if hours else None, "unit": "h",
            "good_when": "down", "sample": len(hours),
            "hint": f"mean detected-to-remediated over {len(hours)} finding(s)"}


def q_top_assets(ctx: Ctx) -> dict:
    rows = analytics.top_assets(ctx.session, ctx.org_id, limit=int(ctx.params.get("limit") or 8),
                                scope=ctx.scope)
    return {"rows": [{"label": r.get("name") or r.get("asset") or "?", "value": r.get("max_risk_score")
                      or 0,
                      "id": r.get("asset_id") or r.get("id"), "detail": r} for r in rows],
            "value_label": "max risk"}


def q_top_products(ctx: Ctx) -> dict:
    rows = analytics.top_products(ctx.session, ctx.org_id, limit=int(ctx.params.get("limit") or 8),
                                  scope=ctx.scope)
    return {"rows": [{"label": " ".join(x for x in (r.get("vendor"), r.get("product") or r.get("name")) if x)
                      or "?", "value": r.get("open_findings") or r.get("findings") or 0, "detail": r}
                     for r in rows], "value_label": "open findings"}


def q_top_cwe(ctx: Ctx) -> dict:
    rows = analytics.top_cwe(ctx.session, ctx.org_id, limit=int(ctx.params.get("limit") or 8),
                             scope=ctx.scope)
    return {"rows": [{"label": r.get("cwe") or "?", "value": r.get("open_findings") or 0,
                      "detail": r} for r in rows], "value_label": "open findings"}


# ---------------------------------------------------------------------------
# Exposure / risk
# ---------------------------------------------------------------------------
def q_internet_exposure(ctx: Ctx) -> dict:
    exposed = _n(ctx.session, _a(ctx, select(Asset.id)).where(Asset.exposure == "internet",
                                                               Asset.is_active.is_(True)))
    with_crit = _n(ctx.session, _open(_f(ctx, select(Finding.asset_id).distinct()
                                         .join(Asset, Finding.asset_id == Asset.id)))
                   .where(Asset.exposure == "internet",
                          Finding.severity.in_(("critical", "high"))))
    return {"value": with_crit, "good_when": "down", "tone": "warn" if with_crit else "",
            "hint": f"of {exposed} internet-facing assets carry open critical/high findings"}


def q_critical_assets(ctx: Ctx) -> dict:
    stmt = (select(Asset.id, Asset.name, Asset.exposure, func.count(Finding.id),
                   func.max(Finding.risk_score))
            .join(Finding, and_(Finding.asset_id == Asset.id,
                                Finding.state.in_(analytics.open_states())), isouter=True)
            .where(Asset.criticality == "critical", Asset.is_active.is_(True))
            .group_by(Asset.id, Asset.name, Asset.exposure)
            .order_by(func.max(Finding.risk_score).desc().nullslast()).limit(int(ctx.params.get("limit") or 10)))
    rows = ctx.session.execute(_a(ctx, stmt)).all()
    return {"columns": [{"key": "name", "label": N_("Asset"), "data": True},
                        {"key": "exposure", "label": N_("Exposure")},
                        {"key": "open_findings", "label": N_("Open findings"), "num": True},
                        {"key": "max_risk", "label": N_("Max risk"), "num": True}],
            "rows": [{"id": str(i), "name": n, "exposure": e, "open_findings": int(c or 0),
                      "max_risk": round(float(m), 1) if m is not None else None}
                     for i, n, e, c, m in rows], "drill_row": "#/assets/{id}"}


def q_risk_reduction(ctx: Ctx) -> dict:
    removed = ctx.session.execute(_f(ctx, select(func.coalesce(func.sum(Finding.risk_score), 0))).where(
        Finding.remediated_at >= ctx.window.start, Finding.remediated_at < ctx.window.end)).scalar_one()
    added = ctx.session.execute(_f(ctx, select(func.coalesce(func.sum(Finding.risk_score), 0))).where(
        Finding.detected_at >= ctx.window.start, Finding.detected_at < ctx.window.end)).scalar_one()
    net = float(removed or 0) - float(added or 0)
    return {"value": round(float(removed or 0), 1), "good_when": "up",
            "hint": f"risk points remediated; {round(float(added or 0), 1)} arrived (net {net:+.1f})",
            "window": {"removed": float(removed or 0), "added": float(added or 0)}}


def q_exposure_score(ctx: Ctx) -> dict:
    avg = ctx.session.execute(_open(_f(ctx, select(func.avg(Finding.risk_score))))
                              .where(Finding.risk_score.isnot(None))).scalar_one()
    return {"value": round(float(avg), 1) if avg is not None else None, "good_when": "down",
            "hint": "average VEYRS risk (0-100) of open findings"}


def q_environment(ctx: Ctx) -> dict:
    rows = analytics.by_environment(ctx.session, ctx.org_id, scope=ctx.scope)
    return {"rows": [{"label": r.get("environment") or "?", "value": r.get("open_findings") or 0,
                      "detail": r} for r in rows],
            "value_label": "open findings"}


def q_register(ctx: Ctx) -> dict:
    from ...services import risk_register

    s = risk_register.summary(ctx.session, ctx.org_id)
    return {"series": s.get("by_band") or {}, "order": ["critical", "high", "medium", "low"],
            "summary": {k: v for k, v in s.items() if not isinstance(v, (dict, list))}}


def q_top_register_risks(ctx: Ctx) -> dict:
    from ...models.risk_register import OPEN_RISK_STATUSES, RiskEntry

    rows = ctx.session.execute(select(RiskEntry).where(
        RiskEntry.organization_id == ctx.org_id, RiskEntry.deleted_at.is_(None),
        RiskEntry.status.in_(list(OPEN_RISK_STATUSES)))
        .order_by(RiskEntry.score.desc().nullslast()).limit(int(ctx.params.get("limit") or 8))).scalars()
    return {"columns": [{"key": "code", "label": N_("Code")}, {"key": "title", "label": N_("Title"), "data": True},
                        {"key": "band", "label": N_("Band")}, {"key": "treatment", "label": N_("Treatment")},
                        {"key": "score", "label": N_("Score"), "num": True},
                        {"key": "residual_score", "label": N_("Residual"), "num": True}],
            "rows": [{"id": str(r.id), "code": r.code, "title": r.title, "band": r.band,
                      "treatment": r.treatment, "score": r.score, "residual_score": r.residual_score}
                     for r in rows], "drill_row": "#/risks/{id}"}


def q_acceptances(ctx: Ctx) -> dict:
    # Findings, not acceptance records: a risk accepted on the finding or on the
    # CVE has no formal record and used to be missing here.
    r = analytics.accepted_risk(ctx.session, ctx.org_id, scope=ctx.scope)
    return {"value": r["assets"], "good_when": "down", "tone": "warn" if r["expiring_30d"] else "",
            "hint": f"{r['findings']} findings, {r['expiring_30d']} up for review within 30 days"}


# ---------------------------------------------------------------------------
# Compliance (grc module)
# ---------------------------------------------------------------------------
def q_compliance_posture(ctx: Ctx) -> dict:
    from ..grc import service as grc

    rows = [r for r in grc.posture(ctx.session, ctx.org_id) if r["assessed"]]
    rows.sort(key=lambda r: r["assessed"], reverse=True)
    return {"columns": [{"key": "name", "label": N_("Framework"), "data": True},
                        {"key": "assessed", "label": N_("Assessed"), "num": True},
                        {"key": "controls", "label": N_("Controls"), "num": True},
                        {"key": "implemented_ratio", "label": N_("Claimed implemented"), "num": True, "pct": True},
                        {"key": "controls_with_fresh_evidence", "label": N_("With fresh evidence"), "num": True}],
            "rows": [{**r, "name": f"{r['name']} {r['version']}"} for r in rows[:8]],
            "note": "Claims are the organization's own assessment results, not a conformance grade.",
            "drill_row": "#/grc?framework={framework_id}"}


# ---------------------------------------------------------------------------
# Security operations (events / xdr; detection, cases, sentinel via providers)
# ---------------------------------------------------------------------------
def q_event_volume(ctx: Ctx) -> dict:
    from ..events import vql

    hours = min(ctx.window.days * 24, 24 * 7)
    span = "1h" if hours <= 48 else "6h"
    r = vql.run(ctx.session, ctx.org_id, f"* | timechart span={span} count() as n",
                earliest=f"-{hours}h")
    tc = r.timechart or {}
    values = (tc.get("series") or [{}])[0].get("values", []) if tc.get("series") else []
    buckets = tc.get("buckets") or []
    return {"points": [{"from": b, "to": None, "value": v} for b, v in zip(buckets, values)],
            "total": sum(values), "span": span, "query": f"* | timechart span={span} count() as n"}


def q_top_attackers(ctx: Ctx) -> dict:
    from ..events import vql

    text = ("event.severity>=70 | stats count() as n by source.ip | sort -n | head "
            f"{int(ctx.params.get('limit') or 8)}")
    r = vql.run(ctx.session, ctx.org_id, text, earliest=f"-{min(ctx.window.days, 7) * 24}h")
    return {"rows": [{"label": str(row[0]), "value": int(row[1])} for row in r.rows if row[0]],
            "value_label": "high-severity events", "query": text}


def q_entity_risk(ctx: Ctx) -> dict:
    from ..events import rba

    rows = rba.ranking(ctx.session, ctx.org_id, limit=int(ctx.params.get("limit") or 8), above_only=False)
    return {"rows": [{"label": f"{e.entity_type}:{e.entity_value}", "value": round(float(e.score), 1),
                      "id": f"{e.entity_type}/{e.entity_value}"} for e in rows],
            "value_label": "risk", "drill_row": "#/entity-risk/{id}"}


def _provider(module_key: str, path: str, fn: str):  # noqa: ANN202
    """A public function of another module, or None (module off / not built)."""
    if not modules.registry().get(module_key) or not modules.is_enabled(module_key):
        return None
    try:
        import importlib

        return getattr(importlib.import_module(path), fn)
    except (ImportError, AttributeError):
        return None


def q_xdr_chains(ctx: Ctx) -> dict:
    from ..xdr import service as xdr

    chains = xdr.list_chains(ctx.session, ctx.org_id, since=ctx.window.start, limit=int(
        ctx.params.get("limit") or 8))
    return {"columns": [{"key": "entity", "label": N_("Entity"), "data": True},
                        {"key": "domains", "label": N_("Domains")},
                        {"key": "steps", "label": N_("Steps"), "num": True},
                        {"key": "score", "label": N_("Score"), "num": True},
                        {"key": "last_seen", "label": N_("Last seen"), "date": True}],
            "rows": [{"id": c["id"], "entity": f"{c['entity_type']}:{c['entity_value']}",
                      "domains": " → ".join(c["domains"]), "steps": c["steps"], "score": c["score"],
                      "last_seen": c["last_seen"]} for c in chains], "drill_row": "#/xdr-chain/{id}"}


def q_alerts(ctx: Ctx) -> dict:
    fn = _provider("detection", "veyrs.features.detection.service", "alert_summary")
    if fn is None:
        raise Unavailable(N_("the Detection module is off or does not expose alert_summary()"))
    s = fn(ctx.session, ctx.org_id, since=ctx.window.start)
    return {"series": {k: int(v) for k, v in (s.get("by_severity") or {}).items()},
            "order": list(SEVERITIES), "total": s.get("total")}


def q_cases(ctx: Ctx) -> dict:
    fn = _provider("cases", "veyrs.features.cases.service", "metrics")
    if fn is None:
        raise Unavailable(N_("the Cases module is off or does not expose metrics()"))
    m = fn(ctx.session, ctx.org_id, days=ctx.window.days)
    return {"value": int(m.get("open") or m.get("opened") or 0), "good_when": "down",
            "hint": f"{m.get('opened', 0)} opened, {m.get('closed', 0)} closed in {ctx.window.days} days"}


def q_sentinel(ctx: Ctx) -> dict:
    fn = _provider("sentinel", "veyrs.features.sentinel.service", "incidents_for_assets")
    if fn is None:
        raise Unavailable(N_("the Sentinel module is off"))
    ids = [i for (i,) in ctx.session.execute(select(Asset.id).where(
        Asset.organization_id == ctx.org_id, Asset.deleted_at.is_(None)).limit(5000)).all()]
    by_asset = fn(ctx.session, ctx.org_id, ids) or {}
    incidents = [dict(x, asset_id=str(a)) for a, rows in by_asset.items() for x in rows or []]
    return {"columns": [{"key": "asset_id", "label": N_("Asset"), "data": True},
                        {"key": "title", "label": N_("Title"), "data": True},
                        {"key": "status", "label": N_("Status")}],
            "rows": [{"asset_id": i.get("asset_id"), "title": i.get("title") or i.get("action") or "",
                      "status": i.get("status") or ""} for i in incidents[:20]],
            "total": len(incidents)}


class Unavailable(RuntimeError):
    """The data source behind a widget is not available on this installation."""


_DAYS = Param("days", "int", 30, minimum=1, maximum=365)
_LIMIT = Param("limit", "int", 8, minimum=3, maximum=25)
_BUCKETS = Param("buckets", "int", 12, minimum=4, maximum=52)

REGISTRY: dict[str, WidgetSpec] = {w.key: w for w in (
    WidgetSpec("vm.open_findings", "Open findings", "Open findings now; flow in the window.", "kpi",
               "vulnerability", q_open_findings, compare=True, drill="#/findings?state=open"),
    WidgetSpec("vm.detected", "New findings", "Findings detected in the window.", "kpi",
               "vulnerability", q_detected_in_window, compare=True, drill="#/findings?sort=-detected_at"),
    WidgetSpec("vm.severity", "Open findings by severity", "Composition of the open backlog.", "donut",
               "vulnerability", q_severity, drill="#/findings?state=open&severity={key}"),
    WidgetSpec("vm.cvss", "CVSS distribution", "Open findings by CVSS base score.", "histogram",
               "vulnerability", q_cvss, drill="#/findings?state=open"),
    WidgetSpec("vm.epss", "EPSS distribution", "Open findings by exploit prediction score.",
               "histogram", "vulnerability", q_epss, drill="#/findings?state=open"),
    WidgetSpec("vm.kev", "Known exploited (KEV)", "Open CISA KEV findings.", "kpi", "vulnerability",
               q_kev_open, compare=True, drill="#/findings?state=open&kev=true"),
    WidgetSpec("vm.flow", "Detected vs remediated", "Findings arriving and leaving per bucket.",
               "flow", "vulnerability", q_flow, params=(_BUCKETS,)),
    WidgetSpec("vm.risk_trend", "Average risk trend", "Average VEYRS risk of scored findings.",
               "trend", "vulnerability", q_risk_trend, params=(_BUCKETS,)),
    WidgetSpec("vm.sla", "Remediation SLA", "Findings with an SLA that stayed inside it.", "meter",
               "vulnerability", q_sla, compare=True, drill="#/findings?sla_breached=true"),
    WidgetSpec("vm.mttr", "Mean time to remediate", "Detected-to-remediated, findings fixed in the "
               "window.", "kpi", "vulnerability", q_mttr, compare=True),
    WidgetSpec("vm.top_assets", "Assets carrying the most risk", "Ranked by open risk.", "ranked",
               "vulnerability", q_top_assets, params=(_LIMIT,), drill="#/assets/{id}"),
    WidgetSpec("vm.top_products", "Products with the most open findings", "Ranked.", "ranked",
               "vulnerability", q_top_products, params=(_LIMIT,)),
    WidgetSpec("vm.top_cwe", "Top weaknesses (CWE)", "Open findings by CWE.", "ranked",
               "vulnerability", q_top_cwe, params=(_LIMIT,)),
    WidgetSpec("exposure.internet", "Internet-facing exposure", "Internet-facing assets with open "
               "critical/high findings.", "kpi", "risk", q_internet_exposure,
               drill="#/assets?exposure=internet"),
    WidgetSpec("risk.critical_assets", "Critical assets", "Business-critical assets and their open "
               "findings.", "table", "risk", q_critical_assets, params=(_LIMIT,),
               drill="#/assets?criticality=critical", data_permission="asset:read"),
    WidgetSpec("risk.environment", "Open risk by environment", "Business impact by environment.",
               "ranked", "risk", q_environment),
    WidgetSpec("risk.register", "Risk register by band", "Open register risks by inherent band.",
               "bars", "risk", q_register, modules=("risk_register",), team_scoped=False,
               drill="#/risks", data_permission="riskregister:read"),
    WidgetSpec("risk.top_register", "Top business risks", "Highest-scored open register risks.",
               "table", "risk", q_top_register_risks, modules=("risk_register",), team_scoped=False,
               params=(_LIMIT,), drill="#/risks", data_permission="riskregister:read"),
    WidgetSpec("risk.acceptances", "Assets with accepted risk", "Decisions not to fix, with their "
               "controls.", "kpi", "risk", q_acceptances, drill="#/findings?state=accepted_risk"),
    WidgetSpec("exec.exposure_score", "Exposure score", "Average risk of open findings.", "kpi",
               "executive", q_exposure_score),
    WidgetSpec("exec.risk_reduction", "Risk reduction", "Risk points remediated in the window.",
               "kpi", "executive", q_risk_reduction, compare=True),
    WidgetSpec("grc.posture", "Compliance posture", "Assessed frameworks: claims and evidence.",
               "table", "compliance", q_compliance_posture, modules=("grc",), team_scoped=False,
               drill="#/grc", data_permission="grc:read"),
    WidgetSpec("secops.event_volume", "Security events", "Ingested events over time.", "trend",
               "secops", q_event_volume, modules=("events",), team_scoped=False,
               drill="#/events", data_permission="event:read"),
    WidgetSpec("secops.top_attackers", "Current attacks: top sources", "Sources of high-severity "
               "events.", "ranked", "secops", q_top_attackers, modules=("events",),
               team_scoped=False, params=(_LIMIT,), drill="#/events?q=source.ip%3D{label}",
               data_permission="event:read"),
    WidgetSpec("secops.entity_risk", "Riskiest entities", "Risk-based alerting entity scores.",
               "ranked", "secops", q_entity_risk, modules=("events",), team_scoped=False,
               params=(_LIMIT,), drill="#/entity-risk", data_permission="event:read"),
    WidgetSpec("secops.xdr_chains", "Cross-domain attack chains", "XDR correlations across "
               "identity, endpoint, network and cloud.", "table", "secops", q_xdr_chains,
               modules=("xdr",), team_scoped=False, params=(_LIMIT,), drill="#/xdr",
               data_permission="xdr:read"),
    WidgetSpec("secops.alerts", "Alerts by severity", "Detection alerts in the window.", "donut",
               "secops", q_alerts, modules=("detection",), team_scoped=False, drill="#/alerts",
               data_permission="detection:read"),
    WidgetSpec("secops.cases", "Open incidents", "Cases open now.", "kpi", "secops", q_cases,
               modules=("cases",), team_scoped=False, drill="#/cases", data_permission="case:read"),
    WidgetSpec("secops.sentinel", "Sentinel incidents", "Sentinel incidents on assets.", "table",
               "secops", q_sentinel, modules=("sentinel",), team_scoped=False,
               drill="#/sentinel", data_permission="sentinel:read"),
)}
assert all(w.renderer in RENDERERS for w in REGISTRY.values())


def _known_module(key: str) -> bool:
    return key in modules.registry()


def available(spec: WidgetSpec, principal) -> bool:  # noqa: ANN001
    if not all(_known_module(m) and modules.is_enabled(m) for m in spec.modules):
        return False
    if not principal.can(spec.permission):
        return False
    return spec.data_permission is None or principal.can(spec.data_permission)


def clean_params(spec: WidgetSpec, raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    allowed = {p.name: p for p in spec.params}
    for name, value in (raw or {}).items():
        if name in ("days", "compare"):
            continue
        p = allowed.get(name)
        if p is None:
            raise ValueError(f"widget {spec.key} has no parameter {name!r}")
        if p.kind == "int":
            try:
                v = int(value)
            except (TypeError, ValueError):
                raise ValueError(f"{name} must be an integer") from None
            if (p.minimum is not None and v < p.minimum) or (p.maximum is not None and v > p.maximum):
                raise ValueError(f"{name} must be between {p.minimum} and {p.maximum}")
            out[name] = v
        elif p.kind == "choice":
            if value not in p.choices:
                raise ValueError(f"{name} must be one of {list(p.choices)}")
            out[name] = value
    for p in spec.params:
        out.setdefault(p.name, p.default)
    return out


def public_widget(spec: WidgetSpec, locale: str | None = None) -> dict[str, Any]:
    """``spec.public()`` with the title and description in ``locale``."""
    out = spec.public()
    out["title"] = gettext(out["title"], locale)
    out["description"] = gettext(out["description"], locale)
    return out


def _localized_run(out: dict[str, Any], locale: str | None) -> dict[str, Any]:
    """Display text of one widget answer: title, reason, column headings.
    The figures, rows and their labels are data and stay as computed."""
    if normalize(locale) in (None, "en"):
        return out
    out = dict(out)
    for k in ("title", "reason"):
        if isinstance(out.get(k), str):
            out[k] = gettext(out[k], locale)
    for k in ("data", "previous"):
        data = out.get(k)
        if isinstance(data, dict) and isinstance(data.get("columns"), list):
            out[k] = {**data, "columns": [{**c, "label": gettext(c["label"], locale)}
                                         if isinstance(c, dict) and isinstance(c.get("label"), str) else c
                                         for c in data["columns"]]}
    return out


def run(session: Session, principal, key: str, *, days: int = 30, compare: bool = False,  # noqa: ANN001
        params: dict[str, Any] | None = None, scope=None, now: dt.datetime | None = None,  # noqa: ANN001
        locale: str | None = None, accepted: bool | None = None) -> dict:
    with analytics.accepted_view(accepted):
        return _localized_run(_run(session, principal, key, days=days, compare=compare, params=params,
                                   scope=scope, now=now), locale)


def _run(session: Session, principal, key: str, *, days: int, compare: bool,  # noqa: ANN001
         params: dict[str, Any] | None, scope, now: dt.datetime | None) -> dict:  # noqa: ANN001
    spec = REGISTRY.get(key)
    if spec is None:
        raise KeyError(key)
    scope = scope if scope is not None else principal.scope
    base = {"widget": key, "renderer": spec.renderer, "title": spec.title, "drill": spec.drill,
            "scope": analytics.scope_block(scope) if spec.team_scoped else {"restricted": False},
            "generated_at": (now or dt.datetime.now(UTC)).isoformat(), "window_days": days}
    if not available(spec, principal):
        return {**base, "status": "unavailable",
                "reason": N_("module off or permission missing for this widget")}
    if scope is not None and scope.restricted and not spec.team_scoped:
        return {**base, "status": "restricted",
                "reason": N_("this figure covers the whole estate and is not narrowed to a team")}
    end = now or dt.datetime.now(UTC)
    window = Window(end - dt.timedelta(days=days), end)
    cleaned = clean_params(spec, params or {})
    ctx = Ctx(session, principal.organization_id, scope, window, cleaned)
    try:
        data = spec.query(ctx)
        previous = None
        if compare and spec.compare:
            previous = spec.query(dataclasses.replace(ctx, window=window.previous()))
    except Unavailable as exc:
        return {**base, "status": "unavailable", "reason": str(exc)}
    return {**base, "status": "ok", "params": cleaned, "data": data, "previous": previous,
            "window": {"start": window.start.isoformat(), "end": window.end.isoformat()},
            "previous_window": {"start": window.previous().start.isoformat(),
                                "end": window.previous().end.isoformat()} if previous is not None else None}
