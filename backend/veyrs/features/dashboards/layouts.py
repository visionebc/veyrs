"""Built-in dashboards and customisable layouts (personal and shared)."""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...i18n import N_, gettext
from .models import DashboardLayout
from .widgets import REGISTRY, available, clean_params, public_widget

SIZES = ("S", "M", "L")
MAX_WIDGETS = 40


def _w(widget: str, size: str = "M", **params) -> dict[str, Any]:  # noqa: ANN003
    return {"widget": widget, "size": size, "params": params}


#: The specialised dashboards. Widgets whose module is off, or that the caller
#: may not read, are dropped when the layout is resolved -- never shown empty.
BUILTIN: dict[str, dict[str, Any]] = {
    "posture": {"name": "Security posture",
                "description": "One page across vulnerabilities, operations, risk and compliance.",
                "widgets": [_w("vm.open_findings", "S"), _w("vm.kev", "S"),
                            _w("exec.exposure_score", "S"), _w("exposure.internet", "S"),
                            _w("vm.severity", "M"), _w("vm.sla", "M"), _w("vm.flow", "L"),
                            _w("secops.event_volume", "L"), _w("secops.xdr_chains", "L"),
                            _w("risk.top_register", "M"), _w("grc.posture", "M"),
                            _w("vm.top_assets", "M")]},
    "secops": {"name": "Security operations",
               "description": "Current attacks, incidents, correlation, Sentinel and response.",
               "widgets": [_w("secops.cases", "S"), _w("secops.alerts", "M"),
                           _w("secops.event_volume", "L"), _w("secops.top_attackers", "M"),
                           _w("secops.entity_risk", "M"), _w("secops.xdr_chains", "L"),
                           _w("secops.sentinel", "L")]},
    "vulnerability": {"name": "Vulnerability management",
                      "description": "CVE trends, CVSS/EPSS distribution, KEV and remediation.",
                      "widgets": [_w("vm.open_findings", "S"), _w("vm.detected", "S"),
                                  _w("vm.kev", "S"), _w("vm.mttr", "S"), _w("vm.severity", "M"),
                                  _w("vm.sla", "M"), _w("vm.cvss", "M"), _w("vm.epss", "M"),
                                  _w("vm.flow", "L"), _w("vm.risk_trend", "L"),
                                  _w("vm.top_products", "M"), _w("vm.top_cwe", "M")]},
    "risk": {"name": "Risk management",
             "description": "Risk register, business impact, acceptance and critical assets.",
             "widgets": [_w("risk.acceptances", "S"), _w("exposure.internet", "S"),
                         _w("risk.register", "M"), _w("risk.top_register", "L"),
                         _w("risk.critical_assets", "L"), _w("risk.environment", "M")]},
    "executive": {"name": "Executive",
                  "description": "Exposure, top business risks, risk reduction, trends, compliance.",
                  "widgets": [_w("exec.exposure_score", "S"), _w("vm.kev", "S"),
                              _w("exec.risk_reduction", "S"), _w("vm.sla", "S"),
                              _w("vm.risk_trend", "L"), _w("risk.top_register", "L"),
                              _w("grc.posture", "M"), _w("risk.environment", "M")]},
}


def validate_widgets(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if len(items) > MAX_WIDGETS:
        raise ValueError(f"a dashboard holds at most {MAX_WIDGETS} widgets")
    out = []
    for i, item in enumerate(items):
        key = item.get("widget")
        spec = REGISTRY.get(key)
        if spec is None:
            raise ValueError(f"unknown widget {key!r}")
        size = item.get("size") or "M"
        if size not in SIZES:
            raise ValueError(f"size must be one of {list(SIZES)}")
        params = clean_params(spec, item.get("params") or {})
        out.append({"id": str(item.get("id") or f"w{i + 1}")[:40], "widget": key, "size": size,
                    "params": params})
    return out


def resolve(widgets: list[dict[str, Any]], principal, locale: str | None = None,  # noqa: ANN001
            ) -> tuple[list[dict], list[dict]]:
    shown, hidden = [], []
    for i, item in enumerate(widgets):
        spec = REGISTRY.get(item["widget"])
        entry = {"id": item.get("id") or f"w{i + 1}", "widget": item["widget"],
                 "size": item.get("size", "M"), "params": item.get("params") or {}}
        if spec is not None and available(spec, principal):
            public = public_widget(spec, locale)
            shown.append({**entry, **{k: v for k, v in public.items() if k != "params"},
                          "param_spec": public["params"]})
        else:
            hidden.append({"widget": item["widget"],
                           "reason": gettext(N_("module off or permission missing") if spec
                                             else N_("unknown widget"), locale)})
    return shown, hidden


def visible_layouts(session: Session, org_id: uuid.UUID, user_id: uuid.UUID | None) -> list[DashboardLayout]:
    return list(session.execute(select(DashboardLayout).where(
        DashboardLayout.organization_id == org_id,
        (DashboardLayout.owner_id.is_(None)) | (DashboardLayout.owner_id == user_id))
        .order_by(DashboardLayout.name)).scalars())


def layout_dict(layout: DashboardLayout, principal, locale: str | None = None) -> dict[str, Any]:  # noqa: ANN001
    # The layout's own name and description were typed by a person: as typed.
    shown, hidden = resolve(list(layout.widgets or []), principal, locale)
    return {"id": str(layout.id), "key": str(layout.id), "name": layout.name,
            "description": layout.description, "base": layout.base, "builtin": False,
            "shared": layout.owner_id is None,
            "mine": layout.owner_id == principal.user_id,
            "widgets": shown, "hidden": hidden,
            "updated_at": layout.updated_at.isoformat() if layout.updated_at else None}


def builtin_dict(key: str, principal, locale: str | None = None) -> dict[str, Any]:  # noqa: ANN001
    spec = BUILTIN[key]
    shown, hidden = resolve([{**w, "id": f"{key}-{i + 1}"} for i, w in enumerate(spec["widgets"])],
                            principal, locale)
    return {"id": key, "key": key, "name": gettext(spec["name"], locale),
            "description": gettext(spec["description"], locale),
            "base": key, "builtin": True, "shared": True, "mine": False,
            "widgets": shown, "hidden": hidden}
