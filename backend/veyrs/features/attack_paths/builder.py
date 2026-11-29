"""Build the attack graph of one tenant from what the platform knows.

Traversal semantics (documented in docs/functional/attack-paths.md):

* An attacker holds POSITIONS: the internet, a network zone, a controlled
  asset, a held identity. Only compromise edges (`exploits`, `admin_to`,
  `trusts`, `hosts`, `credential_access`) lead INTO an asset or identity, so
  every asset on a path is one the attacker would have to compromise.
* `reachable` edges move between positions: a controlled asset gives a
  position inside its zone. Zone-to-zone flows are drawn but NOT traversed:
  "the internet may reach the DMZ on 443" does not put the attacker inside
  the DMZ -- only compromising a DMZ host does.
* `exploits` edges are DERIVED: (a position that reaches the asset: its own
  zone, a zone with an allowed flow into the asset's zone on a port the
  finding uses, the internet for declared or EASM-observed exposure) AND (an
  open finding with exploitability). They carry both halves as evidence; from
  the internet only outside-exploitable findings count (KEV, public exploit,
  active exploitation, EPSS above the threshold).
* Display-only edges (`reachable` into an asset, `depends_on`) are kept in the
  graph for the picture and the evidence panel but never traversed.

Probabilities are heuristics for ranking, not measurements: KEV 0.9, active
exploitation 0.95, public exploit 0.7, EPSS as given, otherwise by severity
(critical 0.3, high 0.2, medium 0.1, low 0.03); each compensating control on
the asset multiplies by 0.6 (at most three). Confidence: EASM-observed
reachability is `confirmed`; a declared exposure, CIDR membership, imported or
analyst relationship is `observed`; zone flows, the implicit flat network and
exploitability without known exploitation are `inferred`.
"""
from __future__ import annotations

import ipaddress
import logging
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ... import modules
from ...models import Asset, Cve, Finding, OPEN_STATES, Vulnerability
from ...models.assets import CLASSIFICATION_WEIGHT, CRITICALITY_WEIGHT
from .graph import Graph, weakest
from .models import ApRelationship, ApZone, ApZoneFlow

log = logging.getLogger("veyrs.attack_paths")

INTERNET = "internet"
IMPLICIT_ZONE = "zone:implicit"
SEVERITY_P = {"critical": 0.3, "high": 0.2, "medium": 0.1, "low": 0.03}
REL_P = {"admin_to": 0.95, "hosts": 0.9, "trusts": 0.7, "credential_access": 0.6,
         "reachable": 1.0, "depends_on": 1.0}
REL_KINDS = tuple(REL_P)
COMPROMISE = ("exploits", "admin_to", "trusts", "hosts", "credential_access")


def _safe(fn, default):  # noqa: ANN001, ANN202
    try:
        return fn()
    except (ImportError, AttributeError, KeyError, TypeError):
        return default
    except Exception:  # noqa: BLE001 - another module failing must not stop the graph
        log.exception("attack paths: optional data source failed")
        return default


def exploit_status(session: Session, cve_ids: list[str]) -> dict[str, dict]:
    """intel_plus contract when present; otherwise the CVE catalogue."""
    cve_ids = sorted({c for c in cve_ids if c})
    if not cve_ids:
        return {}

    def contract() -> dict | None:
        if not modules.is_enabled("intel_plus"):
            return None
        from ..intel_plus import service as intel  # type: ignore[import-not-found]
        return intel.exploit_status(session, cve_ids)

    found = _safe(contract, None)
    if isinstance(found, dict):
        return found
    out = {}
    for cve in session.execute(select(Cve).where(Cve.id.in_(cve_ids))).scalars():
        out[cve.id] = {"kev": bool(cve.kev), "public_exploit": bool(cve.exploit_known),
                       "exploit_refs": list(cve.exploit_references or [])[:5],
                       "epss": cve.epss_score, "active_exploitation": bool(cve.kev)}
    return out


def privileged_principals(session: Session, org_id: uuid.UUID) -> list[dict]:
    def contract() -> list:
        if not modules.is_enabled("identity"):
            return []
        from ..identity import service as identity  # type: ignore[import-not-found]
        return list(identity.privileged_principals(session, org_id) or [])

    return [p for p in _safe(contract, []) if isinstance(p, dict)]


def exposed_assets(session: Session, org_id: uuid.UUID) -> dict:
    def contract() -> dict:
        if not modules.is_enabled("easm"):
            return {}
        from ..easm import service as easm
        return easm.exposed_assets(session, org_id)

    return _safe(contract, {})


def critical_service_components(session: Session, org_id: uuid.UUID, asset_ids: list) -> set:
    def contract() -> set:
        if not modules.is_enabled("bizservices"):
            return set()
        from ..bizservices import service as biz
        mapping = biz.services_for_assets(session, org_id, asset_ids)
        return {a for a, services in mapping.items()
                if any(s.get("criticality") == "critical" for s in services)}

    return _safe(contract, set())


def finding_p(f: Finding, intel: dict) -> tuple[float, bool, dict]:
    """(probability, exploitable-from-outside, evidence) for one open finding."""
    cve = getattr(f, "_cve_id", None)
    status = intel.get(cve, {}) if cve else {}
    kev = bool(f.kev or status.get("kev"))
    active = bool(status.get("active_exploitation"))
    public = bool(status.get("public_exploit"))
    epss = max(f.epss_score or 0.0, status.get("epss") or 0.0)
    p = max(0.95 if active else 0.0, 0.9 if kev else 0.0, 0.7 if public else 0.0, epss,
            SEVERITY_P.get((f.severity or "").lower(), 0.0))
    evidence = {"type": "finding", "id": str(f.id), "title": f.title[:200], "cve": cve,
                "severity": f.severity, "kev": kev, "public_exploit": public,
                "active_exploitation": active, "epss": round(epss, 4) if epss else None,
                "port": f.port}
    return p, (kev or public or active), evidence


def _controls(asset: Asset) -> list[str]:
    out = []
    for c in asset.compensating_controls or []:
        if isinstance(c, dict):
            out.append(str(c.get("name") or c.get("control") or c.get("type") or "control")[:80])
        elif c:
            out.append(str(c)[:80])
    return out[:10]


def is_crown_jewel(asset: Asset, rules: dict, critical_components: set) -> list[str]:
    reasons = []
    if str(asset.id) in {str(x) for x in rules.get("asset_ids") or []}:
        reasons.append("designated")
    if asset.criticality in (rules.get("criticality") or []):
        reasons.append(f"criticality {asset.criticality}")
    tags = {str(t).lower() for t in asset.tags or []}
    hit = tags & {str(t).lower() for t in rules.get("tags") or []}
    if hit:
        reasons.append(f"tag {sorted(hit)[0]}")
    if asset.data_classification in (rules.get("classifications") or []):
        reasons.append(f"data {asset.data_classification}")
    if rules.get("critical_service_components", True) and asset.id in critical_components:
        reasons.append("critical business service component")
    return reasons


def impact_of(asset: Asset, reasons: list[str]) -> float:
    crit = CRITICALITY_WEIGHT.get(asset.criticality, 0.5)
    data = CLASSIFICATION_WEIGHT.get(asset.data_classification, 0.5)
    value = 0.6 * crit + 0.4 * data
    if "designated" in reasons:
        value = max(value, 1.0)
    return round(min(1.0, value), 3)


def build(session: Session, org_id: uuid.UUID, settings: dict) -> tuple[Graph, dict]:
    g = Graph()
    g.add_node(INTERNET, kind="internet", label="Internet")
    assets = list(session.execute(select(Asset).where(
        Asset.organization_id == org_id, Asset.deleted_at.is_(None),
        Asset.is_active.is_(True))).scalars())
    by_id = {a.id: a for a in assets}
    by_name: dict[str, Asset] = {}
    for a in assets:
        for key in (a.hostname, a.fqdn, a.name):
            if key:
                by_name.setdefault(key.lower(), a)

    # -- zones ---------------------------------------------------------------
    zones = list(session.execute(select(ApZone).where(ApZone.organization_id == org_id)).scalars())
    zone_node: dict[uuid.UUID, str] = {}
    nets: list[tuple[ipaddress._BaseNetwork, ApZone]] = []
    for z in zones:
        node = INTERNET if z.kind == "internet" else f"zone:{z.id}"
        zone_node[z.id] = node
        if node != INTERNET:
            g.add_node(node, kind="zone", label=z.name, zone_kind=z.kind, ref=str(z.id))
        for c in z.cidrs or []:
            try:
                nets.append((ipaddress.ip_network(c, strict=False), z))
            except ValueError:
                continue
    nets.sort(key=lambda t: -t[0].prefixlen)

    def zone_of(asset: Asset) -> tuple[str | None, str]:
        for raw in asset.ip_addresses or []:
            try:
                ip = ipaddress.ip_address(str(raw))
            except ValueError:
                continue
            for net, z in nets:
                if ip.version == net.version and ip in net:
                    return zone_node[z.id], "observed"
        if settings.get("flat_network", True):
            return IMPLICIT_ZONE, "inferred"
        return None, "unknown"

    flows = list(session.execute(select(ApZoneFlow).where(
        ApZoneFlow.organization_id == org_id)).scalars())
    #: dst zone node -> [(src node, flow)]. A flow lets a position INSIDE the
    #: source zone reach the destination's hosts on its ports; it does not
    #: make the attacker an inhabitant of the destination zone. So the
    #: zone->zone edge is drawn (display) and the traversal goes through the
    #: derived, port-aware `exploits` edges into the destination's assets.
    inbound: dict[str, list[tuple[str, ApZoneFlow]]] = {}
    for f in flows:
        src, dst = zone_node.get(f.src_zone_id), zone_node.get(f.dst_zone_id)
        if src and dst:
            inbound.setdefault(dst, []).append((src, f))
            g.add_edge(src, dst, "reachable", p=1.0, confidence="inferred", traversable=False,
                       evidence=[{"type": "zone_flow", "id": str(f.id), "ports": f.ports or [],
                                  "note": f.note, "source": f.source}])

    # -- assets ----------------------------------------------------------------
    rules = settings.get("crown_jewels") or {}
    critical_components = critical_service_components(session, org_id, list(by_id))
    exposure = exposed_assets(session, org_id)
    crown: dict[str, dict] = {}
    asset_zone: dict[uuid.UUID, str | None] = {}
    for a in assets:
        node = f"asset:{a.id}"
        reasons = is_crown_jewel(a, rules, critical_components)
        g.add_node(node, kind="asset", label=a.name, ref=str(a.id), asset_type=a.asset_type,
                   criticality=a.criticality, classification=a.data_classification,
                   exposure=a.exposure, environment=a.environment,
                   crown_jewel=bool(reasons), crown_reasons=reasons,
                   controls=_controls(a))
        if reasons:
            crown[node] = {"asset_id": str(a.id), "reasons": reasons, "impact": impact_of(a, reasons)}
        zone, conf = zone_of(a)
        asset_zone[a.id] = zone
        if zone == IMPLICIT_ZONE and IMPLICIT_ZONE not in g.nodes:
            g.add_node(IMPLICIT_ZONE, kind="zone", label="Unzoned network (flat)",
                       zone_kind="implicit")
        if zone:
            g.nodes[node]["zone"] = zone
            g.add_edge(node, zone, "reachable", p=1.0, confidence=conf,
                       evidence=[{"type": "zone_membership", "ips": (a.ip_addresses or [])[:4],
                                  "implicit": zone == IMPLICIT_ZONE}])
            g.add_edge(zone, node, "reachable", p=1.0, confidence=conf, traversable=False)
        exp = exposure.get(a.id)
        if exp:
            g.nodes[node]["internet_reachable"] = "confirmed"
            g.add_edge(INTERNET, node, "reachable", p=1.0, confidence="confirmed",
                       traversable=False,
                       evidence=[{"type": "easm", "hosts": exp["hosts"][:5], "ports": exp["ports"][:20],
                                  "last_seen": str(exp["last_seen"])}])
        elif a.exposure == "internet":
            g.nodes[node]["internet_reachable"] = "observed"
            g.add_edge(INTERNET, node, "reachable", p=1.0, confidence="observed", traversable=False,
                       evidence=[{"type": "asset_exposure", "exposure": "internet"}])

    # -- vulnerabilities -> exploits edges ---------------------------------------
    rows = session.execute(select(Finding, Vulnerability.cve_id).join(
        Vulnerability, Vulnerability.id == Finding.vulnerability_id).where(
        Finding.organization_id == org_id, Finding.state.in_(tuple(OPEN_STATES)),
        Finding.asset_id.in_(list(by_id) or [uuid.uuid4()]))).all()
    findings_by_asset: dict[uuid.UUID, list[Finding]] = {}
    for f, cve in rows:
        f._cve_id = cve  # noqa: SLF001 - transient attribute for this build
        findings_by_asset.setdefault(f.asset_id, []).append(f)
    intel = exploit_status(session, [getattr(f, "_cve_id", None) for f, _ in rows])
    epss_floor = float(settings.get("epss_threshold", 0.1))
    exploitable: dict[uuid.UUID, dict] = {}
    for asset_id, items in findings_by_asset.items():
        a = by_id[asset_id]
        scored = []
        for f in items:
            p, outside, ev = finding_p(f, intel)
            if ev["epss"] and ev["epss"] >= epss_floor:
                outside = True
            if p > 0:
                scored.append((p, outside, ev))
        if not scored:
            continue
        scored.sort(key=lambda t: -t[0])
        controls = _controls(a)
        exploitable[asset_id] = {"scored": scored, "factor": 0.6 ** min(3, len(controls)),
                                 "controls": controls,
                                 "p": scored[0][0] * 0.6 ** min(3, len(controls))}

    def pick(asset_id: uuid.UUID, ports: list[int] | None, outside_only: bool) -> tuple[float, list, bool]:
        """Best applicable findings: port-filtered by the flow, outside-exploitable for the internet."""
        info = exploitable[asset_id]
        usable = [t for t in info["scored"]
                  if (not outside_only or t[1])
                  and (not ports or t[2].get("port") is None or t[2]["port"] in ports)]
        if not usable:
            return 0.0, [], False
        known = any(t[2]["kev"] or t[2]["active_exploitation"] for t in usable[:5])
        return usable[0][0] * info["factor"], [t[2] for t in usable[:5]], known

    entry_points: dict[str, dict] = {}

    def entry(node: str, p: float, reach: str, ev: list) -> None:
        current = entry_points.get(node)
        rank = {"confirmed": 3, "observed": 2, "inferred": 1}
        if current is None or p > current["p"] or (
                round(p, 3) == current["p"] and rank.get(reach, 0) > rank.get(current["reachability"], 0)):
            entry_points[node] = {"node": node, "asset_id": node.split(":", 1)[1],
                                  "label": g.nodes[node]["label"], "p": round(p, 3),
                                  "reachability": reach, "evidence": ev[:6]}

    for asset_id, info in exploitable.items():
        node = f"asset:{asset_id}"
        control_ev = [{"type": "compensating_control", "name": c} for c in info["controls"]]
        zone = asset_zone.get(asset_id)
        # Lateral movement inside the asset's own zone.
        if zone:
            p, ev, known = pick(asset_id, None, False)
            if p > 0:
                g.add_edge(zone, node, "exploits", p=p,
                           confidence=weakest(["observed" if known else "inferred",
                                               "observed" if zone != IMPLICIT_ZONE else "inferred"]),
                           evidence=ev + control_ev + [{"type": "same_zone", "zone": zone}])
        # Through each allowed flow into the asset's zone (port-aware).
        for src, flow in inbound.get(zone, []) if zone else []:
            p, ev, known = pick(asset_id, flow.ports or None, src == INTERNET)
            if p <= 0:
                continue
            flow_ev = {"type": "zone_flow", "id": str(flow.id), "ports": flow.ports or [],
                       "note": flow.note}
            g.add_edge(src, node, "exploits", p=p,
                       confidence=weakest(["observed" if known else "inferred", "inferred"]),
                       evidence=ev + control_ev + [flow_ev])
            if src == INTERNET:
                entry(node, p, "inferred", ev + [flow_ev])
        # Directly exposed (declared, or observed by EASM).
        reach = g.nodes[node].get("internet_reachable")
        if reach:
            exp = exposure.get(asset_id)
            p, ev, known = pick(asset_id, exp["ports"] if exp else None, True)
            conf = reach
            if exp and not p:
                # Exploitable, but not on a port EASM saw open: keep it, weaker.
                p, ev, known = pick(asset_id, None, True)
                conf = "observed"
            if p > 0:
                extra = [{"type": "easm", "ports": exp["ports"][:20]}] if exp else \
                    [{"type": "asset_exposure", "exposure": "internet"}]
                g.add_edge(INTERNET, node, "exploits", p=p,
                           confidence=weakest([conf, "observed" if known else "inferred"]),
                           evidence=ev + control_ev + extra)
                entry(node, p, conf, ev + extra)

    # -- relationships ---------------------------------------------------------------
    def ref_node(ref: str) -> str | None:
        kind, _, value = (ref or "").partition(":")
        if kind == "asset":
            try:
                aid = uuid.UUID(value)
            except ValueError:
                return None
            return f"asset:{aid}" if aid in by_id else None
        if kind == "identity" and value.strip():
            node = f"identity:{value.strip().lower()}"
            g.add_node(node, kind="identity", label=value.strip())
            return node
        return None

    for rel in session.execute(select(ApRelationship).where(
            ApRelationship.organization_id == org_id)).scalars():
        src, dst = ref_node(rel.src), ref_node(rel.dst)
        if not src or not dst:
            continue
        ev = [{"type": "relationship", "id": str(rel.id), "source": rel.source,
               "note": rel.evidence}]
        if rel.kind == "reachable":
            g.add_edge(src, dst, "reachable", p=1.0, confidence=rel.confidence, traversable=False,
                       evidence=ev)
            if dst.startswith("asset:"):
                aid = uuid.UUID(dst.split(":", 1)[1])
                if aid in exploitable:
                    p, fev, known = pick(aid, None, False)
                    if p > 0:
                        g.add_edge(src, dst, "exploits", p=p,
                                   confidence=weakest([rel.confidence,
                                                       "observed" if known else "inferred"]),
                                   evidence=ev + fev)
        else:
            g.add_edge(src, dst, rel.kind, p=REL_P.get(rel.kind, 0.5), confidence=rel.confidence,
                       traversable=rel.kind != "depends_on", evidence=ev)

    # -- identities ----------------------------------------------------------------
    def asset_node(ref: Any) -> str | None:
        text = str(ref or "").strip().lower()
        if not text:
            return None
        try:
            aid = uuid.UUID(text)
            return f"asset:{aid}" if aid in by_id else None
        except ValueError:
            a = by_name.get(text)
            return f"asset:{a.id}" if a else None

    principals = privileged_principals(session, org_id)
    for p in principals:
        name = str(p.get("name") or p.get("principal") or p.get("user") or "").strip()
        if not name:
            continue
        node = f"identity:{name.lower()}"
        g.add_node(node, kind="identity", label=name, privileged=True,
                   identity_kind=p.get("kind"), groups=list(p.get("groups") or [])[:10])
        for ref in list(p.get("admin_on") or p.get("admin_of") or [])[:500]:
            target = asset_node(ref)
            if target:
                g.add_edge(node, target, "admin_to", p=REL_P["admin_to"], confidence="observed",
                           evidence=[{"type": "privileged_principal", "source": "identity"}])
        for ref in list(p.get("sessions_on") or p.get("logged_on") or [])[:500]:
            src = asset_node(ref)
            if src:
                g.add_edge(src, node, "credential_access", p=REL_P["credential_access"],
                           confidence="observed",
                           evidence=[{"type": "privileged_principal", "source": "identity",
                                      "detail": "session or cached credential"}])
    for a in assets:
        attrs = a.attributes or {}
        for name in list(attrs.get("local_admins") or [])[:100]:
            node = f"identity:{str(name).strip().lower()}"
            g.add_node(node, kind="identity", label=str(name).strip())
            g.add_edge(node, f"asset:{a.id}", "admin_to", p=REL_P["admin_to"], confidence="observed",
                       evidence=[{"type": "asset_attribute", "attribute": "local_admins"}])
        for name in list(attrs.get("logged_on_users") or attrs.get("sessions") or [])[:100]:
            node = f"identity:{str(name).strip().lower()}"
            g.add_node(node, kind="identity", label=str(name).strip())
            g.add_edge(f"asset:{a.id}", node, "credential_access", p=REL_P["credential_access"],
                       confidence="observed",
                       evidence=[{"type": "asset_attribute", "attribute": "logged_on_users"}])

    context = {"crown_jewels": crown, "entry_points": list(entry_points.values()),
               "zones": {str(z.id): z.name for z in zones}, "flows": {str(f.id): f for f in flows},
               "exploitable": {str(k): {"p": v["p"]} for k, v in exploitable.items()},
               "principals": len(principals)}
    return g, context
