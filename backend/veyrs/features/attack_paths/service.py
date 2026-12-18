"""Attack-path analyses: recompute, persist, read, participation, priority factor.

Wording rule (UI and API): a path is a POTENTIAL attack path assembled from
configuration and scan data. Its confidence is the weakest confidence of its
edges. Nothing here observes a compromise; `statement` says so on every path.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import time
import uuid
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ...db import set_tenant
from .builder import COMPROMISE, IMPLICIT_ZONE, INTERNET, REL_KINDS, build
from .graph import CONFIDENCE_RANK, Graph, Path, brandes_betweenness, chokepoints, \
    k_shortest_paths, path_counts, weakest
from .models import ApPath, ApRelationship, ApSettings, ApSnapshot, ApZone, ApZoneFlow

UTC = dt.timezone.utc
MODULE_KEY = "attack_paths"
CONFIDENCES = ("confirmed", "observed", "inferred", "unknown")
ZONE_KINDS = ("internet", "dmz", "internal", "restricted", "management", "cloud", "ot")
STATEMENT = ("Potential attack path assembled from configuration and scan data; "
             "not an observed compromise.")
DEFAULT_SETTINGS: dict[str, Any] = {
    "crown_jewels": {"criticality": ["critical", "high"], "tags": ["crown-jewel"],
                     "classifications": ["restricted"], "asset_ids": [],
                     "critical_service_components": True},
    "k": 3,
    "max_hops": 8,
    "max_paths": 500,
    "epss_threshold": 0.1,
    "flat_network": True,
    "assume_breach_zones": [],
    "admin_threshold": 20,
    "keep_snapshots": 5,
}


class AttackPathError(ValueError):
    pass


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


# ==========================================================================
# settings and configuration objects
# ==========================================================================
def get_settings(session: Session, org_id: uuid.UUID) -> dict:
    set_tenant(session, org_id)
    row = session.execute(select(ApSettings).where(
        ApSettings.organization_id == org_id)).scalar_one_or_none()
    values = (row.values or {}) if row else {}
    merged = {**DEFAULT_SETTINGS, **values}
    merged["crown_jewels"] = {**DEFAULT_SETTINGS["crown_jewels"], **(values.get("crown_jewels") or {})}
    return merged


def put_settings(session: Session, org_id: uuid.UUID, values: dict) -> dict:
    clean: dict[str, Any] = {}
    if "crown_jewels" in values:
        cj = values["crown_jewels"] or {}
        rules = {}
        if "criticality" in cj:
            bad = set(cj["criticality"]) - {"critical", "high", "medium", "low"}
            if bad:
                raise AttackPathError(f"unknown criticality {sorted(bad)}")
            rules["criticality"] = sorted(set(cj["criticality"]))
        if "classifications" in cj:
            bad = set(cj["classifications"]) - {"restricted", "confidential", "internal", "public"}
            if bad:
                raise AttackPathError(f"unknown data classification {sorted(bad)}")
            rules["classifications"] = sorted(set(cj["classifications"]))
        if "tags" in cj:
            rules["tags"] = sorted({str(t).strip().lower()[:60] for t in cj["tags"] if str(t).strip()})[:50]
        if "asset_ids" in cj:
            rules["asset_ids"] = [str(uuid.UUID(str(a))) for a in cj["asset_ids"]][:500]
        if "critical_service_components" in cj:
            rules["critical_service_components"] = bool(cj["critical_service_components"])
        clean["crown_jewels"] = rules
    for key, low, high in (("k", 1, 10), ("max_hops", 2, 16), ("max_paths", 10, 5000),
                           ("admin_threshold", 2, 10000), ("keep_snapshots", 1, 50)):
        if key in values:
            clean[key] = max(low, min(high, int(values[key])))
    if "epss_threshold" in values:
        clean["epss_threshold"] = max(0.0, min(1.0, float(values["epss_threshold"])))
    if "flat_network" in values:
        clean["flat_network"] = bool(values["flat_network"])
    if "assume_breach_zones" in values:
        clean["assume_breach_zones"] = [str(uuid.UUID(str(z))) for z in values["assume_breach_zones"]][:20]
    set_tenant(session, org_id)
    row = session.execute(select(ApSettings).where(
        ApSettings.organization_id == org_id)).scalar_one_or_none()
    if row is None:
        row = ApSettings(organization_id=org_id, values={})
        session.add(row)
    current = dict(row.values or {})
    if "crown_jewels" in clean:
        clean["crown_jewels"] = {**(current.get("crown_jewels") or {}), **clean["crown_jewels"]}
    row.values = {**current, **clean}
    session.flush()
    return get_settings(session, org_id)


def clean_cidrs(values: list[str]) -> list[str]:
    out = []
    for v in values:
        try:
            out.append(str(ipaddress.ip_network(str(v).strip(), strict=False)))
        except ValueError:
            raise AttackPathError(f"{v!r} is not a network") from None
    return sorted(set(out))


def clean_ports(values: list) -> list[int]:
    ports = sorted({int(p) for p in values})
    if any(not 0 < p < 65536 for p in ports):
        raise AttackPathError("ports are between 1 and 65535")
    return ports


def clean_ref(ref: str) -> str:
    kind, _, value = (ref or "").strip().partition(":")
    if kind == "asset":
        try:
            return f"asset:{uuid.UUID(value)}"
        except ValueError:
            raise AttackPathError(f"{ref!r}: asset:<uuid> expected") from None
    if kind == "identity" and value.strip() and len(value) <= 250:
        return f"identity:{value.strip().lower()}"
    raise AttackPathError(f"{ref!r}: expected asset:<uuid> or identity:<name>")


def zone_dict(z: ApZone) -> dict:
    return {"id": str(z.id), "name": z.name, "kind": z.kind, "cidrs": z.cidrs,
            "description": z.description}


def flow_dict(f: ApZoneFlow) -> dict:
    return {"id": str(f.id), "src_zone_id": str(f.src_zone_id), "dst_zone_id": str(f.dst_zone_id),
            "ports": f.ports, "note": f.note, "source": f.source}


def rel_dict(r: ApRelationship) -> dict:
    return {"id": str(r.id), "src": r.src, "dst": r.dst, "kind": r.kind,
            "confidence": r.confidence, "evidence": r.evidence, "source": r.source,
            "created_by": r.created_by_label}


# ==========================================================================
# recompute
# ==========================================================================
def _path_kinds(graph: Graph, path: Path) -> list[str]:
    assets = [n for n in path.nodes if graph.nodes[n].get("kind") == "asset"]
    kinds = ["direct" if len(assets) <= 1 else "lateral"]
    edge_kinds = {graph.edges[e].kind for e in path.edges}
    if any(graph.nodes[n].get("kind") == "identity" for n in path.nodes) or \
            edge_kinds & {"admin_to", "credential_access"}:
        kinds.append("privilege_escalation")
    return kinds


def _finding_ids(graph: Graph, path: Path) -> list[str]:
    out = []
    for e in path.edges:
        for ev in graph.edges[e].evidence:
            if isinstance(ev, dict) and ev.get("type") == "finding" and ev.get("id") not in out:
                out.append(ev["id"])
    return out


def recompute(session: Session, org_id: uuid.UUID, *, trigger: str = "schedule") -> ApSnapshot:
    started = time.monotonic()
    set_tenant(session, org_id)
    settings = get_settings(session, org_id)
    graph, ctx = build(session, org_id, settings)
    crown = ctx["crown_jewels"]
    seeds = [INTERNET] + [f"zone:{z}" for z in settings.get("assume_breach_zones") or []
                          if f"zone:{z}" in graph.nodes]
    k, max_hops = int(settings["k"]), int(settings["max_hops"])
    found: list[tuple[Path, str, str]] = []
    for target in sorted(crown):
        for seed in seeds:
            for path in k_shortest_paths(graph, seed, target, k, max_hops=max_hops):
                found.append((path, seed, target))
    scored = []
    for path, seed, target in found:
        impact = crown[target]["impact"]
        confidence = weakest(graph.edges[e].confidence for e in path.edges)
        scored.append({"path": path, "seed": seed, "target": target, "impact": impact,
                       "probability": path.probability,
                       "score": round(100.0 * path.probability * impact, 2),
                       "confidence": confidence})
    scored.sort(key=lambda s: (-s["score"], len(s["path"].edges)))
    scored = scored[: int(settings["max_paths"])]
    paths = [s["path"] for s in scored]

    # -- analyses ----------------------------------------------------------------
    exclude = set(seeds)
    choke = chokepoints(paths, exclude=exclude, min_share=0.25)
    for c in choke:
        c["label"] = graph.nodes[c["node"]].get("label")
        c["kind"] = graph.nodes[c["node"]].get("kind")
    per_jewel: dict[str, list[str]] = {}
    for s in scored:
        per_jewel.setdefault(s["target"], []).append(s["path"])
    jewel_choke = []
    for target, plist in per_jewel.items():
        common = set(plist[0].nodes[1:-1])
        for p in plist[1:]:
            common &= set(p.nodes[1:-1])
        for n in sorted(common - exclude):
            jewel_choke.append({"target": target, "target_label": graph.nodes[target]["label"],
                                "node": n, "label": graph.nodes[n].get("label"),
                                "kind": graph.nodes[n].get("kind"), "paths": len(plist)})
    _, edge_counts = path_counts(paths)
    segmentation_by_flow: dict[str, dict] = {}
    for eid, count in edge_counts.items():
        edge = graph.edges[eid]
        for ev in edge.evidence:
            if not isinstance(ev, dict) or ev.get("type") != "zone_flow" or not ev.get("id"):
                continue
            src = edge.src if graph.nodes[edge.src].get("kind") in ("zone", "internet") else None
            dst = graph.nodes[edge.dst].get("zone")
            row = segmentation_by_flow.setdefault(ev["id"], {
                "edge": None, "flow_id": ev["id"], "ports": ev.get("ports"), "src": src,
                "src_label": graph.nodes[src].get("label") if src else None, "dst": dst,
                "dst_label": graph.nodes[dst].get("label") if dst in graph.nodes else None,
                "paths": 0})
            row["paths"] += count
    segmentation = sorted(segmentation_by_flow.values(), key=lambda r: -r["paths"])
    flat_paths = sum(1 for p in paths if IMPLICIT_ZONE in p.nodes)
    if flat_paths:
        segmentation.append({"edge": None, "flow_id": None, "ports": [], "src": IMPLICIT_ZONE,
                             "src_label": graph.nodes[IMPLICIT_ZONE]["label"], "dst": IMPLICIT_ZONE,
                             "dst_label": graph.nodes[IMPLICIT_ZONE]["label"], "paths": flat_paths,
                             "flat": True})
    node_counts, _ = path_counts(paths)
    identities = []
    for n, attrs in graph.nodes.items():
        if attrs.get("kind") != "identity":
            continue
        admin = [graph.edges[e].dst for e in graph.out.get(n, ()) if graph.edges[e].kind == "admin_to"]
        jewels = [t for t in admin if t in crown]
        exposed_on = [e.src for e in graph.edges.values() if e.dst == n and e.kind == "credential_access"]
        risky_exposure = [s for s in exposed_on if s not in crown]
        excessive = len(admin) >= int(settings["admin_threshold"]) or bool(jewels and risky_exposure)
        if excessive or node_counts.get(n):
            identities.append({"node": n, "label": attrs.get("label"), "admin_count": len(admin),
                               "crown_jewel_admin": len(jewels), "credential_exposed_on": len(exposed_on),
                               "on_paths": node_counts.get(n, 0), "excessive": excessive})
    identities.sort(key=lambda i: (-int(i["excessive"]), -i["on_paths"], -i["admin_count"]))
    betweenness = []
    if len(graph.nodes) <= 3000:
        bc = brandes_betweenness(graph)
        betweenness = [{"node": n, "label": graph.nodes[n].get("label"), "value": round(v, 4)}
                       for n, v in sorted(bc.items(), key=lambda kv: -kv[1])[:10] if v > 0]
    analyses = {
        "statement": STATEMENT,
        "entry_points": sorted(ctx["entry_points"], key=lambda e: -e["p"])[:200],
        "crown_jewels": [{"node": n, "label": graph.nodes[n]["label"], **v,
                          "paths": len(per_jewel.get(n, []))} for n, v in sorted(crown.items())],
        "chokepoints": choke,
        "crown_jewel_chokepoints": jewel_choke[:100],
        "weak_segmentation": segmentation[:100],
        "excessive_permissions": identities[:100],
        "lateral_movement": sum(1 for s in scored if "lateral" in _path_kinds(graph, s["path"])),
        "privilege_escalation": sum(1 for s in scored
                                    if "privilege_escalation" in _path_kinds(graph, s["path"])),
        "betweenness": betweenness,
    }
    kinds_count: dict[str, int] = {}
    for e in graph.edges.values():
        kinds_count[e.kind] = kinds_count.get(e.kind, 0) + 1
    node_kinds: dict[str, int] = {}
    for attrs in graph.nodes.values():
        node_kinds[attrs.get("kind", "?")] = node_kinds.get(attrs.get("kind", "?"), 0) + 1
    entry_nodes = {e["node"] for e in ctx["entry_points"]}
    snapshot = ApSnapshot(
        organization_id=org_id, computed_at=_now(), trigger=trigger,
        duration_ms=int((time.monotonic() - started) * 1000),
        nodes=[{"id": n, **{k: v for k, v in attrs.items()}, "entry_point": n in entry_nodes,
                "on_paths": node_counts.get(n, 0)} for n, attrs in graph.nodes.items()],
        edges=[{"id": e.id, "src": e.src, "dst": e.dst, "kind": e.kind, "p": round(e.p, 4),
                "confidence": e.confidence, "traversable": e.traversable,
                "evidence": e.evidence[:10], "on_paths": edge_counts.get(e.id, 0)}
               for e in graph.edges.values()],
        stats={"nodes": node_kinds, "edges": kinds_count, "crown_jewels": len(crown),
               "entry_points": len(ctx["entry_points"]), "paths": len(scored),
               "principals": ctx["principals"]},
        analyses=analyses)
    snapshot.stats["duration_ms"] = snapshot.duration_ms
    session.add(snapshot)
    session.flush()
    for rank, s in enumerate(scored, start=1):
        p = s["path"]
        session.add(ApPath(
            organization_id=org_id, snapshot_id=snapshot.id, rank=rank, entry=s["seed"],
            target=s["target"], target_asset_id=uuid.UUID(crown[s["target"]]["asset_id"]),
            nodes=p.nodes, edges=p.edges,
            asset_ids=[n.split(":", 1)[1] for n in p.nodes if n.startswith("asset:")],
            finding_ids=_finding_ids(graph, p), probability=round(s["probability"], 6),
            impact=s["impact"], score=s["score"], confidence=s["confidence"],
            hops=len(p.edges), kinds=_path_kinds(graph, p)))
    session.flush()
    _prune(session, org_id, int(settings["keep_snapshots"]))
    return snapshot


def _prune(session: Session, org_id: uuid.UUID, keep: int) -> None:
    ids = session.execute(select(ApSnapshot.id).where(ApSnapshot.organization_id == org_id)
                          .order_by(ApSnapshot.computed_at.desc())).scalars().all()
    old = ids[keep:]
    if old:
        session.execute(delete(ApPath).where(ApPath.organization_id == org_id,
                                             ApPath.snapshot_id.in_(old)))
        session.execute(delete(ApSnapshot).where(ApSnapshot.organization_id == org_id,
                                                 ApSnapshot.id.in_(old)))


# ==========================================================================
# reads
# ==========================================================================
def latest(session: Session, org_id: uuid.UUID) -> ApSnapshot | None:
    set_tenant(session, org_id)
    return session.execute(select(ApSnapshot).where(ApSnapshot.organization_id == org_id)
                           .order_by(ApSnapshot.computed_at.desc()).limit(1)).scalar_one_or_none()


def path_dict(p: ApPath, labels: dict[str, str] | None = None) -> dict:
    labels = labels or {}
    return {"id": str(p.id), "rank": p.rank, "entry": p.entry, "target": p.target,
            "target_label": labels.get(p.target), "target_asset_id": str(p.target_asset_id)
            if p.target_asset_id else None, "nodes": p.nodes,
            "node_labels": [labels.get(n, n) for n in p.nodes], "edges": p.edges,
            "asset_ids": p.asset_ids, "finding_ids": p.finding_ids,
            "probability": p.probability, "impact": p.impact, "score": p.score,
            "confidence": p.confidence, "hops": p.hops, "kinds": p.kinds,
            "assessment": "potential", "statement": STATEMENT}


def filter_graph(snapshot: ApSnapshot, min_confidence: str | None = None,
                 only_paths: bool = False) -> dict:
    floor = CONFIDENCE_RANK.get(min_confidence or "unknown", 0)
    edges = [e for e in snapshot.edges if CONFIDENCE_RANK.get(e["confidence"], 0) >= floor
             and (not only_paths or e.get("on_paths"))]
    used = {e["src"] for e in edges} | {e["dst"] for e in edges}
    nodes = [n for n in snapshot.nodes if n["id"] in used or (not only_paths and n.get("crown_jewel"))
             or n["id"] == INTERNET]
    return {"snapshot_id": str(snapshot.id), "computed_at": snapshot.computed_at,
            "nodes": nodes, "edges": edges, "stats": snapshot.stats, "statement": STATEMENT}


def participation(session: Session, org_id: uuid.UUID, asset_ids) -> dict:  # noqa: ANN001
    """CONTRACT: {asset_id: {"paths": n, "to_crown_jewel": bool, "max_score": float}}.

    Every stored path ends at a crown jewel, so any participation is on a path
    to one. Assets on no path are omitted. Reads the latest snapshot."""
    wanted = {str(a) for a in asset_ids or []}
    if not wanted:
        return {}
    snap = latest(session, org_id)
    if snap is None:
        return {}
    out: dict[str, dict] = {}
    for p in session.execute(select(ApPath).where(ApPath.organization_id == org_id,
                                                  ApPath.snapshot_id == snap.id)).scalars():
        for a in set(p.asset_ids or []) & wanted:
            entry = out.setdefault(a, {"paths": 0, "to_crown_jewel": True, "max_score": 0.0})
            entry["paths"] += 1
            entry["max_score"] = max(entry["max_score"], p.score)
    result = {}
    for a, v in out.items():
        try:
            result[uuid.UUID(a)] = v
        except ValueError:
            continue
    return result


def attack_path_factor(session: Session, org_id: uuid.UUID, findings: list) -> dict:
    from ...services.priority_factors import Contribution

    asset_ids = {f.asset_id for f in findings if getattr(f, "asset_id", None)}
    if not asset_ids:
        return {}
    snap = latest(session, org_id)
    if snap is None:
        return {}
    by_asset: dict[str, list[ApPath]] = {}
    by_finding: dict[str, list[ApPath]] = {}
    wanted = {str(a) for a in asset_ids}
    for p in session.execute(select(ApPath).where(ApPath.organization_id == org_id,
                                                  ApPath.snapshot_id == snap.id)).scalars():
        for a in set(p.asset_ids or []) & wanted:
            by_asset.setdefault(a, []).append(p)
        for fid in p.finding_ids or []:
            by_finding.setdefault(fid, []).append(p)
    out = {}
    for f in findings:
        steps = by_finding.get(str(f.id))
        if steps:
            best = max(steps, key=lambda p: p.score)
            out[f.id] = Contribution(
                points=round(min(25.0, 8.0 + best.score / 5.0), 2),
                label=f"Exploitable step on {len(steps)} potential attack path(s) to a crown jewel",
                evidence={"paths": [str(p.id) for p in steps[:10]], "max_score": best.score,
                          "snapshot": str(snap.id), "statement": STATEMENT},
                confidence=best.confidence)
            continue
        on = by_asset.get(str(f.asset_id))
        if on:
            best = max(on, key=lambda p: p.score)
            out[f.id] = Contribution(
                points=round(min(12.0, 3.0 + best.score / 10.0), 2),
                label=f"Asset lies on {len(on)} potential attack path(s) to a crown jewel",
                evidence={"paths": [str(p.id) for p in on[:10]], "max_score": best.score,
                          "snapshot": str(snap.id), "statement": STATEMENT},
                confidence="inferred")
    return out


def relationship_kinds() -> tuple[str, ...]:
    return REL_KINDS


def compromise_kinds() -> tuple[str, ...]:
    return COMPROMISE
