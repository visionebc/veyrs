"""ATT&CK coverage matrix of the detection rules.

The technique catalogue itself is shared reference data
(:mod:`veyrs.data.attack`, MITRE ATT&CK Enterprise, generated from MITRE's
STIX bundle): detection, hunting and every other module read the same copy.
This module adds what is detection's own -- which live rules cover which
technique -- and re-exports the catalogue helpers its API uses.

Attribution (MITRE ATT&CK Terms of Use): (c) The MITRE Corporation. This work
is reproduced and distributed with the permission of The MITRE Corporation.
"""
from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...data.attack import ATTRIBUTION, catalogue, search, technique  # noqa: F401 - re-exported


def coverage(session: Session, org_id: uuid.UUID, *, include_disabled: bool = False) -> dict:
    """Tactics x techniques with the live rules covering each technique.

    A rule covers the techniques it names; a sub-technique also counts for its
    parent (shown separately so "T1110 covered" does not hide which variants
    are). ``live`` = deployed, enabled, not auto-disabled.
    """
    from .models import DetectionRule

    cat = catalogue()
    rows = session.execute(select(
        DetectionRule.id, DetectionRule.key, DetectionRule.name, DetectionRule.technique_ids,
        DetectionRule.enabled, DetectionRule.deployed_version, DetectionRule.status,
        DetectionRule.auto_disabled_at).where(DetectionRule.organization_id == org_id)).all()
    by_tech: dict[str, list[dict]] = {}
    unknown: dict[str, int] = {}
    for rid, key, name, techs, enabled, deployed, status, auto in rows:
        live = bool(enabled and deployed is not None and status != "retired" and auto is None)
        if status == "retired" or (not live and not include_disabled):
            continue
        for t in techs or []:
            t = str(t).upper()
            if t not in cat["by_id"]:
                unknown[t] = unknown.get(t, 0) + 1
                continue
            entry = {"id": str(rid), "key": key, "name": name, "live": live, "via": t}
            by_tech.setdefault(t, []).append(entry)
            parent = cat["by_id"][t].get("parent")
            if parent:
                by_tech.setdefault(parent, []).append({**entry, "sub": True})
    tactics = []
    for tac in cat["tactics"]:
        techniques = []
        for t in cat["techniques"]:
            if t.get("parent") or tac["shortname"] not in t["tactics"]:
                continue
            covering = by_tech.get(t["id"], [])
            subs = [s for s in cat["techniques"] if s.get("parent") == t["id"]]
            techniques.append({
                "id": t["id"], "name": t["name"], "rules": len({r["id"] for r in covering}),
                "direct": len({r["id"] for r in covering if not r.get("sub")}),
                "rule_list": covering[:20],
                "subtechniques": [{"id": s["id"], "name": s["name"],
                                   "rules": len({r["id"] for r in by_tech.get(s["id"], [])})}
                                  for s in subs],
            })
        covered = sum(1 for t in techniques if t["rules"])
        tactics.append({"id": tac["id"], "shortname": tac["shortname"], "name": tac["name"],
                        "techniques": techniques, "covered": covered, "total": len(techniques)})
    total = len([t for t in cat["techniques"] if not t.get("parent")])
    covered_ids = {t for t in by_tech if not cat["by_id"][t].get("parent")}
    return {"version": cat.get("version"), "attribution": ATTRIBUTION, "tactics": tactics,
            "summary": {"techniques": total, "covered": len(covered_ids),
                        "percent": round(100.0 * len(covered_ids) / total, 1) if total else 0.0},
            "unknown_techniques": unknown, "include_disabled": include_disabled}
