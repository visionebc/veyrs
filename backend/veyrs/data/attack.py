"""MITRE ATT&CK (Enterprise) technique catalogue -- the one shared copy.

Every module that names tactics or techniques reads it from here: detection
(rule coverage matrix, alert technique names), hunting (coverage view, template
tactics), and anything else that labels a technique id. It is reference data,
not a module: importing it does not need any module to be on.

The data file ``attack_enterprise.json`` (tactics in kill-chain order,
techniques and sub-techniques with their tactics) is generated from MITRE's
public STIX 2.1 bundle ``enterprise-attack.json``
(https://github.com/mitre-attack/attack-stix-data) by :func:`build` below.
Shipping a generated file rather than syncing a feed: the matrix must work on
an installation without Internet access and the catalogue changes twice a
year. Refresh it with::

    python -m veyrs.data.attack enterprise-attack.json

Attribution (MITRE ATT&CK Terms of Use): (c) The MITRE Corporation. This work
is reproduced and distributed with the permission of The MITRE Corporation.
"""
from __future__ import annotations

import functools
import json
import pathlib
import sys
from typing import Any

DATA = pathlib.Path(__file__).with_name("attack_enterprise.json")
ATTRIBUTION = ("MITRE ATT&CK® Enterprise. © The MITRE Corporation. This work is "
               "reproduced and distributed with the permission of The MITRE Corporation.")


@functools.lru_cache(maxsize=1)
def catalogue() -> dict:
    """{source, version, attribution, tactics: [...], techniques: [...], by_id: {id: technique}}."""
    with DATA.open(encoding="utf-8") as fh:
        data = json.load(fh)
    data["by_id"] = {t["id"]: t for t in data["techniques"]}
    return data


def technique(tid: str) -> dict | None:
    return catalogue()["by_id"].get(str(tid).upper())


def search(q: str | None = None, limit: int = 50) -> list[dict]:
    items = catalogue()["techniques"]
    if q:
        ql = q.strip().lower()
        items = [t for t in items if ql in t["id"].lower() or ql in t["name"].lower()]
    return items[:limit]


def tactics() -> list[dict]:
    """Tactics in kill-chain order: [{id, shortname, name}]."""
    return list(catalogue()["tactics"])


def tactic_shortnames() -> frozenset[str]:
    return frozenset(t["shortname"] for t in catalogue()["tactics"])


def tactics_of(tid: str) -> tuple[str, ...]:
    """Tactic short names of a technique; a sub-technique unknown to the
    catalogue inherits its parent's. () for an unknown id."""
    t = technique(tid)
    if t is None:
        t = technique(str(tid).upper().split(".")[0])
    return tuple(t["tactics"]) if t else ()


def name_of(tid: str) -> str | None:
    t = technique(tid)
    return t["name"] if t else None


def top_level() -> list[dict]:
    """Techniques without a parent (the matrix columns' rows)."""
    return [t for t in catalogue()["techniques"] if not t.get("parent")]


# --------------------------------------------------------------------------
# generator (run by a maintainer, never at runtime)
# --------------------------------------------------------------------------
def _ext_id(obj: dict) -> str | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def build(bundle: dict) -> dict:
    objects = bundle.get("objects") or []
    version = None
    for o in objects:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version") or o.get("x_mitre_attack_spec_version")
    matrix = next((o for o in objects if o.get("type") == "x-mitre-matrix"
                   and not o.get("revoked") and not o.get("x_mitre_deprecated")), None)
    tactic_objs = {o["id"]: o for o in objects if o.get("type") == "x-mitre-tactic"
                   and not o.get("revoked") and not o.get("x_mitre_deprecated")}
    order = matrix.get("tactic_refs") if matrix else list(tactic_objs)
    tactic_rows = [{"id": _ext_id(tactic_objs[r]), "shortname": tactic_objs[r]["x_mitre_shortname"],
                    "name": tactic_objs[r]["name"]} for r in order if r in tactic_objs]
    techniques: list[dict[str, Any]] = []
    for o in objects:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = _ext_id(o)
        if not tid:
            continue
        phases = [p["phase_name"] for p in o.get("kill_chain_phases") or []
                  if p.get("kill_chain_name") == "mitre-attack"]
        techniques.append({"id": tid, "name": o["name"], "tactics": phases,
                           "parent": tid.split(".")[0] if "." in tid else None})
    techniques.sort(key=lambda t: [int(x) for x in t["id"][1:].split(".")])
    return {"source": "MITRE ATT&CK Enterprise (enterprise-attack.json, STIX 2.1)",
            "version": version, "attribution": ATTRIBUTION, "tactics": tactic_rows,
            "techniques": techniques}


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python -m veyrs.data.attack <enterprise-attack.json>")
        return 2
    with open(argv[0], encoding="utf-8") as fh:
        bundle = json.load(fh)
    data = build(bundle)
    DATA.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n",
                    encoding="utf-8")
    catalogue.cache_clear()
    print(f"{len(data['tactics'])} tactics, {len(data['techniques'])} techniques -> {DATA}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main(sys.argv[1:]))
