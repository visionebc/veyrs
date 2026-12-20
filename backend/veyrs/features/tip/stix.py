"""STIX 2.1 bundles: validation, import (mapping onto the TIP tables) and export.

Written from the OASIS STIX 2.1 specification (no third-party STIX library).

Import mapping:

* ``indicator`` (``pattern_type`` stix) -> one TIP indicator per ``=``
  comparison of its pattern (see ``normalize.parse_pattern``); other pattern
  languages (sigma, snort, yara, ...) are counted ``unsupported_pattern``;
* the SDOs in ``service.OBJECT_TYPES`` -> ``tip_objects`` (type-specific
  properties kept in ``properties``; a report's ``object_refs`` translated);
* ``relationship`` -> ``tip_relationships`` (refs translated through the id
  map of this import -- an indicator that already existed under another id
  keeps its id -- and skipped when an end is unknown);
* ``sighting`` of an indicator -> a manual sighting (``where`` = the names of
  ``where_sighted_refs`` identities, else "external");
* ``marking-definition`` -> the TLP of the objects that reference it; cyber
  observables (``ipv4-addr``, ``file``, ...) are observations, not threats,
  and are skipped (counted).

Export: only the selected objects whose TLP is at or below ``max_tlp``, the
relationships between exported objects, and the TLP marking definitions used.
Sightings are exported without ``where_sighted_refs`` -- where an indicator was
seen inside the estate is the tenant's own information, not the community's.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import set_tenant
from . import normalize as nz
from . import service as svc
from .models import TipFeed, TipIndicator, TipObject, TipRelationship, TipSighting

UTC = dt.timezone.utc
MAX_OBJECTS = 50000

#: TLP 1.0 marking definitions defined in the STIX 2.1 specification (section 7.2.1, TLP).
TLP_MARKINGS = {
    "clear": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}
_MARKING_TLP = {v: k for k, v in TLP_MARKINGS.items()}
AMBER_STRICT_MARKING = "marking-definition--" + str(uuid.uuid5(svc.NAMESPACE, "tlp:amber+strict"))
_MARKING_TLP[AMBER_STRICT_MARKING] = "amber+strict"
SCO_TYPES = {"ipv4-addr", "ipv6-addr", "domain-name", "url", "file", "email-addr", "email-message",
             "network-traffic", "process", "software", "user-account", "windows-registry-key",
             "x509-certificate", "mac-addr", "autonomous-system", "artifact", "directory", "mutex"}
_PROPS_SKIP = {"type", "id", "spec_version", "created", "modified", "name", "description",
               "aliases", "labels", "confidence", "revoked", "first_seen", "last_seen",
               "external_references", "kill_chain_phases", "object_marking_refs",
               "created_by_ref", "granular_markings", "lang", "x_veyrs_tlp"}


class StixError(ValueError):
    pass


def _ts(v: Any) -> str | None:
    t = svc.aware(v)
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" if t else None


def validate_bundle(bundle: Any) -> list[dict]:
    """The bundle's objects, or StixError naming the first structural problem."""
    if not isinstance(bundle, dict):
        raise StixError("a STIX bundle must be a JSON object")
    if bundle.get("type") != "bundle":
        raise StixError("type must be 'bundle'")
    if not svc._valid_stix_id(bundle.get("id"), "bundle"):
        raise StixError("id must be 'bundle--<uuid>'")
    objects = bundle.get("objects", [])
    if not isinstance(objects, list):
        raise StixError("objects must be a list")
    if len(objects) > MAX_OBJECTS:
        raise StixError(f"more than {MAX_OBJECTS} objects in one bundle")
    for i, o in enumerate(objects):
        if not isinstance(o, dict):
            raise StixError(f"objects[{i}] is not an object")
        t = o.get("type")
        if not isinstance(t, str) or not t:
            raise StixError(f"objects[{i}] has no type")
        if not svc._valid_stix_id(o.get("id"), t):
            raise StixError(f"objects[{i}].id must be '{t}--<uuid>'")
        sv = o.get("spec_version")
        if sv is not None and sv != "2.1" and t not in SCO_TYPES:
            raise StixError(f"objects[{i}] has spec_version {sv!r}; only 2.1 is supported")
        if t == "indicator" and not (o.get("pattern") and o.get("valid_from")):
            raise StixError(f"objects[{i}] (indicator) needs pattern and valid_from")
        if t == "relationship" and not (o.get("relationship_type") and o.get("source_ref")
                                        and o.get("target_ref")):
            raise StixError(f"objects[{i}] (relationship) needs relationship_type, source_ref, target_ref")
        if t == "sighting" and not o.get("sighting_of_ref"):
            raise StixError(f"objects[{i}] (sighting) needs sighting_of_ref")
    return objects


def _tlp_of(o: dict, markings: dict[str, str], default: str) -> str:
    if o.get("x_veyrs_tlp"):
        return nz.normalize_tlp(o["x_veyrs_tlp"], default)
    best = None
    for ref in o.get("object_marking_refs") or []:
        tlp = markings.get(ref) or _MARKING_TLP.get(ref)
        if tlp and (best is None or nz.TLP_RANK[tlp] > nz.TLP_RANK[best]):
            best = tlp
    return best or default


def _marking_tlp(o: dict) -> str | None:
    if o["id"] in _MARKING_TLP:
        return _MARKING_TLP[o["id"]]
    d = o.get("definition") or {}
    for candidate in (d.get("tlp") if isinstance(d, dict) else None, o.get("name"),
                      d.get("statement") if isinstance(d, dict) else None):
        if isinstance(candidate, str) and candidate.strip():
            t = nz.normalize_tlp(candidate.strip().lower().replace("tlp:", ""), "")
            if t:
                return t
    ext = o.get("extensions") or {}
    for v in ext.values() if isinstance(ext, dict) else []:
        if isinstance(v, dict) and isinstance(v.get("tlp_2_0"), str):
            t = nz.normalize_tlp(v["tlp_2_0"], "")
            if t:
                return t
    return None


def import_bundle(session: Session, org_id: uuid.UUID, bundle: Any, *, feed: TipFeed | None = None,
                  actor_label: str | None = None, default_tlp: str | None = None,
                  default_confidence: int | None = None, dry_run: bool = False) -> dict:
    objects = validate_bundle(bundle)
    default_tlp = nz.normalize_tlp(default_tlp or (feed.default_tlp if feed else "green"))
    default_conf = default_confidence if default_confidence is not None else \
        (feed.default_confidence if feed else 50)
    counts = {"objects": len(objects), "indicators_created": 0, "indicators_updated": 0,
              "objects_created": 0, "objects_updated": 0, "relationships_created": 0,
              "relationships_skipped": 0, "sightings": 0, "unsupported_pattern": 0,
              "observables_skipped": 0, "invalid": 0, "other_skipped": 0}
    errors: list[str] = []
    markings: dict[str, str] = {}
    identities: dict[str, str] = {}
    idmap: dict[str, str] = {}

    def run() -> None:
        for o in objects:
            if o["type"] == "marking-definition":
                t = _marking_tlp(o)
                if t:
                    markings[o["id"]] = t
            elif o["type"] == "identity" and o.get("name"):
                identities[o["id"]] = str(o["name"])[:200]
        # 1. SDOs
        for o in objects:
            if o["type"] not in svc.OBJECT_TYPES:
                continue
            props = {k: v for k, v in o.items() if k not in _PROPS_SKIP}
            data = {"type": o["type"], "stix_id": o["id"],
                    "name": o.get("name") or (o.get("external_references") or [{}])[0].get("external_id")
                    or o["id"],
                    "description": o.get("description"), "aliases": o.get("aliases") or [],
                    "labels": list(o.get("labels") or []) + list(o.get("malware_types") or [])
                    + list(o.get("threat_actor_types") or []) + list(o.get("report_types") or []),
                    "confidence": o.get("confidence", default_conf),
                    "tlp": _tlp_of(o, markings, default_tlp), "revoked": bool(o.get("revoked")),
                    "first_seen": o.get("first_seen"), "last_seen": o.get("last_seen"),
                    "published": o.get("published"),
                    "external_references": o.get("external_references") or [],
                    "kill_chain_phases": o.get("kill_chain_phases") or [], "properties": props}
            try:
                with session.begin_nested():
                    _row, created = svc.upsert_object(session, org_id, data, feed=feed,
                                                      actor_label=actor_label)
                counts["objects_created" if created else "objects_updated"] += 1
                idmap[o["id"]] = o["id"]
            except (svc.TipError, ValueError) as exc:
                counts["invalid"] += 1
                if len(errors) < 20:
                    errors.append(f"{o['id']}: {exc}")
        # 2. indicators
        items: list[svc.IndicatorInput] = []
        for o in objects:
            if o["type"] != "indicator":
                continue
            if (o.get("pattern_type") or "stix") != "stix":
                counts["unsupported_pattern"] += 1
                continue
            try:
                values = nz.parse_pattern(o["pattern"])
            except nz.UnsupportedPattern as exc:
                counts["unsupported_pattern"] += 1
                if len(errors) < 20:
                    errors.append(f"{o['id']}: {exc}")
                continue
            for type_, value in values:
                items.append(svc.IndicatorInput(
                    type=type_, value=value, confidence=o.get("confidence", default_conf),
                    valid_from=o.get("valid_from"), valid_until=o.get("valid_until"),
                    revoked=bool(o.get("revoked")), tlp=_tlp_of(o, markings, default_tlp),
                    labels=list(o.get("labels") or []) + list(o.get("indicator_types") or []),
                    name=o.get("name"), description=o.get("description"),
                    kill_chain_phases=o.get("kill_chain_phases") or [],
                    external_refs=o.get("external_references") or [], stix_id=o["id"]))
        if items:
            res = svc.upsert_many(session, org_id, items, feed=feed, actor_label=actor_label,
                                  source_label=None if feed else "STIX import")
            counts["indicators_created"] += res["counts"]["created"]
            counts["indicators_updated"] += res["counts"]["updated"] + res["counts"]["unchanged"]
            counts["invalid"] += res["counts"]["invalid"]
            errors.extend(res["errors"][: max(0, 20 - len(errors))])
            idmap.update(res["idmap"])
        # 3. report object_refs (translated now that every id is known)
        for o in objects:
            if o["type"] == "report" and o.get("object_refs"):
                row = session.execute(select(TipObject).where(
                    TipObject.organization_id == org_id, TipObject.stix_id == o["id"])).scalar_one_or_none()
                if row is not None:
                    props = dict(row.properties or {})
                    props["object_refs"] = [idmap.get(r, r) for r in o["object_refs"]][:5000]
                    row.properties = props
        session.flush()
        # 4. relationships + sightings
        for o in objects:
            if o["type"] == "relationship":
                src = idmap.get(o["source_ref"])
                dst = idmap.get(o["target_ref"])
                if src is None and svc.ref_exists(session, org_id, o["source_ref"]):
                    src = o["source_ref"]
                if dst is None and svc.ref_exists(session, org_id, o["target_ref"]):
                    dst = o["target_ref"]
                if not src or not dst or src == dst:
                    counts["relationships_skipped"] += 1
                    continue
                try:
                    with session.begin_nested():
                        _r, created = svc.add_relationship(
                            session, org_id, source_ref=src, relationship_type=o["relationship_type"],
                            target_ref=dst, description=o.get("description"),
                            confidence=o.get("confidence"), start_time=o.get("start_time"),
                            stop_time=o.get("stop_time"), tlp=_tlp_of(o, markings, default_tlp),
                            stix_id=o["id"], feed=feed, actor_label=actor_label, check_refs=False)
                    counts["relationships_created" if created else "relationships_skipped"] += 1
                except svc.TipError:
                    counts["relationships_skipped"] += 1
            elif o["type"] == "sighting":
                ref = idmap.get(o["sighting_of_ref"], o["sighting_of_ref"])
                ind = session.execute(select(TipIndicator).where(
                    TipIndicator.organization_id == org_id, TipIndicator.stix_id == ref)).scalar_one_or_none()
                if ind is None:
                    counts["other_skipped"] += 1
                    continue
                where = ", ".join(identities.get(r, r) for r in (o.get("where_sighted_refs") or [])) \
                    or (feed.name if feed else "external")
                first = svc.aware(o.get("first_seen")) or svc.aware(o.get("created")) or svc.now_utc()
                last = svc.aware(o.get("last_seen")) or first
                svc.upsert_sighting(session, org_id, ind, origin="manual", where_kind="other",
                                    where_value=where, count=max(1, int(o.get("count") or 1)),
                                    first_seen=first, last_seen=last,
                                    note=o.get("description"), actor_label=actor_label)
                counts["sightings"] += 1
            elif o["type"] in SCO_TYPES or o["type"] == "observed-data":
                counts["observables_skipped"] += 1
            elif o["type"] not in svc.OBJECT_TYPES and o["type"] not in ("indicator", "marking-definition",
                                                                          "identity"):
                counts["other_skipped"] += 1

    set_tenant(session, org_id)
    if dry_run:
        tx = session.begin_nested()
        try:
            run()
        finally:
            tx.rollback()
    else:
        run()
    return {"counts": counts, "errors": errors, "dry_run": dry_run}


# --------------------------------------------------------------------------
# export
# --------------------------------------------------------------------------
def _marking_object(tlp: str) -> dict:
    if tlp == "amber+strict":
        return {"type": "marking-definition", "spec_version": "2.1", "id": AMBER_STRICT_MARKING,
                "created": "2022-10-01T00:00:00.000Z", "name": "TLP:AMBER+STRICT",
                "definition_type": "statement", "definition": {"statement": "TLP:AMBER+STRICT"}}
    legacy = "white" if tlp == "clear" else tlp
    return {"type": "marking-definition", "spec_version": "2.1", "id": TLP_MARKINGS[tlp],
            "created": "2017-01-20T00:00:00.000Z", "name": f"TLP:{legacy.upper()}",
            "definition_type": "tlp", "definition": {"tlp": legacy}}


def _common(row: Any, tlp: str, producer: str) -> dict:
    return {"spec_version": "2.1", "created": _ts(row.created_at), "modified": _ts(row.updated_at),
            "created_by_ref": producer, "object_marking_refs": [
                AMBER_STRICT_MARKING if tlp == "amber+strict" else TLP_MARKINGS[tlp]],
            "x_veyrs_tlp": tlp}


def export_bundle(session: Session, org_id: uuid.UUID, *, ids: list[str] | None = None,
                  types: list[str] | None = None, max_tlp: str = "green", active_only: bool = True,
                  include_relationships: bool = True, include_sightings: bool = False,
                  limit: int = 20000) -> tuple[dict, int]:
    """(STIX 2.1 bundle of the selection, number of objects withheld by the TLP rule)."""
    if not ids and not types:
        raise StixError("select objects: give ids and/or types")
    max_rank = nz.TLP_RANK[nz.normalize_tlp(max_tlp, "green")]
    allowed = [t for t, r in nz.TLP_RANK.items() if r <= max_rank]
    now = svc.now_utc()
    min_conf = int(svc.get_settings(session, org_id)["min_active_confidence"])
    set_tenant(session, org_id)
    want_ids = {str(i) for i in (ids or [])}
    uuids = []
    for i in want_ids:
        try:
            uuids.append(uuid.UUID(i))
        except ValueError:
            pass
    types = set(types or [])
    producer = "identity--" + str(uuid.uuid5(svc.NAMESPACE, f"producer:{org_id}"))
    out: list[dict] = [{"type": "identity", "spec_version": "2.1", "id": producer,
                        "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
                        "name": "VEYRS threat intelligence export", "identity_class": "system"}]
    exported: set[str] = set()
    used_tlp: set[str] = set()
    withheld = 0

    from sqlalchemy import or_

    ind_stmt = select(TipIndicator).where(TipIndicator.organization_id == org_id)
    conds = []
    if "indicator" in types:
        conds.append(TipIndicator.id.isnot(None))
    if want_ids:
        conds.append(TipIndicator.stix_id.in_(want_ids))
        if uuids:
            conds.append(TipIndicator.id.in_(uuids))
    if conds:
        stmt = ind_stmt.where(or_(*conds))
        if active_only:
            stmt = stmt.where(svc.active_clause(now, min_conf))
        for r in session.execute(stmt.limit(limit)).scalars():
            if r.tlp not in allowed:
                withheld += 1
                continue
            o = {"type": "indicator", "id": r.stix_id, **_common(r, r.tlp, producer),
                 "name": r.name or f"{r.type}: {r.value_norm}"[:200], "pattern": r.pattern,
                 "pattern_type": "stix", "pattern_version": "2.1", "valid_from": _ts(r.valid_from),
                 "confidence": r.confidence, "labels": list(r.labels or []),
                 "indicator_types": ["malicious-activity"]}
            if r.description:
                o["description"] = r.description
            if r.valid_until:
                o["valid_until"] = _ts(r.valid_until)
            if r.revoked:
                o["revoked"] = True
            if r.kill_chain_phases:
                o["kill_chain_phases"] = list(r.kill_chain_phases)
            refs = list(r.external_refs or []) + [
                {"source_name": "mitre-attack", "external_id": t} for t in (r.technique_ids or [])
                if not any(isinstance(x, dict) and x.get("external_id") == t for x in r.external_refs or [])]
            if refs:
                o["external_references"] = refs
            out.append(o)
            exported.add(r.stix_id)
            used_tlp.add(r.tlp)
    obj_types = types & set(svc.OBJECT_TYPES)
    conds = []
    if obj_types:
        conds.append(TipObject.type.in_(obj_types))
    if want_ids:
        conds.append(TipObject.stix_id.in_(want_ids))
        if uuids:
            conds.append(TipObject.id.in_(uuids))
    if conds:
        for r in session.execute(select(TipObject).where(TipObject.organization_id == org_id, or_(*conds))
                                 .limit(limit)).scalars():
            if r.tlp not in allowed:
                withheld += 1
                continue
            o = {"type": r.type, "id": r.stix_id, **_common(r, r.tlp, producer), "name": r.name,
                 "confidence": r.confidence}
            for k, v in (r.properties or {}).items():
                if k.startswith("x_") or k in ("object_refs",):
                    continue
                o.setdefault(k, v)
            if r.description:
                o["description"] = r.description
            if r.aliases:
                o["aliases"] = list(r.aliases)
            if r.labels:
                o["labels"] = list(r.labels)
            if r.revoked:
                o["revoked"] = True
            if r.first_seen and r.type in ("campaign", "intrusion-set", "threat-actor", "malware",
                                           "infrastructure"):
                o["first_seen"] = _ts(r.first_seen)
            if r.last_seen and r.type in ("campaign", "intrusion-set", "threat-actor", "malware",
                                          "infrastructure"):
                o["last_seen"] = _ts(r.last_seen)
            if r.kill_chain_phases:
                o["kill_chain_phases"] = list(r.kill_chain_phases)
            if r.external_refs:
                o["external_references"] = list(r.external_refs)
            if r.type == "report":
                o["published"] = _ts(r.first_seen or r.created_at)
                o["_refs"] = list((r.properties or {}).get("object_refs") or [])
            if r.type == "malware":
                o.setdefault("is_family", True)
            out.append(o)
            exported.add(r.stix_id)
            used_tlp.add(r.tlp)
    # Report refs: only what is exported (a dangling ref would disclose a withheld id).
    for o in out:
        if "_refs" in o:
            refs = [x for x in o.pop("_refs") if x in exported]
            o["object_refs"] = refs or [producer]
    if include_relationships and exported:
        ex = list(exported)
        for r in session.execute(select(TipRelationship).where(
                TipRelationship.organization_id == org_id, TipRelationship.source_ref.in_(ex),
                TipRelationship.target_ref.in_(ex))).scalars():
            if r.tlp not in allowed:
                withheld += 1
                continue
            o = {"type": "relationship", "id": r.stix_id, **_common(r, r.tlp, producer),
                 "relationship_type": r.relationship_type, "source_ref": r.source_ref,
                 "target_ref": r.target_ref, "confidence": r.confidence}
            if r.description:
                o["description"] = r.description
            if r.start_time:
                o["start_time"] = _ts(r.start_time)
            if r.stop_time:
                o["stop_time"] = _ts(r.stop_time)
            out.append(o)
            used_tlp.add(r.tlp)
    if include_sightings and exported:
        rows = session.execute(select(TipSighting, TipIndicator).join(
            TipIndicator, TipIndicator.id == TipSighting.indicator_id).where(
            TipSighting.organization_id == org_id, TipIndicator.stix_id.in_(list(exported)))).all()
        for s, ind in rows:
            out.append({"type": "sighting", "id": s.stix_id, **_common(s, ind.tlp, producer),
                        "sighting_of_ref": ind.stix_id, "count": s.count,
                        "first_seen": _ts(s.first_seen), "last_seen": _ts(s.last_seen)})
    out.extend(_marking_object(t) for t in sorted(used_tlp, key=lambda t: nz.TLP_RANK[t]))
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": out}, withheld


__all__ = ["validate_bundle", "import_bundle", "export_bundle", "StixError", "TLP_MARKINGS"]
