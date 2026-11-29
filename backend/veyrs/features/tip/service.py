"""Threat intelligence platform: the logic behind the API, the feeds and the seams.

Public functions other modules may call (CONTRACTS.md):

    from veyrs.features.tip import service as tip
    tip.lookup(session, org_id, ["192.0.2.7", "evil.example"]) -> {value: [indicator summaries]}

``lookup`` only ever returns ACTIVE indicators: not revoked, inside
``valid_from``/``valid_until``, and at or above the tenant's
``min_active_confidence`` after age decay. The same predicate is applied by the
events matcher (``matcher.py``) and the VQL ``indicators`` lookup -- an expired
or low-confidence indicator is never treated as a threat anywhere.

The caller commits.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import ipaddress
import logging
import uuid
from typing import Any, Iterable

from sqlalchemy import and_, cast, delete, func, or_, select
from sqlalchemy.dialects.postgresql import INET, insert as pg_insert
from sqlalchemy.orm import Session

from ...db import set_tenant
from . import normalize as nz
from .models import TipFeed, TipIndicator, TipObject, TipRelationship, TipSighting
from .settings import bump_generation, get_settings

log = logging.getLogger("veyrs.tip")
UTC = dt.timezone.utc
NAMESPACE = uuid.UUID("5b8a3f8e-3d2c-4f0b-9a67-2f1c8f0d7e11")

OBJECT_TYPES = ("threat-actor", "campaign", "malware", "intrusion-set", "attack-pattern",
                "infrastructure", "report", "tool", "vulnerability", "identity",
                "course-of-action")
RELATIONSHIP_TYPES = ("uses", "targets", "indicates", "attributed-to", "related-to",
                      "variant-of", "mitigates", "exploits", "communicates-with",
                      "consists-of", "controls", "delivers", "derived-from", "duplicate-of",
                      "hosts", "located-at", "owns", "authored-by", "beacons-to",
                      "compromises", "downloads", "drops", "originates-from", "impersonates",
                      "investigates", "has", "based-on")
#: Object types that make a CVE "actively exploited" when they target it.
ACTOR_TYPES = ("campaign", "threat-actor", "intrusion-set", "malware", "tool")
MAX_LOOKUP_VALUES = 1000


class TipError(ValueError):
    pass


def now_utc() -> dt.datetime:
    return dt.datetime.now(UTC)


def aware(ts: Any) -> dt.datetime | None:
    if ts is None or ts == "":
        return None
    if isinstance(ts, dt.datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=UTC)
    if isinstance(ts, dt.date):
        return dt.datetime(ts.year, ts.month, ts.day, tzinfo=UTC)
    if isinstance(ts, (int, float)):
        return dt.datetime.fromtimestamp(float(ts), UTC)
    text = str(ts).strip()
    if text.isdigit():
        return dt.datetime.fromtimestamp(int(text), UTC)
    try:
        v = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            v = dt.datetime.strptime(text[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            try:
                v = dt.datetime.strptime(text[:10], "%Y-%m-%d")
            except ValueError:
                return None
    return v if v.tzinfo else v.replace(tzinfo=UTC)


def stix_id_for(kind: str, *parts: Any) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, '|'.join(str(p) for p in parts))}"


def _valid_stix_id(value: Any, kind: str | None = None) -> bool:
    if not isinstance(value, str) or "--" not in value:
        return False
    t, _, rest = value.partition("--")
    if kind and t != kind:
        return False
    try:
        uuid.UUID(rest)
    except ValueError:
        return False
    return True


def feed_weight(reliability: str | None, credibility: int | str | None, cfg: dict) -> float:
    if not reliability and not credibility:
        return 1.0
    rw = cfg["reliability_weights"].get(str(reliability or "F").upper(), 0.6)
    cw = cfg["credibility_weights"].get(str(credibility or 6), 0.6)
    return (float(rw) + float(cw)) / 2.0


def decayed(base: int, type_: str, reference: dt.datetime | None, now: dt.datetime, cfg: dict) -> int:
    half = float(cfg["decay_half_life_days"].get(type_, 0) or 0)
    if half <= 0 or reference is None:
        return int(base)
    age_days = max(0.0, (now - reference).total_seconds() / 86400.0)
    return int(round(base * 0.5 ** (age_days / half)))


def state_of(ind: TipIndicator, now: dt.datetime, min_conf: int) -> str:
    if ind.revoked:
        return "revoked"
    if ind.valid_until is not None and aware(ind.valid_until) <= now:
        return "expired"
    if aware(ind.valid_from) > now:
        return "pending"
    if ind.confidence < min_conf:
        return "low_confidence"
    return "active"


def active_clause(now: dt.datetime, min_conf: int):  # noqa: ANN201 - SQLAlchemy expression
    return and_(TipIndicator.revoked.is_(False), TipIndicator.valid_from <= now,
                or_(TipIndicator.valid_until.is_(None), TipIndicator.valid_until > now),
                TipIndicator.confidence >= min_conf)


# --------------------------------------------------------------------------
# indicators
# --------------------------------------------------------------------------
@dataclasses.dataclass
class IndicatorInput:
    type: str | None
    value: str
    confidence: int | None = None
    valid_from: Any = None
    valid_until: Any = None
    revoked: bool = False
    tlp: str | None = None
    labels: list[str] = dataclasses.field(default_factory=list)
    name: str | None = None
    description: str | None = None
    kill_chain_phases: list[dict] = dataclasses.field(default_factory=list)
    technique_ids: list[str] = dataclasses.field(default_factory=list)
    external_refs: list[dict] = dataclasses.field(default_factory=list)
    stix_id: str | None = None
    pattern: str | None = None
    first_seen: Any = None
    last_seen: Any = None


def _norm_list(values: Iterable[Any], upper: bool = False, limit: int = 64) -> list[str]:
    out: list[str] = []
    for v in values or []:
        s = str(v).strip()
        if not s:
            continue
        s = s.upper() if upper else s
        if s not in out:
            out.append(s[:200])
    return out[:limit]


def _merge_dicts(old: list, new: list, key: str, limit: int = 50) -> list:
    seen = {json_key(x, key) for x in old}
    out = list(old)
    for x in new or []:
        if isinstance(x, dict) and json_key(x, key) not in seen:
            out.append(x)
            seen.add(json_key(x, key))
    return out[-limit:]


def json_key(x: Any, key: str) -> str:
    if not isinstance(x, dict):
        return repr(x)
    if key == "kill_chain":
        return f"{x.get('kill_chain_name')}|{x.get('phase_name')}"
    return str(x.get("url") or x.get("external_id") or x.get("source_name") or repr(sorted(x.items())))


def _techniques_from(phases: list[dict], refs: list[dict]) -> list[str]:
    out = []
    for r in refs or []:
        if isinstance(r, dict) and str(r.get("source_name", "")).lower() in ("mitre-attack", "mitre attack") \
                and r.get("external_id"):
            out.append(str(r["external_id"]).upper())
    return out


def _prepare(item: IndicatorInput, *, cfg: dict, weight: float, default_conf: int,
             default_tlp: str, default_days: int, now: dt.datetime) -> dict:
    type_ = item.type if item.type and item.type != "auto" else nz.detect_type(item.value)
    if not type_:
        raise nz.IndicatorError(f"cannot tell the indicator type of {str(item.value)[:80]!r}")
    value_norm, net = nz.normalize(type_, item.value)
    if type_ == "ip" and net and "/" in str(item.value):
        type_ = "cidr"
    if type_ == "cidr":
        n = ipaddress.ip_network(value_norm)
        if n.prefixlen == n.max_prefixlen:   # a /32 is an address
            type_, value_norm = "ip", str(n.network_address)
    conf_in = default_conf if item.confidence is None else int(item.confidence)
    conf_in = max(0, min(100, conf_in))
    base = int(round(conf_in * weight))
    valid_from = aware(item.valid_from) or aware(item.first_seen) or now
    valid_until = aware(item.valid_until)
    if valid_until is None:
        days = default_days or int(cfg["default_lifetime_days"].get(type_, 0) or 0)
        if days > 0:
            valid_until = max(valid_from, aware(item.last_seen) or now) + dt.timedelta(days=days)
    refs = [r for r in (item.external_refs or []) if isinstance(r, dict)][:20]
    phases = [p for p in (item.kill_chain_phases or []) if isinstance(p, dict)][:20]
    techniques = _norm_list(list(item.technique_ids or []) + _techniques_from(phases, refs), upper=True)
    return {
        "type": type_, "value": str(nz.refang(item.value))[:4000], "value_norm": value_norm,
        "net": net, "pattern": nz.build_pattern(type_, value_norm),
        "name": (item.name or None) and str(item.name)[:400],
        "description": item.description or None,
        "base_confidence": base, "valid_from": valid_from, "valid_until": valid_until,
        "revoked": bool(item.revoked), "tlp": nz.normalize_tlp(item.tlp, default_tlp),
        "labels": _norm_list(item.labels), "kill_chain_phases": phases,
        "technique_ids": techniques, "external_refs": refs,
        "first_seen_at": aware(item.first_seen) or now, "last_seen_at": aware(item.last_seen) or now,
        "stix_id": item.stix_id if _valid_stix_id(item.stix_id, "indicator") else None,
    }


def _source_entry(feed: TipFeed | None, source_label: str | None, confidence: int,
                  now: dt.datetime) -> dict | None:
    if feed is None and not source_label:
        return None
    return {"feed_id": str(feed.id) if feed else None,
            "name": feed.name if feed else source_label,
            "reliability": feed.reliability if feed else None,
            "credibility": feed.credibility if feed else None,
            "confidence": confidence, "first_seen": now.isoformat(), "last_seen": now.isoformat()}


def _merge_source(sources: list, entry: dict | None) -> list:
    if entry is None:
        return list(sources or [])
    out = []
    found = False
    for s in sources or []:
        same = (entry["feed_id"] and s.get("feed_id") == entry["feed_id"]) or \
               (not entry["feed_id"] and not s.get("feed_id") and s.get("name") == entry["name"])
        if same:
            found = True
            s = {**s, "last_seen": entry["last_seen"], "confidence": entry["confidence"],
                 "reliability": entry["reliability"], "credibility": entry["credibility"]}
        out.append(s)
    if not found:
        out.append(entry)
    return out[-20:]


def upsert_many(session: Session, org_id: uuid.UUID, items: Iterable[IndicatorInput], *,
                feed: TipFeed | None = None, source_label: str | None = None,
                actor_label: str | None = None, now: dt.datetime | None = None,
                chunk: int = 1000) -> dict:
    """Create or merge indicators in bulk. Returns counts and the stix-id map.

    Merge rules (one indicator per normalized value): base confidence = the
    highest asserted; valid_until = the latest; labels / techniques / kill
    chain / references are unioned; every asserting feed is kept in
    ``sources``; ``revoked`` from a feed revokes; a re-assertion with a
    future validity revives an expired indicator.
    """
    now = now or now_utc()
    cfg = get_settings(session, org_id)
    set_tenant(session, org_id)
    weight = feed_weight(feed.reliability, feed.credibility, cfg) if feed else 1.0
    default_conf = feed.default_confidence if feed else 50
    default_tlp = feed.default_tlp if feed else "green"
    default_days = feed.valid_days if feed else 0
    feed_labels = list(feed.default_labels or []) if feed else []
    counts = {"received": 0, "created": 0, "updated": 0, "unchanged": 0, "invalid": 0}
    errors: list[str] = []
    idmap: dict[str, str] = {}
    keys: list[tuple[str, str]] = []
    batch: list[tuple[IndicatorInput, dict]] = []

    def flush_batch() -> None:
        if not batch:
            return
        keys = {(p["type"], p["value_norm"]) for _, p in batch}
        existing = {(r.type, r.value_norm): r for r in session.execute(
            select(TipIndicator).where(TipIndicator.organization_id == org_id,
                                       TipIndicator.value_norm.in_({k[1] for k in keys}))).scalars()
            if (r.type, r.value_norm) in keys}
        new_rows: dict[tuple[str, str], dict] = {}
        for item, p in batch:
            key = (p["type"], p["value_norm"])
            entry = _source_entry(feed, source_label, p["base_confidence"], now)
            row = existing.get(key)
            if row is None and key in new_rows:
                r = new_rows[key]
                r["base_confidence"] = max(r["base_confidence"], p["base_confidence"])
                r["confidence"] = r["base_confidence"]
                r["labels"] = _norm_list(r["labels"] + p["labels"])
                if item.stix_id:
                    idmap.setdefault(item.stix_id, r["stix_id"])
                continue
            if row is None:
                sid = p["stix_id"] or stix_id_for("indicator", org_id, *key)
                if p["stix_id"] and any(r["stix_id"] == sid for r in new_rows.values()):
                    sid = stix_id_for("indicator", org_id, *key)
                rec = {k: v for k, v in p.items() if k != "stix_id"}
                rec.update(id=uuid.uuid4(), organization_id=org_id, stix_id=sid,
                           confidence=decayed(p["base_confidence"], p["type"], p["last_seen_at"], now, cfg),
                           labels=_norm_list(p["labels"] + feed_labels),
                           sources=[entry] if entry else [],
                           source=(feed.name if feed else source_label),
                           reliability=feed.reliability if feed else None,
                           credibility=feed.credibility if feed else None,
                           feed_id=feed.id if feed else None, created_by_label=actor_label,
                           decayed_at=now, sighting_count=0, pattern_type="stix",
                           created_at=now, updated_at=now)
                new_rows[key] = rec
                if item.stix_id:
                    idmap.setdefault(item.stix_id, sid)
                continue
            if item.stix_id:
                idmap.setdefault(item.stix_id, row.stix_id)
            before = (row.base_confidence, row.valid_until, row.revoked, list(row.labels or []),
                      list(row.technique_ids or []))
            row.base_confidence = max(row.base_confidence, p["base_confidence"])
            # The latest validity wins; None means "no end" and is the latest.
            old_u, new_u = aware(row.valid_until), p["valid_until"]
            row.valid_until = None if (old_u is None or new_u is None) else max(old_u, new_u)
            if p["revoked"]:
                row.revoked = True
            if row.expired_at and (row.valid_until is None or aware(row.valid_until) > now):
                row.expired_at = None
            row.labels = _norm_list(list(row.labels or []) + p["labels"] + feed_labels)
            row.technique_ids = _norm_list(list(row.technique_ids or []) + p["technique_ids"], upper=True)
            row.kill_chain_phases = _merge_dicts(list(row.kill_chain_phases or []), p["kill_chain_phases"],
                                                 "kill_chain")
            row.external_refs = _merge_dicts(list(row.external_refs or []), p["external_refs"], "ref")
            row.sources = _merge_source(list(row.sources or []), entry)
            row.last_seen_at = max(aware(row.last_seen_at) or p["last_seen_at"], p["last_seen_at"])
            row.name = row.name or p["name"]
            row.description = row.description or p["description"]
            row.confidence = decayed(row.base_confidence, row.type, aware(row.last_seen_at), now, cfg)
            row.decayed_at = now
            row.updated_at = now     # the matcher's delta watermark
            after = (row.base_confidence, row.valid_until, row.revoked, list(row.labels or []),
                     list(row.technique_ids or []))
            counts["updated" if after != before else "unchanged"] += 1
        if new_rows:
            given = [r["stix_id"] for r in new_rows.values()]
            taken = set(session.execute(select(TipIndicator.stix_id).where(
                TipIndicator.organization_id == org_id, TipIndicator.stix_id.in_(given))).scalars())
            for key, r in new_rows.items():
                if r["stix_id"] in taken:     # an id already used by another value
                    derived = stix_id_for("indicator", org_id, *key)
                    for k, v in list(idmap.items()):
                        if v == r["stix_id"]:
                            idmap[k] = derived
                    r["stix_id"] = derived
            inserted = session.execute(
                pg_insert(TipIndicator).on_conflict_do_nothing().returning(TipIndicator.id),
                list(new_rows.values())).scalars().all()
            counts["created"] += len(inserted)
            counts["unchanged"] += len(new_rows) - len(inserted)
        session.flush()
        batch.clear()

    for item in items:
        counts["received"] += 1
        try:
            p = _prepare(item, cfg=cfg, weight=weight, default_conf=default_conf,
                         default_tlp=default_tlp, default_days=default_days, now=now)
        except (nz.IndicatorError, ValueError) as exc:
            counts["invalid"] += 1
            if len(errors) < 20:
                errors.append(str(exc)[:300])
            continue
        batch.append((item, p))
        if len(keys) < 1000:
            keys.append((p["type"], p["value_norm"]))
        if len(batch) >= chunk:
            flush_batch()
    flush_batch()
    return {"counts": counts, "errors": errors, "idmap": idmap, "keys": keys}


def get_indicator(session: Session, org_id: uuid.UUID, indicator_id: uuid.UUID) -> TipIndicator | None:
    set_tenant(session, org_id)
    return session.execute(select(TipIndicator).where(
        TipIndicator.organization_id == org_id, TipIndicator.id == indicator_id)).scalar_one_or_none()


def indicator_as_dict(ind: TipIndicator, now: dt.datetime, min_conf: int, full: bool = False) -> dict:
    out = {
        "id": str(ind.id), "stix_id": ind.stix_id, "type": ind.type, "value": ind.value_norm,
        "name": ind.name, "confidence": ind.confidence, "base_confidence": ind.base_confidence,
        "state": state_of(ind, now, min_conf), "tlp": ind.tlp, "labels": list(ind.labels or []),
        "technique_ids": list(ind.technique_ids or []), "source": ind.source,
        "reliability": ind.reliability, "credibility": ind.credibility,
        "valid_from": aware(ind.valid_from).isoformat(),
        "valid_until": aware(ind.valid_until).isoformat() if ind.valid_until else None,
        "revoked": ind.revoked, "sighting_count": ind.sighting_count,
        "last_sighted_at": aware(ind.last_sighted_at).isoformat() if ind.last_sighted_at else None,
        "last_seen_at": aware(ind.last_seen_at).isoformat() if ind.last_seen_at else None,
        "source_count": len(ind.sources or []),
    }
    out["active"] = out["state"] == "active"
    if full:
        out.update({"pattern": ind.pattern, "description": ind.description,
                    "original_value": ind.value,
                    "kill_chain_phases": list(ind.kill_chain_phases or []),
                    "external_refs": list(ind.external_refs or []),
                    "sources": list(ind.sources or []),
                    "first_seen_at": aware(ind.first_seen_at).isoformat() if ind.first_seen_at else None,
                    "created_at": aware(ind.created_at).isoformat() if ind.created_at else None,
                    "created_by_label": ind.created_by_label})
    return out


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def list_indicators(session: Session, org_id: uuid.UUID, *, q: str | None = None,
                    type_: str | None = None, state: str | None = None, tlp: str | None = None,
                    label: str | None = None, feed_id: uuid.UUID | None = None,
                    limit: int = 100, offset: int = 0) -> tuple[int, list[TipIndicator]]:
    now = now_utc()
    min_conf = int(get_settings(session, org_id)["min_active_confidence"])
    set_tenant(session, org_id)
    stmt = select(TipIndicator).where(TipIndicator.organization_id == org_id)
    if q:
        stmt = stmt.where(or_(TipIndicator.value_norm.ilike(_like(q.lower())),
                              TipIndicator.name.ilike(_like(q))))
    if type_:
        stmt = stmt.where(TipIndicator.type == type_)
    if tlp:
        stmt = stmt.where(TipIndicator.tlp == nz.normalize_tlp(tlp))
    if label:
        stmt = stmt.where(TipIndicator.labels.contains([label]))
    if feed_id:
        stmt = stmt.where(TipIndicator.feed_id == feed_id)
    if state == "active":
        stmt = stmt.where(active_clause(now, min_conf))
    elif state == "revoked":
        stmt = stmt.where(TipIndicator.revoked.is_(True))
    elif state == "expired":
        stmt = stmt.where(TipIndicator.revoked.is_(False), TipIndicator.valid_until <= now)
    elif state == "low_confidence":
        stmt = stmt.where(TipIndicator.revoked.is_(False), TipIndicator.confidence < min_conf,
                          or_(TipIndicator.valid_until.is_(None), TipIndicator.valid_until > now))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(session.execute(stmt.order_by(TipIndicator.updated_at.desc(), TipIndicator.id)
                                .limit(max(1, min(limit, 500))).offset(max(0, offset))).scalars())
    return total, rows


def revoke(session: Session, org_id: uuid.UUID, ind: TipIndicator) -> None:
    ind.revoked = True
    ind.updated_at = now_utc()
    session.flush()


def delete_indicator(session: Session, org_id: uuid.UUID, ind: TipIndicator) -> None:
    set_tenant(session, org_id)
    session.execute(delete(TipRelationship).where(
        TipRelationship.organization_id == org_id,
        or_(TipRelationship.source_ref == ind.stix_id, TipRelationship.target_ref == ind.stix_id)))
    session.delete(ind)
    session.flush()
    bump_generation(session, org_id)


# --------------------------------------------------------------------------
# lookup (contract)
# --------------------------------------------------------------------------
def summary(ind: TipIndicator, matched: str) -> dict:
    return {"id": str(ind.id), "stix_id": ind.stix_id, "type": ind.type, "value": ind.value_norm,
            "confidence": ind.confidence, "tlp": ind.tlp, "labels": list(ind.labels or []),
            "source": ind.source, "technique_ids": list(ind.technique_ids or []),
            "valid_until": aware(ind.valid_until).isoformat() if ind.valid_until else None,
            "matched": matched}


def lookup(session: Session, org_id: uuid.UUID, values: list[str],
           now: dt.datetime | None = None) -> dict[str, list[dict]]:
    """{value: [active indicator summaries]} for the values that hit (others omitted).

    A value is classified (ip, domain, url, hash, ...) and compared in its
    normalized form; an address also matches a containing cidr indicator, and
    a host name its parent domains when ``match_parent_domains`` is on.
    No-op ({}) while the module is off.
    """
    from ... import modules

    if not modules.is_enabled("tip"):
        return {}
    now = now or now_utc()
    cfg = get_settings(session, org_id)
    min_conf = int(cfg["min_active_confidence"])
    wanted: dict[str, list[tuple[str, str, str]]] = {}   # original -> [(type, norm, how)]
    ips: dict[str, str] = {}
    for raw in list(dict.fromkeys(str(v) for v in values if v not in (None, "")))[:MAX_LOOKUP_VALUES]:
        t = nz.detect_type(raw)
        if t is None:
            t = "filename" if "." in raw and " " not in raw else "user-agent"
        cands: list[tuple[str, str, str]] = []
        try:
            norm, _ = nz.normalize(t, raw)
        except nz.IndicatorError:
            continue
        if t == "ip":
            ips[raw] = norm
        elif t == "domain":
            doms = nz.parent_domains(norm) if cfg["match_parent_domains"] else [norm]
            cands += [("domain", d, "exact" if d == norm else "parent-domain") for d in doms]
        elif t == "md5":
            cands += [("md5", norm, "exact"), ("ja3", norm, "exact")]
        else:
            cands.append((t, norm, "exact"))
        wanted[raw] = cands
    set_tenant(session, org_id)
    out: dict[str, list[dict]] = {}
    norms = {c[1] for cands in wanted.values() for c in cands}
    if norms:
        rows = session.execute(select(TipIndicator).where(
            TipIndicator.organization_id == org_id, TipIndicator.value_norm.in_(norms),
            active_clause(now, min_conf))).scalars().all()
        by_key = {(r.type, r.value_norm): r for r in rows}
        for raw, cands in wanted.items():
            hits = [summary(by_key[(t, n)], how) for t, n, how in cands if (t, n) in by_key]
            if hits:
                out[raw] = hits
    for raw, ip in ips.items():
        rows = session.execute(select(TipIndicator).where(
            TipIndicator.organization_id == org_id, TipIndicator.net.isnot(None),
            TipIndicator.net.op(">>=")(cast(ip, INET)), active_clause(now, min_conf))
            .order_by(TipIndicator.confidence.desc()).limit(20)).scalars().all()
        hits = [summary(r, "exact" if r.type == "ip" else "cidr") for r in rows]
        if hits:
            out[raw] = hits
    return out


# --------------------------------------------------------------------------
# other STIX objects
# --------------------------------------------------------------------------
def object_as_dict(o: TipObject, full: bool = False) -> dict:
    out = {"id": str(o.id), "stix_id": o.stix_id, "type": o.type, "name": o.name,
           "aliases": list(o.aliases or []), "labels": list(o.labels or []),
           "confidence": o.confidence, "tlp": o.tlp, "revoked": o.revoked,
           "technique_ids": list(o.technique_ids or []),
           "first_seen": aware(o.first_seen).isoformat() if o.first_seen else None,
           "last_seen": aware(o.last_seen).isoformat() if o.last_seen else None,
           "source": o.source,
           "updated_at": aware(o.updated_at).isoformat() if o.updated_at else None}
    if full:
        out.update({"description": o.description, "kill_chain_phases": list(o.kill_chain_phases or []),
                    "external_refs": list(o.external_refs or []), "properties": dict(o.properties or {}),
                    "article_id": str(o.article_id) if o.article_id else None,
                    "created_by_label": o.created_by_label})
    return out


def upsert_object(session: Session, org_id: uuid.UUID, data: dict, *, feed: TipFeed | None = None,
                  actor_label: str | None = None, source_label: str | None = None) -> tuple[TipObject, bool]:
    type_ = str(data.get("type") or "")
    if type_ not in OBJECT_TYPES:
        raise TipError(f"type must be one of {', '.join(OBJECT_TYPES)}")
    name = str(data.get("name") or "").strip()
    if not name:
        raise TipError("name is required")
    sid = data.get("stix_id") or data.get("id")
    if not _valid_stix_id(sid, type_):
        sid = stix_id_for(type_, org_id, name.lower())
    set_tenant(session, org_id)
    row = session.execute(select(TipObject).where(TipObject.organization_id == org_id,
                                                  TipObject.stix_id == sid)).scalar_one_or_none()
    created = row is None
    if created:
        row = TipObject(organization_id=org_id, stix_id=sid, type=type_, name=name[:400],
                        created_by_label=actor_label)
        session.add(row)
    refs = [r for r in (data.get("external_references") or data.get("external_refs") or [])
            if isinstance(r, dict)][:30]
    phases = [p for p in (data.get("kill_chain_phases") or []) if isinstance(p, dict)][:20]
    techniques = _norm_list(list(data.get("technique_ids") or []) + _techniques_from(phases, refs), upper=True)
    row.name = name[:400]
    if "description" in data:
        row.description = data.get("description") or None
    row.aliases = _norm_list(list(row.aliases or []) + list(data.get("aliases") or []))
    row.labels = _norm_list(list(row.labels or []) + list(data.get("labels") or []))
    if data.get("confidence") is not None:
        row.confidence = max(0, min(100, int(data["confidence"])))
    row.tlp = nz.normalize_tlp(data.get("tlp"), row.tlp or (feed.default_tlp if feed else "green"))
    if "revoked" in data:
        row.revoked = bool(data.get("revoked"))
    fs, ls = aware(data.get("first_seen")), aware(data.get("last_seen"))
    if type_ == "report":
        fs = fs or aware(data.get("published"))
    row.first_seen = min(x for x in (aware(row.first_seen), fs) if x) if (row.first_seen or fs) else None
    row.last_seen = max(x for x in (aware(row.last_seen), ls) if x) if (row.last_seen or ls) else None
    row.technique_ids = _norm_list(list(row.technique_ids or []) + techniques, upper=True)
    row.kill_chain_phases = _merge_dicts(list(row.kill_chain_phases or []), phases, "kill_chain")
    row.external_refs = _merge_dicts(list(row.external_refs or []), refs, "ref")
    props = dict(row.properties or {})
    props.update({k: v for k, v in (data.get("properties") or {}).items()})
    row.properties = props
    if data.get("article_id"):
        try:
            row.article_id = uuid.UUID(str(data["article_id"]))
        except ValueError:
            raise TipError("article_id is not a UUID") from None
    row.source = row.source or (feed.name if feed else source_label)
    row.feed_id = row.feed_id or (feed.id if feed else None)
    session.flush()
    return row, created


def get_object(session: Session, org_id: uuid.UUID, object_id: uuid.UUID) -> TipObject | None:
    set_tenant(session, org_id)
    return session.execute(select(TipObject).where(TipObject.organization_id == org_id,
                                                   TipObject.id == object_id)).scalar_one_or_none()


def list_objects(session: Session, org_id: uuid.UUID, *, type_: str | None = None, q: str | None = None,
                 limit: int = 100, offset: int = 0) -> tuple[int, list[TipObject]]:
    set_tenant(session, org_id)
    stmt = select(TipObject).where(TipObject.organization_id == org_id)
    if type_:
        stmt = stmt.where(TipObject.type == type_)
    if q:
        stmt = stmt.where(or_(TipObject.name.ilike(_like(q)), TipObject.aliases.contains([q])))
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = list(session.execute(stmt.order_by(TipObject.updated_at.desc(), TipObject.id)
                                .limit(max(1, min(limit, 500))).offset(max(0, offset))).scalars())
    return total, rows


def delete_object(session: Session, org_id: uuid.UUID, obj: TipObject) -> None:
    session.execute(delete(TipRelationship).where(
        TipRelationship.organization_id == org_id,
        or_(TipRelationship.source_ref == obj.stix_id, TipRelationship.target_ref == obj.stix_id)))
    session.delete(obj)
    session.flush()


# --------------------------------------------------------------------------
# relationships
# --------------------------------------------------------------------------
def ref_exists(session: Session, org_id: uuid.UUID, ref: str) -> bool:
    if ref.startswith("indicator--"):
        return session.execute(select(TipIndicator.id).where(
            TipIndicator.organization_id == org_id, TipIndicator.stix_id == ref)).first() is not None
    return session.execute(select(TipObject.id).where(
        TipObject.organization_id == org_id, TipObject.stix_id == ref)).first() is not None


def add_relationship(session: Session, org_id: uuid.UUID, *, source_ref: str, relationship_type: str,
                     target_ref: str, description: str | None = None, confidence: int | None = None,
                     start_time: Any = None, stop_time: Any = None, tlp: str | None = None,
                     stix_id: str | None = None, feed: TipFeed | None = None,
                     actor_label: str | None = None, check_refs: bool = True) -> tuple[TipRelationship, bool]:
    rtype = str(relationship_type or "").strip().lower()
    if rtype not in RELATIONSHIP_TYPES:
        raise TipError(f"relationship_type must be one of {', '.join(RELATIONSHIP_TYPES)}")
    for ref in (source_ref, target_ref):
        if not _valid_stix_id(ref):
            raise TipError(f"{ref!r} is not a STIX id")
    if source_ref == target_ref:
        raise TipError("a relationship needs two different objects")
    set_tenant(session, org_id)
    if check_refs:
        for ref in (source_ref, target_ref):
            if not ref_exists(session, org_id, ref):
                raise TipError(f"{ref} does not exist in this tenant")
    row = session.execute(select(TipRelationship).where(
        TipRelationship.organization_id == org_id, TipRelationship.source_ref == source_ref,
        TipRelationship.relationship_type == rtype, TipRelationship.target_ref == target_ref)
    ).scalar_one_or_none()
    created = row is None
    if created:
        sid = stix_id if _valid_stix_id(stix_id, "relationship") else \
            stix_id_for("relationship", org_id, source_ref, rtype, target_ref)
        row = TipRelationship(organization_id=org_id, stix_id=sid, relationship_type=rtype,
                              source_ref=source_ref, target_ref=target_ref,
                              feed_id=feed.id if feed else None, created_by_label=actor_label)
        session.add(row)
    if description is not None:
        row.description = description or None
    if confidence is not None:
        row.confidence = max(0, min(100, int(confidence)))
    row.start_time = aware(start_time) or row.start_time
    row.stop_time = aware(stop_time) or row.stop_time
    row.tlp = nz.normalize_tlp(tlp, row.tlp or "green")
    session.flush()
    return row, created


def relationship_as_dict(r: TipRelationship) -> dict:
    return {"id": str(r.id), "stix_id": r.stix_id, "relationship_type": r.relationship_type,
            "source_ref": r.source_ref, "target_ref": r.target_ref, "description": r.description,
            "confidence": r.confidence, "tlp": r.tlp,
            "start_time": aware(r.start_time).isoformat() if r.start_time else None,
            "stop_time": aware(r.stop_time).isoformat() if r.stop_time else None}


def relationships_of(session: Session, org_id: uuid.UUID, ref: str, limit: int = 500) -> list[TipRelationship]:
    set_tenant(session, org_id)
    return list(session.execute(select(TipRelationship).where(
        TipRelationship.organization_id == org_id,
        or_(TipRelationship.source_ref == ref, TipRelationship.target_ref == ref))
        .order_by(TipRelationship.created_at).limit(limit)).scalars())


def resolve_refs(session: Session, org_id: uuid.UUID, refs: Iterable[str]) -> dict[str, dict]:
    """{stix_id: node} for indicators and objects (unknown refs omitted)."""
    refs = [r for r in set(refs) if isinstance(r, str)]
    if not refs:
        return {}
    set_tenant(session, org_id)
    out: dict[str, dict] = {}
    for r in session.execute(select(TipIndicator).where(TipIndicator.organization_id == org_id,
                                                        TipIndicator.stix_id.in_(refs))).scalars():
        out[r.stix_id] = {"id": str(r.id), "stix_id": r.stix_id, "kind": "indicator",
                          "type": r.type, "label": r.value_norm, "confidence": r.confidence,
                          "tlp": r.tlp, "revoked": r.revoked}
    for o in session.execute(select(TipObject).where(TipObject.organization_id == org_id,
                                                     TipObject.stix_id.in_(refs))).scalars():
        out[o.stix_id] = {"id": str(o.id), "stix_id": o.stix_id, "kind": "object", "type": o.type,
                          "label": o.name, "confidence": o.confidence, "tlp": o.tlp,
                          "revoked": o.revoked}
    return out


def graph(session: Session, org_id: uuid.UUID, ref: str, depth: int = 1, max_nodes: int = 150) -> dict:
    """Nodes and edges around one STIX id (breadth-first, bounded)."""
    depth = max(1, min(depth, 3))
    seen = {ref}
    frontier = [ref]
    edges: dict[str, dict] = {}
    for _ in range(depth):
        nxt: list[str] = []
        for r in frontier:
            for rel in relationships_of(session, org_id, r, limit=200):
                edges[rel.stix_id] = relationship_as_dict(rel)
                for other in (rel.source_ref, rel.target_ref):
                    if other not in seen and len(seen) < max_nodes:
                        seen.add(other)
                        nxt.append(other)
        frontier = nxt
        if not frontier:
            break
    nodes = resolve_refs(session, org_id, seen)
    return {"root": ref, "nodes": list(nodes.values()),
            "edges": [e for e in edges.values() if e["source_ref"] in nodes and e["target_ref"] in nodes],
            "truncated": len(seen) >= max_nodes}


# --------------------------------------------------------------------------
# sightings
# --------------------------------------------------------------------------
def sighting_as_dict(s: TipSighting, ind: TipIndicator | None = None) -> dict:
    out = {"id": str(s.id), "stix_id": s.stix_id, "indicator_id": str(s.indicator_id),
           "origin": s.origin, "where_kind": s.where_kind, "where_value": s.where_value,
           "count": s.count, "first_seen": aware(s.first_seen).isoformat(),
           "last_seen": aware(s.last_seen).isoformat(), "field": s.field,
           "event_refs": list(s.event_refs or []), "note": s.note, "alert_id": s.alert_id,
           "created_by_label": s.created_by_label}
    if ind is not None:
        out["indicator"] = {"type": ind.type, "value": ind.value_norm, "confidence": ind.confidence,
                            "tlp": ind.tlp}
    return out


def upsert_sighting(session: Session, org_id: uuid.UUID, ind: TipIndicator, *, origin: str,
                    where_kind: str, where_value: str, count: int, first_seen: dt.datetime,
                    last_seen: dt.datetime, field: str | None = None, event_refs: list[dict] = (),
                    note: str | None = None, actor_label: str | None = None) -> tuple[TipSighting, bool]:
    if origin not in ("auto", "manual"):
        raise TipError("origin must be auto or manual")
    if where_kind not in ("host", "ip", "source", "other"):
        raise TipError("where_kind must be host, ip, source or other")
    where_value = str(where_value or "").strip()[:400] or "unknown"
    if count < 1:
        raise TipError("count must be at least 1")
    set_tenant(session, org_id)
    row = session.execute(select(TipSighting).where(
        TipSighting.organization_id == org_id, TipSighting.indicator_id == ind.id,
        TipSighting.origin == origin, TipSighting.where_kind == where_kind,
        TipSighting.where_value == where_value).with_for_update()).scalar_one_or_none()
    created = row is None
    if created:
        row = TipSighting(organization_id=org_id, indicator_id=ind.id, origin=origin,
                          stix_id=stix_id_for("sighting", org_id, ind.id, origin, where_kind, where_value),
                          where_kind=where_kind, where_value=where_value, count=count,
                          first_seen=first_seen, last_seen=last_seen, field=field,
                          event_refs=list(event_refs)[-10:], note=note, created_by_label=actor_label)
        session.add(row)
    else:
        row.count += count
        row.first_seen = min(aware(row.first_seen), first_seen)
        row.last_seen = max(aware(row.last_seen), last_seen)
        row.field = field or row.field
        row.event_refs = (list(row.event_refs or []) + list(event_refs))[-10:]
        if note:
            row.note = note
    ind.sighting_count = (ind.sighting_count or 0) + count
    ind.last_sighted_at = max(aware(ind.last_sighted_at) or last_seen, last_seen)
    session.flush()
    return row, created


def list_sightings(session: Session, org_id: uuid.UUID, *, indicator_id: uuid.UUID | None = None,
                   origin: str | None = None, q: str | None = None,
                   limit: int = 100) -> list[tuple[TipSighting, TipIndicator]]:
    set_tenant(session, org_id)
    stmt = select(TipSighting, TipIndicator).join(TipIndicator, TipIndicator.id == TipSighting.indicator_id) \
        .where(TipSighting.organization_id == org_id)
    if indicator_id:
        stmt = stmt.where(TipSighting.indicator_id == indicator_id)
    if origin:
        stmt = stmt.where(TipSighting.origin == origin)
    if q:
        stmt = stmt.where(or_(TipSighting.where_value.ilike(_like(q)), TipIndicator.value_norm.ilike(_like(q))))
    return [(s, i) for s, i in session.execute(stmt.order_by(TipSighting.last_seen.desc())
                                               .limit(max(1, min(limit, 500)))).all()]


def _owner_on(key: str) -> bool:
    from ... import modules

    try:
        return modules.is_enabled(key)
    except KeyError:      # the owning module is not installed in this build
        return False


def report_sighting(session: Session, org_id: uuid.UUID, ind: TipIndicator, sighting: TipSighting,
                    count: int, cfg: dict) -> None:
    """RBA observations for a sighting (indicator + where), and an alert when confident."""
    if _owner_on("events"):
        from ..events import rba

        score = max(1.0, float(cfg["rba_max_score"]) * ind.confidence / 100.0)
        evidence = [e for e in (sighting.event_refs or []) if isinstance(e, dict) and e.get("id")][-5:]
        reason = f"Indicator {ind.type} {ind.value_norm} sighted ({count}x, confidence {ind.confidence})"
        try:
            with session.begin_nested():
                rba.add_observation(session, org_id, entity_type="indicator", entity_value=ind.value_norm,
                                    score=score, reason=reason, source_kind="tip",
                                    source_id=f"tip:{ind.id}", technique_ids=ind.technique_ids or [],
                                    evidence=evidence)
                if sighting.where_kind in ("host", "ip"):
                    rba.add_observation(session, org_id, entity_type=sighting.where_kind,
                                        entity_value=sighting.where_value, score=score,
                                        reason=f"{reason} on this {sighting.where_kind}",
                                        source_kind="tip", source_id=f"tip:{ind.id}",
                                        technique_ids=ind.technique_ids or [], evidence=evidence)
        except Exception:  # noqa: BLE001 - a bad entity value must not lose the sighting
            log.warning("RBA observation for sighting %s refused", sighting.id, exc_info=True)
    if cfg["sighting_alerts"] and ind.confidence >= int(cfg["alert_min_confidence"]) and _owner_on("detection"):
        try:
            from ..detection import service as detection  # type: ignore[attr-defined]
        except ImportError:
            return
        entities = [{"type": "indicator", "value": ind.value_norm}]
        if sighting.where_kind in ("host", "ip"):
            entities.append({"type": sighting.where_kind, "value": sighting.where_value})
        try:
            alert_id = detection.raise_alert(
                session, org_id, source_kind="tip", source_id=str(ind.id),
                title=f"Threat indicator sighted: {ind.type} {ind.value_norm}",
                severity="high" if ind.confidence >= 90 else "medium", entities=entities,
                evidence={"indicator": summary(ind, "exact"), "sighting_id": str(sighting.id),
                          "where": f"{sighting.where_kind}:{sighting.where_value}",
                          "count": sighting.count, "event_refs": list(sighting.event_refs or [])},
                technique_ids=list(ind.technique_ids or []),
                dedupe_key=f"tip:{ind.id}:{sighting.where_kind}:{sighting.where_value}",
                description=ind.description or "")
        except (AttributeError, TypeError):
            log.warning("detection.raise_alert is not available with the expected signature")
            return
        if alert_id:
            sighting.alert_id = str(alert_id)[:80]
            session.flush()


# --------------------------------------------------------------------------
# priority factor: active_exploitation_tip
# --------------------------------------------------------------------------
def active_cves(session: Session, org_id: uuid.UUID, cve_ids: Iterable[str],
                now: dt.datetime | None = None) -> dict[str, dict]:
    """{cve: {"indicators": [...], "campaigns": [...]}} for CVEs referenced by active TI."""
    now = now or now_utc()
    cves = sorted({str(c).upper() for c in cve_ids if c})
    if not cves:
        return {}
    cfg = get_settings(session, org_id)
    min_conf = int(cfg["min_active_confidence"])
    cutoff = now - dt.timedelta(days=int(cfg["active_campaign_days"]))
    set_tenant(session, org_id)
    out: dict[str, dict] = {}
    for ind in session.execute(select(TipIndicator).where(
            TipIndicator.organization_id == org_id, TipIndicator.type == "cve",
            TipIndicator.value_norm.in_(cves), active_clause(now, min_conf))).scalars():
        out.setdefault(ind.value_norm, {"indicators": [], "campaigns": []})["indicators"].append(
            {"id": str(ind.id), "confidence": ind.confidence, "source": ind.source})
    vulns = {o.stix_id: o.name.upper() for o in session.execute(select(TipObject).where(
        TipObject.organization_id == org_id, TipObject.type == "vulnerability",
        func.upper(TipObject.name).in_(cves), TipObject.revoked.is_(False))).scalars()}
    if vulns:
        rels = session.execute(select(TipRelationship).where(
            TipRelationship.organization_id == org_id, TipRelationship.target_ref.in_(list(vulns)),
            TipRelationship.relationship_type.in_(("targets", "exploits", "uses", "related-to")))).scalars().all()
        actors = {o.stix_id: o for o in session.execute(select(TipObject).where(
            TipObject.organization_id == org_id, TipObject.stix_id.in_({r.source_ref for r in rels}),
            TipObject.type.in_(ACTOR_TYPES), TipObject.revoked.is_(False))).scalars()}
        for r in rels:
            a = actors.get(r.source_ref)
            if a is None:
                continue
            seen = aware(a.last_seen) or aware(a.first_seen) or aware(a.updated_at)
            if r.stop_time is not None and aware(r.stop_time) < cutoff:
                continue
            if seen is None or seen < cutoff:
                continue
            out.setdefault(vulns[r.target_ref], {"indicators": [], "campaigns": []})["campaigns"].append(
                {"stix_id": a.stix_id, "type": a.type, "name": a.name, "relationship": r.relationship_type,
                 "last_seen": seen.isoformat()})
    return out


def priority_provider(session: Session, org_id: uuid.UUID, findings: list) -> dict:
    from ...models import Vulnerability

    vuln_ids = {f.vulnerability_id for f in findings if getattr(f, "vulnerability_id", None)}
    if not vuln_ids:
        return {}
    set_tenant(session, org_id)
    cve_of = dict(session.execute(select(Vulnerability.id, Vulnerability.cve_id).where(
        Vulnerability.organization_id == org_id, Vulnerability.id.in_(vuln_ids),
        Vulnerability.cve_id.isnot(None))).all())
    hits = active_cves(session, org_id, cve_of.values())
    if not hits:
        return {}
    from ...services.priority_factors import Contribution

    points = float(get_settings(session, org_id)["priority_points"])
    out = {}
    for f in findings:
        cve = (cve_of.get(getattr(f, "vulnerability_id", None)) or "").upper()
        if cve in hits:
            h = hits[cve]
            out[f.id] = Contribution(
                points=points, label="CVE referenced by active threat intelligence",
                evidence={"cve": cve, "indicators": h["indicators"][:10], "campaigns": h["campaigns"][:10]},
                confidence="observed")
    return out


def stats(session: Session, org_id: uuid.UUID) -> dict:
    now = now_utc()
    min_conf = int(get_settings(session, org_id)["min_active_confidence"])
    set_tenant(session, org_id)
    by_type = dict(session.execute(select(TipIndicator.type, func.count()).where(
        TipIndicator.organization_id == org_id, active_clause(now, min_conf))
        .group_by(TipIndicator.type)).all())
    total = session.execute(select(func.count()).select_from(TipIndicator)
                            .where(TipIndicator.organization_id == org_id)).scalar_one()
    objects = dict(session.execute(select(TipObject.type, func.count()).where(
        TipObject.organization_id == org_id).group_by(TipObject.type)).all())
    week = now - dt.timedelta(days=7)
    sightings = session.execute(select(func.count(), func.coalesce(func.sum(TipSighting.count), 0)).where(
        TipSighting.organization_id == org_id, TipSighting.last_seen >= week)).one()
    feeds = dict(session.execute(select(TipFeed.last_status, func.count()).where(
        TipFeed.organization_id == org_id).group_by(TipFeed.last_status)).all())
    return {"indicators_total": total, "indicators_active": sum(by_type.values()),
            "active_by_type": by_type, "objects_by_type": objects,
            "sightings_7d": int(sightings[0]), "sighted_events_7d": int(sightings[1]),
            "feeds_by_status": feeds}


__all__ = ["lookup", "upsert_many", "IndicatorInput", "upsert_object", "add_relationship",
           "upsert_sighting", "graph", "active_cves", "priority_provider", "TipError",
           "OBJECT_TYPES", "RELATIONSHIP_TYPES"]
