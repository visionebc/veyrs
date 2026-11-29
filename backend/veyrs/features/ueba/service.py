"""UEBA: feature collection from the event store, baselines, detectors, risk, suppression.

Pipeline per tenant (``process_tenant``, run by the hourly job):

1. **collect** -- VQL ``bin ts span=1h | stats ... by ts, <entity field>``
   queries (one per feature group, backend-agnostic, day chunks split further
   when a result hits the row limit) over the hours not yet folded;
2. **store** -- entities and ``ueba_hourly`` rows (JSONB merge per group, so a
   re-processed late hour replaces its own numbers);
3. **detect** -- for every hour inside ``detect_window_hours``, each entity's
   observed value against its hour-of-week baseline (``stats.evaluate``);
   novelty detectors (new country, new sensitive host) against the entity's
   profile as it was before that hour;
4. **classify / attribute** -- corroboration by TIP (an active indicator among
   the hour's addresses) or by detection (a detection/rule risk observation on
   the same entity within the hour) makes it ``confirmed_malicious``; a risk
   observation (``source_kind=ueba``) is recorded instead of an alert;
5. **profile** -- the hour's countries / hosts / addresses join the profile.

Geography needs ``source.geo.country_iso_code`` on the events (vendor-stated:
the events module has no GeoIP); without it the new-geography detector stays
silent and the entity page says so.
"""
from __future__ import annotations

import copy
import datetime as dt
import fnmatch
import logging
import uuid
from typing import Any, Iterable

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ...db import set_tenant
from . import stats as st
from .models import UebaAnomaly, UebaBaseline, UebaEntity, UebaHourly, UebaState, UebaSuppression

log = logging.getLogger("veyrs.ueba")
UTC = dt.timezone.utc
ENTITY_TYPES = ("user", "service_account", "host", "application", "network_device", "business_service")
DETECTORS = ("unusual_auth_time", "new_geography", "unusual_resource", "abnormal_traffic",
             "unexpected_admin", "communication_change", "sensitive_access")
CLASSIFICATIONS = ("statistical_anomaly", "suspicious", "confirmed_malicious")
RBA_TYPE = {"user": "user", "service_account": "user", "host": "host", "network_device": "host",
            "application": "application", "business_service": "service"}
TECHNIQUES = {"unusual_auth_time": ["T1078"], "new_geography": ["T1078"], "unexpected_admin": ["T1098"],
              "unusual_resource": ["T1543"], "abnormal_traffic": ["T1048"],
              "communication_change": ["T1021", "T1071"], "sensitive_access": ["T1078", "T1021"]}

#: feature -> (detector, entity types it applies to)
FEATURES: dict[str, tuple[str, tuple[str, ...]]] = {
    "logins": ("unusual_auth_time", ("user", "service_account")),
    "admin_actions": ("unexpected_admin", ("user", "service_account")),
    "hosts": ("communication_change", ("user", "service_account")),
    "proc_starts": ("unusual_resource", ("host",)),
    "new_services": ("unusual_resource", ("host",)),
    "bytes_out": ("abnormal_traffic", ("host", "business_service")),
    "dsts": ("communication_change", ("host",)),
    "ports": ("communication_change", ("host",)),
    "events": ("unusual_resource", ("application", "network_device")),
    "users": ("unusual_resource", ("application",)),
    "srcs": ("communication_change", ("network_device",)),
}

GROUPS: tuple[dict, ...] = (
    {"name": "user_auth", "entity": "user", "key": "user.name",
     "query": ("event.category=authentication event.outcome=success | where isnotnull(user.name) "
               "| bin ts span=1h | stats count() as logins, dc(source.ip) as src_ips, dc(host.name) as hosts, "
               "values(source.geo.country_iso_code) as countries, values(host.name) as host_list, "
               "values(source.ip) as ip_list by ts, user.name"),
     "metrics": ("logins", "src_ips", "hosts"),
     "sets": {"countries": "countries", "host_list": "hosts", "ip_list": "src_ips"}},
    {"name": "user_admin", "entity": "user", "key": "user.name",
     "query": ("event.category=iam OR event.type=admin | where isnotnull(user.name) | bin ts span=1h "
               "| stats count() as admin_actions by ts, user.name"),
     "metrics": ("admin_actions",), "sets": {}},
    {"name": "host_process", "entity": "host", "key": "host.name",
     "query": ("event.category=process event.type=start | where isnotnull(host.name) | bin ts span=1h "
               "| stats count() as proc_starts by ts, host.name"),
     "metrics": ("proc_starts",), "sets": {}},
    {"name": "host_services", "entity": "host", "key": "host.name",
     "query": ("event.action IN (\"service-installed\", \"service-created\") OR winlog.event_id=7045 "
               "| where isnotnull(host.name) | bin ts span=1h | stats count() as new_services by ts, host.name"),
     "metrics": ("new_services",), "sets": {}},
    {"name": "host_network", "entity": "host", "key": "ent",
     "query": ("network.direction IN (outbound, egress) | eval ent = coalesce(host.name, tostring(source.ip)) "
               "| bin ts span=1h | stats sum(network.bytes) as bytes_out, dc(destination.ip) as dsts, "
               "dc(destination.port) as ports, values(destination.ip) as dst_list by ts, ent"),
     "metrics": ("bytes_out", "dsts", "ports"), "sets": {"dst_list": "dsts"}},
    {"name": "application", "entity": "application", "key": "service.name",
     "query": ("* | where isnotnull(service.name) | bin ts span=1h "
               "| stats count() as events, dc(user.name) as users by ts, service.name"),
     "metrics": ("events", "users"), "sets": {}},
    {"name": "network_device", "entity": "network_device", "key": "observer.name",
     "query": ("* | where isnotnull(observer.name) | bin ts span=1h "
               "| stats count() as events, dc(source.ip) as srcs by ts, observer.name"),
     "metrics": ("events", "srcs"), "sets": {}},
)
SET_CAP = 50

DEFAULTS: dict[str, Any] = {
    "min_history_days": 21, "min_samples": 3, "baseline_weeks": 8,
    "z_threshold": 3.5, "suspicious_z": 6.0,
    "backfill_days": 28, "max_catchup_hours": 744, "late_hours": 2, "detect_window_hours": 48,
    "abs_floor": {"logins": 1.0, "admin_actions": 1.0, "hosts": 1.0, "proc_starts": 2.0, "new_services": 1.0,
                  "bytes_out": 1_000_000.0, "dsts": 2.0, "ports": 2.0, "events": 5.0, "users": 1.0, "srcs": 2.0},
    "rel_floor": 0.1,
    "service_account_patterns": ["svc_*", "svc-*", "*$", "sa-*", "sa_*"],
    "sensitive_tags": ["sensitive", "crown-jewel", "pci", "phi"],
    # Alerts are opt-in: UEBA attributes risk; "none" | "confirmed" | "suspicious".
    "alert_on": "none",
    "detectors": {d: True for d in DETECTORS},
    "hourly_retention_days": 90, "anomaly_retention_days": 180,
}


class UebaError(ValueError):
    pass


def now_utc() -> dt.datetime:
    return dt.datetime.now(UTC)


def _iso(v: dt.datetime | None) -> str | None:
    return None if v is None else (v if v.tzinfo else v.replace(tzinfo=UTC)).isoformat()


def _aware(v: Any) -> dt.datetime | None:
    if v is None:
        return None
    if isinstance(v, dt.datetime):
        return v if v.tzinfo else v.replace(tzinfo=UTC)
    try:
        t = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _owner_on(key: str) -> bool:
    from ... import modules

    try:
        return modules.is_enabled(key)
    except KeyError:
        return False


# --------------------------------------------------------------------------
# settings / state
# --------------------------------------------------------------------------
def state_row(session: Session, org_id: uuid.UUID, *, lock: bool = False) -> UebaState:
    set_tenant(session, org_id)
    stmt = select(UebaState).where(UebaState.organization_id == org_id)
    if lock:
        stmt = stmt.with_for_update()
    row = session.execute(stmt).scalar_one_or_none()
    if row is None:
        session.execute(pg_insert(UebaState).values(id=uuid.uuid4(), organization_id=org_id, values={},
                                                    peers={}, last_run={}).on_conflict_do_nothing())
        session.flush()
        row = session.execute(stmt).scalar_one()
    return row


def settings_of(row: UebaState | None) -> dict:
    out = copy.deepcopy(DEFAULTS)
    for k, v in ((row.values if row else None) or {}).items():
        if k in out:
            out[k] = {**out[k], **v} if isinstance(out[k], dict) and isinstance(v, dict) else v
    return out


def get_settings(session: Session, org_id: uuid.UUID) -> dict:
    set_tenant(session, org_id)
    row = session.execute(select(UebaState).where(UebaState.organization_id == org_id)).scalar_one_or_none()
    return settings_of(row)


def validate_settings(values: dict) -> dict:
    bad = sorted(set(values) - set(DEFAULTS))
    if bad:
        raise UebaError(f"unknown settings: {', '.join(bad)}")
    for k, v in values.items():
        d = DEFAULTS[k]
        if isinstance(d, dict):
            if not isinstance(v, dict) or set(v) - set(d):
                raise UebaError(f"{k} must be an object with keys from {', '.join(sorted(d))}")
            for kk, vv in v.items():
                if isinstance(d[kk], bool):
                    if not isinstance(vv, bool):
                        raise UebaError(f"{k}.{kk} must be true or false")
                elif not isinstance(vv, (int, float)) or isinstance(vv, bool) or vv < 0:
                    raise UebaError(f"{k}.{kk} must be a non-negative number")
        elif isinstance(d, list):
            if not isinstance(v, list) or not all(isinstance(x, str) and 0 < len(x) <= 200 for x in v):
                raise UebaError(f"{k} must be a list of strings")
        elif isinstance(d, str):
            if k == "alert_on" and v not in ("none", "confirmed", "suspicious"):
                raise UebaError("alert_on must be none, confirmed or suspicious")
        elif not isinstance(v, (int, float)) or isinstance(v, bool) or v < 0:
            raise UebaError(f"{k} must be a non-negative number")
    if values.get("min_samples", 3) < 1:
        raise UebaError("min_samples must be at least 1")
    return values


def put_settings(session: Session, org_id: uuid.UUID, values: dict, actor_label: str | None) -> dict:
    validate_settings(values)
    row = state_row(session, org_id)
    merged = dict(row.values or {})
    for k, v in values.items():
        merged[k] = {**(merged.get(k) or {}), **v} if isinstance(v, dict) else v
    row.values = merged
    row.updated_at = now_utc()
    row.updated_by_label = actor_label
    session.flush()
    return settings_of(row)


# --------------------------------------------------------------------------
# collection
# --------------------------------------------------------------------------
def _run(session: Session, org_id: uuid.UUID, query: str, start: dt.datetime, end: dt.datetime,
         depth: int = 0) -> tuple[list[str], list[list], bool]:
    from ..events.vql import run

    res = run(session, org_id, query, earliest=start, latest=end, is_admin=True)
    truncated = bool((res.stats or {}).get("truncated"))
    if truncated and end - start > dt.timedelta(hours=1) and depth < 6:
        mid = st.hour_floor(start + (end - start) / 2)
        if start < mid < end:
            c1, r1, t1 = _run(session, org_id, query, start, mid, depth + 1)
            _c2, r2, t2 = _run(session, org_id, query, mid, end, depth + 1)
            return c1, r1 + r2, t1 or t2
    return list(res.columns), [list(r) for r in res.rows], truncated


def _as_list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, (list, tuple, set)):
        return [str(x) for x in v if x not in (None, "")]
    return [str(v)]


def classify_name(entity: str, name: str, cfg: dict) -> str:
    if entity == "user" and any(fnmatch.fnmatchcase(name, p.lower()) for p in cfg["service_account_patterns"]):
        return "service_account"
    return entity


def collect(session: Session, org_id: uuid.UUID, start: dt.datetime, end: dt.datetime,
            cfg: dict) -> tuple[dict, dict]:
    """({(type, name): {hour: {"metrics": {}, "sets": {}}}}, info)."""
    out: dict[tuple[str, str], dict[dt.datetime, dict]] = {}
    info = {"queries": 0, "truncated": []}
    chunk = dt.timedelta(days=1)
    t = start
    while t < end:
        ce = min(end, t + chunk)
        for g in GROUPS:
            cols, rows, truncated = _run(session, org_id, g["query"], t, ce)
            info["queries"] += 1
            if truncated:
                info["truncated"].append(f"{g['name']}@{t.isoformat()}")
            idx = {c: i for i, c in enumerate(cols)}
            if "ts" not in idx or g["key"] not in idx:
                continue
            for r in rows:
                name = r[idx[g["key"]]]
                hour = _aware(r[idx["ts"]])
                if name in (None, "") or hour is None:
                    continue
                name = str(name).strip().lower()[:400]
                etype = classify_name(g["entity"], name, cfg)
                slot = out.setdefault((etype, name), {}).setdefault(st.hour_floor(hour), {"metrics": {}, "sets": {}})
                for m in g["metrics"]:
                    v = r[idx[m]] if m in idx else None
                    try:
                        slot["metrics"][m] = float(v or 0)
                    except (TypeError, ValueError):
                        slot["metrics"][m] = 0.0
                for col, target in g["sets"].items():
                    if col in idx:
                        vals = sorted({x.strip().lower() if target != "countries" else x.strip().upper()
                                       for x in _as_list(r[idx[col]]) if x.strip()})
                        slot["sets"][target] = vals[:SET_CAP]
        t = ce
    _business_services(session, org_id, out)
    return out, info


def sensitive_hosts(session: Session, org_id: uuid.UUID, names: Iterable[str], cfg: dict) -> dict[str, str]:
    """{host name: why it is sensitive} among ``names`` (asset tags / criticality / business services)."""
    from ...models import Asset

    wanted = sorted({n.lower() for n in names if n})
    if not wanted:
        return {}
    set_tenant(session, org_id)
    rows = session.execute(select(Asset).where(Asset.organization_id == org_id, Asset.deleted_at.is_(None),
                                               func.lower(Asset.hostname).in_(wanted))).scalars().all()
    tags = {t.lower() for t in cfg["sensitive_tags"]}
    out: dict[str, str] = {}
    by_id = {}
    for a in rows:
        host = (a.hostname or "").lower()
        by_id[a.id] = host
        hit = sorted(tags & {str(t).lower() for t in (a.tags or [])})
        if hit:
            out[host] = f"asset tagged {', '.join(hit)}"
        elif a.criticality == "critical":
            out[host] = "critical asset"
        elif a.data_classification in ("restricted", "secret"):
            out[host] = f"{a.data_classification} data"
    if by_id and _owner_on("bizservices"):
        try:
            from ..bizservices import service as biz  # type: ignore[attr-defined]

            for asset_id, services in (biz.services_for_assets(session, org_id, list(by_id)) or {}).items():
                for s in services or []:
                    if str(s.get("criticality", "")).lower() in ("critical", "high"):
                        out.setdefault(by_id.get(asset_id) or by_id.get(uuid.UUID(str(asset_id))),
                                       f"supports {s.get('criticality')} business service {s.get('name')}")
        except (ImportError, AttributeError, TypeError, ValueError):
            pass
    return {k: v for k, v in out.items() if k}


def _business_services(session: Session, org_id: uuid.UUID, data: dict) -> None:
    """Fold host traffic into business-service entities (bizservices contract; no-op while off)."""
    if not _owner_on("bizservices"):
        return
    hosts = [name for (etype, name) in data if etype == "host"]
    if not hosts:
        return
    try:
        from ..bizservices import service as biz  # type: ignore[attr-defined]
        from ...models import Asset

        set_tenant(session, org_id)
        assets = dict(session.execute(select(Asset.id, func.lower(Asset.hostname)).where(
            Asset.organization_id == org_id, Asset.deleted_at.is_(None),
            func.lower(Asset.hostname).in_(hosts))).all())
        if not assets:
            return
        mapping = biz.services_for_assets(session, org_id, list(assets)) or {}
    except (ImportError, AttributeError, TypeError):
        return
    for asset_id, services in mapping.items():
        host = assets.get(asset_id)
        if host is None:
            try:
                host = assets.get(uuid.UUID(str(asset_id)))
            except ValueError:
                continue
        for svc in services or []:
            name = str(svc.get("name") or svc.get("id") or "").strip().lower()
            if not name:
                continue
            target = data.setdefault(("business_service", name), {})
            for hour, slot in data.get(("host", host), {}).items():
                t = target.setdefault(hour, {"metrics": {}, "sets": {}})
                for m in ("bytes_out", "proc_starts"):
                    if m in slot["metrics"]:
                        t["metrics"][m] = t["metrics"].get(m, 0.0) + slot["metrics"][m]


def store(session: Session, org_id: uuid.UUID, data: dict) -> dict[tuple[str, str], UebaEntity]:
    set_tenant(session, org_id)
    entities: dict[tuple[str, str], UebaEntity] = {}
    for (etype, name), hours in data.items():
        if not hours:
            continue
        first, last = min(hours), max(hours)
        stmt = pg_insert(UebaEntity).values(id=uuid.uuid4(), organization_id=org_id, entity_type=etype, name=name,
                                            first_seen=first, last_seen=last, attributes={}, profile={},
                                            baseline_state="insufficient_baseline", history_hours=0,
                                            risk_score=0.0, anomaly_count_7d=0)
        stmt = stmt.on_conflict_do_update(constraint="uq_ueba_entity", set_={
            "first_seen": func.least(UebaEntity.first_seen, stmt.excluded.first_seen),
            "last_seen": func.greatest(UebaEntity.last_seen, stmt.excluded.last_seen),
            "updated_at": func.now()})
        session.execute(stmt)
    session.flush()
    keys = list(data)
    for chunk in range(0, len(keys), 500):
        part = keys[chunk:chunk + 500]
        names = {n for _, n in part}
        for e in session.execute(select(UebaEntity).where(UebaEntity.organization_id == org_id,
                                                          UebaEntity.name.in_(names))
                                 .execution_options(populate_existing=True)).scalars():
            if (e.entity_type, e.name) in data:
                entities[(e.entity_type, e.name)] = e
    rows = []
    for key, hours in data.items():
        e = entities.get(key)
        if e is None:
            continue
        for hour, slot in hours.items():
            rows.append({"id": uuid.uuid4(), "organization_id": org_id, "entity_id": e.id, "hour": hour,
                         "metrics": slot["metrics"], "sets": slot["sets"]})
    for i in range(0, len(rows), 1000):
        stmt = pg_insert(UebaHourly)
        stmt = stmt.on_conflict_do_update(constraint="uq_ueba_hourly", set_={
            "metrics": UebaHourly.metrics.op("||")(stmt.excluded.metrics),
            "sets": UebaHourly.sets.op("||")(stmt.excluded.sets)})
        session.execute(stmt, rows[i:i + 1000])
    session.flush()
    return entities


# --------------------------------------------------------------------------
# detection
# --------------------------------------------------------------------------
def history(session: Session, org_id: uuid.UUID, entity_ids: list[uuid.UUID], since: dt.datetime,
            until: dt.datetime) -> dict[uuid.UUID, dict[dt.datetime, dict]]:
    out: dict[uuid.UUID, dict[dt.datetime, dict]] = {}
    for i in range(0, len(entity_ids), 500):
        for r in session.execute(select(UebaHourly).where(
                UebaHourly.organization_id == org_id, UebaHourly.entity_id.in_(entity_ids[i:i + 500]),
                UebaHourly.hour >= since, UebaHourly.hour < until)).scalars():
            out.setdefault(r.entity_id, {})[st.hour_floor(r.hour)] = {"metrics": dict(r.metrics or {}),
                                                                       "sets": dict(r.sets or {})}
    return out


def _fmt(v: float | None) -> str:
    if v is None:
        return "-"
    if abs(v) >= 1_000_000:
        return f"{v / 1_000_000:.1f} M"
    return f"{v:g}" if v == int(v) else f"{v:.2f}"


def suppression_for(sups: list[UebaSuppression], entity: UebaEntity, detector: str,
                    values: list[str] | None, now: dt.datetime) -> UebaSuppression | None:
    for s in sups:
        if s.expires_at is not None and _aware(s.expires_at) <= now:
            continue
        if s.entity_type and s.entity_type != entity.entity_type:
            continue
        if s.entity_pattern and not fnmatch.fnmatchcase(entity.name, s.entity_pattern.lower()):
            continue
        if s.detector and s.detector != detector:
            continue
        if s.value:
            if not values or any(v.lower() != s.value.lower() for v in values):
                continue
        return s
    return None


def corroborate(session: Session, org_id: uuid.UUID, entity: UebaEntity, hour: dt.datetime,
                sets: dict) -> dict:
    out: dict[str, Any] = {}
    values = list(dict.fromkeys(list(sets.get("src_ips") or []) + list(sets.get("dsts") or [])))[:100]
    if values and _owner_on("tip"):
        try:
            from ..tip import service as tip

            hits = tip.lookup(session, org_id, values)
            if hits:
                out["tip"] = [{"value": v, "indicators": [{"id": i["id"], "type": i["type"],
                                                           "confidence": i["confidence"]} for i in h[:3]]}
                              for v, h in list(hits.items())[:10]]
        except ImportError:
            pass
    try:
        from ..events import rba

        lo, hi = hour - dt.timedelta(hours=1), hour + dt.timedelta(hours=2)
        obs = [o for o in rba.observations(session, org_id, entity_type=RBA_TYPE[entity.entity_type],
                                           entity_value=entity.name, limit=200)
               if o.source_kind in ("detection", "rule", "sentinel", "xdr") and lo <= _aware(o.ts) <= hi]
        if obs:
            out["detection"] = [{"source_kind": o.source_kind, "source_id": o.source_id, "reason": o.reason[:200],
                                 "ts": _iso(_aware(o.ts))} for o in obs[:10]]
    except Exception:  # noqa: BLE001 - a canonicalisation refusal (odd entity name) is "no corroboration"
        pass
    set_tenant(session, org_id)
    return out


def candidates(entity: UebaEntity, hour: dt.datetime, hist: dict[dt.datetime, dict], cfg: dict,
               sensitive: dict[str, str]) -> list[dict]:
    """Every anomalous (detector, feature) of one entity-hour, before classification. Pure."""
    slot = hist.get(hour) or {"metrics": {}, "sets": {}}
    out = []
    first = _aware(entity.first_seen)
    for feature, (detector, types) in FEATURES.items():
        if entity.entity_type not in types or feature not in slot["metrics"] or not cfg["detectors"].get(detector, True):
            continue
        x = float(slot["metrics"][feature])
        series = {h: float(v["metrics"].get(feature, 0.0)) for h, v in hist.items() if h < hour}
        ev = st.evaluate(x, series, hour, first_seen=first, weeks=int(cfg["baseline_weeks"]),
                         min_history_days=float(cfg["min_history_days"]), min_samples=int(cfg["min_samples"]),
                         z_threshold=float(cfg["z_threshold"]),
                         abs_floor=float(cfg["abs_floor"].get(feature, 1.0)), rel_floor=float(cfg["rel_floor"]))
        if ev.state != "anomalous":
            continue
        what = {"logins": "successful logins", "admin_actions": "administrative actions",
                "hosts": "distinct hosts accessed", "proc_starts": "process starts",
                "new_services": "new services", "bytes_out": "bytes sent out", "dsts": "distinct destinations",
                "ports": "distinct destination ports", "events": "events", "users": "distinct users",
                "srcs": "distinct sources"}[feature]
        out.append({"detector": detector, "feature": feature, "observed": x, "median": ev.median, "mad": ev.mad,
                    "samples": ev.samples, "z": ev.z, "values": None,
                    "explanation": (f"{_fmt(x)} {what} at {st.how_label(st.hour_of_week(hour))}; baseline for this "
                                    f"hour of week: median {_fmt(ev.median)}, MAD {_fmt(ev.mad)} over {ev.samples} "
                                    f"week(s); robust z {ev.z:.1f}.")})
    profile = entity.profile or {}
    history_days = (hour - st.hour_floor(first)).total_seconds() / 86400.0
    baselined = history_days >= float(cfg["min_history_days"])
    if entity.entity_type in ("user", "service_account") and baselined:
        known = set((profile.get("countries") or {}).keys())
        seen = set(slot["sets"].get("countries") or [])
        new = sorted(seen - known)
        if new and known and cfg["detectors"].get("new_geography", True):
            z, _ = st.robust_z(len(new), 0.0, 0.0, abs_floor=1.0)
            out.append({"detector": "new_geography", "feature": "countries", "observed": float(len(new)),
                        "median": 0.0, "mad": 0.0, "samples": len(known), "z": round(max(z, cfg["z_threshold"]), 3),
                        "values": new,
                        "explanation": (f"Sign-ins from {', '.join(new)}, never seen for this account before "
                                        f"{st.how_label(st.hour_of_week(hour))} (known: "
                                        f"{', '.join(sorted(known)[:10])}).")})
        hosts_known = set((profile.get("hosts") or {}).keys())
        hosts_new = sorted(h for h in (slot["sets"].get("hosts") or []) if h in sensitive and h not in hosts_known)
        if hosts_new and hosts_known and cfg["detectors"].get("sensitive_access", True):
            z, _ = st.robust_z(len(hosts_new), 0.0, 0.0, abs_floor=1.0)
            why = "; ".join(f"{h}: {sensitive[h]}" for h in hosts_new[:5])
            out.append({"detector": "sensitive_access", "feature": "sensitive_hosts", "observed": float(len(hosts_new)),
                        "median": 0.0, "mad": 0.0, "samples": len(hosts_known),
                        "z": round(max(z, cfg["z_threshold"]), 3), "values": hosts_new,
                        "explanation": f"First access to sensitive system(s) by this account ({why})."})
    return out


def classify(cand: dict, n_detectors: int, corroboration: dict, cfg: dict) -> str:
    if corroboration.get("tip") or corroboration.get("detection"):
        return "confirmed_malicious"
    if (cand["z"] or 0) >= float(cfg["suspicious_z"]) or n_detectors >= 2 or cand["detector"] == "sensitive_access":
        return "suspicious"
    return "statistical_anomaly"


def _peer_note(entity: UebaEntity, feature: str, peers: dict) -> dict | None:
    group = (entity.attributes or {}).get("peer_group")
    stats = ((peers or {}).get(str(group)) or {}).get(feature) if group else None
    if not stats:
        return None
    return {"group": group, "median": stats["median"], "mad": stats["mad"], "members": stats["members"]}


def detect_hour(session: Session, org_id: uuid.UUID, entity: UebaEntity, hour: dt.datetime,
                hist: dict[dt.datetime, dict], cfg: dict, sensitive: dict[str, str],
                sups: list[UebaSuppression], peers: dict, now: dt.datetime) -> list[UebaAnomaly]:
    cands = candidates(entity, hour, hist, cfg, sensitive)
    if not cands:
        return []
    corroboration = corroborate(session, org_id, entity, hour, (hist.get(hour) or {}).get("sets") or {})
    created = []
    detectors = {c["detector"] for c in cands}
    for c in cands:
        exists = session.execute(select(UebaAnomaly.id).where(
            UebaAnomaly.organization_id == org_id, UebaAnomaly.entity_id == entity.id,
            UebaAnomaly.detector == c["detector"], UebaAnomaly.feature == c["feature"],
            UebaAnomaly.hour == hour)).first()
        if exists:
            continue
        cls = classify(c, len(detectors), corroboration, cfg)
        details: dict[str, Any] = {"corroboration": corroboration} if corroboration else {}
        if c["values"]:
            details["values"] = c["values"]
        peer = _peer_note(entity, c["feature"], peers)
        explanation = c["explanation"]
        if peer:
            details["peer"] = peer
            explanation += (f" Peer group {peer['group']} ({peer['members']} members): median "
                            f"{_fmt(peer['median'])} per hour.")
        if corroboration.get("tip"):
            explanation += " Corroborated: an address of this hour matches active threat intelligence."
        if corroboration.get("detection"):
            explanation += " Corroborated: a detection fired on this entity in the same hour."
        sup = suppression_for(sups, entity, c["detector"], c["values"], now)
        a = UebaAnomaly(organization_id=org_id, entity_id=entity.id, detector=c["detector"], feature=c["feature"],
                        hour=hour, observed=c["observed"], baseline_median=c["median"], baseline_mad=c["mad"],
                        samples=c["samples"], z_score=float(c["z"] or 0), score=st.score(float(c["z"] or 0), cls),
                        classification=cls, explanation=explanation, details=details,
                        status="suppressed" if sup else "open", suppressed_by=str(sup.id) if sup else None)
        session.add(a)
        session.flush()
        if sup:
            sup.hits = (sup.hits or 0) + 1
        else:
            _attribute(session, org_id, entity, a, cfg)
        created.append(a)
    return created


def _attribute(session: Session, org_id: uuid.UUID, entity: UebaEntity, a: UebaAnomaly, cfg: dict) -> None:
    """Risk observation for an anomaly; an alert only when ``alert_on`` asks for it."""
    from ..events import rba

    try:
        with session.begin_nested():
            obs = rba.add_observation(session, org_id, entity_type=RBA_TYPE[entity.entity_type],
                                      entity_value=entity.name, score=max(1.0, a.score),
                                      reason=f"UEBA {a.detector.replace('_', ' ')}: {a.explanation}"[:2000],
                                      source_kind="ueba", source_id=f"ueba:{a.detector}",
                                      technique_ids=TECHNIQUES.get(a.detector, []), ts=a.hour)
            a.rba_observation_id = str(obs.id)
    except Exception:  # noqa: BLE001 - e.g. an entity value RBA refuses; the anomaly stays recorded
        log.warning("RBA observation for UEBA anomaly %s refused", a.id, exc_info=True)
    rank = {"none": 99, "confirmed": 2, "suspicious": 1}[cfg["alert_on"]]
    if CLASSIFICATIONS.index(a.classification) >= rank and _owner_on("detection"):
        try:
            from ..detection import service as detection  # type: ignore[attr-defined]

            alert_id = detection.raise_alert(
                session, org_id, source_kind="ueba", source_id=str(a.id),
                title=f"UEBA {a.classification.replace('_', ' ')}: {a.detector.replace('_', ' ')} for {entity.name}",
                severity="high" if a.classification == "confirmed_malicious" else "medium",
                entities=[{"type": RBA_TYPE[entity.entity_type], "value": entity.name}],
                evidence={"anomaly_id": str(a.id), "explanation": a.explanation, "z_score": a.z_score,
                          "details": a.details},
                technique_ids=TECHNIQUES.get(a.detector, []),
                dedupe_key=f"ueba:{entity.id}:{a.detector}:{a.hour.isoformat()}", description=a.explanation)
            if alert_id:
                a.alert_id = str(alert_id)[:80]
        except (ImportError, AttributeError, TypeError):
            pass
    session.flush()


def update_profile(entity: UebaEntity, hour: dt.datetime, slot: dict) -> None:
    profile = copy.deepcopy(entity.profile or {})
    through = _aware(profile.get("through"))
    if through is not None and hour <= through:
        return
    for key in ("countries", "hosts", "src_ips", "dsts"):
        vals = slot.get("sets", {}).get(key) or []
        if not vals:
            continue
        bucket = profile.setdefault(key, {})
        for v in vals:
            bucket[v] = bucket.get(v, 0) + 1
        if len(bucket) > 500:     # keep the most frequent
            profile[key] = dict(sorted(bucket.items(), key=lambda kv: -kv[1])[:500])
    profile["through"] = hour.isoformat()
    entity.profile = profile


def refresh_risk(session: Session, org_id: uuid.UUID, entity_ids: Iterable[uuid.UUID], now: dt.datetime) -> None:
    ids = list(entity_ids)
    if not ids:
        return
    since = now - dt.timedelta(days=7)
    agg = dict((eid, (n, s, last)) for eid, n, s, last in session.execute(
        select(UebaAnomaly.entity_id, func.count(), func.coalesce(func.sum(UebaAnomaly.score), 0),
               func.max(UebaAnomaly.hour)).where(
            UebaAnomaly.organization_id == org_id, UebaAnomaly.entity_id.in_(ids), UebaAnomaly.hour >= since,
            UebaAnomaly.status == "open").group_by(UebaAnomaly.entity_id)).all())
    for e in session.execute(select(UebaEntity).where(UebaEntity.organization_id == org_id,
                                                      UebaEntity.id.in_(ids))).scalars():
        n, s, last = agg.get(e.id, (0, 0.0, None))
        e.anomaly_count_7d = int(n)
        e.risk_score = round(min(100.0, float(s)), 1)
        e.last_anomaly_at = last or e.last_anomaly_at


def baseline_state(entity: UebaEntity, at: dt.datetime, cfg: dict) -> tuple[str, int]:
    hours = int(max(0.0, (st.hour_floor(at) - st.hour_floor(_aware(entity.first_seen))).total_seconds()) // 3600)
    ok = hours / 24.0 >= float(cfg["min_history_days"]) and hours // (24 * 7) >= int(cfg["min_samples"])
    return ("baselined" if ok else "insufficient_baseline"), hours


def process_tenant(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> dict:
    """Fold the hours not yet processed, detect, attribute. Caller commits."""
    now = now or now_utc()
    state = state_row(session, org_id, lock=True)
    cfg = settings_of(state)
    end = st.hour_floor(now)
    if state.last_hour is not None:
        start = st.hour_floor(_aware(state.last_hour)) + dt.timedelta(hours=1) - dt.timedelta(hours=int(cfg["late_hours"]))
    else:
        start = end - dt.timedelta(days=int(cfg["backfill_days"]))
    start = max(start, end - dt.timedelta(days=int(cfg["backfill_days"])))
    if end - start > dt.timedelta(hours=int(cfg["max_catchup_hours"])):
        end = start + dt.timedelta(hours=int(cfg["max_catchup_hours"]))
    if end <= start:
        return {"hours": 0, "entities": 0, "anomalies": 0}
    from ..events.vql import run as vql_run

    probe = vql_run(session, org_id, "* | stats count() as n", earliest=start, latest=end, is_admin=True)
    if not probe.rows or not probe.rows[0][0]:
        # Nothing in the window: one cheap count instead of a query per feature group and day.
        state.last_hour = end - dt.timedelta(hours=1)
        state.last_run = {"at": now.isoformat(), "from": start.isoformat(), "to": end.isoformat(),
                          "entities": 0, "anomalies": 0, "queries": 1, "truncated": []}
        session.flush()
        return {"hours": int((end - start).total_seconds() // 3600), "entities": 0, "anomalies": 0}
    data, info = collect(session, org_id, start, end, cfg)
    entities = store(session, org_id, data)
    weeks = int(cfg["baseline_weeks"])
    detect_from = max(start, st.hour_floor(now) - dt.timedelta(hours=int(cfg["detect_window_hours"])))
    ids = [e.id for e in entities.values()]
    hist_all = history(session, org_id, ids, start - dt.timedelta(days=7 * weeks + 1), end)
    sups = list(session.execute(select(UebaSuppression).where(UebaSuppression.organization_id == org_id)).scalars())
    names = {h for (etype, _n), hours in data.items() if etype in ("user", "service_account")
             for slot in hours.values() for h in slot["sets"].get("hosts") or []}
    sensitive = sensitive_hosts(session, org_id, names, cfg) if names else {}
    created = 0
    for key, e in entities.items():
        hist = hist_all.get(e.id, {})
        for hour in sorted(h for h in data[key] if h >= start):
            if hour >= detect_from:
                created += len(detect_hour(session, org_id, e, hour, hist, cfg, sensitive, sups,
                                           state.peers or {}, now))
            update_profile(e, hour, hist.get(hour) or data[key][hour])
        e.baseline_state, e.history_hours = baseline_state(e, end, cfg)
    refresh_risk(session, org_id, ids, now)
    state.last_hour = end - dt.timedelta(hours=1)
    state.last_run = {"at": now.isoformat(), "from": start.isoformat(), "to": end.isoformat(),
                      "entities": len(entities), "anomalies": created, "queries": info["queries"],
                      "truncated": info["truncated"][:20]}
    session.flush()
    return {"hours": int((end - start).total_seconds() // 3600), "entities": len(entities), "anomalies": created}


# --------------------------------------------------------------------------
# nightly: baselines, profiles, peers, retention
# --------------------------------------------------------------------------
def nightly_tenant(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> dict:
    now = now or now_utc()
    state = state_row(session, org_id, lock=True)
    cfg = settings_of(state)
    weeks = int(cfg["baseline_weeks"])
    since = st.hour_floor(now) - dt.timedelta(days=7 * weeks + 7)
    ents = list(session.execute(select(UebaEntity).where(UebaEntity.organization_id == org_id,
                                                         UebaEntity.last_seen >= since)).scalars())
    hist_all = history(session, org_id, [e.id for e in ents], since, st.hour_floor(now) + dt.timedelta(hours=1))
    n_base = 0
    for e in ents:
        hist = hist_all.get(e.id, {})
        features = {f for f, (_d, types) in FEATURES.items() if e.entity_type in types}
        for f in features:
            series = {h: float(v["metrics"].get(f, 0.0)) for h, v in hist.items()}
            if not any(series.values()):
                continue
            med, mads, counts = st.hour_of_week_baseline(series, until=now, weeks=weeks,
                                                         first_seen=_aware(e.first_seen))
            stmt = pg_insert(UebaBaseline).values(id=uuid.uuid4(), organization_id=org_id, entity_id=e.id, feature=f,
                                                  medians=med, mads=mads, samples=counts, computed_at=now)
            session.execute(stmt.on_conflict_do_update(constraint="uq_ueba_baseline", set_={
                "medians": stmt.excluded.medians, "mads": stmt.excluded.mads, "samples": stmt.excluded.samples,
                "computed_at": stmt.excluded.computed_at}))
            n_base += 1
        e.baseline_state, e.history_hours = baseline_state(e, now, cfg)
    # Peer groups: per-hour activity of each member over the last 7 days, median and MAD across members.
    groups: dict[str, list[UebaEntity]] = {}
    for e in ents:
        g = (e.attributes or {}).get("peer_group")
        if g:
            groups.setdefault(str(g), []).append(e)
    peers: dict[str, dict] = {}
    week_ago = st.hour_floor(now) - dt.timedelta(days=7)
    for g, members in groups.items():
        if len(members) < 3:
            continue
        peers[g] = {}
        for f in FEATURES:
            per = []
            for m in members:
                vals = [v["metrics"].get(f) for h, v in hist_all.get(m.id, {}).items() if h >= week_ago]
                vals = [float(x) for x in vals if x is not None]
                if vals:
                    per.append(sum(vals) / (7 * 24))
            if len(per) >= 3:
                peers[g][f] = {"median": round(st.median(per), 4), "mad": round(st.mad(per), 4), "members": len(per)}
    state.peers = peers
    pruned = session.execute(delete(UebaHourly).where(
        UebaHourly.organization_id == org_id,
        UebaHourly.hour < now - dt.timedelta(days=max(int(cfg["hourly_retention_days"]), 7 * weeks + 7)))).rowcount
    session.execute(delete(UebaAnomaly).where(
        UebaAnomaly.organization_id == org_id,
        UebaAnomaly.hour < now - dt.timedelta(days=int(cfg["anomaly_retention_days"]))))
    refresh_risk(session, org_id, [e.id for e in ents], now)
    session.flush()
    return {"entities": len(ents), "baselines": n_base, "peer_groups": len(peers), "pruned_hours": pruned or 0}


# --------------------------------------------------------------------------
# read helpers for the API
# --------------------------------------------------------------------------
def entity_as_dict(e: UebaEntity, cfg: dict | None = None) -> dict:
    profile = e.profile or {}
    return {"id": str(e.id), "entity_type": e.entity_type, "name": e.name, "display_name": e.display_name,
            "first_seen": _iso(_aware(e.first_seen)), "last_seen": _iso(_aware(e.last_seen)),
            "attributes": dict(e.attributes or {}), "baseline_state": e.baseline_state,
            "history_hours": e.history_hours, "risk_score": e.risk_score, "anomaly_count_7d": e.anomaly_count_7d,
            "last_anomaly_at": _iso(_aware(e.last_anomaly_at)),
            "known_countries": sorted((profile.get("countries") or {}).keys())[:50],
            "geography_available": bool(profile.get("countries")),
            "rba_entity": {"type": RBA_TYPE[e.entity_type], "value": e.name}}


def anomaly_as_dict(a: UebaAnomaly, e: UebaEntity | None = None) -> dict:
    out = {"id": str(a.id), "entity_id": str(a.entity_id), "detector": a.detector, "feature": a.feature,
           "hour": _iso(_aware(a.hour)), "observed": a.observed, "baseline_median": a.baseline_median,
           "baseline_mad": a.baseline_mad, "samples": a.samples, "z_score": a.z_score, "score": a.score,
           "classification": a.classification, "explanation": a.explanation, "details": dict(a.details or {}),
           "status": a.status, "suppressed_by": a.suppressed_by, "rba_observation_id": a.rba_observation_id,
           "alert_id": a.alert_id, "reviewed_by_label": a.reviewed_by_label}
    if e is not None:
        out["entity"] = {"type": e.entity_type, "name": e.name}
    return out


def series(session: Session, org_id: uuid.UUID, e: UebaEntity, feature: str, days: int = 14,
           now: dt.datetime | None = None) -> dict:
    """Hourly observed values with the hour-of-week baseline band, for the baseline chart."""
    now = now or now_utc()
    cfg = get_settings(session, org_id)
    weeks = int(cfg["baseline_weeks"])
    end = st.hour_floor(now) + dt.timedelta(hours=1)
    start = end - dt.timedelta(days=days)
    hist = history(session, org_id, [e.id], start - dt.timedelta(days=7 * weeks), end).get(e.id, {})
    values = {h: float(v["metrics"].get(feature, 0.0)) for h, v in hist.items()}
    points = []
    h = start
    first = _aware(e.first_seen)
    floor = float(cfg["abs_floor"].get(feature, 1.0))
    while h < end:
        s = st.samples_at(values, h, weeks=weeks, first_seen=first)
        ok = len(s) >= int(cfg["min_samples"]) and (h - st.hour_floor(first)).days >= float(cfg["min_history_days"])
        med = st.median(s) if ok else None
        m = st.mad(s, med) if ok else None
        sigma = max(st.MAD_SCALE * m, floor, float(cfg["rel_floor"]) * abs(med)) if ok else None
        points.append({"hour": h.isoformat(), "value": values.get(h, 0.0) if h >= st.hour_floor(first) else None,
                       "median": med, "upper": (med + float(cfg["z_threshold"]) * sigma) if ok else None})
        h += dt.timedelta(hours=1)
    return {"feature": feature, "points": points, "z_threshold": cfg["z_threshold"]}


__all__ = ["process_tenant", "nightly_tenant", "collect", "candidates", "classify", "DEFAULTS", "FEATURES",
           "DETECTORS", "ENTITY_TYPES", "UebaError"]
