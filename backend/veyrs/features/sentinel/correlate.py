"""The correlation engine - a trigger becomes a multi-layer picture (SATOM port).

A :class:`WindowContext` is ONE time window ``[T0 - pre, T0 + post]`` resolved
against every layer that can speak about the target:

1. **WAF** - the attack events themselves (events platform);
2. **HTTP** - the outcome of every request of that source (events platform);
3. **host / VM** - the appliance or target machine (metric queries ``host``,
   ``vm``; SATOM's ``box`` and ``vm`` layers);
4. **hypervisor** - the Proxmox / ESXi node under it (``proxmox``, ``esxi``;
   SATOM's ``host`` layer);
5. **backend** - the service behind the policy (``backend``), plus the
   request rate the WAF itself logged (``traffic``).

Each metric layer contributes its deviation against its own hour-of-week
baseline AND the lag between T0 and the moment it moved: an ordered chain is
causality, five unordered readings are coincidences.

A layer with no metric query, or whose endpoint did not answer, is
``unknown`` - never "no impact". ``None`` survives into the impact flags.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import baseline, metrics, sources, vuln
from .models import SentinelMetricQuery
from .normalize import WafEvent

UTC = dt.timezone.utc

#: metric-query kind -> correlation layer (SATOM layer names, kept for the weights).
KIND_LAYER = {"host": "box", "vm": "vm", "proxmox": "host", "esxi": "host",
              "backend": "backend", "traffic": "traffic"}
KINDS = tuple(KIND_LAYER)
#: Layers whose absence means "we could not look", not "nothing happened".
METRIC_LAYERS = ("box", "vm", "host", "backend", "traffic")
LAYER_LABELS = {"waf": "WAF", "http": "HTTP", "box": "host / appliance", "vm": "virtual machine",
                "host": "hypervisor", "backend": "backend", "traffic": "traffic"}


@dataclasses.dataclass
class LayerReading:
    layer: str
    label: str
    unit: str
    series_key: str
    source: str
    asset_id: str | None = None
    peak: float | None = None
    peak_at: dt.datetime | None = None
    pre_value: float | None = None
    median: float | None = None
    deviation: float = 0.0
    ratio: float = 0.0
    anomalous: bool = False
    usable: bool = False
    state: str = ""
    lag_s: float | None = None
    points: list = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict:
        return {"layer": self.layer, "label": self.label, "unit": self.unit,
                "series_key": self.series_key, "source": self.source, "asset_id": self.asset_id,
                "peak": self.peak, "pre_value": self.pre_value, "median": self.median,
                "deviation": round(self.deviation, 2), "ratio": round(self.ratio, 2),
                "anomalous": self.anomalous, "usable": self.usable, "state": self.state,
                "lag_s": self.lag_s,
                "peak_at": self.peak_at.isoformat() if self.peak_at else None,
                "points": self.points[-120:]}


@dataclasses.dataclass
class WindowContext:
    equipment: str
    src_ip: str
    attack_family: str
    t0: dt.datetime
    start: dt.datetime
    end: dt.datetime
    events: list = dataclasses.field(default_factory=list)
    readings: list = dataclasses.field(default_factory=list)
    layers_unknown: list = dataclasses.field(default_factory=list)
    source: dict = dataclasses.field(default_factory=dict)
    http: dict = dataclasses.field(default_factory=dict)
    vuln: dict = dataclasses.field(default_factory=dict)
    edge: dict = dataclasses.field(default_factory=dict)
    assets: list = dataclasses.field(default_factory=list)
    store_ok: bool = True
    store_detail: str = ""
    events_ok: bool = True

    @property
    def attack_events(self) -> list:
        return [e for e in self.events if e.is_attack]

    def layer_anomalous(self, layer: str):  # noqa: ANN201 - True / False / None
        usable = [r for r in self.readings if r.layer == layer and r.usable]
        if not usable:
            return None
        return any(r.anomalous for r in usable)

    def worst(self, layer: str):  # noqa: ANN201
        rows = [r for r in self.readings if r.layer == layer and r.usable]
        return max(rows, key=lambda r: abs(r.deviation), default=None)

    @property
    def blocked_count(self) -> int:
        return sum(e.count or 1 for e in self.attack_events if e.blocked)

    @property
    def passed_count(self) -> int:
        return sum(e.count or 1 for e in self.attack_events if not e.blocked)

    @property
    def event_count(self) -> int:
        return sum(e.count or 1 for e in self.attack_events)

    @property
    def worst_severity(self) -> str:
        best, rank = "info", -1
        for e in self.attack_events:
            if e.severity_rank > rank:
                best, rank = e.severity, e.severity_rank
        return best

    @property
    def causal_chain(self) -> list:
        rows = [r for r in self.readings if r.anomalous and r.lag_s is not None]
        rows.sort(key=lambda r: r.lag_s)
        return rows

    def to_dict(self) -> dict:
        return {
            "equipment": self.equipment, "src_ip": self.src_ip,
            "attack_family": self.attack_family, "t0": self.t0.isoformat(),
            "start": self.start.isoformat(), "end": self.end.isoformat(),
            "event_count": self.event_count, "blocked_count": self.blocked_count,
            "passed_count": self.passed_count, "worst_severity": self.worst_severity,
            "readings": [r.to_dict() for r in self.readings],
            "layers_unknown": self.layers_unknown, "source": self.source, "http": self.http,
            "vuln": {k: v for k, v in (self.vuln or {}).items()}, "edge": self.edge,
            "assets": self.assets, "store_ok": self.store_ok, "store_detail": self.store_detail,
            "events_ok": self.events_ok,
            "chain": [{"layer": r.layer, "label": r.label, "lag_s": r.lag_s,
                       "ratio": round(r.ratio, 2)} for r in self.causal_chain],
        }


def http_picture(events: list[WafEvent]) -> dict:
    """What the response codes say - a behaviour, not a verdict.

    The WAF answering 403 means the defence worked; the origin answering 2xx to
    a request carrying an attack signature means it did not, and that single
    fact outweighs volume. 5xx is backend distress; 404s over many distinct
    URIs are enumeration rather than exploitation.
    """
    classes = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "unknown": 0}
    codes: dict = {}
    uris: set = set()
    success_on_attack = 0
    for ev in events:
        n = ev.count or 1
        code = ev.http_status
        if code:
            codes[str(code)] = codes.get(str(code), 0) + n
            bucket = f"{code // 100}xx"
            classes[bucket] = classes.get(bucket, 0) + n
            if 200 <= code < 300 and ev.is_attack and not ev.blocked:
                success_on_attack += n
        else:
            classes["unknown"] += n
        if ev.uri:
            uris.add(ev.uri[:200])
    total = sum(classes.values()) or 1
    return {"classes": classes, "codes": codes, "total": total, "distinct_uris": len(uris),
            "success_on_attack": success_on_attack, "evasion_suspected": success_on_attack > 0,
            "server_error_pct": round(100.0 * classes.get("5xx", 0) / total, 1),
            "client_error_pct": round(100.0 * classes.get("4xx", 0) / total, 1),
            "enumeration_suspected": len(uris) >= 20 and classes.get("4xx", 0) > 0}


def _first_crossing(pts: list, verdict: dict, t0: dt.datetime, k: float):  # noqa: ANN202
    med, m = verdict.get("median"), verdict.get("mad") or 0.0
    t0e = t0.timestamp()
    for ts, val in pts:
        if ts < t0e:
            continue
        if abs(baseline.deviation(val, med, m)) >= k:
            return round(ts - t0e, 1)
    return None


def _judge(session: Session, org_id: uuid.UUID, reading: LayerReading, pts: list,
           t0: dt.datetime, k: float) -> LayerReading:
    reading.points = [[round(t, 1), v] for t, v in pts]
    if not pts:
        return reading
    peak_ts, peak_val = max(pts, key=lambda p: p[1])
    reading.peak = peak_val
    reading.peak_at = dt.datetime.fromtimestamp(peak_ts, tz=UTC)
    pre = [v for ts, v in pts if ts <= t0.timestamp()]
    reading.pre_value = pre[-1] if pre else None
    verdict = baseline.evaluate(session, org_id, reading.series_key, peak_val, t0, k=k)
    reading.usable = verdict["usable"]
    reading.state = verdict["state"]
    reading.median = verdict.get("median")
    reading.deviation = verdict.get("deviation") or 0.0
    reading.ratio = verdict.get("ratio") or 0.0
    reading.anomalous = bool(verdict.get("anomalous"))
    if reading.anomalous:
        reading.lag_s = _first_crossing(pts, verdict, t0, k)
    return reading


def metric_queries(session: Session, org_id: uuid.UUID, asset_ids) -> list[SentinelMetricQuery]:  # noqa: ANN001
    ids = vuln._uuids(asset_ids)
    if not ids:
        return []
    return list(session.execute(select(SentinelMetricQuery).where(
        SentinelMetricQuery.organization_id == org_id, SentinelMetricQuery.asset_id.in_(ids),
        SentinelMetricQuery.enabled.is_(True)).order_by(SentinelMetricQuery.kind)).scalars())


def events_series_key(equipment: str) -> str:
    return baseline.series_key("events:waf_requests", {"equipment": equipment})


def build(session: Session, org_id: uuid.UUID, cfg: dict, *, equipment: str, src_ip: str,
          attack_family: str, t0: dt.datetime, asset_ids: list | None = None,
          assets: list | None = None, cve_ids: list | None = None,
          events: list | None = None, client: Any = None,
          source_context: dict | None = None) -> WindowContext:
    """Resolve one correlation window across every reachable layer."""
    pre, post = int(cfg["window_pre_s"]), int(cfg["window_post_s"])
    k = float(cfg["baseline_k"])
    start, end = t0 - dt.timedelta(seconds=pre), t0 + dt.timedelta(seconds=post)
    ctx = WindowContext(equipment=equipment, src_ip=src_ip, attack_family=attack_family,
                        t0=t0, start=start, end=end, assets=list(assets or []))
    if events is None:
        ok, events, _err = sources.window_events(org_id, equipment, src_ip, start, end)
        ctx.events_ok = ok
    ctx.events = list(events or [])

    # --- metric layers (tenant endpoint) ---------------------------------------
    client = client or metrics.client_for(session, org_id, cfg)
    queries = metric_queries(session, org_id, asset_ids or [])
    health = client.health() if (queries and client.configured) else {
        "up": False, "detail": "no metrics endpoint configured" if not client.configured
        else "no metric query for these assets"}
    ctx.store_ok = bool(health.get("up"))
    ctx.store_detail = health.get("detail") or ""
    covered: set[str] = set()
    for q in queries:
        layer = KIND_LAYER.get(q.kind)
        if layer is None:
            continue
        if not ctx.store_ok:
            continue
        payload = client.query_range(q.query, start, end, step="30s")
        if (payload or {}).get("status") != "success":
            continue
        reading = LayerReading(layer=layer, label=q.label, unit=q.unit or "",
                               series_key=f"q:{q.id}", source=f"metrics:{q.kind}",
                               asset_id=str(q.asset_id))
        ctx.readings.append(_judge(session, org_id, reading, metrics.points(payload), t0, k))
        covered.add(layer)

    # --- the request rate the WAF itself logged (events platform) ---------------
    ok, pts, _err = sources.request_series(org_id, equipment, start - dt.timedelta(minutes=5), end)
    if ok and pts:
        reading = LayerReading(layer="traffic", label="requests logged by the WAF (5 min)",
                               unit="req", series_key=events_series_key(equipment),
                               source="events")
        ctx.readings.append(_judge(session, org_id, reading, pts, t0, k))
        covered.add("traffic")
    for layer in METRIC_LAYERS:
        if layer not in covered and layer not in ctx.layers_unknown:
            ctx.layers_unknown.append(layer)

    ctx.source = dict(source_context or {})
    ctx.http = http_picture(ctx.events)
    found = list(cve_ids or [])
    for ev in ctx.attack_events:
        for c in ev.cves:
            if c not in found:
                found.append(c)
    ctx.vuln = vuln.enrich_cves(session, org_id, found, asset_ids or [],
                                enabled=bool(cfg.get("vuln_enabled", True)))
    if cfg.get("edge_enabled", True):
        try:
            ctx.edge = sources.edge_summary(org_id, src_ip, start, end, int(cfg["edge_scan_dst"]))
        except Exception as exc:  # noqa: BLE001 - border failures degrade to "not evaluated"
            ctx.edge = {"enabled": True, "mapped": True, "checked": False,
                        "error": f"{type(exc).__name__}"[:200]}
    else:
        ctx.edge = {"enabled": False, "checked": False}
    return ctx
