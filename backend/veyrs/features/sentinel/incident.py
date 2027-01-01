"""Incident lifecycle - open, absorb, evidence, timeline, close (SATOM port).

An incident is keyed on (equipment, source, attack family), not on time:
while its absorption window is live it ABSORBS matching events instead of
opening a sibling - otherwise a 60-second flood is thousands of incidents.

Evidence is REBUILT on every re-score (the first correlation's numbers next
to the fifth's would leave nobody knowing which describes now); the timeline
is APPEND-ONLY (a history that is rewritten is not one). Every evidence row
carries the observed value AND its baseline, its time, source, confidence,
asset and correlation.

``false_positive`` is a terminal state of its own and needs a reason.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...models.assets import Asset
from . import config as cfgmod
from . import correlate, scoring
from .models import (
    SentinelDevice, SentinelEvidence, SentinelIncident, SentinelIncidentEvent,
)
from .normalize import SEVERITY_RANK, WafEvent

log = logging.getLogger("veyrs.sentinel.incident")
UTC = dt.timezone.utc

FP_REASONS = [
    ("trusted_source", "Authorised source (scanner / monitor / integration)"),
    ("noisy_signature", "Signature is noisy for this application"),
    ("baseline_immature", "Baseline had not learned this behaviour yet"),
    ("expected_traffic", "Legitimate traffic pattern (campaign, batch, release)"),
    ("misclassified", "Correlated the wrong events together"),
    ("other", "Other - see the note"),
]

#: Attack family -> MITRE ATT&CK technique for the RBA observation.
FAMILY_TECHNIQUES = {"sqli": "T1190", "xss": "T1190", "rce": "T1190", "traversal": "T1190",
                     "deserialization": "T1190", "protocol": "T1190", "infoleak": "T1190",
                     "scanner": "T1595", "bot": "T1595", "bruteforce": "T1110",
                     "auth": "T1110", "dos": "T1499"}


def next_ref(session: Session, org_id: uuid.UUID, now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(UTC)
    prefix = f"SNT-{now.year}-"
    last = session.execute(select(func.max(SentinelIncident.ref)).where(
        SentinelIncident.organization_id == org_id,
        SentinelIncident.ref.like(prefix + "%"))).scalar_one_or_none()
    n = 0
    if last:
        try:
            n = int(last.rsplit("-", 1)[1])
        except (ValueError, IndexError):
            n = 0
    return f"{prefix}{n + 1:06d}"


def find_open(session: Session, org_id: uuid.UUID, equipment: str, src_ip: str, family: str,
              when: dt.datetime, absorb_minutes: int) -> SentinelIncident | None:
    cutoff = when - dt.timedelta(minutes=int(absorb_minutes))
    return session.execute(select(SentinelIncident).where(
        SentinelIncident.organization_id == org_id,
        SentinelIncident.status.in_(SentinelIncident.LIVE),
        SentinelIncident.equipment == equipment, SentinelIncident.src_ip == src_ip,
        SentinelIncident.attack_family == family, SentinelIncident.last_seen >= cutoff)
        .order_by(SentinelIncident.last_seen.desc())).scalars().first()


def timeline_add(session: Session, inc: SentinelIncident, kind: str, text: str, *,
                 layer: str | None = None, ts: dt.datetime | None = None,
                 event_ref: dict | None = None) -> None:
    session.add(SentinelIncidentEvent(organization_id=inc.organization_id, incident_id=inc.id,
                                      ts=ts or dt.datetime.now(UTC), kind=kind, layer=layer,
                                      text=text[:2000], event_ref=event_ref or {}))


def open_incident(session: Session, org_id: uuid.UUID, ev: WafEvent,
                  device: SentinelDevice | None) -> SentinelIncident:
    inc = SentinelIncident(
        organization_id=org_id, ref=next_ref(session, org_id, ev.ts), status="open",
        first_seen=ev.ts, last_seen=ev.ts, device_id=device.id if device else None,
        equipment=ev.equipment, product=ev.product or (device.product if device else ""),
        policy=ev.policy or None, src_ip=ev.src_ip, src_country=ev.country or None,
        attack_family=ev.attack_family, severity=ev.severity, event_count=0,
        severity_history=[], context={"signature_id": ev.signature_id,
                                      "reported_by": ev.reported_by,
                                      "satom_incident": ev.satom_incident})
    session.add(inc)
    session.flush()
    timeline_add(session, inc, "decision",
                 f"Incident opened from {ev.signature or ev.attack_family} on {ev.equipment}"
                 + (f", reported by {ev.reported_by}" if ev.reported_by else ""),
                 ts=ev.ts)
    return inc


def attach(inc: SentinelIncident, ev: WafEvent) -> None:
    inc.last_seen = max(inc.last_seen, ev.ts) if inc.last_seen else ev.ts
    inc.first_seen = min(inc.first_seen, ev.ts) if inc.first_seen else ev.ts
    inc.event_count = (inc.event_count or 0) + (ev.count or 1)
    if ev.blocked:
        inc.blocked_count = (inc.blocked_count or 0) + (ev.count or 1)
    else:
        inc.passed_count = (inc.passed_count or 0) + (ev.count or 1)
    if SEVERITY_RANK.get(ev.severity, 0) > SEVERITY_RANK.get(inc.severity or "", 0):
        inc.severity = ev.severity
    if ev.policy and not inc.policy:
        inc.policy = ev.policy
    if ev.country and not inc.src_country:
        inc.src_country = ev.country


def ingest_event(session: Session, org_id: uuid.UUID, ev: WafEvent, cfg: dict,
                 device: SentinelDevice | None) -> SentinelIncident | None:
    """Route one WAF event to a new or existing incident (None below the severity floor)."""
    floor = SEVERITY_RANK.get(str(cfg.get("min_severity") or "low"), 1)
    if ev.severity_rank < floor or not ev.src_ip or not ev.equipment:
        return None
    inc = find_open(session, org_id, ev.equipment, ev.src_ip, ev.attack_family, ev.ts,
                    int(cfg["absorb_minutes"]))
    opened = inc is None
    if inc is None:
        inc = open_incident(session, org_id, ev, device)
    attach(inc, ev)
    timeline_add(session, inc, "attack",
                 f"{ev.signature or ev.attack_family} from {ev.src_ip} -> {ev.uri or ev.dst_ip} "
                 f"[{ev.action or 'no action'}{', blocked' if ev.blocked else ', NOT blocked'}]",
                 layer="waf", ts=ev.ts, event_ref=ev.ref())
    if opened:
        _soar(session, org_id, inc)
    return inc


def soar_trigger(session: Session, org_id: uuid.UUID, event: str, payload: dict) -> list[str]:
    """Tell SOAR (contract: soar.service.trigger) - a no-op while soar is off/absent.

    Runs in a SAVEPOINT: a playbook that fails to queue never rolls back the
    Sentinel work of the caller's transaction.
    """
    from ... import modules

    try:
        if "soar" not in modules.registry() or not modules.is_enabled("soar"):
            return []
        from ..soar import service as soar  # type: ignore[import-not-found]

        with session.begin_nested():
            return list(soar.trigger(session, org_id, event, payload) or [])
    except (ImportError, AttributeError):
        return []
    except Exception:  # noqa: BLE001 - another module's failure never blocks the pipeline
        log.exception("soar trigger %s failed", event)
        return []


def _soar(session: Session, org_id: uuid.UUID, inc: SentinelIncident) -> None:
    """SOAR event `sentinel.incident` when an incident opens."""
    soar_trigger(session, org_id, "sentinel.incident",
                 {"incident_id": str(inc.id), "ref": inc.ref, "src_ip": inc.src_ip,
                  "equipment": inc.equipment, "attack_family": inc.attack_family})


# ---------------------------------------------------------------------------
# context and evidence
# ---------------------------------------------------------------------------
def related_assets(session: Session, org_id: uuid.UUID, inc: SentinelIncident,
                   events: list[WafEvent]) -> list[dict]:
    out: dict[str, dict] = {}
    device = session.get(SentinelDevice, inc.device_id) if inc.device_id else None
    if device is not None and device.asset_id:
        out[str(device.asset_id)] = {"id": str(device.asset_id), "role": "equipment"}
    for ev in events:
        if ev.asset_id and ev.asset_id not in out:
            out[ev.asset_id] = {"id": ev.asset_id, "role": "target"}
    dsts = sorted({e.dst_ip for e in events if e.dst_ip})[:20]
    if dsts:
        from sqlalchemy.dialects.postgresql import array as pg_array

        for aid, addrs in session.execute(select(Asset.id, Asset.ip_addresses).where(
                Asset.organization_id == org_id, Asset.deleted_at.is_(None),
                Asset.ip_addresses.has_any(pg_array(dsts)))).all():
            out.setdefault(str(aid), {"id": str(aid), "role": "target"})
    ids = []
    for k in out:
        try:
            ids.append(uuid.UUID(k))
        except ValueError:
            continue
    names = dict(session.execute(select(Asset.id, Asset.name).where(
        Asset.organization_id == org_id, Asset.id.in_(ids))).all()) if ids else {}
    rows = []
    for k, v in out.items():
        try:
            name = names.get(uuid.UUID(k))
        except ValueError:
            name = None
        if name is None:
            continue
        rows.append(dict(v, name=name))
    return rows


def source_context(session: Session, org_id: uuid.UUID, cfg: dict, src_ip: str, *,
                   equipment: str, asset_ids: list, when: dt.datetime) -> dict:
    from ..events import maintenance
    from ..events import service as ev_service

    nets, bad = cfgmod.protected_networks(cfg.get("protect_cidrs", ""))
    try:
        ip = ipaddress.ip_address(src_ip)
        protected = bool(bad) or any(ip.version == n.version and ip in n for n in nets)
    except ValueError:
        protected = True
    try:
        trusted = ev_service.is_trusted(session, org_id, src_ip)
    except Exception:  # noqa: BLE001
        trusted = False
    labels = []
    try:
        windows = maintenance.windows(session, org_id)
        for w in windows:
            if not maintenance.is_active(w, when):
                continue
            hits = maintenance.matches_scope(w, host=equipment, ips=[src_ip]) or any(
                maintenance.matches_scope(w, asset_id=a) for a in asset_ids)
            if hits:
                labels.append(w.name)
    except Exception:  # noqa: BLE001
        labels = []
    return {"ip": src_ip, "trusted": trusted, "protected": protected,
            "maintenance": bool(labels), "maintenance_labels": labels}


def _ev(rows: list, inc: SentinelIncident, layer: str, claim: str, *, source: str,
        confidence: str = "observed", weight_hint: str = "context", observed=None,  # noqa: ANN001
        baseline=None, deviation=None, unit=None, ts=None, asset_id=None,  # noqa: ANN001
        correlation=None, detail=None) -> None:  # noqa: ANN001
    rows.append(SentinelEvidence(
        organization_id=inc.organization_id, incident_id=inc.id, layer=layer, claim=claim[:2000],
        observed=observed, baseline=baseline, deviation=deviation, unit=unit, ts=ts,
        source=source, confidence=confidence, weight_hint=weight_hint,
        asset_id=uuid.UUID(asset_id) if isinstance(asset_id, str) and asset_id else asset_id,
        correlation=correlation, detail=detail or {}))


def evidence_rows(inc: SentinelIncident, ctx: correlate.WindowContext, verdict: dict,
                  cfg: dict) -> list[SentinelEvidence]:
    rows: list = []
    window = f"T-{cfg['window_pre_s']}s..T+{cfg['window_post_s']}s"
    corr = f"{inc.ref}:{ctx.t0.isoformat(timespec='seconds')}"
    _ev(rows, inc, "waf",
        f"{ctx.event_count} event(s) of family '{ctx.attack_family}', worst severity "
        f"{ctx.worst_severity}; {ctx.blocked_count} stopped by the appliance, "
        f"{ctx.passed_count} not stopped", source="events:waf", confidence="confirmed",
        observed=float(ctx.event_count), ts=ctx.t0, correlation=window,
        weight_hint="supports" if ctx.passed_count else "undermines",
        detail={"events": [e.ref() for e in ctx.attack_events[:50]]})
    http = ctx.http or {}
    if http.get("total") and any(v for k, v in (http.get("classes") or {}).items() if k != "unknown"):
        _ev(rows, inc, "http", "response classes in the window: " + ", ".join(
            f"{k} {v}" for k, v in sorted(http["classes"].items()) if v),
            source="events:http", confidence="confirmed", ts=ctx.t0, correlation=window,
            detail={"classes": http["classes"], "codes": http["codes"]})
    if http.get("evasion_suspected"):
        _ev(rows, inc, "http", f"{http['success_on_attack']} request(s) carrying an attack "
                               "signature were answered 2xx and not blocked",
            source="events:http", confidence="confirmed", weight_hint="supports",
            observed=float(http["success_on_attack"]), baseline=0.0, ts=ctx.t0, correlation=corr)
    if http.get("enumeration_suspected"):
        _ev(rows, inc, "http", f"{http['distinct_uris']} distinct URIs probed with 4xx responses",
            source="events:http", observed=float(http["distinct_uris"]), ts=ctx.t0,
            correlation=corr)
    if (http.get("server_error_pct") or 0) >= 20:
        _ev(rows, inc, "backend", f"{http['server_error_pct']}% of responses in the window were 5xx",
            source="events:http", confidence="confirmed", weight_hint="supports", unit="%",
            observed=float(http["server_error_pct"]), ts=ctx.t0, correlation=corr)
    for r in ctx.readings:
        if not r.usable or (not r.anomalous and abs(r.deviation) < 1.0):
            continue
        _ev(rows, inc, r.layer, scoring.delta_text(r), source=r.source,
            confidence="observed" if r.anomalous else "inferred",
            weight_hint="supports" if r.anomalous else "context", observed=r.peak,
            baseline=r.median, deviation=round(r.deviation, 2), unit=r.unit,
            ts=r.peak_at or ctx.t0, asset_id=r.asset_id, correlation=corr,
            detail={"series_key": r.series_key, "lag_s": r.lag_s})
    for layer in ctx.layers_unknown:
        _ev(rows, inc, layer, f"{correlate.LAYER_LABELS.get(layer, layer)} layer could not be "
                              "measured - unknown, not 'no impact'", source="sentinel",
            confidence="unknown", ts=ctx.t0, correlation=window)
    chain = ctx.causal_chain
    if len(chain) >= 2:
        _ev(rows, inc, "correlation", "layers moved in order after T0: " + " -> ".join(
            f"{r.label} (+{r.lag_s:g}s)" for r in chain), source="sentinel",
            confidence="inferred", weight_hint="supports", ts=ctx.t0, correlation=corr)
    src = ctx.source or {}
    if src.get("trusted"):
        _ev(rows, inc, "context", f"source {src.get('ip')} is inside a trusted network",
            source="events:trusted_networks", confidence="confirmed", weight_hint="undermines")
    if src.get("maintenance"):
        _ev(rows, inc, "context", "inside maintenance window: "
            + ", ".join(src.get("maintenance_labels") or []), source="events:maintenance",
            confidence="confirmed", weight_hint="undermines")
    if src.get("protected"):
        _ev(rows, inc, "context", f"source {src.get('ip')} is inside a protected network - no "
                                  "blocking action may target it", source="sentinel:settings",
            confidence="confirmed")
    edge = ctx.edge or {}
    if edge.get("enabled"):
        if edge.get("error"):
            claim, hint, conf = (f"border lookup failed: {edge['error']} - not consulted, which is "
                                 "not the same as the border seeing nothing", "context", "unknown")
        elif not edge.get("checked"):
            claim, hint, conf = (f"border not consulted: {edge.get('reason') or 'no answer'}",
                                 "context", "unknown")
        elif edge.get("corroborated"):
            claim, hint, conf = (f"a FortiGate independently logged {edge.get('hits')} entr(y/ies) "
                                 f"from this source, reaching {edge.get('distinct_dst')} distinct "
                                 "destination(s)", "supports", "confirmed")
        else:
            claim, hint, conf = ("no FortiGate logged this source in the window - most often a "
                                 "client behind a proxy or CDN", "context", "observed")
        _ev(rows, inc, "edge", claim, source="events:fortigate", confidence=conf,
            weight_hint=hint, observed=float(edge.get("hits") or 0), ts=ctx.t0,
            correlation=window, detail=edge)
    v = ctx.vuln or {}
    for item in v.get("cves") or []:
        bits = [item["cve"]]
        if item.get("cvss") is not None:
            bits.append(f"CVSS {item['cvss']}")
        if item.get("epss") is not None:
            bits.append(f"EPSS {item['epss']}")
        if item.get("kev"):
            bits.append("on the CISA KEV list")
        elif item.get("exploit_available"):
            bits.append("public exploit available")
        bits.append("OPEN finding on a target asset" if item.get("on_asset") else (
            "not open on the assessed targets" if v.get("cpe_known")
            else "applicability unknown (targets not assessed)"))
        _ev(rows, inc, "vuln", " - ".join(bits), source="veyrs:findings",
            confidence="confirmed" if item.get("in_catalogue") else "inferred",
            weight_hint="supports" if item.get("on_asset") else (
                "undermines" if v.get("cpe_known") else "context"),
            observed=item.get("cvss"), detail=item)
    for f in (v.get("asset_findings") or [])[:5]:
        _ev(rows, inc, "vuln", f"open finding on target: {f['title']}"
            + (f" ({f['cve']})" if f.get("cve") else "") + (" - KEV" if f.get("kev") else ""),
            source="veyrs:findings", confidence="confirmed", asset_id=f.get("asset_id"),
            detail=f)
    for note in verdict.get("notes") or []:
        _ev(rows, inc, "caveat", note, source="sentinel", confidence="unknown")
    return rows


def rescore(session: Session, org_id: uuid.UUID, inc: SentinelIncident, cfg: dict, *,
            ctx: correlate.WindowContext | None = None, client=None) -> dict:  # noqa: ANN001
    """Re-correlate and re-score from live data (idempotent: evidence replaced)."""
    if ctx is None:
        from . import sources

        start = inc.last_seen - dt.timedelta(seconds=int(cfg["window_pre_s"]))
        end = inc.last_seen + dt.timedelta(seconds=int(cfg["window_post_s"]))
        ok, events, _err = sources.window_events(org_id, inc.equipment, inc.src_ip, start, end)
        assets = related_assets(session, org_id, inc, events)
        asset_ids = [a["id"] for a in assets]
        src_ctx = source_context(session, org_id, cfg, inc.src_ip, equipment=inc.equipment,
                                 asset_ids=asset_ids, when=inc.last_seen)
        ctx = correlate.build(session, org_id, cfg, equipment=inc.equipment, src_ip=inc.src_ip,
                              attack_family=inc.attack_family, t0=inc.last_seen,
                              asset_ids=asset_ids, assets=assets, events=events if ok else [],
                              client=client, source_context=src_ctx)
        ctx.events_ok = ok
    verdict = scoring.score_context(ctx)
    old_score, old_sev = inc.score, inc.severity
    inc.score = verdict["score"]
    inc.confidence = verdict["confidence"]
    inc.score_factors = verdict["factors"]
    inc.impact = verdict["impact"]
    inc.layers_unknown = list(ctx.layers_unknown)
    inc.notes = verdict["notes"]
    inc.window_start, inc.window_end = ctx.start, ctx.end
    inc.src_trusted = bool((ctx.source or {}).get("trusted"))
    inc.waf_blocked = bool(ctx.blocked_count and not ctx.passed_count)
    v = ctx.vuln or {}
    inc.exploit_available = bool(v.get("exploit_available"))
    inc.target_vulnerable = bool(v.get("target_vulnerable"))
    inc.cves = list(v.get("cves") or [])
    inc.related_assets = list(ctx.assets)
    context = ctx.to_dict()
    for key in ("signature_id", "reported_by", "satom_incident"):
        context[key] = (inc.context or {}).get(key)
    context["asset_findings"] = (v.get("asset_findings") or [])[:20]
    inc.context = context
    if not inc.severity_history or old_score != inc.score or old_sev != inc.severity:
        inc.severity_history = list(inc.severity_history or []) + [{
            "at": dt.datetime.now(UTC).isoformat(), "severity": inc.severity, "score": inc.score,
            "band": scoring.band_of(inc.score)}]
    for row in session.execute(select(SentinelEvidence).where(
            SentinelEvidence.organization_id == org_id,
            SentinelEvidence.incident_id == inc.id)).scalars():
        session.delete(row)
    session.flush()
    for row in evidence_rows(inc, ctx, verdict, cfg):
        session.add(row)
    timeline_add(session, inc, "decision",
                 f"Scored {verdict['score']}/100 ({scoring.band_of(verdict['score'])}) from "
                 f"{len(verdict['factors'])} factor(s)")
    _rba(session, org_id, inc, ctx)
    return {"context": ctx, "verdict": verdict}


def _rba(session: Session, org_id: uuid.UUID, inc: SentinelIncident,
         ctx: correlate.WindowContext) -> None:
    """Risk observations (events.rba): the source address and the target assets."""
    if int(inc.score or 0) <= 0:
        return
    try:
        from ..events import rba

        tech = [FAMILY_TECHNIQUES[inc.attack_family]] if inc.attack_family in FAMILY_TECHNIQUES else []
        refs = [e.ref() for e in ctx.attack_events[:20]]
        reason = f"Sentinel incident {inc.ref}: {inc.attack_family} scored {inc.score}"
        with session.begin_nested():
            rba.add_observation(session, org_id, entity_type="ip", entity_value=inc.src_ip,
                                score=float(inc.score), reason=reason, source_kind="sentinel",
                                source_id=inc.ref, technique_ids=tech, evidence=refs)
            for a in inc.related_assets or []:
                if a.get("role") == "target":
                    rba.add_observation(session, org_id, entity_type="asset",
                                        entity_value=a["id"], score=float(inc.score),
                                        reason=reason, source_kind="sentinel",
                                        source_id=inc.ref, technique_ids=tech, evidence=refs)
    except Exception:  # noqa: BLE001 - RBA is downstream; it never blocks the pipeline
        log.exception("RBA observation failed for %s", inc.ref)


def close(session: Session, inc: SentinelIncident, status: str, *, by: str, note: str = "",
          fp_reason: str = "") -> SentinelIncident:
    if status not in SentinelIncident.STATUSES:
        raise ValueError(f"unknown status {status!r}")
    if status == SentinelIncident.STATUS_FALSE_POSITIVE and not fp_reason:
        raise ValueError("a false positive must record why it was one")
    if fp_reason and fp_reason not in dict(FP_REASONS):
        raise ValueError(f"unknown false-positive reason {fp_reason!r}")
    inc.status = status
    if status in SentinelIncident.LIVE:
        inc.closed_at = None
    else:
        inc.closed_at = dt.datetime.now(UTC)
    inc.closed_by_label = by
    if note:
        inc.resolution_note = ((inc.resolution_note or "") + "\n" + note).strip()
    inc.fp_reason = fp_reason or None
    timeline_add(session, inc, "decision", f"Status set to {status}"
                 + (f" ({fp_reason})" if fp_reason else "") + f" by {by}")
    return inc


def satom_verdict(session: Session, org_id: uuid.UUID, *, incident: str, verdict: str, by: str,
                  detail: str = "", close_incident: bool = False) -> bool:
    """A person in SATOM judged a machine learning detection of this incident.

    False = no incident here carries that SATOM reference (yet): SATOM sends it again.
    """
    inc = session.execute(select(SentinelIncident).where(
        SentinelIncident.organization_id == org_id,
        SentinelIncident.context["satom_incident"].astext == incident)
        .order_by(SentinelIncident.last_seen.desc())).scalars().first()
    if inc is None:
        return False
    words = "false positive" if verdict == "false_positive" else "attack"
    timeline_add(session, inc, "decision", f"SATOM: {by} marked a machine learning detection as "
                 f"{words}" + (f" - {detail}" if detail else ""))
    if close_incident and verdict == "false_positive" and inc.status in SentinelIncident.LIVE:
        close(session, inc, SentinelIncident.STATUS_FALSE_POSITIVE, by=f"SATOM: {by}",
              note=detail, fp_reason="noisy_signature")
    return True


def similar(session: Session, org_id: uuid.UUID, inc: SentinelIncident, limit: int = 5) -> list:
    """Structural similarity (family, source, equipment, policy) - never AI prose."""
    rows = session.execute(select(SentinelIncident).where(
        SentinelIncident.organization_id == org_id, SentinelIncident.id != inc.id,
        SentinelIncident.attack_family == inc.attack_family)
        .order_by(SentinelIncident.first_seen.desc()).limit(200)).scalars()
    scored = []
    for o in rows:
        s = 0.4
        if o.src_ip == inc.src_ip:
            s += 0.35
        if o.equipment == inc.equipment:
            s += 0.15
        if o.policy and o.policy == inc.policy:
            s += 0.10
        scored.append((s, o))
    scored.sort(key=lambda p: (-p[0], -p[1].first_seen.timestamp()))
    return [{"ref": o.ref, "id": str(o.id), "similarity": round(min(s, 1.0), 2),
             "status": o.status, "score": o.score, "first_seen": o.first_seen.isoformat(),
             "fp_reason": o.fp_reason} for s, o in scored[:limit]]


def stats(session: Session, org_id: uuid.UUID, days: int = 7) -> dict:
    since = dt.datetime.now(UTC) - dt.timedelta(days=max(1, days))
    rows = list(session.execute(select(SentinelIncident).where(
        SentinelIncident.organization_id == org_id,
        SentinelIncident.first_seen >= since)).scalars())
    closed = [r for r in rows if r.status in ("closed", "mitigated", "false_positive")]
    fps = [r for r in closed if r.status == "false_positive"]
    by_band: dict = {}
    by_family: dict = {}
    for r in rows:
        by_band[r.band] = by_band.get(r.band, 0) + 1
        by_family[r.attack_family] = by_family.get(r.attack_family, 0) + 1
    return {"days": days, "total": len(rows), "open": sum(1 for r in rows if r.is_open),
            "closed": len(closed), "false_positives": len(fps),
            "false_positive_rate": round(100.0 * len(fps) / len(closed), 1) if closed else None,
            "by_band": by_band, "by_family": by_family,
            "max_score": max((r.score or 0 for r in rows), default=0)}
