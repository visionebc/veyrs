"""Cross-domain correlation over XDR signals.

This is XDR's own chain correlator, kept next to the detection module's
sequence engine on purpose (ADR 0020, integration note): a detection
`sequence` rule is an authored, ordered list of VQL steps keyed by one entity
field; an XDR chain is unordered, discovered without a rule, and pivots across
entity types (user -> host -> IP) over the already-extracted `xdr_signals`.
Ordered sequences over XDR telemetry are written as detection sequence rules
over the `xdr.*` datasets the connectors ingest.

Two passes per tenant, over the signals of the last `window_hours`:

1. **Detections** (single- and multi-event): suspicious process, lateral
   movement (network/RDP logons by one user onto >= 3 hosts within 30 min),
   privilege escalation, suspicious authentication (>= 10 failures then a
   success for the same user or source within 15 min), abnormal connections,
   endpoint compromise (a high EDR alert, or suspicious process + privilege
   escalation on one host within an hour), cloud anomalies.
2. **Chains**: signals are joined by shared entity (user, host, IP) with a
   union-find; a component spanning >= 2 domains (identity, endpoint,
   network, cloud) inside the window is a chain. Its timeline is the ordered
   signals; the hosts involved are matched to assets and their open
   critical/high/KEV findings ("related vulnerabilities") raise the score.

Both raise alerts through detection's `raise_alert` (a no-op while the
detection module is off) and add risk observations for the entities (RBA).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
import uuid
from collections import defaultdict
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ... import modules
from ...models import Asset, Finding, OPEN_STATES
from .models import XdrChain, XdrDetection, XdrSignal

log = logging.getLogger("veyrs.xdr.correlate")
UTC = dt.timezone.utc
DEFAULTS = {"window_hours": 6, "min_domains": 2, "lateral_hosts": 3, "lateral_minutes": 30,
            "auth_failures": 10, "auth_minutes": 15}
RULES = {
    "suspicious_process": ("Suspicious process execution", 60),
    "lateral_movement": ("Lateral movement across hosts", 70),
    "privilege_escalation": ("Privilege escalation", 55),
    "suspicious_authentication": ("Suspicious authentication: failures then success", 65),
    "abnormal_connection": ("Abnormal network connection", 55),
    "endpoint_compromise": ("Endpoint compromise indicators", 80),
    "cloud_anomaly": ("Cloud control-plane anomaly", 60),
}


def _bucket(ts: dt.datetime, hours: int = 1) -> str:
    return ts.astimezone(UTC).strftime("%Y%m%d") + f"-{ts.astimezone(UTC).hour // hours}"


def _sig_ref(s: XdrSignal) -> dict[str, Any]:
    return {"signal_id": str(s.id), "event_id": str(s.event_id) if s.event_id else None,
            "ts": s.ts.isoformat(), "domain": s.domain, "kind": s.kind, "severity": s.severity,
            "summary": s.summary, "dataset": s.dataset,
            "entities": [e for e in (f"user:{s.user_name}" if s.user_name else None,
                                     f"host:{s.host_name}" if s.host_name else None,
                                     f"ip:{s.source_ip}" if s.source_ip else None) if e]}


def _raise(session: Session, org_id: uuid.UUID, *, kind: str, source_id: str, title: str,
           severity: int, entities: list[dict], evidence: dict, techniques: list[str],
           dedupe_key: str, description: str) -> str | None:
    if "detection" not in modules.registry() or not modules.is_enabled("detection"):
        return None
    try:
        from ..detection import service as detection  # type: ignore[attr-defined]

        alert = detection.raise_alert(session, org_id, source_kind=kind, source_id=source_id,
                                      title=title, severity=_sev_name(severity), entities=entities,
                                      evidence=evidence, technique_ids=techniques,
                                      dedupe_key=dedupe_key, description=description)
    except (ImportError, AttributeError):
        return None
    return str(alert) if alert else None


def _sev_name(score: int) -> str:
    return "critical" if score >= 90 else "high" if score >= 70 else "medium" if score >= 40 else "low"


def _observe(session: Session, org_id: uuid.UUID, entities: list[tuple[str, str]], score: int,
             reason: str, source_id: str, techniques: list[str], refs: list[dict]) -> None:
    from ..events import rba

    evidence = [{"id": r["event_id"], "ts": r["ts"]} for r in refs if r.get("event_id")][:20]
    for etype, value in entities:
        try:
            with session.begin_nested():
                rba.add_observation(session, org_id, entity_type=etype, entity_value=value,
                                    score=max(1, min(1000, score)), reason=reason[:300],
                                    source_kind="xdr", source_id=source_id,
                                    technique_ids=techniques[:10], evidence=evidence)
        except Exception:  # noqa: BLE001 - RBA is an enrichment, never a blocker
            log.debug("rba observation skipped for %s:%s", etype, value, exc_info=True)


def _detect(session: Session, org_id: uuid.UUID, rule: str, entity_type: str, entity_value: str,
            refs: list[dict], *, severity: int | None = None, extra: dict | None = None,
            now: dt.datetime) -> XdrDetection:
    title, base = RULES[rule]
    severity = severity or base
    first = min(r["ts"] for r in refs)
    last = max(r["ts"] for r in refs)
    techniques = sorted({t for r in refs for t in r.get("techniques", [])})
    domains = sorted({r["domain"] for r in refs})
    key = f"{rule}:{entity_type}:{entity_value}:{_bucket(dt.datetime.fromisoformat(first))}"[:200]
    det = session.execute(select(XdrDetection).where(
        XdrDetection.organization_id == org_id, XdrDetection.dedupe_key == key)).scalar_one_or_none()
    evidence = {"signals": refs[:50], **(extra or {})}
    if det is None:
        det = XdrDetection(organization_id=org_id, rule=rule, title=f"{title}: {entity_value}"[:300],
                           severity=severity, entity_type=entity_type, entity_value=entity_value,
                           domains=domains, technique_ids=techniques, evidence=evidence,
                           first_seen=dt.datetime.fromisoformat(first),
                           last_seen=dt.datetime.fromisoformat(last), hits=len(refs), dedupe_key=key)
        session.add(det)
        session.flush()
        fresh = True
    else:
        fresh = len(refs) != det.hits or severity != det.severity
        det.last_seen = max(det.last_seen, dt.datetime.fromisoformat(last))
        det.hits, det.severity, det.evidence = len(refs), max(det.severity, severity), evidence
        det.domains, det.technique_ids = domains, techniques
    if fresh:
        ents = [{"type": entity_type, "value": entity_value}]
        det.alert_id = _raise(session, org_id, kind="xdr", source_id=str(det.id), title=det.title,
                              severity=det.severity, entities=ents,
                              evidence={"rule": rule, "signals": refs[:20]}, techniques=techniques,
                              dedupe_key=f"xdr-det:{key}", description=title) or det.alert_id
        _observe(session, org_id, [(entity_type if entity_type != "ip" else "ip", entity_value)],
                 det.severity, det.title, str(det.id), techniques, refs)
    return det


def detections(session: Session, org_id: uuid.UUID, sigs: list[XdrSignal], cfg: dict,
               now: dt.datetime) -> list[XdrDetection]:
    out: list[XdrDetection] = []

    def ref(s: XdrSignal) -> dict:
        return {**_sig_ref(s), "techniques": list(s.technique_ids or [])}

    # Single-signal rules, grouped per entity and hour.
    groups: dict[tuple, list[XdrSignal]] = defaultdict(list)
    for s in sigs:
        if s.kind in ("suspicious_process", "privilege_escalation", "abnormal_connection", "cloud_anomaly"):
            etype, value = (("host", s.host_name) if s.host_name and s.kind != "cloud_anomaly" else
                            ("user", s.user_name) if s.user_name else ("ip", s.source_ip))
            if value:
                groups[(s.kind, etype, value, _bucket(s.ts))].append(s)
    for (rule, etype, value, _), rows in groups.items():
        out.append(_detect(session, org_id, rule, etype, value, [ref(s) for s in rows],
                           severity=max(RULES[rule][1], max(s.severity for s in rows)), now=now))

    # Lateral movement: one user, network/RDP logons onto N distinct hosts in M minutes.
    by_user: dict[str, list[XdrSignal]] = defaultdict(list)
    for s in sigs:
        if s.kind == "remote_logon" and s.user_name and s.host_name:
            by_user[s.user_name.lower()].append(s)
    span = dt.timedelta(minutes=cfg["lateral_minutes"])
    for user, rows in by_user.items():
        rows.sort(key=lambda s: s.ts)
        for i, first in enumerate(rows):
            window = [s for s in rows[i:] if s.ts - first.ts <= span]
            hosts = {s.host_name.lower() for s in window}
            if len(hosts) >= cfg["lateral_hosts"]:
                out.append(_detect(session, org_id, "lateral_movement", "user", user,
                                   [ref(s) for s in window], now=now,
                                   extra={"hosts": sorted(hosts)}))
                break

    # Suspicious authentication: many failures then a success, same user or source.
    span = dt.timedelta(minutes=cfg["auth_minutes"])
    for keyname in ("user_name", "source_ip"):
        fails: dict[str, list[XdrSignal]] = defaultdict(list)
        wins: dict[str, list[XdrSignal]] = defaultdict(list)
        for s in sigs:
            k = getattr(s, keyname)
            if not k:
                continue
            if s.kind == "auth_failure":
                fails[k.lower()].append(s)
            elif s.kind in ("auth_success_external", "remote_logon"):
                wins[k.lower()].append(s)
        for k, frows in fails.items():
            for win in sorted(wins.get(k, []), key=lambda s: s.ts):
                before = [f for f in frows if dt.timedelta(0) <= win.ts - f.ts <= span]
                if sum(f.count for f in before) >= cfg["auth_failures"]:
                    out.append(_detect(session, org_id, "suspicious_authentication",
                                       "user" if keyname == "user_name" else "ip", k,
                                       [ref(s) for s in before + [win]], now=now,
                                       extra={"failures": sum(f.count for f in before)}))
                    break

    # Endpoint compromise: a high EDR alert, or suspicious process + escalation on one host.
    by_host: dict[str, list[XdrSignal]] = defaultdict(list)
    for s in sigs:
        if s.host_name:
            by_host[s.host_name.lower()].append(s)
    for host, rows in by_host.items():
        high = [s for s in rows if s.kind == "edr_alert" and s.severity >= 70]
        procs = [s for s in rows if s.kind == "suspicious_process"]
        privs = [s for s in rows if s.kind == "privilege_escalation"]
        combo = [p for p in procs if any(abs((p.ts - q.ts).total_seconds()) <= 3600 for q in privs)]
        if high or combo:
            evidence = high + combo + [q for q in privs if combo]
            out.append(_detect(session, org_id, "endpoint_compromise", "host", host,
                               [ref(s) for s in evidence], now=now,
                               severity=max([80] + [s.severity for s in high])))
    session.flush()
    return out


class _UF:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def related_vulnerabilities(session: Session, org_id: uuid.UUID, hosts: set[str]) -> list[dict]:
    if not hosts:
        return []
    names = [h.lower() for h in hosts]
    assets = session.execute(select(Asset.id, Asset.name).where(
        Asset.organization_id == org_id, Asset.deleted_at.is_(None),
        (func.lower(Asset.hostname).in_(names)) | (func.lower(Asset.name).in_(names))
        | (func.lower(Asset.fqdn).in_(names)))).all()
    if not assets:
        return []
    by_id = {a: n for a, n in assets}
    rows = session.execute(select(Finding.id, Finding.asset_id, Finding.title, Finding.severity,
                                  Finding.kev, Finding.risk_score).where(
        Finding.organization_id == org_id, Finding.asset_id.in_(list(by_id)),
        Finding.state.in_(list(OPEN_STATES)),
        (Finding.severity.in_(("critical", "high"))) | (Finding.kev.is_(True)))
        .order_by(Finding.risk_score.desc().nullslast()).limit(50)).all()
    return [{"finding_id": str(i), "asset_id": str(a), "asset": by_id[a], "title": t,
             "severity": s, "kev": bool(k), "risk_score": r} for i, a, t, s, k, r in rows]


def chains(session: Session, org_id: uuid.UUID, sigs: list[XdrSignal], cfg: dict,
           now: dt.datetime) -> list[XdrChain]:
    uf = _UF()
    keys_of: dict[uuid.UUID, list[str]] = {}
    for s in sigs:
        keys = [k for k in (f"user:{s.user_name.lower()}" if s.user_name else None,
                            f"host:{s.host_name.lower()}" if s.host_name else None,
                            f"ip:{s.source_ip}" if s.source_ip and s.kind != "auth_failure" else None)
                if k]
        if not keys:
            continue
        keys_of[s.id] = keys
        for k in keys[1:]:
            uf.union(keys[0], k)
    comps: dict[str, list[XdrSignal]] = defaultdict(list)
    for s in sigs:
        if s.id in keys_of:
            comps[uf.find(keys_of[s.id][0])].append(s)
    out = []
    for root, rows in comps.items():
        rows.sort(key=lambda s: s.ts)
        domains: list[str] = []
        for s in rows:
            if s.domain != "other" and s.domain not in domains:
                domains.append(s.domain)
        if len(domains) < cfg["min_domains"]:
            continue
        entities = sorted({k for s in rows for k in keys_of[s.id]})
        users = [k for k in entities if k.startswith("user:")]
        hosts = {k[5:] for k in entities if k.startswith("host:")}
        anchor = (users or [k for k in entities if k.startswith("host:")] or entities)[0]
        etype, evalue = anchor.split(":", 1)
        vulns = related_vulnerabilities(session, org_id, hosts)
        techniques = sorted({t for s in rows for t in (s.technique_ids or [])})
        score = float(min(100, max(s.severity for s in rows) + 10 * (len(domains) - 1)
                          + (10 if vulns else 0)))
        key = hashlib.sha256(f"{root}|{_bucket(rows[0].ts, cfg['window_hours'])}".encode()).hexdigest()[:40]
        timeline = [_sig_ref(s) for s in rows][:200]
        chain = session.execute(select(XdrChain).where(
            XdrChain.organization_id == org_id, XdrChain.dedupe_key == key)).scalar_one_or_none()
        changed = chain is None or chain.steps != len(rows) or chain.domains != domains
        if chain is None:
            chain = XdrChain(organization_id=org_id, dedupe_key=key, entity_type=etype,
                             entity_value=evalue, first_seen=rows[0].ts, last_seen=rows[-1].ts,
                             steps=len(rows), score=score, domains=domains)
            session.add(chain)
        chain.entities, chain.domains, chain.steps, chain.score = entities, domains, len(rows), score
        chain.technique_ids, chain.timeline, chain.vulnerabilities = techniques, timeline, vulns
        chain.first_seen, chain.last_seen = min(chain.first_seen, rows[0].ts), max(chain.last_seen, rows[-1].ts)
        session.flush()
        if changed:
            title = (f"Cross-domain attack chain on {evalue}: " + " -> ".join(domains))[:300]
            chain.alert_id = _raise(
                session, org_id, kind="xdr", source_id=str(chain.id), title=title,
                severity=int(score), entities=[{"type": k.split(":", 1)[0], "value": k.split(":", 1)[1]}
                                               for k in entities][:20],
                evidence={"domains": domains, "steps": len(rows), "timeline": timeline[:20],
                          "vulnerabilities": vulns[:10]},
                techniques=techniques, dedupe_key=f"xdr-chain:{key}",
                description=("Signals from several security domains share an entity inside the "
                             "correlation window.")) or chain.alert_id
            _observe(session, org_id, [(k.split(":", 1)[0], k.split(":", 1)[1]) for k in entities][:10],
                     int(score), f"XDR chain across {', '.join(domains)}", str(chain.id), techniques,
                     timeline)
        out.append(chain)
    session.flush()
    return out


def run(session: Session, org_id: uuid.UUID, *, now: dt.datetime | None = None,
        settings: dict | None = None) -> dict[str, int]:
    from ...db import set_tenant

    cfg = {**DEFAULTS, **(settings or {})}
    now = now or dt.datetime.now(UTC)
    set_tenant(session, org_id)
    sigs = list(session.execute(select(XdrSignal).where(
        XdrSignal.organization_id == org_id,
        XdrSignal.ts >= now - dt.timedelta(hours=cfg["window_hours"]),
        XdrSignal.ts <= now + dt.timedelta(minutes=5)).order_by(XdrSignal.ts).limit(50000)).scalars())
    dets = detections(session, org_id, sigs, cfg, now)
    chs = chains(session, org_id, sigs, cfg, now)
    return {"signals": len(sigs), "detections": len(dets), "chains": len(chs)}


__all__ = ["DEFAULTS", "RULES", "chains", "detections", "related_vulnerabilities", "run"]
