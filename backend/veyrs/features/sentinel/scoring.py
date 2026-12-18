"""Deterministic risk scoring - the number a model may never touch (SATOM port).

The score is ordinary arithmetic over measured evidence. It gates changes to a
production firewall, so it has to be reproducible line by line in the
post-mortem that follows the one time it was wrong.

Negative factors are half the value: ``waf_blocked`` (the appliance stopped
it), ``not_vulnerable`` (the CVE is not open on the target), ``trusted_source``
and ``maintenance_window`` (authorised activity produces a byte-identical log)
and ``baseline_immature`` (we could not judge behaviour, so claim less). Each
reduction is applied only when the evidence that justifies it is present.

Each factor applies AT MOST ONCE per incident, enforced structurally: an "add
points per matching event" loop is how a flood scores 4,000.
"""
from __future__ import annotations

WEIGHTS: dict[str, int] = {
    # positive: the attack itself
    "severity_critical": 30,
    "severity_high": 24,
    "severity_medium": 14,
    "severity_low": 6,
    "volume_burst": 8,
    # positive: behaviour
    "traffic_anomaly": 15,
    "http_evasion": 25,
    "http_enumeration": 6,
    "backend_errors": 10,
    # positive: impact
    "box_anomaly": 10,
    "backend_anomaly": 10,
    "vm_anomaly": 10,
    "host_anomaly": 8,
    "causal_chain": 8,
    # positive: corroboration at the border (FortiGate events)
    "edge_corroboration": 12,
    "edge_multi_target": 10,
    # positive: vulnerability context (VEYRS findings + CVE catalogue)
    "exploit_available": 15,
    "target_vulnerable": 15,
    "cve_known": 4,
    # negative
    "waf_blocked": -12,
    "not_vulnerable": -10,
    "trusted_source": -35,
    "maintenance_window": -15,
    "baseline_immature": -5,
}

LABELS = {
    "severity_critical": "Attack severity - critical",
    "severity_high": "Attack severity - high",
    "severity_medium": "Attack severity - medium",
    "severity_low": "Attack severity - low",
    "volume_burst": "Event volume burst (50+ in the window)",
    "traffic_anomaly": "Traffic deviates from its hour-of-week baseline",
    "http_evasion": "2xx returned on a request carrying an attack signature",
    "http_enumeration": "Many distinct URIs answered 4xx (enumeration)",
    "backend_errors": "5xx surge behind the policy",
    "box_anomaly": "Host / appliance metrics deviate",
    "backend_anomaly": "Backend metrics deviate",
    "vm_anomaly": "Virtual machine metrics deviate",
    "host_anomaly": "Hypervisor metrics deviate",
    "causal_chain": "Two or more layers moved in order after T0",
    "edge_corroboration": "A FortiGate independently logged this source in the window",
    "edge_multi_target": "The border saw this source reach many distinct destinations",
    "exploit_available": "A referenced CVE is on the KEV list or has a public exploit",
    "target_vulnerable": "A referenced CVE is an open finding on a target asset",
    "cve_known": "At least one CVE resolved from the local catalogue",
    "waf_blocked": "Every request in the window was stopped by the appliance",
    "not_vulnerable": "Targets are assessed and no referenced CVE is open on them",
    "trusted_source": "Source is inside a trusted network",
    "maintenance_window": "Window falls inside a maintenance window",
    "baseline_immature": "No usable baseline - behaviour could not be judged",
}

MAX_SCORE = 100
MIN_SCORE = 0


def _sev_factor(sev: str) -> str | None:
    return {"critical": "severity_critical", "high": "severity_high",
            "medium": "severity_medium", "low": "severity_low"}.get((sev or "").lower())


def delta_text(reading) -> str:  # noqa: ANN001
    if reading is None:
        return ""
    med = "?" if reading.median is None else f"{reading.median:g}"
    peak = "?" if reading.peak is None else f"{reading.peak:g}"
    return (f"{reading.label} {peak}{reading.unit} vs baseline {med}{reading.unit} "
            f"({reading.ratio:.1f}x, z={reading.deviation:.1f})")


def score_context(ctx) -> dict:  # noqa: ANN001
    """``{score, raw, confidence, factors, impact, notes}``; impact None = not judged."""
    factors: list = []

    def add(name: str, detail: str = "") -> None:
        if any(f["factor"] == name for f in factors):
            return
        factors.append({"factor": name, "points": WEIGHTS.get(name, 0), "detail": detail})

    sev = ctx.worst_severity
    if _sev_factor(sev):
        add(_sev_factor(sev), f"worst event severity: {sev}")
    if ctx.event_count >= 50:
        add("volume_burst", f"{ctx.event_count} events in the window")

    http = ctx.http or {}
    if http.get("evasion_suspected"):
        add("http_evasion", f"{http.get('success_on_attack')} request(s) carrying an attack "
                            f"signature answered 2xx and were not blocked")
    if http.get("enumeration_suspected"):
        add("http_enumeration", f"{http.get('distinct_uris')} distinct URIs with 4xx responses")
    if (http.get("server_error_pct") or 0) >= 20:
        add("backend_errors", f"{http.get('server_error_pct')}% of responses in the window were 5xx")

    impact: dict = {}
    traffic = ctx.layer_anomalous("traffic")
    impact["traffic"] = traffic
    if traffic:
        add("traffic_anomaly", delta_text(ctx.worst("traffic")))
    for layer, factor in (("box", "box_anomaly"), ("backend", "backend_anomaly"),
                          ("vm", "vm_anomaly"), ("host", "host_anomaly")):
        verdict = ctx.layer_anomalous(layer)
        impact[layer] = verdict
        if verdict:
            add(factor, delta_text(ctx.worst(layer)))

    chain = ctx.causal_chain
    if len(chain) >= 2:
        add("causal_chain", " -> ".join(f"{r.label} (+{r.lag_s:g}s)" for r in chain[:5]))

    edge = ctx.edge or {}
    if edge.get("corroborated"):
        add("edge_corroboration", f"a FortiGate logged {edge.get('hits')} entry/entries from this "
                                  f"source in the window")
        if edge.get("multi_target"):
            add("edge_multi_target", f"the same source reached {edge.get('distinct_dst')} distinct "
                                     f"destination(s) at the border")

    v = ctx.vuln or {}
    if v.get("enabled") and v.get("cves"):
        worst = v.get("worst") or {}
        add("cve_known", f"{len(v['cves'])} CVE(s) referenced by the WAF")
        if v.get("exploit_available"):
            add("exploit_available", f"{worst.get('cve', '')} "
                                     f"{'is on the CISA KEV list' if worst.get('kev') else 'has a public exploit'}")
        if v.get("target_vulnerable"):
            hit = next((i for i in v["cves"] if i.get("on_asset")), worst)
            add("target_vulnerable", f"{hit.get('cve', '')} is an open finding on a target asset")
        elif v.get("cpe_known"):
            add("not_vulnerable", "the target assets are assessed and none of the referenced "
                                  "CVEs is open on them")

    blocked, passed = ctx.blocked_count, ctx.passed_count
    if blocked and passed == 0:
        add("waf_blocked", f"every one of the {blocked} request(s) was stopped by the appliance")
    src = ctx.source or {}
    if src.get("trusted"):
        add("trusted_source", f"source {src.get('ip')} is inside a trusted network")
    if src.get("maintenance"):
        add("maintenance_window", "inside maintenance window: "
                                  + ", ".join(src.get("maintenance_labels") or []))
    if not any(r.usable for r in ctx.readings):
        add("baseline_immature", "no usable behavioural baseline in this window - behaviour could "
                                 "not be judged")

    raw = sum(f["points"] for f in factors)
    score = max(MIN_SCORE, min(MAX_SCORE, raw))
    return {"score": score, "raw": raw, "confidence": round(score / 100.0, 2),
            "factors": factors, "impact": impact, "notes": notes(ctx)}


def notes(ctx) -> list:  # noqa: ANN001
    out = []
    if ctx.layers_unknown:
        out.append("layer(s) not evaluated (no metric query or endpoint unavailable): "
                   + ", ".join(sorted(set(ctx.layers_unknown))))
    if not ctx.store_ok:
        out.append("metrics endpoint unavailable - behavioural factors of those layers are "
                   "absent from this score, not zero")
    if not ctx.events_ok:
        out.append("the event store could not be read for this window")
    edge = ctx.edge or {}
    if edge.get("enabled") and not edge.get("checked"):
        out.append("border layer not evaluated (" + (edge.get("error") or edge.get("reason")
                                                      or "no answer")
                   + ") - this is not the same as the border reporting nothing")
    elif edge.get("checked") and not edge.get("corroborated"):
        out.append("no FortiGate logged this address as a source; it is most likely a client "
                   "behind a proxy or CDN")
    v = ctx.vuln or {}
    if v.get("missing"):
        out.append(f"{len(v['missing'])} CVE(s) referenced by the device are not in the local "
                   "catalogue: " + ", ".join(v["missing"][:5]))
    if v.get("enabled") and v.get("cves") and not v.get("cpe_known"):
        out.append("the target assets have no findings or software inventory, so CVE "
                   "applicability could not be checked")
    return out


def band_of(score: int) -> str:
    if score >= 85:
        return "semi_auto"
    if score >= 70:
        return "recommend"
    if score >= 40:
        return "investigate"
    return "observe"


def explain() -> list:
    rows = [{"factor": k, "points": v, "label": LABELS.get(k, k),
             "sign": "positive" if v > 0 else "negative"} for k, v in WEIGHTS.items()]
    rows.sort(key=lambda r: (-r["points"], r["factor"]))
    return rows
